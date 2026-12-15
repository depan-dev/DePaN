//! Asking the home router to open the node's port, so that someone who
//! installs the app does not have to set up port forwarding by hand.
//!
//! Two ways of asking, the ones home routers answer:
//!
//! - **UPnP-IGD**: find the router with an SSDP search on the local network,
//!   read its description, and ask its WAN connection service for a port
//!   mapping (`AddPortMapping`) over SOAP.
//! - **NAT-PMP** (RFC 6886): one UDP packet to the router on port 5351.
//!
//! The router only opens the one port this node listens on, to this
//! machine, for a lease that is renewed while the node runs. Before asking,
//! the node checks whether the router already sends that port to another
//! machine -- a second computer at home running the app -- and then takes
//! the next port rather than taking the first one's away.
//!
//! What it cannot fix: a router with UPnP and NAT-PMP switched off, and a
//! provider that shares one public address between customers (CGNAT), where
//! the router's own outside address is not a public one. Both are reported,
//! so the app can tell the person what to do instead.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::time::timeout;

/// How long a mapping is asked for; it is renewed well before it runs out.
const LEASE_SECS: u32 = 3600;
/// How long to listen for routers answering the SSDP search.
const SEARCH_WAIT: Duration = Duration::from_millis(2500);
/// How long one HTTP exchange with the router may take.
const HTTP_WAIT: Duration = Duration::from_secs(6);
/// What the mapping is called in the router's list.
const DESCRIPTION: &str = "DePaN node";

/// How the port was opened.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Method {
    Upnp,
    NatPmp,
}

impl Method {
    pub fn name(self) -> &'static str {
        match self {
            Method::Upnp => "upnp",
            Method::NatPmp => "nat-pmp",
        }
    }
}

/// A port the router opened for this machine.
#[derive(Debug, Clone)]
pub struct Mapping {
    pub method: Method,
    /// The port on this machine.
    pub internal_port: u16,
    /// The port the outside world connects to.
    pub external_port: u16,
    /// The router's outside address, if it said.
    pub external_ip: Option<IpAddr>,
    /// Seconds; 0 when the router only keeps mappings until it is told otherwise.
    pub lease_secs: u32,
    local_ip: Ipv4Addr,
    gateway: Gateway,
}

#[derive(Debug, Clone)]
enum Gateway {
    Upnp { control_url: String, service_type: String },
    NatPmp(SocketAddr),
}

/// Why no port was opened.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Failure {
    /// This machine has a public address itself: nothing to open.
    NoNat,
    /// No router answered UPnP or NAT-PMP: switched off, or not supported.
    NoRouter,
    /// The router sends that port to another machine already.
    Taken,
    /// The router's own outside address is not public: the provider shares
    /// one address between customers (CGNAT), or there is a second router
    /// in front of this one. A mapping here does not reach the internet.
    NotPublic(IpAddr),
    /// The router answered, but said no.
    Refused(String),
}

impl std::fmt::Display for Failure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Failure::NoNat => write!(f, "this machine has a public address itself"),
            Failure::NoRouter => write!(f, "no router answered UPnP or NAT-PMP (switched off on the router?)"),
            Failure::Taken => write!(f, "the router already sends this port to another machine"),
            Failure::NotPublic(ip) => write!(
                f,
                "the router's outside address {ip} is not public: the provider shares one address (CGNAT) or there is a second router in front"
            ),
            Failure::Refused(why) => write!(f, "the router refused: {why}"),
        }
    }
}

/// Ask the router to send outside port `port` (TCP) to `port` on this
/// machine. UPnP first, NAT-PMP when no UPnP router answers.
pub async fn open(port: u16) -> Result<Mapping, Failure> {
    let local_ip = local_ipv4().await.ok_or(Failure::NoRouter)?;
    if !crate::endpoint::is_private(IpAddr::V4(local_ip)) && !is_shared(IpAddr::V4(local_ip)) {
        return Err(Failure::NoNat);
    }
    let upnp = match upnp_open(local_ip, port).await {
        Ok(mapping) => return checked(mapping),
        Err(Failure::NoRouter) => None,
        Err(other) => Some(other),
    };
    match natpmp_open(local_ip, port).await {
        Ok(mapping) => checked(mapping),
        // A UPnP router that said no says more than a missing NAT-PMP one.
        Err(Failure::NoRouter) => Err(upnp.unwrap_or(Failure::NoRouter)),
        Err(other) => Err(other),
    }
}

/// Ask again for the same mapping, before its lease runs out -- or after the
/// router restarted and forgot it.
pub async fn renew(mapping: &Mapping) -> Result<Mapping, Failure> {
    match &mapping.gateway {
        Gateway::Upnp { control_url, service_type } => {
            upnp_add(control_url, service_type, mapping.local_ip, mapping.internal_port).await.map(|lease_secs| Mapping {
                lease_secs,
                ..mapping.clone()
            })
        }
        Gateway::NatPmp(gateway) => {
            let renewed = natpmp_map(*gateway, mapping.internal_port, mapping.external_port, LEASE_SECS).await?;
            Ok(Mapping { lease_secs: renewed.1, external_port: renewed.0, ..mapping.clone() })
        }
    }
}

/// Close the port again, when the node stops. Best effort: a lease that is
/// not renewed closes by itself.
pub async fn close(mapping: &Mapping) {
    match &mapping.gateway {
        Gateway::Upnp { control_url, service_type } => {
            let args = format!(
                "<NewRemoteHost></NewRemoteHost><NewExternalPort>{}</NewExternalPort><NewProtocol>TCP</NewProtocol>",
                mapping.external_port
            );
            let _ = soap(control_url, service_type, "DeletePortMapping", &args).await;
        }
        Gateway::NatPmp(gateway) => {
            let _ = natpmp_map(*gateway, mapping.internal_port, 0, 0).await;
        }
    }
}

/// How long to wait before renewing.
pub fn renew_after(mapping: &Mapping) -> Duration {
    match mapping.lease_secs {
        // Permanent: still look now and then, a restarted router forgets.
        0 => Duration::from_secs(20 * 60),
        lease => Duration::from_secs(u64::from(lease / 2).clamp(60, 20 * 60)),
    }
}

/// What became of asking the router, for the API and so for the app.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Status {
    /// `off` (not asked), `open`, `direct` (no router in between) or `failed`.
    pub state: &'static str,
    /// The port this node listens on, and asked the router for.
    pub port: u16,
    pub method: Option<&'static str>,
    /// The router's outside address and port, when open.
    pub external: Option<String>,
    /// Why not, when failed: `no_router`, `taken`, `not_public` or `refused`.
    pub problem: Option<&'static str>,
    pub detail: Option<String>,
}

/// Shared between the task that keeps the mapping and the API.
pub type SharedStatus = std::sync::Arc<std::sync::RwLock<Status>>;

impl Status {
    pub fn off(port: u16) -> Self {
        Status { state: "off", port, method: None, external: None, problem: None, detail: None }
    }

    pub fn opened(mapping: &Mapping) -> Self {
        Status {
            state: "open",
            port: mapping.internal_port,
            method: Some(mapping.method.name()),
            external: Some(match mapping.external_ip {
                Some(ip) => SocketAddr::new(ip, mapping.external_port).to_string(),
                None => format!("?:{}", mapping.external_port),
            }),
            problem: None,
            detail: None,
        }
    }

    pub fn failed(port: u16, failure: &Failure) -> Self {
        if *failure == Failure::NoNat {
            return Status { state: "direct", ..Status::off(port) };
        }
        let problem = match failure {
            Failure::NoNat | Failure::NoRouter => "no_router",
            Failure::Taken => "taken",
            Failure::NotPublic(_) => "not_public",
            Failure::Refused(_) => "refused",
        };
        Status { state: "failed", problem: Some(problem), detail: Some(failure.to_string()), ..Status::off(port) }
    }

    pub fn to_json(&self) -> serde_json::Value {
        serde_json::json!({
            "state": self.state,
            "port": self.port,
            "method": self.method,
            "external": self.external,
            "problem": self.problem,
            "detail": self.detail,
        })
    }
}

/// Keep `mapping` open for as long as the node runs: renew it before the
/// lease ends, and put it back when the router forgot it after a restart.
pub async fn keep(mut mapping: Mapping, status: SharedStatus) {
    loop {
        tokio::time::sleep(renew_after(&mapping)).await;
        let now = match renew(&mapping).await {
            Ok(renewed) => {
                mapping = renewed;
                Status::opened(&mapping)
            }
            Err(failure) => {
                eprintln!("depan-node: the router did not renew port {}: {failure}", mapping.internal_port);
                // Look again soon rather than after a whole lease.
                mapping.lease_secs = 120;
                Status::failed(mapping.internal_port, &failure)
            }
        };
        *status.write().unwrap_or_else(|poisoned| poisoned.into_inner()) = now;
    }
}

fn checked(mapping: Mapping) -> Result<Mapping, Failure> {
    match mapping.external_ip {
        Some(ip) if crate::endpoint::is_private(ip) || is_shared(ip) || ip.is_unspecified() => Err(Failure::NotPublic(ip)),
        _ => Ok(mapping),
    }
}

/// 100.64.0.0/10, the range providers use for CGNAT.
pub fn is_shared(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => ip.octets()[0] == 100 && (ip.octets()[1] & 0xc0) == 64,
        IpAddr::V6(_) => false,
    }
}

/// This machine's address on the network its default route goes through.
/// Connecting a UDP socket sends nothing; it only picks the interface.
async fn local_ipv4() -> Option<Ipv4Addr> {
    let socket = UdpSocket::bind("0.0.0.0:0").await.ok()?;
    socket.connect("8.8.8.8:53").await.ok()?;
    match socket.local_addr().ok()?.ip() {
        IpAddr::V4(ip) if !ip.is_unspecified() && !ip.is_loopback() => Some(ip),
        _ => None,
    }
}

// ------------------------------------------------------------------ UPnP

async fn upnp_open(local_ip: Ipv4Addr, port: u16) -> Result<Mapping, Failure> {
    let locations = ssdp_search(local_ip).await;
    if locations.is_empty() {
        return Err(Failure::NoRouter);
    }
    let mut last = Failure::NoRouter;
    for location in locations {
        let Some((control_url, service_type)) = wan_service(&location).await else { continue };
        // Someone else's mapping for this port is theirs: never take it over.
        match upnp_existing_client(&control_url, &service_type, port).await {
            Some(client) if client != local_ip.to_string() => return Err(Failure::Taken),
            _ => {}
        }
        match upnp_add(&control_url, &service_type, local_ip, port).await {
            Ok(lease_secs) => {
                let external_ip = upnp_external_ip(&control_url, &service_type).await;
                return Ok(Mapping {
                    method: Method::Upnp,
                    internal_port: port,
                    external_port: port,
                    external_ip,
                    lease_secs,
                    local_ip,
                    gateway: Gateway::Upnp { control_url, service_type },
                });
            }
            Err(failure) => last = failure,
        }
    }
    Err(last)
}

/// Search the local network for internet gateways; their description URLs.
async fn ssdp_search(local_ip: Ipv4Addr) -> Vec<String> {
    let Ok(socket) = UdpSocket::bind(SocketAddr::new(IpAddr::V4(local_ip), 0)).await else { return Vec::new() };
    let targets = [
        "urn:schemas-upnp-org:device:InternetGatewayDevice:1",
        "urn:schemas-upnp-org:device:InternetGatewayDevice:2",
        "urn:schemas-upnp-org:service:WANIPConnection:1",
        "urn:schemas-upnp-org:service:WANPPPConnection:1",
    ];
    for _ in 0..2 {
        for target in targets {
            let search = format!(
                "M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 2\r\nST: {target}\r\n\r\n"
            );
            let _ = socket.send_to(search.as_bytes(), "239.255.255.250:1900").await;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let mut found: Vec<String> = Vec::new();
    let deadline = tokio::time::Instant::now() + SEARCH_WAIT;
    let mut buf = [0u8; 2048];
    while let Ok(Ok((n, _))) = tokio::time::timeout_at(deadline, socket.recv_from(&mut buf)).await {
        let text = String::from_utf8_lossy(&buf[..n]);
        if let Some(location) = header(&text, "location") {
            if location.starts_with("http://") && !found.iter().any(|l| l == location) {
                found.push(location.to_string());
            }
        }
    }
    found
}

/// The control URL and service type of the router's WAN connection service.
async fn wan_service(location: &str) -> Option<(String, String)> {
    let (status, body) = http(location, "GET", &[], "").await?;
    if status != 200 {
        return None;
    }
    let base = tag(&body, "URLBase").map(str::trim).filter(|b| !b.is_empty()).unwrap_or(location).to_string();
    let mut rest = body.as_str();
    while let Some(service) = tag(rest, "service") {
        let after = rest.find(service).map(|at| at + service.len()).unwrap_or(rest.len());
        rest = &rest[after..];
        let Some(service_type) = tag(service, "serviceType").map(str::trim) else { continue };
        if !(service_type.contains(":WANIPConnection:") || service_type.contains(":WANPPPConnection:")) {
            continue;
        }
        let control = tag(service, "controlURL")?.trim();
        return Some((join_url(&base, control), service_type.to_string()));
    }
    None
}

/// Which machine the router sends `port` to now, if any.
async fn upnp_existing_client(control_url: &str, service_type: &str, port: u16) -> Option<String> {
    let args = format!("<NewRemoteHost></NewRemoteHost><NewExternalPort>{port}</NewExternalPort><NewProtocol>TCP</NewProtocol>");
    let (status, body) = soap(control_url, service_type, "GetSpecificPortMappingEntry", &args).await?;
    if status != 200 {
        return None;
    }
    tag(&body, "NewInternalClient").map(|c| c.trim().to_string()).filter(|c| !c.is_empty())
}

/// Add (or refresh) the mapping; the lease it got.
async fn upnp_add(control_url: &str, service_type: &str, local_ip: Ipv4Addr, port: u16) -> Result<u32, Failure> {
    let mut lease = LEASE_SECS;
    loop {
        let args = format!(
            "<NewRemoteHost></NewRemoteHost><NewExternalPort>{port}</NewExternalPort><NewProtocol>TCP</NewProtocol>\
             <NewInternalPort>{port}</NewInternalPort><NewInternalClient>{local_ip}</NewInternalClient>\
             <NewEnabled>1</NewEnabled><NewPortMappingDescription>{DESCRIPTION}</NewPortMappingDescription>\
             <NewLeaseDuration>{lease}</NewLeaseDuration>"
        );
        let Some((status, body)) = soap(control_url, service_type, "AddPortMapping", &args).await else {
            return Err(Failure::Refused("no answer to AddPortMapping".into()));
        };
        if status == 200 {
            return Ok(lease);
        }
        let code = tag(&body, "errorCode").map(str::trim).unwrap_or("");
        let description = tag(&body, "errorDescription").map(str::trim).unwrap_or("");
        match code {
            // OnlyPermanentLeasesSupported
            "725" if lease != 0 => lease = 0,
            // ConflictInMappingEntry, and routers that say it this way
            "718" | "727" => return Err(Failure::Taken),
            _ => return Err(Failure::Refused(format!("error {code} {description} (HTTP {status})").trim().to_string())),
        }
    }
}

async fn upnp_external_ip(control_url: &str, service_type: &str) -> Option<IpAddr> {
    let (status, body) = soap(control_url, service_type, "GetExternalIPAddress", "").await?;
    if status != 200 {
        return None;
    }
    tag(&body, "NewExternalIPAddress")?.trim().parse().ok()
}

async fn soap(control_url: &str, service_type: &str, action: &str, args: &str) -> Option<(u16, String)> {
    let body = format!(
        "<?xml version=\"1.0\"?>\r\n<s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\" \
         s:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\"><s:Body>\
         <u:{action} xmlns:u=\"{service_type}\">{args}</u:{action}></s:Body></s:Envelope>\r\n"
    );
    let soap_action = format!("\"{service_type}#{action}\"");
    http(
        control_url,
        "POST",
        &[("Content-Type", "text/xml; charset=\"utf-8\""), ("SOAPAction", &soap_action)],
        &body,
    )
    .await
}

/// A small HTTP/1.1 client for the router, which is all this needs: one
/// request per connection, the body read to the end, chunked or not.
async fn http(url: &str, method: &str, headers: &[(&str, &str)], body: &str) -> Option<(u16, String)> {
    let rest = url.strip_prefix("http://")?;
    let (host, path) = match rest.find('/') {
        Some(at) => (&rest[..at], &rest[at..]),
        None => (rest, "/"),
    };
    let address = if host.contains(':') { host.to_string() } else { format!("{host}:80") };
    timeout(HTTP_WAIT, async {
        let mut stream = TcpStream::connect(&address).await.ok()?;
        let mut request = format!("{method} {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\nContent-Length: {}\r\n", body.len());
        for (name, value) in headers {
            request.push_str(&format!("{name}: {value}\r\n"));
        }
        request.push_str("\r\n");
        request.push_str(body);
        stream.write_all(request.as_bytes()).await.ok()?;
        let mut raw = Vec::new();
        // A router's description is a few kilobytes; a megabyte is plenty.
        stream.take(1 << 20).read_to_end(&mut raw).await.ok()?;
        let split = raw.windows(4).position(|w| w == b"\r\n\r\n")?;
        let head = String::from_utf8_lossy(&raw[..split]).to_string();
        let mut content = raw[split + 4..].to_vec();
        let status: u16 = head.split_whitespace().nth(1)?.parse().ok()?;
        if header(&head, "transfer-encoding").is_some_and(|v| v.eq_ignore_ascii_case("chunked")) {
            content = unchunk(&content)?;
        }
        Some((status, String::from_utf8_lossy(&content).to_string()))
    })
    .await
    .ok()
    .flatten()
}

fn unchunk(mut data: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let line_end = data.windows(2).position(|w| w == b"\r\n")?;
        let size_text = String::from_utf8_lossy(&data[..line_end]);
        let size = usize::from_str_radix(size_text.split(';').next()?.trim(), 16).ok()?;
        data = &data[line_end + 2..];
        if size == 0 {
            return Some(out);
        }
        out.extend_from_slice(data.get(..size)?);
        data = data.get(size + 2..).unwrap_or(&[]);
    }
}

/// The value of a header, by name in any case.
fn header<'a>(head: &'a str, name: &str) -> Option<&'a str> {
    head.lines().find_map(|line| {
        let (key, value) = line.split_once(':')?;
        key.trim().eq_ignore_ascii_case(name).then(|| value.trim())
    })
}

/// The text inside the first `<name>...</name>`, with or without a
/// namespace prefix. Enough for the few fields a router's answers carry.
fn tag<'a>(xml: &'a str, name: &str) -> Option<&'a str> {
    let mut from = 0;
    while let Some(open) = xml[from..].find('<').map(|at| at + from) {
        let close = xml[open..].find('>').map(|at| at + open)?;
        let inside = &xml[open + 1..close];
        let tag_name = inside.split(|c: char| c.is_whitespace() || c == '/').next().unwrap_or("");
        let local = tag_name.rsplit(':').next().unwrap_or(tag_name);
        if local == name && !inside.starts_with('/') && !inside.ends_with('/') {
            let content_start = close + 1;
            let mut search = content_start;
            while let Some(end) = xml[search..].find("</").map(|at| at + search) {
                let end_close = xml[end..].find('>').map(|at| at + end)?;
                let end_name = xml[end + 2..end_close].trim();
                if end_name.rsplit(':').next() == Some(name) {
                    return Some(&xml[content_start..end]);
                }
                search = end_close;
            }
            return None;
        }
        from = close;
    }
    None
}

/// `path` against the description's location or URLBase.
fn join_url(base: &str, path: &str) -> String {
    if path.starts_with("http://") {
        return path.to_string();
    }
    let origin_end = base.strip_prefix("http://").and_then(|rest| rest.find('/')).map(|at| at + 7).unwrap_or(base.len());
    let origin = &base[..origin_end];
    if path.starts_with('/') { format!("{origin}{path}") } else { format!("{origin}/{path}") }
}

// --------------------------------------------------------------- NAT-PMP

async fn natpmp_open(local_ip: Ipv4Addr, port: u16) -> Result<Mapping, Failure> {
    for gateway in gateway_guesses(local_ip) {
        let gateway = SocketAddr::new(IpAddr::V4(gateway), 5351);
        let Some(external_ip) = natpmp_external(gateway).await else { continue };
        let (external_port, lease_secs) = natpmp_map(gateway, port, port, LEASE_SECS).await?;
        if external_port != port {
            // It gave another port: the asked one is someone else's. Give
            // this one back and let the caller try its next port.
            let _ = natpmp_map(gateway, port, 0, 0).await;
            return Err(Failure::Taken);
        }
        return Ok(Mapping {
            method: Method::NatPmp,
            internal_port: port,
            external_port,
            external_ip: Some(IpAddr::V4(external_ip)),
            lease_secs,
            local_ip,
            gateway: Gateway::NatPmp(gateway),
        });
    }
    Err(Failure::NoRouter)
}

/// Where the router probably is. The route table on Linux says it; other
/// systems get the usual first and last addresses of the local /24.
fn gateway_guesses(local_ip: Ipv4Addr) -> Vec<Ipv4Addr> {
    let mut guesses = Vec::new();
    if let Ok(table) = std::fs::read_to_string("/proc/net/route") {
        for line in table.lines().skip(1) {
            let fields: Vec<&str> = line.split_whitespace().collect();
            if fields.len() > 2 && fields[1] == "00000000" {
                if let Ok(raw) = u32::from_str_radix(fields[2], 16) {
                    guesses.push(Ipv4Addr::from(raw.swap_bytes()));
                }
            }
        }
    }
    let [a, b, c, _] = local_ip.octets();
    for last in [1, 254] {
        let guess = Ipv4Addr::new(a, b, c, last);
        if guess != local_ip && !guesses.contains(&guess) {
            guesses.push(guess);
        }
    }
    guesses
}

async fn natpmp_exchange(gateway: SocketAddr, request: &[u8], answer_len: usize) -> Option<Vec<u8>> {
    let socket = UdpSocket::bind("0.0.0.0:0").await.ok()?;
    socket.connect(gateway).await.ok()?;
    let mut wait = Duration::from_millis(250);
    for _ in 0..4 {
        socket.send(request).await.ok()?;
        let mut buf = [0u8; 32];
        if let Ok(Ok(n)) = timeout(wait, socket.recv(&mut buf)).await {
            if n >= answer_len && buf[0] == 0 && buf[1] == request[1] + 128 {
                return Some(buf[..n].to_vec());
            }
        }
        wait *= 2;
    }
    None
}

async fn natpmp_external(gateway: SocketAddr) -> Option<Ipv4Addr> {
    let answer = natpmp_exchange(gateway, &[0, 0], 12).await?;
    if u16::from_be_bytes([answer[2], answer[3]]) != 0 {
        return None;
    }
    Some(Ipv4Addr::new(answer[8], answer[9], answer[10], answer[11]))
}

/// Map (or with `lifetime` 0, remove) a TCP port; the external port and lease granted.
async fn natpmp_map(gateway: SocketAddr, internal: u16, external: u16, lifetime: u32) -> Result<(u16, u32), Failure> {
    let mut request = vec![0, 2, 0, 0];
    request.extend_from_slice(&internal.to_be_bytes());
    request.extend_from_slice(&external.to_be_bytes());
    request.extend_from_slice(&lifetime.to_be_bytes());
    let answer = natpmp_exchange(gateway, &request, 16).await.ok_or(Failure::NoRouter)?;
    match u16::from_be_bytes([answer[2], answer[3]]) {
        0 => Ok((
            u16::from_be_bytes([answer[10], answer[11]]),
            u32::from_be_bytes([answer[12], answer[13], answer[14], answer[15]]),
        )),
        2 => Err(Failure::Refused("NAT-PMP is switched off on the router".into())),
        code => Err(Failure::Refused(format!("NAT-PMP result code {code}"))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tags_are_found_with_or_without_a_namespace() {
        let xml = "<s:Envelope><s:Body><u:R><NewExternalIPAddress>203.0.113.7</NewExternalIPAddress></u:R></s:Body></s:Envelope>";
        assert_eq!(tag(xml, "NewExternalIPAddress"), Some("203.0.113.7"));
        assert_eq!(tag(xml, "Body"), Some("<u:R><NewExternalIPAddress>203.0.113.7</NewExternalIPAddress></u:R>"));
        assert_eq!(tag("<a><errorCode>718</errorCode></a>", "errorCode"), Some("718"));
        assert_eq!(tag("<a><b/></a>", "b"), None);
    }

    #[test]
    fn the_wan_service_is_found_in_a_description() {
        let xml = r#"<root><device><serviceList>
            <service><serviceType>urn:schemas-upnp-org:service:Layer3Forwarding:1</serviceType><controlURL>/l3f</controlURL></service>
            </serviceList><deviceList><device><serviceList>
            <service><serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType>
            <controlURL>/upnp/control/WANIPConn1</controlURL></service></serviceList></device></deviceList></device></root>"#;
        let mut rest = xml;
        let mut found = None;
        while let Some(service) = tag(rest, "service") {
            let after = rest.find(service).unwrap() + service.len();
            rest = &rest[after..];
            let kind = tag(service, "serviceType").unwrap();
            if kind.contains(":WANIPConnection:") {
                found = tag(service, "controlURL");
            }
        }
        assert_eq!(found, Some("/upnp/control/WANIPConn1"));
    }

    #[test]
    fn urls_are_joined_against_the_origin() {
        assert_eq!(join_url("http://192.168.0.1:5000/rootDesc.xml", "/ctl/IPConn"), "http://192.168.0.1:5000/ctl/IPConn");
        assert_eq!(join_url("http://192.168.0.1:5000/a/b.xml", "ctl"), "http://192.168.0.1:5000/ctl");
        assert_eq!(join_url("http://192.168.0.1:5000", "/ctl"), "http://192.168.0.1:5000/ctl");
        assert_eq!(join_url("http://x", "http://192.168.0.1/c"), "http://192.168.0.1/c");
    }

    #[test]
    fn chunked_bodies_are_put_back_together() {
        assert_eq!(unchunk(b"4\r\nWiki\r\n5;x=y\r\npedia\r\n0\r\n\r\n").unwrap(), b"Wikipedia");
    }

    #[test]
    fn headers_are_found_in_any_case() {
        let head = "HTTP/1.1 200 OK\r\nLOCATION: http://192.168.0.1:1900/igd.xml\r\nST: x";
        assert_eq!(header(head, "location"), Some("http://192.168.0.1:1900/igd.xml"));
    }

    /// A router on localhost answering each request from `answers` in
    /// turn, chunked when asked; the requests it got, in order.
    async fn fake_router(answers: Vec<(u16, String, bool)>) -> (String, tokio::task::JoinHandle<Vec<String>>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        let handle = tokio::spawn(async move {
            let mut seen = Vec::new();
            for (status, body, chunked) in answers {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut request = Vec::new();
                let mut buf = [0u8; 4096];
                // Headers, then as much body as Content-Length says.
                loop {
                    let n = stream.read(&mut buf).await.unwrap();
                    request.extend_from_slice(&buf[..n]);
                    let text = String::from_utf8_lossy(&request).to_string();
                    if let Some(end) = text.find("\r\n\r\n") {
                        let length: usize = header(&text[..end], "content-length").and_then(|v| v.parse().ok()).unwrap_or(0);
                        if request.len() >= end + 4 + length {
                            break;
                        }
                    }
                    if n == 0 {
                        break;
                    }
                }
                seen.push(String::from_utf8_lossy(&request).to_string());
                let answer = if chunked {
                    let half = body.len() / 2;
                    format!(
                        "HTTP/1.1 {status} X\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n{}\r\n{:x}\r\n{}\r\n0\r\n\r\n",
                        half,
                        &body[..half],
                        body.len() - half,
                        &body[half..]
                    )
                } else {
                    format!("HTTP/1.1 {status} X\r\nContent-Length: {}\r\n\r\n{body}", body.len())
                };
                stream.write_all(answer.as_bytes()).await.unwrap();
            }
            seen
        });
        (origin, handle)
    }

    fn soap_fault(code: &str) -> String {
        format!("<s:Envelope><s:Body><s:Fault><detail><UPnPError><errorCode>{code}</errorCode><errorDescription>x</errorDescription></UPnPError></detail></s:Fault></s:Body></s:Envelope>")
    }

    #[tokio::test]
    async fn a_upnp_router_is_asked_for_the_port() {
        let description = "<root><device><deviceList><device><serviceList><service>\
            <serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType>\
            <controlURL>/ctl/IPConn</controlURL></service></serviceList></device></deviceList></device></root>";
        let (origin, router) = fake_router(vec![
            (200, description.to_string(), true),
            // GetSpecificPortMappingEntry: nobody has it.
            (500, soap_fault("714"), false),
            // AddPortMapping with a lease: only permanent ones here.
            (500, soap_fault("725"), false),
            (200, "<s:Envelope><s:Body><u:AddPortMappingResponse/></s:Body></s:Envelope>".to_string(), false),
        ])
        .await;
        let (control, service) = wan_service(&format!("{origin}/rootDesc.xml")).await.expect("finds the WAN service");
        assert_eq!(control, format!("{origin}/ctl/IPConn"));
        assert_eq!(upnp_existing_client(&control, &service, 7100).await, None);
        let local = Ipv4Addr::new(192, 168, 0, 6);
        assert_eq!(upnp_add(&control, &service, local, 7100).await, Ok(0));
        let requests = router.await.unwrap();
        assert!(requests[1].contains("#GetSpecificPortMappingEntry"));
        assert!(requests[2].contains("<NewLeaseDuration>3600</NewLeaseDuration>"));
        assert!(requests[3].contains("<NewLeaseDuration>0</NewLeaseDuration>"));
        assert!(requests[3].contains("<NewInternalClient>192.168.0.6</NewInternalClient>"));
        assert!(requests[3].contains("<NewExternalPort>7100</NewExternalPort>"));
    }

    #[tokio::test]
    async fn another_machines_port_is_left_alone() {
        let (origin, router) = fake_router(vec![
            (200, "<r><NewInternalClient>192.168.0.7</NewInternalClient></r>".to_string(), false),
            (500, soap_fault("718"), false),
        ])
        .await;
        let control = format!("{origin}/ctl");
        let service = "urn:schemas-upnp-org:service:WANIPConnection:1";
        assert_eq!(upnp_existing_client(&control, service, 7100).await.as_deref(), Some("192.168.0.7"));
        assert_eq!(upnp_add(&control, service, Ipv4Addr::new(192, 168, 0, 6), 7100).await, Err(Failure::Taken));
        router.await.unwrap();
    }

    #[test]
    fn cgnat_addresses_are_shared() {
        assert!(is_shared("100.64.0.1".parse().unwrap()));
        assert!(is_shared("100.127.255.254".parse().unwrap()));
        assert!(!is_shared("100.128.0.1".parse().unwrap()));
        assert!(!is_shared("93.184.128.169".parse().unwrap()));
    }

    #[test]
    fn a_mapping_behind_cgnat_is_no_use() {
        let mapping = |ip: &str| Mapping {
            method: Method::Upnp,
            internal_port: 7100,
            external_port: 7100,
            external_ip: Some(ip.parse().unwrap()),
            lease_secs: 3600,
            local_ip: Ipv4Addr::new(192, 168, 0, 10),
            gateway: Gateway::NatPmp("192.168.0.1:5351".parse().unwrap()),
        };
        assert!(checked(mapping("93.184.128.169")).is_ok());
        assert_eq!(checked(mapping("100.70.1.2")).unwrap_err(), Failure::NotPublic("100.70.1.2".parse().unwrap()));
        assert_eq!(checked(mapping("192.168.1.1")).unwrap_err(), Failure::NotPublic("192.168.1.1".parse().unwrap()));
    }
}
