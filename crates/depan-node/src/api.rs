//! The local JSON API: what the browser wallet page and the desktop app
//! talk to.
//!
//! Two processes serve it. `depan-wallet` serves the wallet half for a
//! light wallet; `depan-node run --api` serves the same wallet half for
//! the node's own address, plus what only a node knows: its chain, its
//! peers, the list of nodes and pools, and standing as a pool. One router
//! rather than two, so the page and the app get the same answer to the
//! same question whichever process they are talking to.
//!
//! It listens on the loopback interface only, and every call carries a
//! token issued fresh at each start. Both matter: a browser will let any
//! page you happen to have open POST to `127.0.0.1` without asking
//! anybody, so a process that signs payments on request is one any
//! website can empty. See [`crate::http::is_authentic`].
//!
//! Whoever holds the token can do what the node's console can do, and
//! nothing more: this calls the node's own methods and adds no rule of
//! its own. That is what "only the existing commands" means for anyone
//! who builds another front end on it.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use depan_core::PaymentReference;
use depan_crypto::Address;
use qrcode::QrCode;
use serde::Deserialize;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Mutex;

use crate::earnings::Earning;
use crate::http::{begin_event_stream, is_authentic, read_request, respond, send_event, HttpRequest};
use crate::light::{LightWallet, PaymentResult};
use crate::node::{Node, MAX_REORG_DEPTH, ROUND_DURATION};
use crate::paygate::{self, PayError, PayGate};
use crate::protocol::{ReceivedPayment, SentPayment};
use crate::requests::{OpenRequest, RequestBook, SettlementState};
use crate::amount;

/// The browser wallet's page, served at `/` by either process.
const PAGE: &str = include_str!("bin/wallet.html");

/// What a stale bookmark gets. Deliberately says nothing about the
/// wallet behind it, including whether there is one.
const EXPIRED: &str = "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\">\
<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\
<title>Link expired</title></head>\
<body style=\"margin:0;padding:48px 20px;font:400 16px/1.6 ui-sans-serif,system-ui,sans-serif;\
color:#1f1e1c;background:#faf9f7\">\
<div style=\"max-width:420px;margin:0 auto\">\
<h1 style=\"font-size:18px;font-weight:500;margin:0 0 8px\">This link has expired</h1>\
<p style=\"margin:0;color:#6b6862\">The wallet issues a new one each time it starts, so an old \
link stops working as soon as it is restarted. Run it again and open the link it prints.</p>\
</div></body></html>";

/// How often the event stream asks a node whether anything has changed.
///
/// A payment lands in a block once a round, so anything under a few
/// seconds is already far finer than the thing being watched.
const POLL_SECS: u64 = 3;

/// Version of this API, so a front end can tell what it is talking to.
/// Raised when an answer changes shape, not when one is added.
pub const API_VERSION: u32 = 1;

pub type Answer = (u16, String, Vec<u8>);

/// The wallet half: everything about one address's money.
pub struct WalletApi {
    light: LightWallet,
    genesis_time: u64,
    /// Where this wallet's own record of what it is owed lives -- see
    /// [`RequestBook`]. Beside the wallet file, because it belongs to the
    /// key rather than to the machine.
    book: PathBuf,
    /// Every payment of this wallet goes through it: see [`crate::paygate`].
    gate: Arc<PayGate>,
    /// When [`Self::watch`] last asked the chain, in unix seconds.
    last_watch: AtomicU64,
}

/// How often [`WalletApi::watch`] asks the chain for payments this wallet
/// did not sign. A payment lands once a round; this only decides how soon
/// the warning shows after one.
const WATCH_SECS: u64 = 20;

impl WalletApi {
    pub fn new(light: LightWallet, genesis_time: u64, book: PathBuf, gate: Arc<PayGate>) -> Self {
        WalletApi { light, genesis_time, book, gate, last_watch: AtomicU64::new(0) }
    }

    pub fn address(&self) -> Address {
        self.light.address()
    }

    /// Look for payments this wallet did not sign, at most every
    /// [`WATCH_SECS`]. A screen that is open keeps it looking.
    async fn watch(&self) {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let last = self.last_watch.load(Ordering::Relaxed);
        if now.saturating_sub(last) < WATCH_SECS
            || self.last_watch.compare_exchange(last, now, Ordering::Relaxed, Ordering::Relaxed).is_err()
        {
            return;
        }
        if let Ok(Some(foreign)) = paygate::check(&self.light, &self.gate, current_round(self.genesis_time)).await {
            eprintln!("WARNING: {foreign}");
        }
    }

    fn gate_status(&self) -> serde_json::Value {
        match self.gate.status() {
            Ok(status) => serde_json::to_value(status).unwrap_or(serde_json::Value::Null),
            Err(e) => serde_json::json!({ "error": e }),
        }
    }
}

/// The node half: only there when a node is behind the API.
pub struct NodeApi {
    node: Arc<Node>,
    /// The founder and the genesis participants, from the network config.
    /// A front end shows the network overview to these and to pools.
    founder: Option<Address>,
    genesis_participants: Vec<Address>,
    listen: SocketAddr,
    /// What became of the last `pool/apply`, so a front end that was
    /// closed in between can still say how it went.
    last_pool_apply: Mutex<Option<serde_json::Value>>,
    /// Where the node keeps its chain, to say how much disk it takes.
    data_dir: Option<PathBuf>,
    /// Whether the router opened the node's port: see [`crate::portmap`].
    port_map: Option<crate::portmap::SharedStatus>,
}

impl NodeApi {
    pub fn new(node: Arc<Node>, founder: Option<Address>, genesis_participants: Vec<Address>, listen: SocketAddr) -> Self {
        NodeApi { node, founder, genesis_participants, listen, last_pool_apply: Mutex::new(None), data_dir: None, port_map: None }
    }

    pub fn with_data_dir(mut self, data_dir: PathBuf) -> Self {
        self.data_dir = Some(data_dir);
        self
    }

    pub fn with_port_map(mut self, status: crate::portmap::SharedStatus) -> Self {
        self.port_map = Some(status);
        self
    }
}

pub struct Api {
    token: String,
    wallet: Arc<WalletApi>,
    node: Option<NodeApi>,
    /// Which chain, for `/api/version`: see [`crate::network_file`].
    chain: Option<crate::network_file::ChainIdentity>,
}

impl Api {
    pub fn new(token: String, wallet: impl Into<Arc<WalletApi>>, node: Option<NodeApi>) -> Self {
        Api { token, wallet: wallet.into(), node, chain: None }
    }

    /// Name the chain in `/api/version`, so a wallet can show which one it is on.
    pub fn with_chain(mut self, chain: Option<crate::network_file::ChainIdentity>) -> Self {
        self.chain = chain;
        self
    }

    /// Answer requests on `listener` until it fails.
    pub async fn serve(self: Arc<Self>, listener: TcpListener) -> std::io::Result<()> {
        loop {
            let (mut stream, _) = listener.accept().await?;
            let api = Arc::clone(&self);
            tokio::spawn(async move {
                let Ok(request) = read_request(&mut stream).await else {
                    let _ = respond(&mut stream, 400, "text/plain", b"bad request").await;
                    return;
                };
                // The event stream keeps the connection rather than
                // answering and closing, so it is handled before the
                // router rather than inside it.
                if request.method == "GET" && request.path == "/api/events" {
                    if !is_authentic(&request, &api.token) {
                        let _ = respond(&mut stream, 401, "application/json", b"{}").await;
                        return;
                    }
                    let _ = stream_events(&api.wallet, &mut stream).await;
                    return;
                }
                let answered = api.route(&request).await;
                let _ = respond(&mut stream, answered.0, &answered.1, &answered.2).await;
                if answered.0 == 200 && request.method == "POST" && request.path == "/api/shutdown" {
                    // Answered first, so the caller knows it was heard. A
                    // node's state is on disk as it goes; stopping here
                    // loses nothing a kill would not.
                    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
                    std::process::exit(0);
                }
            });
        }
    }

    pub async fn route(&self, request: &HttpRequest) -> Answer {
        if request.method != "GET" && request.method != "POST" {
            return failed(405, "only GET and POST");
        }
        if !is_authentic(request, &self.token) {
            // The same answer for a wrong token and a wrong host, so the
            // refusal says nothing about which check failed.
            if request.method == "GET" && request.path == "/" {
                return (401, "text/html; charset=utf-8".into(), EXPIRED.as_bytes().to_vec());
            }
            return failed(401, "this wallet is not yours to ask");
        }

        let wallet = &self.wallet;
        match (request.method.as_str(), request.path.as_str()) {
            ("GET", "/") => (200, "text/html; charset=utf-8".into(), PAGE.as_bytes().to_vec()),
            ("GET", "/api/version") => json(
                200,
                serde_json::json!({
                    "api": API_VERSION,
                    "software": env!("CARGO_PKG_VERSION"),
                    "node": self.node.is_some(),
                    "chain_id": self.chain.map(|c| c.chain_id.0),
                    "genesis_hash": self.chain.map(|c| c.genesis_hash.to_string()),
                    "bound_to_genesis": self.chain.map(|c| c.chain_id.is_from_genesis()),
                }),
            ),
            ("GET", "/api/account") => account(wallet).await,
            ("GET", "/api/payments") => payments(wallet, request).await,
            ("GET", "/api/sent") => sent_payments(wallet, request).await,
            ("GET", "/api/earned") => earned(wallet, request).await,
            ("GET", "/api/receive") => receive(wallet, request),
            ("GET", "/api/qr") => qr(request),
            ("GET", "/api/quote") => quote(wallet, request).await,
            ("GET", "/api/requests") => list_requests(wallet).await,
            ("POST", "/api/requests") => new_request(wallet, request),
            ("POST", "/api/requests/forget") => forget_request(wallet, request),
            ("POST", "/api/send") => send(wallet, request).await,
            (method, path) => match &self.node {
                Some(node) => match (method, path) {
                    ("GET", "/api/node") => node_status(node).await,
                    ("GET", "/api/peers") => peers(node).await,
                    ("GET", "/api/committee") => committee(node).await,
                    ("GET", "/api/registry") => registry(node).await,
                    ("GET", "/api/pool") => pool_status(node, request).await,
                    ("POST", "/api/pool/apply") => pool_apply(node, request).await,
                    ("GET", "/api/updates") => json(200, serde_json::json!({ "updates": node.node.updates().await })),
                    ("POST", "/api/vote") => vote(node, request).await,
                    ("POST", "/api/shutdown") => json(200, serde_json::json!({ "stopping": true })),
                    (_, path) if path == "/api/devices" || path.starts_with("/api/devices/") => match node.node.remote() {
                        Some(remote) => crate::device_api::route(remote, request).await,
                        None => failed(404, "this node has no channel for phones"),
                    },
                    _ => failed(404, "no such thing here"),
                },
                None => failed(404, "no such thing here -- this is a light wallet, not a node"),
            },
        }
    }
}

fn json(status: u16, value: serde_json::Value) -> Answer {
    (status, "application/json".into(), value.to_string().into_bytes())
}

fn failed(status: u16, message: impl std::fmt::Display) -> Answer {
    json(status, serde_json::json!({ "error": message.to_string() }))
}

// ---------------------------------------------------------------- node half

async fn node_status(api: &NodeApi) -> Answer {
    let node = &api.node;
    let address = node.address();
    let registry = node.registry().await;
    let committee = node.committee().await;
    let peers = node.known_peers().await;
    let founder = api.founder.map(|a| a.to_string());
    let genesis: Vec<String> = api.genesis_participants.iter().map(ToString::to_string).collect();
    let is_genesis = api.founder == Some(address) || api.genesis_participants.contains(&address);
    let current_round = node.current_round();
    let tip_round = node.tip_round().await;
    let retention = node.retention_rounds();
    // Off the async threads: a data directory that keeps everything holds
    // thousands of files, and adding up their sizes is a walk over all of them.
    let data_bytes = match api.data_dir.clone() {
        Some(dir) => tokio::task::spawn_blocking(move || directory_bytes(&dir)).await.ok(),
        None => None,
    };
    json(
        200,
        serde_json::json!({
            "address": address.to_string(),
            "chain_height": node.chain_len().await,
            "current_round": node.current_round(),
            "round_secs": ROUND_DURATION.as_secs(),
            "listen": api.listen.to_string(),
            "public": node.public_addr().map(|a| a.to_string()),
            "port_map": api.port_map.as_ref().map(|status| status.read().unwrap_or_else(|poisoned| poisoned.into_inner()).to_json()),
            "peers": peers.len(),
            "on_list": registry.nodes().contains_key(&address),
            "is_pool": registry.pools().contains_key(&address),
            "in_committee": committee.contains(&address),
            "nodes": registry.nodes().len(),
            "pools": registry.pools().len(),
            "founder": founder,
            "genesis_participants": genesis,
            "is_genesis": is_genesis,
            "tip_round": tip_round,
            "rounds_behind": tip_round.map(|tip| current_round.saturating_sub(tip)),
            "blocks_behind": node.blocks_behind().await,
            "pending": node.pending_count().await,
            "retention_rounds": (retention != u64::MAX).then_some(retention),
            "data_bytes": data_bytes,
            "joined_round": registry.nodes().get(&address).map(|n| n.joined_round),
            "attendance": track_json(&registry.track_of(&address)),
            "last_reported_interval": registry.last_reported_interval(),
            "state": fingerprint_json(&node.state_fingerprint().await),
        }),
    )
}

/// The fingerprint of a node's state, to compare it with another node: see
/// `docs/snapshot-ontwerp.md`. Two nodes at the same height agree on `root`.
pub(crate) fn fingerprint_json(state: &crate::StateFingerprint) -> serde_json::Value {
    serde_json::json!({
        "height": state.height,
        "tip": state.tip.map(|tip| tip.to_string()),
        "accounts": state.accounts.to_string(),
        "derived": state.derived.to_string(),
        "root": state.root.to_string(),
    })
}

fn track_json(track: &depan_core::AttendanceTrack) -> serde_json::Value {
    serde_json::json!({
        "full_hours": track.full_intervals,
        "full_streak": track.full_streak,
        "outages": track.outages,
        "missing": track.missing,
    })
}

/// The size of everything under `dir`, in bytes. What cannot be read counts
/// as nothing: this is for showing, not for deciding.
fn directory_bytes(dir: &std::path::Path) -> u64 {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return 0;
    };
    entries
        .flatten()
        .map(|entry| match entry.file_type() {
            Ok(kind) if kind.is_dir() => directory_bytes(&entry.path()),
            Ok(_) => entry.metadata().map(|m| m.len()).unwrap_or(0),
            Err(_) => 0,
        })
        .sum()
}

async fn peers(api: &NodeApi) -> Answer {
    let mut known = api.node.known_peers().await;
    known.sort_by_key(|(address, _)| *address);
    let rows: Vec<serde_json::Value> = known
        .iter()
        .map(|(address, socket)| serde_json::json!({ "address": address.to_string(), "socket_addr": socket.to_string() }))
        .collect();
    json(200, serde_json::json!({ "peers": rows }))
}

async fn committee(api: &NodeApi) -> Answer {
    let members: Vec<String> = api.node.committee().await.iter().map(ToString::to_string).collect();
    json(200, serde_json::json!({ "round": api.node.current_round(), "members": members }))
}

async fn registry(api: &NodeApi) -> Answer {
    let registry = api.node.registry().await;
    let pools: Vec<serde_json::Value> = registry
        .pools()
        .iter()
        .map(|(address, pool)| {
            serde_json::json!({
                "address": address.to_string(),
                "endpoint": pool.endpoint,
                "joined_round": pool.joined_round,
                "attendance": track_json(&registry.track_of(address)),
            })
        })
        .collect();
    let nodes: Vec<serde_json::Value> = registry
        .nodes()
        .iter()
        .map(|(address, entry)| {
            serde_json::json!({
                "address": address.to_string(),
                "socket_addr": entry.socket_addr.to_string(),
                "joined_round": entry.joined_round,
                "attendance": track_json(&registry.track_of(address)),
            })
        })
        .collect();
    // Who the chain measured in the newest reported hour -- genesis members
    // too, who are on neither list -- and how many had every heartbeat in it.
    let (measured, full) = match registry.last_reported_interval() {
        Some(interval) => {
            let (nodes, pools) = registry.measured_during(interval);
            let everyone: std::collections::BTreeSet<Address> = nodes.into_iter().chain(pools).collect();
            let full = everyone.iter().filter(|address| registry.track_of(address).full_streak > 0).count();
            (everyone.len(), full)
        }
        None => (0, 0),
    };
    json(
        200,
        serde_json::json!({
            "round": api.node.current_round(),
            "pools": pools,
            "nodes": nodes,
            "measured": measured,
            "full": full,
            "last_reported_interval": registry.last_reported_interval(),
            "pool_target": depan_core::pool_target(registry.nodes().len() + registry.pools().len()),
            "max_pools": depan_core::MAX_POOLS,
        }),
    )
}

async fn pool_status(api: &NodeApi, request: &HttpRequest) -> Answer {
    let address = api.node.address();
    let registry = api.node.registry().await;
    let pool = registry.pools().get(&address).map(|p| {
        serde_json::json!({ "endpoint": p.endpoint, "joined_round": p.joined_round })
    });
    // Could this node stand now? Judged by the same rules every pool applies,
    // for the endpoint asked about, else the address others reach it at.
    let endpoint = request
        .query("endpoint")
        .map(str::trim)
        .filter(|e| !e.is_empty())
        .map(str::to_string)
        .or_else(|| api.node.public_addr().map(|a| a.to_string()))
        .unwrap_or_else(|| api.listen.to_string());
    let candidacy = if pool.is_some() {
        serde_json::Value::Null
    } else {
        candidacy_json(&endpoint, api.node.pool_candidacy(&endpoint).await)
    };
    let requests: Vec<serde_json::Value> = if pool.is_some() {
        api.node
            .pool_requests()
            .await
            .into_iter()
            .map(|(candidate, at)| serde_json::json!({ "address": candidate.to_string(), "asked_at": at }))
            .collect()
    } else {
        Vec::new()
    };
    let pools = registry.pools().len();
    json(
        200,
        serde_json::json!({
            "is_pool": pool.is_some(),
            "pool": pool,
            "on_list": registry.nodes().contains_key(&address),
            "last_apply": api.last_pool_apply.lock().await.clone(),
            "candidacy": candidacy,
            "pools": pools,
            "max_pools": depan_core::MAX_POOLS,
            "approvals_needed": depan_core::pool_approvals_needed(pools),
            "requests": requests,
        }),
    )
}

/// What stands between this node and standing as a pool, if anything: the
/// reason as a sentence, and as a word plus numbers for a front end.
fn candidacy_json(endpoint: &str, verdict: Result<(), depan_core::RegistryError>) -> serde_json::Value {
    use depan_core::RegistryError as E;
    let mut answer = serde_json::json!({
        "endpoint": endpoint,
        "ready": verdict.is_ok(),
        "reason": verdict.as_ref().err().map(ToString::to_string),
    });
    let kind = match verdict {
        Ok(()) => return answer,
        Err(E::NotEnoughAttendance { got, needed }) => {
            answer["got"] = got.into();
            answer["needed"] = needed.into();
            "attendance"
        }
        Err(E::NotListedLongEnough { needed_days }) => {
            answer["needed_days"] = needed_days.into();
            "listed"
        }
        Err(E::TooManyPools) => "full",
        Err(E::TooManyOutages) => "outages",
        Err(E::EndpointTaken) => "endpoint_taken",
        Err(E::BadEndpoint) => "bad_endpoint",
        Err(_) => "other",
    };
    answer["kind"] = kind.into();
    answer
}

#[derive(Deserialize)]
struct PoolApplyBody {
    endpoint: String,
}

async fn pool_apply(api: &NodeApi, request: &HttpRequest) -> Answer {
    let body: PoolApplyBody = match serde_json::from_slice(&request.body) {
        Ok(body) => body,
        Err(e) => return failed(400, format!("unreadable request: {e}")),
    };
    let endpoint = body.endpoint.trim();
    if endpoint.is_empty() {
        return failed(400, "where can the other pools reach this one? give host:port");
    }
    let round = api.node.current_round();
    let outcome = api.node.apply_as_pool(endpoint).await;
    let record = match &outcome {
        Ok(()) => serde_json::json!({
            "round": round,
            "endpoint": endpoint,
            "accepted": true,
            "message": "enough approvals, waiting for a block",
        }),
        Err(e) => serde_json::json!({
            "round": round,
            "endpoint": endpoint,
            "accepted": false,
            "message": format!("not accepted: {e}"),
        }),
    };
    *api.last_pool_apply.lock().await = Some(record.clone());
    json(200, record)
}

#[derive(Deserialize)]
struct VoteBody {
    id: u32,
    /// `true` for, `false` against.
    yes: bool,
}

/// The owner's vote on an update proposal, from any app that controls this
/// node: see `docs/update-ontwerp.md` §5.
async fn vote(api: &NodeApi, request: &HttpRequest) -> Answer {
    let body: VoteBody = match serde_json::from_slice(&request.body) {
        Ok(body) => body,
        Err(e) => return failed(400, format!("unreadable request: {e}")),
    };
    match api.node.set_vote(body.id, body.yes).await {
        Ok(()) => json(200, serde_json::json!({ "id": body.id, "yes": body.yes })),
        Err(message) => failed(409, message),
    }
}

// -------------------------------------------------------------- wallet half

/// A QR code of whatever string was asked for, as SVG.
///
/// Rendered here rather than in the page because the alternative was a
/// JavaScript encoder fetched from somewhere, and a wallet that needs
/// the internet to show you your own address is not a wallet.
fn qr(request: &HttpRequest) -> Answer {
    let Some(data) = request.query("data").filter(|d| !d.is_empty()) else {
        return failed(400, "nothing to encode");
    };
    if data.len() > 512 {
        return failed(400, "too long to put in a QR code");
    }
    match QrCode::new(data.as_bytes()) {
        Ok(code) => {
            let svg = code
                .render::<qrcode::render::svg::Color>()
                .min_dimensions(180, 180)
                .quiet_zone(true)
                .build();
            (200, "image/svg+xml".into(), svg.into_bytes())
        }
        Err(e) => failed(400, format!("that will not fit in a QR code: {e}")),
    }
}

/// Every request this wallet has issued and not written off, with what
/// has been paid towards it.
///
/// Fetches, records and saves before answering, exactly as the CLI's
/// `payments` does -- what has been paid towards an order is not
/// something that can be re-derived later, because a node only answers
/// about a range of recent rounds. See [`RequestBook`].
async fn list_requests(wallet: &WalletApi) -> Answer {
    let mut book = RequestBook::load(&wallet.book).unwrap_or_default();
    let now = current_round(wallet.genesis_time);
    let since = book.earliest_issued_round().unwrap_or(now).min(now.saturating_sub(60));

    let mut reached = true;
    if let Ok((payments, complete)) = wallet.light.fetch_payments(since).await {
        book.record(&payments);
        let _ = book.save(&wallet.book);
        reached = complete;
    }

    let rows: Vec<serde_json::Value> = book
        .settle(MAX_REORG_DEPTH as u64)
        .iter()
        .map(|s| {
            let (state, missing, extra) = match s.state {
                SettlementState::Open => ("open", 0, 0),
                SettlementState::Short { missing } => ("short", missing, 0),
                SettlementState::Settled => ("settled", 0, 0),
                SettlementState::Overpaid { extra } => ("overpaid", 0, extra),
                SettlementState::Received => ("received", 0, 0),
            };
            serde_json::json!({
                "reference": s.request.reference,
                "note": s.request.note,
                "issued_round": s.request.issued_round,
                "expected": amount::coins(s.request.expected),
                "received": amount::coins(s.received),
                "missing": amount::coins(missing),
                "extra": amount::coins(extra),
                "payments": s.payments,
                "confirmed": s.confirmed,
                "state": state,
                "uri": payment_uri(
                    wallet.light.address(),
                    (s.request.expected > 0).then_some(s.request.expected),
                    s.request.reference.parse().ok(),
                ),
            })
        })
        .collect();
    json(200, serde_json::json!({ "complete": reached, "requests": rows }))
}

#[derive(Deserialize)]
struct NewRequest {
    #[serde(default)]
    amount: String,
    #[serde(default)]
    note: String,
}

fn new_request(wallet: &WalletApi, request: &HttpRequest) -> Answer {
    let body: NewRequest = match serde_json::from_slice(&request.body) {
        Ok(body) => body,
        Err(e) => return failed(400, format!("unreadable request: {e}")),
    };
    let expected = match body.amount.trim() {
        "" => 0,
        text => match amount::parse(text) {
            Ok(units) => units,
            Err(e) => return failed(400, e),
        },
    };

    let reference = PaymentReference::generate();
    let mut book = RequestBook::load(&wallet.book).unwrap_or_default();
    // Written down before it is handed back: a token given to a payer
    // that this wallet has no record of is one it can never check a
    // payment against.
    book.add(OpenRequest {
        reference: reference.to_string(),
        expected,
        note: body.note.trim().to_string(),
        issued_round: current_round(wallet.genesis_time),
        seen: Vec::new(),
    });
    if let Err(e) = book.save(&wallet.book) {
        return failed(500, format!("could not write the request down: {e}"));
    }

    json(
        200,
        serde_json::json!({
            "reference": reference.to_string(),
            "uri": payment_uri(wallet.light.address(), (expected > 0).then_some(expected), Some(reference)),
        }),
    )
}

#[derive(Deserialize)]
struct ForgetRequest {
    reference: String,
}

fn forget_request(wallet: &WalletApi, request: &HttpRequest) -> Answer {
    let body: ForgetRequest = match serde_json::from_slice(&request.body) {
        Ok(body) => body,
        Err(e) => return failed(400, format!("unreadable request: {e}")),
    };
    let mut book = RequestBook::load(&wallet.book).unwrap_or_default();
    if !book.remove(body.reference.trim()) {
        return failed(404, "no such request");
    }
    match book.save(&wallet.book) {
        Ok(()) => json(200, serde_json::json!({ "forgotten": true })),
        Err(e) => failed(500, format!("could not write the book: {e}")),
    }
}

/// Hold the connection open and say something whenever the wallet's
/// state changes. One place asks; every open page hears.
async fn stream_events(wallet: &WalletApi, stream: &mut TcpStream) -> Result<(), ()> {
    begin_event_stream(stream).await.map_err(|_| ())?;
    let mut last = String::new();
    loop {
        let now = snapshot(wallet).await.to_string();
        let changed = now != last;
        if changed {
            last = now.clone();
        }
        // A comment when nothing happened: it keeps the connection warm
        // and fails once the reader has gone away, which is the only
        // notice this gets that a page was closed.
        send_event(stream, changed.then_some(now.as_str())).await.map_err(|_| ())?;
        tokio::time::sleep(std::time::Duration::from_secs(POLL_SECS)).await;
    }
}

/// Everything the page shows, in one object.
async fn snapshot(wallet: &WalletApi) -> serde_json::Value {
    wallet.watch().await;
    let (balance, nonce) = wallet.light.fetch_account().await.unwrap_or((0, 0));
    let now = current_round(wallet.genesis_time);
    let payments = wallet
        .light
        .fetch_payments(now.saturating_sub(600))
        .await
        .map(|(payments, _)| payments)
        .unwrap_or_default();
    // Null rather than empty when no node answered, so the page keeps what it
    // shows instead of saying nothing was ever sent.
    let sent = wallet
        .light
        .fetch_sent_payments(now.saturating_sub(600))
        .await
        .ok()
        .map(|(payments, _)| sent_rows(&payments));
    let earned = wallet
        .light
        .fetch_earnings(0)
        .await
        .ok()
        .map(|(earnings, complete)| earned_rows(&earnings, complete, wallet.genesis_time));
    serde_json::json!({
        "address": wallet.light.address().to_string(),
        "balance": amount::coins(balance),
        "nonce": nonce,
        "now_round": now,
        "payments": payment_rows(&payments),
        "sent": sent,
        "earned": earned,
        "gate": wallet.gate_status(),
    })
}

fn sent_rows(payments: &[SentPayment]) -> Vec<serde_json::Value> {
    payments
        .iter()
        .rev()
        .map(|p| {
            serde_json::json!({
                "round": p.round,
                "depth": p.depth,
                "confirmed": p.depth >= MAX_REORG_DEPTH as u64,
                "needs": MAX_REORG_DEPTH,
                "to": p.to.to_string(),
                "amount": amount::coins(p.amount),
                "amount_units": p.amount,
                "fee": amount::coins(p.fee),
                "fee_units": p.fee,
                "reference": (!p.reference.is_none()).then(|| p.reference.to_string()),
                "transaction": p.transaction.to_string(),
            })
        })
        .collect()
}

fn earned_rows(earnings: &[Earning], complete: bool, genesis_time: u64) -> serde_json::Value {
    let total = |pick: fn(&Earning) -> u64| amount::coins(earnings.iter().map(pick).sum());
    let hour_secs = depan_core::COMMITTEE_INTERVAL_ROUNDS * ROUND_DURATION.as_secs();
    let hours: Vec<serde_json::Value> = earnings
        .iter()
        .rev()
        .map(|e| {
            serde_json::json!({
                "interval": e.interval,
                "starts_at": genesis_time + e.interval * hour_secs,
                "mining": amount::coins(e.mining),
                "mining_units": e.mining,
                "fees": amount::coins(e.fees),
                "fees_units": e.fees,
                "vesting": amount::coins(e.vesting),
                "vesting_units": e.vesting,
                "airdrop": amount::coins(e.airdrop),
                "airdrop_units": e.airdrop,
            })
        })
        .collect();
    serde_json::json!({
        "hours": hours,
        "complete": complete,
        "mining": total(|e| e.mining),
        "fees": total(|e| e.fees),
        "vesting": total(|e| e.vesting),
        "airdrop": total(|e| e.airdrop),
    })
}

/// `since_round` from the query, defaulting to `default_back` rounds ago.
fn since(wallet: &WalletApi, request: &HttpRequest, default_back: u64) -> u64 {
    if let Some(round) = request.query("since_round").and_then(|r| r.parse().ok()) {
        return round;
    }
    let back: u64 = request.query("rounds").and_then(|r| r.parse().ok()).unwrap_or(default_back);
    current_round(wallet.genesis_time).saturating_sub(back)
}

async fn earned(wallet: &WalletApi, request: &HttpRequest) -> Answer {
    // From the beginning unless asked otherwise: a node keeps thirty days
    // of earnings at most, so "everything" is never much.
    let since_round = request.query("since_round").and_then(|r| r.parse().ok()).unwrap_or(0);
    match wallet.light.fetch_earnings(since_round).await {
        Ok((earnings, complete)) => json(200, earned_rows(&earnings, complete, wallet.genesis_time)),
        Err(e) => failed(502, format!("no node answered: {e}")),
    }
}

async fn sent_payments(wallet: &WalletApi, request: &HttpRequest) -> Answer {
    let since_round = since(wallet, request, 600);
    match wallet.light.fetch_sent_payments(since_round).await {
        Ok((payments, complete)) => json(
            200,
            serde_json::json!({ "since_round": since_round, "complete": complete, "sent": sent_rows(&payments) }),
        ),
        Err(e) => failed(502, format!("no node answered: {e}")),
    }
}

fn payment_rows(payments: &[ReceivedPayment]) -> Vec<serde_json::Value> {
    payments
        .iter()
        .rev()
        .map(|p| {
            serde_json::json!({
                "round": p.round,
                "depth": p.depth,
                "confirmed": p.depth >= MAX_REORG_DEPTH as u64,
                "needs": MAX_REORG_DEPTH,
                "from": p.from.to_string(),
                "amount": amount::coins(p.amount),
                "amount_units": p.amount,
                "reference": (!p.reference.is_none()).then(|| p.reference.to_string()),
                "transaction": p.transaction.to_string(),
            })
        })
        .collect()
}

async fn account(wallet: &WalletApi) -> Answer {
    wallet.watch().await;
    match wallet.light.fetch_account().await {
        Ok((balance, nonce)) => json(
            200,
            serde_json::json!({
                "address": wallet.light.address().to_string(),
                "balance": amount::coins(balance),
                "balance_units": balance,
                "nonce": nonce,
                "now_round": current_round(wallet.genesis_time),
                "gate": wallet.gate_status(),
            }),
        ),
        Err(e) => failed(502, format!("no node answered: {e}")),
    }
}

async fn payments(wallet: &WalletApi, request: &HttpRequest) -> Answer {
    let now = current_round(wallet.genesis_time);
    let since_round = since(wallet, request, 60);
    match wallet.light.fetch_payments(since_round).await {
        Ok((payments, complete)) => json(
            200,
            serde_json::json!({
                "now_round": now,
                "since_round": since_round,
                "complete": complete,
                "payments": payment_rows(&payments),
            }),
        ),
        Err(e) => failed(502, format!("no node answered: {e}")),
    }
}

fn receive(wallet: &WalletApi, request: &HttpRequest) -> Answer {
    let address = wallet.light.address();
    let units = match request.query("amount").filter(|a| !a.is_empty()) {
        Some(text) => match amount::parse(text) {
            Ok(units) => Some(units),
            Err(e) => return failed(400, e),
        },
        None => None,
    };
    json(200, serde_json::json!({ "address": address.to_string(), "uri": payment_uri(address, units, None) }))
}

/// What the payment being typed would cost and leave, and whether its
/// address is one -- asked while the form is filled in, before anything
/// is signed. Both answers come from here, so the front end cannot show a
/// fee or a "valid" that the send then disagrees with.
async fn quote(wallet: &WalletApi, request: &HttpRequest) -> Answer {
    let to = request.query("to").map(str::trim).filter(|t| !t.is_empty()).map(|text| match text.parse::<Address>() {
        Ok(address) if address == wallet.light.address() => {
            serde_json::json!({ "ok": true, "warning": "that is this wallet's own address" })
        }
        Ok(_) => serde_json::json!({ "ok": true }),
        Err(e) => serde_json::json!({ "ok": false, "error": e.to_string() }),
    });

    let mut answer = serde_json::json!({ "to": to });
    let Some(text) = request.query("amount").map(str::trim).filter(|t| !t.is_empty()) else {
        return json(200, answer);
    };
    let units = match amount::parse(text) {
        Ok(units) => units,
        Err(e) => {
            answer["amount_error"] = e.into();
            return json(200, answer);
        }
    };
    let balance = match wallet.light.fetch_account().await {
        Ok((balance, _)) => balance,
        Err(e) => return failed(502, format!("no node answered: {e}")),
    };
    match amount::quote(units, balance) {
        Ok(q) => {
            answer["amount"] = amount::coins(q.amount).into();
            answer["fee"] = amount::coins(q.fee).into();
            answer["total"] = amount::coins(q.total).into();
            answer["balance"] = amount::coins(balance).into();
            answer["balance_after"] = q.balance_after.map(amount::coins).into();
        }
        Err(e) => answer["amount_error"] = e.into(),
    }
    json(200, answer)
}

#[derive(Deserialize)]
struct SendBody {
    to: String,
    amount: String,
    #[serde(default)]
    reference: Option<String>,
}

async fn send(wallet: &WalletApi, request: &HttpRequest) -> Answer {
    let body: SendBody = match serde_json::from_slice(&request.body) {
        Ok(body) => body,
        Err(e) => return failed(400, format!("unreadable request: {e}")),
    };
    let to: Address = match body.to.trim().parse() {
        Ok(to) => to,
        Err(e) => return failed(400, e),
    };
    let units = match amount::parse(&body.amount) {
        Ok(units) => units,
        Err(e) => return failed(400, e),
    };
    if units == 0 {
        return failed(400, "an amount of zero is not a payment");
    }
    let reference = match parse_reference(body.reference.as_deref()) {
        Ok(reference) => reference,
        Err(e) => return failed(400, e),
    };
    match wallet.pay(paygate::source::APP, to, units, reference).await {
        Ok(result) => {
            let (paid, outcome, message) = match result {
                PaymentResult::InBlock => (true, "paid", "Paid: the payment is in a block."),
                PaymentResult::Refused => (
                    false,
                    "refused",
                    "Not paid: every node refused it, and nothing was taken. If an earlier payment is \
                     still waiting for a block, wait for that one first.",
                ),
                PaymentResult::Dropped => (
                    false,
                    "dropped",
                    "Not paid: no block carried it and the nodes have let go of it, so nothing was \
                     taken. The network may be standing still. You can pay again.",
                ),
                PaymentResult::Unknown => (
                    false,
                    "unknown",
                    "Unknown: no node answered, so this wallet can't tell whether it was paid. Check \
                     your balance before paying again.",
                ),
            };
            json(200, serde_json::json!({ "paid": paid, "outcome": outcome, "message": message }))
        }
        Err(SendError::Short(message)) => failed(400, message),
        // 409: nothing was signed, and the answer says why -- another
        // payment on its way -- with the gate's state for a screen to show.
        Err(SendError::Pay(PayError::Gate(refusal))) => json(
            409,
            serde_json::json!({ "error": refusal.to_string(), "gate": wallet.gate_status() }),
        ),
        Err(SendError::Pay(e @ PayError::Network(_))) => failed(502, e),
    }
}

/// A payment reference as typed: empty for none.
pub(crate) fn parse_reference(text: Option<&str>) -> Result<PaymentReference, String> {
    match text.map(str::trim).filter(|r| !r.is_empty()) {
        Some(text) => text.parse::<PaymentReference>().map_err(|e| {
            format!(
                "that is not a payment reference ({e}). A reference is the 64-character code from a \
                 payment request, not a message -- leave it empty for an ordinary payment"
            )
        }),
        None => Ok(PaymentReference::NONE),
    }
}

/// Why [`WalletApi::pay`] did not end in a result.
#[derive(Debug)]
pub enum SendError {
    /// Not enough money: nothing was signed.
    Short(String),
    Pay(PayError),
}

impl std::fmt::Display for SendError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SendError::Short(message) => f.write_str(message),
            SendError::Pay(e) => e.fmt(f),
        }
    }
}

impl WalletApi {
    /// Pay from `source`, through the gate, and wait for a block: what the
    /// app's send does, and what a phone's order does.
    pub async fn pay(
        &self,
        source: &str,
        to: Address,
        units: u64,
        reference: PaymentReference,
    ) -> Result<PaymentResult, SendError> {
        // Refused here rather than left to the network, with the numbers that
        // matter: a node would only say it was not approved.
        if let Ok((balance, _)) = self.light.fetch_account().await
            && let Ok(q) = amount::quote(units, balance)
            && q.balance_after.is_none()
        {
            return Err(SendError::Short(format!(
                "not enough: this needs {} ({} plus a fee of {}) and the balance is {}",
                amount::coins(q.total),
                amount::coins(q.amount),
                amount::coins(q.fee),
                amount::coins(balance)
            )));
        }
        let now_round = current_round(self.genesis_time);
        paygate::pay(&self.light, &self.gate, source, now_round, to, units, reference)
            .await
            .map_err(SendError::Pay)
    }

    /// The gate of this wallet.
    /// The wallet itself, for what the API doesn't offer: its payment keys.
    pub fn light(&self) -> &LightWallet {
        &self.light
    }

    pub fn gate(&self) -> &Arc<PayGate> {
        &self.gate
    }

    /// One call of the local API for a phone: only what a phone may ask,
    /// and nothing that pays (a phone pays with a signed order instead).
    pub async fn route_for_phone(
        &self,
        method: &str,
        path: &str,
        query: HashMap<String, String>,
        body: Vec<u8>,
    ) -> Answer {
        let request = HttpRequest {
            method: method.to_string(),
            path: path.to_string(),
            query,
            headers: HashMap::new(),
            body,
        };
        match (method, path) {
            ("GET", "/api/account") => account(self).await,
            ("GET", "/api/payments") => payments(self, &request).await,
            ("GET", "/api/sent") => sent_payments(self, &request).await,
            ("GET", "/api/earned") => earned(self, &request).await,
            ("GET", "/api/receive") => receive(self, &request),
            ("GET", "/api/quote") => quote(self, &request).await,
            ("GET", "/api/requests") => list_requests(self).await,
            ("POST", "/api/requests") => new_request(self, &request),
            _ => failed(404, "not something a phone can ask"),
        }
    }
}

/// A payment request as one string, for a QR code or a link.
///
/// `depan:<address>?amount=<coins>&ref=<hex>`, with both parameters
/// optional. Deliberately the same shape as `bitcoin:` and the other
/// BIP21-style URIs people's wallets already understand the look of.
pub fn payment_uri(address: Address, units: Option<u64>, reference: Option<PaymentReference>) -> String {
    let mut uri = format!("depan:{address}");
    let mut separator = '?';
    if let Some(units) = units {
        uri.push_str(&format!("{separator}amount={}", amount::coins(units)));
        separator = '&';
    }
    if let Some(reference) = reference.filter(|r| !r.is_none()) {
        uri.push_str(&format!("{separator}ref={reference}"));
    }
    uri
}

/// The round number as the network counts it. A light wallet has no
/// chain to read it off, so it does the same arithmetic a node does.
fn current_round(genesis_time: u64) -> u64 {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("system clock is set before 1970")
        .as_secs();
    now.saturating_sub(genesis_time) / depan_core::ROUND_DURATION_SECS
}

/// Bind the loopback port, with a sentence a person can act on when it is
/// taken rather than the operating system's.
pub async fn bind_loopback(port: u16) -> Result<TcpListener, String> {
    TcpListener::bind(("127.0.0.1", port)).await.map_err(|e| {
        if e.kind() == std::io::ErrorKind::AddrInUse {
            format!(
                "port {port} is already in use, most likely by another wallet or node that is still \
                 running. Use a port of its own, e.g. {}",
                port.wrapping_add(1)
            )
        } else {
            format!("could not listen on 127.0.0.1:{port}: {e}")
        }
    })
}

/// A fresh token, written to `path` readable by its owner alone, so a
/// front end on the same machine can find it without it appearing in a
/// process list or a log.
pub fn write_token_file(path: &std::path::Path, token: &str) -> Result<(), String> {
    let _ = std::fs::remove_file(path);
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    use std::io::Write;
    let mut file = options.open(path).map_err(|e| format!("writing {}: {e}", path.display()))?;
    file.write_all(token.as_bytes()).map_err(|e| format!("writing {}: {e}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use depan_crypto::KeyPair;

    #[test]
    fn a_payment_uri_carries_what_it_was_given_and_nothing_else() {
        let address = KeyPair::from_seed(&[5u8; 32]).address();

        assert_eq!(payment_uri(address, None, None), format!("depan:{address}"));
        assert_eq!(payment_uri(address, Some(150_000_000), None), format!("depan:{address}?amount=1.50000000"));

        let reference = PaymentReference::generate();
        let both = payment_uri(address, Some(150_000_000), Some(reference));
        assert_eq!(both, format!("depan:{address}?amount=1.50000000&ref={reference}"));

        // An empty reference is no reference, not `ref=0000...`.
        assert_eq!(payment_uri(address, None, Some(PaymentReference::NONE)), format!("depan:{address}"));
    }

    fn api(node: Option<NodeApi>) -> Api {
        let keypair = KeyPair::from_seed(&[7u8; 32]);
        let light = LightWallet::new(keypair, depan_core::ChainId(1), Vec::new());
        let book = std::env::temp_dir().join(format!("depan-api-test-{}.requests.json", std::process::id()));
        let gate = std::env::temp_dir().join(format!("depan-api-test-{}.paygate.json", std::process::id()));
        Api::new("s3cret".into(), WalletApi::new(light, 0, book, Arc::new(PayGate::open(gate, 0).unwrap())), node)
    }

    fn get(path: &str, token: Option<&str>) -> HttpRequest {
        let mut head = format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1:8577");
        if let Some(token) = token {
            head.push_str(&format!("\r\nX-Depan-Token: {token}"));
        }
        HttpRequest::parse(&head, Vec::new()).unwrap()
    }

    #[tokio::test]
    async fn nothing_answers_without_the_token() {
        let api = api(None);
        assert_eq!(api.route(&get("/api/version", None)).await.0, 401);
        assert_eq!(api.route(&get("/api/version", Some("s3crew"))).await.0, 401);
        assert_eq!(api.route(&get("/api/version", Some("s3cret"))).await.0, 200);
    }

    #[tokio::test]
    async fn the_version_names_the_chain_and_its_genesis() {
        let chain = crate::network_file::ChainIdentity {
            chain_id: depan_core::ChainId(depan_core::ChainId::FROM_GENESIS + 5),
            genesis_hash: depan_crypto::Hash256::from_bytes([3; 32]),
        };
        let api = api(None).with_chain(Some(chain));
        let (_, _, body) = api.route(&get("/api/version", Some("s3cret"))).await;
        let version: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(version["chain_id"], chain.chain_id.0);
        assert_eq!(version["genesis_hash"], chain.genesis_hash.to_string());
        assert_eq!(version["bound_to_genesis"], true);
    }

    #[tokio::test]
    async fn a_light_wallet_says_it_has_no_node_behind_it() {
        let api = api(None);
        let (status, _, body) = api.route(&get("/api/registry", Some("s3cret"))).await;
        assert_eq!(status, 404);
        assert!(String::from_utf8(body).unwrap().contains("light wallet"));

        let (_, _, body) = api.route(&get("/api/version", Some("s3cret"))).await;
        let version: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(version["node"], false);
        assert_eq!(version["api"], API_VERSION);
    }

    #[test]
    fn a_candidacy_says_what_is_missing_in_words_and_numbers() {
        use depan_core::RegistryError as E;
        let ready = candidacy_json("pool.example:7100", Ok(()));
        assert_eq!(ready["ready"], true);
        assert!(ready["reason"].is_null());

        let short = candidacy_json("x:1", Err(E::NotEnoughAttendance { got: 30, needed: 168 }));
        assert_eq!((short["kind"].as_str(), short["got"].as_u64(), short["needed"].as_u64()), (Some("attendance"), Some(30), Some(168)));
        assert_eq!(short["reason"], "30 hours in a row with every heartbeat, 168 needed");

        let young = candidacy_json("x:1", Err(E::NotListedLongEnough { needed_days: 60 }));
        assert_eq!((young["kind"].as_str(), young["needed_days"].as_u64()), (Some("listed"), Some(60)));
        assert_eq!(candidacy_json("x:1", Err(E::TooManyPools))["kind"], "full");
    }

    #[test]
    fn the_data_directory_is_added_up_with_what_is_under_it() {
        let dir = std::env::temp_dir().join(format!("depan-api-bytes-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("blocks")).unwrap();
        std::fs::write(dir.join("a"), [0u8; 10]).unwrap();
        std::fs::write(dir.join("blocks").join("b"), [0u8; 32]).unwrap();
        assert_eq!(directory_bytes(&dir), 42);
        assert_eq!(directory_bytes(&dir.join("nothing here")), 0);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn the_token_file_holds_the_token_and_replaces_an_old_one() {
        let path = std::env::temp_dir().join(format!("depan-api-token-{}", std::process::id()));
        write_token_file(&path, "first").unwrap();
        write_token_file(&path, "second").unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "second");
        let _ = std::fs::remove_file(&path);
    }
}
