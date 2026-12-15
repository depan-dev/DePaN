//! Where a node can be reached, as `network.json` and the command line give
//! it: an IP address with a port, or a host name with a port.
//!
//! A host name is what lets a starting member sit behind a connection whose
//! address changes, like most home connections: a dynamic DNS name
//! (`node.example.org:7101`) keeps pointing at it, and every node looks
//! the name up again instead of holding on to an address that has gone stale.
//! Who a starting member *is* never depends on this: that is its address and
//! public key. The endpoint only says where to knock.

use std::net::{IpAddr, SocketAddr};

/// One `host:port` or `ip:port`, checked but not yet looked up.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Endpoint {
    Ip(SocketAddr),
    Host { host: String, port: u16 },
}

impl Endpoint {
    pub fn parse(text: &str) -> Result<Self, String> {
        let text = text.trim();
        if let Ok(addr) = text.parse::<SocketAddr>() {
            return Ok(Endpoint::Ip(addr));
        }
        let (host, port) = text
            .rsplit_once(':')
            .ok_or_else(|| format!("'{text}' has no port; write it as host:port"))?;
        let port: u16 = port.parse().map_err(|_| format!("'{text}' has no valid port"))?;
        let valid = !host.is_empty()
            && host.len() <= 253
            && host.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.')
            && !host.starts_with(['-', '.']);
        if !valid {
            return Err(format!("'{host}' is neither an IP address nor a host name"));
        }
        Ok(Endpoint::Host { host: host.to_ascii_lowercase(), port })
    }

    pub fn port(&self) -> u16 {
        match self {
            Endpoint::Ip(addr) => addr.port(),
            Endpoint::Host { port, .. } => *port,
        }
    }

    /// Where it is right now. A host name is looked up every time, so a
    /// dynamic DNS name that moved is followed. `None` if the name doesn't
    /// resolve (yet): the caller carries on and tries again later.
    pub async fn resolve(&self) -> Option<SocketAddr> {
        match self {
            Endpoint::Ip(addr) => Some(*addr),
            Endpoint::Host { host, port } => {
                let found: Vec<SocketAddr> = tokio::net::lookup_host((host.as_str(), *port)).await.ok()?.collect();
                prefer_ipv4(&found)
            }
        }
    }
}

impl std::fmt::Display for Endpoint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Endpoint::Ip(addr) => write!(f, "{addr}"),
            Endpoint::Host { host, port } => write!(f, "{host}:{port}"),
        }
    }
}


/// Look up every endpoint in a config's list, skipping (with a warning) any
/// that is malformed or doesn't resolve right now. For a light wallet, which
/// only needs one full node to answer.
pub async fn resolve_all<'a, S: AsRef<str> + 'a>(endpoints: impl IntoIterator<Item = &'a S>) -> Vec<SocketAddr> {
    let mut found = Vec::new();
    for text in endpoints {
        let text = text.as_ref();
        match Endpoint::parse(text) {
            Ok(endpoint) => match endpoint.resolve().await {
                Some(addr) => found.push(addr),
                None => eprintln!("WARNING: {endpoint} doesn't resolve right now; skipping it"),
            },
            Err(problem) => eprintln!("WARNING: skipping {problem}"),
        }
    }
    found
}
/// IPv4 first: a home connection's IPv6 address often isn't reachable from
/// outside, while a forwarded IPv4 port is the setup this network documents.
fn prefer_ipv4(found: &[SocketAddr]) -> Option<SocketAddr> {
    found.iter().find(|addr| addr.is_ipv4()).or_else(|| found.first()).copied()
}

/// Whether an address can only be reached from the network it is on.
pub fn is_private(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => ip.is_private() || ip.is_link_local(),
        // fc00::/7 and fe80::/10.
        IpAddr::V6(ip) => (ip.segments()[0] & 0xfe00) == 0xfc00 || (ip.segments()[0] & 0xffc0) == 0xfe80,
    }
}

/// The address that most of `answers` agree this node is seen from, if more
/// than half of them do. Answers from a private network are only counted when
/// nobody saw a public one: a peer on the same LAN sees the LAN address, which
/// is no use to anyone outside it.
pub fn agreed_address(answers: &[IpAddr]) -> Option<IpAddr> {
    let public: Vec<IpAddr> = answers.iter().copied().filter(|ip| !is_private(*ip)).collect();
    let counted = if public.is_empty() { answers.to_vec() } else { public };
    counted
        .iter()
        .find(|candidate| counted.iter().filter(|ip| ip == candidate).count() * 2 > counted.len())
        .copied()
}

/// Whether a node whose address is `current` should take `agreed` instead,
/// once its peers agree on it. Never a private address in place of a
/// public one: with several nodes behind one router, a node that happens to
/// ask only its neighbours hears the router's LAN address, because the
/// router rewrites a connection to its own public address that way (hairpin
/// NAT). Announcing that would make it unreachable for everyone outside.
pub fn worth_switching_to(current: Option<SocketAddr>, agreed: IpAddr) -> bool {
    match current {
        Some(current) if !is_private(current.ip()) && !current.ip().is_unspecified() => !is_private(agreed),
        _ => true,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_public_address_is_never_given_up_for_a_private_one() {
        let public: SocketAddr = "93.184.128.169:7202".parse().unwrap();
        // Neighbours behind the same router see the router (hairpin NAT).
        assert!(!worth_switching_to(Some(public), ip("192.168.0.1")));
        // The provider handing out a new public address still counts.
        assert!(worth_switching_to(Some(public), ip("93.184.130.4")));
        // Without a public address yet, a LAN one is better than none.
        assert!(worth_switching_to(None, ip("192.168.0.1")));
        assert!(worth_switching_to(Some("192.168.0.6:7202".parse().unwrap()), ip("192.168.0.1")));
        assert!(worth_switching_to(Some("0.0.0.0:7202".parse().unwrap()), ip("192.168.0.1")));
    }

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    #[test]
    fn an_ip_address_and_a_host_name_are_both_endpoints() {
        assert_eq!(Endpoint::parse("1.2.3.4:7101"), Ok(Endpoint::Ip("1.2.3.4:7101".parse().unwrap())));
        assert_eq!(Endpoint::parse("[2001:db8::1]:7101"), Ok(Endpoint::Ip("[2001:db8::1]:7101".parse().unwrap())));
        assert_eq!(
            Endpoint::parse("Node.Example.org:7101"),
            Ok(Endpoint::Host { host: "node.example.org".into(), port: 7101 })
        );
    }

    #[test]
    fn an_endpoint_needs_a_port_and_a_sensible_host() {
        assert!(Endpoint::parse("node.example.org").is_err());
        assert!(Endpoint::parse("node.example.org:http").is_err());
        assert!(Endpoint::parse(":7101").is_err());
        assert!(Endpoint::parse("nas box:7101").is_err());
        assert!(Endpoint::parse("-nas:7101").is_err());
    }

    #[tokio::test]
    async fn localhost_resolves() {
        let endpoint = Endpoint::parse("localhost:7101").unwrap();
        let addr = endpoint.resolve().await.expect("localhost always resolves");
        assert!(addr.ip().is_loopback());
        assert_eq!(addr.port(), 7101);
    }

    #[test]
    fn private_addresses_are_recognised() {
        for private in ["192.168.0.101", "10.0.0.1", "172.16.0.1", "169.254.1.1", "fd00::1", "fe80::1"] {
            assert!(is_private(ip(private)), "{private}");
        }
        for public in ["203.0.113.7", "8.8.8.8", "127.0.0.1", "2001:db8::1"] {
            assert!(!is_private(ip(public)), "{public}");
        }
    }

    #[test]
    fn the_address_most_peers_see_wins() {
        assert_eq!(agreed_address(&[ip("203.0.113.7")]), Some(ip("203.0.113.7")));
        assert_eq!(
            agreed_address(&[ip("203.0.113.7"), ip("203.0.113.7"), ip("198.51.100.1")]),
            Some(ip("203.0.113.7"))
        );
    }

    #[test]
    fn without_a_majority_nothing_changes() {
        assert_eq!(agreed_address(&[]), None);
        assert_eq!(agreed_address(&[ip("203.0.113.7"), ip("198.51.100.1")]), None);
    }

    #[test]
    fn a_peer_on_the_same_lan_is_outvoted_by_any_public_answer() {
        assert_eq!(agreed_address(&[ip("192.168.0.10"), ip("203.0.113.7")]), Some(ip("203.0.113.7")));
        assert_eq!(agreed_address(&[ip("192.168.0.10")]), Some(ip("192.168.0.10")));
    }
}
