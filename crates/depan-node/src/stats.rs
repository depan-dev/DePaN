//! A public, read-only summary of the chain, for a website to show.
//!
//! The local API ([`crate::api`]) answers only its owner: it holds a wallet.
//! This answers anybody, so it says nothing about anybody: no address, no
//! balance, no peer. Only totals that every node computes the same from the
//! chain -- how long it runs, how much has been mined, how much is in
//! circulation, how many nodes and pools are on the list.
//!
//! Opt-in (`depan-node run --stats <address:port>`) and on a port of its
//! own, so a node that serves it decides where it is reachable from. The
//! answer is worked out at most every [`REFRESH`] and kept, so asking often
//! costs the node nothing but a copy; a request that does not arrive in
//! [`READ_TIMEOUT`] is dropped, and at most [`MAX_CONNECTIONS`] are served
//! at once.

use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use depan_core::{
    founder_unlocked_after, participant_unlocked_after, AIRDROP_POOL, FOUNDER_ALLOCATION, GENESIS_PARTICIPANT_SHARE,
    MINING_POOL, TOTAL_SUPPLY,
};
use tokio::net::TcpListener;
use tokio::sync::{Mutex, Semaphore};

use crate::http::{read_request, respond};
use crate::Node;

/// How long a computed summary is served before it is worked out again.
pub const REFRESH: Duration = Duration::from_secs(30);
/// How long a caller gets to send its request.
pub const READ_TIMEOUT: Duration = Duration::from_secs(5);
/// How many requests are served at the same time; the rest wait.
pub const MAX_CONNECTIONS: usize = 32;

/// What the summary is computed from besides the chain: the genesis
/// allocation, which the node's config holds.
#[derive(Clone, Copy, Debug)]
pub struct Genesis {
    pub chain_id: u64,
    pub genesis_time: u64,
    /// Whether the chain has a founder, whose allocation vests.
    pub has_founder: bool,
    /// How many genesis participants, each with a vesting share.
    pub participants: u64,
}

pub struct StatsApi {
    node: Arc<Node>,
    genesis: Genesis,
    cached: Mutex<Option<(Instant, Vec<u8>)>>,
}

impl StatsApi {
    pub fn new(node: Arc<Node>, genesis: Genesis) -> Self {
        StatsApi { node, genesis, cached: Mutex::new(None) }
    }

    /// The summary as JSON, from the cache while it is fresh.
    pub async fn summary(&self) -> Vec<u8> {
        let mut cached = self.cached.lock().await;
        if let Some((at, body)) = cached.as_ref() {
            if at.elapsed() < REFRESH {
                return body.clone();
            }
        }
        let body = serde_json::to_vec(&self.compute().await).unwrap_or_default();
        *cached = Some((Instant::now(), body.clone()));
        body
    }

    async fn compute(&self) -> serde_json::Value {
        let node = &self.node;
        let registry = node.registry().await;
        let committee = node.committee().await.len();
        let g = self.genesis;
        let hours = registry.paid_hours();

        let founder = if g.has_founder { founder_unlocked_after(hours) } else { 0 };
        let participants = participant_unlocked_after(hours).saturating_mul(g.participants);
        let vesting_unlocked = founder.saturating_add(participants);
        let vesting_total = (if g.has_founder { FOUNDER_ALLOCATION } else { 0 })
            .saturating_add(GENESIS_PARTICIPANT_SHARE.saturating_mul(g.participants));
        let mined = registry.distributed();
        let airdrop = registry.airdrop().paid();
        let returned = registry.returned();
        // Every coin that exists came from one of these three; what came back
        // from an inactive address left circulation until mining pays it again.
        let circulating = vesting_unlocked.saturating_add(mined).saturating_add(airdrop).saturating_sub(returned);
        let now = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);

        // Amounts in the smallest unit, as strings: the totals pass 2^53, which
        // a JavaScript number cannot hold exactly.
        let units = |v: u64| serde_json::Value::String(v.to_string());
        serde_json::json!({
            "chain_id": g.chain_id,
            "genesis_time": g.genesis_time,
            "updated": now,
            "round": node.current_round(),
            "tip_round": node.tip_round().await,
            "blocks": node.chain_len().await,
            "nodes": registry.nodes().len(),
            "pools": registry.pools().len(),
            "committee": committee,
            "paid_hours": hours,
            "units_per_coin": units(depan_core::UNITS_PER_COIN),
            "total_supply": units(TOTAL_SUPPLY),
            "circulating": units(circulating),
            "mined": units(mined),
            "mining_pool": units(MINING_POOL),
            "airdrop_paid": units(airdrop),
            "airdrop_pool": units(AIRDROP_POOL),
            "airdrop_places": registry.airdrop().places(),
            "vesting_unlocked": units(vesting_unlocked),
            "vesting_total": units(vesting_total),
            "returned": units(returned),
            "state": crate::api::fingerprint_json(&node.state_fingerprint().await),
            // How often another node had another state root at the same block
            // since this one started: anything but 0 needs looking into.
            "root_mismatches": node.root_mismatches().await,
        })
    }

    /// Answer requests on `listener` until it fails: `GET /chain` (and `/`)
    /// with the summary, anything else with 404.
    pub async fn serve(self: Arc<Self>, listener: TcpListener) -> std::io::Result<()> {
        let slots = Arc::new(Semaphore::new(MAX_CONNECTIONS));
        loop {
            let (mut stream, _) = listener.accept().await?;
            let Ok(permit) = Arc::clone(&slots).acquire_owned().await else { continue };
            let api = Arc::clone(&self);
            tokio::spawn(async move {
                let _permit = permit;
                let request = match tokio::time::timeout(READ_TIMEOUT, read_request(&mut stream)).await {
                    Ok(Ok(request)) => request,
                    _ => return,
                };
                let answer = if request.method != "GET" {
                    (405, "text/plain", b"only GET".to_vec())
                } else if request.path == "/chain" || request.path == "/" {
                    (200, "application/json", api.summary().await)
                } else {
                    (404, "text/plain", b"not found".to_vec())
                };
                let _ = tokio::time::timeout(READ_TIMEOUT, respond(&mut stream, answer.0, answer.1, &answer.2)).await;
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use depan_core::ChainId;
    use depan_crypto::KeyPair;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn stats(has_founder: bool, participants: u64) -> StatsApi {
        let keypair = KeyPair::from_seed(&[3u8; 32]);
        let node = Arc::new(Node::new(keypair, ChainId(1), Vec::new(), 1_794_480_900));
        StatsApi::new(node, Genesis { chain_id: 1, genesis_time: 1_794_480_900, has_founder, participants })
    }

    #[tokio::test]
    async fn a_fresh_chain_has_only_the_starting_allocations_in_circulation() {
        let summary: serde_json::Value = serde_json::from_slice(&stats(true, 5).summary().await).unwrap();
        let start = depan_core::GENESIS_START_ALLOCATION;
        assert_eq!(summary["circulating"], (6 * start).to_string());
        assert_eq!(summary["mined"], "0");
        assert_eq!(summary["total_supply"], TOTAL_SUPPLY.to_string());
        assert_eq!(summary["vesting_total"], (FOUNDER_ALLOCATION + 5 * GENESIS_PARTICIPANT_SHARE).to_string());
        assert_eq!(summary["chain_id"], 1);
        assert_eq!(summary["genesis_time"], 1_794_480_900u64);

        let without: serde_json::Value = serde_json::from_slice(&stats(false, 0).summary().await).unwrap();
        assert_eq!(without["circulating"], "0");
    }

    #[tokio::test]
    async fn it_says_nothing_about_any_address() {
        let body = String::from_utf8(stats(true, 5).summary().await).unwrap();
        assert!(!body.contains("d3p4n"), "{body}");
    }

    async fn ask(addr: std::net::SocketAddr, head: &str) -> String {
        let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        stream.write_all(head.as_bytes()).await.unwrap();
        let mut answer = String::new();
        stream.read_to_string(&mut answer).await.unwrap();
        answer
    }

    #[tokio::test]
    async fn only_get_chain_is_answered() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(Arc::new(stats(true, 5)).serve(listener));

        let ok = ask(addr, "GET /chain HTTP/1.1\r\nHost: x\r\n\r\n").await;
        assert!(ok.starts_with("HTTP/1.1 200"), "{ok}");
        assert!(ok.contains("\"circulating\""));
        assert!(ask(addr, "GET /api/account HTTP/1.1\r\nHost: x\r\n\r\n").await.starts_with("HTTP/1.1 404"));
        assert!(ask(addr, "POST /chain HTTP/1.1\r\nHost: x\r\nContent-Length: 0\r\n\r\n").await.starts_with("HTTP/1.1 405"));
    }
}
