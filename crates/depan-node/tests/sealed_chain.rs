//! Votes vouch for the state root at the block's parent, uptime scores are
//! whole numbers, and the first block of an interval draws the committee of
//! the next one (`docs/snapshot-ontwerp.md`).
//!
//! Over real TCP, with three validators, a chain across several interval
//! boundaries and one interval without blocks.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use depan_core::{ChainId, Transaction, COMMITTEE_INTERVAL_ROUNDS};
use depan_crypto::{Address, KeyPair, PublicKey};
use depan_node::test_dir::TempDir;
use depan_node::{Clock, Node};
use tokio::net::TcpListener;

const TEST_CHAIN: ChainId = ChainId(42);
const GENESIS_TIME: u64 = 1_700_000_000;

/// The length of an interval.
const INTERVAL: u64 = COMMITTEE_INTERVAL_ROUNDS;

/// Rounds with a payment. Interval 1 draws the committee of interval 2; interval 2 has no
/// block, so interval 3 draws its own and the one of interval 4, which
/// interval 4 then uses.
const ROUNDS: [u64; 7] = [10, 50, INTERVAL + 5, INTERVAL + 20, 3 * INTERVAL + 5, 3 * INTERVAL + 30, 4 * INTERVAL + 2];

fn entry(kp: &KeyPair) -> (Address, PublicKey) {
    (kp.address(), kp.public_key().clone())
}

fn round_start(round: u64) -> u64 {
    GENESIS_TIME + round * 60
}

/// Three validators on disk, fully peered.
/// Plus `absent`, on everyone's list but never up.
async fn build_network(
    dirs: &[TempDir],
    seeds: &[[u8; 32]],
    absent: &(Address, PublicKey),
    clock: &Clock,
) -> (Vec<Arc<Node>>, Vec<SocketAddr>, Vec<(Address, PublicKey)>) {
    let mut validators: Vec<(Address, PublicKey)> = seeds.iter().map(|seed| entry(&KeyPair::from_seed(seed))).collect();
    validators.push(absent.clone());
    let mut listeners = Vec::new();
    let mut addrs = Vec::new();
    for _ in seeds {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        addrs.push(listener.local_addr().unwrap());
        listeners.push(listener);
    }
    let mut nodes = Vec::new();
    for (i, seed) in seeds.iter().enumerate() {
        let registry = depan_core::NetworkRegistry::new(TEST_CHAIN, None);
        let mut node = Node::load_with_registry(
            KeyPair::from_seed(seed),
            TEST_CHAIN,
            validators.clone(),
            GENESIS_TIME,
            registry,
            None,
            dirs[i].to_path_buf(),
        )
        .await
        .unwrap()
        .with_clock(clock.clone());
        node.set_listen_addr(addrs[i]);
        for (j, addr) in addrs.iter().enumerate() {
            if j != i {
                node.add_peer(validators[j].0, *addr);
            }
        }
        nodes.push(Arc::new(node));
    }
    for (node, listener) in nodes.iter().cloned().zip(listeners) {
        tokio::spawn(async move {
            let _ = node.listen(listener).await;
        });
    }
    tokio::time::sleep(Duration::from_millis(50)).await;
    (nodes, addrs, validators)
}

async fn await_chain_len(nodes: &[Arc<Node>], expected: usize) {
    for _ in 0..500 {
        let mut all = true;
        for node in nodes {
            all &= node.chain_len().await == expected;
        }
        if all {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("the nodes did not all reach {expected} block(s)");
}

async fn propose_round(nodes: &[Arc<Node>], round: u64) {
    for slot in 0..6 {
        for node in nodes {
            if node.run_round(round, slot).await.unwrap().is_some() {
                return;
            }
        }
    }
    panic!("no node proposed round {round}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_chain_over_several_intervals_is_the_same_everywhere() {
    let dirs = [TempDir::new("sealed-a"), TempDir::new("sealed-b"), TempDir::new("sealed-c")];
    let seeds = [[31u8; 32], [32u8; 32], [33u8; 32]];
    let clock = Clock::manual(round_start(0));
    let absent = entry(&KeyPair::generate());
    let (nodes, addrs, validators) = build_network(&dirs, &seeds, &absent, &clock).await;

    // Three, in turn: a sender gets one payment into three blocks.
    let senders: Vec<KeyPair> = (0..3).map(|_| KeyPair::generate()).collect();
    for node in &nodes {
        for sender in &senders {
            node.credit_genesis(sender.address(), 1_000_000_000).await.unwrap();
        }
    }

    for (nonce, round) in ROUNDS.iter().copied().enumerate() {
        clock.set(round_start(round) + 55);
        let before = nodes[0].state_fingerprint().await;
        for node in &nodes[1..] {
            assert_eq!(node.state_fingerprint().await, before, "the nodes agree before round {round}");
        }

        let tx = Transaction::new_signed(&senders[nonce % 3], TEST_CHAIN, (nonce / 3) as u64, KeyPair::generate().address(), 100_000, 1_800_000_000 + round).unwrap();
        assert!(nodes[0].submit_transaction(tx).await.is_approved());
        propose_round(&nodes, round).await;
        await_chain_len(&nodes, nonce + 1).await;

        // Who vouched for what: the state root at the parent, all three.
        let block = nodes[0].block_at(nonce as u64).await.unwrap();
        assert_eq!(block.header.height, round);
        assert!(block.valid_votes(&validators).is_empty(), "round {round}: a plain vote does not count");
        assert_eq!(block.valid_votes_sealed(&validators, Some(before.root)).len(), 3, "round {round}");
    }

    let end = nodes[0].state_fingerprint().await;
    for node in &nodes[1..] {
        assert_eq!(node.state_fingerprint().await, end);
    }
    // The absent validator's score, worked out in whole numbers.
    let mut whole: u64 = 1_000_000;
    for _ in ROUNDS {
        whole = whole * 19 / 20;
    }
    let expected = whole as f64 / 1_000_000.0;
    assert_eq!(nodes[0].uptime_score(&absent.0).await, expected);
    assert!(expected < 0.85, "it did go down: {expected}");

    // A newcomer takes every block and ends in the same state.
    let mut newcomer = Node::new(KeyPair::generate(), TEST_CHAIN, validators.clone(), GENESIS_TIME).with_clock(clock.clone());
    newcomer.add_peer(validators[0].0, addrs[0]);
    let newcomer = Arc::new(newcomer);
    for sender in &senders {
        newcomer.credit_genesis(sender.address(), 1_000_000_000).await.unwrap();
    }
    assert_eq!(newcomer.sync_with_peers().await, ROUNDS.len());
    assert_eq!(newcomer.state_fingerprint().await, end);

    // A restart, and a rebuild from the blocks alone, end in the same state:
    // the votes are checked again on the way, against the state as it is
    // rebuilt.
    drop(nodes);
    tokio::time::sleep(Duration::from_millis(100)).await;
    for (i, dir) in dirs.iter().enumerate() {
        if i == 2 {
            std::fs::remove_file(dir.join("state.redb")).unwrap();
            std::fs::remove_file(dir.join("ledger.json")).ok();
        }
        let node = Node::load_with_registry(
            KeyPair::from_seed(&seeds[i]),
            TEST_CHAIN,
            validators.clone(),
            GENESIS_TIME,
            depan_core::NetworkRegistry::new(TEST_CHAIN, None),
            None,
            dir.to_path_buf(),
        )
        .await
        .unwrap();
        assert_eq!(node.chain_len().await, ROUNDS.len());
        assert_eq!(node.state_fingerprint().await, end, "node {i} after loading");
    }}
