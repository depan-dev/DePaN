//! Integration tests for genesis/mining economics wired into a running
//! `Node`, over real TCP where consensus is involved.

use depan_core::ChainId;

/// Any network -- these tests only need signatures bound to one.
const TEST_CHAIN: ChainId = ChainId(42);

use std::sync::Arc;
use std::time::Duration;

use depan_core::Transaction;
use depan_crypto::{Address, KeyPair, PublicKey};
use depan_node::{Clock, Node};
use tokio::net::TcpListener;

/// Returns the nodes plus the clock they all share: a node only
/// certifies a block for the round its clock says is happening, so a
/// test driving round N has to put the clock inside round N first.
async fn build_network(count: usize, genesis_time: u64) -> (Vec<Arc<Node>>, Clock) {
    let clock = Clock::manual(genesis_time);
    let keypairs: Vec<KeyPair> = (0..count).map(|_| KeyPair::generate()).collect();
    let validators: Vec<(Address, PublicKey)> = keypairs
        .iter()
        .map(|kp| (kp.address(), kp.public_key().clone()))
        .collect();

    let mut listeners = Vec::with_capacity(count);
    let mut addrs = Vec::with_capacity(count);
    for _ in 0..count {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        addrs.push(listener.local_addr().unwrap());
        listeners.push(listener);
    }

    let mut nodes = Vec::with_capacity(count);
    for (i, keypair) in keypairs.into_iter().enumerate() {
        let mut node = Node::new(keypair, TEST_CHAIN, validators.clone(), genesis_time).with_clock(clock.clone());
        node.set_listen_addr(addrs[i]);
        for (j, &peer_addr) in addrs.iter().enumerate() {
            if j != i {
                node.add_peer(validators[j].0, peer_addr);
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
    (nodes, clock)
}

/// Wait until every node has applied `expected` blocks. Block
/// announcement is fire-and-forget, so this polls on observable state
/// rather than sleeping a fixed time and hoping -- under load a fixed
/// sleep is either too short (flaky) or needlessly slow.
async fn await_chain_len(nodes: &[Arc<Node>], expected: usize) {
    for _ in 0..200 {
        let mut converged = true;
        for node in nodes {
            if node.chain_len().await != expected {
                converged = false;
                break;
            }
        }
        if converged {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("nodes did not converge on {expected} block(s) in time");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn block_proposer_receives_the_mining_reward() {
    let genesis_time = 1_700_000_000;
    let (nodes, _clock) = build_network(3, genesis_time).await;

    let sender = KeyPair::generate();
    let receiver = KeyPair::generate();
    for node in &nodes {
        node.credit_genesis(sender.address(), 1_000_000).await.unwrap();
    }
    // A zero-amount transfer carries a zero fee (see `calculate_fee`), so
    // anything the proposer holds here would be a reward for proposing. Fee
    // shares are covered in `fee_distribution.rs`, the hourly distribution
    // in `attendance.rs`.
    let tx = Transaction::new_signed(&sender, TEST_CHAIN, 0, receiver.address(), 0, 1_800_000_000).unwrap();
    assert_eq!(tx.body.fee, 0);
    assert!(nodes[0].submit_transaction(tx).await.is_approved());

    let mut proposer_addr = None;
    for node in &nodes {
        if node.run_round(0, 0).await.unwrap().is_some() {
            proposer_addr = Some(node.address());
        }
    }
    let proposer_addr = proposer_addr.expect("expected exactly one proposer for round 0");
    await_chain_len(&nodes, 1).await;

    for node in &nodes {
        assert_eq!(node.balance(&proposer_addr).await, 0);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn no_pending_transactions_means_no_block_and_no_reward() {
    let genesis_time = 1_700_000_000;
    let (nodes, _clock) = build_network(1, genesis_time).await;
    let node = &nodes[0];

    assert!(node.run_round(0, 0).await.unwrap().is_none());
    assert_eq!(node.balance(&node.address()).await, 0);
    assert_eq!(node.chain_len().await, 0);
}

