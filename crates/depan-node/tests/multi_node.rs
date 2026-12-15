//! Integration tests that spin up real `Node`s on real TCP sockets
//! (127.0.0.1, OS-assigned ports) and drive them exactly like independent
//! processes would: broadcast + vote over the wire, then a real block
//! round + announcement. No shared in-process "network" object like
//! `depan_consensus::SimulatedNetwork` -- each node only knows what it
//! receives over its own connections.

use depan_core::ChainId;

/// Any network -- these tests only need signatures bound to one.
const TEST_CHAIN: ChainId = ChainId(42);

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use depan_consensus::ConsensusOutcome;
use depan_core::Transaction;
use depan_crypto::{Address, KeyPair, PublicKey};
use depan_node::{Clock, Node};
use tokio::net::TcpListener;

/// Bind `count` real listeners first (so every node's full peer list is
/// known up front), then construct and spawn each `Node`.
async fn build_network(count: usize) -> (Vec<Arc<Node>>, Vec<SocketAddr>) {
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
        // Genesis at 0 and a clock at 0: these tests drive round 0, and a
        // node only certifies a block for the round its clock is in.
        let mut node = Node::new(keypair, TEST_CHAIN, validators.clone(), 0).with_clock(Clock::manual(0));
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

    // Give the spawned listeners a moment to start accepting.
    tokio::time::sleep(Duration::from_millis(50)).await;
    (nodes, addrs)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn transaction_is_broadcast_voted_and_confirmed_via_a_block() {
    let (nodes, _addrs) = build_network(3).await;

    let sender = KeyPair::generate();
    let receiver = KeyPair::generate();
    for node in &nodes {
        node.credit_genesis(sender.address(), 1_000_000).await.unwrap();
    }

    let tx = Transaction::new_signed(&sender, TEST_CHAIN, 0, receiver.address(), 1_000, 1_800_000_000).unwrap();

    // node[0] relays a transaction it didn't originate -- it's acting as
    // the entry point for an external wallet, same as any full node would.
    let outcome = nodes[0].submit_transaction(tx).await;
    assert_eq!(
        outcome,
        ConsensusOutcome::Approved {
            approvals: 2,
            responded: 2
        }
    );

    // We don't know in advance which node is round 0's deterministic
    // proposer, so ask all three; exactly one should produce a block.
    let mut produced = 0;
    for node in &nodes {
        if node.run_round(0, 0).await.unwrap().is_some() {
            produced += 1;
        }
    }
    assert_eq!(produced, 1, "exactly one node should be round 0's proposer");

    // Block announcement is fire-and-forget (tokio::spawn inside
    // run_round); give it a moment to land on the other two nodes.
    tokio::time::sleep(Duration::from_millis(200)).await;

    for node in &nodes {
        assert_eq!(node.balance(&receiver.address()).await, 1_000);
        assert_eq!(node.next_nonce(&sender.address()).await, 1);
        assert_eq!(node.chain_len().await, 1);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn insufficient_balance_is_rejected_and_nothing_confirms() {
    let (nodes, _addrs) = build_network(3).await;

    let sender = KeyPair::generate();
    let receiver = KeyPair::generate();
    for node in &nodes {
        node.credit_genesis(sender.address(), 10).await.unwrap();
    }

    let tx = Transaction::new_signed(&sender, TEST_CHAIN, 0, receiver.address(), 1_000, 1_800_000_000).unwrap();
    let outcome = nodes[0].submit_transaction(tx).await;
    assert!(matches!(outcome, ConsensusOutcome::Rejected { .. }));

    for node in &nodes {
        assert!(node.run_round(0, 0).await.unwrap().is_none());
        assert_eq!(node.balance(&receiver.address()).await, 0);
        assert_eq!(node.chain_len().await, 0);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unreachable_peer_is_skipped_and_does_not_block_consensus() {
    let keypair_a = KeyPair::generate();
    let keypair_b = KeyPair::generate();
    let keypair_c = KeyPair::generate();
    let validators: Vec<(Address, PublicKey)> = vec![
        (keypair_a.address(), keypair_a.public_key().clone()),
        (keypair_b.address(), keypair_b.public_key().clone()),
        (keypair_c.address(), keypair_c.public_key().clone()),
    ];

    let listener_a = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr_a = listener_a.local_addr().unwrap();
    let listener_b = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr_b = listener_b.local_addr().unwrap();

    // C is a real validator (part of the trusted set), but its listener
    // is reserved then dropped: nothing is home there, so a connection
    // attempt fails fast (connection refused) rather than hanging until
    // VOTE_TIMEOUT -- simulating a configured-but-currently-offline peer.
    let dead_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr_c = dead_listener.local_addr().unwrap();
    drop(dead_listener);

    let (address_a, address_b, address_c) = (validators[0].0, validators[1].0, validators[2].0);

    let mut node_a = Node::new(keypair_a, TEST_CHAIN, validators.clone(), 0);
    node_a.set_listen_addr(addr_a);
    node_a.add_peer(address_b, addr_b);
    node_a.add_peer(address_c, addr_c);
    let node_a = Arc::new(node_a);

    let mut node_b = Node::new(keypair_b, TEST_CHAIN, validators, 0);
    node_b.set_listen_addr(addr_b);
    node_b.add_peer(address_a, addr_a);
    let node_b = Arc::new(node_b);

    for (node, listener) in [(node_a.clone(), listener_a), (node_b.clone(), listener_b)] {
        tokio::spawn(async move {
            let _ = node.listen(listener).await;
        });
    }
    tokio::time::sleep(Duration::from_millis(50)).await;

    let sender = KeyPair::generate();
    let receiver = KeyPair::generate();
    node_a.credit_genesis(sender.address(), 1_000_000).await.unwrap();
    node_b.credit_genesis(sender.address(), 1_000_000).await.unwrap();

    let tx = Transaction::new_signed(&sender, TEST_CHAIN, 0, receiver.address(), 500, 1_800_000_000).unwrap();
    let outcome = node_a.submit_transaction(tx).await;

    // node_a has 2 configured peers; only addr_b actually answers, so
    // consensus is computed over 1 responder, not 2 -- the offline peer
    // is excluded rather than counted as a "no".
    assert_eq!(
        outcome,
        ConsensusOutcome::Approved {
            approvals: 1,
            responded: 1
        }
    );
}
