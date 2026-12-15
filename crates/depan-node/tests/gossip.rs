//! Integration tests, over real TCP on 127.0.0.1, for gossip-based peer
//! *reachability* discovery (see `Node::gossip_peers`). The validator
//! *identity* set (who's a validator, and their public key) stays a
//! static, config-provided allowlist in every test here -- gossip only
//! ever refreshes where an already-trusted address can be reached, never
//! who's trusted in the first place.

use depan_core::ChainId;

/// Any network -- these tests only need signatures bound to one.
const TEST_CHAIN: ChainId = ChainId(42);

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use depan_core::Transaction;
use depan_crypto::{Address, KeyPair, PublicKey};
use depan_node::Node;
use tokio::net::TcpListener;

async fn bind() -> (TcpListener, SocketAddr) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    (listener, addr)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_node_with_a_single_seed_peer_discovers_the_rest_transitively() {
    let keypair_a = KeyPair::generate();
    let keypair_b = KeyPair::generate();
    let keypair_c = KeyPair::generate();
    let validators: Vec<(Address, PublicKey)> = vec![
        (keypair_a.address(), keypair_a.public_key().clone()),
        (keypair_b.address(), keypair_b.public_key().clone()),
        (keypair_c.address(), keypair_c.public_key().clone()),
    ];
    let (address_a, address_b, address_c) = (validators[0].0, validators[1].0, validators[2].0);

    let (listener_a, addr_a) = bind().await;
    let (listener_b, addr_b) = bind().await;
    let (listener_c, addr_c) = bind().await;

    // A is a well-connected bootstrap node: it's configured (as a real
    // deployment's `network.json` would be) with every other validator's
    // address. B and C are brand new joiners that only know about A --
    // the minimal config a new node needs, matching the "one still-
    // reachable peer" bootstrap story described on `Node`'s doc comment.
    let mut node_a = Node::new(keypair_a, TEST_CHAIN, validators.clone(), 0);
    node_a.set_listen_addr(addr_a);
    node_a.add_peer(address_b, addr_b);
    node_a.add_peer(address_c, addr_c);
    let node_a = Arc::new(node_a);

    let mut node_b = Node::new(keypair_b, TEST_CHAIN, validators.clone(), 0);
    node_b.set_listen_addr(addr_b);
    node_b.add_peer(address_a, addr_a);
    let node_b = Arc::new(node_b);

    let mut node_c = Node::new(keypair_c, TEST_CHAIN, validators, 0);
    node_c.set_listen_addr(addr_c);
    node_c.add_peer(address_a, addr_a);
    let node_c = Arc::new(node_c);

    for (node, listener) in [
        (node_a.clone(), listener_a),
        (node_b.clone(), listener_b),
        (node_c.clone(), listener_c),
    ] {
        tokio::spawn(async move {
            let _ = node.listen(listener).await;
        });
    }
    tokio::time::sleep(Duration::from_millis(50)).await;

    // Neither B nor C knows about each other yet.
    assert!(!node_b.known_peers().await.iter().any(|(a, _)| *a == address_c));
    assert!(!node_c.known_peers().await.iter().any(|(a, _)| *a == address_b));

    // Round 1: A gossips with everyone it knows (both B and C), so A's
    // own record of "who's reachable where" now includes both -- but B
    // and C still only know A directly from this round; A hasn't been
    // asked to relay what it just learned yet.
    let discovered_by_a = node_a.gossip_peers().await;
    assert_eq!(discovered_by_a, 2, "A should learn both B and C directly");

    // Round 2: B (and C) gossip with the only peer they know -- A -- and
    // A's response now carries what it learned in round 1. This is the
    // transitive discovery: B never talked to C directly, yet learns
    // exactly where to reach it. (At least 1 change is guaranteed -- C's
    // address is brand new to B -- but A's own re-signed self-
    // announcement may also count as "changed" if it lands in a
    // different wall-clock second than its round-1 one, so this doesn't
    // assert an exact count.)
    let discovered_by_b = node_b.gossip_peers().await;
    assert!(discovered_by_b >= 1, "B should learn at least C's address, relayed via A");
    let discovered_by_c = node_c.gossip_peers().await;
    assert!(discovered_by_c >= 1, "C should learn at least B's address, relayed via A");

    let b_knows_c = node_b.known_peers().await.into_iter().find(|(a, _)| *a == address_c);
    assert_eq!(b_knows_c, Some((address_c, addr_c)));
    let c_knows_b = node_c.known_peers().await.into_iter().find(|(a, _)| *a == address_b);
    assert_eq!(c_knows_b, Some((address_b, addr_b)));

    // Prove it's not just bookkeeping: B can now actually reach C
    // end-to-end using only the address gossip taught it, with no direct
    // seed for C ever configured.
    let sender = KeyPair::generate();
    let receiver = KeyPair::generate();
    for node in [&node_a, &node_b, &node_c] {
        node.credit_genesis(sender.address(), 1_000_000).await.unwrap();
    }
    let tx = Transaction::new_signed(&sender, TEST_CHAIN, 0, receiver.address(), 1_000, 1_800_000_000).unwrap();
    let outcome = node_b.submit_transaction(tx).await;
    assert!(
        outcome.is_approved(),
        "B should reach both A and C (the latter only known via gossip) and get both votes: {outcome:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stale_configured_address_self_heals_once_gossip_reaches_the_correct_one() {
    // Mirrors what actually broke during Docker-based multi-machine
    // testing: a validator's real address doesn't match what another
    // node has on file for it (e.g. it restarted with a new IP). Gossip
    // should correct the stale entry as soon as it reaches *any* peer
    // that still has the genuine one -- without anyone hand-editing a
    // config file.
    let keypair_a = KeyPair::generate();
    let keypair_b = KeyPair::generate();
    let keypair_c = KeyPair::generate();
    let validators: Vec<(Address, PublicKey)> = vec![
        (keypair_a.address(), keypair_a.public_key().clone()),
        (keypair_b.address(), keypair_b.public_key().clone()),
        (keypair_c.address(), keypair_c.public_key().clone()),
    ];
    let (address_a, address_b, address_c) = (validators[0].0, validators[1].0, validators[2].0);

    let (listener_a, addr_a) = bind().await;
    let (listener_b, addr_b) = bind().await;
    let (listener_c, addr_c) = bind().await;

    // A stale, unreachable "old" address for C -- reserve a real port,
    // then drop the listener, so a connection attempt to it fails fast
    // instead of hanging until VOTE_TIMEOUT.
    let dead_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let stale_addr_c = dead_listener.local_addr().unwrap();
    drop(dead_listener);

    let mut node_a = Node::new(keypair_a, TEST_CHAIN, validators.clone(), 0);
    node_a.set_listen_addr(addr_a);
    node_a.add_peer(address_b, addr_b);
    node_a.add_peer(address_c, addr_c); // A has the genuine address for C
    let node_a = Arc::new(node_a);

    let mut node_b = Node::new(keypair_b, TEST_CHAIN, validators.clone(), 0);
    node_b.set_listen_addr(addr_b);
    node_b.add_peer(address_a, addr_a);
    node_b.add_peer(address_c, stale_addr_c); // B's config is out of date
    let node_b = Arc::new(node_b);

    let mut node_c = Node::new(keypair_c, TEST_CHAIN, validators, 0);
    node_c.set_listen_addr(addr_c);
    node_c.add_peer(address_a, addr_a);
    let node_c = Arc::new(node_c);

    for (node, listener) in [
        (node_a.clone(), listener_a),
        (node_b.clone(), listener_b),
        (node_c.clone(), listener_c),
    ] {
        tokio::spawn(async move {
            let _ = node.listen(listener).await;
        });
    }
    tokio::time::sleep(Duration::from_millis(50)).await;

    assert_eq!(
        node_b.known_peers().await.into_iter().find(|(a, _)| *a == address_c),
        Some((address_c, stale_addr_c)),
        "B starts out with the stale address on file"
    );

    // A learns C's genuine, current address directly (it was configured
    // correctly), then B learns it from A -- the same two-round relay as
    // transitive discovery, except this time it's a *correction* of an
    // existing (wrong) entry rather than filling in a gap.
    node_a.gossip_peers().await;
    let corrected = node_b.gossip_peers().await;
    assert!(corrected > 0, "B should have corrected at least C's address");

    assert_eq!(
        node_b.known_peers().await.into_iter().find(|(a, _)| *a == address_c),
        Some((address_c, addr_c)),
        "B's entry for C should now be the genuine, reachable address"
    );

    // End-to-end proof the correction is actually usable: B broadcasts a
    // transaction and C's vote is counted, which is only possible if B
    // is now dialing C's real address rather than the stale one.
    let sender = KeyPair::generate();
    let receiver = KeyPair::generate();
    for node in [&node_a, &node_b, &node_c] {
        node.credit_genesis(sender.address(), 1_000_000).await.unwrap();
    }
    let tx = Transaction::new_signed(&sender, TEST_CHAIN, 0, receiver.address(), 1_000, 1_800_000_000).unwrap();
    let outcome = node_b.submit_transaction(tx).await;
    assert!(outcome.is_approved(), "B should now reach both A and the corrected C: {outcome:?}");
}
