//! Integration tests, over real TCP on 127.0.0.1, for the two features
//! built on top of the base P2P layer (see `multi_node.rs`):
//! catch-up sync for a node that missed a live block, and a light wallet
//! that holds no ledger of its own.

use depan_core::ChainId;

/// Any network -- these tests only need signatures bound to one.
const TEST_CHAIN: ChainId = ChainId(42);

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use depan_crypto::{Address, KeyPair, PublicKey};
use depan_node::{Clock, LightWallet, Node};
use tokio::net::TcpListener;

async fn bind(count: usize) -> Vec<(TcpListener, SocketAddr)> {
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        out.push((listener, addr));
    }
    out
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_node_that_missed_a_live_block_catches_up_via_sync() {
    // Four validators, so the three that stay online are still a quorum
    // (a block needs more than two thirds of the registered set to certify
    // it). With three, one node going offline would stop the network
    // producing anything -- which is the intended trade, but not what this
    // test is about.
    let keypairs: Vec<KeyPair> = (0..4).map(|_| KeyPair::generate()).collect();
    let validators: Vec<(Address, PublicKey)> = keypairs
        .iter()
        .map(|kp| (kp.address(), kp.public_key().clone()))
        .collect();

    let bound = bind(4).await;
    let addrs: Vec<SocketAddr> = bound.iter().map(|(_, a)| *a).collect();
    // One clock for the network, moved into each round before it is
    // driven: a node certifies a block only for the round it believes is
    // happening. Late in the round, so no candidate is held back by its
    // slot.
    let clock = Clock::manual(0);

    let mut nodes = Vec::with_capacity(4);
    for (i, keypair) in keypairs.into_iter().enumerate() {
        let mut node = Node::new(keypair, TEST_CHAIN, validators.clone(), 0).with_clock(clock.clone());
        node.set_listen_addr(addrs[i]);
        for (j, &peer_addr) in addrs.iter().enumerate() {
            if j != i {
                node.add_peer(validators[j].0, peer_addr);
            }
        }
        nodes.push(Arc::new(node));
    }
    let (node_a, node_b, node_c, node_d) = (nodes[0].clone(), nodes[1].clone(), nodes[2].clone(), nodes[3].clone());

    // Only A, C and D start listening -- B represents a node that's
    // configured (it's in everyone's peer list) but not yet online, e.g.
    // still starting up, or was disconnected.
    let mut listeners = bound.into_iter().map(|(l, _)| l);
    let listener_a = listeners.next().unwrap();
    let listener_b_unused = listeners.next().unwrap(); // deliberately not served
    let listener_c = listeners.next().unwrap();
    let listener_d = listeners.next().unwrap();
    // Drop it now (rather than binding+never-serving for the rest of the
    // fn), so connecting to B is refused rather than left waiting.
    drop(listener_b_unused);

    for (node, listener) in [
        (node_a.clone(), listener_a),
        (node_c.clone(), listener_c),
        (node_d.clone(), listener_d),
    ] {
        tokio::spawn(async move {
            let _ = node.listen(listener).await;
        });
    }
    tokio::time::sleep(Duration::from_millis(50)).await;

    let sender = KeyPair::generate();
    let receiver = KeyPair::generate();
    for node in [&node_a, &node_b, &node_c, &node_d] {
        node.credit_genesis(sender.address(), 1_000_000).await.unwrap();
    }

    let tx = depan_core::Transaction::new_signed(&sender, TEST_CHAIN, 0, receiver.address(), 1_000, 1_800_000_000).unwrap();
    // node_a's peer list includes B (unreachable) and C/D (listening):
    // B offline just means it never responds, so it's left out of the
    // tally entirely and consensus still carries.
    let outcome = node_a.submit_transaction(tx).await;
    assert!(outcome.is_approved(), "expected approval without B, got {outcome:?}");

    // Try rounds until whichever of A, C or D is deterministically
    // selected proposes the block; B is never listening so if B is ever
    // selected that round just produces nothing and we retry.
    let mut produced = false;
    for round in 0..8 {
        for node in [&node_a, &node_c, &node_d] {
            clock.set(round * 60 + 55);
            if node.run_round(round, 0).await.unwrap().is_some() {
                produced = true;
            }
        }
        if produced {
            break;
        }
    }
    assert!(produced, "expected A, C or D to propose a block within 8 rounds");
    tokio::time::sleep(Duration::from_millis(100)).await;

    assert_eq!(node_a.chain_len().await, 1);
    assert_eq!(node_c.chain_len().await, 1);
    assert_eq!(node_d.chain_len().await, 1);
    // B missed the live announcement entirely: the others tried to reach
    // it, but it had no listener running.
    assert_eq!(node_b.chain_len().await, 0);

    // B "comes online" now -- on a port the others don't know. On its old
    // one, a connection the proposer started while B was offline can still
    // be retrying (Windows tries a refused connect again for about two
    // seconds) and would hand B the block live, leaving the sync nothing
    // to do. Syncing is B asking the others, which needs none of them to
    // know where B listens.
    let listener_b = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let listen_node_b = node_b.clone();
    tokio::spawn(async move {
        let _ = listen_node_b.listen(listener_b).await;
    });
    tokio::time::sleep(Duration::from_millis(50)).await;

    let applied = node_b.sync_with_peers().await;
    assert_eq!(applied, 1);
    assert_eq!(node_b.chain_len().await, 1);
    assert_eq!(node_b.balance(&receiver.address()).await, node_a.balance(&receiver.address()).await);
    assert_eq!(
        node_b.next_nonce(&sender.address()).await,
        node_a.next_nonce(&sender.address()).await
    );

    // Syncing again with nothing new to fetch is a no-op.
    assert_eq!(node_b.sync_with_peers().await, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn light_wallet_queries_balance_and_sends_without_its_own_ledger() {
    let keypair_a = KeyPair::generate();
    let keypair_b = KeyPair::generate();
    let validators: Vec<(Address, PublicKey)> = vec![
        (keypair_a.address(), keypair_a.public_key().clone()),
        (keypair_b.address(), keypair_b.public_key().clone()),
    ];

    let bound = bind(2).await;
    let addr_a = bound[0].1;
    let addr_b = bound[1].1;
    let clock = Clock::manual(0);

    let mut node_a = Node::new(keypair_a, TEST_CHAIN, validators.clone(), 0).with_clock(clock.clone());
    node_a.set_listen_addr(addr_a);
    node_a.add_peer(validators[1].0, addr_b);
    let node_a = Arc::new(node_a);

    let mut node_b = Node::new(keypair_b, TEST_CHAIN, validators.clone(), 0).with_clock(clock.clone());
    node_b.set_listen_addr(addr_b);
    node_b.add_peer(validators[0].0, addr_a);
    let node_b = Arc::new(node_b);

    let mut listeners = bound.into_iter().map(|(l, _)| l);
    for (node, listener) in [(node_a.clone(), listeners.next().unwrap()), (node_b.clone(), listeners.next().unwrap())] {
        tokio::spawn(async move {
            let _ = node.listen(listener).await;
        });
    }
    tokio::time::sleep(Duration::from_millis(50)).await;

    let light = LightWallet::new(KeyPair::generate(), TEST_CHAIN, vec![addr_a, addr_b]);
    let receiver = KeyPair::generate();

    // Genesis-credit the light wallet's address on every full node --
    // matches how any sender's starting balance must be agreed network-
    // wide, whether they run a full node or just a wallet.
    node_a.credit_genesis(light.address(), 1_000_000).await.unwrap();
    node_b.credit_genesis(light.address(), 1_000_000).await.unwrap();

    let (balance, nonce) = light.fetch_account().await.unwrap();
    assert_eq!(balance, 1_000_000);
    assert_eq!(nonce, 0);

    let outcome = light.send(receiver.address(), 2_500).await.unwrap();
    assert!(outcome.is_approved());

    let mut produced = false;
    for round in 0..8 {
        for node in [&node_a, &node_b] {
            clock.set(round * 60 + 55);
            if node.run_round(round, 0).await.unwrap().is_some() {
                produced = true;
            }
        }
        if produced {
            break;
        }
    }
    assert!(produced);
    tokio::time::sleep(Duration::from_millis(100)).await;

    assert_eq!(node_a.balance(&receiver.address()).await, 2_500);
    assert_eq!(node_b.balance(&receiver.address()).await, 2_500);

    // The light wallet re-queries rather than tracking state itself, so
    // its next fetch reflects the debit + fee already applied by the
    // network.
    let (balance_after, nonce_after) = light.fetch_account().await.unwrap();
    assert!(balance_after < 1_000_000 - 2_500, "fee should also have been deducted");
    assert_eq!(nonce_after, 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn light_wallet_send_delivers_fee_attestations_before_returning() {
    // `LightWallet::submit_transaction` awaits its fee-attestation
    // forwards rather than firing them and forgetting, specifically so a
    // one-shot CLI invocation (`depan-node wallet ... send`) can't exit
    // before they land -- unlike `Node`, a light wallet's process doesn't
    // stick around afterward to let a background task finish on its own.
    // Asserting a real fee share landed on *both* validators immediately
    // after `send` returns, with no extra sleep in between, is exactly
    // the guarantee that matters: if the forwards were still in flight,
    // whichever validator didn't happen to propose would show zero.
    let keypair_a = KeyPair::generate();
    let keypair_b = KeyPair::generate();
    let validators: Vec<(Address, PublicKey)> = vec![
        (keypair_a.address(), keypair_a.public_key().clone()),
        (keypair_b.address(), keypair_b.public_key().clone()),
    ];

    let bound = bind(2).await;
    let addr_a = bound[0].1;
    let addr_b = bound[1].1;
    let clock = Clock::manual(0);

    let mut node_a = Node::new(keypair_a, TEST_CHAIN, validators.clone(), 0).with_clock(clock.clone());
    node_a.set_listen_addr(addr_a);
    node_a.add_peer(validators[1].0, addr_b);
    let node_a = Arc::new(node_a);

    let mut node_b = Node::new(keypair_b, TEST_CHAIN, validators.clone(), 0).with_clock(clock.clone());
    node_b.set_listen_addr(addr_b);
    node_b.add_peer(validators[0].0, addr_a);
    let node_b = Arc::new(node_b);

    let mut listeners = bound.into_iter().map(|(l, _)| l);
    for (node, listener) in [(node_a.clone(), listeners.next().unwrap()), (node_b.clone(), listeners.next().unwrap())] {
        tokio::spawn(async move {
            let _ = node.listen(listener).await;
        });
    }
    tokio::time::sleep(Duration::from_millis(50)).await;

    let light = LightWallet::new(KeyPair::generate(), TEST_CHAIN, vec![addr_a, addr_b]);
    let receiver = KeyPair::generate();
    node_a.credit_genesis(light.address(), 1_000_000).await.unwrap();
    node_b.credit_genesis(light.address(), 1_000_000).await.unwrap();

    let outcome = light.send(receiver.address(), 2_500).await.unwrap();
    assert!(outcome.is_approved());
    // Deliberately no sleep here -- `send` having returned must already
    // mean the forwards landed.

    let mut proposer = None;
    for round in 0..8u64 {
        for node in [&node_a, &node_b] {
            clock.set(round * 60 + 55);
            if node.run_round(round, 0).await.unwrap().is_some() {
                proposer = Some(node.address());
            }
        }
        if proposer.is_some() {
            break;
        }
    }
    let proposer = proposer.expect("expected a block within 8 rounds");
    tokio::time::sleep(Duration::from_millis(50)).await;

    for observer in [&node_a, &node_b] {
        for node in [&node_a, &node_b] {
            let balance = observer.balance(&node.address()).await;
            assert!(
                balance > 0,
                "{} should have earned a fee share (or mining reward, if proposer) with no sleep after send() returned, got 0",
                if node.address() == proposer { "the proposer" } else { "the non-proposing validator" }
            );
        }
    }
}

/// Peers that take the connection and then say nothing -- a node that hangs,
/// or a firewall that holds on to it -- cost one wait together, not one each.
/// Sync runs in the same loop that proposes, so asking them in turn would
/// have this node miss its own turn.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn silent_peers_are_waited_for_together_not_one_after_another() {
    let keypairs: Vec<KeyPair> = (0..4).map(|_| KeyPair::generate()).collect();
    let validators: Vec<(Address, PublicKey)> = keypairs.iter().map(|kp| (kp.address(), kp.public_key().clone())).collect();
    // Bound but never served: the handshake completes, no answer ever comes.
    let silent = bind(3).await;

    let mut node = Node::new(keypairs.into_iter().next().unwrap(), TEST_CHAIN, validators.clone(), 0).with_clock(Clock::manual(0));
    for (i, (_, addr)) in silent.iter().enumerate() {
        node.add_peer(validators[i + 1].0, *addr);
    }

    let started = std::time::Instant::now();
    assert_eq!(node.sync_with_peers().await, 0);
    let took = started.elapsed();
    assert!(took < Duration::from_secs(6), "three silent peers took {took:?}: asked one after the other");
    drop(silent);
}
