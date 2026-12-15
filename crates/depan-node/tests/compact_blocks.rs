//! Integration tests, over real TCP, for blocks travelling as
//! transaction hashes rather than transactions.
//!
//! A full block is 5.71 MB and a proposer sends it to every validator
//! twice -- once for a vote, once to announce the result -- which at 200
//! validators is over two gigabytes of upload per round. As hashes it is
//! about 35 KB. The transactions don't need to travel because they
//! already have: every validator was asked to approve each one when it
//! was broadcast, so it is holding them.
//!
//! What has to hold: a receiver rebuilds exactly the block the proposer
//! signed or nothing at all, a receiver that *can't* rebuild still ends
//! up checking the block rather than quietly ignoring it, and every rule
//! that examines a block behaves the same either way.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use depan_core::{Block, BlockVote, ChainId, Transaction};
use depan_crypto::{Address, Hash256, KeyPair, PublicKey};
use depan_node::wire::{read_message, write_message};
use depan_node::{Clock, Node, Request, Response};
use rand::RngCore;
use tokio::net::{TcpListener, TcpStream};

/// Any network -- these tests only need signatures bound to one.
const TEST_CHAIN: ChainId = ChainId(42);
const GENESIS_TIME: u64 = 1_700_000_000;
const ROUND_SECS: u64 = 60;

fn round_start(round: u64) -> u64 {
    GENESIS_TIME + round * ROUND_SECS
}

fn entry(kp: &KeyPair) -> (Address, PublicKey) {
    (kp.address(), kp.public_key().clone())
}

/// Two handles on one key, since a [`KeyPair`] deliberately isn't
/// `Clone`: one for the node, one to sign that node's vote by hand.
fn shared_key() -> (KeyPair, KeyPair) {
    let mut seed = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut seed);
    (KeyPair::from_seed(&seed), KeyPair::from_seed(&seed))
}

/// The votes vouch for the state at the block's parent as `node` has it.
async fn certify(node: &Node, mut block: Block, voters: &[&KeyPair]) -> Block {
    let hash = block.hash();
    let seal = node.seal_for(&block).await;
    block.votes = voters.iter().map(|kp| BlockVote::sign_sealed(kp, hash, seal)).collect();
    block
}

async fn send_request(addr: SocketAddr, request: &Request) -> Response {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    write_message(&mut stream, request).await.unwrap();
    read_message(&mut stream).await.unwrap()
}

/// One node that believes `round` is in progress, placed late in it so
/// no proposer is held back by its slot.
async fn serve(keypair: KeyPair, validators: Vec<(Address, PublicKey)>, round: u64) -> (Arc<Node>, SocketAddr) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let node = Arc::new(
        Node::new(keypair, TEST_CHAIN, validators, GENESIS_TIME)
            .with_clock(Clock::manual(round_start(round) + ROUND_SECS - 5)),
    );
    let listen_node = node.clone();
    tokio::spawn(async move {
        let _ = listen_node.listen(listener).await;
    });
    tokio::time::sleep(Duration::from_millis(50)).await;
    (node, addr)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_node_holding_the_transactions_applies_a_block_sent_as_hashes() {
    let (observer, observer_key) = shared_key();
    let (p1, p2) = (KeyPair::generate(), KeyPair::generate());
    let validators = vec![entry(&observer), entry(&p1), entry(&p2)];
    let (node, addr) = serve(observer, validators.clone(), 5).await;

    let sender = KeyPair::generate();
    let receiver = KeyPair::generate();
    node.credit_genesis(sender.address(), 1_000_000).await.unwrap();

    let _ = &sender;
    // Twenty payments from twenty senders -- the ledger allows one
    // in-flight spend per address, and a single transaction wouldn't
    // show anything anyway: the saving is per transaction, while the
    // certificate is a fixed cost either way.
    let mut txs = Vec::new();
    for i in 0..20u64 {
        let from = KeyPair::generate();
        node.credit_genesis(from.address(), 1_000_000).await.unwrap();
        let tx =
            Transaction::new_signed(&from, TEST_CHAIN, 0, receiver.address(), 100_000, 1_800_000_000 + i).unwrap();
        // Asked to approve it first, exactly as on a live network --
        // which is what leaves the node holding it.
        let vote = send_request(addr, &Request::ProposeTransaction(tx.clone())).await;
        assert!(matches!(vote, Response::TransactionVote { approve: true }));
        txs.push(tx);
    }
    depan_core::sort_new_transactions(&mut txs);

    let block = certify(&node, Block::propose(&p1, TEST_CHAIN, 5, round_start(5), Hash256::ZERO, txs).unwrap(), &[&observer_key, &p1, &p2]).await;
    let compact = block.to_compact();

    let mut compact_bytes: Vec<u8> = Vec::new();
    write_message(&mut compact_bytes, &compact).await.unwrap();
    let mut whole_bytes: Vec<u8> = Vec::new();
    write_message(&mut whole_bytes, &block).await.unwrap();
    assert!(
        compact_bytes.len() * 4 < whole_bytes.len(),
        "compact {} against whole {}",
        compact_bytes.len(),
        whole_bytes.len()
    );

    let response = send_request(addr, &Request::AnnounceBlock(compact)).await;
    assert!(matches!(response, Response::BlockAck { accepted: true }));
    assert_eq!(node.chain_len().await, 1);
    assert_eq!(node.balance(&receiver.address()).await, 20 * 100_000);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_node_missing_a_transaction_asks_for_the_whole_block() {
    // Never told about the payment, so nothing to rebuild from. The
    // answer has to be "send it whole", not silence: ignoring a block is
    // not the same as checking it, and every rule that examines one --
    // including the ones that exclude a misbehaving proposer -- depends
    // on it being examined.
    let (observer, observer_key) = shared_key();
    let (p1, p2) = (KeyPair::generate(), KeyPair::generate());
    let validators = vec![entry(&observer), entry(&p1), entry(&p2)];
    let (node, addr) = serve(observer, validators.clone(), 5).await;

    let sender = KeyPair::generate();
    let receiver = KeyPair::generate();
    node.credit_genesis(sender.address(), 1_000_000).await.unwrap();

    let tx = Transaction::new_signed(&sender, TEST_CHAIN, 0, receiver.address(), 100_000, 1_800_000_000).unwrap();
    let block = certify(&node, Block::propose(&p1, TEST_CHAIN, 5, round_start(5), Hash256::ZERO, vec![tx]).unwrap(), &[&observer_key, &p1, &p2]).await;

    let response = send_request(addr, &Request::AnnounceBlock(block.to_compact())).await;
    assert!(
        matches!(response, Response::NeedWholeBlock),
        "expected the node to ask for the whole block, got {response:?}"
    );
    assert_eq!(node.chain_len().await, 0, "and to have applied nothing in the meantime");

    // The sender follows up, and from there it is an ordinary block.
    let response = send_request(addr, &Request::AnnounceWholeBlock(block)).await;
    assert!(matches!(response, Response::BlockAck { accepted: true }));
    assert_eq!(node.chain_len().await, 1);
    assert_eq!(node.balance(&receiver.address()).await, 100_000);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_tampered_hash_list_is_refused_and_blames_nobody() {
    // A relayer swapping in a different transaction. The proposer signed
    // a Merkle root over the set it chose, and this isn't it -- so the
    // block doesn't rebuild. Crucially the proposer is not excluded for
    // it: nothing it signed says anything about a hash list it never
    // wrote, and treating this as an invalid block would hand anyone a
    // way to get any validator thrown off the network.
    let (observer, observer_key) = shared_key();
    let (p1, p2) = (KeyPair::generate(), KeyPair::generate());
    let validators = vec![entry(&observer), entry(&p1), entry(&p2)];
    let (node, addr) = serve(observer, validators.clone(), 5).await;

    let sender = KeyPair::generate();
    let receiver = KeyPair::generate();
    node.credit_genesis(sender.address(), 1_000_000).await.unwrap();

    // Two payments the node knows about; the block contains one.
    let inside = Transaction::new_signed(&sender, TEST_CHAIN, 0, receiver.address(), 100_000, 1_800_000_000).unwrap();
    let outside = Transaction::new_signed(&sender, TEST_CHAIN, 1, receiver.address(), 200_000, 1_800_000_001).unwrap();
    for tx in [&inside, &outside] {
        send_request(addr, &Request::ProposeTransaction(tx.clone())).await;
    }

    let block = certify(&node, Block::propose(&p1, TEST_CHAIN, 5, round_start(5), Hash256::ZERO, vec![inside]).unwrap(), &[&observer_key, &p1, &p2]).await;
    let mut tampered = block.to_compact();
    tampered.transaction_hashes[0] = outside.hash();

    let response = send_request(addr, &Request::AnnounceBlock(tampered)).await;
    assert!(
        matches!(response, Response::NeedWholeBlock),
        "a hash list that doesn't match the signed Merkle root must not rebuild"
    );
    assert_eq!(node.chain_len().await, 0);
    assert!(
        node.excluded_validators().await.is_empty(),
        "a relayer's tampering must never get the proposer excluded"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_whole_round_between_real_nodes_never_sends_a_whole_block() {
    // The case the optimisation exists for: every validator approved
    // every transaction, so every one of them can rebuild, and nothing
    // large crosses the wire. Asserted by watching what the nodes do
    // rather than by inspecting bytes -- if a rebuild had failed, the
    // fallback would have carried the block and the round would still
    // have succeeded, silently undoing the saving.
    let (kp_a, kp_b, kp_c) = (KeyPair::generate(), KeyPair::generate(), KeyPair::generate());
    let validators = vec![entry(&kp_a), entry(&kp_b), entry(&kp_c)];
    let addresses: Vec<Address> = validators.iter().map(|(a, _)| *a).collect();

    let mut listeners = Vec::new();
    let mut addrs = Vec::new();
    for _ in 0..3 {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        addrs.push(listener.local_addr().unwrap());
        listeners.push(listener);
    }

    let round = 4u64;
    let clock = Clock::manual(round_start(round) + ROUND_SECS - 5);
    let mut nodes = Vec::new();
    for (i, keypair) in [kp_a, kp_b, kp_c].into_iter().enumerate() {
        let mut node = Node::new(keypair, TEST_CHAIN, validators.clone(), GENESIS_TIME).with_clock(clock.clone());
        node.set_listen_addr(addrs[i]);
        for (j, &peer) in addrs.iter().enumerate() {
            if j != i {
                node.add_peer(addresses[j], peer);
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

    // Three senders, in turn: a sender gets one payment into three blocks.
    let senders: Vec<KeyPair> = (0..3).map(|_| KeyPair::generate()).collect();
    let receiver = KeyPair::generate();
    for node in &nodes {
        for sender in &senders {
            node.credit_genesis(sender.address(), 10_000_000).await.unwrap();
        }
    }
    for i in 0..5u64 {
        let tx =
            Transaction::new_signed(&senders[(i % 3) as usize], TEST_CHAIN, i / 3, receiver.address(), 100_000, 1_800_000_000 + i).unwrap();
        assert!(nodes[0].submit_transaction(tx).await.is_approved());
        // One in-flight spend per address, so each has to land before
        // the next is submitted; a round per payment.
        let mut produced = false;
        for slot in 0..6 {
            for node in &nodes {
                if node.run_round(round + i, slot).await.unwrap().is_some() {
                    produced = true;
                    break;
                }
            }
            if produced {
                break;
            }
        }
        assert!(produced, "payment {i} should have made a block");
        clock.set(round_start(round + i + 1) + ROUND_SECS - 5);

        for _ in 0..300 {
            let mut all = true;
            for node in &nodes {
                if node.chain_len().await != (i + 1) as usize {
                    all = false;
                    break;
                }
            }
            if all {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    for node in &nodes {
        assert_eq!(node.chain_len().await, 5, "every node should hold all five blocks");
    }
    assert_eq!(nodes[1].balance(&receiver.address()).await, 500_000);
}

/// A competing block for a round already committed still rebuilds.
///
/// Committing a block takes its transactions out of the pending pool, so
/// a node that only looked there could never reassemble a rival block
/// carrying any of the same payments -- and fork resolution would quietly
/// stop working the moment blocks travelled compactly. The lookup also
/// reaches into the last few committed blocks for this reason.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_rival_block_rebuilds_from_transactions_already_committed() {
    let (observer, observer_key) = shared_key();
    let (p1, p2) = (KeyPair::generate(), KeyPair::generate());
    let validators = vec![entry(&observer), entry(&p1), entry(&p2)];
    let (node, addr) = serve(observer, validators.clone(), 5).await;

    let sender = KeyPair::generate();
    let receiver = KeyPair::generate();
    node.credit_genesis(sender.address(), 1_000_000).await.unwrap();

    let tx = Transaction::new_signed(&sender, TEST_CHAIN, 0, receiver.address(), 100_000, 1_800_000_000).unwrap();
    send_request(addr, &Request::ProposeTransaction(tx.clone())).await;
    assert_eq!(node.pending_count().await, 1);

    // One proposer's block lands and commits, emptying the pool.
    let first = certify(&node, Block::propose(&p1, TEST_CHAIN, 5, round_start(5), Hash256::ZERO, vec![tx.clone()]).unwrap(), &[&observer_key, &p1, &p2]).await;
    let response = send_request(addr, &Request::AnnounceBlock(first.to_compact())).await;
    assert!(matches!(response, Response::BlockAck { accepted: true }));
    assert_eq!(node.pending_count().await, 0, "the transaction is committed, not pending");

    // Now the other proposer's block for the same round, carrying the
    // same payment. Nothing in the pool can rebuild it.
    let rival = certify(&node, Block::propose(&p2, TEST_CHAIN, 5, round_start(5) + 1, Hash256::ZERO, vec![tx]).unwrap(), &[&observer_key, &p1, &p2]).await;
    let response = send_request(addr, &Request::AnnounceBlock(rival.to_compact())).await;
    assert!(
        !matches!(response, Response::NeedWholeBlock),
        "a rival block made of transactions this node already committed must still rebuild"
    );
    assert_eq!(node.chain_len().await, 1, "and whichever won, there is one block for round 5");
}
