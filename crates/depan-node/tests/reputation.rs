//! Integration tests, over real TCP, for provable-misbehavior detection
//! and exclusion (see `depan_core::{Fault, ValidatorReputation}`).
//!
//! The "malicious validator" in these tests is never a running `Node` --
//! it's just a keypair the test signs fabricated blocks with directly,
//! standing in for a modified/malicious implementation. That's the actual
//! threat this feature answers: it doesn't matter what code produced a
//! block, only whether the result passes independent verification.

use depan_core::ChainId;

/// Any network -- these tests only need signatures bound to one.
/// An id as derived from a genesis, so blocks and proofs here carry the
/// labels such a chain uses: see `ChainId::is_from_genesis`.
const TEST_CHAIN: ChainId = ChainId(ChainId::FROM_GENESIS + 42);

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use depan_core::{Block, BlockVote, EquivocationProof, Registration, Transaction};
use depan_crypto::{Hash256, KeyPair};
use depan_node::wire::{read_message, write_message};
use depan_node::{Clock, Node, Request, Response};
use rand::RngCore;
use tokio::net::{TcpListener, TcpStream};

async fn send_request(addr: SocketAddr, request: &Request) -> Response {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    write_message(&mut stream, request).await.unwrap();
    read_message(&mut stream).await.unwrap()
}

/// Two handles on one key, since a [`KeyPair`] deliberately isn't
/// `Clone`: one for the node, one to sign that node's vote by hand.
fn shared_key() -> (KeyPair, KeyPair) {
    let mut seed = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut seed);
    (KeyPair::from_seed(&seed), KeyPair::from_seed(&seed))
}

/// Attach the quorum certificate a node requires before it will apply a
/// block (see `Node::vote_on_block`). The equivocation tests below hand
/// both of a proposer's two blocks a certificate from the same
/// validators: what's on trial there is the proposer signing twice, and
/// the certificate mustn't be what quietly stops the second block.
/// The votes vouch for the state at the block's parent as `node` has it.
async fn certify(node: &Node, mut block: Block, voters: &[&KeyPair]) -> Block {
    let hash = block.hash();
    let seal = node.seal_for(&block).await;
    block.votes = voters.iter().map(|kp| BlockVote::sign_sealed(kp, hash, seal)).collect();
    block
}

fn forged_transaction() -> Transaction {
    let real_sender = KeyPair::generate();
    let attacker = KeyPair::generate();
    let receiver = KeyPair::generate();
    let mut tx = Transaction::new_signed(&real_sender, TEST_CHAIN, 0, receiver.address(), 1_000, 1_800_000_000).unwrap();
    tx.signature = attacker.sign(&tx.body.canonical_bytes()).to_bytes();
    tx
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn equivocating_proposer_gets_excluded_and_the_second_block_rejected() {
    let (node_keypair, node_key) = shared_key();
    let malicious_keypair = KeyPair::generate();
    let validators = vec![
        (node_keypair.address(), node_keypair.public_key().clone()),
        (malicious_keypair.address(), malicious_keypair.public_key().clone()),
    ];

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let node = Arc::new(Node::new(node_keypair, TEST_CHAIN, validators, 1_700_000_000));
    let listen_node = node.clone();
    tokio::spawn(async move {
        let _ = listen_node.listen(listener).await;
    });
    tokio::time::sleep(Duration::from_millis(50)).await;

    let sender = KeyPair::generate();
    let receiver = KeyPair::generate();
    let tx_a = Transaction::new_signed(&sender, TEST_CHAIN, 0, receiver.address(), 100, 1_800_000_000).unwrap();
    let tx_b = Transaction::new_signed(&sender, TEST_CHAIN, 0, receiver.address(), 200, 1_800_000_000).unwrap();
    let voters = [&node_key, &malicious_keypair];
    let block_a = certify(&node, Block::propose(&malicious_keypair, TEST_CHAIN, 5, 1_800_000_060, Hash256::ZERO, vec![tx_a]).unwrap(), &voters).await;
    let block_b = certify(&node, Block::propose(&malicious_keypair, TEST_CHAIN, 5, 1_800_000_060, Hash256::ZERO, vec![tx_b]).unwrap(), &voters).await;

    let response = send_request(addr, &Request::AnnounceWholeBlock(block_a)).await;
    assert!(matches!(response, Response::BlockAck { accepted: true }));
    assert_eq!(node.chain_len().await, 1);
    assert!(!node.is_validator_excluded(&malicious_keypair.address()).await);

    let response = send_request(addr, &Request::AnnounceWholeBlock(block_b)).await;
    assert!(matches!(response, Response::BlockAck { accepted: false }));
    assert_eq!(node.chain_len().await, 1, "the equivocating block must not be committed");
    assert!(node.is_validator_excluded(&malicious_keypair.address()).await);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn relaying_the_same_block_twice_is_not_equivocation() {
    let (node_keypair, node_key) = shared_key();
    let proposer_keypair = KeyPair::generate();
    let validators = vec![
        (node_keypair.address(), node_keypair.public_key().clone()),
        (proposer_keypair.address(), proposer_keypair.public_key().clone()),
    ];

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let node = Arc::new(Node::new(node_keypair, TEST_CHAIN, validators, 1_700_000_000));
    let listen_node = node.clone();
    tokio::spawn(async move {
        let _ = listen_node.listen(listener).await;
    });
    tokio::time::sleep(Duration::from_millis(50)).await;

    let sender = KeyPair::generate();
    let receiver = KeyPair::generate();
    let tx = Transaction::new_signed(&sender, TEST_CHAIN, 0, receiver.address(), 100, 1_800_000_000).unwrap();
    let block = certify(&node, Block::propose(&proposer_keypair, TEST_CHAIN, 2, 1_800_000_060, Hash256::ZERO, vec![tx]).unwrap(), &[&node_key, &proposer_keypair]).await;

    let first = send_request(addr, &Request::AnnounceWholeBlock(block.clone())).await;
    assert!(matches!(first, Response::BlockAck { accepted: true }));
    let second = send_request(addr, &Request::AnnounceWholeBlock(block)).await;
    assert!(matches!(second, Response::BlockAck { accepted: false }), "already applied, but not a fault");
    assert!(!node.is_validator_excluded(&proposer_keypair.address()).await);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn proposer_of_a_structurally_invalid_block_gets_excluded() {
    let node_keypair = KeyPair::generate();
    let malicious_keypair = KeyPair::generate();
    let validators = vec![
        (node_keypair.address(), node_keypair.public_key().clone()),
        (malicious_keypair.address(), malicious_keypair.public_key().clone()),
    ];

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let node = Arc::new(Node::new(node_keypair, TEST_CHAIN, validators, 1_700_000_000));
    let listen_node = node.clone();
    tokio::spawn(async move {
        let _ = listen_node.listen(listener).await;
    });
    tokio::time::sleep(Duration::from_millis(50)).await;

    let bad_block = Block::propose(&malicious_keypair, TEST_CHAIN, node.current_round(), 1_800_000_180, Hash256::ZERO, vec![forged_transaction()]).unwrap();

    let response = send_request(addr, &Request::AnnounceWholeBlock(bad_block)).await;
    assert!(matches!(response, Response::BlockAck { accepted: false }));
    assert_eq!(node.chain_len().await, 0);
    assert!(node.is_validator_excluded(&malicious_keypair.address()).await);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn excluded_validator_is_skipped_in_proposer_selection() {
    // Four validators, because a block now needs a quorum: the accused one
    // plus three that can actually certify what the proposer builds. The
    // quorum is measured against the *registered* set, not the
    // not-excluded one -- nodes can briefly disagree about who is
    // excluded, and a threshold they compute differently would have them
    // disagreeing about whether a block is certified at all.
    let malicious_keypair = KeyPair::generate();
    let malicious_address = malicious_keypair.address();
    let (proposer_keypair, helper_a, helper_b) = (KeyPair::generate(), KeyPair::generate(), KeyPair::generate());
    let node_address = proposer_keypair.address();
    let entry = |kp: &KeyPair| (kp.address(), kp.public_key().clone());
    let validators = vec![
        entry(&proposer_keypair),
        entry(&helper_a),
        entry(&helper_b),
        (malicious_address, malicious_keypair.public_key().clone()),
    ];

    let mut listeners = Vec::new();
    for _ in 0..3 {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        listeners.push((listener, addr));
    }
    let addrs: Vec<SocketAddr> = listeners.iter().map(|(_, a)| *a).collect();

    // One clock for the three of them, placed late in each round so no
    // candidate is held back by its slot: a node certifies a block only
    // for the round its own clock says is happening.
    let genesis_time = 1_700_000_000;
    let clock = Clock::manual(genesis_time);
    let mut nodes = Vec::new();
    for (index, keypair) in [proposer_keypair, helper_a, helper_b].into_iter().enumerate() {
        let mut n = Node::new(keypair, TEST_CHAIN, validators.clone(), genesis_time).with_clock(clock.clone());
        n.set_listen_addr(addrs[index]);
        for (other, other_addr) in validators.iter().zip(addrs.iter()) {
            if other.0 != n.address() {
                n.add_peer(other.0, *other_addr);
            }
        }
        nodes.push(Arc::new(n));
    }
    for (node, (listener, _)) in nodes.iter().zip(listeners) {
        let node = node.clone();
        tokio::spawn(async move {
            let _ = node.listen(listener).await;
        });
    }
    tokio::time::sleep(Duration::from_millis(50)).await;
    let node = nodes[0].clone();
    let addr = addrs[0];

    // The invalid block goes to the proposing node, which excludes its
    // author and broadcasts the evidence -- so its peers exclude it too,
    // and every node computes the same candidate set.
    let bad_block = Block::propose(&malicious_keypair, TEST_CHAIN, 0, 1_800_000_000, Hash256::ZERO, vec![forged_transaction()]).unwrap();
    send_request(addr, &Request::AnnounceWholeBlock(bad_block)).await;
    assert!(node.is_validator_excluded(&malicious_address).await);

    // The malicious validator stays in the order -- the order decides which
    // blocks are valid, so it must not depend on what one node has heard --
    // but it isn't running, and the nodes holding the proof would not vote
    // for it anyway. A round it heads passes to the next in line, like an
    // offline member's: every round here still has to produce a block, from
    // one of the three that are left.
    let receiver = KeyPair::generate();
    let mut proposed = 0;
    for round in 1..11u64 {
        clock.set(genesis_time + round * 60 + 55);
        let sender = KeyPair::generate();
        for n in &nodes {
            n.credit_genesis(sender.address(), 1_000_000).await.unwrap();
        }
        let tx = Transaction::new_signed(&sender, TEST_CHAIN, 0, receiver.address(), 10, 1_800_000_000 + round).unwrap();
        node.submit_transaction(tx).await;

        // Whichever of the three comes first in this round's order proposes
        // it: at slot 0, or at slot 1 when the excluded one heads the order.
        let mut block = None;
        'slots: for slot in 0..4 {
            for n in &nodes {
                if let Some(b) = n.run_round(round, slot).await.unwrap() {
                    block = Some(b);
                    break 'slots;
                }
            }
        }
        let block = block.expect("one of the three remaining validators must propose");
        assert_ne!(block.proposer(), malicious_address, "an excluded validator must never propose");
        proposed += 1;

        // Block announcement is fire-and-forget. A validator won't certify
        // a block that doesn't extend its own tip, so the next round can
        // only be proposed once everyone has caught up -- live, the 60
        // seconds between rounds cover this; here the rounds run
        // back-to-back, so wait for it explicitly.
        for _ in 0..200 {
            let mut lengths = Vec::new();
            for n in &nodes {
                lengths.push(n.chain_len().await);
            }
            if lengths.iter().all(|&l| l == proposed) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }
    assert_eq!(proposed, 10, "every round must produce a block");
    assert_eq!(node.address(), node_address);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn fault_detected_by_one_node_propagates_to_its_peers() {
    let node_a_keypair = KeyPair::generate();
    let node_b_keypair = KeyPair::generate();
    let malicious_keypair = KeyPair::generate();
    let validators = vec![
        (node_a_keypair.address(), node_a_keypair.public_key().clone()),
        (node_b_keypair.address(), node_b_keypair.public_key().clone()),
        (malicious_keypair.address(), malicious_keypair.public_key().clone()),
    ];

    let listener_a = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr_a = listener_a.local_addr().unwrap();
    let listener_b = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr_b = listener_b.local_addr().unwrap();

    let address_a = validators[0].0;
    let address_b = validators[1].0;

    let mut node_a = Node::new(node_a_keypair, TEST_CHAIN, validators.clone(), 1_700_000_000);
    node_a.set_listen_addr(addr_a);
    node_a.add_peer(address_b, addr_b);
    let node_a = Arc::new(node_a);

    let mut node_b = Node::new(node_b_keypair, TEST_CHAIN, validators, 1_700_000_000);
    node_b.set_listen_addr(addr_b);
    node_b.add_peer(address_a, addr_a);
    let node_b = Arc::new(node_b);

    for (node, listener) in [(node_a.clone(), listener_a), (node_b.clone(), listener_b)] {
        tokio::spawn(async move {
            let _ = node.listen(listener).await;
        });
    }
    tokio::time::sleep(Duration::from_millis(50)).await;

    // The invalid block is sent ONLY to node A -- node B never sees it
    // directly.
    let bad_block = Block::propose(&malicious_keypair, TEST_CHAIN, node_a.current_round(), 1_800_000_000, Hash256::ZERO, vec![forged_transaction()]).unwrap();
    send_request(addr_a, &Request::AnnounceWholeBlock(bad_block)).await;
    assert!(node_a.is_validator_excluded(&malicious_keypair.address()).await);

    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(
        node_b.is_validator_excluded(&malicious_keypair.address()).await,
        "fault should have propagated from A to B via ReportFault"
    );
}

/// Seen by one node, proof of equivocation goes to the committee as a
/// registration, and once a block carries it the chain holds it: the list
/// says so for every node that applies that block, not only the one that saw.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_equivocation_goes_on_record_with_the_next_block() {
    let (node_keypair, node_key) = shared_key();
    let malicious_keypair = KeyPair::generate();
    let validators = vec![
        (node_keypair.address(), node_keypair.public_key().clone()),
        (malicious_keypair.address(), malicious_keypair.public_key().clone()),
    ];

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let node = Arc::new(Node::new(node_keypair, TEST_CHAIN, validators, 1_700_000_000));
    let listen_node = node.clone();
    tokio::spawn(async move {
        let _ = listen_node.listen(listener).await;
    });
    tokio::time::sleep(Duration::from_millis(50)).await;

    let sender = KeyPair::generate();
    let receiver = KeyPair::generate();
    let tx_a = Transaction::new_signed(&sender, TEST_CHAIN, 0, receiver.address(), 100, 1_800_000_000).unwrap();
    let tx_b = Transaction::new_signed(&sender, TEST_CHAIN, 0, receiver.address(), 200, 1_800_000_000).unwrap();
    let voters = [&node_key, &malicious_keypair];
    let block_a = certify(&node, Block::propose(&malicious_keypair, TEST_CHAIN, 5, 1_800_000_060, Hash256::ZERO, vec![tx_a]).unwrap(), &voters).await;
    let block_b = Block::propose(&malicious_keypair, TEST_CHAIN, 5, 1_800_000_060, Hash256::ZERO, vec![tx_b]).unwrap();

    send_request(addr, &Request::AnnounceWholeBlock(block_a.clone())).await;
    assert_eq!(node.pending_registrations().await, 0);
    send_request(addr, &Request::AnnounceWholeBlock(block_b.clone())).await;
    assert!(node.is_validator_excluded(&malicious_keypair.address()).await);
    assert_eq!(node.pending_registrations().await, 1, "the proof waits for a block");
    assert!(!node.registry().await.is_penalised(&malicious_keypair.address()), "and is not on record before one");

    let proof = EquivocationProof::from_blocks(malicious_keypair.public_key(), &block_a, &block_b, TEST_CHAIN).unwrap();
    let carrier = Block::propose_with_registrations(
        &node_key,
        TEST_CHAIN,
        6,
        1_800_000_120,
        block_a.hash(),
        Vec::new(),
        vec![Registration::Equivocation(proof)],
    )
    .unwrap();
    let carrier = certify(&node, carrier, &voters).await;
    let response = send_request(addr, &Request::AnnounceWholeBlock(carrier)).await;
    assert!(matches!(response, Response::BlockAck { accepted: true }));

    assert!(node.registry().await.is_penalised(&malicious_keypair.address()), "the chain holds it now");
    assert_eq!(node.pending_registrations().await, 0, "and it waits no more");
}
