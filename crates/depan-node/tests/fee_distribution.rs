//! Integration tests for who earns a block's transaction fees, over real
//! TCP.
//!
//! The answer is the block's quorum certificate: the validators whose
//! votes made it the network's block for its round split the fees of
//! every transaction that actually committed in it, and the proposer
//! takes the round's emission plus whatever rounding crumb the split
//! couldn't divide. See `Node::commit_block_locally`.
//!
//! This replaced per-transaction fee attestations, where each approving
//! validator signed a receipt that the proposer then chose whether to
//! include -- which meant the proposer chose who got paid.

use depan_core::ChainId;

/// Any network -- these tests only need signatures bound to one.
const TEST_CHAIN: ChainId = ChainId(42);

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use depan_core::{split_fee, Block, BlockVote, Transaction};
use depan_crypto::{Address, Hash256, KeyPair, PublicKey};
use depan_node::wire::{read_message, write_message};
use depan_node::{Clock, Node, Request, Response};
use rand::RngCore;
use tokio::net::{TcpListener, TcpStream};

const GENESIS_TIME: u64 = 1_700_000_000;

/// Two handles on one key, since a [`KeyPair`] deliberately isn't
/// `Clone`: one for the node, one to sign that node's vote by hand.
fn shared_key() -> (KeyPair, KeyPair) {
    let mut seed = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut seed);
    (KeyPair::from_seed(&seed), KeyPair::from_seed(&seed))
}

fn entry(kp: &KeyPair) -> (Address, PublicKey) {
    (kp.address(), kp.public_key().clone())
}

/// Attach a quorum certificate signed by `voters`.
/// The votes vouch for the state at the block's parent as `node` has it.
async fn certify(node: &Node, mut block: Block, voters: &[&KeyPair]) -> Block {
    let hash = block.hash();
    let seal = node.seal_for(&block).await;
    block.votes = voters.iter().map(|kp| BlockVote::sign_sealed(kp, hash, seal)).collect();
    block
}

/// The moment `round` begins.
fn round_start(round: u64) -> u64 {
    GENESIS_TIME + round * 60
}

/// `count` running, fully-peered nodes that all believe it is `round`,
/// registered as validators alongside `extra` addresses that are in
/// everyone's registry but never come online.
async fn build_network(count: usize, extra: &[(Address, PublicKey)], round: u64) -> (Vec<Arc<Node>>, Clock) {
    let keypairs: Vec<KeyPair> = (0..count).map(|_| KeyPair::generate()).collect();
    let mut validators: Vec<(Address, PublicKey)> = keypairs.iter().map(entry).collect();
    validators.extend(extra.iter().cloned());

    let mut listeners = Vec::with_capacity(count);
    let mut addrs = Vec::with_capacity(count);
    for _ in 0..count {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        addrs.push(listener.local_addr().unwrap());
        listeners.push(listener);
    }

    // Late in the round, so no candidate is held back by its slot, and
    // shared, because a node only certifies a block for the round its own
    // clock says is happening.
    let clock = Clock::manual(round_start(round) + 55);
    let mut nodes = Vec::with_capacity(count);
    for (i, keypair) in keypairs.into_iter().enumerate() {
        let mut node = Node::new(keypair, TEST_CHAIN, validators.clone(), GENESIS_TIME).with_clock(clock.clone());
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

/// Poll until every node has applied `expected` blocks -- block
/// announcement is fire-and-forget, and a fixed sleep is too short under
/// load.
async fn await_chain_len(nodes: &[Arc<Node>], expected: usize) {
    for _ in 0..300 {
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

/// Run `round` until one of `nodes` proposes, and return which did.
async fn propose_round(nodes: &[Arc<Node>], round: u64) -> Address {
    for slot in 0..6 {
        for node in nodes {
            if node.run_round(round, slot).await.unwrap().is_some() {
                return node.address();
            }
        }
    }
    panic!("no node proposed round {round}");
}

async fn send_request(addr: SocketAddr, request: &Request) -> Response {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    write_message(&mut stream, request).await.unwrap();
    read_message(&mut stream).await.unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn certifying_validators_are_credited_their_exact_fee_share() {
    let round = 7u64;
    let (nodes, _clock) = build_network(3, &[], round).await;

    let sender = KeyPair::generate();
    let receiver = KeyPair::generate();
    for node in &nodes {
        node.credit_genesis(sender.address(), 1_000_000).await.unwrap();
    }

    let tx = Transaction::new_signed(&sender, TEST_CHAIN, 0, receiver.address(), 1_000, 1_800_000_000).unwrap();
    let fee = tx.body.fee;
    assert!(fee > 0);
    assert!(nodes[0].submit_transaction(tx).await.is_approved());

    let proposer = propose_round(&nodes, round).await;
    await_chain_len(&nodes, 1).await;

    // All three certified, so the fee splits three ways; the proposer
    // also takes the rounding crumb.
    let (share, remainder) = split_fee(fee, 3);
    assert!(share > 0);

    for observer in &nodes {
        for node in &nodes {
            let expected = if node.address() == proposer {
                share + remainder
            } else {
                share
            };
            assert_eq!(
                observer.balance(&node.address()).await,
                expected,
                "balance for {} as seen by {}",
                node.address(),
                observer.address()
            );
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_registered_validator_that_did_not_certify_earns_nothing() {
    // Four validators registered, three running. The absent one sits in
    // everyone's registry and in the proposer order, and still earns
    // nothing: being registered is not the same as having done the work.
    let absent = KeyPair::generate();
    let round = 7u64;
    let (nodes, _clock) = build_network(3, &[entry(&absent)], round).await;

    let sender = KeyPair::generate();
    let receiver = KeyPair::generate();
    for node in &nodes {
        node.credit_genesis(sender.address(), 1_000_000).await.unwrap();
    }

    let tx = Transaction::new_signed(&sender, TEST_CHAIN, 0, receiver.address(), 1_000, 1_800_000_000).unwrap();
    let fee = tx.body.fee;
    assert!(nodes[0].submit_transaction(tx).await.is_approved());

    propose_round(&nodes, round).await;
    await_chain_len(&nodes, 1).await;

    assert_eq!(
        nodes[0].balance(&absent.address()).await,
        0,
        "a validator that certified nothing must earn nothing"
    );

    // And every unit that left the sender arrived somewhere: the three
    // who certified hold the whole fee.
    let mut credited = 0u64;
    for node in &nodes {
        credited += nodes[0].balance(&node.address()).await;
    }
    assert_eq!(credited, fee, "every unit of the fee should have gone somewhere");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_vote_from_an_unregistered_key_earns_nothing() {
    // The block reaches a quorum on its own and carries one extra vote
    // from a key nobody registered -- a genuine signature over the right
    // block, from someone with no standing. `commit_block_locally` has to
    // re-derive who counts from its own registry rather than from the
    // list the block happens to carry.
    let (observer, observer_key) = shared_key();
    let (p1, p2) = (KeyPair::generate(), KeyPair::generate());
    let outsider = KeyPair::generate();
    let validators = vec![entry(&observer), entry(&p1), entry(&p2)];

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let node = Arc::new(
        Node::new(observer, TEST_CHAIN, validators.clone(), GENESIS_TIME)
            .with_clock(Clock::manual(round_start(5) + 55)),
    );
    let listen_node = node.clone();
    tokio::spawn(async move {
        let _ = listen_node.listen(listener).await;
    });
    tokio::time::sleep(Duration::from_millis(50)).await;

    let sender = KeyPair::generate();
    let receiver = KeyPair::generate();
    node.credit_genesis(sender.address(), 1_000_000).await.unwrap();

    let tx = Transaction::new_signed(&sender, TEST_CHAIN, 0, receiver.address(), 1_000, 1_800_000_000).unwrap();
    let fee = tx.body.fee;
    let block = certify(&node, Block::propose(&p1, TEST_CHAIN, 5, round_start(5), Hash256::ZERO, vec![tx]).unwrap(), &[&observer_key, &p1, &p2, &outsider]).await;

    let response = send_request(addr, &Request::AnnounceWholeBlock(block)).await;
    assert!(matches!(response, Response::BlockAck { accepted: true }));

    assert_eq!(
        node.balance(&outsider.address()).await,
        0,
        "an unregistered key's vote must not earn a share, genuine signature or not"
    );
    // The fee split three ways, not four.
    let (share, _) = split_fee(fee, 3);
    assert!(share > 0);
    assert_eq!(node.balance(&p2.address()).await, share);
}
