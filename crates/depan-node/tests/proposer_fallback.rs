//! Integration tests, over real TCP on 127.0.0.1, for proposer fallback
//! within a round (see `Node::run_round`, `Node::current_slot`): if the
//! round's primary pick doesn't produce a block, the next candidate in
//! the same deterministic weighted order gets a turn, without any
//! coordination message between nodes.

use depan_core::ChainId;

/// Any network -- these tests only need signatures bound to one.
const TEST_CHAIN: ChainId = ChainId(42);

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use depan_consensus::select_proposer_order;
use depan_core::{Block, BlockVote, Transaction};
use depan_crypto::{sha256, Address, Hash256, KeyPair, PublicKey};
use depan_node::wire::{read_message, write_message};
use depan_node::{Clock, Node, Request, Response};
use rand::rngs::StdRng;
use rand::{RngCore, SeedableRng};
use tokio::net::{TcpListener, TcpStream};

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

/// Two handles on one key, since a [`KeyPair`] deliberately isn't
/// `Clone`: one for the node, one to sign that node's vote by hand.
fn shared_key() -> (KeyPair, KeyPair) {
    let mut seed = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut seed);
    (KeyPair::from_seed(&seed), KeyPair::from_seed(&seed))
}

/// Attach the quorum certificate a node now requires before it will apply
/// a hand-built block (see `Node::vote_on_block`). Both competing blocks
/// below get one from the same validators -- live, that could only happen
/// if those validators double-signed, which is exactly the case fork
/// resolution still has to survive.
/// The votes vouch for the state at the block's parent as `node` has it.
async fn certify(node: &Node, mut block: Block, voters: &[&KeyPair]) -> Block {
    let hash = block.hash();
    let seal = node.seal_for(&block).await;
    block.votes = voters.iter().map(|kp| BlockVote::sign_sealed(kp, hash, seal)).collect();
    block
}

async fn bind() -> (TcpListener, SocketAddr) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    (listener, addr)
}

async fn send_request(addr: SocketAddr, request: &Request) -> Response {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    write_message(&mut stream, request).await.unwrap();
    read_message(&mut stream).await.unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_offline_primarys_slot_is_skipped_and_the_fallback_candidate_proposes() {
    let keypair_a = KeyPair::generate();
    let keypair_b = KeyPair::generate();
    let keypair_c = KeyPair::generate();
    let address_a = keypair_a.address();
    let address_b = keypair_b.address();
    let address_c = keypair_c.address();
    let validators: Vec<(Address, PublicKey)> = vec![
        (address_a, keypair_a.public_key().clone()),
        (address_b, keypair_b.public_key().clone()),
        (address_c, keypair_c.public_key().clone()),
    ];

    // Independently reproduce the exact deterministic order `Node`
    // itself computes for round 0 on a fresh chain: parent hash is
    // always `Hash256::ZERO` before any block exists, and every
    // validator starts at the default 1.0 uptime score. This is the
    // whole point of the scheme being agreeable from public inputs alone
    // -- a test can compute it too, with no private access into `Node`.
    let candidates: Vec<(Address, f64)> = validators.iter().map(|(a, _)| (*a, 1.0)).collect();
    let mut seed_input = Vec::new();
    seed_input.extend_from_slice(Hash256::ZERO.as_bytes());
    seed_input.extend_from_slice(&0u64.to_be_bytes());
    let seed = sha256(&seed_input);
    let mut rng = StdRng::from_seed(*seed.as_bytes());
    let order = select_proposer_order(&candidates, &mut rng);
    let primary = order[0];
    let fallback = order[1];

    let (listener_a, addr_a) = bind().await;
    let (listener_b, addr_b) = bind().await;
    let (listener_c, addr_c) = bind().await;

    // Genesis at 0 and a shared clock at 0: this test drives round 0,
    // and a node certifies a block only for the round its clock is in.
    let clock = Clock::manual(0);
    let mut node_a = Node::new(keypair_a, TEST_CHAIN, validators.clone(), 0).with_clock(clock.clone());
    node_a.set_listen_addr(addr_a);
    node_a.add_peer(address_b, addr_b);
    node_a.add_peer(address_c, addr_c);
    let node_a = Arc::new(node_a);

    let mut node_b = Node::new(keypair_b, TEST_CHAIN, validators.clone(), 0).with_clock(clock.clone());
    node_b.set_listen_addr(addr_b);
    node_b.add_peer(address_a, addr_a);
    node_b.add_peer(address_c, addr_c);
    let node_b = Arc::new(node_b);

    let mut node_c = Node::new(keypair_c, TEST_CHAIN, validators, 0).with_clock(clock.clone());
    node_c.set_listen_addr(addr_c);
    node_c.add_peer(address_a, addr_a);
    node_c.add_peer(address_b, addr_b);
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

    let nodes: HashMap<Address, &Arc<Node>> =
        [(address_a, &node_a), (address_b, &node_b), (address_c, &node_c)].into_iter().collect();

    let sender = KeyPair::generate();
    let receiver = KeyPair::generate();
    for node in [&node_a, &node_b, &node_c] {
        node.credit_genesis(sender.address(), 1_000_000).await.unwrap();
    }
    let tx = Transaction::new_signed(&sender, TEST_CHAIN, 0, receiver.address(), 10, 1_800_000_000).unwrap();
    assert!(node_a.submit_transaction(tx).await.is_approved());
    tokio::time::sleep(Duration::from_millis(50)).await;

    // Simulate the primary being offline by simply never calling
    // `run_round` on it at slot 0 -- exactly what a real offline process
    // looks like from everyone else's point of view. Every other
    // validator correctly finds slot 0 isn't its turn either.
    for (&address, node) in &nodes {
        if address != primary {
            assert!(
                node.run_round(0, 0).await.unwrap().is_none(),
                "only the primary pick should ever match slot 0"
            );
        }
    }
    assert_eq!(node_a.chain_len().await, 0, "the round must still be unfilled after slot 0 is skipped");

    // Now the fallback slot: the next candidate in the exact same order
    // proposes, with no message ever telling it the primary missed its
    // turn -- it just independently knows, from its own clock.
    let block = nodes[&fallback]
        .run_round(0, 1)
        .await
        .unwrap()
        .expect("the fallback candidate should propose at slot 1");
    assert_eq!(block.proposer(), fallback);

    // Block announcement is fire-and-forget: poll until every node has it
    // rather than sleeping a fixed time, which is too short under load.
    for node in [&node_a, &node_b, &node_c] {
        let mut attempts = 0;
        while node.chain_len().await < 1 && attempts < 200 {
            tokio::time::sleep(Duration::from_millis(10)).await;
            attempts += 1;
        }
        assert_eq!(node.chain_len().await, 1, "the fallback's block never reached every node");
        assert_eq!(
            node.balance(&receiver.address()).await,
            10,
            "the fallback's block should have committed on every node"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_honest_proposers_for_the_same_round_resolve_by_rank_without_a_fault() {
    let (node_keypair, node_key) = shared_key();
    let proposer_a_keypair = KeyPair::generate();
    let proposer_b_keypair = KeyPair::generate();
    let validators = vec![
        (node_keypair.address(), node_keypair.public_key().clone()),
        (proposer_a_keypair.address(), proposer_a_keypair.public_key().clone()),
        (proposer_b_keypair.address(), proposer_b_keypair.public_key().clone()),
    ];

    // The order every node computes for round 5 on a fresh chain -- which
    // of the two competing blocks wins is decided by this, not by which
    // one happens to arrive first.
    let candidates: Vec<(Address, f64)> = validators.iter().map(|(a, _)| (*a, 1.0)).collect();
    let mut seed_input = Vec::new();
    seed_input.extend_from_slice(Hash256::ZERO.as_bytes());
    seed_input.extend_from_slice(&5u64.to_be_bytes());
    let mut rng = StdRng::from_seed(*sha256(&seed_input).as_bytes());
    let order = select_proposer_order(&candidates, &mut rng);
    let a_wins = order.iter().position(|x| *x == proposer_a_keypair.address())
        < order.iter().position(|x| *x == proposer_b_keypair.address());

    let (listener, addr) = bind().await;
    // Round 5 one round in the past: recent enough that the fork can still
    // be resolved (a block far enough back is settled history), past enough
    // that the per-slot timing rule for a live round doesn't apply.
    let genesis = now() - 6 * 60;
    let node = Arc::new(Node::new(node_keypair, TEST_CHAIN, validators, genesis));
    let listen_node = node.clone();
    tokio::spawn(async move {
        let _ = listen_node.listen(listener).await;
    });
    tokio::time::sleep(Duration::from_millis(50)).await;

    let sender = KeyPair::generate();
    let receiver = KeyPair::generate();
    node.credit_genesis(sender.address(), 1_000_000).await.unwrap();
    let tx_a = Transaction::new_signed(&sender, TEST_CHAIN, 0, receiver.address(), 100, 1_800_000_000).unwrap();
    let tx_b = Transaction::new_signed(&sender, TEST_CHAIN, 0, receiver.address(), 200, 1_800_000_000).unwrap();
    // Two different, both-honest validators, each independently computing
    // the same round's schedule and each producing a genuinely valid
    // block for it -- exactly what a slow primary racing its own
    // fallback looks like to an observer.
    let voters = [&node_key, &proposer_a_keypair, &proposer_b_keypair];
    let block_from_a = certify(&node, Block::propose(&proposer_a_keypair, TEST_CHAIN, 5, 1_800_000_060, Hash256::ZERO, vec![tx_a]).unwrap(), &voters).await;
    let block_from_b = certify(&node, Block::propose(&proposer_b_keypair, TEST_CHAIN, 5, 1_800_000_060, Hash256::ZERO, vec![tx_b]).unwrap(), &voters).await;
    let (first_block, second_block) = if a_wins {
        (block_from_b, block_from_a) // the loser arrives first, then the winner
    } else {
        (block_from_a, block_from_b)
    };

    let first = send_request(addr, &Request::AnnounceWholeBlock(first_block)).await;
    assert!(matches!(first, Response::BlockAck { accepted: true }));
    assert_eq!(node.chain_len().await, 1);

    // The winner displaces the loser that got there first.
    let second = send_request(addr, &Request::AnnounceWholeBlock(second_block)).await;
    assert!(matches!(second, Response::BlockAck { accepted: true }));
    assert_eq!(node.chain_len().await, 1, "still one block for round 5 -- replaced, not added");
    let expected = if a_wins { 100 } else { 200 };
    assert_eq!(node.balance(&receiver.address()).await, expected, "the higher-ranked proposer's block is the one that stuck");

    // Neither validator did anything wrong -- both honestly followed the
    // same deterministic schedule -- so this must never be recorded as a
    // Fault against either of them.
    assert!(node.excluded_validators().await.is_empty());
    assert!(!node.is_validator_excluded(&proposer_a_keypair.address()).await);
    assert!(!node.is_validator_excluded(&proposer_b_keypair.address()).await);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_round_whose_votes_split_still_ends_in_a_block() {
    // Four members, so a quorum is 3. The primary got one vote for its
    // block -- member B's -- and then went quiet. Without a way to release
    // that vote, the fallback could gather only itself and the fourth
    // member: 2, and the round would be lost. With it, the fallback proves
    // the primary's turn dead and gets B's vote too.
    let keys: Vec<KeyPair> = (0..4).map(|_| KeyPair::generate()).collect();
    let validators: Vec<(Address, PublicKey)> = keys.iter().map(|k| (k.address(), k.public_key().clone())).collect();
    let candidates: Vec<(Address, f64)> = validators.iter().map(|(a, _)| (*a, 1.0)).collect();
    let mut seed_input = Vec::new();
    seed_input.extend_from_slice(Hash256::ZERO.as_bytes());
    seed_input.extend_from_slice(&0u64.to_be_bytes());
    let order = select_proposer_order(&candidates, &mut StdRng::from_seed(*sha256(&seed_input).as_bytes()));
    let addresses: Vec<Address> = keys.iter().map(KeyPair::address).collect();
    let key_of = |address: Address| addresses.iter().position(|a| *a == address).unwrap();
    let (primary, fallback) = (order[0], order[1]);
    let others: Vec<Address> = order[2..].to_vec();

    // The primary is offline: an address nobody listens on.
    let (gone, offline_addr) = bind().await;
    drop(gone);
    let mut listeners = HashMap::new();
    let mut addrs = HashMap::new();
    for address in [fallback, others[0], others[1]] {
        let (listener, addr) = bind().await;
        listeners.insert(address, listener);
        addrs.insert(address, addr);
    }
    addrs.insert(primary, offline_addr);

    // Slot 1 of round 0: the fallback's turn.
    let clock = Clock::manual(12);
    let mut keys: Vec<Option<KeyPair>> = keys.into_iter().map(Some).collect();
    let mut nodes: HashMap<Address, Arc<Node>> = HashMap::new();
    for address in [fallback, others[0], others[1]] {
        let keypair = keys[key_of(address)].take().unwrap();
        let mut node = Node::new(keypair, TEST_CHAIN, validators.clone(), 0).with_clock(clock.clone());
        node.set_listen_addr(addrs[&address]);
        for (peer, addr) in &addrs {
            if *peer != address {
                node.add_peer(*peer, *addr);
            }
        }
        let node = Arc::new(node);
        let listener = listeners.remove(&address).unwrap();
        let serving = node.clone();
        tokio::spawn(async move {
            let _ = serving.listen(listener).await;
        });
        nodes.insert(address, node);
    }
    tokio::time::sleep(Duration::from_millis(50)).await;

    let sender = KeyPair::generate();
    let receiver = KeyPair::generate();
    for node in nodes.values() {
        node.credit_genesis(sender.address(), 1_000_000).await.unwrap();
    }
    let tx = Transaction::new_signed(&sender, TEST_CHAIN, 0, receiver.address(), 10, 1_800_000_000).unwrap();
    assert!(nodes[&fallback].submit_transaction(tx.clone()).await.is_approved());
    tokio::time::sleep(Duration::from_millis(50)).await;

    // The primary's block, and the one vote it got.
    let primary_key = keys[key_of(primary)].take().unwrap();
    let primary_block = Block::propose(&primary_key, TEST_CHAIN, 0, 1, Hash256::ZERO, vec![tx]).unwrap();
    let b = others[0];
    match send_request(addrs[&b], &Request::VoteOnWholeBlock(primary_block)).await {
        Response::Vote(Some(_)) => {}
        other => panic!("member B should have voted for the primary's block, got {other:?}"),
    }

    let block = nodes[&fallback]
        .run_round(0, 1)
        .await
        .unwrap()
        .expect("the fallback should get its quorum, B's vote included");
    assert!(block.votes.len() >= 3, "certified by {} of 4", block.votes.len());
    assert!(block.votes.iter().any(|vote| vote.validator == b), "B's vote was released and given");

    for node in nodes.values() {
        let mut attempts = 0;
        while node.chain_len().await < 1 && attempts < 200 {
            tokio::time::sleep(Duration::from_millis(10)).await;
            attempts += 1;
        }
        assert_eq!(node.balance(&receiver.address()).await, 10);
    }
}
