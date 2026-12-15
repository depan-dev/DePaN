//! Integration tests, over real TCP, for the quorum certificate: what a
//! node requires before it applies a block, and what it will and won't
//! sign (see `Node::vote_on_block` and `depan_core::Block::has_quorum`).
//!
//! The safety argument these protect is a counting one: two quorums out
//! of one validator set always overlap, so two conflicting certified
//! blocks for a round require a third of the set to have voted twice.
//! That only holds if a node really refuses an uncertified block, really
//! checks each vote, and really votes at most once per round -- including
//! across a restart.

use depan_core::ChainId;

/// Any network -- these tests only need signatures bound to one.
const TEST_CHAIN: ChainId = ChainId(42);

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use depan_core::{Block, BlockVote, Transaction};
use depan_crypto::{Address, Hash256, KeyPair, PublicKey};
use depan_node::test_dir::TempDir;
use depan_node::skip::{SkipProof, SkipStatement, Turn};
use depan_node::wire::{read_message, write_message};
use depan_node::{Clock, Node, Request, Response};
use rand::RngCore;
use tokio::net::{TcpListener, TcpStream};

/// Far enough in the past that the round numbers below are arbitrary
/// rather than tied to the real time of day. Where a test needs a node to
/// believe a particular round is happening, it says so with a manual
/// [`Clock`] -- see [`round_start`].
const GENESIS_TIME: u64 = 1_700_000_000;
const ROUND_SECS: u64 = 60;

/// The moment `round` begins. A node's clock has to be inside a round
/// before it will certify a block for it.
fn round_start(round: u64) -> u64 {
    GENESIS_TIME + round * ROUND_SECS
}

async fn send_request(addr: SocketAddr, request: &Request) -> Response {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    write_message(&mut stream, request).await.unwrap();
    read_message(&mut stream).await.unwrap()
}

async fn announce(addr: SocketAddr, block: &Block) -> bool {
    matches!(
        send_request(addr, &Request::AnnounceWholeBlock(block.clone())).await,
        Response::BlockAck { accepted: true }
    )
}

/// A vote, or `None`: a refusal, and also a request for proof that an
/// earlier turn is dead, which is no vote either until the proof comes.
async fn ask_to_vote(addr: SocketAddr, block: &Block) -> Option<BlockVote> {
    match send_request(addr, &Request::VoteOnWholeBlock(block.clone())).await {
        Response::Vote(vote) => vote,
        Response::NeedSkipProofs(_) => None,
        other => panic!("expected a vote response, got {other:?}"),
    }
}

async fn serve(node: Node) -> (Arc<Node>, SocketAddr) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let node = Arc::new(node);
    let listen_node = node.clone();
    tokio::spawn(async move {
        let _ = listen_node.listen(listener).await;
    });
    tokio::time::sleep(Duration::from_millis(50)).await;
    (node, addr)
}

fn entry(kp: &KeyPair) -> (Address, PublicKey) {
    (kp.address(), kp.public_key().clone())
}

/// Two handles on one key. A [`KeyPair`] deliberately isn't `Clone`, but
/// a test that gives a node its own key and also signs that node's vote
/// by hand needs both.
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

fn temp_dir(name: &str) -> TempDir {
    TempDir::new(&format!("node-quorum-{name}"))
}

fn payment(sender: &KeyPair, to: Address, amount: u64, timestamp: u64) -> Transaction {
    Transaction::new_signed(sender, TEST_CHAIN, 0, to, amount, timestamp).unwrap()
}

/// A node that believes `round` is the round in progress, placed in its
/// last slot. Late on purpose: a validator won't certify a block from a
/// proposer whose slot hasn't opened yet, and these tests are about
/// certificates rather than about where a freshly generated key happens
/// to land in the proposer order.
fn node_in_round(keypair: KeyPair, validators: Vec<(Address, PublicKey)>, round: u64) -> Node {
    Node::new(keypair, TEST_CHAIN, validators, GENESIS_TIME)
        .with_clock(Clock::manual(round_start(round) + ROUND_SECS - 5))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_uncertified_block_is_not_applied_and_is_not_a_fault() {
    let (observer, observer_key) = shared_key();
    let (p1, p2) = (KeyPair::generate(), KeyPair::generate());
    let validators = vec![entry(&observer), entry(&p1), entry(&p2)];
    let (node, addr) = serve(Node::new(observer, TEST_CHAIN, validators, GENESIS_TIME)).await;

    let sender = KeyPair::generate();
    let receiver = KeyPair::generate();
    node.credit_genesis(sender.address(), 1_000_000).await.unwrap();
    let tx = payment(&sender, receiver.address(), 100, 1_800_000_000);

    // Perfectly valid in every other way: right network, eligible
    // proposer, correct signatures, sits on this node's (empty) tip.
    let bare = Block::propose(&p1, TEST_CHAIN, 5, 1_800_000_060, Hash256::ZERO, vec![tx.clone()]).unwrap();
    assert!(!announce(addr, &bare).await, "a block nobody certified must not apply");
    assert_eq!(node.chain_len().await, 0);
    assert_eq!(node.balance(&receiver.address()).await, 0);
    assert!(
        node.excluded_validators().await.is_empty(),
        "failing to gather votes is not misbehaviour -- the proposer must not be blamed for it"
    );

    // The same block, certified, is accepted -- so it really was the
    // certificate that was missing and nothing else.
    let certified = certify(&node, bare, &[&observer_key, &p1, &p2]).await;
    assert!(announce(addr, &certified).await);
    assert_eq!(node.chain_len().await, 1);
    assert_eq!(node.balance(&receiver.address()).await, 100);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_vote_short_of_a_quorum_is_not_enough() {
    // Four validators, so a quorum is 3 and "two votes" is a meaningful
    // near-miss rather than trivially small.
    let (observer, observer_key) = shared_key();
    let (p1, p2, p3) = (KeyPair::generate(), KeyPair::generate(), KeyPair::generate());
    let validators = vec![entry(&observer), entry(&p1), entry(&p2), entry(&p3)];
    let (node, addr) = serve(Node::new(observer, TEST_CHAIN, validators, GENESIS_TIME)).await;

    let sender = KeyPair::generate();
    let receiver = KeyPair::generate();
    node.credit_genesis(sender.address(), 1_000_000).await.unwrap();
    let tx = payment(&sender, receiver.address(), 100, 1_800_000_000);
    let bare = Block::propose(&p1, TEST_CHAIN, 5, 1_800_000_060, Hash256::ZERO, vec![tx]).unwrap();

    let two = certify(&node, bare.clone(), &[&observer_key, &p1]).await;
    assert!(!announce(addr, &two).await, "2 of 4 is not more than two thirds");
    assert_eq!(node.chain_len().await, 0);

    let three = certify(&node, bare, &[&observer_key, &p1, &p2]).await;
    assert!(announce(addr, &three).await, "3 of 4 is a quorum");
    assert_eq!(node.chain_len().await, 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn padded_certificates_do_not_reach_a_quorum() {
    // The cheap ways to look certified without being certified: repeat one
    // validator's vote, invent votes from keys nobody registered, and lift
    // a genuine certificate off a different block.
    let (observer, observer_key) = shared_key();
    let (p1, p2) = (KeyPair::generate(), KeyPair::generate());
    let outsider = KeyPair::generate();
    let validators = vec![entry(&observer), entry(&p1), entry(&p2)];
    let (node, addr) = serve(Node::new(observer, TEST_CHAIN, validators, GENESIS_TIME)).await;

    let sender = KeyPair::generate();
    let receiver = KeyPair::generate();
    node.credit_genesis(sender.address(), 1_000_000).await.unwrap();
    let tx = payment(&sender, receiver.address(), 100, 1_800_000_000);
    let bare = Block::propose(&p1, TEST_CHAIN, 5, 1_800_000_060, Hash256::ZERO, vec![tx]).unwrap();
    let hash = bare.hash();

    let duplicated = {
        let mut b = bare.clone();
        b.votes = vec![
            BlockVote::sign(&observer_key, hash),
            BlockVote::sign(&observer_key, hash),
            BlockVote::sign(&observer_key, hash),
        ];
        b
    };
    assert!(!announce(addr, &duplicated).await, "one validator voting three times is one vote");

    let outsiders = {
        let mut b = bare.clone();
        b.votes = vec![
            BlockVote::sign(&observer_key, hash),
            BlockVote::sign(&outsider, hash),
            BlockVote::sign(&KeyPair::generate(), hash),
        ];
        b
    };
    assert!(!announce(addr, &outsiders).await, "an unregistered key's vote must not count");

    let borrowed = {
        // A genuine, fully-certified block for the same round by the same
        // proposer -- just not this one.
        let other_tx = payment(&sender, receiver.address(), 200, 1_800_000_000);
        let other = Block::propose(&p1, TEST_CHAIN, 5, 1_800_000_061, Hash256::ZERO, vec![other_tx]).unwrap();
        let other = certify(&node, other, &[&observer_key, &p1, &p2]).await;
        let mut b = bare.clone();
        b.votes = other.votes.clone();
        b
    };
    assert!(!announce(addr, &borrowed).await, "a certificate is for one block, not for a round");

    assert_eq!(node.chain_len().await, 0);
    assert_eq!(node.balance(&receiver.address()).await, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_validator_signs_at_most_one_block_per_round() {
    let observer = KeyPair::generate();
    let (p1, p2) = (KeyPair::generate(), KeyPair::generate());
    let validators = vec![entry(&observer), entry(&p1), entry(&p2)];
    let (node, addr) = serve(node_in_round(observer, validators.clone(), 5)).await;

    let sender = KeyPair::generate();
    let receiver = KeyPair::generate();
    node.credit_genesis(sender.address(), 1_000_000).await.unwrap();

    let first = Block::propose(
        &p1,
        TEST_CHAIN,
        5,
        round_start(5),
        Hash256::ZERO,
        vec![payment(&sender, receiver.address(), 100, 1_800_000_000)],
    )
    .unwrap();
    let competing = Block::propose(
        &p2,
        TEST_CHAIN,
        5,
        round_start(5) + 1,
        Hash256::ZERO,
        vec![payment(&sender, receiver.address(), 200, 1_800_000_000)],
    )
    .unwrap();
    assert_ne!(first.hash(), competing.hash());

    let vote = ask_to_vote(addr, &first).await.expect("the first block is fine to certify");
    assert_eq!(vote.validator, node.address());
    // Vouching for the state the node has at the block's parent.
    let seal = node.seal_for(&first).await;
    assert!(vote.verify_sealed(first.hash(), seal, node_public_key(&node, &validators)).is_ok());

    assert!(
        ask_to_vote(addr, &competing).await.is_none(),
        "certifying a second, different block for round 5 is exactly the double-signing a quorum rules out"
    );
    // Being asked about the *same* block again is not double-signing, and
    // still answered -- a retried or relayed request has to work.
    assert!(ask_to_vote(addr, &first).await.is_some(), "the same block again is still one vote");
}

/// Look up a node's own public key in the registry it was given.
fn node_public_key<'a>(node: &Node, validators: &'a [(Address, PublicKey)]) -> &'a PublicKey {
    validators
        .iter()
        .find(|(a, _)| *a == node.address())
        .map(|(_, pk)| pk)
        .expect("the node is in its own registry")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_vote_already_given_is_remembered_across_a_restart() {
    // A crash between voting and committing is the one moment a node
    // could honestly forget what it signed -- and forgetting is how two
    // certificates for one round get minted.
    let data_dir = temp_dir("vote-memory");
    let seed = [77u8; 32];
    let (p1, p2) = (KeyPair::generate(), KeyPair::generate());
    let validators = vec![entry(&KeyPair::from_seed(&seed)), entry(&p1), entry(&p2)];

    let sender = KeyPair::generate();
    let receiver = KeyPair::generate();
    let first = Block::propose(
        &p1,
        TEST_CHAIN,
        5,
        round_start(5),
        Hash256::ZERO,
        vec![payment(&sender, receiver.address(), 100, 1_800_000_000)],
    )
    .unwrap();
    let competing = Block::propose(
        &p2,
        TEST_CHAIN,
        5,
        round_start(5) + 1,
        Hash256::ZERO,
        vec![payment(&sender, receiver.address(), 200, 1_800_000_000)],
    )
    .unwrap();

    {
        let node = Node::load(KeyPair::from_seed(&seed), TEST_CHAIN, validators.clone(), GENESIS_TIME, &*data_dir)
            .await
            .unwrap()
            .with_clock(Clock::manual(round_start(5) + ROUND_SECS - 5));
        let (_node, addr) = serve(node).await;
        assert!(ask_to_vote(addr, &first).await.is_some());
    }

    // The node "crashes" before ever committing that block and comes back
    // with an empty chain -- so nothing but the vote record itself can
    // stop it signing the competing block.
    let reloaded = Node::load(KeyPair::from_seed(&seed), TEST_CHAIN, validators, GENESIS_TIME, &*data_dir)
        .await
        .unwrap()
        .with_clock(Clock::manual(round_start(5) + ROUND_SECS - 5));
    assert_eq!(reloaded.chain_len().await, 0, "the restart really did lose the block");
    let (_reloaded, addr) = serve(reloaded).await;
    assert!(
        ask_to_vote(addr, &competing).await.is_none(),
        "a restart must not let a validator sign a second block for round 5"
    );
    assert!(ask_to_vote(addr, &first).await.is_some(), "the block it did vote for is still fine");
}

/// Two blocks for one round, from two proposers: the round in which the
/// votes split.
fn two_turns(p1: &KeyPair, p2: &KeyPair, sender: &KeyPair, to: Address) -> (Block, Block) {
    let first = Block::propose(p1, TEST_CHAIN, 5, round_start(5), Hash256::ZERO, vec![payment(sender, to, 100, 1_800_000_000)]).unwrap();
    let second = Block::propose(p2, TEST_CHAIN, 5, round_start(5) + 1, Hash256::ZERO, vec![payment(sender, to, 200, 1_800_000_000)]).unwrap();
    (first, second)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_vote_in_a_dead_turn_is_released_by_a_skip_proof() {
    // Three members, so a quorum is 2 and a turn is dead once 2 of them
    // say they skipped it.
    let observer = KeyPair::generate();
    let (p1, p2) = (KeyPair::generate(), KeyPair::generate());
    let validators = vec![entry(&observer), entry(&p1), entry(&p2)];
    let (node, addr) = serve(node_in_round(observer, validators, 5)).await;
    let (sender, receiver) = (KeyPair::generate(), KeyPair::generate());
    node.credit_genesis(sender.address(), 1_000_000).await.unwrap();
    let (first, second) = two_turns(&p1, &p2, &sender, receiver.address());

    assert!(ask_to_vote(addr, &first).await.is_some());
    let turns = match send_request(addr, &Request::VoteOnWholeBlock(second.clone())).await {
        Response::NeedSkipProofs(turns) => turns,
        other => panic!("expected to be asked for proof, got {other:?}"),
    };
    assert_eq!(turns.len(), 1, "exactly the turn it voted in");
    let dead = turns[0];

    // It won't say it skipped a turn it voted in.
    match send_request(addr, &Request::SkipStatements(vec![dead])).await {
        Response::Skips(statements) => assert!(statements.is_empty()),
        other => panic!("expected skip statements, got {other:?}"),
    }

    // One statement is not enough: with the observer's vote that still
    // leaves a quorum possible.
    let short = SkipProof { turn: dead, statements: vec![SkipStatement::sign(&p2, TEST_CHAIN, dead)] };
    let vote_with = |proofs: Vec<SkipProof>| {
        let second = second.clone();
        async move {
            match send_request(addr, &Request::VoteWithProofs(second, proofs)).await {
                Response::Vote(vote) => vote,
                Response::NeedSkipProofs(_) => None,
                other => panic!("expected a vote response, got {other:?}"),
            }
        }
    };
    assert!(vote_with(vec![short]).await.is_none());

    let proof = SkipProof {
        turn: dead,
        statements: vec![SkipStatement::sign(&p1, TEST_CHAIN, dead), SkipStatement::sign(&p2, TEST_CHAIN, dead)],
    };
    let vote = vote_with(vec![proof]).await.expect("its first turn is dead, so it may vote again");
    assert_eq!(vote.validator, node.address());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_member_that_skipped_a_turn_never_votes_in_it() {
    let observer = KeyPair::generate();
    let (p1, p2) = (KeyPair::generate(), KeyPair::generate());
    let validators = vec![entry(&observer), entry(&p1), entry(&p2)];
    let (node, addr) = serve(node_in_round(observer, validators, 5)).await;
    let (sender, receiver) = (KeyPair::generate(), KeyPair::generate());
    node.credit_genesis(sender.address(), 1_000_000).await.unwrap();
    let (first, _) = two_turns(&p1, &p2, &sender, receiver.address());

    // Every turn of round 5 is over by the node's clock, and it voted in
    // none of them, so it signs for each -- and is bound by that.
    let turns: Vec<Turn> = (0..3).map(|rank| Turn { round: 5, rank, parent: Hash256::ZERO }).collect();
    let statements = match send_request(addr, &Request::SkipStatements(turns.clone())).await {
        Response::Skips(statements) => statements,
        other => panic!("expected skip statements, got {other:?}"),
    };
    assert_eq!(statements.len(), 3);
    assert!(statements.iter().all(|s| s.member == node.address()));

    assert!(
        matches!(send_request(addr, &Request::VoteOnWholeBlock(first)).await, Response::Vote(None)),
        "it said it skipped that turn"
    );

    // Nor does it sign for a turn of a round that hasn't happened yet.
    let ahead = Turn { round: 6, rank: 0, parent: Hash256::ZERO };
    match send_request(addr, &Request::SkipStatements(vec![ahead])).await {
        Response::Skips(statements) => assert!(statements.is_empty()),
        other => panic!("expected skip statements, got {other:?}"),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_validator_will_not_certify_a_block_that_ignores_its_tip() {
    // The condition that makes a certificate mean "two thirds saw this
    // extend the same history", rather than merely "two thirds saw it".
    let (observer, observer_key) = shared_key();
    let (p1, p2) = (KeyPair::generate(), KeyPair::generate());
    let validators = vec![entry(&observer), entry(&p1), entry(&p2)];
    // Round 11 in progress, with round 10 already on the chain -- so
    // every block below is for a round the node agrees is happening and
    // only the parent link is under test.
    let (node, addr) = serve(node_in_round(observer, validators.clone(), 11)).await;

    let sender = KeyPair::generate();
    let receiver = KeyPair::generate();
    node.credit_genesis(sender.address(), 1_000_000).await.unwrap();
    let tx = |n: u64, amount: u64| {
        Transaction::new_signed(&sender, TEST_CHAIN, n, receiver.address(), amount, 1_800_000_000).unwrap()
    };

    let tip = certify(&node, Block::propose(&p1, TEST_CHAIN, 10, round_start(10), Hash256::ZERO, vec![tx(0, 100)]).unwrap(), &[&observer_key, &p1, &p2]).await;
    assert!(announce(addr, &tip).await);

    // The right round, on a parent this node has never seen.
    let orphan = Block::propose(&p2, TEST_CHAIN, 11, round_start(11), Hash256::ZERO, vec![tx(1, 50)]).unwrap();
    assert!(ask_to_vote(addr, &orphan).await.is_none(), "a block on another parent must not be certified");

    // The one that does extend the tip is certified.
    let successor = Block::propose(&p2, TEST_CHAIN, 11, round_start(11), tip.hash(), vec![tx(1, 50)]).unwrap();
    assert!(ask_to_vote(addr, &successor).await.is_some());
}

/// A validator certifies a block only for the round its own clock says is
/// happening. Without that, a proposer could label a block with any round
/// already elapsed above the tip -- and when a stretch of rounds went idle
/// (nothing pending, so nothing proposed, and their share of the emission
/// schedule forfeited) it could walk the tip through them one block at a
/// time, collecting a mining reward for each round nobody used.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_validator_will_not_certify_a_block_for_a_round_that_is_not_happening() {
    let observer = KeyPair::generate();
    let (p1, p2) = (KeyPair::generate(), KeyPair::generate());
    let validators = vec![entry(&observer), entry(&p1), entry(&p2)];
    // Rounds 4 through 19 went idle; it is now round 20 and the chain is
    // still empty.
    let (node, addr) = serve(node_in_round(observer, validators.clone(), 20)).await;

    let sender = KeyPair::generate();
    let receiver = KeyPair::generate();
    node.credit_genesis(sender.address(), 1_000_000).await.unwrap();
    let for_round = |round: u64| {
        Block::propose(
            &p1,
            TEST_CHAIN,
            round,
            round_start(round),
            Hash256::ZERO,
            vec![payment(&sender, receiver.address(), 100, 1_800_000_000)],
        )
        .unwrap()
    };

    // Every one of these extends the node's (empty) tip and comes from an
    // eligible proposer, so the *only* thing standing in the way is the
    // round they claim.
    for idle in [4u64, 10, 18] {
        assert!(
            ask_to_vote(addr, &for_round(idle)).await.is_none(),
            "round {idle} is over -- certifying it would pay its forfeited reward"
        );
    }
    assert!(
        ask_to_vote(addr, &for_round(25)).await.is_none(),
        "and a round that hasn't started yet is no better"
    );

    // A block stamped in a different round than the one it claims isn't
    // one to sign either, even when the round itself is right. Asked
    // *before* the good block below, so that what refuses it is the
    // timestamp rather than this node having already voted this round.
    let mislabelled = Block::propose(
        &p2,
        TEST_CHAIN,
        20,
        round_start(2),
        Hash256::ZERO,
        vec![payment(&sender, receiver.address(), 100, 1_800_000_000)],
    )
    .unwrap();
    assert!(
        ask_to_vote(addr, &mislabelled).await.is_none(),
        "the header's own timestamp has to agree with the round it claims"
    );

    // Round 20 is the one happening, so that one is certified.
    assert!(ask_to_vote(addr, &for_round(20)).await.is_some());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_round_produces_nothing_when_too_few_validators_are_reachable() {
    // The deliberate cost of all of the above: without a majority of the
    // committee reachable, the network stops rather than producing a block
    // only part of it stands behind.
    let (kp_a, kp_b, kp_c) = (KeyPair::generate(), KeyPair::generate(), KeyPair::generate());
    let (kp_d, kp_e) = (KeyPair::generate(), KeyPair::generate());
    let validators = vec![entry(&kp_a), entry(&kp_b), entry(&kp_c), entry(&kp_d), entry(&kp_e)];
    let (address_a, address_b) = (kp_a.address(), kp_b.address());

    let listener_a = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr_a = listener_a.local_addr().unwrap();
    let listener_b = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr_b = listener_b.local_addr().unwrap();

    // C, D and E are registered but never started: 2 of 5 can never be a
    // quorum.
    // A and B share a clock, so the round each drives below really is the
    // round both believe is happening -- the test has to fail for the
    // missing quorum, not for a stale round.
    let clock = Clock::manual(GENESIS_TIME);
    let mut node_a = Node::new(kp_a, TEST_CHAIN, validators.clone(), GENESIS_TIME).with_clock(clock.clone());
    node_a.set_listen_addr(addr_a);
    node_a.add_peer(address_b, addr_b);
    let node_a = Arc::new(node_a);

    let mut node_b = Node::new(kp_b, TEST_CHAIN, validators, GENESIS_TIME).with_clock(clock.clone());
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
    for node in [&node_a, &node_b] {
        node.credit_genesis(sender.address(), 1_000_000).await.unwrap();
    }
    assert!(node_a
        .submit_transaction(payment(&sender, receiver.address(), 100, 1_800_000_000))
        .await
        .is_approved());

    // Whichever of the two is picked, in whichever slot, no round fills.
    for round in 0..8u64 {
        clock.set(round_start(round));
        for slot in 0..3usize {
            for node in [&node_a, &node_b] {
                assert!(
                    node.run_round(round, slot).await.unwrap().is_none(),
                    "round {round} slot {slot} produced a block with only 2 of 5 validators reachable"
                );
            }
        }
    }
    assert_eq!(node_a.chain_len().await, 0);
    assert_eq!(node_b.chain_len().await, 0);
    assert_eq!(node_a.pending_count().await, 1, "the payment is still pending, not lost");
}

/// A block's fees and its uptime credit both go to the validators whose
/// votes certified it -- the only record of participation a proposer
/// cannot curate, since it needs more than two thirds of the set to sign
/// before its block is worth anything.
///
/// This replaced per-transaction fee attestations, where the proposer
/// chose which approvals went into the transactions it included and could
/// therefore decide who got paid and whose uptime score was starved.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn fees_and_uptime_both_follow_the_certificate() {
    let (observer, observer_key) = shared_key();
    let (p1, p2) = (KeyPair::generate(), KeyPair::generate());
    let validators = vec![entry(&observer), entry(&p1), entry(&p2)];
    let (node, addr) = serve(node_in_round(observer, validators.clone(), 5)).await;

    let sender = KeyPair::generate();
    let receiver = KeyPair::generate();
    node.credit_genesis(sender.address(), 1_000_000).await.unwrap();

    // p1 proposes; all three certify. The block carries nothing at all
    // about who approved the payment during the broadcast round -- there
    // is no such thing any more.
    let tx = payment(&sender, receiver.address(), 100_000, 1_800_000_000);
    let fee = tx.body.fee;
    assert!(fee > 0);
    let block = certify(&node, Block::propose(&p1, TEST_CHAIN, 5, round_start(5), Hash256::ZERO, vec![tx]).unwrap(), &[&observer_key, &p1, &p2]).await;
    assert!(announce(addr, &block).await);

    let (share, remainder) = depan_core::split_fee(fee, 3);
    assert!(share > 0, "the fee should be large enough to split three ways");

    for who in [&observer_key, &p1, &p2] {
        let score = node.uptime_score(&who.address()).await;
        assert!(
            score > 0.99,
            "{} certified this block and should count as up, got {score}",
            who.address()
        );
        let expected = if who.address() == p1.address() {
            // The proposer also takes the rounding crumb the split couldn't
            // divide.
            share + remainder
        } else {
            share
        };
        assert_eq!(
            node.balance(&who.address()).await,
            expected,
            "{} certified this block and should be paid its share of the fee",
            who.address()
        );
    }
}

/// The same thing over real TCP, with nobody hand-building a block: two
/// nodes, one proposes, both certify, both get paid. There is no
/// forwarding step left to lose, because there is nothing left to
/// forward -- the vote a validator has to cast anyway *is* its claim.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn certifying_a_block_is_what_earns_a_validator_its_fee_share() {
    let (kp_a, kp_b) = (KeyPair::generate(), KeyPair::generate());
    let validators = vec![entry(&kp_a), entry(&kp_b)];
    let (address_a, address_b) = (kp_a.address(), kp_b.address());

    let listener_a = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr_a = listener_a.local_addr().unwrap();
    let listener_b = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr_b = listener_b.local_addr().unwrap();

    let clock = Clock::manual(round_start(3) + ROUND_SECS - 5);
    let mut node_a = Node::new(kp_a, TEST_CHAIN, validators.clone(), GENESIS_TIME).with_clock(clock.clone());
    node_a.set_listen_addr(addr_a);
    node_a.add_peer(address_b, addr_b);
    let node_a = Arc::new(node_a);

    let mut node_b = Node::new(kp_b, TEST_CHAIN, validators.clone(), GENESIS_TIME).with_clock(clock.clone());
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
    for node in [&node_a, &node_b] {
        node.credit_genesis(sender.address(), 1_000_000).await.unwrap();
    }

    let tx = payment(&sender, receiver.address(), 100_000, 1_800_000_000);
    let fee = tx.body.fee;
    assert!(node_a.submit_transaction(tx).await.is_approved());

    let mut proposer = None;
    for slot in 0..6 {
        for node in [&node_a, &node_b] {
            if node.run_round(3, slot).await.unwrap().is_some() {
                proposer = Some(node.address());
                break;
            }
        }
        if proposer.is_some() {
            break;
        }
    }
    let proposer = proposer.expect("one of the two proposes round 3");

    for _ in 0..300 {
        if node_a.chain_len().await == 1 && node_b.chain_len().await == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    let (share, remainder) = depan_core::split_fee(fee, 2);
    assert!(share > 0);
    for who in [address_a, address_b] {
        let expected = if who == proposer { share + remainder } else { share };
        assert_eq!(
            node_a.balance(&who).await,
            expected,
            "{who} certified the block and should hold exactly its share"
        );
        assert_eq!(
            node_b.balance(&who).await,
            node_a.balance(&who).await,
            "both nodes must compute the same credits from the same block"
        );
    }
}
