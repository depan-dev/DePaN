//! Tests that independent nodes end up on the *same* chain, and that a
//! block only ever applies where it legitimately can -- the properties
//! proposer fallback (see `proposer_fallback.rs`) makes easy to violate:
//! a slow primary and its own fallback can each produce a valid block for
//! the same round, and different nodes can hear about them in different
//! orders. See `Node::placement` for the rules these exercise.

use depan_core::ChainId;

/// Any network -- these tests only need signatures bound to one.
const TEST_CHAIN: ChainId = ChainId(42);

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use depan_consensus::select_proposer_order;
use depan_core::{founder_unlocked_after, AttendanceReport, Block, BlockVote, Transaction, COMMITTEE_INTERVAL_ROUNDS, INACTIVE_AFTER_ROUNDS, MINING_POOL};
use depan_crypto::{sha256, Address, Hash256, KeyPair, PublicKey};
use depan_node::test_dir::TempDir;
use depan_node::wire::{read_message, write_message};
use depan_node::{Node, Request, Response};
use rand::rngs::StdRng;
use rand::{RngCore, SeedableRng};
use tokio::net::{TcpListener, TcpStream};

/// Far enough in the past that every round these tests use has long since
/// elapsed -- fine for tests that only ever extend a chain.
const GENESIS_TIME: u64 = 1_700_000_000;

/// A genesis time that puts `latest_round` one round in the past: recent
/// enough that a fork there is still inside `MAX_REORG_DEPTH` and can be
/// resolved, but past enough that the per-slot timing rule for a live
/// round doesn't apply. Tests about forks need both.
fn genesis_for(latest_round: u64) -> u64 {
    now() - (latest_round + 1) * 60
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

/// Who was measured during `interval`, sorted: what a report is about.
async fn measured(node: &Node, interval: u64) -> Vec<Address> {
    node.registry().await.participants(interval)
}

/// Two handles on one key. A [`KeyPair`] deliberately isn't `Clone` --
/// private keys shouldn't be copied around casually -- but a test that
/// hands a node's own key to the node and *also* needs it to sign that
/// node's vote by hand has no other way.
fn shared_key() -> (KeyPair, KeyPair) {
    let mut seed = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut seed);
    (KeyPair::from_seed(&seed), KeyPair::from_seed(&seed))
}

/// The deterministic proposer order for `round` on `parent`, computed
/// independently of `Node` from public inputs alone (every validator
/// starting at the default 1.0 uptime score, as on a fresh chain).
fn order(round: u64, parent: Hash256, validators: &[(Address, PublicKey)]) -> Vec<Address> {
    let candidates: Vec<(Address, f64)> = validators.iter().map(|(a, _)| (*a, 1.0)).collect();
    let mut seed_input = Vec::new();
    seed_input.extend_from_slice(parent.as_bytes());
    seed_input.extend_from_slice(&round.to_be_bytes());
    let seed = sha256(&seed_input);
    let mut rng = StdRng::from_seed(*seed.as_bytes());
    select_proposer_order(&candidates, &mut rng)
}

fn rank(order: &[Address], who: &Address) -> usize {
    order.iter().position(|a| a == who).expect("in the order")
}

fn temp_dir(name: &str) -> TempDir {
    TempDir::new(&format!("node-consistency-{name}"))
}

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs()
}

/// Attach a quorum certificate signed by `voters` -- the thing a node
/// now requires before it will apply a block at all.
///
/// Live, a certificate means two thirds of the validator set saw this
/// block extend the same history (see `Node::vote_on_block`), so two
/// competing blocks for one round can only *both* carry one if a third of
/// the set signed twice. Several tests below build exactly that on
/// purpose: fork resolution is what a node falls back on when it happens,
/// so it still has to work.
///
/// The votes vouch for the state at the block's parent as `node` has it,
/// which is what every node with that parent has.
async fn certify(node: &Node, mut block: Block, voters: &[&KeyPair]) -> Block {
    let hash = block.hash();
    let seal = node.seal_for(&block).await;
    block.votes = voters.iter().map(|kp| BlockVote::sign_sealed(kp, hash, seal)).collect();
    block
}

/// Two valid blocks for the same round, one per proposer, returned as
/// `(better_ranked, worse_ranked)` -- the tie-break the network agrees on.
async fn competing_blocks(
    node: &Node,
    round: u64,
    validators: &[(Address, PublicKey)],
    voters: &[&KeyPair],
    p1: &KeyPair,
    tx_1: Transaction,
    p2: &KeyPair,
    tx_2: Transaction,
) -> (Block, Block) {
    let order = order(round, Hash256::ZERO, validators);
    let block_1 = certify(node, Block::propose(p1, TEST_CHAIN, round, 1_800_000_060, Hash256::ZERO, vec![tx_1]).unwrap(), voters).await;
    let block_2 = certify(node, Block::propose(p2, TEST_CHAIN, round, 1_800_000_061, Hash256::ZERO, vec![tx_2]).unwrap(), voters).await;
    if rank(&order, &p1.address()) < rank(&order, &p2.address()) {
        (block_1, block_2)
    } else {
        (block_2, block_1)
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn nodes_seeing_competing_blocks_in_opposite_order_converge_on_the_same_chain() {
    let genesis = genesis_for(5);
    let ((x, x_key), (y, y_key)) = (shared_key(), shared_key());
    let (p1, p2) = (KeyPair::generate(), KeyPair::generate());
    let validators = vec![entry(&x), entry(&y), entry(&p1), entry(&p2)];

    let (node_x, addr_x) = serve(Node::new(x, TEST_CHAIN, validators.clone(), genesis)).await;
    let (node_y, addr_y) = serve(Node::new(y, TEST_CHAIN, validators.clone(), genesis)).await;

    let sender = KeyPair::generate();
    let receiver = KeyPair::generate();
    for node in [&node_x, &node_y] {
        node.credit_genesis(sender.address(), 1_000_000).await.unwrap();
    }

    // Two different, both-honest validators each produced a valid block
    // for round 5 (a slow primary and its own fallback), spending the
    // same sender nonce differently.
    let tx_1 = Transaction::new_signed(&sender, TEST_CHAIN, 0, receiver.address(), 100, 1_800_000_000).unwrap();
    let tx_2 = Transaction::new_signed(&sender, TEST_CHAIN, 0, receiver.address(), 200, 1_800_000_000).unwrap();
    let amount_1 = tx_1.body.amount;
    let amount_2 = tx_2.body.amount;
    let p1_addr = p1.address();
    let (better, worse) = competing_blocks(&node_x, 5, &validators, &[&x_key, &y_key, &p1], &p1, tx_1, &p2, tx_2).await;
    let better_amount = if better.proposer() == p1_addr { amount_1 } else { amount_2 };

    // X hears the better block first, Y the worse one first.
    assert!(announce(addr_x, &better).await);
    assert!(!announce(addr_x, &worse).await, "the worse block must not displace the better one");
    assert!(announce(addr_y, &worse).await);
    // Fingerprinted here, so what follows is kept up to date rather than
    // built from scratch at the end.
    let on_the_worse_block = node_y.state_fingerprint().await;
    assert!(announce(addr_y, &better).await, "the better block must displace the worse one");

    for node in [&node_x, &node_y] {
        assert_eq!(node.chain_len().await, 1);
        assert_eq!(node.balance(&receiver.address()).await, better_amount);
        assert_eq!(node.next_nonce(&sender.address()).await, 1);
    }
    assert_eq!(
        node_x.balance(&sender.address()).await,
        node_y.balance(&sender.address()).await,
        "the replaced block's effects must be undone exactly, not approximately"
    );
    let state_y = node_y.state_fingerprint().await;
    assert_ne!(state_y, on_the_worse_block);
    assert_eq!(node_x.state_fingerprint().await, state_y, "and so must its share of the fingerprint");
    assert!(node_x.excluded_validators().await.is_empty());
    assert!(node_y.excluded_validators().await.is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_replaced_tip_stays_replaced_after_a_restart() {
    let genesis = genesis_for(5);
    let data_dir = temp_dir("replaced-tip");
    let seed = [31u8; 32];
    let observer = KeyPair::from_seed(&seed);
    let (p1, p2) = (KeyPair::generate(), KeyPair::generate());
    let validators = vec![entry(&observer), entry(&p1), entry(&p2)];

    let observer_key = KeyPair::from_seed(&seed);
    let node = Node::load(observer, TEST_CHAIN, validators.clone(), genesis, &*data_dir)
        .await
        .unwrap();
    let (node, addr) = serve(node).await;

    let sender = KeyPair::generate();
    let receiver = KeyPair::generate();
    node.credit_genesis(sender.address(), 1_000_000).await.unwrap();

    let tx_1 = Transaction::new_signed(&sender, TEST_CHAIN, 0, receiver.address(), 100, 1_800_000_000).unwrap();
    let tx_2 = Transaction::new_signed(&sender, TEST_CHAIN, 0, receiver.address(), 200, 1_800_000_000).unwrap();
    let p1_addr = p1.address();
    let (amount_1, amount_2) = (tx_1.body.amount, tx_2.body.amount);
    let (better, worse) = competing_blocks(&node, 5, &validators, &[&observer_key, &p1, &p2], &p1, tx_1, &p2, tx_2).await;
    let better_amount = if better.proposer() == p1_addr { amount_1 } else { amount_2 };

    assert!(announce(addr, &worse).await);
    assert!(announce(addr, &better).await);
    assert_eq!(node.balance(&receiver.address()).await, better_amount);
    drop(node);

    // The append-only log now holds both blocks for round 5; replaying it
    // must land on the one that stuck, not double-apply both.
    let reloaded = Node::load(KeyPair::from_seed(&seed), TEST_CHAIN, validators, genesis, &*data_dir).await.unwrap();
    assert_eq!(reloaded.chain_len().await, 1);
    assert_eq!(reloaded.balance(&receiver.address()).await, better_amount);
    assert_eq!(reloaded.next_nonce(&sender.address()).await, 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rolling_back_a_tip_puts_its_transactions_back_into_pending() {
    let genesis = genesis_for(5);
    let (observer, observer_key) = shared_key();
    let (p1, p2) = (KeyPair::generate(), KeyPair::generate());
    let validators = vec![entry(&observer), entry(&p1), entry(&p2)];
    let (node, addr) = serve(Node::new(observer, TEST_CHAIN, validators.clone(), genesis)).await;
    let voters = [&observer_key, &p1, &p2];

    let (s1, s2) = (KeyPair::generate(), KeyPair::generate());
    let receiver = KeyPair::generate();
    node.credit_genesis(s1.address(), 1_000_000).await.unwrap();
    node.credit_genesis(s2.address(), 1_000_000).await.unwrap();

    // The observer votes on s1's transaction, locking it as pending...
    let t1 = Transaction::new_signed(&s1, TEST_CHAIN, 0, receiver.address(), 100, 1_800_000_000).unwrap();
    let vote = send_request(addr, &Request::ProposeTransaction(t1.clone())).await;
    assert!(matches!(vote, Response::TransactionVote { approve: true, .. }));
    assert_eq!(node.pending_count().await, 1);

    // ...then hears the *worse*-ranked of two competing blocks, the one
    // carrying it, which commits it...
    let t2 = Transaction::new_signed(&s2, TEST_CHAIN, 0, receiver.address(), 200, 1_800_000_000).unwrap();
    let order = order(5, Hash256::ZERO, &validators);
    let (better_kp, worse_kp) = if rank(&order, &p1.address()) < rank(&order, &p2.address()) {
        (&p1, &p2)
    } else {
        (&p2, &p1)
    };
    let worse = certify(&node, Block::propose(worse_kp, TEST_CHAIN, 5, 1_800_000_060, Hash256::ZERO, vec![t1]).unwrap(), &voters).await;
    let better = certify(&node, Block::propose(better_kp, TEST_CHAIN, 5, 1_800_000_061, Hash256::ZERO, vec![t2]).unwrap(), &voters).await;

    assert!(announce(addr, &worse).await);
    assert_eq!(node.pending_count().await, 0, "t1 committed, so it's no longer pending");
    assert!(node.balance(&s1.address()).await < 1_000_000);
    assert_eq!(node.balance(&receiver.address()).await, 100);

    // ...then the better-ranked block, which doesn't include t1, replaces it.
    assert!(announce(addr, &better).await);
    assert_eq!(node.balance(&s1.address()).await, 1_000_000, "s1's payment was undone exactly");
    assert_eq!(node.next_nonce(&s1.address()).await, 0);
    assert_eq!(node.pending_count().await, 1, "t1 is pending (and locked) again, ready for the next block");
    assert_eq!(node.balance(&receiver.address()).await, 200, "only the surviving block's payment remains");
    assert_eq!(node.chain_len().await, 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_block_older_than_the_tip_cannot_be_injected_into_history() {
    let (observer, observer_key) = shared_key();
    let (p1, p2) = (KeyPair::generate(), KeyPair::generate());
    let validators = vec![entry(&observer), entry(&p1), entry(&p2)];
    let (node, addr) = serve(Node::new(observer, TEST_CHAIN, validators, GENESIS_TIME)).await;
    let voters = [&observer_key, &p1, &p2];

    let sender = KeyPair::generate();
    let receiver = KeyPair::generate();
    let tx = |n: u64| Transaction::new_signed(&sender, TEST_CHAIN, n, receiver.address(), 10, 1_800_000_000).unwrap();
    let tip = certify(&node, Block::propose(&p1, TEST_CHAIN, 10, 1_800_000_060, Hash256::ZERO, vec![tx(0)]).unwrap(), &voters).await;
    assert!(announce(addr, &tip).await);

    // Round 5 is behind the tip: it's settled history, and filling it in
    // now would pay its mining reward and reorder transactions
    // retroactively.
    let backfill = certify(&node, Block::propose(&p2, TEST_CHAIN, 5, 1_800_000_061, Hash256::ZERO, vec![tx(0)]).unwrap(), &voters).await;
    assert!(!announce(addr, &backfill).await);
    assert_eq!(node.chain_len().await, 1);
    assert_eq!(node.balance(&p2.address()).await, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_block_must_name_the_current_tip_as_its_parent() {
    let (observer, observer_key) = shared_key();
    let (p1, p2) = (KeyPair::generate(), KeyPair::generate());
    let validators = vec![entry(&observer), entry(&p1), entry(&p2)];
    let (node, addr) = serve(Node::new(observer, TEST_CHAIN, validators, GENESIS_TIME)).await;
    let voters = [&observer_key, &p1, &p2];

    let sender = KeyPair::generate();
    let receiver = KeyPair::generate();
    node.credit_genesis(sender.address(), 1_000_000).await.unwrap();
    let tx = |n: u64| Transaction::new_signed(&sender, TEST_CHAIN, n, receiver.address(), 10, 1_800_000_000).unwrap();

    let first = certify(&node, Block::propose(&p1, TEST_CHAIN, 10, 1_800_000_060, Hash256::ZERO, vec![tx(0)]).unwrap(), &voters).await;
    assert!(announce(addr, &first).await);

    // Later round, but built on nothing this node's chain contains.
    let orphan = certify(&node, Block::propose(&p2, TEST_CHAIN, 11, 1_800_000_120, Hash256::ZERO, vec![tx(1)]).unwrap(), &voters).await;
    assert!(!announce(addr, &orphan).await, "a block on the wrong parent must not apply");
    assert_eq!(node.chain_len().await, 1);

    let child = certify(&node, Block::propose(&p2, TEST_CHAIN, 11, 1_800_000_120, first.hash(), vec![tx(1)]).unwrap(), &voters).await;
    assert!(announce(addr, &child).await);
    assert_eq!(node.chain_len().await, 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_validator_cannot_propose_ahead_of_its_slot_in_the_current_round() {
    let (observer, observer_key) = shared_key();
    let proposers = [KeyPair::generate(), KeyPair::generate(), KeyPair::generate()];
    let mut validators = vec![entry(&observer)];
    validators.extend(proposers.iter().map(entry));

    // Genesis 3 seconds ago: round 0 is current, and slot 0 lasts another
    // ~7 seconds -- comfortably longer than this test.
    let (node, addr) = serve(Node::new(observer, TEST_CHAIN, validators.clone(), now() - 3)).await;
    let voters = [&observer_key, &proposers[0], &proposers[1]];

    let order = order(0, Hash256::ZERO, &validators);
    let by_rank = |r: usize| proposers.iter().find(|p| p.address() == order[r]);
    let sender = KeyPair::generate();
    let tx = Transaction::new_signed(&sender, TEST_CHAIN, 0, KeyPair::generate().address(), 10, 1_800_000_000).unwrap();

    // Some proposer is guaranteed to sit at rank 2 or 3 (the observer
    // takes at most one of four places): at slot 0 it's far too early
    // for it, even with a slot of skew tolerance.
    let too_early = (2..4).find_map(by_rank).expect("a proposer at rank 2 or 3");
    let early_block = certify(&node, Block::propose(too_early, TEST_CHAIN, 0, now(), Hash256::ZERO, vec![tx.clone()]).unwrap(), &voters).await;
    assert!(!announce(addr, &early_block).await, "a validator can't propose before its slot");

    // And some proposer sits at rank 0 or 1, which is fine right now.
    let on_time = (0..2).find_map(by_rank).expect("a proposer at rank 0 or 1");
    let on_time_block = certify(&node, Block::propose(on_time, TEST_CHAIN, 0, now(), Hash256::ZERO, vec![tx]).unwrap(), &voters).await;
    assert!(announce(addr, &on_time_block).await);
}

/// A fork resolves even once a successor has been built on the losing
/// sibling: the successor is rolled back, the better-ranked block takes
/// its place, and the transactions it carried go back to the pool.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_node_that_already_built_on_the_losing_block_still_converges() {
    let genesis = genesis_for(6);
    let (observer, observer_key) = shared_key();
    let (p1, p2, p3) = (KeyPair::generate(), KeyPair::generate(), KeyPair::generate());
    let validators = vec![entry(&observer), entry(&p1), entry(&p2), entry(&p3)];
    let (node, addr) = serve(Node::new(observer, TEST_CHAIN, validators.clone(), genesis)).await;
    let voters = [&observer_key, &p1, &p2];

    let sender = KeyPair::generate();
    let receiver = KeyPair::generate();
    node.credit_genesis(sender.address(), 1_000_000).await.unwrap();
    let tx = |n: u64, amount: u64| {
        Transaction::new_signed(&sender, TEST_CHAIN, n, receiver.address(), amount, 1_800_000_000).unwrap()
    };

    let (better, worse) = competing_blocks(&node, 5, &validators, &voters, &p1, tx(0, 100), &p2, tx(0, 200)).await;
    // The node hears the worse sibling first and builds a chain on it --
    // exactly what happens when a fallback's block arrives before the
    // slow primary's.
    assert!(announce(addr, &worse).await);
    let child = certify(&node, Block::propose(&p3, TEST_CHAIN, 6, 1_800_000_120, worse.hash(), vec![tx(1, 50)]).unwrap(), &voters).await;
    assert!(announce(addr, &child).await);
    assert_eq!(node.chain_len().await, 2);

    // Now the better-ranked sibling for round 5 turns up. Every other node
    // is on it, so this one has to get there too.
    announce(addr, &better).await;
    let tip_at_five = node.block_at(0).await.expect("a block at the fork height");
    assert_eq!(
        tip_at_five.hash(),
        better.hash(),
        "the better-ranked block for round 5 must win even after a successor was applied"
    );
}

/// Two nodes that each filled a different round reconcile: the branch
/// whose first block is for the earlier round is canonical, and the other
/// node adopts it (see `Node::beats`).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_nodes_that_filled_different_rounds_end_up_on_one_chain() {
    let genesis = genesis_for(6);
    let ((x, x_key), (y, y_key)) = (shared_key(), shared_key());
    // Three distinct proposers: the two round-6 blocks must come from
    // different validators, or one validator would be signing two blocks
    // for the same round -- which is equivocation, not a fork.
    let (p1, p2, p3) = (KeyPair::generate(), KeyPair::generate(), KeyPair::generate());
    let validators = vec![entry(&x), entry(&y), entry(&p1), entry(&p2), entry(&p3)];
    let (node_x, addr_x) = serve(Node::new(x, TEST_CHAIN, validators.clone(), genesis)).await;
    let (node_y, addr_y) = serve(Node::new(y, TEST_CHAIN, validators.clone(), genesis)).await;
    let voters = [&x_key, &y_key, &p1, &p2];

    let sender = KeyPair::generate();
    let receiver = KeyPair::generate();
    for node in [&node_x, &node_y] {
        node.credit_genesis(sender.address(), 1_000_000).await.unwrap();
    }
    let tx = |n: u64, amount: u64| {
        Transaction::new_signed(&sender, TEST_CHAIN, n, receiver.address(), amount, 1_800_000_000).unwrap()
    };

    // X saw round 5 filled and built round 6 on top of it. Y missed round
    // 5 entirely and proposed round 6 on the empty chain instead.
    let five = certify(&node_x, Block::propose(&p1, TEST_CHAIN, 5, 1_800_000_060, Hash256::ZERO, vec![tx(0, 100)]).unwrap(), &voters).await;
    let six_on_nothing = certify(&node_y, Block::propose(&p3, TEST_CHAIN, 6, 1_800_000_120, Hash256::ZERO, vec![tx(0, 300)]).unwrap(), &voters).await;

    assert!(announce(addr_x, &five).await);
    // Certified once its parent is there to vouch for.
    let six_on_five = certify(&node_x, Block::propose(&p2, TEST_CHAIN, 6, 1_800_000_120, five.hash(), vec![tx(1, 50)]).unwrap(), &voters).await;
    assert!(announce(addr_x, &six_on_five).await);
    assert!(announce(addr_y, &six_on_nothing).await);

    // Each hears the other's blocks, in both orders.
    for block in [&five, &six_on_five] {
        announce(addr_y, block).await;
    }
    announce(addr_x, &six_on_nothing).await;

    assert_eq!(
        node_x.balance(&receiver.address()).await,
        node_y.balance(&receiver.address()).await,
        "X and Y must end up on the same chain, not one each"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_replaced_tip_does_not_unlock_the_founders_hour_twice() {
    let round = 10 * COMMITTEE_INTERVAL_ROUNDS;
    let genesis = genesis_for(round);
    let ((x, x_key), (y, y_key)) = (shared_key(), shared_key());
    let (p1, p2) = (KeyPair::generate(), KeyPair::generate());
    let validators = vec![entry(&x), entry(&y), entry(&p1), entry(&p2)];
    let founder = KeyPair::generate().address();
    let node = Node::new(x, TEST_CHAIN, validators.clone(), genesis).with_founder_vesting(founder);
    let (node, addr) = serve(node).await;

    let ranking = order(round, Hash256::ZERO, &validators);
    let (better, worse) = if rank(&ranking, &p1.address()) < rank(&ranking, &p2.address()) {
        (&p1, &p2)
    } else {
        (&p2, &p1)
    };
    let timestamp = genesis + round * 60;
    let payer = KeyPair::generate();
    let first = Transaction::new_signed(&payer, TEST_CHAIN, 0, KeyPair::generate().address(), 0, timestamp).unwrap();
    let second = Transaction::new_signed(&payer, TEST_CHAIN, 0, KeyPair::generate().address(), 0, timestamp).unwrap();
    let previous = round / COMMITTEE_INTERVAL_ROUNDS - 1;
    let participants = measured(&node, previous).await;
    let reports = || -> Vec<AttendanceReport> {
        [&x_key, &y_key, &p1]
            .iter()
            .map(|member| AttendanceReport::sign(member, TEST_CHAIN, previous, &participants, &[]))
            .collect()
    };
    let unlocked = founder_unlocked_after(1) - founder_unlocked_after(0);

    // Both blocks pay the hour, so both unlock it; only one may count.
    let loser = Block::propose_with_reports(worse, TEST_CHAIN, round, timestamp, Hash256::ZERO, vec![first], Vec::new(), reports()).unwrap();
    assert!(announce(addr, &certify(&node, loser, &[&x_key, &y_key, &p1]).await).await);
    assert_eq!(node.balance(&founder).await, unlocked);
    assert_eq!(node.registry().await.paid_hours(), 1);

    let winner = Block::propose_with_reports(better, TEST_CHAIN, round, timestamp, Hash256::ZERO, vec![second], Vec::new(), reports()).unwrap();
    assert!(announce(addr, &certify(&node, winner, &[&x_key, &y_key, &p1]).await).await);
    assert_eq!(node.chain_len().await, 1);
    assert_eq!(node.balance(&founder).await, unlocked);
    assert_eq!(node.registry().await.paid_hours(), 1);

    // What it lists as earned went back and came again along with the balance.
    let (hours, _) = node.earnings_of(founder, 0).await;
    assert_eq!(hours.len(), 1);
    assert_eq!(hours[0].vesting, unlocked);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_replaced_tip_gives_back_what_it_swept() {
    let round = INACTIVE_AFTER_ROUNDS;
    let genesis = genesis_for(round);
    let ((x, x_key), (y, y_key)) = (shared_key(), shared_key());
    let (p1, p2) = (KeyPair::generate(), KeyPair::generate());
    let validators = vec![entry(&x), entry(&y), entry(&p1), entry(&p2)];
    let node = Node::new(x, TEST_CHAIN, validators.clone(), genesis);
    let (node, addr) = serve(node).await;

    let payer = KeyPair::generate();
    let dead = KeyPair::generate().address();
    node.credit_genesis(payer.address(), 1_000_000).await.unwrap();
    node.credit_genesis(dead, 12_345).await.unwrap();

    let timestamp = 1_800_000_060;
    let tx = Transaction::new_signed(&payer, TEST_CHAIN, 0, dead, 0, timestamp).unwrap();
    let other = Transaction::new_signed(&payer, TEST_CHAIN, 0, KeyPair::generate().address(), 0, timestamp).unwrap();
    let previous = round / COMMITTEE_INTERVAL_ROUNDS - 1;
    let participants = measured(&node, previous).await;
    let reports: Vec<AttendanceReport> = [&x_key, &y_key, &p1]
        .iter()
        .map(|member| AttendanceReport::sign(member, TEST_CHAIN, previous, &participants, &[]))
        .collect();

    let ranking = order(round, Hash256::ZERO, &validators);
    let (better, worse) = if rank(&ranking, &p1.address()) < rank(&ranking, &p2.address()) {
        (&p1, &p2)
    } else {
        (&p2, &p1)
    };

    // The losing block pays someone else, so the dead address stays inactive
    // and is swept. The winning one has no reports and sweeps nothing.
    let loser = Block::propose_with_reports(worse, TEST_CHAIN, round, timestamp, Hash256::ZERO, vec![other], Vec::new(), reports).unwrap();
    assert!(announce(addr, &certify(&node, loser, &[&x_key, &y_key, &p1]).await).await);
    assert_eq!(node.balance(&dead).await, 0);
    assert!(node.registry().await.mining_available() > MINING_POOL - depan_core::MINING_RATE_PER_HOUR);

    let winner = Block::propose(better, TEST_CHAIN, round, timestamp, Hash256::ZERO, vec![tx]).unwrap();
    assert!(announce(addr, &certify(&node, winner, &[&x_key, &y_key, &p1]).await).await);
    assert_eq!(node.chain_len().await, 1);
    assert_eq!(node.balance(&dead).await, 12_345);
    assert_eq!(node.registry().await.mining_available(), MINING_POOL);
    assert_eq!(node.next_nonce(&payer.address()).await, 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_replaced_tip_takes_its_registrations_with_it() {
    let genesis = genesis_for(5);
    let ((x, x_key), (y, y_key)) = (shared_key(), shared_key());
    let (p1, p2) = (KeyPair::generate(), KeyPair::generate());
    let validators = vec![entry(&x), entry(&y), entry(&p1), entry(&p2)];
    let pool = KeyPair::generate();
    let node = Node::new(x, TEST_CHAIN, validators.clone(), genesis).with_genesis_pool(pool.public_key(), "pool.example");
    let (node, addr) = serve(node).await;

    let timestamp = 1_800_000_060;
    let block_for = |proposer: &KeyPair, newcomer: &KeyPair| {
        let mut registration =
            depan_core::NodeRegistration::sign(newcomer, TEST_CHAIN, "1.2.3.4:7100".parse().unwrap(), timestamp);
        registration.attest(&pool, TEST_CHAIN);
        let block = Block::propose_with_registrations(
            proposer,
            TEST_CHAIN,
            5,
            timestamp,
            Hash256::ZERO,
            Vec::new(),
            vec![depan_core::Registration::Node(registration)],
        )
        .unwrap();
        block
    };

    // Both claim the same address, so the winner can only get on the list if
    // the loser's claim really was undone.
    let (loser_newcomer, winner_newcomer) = (KeyPair::generate(), KeyPair::generate());
    let ranking = order(5, Hash256::ZERO, &validators);
    let (better, worse) = if rank(&ranking, &p1.address()) < rank(&ranking, &p2.address()) {
        (&p1, &p2)
    } else {
        (&p2, &p1)
    };

    assert!(announce(addr, &certify(&node, block_for(worse, &loser_newcomer), &[&x_key, &y_key, &p1]).await).await);
    assert!(node.registry().await.nodes().contains_key(&loser_newcomer.address()));

    assert!(announce(addr, &certify(&node, block_for(better, &winner_newcomer), &[&x_key, &y_key, &p1]).await).await);
    let registry = node.registry().await;
    assert_eq!(node.chain_len().await, 1);
    assert_eq!(registry.nodes().len(), 1);
    assert!(registry.nodes().contains_key(&winner_newcomer.address()));
}
