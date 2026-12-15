//! What keeps one sender from filling the chain: at most one transaction
//! per sender in any three consecutive rounds (`SENDER_SPACING_ROUNDS`),
//! and when more wait than a block holds, the highest fees first.

use depan_core::{ChainId, Transaction};
use depan_crypto::{Address, KeyPair, PublicKey};
use depan_node::{Clock, Node, SENDER_SPACING_ROUNDS};

const TEST_CHAIN: ChainId = ChainId(42);
const GENESIS_TIME: u64 = 1_700_000_000;

fn round_start(round: u64) -> u64 {
    GENESIS_TIME + round * 60
}

/// The network's only validator, so its own vote is a quorum.
fn solo_node(clock: &Clock) -> Node {
    let keypair = KeyPair::generate();
    let validators: Vec<(Address, PublicKey)> = vec![(keypair.address(), keypair.public_key().clone())];
    Node::new(keypair, TEST_CHAIN, validators, GENESIS_TIME).with_clock(clock.clone())
}

async fn funded(node: &Node) -> KeyPair {
    let sender = KeyPair::generate();
    node.credit_genesis(sender.address(), 1_000_000_000).await.unwrap();
    sender
}

fn pay(sender: &KeyPair, nonce: u64, amount: u64, round: u64) -> Transaction {
    Transaction::new_signed(sender, TEST_CHAIN, nonce, KeyPair::generate().address(), amount, round_start(round) + 1).unwrap()
}

/// Make a block in `round`, with a payment of a fresh sender so there is
/// one, and return who sent what is in it.
async fn block_in(node: &Node, clock: &Clock, round: u64) -> Vec<Address> {
    clock.set(round_start(round) + 5);
    let filler = funded(node).await;
    node.submit_transaction(pay(&filler, 0, 1_000, round)).await;
    let block = node.run_round(round, 0).await.unwrap().expect("a block");
    block.transactions.iter().map(Transaction::from).collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn on_a_quiet_chain_a_second_payment_goes_in_three_rounds_later_on_its_own() {
    let clock = Clock::manual(round_start(1));
    let node = solo_node(&clock);
    let sender = funded(&node).await;

    clock.set(round_start(1) + 1);
    node.submit_transaction(pay(&sender, 0, 1_000, 1)).await;
    clock.set(round_start(1) + 5);
    assert!(node.run_round(1, 0).await.unwrap().is_some());

    // Nobody else pays: no block in rounds 2 and 3, the payment waits.
    node.submit_transaction(pay(&sender, 1, 1_000, 2)).await;
    for round in 2..=3 {
        clock.set(round_start(round) + 5);
        assert!(node.run_round(round, 0).await.unwrap().is_none(), "round {round}");
    }
    // And goes in by itself three rounds after the first.
    clock.set(round_start(4) + 5);
    let block = node.run_round(4, 0).await.unwrap().expect("a block with only it");
    assert_eq!(block.transactions.len(), 1);
    assert_eq!(node.next_nonce(&sender.address()).await, 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_sender_waits_two_blocks_before_its_next_payment() {
    assert_eq!(SENDER_SPACING_ROUNDS, 3);
    let clock = Clock::manual(round_start(1));
    let node = solo_node(&clock);
    let sender = funded(&node).await;

    clock.set(round_start(1) + 1);
    node.submit_transaction(pay(&sender, 0, 1_000, 1)).await;
    assert!(block_in(&node, &clock, 1).await.contains(&sender.address()));

    // The next one waits in the pool through two blocks, and goes in the third.
    node.submit_transaction(pay(&sender, 1, 1_000, 2)).await;
    assert!(!block_in(&node, &clock, 2).await.contains(&sender.address()));
    assert!(!block_in(&node, &clock, 3).await.contains(&sender.address()));
    assert_eq!(node.next_nonce(&sender.address()).await, 1, "not committed yet");
    assert!(block_in(&node, &clock, 4).await.contains(&sender.address()));
    assert_eq!(node.next_nonce(&sender.address()).await, 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_full_block_takes_the_highest_fees_first() {
    let clock = Clock::manual(round_start(1));
    let node = solo_node(&clock).with_block_limit(2);
    let small = funded(&node).await;
    let large = funded(&node).await;
    let middle = funded(&node).await;

    // The small one is the oldest, which used to be all that counted.
    node.submit_transaction(Transaction::new_signed(&small, TEST_CHAIN, 0, KeyPair::generate().address(), 1_000, round_start(1)).unwrap()).await;
    node.submit_transaction(Transaction::new_signed(&large, TEST_CHAIN, 0, KeyPair::generate().address(), 50_000_000, round_start(1) + 2).unwrap()).await;
    node.submit_transaction(Transaction::new_signed(&middle, TEST_CHAIN, 0, KeyPair::generate().address(), 5_000_000, round_start(1) + 3).unwrap()).await;

    clock.set(round_start(1) + 5);
    let block = node.run_round(1, 0).await.unwrap().expect("a block");
    let senders: Vec<Address> = block.transactions.iter().map(Transaction::from).collect();
    assert_eq!(senders.len(), 2);
    assert!(senders.contains(&large.address()) && senders.contains(&middle.address()));
    // Still in the order a block needs: the oldest first.
    assert_eq!(senders, vec![large.address(), middle.address()]);
    assert_eq!(node.pending_count().await, 1, "the small one waits for the next block");
}
