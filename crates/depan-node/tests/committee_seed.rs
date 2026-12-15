//! The committee draw takes what proposers reveal down their hash chains,
//! not the hash of a block they could keep remaking (see
//! `depan_core::SeedCommitment`).

use depan_core::{ChainId, Registration, SeedCommitment, Transaction, COMMITTEE_INTERVAL_ROUNDS, ROUND_DURATION_SECS};
use depan_crypto::{Address, KeyPair, PublicKey};
use depan_node::{Clock, Node};

const TEST_CHAIN: ChainId = ChainId(47);
const GENESIS: u64 = 1_000;
const HOUR: u64 = COMMITTEE_INTERVAL_ROUNDS;

fn round_start(round: u64) -> u64 {
    GENESIS + round * ROUND_DURATION_SECS
}

async fn pay(node: &Node, clock: &Clock, round: u64) -> depan_core::Block {
    clock.set(round_start(round));
    // A new sender each time: one payment per sender in three blocks.
    let payer = KeyPair::generate();
    node.credit_genesis(payer.address(), 1_000_000).await.unwrap();
    let tx = Transaction::new_signed(&payer, TEST_CHAIN, 0, KeyPair::generate().address(), 1, round_start(round)).unwrap();
    node.submit_transaction(tx).await;
    node.run_round(round, 0).await.unwrap().expect("the only member proposes")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_member_puts_its_chain_on_record_and_then_reveals_down_it() {
    // The node and the test each hold the member's key, from the same seed.
    let seed = depan_crypto::random_bytes32();
    let member = KeyPair::from_seed(&seed);
    let me = member.address();
    let validators: Vec<(Address, PublicKey)> = vec![(member.address(), member.public_key().clone())];
    let clock = Clock::manual(round_start(0));
    let node = Node::new(KeyPair::from_seed(&seed), TEST_CHAIN, validators, GENESIS).with_clock(clock.clone());

    // Before anything is on record: no reveal, and the draw's seed stays.
    let start = node.registry().await.seed();
    let block = pay(&node, &clock, 1).await;
    assert_eq!(block.header.seed_reveal, None);
    assert_eq!(node.registry().await.seed(), start);

    // The node sends its commitment by itself, and the next block carries it.
    clock.set(round_start(2));
    assert!(node.commit_seed_if_needed().await);
    assert!(!node.commit_seed_if_needed().await, "once is enough");
    let block = pay(&node, &clock, 2).await;
    assert!(block.registrations.iter().any(|r| matches!(r, Registration::SeedCommitment(_))));
    let chain = node.registry().await.reveal_chain(&me).expect("on record");
    assert_eq!(chain.start, 0);
    assert!(!node.commit_seed_if_needed().await, "nothing more to send");

    // Not yet in the interval after.
    let block = pay(&node, &clock, HOUR + 1).await;
    assert_eq!(block.header.seed_reveal, None);
    let before = node.registry().await.seed();
    assert_eq!(before, start);

    // From two intervals on, every block of the member reveals, and the
    // first of an interval moves the seed.
    let block = pay(&node, &clock, 2 * HOUR + 1).await;
    let reveal = block.header.seed_reveal.expect("revealed");
    assert_eq!(Some(reveal), SeedCommitment::reveal(&member, 0, 2));
    let after = node.registry().await.seed();
    assert_ne!(after, before);
    let block = pay(&node, &clock, 2 * HOUR + 2).await;
    assert_eq!(block.header.seed_reveal, Some(reveal), "the same step within the interval");
    assert_eq!(node.registry().await.seed(), after, "only the first block of an interval mixes");
}
