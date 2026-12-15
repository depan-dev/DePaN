//! The founder and the genesis participants start with 1,000,000 coins each;
//! the rest of their allocation unlocks with every paid hour, in the block
//! that pays the hour's mining, so every node has the same balance at the same
//! point in the chain and an hour without a payment unlocks nothing.

use std::path::PathBuf;

use depan_core::{
    founder_unlocked_after, participant_unlocked_after, ChainId, GenesisConfig, NetworkRegistry, NodeRegistration,
    Registration, Transaction, COMMITTEE_INTERVAL_ROUNDS, FOUNDER_UNLOCK_PER_HOUR, GENESIS_START_ALLOCATION,
    HEARTBEAT_PERIOD_ROUNDS, PARTICIPANT_UNLOCK_PER_HOUR, ROUND_DURATION_SECS,
};
use depan_crypto::{Address, KeyPair, PublicKey};
use depan_node::{Clock, Node};

const TEST_CHAIN: ChainId = ChainId(46);
const GENESIS: u64 = 1_000;
const HOUR: u64 = COMMITTEE_INTERVAL_ROUNDS;

fn round_start(round: u64) -> u64 {
    GENESIS + round * ROUND_DURATION_SECS
}

struct Chain {
    node: Node,
    clock: Clock,
    founder: Address,
    participants: [Address; 5],
    pool: KeyPair,
    member: Address,
}

fn rules(pool: &KeyPair, participants: &[Address; 5]) -> NetworkRegistry {
    NetworkRegistry::new(TEST_CHAIN, Some((pool.public_key(), "pool.example"))).with_genesis_participants(*participants)
}

/// One validator, which reports its own heartbeats, so every hour it is up
/// can be paid by a block with a payment in the hour after.
fn chain() -> Chain {
    let member = KeyPair::generate();
    let member_address = member.address();
    let validators: Vec<(Address, PublicKey)> = vec![(member.address(), member.public_key().clone())];
    let clock = Clock::manual(round_start(0));
    let founder = KeyPair::generate().address();
    let participants: [Address; 5] = std::array::from_fn(|_| KeyPair::generate().address());
    let pool = KeyPair::generate();
    let node = Node::new(member, TEST_CHAIN, validators, GENESIS)
        .with_registry(rules(&pool, &participants))
        .with_clock(clock.clone())
        .with_founder_vesting(founder);
    Chain {
        node,
        clock,
        founder,
        participants,
        pool,
        member: member_address,
    }
}

impl Chain {
    async fn heartbeats(&self, from: u64, to: u64) {
        let mut round = from;
        while round < to {
            self.clock.set(round_start(round));
            self.node.send_heartbeat().await;
            round += HEARTBEAT_PERIOD_ROUNDS;
        }
    }

    async fn pay(&self, round: u64) {
        self.clock.set(round_start(round));
        // A new sender each time: a sender gets one payment into three blocks.
        let payer = KeyPair::generate();
        let tx = Transaction::new_signed(&payer, TEST_CHAIN, 0, KeyPair::generate().address(), 0, round_start(round))
            .unwrap();
        self.node.submit_transaction(tx).await;
        assert!(self.node.run_round(round, 0).await.unwrap().is_some(), "a block at round {round}");
    }

    async fn genesis(&self) {
        let config = GenesisConfig {
            genesis_participants: self.participants,
        };
        assert!(self.node.apply_genesis_if_needed(&config).await.unwrap());
    }

    async fn assert_unlocked(&self, hours: u64) {
        assert_eq!(self.node.registry().await.paid_hours(), hours);
        assert_eq!(self.node.balance(&self.founder).await, founder_unlocked_after(hours));
        for participant in &self.participants {
            assert_eq!(self.node.balance(participant).await, participant_unlocked_after(hours));
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn everybody_starts_with_a_million() {
    let c = chain();
    c.genesis().await;
    assert_eq!(c.node.balance(&c.founder).await, GENESIS_START_ALLOCATION);
    c.assert_unlocked(0).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_paid_hour_unlocks_7000_for_the_founder_and_2750_for_each_participant() {
    let c = chain();
    c.genesis().await;
    c.heartbeats(0, HOUR).await;
    c.pay(HOUR).await;

    c.assert_unlocked(1).await;
    assert_eq!(c.node.balance(&c.founder).await, GENESIS_START_ALLOCATION + FOUNDER_UNLOCK_PER_HOUR);
    assert_eq!(c.node.balance(&c.participants[0]).await, GENESIS_START_ALLOCATION + PARTICIPANT_UNLOCK_PER_HOUR);
    // On the same beat as the hour's mining.
    assert!(c.node.balance(&c.member).await > 0);

    // What it lists as earned says what it was.
    let (hours, _) = c.node.earnings_of(c.founder, 0).await;
    assert_eq!(hours.iter().map(|h| h.vesting).sum::<u64>(), FOUNDER_UNLOCK_PER_HOUR);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn hours_without_a_payment_unlock_nothing_and_are_not_caught_up() {
    let c = chain();
    c.genesis().await;
    c.heartbeats(0, HOUR).await;
    c.pay(HOUR).await;
    c.assert_unlocked(1).await;
    c.heartbeats(HOUR, 5 * HOUR).await;

    // Three hours go by without a payment; the block in the fifth pays one
    // more hour, not four.
    c.pay(5 * HOUR).await;
    c.assert_unlocked(2).await;

    // A second payment in the same hour pays nothing more.
    c.pay(5 * HOUR + 1).await;
    c.assert_unlocked(2).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_block_with_only_a_registration_unlocks_nothing() {
    let c = chain();
    c.genesis().await;
    c.heartbeats(0, HOUR).await;
    c.clock.set(round_start(HOUR));
    let joining = KeyPair::generate();
    let mut registration = NodeRegistration::sign(&joining, TEST_CHAIN, "1.2.3.4:7100".parse().unwrap(), c.clock.now());
    registration.attest(&c.pool, TEST_CHAIN);
    assert!(c.node.submit_registration(Registration::Node(registration)).await);
    assert!(c.node.run_round(HOUR, 0).await.unwrap().is_some());

    c.assert_unlocked(0).await;
    assert_eq!(c.node.balance(&c.member).await, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn no_founder_means_only_the_participants_unlock() {
    let member = KeyPair::generate();
    let validators = vec![(member.address(), member.public_key().clone())];
    let clock = Clock::manual(round_start(0));
    let participants: [Address; 5] = std::array::from_fn(|_| KeyPair::generate().address());
    let node = Node::new(member, TEST_CHAIN, validators, GENESIS)
        .with_registry(rules(&KeyPair::generate(), &participants))
        .with_clock(clock.clone());
    let mut round = 0;
    while round < HOUR {
        clock.set(round_start(round));
        node.send_heartbeat().await;
        round += HEARTBEAT_PERIOD_ROUNDS;
    }
    clock.set(round_start(HOUR));
    let payer = KeyPair::generate();
    let tx = Transaction::new_signed(&payer, TEST_CHAIN, 0, KeyPair::generate().address(), 0, round_start(HOUR)).unwrap();
    node.submit_transaction(tx).await;
    assert!(node.run_round(HOUR, 0).await.unwrap().is_some());
    assert_eq!(node.balance(&participants[4]).await, PARTICIPANT_UNLOCK_PER_HOUR);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn after_a_restart_the_balance_is_what_the_blocks_say() {
    let dir: PathBuf = std::env::temp_dir().join(format!("depan-vesting-{}", hex::encode(KeyPair::generate().address().0)));
    let seed = depan_crypto::random_bytes32();
    let member = KeyPair::from_seed(&seed);
    let validators = vec![(member.address(), member.public_key().clone())];
    let founder = KeyPair::generate().address();
    let participants: [Address; 5] = std::array::from_fn(|_| KeyPair::generate().address());
    let pool = KeyPair::generate();
    let payer = KeyPair::generate();
    let clock = Clock::manual(round_start(0));
    let load = || {
        Node::load_with_registry(
            KeyPair::from_seed(&seed),
            TEST_CHAIN,
            validators.clone(),
            GENESIS,
            rules(&pool, &participants),
            Some(founder),
            &dir,
        )
    };
    let node = load().await.unwrap().with_clock(clock.clone());
    let config = GenesisConfig {
        genesis_participants: participants,
    };
    assert!(node.apply_genesis_if_needed(&config).await.unwrap());
    let mut round = 0;
    while round < HOUR {
        clock.set(round_start(round));
        node.send_heartbeat().await;
        round += HEARTBEAT_PERIOD_ROUNDS;
    }
    clock.set(round_start(HOUR));
    let tx = Transaction::new_signed(&payer, TEST_CHAIN, 0, KeyPair::generate().address(), 0, round_start(HOUR)).unwrap();
    node.submit_transaction(tx).await;
    assert!(node.run_round(HOUR, 0).await.unwrap().is_some());
    assert_eq!(node.balance(&founder).await, founder_unlocked_after(1));
    drop(node);

    // Much later on the clock, and still only what the blocks gave.
    clock.set(round_start(50 * HOUR));
    let node = load().await.unwrap().with_clock(clock.clone());
    assert!(!node.apply_genesis_if_needed(&config).await.unwrap());
    assert_eq!(node.registry().await.paid_hours(), 1);
    assert_eq!(node.balance(&founder).await, founder_unlocked_after(1));
    assert_eq!(node.balance(&participants[2]).await, participant_unlocked_after(1));
    let _ = std::fs::remove_dir_all(&dir);
}
