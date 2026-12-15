//! Addresses inactive for 50 years: their coins go back to mining, what the
//! chain still has to remember stays, and a rollback puts everything back.

use std::path::PathBuf;
use std::time::Duration;

use depan_core::{
    calculate_fee, ChainId, Transaction, COMMITTEE_INTERVAL_ROUNDS, HEARTBEAT_PERIOD_ROUNDS, HOURLY_POOL_SHARE,
    INACTIVE_AFTER_ROUNDS, MINING_POOL, MINING_RATE_PER_HOUR, ROUND_DURATION_SECS,
};
use depan_crypto::{Address, KeyPair, PublicKey};
use depan_node::{Clock, Node};

const TEST_CHAIN: ChainId = ChainId(45);
const GENESIS: u64 = 1_000;
const HOUR: u64 = COMMITTEE_INTERVAL_ROUNDS;
const VALIDATORS_SHARE: u64 = MINING_RATE_PER_HOUR - HOURLY_POOL_SHARE - depan_core::HOURLY_ARCHIVE_SHARE;
const FUNDS: u64 = 1_000_000_000;

fn round_start(round: u64) -> u64 {
    GENESIS + round * ROUND_DURATION_SECS
}

struct Chain {
    node: Node,
    clock: Clock,
    member: Address,
    payer: KeyPair,
}

fn validators(member: &KeyPair) -> Vec<(Address, PublicKey)> {
    vec![(member.address(), member.public_key().clone())]
}

async fn chain() -> Chain {
    let member = KeyPair::generate();
    let clock = Clock::manual(round_start(0));
    let address = member.address();
    let list = validators(&member);
    let node = Node::new(member, TEST_CHAIN, list, GENESIS).with_clock(clock.clone());
    let payer = KeyPair::generate();
    node.credit_genesis(payer.address(), FUNDS).await.unwrap();
    Chain {
        node,
        clock,
        member: address,
        payer,
    }
}

impl Chain {
    /// One payment from `from` in a block at `round`.
    async fn pay(&self, from: &KeyPair, to: Address, amount: u64, round: u64) {
        self.clock.set(round_start(round));
        let nonce = self.node.next_nonce(&from.address()).await;
        let tx = Transaction::new_signed(from, TEST_CHAIN, nonce, to, amount, round_start(round)).unwrap();
        self.node.submit_transaction(tx).await;
        assert!(self.node.run_round(round, 0).await.unwrap().is_some(), "a block at round {round}");
    }

    /// All heartbeats of the hour before the one starting at `round`, then a
    /// payment in that hour's first block, which carries the report.
    async fn hour_then_pay(&self, round: u64) {
        self.hour_then_pay_from(&self.payer, round).await;
    }

    /// The same, with the payment from `from`.
    async fn hour_then_pay_from(&self, from: &KeyPair, round: u64) {
        let mut heartbeat = round - HOUR;
        while heartbeat < round {
            self.clock.set(round_start(heartbeat));
            self.node.send_heartbeat().await;
            heartbeat += HEARTBEAT_PERIOD_ROUNDS;
        }
        self.pay(from, KeyPair::generate().address(), 0, round).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn after_fifty_years_the_coins_go_back_to_mining() {
    let c = chain().await;
    let dead = KeyPair::generate().address();
    c.node.credit_genesis(dead, 12_345).await.unwrap();

    // The hour before: nothing yet.
    c.hour_then_pay(INACTIVE_AFTER_ROUNDS - HOUR).await;
    assert_eq!(c.node.balance(&dead).await, 12_345);
    assert_eq!(c.node.registry().await.mining_available(), MINING_POOL - VALIDATORS_SHARE);

    // Another payer: the first one paid in the block before.
    c.hour_then_pay_from(&KeyPair::generate(), INACTIVE_AFTER_ROUNDS).await;
    assert_eq!(c.node.balance(&dead).await, 0);
    assert_eq!(c.node.registry().await.mining_available(), MINING_POOL - 2 * VALIDATORS_SHARE + 12_345);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn whoever_was_active_keeps_their_coins() {
    let c = chain().await;
    let sender = KeyPair::generate();
    c.node.credit_genesis(sender.address(), FUNDS).await.unwrap();
    let receiver = KeyPair::generate().address();

    let fifty_years_minus_a_bit = INACTIVE_AFTER_ROUNDS - 2 * HOUR;
    c.pay(&sender, receiver, 1_000, fifty_years_minus_a_bit).await;
    c.hour_then_pay(INACTIVE_AFTER_ROUNDS).await;

    assert!(c.node.balance(&sender.address()).await > 0, "sent something, not that long ago");
    assert_eq!(c.node.balance(&receiver).await, 1_000, "only just received it");
    assert_eq!(c.node.balance(&c.payer.address()).await, FUNDS, "paying in that very block counts");
    assert!(c.node.balance(&c.member).await >= VALIDATORS_SHARE, "earning counts");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_payment_from_before_can_not_be_replayed_after_the_sweep() {
    let c = chain().await;
    let sender = KeyPair::generate();
    c.node.credit_genesis(sender.address(), FUNDS).await.unwrap();
    let receiver = KeyPair::generate().address();

    let amount = 1_000_000;
    let old = Transaction::new_signed(&sender, TEST_CHAIN, 0, receiver, amount, round_start(0)).unwrap();
    c.node.submit_transaction(old.clone()).await;
    assert!(c.node.run_round(0, 0).await.unwrap().is_some());
    let left = FUNDS - amount - calculate_fee(amount).unwrap();
    assert_eq!(c.node.balance(&sender.address()).await, left);

    c.hour_then_pay(INACTIVE_AFTER_ROUNDS).await;
    assert_eq!(c.node.balance(&sender.address()).await, 0);
    assert_eq!(c.node.balance(&receiver).await, 0, "it never did anything since either");
    assert_eq!(c.node.next_nonce(&sender.address()).await, 1, "it has to stay");

    // Coins arrive again, and the old signature is still a good signature.
    c.node.credit_genesis(sender.address(), FUNDS).await.unwrap();
    c.node.submit_transaction(old).await;
    assert_eq!(c.node.pending_count().await, 0);
    assert_eq!(c.node.balance(&sender.address()).await, FUNDS);

    // And the owner can simply carry on, with the next nonce -- once two more
    // blocks have passed since its last payment.
    c.pay(&KeyPair::generate(), receiver, 0, INACTIVE_AFTER_ROUNDS + 1).await;
    c.pay(&sender, receiver, 1, INACTIVE_AFTER_ROUNDS + 2).await;
    assert_eq!(c.node.next_nonce(&sender.address()).await, 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_block_without_reports_sweeps_nothing() {
    let c = chain().await;
    let dead = KeyPair::generate().address();
    c.node.credit_genesis(dead, 12_345).await.unwrap();

    // A payment, but no heartbeats, so no report to go with it.
    c.pay(&c.payer, KeyPair::generate().address(), 0, INACTIVE_AFTER_ROUNDS).await;
    assert_eq!(c.node.balance(&dead).await, 12_345);
    assert_eq!(c.node.registry().await.mining_available(), MINING_POOL);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn after_a_restart_the_same_coins_are_gone() {
    let dir: PathBuf = std::env::temp_dir().join(format!("depan-inactive-{}", hex::encode(KeyPair::generate().address().0)));
    let seed = depan_crypto::random_bytes32();
    let member = KeyPair::from_seed(&seed);
    let list = validators(&member);
    let clock = Clock::manual(round_start(0));
    let payer = KeyPair::generate();
    let dead = KeyPair::generate().address();

    let node = Node::load(KeyPair::from_seed(&seed), TEST_CHAIN, list.clone(), GENESIS, &dir)
        .await
        .unwrap()
        .with_clock(clock.clone());
    node.credit_genesis(payer.address(), FUNDS).await.unwrap();
    node.credit_genesis(dead, 12_345).await.unwrap();
    let mut heartbeat = INACTIVE_AFTER_ROUNDS - HOUR;
    while heartbeat < INACTIVE_AFTER_ROUNDS {
        clock.set(round_start(heartbeat));
        node.send_heartbeat().await;
        heartbeat += HEARTBEAT_PERIOD_ROUNDS;
    }
    clock.set(round_start(INACTIVE_AFTER_ROUNDS));
    let tx = Transaction::new_signed(&payer, TEST_CHAIN, 0, member.address(), 0, round_start(INACTIVE_AFTER_ROUNDS)).unwrap();
    node.submit_transaction(tx).await;
    assert!(node.run_round(INACTIVE_AFTER_ROUNDS, 0).await.unwrap().is_some());
    let registry = node.registry().await;
    assert_eq!(node.balance(&dead).await, 0);
    drop(node);
    tokio::time::sleep(Duration::from_millis(50)).await;

    let restarted = Node::load(KeyPair::from_seed(&seed), TEST_CHAIN, list, GENESIS, &dir)
        .await
        .unwrap()
        .with_clock(clock);
    assert_eq!(restarted.balance(&dead).await, 0);
    assert_eq!(restarted.registry().await, registry);
    let _ = std::fs::remove_dir_all(&dir);
}
