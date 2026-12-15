//! Integration tests, over real TCP, for a wallet reporting what became of a
//! payment rather than what nodes said on receiving it.
//!
//! A node's yes only means it holds the payment for now. During an outage on a
//! test network, a wallet showed `Approved` for payments that then vanished.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use depan_core::{ChainId, PaymentReference};
use depan_crypto::{Address, KeyPair, PublicKey};
use depan_node::{Clock, LightWallet, Node, PaymentResult};
use tokio::net::TcpListener;
use tokio::task::JoinHandle;

const TEST_CHAIN: ChainId = ChainId(42);
const GENESIS_TIME: u64 = 1_700_000_000;
const ROUND: u64 = 4;
const BALANCE: u64 = 10_000_000;
const AMOUNT: u64 = 100_000;

const POLL: Duration = Duration::from_millis(50);
/// Plenty for a block in these tests, which nothing else is waiting on.
const LONG_WAIT: Duration = Duration::from_secs(20);
const SHORT_WAIT: Duration = Duration::from_millis(400);

fn entry(kp: &KeyPair) -> (Address, PublicKey) {
    (kp.address(), kp.public_key().clone())
}

/// A listening node that decides blocks alone, or follows a network of one.
async fn start(keypair: KeyPair, validators: Vec<(Address, PublicKey)>) -> (Arc<Node>, SocketAddr, JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    // Late in the round, so the proposer is not held back by its slot.
    let clock = Clock::manual(GENESIS_TIME + ROUND * 60 + 55);
    let mut node = Node::new(keypair, TEST_CHAIN, validators, GENESIS_TIME).with_clock(clock);
    node.set_listen_addr(addr);
    let node = Arc::new(node);
    let listening = node.clone();
    let handle = tokio::spawn(async move {
        let _ = listening.listen(listener).await;
    });
    tokio::time::sleep(Duration::from_millis(50)).await;
    (node, addr, handle)
}

async fn single_validator() -> (Arc<Node>, SocketAddr, JoinHandle<()>) {
    let keypair = KeyPair::generate();
    let validators = vec![entry(&keypair)];
    start(keypair, validators).await
}

async fn wait_until_pending(node: &Node) {
    for _ in 0..300 {
        if node.pending_count().await == 1 {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("the payment never reached this node");
}

fn receiver() -> Address {
    KeyPair::generate().address()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_payment_that_reaches_a_block_is_reported_as_paid() {
    let (node, addr, _listening) = single_validator().await;
    let sender = KeyPair::generate();
    node.credit_genesis(sender.address(), BALANCE).await.unwrap();
    let wallet = LightWallet::new(sender, TEST_CHAIN, vec![addr]).with_block_wait(LONG_WAIT, POLL);

    let paying = tokio::spawn(async move { wallet.pay(receiver(), AMOUNT, PaymentReference::NONE).await });
    wait_until_pending(&node).await;
    assert!(!paying.is_finished(), "held by a node is not paid yet");

    assert!(node.run_round(ROUND, 0).await.unwrap().is_some());
    assert_eq!(paying.await.unwrap().unwrap(), PaymentResult::InBlock);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_payment_no_block_carries_is_reported_as_not_paid() {
    let (node, addr, _listening) = single_validator().await;
    let sender = KeyPair::generate();
    node.credit_genesis(sender.address(), BALANCE).await.unwrap();
    let address = sender.address();
    let wallet = LightWallet::new(sender, TEST_CHAIN, vec![addr]).with_block_wait(SHORT_WAIT, POLL);

    // The node said yes to this, which is what a wallet used to report.
    let result = wallet.pay(receiver(), AMOUNT, PaymentReference::NONE).await.unwrap();
    assert_eq!(result, PaymentResult::Dropped);
    assert_eq!(node.pending_count().await, 1, "the yes was real");
    assert_eq!(node.balance(&address).await, BALANCE);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_refusal_from_every_node_does_not_wait() {
    let (node, addr, _listening) = single_validator().await;
    // Known to no ledger, so it has nothing to pay with.
    let wallet = LightWallet::new(KeyPair::generate(), TEST_CHAIN, vec![addr]).with_block_wait(LONG_WAIT, POLL);

    let started = Instant::now();
    let result = wallet.pay(receiver(), AMOUNT, PaymentReference::NONE).await.unwrap();
    assert_eq!(result, PaymentResult::Refused);
    assert!(started.elapsed() < LONG_WAIT / 2, "nobody holds it, so nothing to wait for");
    assert_eq!(node.pending_count().await, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_payment_one_node_refused_can_still_reach_a_block_through_another() {
    let (holder, holder_addr, _holding) = single_validator().await;
    // Follows the same network but has never heard of this sender, so it says
    // no and the vote is lost.
    let holder_key = entry(&KeyPair::generate());
    let (_refuser, refuser_addr, _refusing) = start(KeyPair::generate(), vec![holder_key]).await;

    let sender = KeyPair::generate();
    holder.credit_genesis(sender.address(), BALANCE).await.unwrap();
    let wallet = LightWallet::new(sender, TEST_CHAIN, vec![holder_addr, refuser_addr]).with_block_wait(LONG_WAIT, POLL);

    let paying = tokio::spawn(async move { wallet.pay(receiver(), AMOUNT, PaymentReference::NONE).await });
    wait_until_pending(&holder).await;
    assert!(holder.run_round(ROUND, 0).await.unwrap().is_some());
    assert_eq!(paying.await.unwrap().unwrap(), PaymentResult::InBlock);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_lagging_node_does_not_hide_a_payment_another_node_saw_land() {
    let (ahead, ahead_addr, _a) = single_validator().await;
    let (behind, behind_addr, _b) = single_validator().await;
    let sender = KeyPair::generate();
    ahead.credit_genesis(sender.address(), BALANCE).await.unwrap();
    behind.credit_genesis(sender.address(), BALANCE).await.unwrap();
    // The lagging one first, since that is the one a wallet would believe.
    let wallet = LightWallet::new(sender, TEST_CHAIN, vec![behind_addr, ahead_addr]).with_block_wait(LONG_WAIT, POLL);

    let paying = tokio::spawn(async move { wallet.pay(receiver(), AMOUNT, PaymentReference::NONE).await });
    wait_until_pending(&ahead).await;
    assert!(ahead.run_round(ROUND, 0).await.unwrap().is_some());
    assert_eq!(paying.await.unwrap().unwrap(), PaymentResult::InBlock);
    assert_eq!(behind.chain_len().await, 0, "this test needs one node to stay behind");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_wallet_that_loses_every_node_says_it_cannot_tell() {
    let (node, addr, listening) = single_validator().await;
    let sender = KeyPair::generate();
    node.credit_genesis(sender.address(), BALANCE).await.unwrap();
    let wallet = LightWallet::new(sender, TEST_CHAIN, vec![addr]).with_block_wait(Duration::from_millis(600), POLL);

    let paying = tokio::spawn(async move { wallet.pay(receiver(), AMOUNT, PaymentReference::NONE).await });
    wait_until_pending(&node).await;
    listening.abort();
    let _ = listening.await;

    assert_eq!(paying.await.unwrap().unwrap(), PaymentResult::Unknown);
}
