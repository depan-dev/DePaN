//! Tests for payment references: the opaque token a payee hands out
//! with a request, so the payment that comes back can be matched to the
//! order it settles.
//!
//! Two halves, and both have to work or neither is worth anything. The
//! token has to survive the trip unaltered -- a reference anyone could
//! change in flight is one a payee cannot act on -- and the payee has to
//! be able to find the payment that carries it, which before this it
//! could not do at all: the only account question in the protocol
//! answered balance and nonce.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use depan_core::{ChainId, PaymentReference, Transaction};
use depan_crypto::{Address, KeyPair, PublicKey};
use depan_node::{Clock, Node};

/// Any network -- these tests only need signatures bound to one.
const TEST_CHAIN: ChainId = ChainId(42);
const GENESIS_TIME: u64 = 1_700_000_000;
const ROUND_SECS: u64 = 60;

fn temp_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("depan-refs-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    dir
}

async fn solo(dir: &Path, seed: [u8; 32], clock: Clock) -> Arc<Node> {
    let keypair = KeyPair::from_seed(&seed);
    let validators: Vec<(Address, PublicKey)> = vec![(keypair.address(), keypair.public_key().clone())];
    Arc::new(
        Node::load(keypair, TEST_CHAIN, validators, GENESIS_TIME, dir.to_path_buf())
            .await
            .unwrap()
            .with_clock(clock),
    )
}

/// Two more senders derived from `sender`, who pay in its place in rounds 1
/// and 2 of every three: a sender gets one payment into three blocks
/// (`SENDER_SPACING_ROUNDS`), and these tests pay every round.
fn companions(sender: &KeyPair) -> [KeyPair; 2] {
    let derived = |i: u8| {
        let mut seed = sender.address().0.to_vec();
        seed.push(i);
        KeyPair::from_seed(depan_crypto::sha256(&seed).as_bytes())
    };
    [derived(1), derived(2)]
}

/// Give `sender` and its companions something to spend, off-chain.
async fn fund(node: &Node, sender: &KeyPair) {
    node.credit_genesis(sender.address(), 1_000_000_000).await.unwrap();
    for companion in companions(sender) {
        node.credit_genesis(companion.address(), 1_000_000_000).await.unwrap();
    }
}

/// Commit one block carrying one payment, at `round`: from `sender` in a
/// round divisible by three, otherwise from one of its companions.
async fn pay(
    node: &Arc<Node>,
    clock: &Clock,
    sender: &KeyPair,
    round: u64,
    to: Address,
    amount: u64,
    reference: PaymentReference,
) {
    let companions = companions(sender);
    let sender = [sender, &companions[0], &companions[1]][(round % 3) as usize];
    let nonce = node.next_nonce(&sender.address()).await;
    clock.set(GENESIS_TIME + round * ROUND_SECS + 55);
    let tx = Transaction::new_signed_with_reference(
        sender,
        TEST_CHAIN,
        nonce,
        to,
        amount,
        1_800_000_000 + round,
        reference,
    )
    .unwrap();
    node.submit_transaction(tx).await;
    node.run_round(round, 0).await.unwrap().expect("the only validator proposes");
}

#[test]
fn a_reference_is_covered_by_the_signature() {
    // The whole reason it is in the signed body. A reference the
    // network would let anyone rewrite in flight is one a payee cannot
    // act on: a hostile relay could point your payment at somebody
    // else's order, or at none.
    let sender = KeyPair::generate();
    let receiver = KeyPair::generate().address();
    let theirs = PaymentReference::generate();

    let mut tx =
        Transaction::new_signed_with_reference(&sender, TEST_CHAIN, 0, receiver, 100_000, 1_800_000_000, theirs)
            .unwrap();
    assert!(tx.verify(&()).is_ok());

    tx.body.reference = PaymentReference::generate();
    assert!(
        tx.verify(&()).is_err(),
        "changing the reference must invalidate the signature"
    );
}

#[test]
fn the_reference_changes_the_transaction_hash() {
    // Two payments identical but for their reference are two different
    // payments, and anything keyed by hash has to see them that way.
    let sender = KeyPair::generate();
    let receiver = KeyPair::generate().address();

    let plain = Transaction::new_signed(&sender, TEST_CHAIN, 0, receiver, 100_000, 1_800_000_000).unwrap();
    let referenced = Transaction::new_signed_with_reference(
        &sender,
        TEST_CHAIN,
        0,
        receiver,
        100_000,
        1_800_000_000,
        PaymentReference::generate(),
    )
    .unwrap();

    assert_ne!(plain.hash(), referenced.hash());
    assert!(plain.body.reference.is_none(), "an ordinary payment carries none");
}

#[test]
fn a_reference_costs_32_bytes_and_no_more() {
    // Fixed size, present either way. The cost is the point of the
    // design being fixed rather than variable, so it is worth pinning:
    // a reference must not be a way to make a transaction bigger.
    let sender = KeyPair::generate();
    let receiver = KeyPair::generate().address();

    let plain = Transaction::new_signed(&sender, TEST_CHAIN, 1, receiver, 100_000, 1_800_000_000).unwrap();
    let referenced = Transaction::new_signed_with_reference(
        &sender,
        TEST_CHAIN,
        1,
        receiver,
        100_000,
        1_800_000_000,
        PaymentReference::generate(),
    )
    .unwrap();

    let weigh = |tx: &Transaction| tx.body.canonical_bytes().len();
    assert_eq!(weigh(&plain), weigh(&referenced), "carried either way, so the same size");
    assert!(
        weigh(&plain) < 150,
        "a returning sender's signed body is small; 32 of it is the reference"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_payee_can_find_the_payment_that_settles_its_request() {
    // End to end, which is the only way this feature means anything:
    // issue a token, be paid with it, and find that payment again.
    let dir = temp_dir("match");
    let clock = Clock::manual(GENESIS_TIME);
    let node = solo(&dir, [41u8; 32], clock.clone()).await;

    let shop = KeyPair::generate().address();
    let customer = KeyPair::generate();
    fund(&node, &customer).await;

    let order_a = PaymentReference::generate();
    let order_b = PaymentReference::generate();
    assert_ne!(order_a, order_b, "a fresh token per request");

    pay(&node, &clock, &customer, 0, shop, 100_000, order_a).await;
    pay(&node, &clock, &customer, 1, shop, 250_000, order_b).await;
    // And one that answers no request at all.
    pay(&node, &clock, &customer, 2, shop, 500_000, PaymentReference::NONE).await;

    let (payments, complete) = node.payments_to(shop, 0).await;
    assert!(complete, "the whole range was within reach");
    assert_eq!(payments.len(), 3);

    // Oldest first, which is the order a payee reads its own history in.
    assert_eq!(payments[0].reference, order_a);
    assert_eq!(payments[0].amount, 100_000);
    assert_eq!(payments[0].from, customer.address());
    assert_eq!(payments[1].reference, order_b);
    assert_eq!(payments[1].amount, 250_000);
    assert!(payments[2].reference.is_none());

    // Which is what reconciliation actually does: given a token, which
    // payment settled it.
    let settled = payments.iter().find(|p| p.reference == order_b).unwrap();
    assert_eq!(settled.amount, 250_000);
    assert_eq!(settled.round, 1);

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn payments_to_somebody_else_are_not_answered() {
    // The question is "what was paid to this address", and a node that
    // answered more than that would hand anyone a way to read a
    // stranger's incoming payments by asking nicely.
    let dir = temp_dir("not-mine");
    let clock = Clock::manual(GENESIS_TIME);
    let node = solo(&dir, [42u8; 32], clock.clone()).await;

    let shop = KeyPair::generate().address();
    let someone_else = KeyPair::generate().address();
    let customer = KeyPair::generate();
    fund(&node, &customer).await;

    pay(&node, &clock, &customer, 0, shop, 100_000, PaymentReference::generate()).await;
    pay(&node, &clock, &customer, 1, someone_else, 100_000, PaymentReference::generate()).await;

    let (mine, _) = node.payments_to(shop, 0).await;
    assert_eq!(mine.len(), 1, "only what was paid to the address asked about");

    let (theirs, _) = node.payments_to(someone_else, 0).await;
    assert_eq!(theirs.len(), 1);
    assert_ne!(mine[0].transaction, theirs[0].transaction);

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn only_rounds_since_the_one_asked_for_come_back() {
    // A payee polls, so it asks for what has arrived since last time.
    let dir = temp_dir("since");
    let clock = Clock::manual(GENESIS_TIME);
    let node = solo(&dir, [43u8; 32], clock.clone()).await;

    let shop = KeyPair::generate().address();
    let customer = KeyPair::generate();
    fund(&node, &customer).await;

    for round in 0..6u64 {
        pay(&node, &clock, &customer, round, shop, 100_000, PaymentReference::generate()).await;
    }

    let (recent, complete) = node.payments_to(shop, 4).await;
    assert!(complete);
    assert_eq!(recent.len(), 2, "rounds 4 and 5");
    assert_eq!(recent[0].round, 4);
    assert_eq!(recent[1].round, 5);

    let (none_yet, _) = node.payments_to(shop, 99).await;
    assert!(none_yet.is_empty(), "nothing has arrived since a round that hasn't happened");

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_answer_that_could_not_look_back_far_enough_says_so() {
    // A payee that read a truncated answer as complete would decide an
    // order was never paid. The node keeps 256 blocks' worth of look-up
    // per question; past that it stops and admits it.
    let dir = temp_dir("truncated");
    let clock = Clock::manual(GENESIS_TIME);
    let node = solo(&dir, [44u8; 32], clock.clone()).await;

    let shop = KeyPair::generate().address();
    let customer = KeyPair::generate();
    fund(&node, &customer).await;

    // One more block than a single answer will walk back through.
    for round in 0..258u64 {
        pay(&node, &clock, &customer, round, shop, 100_000, PaymentReference::NONE).await;
    }

    let (_, complete) = node.payments_to(shop, 0).await;
    assert!(!complete, "it cannot see round 0 from here, and must not pretend it can");

    let (recent, complete) = node.payments_to(shop, 250).await;
    assert!(complete, "a range it can reach is answered in full");
    assert_eq!(recent.len(), 8, "rounds 250 to 257");

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_payer_can_find_what_it_paid() {
    let dir = temp_dir("sent");
    let clock = Clock::manual(GENESIS_TIME);
    let node = solo(&dir, [44u8; 32], clock.clone()).await;

    let shop = KeyPair::generate().address();
    let other_shop = KeyPair::generate().address();
    let customer = KeyPair::generate();
    let someone_else = KeyPair::generate();
    fund(&node, &customer).await;
    fund(&node, &someone_else).await;

    let order = PaymentReference::generate();
    pay(&node, &clock, &customer, 0, shop, 100_000, order).await;
    pay(&node, &clock, &someone_else, 1, shop, 700_000, PaymentReference::NONE).await;
    pay(&node, &clock, &someone_else, 2, shop, 700_000, PaymentReference::NONE).await;
    pay(&node, &clock, &customer, 3, other_shop, 250_000, PaymentReference::NONE).await;

    let (sent, complete) = node.payments_from(customer.address(), 0).await;
    assert!(complete, "the whole range was within reach");
    assert_eq!(sent.len(), 2, "only what this address paid");

    // Oldest first, like what it received.
    assert_eq!(sent[0].to, shop);
    assert_eq!(sent[0].amount, 100_000);
    assert_eq!(sent[0].fee, depan_core::calculate_fee(100_000).unwrap());
    assert_eq!(sent[0].reference, order);
    assert_eq!(sent[0].round, 0);
    assert_eq!(sent[1].to, other_shop);
    assert_eq!(sent[1].depth, 0, "on the tip");

    let (recent, _) = node.payments_from(customer.address(), 3).await;
    assert_eq!(recent.len(), 1, "from the round asked for");

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_payment_still_waiting_for_a_block_is_not_listed_as_sent() {
    let dir = temp_dir("sent-waiting");
    let clock = Clock::manual(GENESIS_TIME);
    let node = solo(&dir, [45u8; 32], clock.clone()).await;

    let customer = KeyPair::generate();
    fund(&node, &customer).await;
    let tx = Transaction::new_signed(&customer, TEST_CHAIN, 0, KeyPair::generate().address(), 100_000, 1_800_000_000).unwrap();
    node.submit_transaction(tx).await;
    assert_eq!(node.pending_count().await, 1);

    let (sent, _) = node.payments_from(customer.address(), 0).await;
    assert!(sent.is_empty());

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_light_wallet_gets_what_it_paid_from_a_node() {
    let dir = temp_dir("sent-light");
    let clock = Clock::manual(GENESIS_TIME);
    let node = solo(&dir, [46u8; 32], clock.clone()).await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let listening = node.clone();
    tokio::spawn(async move {
        let _ = listening.listen(listener).await;
    });

    let shop = KeyPair::generate().address();
    let customer = KeyPair::generate();
    fund(&node, &customer).await;
    pay(&node, &clock, &customer, 0, shop, 100_000, PaymentReference::NONE).await;

    let wallet = depan_node::LightWallet::new(customer, TEST_CHAIN, vec![addr]);
    let (sent, complete) = wallet.fetch_sent_payments(0).await.unwrap();
    assert!(complete);
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].to, shop);

    let _ = std::fs::remove_dir_all(&dir);
}
