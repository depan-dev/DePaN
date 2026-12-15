//! Integration tests, over real TCP, for the payment gate: a payment this
//! wallet signed passes, one signed by another copy of the same 24 words
//! is reported -- and blocks nothing.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use depan_core::{ChainId, PaymentReference};
use depan_crypto::{Address, KeyPair};
use depan_node::paygate::{self, PayGate};
use depan_node::{Clock, LightWallet, Node, PaymentResult, SENDER_SPACING_ROUNDS};
use tokio::net::TcpListener;

const TEST_CHAIN: ChainId = ChainId(42);
const GENESIS_TIME: u64 = 1_700_000_000;
const ROUND: u64 = 4;
const BALANCE: u64 = 10_000_000;
const AMOUNT: u64 = 100_000;
const SEED: [u8; 32] = [11u8; 32];

/// Late in `round`, so the proposer is not held back by its slot.
fn late_in(round: u64) -> u64 {
    GENESIS_TIME + round * 60 + 55
}

async fn single_validator(clock: Clock) -> (Arc<Node>, SocketAddr) {
    let keypair = KeyPair::generate();
    let validators = vec![(keypair.address(), keypair.public_key().clone())];
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let mut node = Node::new(keypair, TEST_CHAIN, validators, GENESIS_TIME).with_clock(clock);
    node.set_listen_addr(addr);
    let node = Arc::new(node);
    let listening = node.clone();
    tokio::spawn(async move {
        let _ = listening.listen(listener).await;
    });
    tokio::time::sleep(Duration::from_millis(50)).await;
    (node, addr)
}

fn wallet(addr: SocketAddr) -> LightWallet {
    LightWallet::new(KeyPair::from_seed(&SEED), TEST_CHAIN, vec![addr])
        .with_block_wait(Duration::from_secs(20), Duration::from_millis(50))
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

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_payment_from_a_second_copy_of_the_words_is_reported() {
    let clock = Clock::manual(late_in(ROUND));
    let (node, addr) = single_validator(clock.clone()).await;
    node.credit_genesis(KeyPair::from_seed(&SEED).address(), BALANCE).await.unwrap();
    let to: Address = KeyPair::generate().address();

    let path = std::env::temp_dir().join(format!("depan-paygate-it-{}.json", std::process::id()));
    let _ = std::fs::remove_file(&path);
    let gate = Arc::new(PayGate::open(path.clone(), 0).unwrap());
    let here = Arc::new(wallet(addr));

    // A payment through the gate: written down before it was sent.
    let paying = {
        let (here, gate) = (Arc::clone(&here), Arc::clone(&gate));
        tokio::spawn(async move {
            paygate::pay(&here, &gate, paygate::source::APP, ROUND, to, AMOUNT, PaymentReference::NONE).await
        })
    };
    wait_until_pending(&node).await;
    assert!(node.run_round(ROUND, 0).await.unwrap().is_some());
    assert_eq!(paying.await.unwrap().unwrap(), PaymentResult::InBlock);
    assert_eq!(paygate::check(&here, &gate, ROUND).await.unwrap(), None, "its own payment is not foreign");

    // The same words somewhere else, paying without this gate.
    let later = ROUND + SENDER_SPACING_ROUNDS;
    clock.set(late_in(later));
    let elsewhere = wallet(addr);
    let other = tokio::spawn(async move { elsewhere.pay(to, AMOUNT, PaymentReference::NONE).await });
    wait_until_pending(&node).await;
    assert!(node.run_round(later, 0).await.unwrap().is_some());
    assert_eq!(other.await.unwrap().unwrap(), PaymentResult::InBlock);

    let foreign = paygate::check(&here, &gate, later).await.unwrap().expect("the foreign payment is reported");
    assert_eq!(foreign.amount, AMOUNT);
    assert!(gate.status().unwrap().foreign.is_some());

    // It is a warning, not a stop: this wallet still pays.
    let next = later + SENDER_SPACING_ROUNDS;
    clock.set(late_in(next));
    let paying = {
        let (here, gate) = (Arc::clone(&here), Arc::clone(&gate));
        tokio::spawn(async move {
            paygate::pay(&here, &gate, paygate::source::TERMINAL, next, to, AMOUNT, PaymentReference::NONE).await
        })
    };
    wait_until_pending(&node).await;
    assert!(node.run_round(next, 0).await.unwrap().is_some());
    assert_eq!(paying.await.unwrap().unwrap(), PaymentResult::InBlock);

    // And the warning is still there after a restart.
    drop(gate);
    let reopened = PayGate::open(path, next).unwrap();
    assert!(reopened.status().unwrap().foreign.is_some());
}
