//! Integration tests, over real TCP, for a node passing on the payments a
//! wallet gives it.
//!
//! A wallet only knows a few nodes, and only a node holding a payment can put
//! it in a block. Without this, the rest of the committee has nothing to
//! propose when its turn comes, and the larger the committee, the longer a
//! payment waits for the turn of a node the wallet happens to know.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use depan_core::{ChainId, Transaction};
use depan_crypto::{Address, KeyPair, PublicKey};
use depan_node::wire::{read_message, write_message};
use depan_node::{Clock, LightWallet, Node, Request, Response};
use tokio::net::{TcpListener, TcpStream};

const TEST_CHAIN: ChainId = ChainId(42);
const GENESIS_TIME: u64 = 1_700_000_000;
const ROUND: u64 = 4;
const BALANCE: u64 = 10_000_000;

fn entry(kp: &KeyPair) -> (Address, PublicKey) {
    (kp.address(), kp.public_key().clone())
}

/// Three listening validators who know each other, and a funded sender.
async fn network() -> (Vec<Arc<Node>>, Vec<SocketAddr>, KeyPair) {
    let keys = [KeyPair::generate(), KeyPair::generate(), KeyPair::generate()];
    let validators: Vec<_> = keys.iter().map(entry).collect();
    let addresses: Vec<Address> = validators.iter().map(|(address, _)| *address).collect();

    let mut listeners = Vec::new();
    let mut addrs = Vec::new();
    for _ in 0..3 {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        addrs.push(listener.local_addr().unwrap());
        listeners.push(listener);
    }

    // Late in the round, so no proposer is held back by its slot.
    let clock = Clock::manual(GENESIS_TIME + ROUND * 60 + 55);
    let sender = KeyPair::generate();
    let mut nodes = Vec::new();
    for (i, keypair) in keys.into_iter().enumerate() {
        let mut node = Node::new(keypair, TEST_CHAIN, validators.clone(), GENESIS_TIME).with_clock(clock.clone());
        node.set_listen_addr(addrs[i]);
        for (j, &peer) in addrs.iter().enumerate() {
            if j != i {
                node.add_peer(addresses[j], peer);
            }
        }
        node.credit_genesis(sender.address(), BALANCE).await.unwrap();
        nodes.push(Arc::new(node));
    }
    for (node, listener) in nodes.iter().cloned().zip(listeners) {
        tokio::spawn(async move {
            let _ = node.listen(listener).await;
        });
    }
    tokio::time::sleep(Duration::from_millis(50)).await;
    (nodes, addrs, sender)
}

fn payment(sender: &KeyPair, nonce: u64, amount: u64) -> Transaction {
    let receiver = KeyPair::generate().address();
    Transaction::new_signed(sender, TEST_CHAIN, nonce, receiver, amount, 1_800_000_000).unwrap()
}

async fn vote(addr: SocketAddr, request: &Request) -> bool {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    write_message(&mut stream, request).await.unwrap();
    match read_message(&mut stream).await.unwrap() {
        Response::TransactionVote { approve } => approve,
        other => panic!("expected a vote, got {other:?}"),
    }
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

/// Long enough for a forward that shouldn't have happened to have landed.
async fn settle() {
    tokio::time::sleep(Duration::from_millis(300)).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_committee_member_the_wallet_never_spoke_to_can_propose_the_payment() {
    let (nodes, addrs, sender) = network().await;
    let tx = payment(&sender, 0, 100_000);
    let wallet = LightWallet::new(sender, TEST_CHAIN, vec![addrs[0]]);
    assert!(wallet.submit_transaction(tx.clone()).await.is_approved());
    wait_until_pending(&nodes[1]).await;
    wait_until_pending(&nodes[2]).await;

    // Everyone but the node the wallet talked to takes its turn.
    let mut block = None;
    'slots: for slot in 0..3 {
        for node in &nodes[1..] {
            if let Some(proposed) = node.run_round(ROUND, slot).await.unwrap() {
                block = Some(proposed);
                break 'slots;
            }
        }
    }
    let block = block.expect("one of the two others should have had a turn");
    assert!(block.transactions.iter().any(|carried| carried.hash() == tx.hash()));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_wallet_talking_to_two_nodes_is_not_refused_by_the_copy_that_got_there_first() {
    let (nodes, addrs, sender) = network().await;
    let tx = payment(&sender, 0, 100_000);

    // Whichever way the race goes between the wallet and the forward.
    assert!(vote(addrs[0], &Request::ProposeTransaction(tx.clone())).await);
    wait_until_pending(&nodes[1]).await;
    assert!(vote(addrs[1], &Request::ProposeTransaction(tx.clone())).await);

    let wallet = LightWallet::new(sender, TEST_CHAIN, vec![addrs[0], addrs[1], addrs[2]]);
    assert!(wallet.submit_transaction(tx).await.is_approved());
    for node in &nodes {
        assert_eq!(node.pending_count().await, 1, "one payment, however often it arrived");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_second_spend_is_still_refused() {
    let (nodes, addrs, sender) = network().await;
    assert!(vote(addrs[0], &Request::ProposeTransaction(payment(&sender, 0, 100_000))).await);
    wait_until_pending(&nodes[1]).await;

    // The same nonce, but not the same payment.
    let other = payment(&sender, 0, 200_000);
    assert!(!vote(addrs[0], &Request::ProposeTransaction(other.clone())).await);
    assert!(!vote(addrs[1], &Request::RelayTransaction(other)).await);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_refused_payment_is_not_passed_on() {
    let (nodes, addrs, sender) = network().await;
    // A nonce from the future: well signed, and refused.
    assert!(!vote(addrs[0], &Request::ProposeTransaction(payment(&sender, 7, 100_000))).await);
    settle().await;
    assert_eq!(nodes[1].pending_count().await, 0);
    assert_eq!(nodes[2].pending_count().await, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_relayed_payment_is_not_passed_on_again() {
    let (nodes, addrs, sender) = network().await;
    assert!(vote(addrs[0], &Request::RelayTransaction(payment(&sender, 0, 100_000))).await);
    settle().await;
    assert_eq!(nodes[0].pending_count().await, 1);
    assert_eq!(nodes[1].pending_count().await, 0);
    assert_eq!(nodes[2].pending_count().await, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_payment_arriving_again_is_not_passed_on_again() {
    let (nodes, addrs, sender) = network().await;
    let tx = payment(&sender, 0, 100_000);
    // Held here already, but no one else knows: a forward would show.
    assert!(vote(addrs[0], &Request::RelayTransaction(tx.clone())).await);
    assert!(vote(addrs[0], &Request::ProposeTransaction(tx)).await);
    settle().await;
    assert_eq!(nodes[1].pending_count().await, 0);
    assert_eq!(nodes[2].pending_count().await, 0);
}
