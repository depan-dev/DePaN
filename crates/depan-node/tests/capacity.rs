//! Integration tests for the two limits that bound how much work one
//! block and one node's mempool can represent: `MAX_BLOCK_TRANSACTIONS`
//! (a consensus rule, in the block's own signed content) and
//! `Node::with_mempool_limit` (a local resource choice).
//!
//! Both exist because of what DePaN messages weigh. An ML-DSA signature
//! is 3309 bytes and a transaction can carry up to 21 of them, so
//! "unbounded" is not a size a node can be asked to accept, parse and
//! verify -- see `depan_node::wire`.

use std::sync::Arc;

use depan_core::{ChainId, Transaction};
use depan_crypto::{Address, KeyPair, PublicKey};
use depan_node::Node;

/// Any network -- these tests only need signatures bound to one.
const TEST_CHAIN: ChainId = ChainId(42);
const GENESIS_TIME: u64 = 1_700_000_000;

/// A node that is the network's only validator, so a block it proposes
/// reaches a quorum on its own vote and these tests stay in one process.
///
/// With no peers, `submit_transaction` never reports approval -- the
/// tally counts responding *peers*, not this node's own evaluation -- so
/// these tests read `pending_count` instead, which is the side effect
/// they are actually about.
fn solo_node() -> Node {
    let keypair = KeyPair::generate();
    let validators: Vec<(Address, PublicKey)> = vec![(keypair.address(), keypair.public_key().clone())];
    Node::new(keypair, TEST_CHAIN, validators, GENESIS_TIME)
}

/// One funded sender per transaction: the ledger allows a single
/// in-flight spend per address, so a pool of N pending transactions needs
/// N distinct senders however it is filled.
async fn fund_senders(node: &Node, count: usize) -> Vec<KeyPair> {
    let mut senders = Vec::with_capacity(count);
    for _ in 0..count {
        let sender = KeyPair::generate();
        node.credit_genesis(sender.address(), 1_000_000).await.unwrap();
        senders.push(sender);
    }
    senders
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_full_mempool_refuses_new_transactions_and_leaves_their_senders_untouched() {
    let node = Arc::new(solo_node().with_mempool_limit(3));

    let receiver = KeyPair::generate();
    let senders = fund_senders(&node, 4).await;
    let payment = |sender: &KeyPair, ts: u64| {
        Transaction::new_signed(sender, TEST_CHAIN, 0, receiver.address(), 100, ts).unwrap()
    };

    for (i, sender) in senders.iter().take(3).enumerate() {
        node.submit_transaction(payment(sender, 1_800_000_000 + i as u64)).await;
    }
    assert_eq!(node.pending_count().await, 3, "the pool should be exactly full");

    let refused = &senders[3];
    let balance_before = node.balance(&refused.address()).await;
    let nonce_before = node.next_nonce(&refused.address()).await;
    node.submit_transaction(payment(refused, 1_800_000_010)).await;
    assert_eq!(node.pending_count().await, 3, "a full node must not take on more");
    assert_eq!(
        node.balance(&refused.address()).await,
        balance_before,
        "a refusal happens before the spend lock, so the sender is left exactly as it was"
    );
    assert_eq!(node.next_nonce(&refused.address()).await, nonce_before);

    // Which means the refused sender can still pay once there's room: the
    // limit costs it a retry, not its account.
    let block = node.run_round(node.current_round(), 0).await.unwrap();
    assert!(block.is_some(), "the full pool should still produce a block");
    assert_eq!(node.pending_count().await, 0);
    node.submit_transaction(payment(refused, 1_800_000_020)).await;
    assert_eq!(node.pending_count().await, 1, "with room again, the same sender gets in");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_round_takes_at_most_a_full_block_and_leaves_the_rest_pending() {
    // A small block limit rather than the consensus cap: what is under
    // test is that a round takes a blockful and leaves the rest, and
    // funding a thousand senders to say so costs a minute of ML-DSA for
    // nothing. The cap itself is enforced in `Block::verify`, where
    // depan-core tests it directly.
    let limit = 5;
    let node = Arc::new(solo_node().with_block_limit(limit));
    let receiver = KeyPair::generate();

    let overflow = 3;
    let senders = fund_senders(&node, limit + overflow).await;
    for (i, sender) in senders.iter().enumerate() {
        let tx =
            Transaction::new_signed(sender, TEST_CHAIN, 0, receiver.address(), 100, 1_800_000_000 + i as u64).unwrap();
        node.submit_transaction(tx).await;
    }
    assert_eq!(node.pending_count().await, limit + overflow);

    let round = node.current_round();
    let block = node.run_round(round, 0).await.unwrap().expect("the only validator proposes");
    assert_eq!(
        block.transactions.len(),
        limit,
        "a block must not exceed its limit, however much is waiting"
    );
    assert_eq!(
        node.pending_count().await,
        overflow,
        "what didn't fit stays pending rather than being dropped"
    );

    // The oldest waiting transactions went first: the pool is sorted
    // before it is cut, so nothing can be starved by arriving early.
    let latest_in_block = block.transactions.iter().map(|t| t.body.timestamp).max().unwrap();
    assert_eq!(latest_in_block, 1_800_000_000 + (limit - 1) as u64);

    // And the leftovers go into the next round.
    let next = node
        .run_round(round + 1, 0)
        .await
        .unwrap()
        .expect("the leftovers make a second block");
    assert_eq!(next.transactions.len(), overflow);
    assert_eq!(node.pending_count().await, 0);
}
