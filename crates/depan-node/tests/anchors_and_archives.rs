//! The anchor every quarter, the headers every node keeps, and the proof a
//! node gives that it stores a block (`docs/snapshot-ontwerp.md` §13).

use std::sync::Arc;
use std::time::Duration;

use depan_core::{
    anchor_number, ChainId, Registration, Transaction, ANCHOR_INTERVAL_ROUNDS, ROUND_DURATION_SECS,
};
use depan_crypto::{Address, Hash256, KeyPair, PublicKey};
use depan_node::test_dir::TempDir;
use depan_node::{Clock, Node};

const TEST_CHAIN: ChainId = ChainId(48);
const GENESIS: u64 = 1_000;

fn round_start(round: u64) -> u64 {
    GENESIS + round * ROUND_DURATION_SECS
}

async fn pay(node: &Node, clock: &Clock, round: u64) -> depan_core::Block {
    clock.set(round_start(round));
    let payer = KeyPair::generate();
    node.credit_genesis(payer.address(), 1_000_000).await.unwrap();
    let tx = Transaction::new_signed(&payer, TEST_CHAIN, 0, KeyPair::generate().address(), 1, round_start(round)).unwrap();
    node.submit_transaction(tx).await;
    node.run_round(round, 0).await.unwrap().expect("the only member proposes")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_first_block_past_an_anchor_records_it_and_the_genesis_member_signs_it() {
    let dir = TempDir::new("anchors");
    let seed = depan_crypto::random_bytes32();
    let member = KeyPair::from_seed(&seed);
    let validators: Vec<(Address, PublicKey)> = vec![(member.address(), member.public_key().clone())];
    let clock = Clock::manual(round_start(0));
    let node = Node::load(KeyPair::from_seed(&seed), TEST_CHAIN, validators.clone(), GENESIS, dir.to_path_buf())
        .await
        .unwrap()
        .with_clock(clock.clone());

    let last_before = pay(&node, &clock, 5).await;
    assert!(node.registry().await.governance().anchor_point.is_none());

    // Past the anchor: the block records the one before it.
    let past = ANCHOR_INTERVAL_ROUNDS + 3;
    pay(&node, &clock, past).await;
    let point = node.registry().await.governance().anchor_point.expect("recorded");
    assert_eq!(point.number, anchor_number(past));
    assert_eq!(point.block, last_before.hash());
    assert_eq!(point.position, 0);

    // Not signed until the anchor block is final.
    assert!(!node.sign_anchor_if_needed().await);
    for round in past + 1..past + 5 {
        pay(&node, &clock, round).await;
    }
    assert!(node.sign_anchor_if_needed().await);
    assert!(!node.sign_anchor_if_needed().await, "once is enough");
    let block = pay(&node, &clock, past + 5).await;
    assert!(block.registrations.iter().any(|r| matches!(r, Registration::AnchorSignature(_))));
    let anchors = node.registry().await.governance().anchors.clone();
    assert_eq!(anchors.len(), 1);
    assert_eq!(anchors[0].point, point);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn every_header_is_kept_and_a_stored_block_can_be_proven() {
    let dir = TempDir::new("headers");
    let seed = depan_crypto::random_bytes32();
    let member = KeyPair::from_seed(&seed);
    let validators: Vec<(Address, PublicKey)> = vec![(member.address(), member.public_key().clone())];
    let clock = Clock::manual(round_start(0));
    let node = Node::load(KeyPair::from_seed(&seed), TEST_CHAIN, validators.clone(), GENESIS, dir.to_path_buf())
        .await
        .unwrap()
        .with_clock(clock.clone());
    let mut blocks = Vec::new();
    for round in 1..=6 {
        blocks.push(pay(&node, &clock, round).await);
    }
    drop(node);
    tokio::time::sleep(Duration::from_millis(50)).await;

    let headers = std::fs::metadata(dir.join("headers.log")).unwrap().len() as usize;
    assert_eq!(headers, 6 * depan_core::BlockHeader::MAX_CANONICAL_BYTES);

    // After a restart, an item of an old block and its path lead to the
    // Merkle root the header has.
    let node = Arc::new(
        Node::load(KeyPair::from_seed(&seed), TEST_CHAIN, validators, GENESIS, dir.to_path_buf())
            .await
            .unwrap()
            .with_clock(clock.clone()),
    );
    for (position, block) in blocks.iter().enumerate() {
        let root = Hash256::from_bytes(block.header.merkle_root);
        for pick in [0u64, 3, 99] {
            let proof = node.storage_proof(position as u64, pick).await.expect("it has the block");
            assert!(proof.proves(&root, pick));
            assert!(!proof.proves(&root, pick + 1) || block.transactions.len() + block.registrations.len() + block.reports.len() == 1);
        }
    }
    assert!(node.storage_proof(99, 0).await.is_none(), "no such block");
}
