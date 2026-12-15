//! Tests for what happens now that a public key travels only once.
//!
//! A transaction used to carry its sender's 1952-byte ML-DSA public key
//! every single time, which was 32.5% of a full block. Only an account's
//! first transaction carries it now; the ledger records it, and every
//! later transaction from that account is verified against the record.
//!
//! What has to hold: the saving is real, a node that cannot commit a
//! payment still learns the key from it, and the record outlives the
//! block that carried it -- once that block has been pruned off disk,
//! the ledger snapshot is the only copy left.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use depan_core::{ChainId, KeyRegistry, Ledger, Transaction};
use depan_crypto::{Address, KeyPair, PublicKey};
use depan_node::{Clock, Node};

/// Any network -- these tests only need signatures bound to one.
const TEST_CHAIN: ChainId = ChainId(42);
const GENESIS_TIME: u64 = 1_700_000_000;
const ROUND_SECS: u64 = 60;

fn temp_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("depan-keys-{name}-{}", std::process::id()));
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
            .with_clock(clock)
            .with_retention_rounds(1),
    )
}

/// Two more senders derived from `sender`, who pay in turn with it: a
/// sender gets one payment into three blocks (`SENDER_SPACING_ROUNDS`).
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

/// Commit `count` blocks of one payment each, from `sender` and its
/// companions in turn by round (`sender` in every third round), each
/// continuing from wherever its nonce already is.
async fn pay(
    node: &Arc<Node>,
    clock: &Clock,
    sender: &KeyPair,
    start_round: u64,
    count: u64,
    receiver: Address,
) {
    let companions = companions(sender);
    let payers = [sender, &companions[0], &companions[1]];
    for step in 0..count {
        let round = start_round + step;
        let payer = payers[(round % 3) as usize];
        let nonce = node.next_nonce(&payer.address()).await;
        clock.set(GENESIS_TIME + round * ROUND_SECS + 55);
        let tx = Transaction::new_signed(payer, TEST_CHAIN, nonce, receiver, 100_000, 1_800_000_000 + round).unwrap();
        node.submit_transaction(tx).await;
        node.run_round(round, 0).await.unwrap().expect("the only validator proposes");
    }
}

#[test]
fn a_returning_sender_pays_for_its_key_once() {
    // The whole point, measured on the material itself: what a
    // transaction costs to carry is its signature plus whatever key
    // material rides along with it.
    let sender = KeyPair::generate();
    let receiver = KeyPair::generate().address();

    let first = Transaction::new_signed(&sender, TEST_CHAIN, 0, receiver, 100_000, 1_800_000_000).unwrap();
    let second = Transaction::new_signed(&sender, TEST_CHAIN, 1, receiver, 100_000, 1_800_000_001).unwrap();

    // Against the constant rather than a number typed out here: the
    // signature scheme has been swapped once already, and a test that
    // pins last scheme's figure fails for the wrong reason when it is
    // swapped again.
    let weigh = |tx: &Transaction| tx.signature.len() + tx.body.sender_public_key.len();
    assert_eq!(
        weigh(&first) - weigh(&second),
        depan_crypto::PUBLIC_KEY_BYTES,
        "the key is what stops travelling"
    );
    assert!(
        weigh(&second) * 100 / weigh(&first) < 68,
        "a returning sender's transaction should be a third smaller, got {} against {}",
        weigh(&second),
        weigh(&first)
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_chain_of_payments_from_one_sender_verifies_all_the_way_down() {
    // End to end rather than on a single transaction: every block after
    // the first three (one first payment of each of three senders, who take
    // turns) contains a payment carrying no key at all, so a node
    // that failed to record one would stop being able to verify here.
    let dir = temp_dir("chain");
    let receiver = KeyPair::generate().address();
    let clock = Clock::manual(GENESIS_TIME);
    let node = solo(&dir, [31u8; 32], clock.clone()).await;

    let sender = KeyPair::generate();
    fund(&node, &sender).await;
    pay(&node, &clock, &sender, 0, 8, receiver).await;

    assert_eq!(node.chain_len().await, 8);
    assert_eq!(node.balance(&receiver).await, 800_000);
    for position in 3..8u64 {
        let block = node.block_at(position).await.unwrap();
        assert!(
            block.transactions.iter().all(|tx| tx.body.sender_public_key.is_empty()),
            "block {position} should carry no key material at all"
        );
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_key_outlives_the_block_that_carried_it() {
    // The case that decides whether this is safe to ship. Only the
    // account's first transaction carries its key, and that block is
    // eventually deleted -- so the ledger snapshot has to be a complete
    // record on its own, or a restarted node could never verify another
    // payment from that sender again.
    let dir = temp_dir("outlives");
    let seed = [32u8; 32];
    let receiver = KeyPair::generate().address();
    let blocks = 300u64; // enough for the first segment to be pruned

    let clock = Clock::manual(GENESIS_TIME);
    let node = solo(&dir, seed, clock.clone()).await;
    let sender = KeyPair::generate();
    fund(&node, &sender).await;
    pay(&node, &clock, &sender, 0, blocks, receiver).await;
    drop(node);

    assert!(
        !dir.join("blocks-000000.log").exists(),
        "the block carrying the key should be gone from disk"
    );

    let clock = Clock::manual(GENESIS_TIME + blocks * ROUND_SECS);
    let reloaded = solo(&dir, seed, clock.clone()).await;
    assert_eq!(reloaded.chain_len().await, blocks as usize);

    // And it can still take a payment from that sender, which carries
    // no key and can only be checked against what the snapshot restored.
    pay(&reloaded, &clock, &sender, blocks, 1, receiver).await;
    assert_eq!(reloaded.chain_len().await, blocks as usize + 1);
    assert_eq!(reloaded.balance(&receiver).await, (blocks + 1) * 100_000);
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_node_that_cannot_afford_the_payment_still_learns_the_key() {
    // Registration is deliberately not tied to the money moving. A node
    // whose ledger disagrees about one balance would otherwise lose the
    // sender's key and be unable to verify anything from that account
    // ever again -- one coin out of step, and it stops following the
    // chain at all.
    let mut ledger = Ledger::new();
    let sender = KeyPair::generate();
    let receiver = KeyPair::generate().address();
    let first = Transaction::new_signed(&sender, TEST_CHAIN, 0, receiver, 100_000, 1_800_000_000).unwrap();

    // Nothing was ever credited, so this cannot commit.
    assert!(ledger.commit_transaction(&first).is_err());
    ledger.register_sender(&first).unwrap();

    let second = Transaction::new_signed(&sender, TEST_CHAIN, 1, receiver, 100_000, 1_800_000_001).unwrap();
    assert!(
        second.verify(&ledger).is_ok(),
        "the key is on record even though the payment was not affordable"
    );
    assert!(ledger.registered_key(&sender.address()).is_some());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_node_that_disagrees_about_a_balance_does_not_follow_the_chain() {
    // The disagreement here is a testnet artefact -- `credit_genesis`
    // never goes into a block, so a node that has only ever seen blocks
    // can't reproduce it -- but the shape is what matters: one node
    // thinks an account cannot afford what another node's chain says it
    // spent.
    let dir_rich = temp_dir("follow-rich");
    let dir_poor = temp_dir("follow-poor");
    let receiver = KeyPair::generate().address();
    let blocks = 6u64;

    let clock = Clock::manual(GENESIS_TIME);
    let rich = solo(&dir_rich, [35u8; 32], clock.clone()).await;
    let sender = KeyPair::generate();
    fund(&rich, &sender).await;
    pay(&rich, &clock, &sender, 0, blocks, receiver).await;
    assert_eq!(rich.chain_len().await, blocks as usize);

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let serving = Arc::clone(&rich);
    tokio::spawn(async move {
        let _ = serving.listen(listener).await;
    });
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;

    // The poor node shares the validator set but was never told about
    // the sender's balance, so not one of these payments will commit
    // for it.
    let keypair = KeyPair::from_seed(&[35u8; 32]);
    let validators: Vec<(Address, PublicKey)> = vec![(keypair.address(), keypair.public_key().clone())];
    let mut poor = Node::load(
        KeyPair::generate(),
        TEST_CHAIN,
        validators.clone(),
        GENESIS_TIME,
        dir_poor.clone(),
    )
    .await
    .unwrap()
    .with_clock(Clock::manual(GENESIS_TIME + blocks * ROUND_SECS));
    poor.add_peer(validators[0].0, addr);
    let poor = Arc::new(poor);

    // The votes on every block vouch for the state at its parent, and this
    // node has another one from the first block on: it can't count them, so
    // it stops rather than follow a chain it can't vouch for. It used to
    // follow along, disagreeing about the money; that is what the state in
    // the votes is there to catch.
    assert_eq!(poor.sync_with_peers().await, 0, "it can't count the votes of a state it doesn't have");
    assert_eq!(poor.balance(&receiver).await, 0);

    for dir in [dir_rich, dir_poor] {
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_payment_from_a_sender_nobody_has_a_key_for_is_refused() {
    // The failure mode this rule has to have: not "accepted anyway".
    let dir = temp_dir("unknown");
    let receiver = KeyPair::generate().address();
    let clock = Clock::manual(GENESIS_TIME);
    let node = solo(&dir, [33u8; 32], clock.clone()).await;

    let stranger = KeyPair::generate();
    node.credit_genesis(stranger.address(), 1_000_000_000).await.unwrap();

    // Nonce 1 from an account that has never spent: correctly signed,
    // correctly funded, and unverifiable by anyone.
    clock.set(GENESIS_TIME + 55);
    let tx = Transaction::new_signed(&stranger, TEST_CHAIN, 1, receiver, 100_000, 1_800_000_000).unwrap();
    assert!(!node.submit_transaction(tx).await.is_approved(), "it should not be approved");
    assert!(node.run_round(0, 0).await.unwrap().is_none(), "and nothing to put in a block");
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn repeating_the_key_after_the_first_time_is_refused() {
    // Permitting it would give one payment two encodings and so two
    // hashes -- the same funds spendable twice as far as anything keyed
    // by transaction hash can tell.
    let dir = temp_dir("repeat");
    let receiver = KeyPair::generate().address();
    let clock = Clock::manual(GENESIS_TIME);
    let node = solo(&dir, [34u8; 32], clock.clone()).await;

    let sender = KeyPair::generate();
    fund(&node, &sender).await;
    pay(&node, &clock, &sender, 0, 1, receiver).await;

    clock.set(GENESIS_TIME + ROUND_SECS + 55);
    let mut padded = Transaction::new_signed(&sender, TEST_CHAIN, 1, receiver, 100_000, 1_800_000_100).unwrap();
    padded.body.sender_public_key = sender.public_key().to_bytes();
    padded.signature = sender.sign(&padded.body.canonical_bytes()).to_bytes();

    assert!(
        !node.submit_transaction(padded).await.is_approved(),
        "genuinely signed by the right key, and still refused"
    );
    let _ = std::fs::remove_dir_all(&dir);
}
