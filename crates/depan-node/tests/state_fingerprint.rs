//! The fingerprint of a node's state (`docs/snapshot-ontwerp.md`, step 1):
//! not yet in any block, so what has to hold is that it is a function of
//! the chain alone. However a node got where it is -- running throughout,
//! restarted from its database, or rebuilt from its blocks -- the same
//! chain gives the same fingerprint.

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use depan_core::{ChainId, Transaction};
use depan_crypto::{Address, KeyPair, PublicKey};
use depan_node::test_dir::TempDir;
use depan_node::{Clock, Node};

const TEST_CHAIN: ChainId = ChainId(42);
const GENESIS_TIME: u64 = 1_700_000_000;
const ROUND_SECS: u64 = 60;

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

/// One payment a round from `sender` or a companion, in turn by round, to a
/// new receiver each time, so the blocks spread over many accounts and
/// buckets.
async fn pay(node: &Arc<Node>, clock: &Clock, sender: &KeyPair, start_round: u64, count: u64) {
    let companions = companions(sender);
    let payers = [sender, &companions[0], &companions[1]];
    for round in start_round..start_round + count {
        let payer = payers[(round % 3) as usize];
        let nonce = node.next_nonce(&payer.address()).await;
        clock.set(GENESIS_TIME + round * ROUND_SECS + 55);
        let receiver = KeyPair::generate().address();
        let tx = Transaction::new_signed(payer, TEST_CHAIN, nonce, receiver, 100_000, 1_800_000_000 + round).unwrap();
        node.submit_transaction(tx).await;
        node.run_round(round, 0).await.unwrap().expect("the only validator proposes");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_same_chain_gives_the_same_fingerprint_however_the_node_got_there() {
    let dir = TempDir::new("fingerprint-restart");
    let seed = [21u8; 32];
    let sender = KeyPair::generate();

    let clock = Clock::manual(GENESIS_TIME);
    let node = solo(&dir, seed, clock.clone()).await;
    fund(&node, &sender).await;
    let empty = node.state_fingerprint().await;
    pay(&node, &clock, &sender, 0, 20).await;
    let running = node.state_fingerprint().await;
    assert_eq!(running.height, 20);
    assert_ne!(running.accounts, empty.accounts);
    drop(node);
    tokio::time::sleep(Duration::from_millis(50)).await;

    // From the buckets in its database.
    let clock = Clock::manual(GENESIS_TIME + 20 * ROUND_SECS);
    let node = solo(&dir, seed, clock.clone()).await;
    assert_eq!(node.state_fingerprint().await, running, "a restart changes nothing");

    // Carrying on from those buckets...
    pay(&node, &clock, &sender, 20, 5).await;
    let carried_on = node.state_fingerprint().await;
    assert_eq!(carried_on.height, 25);
    drop(node);
    tokio::time::sleep(Duration::from_millis(50)).await;

    // ...ends where a rebuild from the blocks ends.
    std::fs::remove_file(dir.join("state.redb")).unwrap();
    let node = solo(&dir, seed, Clock::manual(GENESIS_TIME + 25 * ROUND_SECS)).await;
    assert_eq!(node.chain_len().await, 25, "it replayed the chain");
    assert_eq!(node.state_fingerprint().await, carried_on, "and came to the same state");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_node_with_no_storage_comes_to_the_same_fingerprint() {
    // The same blocks, one node keeping its ledger on disk and one in
    // memory only: the store underneath must make no difference.
    let dir = TempDir::new("fingerprint-memory");
    let seed = [22u8; 32];
    let keypair = KeyPair::from_seed(&seed);
    let validators: Vec<(Address, PublicKey)> = vec![(keypair.address(), keypair.public_key().clone())];
    let sender = KeyPair::generate();

    let clock = Clock::manual(GENESIS_TIME);
    let on_disk = solo(&dir, seed, clock.clone()).await;
    fund(&on_disk, &sender).await;
    pay(&on_disk, &clock, &sender, 0, 10).await;

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let serving = Arc::clone(&on_disk);
    tokio::spawn(async move {
        let _ = serving.listen(listener).await;
    });
    tokio::time::sleep(Duration::from_millis(50)).await;

    let mut memory = Node::new(KeyPair::generate(), TEST_CHAIN, validators.clone(), GENESIS_TIME).with_clock(clock.clone());
    memory.add_peer(validators[0].0, addr);
    let memory = Arc::new(memory);
    fund(&memory, &sender).await;
    assert_eq!(memory.sync_with_peers().await, 10, "it took all ten blocks");
    assert_eq!(memory.state_fingerprint().await, on_disk.state_fingerprint().await);
}
