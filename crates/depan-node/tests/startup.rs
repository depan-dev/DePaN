//! Tests for what a node does at startup, and what it keeps in memory
//! while it runs.
//!
//! Rebuilding the ledger from the first block ever committed cost about
//! 25 µs per transaction -- 36 seconds of startup per day of full blocks,
//! and nearly four hours after a year -- and holding every block in
//! memory cost 8 GB a day. A node now starts from a ledger snapshot and
//! keeps only a tail of recent blocks, reading older ones from disk when
//! a peer asks for them.
//!
//! What has to hold: the snapshot gives the same answer a full replay
//! would, a restart still lands on the right branch after a
//! reorganization, and the blocks that are no longer in memory are still
//! there to be served.

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use depan_core::{ChainId, Transaction};
use depan_crypto::{Address, KeyPair, PublicKey};
use depan_node::test_dir::TempDir;
use depan_node::{Clock, Node};

/// Any network -- these tests only need signatures bound to one.
const TEST_CHAIN: ChainId = ChainId(42);
const GENESIS_TIME: u64 = 1_700_000_000;
const ROUND_SECS: u64 = 60;

/// More than the 16 blocks a node keeps in memory, and enough for a
/// ledger snapshot to have been written at 128 -- no: deliberately
/// *fewer* than that, so these tests also cover the case where the
/// snapshot hasn't happened yet and the replay is the whole chain.
const BLOCKS: u64 = 20;

fn temp_dir(name: &str) -> TempDir {
    TempDir::new(&format!("startup-{name}"))
}

/// A single-validator node, so a round needs only its own vote and these
/// tests stay about storage rather than consensus.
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

/// Give `sender` something to spend, the way a testnet does: off-chain,
/// never inside a block. Any *other* node expected to apply those blocks
/// needs the same call -- a node that has only ever seen blocks cannot
/// derive this, and a transaction it can't afford to commit is one whose
/// sender key never gets registered either.
async fn fund(node: &Arc<Node>, sender: &KeyPair) {
    node.credit_genesis(sender.address(), 1_000_000_000).await.unwrap();
    for payer in companions(sender) {
        node.credit_genesis(payer.address(), 1_000_000_000).await.unwrap();
    }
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

/// Commit `count` blocks of one payment each, and report what the
/// receiver ends up holding.
async fn produce(node: &Arc<Node>, clock: &Clock, count: u64, receiver: Address) -> u64 {
    let sender = KeyPair::generate();
    fund(node, &sender).await;
    produce_from(node, clock, &sender, 0, count, receiver).await
}

/// The same, picking the chain up at `start_round` -- for a node that has
/// been restarted and carries on where it left off. Nonces continue from
/// wherever this node thinks the sender is, so the caller doesn't have to
/// track them.
async fn produce_from(
    node: &Arc<Node>,
    clock: &Clock,
    sender: &KeyPair,
    start_round: u64,
    count: u64,
    receiver: Address,
) -> u64 {
    produce_every(node, clock, sender, start_round, count, 1, receiver).await
}

/// The same again, but filling only every `stride`-th round and letting
/// the ones in between pass empty -- which is what an ordinary chain
/// looks like whenever there is nothing to pay. It is the case where a
/// count of blocks and a span of time stop meaning the same thing.
async fn produce_every(
    node: &Arc<Node>,
    clock: &Clock,
    sender: &KeyPair,
    start_round: u64,
    count: u64,
    stride: u64,
    receiver: Address,
) -> u64 {
    let companions = companions(sender);
    let payers = [sender, &companions[0], &companions[1]];
    let mut paid = 0u64;
    for step in 0..count {
        let round = start_round + step * stride;
        // In turn, by round, so a chain carried on later goes on the same way.
        let payer = payers[((round / stride) % 3) as usize];
        let nonce = node.next_nonce(&payer.address()).await;
        clock.set(GENESIS_TIME + round * ROUND_SECS + 55);
        let tx = Transaction::new_signed(payer, TEST_CHAIN, nonce, receiver, 100_000, 1_800_000_000 + round).unwrap();
        node.submit_transaction(tx).await;
        node.run_round(round, 0).await.unwrap().expect("the only validator proposes");
        paid += 100_000;
    }
    paid
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_restart_lands_on_the_same_ledger_without_replaying_everything() {
    let dir = temp_dir("same-ledger");
    let seed = [11u8; 32];
    let receiver = KeyPair::generate().address();

    let clock = Clock::manual(GENESIS_TIME);
    let node = solo(&dir, seed, clock.clone()).await;
    let paid = produce(&node, &clock, BLOCKS, receiver).await;
    let height = node.chain_len().await;
    let own = node.address();
    let mined = node.balance(&own).await;
    assert_eq!(height, BLOCKS as usize);
    drop(node);

    let reloaded = solo(&dir, seed, Clock::manual(GENESIS_TIME + BLOCKS * ROUND_SECS)).await;
    assert_eq!(reloaded.chain_len().await, height, "the chain came back the same length");
    assert_eq!(reloaded.balance(&receiver).await, paid, "and with the same balances");
    assert_eq!(reloaded.balance(&own).await, mined, "including what it mined itself");
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn blocks_no_longer_in_memory_are_still_served_from_disk() {
    // The whole point of not keeping the chain in memory: a node must
    // still be able to hand a syncing peer block 0 after committing
    // twenty more.
    let dir = temp_dir("served-from-disk");
    let receiver = KeyPair::generate().address();

    let clock = Clock::manual(GENESIS_TIME);
    let node = solo(&dir, [12u8; 32], clock.clone()).await;
    produce(&node, &clock, BLOCKS, receiver).await;

    for position in 0..BLOCKS {
        let block = node
            .block_at(position)
            .await
            .unwrap_or_else(|| panic!("block {position} should still be readable"));
        assert_eq!(block.header.height, position, "and be the right one");
    }
    assert!(node.block_at(BLOCKS).await.is_none(), "but not one that doesn't exist");
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_node_with_no_storage_still_works_from_memory_alone() {
    // `Node::new` has no data directory at all. Everything it holds is
    // the tail, and reaching past it simply finds nothing -- no panic,
    // no error, just a peer that can't be helped with old history.
    let keypair = KeyPair::generate();
    let validators: Vec<(Address, PublicKey)> = vec![(keypair.address(), keypair.public_key().clone())];
    let clock = Clock::manual(GENESIS_TIME);
    let node = Arc::new(Node::new(keypair, TEST_CHAIN, validators, GENESIS_TIME).with_clock(clock.clone()));

    let receiver = KeyPair::generate().address();
    let paid = produce(&node, &clock, BLOCKS, receiver).await;

    assert_eq!(node.chain_len().await, BLOCKS as usize);
    assert_eq!(node.balance(&receiver).await, paid);
    // The tail is 16 blocks, so the first few are gone and unrecoverable.
    assert!(node.block_at(BLOCKS - 1).await.is_some(), "the tip is in memory");
    assert!(node.block_at(0).await.is_none(), "the oldest is not, and there is no disk");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_restart_after_many_blocks_starts_from_the_state_database() {
    // The database is written with every block, so a restart picks up at
    // the last one rather than replaying the chain. Asserted on the result
    // rather than on the timing, which would be a flaky thing to test.
    let dir = temp_dir("snapshot");
    let seed = [13u8; 32];
    let receiver = KeyPair::generate().address();
    let blocks = 140u64;

    let clock = Clock::manual(GENESIS_TIME);
    let node = solo(&dir, seed, clock.clone()).await;
    let paid = produce(&node, &clock, blocks, receiver).await;
    let own = node.address();
    let mined = node.balance(&own).await;
    drop(node);

    assert!(dir.join("state.redb").exists(), "the state database should have been written");
    assert!(!dir.join("ledger.json").exists(), "and no whole-ledger snapshot any more");

    let reloaded = solo(&dir, seed, Clock::manual(GENESIS_TIME + blocks * ROUND_SECS)).await;
    assert_eq!(reloaded.chain_len().await, blocks as usize);
    assert_eq!(reloaded.balance(&receiver).await, paid, "the database has to agree with a full replay");
    assert_eq!(reloaded.balance(&own).await, mined);
    assert_eq!(reloaded.stored_counts().await.map(|(accounts, _)| accounts > 0), Some(true));
    // And the chain it skipped is still readable.
    assert_eq!(reloaded.block_at(0).await.unwrap().header.height, 0);
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_database_describing_more_chain_than_exists_is_rebuilt() {
    // The database is a shortcut to an answer the chain already has. When
    // the two disagree about how much chain there is, the chain wins and
    // the node rebuilds the database from it.
    let dir = temp_dir("too-much-chain");
    let seed = [14u8; 32];
    let receiver = KeyPair::generate().address();

    let clock = Clock::manual(GENESIS_TIME);
    let node = solo(&dir, seed, clock.clone()).await;
    produce(&node, &clock, 140, receiver).await;
    drop(node);
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(dir.join("state.redb").exists());

    // Half the chain disappears -- a truncated disk, a partial restore.
    // The database now describes blocks that aren't there.
    let segment = dir.join("blocks-000000.log");
    let bytes = std::fs::read(&segment).unwrap();
    std::fs::write(&segment, &bytes[..bytes.len() / 2]).unwrap();

    let reloaded = solo(&dir, seed, Clock::manual(GENESIS_TIME + 140 * ROUND_SECS)).await;
    let height = reloaded.chain_len().await;
    assert!(height > 0 && height < 140, "it should have come back on the shorter chain, got {height}");
    assert_eq!(
        reloaded.balance(&receiver).await,
        height as u64 * 100_000,
        "and with the balances that shorter chain implies, not the database's"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_database_naming_a_tip_the_chain_does_not_end_on_is_refused() {
    // The other way the two can disagree: the right number of blocks, a
    // different history -- a database copied in from another node. Starting
    // anyway would mean serving balances nobody else agrees with.
    let dir = temp_dir("wrong-tip");
    let other = temp_dir("wrong-tip-other");
    let seed = [15u8; 32];

    for (dir, receiver) in [(&dir, KeyPair::generate().address()), (&other, KeyPair::generate().address())] {
        let clock = Clock::manual(GENESIS_TIME);
        let node = solo(dir, seed, clock.clone()).await;
        produce(&node, &clock, 20, receiver).await;
        drop(node);
    }
    tokio::time::sleep(Duration::from_millis(50)).await;
    std::fs::copy(other.join("state.redb"), dir.join("state.redb")).unwrap();

    let keypair = KeyPair::from_seed(&seed);
    let validators: Vec<(Address, PublicKey)> = vec![(keypair.address(), keypair.public_key().clone())];
    let result = Node::load(keypair, TEST_CHAIN, validators, GENESIS_TIME, dir.to_path_buf()).await;
    assert!(result.is_err(), "a database naming a tip the chain doesn't end on must not be believed");
    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_dir_all(&other);
}

/// Old blocks are dropped from disk once a ledger snapshot accounts for
/// them, and a node carries on as if they were never there.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn blocks_past_the_retention_window_are_dropped_from_disk() {
    let dir = temp_dir("pruned");
    let seed = [16u8; 32];
    let receiver = KeyPair::generate().address();

    // A retention of one round, so pruning is bounded only by what the
    // snapshot covers -- which is the rule that actually matters.
    let clock = Clock::manual(GENESIS_TIME);
    let keypair = KeyPair::from_seed(&seed);
    let validators: Vec<(Address, PublicKey)> = vec![(keypair.address(), keypair.public_key().clone())];
    let node = Arc::new(
        Node::load(keypair, TEST_CHAIN, validators.clone(), GENESIS_TIME, dir.to_path_buf())
            .await
            .unwrap()
            .with_clock(clock.clone())
            .with_retention_rounds(1),
    );
    let paid = produce(&node, &clock, 300, receiver).await;
    let height = node.chain_len().await;
    drop(node);

    // A whole segment's worth is gone; the segment holding recent blocks
    // is still there.
    assert!(!dir.join("blocks-000000.log").exists(), "the first segment should be gone");
    let kept: Vec<_> = std::fs::read_dir(&dir)
        .unwrap()
        .filter_map(|e| e.ok())
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| n.starts_with("blocks-"))
        .collect();
    assert!(!kept.is_empty(), "but not all of them: {kept:?}");

    // And the node comes back: the chain is the same height, the
    // balances are the same, only the old blocks can't be handed out.
    let reloaded = solo(&dir, seed, Clock::manual(GENESIS_TIME + 300 * ROUND_SECS)).await;
    assert_eq!(reloaded.chain_len().await, height, "the chain is still as tall");
    assert_eq!(reloaded.balance(&receiver).await, paid, "and the ledger still adds up");
    assert!(reloaded.block_at(0).await.is_none(), "block 0 is gone");
    assert!(
        reloaded.block_at(height as u64 - 1).await.is_some(),
        "the tip is not"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// The retention window is a span of time, not a number of blocks.
///
/// On a chain where every round is filled the two are the same thing,
/// and every other test here is on such a chain. They come apart as
/// soon as a round passes empty, which on a real network is most of
/// them: 300 blocks might be five hours of history or five months, and
/// "keep three days" has to mean three days either way.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_window_is_measured_in_time_and_not_in_blocks() {
    let dir = temp_dir("window-time");
    let seed = [19u8; 32];
    let receiver = KeyPair::generate().address();

    // One round in ten carries a payment, so 300 blocks span 3000
    // rounds rather than 300.
    let blocks = 300u64;
    let stride = 10u64;
    let retention = 200u64;

    let clock = Clock::manual(GENESIS_TIME);
    let keypair = KeyPair::from_seed(&seed);
    let validators: Vec<(Address, PublicKey)> = vec![(keypair.address(), keypair.public_key().clone())];
    let node = Arc::new(
        Node::load(keypair, TEST_CHAIN, validators, GENESIS_TIME, dir.to_path_buf())
            .await
            .unwrap()
            .with_clock(clock.clone())
            .with_retention_rounds(retention),
    );
    let sender = KeyPair::generate();
    fund(&node, &sender).await;
    produce_every(&node, &clock, &sender, 0, blocks, stride, receiver).await;

    let tip_round = node.block_at(blocks - 1).await.unwrap().header.height;
    drop(node);

    // The arithmetic this test turns on, asserted rather than assumed.
    let first_segment_ends_at_block = 255u64;
    assert_eq!(tip_round, (blocks - 1) * stride, "300 blocks spanning 2990 rounds");
    assert!(
        blocks - retention <= first_segment_ends_at_block,
        "counted in blocks, a window of {retention} reaches back past block {first_segment_ends_at_block}, \
         so the first segment would have been kept"
    );
    assert!(
        tip_round - retention > first_segment_ends_at_block * stride,
        "counted in rounds, that same segment ends at round {} and the window starts at {}",
        first_segment_ends_at_block * stride,
        tip_round - retention
    );

    assert!(
        !dir.join("blocks-000000.log").exists(),
        "blocks older than the window must go, however few blocks that is"
    );
    assert!(
        dir.join("blocks-000001.log").exists(),
        "and the ones inside it must stay"
    );

    // And the node still comes back on the shorter history.
    let reloaded = solo(&dir, seed, Clock::manual(GENESIS_TIME + blocks * stride * ROUND_SECS)).await;
    assert_eq!(reloaded.chain_len().await, blocks as usize);
    assert_eq!(reloaded.balance(&receiver).await, blocks * 100_000);
    let _ = std::fs::remove_dir_all(&dir);
}

/// Pruning never gets ahead of the snapshot that makes it safe.
///
/// Blocks are how the ledger is rebuilt. Dropping one that nothing has
/// summarised would leave a node unable to start -- so however short the
/// retention window is set, nothing goes until a snapshot covers it.
///
/// The case where that bites is a node whose snapshot is gone: deleted,
/// or refused at load because it disagreed with the chain. It replays
/// everything, knows the full height, and holds the only copy of its own
/// history -- and would, on its very next block, delete it and never be
/// able to start again. It has to wait until it has written a snapshot
/// of its own.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn without_its_database_a_node_rebuilds_it_before_anything_is_pruned() {
    // Blocks are how the ledger is rebuilt. A node whose database is gone
    // replays everything, and writes the database before its next block --
    // so by the time a short retention window prunes old blocks, the
    // database already accounts for them, and the node still starts.
    let dir = temp_dir("prune-bound");
    let seed = [17u8; 32];
    let receiver = KeyPair::generate().address();
    let blocks = 300u64; // more than one segment, so there is something to lose

    let clock = Clock::manual(GENESIS_TIME);
    let node = solo(&dir, seed, clock.clone()).await;
    let paid = produce(&node, &clock, blocks, receiver).await;
    drop(node);
    tokio::time::sleep(Duration::from_millis(50)).await;

    std::fs::remove_file(dir.join("state.redb")).unwrap();

    let clock = Clock::manual(GENESIS_TIME + blocks * ROUND_SECS);
    let keypair = KeyPair::from_seed(&seed);
    let validators: Vec<(Address, PublicKey)> = vec![(keypair.address(), keypair.public_key().clone())];
    let node = Arc::new(
        Node::load(keypair, TEST_CHAIN, validators, GENESIS_TIME, dir.to_path_buf())
            .await
            .unwrap()
            .with_clock(clock.clone())
            .with_retention_rounds(1),
    );
    assert_eq!(node.chain_len().await, blocks as usize, "it replayed the whole chain");
    assert!(dir.join("state.redb").exists(), "and wrote the database straight away");

    let extra = KeyPair::generate();
    fund(&node, &extra).await;
    let paid = paid + produce_from(&node, &clock, &extra, blocks, 1, receiver).await;
    drop(node);

    let reloaded = solo(&dir, seed, Clock::manual(GENESIS_TIME + (blocks + 1) * ROUND_SECS)).await;
    assert_eq!(reloaded.chain_len().await, blocks as usize + 1, "the node still starts");
    assert_eq!(reloaded.balance(&receiver).await, paid);
    let _ = std::fs::remove_dir_all(&dir);
}

/// A newcomer can still sync from the beginning when some peers have
/// pruned, as long as one of them kept everything.
///
/// Before pruning, every peer had every block and asking one was enough.
/// Now a peer that kept only recent history answers "nothing here" for
/// an old block -- truthfully -- and a newcomer that gave up there could
/// never join. It asks the next peer instead.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_newcomer_syncs_from_the_peer_that_kept_the_history() {
    use depan_node::Request;
    use std::net::SocketAddr;
    use tokio::net::TcpListener;

    let dir_pruned = temp_dir("sync-pruned");
    let dir_archive = temp_dir("sync-archive");
    let receiver = KeyPair::generate().address();

    // One chain, produced once and kept whole, then copied into a second
    // directory with its early segments removed -- a peer that pruned.
    // Pruning has its own test; what this one needs is a peer that
    // genuinely cannot answer for old blocks.
    let seed = [18u8; 32];
    let blocks = 300u64;
    let clock = Clock::manual(GENESIS_TIME);
    let archive = solo(&dir_archive, seed, clock.clone()).await;
    // One sender throughout, so the newcomer can be given the same
    // off-chain starting balance. Without it the newcomer cannot commit
    // these transactions, and a transaction that doesn't commit never
    // registers its sender's key -- which the very next block needs.
    let spender = KeyPair::generate();
    fund(&archive, &spender).await;
    produce_from(&archive, &clock, &spender, 0, blocks, receiver).await;
    let kept_height = archive.chain_len().await;
    drop(archive);

    std::fs::create_dir_all(&dir_pruned).unwrap();
    for entry in std::fs::read_dir(&dir_archive).unwrap().filter_map(|e| e.ok()) {
        let name = entry.file_name().to_string_lossy().into_owned();
        if name == "blocks-000000.log" {
            continue; // the segment this peer no longer keeps
        }
        std::fs::copy(entry.path(), dir_pruned.join(&name)).unwrap();
    }
    assert!(!dir_pruned.join("blocks-000000.log").exists(), "one peer pruned");
    assert!(dir_archive.join("blocks-000000.log").exists(), "the other kept everything");

    let keypair = KeyPair::from_seed(&seed);
    let validators: Vec<(Address, PublicKey)> = vec![(keypair.address(), keypair.public_key().clone())];

    // The pruned peer commits one more block, which makes it the taller
    // of the two and so the first a newcomer asks. Peers are held in a
    // map and come back in no particular order, so height is the only
    // thing that decides who is asked first -- without this the test
    // would only exercise the fallback about half the time. It is also
    // the realistic shape: the node still running is the one that
    // pruned, and the archive is the one that lags.
    let clock = Clock::manual(GENESIS_TIME + blocks * ROUND_SECS);
    let pruned = Arc::new(
        Node::load(
            KeyPair::from_seed(&seed),
            TEST_CHAIN,
            validators.clone(),
            GENESIS_TIME,
            dir_pruned.to_path_buf(),
        )
        .await
        .unwrap()
        .with_clock(clock.clone()),
    );
    produce_from(&pruned, &clock, &spender, blocks, 1, receiver).await;
    let tall_height = pruned.chain_len().await;
    assert_eq!(tall_height, kept_height + 1);
    drop(pruned);

    let clock = Clock::manual(GENESIS_TIME + (blocks + 1) * ROUND_SECS);
    let mut addrs: Vec<SocketAddr> = Vec::new();
    for dir in [&dir_pruned, &dir_archive] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        addrs.push(listener.local_addr().unwrap());
        let node = Arc::new(
            Node::load(
                KeyPair::from_seed(&seed),
                TEST_CHAIN,
                validators.clone(),
                GENESIS_TIME,
                dir.to_path_buf(),
            )
            .await
            .unwrap()
            .with_clock(clock.clone()),
        );
        tokio::spawn(async move {
            let _ = node.listen(listener).await;
        });
    }
    tokio::time::sleep(Duration::from_millis(50)).await;

    // The pruned peer really can't help with block 0 -- otherwise this
    // test would pass without the fallback ever being needed.
    let mut stream = tokio::net::TcpStream::connect(addrs[0]).await.unwrap();
    depan_node::wire::write_message(&mut stream, &Request::GetBlock { height: 0 })
        .await
        .unwrap();
    let response: depan_node::Response = depan_node::wire::read_message(&mut stream).await.unwrap();
    assert!(
        matches!(response, depan_node::Response::BlockAt(None)),
        "the pruned peer should have nothing at block 0, got {response:?}"
    );

    // A newcomer with an empty directory, peered with both.
    let newcomer_dir = temp_dir("sync-newcomer");
    let newcomer_key = KeyPair::generate();
    let mut newcomer = Node::load(
        newcomer_key,
        TEST_CHAIN,
        validators.clone(),
        GENESIS_TIME,
        newcomer_dir.to_path_buf(),
    )
    .await
    .unwrap()
    .with_clock(clock.clone());
    newcomer.add_peer(validators[0].0, addrs[0]);
    // Both peers share the validator's address, so the second has to go
    // in under a name of its own for the peer table to hold both.
    newcomer.add_peer(KeyPair::generate().address(), addrs[1]);
    let newcomer = Arc::new(newcomer);
    // The same off-chain starting balance the chain was built on. On a
    // real network this is the genesis allocation, which every node
    // applies from its config before it syncs a single block.
    fund(&newcomer, &spender).await;

    let applied = newcomer.sync_with_peers().await;
    assert_eq!(applied, tall_height, "the newcomer should have caught up completely");
    assert_eq!(newcomer.block_at(0).await.unwrap().header.height, 0, "including block 0");
    assert_eq!(
        newcomer.block_at(tall_height as u64 - 1).await.unwrap().header.height,
        tall_height as u64 - 1,
        "and the tip only the pruned peer had"
    );

    assert_eq!(
        newcomer.balance(&receiver).await,
        tall_height as u64 * 100_000,
        "and the ledger it rebuilt from those blocks agrees with the one that made them"
    );

    for dir in [dir_pruned, dir_archive, newcomer_dir] {
        let _ = std::fs::remove_dir_all(&dir);
    }
}
