//! What an address earns without being paid, as a wallet gets to see it.

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use depan_core::{ChainId, Transaction, COMMITTEE_INTERVAL_ROUNDS};
use depan_crypto::KeyPair;
use depan_node::test_dir::TempDir;
use depan_node::{Clock, Node};
use tokio::net::TcpListener;

const TEST_CHAIN: ChainId = ChainId(9);
const GENESIS_TIME: u64 = 1_800_000_000;
const SEED: [u8; 32] = [71u8; 32];

fn temp_dir(name: &str) -> TempDir {
    TempDir::new(&format!("earnings-{name}"))
}

async fn solo(dir: &Path, clock: Clock) -> Arc<Node> {
    let key = KeyPair::from_seed(&SEED);
    let validators = vec![(key.address(), key.public_key().clone())];
    let node = Node::load(key, TEST_CHAIN, validators, GENESIS_TIME, dir.to_path_buf())
        .await
        .unwrap()
        .with_clock(clock);
    Arc::new(node)
}

/// A block with one payment at `round`, whose fee all goes to the only validator.
/// From a new sender each time: a sender gets one payment into three blocks.
async fn pay(node: &Node, clock: &Clock, round: u64) {
    clock.set(GENESIS_TIME + round * 60);
    let payer = KeyPair::generate();
    node.credit_genesis(payer.address(), 10_000_000).await.unwrap();
    let tx = Transaction::new_signed(&payer, TEST_CHAIN, 0, KeyPair::generate().address(), 1_000_000, clock.now()).unwrap();
    node.submit_transaction(tx).await;
    tokio::time::sleep(Duration::from_millis(2)).await;
    assert!(node.run_round(round, 0).await.unwrap().is_some(), "round {round}");
}

const FEE: u64 = 100;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn fees_are_listed_by_the_hour_and_match_the_balance() {
    let dir = temp_dir("hours");
    let clock = Clock::manual(GENESIS_TIME);
    let node = solo(&dir, clock.clone()).await;
    let payer = KeyPair::generate();
    node.credit_genesis(payer.address(), 1_000_000_000).await.unwrap();

    pay(&node, &clock, 1).await;
    pay(&node, &clock, 2).await;
    pay(&node, &clock, COMMITTEE_INTERVAL_ROUNDS + 1).await;

    let me = node.address();
    let (hours, complete) = node.earnings_of(me, 0).await;
    assert!(complete);
    assert_eq!(hours.len(), 2);
    assert_eq!((hours[0].interval, hours[0].fees), (0, 2 * FEE));
    assert_eq!((hours[1].interval, hours[1].fees), (1, FEE));
    let earned: u64 = hours.iter().map(|h| h.mining + h.fees + h.vesting).sum();
    assert_eq!(earned, node.balance(&me).await, "the list explains the whole balance");

    let (recent, _) = node.earnings_of(me, COMMITTEE_INTERVAL_ROUNDS).await;
    assert_eq!(recent.len(), 1, "from the hour asked for");

    let (nothing, _) = node.earnings_of(payer.address(), 0).await;
    assert!(nothing.is_empty(), "paying earns nothing");

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_light_wallet_gets_what_it_earned_from_a_node() {
    let dir = temp_dir("light");
    let clock = Clock::manual(GENESIS_TIME);
    let node = solo(&dir, clock.clone()).await;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let listening = node.clone();
    tokio::spawn(async move {
        let _ = listening.listen(listener).await;
    });

    let payer = KeyPair::generate();
    node.credit_genesis(payer.address(), 1_000_000_000).await.unwrap();
    pay(&node, &clock, 1).await;

    let wallet = depan_node::LightWallet::new(KeyPair::from_seed(&SEED), TEST_CHAIN, vec![addr]);
    let (hours, complete) = wallet.fetch_earnings(0).await.unwrap();
    assert!(complete);
    assert_eq!(hours.len(), 1);
    assert_eq!(hours[0].fees, FEE);

    let _ = std::fs::remove_dir_all(&dir);
}

/// Past a ledger snapshot, so a restart doesn't replay the earliest blocks.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_restart_keeps_what_was_earned_and_without_the_database_rebuilds_it_from_the_blocks() {
    let dir = temp_dir("restart");
    let clock = Clock::manual(GENESIS_TIME);
    let me;
    let before;
    {
        let node = solo(&dir, clock.clone()).await;
        me = node.address();
        let payer = KeyPair::generate();
        node.credit_genesis(payer.address(), 10_000_000_000).await.unwrap();
        for round in 1..=130 {
            pay(&node, &clock, round).await;
        }
        before = node.earnings_of(me, 0).await;
        assert!(before.1);
        assert_eq!(before.0.iter().map(|h| h.fees).sum::<u64>(), 130 * FEE);
    }
    assert!(dir.join("state.redb").exists(), "written with every block");

    {
        let node = solo(&dir, clock.clone()).await;
        assert_eq!(node.earnings_of(me, 0).await, before, "the same after a restart");
    }

    // Without the database the node starts over from the blocks, which are
    // all still here, and comes to the same.
    std::fs::remove_file(dir.join("state.redb")).unwrap();
    let node = solo(&dir, clock.clone()).await;
    assert_eq!(node.earnings_of(me, 0).await, before, "rebuilt from the blocks");
    assert_eq!(node.balance(&me).await, 130 * FEE);

    let _ = std::fs::remove_dir_all(&dir);
}
