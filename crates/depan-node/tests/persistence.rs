//! Integration tests proving state actually survives a restart: build a
//! node, do things to it, drop it (simulating process exit), reconstruct
//! it from the same data directory via `Node::load`, and check the
//! reloaded state matches. Every node here uses a keypair derived from a
//! fixed seed (`KeyPair::from_seed`) rather than `KeyPair::generate`,
//! since a real restart reloads the *same* identity from a wallet file --
//! `KeyPair` isn't `Clone`, so a fixed seed is how the test gets the same
//! identity back after "dropping" the original.

use depan_core::ChainId;

/// Any network -- these tests only need signatures bound to one.
const TEST_CHAIN: ChainId = ChainId(42);

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use depan_core::{
    Block, GenesisConfig, Transaction, GENESIS_START_ALLOCATION,
};
use depan_crypto::{Address, Hash256, KeyPair};
use depan_node::test_dir::TempDir;
use depan_node::wire::{read_message, write_message};
use depan_node::{Clock, Node, Request, Response};
use tokio::net::{TcpListener, TcpStream};

fn temp_dir(name: &str) -> TempDir {
    TempDir::new(&format!("node-persistence-{name}"))
}

async fn send_request(addr: SocketAddr, request: &Request) -> Response {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    write_message(&mut stream, request).await.unwrap();
    read_message(&mut stream).await.unwrap()
}

fn forged_transaction() -> Transaction {
    let real_sender = KeyPair::generate();
    let attacker = KeyPair::generate();
    let receiver = KeyPair::generate();
    let mut tx = Transaction::new_signed(&real_sender, TEST_CHAIN, 0, receiver.address(), 1_000, 1_800_000_000).unwrap();
    tx.signature = attacker.sign(&tx.body.canonical_bytes()).to_bytes();
    tx
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn chain_and_ledger_survive_a_restart() {
    let data_dir = temp_dir("chain-restart");
    let seed_a = [11u8; 32];
    let seed_b = [12u8; 32];
    let keypair_a = KeyPair::from_seed(&seed_a);
    let keypair_b = KeyPair::from_seed(&seed_b);
    let address_a = keypair_a.address();
    let address_b = keypair_b.address();
    let validators = vec![
        (address_a, keypair_a.public_key().clone()),
        (address_b, keypair_b.public_key().clone()),
    ];

    let listener_a = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr_a = listener_a.local_addr().unwrap();
    let listener_b = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr_b = listener_b.local_addr().unwrap();

    // node_a is the persistent node under test; node_b is a plain
    // in-memory peer that only exists so a's transactions have someone to
    // vote (a lone, zero-peer node can never reach consensus -- see
    // economics.rs's build_network for the same reasoning).
    // One clock for both: a node certifies a block only for the round
    // its own clock says is happening, so they have to agree on it.
    let genesis_time = 1_700_000_000;
    let clock = Clock::manual(genesis_time);
    let mut node_a = Node::load(keypair_a, TEST_CHAIN, validators.clone(), genesis_time, &*data_dir)
        .await
        .unwrap()
        .with_clock(clock.clone());
    node_a.set_listen_addr(addr_a);
    node_a.add_peer(address_b, addr_b);
    let node_a = Arc::new(node_a);

    let mut node_b = Node::new(keypair_b, TEST_CHAIN, validators.clone(), genesis_time).with_clock(clock.clone());
    node_b.set_listen_addr(addr_b);
    node_b.add_peer(address_a, addr_a);
    let node_b = Arc::new(node_b);

    for (node, listener) in [(node_a.clone(), listener_a), (node_b.clone(), listener_b)] {
        tokio::spawn(async move {
            let _ = node.listen(listener).await;
        });
    }
    tokio::time::sleep(Duration::from_millis(50)).await;

    let sender = KeyPair::generate();
    let receiver = KeyPair::generate();
    node_a.credit_genesis(sender.address(), 1_000_000).await.unwrap();
    node_b.credit_genesis(sender.address(), 1_000_000).await.unwrap();

    let tx = Transaction::new_signed(&sender, TEST_CHAIN, 0, receiver.address(), 1_000, 1_800_000_000).unwrap();
    assert!(node_a.submit_transaction(tx).await.is_approved());

    let mut produced = false;
    for round in 0..8u64 {
        clock.set(genesis_time + round * 60);
        for node in [&node_a, &node_b] {
            if node.run_round(round, 0).await.unwrap().is_some() {
                produced = true;
            }
        }
        if produced {
            break;
        }
    }
    assert!(produced, "expected a block within 8 rounds");
    tokio::time::sleep(Duration::from_millis(150)).await;

    let height_before = node_a.chain_len().await;
    let balance_before = node_a.balance(&receiver.address()).await;
    let sender_balance_before = node_a.balance(&sender.address()).await;
    let nonce_before = node_a.next_nonce(&sender.address()).await;
    assert!(height_before >= 1);
    assert_eq!(balance_before, 1_000);

    drop(node_a); // simulate the process exiting

    // "Restart": reconstruct from the same data directory and identity.
    let keypair_a_reloaded = KeyPair::from_seed(&seed_a);
    let node_a_reloaded = Node::load(keypair_a_reloaded, TEST_CHAIN, validators, 1_700_000_000, &*data_dir).await.unwrap();

    assert_eq!(node_a_reloaded.chain_len().await, height_before);
    assert_eq!(node_a_reloaded.balance(&receiver.address()).await, balance_before);
    assert_eq!(node_a_reloaded.balance(&sender.address()).await, sender_balance_before);
    assert_eq!(node_a_reloaded.next_nonce(&sender.address()).await, nonce_before);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn excluded_validator_stays_excluded_after_restart() {
    let data_dir = temp_dir("reputation-restart");
    let seed = [21u8; 32];
    let keypair = KeyPair::from_seed(&seed);
    let malicious_keypair = KeyPair::generate();
    let validators = vec![
        (keypair.address(), keypair.public_key().clone()),
        (malicious_keypair.address(), malicious_keypair.public_key().clone()),
    ];

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let node = Node::load(keypair, TEST_CHAIN, validators.clone(), 1_700_000_000, &*data_dir).await.unwrap();
    let node = Arc::new(node);
    let listen_node = node.clone();
    tokio::spawn(async move {
        let _ = listen_node.listen(listener).await;
    });
    tokio::time::sleep(Duration::from_millis(50)).await;

    let bad_block = Block::propose(&malicious_keypair, TEST_CHAIN, node.current_round(), 1_800_000_000, Hash256::ZERO, vec![forged_transaction()]).unwrap();
    send_request(addr, &Request::AnnounceWholeBlock(bad_block)).await;
    assert!(node.is_validator_excluded(&malicious_keypair.address()).await);

    drop(node);

    let keypair_reloaded = KeyPair::from_seed(&seed);
    let node_reloaded = Node::load(keypair_reloaded, TEST_CHAIN, validators, 1_700_000_000, &*data_dir).await.unwrap();
    assert!(
        node_reloaded.is_validator_excluded(&malicious_keypair.address()).await,
        "exclusion must survive a restart -- equivocation/invalid-block proof is never in the block log itself"
    );
}

#[tokio::test]
async fn genesis_allocation_is_not_reapplied_after_restart_and_balances_survive() {
    let data_dir = temp_dir("genesis-restart");
    let seed = [31u8; 32];
    let participants: [Address; 5] = std::array::from_fn(|_| KeyPair::generate().address());
    let config = GenesisConfig {
        genesis_participants: participants,
    };

    let keypair = KeyPair::from_seed(&seed);
    let node = Node::load(keypair, TEST_CHAIN, vec![], 1_700_000_000, &*data_dir).await.unwrap();
    let applied = node.apply_genesis_if_needed(&config).await.unwrap();
    assert!(applied);
    assert_eq!(node.balance(&participants[0]).await, GENESIS_START_ALLOCATION);
    drop(node);

    // Restart: Node::load alone (before apply_genesis_if_needed is even
    // called again) must already show the credited balances -- genesis
    // credits aren't blocks, so this only works if load() re-applies the
    // persisted credit list itself.
    let keypair_reloaded = KeyPair::from_seed(&seed);
    let node_reloaded = Node::load(keypair_reloaded, TEST_CHAIN, vec![], 1_700_000_000, &*data_dir).await.unwrap();
    assert_eq!(
        node_reloaded.balance(&participants[0]).await,
        GENESIS_START_ALLOCATION,
        "genesis credits must be restored by load() alone, before apply_genesis_if_needed runs again"
    );

    let applied_again = node_reloaded.apply_genesis_if_needed(&config).await.unwrap();
    assert!(!applied_again, "genesis must not be reapplied after a restart");
    assert_eq!(
        node_reloaded.balance(&participants[0]).await,
        GENESIS_START_ALLOCATION,
        "balance must not double from a second apply attempt"
    );
}

#[tokio::test]
async fn a_brand_new_data_directory_starts_empty() {
    let data_dir = temp_dir("fresh-start");
    let keypair = KeyPair::from_seed(&[51u8; 32]);
    let node = Node::load(keypair, TEST_CHAIN, vec![], 1_700_000_000, &*data_dir).await.unwrap();
    assert_eq!(node.chain_len().await, 0);
    assert!(node.excluded_validators().await.is_empty());
}
