//! The list of nodes and pools, end to end: from a submitted registration,
//! through a certified block on real sockets, to the same list on every node,
//! after a restart as well.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use depan_core::{Block, ChainId, NetworkRegistry, NodeRegistration, PoolCandidateRules, PoolRegistration, Registration};
use depan_crypto::{Address, Hash256, KeyPair, PublicKey};
use depan_node::{Clock, Node};
use tokio::net::TcpListener;

const TEST_CHAIN: ChainId = ChainId(42);
const NOW: u64 = 1_000;
const POOL_ENDPOINT: &str = "pool.example:7100";

/// A network of `count` validators with a genesis pool, whose clocks all
/// stand at round 0 of a chain that began exactly then.
async fn build_network(count: usize, pool: &KeyPair) -> Vec<Arc<Node>> {
    let keypairs: Vec<KeyPair> = (0..count).map(|_| KeyPair::generate()).collect();
    let validators: Vec<(Address, PublicKey)> = keypairs
        .iter()
        .map(|kp| (kp.address(), kp.public_key().clone()))
        .collect();

    let mut listeners = Vec::new();
    let mut addrs: Vec<SocketAddr> = Vec::new();
    for _ in 0..count {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        addrs.push(listener.local_addr().unwrap());
        listeners.push(listener);
    }

    let mut nodes = Vec::new();
    for (i, keypair) in keypairs.into_iter().enumerate() {
        let mut node = Node::new(keypair, TEST_CHAIN, validators.clone(), NOW)
            .with_clock(Clock::manual(NOW))
            .with_registry(NetworkRegistry::new(TEST_CHAIN, Some((pool.public_key(), POOL_ENDPOINT))).with_pool_candidate_rules(PoolCandidateRules::NONE));
        node.set_listen_addr(addrs[i]);
        for (j, &peer_addr) in addrs.iter().enumerate() {
            if j != i {
                node.add_peer(validators[j].0, peer_addr);
            }
        }
        nodes.push(Arc::new(node));
    }
    for (node, listener) in nodes.iter().cloned().zip(listeners) {
        tokio::spawn(async move {
            let _ = node.listen(listener).await;
        });
    }
    tokio::time::sleep(Duration::from_millis(50)).await;
    nodes
}

fn node_registration(node: &KeyPair, addr: &str, pool: &KeyPair) -> Registration {
    let mut registration = NodeRegistration::sign(node, TEST_CHAIN, addr.parse().unwrap(), NOW);
    registration.attest(pool, TEST_CHAIN);
    Registration::Node(registration)
}

/// Run the round on whichever node's turn it is.
async fn run_round(nodes: &[Arc<Node>], round: u64) -> Option<Block> {
    for node in nodes {
        if let Some(block) = node.run_round(round, 0).await.unwrap() {
            return Some(block);
        }
    }
    None
}

/// Whether every node has reached the same chain height, waiting a moment
/// for the announcement to arrive.
async fn wait_for_height(nodes: &[Arc<Node>], height: usize) {
    for _ in 0..100 {
        let mut all = true;
        for node in nodes {
            all &= node.chain_len().await == height;
        }
        if all {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("not every node reached height {height}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_registration_reaches_every_nodes_list_through_a_block() {
    let pool = KeyPair::generate();
    let nodes = build_network(3, &pool).await;
    let newcomer = KeyPair::generate();

    assert!(nodes[0].submit_registration(node_registration(&newcomer, "1.2.3.4:7100", &pool)).await);
    tokio::time::sleep(Duration::from_millis(100)).await;

    let block = run_round(&nodes, 0).await.expect("a registration alone is reason for a block");
    assert!(block.transactions.is_empty());
    assert_eq!(block.registrations.len(), 1);
    wait_for_height(&nodes, 1).await;

    for node in &nodes {
        let registry = node.registry().await;
        assert_eq!(registry.nodes()[&newcomer.address()].socket_addr, "1.2.3.4:7100".parse().unwrap());
        assert_eq!(registry.pools().len(), 1);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_block_with_only_registrations_pays_nobody() {
    let pool = KeyPair::generate();
    let nodes = build_network(1, &pool).await;
    let newcomer = KeyPair::generate();

    assert!(nodes[0].submit_registration(node_registration(&newcomer, "1.2.3.4:7100", &pool)).await);
    let block = run_round(&nodes, 0).await.unwrap();

    assert_eq!(nodes[0].balance(&block.proposer()).await, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_node_refuses_what_could_not_be_applied() {
    let pool = KeyPair::generate();
    let nodes = build_network(1, &pool).await;

    let stranger = KeyPair::generate();
    let unattested = node_registration(&KeyPair::generate(), "1.2.3.4:7100", &stranger);
    assert!(!nodes[0].submit_registration(unattested).await);

    let mut wrong_chain = NodeRegistration::sign(&KeyPair::generate(), ChainId(43), "1.2.3.4:7100".parse().unwrap(), NOW);
    wrong_chain.attest(&pool, TEST_CHAIN);
    assert!(!nodes[0].submit_registration(Registration::Node(wrong_chain)).await);

    assert!(run_round(&nodes, 0).await.is_none(), "nothing is waiting, so no block");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_second_claim_on_an_address_has_no_effect_and_the_block_still_counts() {
    let pool = KeyPair::generate();
    let nodes = build_network(1, &pool).await;
    let (a, b) = (KeyPair::generate(), KeyPair::generate());

    assert!(nodes[0].submit_registration(node_registration(&a, "1.2.3.4:7100", &pool)).await);
    assert!(nodes[0].submit_registration(node_registration(&b, "1.2.3.4:7100", &pool)).await);
    let block = run_round(&nodes, 0).await.unwrap();

    assert_eq!(block.registrations.len(), 2);
    assert_eq!(nodes[0].registry().await.nodes().len(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_pool_approved_by_the_genesis_pool_joins_and_can_attest() {
    let genesis_pool = KeyPair::generate();
    let nodes = build_network(1, &genesis_pool).await;

    let second_pool = KeyPair::generate();
    let mut registration = PoolRegistration::sign(&second_pool, TEST_CHAIN, "second.example", NOW);
    registration.approve(&genesis_pool, TEST_CHAIN);
    assert!(nodes[0].submit_registration(Registration::Pool(registration)).await);
    run_round(&nodes, 0).await.unwrap();
    assert!(nodes[0].registry().await.pools().contains_key(&second_pool.address()));

    let newcomer = KeyPair::generate();
    assert!(nodes[0].submit_registration(node_registration(&newcomer, "1.2.3.4:7100", &second_pool)).await);
}

#[tokio::test]
async fn the_list_survives_a_restart() {
    let dir = std::env::temp_dir().join(format!("depan-registry-{}", hex::encode(KeyPair::generate().address().0)));
    let pool = KeyPair::generate();
    let validator_seed = [7u8; 32];
    let validator = KeyPair::from_seed(&validator_seed);
    let validators = vec![(validator.address(), validator.public_key().clone())];
    let newcomer = KeyPair::generate();

    let registry = || NetworkRegistry::new(TEST_CHAIN, Some((pool.public_key(), POOL_ENDPOINT)));
    let node = Node::load_with_registry(validator, TEST_CHAIN, validators.clone(), NOW, registry(), None, &dir)
    .await
    .unwrap()
    .with_clock(Clock::manual(NOW));
    assert!(node.submit_registration(node_registration(&newcomer, "1.2.3.4:7100", &pool)).await);
    node.run_round(0, 0).await.unwrap().unwrap();
    let before = node.registry().await;
    drop(node);

    let restarted = Node::load_with_registry(KeyPair::from_seed(&validator_seed), TEST_CHAIN, validators, NOW, registry(), None, &dir)
        .await
        .unwrap();
    assert_eq!(restarted.registry().await, before);
    assert!(before.nodes().contains_key(&newcomer.address()));
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_relay_cannot_change_a_registration_in_a_block() {
    let pool = KeyPair::generate();
    let nodes = build_network(1, &pool).await;
    let newcomer = KeyPair::generate();
    assert!(nodes[0].submit_registration(node_registration(&newcomer, "1.2.3.4:7100", &pool)).await);
    let block = run_round(&nodes, 0).await.unwrap();

    let mut compact = block.to_compact();
    let Registration::Node(node) = &mut compact.registrations[0] else {
        unreachable!()
    };
    node.socket_addr = "9.9.9.9:7100".parse().unwrap();
    assert!(compact.rebuild(|_: &Hash256| None).is_err());
}
