//! A pool on real sockets: calling a node back, passing its registration on,
//! approving another pool, and earning its share by sending heartbeats.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use depan_core::{
    ChainId, NetworkRegistry, NodeRegistration, PoolCandidateRules, RegistryError, Transaction, AIRDROP_PER_HOUR, AIRDROP_PER_NODE,
    COMMITTEE_INTERVAL_ROUNDS, HEARTBEAT_PERIOD_ROUNDS, HOURLY_POOL_SHARE, MINING_RATE_PER_HOUR, ROUND_DURATION_SECS,
};
use depan_crypto::{Address, KeyPair, PublicKey};
use depan_node::wire::{read_message, write_message};
use depan_node::{Clock, Node, Request, Response};
use tokio::net::{TcpListener, TcpStream};

const TEST_CHAIN: ChainId = ChainId(44);
const GENESIS: u64 = 3_000_000;
const HOUR: u64 = COMMITTEE_INTERVAL_ROUNDS;

fn round_start(round: u64) -> u64 {
    GENESIS + round * ROUND_DURATION_SECS
}

/// A running node with what it takes to rebuild its key.
struct Started {
    node: Arc<Node>,
    seed: [u8; 32],
    address: Address,
    socket: SocketAddr,
}

struct Network {
    clock: Clock,
    validators: Vec<(Address, PublicKey)>,
    pool_key: PublicKey,
    pool_endpoint: String,
    waiting_rounds: u64,
    pool_rules: PoolCandidateRules,
    founder: Started,
    pool: Started,
}

async fn listener() -> (TcpListener, SocketAddr) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let socket = listener.local_addr().unwrap();
    (listener, socket)
}

fn serve(node: &Arc<Node>, listener: TcpListener) {
    let listening = Arc::clone(node);
    tokio::spawn(async move {
        let _ = listening.listen(listener).await;
    });
}

/// One starting member and the genesis pool, both running and aware of each
/// other. Whoever else joins reaches the founder as a seed peer, as a node does
/// with the validators in its genesis file.
async fn network() -> Network {
    network_waiting(0).await
}

/// The same, with new nodes waiting `waiting_rounds` before they can be drawn.
async fn network_waiting(waiting_rounds: u64) -> Network {
    network_with(waiting_rounds, PoolCandidateRules::NONE).await
}

/// The same, with these conditions for a candidate pool.
async fn network_with(waiting_rounds: u64, pool_rules: PoolCandidateRules) -> Network {
    let clock = Clock::manual(round_start(0));
    let founder_seed = depan_crypto::random_bytes32();
    let founder_key = KeyPair::from_seed(&founder_seed);
    let validators = vec![(founder_key.address(), founder_key.public_key().clone())];
    let pool_seed = depan_crypto::random_bytes32();
    let pool_identity = KeyPair::from_seed(&pool_seed);

    let (founder_listener, founder_socket) = listener().await;
    let (pool_listener, pool_socket) = listener().await;
    let pool_endpoint = pool_socket.to_string();
    let rules = NetworkRegistry::new(TEST_CHAIN, Some((pool_identity.public_key(), &pool_endpoint))).with_waiting_rounds(waiting_rounds).with_pool_candidate_rules(pool_rules);

    let mut founder = Node::new(KeyPair::from_seed(&founder_seed), TEST_CHAIN, validators.clone(), GENESIS)
        .with_registry(rules.clone())
        .with_clock(clock.clone());
    founder.set_listen_addr(founder_socket);
    founder.add_peer(pool_identity.address(), pool_socket);
    let founder = Arc::new(founder);
    serve(&founder, founder_listener);

    let mut pool = Node::new(KeyPair::from_seed(&pool_seed), TEST_CHAIN, validators.clone(), GENESIS)
        .with_registry(rules)
        .with_clock(clock.clone());
    pool.set_listen_addr(pool_socket);
    pool.add_peer(founder_key.address(), founder_socket);
    let pool = Arc::new(pool);
    serve(&pool, pool_listener);

    tokio::time::sleep(Duration::from_millis(50)).await;
    Network {
        clock,
        validators,
        pool_key: pool_identity.public_key().clone(),
        pool_endpoint,
        waiting_rounds,
        pool_rules,
        founder: Started {
            node: founder,
            seed: founder_seed,
            address: founder_key.address(),
            socket: founder_socket,
        },
        pool: Started {
            node: pool,
            seed: pool_seed,
            address: pool_identity.address(),
            socket: pool_socket,
        },
    }
}

impl Network {
    /// A node following this chain, listening at its own address.
    async fn start_node(&self) -> Started {
        let seed = depan_crypto::random_bytes32();
        let key = KeyPair::from_seed(&seed);
        let address = key.address();
        let (node_listener, socket) = listener().await;
        let mut node = Node::new(key, TEST_CHAIN, self.validators.clone(), GENESIS)
            .with_registry(self.rules())
            .with_clock(self.clock.clone());
        node.set_listen_addr(socket);
        node.add_peer(self.founder.address, self.founder.socket);
        let node = Arc::new(node);
        serve(&node, node_listener);
        tokio::time::sleep(Duration::from_millis(30)).await;
        Started {
            node,
            seed,
            address,
            socket,
        }
    }

    fn rules(&self) -> NetworkRegistry {
        NetworkRegistry::new(TEST_CHAIN, Some((&self.pool_key, &self.pool_endpoint))).with_waiting_rounds(self.waiting_rounds).with_pool_candidate_rules(self.pool_rules)
    }

    async fn ask_pool(&self, request: &Request) -> Response {
        let mut stream = TcpStream::connect(self.pool.socket).await.unwrap();
        write_message(&mut stream, request).await.unwrap();
        read_message(&mut stream).await.unwrap()
    }

    async fn pool_accepts(&self, registration: NodeRegistration) -> bool {
        match self.ask_pool(&Request::RequestAttestation(registration)).await {
            Response::RegistrationAck { accepted } => accepted,
            other => panic!("unexpected answer: {other:?}"),
        }
    }

    /// The founder puts what is waiting in a block.
    async fn make_block(&self, round: u64) {
        self.clock.set(round_start(round));
        assert!(self.founder.node.run_round(round, 0).await.unwrap().is_some(), "round {round}");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

async fn wait_until_pending_reaches_founder() {
    tokio::time::sleep(Duration::from_millis(150)).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_node_gets_on_the_list_through_the_pool() {
    let n = network().await;
    let joining = n.start_node().await;
    assert!(joining.node.registry().await.needs_registration(&joining.address, joining.socket));

    assert_eq!(joining.node.register_if_needed().await, Some(true));
    assert_eq!(joining.node.register_if_needed().await, None, "once per period");
    wait_until_pending_reaches_founder().await;
    n.make_block(0).await;

    let registry = n.founder.node.registry().await;
    assert_eq!(registry.nodes()[&joining.address].socket_addr, joining.socket);

    n.clock.set(round_start(HEARTBEAT_PERIOD_ROUNDS));
    joining.node.sync_with_peers().await;
    assert_eq!(joining.node.register_if_needed().await, None, "it is on the list now");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_pool_refuses_an_address_nobody_answers_at() {
    let n = network().await;
    let (closed, dead_socket) = listener().await;
    drop(closed);
    let key = KeyPair::generate();
    let claim = NodeRegistration::sign(&key, TEST_CHAIN, dead_socket, n.clock.now());
    assert!(!n.pool_accepts(claim).await);
    assert_eq!(n.pool.node.pending_registrations().await, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_pool_refuses_an_address_someone_else_answers_at() {
    let n = network().await;
    let someone_else = n.start_node().await;
    let key = KeyPair::generate();
    let claim = NodeRegistration::sign(&key, TEST_CHAIN, someone_else.socket, n.clock.now());
    assert!(!n.pool_accepts(claim).await, "they answer, but with another key");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_pool_refuses_an_address_already_taken() {
    let n = network().await;
    let first = n.start_node().await;
    assert!(first.node.register_through_pool().await);
    wait_until_pending_reaches_founder().await;
    n.make_block(0).await;
    n.pool.node.sync_with_peers().await;

    // Same machine, other port: this counts as the same address.
    let second = n.start_node().await;
    assert!(!second.node.register_through_pool().await);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_forged_claim_gets_nowhere() {
    let n = network().await;
    let joining = n.start_node().await;
    let mut claim = NodeRegistration::sign(&KeyPair::from_seed(&joining.seed), TEST_CHAIN, joining.socket, n.clock.now());
    claim.timestamp += 1;
    assert!(!n.pool_accepts(claim).await);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_node_that_is_no_pool_does_not_attest() {
    let n = network().await;
    let joining = n.start_node().await;
    let claim = NodeRegistration::sign(&KeyPair::from_seed(&joining.seed), TEST_CHAIN, joining.socket, n.clock.now());
    let mut stream = TcpStream::connect(n.founder.socket).await.unwrap();
    write_message(&mut stream, &Request::RequestAttestation(claim)).await.unwrap();
    let answer: Response = read_message(&mut stream).await.unwrap();
    assert!(matches!(answer, Response::RegistrationAck { accepted: false }));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_new_pool_is_approved_by_the_rules_alone_once_a_day_and_has_to_be_reachable() {
    let n = network().await;
    let candidate = n.start_node().await;
    // Another host than the genesis pool's 127.0.0.1, as the rules ask.
    let endpoint = format!("localhost:{}", candidate.socket.port());
    let (closed, dead_socket) = listener().await;
    drop(closed);

    assert_eq!(
        candidate.node.apply_as_pool(&format!("localhost:{}", dead_socket.port())).await,
        Err(RegistryError::NotEnoughApprovals { got: 0, needed: 1 }),
        "nobody there to answer"
    );
    assert_eq!(
        candidate.node.apply_as_pool(&endpoint).await,
        Err(RegistryError::NotEnoughApprovals { got: 0, needed: 1 }),
        "one try a day"
    );

    // A day later, without anybody having said yes.
    let next_day = 24 * 60;
    n.clock.set(round_start(next_day));
    candidate.node.apply_as_pool(&endpoint).await.unwrap();
    wait_until_pending_reaches_founder().await;
    n.make_block(next_day).await;

    let registry = n.founder.node.registry().await;
    assert_eq!(registry.pools()[&candidate.address].endpoint, endpoint);
    assert_eq!(registry.pools().len(), 2);
    assert_eq!(registry.free_pool_places(), 8);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_node_that_has_not_been_on_the_list_long_enough_is_told_so_without_asking() {
    let n = network_with(0, PoolCandidateRules::default()).await;
    let candidate = n.start_node().await;
    let endpoint = format!("localhost:{}", candidate.socket.port());
    assert_eq!(
        candidate.node.apply_as_pool(&endpoint).await,
        Err(RegistryError::NotListedLongEnough { needed_days: 60 })
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_pool_earns_its_share_and_a_validator_share_by_sending_heartbeats() {
    let n = network().await;
    let mut round = 0;
    while round < HOUR {
        n.clock.set(round_start(round));
        assert!(n.founder.node.send_heartbeat().await);
        assert!(n.pool.node.send_heartbeat().await, "a pool is on the list too");
        tokio::time::sleep(Duration::from_millis(50)).await;
        round += HEARTBEAT_PERIOD_ROUNDS;
    }

    let payer = KeyPair::generate();
    n.founder.node.credit_genesis(payer.address(), 1_000_000_000).await.unwrap();
    n.clock.set(round_start(HOUR));
    let tx = Transaction::new_signed(&payer, TEST_CHAIN, 0, n.founder.address, 0, round_start(HOUR)).unwrap();
    n.founder.node.submit_transaction(tx).await;
    n.make_block(HOUR).await;

    let founder = &n.founder.node;
    let validator_share = (MINING_RATE_PER_HOUR - HOURLY_POOL_SHARE - depan_core::HOURLY_ARCHIVE_SHARE) / 2;
    assert_eq!(founder.balance(&n.pool.address).await, HOURLY_POOL_SHARE + validator_share);
    assert_eq!(founder.balance(&n.founder.address).await, validator_share);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn neither_a_starting_member_nor_a_pool_registers_as_a_node() {
    let n = network().await;
    assert_eq!(n.founder.node.register_if_needed().await, None);
    assert_eq!(n.pool.node.register_if_needed().await, None);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_node_that_joins_earns_a_coin_of_airdrop_per_paid_hour_and_the_genesis_addresses_none() {
    // A long wait, so the committee stays the founder alone.
    let n = network_waiting(1_000_000).await;
    let joining = n.start_node().await;
    assert_eq!(joining.node.register_if_needed().await, Some(true));
    wait_until_pending_reaches_founder().await;
    n.make_block(0).await;

    let place = *n.founder.node.registry().await.airdrop().place(&joining.address).expect("a place on joining");
    assert_eq!((place.opened_round, place.allowance, place.earned), (0, AIRDROP_PER_NODE, 0));
    joining.node.sync_with_peers().await;

    // It counts from the hour after the block that listed it.
    let mut round = HOUR;
    while round < 2 * HOUR {
        n.clock.set(round_start(round));
        assert!(n.founder.node.send_heartbeat().await);
        assert!(n.pool.node.send_heartbeat().await);
        assert!(joining.node.send_heartbeat().await, "the new node is on the list");
        tokio::time::sleep(Duration::from_millis(50)).await;
        round += HEARTBEAT_PERIOD_ROUNDS;
    }
    let payer = KeyPair::generate();
    n.founder.node.credit_genesis(payer.address(), 1_000_000_000).await.unwrap();
    n.clock.set(round_start(2 * HOUR));
    let tx = Transaction::new_signed(&payer, TEST_CHAIN, 0, n.founder.address, 0, round_start(2 * HOUR)).unwrap();
    n.founder.node.submit_transaction(tx).await;
    n.make_block(2 * HOUR).await;

    let founder = &n.founder.node;
    let (hours, _) = founder.earnings_of(joining.address, 0).await;
    assert_eq!(hours.iter().map(|h| h.airdrop).sum::<u64>(), AIRDROP_PER_HOUR);
    assert!(hours.iter().map(|h| h.mining).sum::<u64>() > 0, "and its share of the mining");
    assert_eq!(founder.registry().await.airdrop().place(&joining.address).unwrap().earned, AIRDROP_PER_HOUR);
    for genesis in [n.founder.address, n.pool.address] {
        let (hours, _) = founder.earnings_of(genesis, 0).await;
        assert_eq!(hours.iter().map(|h| h.airdrop).sum::<u64>(), 0);
        assert!(founder.registry().await.airdrop().place(&genesis).is_none());
    }
}
