//! The committee on real sockets: who it is drawn from, when a newly listed
//! node starts voting, and that its votes are what certifies a block.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use depan_core::{Block, ChainId, NetworkRegistry, NodeRegistration, Registration, COMMITTEE_INTERVAL_ROUNDS, ROUND_DURATION_SECS};
use depan_crypto::{Address, KeyPair, PublicKey};
use depan_node::{Clock, Node};
use tokio::net::TcpListener;

const TEST_CHAIN: ChainId = ChainId(42);
const GENESIS: u64 = 1_000_000;
const NEXT_INTERVAL: u64 = COMMITTEE_INTERVAL_ROUNDS;

fn round_start(round: u64) -> u64 {
    GENESIS + round * ROUND_DURATION_SECS
}

struct Network {
    pool: KeyPair,
    clock: Clock,
    founder_seed: [u8; 32],
    founder: Arc<Node>,
    founder_address: SocketAddr,
    validators: Vec<(Address, PublicKey)>,
    joiner_seed: [u8; 32],
    joiner_address: Address,
    joiner_addr: SocketAddr,
    joiner_listener: Option<TcpListener>,
}

fn rules(pool: &KeyPair, waiting_rounds: u64) -> NetworkRegistry {
    NetworkRegistry::new(TEST_CHAIN, Some((pool.public_key(), "pool.example"))).with_waiting_rounds(waiting_rounds)
}

/// One genesis validator with its genesis pool, a shared clock at round 0,
/// and a node ready to join, which the validator can already reach.
async fn network(waiting_rounds: u64) -> Network {
    let founder_seed = depan_crypto::random_bytes32();
    let founder_key = KeyPair::from_seed(&founder_seed);
    let pool = KeyPair::generate();
    let validators = vec![(founder_key.address(), founder_key.public_key().clone())];
    let clock = Clock::manual(round_start(0));

    let joiner_seed = depan_crypto::random_bytes32();
    let joiner_address = KeyPair::from_seed(&joiner_seed).address();
    let joiner_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let joiner_addr = joiner_listener.local_addr().unwrap();

    let mut founder = Node::new(founder_key, TEST_CHAIN, validators.clone(), GENESIS)
        .with_registry(rules(&pool, waiting_rounds))
        .with_clock(clock.clone());
    founder.add_peer(joiner_address, joiner_addr);
    let founder = Arc::new(founder);
    let founder_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let founder_address = founder_listener.local_addr().unwrap();
    let listening = Arc::clone(&founder);
    tokio::spawn(async move {
        let _ = listening.listen(founder_listener).await;
    });
    Network {
        pool,
        clock,
        founder_seed,
        founder,
        founder_address,
        validators,
        joiner_seed,
        joiner_address,
        joiner_addr,
        joiner_listener: Some(joiner_listener),
    }
}

impl Network {
    /// Start the joining node, under the given waiting time.
    async fn start_joiner(&mut self, waiting_rounds: u64) -> Arc<Node> {
        let mut node = Node::new(KeyPair::from_seed(&self.joiner_seed), TEST_CHAIN, self.validators.clone(), GENESIS)
            .with_registry(rules(&self.pool, waiting_rounds))
            .with_clock(self.clock.clone());
        node.add_peer(self.validators[0].0, self.founder_address);
        let node = Arc::new(node);
        let listening = Arc::clone(&node);
        let listener = self.joiner_listener.take().unwrap();
        tokio::spawn(async move {
            let _ = listening.listen(listener).await;
        });
        tokio::time::sleep(Duration::from_millis(50)).await;
        node
    }

    fn registration(&self, key: &KeyPair, addr: SocketAddr) -> Registration {
        let mut registration = NodeRegistration::sign(key, TEST_CHAIN, addr, self.clock.now());
        registration.attest(&self.pool, TEST_CHAIN);
        Registration::Node(registration)
    }

    /// Commit a block at round 0 that lists the joining node.
    async fn list_joiner(&self) {
        let key = KeyPair::from_seed(&self.joiner_seed);
        assert!(self.founder.submit_registration(self.registration(&key, self.joiner_addr)).await);
        self.founder.run_round(0, 0).await.unwrap().expect("a block carrying the registration");
    }

    /// Give the founder a reason to propose: another registration.
    async fn something_to_propose(&self) {
        let key = KeyPair::generate();
        assert!(self.founder.submit_registration(self.registration(&key, "1.2.3.4:7100".parse().unwrap())).await);
    }
}

async fn wait_for_block(node: &Node) {
    for _ in 0..100 {
        if node.chain_len().await == 1 {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("the block never arrived");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn without_registrations_the_committee_is_the_configured_validators() {
    let n = network(0).await;
    assert_eq!(n.founder.committee().await, vec![n.validators[0].0]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_listed_node_joins_only_in_the_interval_after_its_block() {
    let n = network(0).await;
    n.list_joiner().await;

    // Same interval: the committee was settled by that very block.
    assert_eq!(n.founder.committee().await.len(), 1);

    n.clock.set(round_start(NEXT_INTERVAL));
    let committee = n.founder.committee().await;
    assert_eq!(committee.len(), 2);
    assert!(committee.contains(&n.joiner_address));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_waiting_time_keeps_a_listed_node_off_the_committee() {
    let n = network(2 * NEXT_INTERVAL).await;
    n.list_joiner().await;

    n.clock.set(round_start(NEXT_INTERVAL));
    assert_eq!(n.founder.committee().await.len(), 1, "one hour of two waited");

    n.clock.set(round_start(2 * NEXT_INTERVAL));
    assert_eq!(n.founder.committee().await.len(), 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_new_member_is_asked_to_vote_and_its_vote_counts() {
    let mut n = network(0).await;
    let joiner = n.start_joiner(0).await;
    n.list_joiner().await;
    wait_for_block(&joiner).await;

    n.clock.set(round_start(NEXT_INTERVAL));
    n.something_to_propose().await;
    tokio::time::sleep(Duration::from_millis(100)).await;

    // Whichever of the two has the turn; the joiner holds the registration
    // too, since the founder passed it on.
    let mut block = None;
    for proposer in [&n.founder, &joiner] {
        if block.is_none() {
            block = proposer.run_round(NEXT_INTERVAL, 0).await.unwrap();
        }
    }
    let block = block.expect("two members, both reachable");
    let voters: Vec<Address> = block.votes.iter().map(|vote| vote.validator).collect();
    assert_eq!(voters.len(), 2);
    assert!(voters.contains(&n.joiner_address));
    assert!(voters.contains(&n.validators[0].0));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn with_an_unreachable_member_a_two_member_committee_makes_no_block() {
    // The joiner is listed, but never started.
    let n = network(0).await;
    n.list_joiner().await;

    n.clock.set(round_start(NEXT_INTERVAL));
    n.something_to_propose().await;
    for slot in 0..2 {
        assert!(n.founder.run_round(NEXT_INTERVAL, slot).await.unwrap().is_none());
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_node_off_the_committee_does_not_vote() {
    let mut n = network(1_000_000).await;
    let joiner = n.start_joiner(1_000_000).await;
    n.list_joiner().await;
    wait_for_block(&joiner).await;
    n.clock.set(round_start(NEXT_INTERVAL));

    let tip = joiner.block_at(0).await.unwrap().hash();
    let founder_key = KeyPair::from_seed(&n.founder_seed);
    let timestamp = round_start(NEXT_INTERVAL);
    let registration = n.registration(&KeyPair::generate(), "1.2.3.4:7100".parse().unwrap());
    let proposal = Block::propose_with_registrations(
        &founder_key,
        TEST_CHAIN,
        NEXT_INTERVAL,
        timestamp,
        tip,
        Vec::new(),
        vec![registration],
    )
    .unwrap();

    assert!(n.founder.vote_on_block(&proposal).await.is_some(), "the founder is a member");
    assert!(joiner.vote_on_block(&proposal).await.is_none(), "the joiner still has to wait");
}

/// List the joining node in a block at `round`, after an earlier block of
/// the same interval: the one that settled the committees.
/// A payment for the founder to put in a block, which changes nothing about
/// the list. `nonce` counts the payments made so far.
async fn pay(n: &Network, sender: &KeyPair, nonce: u64) {
    let tx = depan_core::Transaction::new_signed(sender, TEST_CHAIN, nonce, KeyPair::generate().address(), 100_000, n.clock.now() + nonce).unwrap();
    // Held here: its only peer, the joining node, isn't running to approve it.
    n.founder.submit_transaction(tx).await;
}

async fn list_joiner_late(n: &Network, round: u64) -> KeyPair {
    let sender = KeyPair::generate();
    n.founder.credit_genesis(sender.address(), 1_000_000_000).await.unwrap();
    pay(n, &sender, 0).await;
    n.founder.run_round(0, 0).await.unwrap().expect("the first block of the interval");
    n.clock.set(round_start(round));
    let key = KeyPair::from_seed(&n.joiner_seed);
    assert!(n.founder.submit_registration(n.registration(&key, n.joiner_addr)).await);
    n.founder.run_round(round, 0).await.unwrap().expect("a block carrying the registration");
    sender
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_next_committee_is_drawn_an_interval_ahead() {
    let n = network(0).await;
    list_joiner_late(&n, 5).await;

    // Interval 1's committee was drawn by the first block of interval 0,
    // before the joining node was listed.
    n.clock.set(round_start(NEXT_INTERVAL));
    let committee = n.founder.committee().await;
    assert!(committee.contains(&n.validators[0].0));
    assert!(!committee.contains(&n.joiner_address), "listed after the draw");

    // A block of interval 1, by that committee, draws interval 2's: from
    // the list as it is then, joining node included.
    // Another sender: the first one paid in the block before last.
    let sender = KeyPair::generate();
    n.founder.credit_genesis(sender.address(), 1_000_000_000).await.unwrap();
    pay(&n, &sender, 0).await;
    n.founder.run_round(NEXT_INTERVAL, 0).await.unwrap().expect("a block of interval 1");
    n.clock.set(round_start(2 * NEXT_INTERVAL));
    let committee = n.founder.committee().await;
    assert!(committee.contains(&n.joiner_address));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn after_an_interval_without_blocks_the_committee_is_drawn_when_it_starts() {
    let n = network(0).await;
    list_joiner_late(&n, 5).await;

    // Nothing in interval 1, so nothing drew interval 2's committee ahead.
    n.clock.set(round_start(2 * NEXT_INTERVAL));
    let committee = n.founder.committee().await;
    assert!(committee.contains(&n.joiner_address));
}
