//! Heartbeats on real sockets: what they pay, who they take off the list, and
//! how a committee that lost too many members gets going again.

use std::sync::Arc;
use std::time::Duration;

use depan_core::{
    AttendanceReport, Block, BlockVote, ChainId, NetworkRegistry, NodeRegistration, Registration, Transaction, COMMITTEE_INTERVAL_ROUNDS, HEARTBEAT_PERIOD_ROUNDS,
    HOURLY_POOL_SHARE, LAST_RESORT_SILENCE_ROUNDS, MINING_RATE_PER_HOUR, ROUND_DURATION_SECS, SILENT_INTERVALS_BEFORE_REMOVAL,
    STORED_EVERYTHING,
};
use depan_crypto::{Address, KeyPair, PublicKey};
use depan_node::{Request, Response};
use depan_node::wire::{read_message, write_message};
use depan_node::{Clock, Node};
use tokio::net::{TcpListener, TcpStream};

/// An id as derived from a genesis, so everything here is signed with the
/// labels such a chain uses: see `ChainId::is_from_genesis`.
const TEST_CHAIN: ChainId = ChainId(ChainId::FROM_GENESIS + 43);
const GENESIS: u64 = 2_000_000;
const HOUR: u64 = COMMITTEE_INTERVAL_ROUNDS;
const VALIDATORS_SHARE: u64 = MINING_RATE_PER_HOUR - HOURLY_POOL_SHARE - depan_core::HOURLY_ARCHIVE_SHARE;

fn round_start(round: u64) -> u64 {
    GENESIS + round * ROUND_DURATION_SECS
}

struct Network {
    clock: Clock,
    nodes: Vec<Arc<Node>>,
    addresses: Vec<Address>,
    /// The members' keys, as seeds: a [`KeyPair`] is not `Clone`.
    seeds: Vec<[u8; 32]>,
    /// Send money, so there is something to put in a block: in turn, since a
    /// sender gets one payment into three blocks.
    payers: Vec<KeyPair>,
    paid: std::sync::atomic::AtomicUsize,
}

/// `count` starting members with the first `running` of them actually running.
async fn network(count: usize, running: usize, data_dir: Option<&std::path::Path>) -> Network {
    let seeds: Vec<[u8; 32]> = (0..count).map(|_| depan_crypto::random_bytes32()).collect();
    let keys: Vec<KeyPair> = seeds.iter().map(KeyPair::from_seed).collect();
    let validators: Vec<(Address, PublicKey)> = keys.iter().map(|k| (k.address(), k.public_key().clone())).collect();
    let addresses: Vec<Address> = validators.iter().map(|(address, _)| *address).collect();
    let clock = Clock::manual(round_start(0));

    let mut listeners = Vec::new();
    for _ in 0..count {
        listeners.push(TcpListener::bind("127.0.0.1:0").await.unwrap());
    }
    let sockets: Vec<_> = listeners.iter().map(|l| l.local_addr().unwrap()).collect();

    let payers: Vec<KeyPair> = (0..3).map(|_| KeyPair::generate()).collect();
    let mut nodes = Vec::new();
    for (index, listener) in listeners.into_iter().enumerate().take(running) {
        let key = KeyPair::from_seed(&seeds[index]);
        let mut node = match data_dir {
            Some(dir) => Node::load(key, TEST_CHAIN, validators.clone(), GENESIS, dir.join(index.to_string())).await.unwrap(),
            None => Node::new(key, TEST_CHAIN, validators.clone(), GENESIS),
        }
        .with_clock(clock.clone());
        for (other, socket) in addresses.iter().zip(&sockets) {
            if *other != addresses[index] {
                node.add_peer(*other, *socket);
            }
        }
        let node = Arc::new(node);
        for payer in &payers {
            node.credit_genesis(payer.address(), 1_000_000_000).await.unwrap();
        }
        let listening = Arc::clone(&node);
        tokio::spawn(async move {
            let _ = listening.listen(listener).await;
        });
        nodes.push(node);
    }
    tokio::time::sleep(Duration::from_millis(50)).await;
    Network {
        clock,
        nodes,
        addresses,
        seeds,
        payers,
        paid: std::sync::atomic::AtomicUsize::new(0),
    }
}

impl Network {
    fn set_round(&self, round: u64) {
        self.clock.set(round_start(round));
    }

    /// Every running node sends all its heartbeats for one hour.
    async fn attend_hour(&self, interval: u64) {
        self.attend_hour_except(interval, &[]).await;
    }

    async fn attend_hour_except(&self, interval: u64, skipped_rounds: &[u64]) {
        let mut round = interval * HOUR;
        while round < (interval + 1) * HOUR {
            self.set_round(round);
            if !skipped_rounds.contains(&round) {
                for node in &self.nodes {
                    assert!(node.send_heartbeat().await, "already sent, or not on the list");
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            round += HEARTBEAT_PERIOD_ROUNDS;
        }
    }

    /// Have whoever's turn it is make a block at `round`, with a payment in it.
    async fn pay_and_propose(&self, round: u64) -> bool {
        self.set_round(round);
        let receiver = KeyPair::generate();
        let payer = &self.payers[self.paid.fetch_add(1, std::sync::atomic::Ordering::Relaxed) % self.payers.len()];
        let nonce = self.nodes[0].next_nonce(&payer.address()).await;
        let tx = Transaction::new_signed(payer, TEST_CHAIN, nonce, receiver.address(), 0, round_start(round) + 1).unwrap();
        self.nodes[0].submit_transaction(tx).await;
        tokio::time::sleep(Duration::from_millis(50)).await;
        for slot in 0..6 {
            for node in &self.nodes {
                if node.run_round(round, slot).await.unwrap().is_some() {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    return true;
                }
            }
        }
        false
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_next_block_pays_those_who_sent_every_heartbeat() {
    let n = network(2, 2, None).await;
    n.attend_hour(0).await;
    assert!(n.pay_and_propose(HOUR).await);

    let share = VALIDATORS_SHARE / 2;
    for node in &n.nodes {
        for address in &n.addresses {
            assert_eq!(node.balance(address).await, share, "as seen by {}", node.address());
        }
        assert_eq!(node.registry().await.distributed(), 2 * share);
        for address in &n.addresses {
            let (hours, complete) = node.earnings_of(*address, 0).await;
            assert!(complete);
            assert_eq!(hours.len(), 1, "the hour of the block that paid");
            assert_eq!((hours[0].interval, hours[0].mining), (1, share));
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_hour_is_paid_once() {
    let n = network(1, 1, None).await;
    n.attend_hour(0).await;
    assert!(n.pay_and_propose(HOUR).await);
    assert!(n.pay_and_propose(HOUR + 1).await);
    assert_eq!(n.nodes[0].balance(&n.addresses[0]).await, VALIDATORS_SHARE);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_missed_heartbeat_costs_the_hour() {
    let n = network(1, 1, None).await;
    n.attend_hour_except(0, &[25]).await;
    assert!(n.pay_and_propose(HOUR).await);
    assert_eq!(n.nodes[0].balance(&n.addresses[0]).await, 0);
    assert_eq!(n.nodes[0].registry().await.last_reported_interval(), Some(0));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_block_with_only_registrations_pays_nothing() {
    let pool = KeyPair::generate();
    let founder_seed = depan_crypto::random_bytes32();
    let founder = KeyPair::from_seed(&founder_seed);
    let clock = Clock::manual(round_start(0));
    let validators = vec![(founder.address(), founder.public_key().clone())];
    let rules = NetworkRegistry::new(TEST_CHAIN, Some((pool.public_key(), "pool.example")));
    let node = Node::new(KeyPair::from_seed(&founder_seed), TEST_CHAIN, validators, GENESIS)
        .with_registry(rules)
        .with_clock(clock.clone());

    let mut round = 0;
    while round < HOUR {
        clock.set(round_start(round));
        node.send_heartbeat().await;
        round += HEARTBEAT_PERIOD_ROUNDS;
    }
    clock.set(round_start(HOUR));
    let joining = KeyPair::generate();
    let mut registration = NodeRegistration::sign(&joining, TEST_CHAIN, "1.2.3.4:7100".parse().unwrap(), clock.now());
    registration.attest(&pool, TEST_CHAIN);
    assert!(node.submit_registration(Registration::Node(registration)).await);
    assert!(node.run_round(HOUR, 0).await.unwrap().is_some());

    assert_eq!(node.balance(&founder.address()).await, 0);
    assert_eq!(node.registry().await.distributed(), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_day_without_heartbeats_takes_a_member_off_the_list() {
    // Three members of whom one never starts: two of three still make a
    // quorum, so the chain runs on and it is the reports that catch this.
    let n = network(3, 2, None).await;
    let absent = n.addresses[2];
    let hours = u64::from(SILENT_INTERVALS_BEFORE_REMOVAL);
    for interval in 0..hours {
        n.attend_hour(interval).await;
        assert!(n.pay_and_propose((interval + 1) * HOUR).await, "hour {interval}");
        assert!(n.nodes[0].committee().await.contains(&absent), "still serving this hour");
    }
    assert!(n.nodes[0].registry().await.key_of(&absent).is_none());

    n.set_round((hours + 1) * HOUR);
    assert_eq!(n.nodes[0].committee().await.len(), 2);
    assert_eq!(n.nodes[1].committee().await.len(), 2);

    // Paid for every hour, the absent one nothing.
    assert_eq!(n.nodes[0].balance(&n.addresses[0]).await, hours * VALIDATORS_SHARE / 2);
    assert_eq!(n.nodes[0].balance(&absent).await, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_committee_that_lost_too_many_members_does_not_carry_on_alone() {
    let n = network(3, 1, None).await;
    let silence = LAST_RESORT_SILENCE_ROUNDS / HOUR;

    // Short of three days, one out of three stays stuck.
    n.attend_hour(silence - 2).await;
    assert!(!n.pay_and_propose((silence - 1) * HOUR).await, "two days in");

    // After three days a third of the committee would do, but only with a
    // majority of the genesis members voting as well, and two of the three
    // are gone: a network cut in two can't carry on on both sides.
    n.attend_hour(silence - 1).await;
    assert!(!n.pay_and_propose(silence * HOUR).await, "three days in, still one genesis member of three");
    assert_eq!(n.nodes[0].chain_len().await, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_network_being_idle_is_no_emergency() {
    // Nobody paid for three days, and the committee can still reach its
    // quorum: that is no reason to take anyone off the list at once.
    let n = network(3, 2, None).await;
    let silence = LAST_RESORT_SILENCE_ROUNDS / HOUR;
    n.attend_hour(silence - 1).await;
    assert!(n.pay_and_propose(silence * HOUR).await);

    let registry = n.nodes[0].registry().await;
    assert!(registry.key_of(&n.addresses[2]).is_some(), "one hour of silence on the chain is not 24");
    assert_eq!(registry.last_reported_interval(), Some(silence - 1));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_report_covers_an_hour_that_has_ended() {
    let n = network(1, 1, None).await;
    n.attend_hour(0).await;
    assert!(n.nodes[0].attendance_report(0).await.is_none(), "that hour is still going");

    n.set_round(HOUR);
    let report = n.nodes[0].attendance_report(0).await.expect("a member who was there");
    assert_eq!(report.interval, 0);
    assert!(report.partial.is_empty(), "the only one measured sent everything");
    assert!(n.nodes[0].attendance_report(5).await.is_none(), "it can say nothing about later");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_report_from_outside_the_committee_has_no_effect() {
    let seed = depan_crypto::random_bytes32();
    let member = KeyPair::from_seed(&seed);
    let validators = vec![(member.address(), member.public_key().clone())];
    let clock = Clock::manual(round_start(HOUR));
    let node = Arc::new(Node::new(KeyPair::from_seed(&seed), TEST_CHAIN, validators, GENESIS).with_clock(clock));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let listening = Arc::clone(&node);
    tokio::spawn(async move {
        let _ = listening.listen(listener).await;
    });

    let payer = KeyPair::generate();
    node.credit_genesis(payer.address(), 1_000_000_000).await.unwrap();
    let tx = Transaction::new_signed(&payer, TEST_CHAIN, 0, member.address(), 0, round_start(HOUR)).unwrap();
    let stranger = KeyPair::generate();
    let forged = AttendanceReport::sign(&stranger, TEST_CHAIN, 0, &[], &[]);
    let mut block = Block::propose_with_reports(
        &member,
        TEST_CHAIN,
        HOUR,
        round_start(HOUR),
        depan_crypto::Hash256::ZERO,
        vec![tx],
        Vec::new(),
        vec![forged],
    )
    .unwrap();
    let root = node.state_fingerprint().await.root;
    block.votes.push(BlockVote::sign_sealed(&member, block.hash(), Some(root)));

    let mut stream = TcpStream::connect(addr).await.unwrap();
    write_message(&mut stream, &Request::AnnounceWholeBlock(block)).await.unwrap();
    let response: Response = read_message(&mut stream).await.unwrap();
    assert!(matches!(response, Response::BlockAck { accepted: true }), "the block itself is fine");

    assert_eq!(node.balance(&member.address()).await, 0);
    let registry = node.registry().await;
    assert_eq!(registry.distributed(), 0);
    assert_eq!(registry.last_reported_interval(), None);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_restart_halfway_through_an_hour_costs_nobody_that_hour() {
    let dir = std::env::temp_dir().join(format!("depan-attendance-{}", hex::encode(KeyPair::generate().address().0)));
    let seed = depan_crypto::random_bytes32();
    let member = KeyPair::from_seed(&seed);
    let validators = vec![(member.address(), member.public_key().clone())];
    let clock = Clock::manual(round_start(0));
    let node = Node::load(KeyPair::from_seed(&seed), TEST_CHAIN, validators.clone(), GENESIS, &dir)
        .await
        .unwrap()
        .with_clock(clock.clone());
    let payer = KeyPair::generate();
    node.credit_genesis(payer.address(), 1_000_000_000).await.unwrap();

    let mut round = 0;
    while round < HOUR / 2 {
        clock.set(round_start(round));
        assert!(node.send_heartbeat().await);
        round += HEARTBEAT_PERIOD_ROUNDS;
    }
    drop(node);

    let node = Node::load(KeyPair::from_seed(&seed), TEST_CHAIN, validators, GENESIS, &dir)
        .await
        .unwrap()
        .with_clock(clock.clone());
    while round < HOUR {
        clock.set(round_start(round));
        assert!(node.send_heartbeat().await);
        round += HEARTBEAT_PERIOD_ROUNDS;
    }

    clock.set(round_start(HOUR));
    let tx = Transaction::new_signed(&payer, TEST_CHAIN, 0, KeyPair::generate().address(), 0, round_start(HOUR)).unwrap();
    node.submit_transaction(tx).await;
    assert!(node.run_round(HOUR, 0).await.unwrap().is_some());
    assert_eq!(node.balance(&member.address()).await, VALIDATORS_SHARE);
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_restart_after_an_hour_ends_keeps_what_was_proven_in_it() {
    // An archive node that proves it during an hour, then a restart after the
    // hour is over but before the block that reports on it: that hour can't
    // be asked again, so the proof has to come back from disk.
    let dir = std::env::temp_dir().join(format!("depan-attendance-{}", hex::encode(KeyPair::generate().address().0)));
    let seed = depan_crypto::random_bytes32();
    let member = KeyPair::from_seed(&seed);
    let validators = vec![(member.address(), member.public_key().clone())];
    let clock = Clock::manual(round_start(0));
    let load = || async {
        Node::load(KeyPair::from_seed(&seed), TEST_CHAIN, validators.clone(), GENESIS, &dir)
            .await
            .unwrap()
            .with_clock(clock.clone())
            .with_retention_rounds(u64::MAX)
    };

    let node = load().await;
    let mut round = 0;
    while round < HOUR {
        clock.set(round_start(round));
        assert!(node.send_heartbeat().await);
        round += HEARTBEAT_PERIOD_ROUNDS;
    }
    clock.set(round_start(HOUR));
    let before = node.attendance_report(0).await.expect("a member who was there");
    assert_eq!(before.stored, vec![(0, STORED_EVERYTHING)]);
    drop(node);

    let node = load().await;
    let after = node.attendance_report(0).await.expect("still a member who was there");
    assert_eq!(after.stored, before.stored);
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn after_a_restart_a_node_reaches_the_same_list_and_payouts() {
    let dir = std::env::temp_dir().join(format!("depan-attendance-{}", hex::encode(KeyPair::generate().address().0)));
    let seed = depan_crypto::random_bytes32();
    let member = KeyPair::from_seed(&seed);
    let gone = KeyPair::generate();
    let validators = vec![
        (member.address(), member.public_key().clone()),
        (gone.address(), gone.public_key().clone()),
    ];
    let silence = LAST_RESORT_SILENCE_ROUNDS / HOUR;
    let clock = Clock::manual(round_start((silence - 1) * HOUR));
    let node = Node::load(KeyPair::from_seed(&seed), TEST_CHAIN, validators.clone(), GENESIS, &dir)
        .await
        .unwrap()
        .with_clock(clock.clone());

    let mut round = (silence - 1) * HOUR;
    while round < silence * HOUR {
        clock.set(round_start(round));
        assert!(node.send_heartbeat().await);
        round += HEARTBEAT_PERIOD_ROUNDS;
    }
    clock.set(round_start(silence * HOUR));
    let payer = KeyPair::generate();
    node.credit_genesis(payer.address(), 1_000_000_000).await.unwrap();
    let tx = Transaction::new_signed(&payer, TEST_CHAIN, 0, gone.address(), 0, round_start(silence * HOUR)).unwrap();
    node.submit_transaction(tx).await;
    let mut made = false;
    for slot in 0..2 {
        made = made || node.run_round(silence * HOUR, slot).await.unwrap().is_some();
    }
    // One genesis member of two is no majority of them: see
    // `depan_core::needs_genesis_approval`.
    assert!(!made, "one of two, after three days, without the other genesis member");

    let before = node.registry().await;
    assert_eq!(before.distributed(), 0);
    assert_eq!(node.balance(&member.address()).await, 0);
    drop(node);

    let restarted = Node::load(KeyPair::from_seed(&seed), TEST_CHAIN, validators, GENESIS, &dir)
        .await
        .unwrap()
        .with_clock(clock);
    assert_eq!(restarted.registry().await, before);
    assert_eq!(restarted.balance(&member.address()).await, 0);
    let _ = std::fs::remove_dir_all(&dir);
}

/// A block for `HOUR` on an empty chain, certified by `voters`, carrying
/// reports on hour 0 from `reporters`: each says it missed the first
/// heartbeat of the addresses listed with it.
/// The votes vouch for `root`, the state of the node it is for.
fn reported_block(
    proposer: &KeyPair,
    voters: &[KeyPair],
    reporters: &[(&KeyPair, Vec<Address>)],
    payer: &KeyPair,
    root: depan_crypto::Hash256,
    participants: &[Address],
) -> Block {
    let tx = Transaction::new_signed(payer, TEST_CHAIN, 0, proposer.address(), 0, round_start(HOUR)).unwrap();
    let reports = reporters
        .iter()
        .map(|(key, missed)| AttendanceReport::sign(key, TEST_CHAIN, 0, participants, &missed.iter().map(|a| (*a, depan_core::FULL_ATTENDANCE & !1)).collect::<Vec<_>>()))
        .collect();
    let mut block =
        Block::propose_with_reports(proposer, TEST_CHAIN, HOUR, round_start(HOUR), depan_crypto::Hash256::ZERO, vec![tx], Vec::new(), reports).unwrap();
    let hash = block.hash();
    block.votes = voters.iter().map(|key| BlockVote::sign_sealed(key, hash, Some(root))).collect();
    block
}

/// The addresses of `keys`, sorted: who a report on them is about.
fn everyone(keys: &[KeyPair]) -> Vec<Address> {
    let mut addresses: Vec<Address> = keys.iter().map(KeyPair::address).collect();
    addresses.sort();
    addresses
}

/// One member of six, its keys, and a node for it that believes hour 1 is
/// long over, so a hand-made block for it is history rather than a proposal.
async fn six_members() -> (Vec<KeyPair>, Arc<Node>, std::net::SocketAddr, KeyPair) {
    let seeds: Vec<[u8; 32]> = (0..6).map(|_| depan_crypto::random_bytes32()).collect();
    let keys: Vec<KeyPair> = seeds.iter().map(KeyPair::from_seed).collect();
    let validators: Vec<(Address, PublicKey)> = keys.iter().map(|k| (k.address(), k.public_key().clone())).collect();
    let clock = Clock::manual(round_start(3 * HOUR));
    let node = Arc::new(Node::new(KeyPair::from_seed(&seeds[0]), TEST_CHAIN, validators, GENESIS).with_clock(clock));
    let payer = KeyPair::generate();
    node.credit_genesis(payer.address(), 1_000_000_000).await.unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let listening = Arc::clone(&node);
    tokio::spawn(async move {
        let _ = listening.listen(listener).await;
    });
    (keys, node, addr, payer)
}

async fn announce(addr: std::net::SocketAddr, block: Block) {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    write_message(&mut stream, &Request::AnnounceWholeBlock(block)).await.unwrap();
    let response: Response = read_message(&mut stream).await.unwrap();
    assert!(matches!(response, Response::BlockAck { accepted: true }));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_member_that_missed_the_start_of_an_hour_costs_nobody_else_that_hour() {
    // What happened on chain 1 in hour 48: a member came up five minutes into
    // the hour, so its report said everybody else missed the first heartbeat.
    // The block carried four reports of six -- a bare majority -- and with
    // that rule nobody but the late member got the hour.
    let (keys, node, addr, payer) = six_members().await;
    let late = &keys[2];
    let others: Vec<Address> = keys.iter().map(KeyPair::address).filter(|a| *a != late.address()).collect();
    let reporters = vec![(&keys[0], Vec::new()), (&keys[1], Vec::new()), (late, others), (&keys[3], Vec::new())];
    let root = node.state_fingerprint().await.root;
    announce(addr, reported_block(&keys[0], &keys[..4], &reporters, &payer, root, &everyone(&keys))).await;

    let share = VALIDATORS_SHARE / 6;
    for key in &keys {
        assert_eq!(node.balance(&key.address()).await, share, "every member sent every heartbeat");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn half_of_the_reports_is_not_enough_to_count_a_heartbeat() {
    let (keys, node, addr, payer) = six_members().await;
    let absent = keys[5].address();
    let reporters = vec![(&keys[0], Vec::new()), (&keys[1], Vec::new()), (&keys[2], vec![absent]), (&keys[3], vec![absent])];
    let root = node.state_fingerprint().await.root;
    announce(addr, reported_block(&keys[0], &keys[..4], &reporters, &payer, root, &everyone(&keys))).await;

    assert_eq!(node.balance(&absent).await, 0, "two of four reports saw it: not more than half");
    assert_eq!(node.balance(&keys[0].address()).await, VALIDATORS_SHARE / 5);
}

/// Proof of equivocation on record costs the offender every payout after
/// the block that carries it, on every node, and nobody else anything.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_validator_on_record_for_equivocation_is_paid_no_more() {
    let n = network(3, 3, None).await;
    let offender = KeyPair::from_seed(&n.seeds[2]);
    let sender = KeyPair::generate();
    let block_at = |amount: u64, timestamp: u64| {
        let tx = Transaction::new_signed(&sender, TEST_CHAIN, 0, sender.address(), amount, timestamp).unwrap();
        Block::propose(&offender, TEST_CHAIN, 1, timestamp, depan_crypto::Hash256::ZERO, vec![tx]).unwrap()
    };
    let block = |amount: u64| block_at(amount, round_start(1));
    let proof = depan_core::EquivocationProof::from_blocks(offender.public_key(), &block(1), &block(2), TEST_CHAIN).unwrap();
    // The same height signed twice on a chain that ran before this one under
    // the same id is no proof of anything here.
    let earlier = depan_core::EquivocationProof::from_blocks(offender.public_key(), &block(1), &block_at(2, GENESIS - 60), TEST_CHAIN).unwrap();
    assert!(!n.nodes[0].submit_registration(Registration::Equivocation(earlier)).await);

    n.attend_hour(0).await;
    assert!(n.nodes[0].submit_registration(Registration::Equivocation(proof)).await);
    assert!(n.pay_and_propose(HOUR).await);
    let paid_before: Vec<u64> = balances_of_members(&n).await;
    for node in &n.nodes {
        assert!(node.registry().await.is_penalised(&offender.address()), "as seen by {}", node.address());
    }
    assert!(paid_before[2] > 0, "the hour before the record is still paid");

    n.attend_hour(1).await;
    assert!(n.pay_and_propose(2 * HOUR).await);
    let paid_after = balances_of_members(&n).await;
    assert_eq!(paid_after[2], paid_before[2], "nothing for the hour after");
    for member in 0..2 {
        assert!(paid_after[member] > paid_before[member], "the others are paid as usual");
    }
    for node in &n.nodes {
        assert_eq!(node.balance(&n.addresses[2]).await, paid_before[2], "the same on every node");
    }
}

/// Each member's balance, as the first node has it.
async fn balances_of_members(n: &Network) -> Vec<u64> {
    let mut balances = Vec::new();
    for address in &n.addresses {
        balances.push(n.nodes[0].balance(address).await);
    }
    balances
}
