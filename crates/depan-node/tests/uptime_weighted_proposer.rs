//! Integration tests, over real TCP on 127.0.0.1, for uptime-weighted
//! proposer selection (see `Node::update_uptime_scores`,
//! `Node::run_round`). Unlike a locally-observed liveness ping, the
//! weight each validator gets is derived purely from committed block
//! history -- whether a validator proposed a block, or had a fee
//! attestation credited in one -- so it's exactly the kind of input every
//! honest node can independently agree on.

use depan_core::ChainId;

/// Any network -- these tests only need signatures bound to one.
const TEST_CHAIN: ChainId = ChainId(42);

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use depan_core::Transaction;
use depan_crypto::{Address, KeyPair, PublicKey};
use depan_node::test_dir::TempDir;
use depan_node::{Clock, Node};
use tokio::net::TcpListener;

fn temp_dir(name: &str) -> TempDir {
    TempDir::new(&format!("node-uptime-{name}"))
}

async fn bind() -> (TcpListener, SocketAddr) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    (listener, addr)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_validator_that_never_participates_decays_and_is_selected_far_less_often() {
    const TRAINING_ROUNDS: u64 = 80;

    let keypair_a = KeyPair::generate();
    let keypair_b = KeyPair::generate();
    let keypair_c = KeyPair::generate();
    // A fourth validator, peered like A and B: a block needs a quorum of
    // more than two thirds of the registered set, so with only three
    // validators the *isolated* one would have to vote on every block --
    // which is the opposite of the situation under test.
    let keypair_d = KeyPair::generate();
    let validators: Vec<(Address, PublicKey)> = vec![
        (keypair_a.address(), keypair_a.public_key().clone()),
        (keypair_b.address(), keypair_b.public_key().clone()),
        (keypair_c.address(), keypair_c.public_key().clone()),
        (keypair_d.address(), keypair_d.public_key().clone()),
    ];
    let (address_a, address_b, address_c) = (validators[0].0, validators[1].0, validators[2].0);
    let address_d = validators[3].0;

    let (listener_a, addr_a) = bind().await;
    let (listener_b, addr_b) = bind().await;
    let (listener_c, addr_c) = bind().await;
    let (listener_d, addr_d) = bind().await;

    let genesis_time = 1_700_000_000u64;
    // One clock for the network, moved into each round before it is
    // driven and placed late in it, so no candidate is held back by its
    // slot: a node certifies a block only for the round it believes is
    // happening.
    let clock = Clock::manual(genesis_time);

    // A and B are peered with each other only -- broadcasting a
    // transaction to a peer that would just reject it (as C always
    // would, having no balance) drags the overall approval below the
    // 95%/100%-of-responders threshold and, since fee attestations are
    // only ever attached to an *approved* transaction, would silently
    // stop anyone from ever earning attestation-based credit at all. C
    // is still a fully-fledged validator and stays caught up purely by
    // *pulling* (`sync_with_peers`, driven explicitly below) rather than
    // ever being pushed a proposal or announcement -- exactly the
    // "briefly unreachable, catches up later" story `sync_and_light_
    // wallet.rs` already covers, just sustained the whole test instead
    // of one gap.
    let mut node_a = Node::new(keypair_a, TEST_CHAIN, validators.clone(), genesis_time).with_clock(clock.clone());
    node_a.set_listen_addr(addr_a);
    node_a.add_peer(address_b, addr_b);
    node_a.add_peer(address_d, addr_d);
    let node_a = Arc::new(node_a);

    let mut node_b = Node::new(keypair_b, TEST_CHAIN, validators.clone(), genesis_time).with_clock(clock.clone());
    node_b.set_listen_addr(addr_b);
    node_b.add_peer(address_a, addr_a);
    node_b.add_peer(address_d, addr_d);
    let node_b = Arc::new(node_b);

    let mut node_d = Node::new(keypair_d, TEST_CHAIN, validators.clone(), genesis_time).with_clock(clock.clone());
    node_d.set_listen_addr(addr_d);
    node_d.add_peer(address_a, addr_a);
    node_d.add_peer(address_b, addr_b);
    let node_d = Arc::new(node_d);

    let mut node_c = Node::new(keypair_c, TEST_CHAIN, validators, genesis_time).with_clock(clock.clone());
    node_c.set_listen_addr(addr_c);
    node_c.add_peer(address_a, addr_a);
    node_c.add_peer(address_b, addr_b);
    // C pulls from every node that can propose, so catching up never
    // depends on a fire-and-forget announcement having reached A or B
    // first. Knowing where D is doesn't make C any less isolated: nothing
    // here tells D where C is, so C is still never sent anything.
    node_c.add_peer(address_d, addr_d);
    let node_c = Arc::new(node_c);

    for (node, listener) in [
        (node_a.clone(), listener_a),
        (node_b.clone(), listener_b),
        (node_c.clone(), listener_c),
        (node_d.clone(), listener_d),
    ] {
        tokio::spawn(async move {
            let _ = node.listen(listener).await;
        });
    }
    tokio::time::sleep(Duration::from_millis(50)).await;

    // Three senders, in turn: a sender gets one payment into three blocks.
    let senders: Vec<KeyPair> = (0..3).map(|_| KeyPair::generate()).collect();
    let receiver = KeyPair::generate();
    // C too: it has to come to the same state to count the votes on the
    // blocks it pulls. It is never asked to vote (see the peer topology
    // above), so it has no way to earn credit for any of these blocks.
    for node in [&node_a, &node_b, &node_c, &node_d] {
        for sender in &senders {
            node.credit_genesis(sender.address(), 100_000_000).await.unwrap();
        }
    }

    let mut proposer_counts: HashMap<Address, u32> = HashMap::new();
    let mut nonce = 0u64;
    // The ledger allows only one in-flight (locked) transaction per
    // sender at a time, so a fresh one is only submitted once the
    // previous one has actually landed in a block -- submitting a new
    // one every round regardless would just fail to lock on both A and B
    // (already locked) and silently go nowhere.
    let mut awaiting_inclusion = false;

    for round in 0..TRAINING_ROUNDS {
        clock.set(genesis_time + round * 60 + 55);
        if !awaiting_inclusion {
            let tx = Transaction::new_signed(&senders[(nonce % 3) as usize], TEST_CHAIN, nonce / 3, receiver.address(), 10, 1_800_000_000 + round)
                .unwrap();
            node_a.submit_transaction(tx).await;
            awaiting_inclusion = true;
            // Fee-attestation forwarding to B is fire-and-forget (see
            // `Node::attach_fee_attestations`): give it a moment to land
            // so that if B ends up proposing this round, its own pending
            // copy already carries A's attestation too, rather than
            // crediting only whichever validator happened to win the
            // race, not who actually participated.
            tokio::time::sleep(Duration::from_millis(15)).await;
        }

        let mut produced = None;
        for node in [&node_a, &node_b, &node_d, &node_c] {
            if let Some(block) = node.run_round(round, 0).await.unwrap() {
                produced = Some(block);
                break;
            }
        }

        if let Some(block) = produced {
            *proposer_counts.entry(block.proposer()).or_insert(0) += 1;
            nonce += 1;
            awaiting_inclusion = false;
        }

        // A and B directly push-announce to each other and stay in sync
        // that way; C is never pushed anything (see the topology above),
        // so it has to explicitly pull.
        node_c.sync_with_peers().await;
    }

    // Block announcement between the pushing peers is fire-and-forget,
    // so the last round's block may still be in flight. Poll rather than
    // assert immediately -- a fixed sleep is too short under load.
    let produced: u32 = proposer_counts.values().sum();
    let all = [&node_a, &node_b, &node_c, &node_d];
    for _ in 0..300 {
        let mut lengths = Vec::new();
        for node in all {
            lengths.push(node.chain_len().await);
        }
        if lengths.iter().all(|&l| l == produced as usize) {
            break;
        }
        node_c.sync_with_peers().await;
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    for node in all {
        assert_eq!(node.chain_len().await, produced as usize, "every node should hold every block");
    }

    let score_a = node_a.uptime_score(&address_a).await;
    let score_b = node_a.uptime_score(&address_b).await;
    let score_c = node_a.uptime_score(&address_c).await;
    assert!(score_a > 0.7, "A voted/proposed every round it could -- expected a high score, got {score_a}");
    assert!(score_b > 0.7, "B voted/proposed every round it could -- expected a high score, got {score_b}");
    assert!(score_c < 0.2, "C never participated once -- expected its score to have decayed hard, got {score_c}");

    let count_a = *proposer_counts.get(&address_a).unwrap_or(&0);
    let count_b = *proposer_counts.get(&address_b).unwrap_or(&0);
    let count_c = *proposer_counts.get(&address_c).unwrap_or(&0);
    let count_d = *proposer_counts.get(&address_d).unwrap_or(&0);
    let total = count_a + count_b + count_c + count_d;
    assert!(
        total > TRAINING_ROUNDS as u32 / 2,
        "expected most of {TRAINING_ROUNDS} rounds to actually produce a block, only {total} did"
    );
    assert!(
        (count_c as f64) < (count_a + count_b + count_d) as f64 * 0.15,
        "C should be strongly disfavored as proposer once its score decays: A={count_a} B={count_b} C={count_c} D={count_d}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn uptime_scores_survive_a_restart_via_block_replay() {
    let data_dir = temp_dir("restart");
    let seed_a = [21u8; 32];
    let seed_b = [22u8; 32];
    let keypair_a = KeyPair::from_seed(&seed_a);
    let keypair_b = KeyPair::from_seed(&seed_b);
    let address_a = keypair_a.address();
    let address_b = keypair_b.address();
    let validators = vec![
        (address_a, keypair_a.public_key().clone()),
        (address_b, keypair_b.public_key().clone()),
    ];

    let (listener_a, addr_a) = bind().await;
    let (listener_b, addr_b) = bind().await;
    let genesis_time = 1_700_000_000u64;
    // One clock for the network, moved into each round before it is
    // driven and placed late in it, so no candidate is held back by its
    // slot: a node certifies a block only for the round it believes is
    // happening.
    let clock = Clock::manual(genesis_time);

    let mut node_a = Node::load(keypair_a, TEST_CHAIN, validators.clone(), genesis_time, &*data_dir).await.unwrap().with_clock(clock.clone());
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

    // Three senders, in turn: a sender gets one payment into three blocks.
    let senders: Vec<KeyPair> = (0..3).map(|_| KeyPair::generate()).collect();
    let receiver = KeyPair::generate();
    for sender in &senders {
        node_a.credit_genesis(sender.address(), 1_000_000).await.unwrap();
        node_b.credit_genesis(sender.address(), 1_000_000).await.unwrap();
    }

    for i in 0..5u64 {
        let tx = Transaction::new_signed(&senders[(i % 3) as usize], TEST_CHAIN, i / 3, receiver.address(), 10, 1_800_000_000 + i).unwrap();
        assert!(node_a.submit_transaction(tx).await.is_approved());

        let mut produced = false;
        for round in 0..8u64 {
            clock.set(genesis_time + (round + i * 10) * 60 + 55);
            for node in [&node_a, &node_b] {
                if node.run_round(round + i * 10, 0).await.unwrap().is_some() {
                    produced = true;
                }
            }
            if produced {
                break;
            }
        }
        assert!(produced, "expected a block for tx {i} within 8 rounds");
    }
    tokio::time::sleep(Duration::from_millis(100)).await;

    let score_a_before = node_a.uptime_score(&address_a).await;
    let score_b_before = node_a.uptime_score(&address_b).await;
    let height_before = node_a.chain_len().await;
    assert!(height_before >= 1);

    drop(node_a); // simulate the process exiting

    let keypair_a_reloaded = KeyPair::from_seed(&seed_a);
    let node_a_reloaded = Node::load(keypair_a_reloaded, TEST_CHAIN, validators, genesis_time, &*data_dir).await.unwrap().with_clock(clock.clone());

    assert_eq!(node_a_reloaded.chain_len().await, height_before);
    assert_eq!(
        node_a_reloaded.uptime_score(&address_a).await,
        score_a_before,
        "replaying the block log should recompute the exact same score, not an approximation"
    );
    assert_eq!(node_a_reloaded.uptime_score(&address_b).await, score_b_before);
}
