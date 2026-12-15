//! A [`Replayer`] fed a node's blocks has to end up where the node is:
//! the same balance and nonce for every address, including what the rules
//! created along the way (fee shares, mining, vesting) -- and the same
//! again when it stops halfway, is written down, and carries on.

use std::path::PathBuf;

use depan_core::{
    ChainId, GenesisConfig, NetworkRegistry, PaymentReference, Transaction, COMMITTEE_INTERVAL_ROUNDS,
    HEARTBEAT_PERIOD_ROUNDS, ROUND_DURATION_SECS,
};
use depan_crypto::{Address, KeyPair, PublicKey};
use depan_node::{Clock, CreditKind, Node, ReplayCheckpoint, ReplayEffect, Replayer, REPLAY_TAIL_BLOCKS};

const TEST_CHAIN: ChainId = ChainId(47);
const GENESIS: u64 = 1_000;
const HOUR: u64 = COMMITTEE_INTERVAL_ROUNDS;

fn round_start(round: u64) -> u64 {
    GENESIS + round * ROUND_DURATION_SECS
}

struct Setup {
    node: Node,
    clock: Clock,
    validators: Vec<(Address, PublicKey)>,
    registry: NetworkRegistry,
    founder: Address,
    genesis: GenesisConfig,
    participants: Vec<KeyPair>,
    dir: PathBuf,
}

async fn setup() -> Setup {
    let dir = std::env::temp_dir().join(format!("depan-replay-{}", hex::encode(KeyPair::generate().address().0)));
    let member = KeyPair::generate();
    let validators = vec![(member.address(), member.public_key().clone())];
    let founder = KeyPair::generate().address();
    let participants: Vec<KeyPair> = (0..5).map(|_| KeyPair::generate()).collect();
    let addresses: [Address; 5] = std::array::from_fn(|i| participants[i].address());
    let pool = KeyPair::generate();
    let registry =
        NetworkRegistry::new(TEST_CHAIN, Some((pool.public_key(), "pool.example"))).with_genesis_participants(addresses);
    let clock = Clock::manual(round_start(0));
    let node = Node::load_with_registry(member, TEST_CHAIN, validators.clone(), GENESIS, registry.clone(), Some(founder), &dir)
        .await
        .unwrap()
        .with_clock(clock.clone());
    let genesis = GenesisConfig {
        genesis_participants: addresses,
    };
    assert!(node.apply_genesis_if_needed(&genesis).await.unwrap());
    Setup {
        node,
        clock,
        validators,
        registry,
        founder,
        genesis,
        participants,
        dir,
    }
}

/// Three hours of heartbeats, and payments between them in most rounds of
/// the hours after, so mining, fee shares and vesting all happen.
async fn make_history(s: &Setup) -> Vec<Address> {
    let receivers: Vec<Address> = (0..4).map(|_| KeyPair::generate().address()).collect();
    for hour in 0..3 {
        let mut round = hour * HOUR;
        while round < (hour + 1) * HOUR {
            s.clock.set(round_start(round));
            s.node.send_heartbeat().await;
            round += HEARTBEAT_PERIOD_ROUNDS;
        }
        for (i, offset) in [1u64, 2, 5, 9].into_iter().enumerate() {
            let round = (hour + 1) * HOUR + offset;
            s.clock.set(round_start(round));
            let sender = &s.participants[(hour as usize + i) % s.participants.len()];
            let nonce = s.node.next_nonce(&sender.address()).await;
            let reference = if i % 2 == 0 { PaymentReference::generate() } else { PaymentReference::NONE };
            let tx = Transaction::new_signed_with_reference(
                sender,
                TEST_CHAIN,
                nonce,
                receivers[i],
                1_000_000 * (i as u64 + 1),
                round_start(round),
                reference,
            )
            .unwrap();
            s.node.submit_transaction(tx).await;
            assert!(s.node.run_round(round, 0).await.unwrap().is_some(), "a block at round {round}");
        }
    }
    receivers
}

async fn blocks(node: &Node) -> Vec<depan_core::Block> {
    let mut blocks = Vec::new();
    for position in 0..node.chain_len().await as u64 {
        blocks.push(node.block_at(position).await.expect("kept on disk"));
    }
    blocks
}

async fn assert_same_as_node(node: &Node, replayer: &Replayer) {
    let accounts = replayer.accounts();
    assert!(accounts.len() > 10, "a history worth comparing");
    for account in accounts {
        assert_eq!(account.balance, node.balance(&account.address).await, "balance of {}", account.address);
        assert_eq!(account.nonce, node.next_nonce(&account.address).await, "nonce of {}", account.address);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn replaying_a_nodes_blocks_gives_its_balances() {
    let s = setup().await;
    let receivers = make_history(&s).await;
    let blocks = blocks(&s.node).await;

    let (mut replayer, genesis) = Replayer::new(&s.validators, s.registry.clone(), Some(s.founder), Some(&s.genesis), GENESIS);
    assert_eq!(genesis.len(), 6, "the founder and five participants");
    let mut kinds = Vec::new();
    let mut referenced = 0;
    for block in blocks {
        for effect in replayer.apply(block).unwrap() {
            match effect {
                ReplayEffect::Payment { tx, committed } => {
                    assert!(committed);
                    if !tx.body.reference.is_none() {
                        referenced += 1;
                    }
                }
                ReplayEffect::Credit { kind, .. } => kinds.push(kind),
                ReplayEffect::Swept { .. } => panic!("nothing is fifty years old here"),
                ReplayEffect::Moved { .. } => panic!("nobody asked for a payment key here"),
            }
        }
    }
    assert_eq!(referenced, 6, "every other payment carried a reference");
    for kind in [CreditKind::Mining, CreditKind::Fees, CreditKind::Vesting] {
        assert!(kinds.contains(&kind), "{kind:?} was paid");
    }
    assert_eq!(replayer.height(), s.node.chain_len().await as u64);
    assert_eq!(replayer.account(&receivers[3]).balance, 4_000_000 * 3);
    assert_same_as_node(&s.node, &replayer).await;
    let _ = std::fs::remove_dir_all(&s.dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_checkpoint_carries_on_where_it_stopped() {
    let s = setup().await;
    make_history(&s).await;
    let blocks = blocks(&s.node).await;
    let half = blocks.len() / 2;

    let (mut first, _) = Replayer::new(&s.validators, s.registry.clone(), Some(s.founder), Some(&s.genesis), GENESIS);
    for block in &blocks[..half] {
        first.apply(block.clone()).unwrap();
    }
    let saved = first.checkpoint().to_json().unwrap();
    drop(first);

    let checkpoint = ReplayCheckpoint::from_json(&saved).unwrap();
    assert_eq!(checkpoint.height(), half as u64);
    let tail = blocks[half.saturating_sub(REPLAY_TAIL_BLOCKS)..half].to_vec();
    let mut resumed = Replayer::resume(checkpoint.clone(), Some(s.founder), GENESIS, tail).unwrap();
    for block in &blocks[half..] {
        resumed.apply(block.clone()).unwrap();
    }
    assert_same_as_node(&s.node, &resumed).await;

    // The wrong blocks back are refused rather than believed.
    let wrong = blocks[half + 1 - REPLAY_TAIL_BLOCKS.min(half)..=half].to_vec();
    assert!(Replayer::resume(checkpoint, Some(s.founder), GENESIS, wrong).is_err());
    let _ = std::fs::remove_dir_all(&s.dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_block_that_does_not_follow_is_refused() {
    let s = setup().await;
    make_history(&s).await;
    let blocks = blocks(&s.node).await;
    let (mut replayer, _) = Replayer::new(&s.validators, s.registry.clone(), Some(s.founder), Some(&s.genesis), GENESIS);
    replayer.apply(blocks[0].clone()).unwrap();
    assert!(replayer.apply(blocks[2].clone()).is_err());
    assert_eq!(replayer.height(), 1, "and nothing changed");
    replayer.apply(blocks[1].clone()).unwrap();
    let _ = std::fs::remove_dir_all(&s.dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn from_a_checkpoint_the_replayer_ends_in_the_nodes_state() {
    // Votes vouch for the state root: a replayer that got the state wrong
    // would count no votes, and differ from there.
    let s = setup().await;
    make_history(&s).await;
    let blocks = blocks(&s.node).await;
    let half = blocks.len() / 2;

    let (first, _) = Replayer::new(&s.validators, s.registry.clone(), Some(s.founder), Some(&s.genesis), GENESIS);
    let mut first = first;
    for block in &blocks[..half] {
        first.apply(block.clone()).unwrap();
    }
    let saved = first.checkpoint().to_json().unwrap();
    drop(first);

    // Carried on from a checkpoint, which has to bring the senders' keys
    // along: they count in the state root and their blocks are not handed
    // back.
    let checkpoint = ReplayCheckpoint::from_json(&saved).unwrap();
    let tail = blocks[half.saturating_sub(REPLAY_TAIL_BLOCKS)..half].to_vec();
    let mut resumed = Replayer::resume(checkpoint, Some(s.founder), GENESIS, tail)
        .unwrap();
    for block in &blocks[half..] {
        resumed.apply(block.clone()).unwrap();
    }
    assert_same_as_node(&s.node, &resumed).await;
    let ours = resumed.state_fingerprint();
    let node = s.node.state_fingerprint().await;
    assert_eq!((ours.accounts, ours.root), (node.accounts, node.root));
    let _ = std::fs::remove_dir_all(&s.dir);
}
