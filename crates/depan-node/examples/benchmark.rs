//! What DePaN costs to run, measured rather than assumed.
//!
//! ```bash
//! cargo run --release --example benchmark
//! ```
//!
//! Run it in release. A debug build measures the optimiser's absence,
//! not the protocol's cost, and the signature scheme is roughly two orders of
//! magnitude slower without optimisation -- the numbers would be
//! meaningless and alarming in equal measure.
//!
//! The question this exists to answer: a block now holds up to
//! [`MAX_BLOCK_TRANSACTIONS`] transactions, each carrying an FN-DSA
//! signature that every node verifies, plus a quorum certificate with one
//! more signature per certifying validator. Rounds are 60 seconds and
//! slots 10. Does a full block fit, and with how much room?
//!
//! Everything here is one machine. Real networks add latency this cannot
//! see, so treat the end-to-end figure as a floor: the work itself, with
//! the wire reduced to loopback.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use depan_core::{Block, BlockVote, ChainId, Transaction, MAX_BLOCK_TRANSACTIONS, ROUND_DURATION_SECS};
use depan_crypto::{Address, KeyPair, PublicKey, Signature, SIGNATURE_BYTES};
use depan_node::wire::{read_message, write_message};
use depan_node::{Clock, Node};
use depan_crypto::Hash256;
use tokio::net::TcpListener;

const CHAIN: ChainId = ChainId(1);
const GENESIS: u64 = 1_700_000_000;

/// A validator set size to size the certificate against. The whitepaper's
/// testnet target is 50-200 nodes; 200 is the expensive end of it.
const VALIDATORS: usize = 200;

fn main() {
    if cfg!(debug_assertions) {
        eprintln!("WARNING: debug build. Re-run with --release or ignore every number below.\n");
    }
    println!("DePaN benchmark");
    println!("  build:      {}", if cfg!(debug_assertions) { "debug" } else { "release" });
    println!("  cores:      {}", std::thread::available_parallelism().map(|n| n.get()).unwrap_or(0));
    println!("  block cap:  {MAX_BLOCK_TRANSACTIONS} transactions");
    println!("  round:      {ROUND_DURATION_SECS}s\n");

    primitives();
    let (block, proposer, validators, block_size) = full_block();
    round_budget(&block, &proposer, &validators);
    end_to_end();
    startup_replay(block_size);
}

/// Time `iters` runs of `f` and report the *median*, with the fastest run
/// alongside it.
///
/// The median rather than the mean, because on a general-purpose machine
/// the slow samples are the operating system's, not the protocol's: one
/// descheduled run drags a mean around by tens of percent, and earlier
/// versions of this benchmark reported figures that moved 4x between
/// runs and put strictly more work in less time. The minimum is printed
/// too, as the closest thing to "what this costs when nothing else is
/// happening".
///
/// One untimed run first, so first-call costs (lazy statics, page
/// faults, cold branch predictors) land outside the measurement.
fn bench<T>(label: &str, iters: usize, mut f: impl FnMut() -> T) -> Duration {
    let _ = f();
    let mut samples = Vec::with_capacity(iters);
    for _ in 0..iters {
        let start = Instant::now();
        std::hint::black_box(f());
        samples.push(start.elapsed());
    }
    samples.sort_unstable();
    let median = samples[samples.len() / 2];
    println!("  {label:<38} {}   (best {})", human(median), human(samples[0]));
    median
}

fn human(d: Duration) -> String {
    let ns = d.as_nanos();
    if ns >= 1_000_000_000 {
        format!("{:>9.2} s", d.as_secs_f64())
    } else if ns >= 1_000_000 {
        format!("{:>9.2} ms", ns as f64 / 1e6)
    } else if ns >= 1_000 {
        format!("{:>9.2} us", ns as f64 / 1e3)
    } else {
        format!("{ns:>9} ns")
    }
}

fn bytes(n: usize) -> String {
    if n >= 1 << 30 {
        format!("{:>9.2} GB", n as f64 / (1u64 << 30) as f64)
    } else if n >= 1 << 20 {
        format!("{:>9.2} MB", n as f64 / (1 << 20) as f64)
    } else if n >= 1 << 10 {
        format!("{:>9.2} KB", n as f64 / 1024.0)
    } else {
        format!("{n:>9} B")
    }
}

fn primitives() {
    println!("Cryptographic primitives (FN-DSA-1024)");
    let keypair = KeyPair::generate();
    let message = [7u8; 32];
    let signature = keypair.sign(&message);
    let signature_bytes = signature.to_bytes();
    let public_key_bytes = keypair.public_key().to_bytes();

    bench("keypair generate", 200, KeyPair::generate);
    bench("sign", 500, || keypair.sign(&message));
    bench("verify", 500, || {
        keypair.public_key().verify(&message, &signature).unwrap()
    });
    bench("public key decode", 2_000, || PublicKey::from_bytes(&public_key_bytes).unwrap());
    bench("signature decode", 2_000, || Signature::from_bytes(&signature_bytes).unwrap());
    println!("  {:<38} {}", "public key size", bytes(public_key_bytes.len()));
    println!("  {:<38} {}", "signature size", bytes(signature_bytes.len()));
    println!("  (signing is hedged -- fresh randomness and a rejection loop each");
    println!("   time -- so its cost swings several-fold between runs. It barely");
    println!("   matters: a node signs twice a round and verifies thousands of");
    println!("   times. Verification is the number to watch, and it is steady.)");
    println!();
}

/// A validator registry and the keys behind it.
fn registry(count: usize) -> (Vec<KeyPair>, Vec<(Address, PublicKey)>) {
    let keys: Vec<KeyPair> = (0..count).map(|_| KeyPair::generate()).collect();
    let registry = keys.iter().map(|k| (k.address(), k.public_key().clone())).collect();
    (keys, registry)
}

/// Build a block at the transaction cap with a full certificate, and
/// measure what it costs to make, check and move.
fn full_block() -> (Block, KeyPair, Vec<(Address, PublicKey)>, usize) {
    println!("A full block ({MAX_BLOCK_TRANSACTIONS} transactions, {VALIDATORS}-validator certificate)");

    // Distinct senders, because the ledger allows one in-flight spend per
    // address -- a real full block is a thousand different people.
    //
    // At nonce 0, so every one of them carries its sender's public key.
    // That is the *worst* case for a block's size now that a key travels
    // only once: a thousand people none of whom has ever paid before.
    // `key_reuse` below measures the other end of it.
    println!("  (building {MAX_BLOCK_TRANSACTIONS} signed transactions, a moment...)");
    let senders: Vec<KeyPair> = (0..MAX_BLOCK_TRANSACTIONS).map(|_| KeyPair::generate()).collect();
    let receiver = KeyPair::generate().address();
    let txs: Vec<Transaction> = senders
        .iter()
        .enumerate()
        .map(|(i, s)| Transaction::new_signed(s, CHAIN, 0, receiver, 100_000, 1_800_000_000 + i as u64).unwrap())
        .collect();

    let proposer = KeyPair::generate();
    let (voters, validators) = registry(VALIDATORS);

    let one = txs[0].clone();
    bench("verify one transaction", 500, || one.verify(&()).unwrap());

    let proposal_txs = txs.clone();
    bench("propose (merkle + sign)", 20, || {
        Block::propose(&proposer, CHAIN, 1, 1_800_000_060, Hash256::ZERO, proposal_txs.clone()).unwrap()
    });

    let mut block = Block::propose(&proposer, CHAIN, 1, 1_800_000_060, Hash256::ZERO, txs).unwrap();
    let hash = block.hash();
    block.votes = voters.iter().map(|v| BlockVote::sign(v, hash)).collect();

    bench("verify (all transactions)", 10, || block.verify(proposer.public_key(), &()).unwrap());
    bench("verify certificate", 10, || assert!(block.has_quorum(&validators)));

    let mut encoded: Vec<u8> = Vec::new();
    let rt = tokio::runtime::Builder::new_current_thread().build().unwrap();
    rt.block_on(write_message(&mut encoded, &block)).unwrap();
    let frame = encoded.clone();
    bench("encode", 50, || {
        let mut out: Vec<u8> = Vec::new();
        rt.block_on(write_message(&mut out, &block)).unwrap();
        out
    });
    bench("decode", 50, || {
        let mut reader = frame.as_slice();
        rt.block_on(read_message::<_, Block>(&mut reader)).unwrap()
    });

    println!("  {:<38} {}", "on the wire", bytes(frame.len()));
    println!(
        "  {:<38} {}",
        "of which certificate",
        bytes(VALIDATORS * (SIGNATURE_BYTES + 24))
    );
    println!();
    let size = frame.len();
    key_reuse(&senders, receiver, &proposer, &voters, size);
    (block, proposer, validators, size)
}

/// What a block costs when its senders have paid before.
///
/// A public key is 1952 bytes and used to travel with every transaction
/// from the same account, forever. It now travels once. Between the two
/// blocks measured here is everything that change is worth -- and the
/// gap is the honest answer to "how much does this save": all of it for
/// a network of returning payers, none of it for one where every
/// transaction is from an address never seen before.
fn key_reuse(
    senders: &[KeyPair],
    receiver: Address,
    proposer: &KeyPair,
    voters: &[KeyPair],
    first_time_size: usize,
) {
    println!("The same block from senders who have paid before");

    let txs: Vec<Transaction> = senders
        .iter()
        .enumerate()
        .map(|(i, s)| Transaction::new_signed(s, CHAIN, 1, receiver, 100_000, 1_800_000_000 + i as u64).unwrap())
        .collect();
    let mut block = Block::propose(proposer, CHAIN, 1, 1_800_000_060, Hash256::ZERO, txs).unwrap();
    let hash = block.hash();
    block.votes = voters.iter().map(|v| BlockVote::sign(v, hash)).collect();

    let rt = tokio::runtime::Builder::new_current_thread().build().unwrap();
    let mut encoded: Vec<u8> = Vec::new();
    rt.block_on(write_message(&mut encoded, &block)).unwrap();
    let size = encoded.len();

    println!("  {:<38} {}", "first-time senders", bytes(first_time_size));
    println!("  {:<38} {}", "returning senders", bytes(size));
    println!(
        "  {:<38} {} ({:.1}%)",
        "saved",
        bytes(first_time_size - size),
        (first_time_size - size) as f64 * 100.0 / first_time_size as f64
    );
    let per_day = 24 * 60;
    println!(
        "  {:<38} {} -> {}",
        "a year of full blocks",
        bytes(first_time_size * per_day * 365),
        bytes(size * per_day * 365)
    );
    println!();
}

/// What a round has to fit, and how much of it a full block uses.
fn round_budget(block: &Block, proposer: &KeyPair, validators: &[(Address, PublicKey)]) {
    println!("Round budget");

    // A voter's critical path: take the block off the wire, check it
    // completely, sign one vote. Every peer does this in parallel, so the
    // proposer waits for one of these, not for N.
    let mut encoded: Vec<u8> = Vec::new();
    let rt = tokio::runtime::Builder::new_current_thread().build().unwrap();
    rt.block_on(write_message(&mut encoded, block)).unwrap();

    let voter = KeyPair::generate();
    let voter_path = bench("voter: decode + verify + sign vote", 10, || {
        let mut reader = encoded.as_slice();
        let received: Block = rt.block_on(read_message(&mut reader)).unwrap();
        // The real proposer key: with the wrong one, verify fails on the
        // address before touching a single transaction, and the figure
        // comes out an order of magnitude too good.
        received.verify(proposer.public_key(), &()).unwrap();
        BlockVote::sign(&voter, received.hash())
    });

    // Whoever hears the finished block does the same work again, plus
    // the certificate. Every node on the network pays this, once per
    // block, forever -- it is the real cost of a block existing.
    let certified = block.clone();
    let mut with_votes: Vec<u8> = Vec::new();
    rt.block_on(write_message(&mut with_votes, &certified)).unwrap();
    let applier_path = bench("receiver: decode + verify + certificate", 10, || {
        let mut reader = with_votes.as_slice();
        let received: Block = rt.block_on(read_message(&mut reader)).unwrap();
        received.verify(proposer.public_key(), &()).unwrap();
        assert!(received.has_quorum(validators));
    });

    let slot = Duration::from_secs(10);
    for (what, cost) in [("voter", voter_path), ("receiver", applier_path)] {
        println!(
            "  {:<38} {} of a {}s slot ({:.1}%)",
            format!("{what} path uses"),
            human(cost),
            slot.as_secs(),
            cost.as_secs_f64() / slot.as_secs_f64() * 100.0
        );
    }
    println!();

    // A vote request carries the block as proposed -- no votes on it yet.
    let mut proposal = block.clone();
    proposal.votes.clear();
    let mut without_votes: Vec<u8> = Vec::new();
    rt.block_on(write_message(&mut without_votes, &proposal)).unwrap();

    bandwidth(block, without_votes.len(), with_votes.len());
}

/// What a proposer has to push, which is arithmetic on the sizes above
/// rather than a measurement -- loopback would say nothing useful about
/// a link that has to carry this.
///
/// A proposer sends the whole block to every validator to collect votes,
/// then sends the certified block to every validator again to announce
/// it. Both are point-to-point from the proposer: a star, not a tree.
fn bandwidth(block: &Block, uncertified: usize, certified: usize) {
    println!("Proposer upload per round (a full block, star fan-out)");
    let rt = tokio::runtime::Builder::new_current_thread().build().unwrap();

    // What actually goes out: the compact form, hashes rather than
    // transactions. Every validator already received each transaction
    // when it was broadcast for approval, so it rebuilds the block from
    // 32 bytes apiece -- and asks for the whole thing only when it
    // can't.
    let mut compact_certified: Vec<u8> = Vec::new();
    rt.block_on(write_message(&mut compact_certified, &block.to_compact())).unwrap();
    let mut proposal = block.clone();
    proposal.votes.clear();
    let mut compact_uncertified: Vec<u8> = Vec::new();
    rt.block_on(write_message(&mut compact_uncertified, &proposal.to_compact())).unwrap();

    println!("  {:<38} {}", "vote request, as sent", bytes(compact_uncertified.len()));
    println!("  {:<38} {}", "announcement, as sent", bytes(compact_certified.len()));
    println!("  {:<38} {}", "whole block, the fallback", bytes(certified));
    println!("  {:<38} {}", "  uncertified", bytes(uncertified));
    println!();

    println!("  {:<12} {:>14} {:>14} {:>18}", "validators", "per round", "sustained", "if sent whole");
    for n in [4usize, 20, 50, 100, 200] {
        let peers = n - 1;
        let total = peers * (compact_uncertified.len() + compact_certified.len());
        let whole_total = peers * (uncertified + certified);
        println!(
            "  {:<12} {:>14} {:>12} {:>18}",
            n,
            bytes(total).trim(),
            format!("{:.1} MB/s", total as f64 / (1 << 20) as f64 / ROUND_DURATION_SECS as f64),
            bytes(whole_total).trim(),
        );
    }
    println!();
}

/// Three real nodes over loopback TCP: fill a mempool, run one round,
/// and time proposal through to every node holding the block.
fn end_to_end() {
    println!("End to end: 3 nodes over loopback, one full round");
    let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap();
    rt.block_on(async {
        let count = 3usize;
        let keypairs: Vec<KeyPair> = (0..count).map(|_| KeyPair::generate()).collect();
        let validators: Vec<(Address, PublicKey)> =
            keypairs.iter().map(|k| (k.address(), k.public_key().clone())).collect();

        let mut listeners = Vec::new();
        let mut addrs = Vec::new();
        for _ in 0..count {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            addrs.push(listener.local_addr().unwrap());
            listeners.push(listener);
        }

        let round = 3u64;
        let clock = Clock::manual(GENESIS + round * ROUND_DURATION_SECS + 55);
        let mut nodes = Vec::new();
        for (i, keypair) in keypairs.into_iter().enumerate() {
            let mut node = Node::new(keypair, CHAIN, validators.clone(), GENESIS).with_clock(clock.clone());
            node.set_listen_addr(addrs[i]);
            for (j, &peer) in addrs.iter().enumerate() {
                if j != i {
                    node.add_peer(validators[j].0, peer);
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

        // Fill one node's mempool to the block cap. Submitting through
        // the network would time the broadcast too; what is under test
        // here is the round, so the transactions are placed directly.
        println!("  (funding and submitting {MAX_BLOCK_TRANSACTIONS} transactions, a moment...)");
        let receiver = KeyPair::generate().address();

        // Keys and funding first, outside the measurement. They used to
        // be inside it, which was always a little wrong and became
        // badly so when FN-DSA replaced ML-DSA: a Falcon keypair takes
        // 11 ms against ML-DSA's 0.3, so "broadcast to 2 peers" was
        // reporting mostly key generation.
        let senders: Vec<KeyPair> = (0..MAX_BLOCK_TRANSACTIONS).map(|_| KeyPair::generate()).collect();
        for sender in &senders {
            for node in &nodes {
                node.credit_genesis(sender.address(), 1_000_000).await.unwrap();
            }
        }
        let signed: Vec<Transaction> = senders
            .iter()
            .enumerate()
            .map(|(i, s)| Transaction::new_signed(s, CHAIN, 0, receiver, 100_000, 1_800_000_000 + i as u64).unwrap())
            .collect();

        let mut submitted = 0usize;
        let fill = Instant::now();
        for tx in signed {
            nodes[0].submit_transaction(tx).await;
            submitted += 1;
        }
        println!(
            "  {:<38} {} for {submitted} ({} each)",
            "fill mempool (broadcast to 2 peers)",
            human(fill.elapsed()),
            human(fill.elapsed() / submitted as u32)
        );

        let proposed = Instant::now();
        let mut block = None;
        for slot in 0..6 {
            for node in &nodes {
                if let Some(b) = node.run_round(round, slot).await.unwrap() {
                    block = Some(b);
                    break;
                }
            }
            if block.is_some() {
                break;
            }
        }
        let block = block.expect("some node proposes");
        let propose_elapsed = proposed.elapsed();

        // Announcement is fire-and-forget; wait for every node to hold it.
        let spread = Instant::now();
        let mut converged = false;
        for _ in 0..2_000 {
            let mut all = true;
            for node in &nodes {
                if node.chain_len().await != 1 {
                    all = false;
                    break;
                }
            }
            if all {
                converged = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        assert!(converged, "the block never reached every node");

        println!(
            "  {:<38} {} ({} transactions, certified by {})",
            "propose: build + certify + commit",
            human(propose_elapsed),
            block.transactions.len(),
            block.valid_votes(&validators).len()
        );
        println!("  {:<38} {}", "announce: reach all 3 nodes", human(spread.elapsed()));
        let total = propose_elapsed + spread.elapsed();
        println!(
            "  {:<38} {} of a {}s round ({:.1}%)",
            "round used",
            human(total),
            ROUND_DURATION_SECS,
            total.as_secs_f64() / ROUND_DURATION_SECS as f64 * 100.0
        );
    });
}

/// How long a node takes to come back up.
///
/// `Node::load` rebuilds the ledger by replaying every block ever
/// committed -- there is no snapshot. Signatures are not re-checked (the
/// log is this node's own record of what it already accepted), so the
/// cost is parsing and ledger work, but it is paid on every start and it
/// grows with the whole chain rather than with recent history.
fn startup_replay(block_size: usize) {
    println!("Startup");
    let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap();
    rt.block_on(async {
        let dir = std::env::temp_dir().join(format!("depan-bench-replay-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);

        // One validator, so a round needs only its own vote and this
        // stays about storage rather than about consensus. Small blocks
        // and many of them: what is under test is how startup scales
        // with the *length* of the chain, and signing a full block three
        // hundred times would measure the signature scheme instead.
        let keypair = KeyPair::generate();
        let validators: Vec<(Address, PublicKey)> = vec![(keypair.address(), keypair.public_key().clone())];
        let rounds = 300u64;
        let per_round = 20usize;

        println!("  (producing {rounds} blocks of {per_round} transactions, a moment...)");
        let senders: Vec<KeyPair> = (0..per_round).map(|_| KeyPair::generate()).collect();
        let receiver = KeyPair::generate().address();
        let clock = Clock::manual(GENESIS);
        let node = Arc::new(
            Node::load(keypair, CHAIN, validators.clone(), GENESIS, dir.clone())
                .await
                .unwrap()
                .with_clock(clock.clone()),
        );
        for sender in &senders {
            node.credit_genesis(sender.address(), 1_000_000_000).await.unwrap();
        }
        for round in 0..rounds {
            clock.set(GENESIS + round * ROUND_DURATION_SECS + 55);
            for (i, sender) in senders.iter().enumerate() {
                let tx = Transaction::new_signed(
                    sender,
                    CHAIN,
                    round,
                    receiver,
                    100_000,
                    1_800_000_000 + (round as usize * per_round + i) as u64,
                )
                .unwrap();
                node.submit_transaction(tx).await;
            }
            node.run_round(round, 0).await.unwrap().expect("the only validator proposes");
        }
        let committed = node.chain_len().await;
        drop(node);

        let load = |validators: Vec<(Address, PublicKey)>, dir: PathBuf| async move {
            let keypair = KeyPair::generate();
            let start = Instant::now();
            let node = Node::load(keypair, CHAIN, validators, GENESIS, dir).await.unwrap();
            let elapsed = start.elapsed();
            (elapsed, node.chain_len().await)
        };

        let (with_snapshot, height) = load(validators.clone(), dir.clone()).await;
        assert_eq!(height, committed);

        // The same chain with the shortcut taken away: what starting up
        // used to cost, and still costs a node that has never reached a
        // snapshot boundary.
        let _ = std::fs::remove_file(dir.join("ledger.json"));
        let (full_replay, height) = load(validators, dir.clone()).await;
        assert_eq!(height, committed);

        let transactions = committed * per_round;
        // Summed over the segments, since a chain is spread across
        // `blocks-000000.log`, `blocks-000001.log` and so on.
        let log: usize = std::fs::read_dir(&dir)
            .into_iter()
            .flatten()
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().starts_with("blocks-"))
            .filter_map(|e| e.metadata().ok())
            .map(|m| m.len() as usize)
            .sum();
        println!("  {:<38} {} blocks, {} transactions", "chain", committed, transactions);
        println!("  {:<38} {}", "blocks on disk", bytes(log));
        println!("  {:<38} {}", "load, from a snapshot", human(with_snapshot));
        println!("  {:<38} {}", "load, replaying the whole chain", human(full_replay));
        println!(
            "  {:<38} {}",
            "per transaction, full replay",
            human(full_replay / transactions.max(1) as u32)
        );
        println!();

        // A snapshot bounds the replay to whatever has happened since the
        // last one, so startup stops growing with the chain. Disk does
        // not: nothing is pruned.
        let per_tx = full_replay.as_secs_f64() / transactions.max(1) as f64;
        let bounded = Duration::from_secs_f64(128.0 * MAX_BLOCK_TRANSACTIONS as f64 * per_tx);
        println!("  {:<12} {:>14} {:>16} {:>18}", "full blocks", "on disk", "start, snapshot", "start, full replay");
        for days in [1u64, 30, 365] {
            let blocks = days * 24 * 3600 / ROUND_DURATION_SECS;
            let txs = blocks as f64 * MAX_BLOCK_TRANSACTIONS as f64;
            println!(
                "  {:<12} {:>14} {:>16} {:>18}",
                format!("{days} day(s)"),
                bytes((blocks as usize) * block_size).trim(),
                human(bounded).trim(),
                human(Duration::from_secs_f64(txs * per_tx)).trim(),
            );
        }
        println!();
        println!("  {:<38} {}", "chain held in memory", bytes(16 * block_size));
        let _ = std::fs::remove_dir_all(&dir);
    });
}
