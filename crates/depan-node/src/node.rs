use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use depan_consensus::{select_proposer_order, ConsensusOutcome};
use depan_core::{
    founder_unlocked_after, participant_unlocked_after, GENESIS_START_ALLOCATION,
    emergency_quorum, needs_genesis_approval, endpoint_address, heartbeat_period, join_challenge_bytes, NodeRegistration, PoolApproval, PoolRegistration,
    AnchorSignature, Resume, anchor_round,     AnchorPoint, anchor_number, challenged_item, merkle_path, storage_challenge, ProposalStatus, Stand, StorageItem, StorageProof,
    KNOWN_UPDATES, STORED_EVERYTHING, STORED_SINCE_ANCHOR, HEARTBEATS_PER_INTERVAL,
    RegistryError, SeedCommitment, tally_witnessed, witnessed_by, is_witness, witness_count,
     hourly_payout, interval_of_period, period_bit, AttendanceReport, Heartbeat,
    FULL_ATTENDANCE, MAX_BLOCK_REPORTS, MAX_REPORT_BYTES,
    ChainId,
    sort_new_transactions, Block, BlockVote, CompactBlock, EquivocationProof, Fault, FaultKind, GenesisConfig, KeyRegistry, PaymentReference,
    KeyRejection, Ledger, NetworkRegistry, PayKeyState, SweptAccount, PeerAnnouncement, Registration, RegistryChange, Transaction, ValidatorReputation,
    COMMITTEE_INTERVAL_ROUNDS, COMMITTEE_SIZE, MAX_BLOCK_REGISTRATIONS,
};
use depan_crypto::{sha256, Address, Hash256, KeyPair, PublicKey};
use rand::rngs::StdRng;
use rand::SeedableRng;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Mutex;
use tokio::time::timeout;

use crate::broadcast::{self, broadcast_and_tally, VOTE_TIMEOUT};
use crate::earnings::{Earning, EarningKind, EarningsBook};
use crate::endpoint::{agreed_address, worth_switching_to, Endpoint};
use crate::error::NetworkError;
use crate::clock::Clock;
use crate::limits::{ConnectionLimits, Limiter};
use crate::protocol::{ReceivedPayment, Request, Response, SentPayment};
use crate::proposers::{cooldown_blocks, partition, ProposerBook};
use crate::skip::{skips_needed, SkipProof, SkipStatement, Turn, MAX_TURNS_PER_REQUEST};
use crate::state_db::StateDb;
use crate::storage::{CastVote, Storage, VoteRecord};
use crate::wire::{read_capped, read_message, write_message};

mod replay;
pub use replay::{CreditKind, ReplayCheckpoint, ReplayEffect, Replayer, REPLAY_TAIL_BLOCKS};

/// How long a transaction may sit locked in this node's own ledger without
/// appearing in a committed block before the lock is released. Mirrors the
/// simulation's orphan timeout, but tracked per-node against wall-clock
/// time instead of a shared round counter, since real peers don't share a
/// single observer to count rounds for them. Five minutes: a sender waits
/// [`SENDER_SPACING_ROUNDS`] rounds between payments, and a full block may
/// hold it back a round or two more.
pub(crate) const LOCK_TIMEOUT: Duration = Duration::from_secs(300);

/// A sender gets at most one transaction into any this many consecutive
/// rounds: one with a transaction in the block of round r can have its
/// next one in round r + 3 at the earliest. A rule of the chain, checked
/// by every node when it commits a block, against the transactions in that
/// block and in the blocks of the two rounds before it: a second one of the
/// same sender there fails, the same as a payment that can't be afforded.
/// It makes flooding the chain take an account per transaction, each of
/// which pays a fee and has to be funded first.
///
/// Rounds, not blocks: a block is only made when there is something to put
/// in it, so on a quiet chain a payment held back for two more *blocks*
/// waited for blocks that never came. With full blocks there is one every
/// round, and the two are the same.
pub const SENDER_SPACING_ROUNDS: u64 = 3;

/// How many registrations a node holds while they wait for a block. At
/// [`MAX_BLOCK_REGISTRATIONS`] a block, that is under an hour of waiting,
/// which is as long as a registration stays usable anyway.
const MAX_PENDING_REGISTRATIONS: usize = 1000;

/// Target time between block rounds.
pub const ROUND_DURATION: Duration = Duration::from_secs(depan_core::ROUND_DURATION_SECS);

/// Length of one candidate's fallback window within a round -- see
/// [`Node::current_slot`], [`Node::run_round`]. If the round's primary
/// pick hasn't produced a block by the end of its slot, the next
/// candidate in the same deterministically-computed weighted order gets
/// a turn, rather than the whole round going to waste over one offline
/// or slow validator. Matches the whitepaper's original t=0-10s
/// validation window as a natural sub-round unit. Must evenly divide
/// [`ROUND_DURATION`] for slot numbering to line up the same way at
/// every round boundary.
const PROPOSER_SLOT_DURATION: Duration = Duration::from_secs(10);

/// How much a single committed block's observed activity (its proposer,
/// or any validator whose fee attestation was actually credited in it --
/// see [`Node::update_uptime_scores`]) moves a validator's uptime score
/// toward 1.0, versus how much of the previous score persists toward 0.0
/// for validators who weren't. An exponential moving average rather than
/// a hard rolling window: it updates in O(1) per block instead of needing
/// to expire old observations out of a queue, and since it only reads
/// data already inside the block being committed, every honest node
/// computes the exact same sequence of updates whether it received that
/// block live or is replaying the block log on restart -- no new data
/// needs to travel over the wire, and nothing here is "locally observed"
/// in the sense the whitepaper's original uptime idea couldn't agree on.
///
/// One twentieth: `(score * 19 + observed) / 20`.
const UPTIME_EMA_KEEP: u64 = 19;
const UPTIME_EMA_PARTS: u64 = 20;

/// An uptime score is a whole number from 0 to this, standing for 0.0 to
/// 1.0, and the moving average is worked out in integers. The scores are
/// part of the state root, which tolerates no difference at all between
/// machines, and whole numbers leave no room for one. They are kept as
/// `f64`, whose integers are exact this far.
const UPTIME_WHOLE: u64 = 1_000_000;

/// How many rounds back a block can still be evidence that its proposer signed
/// invalid content: see [`Node::judged_by_todays_rules`]. Ten minutes, well
/// beyond how long an invalid block takes to reach every node. A release that
/// tightens what a block may hold is safe once the chain has been still that
/// long: stop every node, wait out the window, then start the new version.
pub const FAULT_EVIDENCE_WINDOW_ROUNDS: u64 = 10;

/// Whether `block` was stamped no earlier than this chain started.
///
/// What it rules out is a block of an earlier chain under the same chain id,
/// one that was started over with a new genesis time and the same validator
/// keys. Its blocks are genuinely signed and their heights overlap this
/// chain's, so without this any of them next to this chain's block for that
/// round would be proof of equivocation, and anybody holding the old chain
/// could get every validator excluded. A chain is only ever started over
/// with a genesis time after the old one stopped, so all of its blocks are
/// stamped before this one began. A proposer stamps a block with its own
/// clock when it makes it, so no block of this chain is.
fn stamped_since_genesis(genesis_time: u64, block: &Block) -> bool {
    block.header.timestamp >= genesis_time
}

/// Whether `tx` was signed before this chain started, and so for an earlier
/// chain under the same chain id that was started over. Signatures bind the
/// chain id and not the genesis, and a chain started over begins every
/// account at nonce 0 again, so without this each payment ever made on the
/// earlier chain could be submitted again here by anybody, for as long as
/// its sender holds the funds. A wallet stamps a payment with the time it
/// signs it, so an honest one is never refused by this.
fn signed_before_genesis(genesis_time: u64, tx: &Transaction) -> bool {
    tx.body.timestamp < genesis_time
}

/// Whether `registration` may count on the chain that began at
/// `genesis_time`. Only proof of equivocation can be about another chain: two
/// headers of one height, one from a chain started over under the same id,
/// are an honest validator's work on each. Checked wherever a registration is
/// taken in or applied, since the list itself does not know when the chain
/// began.
fn registration_of_this_chain(genesis_time: u64, registration: &Registration) -> bool {
    match registration {
        Registration::Equivocation(proof) => proof.stamped_since(genesis_time),
        _ => true,
    }
}

/// A stored uptime score as the weight it stands for, 0.0 to 1.0. Someone
/// without a score yet counts as fully up.
fn uptime_weight(score: Option<f64>) -> f64 {
    match score {
        None => 1.0,
        Some(score) => score / UPTIME_WHOLE as f64,
    }
}

/// Floor applied only when *reading* a score back out for proposer
/// selection ([`Node::run_round`]), never when storing it: keeps a
/// validator that's been inactive for a long time from decaying to a
/// weight so close to zero it could never realistically win a round
/// again to prove it's back online. (`select_proposer_order` already
/// floors at `f64::EPSILON` internally, but that's far too small to
/// matter in practice across a real chain's lifetime -- this is the
/// actual, intentional floor.)
const MIN_PROPOSER_WEIGHT: f64 = 0.05;

struct PendingEntry {
    tx: Transaction,
    locked_at: Instant,
}

/// What [`Node::state_fingerprint`] says about a node's state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StateFingerprint {
    /// How many blocks it accounts for.
    pub height: usize,
    /// The last of them.
    pub tip: Option<Hash256>,
    /// Every account and every counted key: see [`depan_core::StateBuckets`].
    pub accounts: Hash256,
    /// The list of nodes and pools, the committees, the uptime scores and
    /// the proposers.
    pub derived: Hash256,
    /// The two together.
    pub root: Hash256,
}

/// A part of the derived state as bytes, for its fingerprint. JSON is
/// deterministic here: every map in these types is ordered.
fn fingerprint_bytes<T: serde::Serialize>(value: &T) -> Vec<u8> {
    serde_json::to_vec(value).unwrap_or_default()
}

/// An update proposal as a node shows it: see [`Node::updates`].
#[derive(Clone, Debug, serde::Serialize)]
pub struct UpdateOverview {
    pub id: u32,
    pub title: String,
    pub version: String,
    pub commit: String,
    pub rule: bool,
    pub status: String,
    pub activation_anchor: u64,
    pub activation_round: u64,
    pub closing_round: u64,
    pub info: Vec<String>,
    pub binaries: Vec<UpdateBinary>,
    /// Whether this version carries it.
    pub installed: bool,
    pub my_vote: Option<bool>,
    pub decision: Option<UpdateTally>,
}

/// What to install on one platform, by its SHA-256.
#[derive(Clone, Debug, serde::Serialize)]
pub struct UpdateBinary {
    pub platform: String,
    pub sha256: String,
}

/// How a vote came out.
#[derive(Clone, Debug, serde::Serialize)]
pub struct UpdateTally {
    pub active: u64,
    pub installed: u64,
    pub yes: u64,
    pub accepted: bool,
}

/// Who votes during one interval of [`COMMITTEE_INTERVAL_ROUNDS`].
#[derive(Clone)]
struct Committee {
    interval: u64,
    members: Arc<Vec<(Address, PublicKey)>>,
}

impl Committee {
    fn to_record(&self) -> (u64, Vec<(Address, Vec<u8>)>) {
        let members = self.members.iter().map(|(address, key)| (*address, key.to_bytes())).collect();
        (self.interval, members)
    }

    fn from_record((interval, members): &(u64, Vec<(Address, Vec<u8>)>)) -> Self {
        let members = members
            .iter()
            .filter_map(|(address, key)| Some((*address, PublicKey::from_bytes(key).ok()?)))
            .collect();
        Committee {
            interval: *interval,
            members: Arc::new(members),
        }
    }
}

/// How long a pool waits for a node it calls back, and how many it calls at
/// once: each is a connection anybody can make it open, to anywhere.
const CALLBACK_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_CONCURRENT_CALLBACKS: usize = 16;

/// How many join challenges a node answers a minute. Anybody can send one,
/// and each answer is a post-quantum signature -- milliseconds of work -- so
/// unanswered they would be a cheap way to keep a node busy. A pool only
/// sends one when a node asks to be registered, which is rare: a node
/// refused for being over budget just registers again a moment later.
const JOIN_ANSWERS_PER_MINUTE: u32 = 30;

/// How long a node waits for a pool, which may be calling it back meanwhile.
const POOL_TIMEOUT: Duration = Duration::from_secs(10);

/// How many peers a node with `--public auto` asks where it is seen from,
/// each time it checks: enough for a majority to outvote one that is wrong.
const WHERE_AM_I_ASKED: usize = 3;
/// How long one of them gets to answer.
const WHERE_AM_I_TIMEOUT: Duration = Duration::from_secs(5);

/// How long a proposer waits for a member's report before going without.
const REPORT_TIMEOUT: Duration = Duration::from_secs(2);

/// How long an archive node or a pool has to show it stores a block: see
/// [`Node::spawn_storage_check`].
const STORAGE_CHALLENGE_TIMEOUT: Duration = Duration::from_secs(5);

/// What certifies a block, see [`Node::certificate_rule`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct CertificateRule {
    /// How many of the committee have to vote for it.
    needed: usize,
    /// Whether a majority of the genesis members has to as well.
    genesis: bool,
}

/// What the reports in a block add up to.
struct Attendance {
    interval: u64,
    /// The confirmed heartbeats of everyone measured during `interval`.
    seen: BTreeMap<Address, u16>,
    /// Who too few of their witnesses reported on: see
    /// [`depan_core::WitnessTally::unjudged`].
    unjudged: BTreeSet<Address>,
    /// What the judged nodes proved they store: see
    /// [`depan_core::WitnessTally::stored`].
    stored: BTreeMap<Address, u8>,
    /// How they stand on proposals: see [`depan_core::WitnessTally::votes`].
    votes: BTreeMap<u32, BTreeMap<Address, (bool, bool)>>,
    /// Too few of the committee are left to reach its quorum, after a long
    /// silence. See [`depan_core::emergency_quorum`].
    emergency: bool,
}

struct NodeState {
    ledger: Ledger,
    pending: HashMap<Hash256, PendingEntry>,
    /// Who is on the network, as of the tip. A pure function of the
    /// committed blocks, like the ledger.
    registry: NetworkRegistry,
    /// Registrations waiting for a block.
    pending_registrations: HashMap<Hash256, Registration>,
    /// The committee set by the first block of the tip's interval. See
    /// [`Node::committee_for`].
    committee: Option<Committee>,
    /// The committee of the interval before `committee`, whose reports a block
    /// can still carry.
    reporters: Option<Committee>,
    /// The committee of the interval after
    /// `committee`, drawn by the first block of `committee`'s interval: see
    /// `docs/snapshot-ontwerp.md` §6a. It is in the state, so the old
    /// committee's certificates vouch for the new one.
    next_committee: Option<Committee>,
    /// The state root at the tip, by the tip's hash, so a heartbeat doesn't
    /// cost working it out again. See [`Node::tip_root`].
    root_cache: Option<(Hash256, Hash256)>,
    /// The Merkle root of every block since the genesis block, by position,
    /// for a node without storage; one with storage keeps them in
    /// `headers.log`. What a storage proof is checked against: see
    /// [`Node::merkle_root_at`].
    roots: Vec<Hash256>,
    /// Whether `roots` is kept: only without storage.
    keeps_roots: bool,
    /// Whether this node holds every block since the genesis block, so can
    /// answer as an archive: see `docs/snapshot-ontwerp.md` §13.4.
    keeps_whole_chain: bool,
    /// What the nodes this one witnessed proved they store, per interval:
    /// see `docs/snapshot-ontwerp.md` §13.4. Not part of the chain: the
    /// reports made from it are.
    storage_proofs: BTreeMap<u64, BTreeMap<Address, u8>>,
    /// Which nodes this one asked already, per interval.
    challenged: BTreeMap<u64, BTreeSet<Address>>,
    /// What the nodes this one witnessed last said about the proposals, per
    /// interval: see `docs/update-ontwerp.md` §5.
    stands: BTreeMap<u64, BTreeMap<Address, Vec<Stand>>>,
    /// This node's owner's votes, by proposal (`votes.json`).
    my_votes: BTreeMap<u32, bool>,
    /// How often another node said it had another state at the same block:
    /// see [`Node::compare_root`].
    root_mismatches: u64,
    /// Which heartbeats this node received, per interval. Not part of the
    /// chain: what is on it are the reports made from this. Kept on disk, or a
    /// restart would have this node report everybody missing what came before
    /// it, and enough such reports cost everybody that hour.
    heartbeats: HashMap<u64, HashMap<Address, u16>>,
    /// The period this node last sent its own heartbeat for.
    last_heartbeat_period: Option<u64>,
    /// The period this node last tried to get on the list.
    last_join_period: Option<u64>,
    /// As a pool: when each candidate last asked for its approval, and the
    /// list of pools it asked against. See [`Node::approve_pool_request`].
    pool_requests: HashMap<Address, (u64, Hash256)>,
    /// The most recent committed blocks, newest last. Everything older
    /// is on disk only.
    ///
    /// Keeping the whole chain here was never going to hold: at a full
    /// block every minute it is 8 GB of memory a day. Nothing needs it
    /// -- the tip, a reorganization, the "have I seen this" check and
    /// equivocation all look at recent blocks, and the one thing that
    /// genuinely reaches back, serving an old block to a syncing peer,
    /// reads it from disk.
    chain: Vec<Block>,
    /// How many blocks have been committed in total. `chain` holds the
    /// last [`CHAIN_TAIL_BLOCKS`] of them, so this is what the chain's
    /// length used to mean and what a position in it counts from.
    committed: usize,
    /// Whose allocation unlocks by the paid hour. See
    /// [`depan_core::founder_unlocked_after`].
    founder: Option<Address>,
    /// When this chain started. A payment stamped before it was signed for an
    /// earlier chain under the same chain id -- one that was started over --
    /// and never commits here: see [`signed_before_genesis`].
    genesis_time: u64,
    reputation: ValidatorReputation,
    /// Each known validator's current uptime score, see
    /// [`UPTIME_EMA_ALPHA`]. A pure function of the committed block
    /// history, like the ledger, so it is snapshotted alongside it and
    /// otherwise rebuilt by replaying blocks through the same
    /// [`Node::commit_block_locally`] every other kind of derived state
    /// already goes through.
    uptime_scores: HashMap<Address, f64>,
    /// Who may propose, see [`crate::proposers`]. Derived from the committed
    /// blocks like the uptime scores, and kept the same way.
    proposers: ProposerBook,
    /// How to undo the last few blocks of `chain`, newest last -- see
    /// [`TipUndo`]. Only the most recent [`MAX_REORG_DEPTH`] are kept, so
    /// `undo[i]` describes `chain[chain.len() - undo.len() + i]`. Anything
    /// older can no longer be rolled back, which is what makes deep
    /// history final.
    undo: Vec<TipUndo>,
    /// Valid blocks that didn't fit this node's chain when they arrived --
    /// they belong to some other branch, or to one whose earlier blocks
    /// haven't turned up yet. Kept briefly so a branch can be assembled
    /// and weighed against ours (see [`Node::try_reorg`]), and pruned once
    /// too old to matter.
    candidates: HashMap<Hash256, Block>,
    /// What this node voted for, and the turns it promised to skip -- see
    /// [`Node::vote_on_block`]. Kept in state (rather than read from disk
    /// per vote) so the check and the update happen under one lock, but
    /// written through to disk before any vote or statement is handed out.
    votes: VoteRecord,
    /// Height of the most recent ledger snapshot on disk. Pruning never
    /// goes past it -- see [`Node::prune_old_blocks`].
    snapshot_height: usize,
    /// The ledger on disk, for a node with a data directory: see
    /// [`crate::state_db`]. Written after every block.
    db: Option<Arc<StateDb>>,
    /// What addresses earned other than by being paid. See [`crate::earnings`].
    earnings: EarningsBook,
}

/// How deep a fork this node is willing to resolve: at most this many of
/// its own blocks can be rolled back to adopt a competing branch, and a
/// block this many rounds older than the current one can no longer
/// displace anything.
///
/// This is no longer what keeps history safe -- every committed block now
/// carries a quorum certificate (see [`Block::has_quorum`]), and since a
/// validator votes at most once per round and only for a block extending
/// its own tip, a second certified block for a round needs a third of the
/// validator set to have signed twice. A validator can no longer, on its
/// own, produce an alternative history for a round long past, which is
/// what these bounds were originally standing in for.
///
/// They stay anyway, for the case the certificate can't cover: a
/// colluding third of the validator set. That much collusion can mint a
/// competing certificate, and these bounds are what keep the damage to a
/// shallow, recent window instead of letting it rewrite arbitrarily far
/// back. Undoing blocks also costs work and memory, and the fork this
/// actually has to handle -- a slow proposer racing its own fallback --
/// is one block deep.
pub const MAX_REORG_DEPTH: usize = 3;

/// How many rounds after voting for a block a validator won't vote for one
/// that skips it: as long as the voted block could still win a fork (it can
/// for [`MAX_REORG_DEPTH`] rounds, see `Node::try_reorg`), plus one for
/// clocks that differ by a round. A block that got votes but never shows up
/// therefore holds the chain up for this long.
pub const VOTE_LOCK_ROUNDS: u64 = MAX_REORG_DEPTH as u64 + 1;

/// How often a candidate pool can ask a pool for its approval: once a day.
pub const POOL_REQUEST_INTERVAL_SECS: u64 = 24 * 60 * 60;

/// How many candidates a pool remembers at once. Past that it refuses new
/// ones until a day has passed, which only an attacker with many keys would
/// ever reach.
const MAX_POOL_REQUESTS: usize = 10_000;

/// How many committed blocks a node keeps in memory.
///
/// Has to cover [`MAX_REORG_DEPTH`], so a rollback never reaches for a
/// block that isn't there, and enough beyond it that the checks which
/// scan recent history -- "have I already seen this block", and looking
/// for a proposer that signed two blocks for one round -- have something
/// to scan. Everything older is read from disk on the rare occasions it
/// is wanted.
///
/// A full block is 5.71 MB, so this is what a node's chain costs it in
/// memory: about 90 MB at the cap, flat, instead of 8 GB a day.
const CHAIN_TAIL_BLOCKS: usize = 16;

/// How long a peer gets to say how tall its chain is. A few bytes each way:
/// one that takes longer is not one to sync from this round.
const HEIGHT_TIMEOUT: Duration = Duration::from_secs(3);

/// How often the ledger is written to disk, in blocks.
///
/// The cost of a snapshot is writing every account that has ever held
/// anything; the cost of not having one is replaying every block since
/// the last. At a block a minute this is roughly every two hours, and
/// bounds a restart's replay to that much chain however long the chain
/// is.
const SNAPSHOT_EVERY_BLOCKS: usize = 128;

/// How much history a node keeps on disk by default, counted in rounds
/// -- which is to say in time, since a round is
/// [`depan_core::ROUND_DURATION_SECS`] whether or not anybody fills it.
///
/// Three days. A full block is 3.85 MB, so at the very busiest this is
/// around 17 GB, and less on any chain with a round to spare -- against
/// 2 TB for a year kept whole, which is what a node was signing up for
/// before anything was ever dropped.
///
/// Rounds rather than blocks on purpose. A count of blocks only means
/// three days on a chain where every single round produced one; on a
/// quieter chain the same number silently stretches to weeks or months,
/// so the setting would not mean what it says. Measuring in rounds
/// makes "keep three days" true at any level of traffic.
///
/// A node that keeps only this can no longer help a newcomer sync from
/// the beginning. That is what archive nodes are for, and a network
/// wants at least one: see [`Node::with_retention_rounds`].
const BLOCK_RETENTION_ROUNDS: u64 = 3 * 24 * 60;

/// The chain is walked backwards from the tip, so what comes out is
/// newest first; a payee reading its own history wants the opposite.
fn into_oldest_first<T>(mut payments: Vec<T>) -> Vec<T> {
    payments.reverse();
    payments
}

/// How far back one [`Request::GetPayments`] will look, and how many
/// payments it will answer with.
///
/// A payee polling for what has arrived since it last asked needs a few
/// blocks; these bounds are what stop a single question from reading a
/// day of chain off disk, or filling a message with a popular address's
/// entire history. An answer that hit either bound says so, so the
/// caller knows it has the recent end of the range and not all of it.
const MAX_PAYMENT_SCAN_BLOCKS: usize = 256;
const MAX_PAYMENTS_IN_ANSWER: usize = 1000;

/// How many transactions this node will hold waiting for a block.
///
/// Unlike [`depan_core::MAX_BLOCK_TRANSACTIONS`] this is a local
/// resource limit, not a consensus rule -- nodes may reasonably choose
/// different values. It exists because a pending entry pins a whole
/// [`Transaction`] in memory (5 KB, or 70 with a full set of fee
/// attestations) and, more to the point, holds a spend lock on its
/// sender's account until it commits or expires.
///
/// Ten rounds' worth at [`depan_core::MAX_BLOCK_TRANSACTIONS`] a round.
/// The spend lock means one sender can only ever occupy one slot, so
/// filling this needs a thousand funded accounts, not one loop.
const MAX_PENDING_TRANSACTIONS: usize = 10 * depan_core::MAX_BLOCK_TRANSACTIONS;

impl NodeState {
    /// Who sent a transaction in a block that still counts towards
    /// [`SENDER_SPACING_ROUNDS`] for a block in `round`: those of the two
    /// rounds before it. Every transaction in them counts, committed or not,
    /// since that is what a block shows of itself.
    fn recent_senders(&self, round: u64) -> HashSet<Address> {
        self.chain
            .iter()
            .rev()
            .take_while(|block| block.header.height + SENDER_SPACING_ROUNDS > round)
            .flat_map(|block| block.transactions.iter().map(Transaction::from))
            .collect()
    }

    /// Add a block to the tip, forgetting the oldest one held in memory
    /// if that takes the tail over [`CHAIN_TAIL_BLOCKS`].
    fn push_block(&mut self, block: Block) {
        if self.keeps_roots {
            self.roots.truncate(self.committed);
            self.roots.push(Hash256::from_bytes(block.header.merkle_root));
        }
        self.chain.push(block);
        self.committed += 1;
        if self.chain.len() > CHAIN_TAIL_BLOCKS {
            self.chain.remove(0);
        }
    }

    /// Take the tip back off. `None` when the tail is empty, which can
    /// only happen if something tried to roll back further than
    /// [`MAX_REORG_DEPTH`] -- the undo stack is what stops that, and
    /// this is the second answer to the same question.
    fn pop_block(&mut self) -> Option<Block> {
        let block = self.chain.pop()?;
        self.committed -= 1;
        if self.keeps_roots {
            self.roots.truncate(self.committed);
        }
        Some(block)
    }

    /// Position of the oldest block still in memory.
    fn tail_start(&self) -> usize {
        self.committed - self.chain.len()
    }
}

/// What became of a transaction handed to [`Node::evaluate_transaction`].
#[derive(PartialEq)]
enum TransactionIntake {
    /// Valid, and now locked and pending here.
    New,
    /// Valid, and this very transaction was pending here already.
    AlreadyHeld,
    Refused,
}

/// What a member says when asked to vote on a block.
#[derive(Debug)]
enum VoteAnswer {
    Vote(BlockVote),
    /// It voted in these turns before, and wants proof they are dead.
    NeedProofs(Vec<Turn>),
    Refused,
}

impl From<VoteAnswer> for Response {
    fn from(answer: VoteAnswer) -> Self {
        match answer {
            VoteAnswer::Vote(vote) => Response::Vote(Some(vote)),
            VoteAnswer::NeedProofs(turns) => Response::NeedSkipProofs(turns),
            VoteAnswer::Refused => Response::Vote(None),
        }
    }
}

/// How long a proposer gives a member to answer a request for its vote or
/// for skip statements. Well inside a turn, so a proposal is settled before
/// the next proposer starts on its own.
const BLOCK_VOTE_TIMEOUT: Duration = Duration::from_secs(3);

/// How many other nodes' announcements a node keeps, besides those of the
/// committees around now, which it always keeps. A node never needs to reach
/// everybody -- what has to reach the committee goes to the committee, and
/// blocks spread from node to node -- so its table of addresses stays this
/// size however large the network grows. When it is full, a newcomer takes
/// the place of one picked at random, so nobody can fill it once and keep it.
const MAX_KNOWN_PEERS: usize = 1000;

/// How many peers one round of gossip talks to, picked at random.
const GOSSIP_FANOUT: usize = 4;

/// How many announcements a gossip answer carries of each kind: of the
/// committees around now, and of anybody else, picked at random. Bounded,
/// so an answer stays a few dozen kilobytes in a network of any size.
const GOSSIP_SAMPLE: usize = 16;

/// How many random peers a node passes a new block on to, besides the
/// committee its proposer sends it to. Every node does so once per block,
/// so a block reaches a network of N nodes in about log(N) / log(6) steps,
/// and a node that missed it gets it from the next sync.
const BLOCK_RELAY_FANOUT: usize = 6;

/// How long announcing a block to one peer may take, sending it whole
/// included.
const ANNOUNCE_TIMEOUT: Duration = Duration::from_secs(20);

/// How many random peers a sync asks for their height, besides the seeds.
const SYNC_SAMPLE: usize = 12;

/// How long a proposer still listens for votes once it has a quorum: long
/// enough for a member on the other side of the world, so who earns from a
/// block doesn't depend on who is nearest.
const VOTE_GRACE: Duration = Duration::from_millis(500);

/// Everything besides the committee and the faults that the order of
/// proposers on a parent depends on, as it stood there. See
/// [`Node::proposer_order`].
#[derive(Clone)]
struct Standing {
    uptime: HashMap<Address, f64>,
    proposers: ProposerBook,
    /// How many nodes were on the list, for the cooldown.
    listed: usize,
    /// The number the next block gets, counting from 1.
    next_block: u64,
}

/// [`Standing`] without copying it, for the tip.
#[derive(Clone, Copy)]
struct StandingRef<'a> {
    uptime: &'a HashMap<Address, f64>,
    proposers: &'a ProposerBook,
    listed: usize,
    next_block: u64,
}

impl Standing {
    fn view(&self) -> StandingRef<'_> {
        StandingRef {
            uptime: &self.uptime,
            proposers: &self.proposers,
            listed: self.listed,
            next_block: self.next_block,
        }
    }
}

impl NodeState {
    /// The standing at the tip.
    fn standing(&self) -> StandingRef<'_> {
        StandingRef {
            uptime: &self.uptime_scores,
            proposers: &self.proposers,
            listed: self.registry.listed_count(),
            next_block: self.committed as u64 + 1,
        }
    }

    fn standing_owned(&self) -> Standing {
        Standing {
            uptime: self.uptime_scores.clone(),
            proposers: self.proposers.clone(),
            listed: self.registry.listed_count(),
            next_block: self.committed as u64 + 1,
        }
    }
}

/// One ledger effect of committing a block, recorded so it can be undone.
enum LedgerEffect {
    /// A transaction that actually committed (one that failed to commit
    /// changed nothing, so there's nothing to undo).
    Committed(Transaction),
    /// A fee share, mining reward or vesting credited out of thin air, in the
    /// block's round.
    Credited(Address, u64, EarningKind, u64),
    /// An address was active: when it last was before this.
    Touched(Address, u64),
    /// An inactive address's coins went back to mining.
    Swept(SweptAccount),
    /// Everything an address could spend, moved by the payment key in force
    /// as it turned down a request for a new one: see `depan_core::paykey`.
    Moved { from: Address, to: Address, amount: u64 },
}

/// Exactly what committing the tip block changed, kept so a competing
/// block for the *same round* with a better proposer rank can replace it
/// (see [`Node::apply_block`]). Only the tip is ever undone, so this is
/// one record, replaced on every commit -- not a history.
///
/// The ledger is undone by reversing integer effects, which is exact.
/// Uptime scores are restored from a snapshot instead of by inverting the
/// moving average: inverting floating-point math would leave nodes that
/// replaced a tip and nodes that never saw it with scores differing in the
/// last bits, and proposer selection needs every node to agree exactly.
struct TipUndo {
    effects: Vec<LedgerEffect>,
    /// What the order of proposers was computed from before this block.
    standing_before: Standing,
    /// Pending entries the commit removed, to be put back (and re-locked
    /// if still valid) when it's undone.
    removed_pending: Vec<(Hash256, PendingEntry)>,
    /// What the block's registrations changed, oldest first.
    registry_changes: Vec<RegistryChange>,
    committee_before: Option<Committee>,
    reporters_before: Option<Committee>,
    next_committee_before: Option<Committee>,
    /// The state root before this block, which is what votes on a block
    /// with the same parent vouch for.
    root_before: Hash256,
}

/// A DePaN full node: identity, local ledger, a peer set, and a static
/// validator registry (address -> public key) used for both deterministic
/// proposer selection and block signature verification.
///
/// Validator *identity* (who votes, and their public key) comes from the
/// list in the chain, see [`NetworkRegistry`]: every node derives the same
/// committee from the same blocks, and nothing a peer merely claims changes
/// it. What is more loosely kept is validator **reachability**:
/// each node starts from whatever `socket_addr`s it's configured with
/// ([`Self::add_peer`]) and keeps them fresh via periodic, cryptographically
/// self-authenticating gossip (see [`Self::gossip_peers`],
/// [`depan_core::PeerAnnouncement`]) -- so a node only needs *one* still-
/// reachable peer to discover or correct everyone else's current address,
/// and a validator that restarts with a new IP (a container recreation, a
/// DHCP lease change, ...) propagates that change network-wide without
/// anyone hand-editing every other node's config.
///
/// Proposer selection *is* weighted by uptime ([`Self::run_round`],
/// [`depan_consensus::select_proposer_order`]) -- but not by anything
/// locally observed, since that would let different nodes compute
/// different proposer orderings for the same round. Instead each
/// validator's weight is an exponential moving average of whether it was
/// *this block's* proposer or had a fee attestation credited in it (see
/// [`Self::update_uptime_scores`]), derived purely from the committed
/// block history everyone already agrees on -- the same input every
/// honest node has, whether received live or replayed from the block
/// log. A validator that stops participating gradually becomes
/// less likely to be selected; one that comes back climbs back up the
/// same way, never permanently locked out (unlike [`Fault`]-based
/// exclusion, which is deliberately final).
pub struct Node {
    keypair: KeyPair,
    /// Which network this node belongs to -- see [`ChainId`]. Everything
    /// it signs carries this, and anything arriving for a different
    /// network is dropped without being held against its sender: signing
    /// honestly for another chain isn't misbehavior here.
    chain_id: ChainId,
    /// Socket addresses this node was configured with at startup --
    /// consulted whenever [`Self::peer_socket_addrs`] has nothing fresher
    /// from gossip for a given validator. Behind a lock only because an
    /// entry configured as a host name is looked up again now and then
    /// (see [`Self::refresh_seed_peers`]); it is never held across an await.
    seed_peers: std::sync::RwLock<HashMap<Address, SocketAddr>>,
    /// The entries of `seed_peers` that were configured as a host name, to
    /// look up again: a dynamic DNS name follows a home connection's
    /// changing address, a stored IP address doesn't.
    seed_hosts: HashMap<Address, Endpoint>,
    /// Gossip-learned (or gossip-corrected) reachability info, keyed by
    /// validator address -- see [`Self::gossip_peers`]. Every entry has
    /// already been verified against `validators` before being inserted
    /// (see [`Self::record_announcement`]), so anything in here can be
    /// trusted as "this validator itself vouched for this address", not
    /// just "some peer claimed this".
    peer_announcements: Arc<Mutex<HashMap<Address, PeerAnnouncement>>>,
    validators: Vec<(Address, PublicKey)>,
    genesis_time: u64,
    /// This node's own listen address, if known -- needed to sign a
    /// self-announcement for [`Self::gossip_peers`]. `None` for a node
    /// that was never told where it listens (e.g. some in-memory test
    /// nodes), which simply skips gossip rather than announcing garbage.
    ///
    /// Behind a lock because with `--public auto` it changes while the node
    /// runs: see [`Self::refresh_public_addr`].
    listen_addr: std::sync::RwLock<Option<SocketAddr>>,
    /// `Some(port)` when this node finds its own public address by asking
    /// peers where they see it come from ([`Self::refresh_public_addr`]),
    /// instead of being told. The port is the one forwarded to it.
    auto_public_port: Option<u16>,
    callbacks: Arc<tokio::sync::Semaphore>,
    /// How many join challenges this node has answered, and in which minute:
    /// see [`JOIN_ANSWERS_PER_MINUTE`].
    join_answers: std::sync::Mutex<(u64, u32)>,
    /// See [`Self::set_pay_keys`].
    pay_keys: std::sync::Mutex<Vec<Arc<KeyPair>>>,
    state: Arc<Mutex<NodeState>>,
    /// `None` for an in-memory-only node (tests, or a caller that doesn't
    /// want disk I/O) -- see [`Self::load`] for a node backed by on-disk
    /// storage that survives restarts.
    storage: Option<Storage>,
    /// What the listener will tolerate from any one remote host, and from
    /// all of them together -- see [`ConnectionLimits`].
    limits: ConnectionLimits,
    clock: Clock,
    /// Mempool size cap -- see [`MAX_PENDING_TRANSACTIONS`] and
    /// [`Node::with_mempool_limit`].
    max_pending: usize,
    /// How many transactions this node puts in a block it proposes --
    /// see [`Node::with_block_limit`].
    max_block_transactions: usize,
    /// How much history to keep on disk, in rounds -- see
    /// [`Node::with_retention_rounds`].
    retention_rounds: u64,
    /// The tallest chain a peer reported at the last look: see [Node::blocks_behind].
    best_peer_height: std::sync::atomic::AtomicU64,
    limiter: Arc<Limiter>,
    /// The most recent self-announcement signed for gossip, reused while
    /// its timestamp (whole seconds) is still current. Answering
    /// [``Request::Gossip``] means signing one, and a post-quantum signature is
    /// real CPU work an unauthenticated peer could otherwise demand on
    /// every connection; announcements are timestamped to the second
    /// anyway, so a second one signed in the same second would be
    /// indistinguishable from the first.
    announcement_cache: std::sync::Mutex<Option<PeerAnnouncement>>,
    /// Connections kept open to committee members, see [`crate::pool`].
    pool: Arc<crate::pool::ConnectionPool>,
    /// How many connections from committee members are kept open at once,
    /// see [`Self::handle_connection`].
    kept_open: Arc<tokio::sync::Semaphore>,
    /// The channel for phones, once one is set: see [`crate::remote`].
    /// A connection that starts with its magic goes there instead.
    remote: std::sync::OnceLock<Arc<crate::remote::Remote>>,
}

impl Node {
    pub fn new(keypair: KeyPair, chain_id: ChainId, validators: Vec<(Address, PublicKey)>, genesis_time: u64) -> Self {
        let registry = NetworkRegistry::new(chain_id, None).with_genesis_members(&validators);
        Node {
            keypair,
            seed_peers: std::sync::RwLock::new(HashMap::new()),
            seed_hosts: HashMap::new(),
            chain_id,
            peer_announcements: Arc::new(Mutex::new(HashMap::new())),
            validators,
            genesis_time,
            limits: ConnectionLimits::default(),
            clock: Clock::system(),
            max_pending: MAX_PENDING_TRANSACTIONS,
            max_block_transactions: depan_core::MAX_BLOCK_TRANSACTIONS,
            retention_rounds: BLOCK_RETENTION_ROUNDS,
            best_peer_height: std::sync::atomic::AtomicU64::new(0),
            limiter: Limiter::new(ConnectionLimits::default()),
            announcement_cache: std::sync::Mutex::new(None),
            pool: Arc::default(),
            kept_open: Arc::new(tokio::sync::Semaphore::new(2 * COMMITTEE_SIZE)),
            remote: std::sync::OnceLock::new(),
            listen_addr: std::sync::RwLock::new(None),
            auto_public_port: None,
            callbacks: Arc::new(tokio::sync::Semaphore::new(MAX_CONCURRENT_CALLBACKS)),
            join_answers: std::sync::Mutex::new((0, 0)),
            pay_keys: std::sync::Mutex::new(Vec::new()),
            state: Arc::new(Mutex::new(NodeState {
                ledger: Ledger::new(),
                pending: HashMap::new(),
                registry,
                pending_registrations: HashMap::new(),
                committee: None,
                reporters: None,
                next_committee: None,
                root_cache: None,
            roots: Vec::new(),
            keeps_roots: true,
            keeps_whole_chain: false,
            storage_proofs: BTreeMap::new(),
            challenged: BTreeMap::new(),
            stands: BTreeMap::new(),
            my_votes: BTreeMap::new(),
                root_mismatches: 0,
                heartbeats: HashMap::new(),
                last_heartbeat_period: None,
                last_join_period: None,
                pool_requests: HashMap::new(),
                chain: Vec::new(),
                committed: 0,
                founder: None,
                genesis_time,
                reputation: ValidatorReputation::new(),
                uptime_scores: HashMap::new(),
                proposers: ProposerBook::default(),
                undo: Vec::new(),
                candidates: HashMap::new(),
                votes: VoteRecord::default(),
                snapshot_height: 0,
                db: None,
                earnings: EarningsBook::default(),
            })),
            storage: None,
        }
    }

    /// Construct a node backed by on-disk storage at `data_dir`: replays
    /// any previously-committed blocks (rebuilding the ledger the exact
    /// same way live blocks are applied, via `commit_block_locally`) and
    /// restores the reputation snapshot, if present. Every block
    /// committed from this point on (as proposer, or received live/via
    /// sync) is appended to the on-disk log before `apply_block`/
    /// `run_round` returns, and reputation changes are persisted
    /// the same way -- so a crash loses at most the block or state change
    /// in progress at that instant, never anything already durable.
    pub async fn load(
        keypair: KeyPair,
        chain_id: ChainId,
        validators: Vec<(Address, PublicKey)>,
        genesis_time: u64,
        data_dir: impl Into<PathBuf>,
    ) -> Result<Self, NetworkError> {
        let registry = NetworkRegistry::new(chain_id, None);
        Self::load_with_registry(keypair, chain_id, validators, genesis_time, registry, None, data_dir).await
    }

    /// [`Self::load`] for a network with its own rules for the list of nodes
    /// and pools (a genesis pool, a waiting time) and its founder. They are
    /// passed here rather than set afterwards because replaying the chain needs
    /// them. `validators` are added to `registry` as its genesis members.
    pub async fn load_with_registry(
        keypair: KeyPair,
        chain_id: ChainId,
        validators: Vec<(Address, PublicKey)>,
        genesis_time: u64,
        registry: NetworkRegistry,
        founder: Option<Address>,
        data_dir: impl Into<PathBuf>,
    ) -> Result<Self, NetworkError> {
        let storage = Storage::new(data_dir);
        if let Some(aside) = storage.claim_for_chain(chain_id.0, genesis_time).await? {
            eprintln!(
                "this data directory held another chain (or this one before it was started over); its files are now in {}",
                aside.display()
            );
        }
        let reputation = storage.load_reputation().await?;
        let on_disk = storage.chain_height().await?;

        let mut state = NodeState {
            ledger: Ledger::new(),
            pending: HashMap::new(),
            registry: registry.with_genesis_members(&validators),
            pending_registrations: HashMap::new(),
            committee: None,
            reporters: None,
            next_committee: None,
            root_cache: None,
            roots: Vec::new(),
            keeps_roots: true,
            keeps_whole_chain: false,
            storage_proofs: BTreeMap::new(),
            challenged: BTreeMap::new(),
            stands: BTreeMap::new(),
            my_votes: BTreeMap::new(),
            root_mismatches: 0,
            heartbeats: HashMap::new(),
            last_heartbeat_period: None,
            last_join_period: None,
            pool_requests: HashMap::new(),
            chain: Vec::new(),
            committed: 0,
            founder,
            genesis_time,
            reputation,
            uptime_scores: HashMap::new(),
            proposers: ProposerBook::default(),
            undo: Vec::new(),
            candidates: HashMap::new(),
            votes: storage.load_vote().await?,
            snapshot_height: 0,
            db: None,
            earnings: EarningsBook::default(),
        };
        for (interval, node, kind) in storage.load_storage_proofs().await? {
            let proofs = state.storage_proofs.entry(interval).or_default();
            let best = proofs.get(&node).copied().unwrap_or(0).max(kind);
            proofs.insert(node, best);
        }
        for (period, sender) in storage.load_heartbeats().await? {
            *state.heartbeats.entry(interval_of_period(period)).or_default().entry(sender).or_insert(0) |= period_bit(period);
        }

        // Where the replay starts. A snapshot says what the ledger looked
        // like after so many blocks; believing it means not rebuilding
        // any of them. It is only believed when the chain on disk still
        // ends up agreeing with it -- see the check below.
        // The state database, when it has been written: it holds the ledger,
        // the keys and the rest as of some block, so only what came after
        // that is replayed. Without it, the old way, and the database is
        // filled from the result below.
        storage.create_dir().await?;
        let db = StateDb::open(&storage.state_db_path())?;
        let checkpoint = db.checkpoint()?.filter(|c| c.height <= on_disk);
        let from_db = match &checkpoint {
            Some(c) => {
                let derived: crate::storage::LedgerSnapshot = serde_json::from_slice(&c.derived)?;
                state.ledger = Ledger::over(db.clone());
                state.uptime_scores = derived.uptime_scores.iter().copied().collect();
                state.proposers = ProposerBook::from_record(&derived.proposers);
                state.registry = derived.registry;
                state.committee = derived.committee.as_ref().map(Committee::from_record);
                state.reporters = derived.reporters.as_ref().map(Committee::from_record);
                state.next_committee = derived.next_committee.as_ref().map(Committee::from_record);
                state.committed = c.height;
                state.snapshot_height = c.height;
                state.earnings = c
                    .earnings
                    .as_deref()
                    .and_then(|bytes| serde_json::from_slice::<crate::earnings::EarningsRecord>(bytes).ok())
                    .filter(|r| r.height == c.height && r.tip == c.tip)
                    .map(EarningsBook::from_record)
                    .unwrap_or_else(EarningsBook::from_next_block);
                true
            }
            None => false,
        };

        let snapshot = if from_db { None } else { storage.load_ledger().await.filter(|s| s.height <= on_disk) };
        let replay_from = match &snapshot {
            _ if from_db => state.committed,
            Some(s) => {
                state.ledger = Ledger::from_accounts(&s.accounts);
                state.uptime_scores = s.uptime_scores.iter().copied().collect();
                state.proposers = ProposerBook::from_record(&s.proposers);
                state.registry = s.registry.clone();
                state.committee = s.committee.as_ref().map(Committee::from_record);
                state.reporters = s.reporters.as_ref().map(Committee::from_record);
                state.next_committee = s.next_committee.as_ref().map(Committee::from_record);
                state.committed = s.height;
                state.snapshot_height = s.height;
                // What was earned before the snapshot can't be worked out from
                // the blocks, so it only comes from the record written with it.
                state.earnings = match storage.load_earnings().await.filter(|r| r.height == s.height && r.tip == s.tip) {
                    Some(record) => EarningsBook::from_record(record),
                    None => EarningsBook::from_next_block(),
                };
                s.height
            }
            None => {
                // No snapshot, or one describing a chain longer than the
                // one on disk: rebuild from the beginning, which is what
                // this always did.
                //
                // Direct credits (genesis allocation, the testnet `credit`
                // shortcut) are never wrapped in a
                // block, so replaying blocks alone can't recover them --
                // replay that log too, and *before* any blocks: a
                // transaction spending a balance that came from one of
                // these needs the credit already applied. Since credits
                // are side-channel additions outside the
                // consensus-ordered chain, front-loading them is always
                // at least as permissive as whatever order they happened
                // in live.
                for (address, amount) in storage.load_credits().await? {
                    let _ = state.ledger.credit(address, amount);
                }
                0
            }
        };

        // Sender keys, on either path. They are not in the snapshot and
        // not necessarily recoverable from the blocks on disk -- the
        // block that carried an account's key is pruned long before the
        // account stops paying -- so they have their own log, and it is
        // read whether the replay starts at a snapshot or at zero. The state
        // database holds them itself.
        if !from_db {
            for (address, public_key) in storage.load_keys().await? {
                state.ledger.register_key(address, public_key);
            }
        }

        // The tail this node keeps in memory has to be there even for the
        // blocks it isn't replaying, so it can roll back, recognise a
        // block it already has, and spot a proposer signing twice.
        let tail_from = replay_from.saturating_sub(CHAIN_TAIL_BLOCKS);
        let checkpoint_tip = checkpoint.as_ref().and_then(|c| c.tip);
        let mut expected_parent = if from_db { checkpoint_tip } else { snapshot.as_ref().and_then(|s| s.tip) };
        let mut reader = storage.blocks_from(tail_from).await?;
        // Where the reader actually starts, which is higher than asked
        // for when the earlier blocks have been pruned.
        let mut next_position = reader.position();
        while let Some(block) = reader.next().await? {
            let position = next_position;
            next_position += 1;
            if position < replay_from {
                // Already accounted for by the snapshot: held for
                // context, not applied again.
                state.chain.push(block);
                if state.chain.len() > CHAIN_TAIL_BLOCKS {
                    state.chain.remove(0);
                }
                continue;
            }
            // The chain has to continue from where the snapshot said it
            // was. If it doesn't, the snapshot describes a history this
            // node no longer has, so nothing it said can be trusted.
            if let Some(parent) = expected_parent {
                if Hash256::from_bytes(block.header.parent_hash) != parent {
                    return Err(NetworkError::Corrupt(
                        "the chain on disk doesn't continue from the ledger snapshot".into(),
                    ));
                }
                expected_parent = None;
            }
            Self::commit_block_locally(&mut state, &block);
            state.push_block(block);
        }

        // Nothing replayed after the database's block: then the newest block
        // on disk has to be that one.
        if from_db && state.committed == replay_from && checkpoint_tip.is_some() && state.chain.last().map(Block::hash) != checkpoint_tip {
            return Err(NetworkError::Corrupt(format!(
                "the chain on disk doesn't end where {} says; remove that file to rebuild it",
                storage.state_db_path().display()
            )));
        }

        // From here on the ledger lives in the database. Coming from the old
        // way, that means writing all of it there once; otherwise just what
        // the replay changed.
        state.db = Some(db.clone());
        if !state.ledger.has_store() {
            // Whatever it held, if anything, was not believed: start it over.
            db.clear()?;
            let tip = state.chain.last().map(Block::hash);
            let derived = serde_json::to_vec(&Self::derived_snapshot(&state, Vec::new()))?;
            let earnings = serde_json::to_vec(&state.earnings.to_record(state.committed, tip))?;
            db.write(&state.ledger.changes(), state.committed, tip, &derived, Some(&earnings))?;
            state.ledger = Ledger::over(db);
            state.snapshot_height = state.committed;
        } else if state.committed > replay_from {
            Self::persist_state(&mut state);
        }

        // The headers live in `headers.log`; any of blocks from before it
        // existed are written now, as far as the blocks are still here.
        state.keeps_roots = false;
        state.keeps_whole_chain = storage.first_position().await.unwrap_or(1) == 0;
        state.my_votes = storage.read_votes().await;
        state.roots = Vec::new();
        let mut position = storage.header_count().await;
        while position < state.committed {
            match storage.block_at(position).await {
                Ok(Some(block)) => storage.put_header(position, &block.header).await?,
                _ => break,
            }
            position += 1;
        }

        Ok(Node {
            keypair,
            seed_peers: std::sync::RwLock::new(HashMap::new()),
            seed_hosts: HashMap::new(),
            chain_id,
            peer_announcements: Arc::new(Mutex::new(HashMap::new())),
            validators,
            genesis_time,
            limits: ConnectionLimits::default(),
            clock: Clock::system(),
            max_pending: MAX_PENDING_TRANSACTIONS,
            max_block_transactions: depan_core::MAX_BLOCK_TRANSACTIONS,
            retention_rounds: BLOCK_RETENTION_ROUNDS,
            best_peer_height: std::sync::atomic::AtomicU64::new(0),
            limiter: Limiter::new(ConnectionLimits::default()),
            announcement_cache: std::sync::Mutex::new(None),
            pool: Arc::default(),
            kept_open: Arc::new(tokio::sync::Semaphore::new(2 * COMMITTEE_SIZE)),
            remote: std::sync::OnceLock::new(),
            listen_addr: std::sync::RwLock::new(None),
            auto_public_port: None,
            callbacks: Arc::new(tokio::sync::Semaphore::new(MAX_CONCURRENT_CALLBACKS)),
            join_answers: std::sync::Mutex::new((0, 0)),
            pay_keys: std::sync::Mutex::new(Vec::new()),
            state: Arc::new(Mutex::new(state)),
            storage: Some(storage),
        })
    }

    /// Replace the system clock (see [`Clock`]). Meant for tests that
    /// need to drive rounds without waiting minutes for them.
    pub fn with_clock(mut self, clock: Clock) -> Self {
        self.clock = clock;
        self
    }

    /// This node's clock, so a test holding only an `Arc<Node>` can still
    /// move time forward.
    pub fn clock(&self) -> &Clock {
        &self.clock
    }

    /// How much history this node keeps on disk, in rounds -- a round
    /// being [`depan_core::ROUND_DURATION_SECS`], so this is a span of
    /// time and not a number of blocks. Anything older is dropped, once
    /// a ledger snapshot accounts for it.
    ///
    /// Measured against the tip this node actually holds, not against
    /// the clock: a node catching up after a long outage keeps the last
    /// three days *of the chain it has*, rather than deciding on
    /// arrival that everything it just fetched is already stale.
    ///
    /// The default is [`BLOCK_RETENTION_ROUNDS`]. A node that wants to
    /// keep everything -- an archive node, which a network needs at
    /// least one of so newcomers can sync from the beginning -- passes
    /// `u64::MAX`.
    pub fn with_retention_rounds(mut self, rounds: u64) -> Self {
        self.retention_rounds = rounds;
        self
    }

    /// Propose blocks of at most `max` transactions, rather than filling
    /// them to [`depan_core::MAX_BLOCK_TRANSACTIONS`]. Clamped to that
    /// cap, which is the consensus rule and not something a node may
    /// exceed -- proposing *fewer* is always allowed, so this is a local
    /// choice like the mempool size.
    pub fn with_block_limit(mut self, max: usize) -> Self {
        self.max_block_transactions = max.min(depan_core::MAX_BLOCK_TRANSACTIONS);
        self
    }

    /// Replace the default mempool size ([`MAX_PENDING_TRANSACTIONS`]).
    /// A local resource choice, not a consensus rule, so nodes may
    /// legitimately differ -- a node with less memory can hold less.
    pub fn with_mempool_limit(mut self, max_pending: usize) -> Self {
        self.max_pending = max_pending;
        self
    }

    /// Replace the default [`ConnectionLimits`]. Meant to be called while
    /// building the node, before it starts listening.
    pub fn with_limits(mut self, limits: ConnectionLimits) -> Self {
        self.limiter = Limiter::new(limits.clone());
        self.limits = limits;
        self
    }

    /// Answer phones on this node's own port from now on. Set once; a
    /// second call is ignored. Whether phones are let in is the
    /// [`crate::remote::Remote`]'s to decide, connection by connection.
    pub fn set_remote(&self, remote: Arc<crate::remote::Remote>) {
        let _ = self.remote.set(remote);
    }

    /// The phone channel, once [`Self::set_remote`] set it.
    pub fn remote(&self) -> Option<&Arc<crate::remote::Remote>> {
        self.remote.get()
    }

    pub fn address(&self) -> Address {
        self.keypair.address()
    }

    /// This node's own current signed announcement, if it knows where it
    /// listens -- see the note on `announcement_cache`.
    fn own_announcement(&self) -> Option<PeerAnnouncement> {
        let listen_addr = self.public_addr()?;
        let now = self.clock.now();
        let mut cache = self
            .announcement_cache
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(cached) = cache.as_ref() {
            if cached.timestamp == now && cached.socket_addr == listen_addr {
                return Some(cached.clone());
            }
        }
        let fresh = PeerAnnouncement::sign(&self.keypair, self.chain_id, listen_addr, now);
        *cache = Some(fresh.clone());
        Some(fresh)
    }

    /// Every address in this node's configured validator set, in the
    /// order it was given at construction.
    pub fn validator_addresses(&self) -> Vec<Address> {
        self.validators.iter().map(|(address, _)| *address).collect()
    }

    /// Register a peer's starting socket address. This is only ever a
    /// *seed*: once [`Self::gossip_peers`] has heard a fresher,
    /// signature-verified [`PeerAnnouncement`] for this address, that
    /// takes priority (see [`Self::peer_socket_addrs`]) -- so a wrong or
    /// since-changed address here self-heals as soon as gossip reaches
    /// anyone who still has the current one.
    pub fn add_peer(&mut self, address: Address, addr: SocketAddr) {
        self.seed_peers.get_mut().unwrap_or_else(|poisoned| poisoned.into_inner()).insert(address, addr);
    }

    /// Like [`Self::add_peer`], for a peer configured as an endpoint that may
    /// be a host name. `resolved` is where it pointed at startup, if anywhere;
    /// a host name is looked up again by [`Self::refresh_seed_peers`].
    pub fn add_peer_endpoint(&mut self, address: Address, endpoint: Endpoint, resolved: Option<SocketAddr>) {
        if let Some(addr) = resolved {
            self.add_peer(address, addr);
        }
        if matches!(endpoint, Endpoint::Host { .. }) {
            self.seed_hosts.insert(address, endpoint);
        }
    }

    /// Look the seed peers configured by host name up again, and use what
    /// they point at now. Returns how many changed. A name that doesn't
    /// resolve keeps its last address: a DNS hiccup is no reason to forget
    /// a peer.
    pub async fn refresh_seed_peers(&self) -> usize {
        let mut changed = 0;
        for (address, endpoint) in &self.seed_hosts {
            let Some(now) = endpoint.resolve().await else { continue };
            let mut seeds = self.seed_peers.write().unwrap_or_else(|poisoned| poisoned.into_inner());
            if seeds.insert(*address, now) != Some(now) {
                changed += 1;
            }
        }
        changed
    }

    fn seed_snapshot(&self) -> HashMap<Address, SocketAddr> {
        self.seed_peers.read().unwrap_or_else(|poisoned| poisoned.into_inner()).clone()
    }

    /// This node's own listen address, used to sign a self-announcement
    /// in [`Self::gossip_peers`] and when answering a peer's
    /// [`crate::protocol::Request::Gossip`]. Without this, a node can
    /// still participate in gossip as a *listener* of others' addresses,
    /// but can never tell anyone how to reach it.
    pub fn set_listen_addr(&mut self, addr: SocketAddr) {
        *self.listen_addr.get_mut().unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(addr);
    }

    /// Let this node find its own public address, and notice when it
    /// changes, by asking its peers where they see it come from (see
    /// [`Self::refresh_public_addr`]). For a connection whose address the
    /// provider changes now and then. `port` is the one others connect to:
    /// the port forwarded to this machine, which no peer can see.
    pub fn set_public_auto(&mut self, port: u16) {
        self.auto_public_port = Some(port);
    }

    /// The address this node gives others to reach it at, if it knows one.
    pub fn public_addr(&self) -> Option<SocketAddr> {
        *self.listen_addr.read().unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// With [`Self::set_public_auto`]: ask a few peers and pools where they
    /// see this node come from, and if most of those answering agree on an
    /// address other than the current one, switch to it. Returns the new
    /// address when it changed.
    ///
    /// The node then announces the new address through gossip and gets back
    /// on the list at it (see [`Self::register_if_needed`]), keeping its
    /// place there: who it is is its wallet, not its address.
    ///
    /// A single peer could lie about what it sees, which is why it takes
    /// more than half of the answers. What a lie costs is that this node is
    /// unreachable until the next check, not anything it owns.
    pub async fn refresh_public_addr(&self) -> Option<SocketAddr> {
        let port = self.auto_public_port?;
        let mut targets: Vec<String> = self.peer_socket_addrs().await.iter().map(SocketAddr::to_string).collect();
        {
            let state = self.state.lock().await;
            for (address, pool) in state.registry.pools() {
                if *address != self.address() {
                    if let Some(target) = endpoint_address(&pool.endpoint) {
                        targets.push(target);
                    }
                }
            }
        }
        targets.sort();
        targets.dedup();
        // Different peers each time, so no single one is always asked.
        {
            use rand::seq::SliceRandom;
            targets.shuffle(&mut rand::thread_rng());
        }
        targets.truncate(WHERE_AM_I_ASKED);

        let mut handles = Vec::with_capacity(targets.len());
        for target in targets {
            handles.push(tokio::spawn(async move { Self::ask_where_am_i(&target).await }));
        }
        let mut answers = Vec::new();
        for handle in handles {
            if let Ok(Some(seen)) = handle.await {
                answers.push(seen.ip());
            }
        }

        let ip = agreed_address(&answers)?;
        let now = SocketAddr::new(ip, port);
        let previous = {
            let mut current = self.listen_addr.write().unwrap_or_else(|poisoned| poisoned.into_inner());
            if *current == Some(now) || !worth_switching_to(*current, ip) {
                return None;
            }
            current.replace(now)
        };
        // Get back on the list at the new address straight away, rather
        // than in the next heartbeat period.
        self.state.lock().await.last_join_period = None;
        match previous {
            Some(previous) => eprintln!("depan-node: public address changed from {previous} to {now}"),
            None => eprintln!("depan-node: public address is {now}"),
        }
        Some(now)
    }

    /// What address `target` sees a connection from this machine come from.
    async fn ask_where_am_i(target: &str) -> Option<SocketAddr> {
        let answer = timeout(WHERE_AM_I_TIMEOUT, async {
            let mut stream = TcpStream::connect(target).await.ok()?;
            write_message(&mut stream, &Request::WhereAmI).await.ok()?;
            read_message::<_, Response>(&mut stream).await.ok()
        })
        .await;
        match answer {
            Ok(Some(Response::YouAre(seen))) => Some(seen),
            _ => None,
        }
    }

    pub async fn peer_count(&self) -> usize {
        self.known_peers().await.len()
    }

    /// Every validator address this node currently has a socket address
    /// for, merging the static seed list with anything gossip has since
    /// learned or corrected (gossip wins on conflict -- see
    /// [`Self::peer_socket_addrs`]).
    pub async fn known_peers(&self) -> Vec<(Address, SocketAddr)> {
        let mut merged = self.seed_snapshot();
        for (address, announcement) in self.peer_announcements.lock().await.iter() {
            merged.insert(*address, announcement.socket_addr);
        }
        merged.into_iter().collect()
    }

    /// The socket addresses to actually use right now for broadcasting to
    /// peers -- gossip-confirmed reachability where available, falling
    /// back to the static seed for any validator gossip hasn't (yet, or
    /// ever) said anything fresher about.
    async fn peer_socket_addrs(&self) -> Vec<SocketAddr> {
        let mut merged: HashMap<Address, SocketAddr> = self.seed_snapshot();
        // The committee has to be reachable whoever is on it: it is who a
        // payment and a proposal go to.
        {
            let state = self.state.lock().await;
            for (address, _) in Self::committee_for(&state, self.current_round()).iter() {
                if let Some(entry) = state.registry.nodes().get(address) {
                    merged.entry(*address).or_insert(entry.socket_addr);
                }
            }
        }
        merged.remove(&self.address());
        for (address, announcement) in self.peer_announcements.lock().await.iter() {
            merged.insert(*address, announcement.socket_addr);
        }
        merged.into_values().collect()
    }

    /// Have every block credit `founder` what has newly unlocked, for a node
    /// without on-disk storage. See [`Self::load_with_registry`].
    pub fn with_founder_vesting(self, founder: Address) -> Self {
        self.state.try_lock().expect("no other task can hold this lock during construction").founder = Some(founder);
        self
    }

    /// Start the list of nodes and pools with a genesis pool, for a node
    /// without on-disk storage. See [`Self::load_with_registry`].
    pub fn with_genesis_pool(self, public_key: &PublicKey, endpoint: &str) -> Self {
        {
            let mut state = self.state.try_lock().expect("no other task can hold this lock during construction");
            state.registry =
                NetworkRegistry::new(self.chain_id, Some((public_key, endpoint))).with_genesis_members(&self.validators);
        }
        self
    }

    /// Replace the rules for the list of nodes and pools, for a node without
    /// on-disk storage. See [`Self::load_with_registry`].
    pub fn with_registry(self, registry: NetworkRegistry) -> Self {
        {
            let mut state = self.state.try_lock().expect("no other task can hold this lock during construction");
            state.registry = registry.with_genesis_members(&self.validators);
        }
        self
    }

    /// Who votes on a block for the round in progress, as of this node's tip.
    pub async fn committee(&self) -> Vec<Address> {
        let state = self.state.lock().await;
        Self::committee_for(&state, self.current_round()).iter().map(|(address, _)| *address).collect()
    }

    /// The list of nodes and pools as of this node's tip.
    pub async fn registry(&self) -> NetworkRegistry {
        self.state.lock().await.registry.clone()
    }

    /// Credit an address directly: genesis allocation / test setup, not a
    /// peer-to-peer transfer (see [`depan_core::Ledger::credit`]). Logged
    /// to `credits.log` when this node has on-disk storage, so it
    /// survives a restart the same way a transaction-in-a-block does --
    /// see [`crate::storage::Storage`]'s docs for why this can't just be
    /// recovered by replaying the block log.
    pub async fn credit_genesis(&self, address: Address, amount: u64) -> Result<(), NetworkError> {
        {
            let mut state = self.state.lock().await;
            state.ledger.credit(address, amount)?;
            // Off the chain, so the tip stays what it was: what was worked out
            // for it no longer holds.
            state.root_cache = None;
            // No block will carry it, so it goes to the database now: a
            // restart reads the ledger from there, not from `credits.log`.
            Self::persist_state(&mut state);
        }
        if let Some(storage) = &self.storage {
            storage.append_credit(address, amount).await?;
        }
        Ok(())
    }

    /// Credit each of `config`'s genesis participants their immediately-
    /// spendable share (see [`depan_core::apply_genesis`]), but only if
    /// this hasn't already happened on a previous run: [`Self::load`]
    /// already restores whatever [`Self::credit_genesis`] persisted last
    /// time, via `credits.log`, so all this needs to guard against is
    /// crediting a *second* time. Nodes with no on-disk storage (built
    /// via [`Self::new`]) have nothing persistent to check, so this
    /// always applies for them -- fine, since there's no restart to worry
    /// about either.
    ///
    /// Returns whether it actually applied (`false` means "already
    /// applied on a previous run, skipped").
    pub async fn apply_genesis_if_needed(&self, config: &GenesisConfig) -> Result<bool, NetworkError> {
        if let Some(storage) = &self.storage {
            if storage.genesis_applied().await {
                return Ok(false);
            }
        }
        // The founder and each participant start with the same amount; the
        // rest of their allocation comes with the paid hours.
        let founder = self.state.lock().await.founder;
        for address in founder.into_iter().chain(config.genesis_participants.iter().copied()) {
            self.credit_genesis(address, GENESIS_START_ALLOCATION).await?;
        }
        if let Some(storage) = &self.storage {
            storage.mark_genesis_applied().await?;
        }
        Ok(true)
    }

    pub async fn balance(&self, address: &Address) -> u64 {
        self.state.lock().await.ledger.balance(address)
    }

    /// How many accounts and keys the state database holds, for a node with
    /// one: see [`crate::state_db`].
    /// The fingerprint of this node's state as of its tip (see
    /// `docs/snapshot-ontwerp.md`). Not part of any block yet: for now it is
    /// there to compare nodes with, so a difference shows before it can
    /// hold a block up.
    pub async fn state_fingerprint(&self) -> StateFingerprint {
        let mut state = self.state.lock().await;
        Self::fingerprint(&mut state)
    }

    /// The list's part of the fingerprint: its [`depan_core::RegistryFingerprint`],
    /// serialized straight into the hash, so nothing the size of the list is
    /// built on the way.
    fn registry_digest(registry: &NetworkRegistry) -> Hash256 {
        let mut hasher = depan_crypto::Sha256Writer::new();
        serde_json::to_writer(&mut hasher, &registry.fingerprint_view()).expect("writing into a hash cannot fail");
        hasher.finish()
    }

    fn fingerprint(state: &mut NodeState) -> StateFingerprint {
        let accounts = state.ledger.accounts_root();
        let mut uptime: Vec<(Address, f64)> = state.uptime_scores.iter().map(|(a, s)| (*a, *s)).collect();
        uptime.sort_unstable_by_key(|(address, _)| *address);
        // Whole numbers, as eight bytes each: see [`UPTIME_WHOLE`].
        let uptime: Vec<u8> = uptime
            .iter()
            .flat_map(|(address, score)| {
                let bits = *score as u64;
                address.0.into_iter().chain(bits.to_be_bytes())
            })
            .collect();
        // In a fixed order: a part's place is part of its meaning.
        let parts: [Vec<u8>; 6] = [
            Self::registry_digest(&state.registry).as_bytes().to_vec(),
            fingerprint_bytes(&state.committee.as_ref().map(Committee::to_record)),
            fingerprint_bytes(&state.reporters.as_ref().map(Committee::to_record)),
            fingerprint_bytes(&state.next_committee.as_ref().map(Committee::to_record)),
            uptime,
            fingerprint_bytes(&state.proposers.to_record()),
        ];
        let parts: Vec<&[u8]> = parts.iter().map(Vec::as_slice).collect();
        let derived = depan_core::derived_root(&parts);
        StateFingerprint {
            height: state.committed,
            tip: state.chain.last().map(Block::hash),
            accounts,
            derived,
            root: depan_core::state_root(&accounts, &derived),
        }
    }

    pub async fn stored_counts(&self) -> Option<(u64, u64)> {
        let db = self.state.lock().await.db.clone()?;
        db.counts().ok()
    }

    pub async fn next_nonce(&self, address: &Address) -> u64 {
        self.state.lock().await.ledger.next_nonce(address)
    }

    /// How many transactions this node currently holds locked and waiting
    /// for a block.
    pub async fn pending_count(&self) -> usize {
        self.state.lock().await.pending.len()
    }

    pub async fn pending_registrations(&self) -> usize {
        self.state.lock().await.pending_registrations.len()
    }

    pub async fn chain_len(&self) -> usize {
        self.state.lock().await.committed
    }

    /// The round of the newest block this node holds, if it holds any. Set
    /// beside [`Self::current_round`], it says how far behind the node is.
    pub async fn tip_round(&self) -> Option<u64> {
        self.state.lock().await.chain.last().map(|block| block.header.height)
    }

    /// How many blocks the tallest peer had at the last look that this node
    /// still lacks. Zero says it is caught up, however long ago the last block
    /// was: a quiet chain makes no empty blocks, so the distance to the clock
    /// says nothing about that.
    pub async fn blocks_behind(&self) -> u64 {
        self.best_peer_height.load(std::sync::atomic::Ordering::Relaxed).saturating_sub(self.chain_len().await as u64)
    }

    /// How many rounds of blocks this node keeps on disk; `u64::MAX` for all.
    /// See [`Self::with_retention_rounds`].
    pub fn retention_rounds(&self) -> u64 {
        self.retention_rounds
    }

    /// As a pool: the candidates that asked for an approval within the last
    /// [`POOL_REQUEST_INTERVAL_SECS`], with when they asked (Unix seconds),
    /// oldest first. Whether they got it is not kept: the chain says, once
    /// enough pools did and a block carried the registration.
    pub async fn pool_requests(&self) -> Vec<(Address, u64)> {
        let now = self.clock.now();
        let mut asked: Vec<(Address, u64)> = self
            .state
            .lock()
            .await
            .pool_requests
            .iter()
            .filter(|(_, (at, _))| at.saturating_add(POOL_REQUEST_INTERVAL_SECS) > now)
            .map(|(address, (at, _))| (*address, *at))
            .collect();
        asked.sort_by_key(|(_, at)| *at);
        asked
    }

    /// Whether this node could stand as a pool reachable at `endpoint` now,
    /// by the chain's own rules -- what [`Self::apply_as_pool`] checks before
    /// it asks anyone, without asking anyone, so it costs no day's try.
    pub async fn pool_candidacy(&self, endpoint: &str) -> Result<(), RegistryError> {
        let candidate = PoolRegistration::sign(&self.keypair, self.chain_id, endpoint, self.clock.now());
        self.state.lock().await.registry.check_pool_candidate(&candidate, self.current_round(), self.clock.now())
    }

    /// The block at `position` in the chain.
    ///
    /// From memory when it is recent enough, and from disk when it
    /// isn't -- a node keeps only [`CHAIN_TAIL_BLOCKS`] to hand, and
    /// reaching back further is for serving a peer that is catching up.
    /// A node with no storage has only what it holds.
    pub async fn block_at(&self, position: u64) -> Option<Block> {
        let position = position as usize;
        {
            let state = self.state.lock().await;
            if position >= state.tail_start() {
                return state.chain.get(position - state.tail_start()).cloned();
            }
        }
        // The lock is deliberately not held across the read: an old
        // block is a disk seek, and nothing else should wait on it.
        match &self.storage {
            Some(storage) => storage.block_at(position).await.ok().flatten(),
            None => None,
        }
    }

    /// Every payment to `address` from round `since_round` onwards,
    /// oldest first, with whether the search actually reached that far
    /// back.
    ///
    /// Walks the chain backwards from the tip and stops as soon as it is
    /// past `since_round`. A payee polls for what has arrived since it
    /// last asked, so that is a handful of blocks -- which is why this
    /// needs no index of every payment a node ever saw. The cost of not
    /// having one is that asking about a wide range is refused rather
    /// than answered slowly: the walk gives up after
    /// [`MAX_PAYMENT_SCAN_BLOCKS`] blocks or
    /// [`MAX_PAYMENTS_IN_ANSWER`] payments and says so, instead of
    /// letting one question read a day of chain off disk.
    pub async fn payments_to(&self, address: Address, since_round: u64) -> (Vec<ReceivedPayment>, bool) {
        self.scan_payments(since_round, |tx, round, depth| {
            (tx.to() == address).then(|| ReceivedPayment {
                round,
                depth,
                transaction: tx.hash(),
                from: tx.from(),
                amount: tx.body.amount,
                reference: tx.body.reference,
            })
        })
        .await
    }

    /// Every payment from `address` from round `since_round` onwards, oldest
    /// first, within the same bounds as [`Self::payments_to`].
    pub async fn payments_from(&self, address: Address, since_round: u64) -> (Vec<SentPayment>, bool) {
        self.scan_payments(since_round, |tx, round, depth| {
            (tx.from() == address).then(|| SentPayment {
                round,
                depth,
                transaction: tx.hash(),
                to: tx.to(),
                amount: tx.body.amount,
                fee: tx.body.fee,
                reference: tx.body.reference,
            })
        })
        .await
    }

    /// What `address` earned other than by being paid, by the hour, oldest
    /// first, from the hour that holds `since_round` onwards. Whether that is
    /// all of it: see [`crate::earnings`].
    pub async fn earnings_of(&self, address: Address, since_round: u64) -> (Vec<Earning>, bool) {
        self.state.lock().await.earnings.of(&address, since_round)
    }

    /// Walk the chain back from the tip to `since_round`, keeping what `pick`
    /// makes of each transaction, given its block's round and depth.
    async fn scan_payments<T>(
        &self,
        since_round: u64,
        pick: impl Fn(&Transaction, u64, u64) -> Option<T>,
    ) -> (Vec<T>, bool) {
        let mut found = Vec::new();
        let (committed, start) = {
            let state = self.state.lock().await;
            (state.committed, state.committed.saturating_sub(MAX_PAYMENT_SCAN_BLOCKS))
        };
        let mut position = committed;
        let mut reached = false;
        while position > start {
            position -= 1;
            let Some(block) = self.block_at(position as u64).await else {
                break; // pruned: this is as far back as this node can see
            };
            if block.header.height < since_round {
                reached = true;
                break;
            }
            // `position` is this block's own index and `committed` is one past
            // the tip, so the tip itself comes out at zero.
            let depth = (committed - 1 - position) as u64;
            for tx in &block.transactions {
                let Some(payment) = pick(tx, block.header.height, depth) else {
                    continue;
                };
                if found.len() >= MAX_PAYMENTS_IN_ANSWER {
                    return (into_oldest_first(found), false);
                }
                found.push(payment);
            }
        }
        // Reaching position zero is reaching the beginning of the chain,
        // which is as far back as `since_round` can possibly ask for.
        if position == 0 {
            reached = true;
        }
        (into_oldest_first(found), reached)
    }

    /// The committee for a block at `round` on top of the tip.
    ///
    /// The first block of an interval settles it: from the list as it stands
    /// then, and the block before it. Every later block in the interval uses
    /// the same one, which is why it is kept in state. Before that first block
    /// nothing has been kept, and the draw is what every node would make.
    fn committee_for(state: &NodeState, round: u64) -> Arc<Vec<(Address, PublicKey)>> {
        Self::committee_of(state, round / COMMITTEE_INTERVAL_ROUNDS)
    }

    fn committee_of(state: &NodeState, interval: u64) -> Arc<Vec<(Address, PublicKey)>> {
        match Self::settled_committee([&state.committee, &state.reporters, &state.next_committee], interval) {
            Some(members) => members,
            None => {
                Arc::new(state.registry.draw_committee(interval, state.registry.seed()))
            }
        }
    }

    /// The committee of `interval` if one of these settled it already: the
    /// current one, the one before, or the one drawn an interval ahead.
    fn settled_committee(kept: [&Option<Committee>; 3], interval: u64) -> Option<Arc<Vec<(Address, PublicKey)>>> {
        kept.into_iter()
            .flatten()
            .find(|committee| committee.interval == interval)
            .map(|committee| Arc::clone(&committee.members))
    }

    /// What the reports in `block` add up to, on top of a chain with this
    /// list, whose previous committee was `reporters`, and which has been
    /// silent for `silent_rounds`. `None` if they don't: a block is not
    /// wrong for carrying reports that don't check out or are too few, they
    /// just have no effect, and the interval goes unreported.
    ///
    /// It takes reports from a majority of the committee, and a heartbeat
    /// counts if more than half of the reports in the block saw it. Not a
    /// majority of the whole committee: a block holds at most
    /// [`depan_core::MAX_BLOCK_REPORTS`], a bare majority of a full committee,
    /// and then every one of them would have to have seen it. A single member
    /// that was down for five minutes would cost everybody else the hour, and
    /// a proposer could pick the reports that leave out whom it likes. After
    /// a long silence, when the reports themselves say the committee can't
    /// reach a quorum, a majority of whoever is still reporting will do.
    fn read_attendance(
        registry: &NetworkRegistry,
        reporters: &[(Address, PublicKey)],
        committee: &[(Address, PublicKey)],
        silent_rounds: u64,
        block: &Block,
    ) -> Option<Attendance> {
        let interval = (block.header.height / COMMITTEE_INTERVAL_ROUNDS).checked_sub(1)?;
        if block.reports.is_empty() || registry.last_reported_interval().is_some_and(|last| last >= interval) {
            return None;
        }
        // Sorted: the order a report's bits go in.
        let measured = registry.participants(interval);
        // Each report with its member's place in the committee, which says
        // whom it witnessed: see [`depan_core::HEARTBEAT_WITNESSES`].
        let mut signed: Vec<(usize, &AttendanceReport)> = Vec::new();
        for report in &block.reports {
            if report.interval != interval || signed.iter().any(|(_, other)| other.member == report.member) {
                continue;
            }
            let Some((index, (_, key))) = reporters.iter().enumerate().find(|(_, (address, _))| *address == report.member) else {
                continue;
            };
            if report.verify(block.header.chain_id, key).is_ok() {
                signed.push((index, report));
            }
        }
        let members = reporters.len();

        if let Some(needed) = emergency_quorum(committee.len(), silent_rounds).filter(|needed| signed.len() >= *needed) {
            // Whoever is still reporting: one witness will do.
            let tally = tally_witnessed(&signed, interval, &measured, members, 1);
            let left = committee.iter().filter(|(address, _)| tally.seen.get(address).is_some_and(|mask| *mask != 0)).count();
            if tally.reports >= needed && left < Block::quorum_size(committee.len()) {
                return Some(Attendance {
                    interval,
                    seen: tally.seen,
                    unjudged: tally.unjudged,
                    stored: tally.stored,
                    votes: tally.votes,
                    emergency: true,
                });
            }
        }
        // A majority of the committee, and for each node a majority of its
        // own witnesses.
        let tally = tally_witnessed(&signed, interval, &measured, members, witness_count(members) / 2 + 1);
        let mut seen = tally.seen;
        // A pool that couldn't show it keeps the blocks since the anchor before
        // last missed that hour: see `docs/snapshot-ontwerp.md` §13.3.
        for pool in registry.pools().keys() {
            if !tally.stored.contains_key(pool) {
                if let Some(mask) = seen.get_mut(pool) {
                    *mask &= !period_bit(HEARTBEATS_PER_INTERVAL - 1);
                }
            }
        }
        (tally.reports > members / 2).then(|| Attendance {
            interval,
            seen,
            unjudged: tally.unjudged,
            stored: tally.stored,
            votes: tally.votes,
            emergency: false,
        })
    }

    /// What certifies `block` on top of its own parent: the usual quorum,
    /// unless its reports show an emergency. Then fewer votes, and after
    /// three days of silence a majority of the genesis members as well: see
    /// [`depan_core::needs_genesis_approval`].
    fn certificate_rule(state: &NodeState, block: &Block, committee: &[(Address, PublicKey)]) -> CertificateRule {
        let regular = CertificateRule {
            needed: Block::quorum_size(committee.len()),
            genesis: false,
        };
        let Some(previous) = (block.header.height / COMMITTEE_INTERVAL_ROUNDS).checked_sub(1) else {
            return regular;
        };
        if block.reports.is_empty() {
            return regular;
        }
        let parent = Hash256::from_bytes(block.header.parent_hash);
        let position = state.chain.iter().rposition(|b| b.hash() == parent);
        let parent_round = match position {
            Some(position) => state.chain[position].header.height,
            None if parent == Hash256::ZERO => 0,
            None => return regular,
        };
        let silent_rounds = block.header.height.saturating_sub(parent_round);
        let Some(emergency) = emergency_quorum(committee.len(), silent_rounds) else {
            return regular;
        };

        // The list and committees as they stood at the parent, which is the
        // tip unless this is a competing branch.
        let depth = position.map_or(state.chain.len(), |position| state.chain.len() - 1 - position);
        let attendance = if depth == 0 {
            Self::read_attendance(&state.registry, &Self::committee_of(state, previous), committee, silent_rounds, block)
        } else {
            if depth > state.undo.len() {
                return regular;
            }
            let undone = &state.undo[state.undo.len() - depth..];
            let mut registry = state.registry.clone();
            for undo in undone.iter().rev() {
                for change in undo.registry_changes.iter().rev() {
                    registry.revert(change.clone());
                }
            }
            let settled = undone.first().and_then(|undo| {
                Self::settled_committee([&undo.committee_before, &undo.reporters_before, &undo.next_committee_before], previous)
            });
            let reporters = settled.unwrap_or_else(|| Arc::new(registry.draw_committee(previous, registry.seed())));
            Self::read_attendance(&registry, &reporters, committee, silent_rounds, block)
        };
        match attendance {
            Some(attendance) if attendance.emergency => CertificateRule {
                needed: emergency,
                genesis: needs_genesis_approval(silent_rounds),
            },
            _ => regular,
        }
    }

    /// Whether a majority of the genesis members voted for `block`, with
    /// votes that vouch for `seal`.
    fn genesis_approves(state: &NodeState, block: &Block, seal: Hash256) -> bool {
        let genesis = state.registry.genesis_members();
        !genesis.is_empty() && block.valid_votes_sealed(&genesis, Some(seal)).len() > genesis.len() / 2
    }

    /// Whether enough of `committee` signed `block` for it to count. A vote
    /// only counts if it vouches for the state
    /// this node had at the block's parent: see [`Self::seal_at_parent`].
    fn is_certified(state: &mut NodeState, block: &Block, committee: &[(Address, PublicKey)]) -> bool {
        // What its proposer put in for the committee seed: checkable against
        // the list as it stands, so for a block on the tip. See
        // [`NetworkRegistry::reveal_is_right`].
        let tip = state.chain.last().map(Block::hash).unwrap_or(Hash256::ZERO);
        if Hash256::from_bytes(block.header.parent_hash) == tip
            && !state.registry.reveal_is_right(&block.proposer(), block.header.height / COMMITTEE_INTERVAL_ROUNDS, block.header.seed_reveal.as_ref())
        {
            return false;
        }
        let Some(seal) = Self::seal_at_parent(state, block) else {
            return false;
        };
        let rule = Self::certificate_rule(state, block, committee);
        block.valid_votes_sealed(committee, Some(seal)).len() >= rule.needed
            && (!rule.genesis || Self::genesis_approves(state, block, seal))
    }

    /// What a vote on `block` has to vouch for, as this node sees it: the
    /// state root at its parent, see [`BlockVote::sign_sealed`]. `None` if
    /// the parent is out of reach. For whoever puts a certificate together
    /// by hand: tools, and tests.
    pub async fn seal_for(&self, block: &Block) -> Option<Hash256> {
        Self::seal_at_parent(&mut *self.state.lock().await, block)
    }

    /// What votes on `block` have to vouch for: the state root at the
    /// block's parent.
    /// That is the tip's, or for a competing branch the one kept with the
    /// undo record of the block that came after the parent. `None` if the
    /// parent is out of reach.
    fn seal_at_parent(state: &mut NodeState, block: &Block) -> Option<Hash256> {
        let parent = Hash256::from_bytes(block.header.parent_hash);
        let tip = state.chain.last().map(Block::hash).unwrap_or(Hash256::ZERO);
        if parent == tip {
            return Some(Self::tip_root(state).1);
        }
        let depth = if parent == Hash256::ZERO {
            state.chain.len()
        } else {
            let position = state.chain.iter().rposition(|b| b.hash() == parent)?;
            state.chain.len() - 1 - position
        };
        if depth > state.undo.len() {
            return None;
        }
        Some(state.undo[state.undo.len() - depth].root_before)
    }

    /// The committee for `block` on top of its own parent, which may be
    /// further back than the tip. That is how a competing branch is judged:
    /// by the committee it was actually certified by, recovered by undoing on
    /// a copy what came after the fork. `None` if the parent is unknown or
    /// out of reach of a rollback.
    fn committee_at_parent(state: &NodeState, block: &Block) -> Option<Arc<Vec<(Address, PublicKey)>>> {
        let parent = Hash256::from_bytes(block.header.parent_hash);
        let tip = state.chain.last().map(Block::hash).unwrap_or(Hash256::ZERO);
        if parent == tip {
            return Some(Self::committee_for(state, block.header.height));
        }
        let depth = if parent == Hash256::ZERO {
            state.chain.len()
        } else {
            let position = state.chain.iter().rposition(|b| b.hash() == parent)?;
            state.chain.len() - 1 - position
        };
        if depth > state.undo.len() {
            return None;
        }
        let undone = &state.undo[state.undo.len() - depth..];
        let interval = block.header.height / COMMITTEE_INTERVAL_ROUNDS;
        if let Some(members) = undone.first().and_then(|undo| {
            Self::settled_committee([&undo.committee_before, &undo.reporters_before, &undo.next_committee_before], interval)
        }) {
            return Some(members);
        }
        let mut registry = state.registry.clone();
        for undo in undone.iter().rev() {
            for change in undo.registry_changes.iter().rev() {
                registry.revert(change.clone());
            }
        }
        Some(Arc::new(registry.draw_committee(interval, registry.seed())))
    }

    /// Whether `address` has any proven fault recorded against it (see
    /// [`depan_core::Fault`]) -- excluded validators are skipped for
    /// proposer selection and any further blocks they claim are rejected
    /// outright.
    pub async fn is_validator_excluded(&self, address: &Address) -> bool {
        self.state.lock().await.reputation.is_excluded(address)
    }

    pub async fn excluded_validators(&self) -> Vec<Address> {
        self.state.lock().await.reputation.excluded_validators().copied().collect()
    }

    /// `address`'s current uptime score (see [`UPTIME_EMA_KEEP`]): 1.0
    /// for a brand new or consistently active validator, decaying toward
    /// 0.0 for one that stops proposing or having fee attestations
    /// credited. This is the real, unclamped value -- [`MIN_PROPOSER_WEIGHT`]
    /// is only applied when actually building [`Self::run_round`]'s
    /// candidate list, not reflected here.
    pub async fn uptime_score(&self, address: &Address) -> f64 {
        let state = self.state.lock().await;
        uptime_weight(state.uptime_scores.get(address).copied())
    }

    /// Serve incoming connections on an already-bound listener forever,
    /// one spawned task per connection. Taking a pre-bound `TcpListener`
    /// (rather than binding an address internally) lets a caller bind to
    /// port 0 and read back the OS-assigned port before handing it off --
    /// useful for tests -- without a bind/drop/rebind race.
    ///
    /// Every connection is checked against this node's [`ConnectionLimits`]
    /// before a byte of it is read; one over a limit is closed on the spot.
    pub async fn listen(self: &Arc<Self>, listener: TcpListener) -> Result<(), NetworkError> {
        loop {
            let (stream, peer_addr) = match listener.accept().await {
                Ok(accepted) => accepted,
                Err(err) => {
                    // Running out of file descriptors (say) is a condition
                    // to ride out, not a reason to stop serving forever:
                    // returning here would leave a node running, looking
                    // healthy, and never accepting another connection.
                    eprintln!("depan-node: accept failed, retrying: {err}");
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    continue;
                }
            };
            // Connections from an address this node already knows as a
            // validator draw on a reserve the crowd can't touch -- see
            // [`ConnectionLimits::reserved_for_peers`].
            let known_peer = self.is_known_peer_address(peer_addr.ip()).await;
            let Some(permit) = self.limiter.admit(peer_addr.ip(), known_peer) else {
                drop(stream);
                continue;
            };
            // A committee member's connection stays open for its next request,
            // up to a number of them: see [`crate::pool`].
            let kept = if known_peer && self.is_committee_address(peer_addr.ip()).await {
                Arc::clone(&self.kept_open).try_acquire_owned().ok()
            } else {
                None
            };
            let node = Arc::clone(self);
            tokio::spawn(async move {
                let _permit = permit;
                if let Some(remote) = node.remote.get().cloned()
                    && crate::remote::is_phone(&stream, node.limits.read_timeout).await
                {
                    remote.serve(stream, peer_addr).await;
                    return;
                }
                if let Err(err) = node.handle_connection(stream, kept).await {
                    // Who and when: an open port attracts strangers, and this
                    // line is how to tell them from a node having trouble.
                    eprintln!("depan-node: {} connection error from {peer_addr}: {err}", utc_time(node.clock.now()));
                }
            });
        }
    }

    /// Whether `ip` is where this node currently believes some validator
    /// lives -- from `network.json`, or from a signed announcement gossip
    /// brought in. Matched on the address only: a peer dials out from
    /// whatever ephemeral port it likes.
    ///
    /// This is a hint, not authentication: nothing here proves the
    /// connection really is that validator, and on a single-host testnet
    /// every address is a peer's. It is enough for what it's used for --
    /// deciding whose connection to drop first when the listener is
    /// full -- and deliberately not used for anything a forged source
    /// address could turn into an advantage.
    async fn is_known_peer_address(&self, ip: IpAddr) -> bool {
        if self.seed_snapshot().values().any(|addr| addr.ip() == ip) {
            return true;
        }
        if self.state.lock().await.registry.is_listed_address(ip) {
            return true;
        }
        self.peer_announcements
            .lock()
            .await
            .values()
            .any(|announcement| announcement.socket_addr.ip() == ip)
    }

    /// One request, one reply, each against a deadline (see
    /// [`ConnectionLimits::read_timeout`]): a peer that stalls, or sends
    /// just fast enough to never quite finish, is cut off rather than
    /// holding a connection slot indefinitely.
    ///
    /// With `kept`, a committee member's connection, it then waits up to
    /// [`crate::pool::SERVER_IDLE`] for the next request on the same
    /// connection, and so on, until the other side closes it.
    async fn handle_connection(&self, mut stream: TcpStream, kept: Option<tokio::sync::OwnedSemaphorePermit>) -> Result<(), NetworkError> {
        // Capped by what kind of request it claims to be, not just by the
        // global limit: a `Ping` announcing 10 MB is cut off after one
        // byte rather than buffered in full first.
        let validator_count = self.validators.len().max(COMMITTEE_SIZE);
        let mut first = true;
        loop {
            let read = read_capped(&mut stream, move |tag| Request::max_encoded_size(tag, validator_count));
            let request: Request = if first {
                timeout(self.limits.read_timeout, read).await.map_err(|_| NetworkError::Timeout)??
            } else {
                // Waiting for a next request that may never come is not an
                // error: the other side has simply finished with it.
                match timeout(crate::pool::SERVER_IDLE, read).await {
                    Ok(Ok(request)) => request,
                    _ => return Ok(()),
                }
            };
            first = false;
            let response = match request {
                // Answered here, where the connection is known: the address it
                // came from is the whole answer.
                Request::WhereAmI => match stream.peer_addr() {
                    Ok(seen) => Response::YouAre(seen),
                    Err(err) => return Err(err.into()),
                },
                request => self.handle_request(request).await,
            };
            timeout(self.limits.write_timeout, write_message(&mut stream, &response))
                .await
                .map_err(|_| NetworkError::Timeout)??;
            if kept.is_none() {
                return Ok(());
            }
        }
    }

    /// Whether `ip` is where a member of one of the committees around now
    /// lives, as listed, configured or announced.
    async fn is_committee_address(&self, ip: IpAddr) -> bool {
        let members = {
            let state = self.state.lock().await;
            let members = Self::nearby_committees(&state);
            if members.iter().any(|address| state.registry.nodes().get(address).is_some_and(|entry| entry.socket_addr.ip() == ip)) {
                return true;
            }
            members
        };
        let seeds = self.seed_snapshot();
        if members.iter().any(|address| seeds.get(address).is_some_and(|addr| addr.ip() == ip)) {
            return true;
        }
        let announcements = self.peer_announcements.lock().await;
        members.iter().any(|address| announcements.get(address).is_some_and(|a| a.socket_addr.ip() == ip))
    }

    async fn handle_request(&self, request: Request) -> Response {
        match request {
            Request::Ping => Response::Pong,
            // Only reaches here from a caller without a connection to read
            // the address from; see `handle_connection`.
            Request::WhereAmI => Response::Pong,
            // The fallback after a receiver said it couldn't rebuild.
            // Identical handling from here on: a block is a block,
            // however it arrived.
            Request::AnnounceWholeBlock(block) => {
                let relay = block.clone();
                let accepted = self.apply_block(block).await;
                if accepted {
                    self.relay_block(&relay).await;
                }
                Response::BlockAck { accepted }
            }
            Request::VoteOnWholeBlock(block) => self.vote_with_proofs(&block, &[]).await.into(),
            Request::VoteWithProofs(block, proofs) => self.vote_with_proofs(&block, &proofs).await.into(),
            Request::SkipStatements(turns) => Response::Skips(self.skip_statements(turns).await),
            Request::ProposeTransaction(tx) => {
                let intake = self.evaluate_transaction(tx.clone()).await;
                if intake == TransactionIntake::New {
                    self.forward_transaction(tx).await;
                }
                Response::TransactionVote {
                    approve: intake != TransactionIntake::Refused,
                }
            }
            Request::RelayTransaction(tx) => Response::TransactionVote {
                approve: self.evaluate_transaction(tx).await != TransactionIntake::Refused,
            },
            Request::ProposeRegistration(registration) => Response::RegistrationAck {
                accepted: self.accept_registration(registration).await,
            },
            Request::RequestAttestation(registration) => Response::RegistrationAck {
                accepted: self.attest_registration(registration).await,
            },
            Request::JoinChallenge { pool, nonce } => Response::JoinAnswer {
                // Over budget, an empty answer: no signature, which the pool
                // reads as "not reachable", see [`JOIN_ANSWERS_PER_MINUTE`].
                signature: if self.may_answer_join_challenge() {
                    self.keypair.sign(&join_challenge_bytes(self.chain_id, &pool, &nonce)).to_bytes()
                } else {
                    Vec::new()
                },
            },
            Request::RequestPoolApproval(candidate) => Response::PoolApproval(self.approve_pool_request(candidate).await),
            Request::Heartbeat(heartbeat) => {
                let accepted = self.accept_heartbeat(heartbeat).await;
                let (tip, state_root) = Self::tip_root(&mut *self.state.lock().await);
                Response::HeartbeatAck { accepted, tip, state_root }
            }
            Request::GetAttendanceReport { interval } => Response::AttendanceReport(self.attendance_report(interval).await),
            Request::StorageChallenge { position, pick } => Response::StorageProof(self.storage_proof(position, pick).await),
            Request::AnnounceBlock(compact) => {
                let rebuilt = {
                    let state = self.state.lock().await;
                    // Relayed by several peers: only the first one is news,
                    // and the rest needn't send it whole.
                    if state.chain.iter().any(|block| block.hash() == compact.hash()) {
                        Err(())
                    } else {
                        Ok(self.rebuild(&state, &compact))
                    }
                };
                match rebuilt {
                    Err(()) => Response::BlockAck { accepted: false },
                    Ok(Some(block)) => {
                        let relay = block.clone();
                        let accepted = self.apply_block(block).await;
                        if accepted {
                            self.relay_block(&relay).await;
                        }
                        Response::BlockAck { accepted }
                    }
                    Ok(None) => Response::NeedWholeBlock,
                }
            }
            Request::GetChainHeight => {
                let state = self.state.lock().await;
                Response::ChainHeight(state.committed as u64)
            }
            Request::GetBlock { height } => Response::BlockAt(self.block_at(height).await),
            Request::GetPayments { address, since_round } => {
                let (payments, reached_since_round) = self.payments_to(address, since_round).await;
                Response::Payments {
                    payments,
                    reached_since_round,
                }
            }
            Request::GetSentPayments { address, since_round } => {
                let (payments, reached_since_round) = self.payments_from(address, since_round).await;
                Response::SentPayments {
                    payments,
                    reached_since_round,
                }
            }
            Request::GetEarnings { address, since_round } => {
                let (earnings, reached_since_round) = self.earnings_of(address, since_round).await;
                Response::Earnings {
                    earnings,
                    reached_since_round,
                }
            }
            Request::GetAccount(address) => {
                let state = self.state.lock().await;
                Response::Account {
                    balance: state.ledger.balance(&address),
                    nonce: state.ledger.next_nonce(&address),
                }
            }
            Request::GetPayKey(address) => {
                let state = self.state.lock().await;
                Response::PayKey {
                    in_force: state.registry.pay_keys_in_force(),
                    state: state.registry.pay_key_state(&address).cloned(),
                }
            }
            Request::ReportFault(fault) => {
                let accepted = {
                    let mut state = self.state.lock().await;
                    let accepted = Self::record_fault_if_valid(&mut state, self.chain_id, self.current_round(), &fault);
                    if accepted {
                        self.persist_reputation(&state).await;
                    }
                    accepted
                };
                if accepted {
                    self.put_on_record(&fault).await;
                }
                Response::FaultAck { accepted }
            }
            Request::VoteOnBlock(compact) => {
                let rebuilt = {
                    let state = self.state.lock().await;
                    self.rebuild(&state, &compact)
                };
                match rebuilt {
                    Some(block) => self.vote_with_proofs(&block, &[]).await.into(),
                    None => Response::NeedWholeBlock,
                }
            }
            Request::Gossip(announcement) => {
                self.record_announcement(announcement).await;
                Response::Peers(self.gossip_sample().await)
            }
        }
    }

    /// Verify and, if it checks out and is newer than whatever's already
    /// on file, record a peer's self-announcement. Shared by the
    /// [`Request::Gossip`] handler (an announcement a peer sent us
    /// directly) and [`Self::gossip_peers`] (announcements relayed back
    /// in a peer's `Response::Peers`) so both paths apply the exact same
    /// check before trusting anything -- never just because *someone*
    /// forwarded it. Returns whether it was actually recorded (new
    /// information), so callers can report how much gossip changed.
    async fn record_announcement(&self, announcement: PeerAnnouncement) -> bool {
        if announcement.chain_id != self.chain_id {
            return false; // an address announced on another network
        }
        if announcement.address == self.address() {
            return false; // never let a peer's claim override our own self-knowledge
        }
        // Cheap before costly: one that is no newer than what is on file
        // changes nothing, so its signature isn't checked. Most of what
        // gossip brings is that.
        let not_newer = |known: &HashMap<Address, PeerAnnouncement>| {
            known.get(&announcement.address).is_some_and(|existing| !announcement.is_newer_than(existing.timestamp))
        };
        if not_newer(&*self.peer_announcements.lock().await) {
            return false;
        }
        let (public_key, nearby) = {
            let state = self.state.lock().await;
            (state.registry.key_of(&announcement.address), Self::nearby_committees(&state))
        };
        let Some(public_key) = public_key else {
            return false; // an address not on the list is never trusted
        };
        if announcement.verify(&public_key).is_err() {
            return false;
        }
        let mut known = self.peer_announcements.lock().await;
        if not_newer(&known) {
            return false;
        }
        // See [`MAX_KNOWN_PEERS`]: the committees around now are always kept.
        if !known.contains_key(&announcement.address) && !nearby.contains(&announcement.address) {
            let others: Vec<Address> = known.keys().filter(|address| !nearby.contains(address)).copied().collect();
            if others.len() >= MAX_KNOWN_PEERS {
                use rand::Rng;
                known.remove(&others[rand::thread_rng().gen_range(0..others.len())]);
            }
        }
        known.insert(announcement.address, announcement);
        true
    }

    /// The members of the committees around now: the one serving, the one
    /// before it, whose reports a block may still carry, and the one drawn
    /// for the next interval. Only those already settled: drawing one here
    /// would cost a pass over the whole list.
    fn nearby_committees(state: &NodeState) -> HashSet<Address> {
        let mut members = HashSet::new();
        for committee in [&state.reporters, &state.committee, &state.next_committee].into_iter().flatten() {
            members.extend(committee.members.iter().map(|(address, _)| *address));
        }
        members
    }

    /// What a gossip answer carries, see [`GOSSIP_SAMPLE`]: some of the
    /// committees around now, some of anybody else, and this node's own.
    async fn gossip_sample(&self) -> Vec<PeerAnnouncement> {
        use rand::seq::IteratorRandom;
        let nearby = Self::nearby_committees(&*self.state.lock().await);
        let mut sample: Vec<PeerAnnouncement> = {
            let known = self.peer_announcements.lock().await;
            let mut rng = rand::thread_rng();
            let (members, others): (Vec<&PeerAnnouncement>, Vec<&PeerAnnouncement>) =
                known.values().partition(|announcement| nearby.contains(&announcement.address));
            members
                .into_iter()
                .choose_multiple(&mut rng, GOSSIP_SAMPLE)
                .into_iter()
                .chain(others.into_iter().choose_multiple(&mut rng, GOSSIP_SAMPLE))
                .cloned()
                .collect()
        };
        if let Some(own) = self.own_announcement() {
            sample.push(own);
        }
        sample
    }

    /// Up to `count` of [`Self::peer_socket_addrs`], picked at random.
    async fn random_peers(&self, count: usize) -> Vec<SocketAddr> {
        use rand::seq::SliceRandom;
        let mut peers = self.peer_socket_addrs().await;
        peers.shuffle(&mut rand::thread_rng());
        peers.truncate(count);
        peers
    }

    /// One round of gossip: sign a fresh self-announcement, send it to
    /// every peer this node currently knows how to reach, and merge
    /// whatever each of them sends back (see [`Request::Gossip`]).
    /// Because each response also includes *that* peer's own fresh
    /// self-announcement, and its relayed knowledge of others may in turn
    /// have come from a peer this node has never talked to directly, a
    /// node with only one working peer address can still discover the
    /// rest of the validator set's current addresses transitively over a
    /// few rounds -- and a validator that restarts with a new address
    /// gets corrected everywhere within one round of whoever it can still
    /// reach talking to whoever they can reach.
    ///
    /// A no-op returning `0` if this node doesn't know its own listen
    /// address ([`Self::set_listen_addr`] was never called) -- nothing
    /// useful to announce, and nobody it could usefully ask either.
    /// Returns how many peer addresses were newly learned or corrected.
    pub async fn gossip_peers(&self) -> usize {
        let Some(self_announcement) = self.own_announcement() else {
            return 0;
        };

        // A few at random, not everybody: see [`GOSSIP_FANOUT`].
        let targets = self.random_peers(GOSSIP_FANOUT).await;
        let mut handles = Vec::with_capacity(targets.len());
        for peer_addr in targets {
            let announcement = self_announcement.clone();
            handles.push(tokio::spawn(async move { Self::gossip_with(peer_addr, announcement).await }));
        }

        let mut changed = 0usize;
        for handle in handles {
            if let Ok(Ok(peers)) = handle.await {
                for candidate in peers {
                    if self.record_announcement(candidate).await {
                        changed += 1;
                    }
                }
            }
        }
        changed
    }

    async fn gossip_with(peer_addr: SocketAddr, announcement: PeerAnnouncement) -> Result<Vec<PeerAnnouncement>, NetworkError> {
        let attempt = async {
            let mut stream = TcpStream::connect(peer_addr).await?;
            write_message(&mut stream, &Request::Gossip(announcement)).await?;
            match read_message(&mut stream).await? {
                Response::Peers(peers) => Ok(peers),
                _ => Err(NetworkError::UnexpectedResponse),
            }
        };
        timeout(VOTE_TIMEOUT, attempt).await.map_err(|_| NetworkError::Timeout)?
    }

    /// Validate a transaction against this node's own ledger and, if
    /// valid, optimistically lock the funds and remember it as pending --
    /// this is what lets the node include it in a block later (as
    /// proposer) or apply it once some other proposer's block arrives.
    /// Called both for transactions broadcast by peers and, symmetrically,
    /// for this node's own submissions (see [`Self::submit_transaction`]).
    async fn evaluate_transaction(&self, tx: Transaction) -> TransactionIntake {
        if tx.body.chain_id != self.chain_id {
            return TransactionIntake::Refused; // signed for another network -- see `ChainId`
        }
        if signed_before_genesis(self.genesis_time, &tx) {
            // Signed for an earlier chain under this id. Refused before it can
            // lock anything: held, it would block its sender's real payment.
            return TransactionIntake::Refused;
        }
        // The sender's registered key is fetched under the lock and the
        // lock then let go of: verifying is the expensive part and none
        // of it needs the ledger held. A registered key never changes
        // while it exists -- an address is the hash of its key -- so
        // there is nothing to race with.
        //
        // A payment key, once an address has one, does change -- but only in a
        // block, and a payment checked against the key before it is checked
        // again, against the new one, by every node voting on the block that
        // would carry it.
        let (keys, replaced): (HashMap<Address, Vec<u8>>, bool) = {
            let state = self.state.lock().await;
            let in_force = state.registry.payment_keys(&state.ledger);
            let keys = in_force.registered_key(&tx.from()).map(|key| (tx.from(), key.to_vec())).into_iter().collect();
            (keys, in_force.replaced(&tx.from()))
        };
        // The one thing the map above can't say: that a first payment from the
        // words no longer counts. See `depan_core::paykey`.
        if replaced && tx.body.nonce == 0 {
            return TransactionIntake::Refused;
        }
        if tx.verify(&keys).is_err() {
            return TransactionIntake::Refused;
        }
        let mut state = self.state.lock().await;
        // Otherwise a payment that expired here keeps blocking its sender's
        // next try until this node's turn to propose, which while the chain
        // stands still may not come.
        Self::sweep_expired_locks(&mut state);
        // The same payment again is not a second spend: with payments being
        // passed along, it can easily arrive here from a peer just before the
        // wallet's own copy does, and refusing that would count against it.
        if state.pending.contains_key(&tx.hash()) {
            return TransactionIntake::AlreadyHeld;
        }
        if state.pending.len() >= self.max_pending {
            // Checked before taking the spend lock, so a refused
            // transaction leaves the sender's account exactly as it was.
            return TransactionIntake::Refused;
        }
        if state.ledger.lock_for_transaction(&tx).is_err() {
            return TransactionIntake::Refused;
        }
        state.pending.insert(
            tx.hash(),
            PendingEntry {
                tx,
                locked_at: Instant::now(),
            },
        );
        TransactionIntake::New
    }

    /// Hold a registration for a coming block, if it could be applied as
    /// things stand. Being refused here is not final, and being accepted
    /// isn't either: what counts is the state when a block carries it.
    async fn accept_registration(&self, registration: Registration) -> bool {
        // The expensive part, done before taking the lock, as for payments.
        if !registration_of_this_chain(self.genesis_time, &registration) || registration.verify(self.chain_id).is_err() {
            return false;
        }
        let mut state = self.state.lock().await;
        if state.pending_registrations.len() >= MAX_PENDING_REGISTRATIONS {
            return false;
        }
        if state.registry.check(&registration, self.current_round(), self.clock.now()).is_err() {
            return false;
        }
        // What a block would skip: see the same check in `commit_block_locally`.
        if let Registration::KeyRequest(request) = &registration
            && request.address().is_none_or(|address| state.ledger.next_nonce(&address) == 0)
        {
            return false;
        }
        state.pending_registrations.insert(registration.hash(), registration);
        true
    }

    /// Put this node's hash chain for the committee seed on record, if it
    /// draws seeds and has none yet, or one nearly used up: see
    /// [`SeedCommitment`]. Returns whether it sent one. Nothing to do for a
    /// node that isn't a genesis member or on the list, or isn't on the
    /// committee now or next.
    pub async fn commit_seed_if_needed(&self) -> bool {
        let interval = self.current_round() / COMMITTEE_INTERVAL_ROUNDS;
        {
            let state = self.state.lock().await;
            let me = self.address();
            let already = state
                .pending_registrations
                .values()
                .any(|r| matches!(r, Registration::SeedCommitment(_)) && r.address() == Some(me));
            if already || !state.registry.wants_seed_commitment(&me, interval) {
                return false;
            }
            // Only who sits on a committee now or next proposes, and a block
            // holds few registrations: a million nodes committing at once would
            // crowd out the nodes that want to join.
            let seated = |i: u64| Self::committee_of(&state, i).iter().any(|(address, _)| *address == me);
            if !seated(interval) && !seated(interval + 1) {
                return false;
            }
        }
        let commitment = SeedCommitment::sign(&self.keypair, self.chain_id, interval);
        self.submit_registration(Registration::SeedCommitment(commitment)).await
    }

    /// Accept a registration here and pass it to the committee, so whichever
    /// member proposes next is holding it. Returns whether this
    /// node accepted it; nothing is passed on if it didn't.
    pub async fn submit_registration(&self, registration: Registration) -> bool {
        if !self.accept_registration(registration.clone()).await {
            return false;
        }
        for peer_addr in self.committee_socket_addrs().await {
            let registration = registration.clone();
            tokio::spawn(async move {
                let Ok(mut stream) = TcpStream::connect(peer_addr).await else {
                    return;
                };
                if write_message(&mut stream, &Request::ProposeRegistration(registration)).await.is_ok() {
                    let _: Result<Response, _> = read_message(&mut stream).await;
                }
            });
        }
        true
    }

    /// Whether this node may sign one more join challenge this minute: see
    /// [`JOIN_ANSWERS_PER_MINUTE`]. Counts the answer if so.
    fn may_answer_join_challenge(&self) -> bool {
        let minute = self.clock.now() / 60;
        let mut answers = self.join_answers.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        if answers.0 != minute {
            *answers = (minute, 0);
        }
        if answers.1 >= JOIN_ANSWERS_PER_MINUTE {
            return false;
        }
        answers.1 += 1;
        true
    }

    /// Whether whoever answers at `target` holds `public_key`. Knowing an
    /// address is not enough to register it: anyone could otherwise list a
    /// stranger's address, and take it away from the one who really is there.
    async fn calls_back(&self, target: &str, public_key: &PublicKey) -> bool {
        let Ok(_permit) = self.callbacks.clone().try_acquire_owned() else {
            return false;
        };
        let nonce = depan_crypto::random_bytes32();
        let request = Request::JoinChallenge {
            pool: self.address(),
            nonce,
        };
        let answer = timeout(CALLBACK_TIMEOUT, async {
            let mut stream = TcpStream::connect(target).await.ok()?;
            write_message(&mut stream, &request).await.ok()?;
            read_message::<_, Response>(&mut stream).await.ok()
        })
        .await;
        let Ok(Some(Response::JoinAnswer { signature })) = answer else {
            return false;
        };
        let message = join_challenge_bytes(self.chain_id, &self.address(), &nonce);
        depan_crypto::Signature::from_bytes(&signature).is_ok_and(|signature| public_key.verify(&message, &signature).is_ok())
    }

    /// As a pool: check a node's registration, call it back at the address it
    /// claims, and if that works add this pool's signature and pass it on. A
    /// pool has no say beyond that: it must pass on any registration that holds
    /// up, which is why there is nothing here to configure.
    async fn attest_registration(&self, mut registration: NodeRegistration) -> bool {
        if !self.is_pool().await {
            return false;
        }
        if Registration::Node(registration.clone()).verify(self.chain_id).is_err() {
            return false;
        }
        registration.attest(&self.keypair, self.chain_id);
        let attested = Registration::Node(registration.clone());
        // Refused before calling anyone, if it was never going to work.
        if self.state.lock().await.registry.check(&attested, self.current_round(), self.clock.now()).is_err() {
            return false;
        }
        let Ok(public_key) = PublicKey::from_bytes(&registration.public_key) else {
            return false;
        };
        if !self.calls_back(&registration.socket_addr.to_string(), &public_key).await {
            return false;
        }
        self.submit_registration(attested).await
    }

    /// What identifies the list of pools as it stands: it changes whenever a
    /// pool joins or leaves.
    fn pool_list_fingerprint(registry: &NetworkRegistry) -> Hash256 {
        let mut bytes = Vec::new();
        for address in registry.pools().keys() {
            bytes.extend_from_slice(&address.0);
        }
        sha256(&bytes)
    }

    async fn is_pool(&self) -> bool {
        self.state.lock().await.registry.pools().contains_key(&self.address())
    }

    /// As a pool: approve a candidate if the chain says it may become one (see
    /// [`NetworkRegistry::check_pool_candidate`]) and it answers at the
    /// endpoint it claims. Nobody decides this by hand: every pool comes to
    /// the same answer from the same chain.
    ///
    /// A candidate gets one try a day, counted by each pool: a second request
    /// within [`POOL_REQUEST_INTERVAL_SECS`] is refused. Except when the list
    /// was full, or has changed since -- a candidate that lost a free place
    /// to another one can try again as soon as a place comes free.
    async fn approve_pool_request(&self, mut candidate: PoolRegistration) -> Option<PoolApproval> {
        if !self.is_pool().await || Registration::Pool(candidate.clone()).verify(self.chain_id).is_err() {
            return None;
        }
        let address = candidate.address()?;
        {
            let mut state = self.state.lock().await;
            let now = self.clock.now();
            let verdict = state.registry.check_pool_candidate(&candidate, self.current_round(), now);
            if verdict == Err(RegistryError::TooManyPools) {
                return None;
            }
            let pools = Self::pool_list_fingerprint(&state.registry);
            state
                .pool_requests
                .retain(|_, (asked, _)| asked.saturating_add(POOL_REQUEST_INTERVAL_SECS) > now);
            if let Some((_, asked_against)) = state.pool_requests.get(&address) {
                if *asked_against == pools {
                    return None;
                }
            }
            if state.pool_requests.len() >= MAX_POOL_REQUESTS && !state.pool_requests.contains_key(&address) {
                return None;
            }
            state.pool_requests.insert(address, (now, pools));
            verdict.ok()?;
        }
        let target = endpoint_address(&candidate.endpoint)?;
        let public_key = PublicKey::from_bytes(&candidate.public_key).ok()?;
        if !self.calls_back(&target, &public_key).await {
            return None;
        }
        // A pool keeps the blocks since the anchor before last: a candidate
        // that can't show it doesn't get this pool's approval.
        if !self.holds_pool_blocks(&target, &address).await {
            return None;
        }
        candidate.approvals.clear();
        candidate.approve(&self.keypair, self.chain_id);
        candidate.approvals.pop()
    }

    /// Whether the candidate pool at `target` holds the blocks a pool has to:
    /// ten random ones since the anchor before last, each with an item and
    /// its Merkle path (`docs/snapshot-ontwerp.md` §13.3).
    async fn holds_pool_blocks(&self, target: &str, candidate: &Address) -> bool {
        let (from, positions, seed, interval) = {
            let state = self.state.lock().await;
            let from = state.registry.governance().retention_start().map_or(0, |anchor| anchor.position);
            let positions = (state.committed as u64).saturating_sub(from);
            (from, positions, state.registry.seed(), self.current_round() / COMMITTEE_INTERVAL_ROUNDS)
        };
        if positions == 0 {
            return true;
        }
        for attempt in 0..10u64 {
            let Some((position, pick)) = storage_challenge(&seed, interval.wrapping_mul(16).wrapping_add(attempt), candidate, &self.address(), from, positions)
            else {
                return false;
            };
            let answer = timeout(STORAGE_CHALLENGE_TIMEOUT, async {
                let mut stream = TcpStream::connect(target).await.ok()?;
                write_message(&mut stream, &Request::StorageChallenge { position, pick }).await.ok()?;
                match read_message(&mut stream).await.ok()? {
                    Response::StorageProof(proof) => proof,
                    _ => None,
                }
            })
            .await
            .ok()
            .flatten();
            let Some(root) = Self::merkle_root_at(&self.state, self.storage.as_ref(), position).await else {
                return false;
            };
            if !answer.is_some_and(|proof| proof.position == position && proof.proves(&root, pick)) {
                return false;
            }
        }
        true
    }

    /// Sign the newest anchor, if this node is a genesis member that hasn't
    /// yet and the anchor block is final: see `docs/snapshot-ontwerp.md`
    /// §13.1. Returns whether it sent a signature.
    pub async fn sign_anchor_if_needed(&self) -> bool {
        let point = {
            let state = self.state.lock().await;
            let governance = state.registry.governance();
            let me = self.address();
            let Some(point) = governance.anchor_point else {
                return false;
            };
            let signer = governance.signers.iter().any(|(address, _)| *address == me);
            let signed = governance.anchor_signatures.iter().any(|(address, _)| *address == me);
            let pending = state
                .pending_registrations
                .values()
                .any(|r| matches!(r, Registration::AnchorSignature(s) if s.point == point) && r.address() == Some(me));
            let final_ = state.committed as u64 > point.position + MAX_REORG_DEPTH as u64 + 1;
            if !signer || signed || pending || !final_ {
                return false;
            }
            point
        };
        self.submit_registration(Registration::AnchorSignature(AnchorSignature::sign(&self.keypair, self.chain_id, point))).await
    }

    /// Tell the chain this node carries the updates in force again, if it
    /// waited for one and now does: see `docs/update-ontwerp.md` §7.
    pub async fn resume_if_waiting(&self) -> bool {
        let interval = self.current_round() / COMMITTEE_INTERVAL_ROUNDS;
        let updates = {
            let state = self.state.lock().await;
            let me = self.address();
            let governance = state.registry.governance();
            let active = governance.active_updates();
            let pending = state.pending_registrations.values().any(|r| matches!(r, Registration::Resume(_)) && r.address() == Some(me));
            if !governance.is_waiting(&me) || pending || !active.iter().all(|id| KNOWN_UPDATES.contains(id)) {
                return false;
            }
            active
        };
        self.submit_registration(Registration::Resume(Resume::sign(&self.keypair, self.chain_id, updates, interval))).await
    }

    /// Why this node has to stop, if the chain accepted an update this
    /// version doesn't know and its anchor has come: see
    /// `docs/update-ontwerp.md` §7.
    pub async fn unknown_update_due(&self) -> Option<String> {
        let state = self.state.lock().await;
        let (proposal, round) = state.registry.governance().unknown_accepted()?;
        (self.current_round() >= round).then(|| {
            format!(
                "Update {} (\"{}\") is aangenomen en geldt vanaf anker {}. Deze versie kent die regel niet. Installeer versie {} om verder te gaan.",
                proposal.id, proposal.title, proposal.activation_anchor, proposal.version
            )
        })
    }

    /// Record this node's owner's vote on proposal `id`. Only for a
    /// proposal this version carries: installing comes before voting.
    pub async fn set_vote(&self, id: u32, yes: bool) -> Result<(), String> {
        if !KNOWN_UPDATES.contains(&id) {
            return Err(format!("update {id} is niet geinstalleerd: installeer eerst de versie die het voorstel noemt"));
        }
        let votes = {
            let mut state = self.state.lock().await;
            let open = state.registry.governance().proposals.get(&id).is_some_and(|p| p.status == ProposalStatus::Open);
            if !open {
                return Err(format!("over update {id} wordt niet (meer) gestemd"));
            }
            state.my_votes.insert(id, yes);
            state.my_votes.clone()
        };
        if let Some(storage) = &self.storage {
            storage.write_votes(&votes).await.map_err(|err| err.to_string())?;
        }
        Ok(())
    }

    /// Read the owner's votes again from `votes.json`, where
    /// `depan-node vote` writes them while the node runs.
    pub async fn reload_votes(&self) {
        if let Some(storage) = &self.storage {
            let votes = storage.read_votes().await;
            self.state.lock().await.my_votes = votes;
        }
    }

    /// The update proposals on the chain, with this node's part in them: see
    /// `docs/update-ontwerp.md` §5.
    pub async fn updates(&self) -> Vec<UpdateOverview> {
        let state = self.state.lock().await;
        state
            .registry
            .governance()
            .proposals
            .values()
            .map(|p| UpdateOverview {
                id: p.proposal.id,
                title: p.proposal.title.clone(),
                version: p.proposal.version.clone(),
                commit: p.proposal.commit.clone(),
                rule: p.proposal.rule,
                status: format!("{:?}", p.status),
                activation_anchor: p.proposal.activation_anchor,
                activation_round: anchor_round(p.proposal.activation_anchor),
                closing_round: p.proposal.closing_round(),
                info: p.proposal.info.clone(),
                binaries: p
                    .proposal
                    .binaries
                    .iter()
                    .map(|(platform, hash)| UpdateBinary {
                        platform: platform.clone(),
                        sha256: hash.to_string(),
                    })
                    .collect(),
                installed: KNOWN_UPDATES.contains(&p.proposal.id),
                my_vote: state.my_votes.get(&p.proposal.id).copied(),
                decision: p.decision.as_ref().map(|d| UpdateTally {
                    active: d.active,
                    installed: d.installed,
                    yes: d.yes,
                    accepted: d.accepted,
                }),
            })
            .collect()
    }

    /// As a candidate: ask every pool on the list for its approval, and if that
    /// is enough, submit the registration. This node has to be listening at
    /// `endpoint` for them to reach it.
    pub async fn apply_as_pool(&self, endpoint: &str) -> Result<(), RegistryError> {
        let (mut candidate, pools) = {
            let state = self.state.lock().await;
            let candidate = PoolRegistration::sign(&self.keypair, self.chain_id, endpoint, self.clock.now());
            // What the pools would refuse anyway is said here, without asking
            // them: asking counts as this day's try.
            state.registry.check_pool_candidate(&candidate, self.current_round(), self.clock.now())?;
            let pools: Vec<String> = state.registry.pools().values().filter_map(|pool| endpoint_address(&pool.endpoint)).collect();
            (candidate, pools)
        };
        let mut asking = Vec::new();
        for target in pools {
            let request = Request::RequestPoolApproval(candidate.clone());
            asking.push(tokio::spawn(async move {
                let answer = timeout(POOL_TIMEOUT, async {
                    let mut stream = TcpStream::connect(target).await.ok()?;
                    write_message(&mut stream, &request).await.ok()?;
                    read_message::<_, Response>(&mut stream).await.ok()
                })
                .await;
                match answer {
                    Ok(Some(Response::PoolApproval(approval))) => approval,
                    _ => None,
                }
            }));
        }
        for handle in asking {
            if let Ok(Some(approval)) = handle.await {
                candidate.approvals.push(approval);
            }
        }
        let registration = Registration::Pool(candidate);
        self.state.lock().await.registry.check(&registration, self.current_round(), self.clock.now())?;
        self.submit_registration(registration).await;
        Ok(())
    }

    /// Try to get on the list, if this node still has to and hasn't tried yet
    /// this period. `None` if there was no reason to try, or else whether a pool
    /// took it on: it still needs a block, which is why this comes round again.
    pub async fn register_if_needed(&self) -> Option<bool> {
        let period = heartbeat_period(self.current_round());
        let listen_addr = self.public_addr()?;
        {
            let mut state = self.state.lock().await;
            if state.last_join_period == Some(period) || !state.registry.needs_registration(&self.address(), listen_addr) {
                return None;
            }
            state.last_join_period = Some(period);
        }
        Some(self.register_through_pool().await)
    }

    /// Ask the pools on the list, one at a time, until one takes this node's
    /// registration. The list comes from the chain, and starts out as just the
    /// genesis pool from the genesis file. Starts at a different pool per node,
    /// so they don't all end up at the first.
    pub async fn register_through_pool(&self) -> bool {
        let Some(listen_addr) = self.public_addr() else {
            return false;
        };
        let targets: Vec<String> = {
            let state = self.state.lock().await;
            state.registry.pools().values().filter_map(|pool| endpoint_address(&pool.endpoint)).collect()
        };
        if targets.is_empty() {
            return false;
        }
        let registration = NodeRegistration::sign(&self.keypair, self.chain_id, listen_addr, self.clock.now());
        let start = self.address().0[0] as usize;
        for index in 0..targets.len() {
            let target = &targets[(start + index) % targets.len()];
            let request = Request::RequestAttestation(registration.clone());
            let answer = timeout(POOL_TIMEOUT, async {
                let mut stream = TcpStream::connect(target).await.ok()?;
                write_message(&mut stream, &request).await.ok()?;
                read_message::<_, Response>(&mut stream).await.ok()
            })
            .await;
            if matches!(answer, Ok(Some(Response::RegistrationAck { accepted: true }))) {
                return true;
            }
        }
        false
    }

    /// Send this node's heartbeat for the current period, once, if it is on
    /// the list. Returns whether it sent one. The caller does this some way
    /// into a round, so the block of that round has reached everyone by the
    /// time they are asked whether they know the block this names.
    pub async fn send_heartbeat(&self) -> bool {
        let period = heartbeat_period(self.current_round());
        let heartbeat = {
            let mut state = self.state.lock().await;
            if state.last_heartbeat_period == Some(period) || state.registry.heartbeat_key(&self.address()).is_none() {
                return false;
            }
            state.last_heartbeat_period = Some(period);
            let (tip, root) = Self::tip_root(&mut state);
            // The proposals this version carries, with the owner's vote.
            let stands: Vec<Stand> = state
                .registry
                .governance()
                .proposals
                .values()
                .filter(|p| p.proposal.rule && KNOWN_UPDATES.contains(&p.proposal.id))
                .filter(|p| !matches!(p.status, ProposalStatus::Withdrawn | ProposalStatus::Rejected))
                .map(|p| Stand {
                    id: p.proposal.id,
                    vote: state.my_votes.get(&p.proposal.id).copied(),
                })
                .take(depan_core::MAX_STANDS)
                .collect();
            let archive = self.retention_rounds == u64::MAX && state.keeps_whole_chain;
            Heartbeat::sign_with(&self.keypair, self.chain_id, period, tip, root, archive, stands)
        };
        self.accept_heartbeat(heartbeat.clone()).await;
        // Only its witnesses in the committee of its interval count them.
        let interval = interval_of_period(period);
        let committee = Self::committee_of(&*self.state.lock().await, interval);
        let witnesses: Vec<(Address, PublicKey)> = committee
            .iter()
            .enumerate()
            .filter(|(index, _)| is_witness(interval, &self.address(), *index, committee.len()))
            .map(|(_, member)| member.clone())
            .collect();
        for (_, peer_addr) in self.member_socket_addrs(&witnesses).await {
            let heartbeat = heartbeat.clone();
            let state = Arc::clone(&self.state);
            tokio::spawn(async move {
                let Ok(mut stream) = TcpStream::connect(peer_addr).await else {
                    return;
                };
                if write_message(&mut stream, &Request::Heartbeat(heartbeat)).await.is_ok() {
                    if let Ok(Response::HeartbeatAck { tip, state_root, .. }) = read_message(&mut stream).await {
                        Self::compare_root(&mut *state.lock().await, &peer_addr.to_string(), tip, state_root);
                    }
                }
            });
        }
        true
    }

    /// The tip's hash and the state root after it, worked out once per tip.
    /// Before the first block the state can still change without the tip
    /// doing so (genesis credits), so then it is not kept.
    fn tip_root(state: &mut NodeState) -> (Hash256, Hash256) {
        let tip = state.chain.last().map(Block::hash).unwrap_or(Hash256::ZERO);
        if let Some((cached, root)) = state.root_cache {
            if cached == tip && tip != Hash256::ZERO {
                return (tip, root);
            }
        }
        let root = Self::fingerprint(state).root;
        state.root_cache = Some((tip, root));
        (tip, root)
    }

    /// Compare what `who` says the state root is after block `tip` with
    /// this node's, if this node's tip is that block too, and say so loudly
    /// when they differ: one of the two has the ledger or the rest of the
    /// state wrong, and its votes will stop counting. Whether they differed.
    fn compare_root(state: &mut NodeState, who: &str, tip: Hash256, root: Hash256) -> bool {
        if tip == Hash256::ZERO || state.chain.last().map(Block::hash) != Some(tip) {
            return false;
        }
        let (_, ours) = Self::tip_root(state);
        if ours == root {
            return false;
        }
        state.root_mismatches += 1;
        eprintln!(
            "depan-node: STATE ROOT MISMATCH at block {} ({tip}): {who} has {root}, this node has {ours}. \r
             One of the two has another state; compare with a third node.",
            state.committed
        );
        true
    }

    /// How often another node reported another state root at the same block
    /// since this node started: see [`Self::compare_root`].
    pub async fn root_mismatches(&self) -> u64 {
        self.state.lock().await.root_mismatches
    }

    /// Whether `member` is one of `node`'s witnesses on the committee of
    /// `interval`: see [`depan_core::HEARTBEAT_WITNESSES`].
    fn witnesses(state: &NodeState, interval: u64, member: &Address, node: &Address) -> bool {
        let committee = Self::committee_of(state, interval);
        committee
            .iter()
            .position(|(address, _)| address == member)
            .is_some_and(|index| is_witness(interval, node, index, committee.len()))
    }

    /// Note a heartbeat, if this node is on the committee it was meant for and
    /// it checks out: from somebody on the list, for about now, naming a
    /// block this node knows. Somebody following another chain, or none, isn't
    /// taking part in this one.
    async fn accept_heartbeat(&self, heartbeat: Heartbeat) -> bool {
        let current = heartbeat_period(self.current_round());
        if heartbeat.period.saturating_add(1) < current || heartbeat.period > current.saturating_add(1) {
            return false;
        }
        let interval = interval_of_period(heartbeat.period);
        let key = {
            let state = self.state.lock().await;
            // Only its witnesses count it, so nobody else checks it.
            if !Self::witnesses(&state, interval, &self.address(), &heartbeat.sender) {
                return false;
            }
            state.registry.heartbeat_key(&heartbeat.sender)
        };
        let Some(key) = key else {
            return false;
        };
        // The expensive part, done before taking the lock, as for payments.
        if heartbeat.verify(self.chain_id, &key).is_err() {
            return false;
        }

        let mut state = self.state.lock().await;
        // A node without the updates whose rules hold now isn't following
        // this chain: see `docs/update-ontwerp.md` §7.
        let active = state.registry.governance().active_updates();
        if !active.iter().all(|id| heartbeat.stands.iter().any(|stand| stand.id == *id)) {
            return false;
        }
        Self::compare_root(&mut state, &heartbeat.sender.to_string(), heartbeat.last_block, heartbeat.state_root);
        let known = if heartbeat.last_block == Hash256::ZERO {
            state.committed <= CHAIN_TAIL_BLOCKS
        } else {
            state.chain.iter().any(|block| block.hash() == heartbeat.last_block)
        };
        if !known {
            return false;
        }
        let new_interval = !state.heartbeats.contains_key(&interval);
        state.heartbeats.retain(|logged, _| logged.saturating_add(2) > interval);
        state.stands.retain(|logged, _| logged.saturating_add(2) > interval);
        state.stands.entry(interval).or_default().insert(heartbeat.sender, heartbeat.stands.clone());
        state.storage_proofs.retain(|logged, _| logged.saturating_add(2) > interval);
        state.challenged.retain(|logged, _| logged.saturating_add(2) > interval);
        // An archive node, or a pool, is asked once an interval to show it
        // keeps what it should: see `docs/snapshot-ontwerp.md` §13.3-13.4.
        let is_pool = state.registry.pools().contains_key(&heartbeat.sender);
        if (heartbeat.archive || is_pool) && state.challenged.entry(interval).or_default().insert(heartbeat.sender) {
            let from = if heartbeat.archive {
                0
            } else {
                state.registry.governance().retention_start().map_or(0, |anchor| anchor.position)
            };
            let positions = (state.committed as u64).saturating_sub(from);
            let seed = state.registry.seed();
            let kind = if heartbeat.archive { STORED_EVERYTHING } else { STORED_SINCE_ANCHOR };
            match storage_challenge(&seed, interval, &heartbeat.sender, &self.address(), from, positions) {
                Some((position, pick)) => self.spawn_storage_check(heartbeat.sender, key.clone(), interval, position, pick, kind),
                // No block to keep yet: nothing to show.
                None => {
                    state.storage_proofs.entry(interval).or_default().insert(heartbeat.sender, kind);
                    if let Some(storage) = &self.storage {
                        if let Err(err) = storage.append_storage_proof(interval, heartbeat.sender, kind).await {
                            eprintln!("depan-node: saving a storage proof failed: {err}");
                        }
                    }
                }
            }
        }
        let seen = state.heartbeats.entry(interval).or_default().entry(heartbeat.sender).or_insert(0);
        let bit = period_bit(heartbeat.period);
        if *seen & bit != 0 {
            return true;
        }
        *seen |= bit;
        if let Some(storage) = &self.storage {
            // Failing here costs at most part of a report after a restart,
            // which is no reason to turn away a good heartbeat.
            if let Err(err) = storage.append_heartbeat(interval, heartbeat.period, heartbeat.sender).await {
                eprintln!("depan-node: saving a heartbeat failed: {err}");
            }
            if new_interval {
                if let Err(err) = storage.prune_heartbeats(interval.saturating_sub(1)).await {
                    eprintln!("depan-node: deleting old heartbeats failed: {err}");
                }
            }
        }
        true
    }

    /// The Merkle root of the block at `position`, from `headers.log` or, for
    /// a node without storage, from memory.
    async fn merkle_root_at(state: &Mutex<NodeState>, storage: Option<&Storage>, position: u64) -> Option<Hash256> {
        {
            let state = state.lock().await;
            if position >= state.committed as u64 {
                return None;
            }
            if state.keeps_roots {
                return state.roots.get(position as usize).copied();
            }
        }
        let header = storage?.header_at(position as usize).await.ok()??;
        Some(Hash256::from_bytes(header.merkle_root))
    }

    /// Ask `node` to show it stores the block at `position`, and note it for
    /// this interval's report if it does: see `docs/snapshot-ontwerp.md`
    /// §13.4. In the background, with [`STORAGE_CHALLENGE_TIMEOUT`] to
    /// answer: a node that has the block reads it in milliseconds.
    fn spawn_storage_check(&self, node: Address, key: PublicKey, interval: u64, position: u64, pick: u64, kind: u8) {
        let state = Arc::clone(&self.state);
        let storage = self.storage.clone();
        let peers = Arc::clone(&self.peer_announcements);
        let seeds = self.seed_snapshot();
        tokio::spawn(async move {
            let listed = state.lock().await.registry.nodes().get(&node).map(|entry| entry.socket_addr);
            let announced = peers.lock().await.get(&node).map(|announcement| announcement.socket_addr);
            let Some(peer_addr) = announced.or(listed).or_else(|| seeds.get(&node).copied()) else {
                return;
            };
            let _ = key;
            let answer = timeout(STORAGE_CHALLENGE_TIMEOUT, async {
                let mut stream = TcpStream::connect(peer_addr).await.ok()?;
                write_message(&mut stream, &Request::StorageChallenge { position, pick }).await.ok()?;
                match read_message(&mut stream).await.ok()? {
                    Response::StorageProof(proof) => proof,
                    _ => None,
                }
            })
            .await
            .ok()
            .flatten();
            let Some(proof) = answer else {
                return;
            };
            let Some(root) = Self::merkle_root_at(&state, storage.as_ref(), position).await else {
                return;
            };
            if proof.position == position && proof.proves(&root, pick) {
                {
                    let mut state = state.lock().await;
                    let proofs = state.storage_proofs.entry(interval).or_default();
                    let best = proofs.get(&node).copied().unwrap_or(0).max(kind);
                    proofs.insert(node, best);
                }
                // On disk too: the interval may be over before the block that
                // reports on it, and a restart in between would lose it.
                if let Some(storage) = &storage {
                    if let Err(err) = storage.append_storage_proof(interval, node, kind).await {
                        eprintln!("depan-node: saving a storage proof failed: {err}");
                    }
                }
            }
        });
    }

    /// The answer to a [`Request::StorageChallenge`]: item `pick` of the
    /// block at `position`, with its Merkle path, if this node has the block.
    pub async fn storage_proof(&self, position: u64, pick: u64) -> Option<StorageProof> {
        let block = self.block_at(position).await?;
        let items: Vec<StorageItem> = block
            .transactions
            .iter()
            .cloned()
            .map(StorageItem::Transaction)
            .chain(block.registrations.iter().cloned().map(StorageItem::Registration))
            .chain(block.reports.iter().cloned().map(StorageItem::Report))
            .collect();
        let leaves: Vec<Hash256> = items.iter().map(StorageItem::hash).collect();
        let count = items.len() as u64;
        let index = challenged_item(pick, count);
        let path = merkle_path(&leaves, index as usize);
        Some(StorageProof {
            position,
            item: items.into_iter().nth(index as usize)?,
            index,
            count,
            path,
        })
    }

    /// What this node saw during an interval that has ended, signed, if it was
    /// on that interval's committee and was there to see it. Without a single
    /// heartbeat on record it wasn't: saying nobody showed up would be a claim.
    pub async fn attendance_report(&self, interval: u64) -> Option<AttendanceReport> {
        if interval >= self.current_round() / COMMITTEE_INTERVAL_ROUNDS {
            return None;
        }
        let (measured, incomplete, stored, votes) = {
            let state = self.state.lock().await;
            if !Self::committee_of(&state, interval).iter().any(|(address, _)| *address == self.address()) {
                return None;
            }
            let heartbeats = state.heartbeats.get(&interval)?;
            let committee = Self::committee_of(&state, interval);
            let index = committee.iter().position(|(address, _)| *address == self.address())?;
            let measured = state.registry.participants(interval);
            // Whom this member witnessed, in that order.
            let measured = witnessed_by(interval, &measured, index, committee.len());
            let stored: BTreeMap<Address, u8> = state
                .storage_proofs
                .get(&interval)
                .map(|proofs| proofs.iter().filter(|(address, _)| measured.binary_search(address).is_ok()).map(|(a, k)| (*a, *k)).collect())
                .unwrap_or_default();
            let stands = state.stands.get(&interval);
            let votes: Vec<(u32, BTreeMap<Address, (bool, bool)>)> = state
                .registry
                .governance()
                .proposals
                .values()
                .filter(|p| p.status == ProposalStatus::Open && p.proposal.counts_interval(interval))
                .map(|p| {
                    let id = p.proposal.id;
                    let per_node = measured
                        .iter()
                        .filter_map(|address| {
                            let stand = stands?.get(address)?.iter().find(|stand| stand.id == id)?;
                            Some((*address, (true, stand.vote == Some(true))))
                        })
                        .collect();
                    (id, per_node)
                })
                .collect();
            let incomplete: Vec<(Address, u16)> = measured
                .iter()
                .map(|address| (*address, heartbeats.get(address).copied().unwrap_or(0)))
                .filter(|(_, seen)| *seen != FULL_ATTENDANCE)
                .collect();
            (measured, incomplete, stored, votes)
        };
        let report = AttendanceReport::sign_with(&self.keypair, self.chain_id, interval, &measured, &incomplete, &stored, &votes);
        (report.size() <= MAX_REPORT_BYTES).then_some(report)
    }

    /// Ask around for the reports on an interval that ended: this node's own
    /// and those of the rest of its committee, in the committee's order. All
    /// that came back, up to what a block may hold: the more reports, the less
    /// one member that missed part of the hour weighs (see
    /// [`Self::read_attendance`]).
    async fn gather_reports(&self, interval: u64, reporters: &[(Address, PublicKey)]) -> Vec<AttendanceReport> {
        let mut pending = Vec::new();
        for (_, peer_addr) in self.member_socket_addrs(reporters).await {
            pending.push(tokio::spawn(async move {
                timeout(REPORT_TIMEOUT, async {
                    let mut stream = TcpStream::connect(peer_addr).await.ok()?;
                    write_message(&mut stream, &Request::GetAttendanceReport { interval }).await.ok()?;
                    match read_message(&mut stream).await.ok()? {
                        Response::AttendanceReport(report) => report,
                        _ => None,
                    }
                })
                .await
                .ok()
                .flatten()
            }));
        }
        let mut received: Vec<AttendanceReport> = self.attendance_report(interval).await.into_iter().collect();
        for handle in pending {
            if let Ok(Some(report)) = handle.await {
                received.push(report);
            }
        }

        let mut reports = Vec::new();
        for (member, key) in reporters {
            let report = received.iter().find(|report| report.member == *member && report.interval == interval);
            if let Some(report) = report.filter(|report| report.verify(self.chain_id, key).is_ok()) {
                reports.push(report.clone());
            }
        }
        reports.truncate(MAX_BLOCK_REPORTS);
        reports
    }

    /// Verify (proposer is a known, not-excluded validator, signatures,
    /// Merkle root, ordering) and commit a block, whether it arrived via a
    /// live [`Request::AnnounceBlock`] or was fetched while catching up in
    /// [`Self::sync_with_peers`]. The proposer's public key is looked up
    /// in this node's own validator registry by `block.proposer()` rather
    /// than trusted from whatever the peer sent -- see the doc comment on
    /// [`crate::protocol::Request::AnnounceBlock`].
    ///
    /// Also where the two provable faults get detected: a block that
    /// fails verification, or a second, different block for a round this
    /// node already has one for from the same proposer (equivocation).
    /// Either records a [`Fault`] and broadcasts it to peers so the whole
    /// network converges on excluding the offender, not just whichever
    /// node happened to witness it -- see [`Self::broadcast_fault`].
    ///
    /// Beyond valid-in-itself, a block also has to be *legitimate for this
    /// chain* -- see [`Self::placement`]: not from a round that hasn't
    /// happened, building on this node's actual tip, and proposed by
    /// someone who could really have been up for that round. None of that
    /// is a [`Fault`] (it depends on this node's own state and clock, which
    /// an honest peer can legitimately disagree about), so a block that
    /// fails it is simply not applied.
    ///
    /// Two different, both-honest proposers can each produce a valid block
    /// for the same round (a slow primary racing its own fallback). Which
    /// one wins is decided by rank in that round's deterministic proposer
    /// order, not by arrival order: if the competing block outranks the
    /// tip, the tip is undone ([`Self::rollback_tip`]) and replaced, so
    /// nodes that heard the two blocks in opposite orders still converge on
    /// the same chain. No reputation consequence for either side.
    async fn apply_block(&self, block: Block) -> bool {
        let proposer = block.proposer();
        // Whether this block can be evidence against its proposer at all: one
        // of a chain started over under this id cannot, see
        // [`stamped_since_genesis`].
        let of_this_chain = stamped_since_genesis(self.genesis_time, &block);
        let (result, fault) = {
            let mut state = self.state.lock().await;

            if block.header.chain_id != self.chain_id {
                // Honestly proposed on another network, or replayed from
                // one. Either way it isn't this chain's business, and
                // treating it as an invalid block would let anyone get a
                // validator excluded here by replaying its work from there.
                return false;
            }
            // No check against this node's own record of faults here. That
            // record is local -- a fault reaches some nodes and not others --
            // and whether a block is applied has to be the same answer on
            // every node, or they part ways. A node with proof against a
            // proposer refuses to vote for its blocks (see
            // [`Self::vote_with_proofs`]); that is where exclusion works, and
            // a block that still gets certified is the network's.
            let Some(proposer_public_key) = state.registry.key_of(&proposer) else {
                return false;
            };
            let proposer_public_key = &proposer_public_key;
            if state.chain.iter().any(|b| b.hash() == block.hash()) {
                return false; // already on our chain -- a relay of one we have
            }

            // Equivocation looks at blocks we're holding as candidates too:
            // a proposer that signed two blocks for one round has done so
            // whether or not either of them made it onto our chain.
            if let Some(existing) = state
                .chain
                .iter()
                .chain(state.candidates.values())
                .find(|b| b.header.height == block.header.height && b.proposer() == proposer && b.hash() != block.hash())
                .cloned()
            {
                let existing = &existing;
                let fault = Fault::Equivocation {
                    block_a: existing.clone(),
                    block_b: block.clone(),
                };
                // Only evidence that actually holds up is recorded, and
                // only that is passed on: a forged second block "from" this
                // proposer isn't equivocation, and relaying it would just
                // hand an attacker a way to make every node do work.
                let verdict = fault.verify(proposer_public_key, &state.ledger);
                match verdict {
                    Ok(offender) if of_this_chain => {
                        state.reputation.record_fault(offender, FaultKind::Equivocation);
                        self.persist_reputation(&state).await;
                        (false, Some(fault))
                    }
                    _ => (false, None),
                }
            } else if block.header.height > self.current_round().saturating_add(1) {
                // A round that hasn't happened yet (one round of slack for
                // clock skew at a boundary). Not misbehaviour we can prove,
                // just not something to act on.
                return false;
            } else {
                let well_formed = block.verify(proposer_public_key, &state.ledger).is_ok();
                if !well_formed {
                    // Not every invalid block is the named proposer's
                    // fault: one whose signature was forged in its name
                    // proves nothing about it, and neither does one this
                    // node simply hasn't got a sender key for.
                    // `Fault::verify` accepts neither as evidence.
                    // Nor does an old one, judged by rules newer than it:
                    // see [`Self::judged_by_todays_rules`].
                    let fault = Fault::InvalidBlock(block.clone());
                    let verdict = fault.verify(proposer_public_key, &state.ledger);
                    let judgeable = Self::judged_by_todays_rules(&state, self.current_round(), &block);
                    match verdict {
                        Ok(offender) if of_this_chain && judgeable => {
                            state.reputation.record_fault(offender, FaultKind::InvalidBlock);
                            self.persist_reputation(&state).await;
                            (false, Some(fault))
                        }
                        _ => (false, None),
                    }
                } else if !Self::committee_at_parent(&state, &block).is_none_or(|committee| Self::is_certified(&mut state, &block, &committee)) {
                    // Well-formed, but only its proposer says it belongs:
                    // without a quorum of validators certifying it, it is
                    // a proposal, not the network's block for that round.
                    // Not a fault -- a proposer that simply couldn't
                    // gather enough votes has done nothing wrong -- so
                    // it's dropped, not held against anyone.
                    (false, None)
                } else if self.extends_tip(&state, &block) {
                    self.commit_and_record(&mut state, block).await;
                    // A block that arrived before its parent may now fit.
                    (true, None)
                } else {
                    // Some other branch, or one whose earlier blocks
                    // haven't arrived yet. Hold on to it and see whether
                    // what we can now assemble beats what we're on.
                    state.candidates.insert(block.hash(), block);
                    let switched = self.try_reorg(&mut state).await;
                    self.prune_candidates(&mut state);
                    (switched, None)
                }
            }
        };

        if let Some(fault) = fault {
            self.put_on_record(&fault).await;
            self.broadcast_fault(fault).await;
        }
        result
    }


    /// Decide whether to certify a block a proposer is asking about, and
    /// if so return this node's signed vote (see [`BlockVote`]).
    ///
    /// The conditions are deliberately the same ones this node would
    /// apply to a block that had already been committed elsewhere: right
    /// network, known and not-excluded proposer, eligible for that round
    /// in that slot, structurally valid, and sitting directly on top of
    /// *this node's own* tip. That last one is what gives a certificate
    /// its meaning -- a quorum of votes says two thirds of validators saw
    /// this block extend the same history, not merely that its proposer
    /// signed it.
    ///
    /// On top of that, one vote per turn -- one proposer's place in a
    /// round's order -- remembered across restarts (see [`VoteRecord`]).
    /// That is the rule that actually makes two conflicting certified
    /// blocks impossible rather than merely unlikely: two quorums always
    /// overlap, so a second certificate needs a member to have voted
    /// twice -- which no honest node will do, crash or no crash.
    ///
    /// A member that voted in an earlier turn of the round, or for a block
    /// a few rounds back that this one skips, votes again only with a
    /// [`SkipProof`] for each of those turns: proof that their block can no
    /// longer be certified. Without it the answer is
    /// [`VoteAnswer::NeedProofs`], naming the turns. That is what lets a
    /// round whose votes split still end in a block, where one vote per
    /// round left it, and the next few, empty.
    ///
    /// A refusal is never an accusation. Most are simply "not from where
    /// I stand": a node that is behind, or one that already voted this
    /// turn.
    pub async fn vote_on_block(&self, block: &Block) -> Option<BlockVote> {
        match self.vote_with_proofs(block, &[]).await {
            VoteAnswer::Vote(vote) => Some(vote),
            VoteAnswer::NeedProofs(_) | VoteAnswer::Refused => None,
        }
    }

    /// [`Self::vote_on_block`], with proofs for the turns this node voted in
    /// before.
    async fn vote_with_proofs(&self, block: &Block, proofs: &[SkipProof]) -> VoteAnswer {
        if block.header.chain_id != self.chain_id {
            return VoteAnswer::Refused;
        }
        if !self.belongs_to_the_round_in_progress(block) {
            return VoteAnswer::Refused;
        }
        let (record, seal) = {
            let mut state = self.state.lock().await;
            let proposer = block.proposer();
            if state.reputation.is_excluded(&proposer) || state.registry.is_penalised(&proposer) {
                return VoteAnswer::Refused;
            }
            let Some(proposer_public_key) = state.registry.key_of(&proposer) else {
                return VoteAnswer::Refused;
            };
            if !self.extends_tip(&state, block) {
                return VoteAnswer::Refused;
            }
            // Only a member's vote counts, so nobody else has a vote to give --
            // except a genesis member's, for a block that needs their approval.
            let committee = Self::committee_for(&state, block.header.height);
            if !committee.iter().any(|(a, _)| *a == self.address()) {
                let genesis_member = state.registry.genesis_members().iter().any(|(a, _)| *a == self.address());
                if !genesis_member || !Self::certificate_rule(&state, block, &committee).genesis {
                    return VoteAnswer::Refused;
                }
            }
            if block.verify(&proposer_public_key, &state.registry.payment_keys(&state.ledger)).is_err() {
                return VoteAnswer::Refused;
            }
            if !state.registry.reveal_is_right(&proposer, block.header.height / COMMITTEE_INTERVAL_ROUNDS, block.header.seed_reveal.as_ref()) {
                return VoteAnswer::Refused;
            }
            let Some(rank) = Self::rank_at_tip(&state, block) else {
                return VoteAnswer::Refused;
            };
            // The block extends the tip, so what the vote vouches for is the
            // state here and now: see [`BlockVote::sign_sealed`].
            let seal = Some(Self::tip_root(&mut state).1);

            let hash = block.hash();
            let turn = Turn {
                round: block.header.height,
                rank: rank as u32,
                parent: Hash256::from_bytes(block.header.parent_hash),
            };
            if state.votes.skips.contains(&turn) {
                return VoteAnswer::Refused; // promised not to
            }
            if state.votes.votes.iter().any(|v| v.turn.round > turn.round) {
                return VoteAnswer::Refused;
            }
            // Re-asked about the very same block: answering again is safe
            // (it's one vote either way) and makes a retried or relayed
            // request work.
            if let Some(earlier) = state.votes.votes.iter().find(|v| v.turn == turn) {
                if earlier.block_hash != hash {
                    return VoteAnswer::Refused;
                }
                return VoteAnswer::Vote(BlockVote::sign_sealed(&self.keypair, hash, seal));
            }

            // Every other vote still standing needs proof that its block is
            // dead: one in this same round, or one in a recent round that this
            // block skips while that one could still come out and replace it
            // (the earlier round wins, see [`Self::beats`]). Such a block may
            // be certified and held back, and certifying this one too would
            // let its release take back a payment everyone had already seen.
            let tip_round = state.chain.last().map(|tip| tip.header.height);
            let mut missing = Vec::new();
            for earlier in &state.votes.votes {
                let standing = if earlier.turn.round == turn.round {
                    true
                } else {
                    let skips_it = turn.parent != earlier.block_hash && tip_round.is_none_or(|round| round < earlier.turn.round);
                    skips_it && turn.round <= earlier.turn.round + VOTE_LOCK_ROUNDS
                };
                if standing && !proofs.iter().any(|proof| proof.turn == earlier.turn && Self::proof_holds(&state, self.chain_id, proof)) {
                    missing.push(earlier.turn);
                }
            }
            if !missing.is_empty() {
                return VoteAnswer::NeedProofs(missing);
            }

            let votes = &mut state.votes;
            votes.votes.retain(|v| v.turn.round == turn.round);
            votes.votes.push(CastVote { turn, block_hash: hash });
            votes.skips.retain(|skip| skip.round + VOTE_LOCK_ROUNDS + 2 >= turn.round);
            (votes.clone(), seal)
        };

        // Durable before it leaves the node: a vote the proposer received
        // but this node forgot is exactly how a restart ends up signing a
        // competing block for the same turn.
        if let Some(storage) = &self.storage {
            if storage.save_vote(&record).await.is_err() {
                return VoteAnswer::Refused;
            }
        }
        VoteAnswer::Vote(BlockVote::sign_sealed(&self.keypair, block.hash(), seal))
    }

    /// Whether `proof` shows its turn can't produce a block: enough members of
    /// that round's committee said they didn't vote in it. How many is enough
    /// depends on how long the chain had been silent at the turn's parent, so
    /// that parent has to be one this node still holds.
    fn proof_holds(state: &NodeState, chain_id: ChainId, proof: &SkipProof) -> bool {
        let parent_round = if proof.turn.parent == Hash256::ZERO {
            0
        } else {
            match state.chain.iter().rev().find(|b| b.hash() == proof.turn.parent) {
                Some(parent) => parent.header.height,
                None => return false,
            }
        };
        let silent_rounds = proof.turn.round.saturating_sub(parent_round);
        let committee = Self::committee_for(state, proof.turn.round);
        proof.holds(chain_id, &committee, skips_needed(committee.len(), silent_rounds))
    }

    /// Sign that this node did not vote in `turns` and won't: see
    /// [`crate::skip`]. Leaves out a turn it did vote in, and one that is
    /// still under way, so nobody can talk it out of a turn before it had
    /// the chance to happen.
    pub async fn skip_statements(&self, turns: Vec<Turn>) -> Vec<SkipStatement> {
        let round_now = self.current_round();
        let slot_now = self.current_slot() as u64;
        let (statements, record) = {
            let mut state = self.state.lock().await;
            let mut statements = Vec::new();
            for turn in turns.into_iter().take(MAX_TURNS_PER_REQUEST) {
                let over = turn.round < round_now || (turn.round == round_now && u64::from(turn.rank) < slot_now);
                if !over || state.votes.votes.iter().any(|v| v.turn == turn) {
                    continue;
                }
                if !state.votes.skips.contains(&turn) {
                    state.votes.skips.push(turn);
                }
                statements.push(SkipStatement::sign(&self.keypair, self.chain_id, turn));
            }
            (statements, state.votes.clone())
        };
        if statements.is_empty() {
            return statements;
        }
        // Durable first, like a vote: forgetting a promise is how a restart
        // ends up voting in a turn it said it wouldn't.
        if let Some(storage) = &self.storage {
            if storage.save_vote(&record).await.is_err() {
                return Vec::new();
            }
        }
        statements
    }

    /// Whether `block` claims the round this node's clock says is
    /// happening (one round of slack at either edge for skew), and
    /// carries a timestamp that belongs to that round.
    ///
    /// Only certification uses this, never [`Self::apply_block`]: a block
    /// fetched while syncing is old by definition, and refusing those
    /// would make catching up impossible. What it stops is a block for an
    /// old round being *minted* now.
    ///
    /// That matters because a validator will otherwise happily certify a
    /// block for any elapsed round, as long as it extends their tip. When
    /// a stretch of rounds went idle -- nothing pending, so nothing
    /// proposed, and the schedule's emission for them forfeited -- a
    /// proposer holding a handful of transactions could walk the tip
    /// through those rounds one block at a time and claim a
    /// distribution for each hour of them. Requiring the round to be the live
    /// one means the only hour anyone can ever be paid for is the one that
    /// just ended, so an idle stretch stays unpaid for good.
    fn belongs_to_the_round_in_progress(&self, block: &Block) -> bool {
        let round = self.current_round();
        let height = block.header.height;
        if height != round && height != round.saturating_add(1) {
            return false;
        }
        // The timestamp isn't what closes the hole above -- the height
        // is -- but a header that claims one round and is stamped in
        // another is not one to put a signature on.
        let round_secs = ROUND_DURATION.as_secs();
        let start = self.genesis_time.saturating_add(height.saturating_mul(round_secs));
        block.header.timestamp + round_secs >= start && block.header.timestamp <= start + 2 * round_secs
    }

    /// Ask one peer to certify a block. A peer that refuses, is
    /// unreachable, or is slow simply doesn't contribute a vote -- see
    /// [`Self::vote_on_block`] for why a refusal isn't treated as
    /// misbehaviour.
    ///
    /// With `proofs`, the block goes whole: it is the second time this member
    /// is asked, so it has already said what it holds.
    async fn request_vote(
        pool: &crate::pool::ConnectionPool,
        peer_addr: SocketAddr,
        block: Block,
        proofs: Vec<SkipProof>,
    ) -> Result<VoteAnswer, NetworkError> {
        fn answer(response: Response) -> Result<VoteAnswer, NetworkError> {
            match response {
                Response::Vote(Some(vote)) => Ok(VoteAnswer::Vote(vote)),
                Response::Vote(None) => Ok(VoteAnswer::Refused),
                Response::NeedSkipProofs(turns) => Ok(VoteAnswer::NeedProofs(turns)),
                _ => Err(NetworkError::UnexpectedResponse),
            }
        }
        let attempt = async {
            if !proofs.is_empty() {
                return answer(pool.exchange(peer_addr, &Request::VoteWithProofs(block, proofs), BLOCK_VOTE_TIMEOUT).await?);
            }
            match pool.exchange(peer_addr, &Request::VoteOnBlock(block.to_compact()), BLOCK_VOTE_TIMEOUT).await? {
                // It doesn't hold everything in the block, so send it whole.
                Response::NeedWholeBlock => {
                    answer(pool.exchange(peer_addr, &Request::VoteOnWholeBlock(block), BLOCK_VOTE_TIMEOUT).await?)
                }
                response => answer(response),
            }
        };
        timeout(BLOCK_VOTE_TIMEOUT, attempt).await.map_err(|_| NetworkError::Timeout)?
    }

    /// Ask `members` for their votes on `block` at once, and stop
    /// [`VOTE_GRACE`] after `votes` certify it. Returns whether they do, and
    /// the members that want proofs for earlier turns first.
    ///
    /// Not the moment the quorum is there: every vote in a block earns its
    /// member a share of the fees and counts for its uptime, so stopping at
    /// the threshold would hand those to whoever happens to be closest to the
    /// proposer. Nor waiting for the slowest member: that kept a block
    /// unsettled into the next proposer's turn.
    #[allow(clippy::too_many_arguments)]
    async fn collect_votes(
        pool: &Arc<crate::pool::ConnectionPool>,
        block: &Block,
        members: Vec<(Address, SocketAddr)>,
        proofs: Vec<SkipProof>,
        votes: &mut Vec<BlockVote>,
        committee: &[(Address, PublicKey)],
        needed: usize,
        genesis: &[(Address, PublicKey)],
        seal: Option<Hash256>,
    ) -> (bool, Vec<((Address, SocketAddr), Vec<Turn>)>) {
        let certified = |votes: &Vec<BlockVote>| {
            let mut candidate = block.clone();
            candidate.votes = votes.clone();
            Self::settle_certificate(&mut candidate, committee, needed, genesis, seal)
        };
        if votes.len() >= needed && certified(votes) {
            return (true, Vec::new());
        }
        let mut asking = tokio::task::JoinSet::new();
        for member in members {
            let (block, proofs, pool) = (block.clone(), proofs.clone(), Arc::clone(pool));
            asking.spawn(async move { (member, Self::request_vote(&pool, member.1, block, proofs).await) });
        }
        let mut waiting = Vec::new();
        let mut deadline: Option<tokio::time::Instant> = None;
        // Dropping `asking` early cancels whoever hasn't answered yet.
        loop {
            let next = match deadline {
                None => asking.join_next().await,
                Some(deadline) => match tokio::time::timeout_at(deadline, asking.join_next()).await {
                    Ok(next) => next,
                    Err(_) => break,
                },
            };
            let Some(joined) = next else {
                break;
            };
            let Ok((member, answer)) = joined else {
                continue;
            };
            match answer {
                Ok(VoteAnswer::Vote(vote)) => {
                    votes.push(vote);
                    if deadline.is_none() && votes.len() >= needed && certified(votes) {
                        deadline = Some(tokio::time::Instant::now() + VOTE_GRACE);
                    }
                }
                Ok(VoteAnswer::NeedProofs(turns)) => waiting.push((member, turns)),
                Ok(VoteAnswer::Refused) | Err(_) => {}
            }
        }
        (deadline.is_some(), waiting)
    }

    /// Keep the votes that make `block`'s certificate and say whether they
    /// do: `needed` of `committee`, and with `genesis` not empty a majority
    /// of those as well (see [`Self::certificate_rule`]). Left as it was if
    /// they don't.
    fn settle_certificate(
        block: &mut Block,
        committee: &[(Address, PublicKey)],
        needed: usize,
        genesis: &[(Address, PublicKey)],
        seal: Option<Hash256>,
    ) -> bool {
        if genesis.is_empty() {
            return block.trim_certificate_sealed_to(committee, needed, seal);
        }
        if block.valid_votes_sealed(committee, seal).len() < needed || block.valid_votes_sealed(genesis, seal).len() <= genesis.len() / 2 {
            return false;
        }
        let mut voters = committee.to_vec();
        voters.extend(genesis.iter().filter(|(address, _)| !committee.iter().any(|(member, _)| member == address)).cloned());
        block.trim_certificate_sealed_to(&voters, 0, seal)
    }

    /// Ask `members` -- and this node itself -- to sign that they skipped
    /// `turns`, and put what comes back together into one proof per turn.
    /// A proof that falls short is passed on anyway: whoever checks it
    /// decides.
    async fn gather_skip_proofs(&self, members: &[(Address, SocketAddr)], turns: &[Turn]) -> Vec<SkipProof> {
        let mut statements = self.skip_statements(turns.to_vec()).await;
        let mut asking = tokio::task::JoinSet::new();
        for (_, peer_addr) in members {
            let (peer_addr, request) = (*peer_addr, Request::SkipStatements(turns.to_vec()));
            asking.spawn(async move {
                let attempt = async {
                    let mut stream = TcpStream::connect(peer_addr).await?;
                    write_message(&mut stream, &request).await?;
                    match read_message(&mut stream).await? {
                        Response::Skips(statements) => Ok(statements),
                        _ => Err(NetworkError::UnexpectedResponse),
                    }
                };
                timeout(BLOCK_VOTE_TIMEOUT, attempt).await.map_err(|_| NetworkError::Timeout)?
            });
        }
        while let Some(joined) = asking.join_next().await {
            if let Ok(Ok(answer)) = joined {
                statements.extend(answer.into_iter().take(MAX_TURNS_PER_REQUEST));
            }
        }
        turns
            .iter()
            .map(|turn| SkipProof {
                turn: *turn,
                statements: statements.iter().filter(|s| s.turn == *turn).cloned().collect(),
            })
            .collect()
    }

    /// Where to reach each of `members` other than this node: as gossip last
    /// had it, or else as listed or configured.
    async fn member_socket_addrs(&self, members: &[(Address, PublicKey)]) -> Vec<(Address, SocketAddr)> {
        let seeds = self.seed_snapshot();
        let mut found: HashMap<Address, SocketAddr> = HashMap::new();
        {
            let state = self.state.lock().await;
            for (address, _) in members {
                let listed = state.registry.nodes().get(address).map(|entry| entry.socket_addr);
                if let Some(socket_addr) = listed.or_else(|| seeds.get(address).copied()) {
                    found.insert(*address, socket_addr);
                }
            }
        }
        for (address, announcement) in self.peer_announcements.lock().await.iter() {
            if members.iter().any(|(member, _)| member == address) {
                found.insert(*address, announcement.socket_addr);
            }
        }
        found.remove(&self.address());
        found.into_iter().collect()
    }

    /// Turn a compact block back into a block, looking its transactions
    /// up in what this node is already holding (see [`CompactBlock`]).
    ///
    /// Three places to look, in order of how likely they are to have it:
    /// the pending pool, which is where a transaction sits between being
    /// approved and being committed; the last few committed blocks, for
    /// a competing branch carrying transactions this node has already
    /// applied; and the candidate blocks it is still weighing.
    ///
    /// `None` means this node can't rebuild it -- almost always because
    /// it missed the broadcast of a transaction in it, or rejected that
    /// transaction itself. Not an accusation and not a dead end: it
    /// answers [`Response::NeedWholeBlock`] and the sender follows with
    /// the whole thing.
    fn rebuild(&self, state: &NodeState, compact: &CompactBlock) -> Option<Block> {
        // The common case first, and the cheap one: a validator that
        // voted on every transaction in the block is holding all of
        // them, and `pending` is already keyed by hash.
        if let Ok(block) = compact.rebuild(|hash| state.pending.get(hash).map(|entry| entry.tx.clone())) {
            return Some(block);
        }

        // Otherwise pay for an index over recent history. Built from
        // references, so this costs hashing rather than copying, and
        // only happens when the mempool alone wasn't enough.
        let mut index: HashMap<Hash256, &Transaction> = HashMap::new();
        let tail = state.chain.len().saturating_sub(MAX_REORG_DEPTH);
        for block in state.chain[tail..].iter().chain(state.candidates.values()) {
            for tx in &block.transactions {
                index.insert(tx.hash(), tx);
            }
        }
        compact
            .rebuild(|hash| {
                state
                    .pending
                    .get(hash)
                    .map(|entry| entry.tx.clone())
                    .or_else(|| index.get(hash).map(|tx| (*tx).clone()))
            })
            .ok()
    }

    /// Whether `block` sits directly on top of this node's current tip and
    /// its proposer was genuinely in the running for that round.
    ///
    /// The eligibility half matters as much as the parent link: it has to
    /// be in the deterministic order for that round on that parent -- and,
    /// while the round is still in progress, no further down it than the
    /// slot the clock has reached (plus one slot of skew tolerance), so a
    /// validator can't propose ahead of its turn. The order is computed
    /// from the uptime scores as they stand at this point in the chain,
    /// which is what every other node uses at the same point.
    ///
    /// For a round that's already over, *any* eligible validator passes
    /// the slot check. Rewriting such a round is no longer possible --
    /// that needs a quorum (see [`Self::vote_on_block`]), and a validator
    /// only votes for a block extending its own tip, which a round below
    /// the tip isn't. What remains open is the other direction: when the
    /// tip is several rounds behind and those rounds went idle, a
    /// proposer may label its block with any of them, and honest
    /// validators will certify it because it does extend their tip. Since
    /// the mining reward decays with the round number, a proposer can
    /// pick the earliest one and be paid more than the current round
    /// would pay.
    fn extends_tip(&self, state: &NodeState, block: &Block) -> bool {
        let parent = Hash256::from_bytes(block.header.parent_hash);
        let fits = match state.chain.last() {
            None => parent == Hash256::ZERO,
            Some(tip) => block.header.height > tip.header.height && parent == tip.hash(),
        };
        fits && self.proposer_was_eligible(state, block)
    }

    /// Where `block`'s proposer stands in the order of its round, on its
    /// parent, which is the tip.
    fn rank_at_tip(state: &NodeState, block: &Block) -> Option<usize> {
        let committee = Self::committee_for(state, block.header.height);
        Self::proposer_rank(
            block.header.height,
            Hash256::from_bytes(block.header.parent_hash),
            &committee,
            state.standing(),
            &block.proposer(),
        )
    }

    /// Whether `block`'s proposer was in the running for its round, judged
    /// against the standing at the tip -- see [`Self::extends_tip`].
    fn proposer_was_eligible(&self, state: &NodeState, block: &Block) -> bool {
        let height = block.header.height;
        let Some(rank) = Self::rank_at_tip(state, block) else {
            return false;
        };

        let current_round = self.current_round();
        let slot_now = if height == current_round {
            Some(self.current_slot())
        } else if height == current_round.saturating_add(1) {
            Some(0)
        } else {
            None
        };
        match slot_now {
            Some(slot) => rank <= slot + 1,
            None => true,
        }
    }

    /// Commit `block` on top of the tip, persist it, and push it onto the
    /// chain.
    async fn commit_and_record(&self, state: &mut NodeState, block: Block) {
        let registered = Self::commit_block_locally(state, &block);
        if let Some(storage) = &self.storage {
            // Keys before the block: if the process dies between the
            // two, a key nothing needs yet is harmless, where a block
            // whose sender key was never written would be unverifiable.
            for (address, public_key) in &registered {
                let _ = storage.append_key(*address, public_key).await;
            }
            let _ = storage.append_block(state.committed, &block).await;
            let _ = storage.put_header(state.committed, &block.header).await;
        }
        state.candidates.remove(&block.hash());
        state.push_block(block);
        self.snapshot_ledger_if_due(state).await;
        self.prune_old_blocks(state).await;
    }

    /// Write the ledger to disk every [`SNAPSHOT_EVERY_BLOCKS`] blocks,
    /// so a restart replays at most that much chain rather than all of
    /// it.
    ///
    /// Only ever written for a height the chain on disk actually reaches,
    /// and stamped with the tip it describes, so a restart can tell
    /// whether the two still agree (see [`Self::load`]). A failed write
    /// is not an error worth stopping for: the snapshot is a shortcut,
    /// and without it a node starts slowly rather than not at all.
    async fn snapshot_ledger_if_due(&self, state: &mut NodeState) {
        if state.db.is_some() {
            Self::persist_state(state);
            return;
        }
        let Some(storage) = &self.storage else {
            return;
        };
        if state.committed == 0 || state.committed % SNAPSHOT_EVERY_BLOCKS != 0 {
            return;
        }
        let snapshot = Self::derived_snapshot(state, state.ledger.accounts_snapshot());
        // Before the ledger: stopped in between, the record no longer matches
        // the snapshot and is ignored, rather than the other way around. Without
        // it a node only knows less about what was earned.
        let _ = storage.save_earnings(&state.earnings.to_record(snapshot.height, snapshot.tip)).await;
        if storage.save_ledger(&snapshot).await.is_ok() {
            state.snapshot_height = snapshot.height;
        }
    }

    /// Everything a restart needs besides the blocks, as it stands at the
    /// tip, with `accounts` -- all of them for a `ledger.json`, none for the
    /// state database, which holds them itself.
    fn derived_snapshot(state: &NodeState, accounts: Vec<depan_core::AccountRecord>) -> crate::storage::LedgerSnapshot {
        crate::storage::LedgerSnapshot {
            height: state.committed,
            tip: state.chain.last().map(Block::hash),
            accounts,
            uptime_scores: {
                let mut scores: Vec<(Address, f64)> = state.uptime_scores.iter().map(|(a, s)| (*a, *s)).collect();
                scores.sort_unstable_by_key(|(address, _)| *address);
                scores
            },
            registry: state.registry.clone(),
            committee: state.committee.as_ref().map(Committee::to_record),
            reporters: state.reporters.as_ref().map(Committee::to_record),
            next_committee: state.next_committee.as_ref().map(Committee::to_record),
            proposers: state.proposers.to_record(),
        }
    }

    /// Write what changed since the last time to the state database, with
    /// where the chain now stands, and let the ledger forget it. Called after
    /// every block, after taking one back, and after a credit outside a
    /// block. A failed write leaves it all in memory for the next one.
    fn persist_state(state: &mut NodeState) {
        let Some(db) = state.db.clone() else {
            return;
        };
        let tip = state.chain.last().map(Block::hash);
        let derived = serde_json::to_vec(&Self::derived_snapshot(state, Vec::new()));
        let earnings = serde_json::to_vec(&state.earnings.to_record(state.committed, tip));
        let (Ok(derived), Ok(earnings)) = (derived, earnings) else {
            eprintln!("depan-node: could not encode the state for the database");
            return;
        };
        match db.write(&state.ledger.changes(), state.committed, tip, &derived, Some(&earnings)) {
            Ok(()) => {
                state.ledger.forget_written();
                state.snapshot_height = state.committed;
            }
            Err(e) => eprintln!("depan-node: could not write the state database: {e}"),
        }
    }

    /// Drop blocks past the retention window, if a snapshot accounts for
    /// them.
    ///
    /// Blocks are how the ledger is rebuilt, so one that nothing has
    /// summarised can't go however old it is -- a node that dropped such
    /// a block could not start. Pruning is therefore bounded by the last
    /// snapshot as well as by the window, and the tighter of the two
    /// wins.
    ///
    /// Checked on every commit rather than only when a snapshot is
    /// written, so the window is honoured continuously instead of in
    /// jumps. It costs a directory listing, against a block a minute.
    ///
    /// Two different units meet here, which is the whole subtlety. The
    /// window is a span of *rounds*, measured back from the tip's own
    /// round number; the snapshot bound is a count of *positions*, and
    /// the two only coincide on a chain where every round produced a
    /// block. Both are passed down and both have to be satisfied.
    async fn prune_old_blocks(&self, state: &NodeState) {
        let Some(storage) = &self.storage else {
            return;
        };
        if self.retention_rounds == u64::MAX {
            return; // an archive node keeps the lot
        }
        let Some(tip_round) = state.chain.last().map(|b| b.header.height) else {
            return;
        };
        let mut before_round = tip_round.saturating_sub(self.retention_rounds);
        // A pool keeps everything since the anchor before last, or more if it
        // was set to: see `docs/snapshot-ontwerp.md` §13.3.
        if state.registry.pools().contains_key(&self.address()) {
            let keep_from = state.registry.governance().retention_start().map_or(0, |anchor| anchor.height);
            before_round = before_round.min(keep_from);
        }
        if before_round == 0 || state.snapshot_height == 0 {
            return;
        }
        let _ = storage.prune_before_round(before_round, state.snapshot_height).await;
    }

    /// Which of two blocks competing for the same parent is the canonical
    /// one. Every node computes the same answer from data they all have:
    ///
    /// - **The earlier round wins.** A branch that filled round 5 beats one
    ///   that skipped it and filled round 6, however much was built on top
    ///   of either afterwards. Deliberately not "the longer branch wins":
    ///   length would be something a validator could manufacture by
    ///   filling rounds nobody else did, whereas this only ever rewards
    ///   getting a round filled first.
    /// - **Same round: the better-ranked proposer wins**, in that round's
    ///   deterministic order, computed from the uptime scores as they were
    ///   at the fork point -- exactly what every other node used.
    /// - **Failing that, the lower block hash**, so the answer is still the
    ///   same everywhere. Only reachable if one proposer signed both, which
    ///   is equivocation and already excludes it.
    fn beats(
        &self,
        state: &NodeState,
        standing_at_fork: StandingRef<'_>,
        contender: &Block,
        incumbent: &Block,
    ) -> bool {
        if contender.header.height != incumbent.header.height {
            return contender.header.height < incumbent.header.height;
        }
        let parent = Hash256::from_bytes(incumbent.header.parent_hash);
        let committee = Self::committee_at_parent(state, incumbent).unwrap_or_default();
        let order = Self::proposer_order(incumbent.header.height, parent, &committee, standing_at_fork);
        let rank_of = |block: &Block| order.iter().position(|a| *a == block.proposer()).unwrap_or(usize::MAX);
        let (contender_rank, incumbent_rank) = (rank_of(contender), rank_of(incumbent));
        if contender_rank != incumbent_rank {
            return contender_rank < incumbent_rank;
        }
        contender.hash().as_bytes() < incumbent.hash().as_bytes()
    }

    /// Walk back from `leaf` through held candidates until reaching a block
    /// on our chain (or the very start), returning how many of our blocks
    /// that branch keeps and the branch itself, oldest first. `None` if it
    /// hangs off something we've never seen -- more of it may still arrive.
    fn assemble_branch(state: &NodeState, leaf: &Block) -> Option<(usize, Vec<Block>)> {
        let mut branch = vec![leaf.clone()];
        loop {
            let parent = Hash256::from_bytes(branch.last()?.header.parent_hash);
            if parent == Hash256::ZERO {
                branch.reverse();
                return Some((0, branch));
            }
            if let Some(index) = state.chain.iter().position(|b| b.hash() == parent) {
                branch.reverse();
                return Some((index + 1, branch));
            }
            let older = state.candidates.get(&parent)?;
            if branch.len() > MAX_REORG_DEPTH + 1 {
                return None; // further back than we would ever reorganize
            }
            branch.push(older.clone());
        }
    }

    /// Adopt a better branch if the blocks we're holding now add up to one.
    /// Returns whether the chain changed.
    ///
    /// Also covers the mundane case of a block that simply arrived before
    /// its parent: once the gap fills, the branch hangs off our own tip and
    /// gets applied with nothing rolled back.
    async fn try_reorg(&self, state: &mut NodeState) -> bool {
        let leaves: Vec<Block> = state.candidates.values().cloned().collect();
        let mut best: Option<(usize, Vec<Block>)> = None;

        for leaf in &leaves {
            let Some((keep, branch)) = Self::assemble_branch(state, leaf) else {
                continue;
            };
            // The first block of a branch hangs off our chain, so it can be
            // judged by its own committee before anything is undone for it.
            if !Self::committee_at_parent(state, &branch[0]).is_some_and(|committee| Self::is_certified(state, &branch[0], &committee)) {
                continue;
            }
            let ours = &state.chain[keep..];
            if let Some(incumbent) = ours.first() {
                let depth = ours.len();
                // Only a shallow, recent fork is worth disturbing settled
                // history for -- see [`MAX_REORG_DEPTH`].
                if depth > MAX_REORG_DEPTH || state.undo.len() < depth {
                    continue;
                }
                if branch[0].header.height + MAX_REORG_DEPTH as u64 <= self.current_round() {
                    continue;
                }
                let standing_at_fork = state.undo[state.undo.len() - depth].standing_before.view();
                if !self.beats(state, standing_at_fork, &branch[0], incumbent) {
                    continue;
                }
            }
            let better = match &best {
                None => true,
                Some((_, current)) => {
                    // Both hang off our chain; prefer whichever would win
                    // between themselves by the same rule.
                    self.beats(state, state.standing(), &branch[0], &current[0])
                }
            };
            if better {
                best = Some((keep, branch));
            }
        }

        let Some((keep, branch)) = best else {
            return false;
        };

        // Roll our own blocks back to the fork point, keeping them as
        // candidates: if the new branch turns out to stall, a later message
        // can bring us back to them.
        while state.chain.len() > keep {
            let Some(undone) = Self::rollback_tip(state) else {
                break;
            };
            state.candidates.insert(undone.hash(), undone);
        }
        // The file holds the canonical chain, so what was just undone
        // comes off it too -- position in the file is position in the
        // chain, and a rolled-back block would break that.
        if let Some(storage) = &self.storage {
            let _ = storage.truncate_blocks(state.committed).await;
        }

        let mut changed = false;
        for block in branch {
            if !self.extends_tip(state, &block) {
                break;
            }
            let committee = Self::committee_for(state, block.header.height);
            if !Self::is_certified(state, &block, &committee) {
                break;
            }
            self.commit_and_record(state, block).await;
            changed = true;
        }
        changed
    }

    /// Forget candidate blocks too old to ever be applied, so a peer can't
    /// grow this node's memory by sending endless unusable branches.
    fn prune_candidates(&self, state: &mut NodeState) {
        let cutoff = self.current_round().saturating_sub(MAX_REORG_DEPTH as u64);
        let tip_height = state.chain.last().map(|b| b.header.height).unwrap_or(0);
        state
            .candidates
            .retain(|_, block| block.header.height >= cutoff && block.header.height + 1 >= tip_height);
    }

    /// Whether `block` can be judged invalid by the rules this node runs.
    ///
    /// The rules of [`Block::verify`] are the ones compiled into this node,
    /// not the ones in force when the block was made, and a new version may
    /// tighten them: a lower limit, a new check. An honest block from before
    /// such a change could then fail here, and as evidence would get its
    /// proposer excluded for following the rules of its day. So only a block
    /// of the last [`FAULT_EVIDENCE_WINDOW_ROUNDS`] counts -- an invalid
    /// block is caught as it arrives anyway, and is passed on at once -- and
    /// never one already on this chain, which this node itself found valid.
    /// Equivocation needs no such limit: signing two blocks for one round is
    /// wrong under every version.
    fn judged_by_todays_rules(state: &NodeState, current_round: u64, block: &Block) -> bool {
        let height = block.header.height;
        height.saturating_add(FAULT_EVIDENCE_WINDOW_ROUNDS) >= current_round
            && height <= current_round.saturating_add(1)
            && !state.chain.iter().any(|b| b.hash() == block.hash())
    }

    /// Verify `fault` independently (never just trust that a peer already
    /// checked it) and, if genuine, record it. Shared by
    /// [`Self::apply_block`] (a fault this node detected itself) and the
    /// [`Request::ReportFault`] handler (a fault a peer is telling it
    /// about) so both paths apply the exact same check before trusting it.
    fn record_fault_if_valid(state: &mut NodeState, chain_id: ChainId, current_round: u64, fault: &Fault) -> bool {
        let (accused, blocks) = match fault {
            Fault::InvalidBlock(block) => {
                if !Self::judged_by_todays_rules(state, current_round, block) {
                    return false;
                }
                (block.proposer(), vec![block])
            }
            Fault::Equivocation { block_a, block_b } => (block_a.proposer(), vec![block_a, block_b]),
        };
        // Every block in it has to be this chain's: signed for this network,
        // and stamped no earlier than this chain began. A block of
        // another network, or of a chain started over under this id, is the
        // proposer's honest work there, and next to its block here would look
        // exactly like equivocation. See [`stamped_since_genesis`].
        if !blocks
            .iter()
            .all(|block| block.header.chain_id == chain_id && stamped_since_genesis(state.genesis_time, block))
        {
            return false;
        }
        let Some(public_key) = state.registry.key_of(&accused) else {
            return false;
        };
        let verdict = fault.verify(&public_key, &state.registry.payment_keys(&state.ledger));
        match verdict {
            Ok(offender) => {
                state.reputation.record_fault(offender, fault.kind());
                true
            }
            Err(_) => false,
        }
    }

    async fn persist_reputation(&self, state: &NodeState) {
        if let Some(storage) = &self.storage {
            let _ = storage.save_reputation(&state.reputation).await;
        }
    }

    /// Hand proof of equivocation to the committee as a registration, so a
    /// block puts it on record and every node treats the offender alike: see
    /// [`NetworkRegistry::is_penalised`]. Proof of an invalid block stays
    /// between nodes -- see [`EquivocationProof`] for why.
    async fn put_on_record(&self, fault: &Fault) {
        let Fault::Equivocation { block_a, block_b } = fault else {
            return;
        };
        let proof = {
            let state = self.state.lock().await;
            let Some(public_key) = state.registry.key_of(&block_a.proposer()) else {
                return;
            };
            EquivocationProof::from_blocks(&public_key, block_a, block_b, self.chain_id)
                .map(Registration::Equivocation)
                .filter(|registration| !state.pending_registrations.contains_key(&registration.hash()))
        };
        if let Some(registration) = proof {
            self.submit_registration(registration).await;
        }
    }

    /// Tell every peer about a fault this node just detected, so the
    /// whole network excludes the offender rather than just this one
    /// node. Fire-and-forget, like [`Self::announce_block`] -- a peer
    /// that doesn't get it this way may still detect the same fault
    /// itself, or hear about it from another peer.
    async fn broadcast_fault(&self, fault: Fault) {
        for peer_addr in self.peer_socket_addrs().await {
            let fault = fault.clone();
            tokio::spawn(async move {
                let _ = Self::report_fault(peer_addr, fault).await;
            });
        }
    }

    async fn report_fault(peer_addr: SocketAddr, fault: Fault) -> Result<(), NetworkError> {
        let mut stream = TcpStream::connect(peer_addr).await?;
        write_message(&mut stream, &Request::ReportFault(fault)).await?;
        let _: Response = read_message(&mut stream).await?;
        Ok(())
    }

    /// Commits every transaction in `block` to the ledger, removes them
    /// from the pending pool, splits each *successfully committed*
    /// transaction's fee among validators who genuinely attested approval
    /// (see [`depan_core::Transaction::valid_fee_attestations`] --
    /// re-verified here regardless of where `block` came from, since a
    /// block from a peer or an old persisted copy could claim anything),
    /// and, in the block that reports on the previous interval, pays that
    /// interval's distribution and updates the list. Does not push
    /// `block` onto the chain itself -- callers do that once they're also
    /// done with anything else `block` is needed for (e.g. cloning it to
    /// announce).
    ///
    /// Nothing is paid for a transaction that failed to commit (no
    /// balance, wrong nonce, ...): fees and rewards are only ever
    /// backed by a transfer that really happened. Crediting them anyway
    /// would let a validator put an unfunded transaction into its own
    /// block, attest to it itself, and mint the fee -- and, for the
    /// reward, mine a block of nothing but junk transactions every round
    /// it's selected, defeating "a round with nothing real to include
    /// mints nothing". A block in which no transaction committed at all
    /// pays no reward and moves no uptime scores.
    ///
    /// Shared by [`Self::apply_block`] (a block received from a peer),
    /// [`Self::run_round`] (a block this node just built itself), and
    /// [`Self::load`] (replaying the block log) so fee and mining rewards
    /// -- and uptime scores, see [`Self::update_uptime_scores`] -- are
    /// credited identically every time -- every honest node computes the
    /// same amounts for the same block from data already in hand, with
    /// nothing new needing to travel over the wire.
    ///
    /// Records a [`TipUndo`] in `state.tip_undo` describing exactly what
    /// it changed, so the block can be replaced if a better-ranked
    /// competitor for the same round turns up (see [`Self::rollback_tip`]).
    ///
    /// Returns the sender keys this block put on record for the first
    /// time, so a caller with storage can write them down. They are the
    /// one piece of derived state a replay can't be relied on to
    /// reproduce later: the block that carried a key is deleted within
    /// days (see [`Self::prune_old_blocks`]) while the key has to
    /// outlive it forever.
    fn commit_block_locally(state: &mut NodeState, block: &Block) -> Vec<(Address, Vec<u8>)> {
        // Settled before this block changes anything: what it registers
        // counts from the next interval on.
        let interval = block.header.height / COMMITTEE_INTERVAL_ROUNDS;
        let committee = Self::committee_for(state, block.header.height);
        let reporters = interval.checked_sub(1).map(|previous| Committee {
            interval: previous,
            members: Self::committee_of(state, previous),
        });
        let parent_round = state.chain.last().map_or(0, |parent| parent.header.height);
        let attendance = reporters.as_ref().and_then(|reporters| {
            let silent_rounds = block.header.height.saturating_sub(parent_round);
            Self::read_attendance(&state.registry, &reporters.members, &committee, silent_rounds, block)
        });
        let committee_before = state.committee.clone();
        let reporters_before = state.reporters.clone();
        let next_committee_before = state.next_committee.clone();
        let standing_before = state.standing_owned();
        // What the votes on this block vouch for: the state as it stands
        // now, before the block. Kept with the undo record, so a competing
        // block for the same parent can be checked as well.
        let root_before = Self::tip_root(state).1;
        let seal = Some(root_before);

        // Who had their turn before this block's proposer in its round, on
        // its parent: they missed it. Worked out from the standing before this
        // block, which is what every node ranked it by.
        let order = Self::proposer_order(
            block.header.height,
            Hash256::from_bytes(block.header.parent_hash),
            &committee,
            state.standing(),
        );
        if let Some(rank) = order.iter().position(|address| *address == block.proposer()) {
            for missed in &order[..rank] {
                state.proposers.missed(*missed, block.header.height);
            }
            state.proposers.proposed(block.proposer(), block.header.height, standing_before.next_block);
        }
        let mut effects = Vec::new();
        let mut removed_pending = Vec::new();
        let mut newly_registered = Vec::new();
        state.earnings.saw_block(block.header.height);

        // The validators whose votes certified this block, plus the
        // proposer that built it. They are who gets paid, and who counts
        // as having been up this round.
        //
        // The certificate rather than anything per-transaction, because
        // the certificate is the one record of participation a proposer
        // cannot curate. It needs more than two thirds of the validator
        // set to sign before its block is worth anything, so the most it
        // can leave out is the rest -- where fee attestations, which it
        // chose which of to include, let it leave out everyone. And a
        // vote is the stronger claim anyway: certifying a block means
        // having verified every transaction in it and having seen it
        // extend the same history.
        let mut certifiers: Vec<Address> = block.valid_votes_sealed(&committee, seal);
        if !certifiers.contains(&block.proposer()) {
            certifiers.push(block.proposer());
        }
        let active: HashSet<Address> = certifiers.iter().copied().collect();

        let mut fees = 0u64;
        // See [`SENDER_SPACING_ROUNDS`]: a sender already in this block or in
        // one of the two rounds before has to wait.
        let mut spaced = state.recent_senders(block.header.height);
        for tx in &block.transactions {
            let hash = tx.hash();
            if let Some(entry) = state.pending.remove(&hash) {
                removed_pending.push((hash, entry));
            }
            // Before the commit, and regardless of whether it works: the
            // block has been verified, so this sender's key is now
            // public record even if this node thinks the account can't
            // afford the payment. See `Ledger::register_sender`.
            if state.ledger.register_sender(tx).unwrap_or(false) {
                newly_registered.push((tx.from(), tx.body.sender_public_key.clone()));
            }
            // Never commits, whatever a proposer put in: see
            // [`signed_before_genesis`]. Before the spacing, so it holds up no
            // later payment from the same sender in this block.
            if signed_before_genesis(state.genesis_time, tx) {
                continue;
            }
            if !spaced.insert(tx.from()) {
                continue;
            }
            if state.ledger.commit_transaction(tx).is_err() {
                continue;
            }
            effects.push(LedgerEffect::Committed(tx.clone()));
            Self::note_active(state, &mut effects, &tx.from(), block.header.height);
            Self::note_active(state, &mut effects, &Address(tx.body.to), block.header.height);
            // Only what actually committed pays: a transaction that
            // failed moved no money, so there is no fee to share.
            fees = fees.saturating_add(tx.body.fee);
        }

        let made_payments = effects.iter().any(|effect| matches!(effect, LedgerEffect::Committed(_)));
        if made_payments {
            let (share, remainder) = depan_core::split_fee(fees, certifiers.len());
            if share > 0 {
                for validator in &certifiers {
                    if Self::credit_earned(state, &mut effects, *validator, share, EarningKind::Fees, block.header.height) {
                        Self::note_active(state, &mut effects, validator, block.header.height);
                    }
                }
            }
            // The remainder goes to the proposer. It is less than one unit
            // per certifier -- a rounding crumb -- but it is still money,
            // and a ledger that quietly drops money doesn't add up.
            if remainder > 0 {
                Self::credit_earned(state, &mut effects, block.proposer(), remainder, EarningKind::Fees, block.header.height);
            }
            Self::update_uptime_scores(state, &committee, &active);
        }

        // A registration the list can't take has no effect, the same as a
        // payment that can't be afforded: every node reaches that verdict on
        // the same state, so they all end up with the same list.
        let mut registry_changes = Vec::new();

        // The first block past an anchor's round records where it lies: the
        // block before it, and the state this block's votes vouch for. See
        // `docs/snapshot-ontwerp.md` §13.1.
        if let Some(parent) = state.chain.last() {
            let number = anchor_number(block.header.height);
            if number > anchor_number(parent.header.height) {
                let point = AnchorPoint {
                    number,
                    position: state.committed as u64 - 1,
                    height: parent.header.height,
                    block: parent.hash(),
                    state_root: root_before,
                };
                registry_changes.push(state.registry.mark_anchor(point));
            }
        }
        // Votes that closed, rules that start, nodes that waited a year.
        registry_changes.extend(state.registry.settle_updates(block.header.height));

        // The list as it stood before this block's own registrations is the one
        // that was measured. Only a block with payments pays out: a block with
        // just registrations costs nobody anything, so could otherwise be made
        // at will to mint the distribution.
        if let Some(attendance) = attendance {
            for (address, _) in attendance.seen.iter().filter(|(_, seen)| **seen != 0) {
                Self::note_active(state, &mut effects, address, block.header.height);
            }
            let (paid_out, earners) = if made_payments {
                Self::distribute(state, &attendance, &mut effects, block.header.height)
            } else {
                (0, Vec::new())
            };
            if made_payments {
                registry_changes.push(Self::unlock_paid_hour(state, &mut effects, block.header.height));
                let (credits, change) = state.registry.pay_airdrop(&earners, block.header.height);
                registry_changes.push(change);
                for (address, amount) in credits {
                    Self::credit_earned(state, &mut effects, address, amount, EarningKind::Airdrop, block.header.height);
                }
            }
            // Who the chain holds proof against, not who this node does: who is
            // passed over for a pool has to be the same on every node -- see
            // [`Self::candidates`].
            let excluded: BTreeSet<Address> = state.registry.penalised().clone();
            registry_changes.push(state.registry.apply_attendance(
                attendance.interval,
                &attendance.seen,
                &attendance.unjudged,
                attendance.emergency,
                paid_out,
                block.header.height,
                &excluded,
            ));
            registry_changes.push(state.registry.apply_extras(attendance.interval, &attendance.seen, &attendance.stored, &attendance.votes));

            // On the same hourly beat, and after everything this block itself
            // counts as activity. A pending payment from such an address goes
            // too: its nonce is still good, but nothing is left to pay with.
            if made_payments {
                let mut returned = 0u64;
                for address in state.ledger.inactive_accounts(block.header.height) {
                    let Some(swept) = state.ledger.sweep_inactive(&address) else {
                        continue;
                    };
                    returned = returned.saturating_add(swept.state.balance);
                    effects.push(LedgerEffect::Swept(swept));
                    let stale: Vec<Hash256> = state
                        .pending
                        .iter()
                        .filter(|(_, entry)| entry.tx.from() == address)
                        .map(|(hash, _)| *hash)
                        .collect();
                    for hash in stale {
                        if let Some(entry) = state.pending.remove(&hash) {
                            removed_pending.push((hash, entry));
                        }
                    }
                }
                if returned > 0 {
                    registry_changes.push(state.registry.return_to_mining(returned));
                }
            }
        }

        for registration in &block.registrations {
            state.pending_registrations.remove(&registration.hash());
            if !registration_of_this_chain(state.genesis_time, registration) {
                continue;
            }
            // An address that never paid has no key on record, and its first
            // payment would still be checked against the key it carries: a
            // payment key would protect nothing yet. Decided on the ledger as
            // this block leaves it, which every node has alike.
            if let Registration::KeyRequest(request) = registration
                && request.address().is_none_or(|address| state.ledger.next_nonce(&address) == 0)
            {
                continue;
            }
            if let Ok(change) = state.registry.apply(registration, block.header.height, block.header.timestamp) {
                registry_changes.push(change);
                if let Registration::KeyRejection(KeyRejection { address, move_to: Some(to), .. }) = registration {
                    Self::move_everything(state, &mut effects, *address, *to, block.header.height);
                }
                // A node, not a pool: the airdrop is for the nodes that join.
                if let (Registration::Node(_), Some(address)) = (registration, registration.address()) {
                    if let Some(change) = state.registry.enrol_in_airdrop(address, block.header.height) {
                        registry_changes.push(change);
                    }
                }
            }
        }

        // Payment keys that waited long enough take effect. What the old key
        // signed and no block carried yet can never be valid now: out of the
        // pool with it, or this node would propose a block nobody accepts.
        let (change, replaced) = state.registry.settle_pay_keys(block.header.height);
        registry_changes.extend(change);
        for address in replaced {
            let stale: Vec<Hash256> = state.pending.iter().filter(|(_, entry)| entry.tx.from() == address).map(|(hash, _)| *hash).collect();
            for hash in stale {
                if let Some(entry) = state.pending.remove(&hash) {
                    let _ = state.ledger.release_lock(&entry.tx);
                    removed_pending.push((hash, entry));
                }
            }
        }

        // A pending transaction whose nonce the sender has now moved past
        // can never commit (e.g. it was put back by a rollback, then a
        // replacement block spent the same nonce differently) -- drop it
        // rather than let it ride along until its lock times out.
        let ledger = &state.ledger;
        state.pending.retain(|_, entry| entry.tx.body.nonce >= ledger.next_nonce(&entry.tx.from()));

        // The first block of an interval also draws the
        // committee of the interval after: from the list as this block leaves
        // it, and with this block's hash. Later blocks of the interval carry
        // it in the state they vouch for, so the old committee certifies the
        // new one (`docs/snapshot-ontwerp.md` §6a).
        let first_of_interval = committee_before.as_ref().map(|c| c.interval) != Some(interval);
        if first_of_interval {
            // With what its proposer revealed mixed into the seed first, so
            // the draw is nothing the proposer could have tried out.
            if let Some(change) = state.registry.mix_seed(interval, block.header.seed_reveal.as_ref()) {
                registry_changes.push(change);
            }
            state.next_committee = Some(Committee {
                interval: interval + 1,
                members: Arc::new(state.registry.draw_committee(interval + 1, state.registry.seed())),
            });
        }

        state.undo.push(TipUndo {
            effects,
            standing_before,
            removed_pending,
            registry_changes,
            committee_before,
            reporters_before,
            next_committee_before,
            root_before,
        });
        state.reporters = reporters;
        state.committee = Some(Committee {
            interval,
            members: committee,
        });
        // Keeping only the most recent few is what bounds how far back a
        // fork can reach -- see [`MAX_REORG_DEPTH`].
        if state.undo.len() > MAX_REORG_DEPTH {
            state.undo.remove(0);
        }
        newly_registered
    }

    /// Move all `from` can spend to `to`: a rejection of a request for a new
    /// payment key that asked for it. No fee, as with any registration; only
    /// the payment key in force can ask, and only while a request waits.
    fn move_everything(state: &mut NodeState, effects: &mut Vec<LedgerEffect>, from: Address, to: Address, round: u64) {
        let amount = state.ledger.available_balance(&from);
        if amount == 0 || state.ledger.debit(from, amount).is_err() {
            return;
        }
        if state.ledger.credit(to, amount).is_err() {
            let _ = state.ledger.credit(from, amount);
            return;
        }
        effects.push(LedgerEffect::Moved { from, to, amount });
        Self::note_active(state, effects, &from, round);
        Self::note_active(state, effects, &to, round);
    }

    /// Credit what `address` earned in the block at `round`, undoably, and write
    /// it down. Whether it could be credited.
    fn credit_earned(
        state: &mut NodeState,
        effects: &mut Vec<LedgerEffect>,
        address: Address,
        amount: u64,
        kind: EarningKind,
        round: u64,
    ) -> bool {
        if state.ledger.credit(address, amount).is_err() {
            return false;
        }
        effects.push(LedgerEffect::Credited(address, amount, kind, round));
        state.earnings.record(address, round, kind, amount);
        true
    }

    /// Record that `address` was active in `round`, undoably.
    fn note_active(state: &mut NodeState, effects: &mut Vec<LedgerEffect>, address: &Address, round: u64) {
        if let Some(before) = state.ledger.touch(address, round) {
            effects.push(LedgerEffect::Touched(*address, before));
        }
    }

    /// Pay an interval's distribution to those who sent every heartbeat, and
    /// return what it created. See [`hourly_payout`].
    ///
    /// A pool also takes a validator's share, on the same address, so that
    /// running one never earns less than running a node. It does not have to
    /// register as a node for that: the other pools approved it already.
    /// Count the hour this block pays, and credit what it unlocks of the
    /// founder's and the genesis participants' allocations: the same beat
    /// as mining, so an hour without a payment unlocks nothing. Not
    /// activity: it happens whether they are still around or not.
    fn unlock_paid_hour(state: &mut NodeState, effects: &mut Vec<LedgerEffect>, round: u64) -> RegistryChange {
        let before = state.registry.paid_hours();
        let change = state.registry.count_paid_hour();
        let after = state.registry.paid_hours();
        let founder = state.founder.map(|founder| (founder, founder_unlocked_after(after) - founder_unlocked_after(before)));
        let unlocked = participant_unlocked_after(after) - participant_unlocked_after(before);
        let participants: Vec<(Address, u64)> =
            state.registry.genesis_participants().iter().map(|participant| (*participant, unlocked)).collect();
        for (address, amount) in founder.into_iter().chain(participants) {
            if amount > 0 {
                Self::credit_earned(state, effects, address, amount, EarningKind::Vesting, round);
            }
        }
        change
    }

    /// Pay the hour's mining. Returns what it created, and who sent every
    /// heartbeat: they earn the airdrop too.
    fn distribute(
        state: &mut NodeState,
        attendance: &Attendance,
        effects: &mut Vec<LedgerEffect>,
        round: u64,
    ) -> (u64, Vec<Address>) {
        // Nobody the chain holds proof against: see [`NetworkRegistry::is_penalised`].
        // This node's own record of faults plays no part -- what is paid is in
        // the state root, and that record is local (see [`Self::candidates`]).
        let earned = |address: &Address| attendance.seen.get(address) == Some(&FULL_ATTENDANCE) && !state.registry.is_penalised(address);
        let (nodes, pools) = state.registry.measured_during(attendance.interval);
        let pools: Vec<Address> = pools.into_iter().filter(earned).collect();
        let nodes: Vec<Address> = nodes.into_iter().filter(|a| earned(a)).chain(pools.iter().copied()).collect::<BTreeSet<_>>().into_iter().collect();

        // Archive nodes that proved it this hour, the best placed of them.
        let proven: BTreeSet<Address> = attendance
            .stored
            .iter()
            .filter(|(_, kind)| **kind == STORED_EVERYTHING)
            .map(|(address, _)| *address)
            .collect();
        let proven: BTreeSet<Address> = proven.into_iter().filter(|address| !state.registry.is_penalised(address)).collect();
        let archives = state.registry.paid_archives(&proven);

        let payout = hourly_payout(state.registry.mining_available(), pools.len(), archives.len(), nodes.len());
        let shares = pools
            .iter()
            .map(|a| (*a, payout.per_pool))
            .chain(archives.iter().map(|a| (*a, payout.per_archive)))
            .chain(nodes.iter().map(|a| (*a, payout.per_validator)));
        for (address, amount) in shares {
            if amount > 0 && Self::credit_earned(state, effects, address, amount, EarningKind::Mining, round) {
                Self::note_active(state, effects, &address, round);
            }
        }
        (payout.emitted, nodes)
    }

    /// Undo the block at the tip of `state.chain`, using the [`TipUndo`]
    /// its commit recorded: reverses its ledger effects, restores uptime
    /// scores exactly, pops it from the chain, and puts its transactions
    /// back into the pending pool where they can still be locked. Returns
    /// the undone block, or `None` if there was nothing to undo.
    ///
    /// Locks are rebuilt from scratch afterwards rather than patched: the
    /// undone block's commit cleared its senders' locks, and any newer
    /// pending transaction may have locked against a nonce that no longer
    /// exists once the rollback steps the sender's nonce back. Whatever
    /// can't be re-locked against the restored state is dropped from
    /// pending -- its sender simply resubmits.
    fn rollback_tip(state: &mut NodeState) -> Option<Block> {
        let undo = state.undo.pop()?;
        let block = state.pop_block()?;

        for effect in undo.effects.into_iter().rev() {
            match effect {
                LedgerEffect::Committed(tx) => {
                    let _ = state.ledger.rollback_transaction(&tx);
                }
                LedgerEffect::Credited(address, amount, kind, round) => {
                    let _ = state.ledger.debit(address, amount);
                    state.earnings.undo(address, round, kind, amount);
                }
                LedgerEffect::Touched(address, before) => state.ledger.set_last_active(&address, before),
                LedgerEffect::Swept(swept) => state.ledger.restore_swept(swept),
                LedgerEffect::Moved { from, to, amount } => {
                    let _ = state.ledger.debit(to, amount);
                    let _ = state.ledger.credit(from, amount);
                }
            }
        }
        state.uptime_scores = undo.standing_before.uptime;
        state.proposers = undo.standing_before.proposers;
        for change in undo.registry_changes.into_iter().rev() {
            state.registry.revert(change);
        }
        state.committee = undo.committee_before;
        state.reporters = undo.reporters_before;
        state.next_committee = undo.next_committee_before;
        // Back in line: the next block may still want them, and if the list
        // no longer can, the next proposal filters them out.
        for registration in &block.registrations {
            state.pending_registrations.insert(registration.hash(), registration.clone());
        }

        for (hash, entry) in undo.removed_pending {
            state.pending.insert(hash, entry);
        }
        let mut entries: Vec<(Hash256, PendingEntry)> = state.pending.drain().collect();
        for (_, entry) in &entries {
            let _ = state.ledger.release_lock(&entry.tx);
        }
        entries.sort_by_key(|(_, entry)| entry.tx.body.nonce);
        for (hash, entry) in entries {
            if state.ledger.lock_for_transaction(&entry.tx).is_ok() {
                state.pending.insert(hash, entry);
            }
        }

        // Undoing it put every account the block touched back to what it
        // held: the database takes that like any other change, and stands
        // at the parent again.
        Self::persist_state(state);
        Some(block)
    }

    /// Nudge every known validator's uptime score toward 1.0 if it's in
    /// `active` (proposed `block`, or had a fee attestation credited in
    /// it), or toward 0.0 otherwise -- see [`UPTIME_EMA_KEEP`]. A brand
    /// new validator implicitly starts at 1.0 (assumed active until
    /// observed otherwise), not 0.0, so joining the validator set doesn't
    /// start with a proposer-selection penalty.
    ///
    /// One honest limitation: "attested this block" isn't quite the same
    /// as "was online" -- a validator that never even received the
    /// transaction (e.g. it wasn't in the sending node's peer list, or a
    /// fire-and-forget attestation-forwarding message just didn't land in
    /// time) looks identical here to one that was unreachable. Still the
    /// best signal every node can independently agree on without a
    /// heavier consensus mechanism -- see the doc comment on [`Node`].
    ///
    /// In whole numbers: see [`UPTIME_WHOLE`].
    fn update_uptime_scores(state: &mut NodeState, validators: &[(Address, PublicKey)], active: &HashSet<Address>) {
        for (address, _) in validators {
            let score = state.uptime_scores.entry(*address).or_insert(UPTIME_WHOLE as f64);
            let observed = if active.contains(address) { UPTIME_WHOLE } else { 0 };
            let kept = (*score as u64).min(UPTIME_WHOLE) * UPTIME_EMA_KEEP;
            *score = ((kept + observed * (UPTIME_EMA_PARTS - UPTIME_EMA_KEEP)) / UPTIME_EMA_PARTS) as f64;
        }
    }

    /// Catch up on blocks this node is missing: ask every peer how tall
    /// its chain is, and if any peer is ahead, fetch and apply (via
    /// [`Self::apply_block`] -- the same full verification a live
    /// announcement gets) each missing block in order from whichever peer
    /// reported the tallest chain. Returns how many blocks were applied.
    ///
    /// Every block is asked for from each peer that is ahead, in turn,
    /// until one hands it over. That stopped being a nicety when nodes
    /// began pruning: a peer keeping only recent history answers
    /// "nothing here" for an old block, truthfully, and giving up on it
    /// would leave a newcomer unable to join a network where anyone
    /// prunes. Whichever peer still holds it -- an archive node, in
    /// practice -- supplies it instead.
    ///
    /// Trusting no one peer's view is a side benefit rather than the
    /// point: every block fetched is verified by
    /// [`Self::apply_block`] exactly as a live announcement is, so a
    /// peer that hands over something wrong achieves nothing but
    /// wasting a round trip.
    pub async fn sync_with_peers(&self) -> usize {
        let our_height = self.chain_len().await as u64;
        let mut target_height = our_height;
        let mut sources = Vec::new();
        let mut best_peer = 0;

        // All at once: asked one after the other, every peer that lets the
        // connection hang costs the whole wait, and this runs in the same loop
        // that proposes. A few of those and this node misses its own turn.
        //
        // A few at random, not everybody (see [`SYNC_SAMPLE`]), and the seeds
        // only for a node that is far behind: they are the archive nodes a
        // newcomer needs, and every node asking them every round would bury
        // them.
        let mut targets = self.random_peers(SYNC_SAMPLE).await;
        let best_seen = self.best_peer_height.load(std::sync::atomic::Ordering::Relaxed);
        if our_height == 0 || best_seen > our_height + CHAIN_TAIL_BLOCKS as u64 {
            targets.extend(self.seed_snapshot().into_values());
            targets.sort();
            targets.dedup();
        }
        let mut asking = tokio::task::JoinSet::new();
        for peer_addr in targets {
            asking.spawn(async move { (peer_addr, Self::query_chain_height(peer_addr).await) });
        }
        while let Some(answer) = asking.join_next().await {
            if let Ok((peer_addr, Ok(height))) = answer {
                best_peer = best_peer.max(height);
                if height > our_height {
                    target_height = target_height.max(height);
                    sources.push((peer_addr, height));
                }
            }
        }
        self.best_peer_height.store(best_peer, std::sync::atomic::Ordering::Relaxed);
        if sources.is_empty() {
            return 0;
        }
        // Tallest first: most likely to have what's being asked for, and
        // most likely to be the one worth staying with.
        sources.sort_by_key(|(_, height)| std::cmp::Reverse(*height));

        let mut applied = 0usize;
        'blocks: for height in our_height..target_height {
            for (peer_addr, peer_height) in &sources {
                if *peer_height <= height {
                    continue;
                }
                let Ok(Some(block)) = Self::fetch_block(*peer_addr, height).await else {
                    continue; // pruned there, or unreachable -- ask the next
                };
                if self.apply_block(block).await {
                    applied += 1;
                    continue 'blocks;
                }
                // It handed over something this node won't apply. Another
                // peer offering the same block would fail the same way,
                // so stop rather than asking around.
                break 'blocks;
            }
            // Nobody has it. Going further would leave a hole in the
            // chain, which nothing downstream expects.
            break;
        }
        applied
    }

    async fn query_chain_height(peer_addr: SocketAddr) -> Result<u64, NetworkError> {
        let attempt = async {
            let mut stream = TcpStream::connect(peer_addr).await?;
            write_message(&mut stream, &Request::GetChainHeight).await?;
            match read_message(&mut stream).await? {
                Response::ChainHeight(height) => Ok(height),
                _ => Err(NetworkError::UnexpectedResponse),
            }
        };
        timeout(HEIGHT_TIMEOUT, attempt).await.map_err(|_| NetworkError::Timeout)?
    }

    async fn fetch_block(peer_addr: SocketAddr, height: u64) -> Result<Option<Block>, NetworkError> {
        let attempt = async {
            let mut stream = TcpStream::connect(peer_addr).await?;
            write_message(&mut stream, &Request::GetBlock { height }).await?;
            match read_message(&mut stream).await? {
                Response::BlockAt(block) => Ok(block),
                _ => Err(NetworkError::UnexpectedResponse),
            }
        };
        timeout(VOTE_TIMEOUT, attempt).await.map_err(|_| NetworkError::Timeout)?
    }

    /// Where `address` stands with payment keys on this node's chain: see
    /// `depan_core::paykey`. `None` while it has nothing to say.
    pub async fn pay_key_state(&self, address: &Address) -> Option<PayKeyState> {
        self.state.lock().await.registry.pay_key_state(address).cloned()
    }

    /// Whether the payment key rule is in force on this node's chain.
    pub async fn pay_keys_in_force(&self) -> bool {
        self.state.lock().await.registry.pay_keys_in_force()
    }

    /// The payment keys this node's own address may have, to sign its
    /// payments with once one of them is in force: the one in force, and one
    /// that waits. See [`Self::sign_payment`].
    pub fn set_pay_keys(&self, keys: Vec<Arc<KeyPair>>) {
        *self.pay_keys.lock().unwrap_or_else(|poisoned| poisoned.into_inner()) = keys;
    }

    /// Ask, with this node's words, for `new_key` to become its address's
    /// payment key, and pass the request to the committee. Returns whether
    /// this node took it: see `depan_core::paykey` for when it can't.
    pub async fn request_pay_key(&self, new_key: &depan_crypto::PublicKey) -> bool {
        let replaces = {
            let state = self.state.lock().await;
            state.registry.key_in_force_hash(&self.address(), &self.keypair.public_key().to_bytes())
        };
        let request = depan_core::KeyRequest::sign(&self.keypair, self.chain_id, new_key, replaces);
        self.submit_registration(Registration::KeyRequest(request)).await
    }

    /// Turn down the request for a new payment key that waits for this node's
    /// address, with the payment key in force, moving everything it can spend
    /// to `move_to` if given. `Ok(false)`: nobody took it; an error: no
    /// request waits, or this node doesn't hold the key in force.
    pub async fn reject_pay_key(&self, move_to: Option<Address>) -> Result<bool, String> {
        let state = self.pay_key_state(&self.address()).await.ok_or("no request for a new payment key waits")?;
        let pending = state.request.ok_or("no request for a new payment key waits")?;
        let rejection = match &state.key {
            None => KeyRejection::sign(&self.keypair, self.chain_id, self.address(), pending.id, move_to),
            Some(key) => {
                let keys = self.pay_keys.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
                let paying = keys
                    .iter()
                    .find(|pair| pair.public_key().to_bytes() == *key)
                    .ok_or("the payment key in force is not on this node")?;
                KeyRejection::sign(paying, self.chain_id, self.address(), pending.id, move_to)
            }
        };
        Ok(self.submit_registration(Registration::KeyRejection(rejection)).await)
    }

    /// Build, sign, and broadcast a payment from this node's own wallet.
    /// Convenience wrapper around [`Transaction::new_signed`] +
    /// [`Self::submit_transaction`] that keeps the signing key
    /// encapsulated in `Node` rather than requiring callers (e.g. the CLI)
    /// to hold their own copy of it.
    pub async fn send(&self, to: Address, amount: u64) -> Result<ConsensusOutcome, NetworkError> {
        self.send_with_reference(to, amount, PaymentReference::NONE).await
    }

    /// The same, settling a payment request: `reference` is the token the
    /// payee handed out with it. See [`PaymentReference`].
    pub async fn send_with_reference(
        &self,
        to: Address,
        amount: u64,
        reference: PaymentReference,
    ) -> Result<ConsensusOutcome, NetworkError> {
        let tx = self.sign_payment(to, amount, reference).await?;
        Ok(self.submit_transaction(tx).await)
    }

    /// Sign a payment from this node's address at its next nonce, without
    /// sending it: for a caller that writes it down first (see
    /// [`crate::paygate::Ticket::signed`]) and then hands it to
    /// [`Self::submit_transaction`].
    pub async fn sign_payment(
        &self,
        to: Address,
        amount: u64,
        reference: PaymentReference,
    ) -> Result<Transaction, NetworkError> {
        let nonce = self.next_nonce(&self.address()).await;
        // Once this address has a payment key, the words no longer pay: sign
        // with the payment key, if it is one this node holds.
        if let Some(key) = self.pay_key_state(&self.address()).await.and_then(|state| state.key) {
            let keys = self.pay_keys.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
            let Some(paying) = keys.iter().find(|pair| pair.public_key().to_bytes() == key) else {
                return Err(depan_core::CoreError::KeyReplaced { address: self.address() }.into());
            };
            return Ok(Transaction::new_signed_as(paying, self.address(), self.chain_id, nonce, to, amount, self.clock.now(), reference)?);
        }
        Ok(Transaction::new_signed_with_reference(
            &self.keypair,
            self.chain_id,
            nonce,
            to,
            amount,
            self.clock.now(),
            reference,
        )?)
    }

    /// Broadcast a transaction to every known peer and collect votes for
    /// up to [`VOTE_TIMEOUT`], applying the same 95%-of-responders rule as
    /// [`depan_consensus::SimulatedNetwork`]. Also evaluates (and, if
    /// valid, locks) the transaction on this node's own ledger regardless
    /// of the peer vote's outcome, so this node's state stays consistent
    /// with whatever a proposer ultimately does with it -- if the network
    /// never confirms it, [`Self::sweep_expired_locks`] releases the lock
    /// after [`LOCK_TIMEOUT`], the same mechanism that handles orphans.
    ///
    /// Nothing follows the vote: what a validator earns for its work is
    /// settled when the block carrying this transaction is certified,
    /// not by having answered here. This used to collect a signed
    /// attestation from every approving peer and re-broadcast the set,
    /// because fee shares were paid per transaction to whoever had
    /// attested to it.
    ///
    /// Relayed rather than proposed, and to the committee only: only its
    /// members propose, so nobody else needs it, and nobody needs to pass
    /// it on.
    pub async fn submit_transaction(&self, tx: Transaction) -> ConsensusOutcome {
        self.evaluate_transaction(tx.clone()).await;
        let peers = self.committee_socket_addrs().await;
        broadcast_and_tally(&peers, &Request::RelayTransaction(tx)).await
    }

    /// Pass a transaction from a wallet on to the committee, without making
    /// the wallet wait for it. A wallet only knows a few nodes, and only a
    /// node holding a payment can put it in a block: without this, the
    /// committee's other members have nothing to propose when their turn
    /// comes, and the payment waits for the turn of a node the wallet knows.
    ///
    /// Only a transaction this node has just accepted comes here, so a sender
    /// can't make it do this twice for the same spend. Next round's committee
    /// is included for the last round of an interval, when it is a different
    /// one that gets to propose this.
    async fn forward_transaction(&self, tx: Transaction) {
        for peer_addr in self.committee_socket_addrs().await {
            let request = Request::RelayTransaction(tx.clone());
            tokio::spawn(async move {
                let _ = broadcast::request_vote(peer_addr, request).await;
            });
        }
    }

    async fn committee_socket_addrs(&self) -> Vec<SocketAddr> {
        let round = self.current_round();
        let mut merged: HashMap<Address, SocketAddr> = HashMap::new();
        let seeds = self.seed_snapshot();
        {
            let state = self.state.lock().await;
            for round in [round, round + 1] {
                for (address, _) in Self::committee_for(&state, round).iter() {
                    let listed = state.registry.nodes().get(address).map(|entry| entry.socket_addr);
                    if let Some(socket_addr) = listed.or_else(|| seeds.get(address).copied()) {
                        merged.insert(*address, socket_addr);
                    }
                }
            }
        }
        merged.remove(&self.address());
        for (address, announcement) in self.peer_announcements.lock().await.iter() {
            if let Some(socket_addr) = merged.get_mut(address) {
                *socket_addr = announcement.socket_addr;
            }
        }
        merged.into_values().collect()
    }

    /// The deterministic round number for the current wall-clock time,
    /// given this network's shared genesis timestamp.
    pub fn current_round(&self) -> u64 {
        self.clock.now().saturating_sub(self.genesis_time) / ROUND_DURATION.as_secs()
    }

    /// Which fallback slot (0-based) of the *current* round we're in
    /// right now, purely from wall-clock time -- see
    /// [`PROPOSER_SLOT_DURATION`] and [`Self::run_round`]. Slot 0 is the
    /// round's primary pick; each later slot gives the next candidate in
    /// the same deterministic weighted order a turn once enough of the
    /// round has elapsed without anyone earlier producing a block.
    ///
    /// Deliberately not read internally by [`Self::run_round`] -- it
    /// takes `slot` as an explicit argument instead, so a caller (in practice,
    /// only the round scheduler) decides what "now" means. Tests drive `run_round`
    /// with synthetic, tightly-looped round numbers that have no relation
    /// to real elapsed time; if it read the wall clock internally, this
    /// would compute nonsense slot numbers against every one of them.
    pub fn current_slot(&self) -> usize {
        let elapsed_in_round = self.clock.now().saturating_sub(self.genesis_time) % ROUND_DURATION.as_secs();
        (elapsed_in_round / PROPOSER_SLOT_DURATION.as_secs()) as usize
    }

    /// Everyone eligible to propose, with their selection weight: every
    /// validator, weighted by uptime score (floored at
    /// [`MIN_PROPOSER_WEIGHT`]). Takes the scores explicitly rather than
    /// reading `state`, because ranking a block that competes with the tip
    /// has to use the scores as they were *before* that tip committed (see
    /// [`TipUndo`]).
    ///
    /// Not filtered by this node's record of faults: the order decides
    /// which blocks are valid, which competing block wins, and who gets
    /// marked for a missed turn -- part of the state root -- so it must come
    /// out the same on every node, and that record is local. A validator
    /// with a proven fault stays in the order; nodes that hold the proof
    /// refuse to vote for it, so its turn passes like an offline member's.
    fn candidates(validators: &[(Address, PublicKey)], uptime_scores: &HashMap<Address, f64>) -> Vec<(Address, f64)> {
        validators
            .iter()
            .map(|(addr, _)| {
                let score = uptime_weight(uptime_scores.get(addr).copied());
                (*addr, score.max(MIN_PROPOSER_WEIGHT))
            })
            .collect()
    }

    /// Where `proposer` sits in the deterministic order for `round` on top
    /// of `parent_hash` (0 = primary pick), or `None` if it isn't eligible
    /// at all (not a member).
    fn proposer_rank(
        round: u64,
        parent_hash: Hash256,
        committee: &[(Address, PublicKey)],
        standing: StandingRef<'_>,
        proposer: &Address,
    ) -> Option<usize> {
        Self::proposer_order(round, parent_hash, committee, standing)
            .iter()
            .position(|a| a == proposer)
    }

    /// Deterministically compute the *full* weighted proposer order for a
    /// round: every node computes the same answer from the same (parent
    /// block hash, round, candidate set) triple, with no need to ask
    /// anyone -- which is why no node's local record of faults goes into it
    /// (see [`Self::candidates`]). The order is what makes
    /// fallback possible without any extra message flow: slot 0's
    /// candidate is the primary pick, and if the round elapses far enough
    /// without a block, every node independently already knows slot 1's
    /// candidate is up next, using nothing but data everyone already
    /// agreed on.
    ///
    /// Members that missed too many turns, or made a block too recently,
    /// come after everyone else rather than in the draw: see
    /// [`crate::proposers`].
    fn proposer_order(
        round: u64,
        parent_hash: Hash256,
        committee: &[(Address, PublicKey)],
        standing: StandingRef<'_>,
    ) -> Vec<Address> {
        let candidates = Self::candidates(committee, standing.uptime);
        let cooldown = cooldown_blocks(standing.listed);
        let (running, held_back) = partition(candidates, standing.proposers, round, standing.next_block, cooldown);

        let mut order = if running.is_empty() {
            Vec::new()
        } else {
            let mut seed_input = Vec::with_capacity(40);
            seed_input.extend_from_slice(parent_hash.as_bytes());
            seed_input.extend_from_slice(&round.to_be_bytes());
            let seed = sha256(&seed_input);
            let mut rng = StdRng::from_seed(*seed.as_bytes());
            select_proposer_order(&running, &mut rng)
        };
        order.extend(held_back);
        order
    }

    /// What goes into a block built on the tip: per sender the one pending
    /// transaction, unless [`SENDER_SPACING_ROUNDS`] holds it back. When
    /// more wait than fit, the highest fees go first, then the oldest; what
    /// is chosen is put in the order a block needs, see
    /// [`sort_new_transactions`]. The rest stay pending for the next round.
    fn select_transactions(state: &NodeState, round: u64, max: usize) -> Vec<Transaction> {
        let spaced = state.recent_senders(round);
        let mut chosen = HashSet::new();
        let mut txs: Vec<Transaction> = state.pending.values().map(|p| p.tx.clone()).filter(|tx| !spaced.contains(&tx.from())).collect();
        txs.sort_by_key(|tx| (std::cmp::Reverse(tx.body.fee), tx.body.timestamp, tx.hash()));
        txs.retain(|tx| chosen.insert(tx.from()));
        txs.truncate(max);
        sort_new_transactions(&mut txs);
        txs
    }

    fn sweep_expired_locks(state: &mut NodeState) {
        let now = Instant::now();
        let expired: Vec<Hash256> = state
            .pending
            .iter()
            .filter(|(_, entry)| now.duration_since(entry.locked_at) >= LOCK_TIMEOUT)
            .map(|(hash, _)| *hash)
            .collect();
        for hash in expired {
            if let Some(entry) = state.pending.remove(&hash) {
                let _ = state.ledger.release_lock(&entry.tx);
            }
        }
    }

    /// Run one round: if (and only if) this node is the candidate whose
    /// turn it currently is for `round` at fallback slot `slot` -- 0 is
    /// the primary pick, and the caller is expected to pass the next slot
    /// (see [`Self::current_slot`]) once [`PROPOSER_SLOT_DURATION`] has
    /// passed without the round producing a block -- assemble a block
    /// from currently pending transactions, commit it locally, and
    /// announce it to every peer. Returns the produced block, if any.
    ///
    /// No coordination message is needed to make the fallback work:
    /// every node already has everything it needs (the parent hash, the
    /// round, and the candidate set) to compute the exact same order and
    /// the exact same "whose slot is this" answer purely from its own
    /// clock, so a slow or offline primary just means the network
    /// converges on the next candidate on its own, independently, at the
    /// same wall-clock moment.
    pub async fn run_round(&self, round: u64, slot: usize) -> Result<Option<Block>, NetworkError> {
        let (parent_hash, committee, order, already_filled, reports_wanted) = {
            let state = self.state.lock().await;
            let parent_hash = state.chain.last().map(Block::hash).unwrap_or(Hash256::ZERO);
            let already_filled = state.chain.last().map(|b| b.header.height) == Some(round);
            let committee = Self::committee_for(&state, round);
            let order = Self::proposer_order(round, parent_hash, &committee, state.standing());
            // A block reports on the interval before it, if none has yet. One
            // with only registrations can't pay it out, so leaves that to the
            // next one, except when the chain needs it to get going again.
            let silent_rounds = round.saturating_sub(state.chain.last().map_or(0, |parent| parent.header.height));
            let worth_reporting = !state.pending.is_empty()
                || (!state.pending_registrations.is_empty() && emergency_quorum(committee.len(), silent_rounds).is_some());
            let reports_wanted = (round / COMMITTEE_INTERVAL_ROUNDS)
                .checked_sub(1)
                .filter(|previous| worth_reporting && state.registry.last_reported_interval().is_none_or(|last| last < *previous))
                .map(|previous| (previous, Self::committee_of(&state, previous)));
            (parent_hash, committee, order, already_filled, reports_wanted)
        };

        if already_filled {
            return Ok(None);
        }

        if order.get(slot) != Some(&self.address()) {
            return Ok(None);
        }

        let reports = match &reports_wanted {
            Some((previous, reporters)) => self.gather_reports(*previous, reporters).await,
            None => Vec::new(),
        };

        let (proposal, votes_needed, genesis, seal) = {
            let mut state = self.state.lock().await;
            // Re-check under the lock: a peer's block for this round
            // (from an earlier or later slot's candidate racing ahead)
            // may have landed while we were computing the order above.
            if state.chain.last().map(|b| b.header.height) == Some(round) {
                return Ok(None);
            }
            Self::sweep_expired_locks(&mut state);

            let now = self.clock.now();
            let NodeState {
                registry,
                pending_registrations,
                ..
            } = &mut *state;
            pending_registrations.retain(|_, registration| registration_of_this_chain(self.genesis_time, registration) && registry.check(registration, round, now).is_ok());

            let txs = Self::select_transactions(&state, round, self.max_block_transactions);
            if txs.is_empty() && state.pending_registrations.is_empty() {
                return Ok(None);
            }

            let mut registrations: Vec<Registration> = state.pending_registrations.values().cloned().collect();
            registrations.sort_by_key(Registration::hash);
            registrations.truncate(MAX_BLOCK_REGISTRATIONS);

            // This node's step down its hash chain, if it has one that counts:
            // see [`depan_core::SeedCommitment`].
            let interval = round / COMMITTEE_INTERVAL_ROUNDS;
            let seed_reveal = state
                .registry
                .reveal_chain(&self.address())
                .filter(|chain| chain.usable_in(interval))
                .and_then(|chain| SeedCommitment::reveal(&self.keypair, chain.start, interval));
            let proposal = Block::propose_revealing(
                &self.keypair,
                self.chain_id,
                round,
                now,
                parent_hash,
                txs,
                registrations,
                reports,
                seed_reveal,
            )?;
            let rule = Self::certificate_rule(&state, &proposal, &committee);
            let votes_needed = rule.needed;
            // After three days of silence the genesis members are asked too.
            let genesis = if rule.genesis { state.registry.genesis_members() } else { Vec::new() };
            // What the votes will vouch for: the state at the parent, which is
            // this node's tip. See [`BlockVote::sign_sealed`].
            let seal = Some(Self::tip_root(&mut state).1);
            (proposal, votes_needed, genesis, seal)
        };

        // Nothing is committed yet: first find out whether the rest of
        // the network agrees this block belongs on this history. The lock
        // is deliberately not held across this -- peers answering need to
        // read their own state, and one of them may well be announcing a
        // block to us at the same moment.
        //
        // Only the committee is asked: nobody else's vote counts. And only
        // until enough have said yes, so a slow member doesn't keep the block
        // waiting into the next proposer's turn.
        let mut voters = committee.to_vec();
        voters.extend(genesis.iter().filter(|(address, _)| !committee.iter().any(|(member, _)| member == address)).cloned());
        let members = self.member_socket_addrs(&voters).await;
        let mut votes = Vec::new();
        let mut wanted: BTreeSet<Turn> = BTreeSet::new();
        let mut own_needs_proofs = false;
        match self.vote_with_proofs(&proposal, &[]).await {
            VoteAnswer::Vote(own) => votes.push(own),
            VoteAnswer::NeedProofs(turns) => {
                own_needs_proofs = true;
                wanted.extend(turns);
            }
            VoteAnswer::Refused => {}
        }
        let (reached, waiting) = Self::collect_votes(&self.pool, &proposal, members.clone(), Vec::new(), &mut votes, &committee, votes_needed, &genesis, seal).await;

        // Members that voted in an earlier turn want proof it is dead: ask
        // the committee for skip statements, then ask them again.
        if !reached && (own_needs_proofs || !waiting.is_empty()) {
            for (_, turns) in &waiting {
                wanted.extend(turns.iter().copied());
            }
            let turns: Vec<Turn> = wanted.into_iter().take(MAX_TURNS_PER_REQUEST).collect();
            let proofs = self.gather_skip_proofs(&members, &turns).await;
            if own_needs_proofs {
                if let VoteAnswer::Vote(own) = self.vote_with_proofs(&proposal, &proofs).await {
                    votes.push(own);
                }
            }
            let asked_again: Vec<(Address, SocketAddr)> = waiting.into_iter().map(|(member, _)| member).collect();
            Self::collect_votes(&self.pool, &proposal, asked_again, proofs, &mut votes, &committee, votes_needed, &genesis, seal).await;
        }

        let mut block = proposal;
        block.votes = votes;
        // Keeps exactly the signatures that prove the threshold, and
        // fails if they don't: not enough of the network stands where we
        // do, so the round produces nothing rather than a block only we
        // believe in. The transactions stay pending for the next one.
        if !Self::settle_certificate(&mut block, &committee, votes_needed, &genesis, seal) {
            return Ok(None);
        }

        {
            let mut state = self.state.lock().await;
            // The certificate says a quorum saw this block extend *that*
            // parent, so if our own tip moved while we were collecting
            // votes, this block no longer goes here.
            let tip = state.chain.last().map(Block::hash).unwrap_or(Hash256::ZERO);
            if tip != parent_hash {
                return Ok(None);
            }
            let registered = Self::commit_block_locally(&mut state, &block);
            if let Some(storage) = &self.storage {
                for (address, public_key) in &registered {
                    let _ = storage.append_key(*address, public_key).await;
                }
                let _ = storage.append_block(state.committed, &block).await;
            let _ = storage.put_header(state.committed, &block.header).await;
            }
            state.push_block(block.clone());
            self.snapshot_ledger_if_due(&mut state).await;
            self.prune_old_blocks(&state).await;
        }

        // To the committee, which proposes the next block, and to a few others
        // at random, from whom it spreads: see [`BLOCK_RELAY_FANOUT`].
        let mut targets = self.committee_socket_addrs().await;
        targets.extend(self.random_peers(BLOCK_RELAY_FANOUT).await);
        targets.sort();
        targets.dedup();
        self.announce_to(targets, &block);

        Ok(Some(block))
    }

    /// Announce a block, compactly, and send it whole if the peer says
    /// it couldn't rebuild it -- see [`Request::AnnounceWholeBlock`].
    async fn announce_block(pool: &crate::pool::ConnectionPool, peer_addr: SocketAddr, block: Block) -> Result<(), NetworkError> {
        let response = pool.exchange(peer_addr, &Request::AnnounceBlock(block.to_compact()), ANNOUNCE_TIMEOUT).await?;
        if matches!(response, Response::NeedWholeBlock) {
            pool.exchange(peer_addr, &Request::AnnounceWholeBlock(block), ANNOUNCE_TIMEOUT).await?;
        }
        Ok(())
    }

    /// Send `block` to `targets`, each in a task of its own: see
    /// [`Self::announce_block`].
    fn announce_to(&self, targets: Vec<SocketAddr>, block: &Block) {
        for peer_addr in targets {
            let (block, pool) = (block.clone(), Arc::clone(&self.pool));
            tokio::spawn(async move {
                let _ = Self::announce_block(&pool, peer_addr, block).await;
            });
        }
    }

    /// Pass a block this node has just taken on to a few peers at random,
    /// see [`BLOCK_RELAY_FANOUT`]. Only a block of about now: catching up on
    /// older ones is what a sync is for.
    async fn relay_block(&self, block: &Block) {
        if block.header.height.saturating_add(2) < self.current_round() {
            return;
        }
        let targets = self.random_peers(BLOCK_RELAY_FANOUT).await;
        self.announce_to(targets, block);
    }
}

/// Seconds since 1970 as a date and time in UTC, for a log line. Written out
/// here because a timestamp in a log is all this crate would want a date
/// library for. The days to a date go by Howard Hinnant's `civil_from_days`.
fn utc_time(unix_secs: u64) -> String {
    let (days, secs) = (unix_secs / 86_400, unix_secs % 86_400);
    let z = days + 719_468;
    let era = z / 146_097;
    let day_of_era = z % 146_097;
    let year_of_era = (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let shifted_month = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * shifted_month + 2) / 5 + 1;
    let month = if shifted_month < 10 { shifted_month + 3 } else { shifted_month - 9 };
    let year = year_of_era + era * 400 + u64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02} {:02}:{:02}:{:02} UTC",
        secs / 3_600,
        secs % 3_600 / 60,
        secs % 60
    )
}

#[cfg(test)]
mod utc_time_tests {
    use super::utc_time;

    #[test]
    fn dates_come_out_right() {
        assert_eq!(utc_time(0), "1970-01-01 00:00:00 UTC");
        assert_eq!(utc_time(951_782_400), "2000-02-29 00:00:00 UTC");
        assert_eq!(utc_time(1_793_784_678), "2026-11-04 09:31:18 UTC");
        assert_eq!(utc_time(1_798_761_599), "2026-12-31 23:59:59 UTC");
    }
}


#[cfg(test)]
mod root_comparison_tests {
    use super::*;

    /// Another node on the same block with another state root is noticed and
    /// counted; one on another block, or with the same root, is not.
    #[tokio::test]
    async fn another_state_at_the_same_block_is_noticed() {
        let keypair = KeyPair::generate();
        let validators = vec![(keypair.address(), keypair.public_key().clone())];
        let node = Node::new(keypair, depan_core::ChainId(42), validators, 1_700_000_000).with_clock(Clock::manual(1_700_000_065));
        let payer = KeyPair::generate();
        node.credit_genesis(payer.address(), 1_000_000).await.unwrap();
        let tx = Transaction::new_signed(&payer, depan_core::ChainId(42), 0, KeyPair::generate().address(), 1_000, 1_700_000_061)
            .unwrap();
        node.submit_transaction(tx).await;
        node.run_round(1, 0).await.unwrap().expect("a block");

        let mut state = node.state.lock().await;
        let (tip, root) = Node::tip_root(&mut state);
        assert!(!Node::compare_root(&mut state, "peer", tip, root));
        assert!(!Node::compare_root(&mut state, "peer", depan_crypto::sha256(b"elsewhere"), depan_crypto::sha256(b"x")));
        assert!(Node::compare_root(&mut state, "peer", tip, depan_crypto::sha256(b"another state")));
        assert_eq!(state.root_mismatches, 1);
    }
}

#[cfg(test)]
mod genesis_approval_tests {
    use super::*;

    fn entry(key: &KeyPair) -> (Address, PublicKey) {
        (key.address(), key.public_key().clone())
    }

    /// With the last resort quorum a third of the committee is enough, but
    /// only with a majority of the genesis members, who need not be on the
    /// committee, voting for the same block.
    #[test]
    fn the_last_resort_needs_a_majority_of_the_genesis_members() {
        let committee_keys: Vec<KeyPair> = (0..3).map(|_| KeyPair::generate()).collect();
        let genesis_keys: Vec<KeyPair> = (0..3).map(|_| KeyPair::generate()).collect();
        let committee: Vec<(Address, PublicKey)> = committee_keys.iter().map(entry).collect();
        let genesis: Vec<(Address, PublicKey)> = genesis_keys.iter().map(entry).collect();
        let seal = Some(depan_crypto::sha256(b"state"));
        let payment = Transaction::new_signed(&KeyPair::generate(), depan_core::ChainId(42), 0, KeyPair::generate().address(), 1, 1_800_000_000).unwrap();
        let proposed = Block::propose(&committee_keys[0], depan_core::ChainId(42), 5, 1_800_000_000, Hash256::ZERO, vec![payment]).unwrap();
        let hash = proposed.hash();
        let with = |voters: &[&KeyPair]| {
            let mut block = proposed.clone();
            block.votes = voters.iter().map(|key| BlockVote::sign_sealed(key, hash, seal)).collect();
            block
        };

        let mut one_genesis = with(&[&committee_keys[0], &genesis_keys[0]]);
        assert!(!Node::settle_certificate(&mut one_genesis, &committee, 1, &genesis, seal), "one genesis member of three");

        let mut two_genesis = with(&[&committee_keys[0], &genesis_keys[0], &genesis_keys[1]]);
        assert!(Node::settle_certificate(&mut two_genesis, &committee, 1, &genesis, seal));
        assert_eq!(two_genesis.votes.len(), 3, "the genesis votes stay in the certificate");

        let mut no_committee = with(&[&genesis_keys[0], &genesis_keys[1]]);
        assert!(!Node::settle_certificate(&mut no_committee, &committee, 1, &genesis, seal), "and the third of the committee still counts");
    }
}
