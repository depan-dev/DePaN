use std::io::ErrorKind;
use std::path::{Path, PathBuf};



use depan_core::{AccountRecord, Block, NetworkRegistry, ValidatorReputation};
use depan_crypto::{Address, Hash256};
use serde::{Deserialize, Serialize};
use std::io::SeekFrom;
use tokio::fs::{self, File, OpenOptions};
use tokio::io::{AsyncReadExt, AsyncSeekExt};

use crate::earnings::EarningsRecord;
use crate::error::NetworkError;
use crate::proposers::ProposerRecord;
use crate::skip::Turn;
use crate::wire::{read_message, write_message};

/// On-disk persistence for one node, rooted at a directory. Four kinds of
/// state, because they can't all be reconstructed the same way:
///
/// - `blocks-000000.log`, `blocks-000001.log`, ...: the canonical chain,
///   block by block, in segments of [`SEGMENT_BLOCKS`]. Position in the
///   segment is position in the chain, which is what lets a node read
///   block 40,000 with one seek instead of reading the 39,999 before it.
///   A reorganization truncates rather than appending the replacement
///   after what it replaced -- bounded by `MAX_REORG_DEPTH`, so it is a
///   rewrite of at most three blocks. Segments are what makes pruning
///   cheap: dropping old history is deleting whole files, never
///   rewriting one (see [`Storage::prune_before_round`]).
/// - `ledger.json`: balances and nonces as of a given height, written
///   every so often so a restart replays only what came after it rather
///   than the whole chain. A shortcut to an answer the chain already
///   has, and checked against the chain before it is believed.
/// - `credits.log`: every ledger credit that *isn't* in a block -- the
///   genesis allocation works this way (see `Node::credit_genesis`), and so
///   does the REPL's `credit` testnet shortcut. None of these are
///   recoverable by replaying the block log, so they get their own append-
///   only log, replayed the same way after it.
/// - `reputation.json`: excluded validators. Can't be replayed from
///   either log -- proof of a fault (an invalid block, or the losing side
///   of an equivocation) is never itself committed anywhere.
/// - `vote.json`: the last block this node voted to certify. Also not
///   replayable -- a vote this node gave away lives in *other* nodes'
///   blocks, not necessarily in its own chain -- and it has to survive a
///   crash, since the whole value of a quorum certificate rests on no
///   validator ever signing two different blocks for one round.
/// - `vesting.json`: the founder's vesting *progress counter* (how much
///   has unlocked so far) -- distinct from the actual credited amount
///   (which lives in `credits.log`): this is needed to compute how much
///   is newly unlocked on the next release, and is a function of
///   wall-clock time, not of any transaction or credit.
#[derive(Clone)]
pub struct Storage {
    dir: PathBuf,
}

/// How many blocks one segment file holds.
///
/// A segment is the unit of pruning: it goes when everything in it can
/// go. Smaller means finer-grained pruning and more files; larger means
/// a node holds more than it asked to.
///
/// At a block a minute this is about four hours' worth, so a node
/// over-keeps by at most that -- 1.5 GB at full blocks -- and a year is
/// two thousand files rather than half a million.
const SEGMENT_BLOCKS: usize = 256;

/// `proofs-<interval>.log`: the storage proofs a node saw that interval, see
/// [`Storage::append_storage_proof`].
const PROOFS_PREFIX: &str = "proofs-";

/// Blocks read from disk in order, one at a time -- see
/// [`Storage::blocks_from`].
pub struct BlockReader {
    storage: Storage,
    next: usize,
    end: usize,
    /// The segment being read: its number, where each block in it
    /// starts, and the open handle.
    ///
    /// Held across calls rather than worked out per block. Locating a
    /// block on its own means walking that segment's length prefixes --
    /// a seek each -- which is fine once for a segment and quadratic
    /// once for every block in it. Replaying 300 blocks did 77,000
    /// seeks before this was kept.
    open: Option<(usize, Vec<u64>, File)>,
}

impl BlockReader {
    /// The next block, or `None` once they have all been handed over.
    pub async fn next(&mut self) -> Result<Option<Block>, NetworkError> {
        if self.next >= self.end {
            return Ok(None);
        }
        let segment = self.next / SEGMENT_BLOCKS;
        let index = self.next % SEGMENT_BLOCKS;
        if self.open.as_ref().map(|(held, _, _)| *held) != Some(segment) {
            let offsets = self.storage.segment_offsets(segment).await?;
            let file = File::open(self.storage.segment_path(segment)).await?;
            self.open = Some((segment, offsets, file));
        }
        let Some((_, offsets, file)) = &mut self.open else {
            return Ok(None);
        };
        if index + 1 >= offsets.len() {
            return Ok(None);
        }
        file.seek(SeekFrom::Start(offsets[index])).await?;
        let block = read_message(file).await?;
        self.next += 1;
        Ok(Some(block))
    }

    /// Where the next block will come from. A reader can start above
    /// what was asked for, when the earlier blocks have been pruned.
    pub fn position(&self) -> usize {
        self.next
    }
}

/// The ledger as it stood after a given number of blocks, so a restart
/// can pick up from there instead of replaying the whole chain.
///
/// Without one, `Node::load` rebuilt every balance from the first block
/// ever committed: measured at about 25 µs per transaction, which is 36
/// seconds of startup per day of full blocks and nearly four hours after
/// a year. The chain is the record; this is a shortcut to the same
/// answer, checked against the chain before it is believed.
///
/// `uptime_scores` rides along because it is derived the same way --
/// purely from committed blocks -- and would otherwise be the one thing
/// still forcing a full replay.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LedgerSnapshot {
    /// How many blocks had been committed when this was written. Also
    /// where a replay picks up.
    pub height: usize,
    /// Hash of the block at `height - 1`, so a restart can tell whether
    /// the chain on disk still agrees with what this snapshot describes.
    pub tip: Option<Hash256>,
    pub accounts: Vec<AccountRecord>,
    /// Sorted pairs rather than a map: a JSON object needs string keys,
    /// and an address is twenty bytes. Writing it as a map silently
    /// failed to serialize, which the `let _ =` around the write then
    /// swallowed -- a snapshot that never appeared and never complained.
    pub uptime_scores: Vec<(Address, f64)>,
    /// The list of nodes and pools, derived from blocks in the same way.
    pub registry: NetworkRegistry,
    /// The committee serving at this height: its interval and its members,
    /// with their keys, since a member can have left the list by now.
    pub committee: Option<(u64, Vec<(Address, Vec<u8>)>)>,
    /// The committee before it, whose reports the next block may still carry.
    pub reporters: Option<(u64, Vec<(Address, Vec<u8>)>)>,
    /// The committee drawn an interval ahead.
    #[serde(default)]
    pub next_committee: Option<(u64, Vec<(Address, Vec<u8>)>)>,
    /// Who may propose: reliability and the last block made, per member.
    #[serde(default)]
    pub proposers: ProposerRecord,
}

/// What this node voted for and promised not to vote for. See
/// `Node::vote_on_block` and [`crate::skip`].
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct VoteRecord {
    /// Every vote of the latest round this node voted in. The hash is kept
    /// so that being asked twice about the *same* block -- a retried
    /// request, or a second proposer relaying it -- is still answered with
    /// a vote, while a different block in that turn is refused.
    pub votes: Vec<CastVote>,
    /// Turns this node signed a skip statement for, of recent rounds.
    pub skips: Vec<Turn>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CastVote {
    pub turn: Turn,
    pub block_hash: Hash256,
}

impl Storage {
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Storage { dir: dir.into() }
    }

    /// Where the ledger database lives: see [`crate::state_db`].
    pub fn state_db_path(&self) -> PathBuf {
        self.dir.join("state.redb")
    }

    /// Make sure the data directory exists.
    pub async fn create_dir(&self) -> Result<(), NetworkError> {
        self.ensure_dir().await
    }

    fn chain_path(&self) -> PathBuf {
        self.dir.join("chain.json")
    }

    /// Mark the files here as belonging to the chain with `chain_id` that
    /// started at `genesis_time`. If they belong to another one -- the chain
    /// was started over, with a new genesis time -- they are moved aside
    /// first, into `vorige-keten-<chain>-<its genesis time>`, and that folder is
    /// returned: blocks of one chain are no use on another, and replaying
    /// them would only make the node refuse to start. `api.token` stays, it
    /// is not about the chain. A directory without the mark yet is taken to
    /// be of this chain, unless its first block is older than `genesis_time`:
    /// no block of this chain can be.
    pub async fn claim_for_chain(&self, chain_id: u64, genesis_time: u64) -> Result<Option<PathBuf>, NetworkError> {
        #[derive(Serialize, Deserialize, PartialEq)]
        struct ChainMark {
            chain_id: u64,
            genesis_time: u64,
        }
        self.ensure_dir().await?;
        let ours = ChainMark { chain_id, genesis_time };
        let mut moved = None;
        let other = match read_json_snapshot::<ChainMark>(self.chain_path()).await? {
            Some(theirs) if theirs == ours => return Ok(None),
            // The same id started over: everything the earlier chain signed is
            // valid on this one too, since signatures bind the id and not the
            // genesis. What keeps its payments and blocks from counting here is
            // their date -- nothing stamped before `genesis_time` belongs to
            // this chain -- so this chain has to begin after the earlier one
            // ended. A genesis time back in its days is refused outright.
            Some(theirs) if theirs.chain_id == chain_id => {
                let tip = match self.chain_height().await? {
                    0 => None,
                    height => self.block_at(height - 1).await?,
                };
                let ended = tip.map_or(theirs.genesis_time, |block| block.header.timestamp.max(theirs.genesis_time));
                if genesis_time <= ended {
                    return Err(NetworkError::Corrupt(format!(
                        "chain {chain_id} is started over with genesis_time {genesis_time}, but the chain it replaces ran until \
                         {ended}: its payments and blocks would count again on the new one. Pick a genesis_time after {ended}."
                    )));
                }
                Some(format!("vorige-keten-{}-{}", theirs.chain_id, theirs.genesis_time))
            }
            Some(theirs) => Some(format!("vorige-keten-{}-{}", theirs.chain_id, theirs.genesis_time)),
            None => match self.block_at(self.first_position().await?).await {
                Ok(Some(first)) if first.header.timestamp < genesis_time => {
                    Some(format!("vorige-keten-{chain_id}-voor-{genesis_time}"))
                }
                _ => None,
            },
        };
        if let Some(other) = other {
            let aside = self.dir.join(other);
            fs::create_dir_all(&aside).await?;
            let mut entries = fs::read_dir(&self.dir).await?;
            while let Some(entry) = entries.next_entry().await? {
                let name = entry.file_name();
                let name_str = name.to_string_lossy();
                if name_str == "api.token" || name_str.starts_with("vorige-keten-") {
                    continue;
                }
                fs::rename(entry.path(), aside.join(&name)).await?;
            }
            moved = Some(aside);
        }
        write_json_snapshot(self.chain_path(), &ours).await?;
        Ok(moved)
    }

    fn credits_path(&self) -> PathBuf {
        self.dir.join("credits.log")
    }

    fn keys_path(&self) -> PathBuf {
        self.dir.join("keys.log")
    }

    fn heartbeats_path(&self, interval: u64) -> PathBuf {
        self.dir.join(format!("heartbeats-{interval}.log"))
    }

    fn reputation_path(&self) -> PathBuf {
        self.dir.join("reputation.json")
    }

    fn vote_path(&self) -> PathBuf {
        self.dir.join("vote.json")
    }

    fn ledger_path(&self) -> PathBuf {
        self.dir.join("ledger.json")
    }

    fn earnings_path(&self) -> PathBuf {
        self.dir.join("earnings.json")
    }

    fn genesis_applied_marker_path(&self) -> PathBuf {
        self.dir.join("genesis.applied")
    }

    async fn ensure_dir(&self) -> Result<(), NetworkError> {
        fs::create_dir_all(&self.dir).await?;
        Ok(())
    }

    /// Append one block. Call this right after committing so a crash
    /// immediately after still has it durably on disk.
    ///
    /// Blocks live in segments of [`SEGMENT_BLOCKS`], named for the
    /// range they hold, and each segment holds the *canonical* chain for
    /// its range: a reorganization truncates rather than appending the
    /// replacement after what it replaced. Position in the file is
    /// therefore position in the chain, which is what lets a node read
    /// block 40,000 with one seek -- and, because a segment is a whole
    /// file, lets it drop block 0 to 40,000 by deleting one.
    pub async fn append_block(&self, position: usize, block: &Block) -> Result<(), NetworkError> {
        self.ensure_dir().await?;
        let path = self.segment_path(position / SEGMENT_BLOCKS);
        let mut file = OpenOptions::new().create(true).append(true).open(path).await?;
        write_message(&mut file, block).await
    }

    /// The owner's votes on update proposals: see `docs/update-ontwerp.md` §5.
    pub async fn read_votes(&self) -> std::collections::BTreeMap<u32, bool> {
        match fs::read(self.dir.join("votes.json")).await {
            Ok(bytes) => serde_json::from_slice(&bytes).unwrap_or_default(),
            Err(_) => Default::default(),
        }
    }

    pub async fn write_votes(&self, votes: &std::collections::BTreeMap<u32, bool>) -> Result<(), NetworkError> {
        self.ensure_dir().await?;
        fs::write(self.dir.join("votes.json"), serde_json::to_vec_pretty(votes)?).await?;
        Ok(())
    }

    fn headers_path(&self) -> PathBuf {
        self.dir.join("headers.log")
    }

    /// Write the header of the block at `position`, in its fixed place in
    /// `headers.log`: every header since the genesis block, kept whatever
    /// the retention (`docs/snapshot-ontwerp.md` §13.5). Whatever stood at
    /// or after that place goes, which is what a reorganization needs.
    pub async fn put_header(&self, position: usize, header: &depan_core::BlockHeader) -> Result<(), NetworkError> {
        use tokio::io::{AsyncSeekExt, AsyncWriteExt};
        self.ensure_dir().await?;
        let record = depan_core::BlockHeader::MAX_CANONICAL_BYTES;
        let mut bytes = header.canonical_bytes();
        bytes.resize(record, 0);
        let mut file = OpenOptions::new().create(true).write(true).truncate(false).open(self.headers_path()).await?;
        let offset = (position * record) as u64;
        file.set_len(offset).await?;
        file.seek(std::io::SeekFrom::Start(offset)).await?;
        file.write_all(&bytes).await?;
        Ok(())
    }

    /// The header of the block at `position`, if `headers.log` has it.
    pub async fn header_at(&self, position: usize) -> Result<Option<depan_core::BlockHeader>, NetworkError> {
        use tokio::io::{AsyncReadExt, AsyncSeekExt};
        let record = depan_core::BlockHeader::MAX_CANONICAL_BYTES;
        let Ok(mut file) = fs::File::open(self.headers_path()).await else {
            return Ok(None);
        };
        let offset = (position * record) as u64;
        if file.metadata().await?.len() < offset + record as u64 {
            return Ok(None);
        }
        file.seek(std::io::SeekFrom::Start(offset)).await?;
        let mut bytes = vec![0u8; record];
        file.read_exact(&mut bytes).await?;
        Ok(depan_core::BlockHeader::from_canonical(&bytes))
    }

    /// How many headers `headers.log` holds.
    pub async fn header_count(&self) -> usize {
        match fs::metadata(self.headers_path()).await {
            Ok(meta) => meta.len() as usize / depan_core::BlockHeader::MAX_CANONICAL_BYTES,
            Err(_) => 0,
        }
    }

    /// Cut the chain back to `height` blocks, for a reorganization.
    ///
    /// Only ever called for blocks the undo stack proves are undoable --
    /// at most [`MAX_REORG_DEPTH`](crate::Node) of them -- so this can't
    /// reach settled history, and crosses a segment boundary at most
    /// once. A crash part-way leaves the old tail in place, which means
    /// coming back up on the branch that was being abandoned; every
    /// block in it is one this node did commit, and hearing about the
    /// better branch again puts it right.
    pub async fn truncate_blocks(&self, height: usize) -> Result<(), NetworkError> {
        for segment in self.segments().await? {
            let start = segment * SEGMENT_BLOCKS;
            if start >= height {
                fs::remove_file(self.segment_path(segment)).await?;
                continue;
            }
            let offsets = self.segment_offsets(segment).await?;
            let keep = height - start;
            if keep < offsets.len() - 1 {
                let file = OpenOptions::new().write(true).open(self.segment_path(segment)).await?;
                file.set_len(offsets[keep]).await?;
            }
        }
        Ok(())
    }

    /// Forget every block from a round before `before_round`, by
    /// deleting the segments that hold only such blocks -- and never
    /// going past `covered_positions`, the number of blocks a ledger
    /// snapshot accounts for.
    ///
    /// Deleting whole files rather than rewriting: at a full block a
    /// minute the chain is terabytes a year, and copying the part worth
    /// keeping is not a thing a node can do. The cost is granularity --
    /// a segment goes when all of it is prunable -- and the benefit is
    /// that pruning is a few unlinks however much there is.
    ///
    /// Two units, deliberately. The retention window is a span of time,
    /// so it is measured in round numbers, which are what a block
    /// header carries; the snapshot bound is a count of blocks written,
    /// which is a position. On a chain where some rounds pass empty the
    /// two drift apart, and taking either one for the other would mean
    /// either keeping far more than asked or dropping a block nothing
    /// has summarised.
    ///
    /// A segment goes when its *last* block is old enough, which costs
    /// one block read per segment rather than a scan -- blocks are
    /// written in round order, so the last one is the newest thing in
    /// the file.
    pub async fn prune_before_round(
        &self,
        before_round: u64,
        covered_positions: usize,
    ) -> Result<usize, NetworkError> {
        let mut dropped = 0;
        for segment in self.segments().await? {
            let end = (segment + 1) * SEGMENT_BLOCKS;
            if end > covered_positions {
                break; // beyond what the snapshot covers, and so is everything after
            }
            let offsets = self.segment_offsets(segment).await?;
            if offsets.len() < 2 {
                continue;
            }
            let last = self.block_at(segment * SEGMENT_BLOCKS + offsets.len() - 2).await?;
            let Some(last) = last else { continue };
            if last.header.height >= before_round {
                break; // this segment is still inside the window, and so is every later one
            }
            fs::remove_file(self.segment_path(segment)).await?;
            dropped += 1;
        }
        Ok(dropped)
    }

    /// The earliest position still on disk. Everything below it has been
    /// pruned -- see [`Self::prune_before_round`].
    pub async fn first_position(&self) -> Result<usize, NetworkError> {
        Ok(self.segments().await?.first().map(|s| s * SEGMENT_BLOCKS).unwrap_or(0))
    }

    /// One past the last position on disk -- the chain's height.
    pub async fn chain_height(&self) -> Result<usize, NetworkError> {
        let Some(&last) = self.segments().await?.last() else {
            return Ok(0);
        };
        Ok(last * SEGMENT_BLOCKS + self.segment_offsets(last).await?.len() - 1)
    }

    /// The block at `position`, read on its own. `None` if the chain
    /// doesn't reach that far, or no longer reaches back that far.
    pub async fn block_at(&self, position: usize) -> Result<Option<Block>, NetworkError> {
        let segment = position / SEGMENT_BLOCKS;
        let index = position % SEGMENT_BLOCKS;
        let offsets = self.segment_offsets(segment).await?;
        if index + 1 >= offsets.len() {
            return Ok(None);
        }
        let mut file = File::open(self.segment_path(segment)).await?;
        file.seek(SeekFrom::Start(offsets[index])).await?;
        Ok(Some(read_message(&mut file).await?))
    }

    /// Read the blocks from `from` onwards, one at a time.
    ///
    /// One at a time on purpose. Handing back a `Vec` would mean holding
    /// the whole chain in memory to replay it -- which is the thing
    /// snapshots exist to stop, and would reintroduce it on exactly the
    /// path a node takes when it has no snapshot to fall back on.
    pub async fn blocks_from(&self, from: usize) -> Result<BlockReader, NetworkError> {
        Ok(BlockReader {
            storage: self.clone(),
            next: from.max(self.first_position().await?),
            end: self.chain_height().await?,
            open: None,
        })
    }

    fn segment_path(&self, segment: usize) -> PathBuf {
        self.dir.join(format!("blocks-{segment:06}.log"))
    }

    /// Which segments exist, lowest first. Derived from the directory
    /// rather than recorded anywhere: a file is either there or it
    /// isn't, so there is no second copy of the truth to disagree with.
    async fn segments(&self) -> Result<Vec<usize>, NetworkError> {
        let mut found = Vec::new();
        let Ok(mut entries) = fs::read_dir(&self.dir).await else {
            return Ok(found);
        };
        while let Some(entry) = entries.next_entry().await? {
            let name = entry.file_name();
            let name = name.to_string_lossy();
            if let Some(number) = name.strip_prefix("blocks-").and_then(|n| n.strip_suffix(".log")) {
                if let Ok(index) = number.parse::<usize>() {
                    found.push(index);
                }
            }
        }
        found.sort_unstable();
        Ok(found)
    }

    /// Byte offset of every block in one segment, plus one past its end.
    ///
    /// Built by walking the length prefixes -- four bytes read and the
    /// body skipped -- so it costs one seek per block in that segment
    /// rather than parsing it. A segment is bounded, so this is bounded.
    async fn segment_offsets(&self, segment: usize) -> Result<Vec<u64>, NetworkError> {
        let path = self.segment_path(segment);
        if !path.exists() {
            return Ok(vec![0]);
        }
        let mut file = File::open(&path).await?;
        let len = file.metadata().await?.len();
        let mut offsets = vec![0u64];
        let mut at = 0u64;
        while at < len {
            let mut prefix = [0u8; 4];
            if file.seek(SeekFrom::Start(at)).await.is_err() || file.read_exact(&mut prefix).await.is_err() {
                break; // a torn record at the end: stop before it
            }
            let next = at + 4 + u32::from_be_bytes(prefix) as u64;
            if next > len {
                break;
            }
            offsets.push(next);
            at = next;
        }
        Ok(offsets)
    }

    /// Append one direct ledger credit (not part of any block).
    ///
    /// Genesis allocation, vesting releases and the testnet `credit`
    /// shortcut all work this way, and none of them is recoverable by
    /// replaying blocks -- so they get their own log, replayed before
    /// any of them.
    pub async fn append_credit(&self, address: Address, amount: u64) -> Result<(), NetworkError> {
        self.ensure_dir().await?;
        let mut file = OpenOptions::new().create(true).append(true).open(self.credits_path()).await?;
        write_message(&mut file, &(address, amount)).await
    }

    /// Replay every credit in the log, in order. Empty (not an error) if
    /// there's no log yet.
    pub async fn load_credits(&self) -> Result<Vec<(Address, u64)>, NetworkError> {
        let path = self.credits_path();
        if !path.exists() {
            return Ok(Vec::new());
        }
        let mut file = File::open(path).await?;
        let mut items = Vec::new();
        loop {
            match read_message::<_, (Address, u64)>(&mut file).await {
                Ok(item) => items.push(item),
                Err(NetworkError::Io(e)) if e.kind() == ErrorKind::UnexpectedEof => break,
                Err(e) => return Err(e),
            }
        }
        Ok(items)
    }

    /// Record a sender's public key, the first (and only) time that
    /// account's key is seen -- see
    /// [`depan_core::TransactionBody::sender_public_key`].
    ///
    /// An append-only log rather than a field in the ledger snapshot,
    /// for two reasons. A key never changes and is never withdrawn, so
    /// there is nothing for a rewrite to correct; and putting 1952 bytes
    /// per account into a file that is rewritten from scratch every 128
    /// blocks made startup eight times slower than it needed to be, all
    /// of it spent parsing hex that had not changed.
    ///
    /// Never pruned, unlike blocks. The block that carried a key is
    /// deleted within days; the key has to outlive it, or every later
    /// payment from that account becomes unverifiable.
    pub async fn append_key(&self, address: Address, public_key: &[u8]) -> Result<(), NetworkError> {
        self.ensure_dir().await?;
        let mut file = OpenOptions::new().create(true).append(true).open(self.keys_path()).await?;
        write_message(&mut file, &(address, public_key)).await
    }

    /// Every sender key on record, in the order they were registered.
    /// Empty (not an error) if no account has spent yet.
    pub async fn load_keys(&self) -> Result<Vec<(Address, Vec<u8>)>, NetworkError> {
        let path = self.keys_path();
        if !path.exists() {
            return Ok(Vec::new());
        }
        let mut file = File::open(path).await?;
        let mut items = Vec::new();
        loop {
            match read_message::<_, (Address, Vec<u8>)>(&mut file).await {
                Ok(item) => items.push(item),
                Err(NetworkError::Io(e)) if e.kind() == ErrorKind::UnexpectedEof => break,
                Err(e) => return Err(e),
            }
        }
        Ok(items)
    }

    /// Record a heartbeat received for `period`, so that a restart doesn't
    /// turn into a report that everybody missed what came before it.
    pub async fn append_heartbeat(&self, interval: u64, period: u64, sender: Address) -> Result<(), NetworkError> {
        self.ensure_dir().await?;
        let mut file = OpenOptions::new().create(true).append(true).open(self.heartbeats_path(interval)).await?;
        write_message(&mut file, &(period, sender)).await
    }

    /// Every heartbeat still on record. A record that can't be read ends its
    /// file instead of the start of the node: all it costs is part of a report.
    pub async fn load_heartbeats(&self) -> Result<Vec<(u64, Address)>, NetworkError> {
        let mut heartbeats = Vec::new();
        for (_, path) in self.heartbeat_logs().await? {
            let mut file = File::open(path).await?;
            while let Ok(record) = read_message::<_, (u64, Address)>(&mut file).await {
                heartbeats.push(record);
            }
        }
        Ok(heartbeats)
    }

    /// Record that `node` showed during `interval` it keeps what it should,
    /// as `kind`. Like a heartbeat, so that a restart between the end of an
    /// interval and the block that reports on it doesn't cost a pool or an
    /// archive node that hour: the interval is over, it can't be asked again.
    pub async fn append_storage_proof(&self, interval: u64, node: Address, kind: u8) -> Result<(), NetworkError> {
        self.ensure_dir().await?;
        let mut file = OpenOptions::new().create(true).append(true).open(self.dir.join(format!("{PROOFS_PREFIX}{interval}.log"))).await?;
        write_message(&mut file, &(node, kind)).await
    }

    /// Every storage proof still on record, with its interval. A record that
    /// can't be read ends its file, as with the heartbeats.
    pub async fn load_storage_proofs(&self) -> Result<Vec<(u64, Address, u8)>, NetworkError> {
        let mut proofs = Vec::new();
        for (interval, path) in self.interval_logs(PROOFS_PREFIX).await? {
            let mut file = File::open(path).await?;
            while let Ok((node, kind)) = read_message::<_, (Address, u8)>(&mut file).await {
                proofs.push((interval, node, kind));
            }
        }
        Ok(proofs)
    }

    /// Delete the heartbeats and storage proofs of every interval before
    /// `first_kept`.
    pub async fn prune_heartbeats(&self, first_kept: u64) -> Result<(), NetworkError> {
        let mut logs = self.heartbeat_logs().await?;
        logs.extend(self.interval_logs(PROOFS_PREFIX).await?);
        for (interval, path) in logs {
            if interval < first_kept {
                fs::remove_file(path).await?;
            }
        }
        Ok(())
    }

    async fn heartbeat_logs(&self) -> Result<Vec<(u64, PathBuf)>, NetworkError> {
        self.interval_logs("heartbeats-").await
    }

    /// The `<prefix><interval>.log` files in the data directory.
    async fn interval_logs(&self, prefix: &str) -> Result<Vec<(u64, PathBuf)>, NetworkError> {
        let mut logs = Vec::new();
        let mut entries = match fs::read_dir(&self.dir).await {
            Ok(entries) => entries,
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(logs),
            Err(e) => return Err(e.into()),
        };
        while let Some(entry) = entries.next_entry().await? {
            let name = entry.file_name();
            let interval = name
                .to_str()
                .and_then(|name| name.strip_prefix(prefix))
                .and_then(|name| name.strip_suffix(".log"))
                .and_then(|interval| interval.parse().ok());
            if let Some(interval) = interval {
                logs.push((interval, entry.path()));
            }
        }
        Ok(logs)
    }

    pub async fn save_reputation(&self, reputation: &ValidatorReputation) -> Result<(), NetworkError> {
        self.ensure_dir().await?;
        write_json_snapshot(self.reputation_path(), reputation).await
    }

    /// Empty (default) reputation if there's no snapshot yet.
    pub async fn load_reputation(&self) -> Result<ValidatorReputation, NetworkError> {
        Ok(read_json_snapshot(self.reputation_path()).await?.unwrap_or_default())
    }

    /// Record the block this node just voted for. Must complete *before*
    /// the vote leaves the node: a vote that reached a proposer but not
    /// the disk would let a restart sign a competing block for the same
    /// round, which is exactly the double-signing a certificate is
    /// supposed to make impossible.
    pub async fn save_vote(&self, vote: &VoteRecord) -> Result<(), NetworkError> {
        self.ensure_dir().await?;
        write_json_snapshot(self.vote_path(), vote).await
    }

    /// Empty if this node has never voted.
    pub async fn load_vote(&self) -> Result<VoteRecord, NetworkError> {
        Ok(read_json_snapshot(self.vote_path()).await?.unwrap_or_default())
    }

    /// Write the ledger as it stands after `height` blocks, so a restart
    /// doesn't have to rebuild it from the beginning of the chain.
    ///
    /// Replaces the file each time rather than accumulating: one
    /// snapshot is all that's useful, and a half-written one is
    /// recovered from by ignoring it (see [`Self::load_ledger`]) and
    /// replaying, which is exactly what happened before snapshots
    /// existed.
    pub async fn save_ledger(&self, snapshot: &LedgerSnapshot) -> Result<(), NetworkError> {
        self.ensure_dir().await?;
        write_json_snapshot(self.ledger_path(), snapshot).await
    }

    /// The ledger snapshot, if there is a usable one.
    ///
    /// `None` -- and therefore a full replay -- when there is no
    /// snapshot, or when the file doesn't parse. Deliberately not an
    /// error: a snapshot is an optimisation, and a node that can't read
    /// one should start slowly rather than not at all.
    pub async fn load_ledger(&self) -> Option<LedgerSnapshot> {
        read_json_snapshot(self.ledger_path()).await.ok().flatten()
    }

    /// What addresses earned, as of the ledger snapshot written after it.
    pub async fn save_earnings(&self, record: &EarningsRecord) -> Result<(), NetworkError> {
        self.ensure_dir().await?;
        write_json_snapshot(self.earnings_path(), record).await
    }

    /// The record of what was earned, if there is a usable one. Without it a node
    /// knows less about the past and nothing else changes, so a file that can't
    /// be read is no reason not to start.
    pub async fn load_earnings(&self) -> Option<EarningsRecord> {
        read_json_snapshot(self.earnings_path()).await.ok().flatten()
    }

    pub async fn genesis_applied(&self) -> bool {
        self.genesis_applied_marker_path().exists()
    }

    /// Mark genesis allocation as having run, so
    /// [`Node::apply_genesis_if_needed`](crate::Node::apply_genesis_if_needed)
    /// doesn't credit participants a second time on a future restart. The
    /// credits themselves are recovered via `credits.log` (each one
    /// logged through [`Self::append_credit`] as it's applied), not
    /// stored here -- this file only answers "has it run".
    pub async fn mark_genesis_applied(&self) -> Result<(), NetworkError> {
        self.ensure_dir().await?;
        fs::write(self.genesis_applied_marker_path(), b"").await?;
        Ok(())
    }
}

async fn write_json_snapshot<T: serde::Serialize>(path: PathBuf, value: &T) -> Result<(), NetworkError> {
    let bytes = serde_json::to_vec_pretty(value)?;
    fs::write(path, bytes).await?;
    Ok(())
}

async fn read_json_snapshot<T: serde::de::DeserializeOwned>(path: PathBuf) -> Result<Option<T>, NetworkError> {
    if !Path::new(&path).exists() {
        return Ok(None);
    }
    let bytes = fs::read(path).await?;
    Ok(Some(serde_json::from_slice(&bytes)?))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What a snapshot holds has to come back to the last bit: a node that
    /// restarted from it must have the state of one that kept running. Without
    /// serde_json's `float_roundtrip` this score came back one bit lower.
    #[test]
    fn an_uptime_score_comes_back_from_a_snapshot_to_the_last_bit() {
        let address = KeyPair::generate().address();
        for bits in [4602566262161172128_u64, 0.9684875295137696_f64.to_bits()] {
            let scores = vec![(address, f64::from_bits(bits))];
            let back: Vec<(depan_crypto::Address, f64)> = serde_json::from_slice(&serde_json::to_vec(&scores).unwrap()).unwrap();
            assert_eq!(back[0].1.to_bits(), bits, "{} came back as {}", f64::from_bits(bits), back[0].1);
        }
    }

    const TEST_CHAIN: depan_core::ChainId = depan_core::ChainId(42);
    use depan_crypto::{Hash256, KeyPair};

    fn temp_dir(name: &str) -> crate::test_dir::TempDir {
        crate::test_dir::TempDir::new(&format!("storage-test-{name}"))
    }

    #[tokio::test]
    async fn the_files_of_a_chain_that_was_started_over_are_moved_aside() {
        let dir = temp_dir("chain-mark");
        let storage = Storage::new(&*dir);
        // Unmarked: taken to be this chain, nothing moves.
        std::fs::create_dir_all(&*dir).unwrap();
        std::fs::write(dir.join("ledger.json"), b"{}").unwrap();
        assert_eq!(storage.claim_for_chain(1, 100).await.unwrap(), None);
        assert!(dir.join("ledger.json").exists());
        assert_eq!(storage.claim_for_chain(1, 100).await.unwrap(), None);

        // A new genesis time: everything but the API token goes aside.
        std::fs::write(dir.join("api.token"), b"t").unwrap();
        let aside = storage.claim_for_chain(1, 200).await.unwrap().expect("moved");
        assert!(aside.ends_with("vorige-keten-1-100"));
        assert!(aside.join("ledger.json").exists());
        assert!(!dir.join("ledger.json").exists());
        assert!(dir.join("api.token").exists());
        assert_eq!(storage.claim_for_chain(1, 200).await.unwrap(), None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Started over under the same id, a chain has to begin after the one it
    /// replaces ended, or that one's payments and blocks count on it again.
    #[tokio::test]
    async fn a_chain_is_not_started_over_back_in_the_days_of_the_one_it_replaces() {
        let dir = temp_dir("chain-restart-date");
        let storage = Storage::new(&*dir);
        let proposer = KeyPair::generate();
        assert_eq!(storage.claim_for_chain(1, 1_799_000_000).await.unwrap(), None);
        for height in 0..3 {
            storage.append_block(height, &sample_block(&proposer, height as u64)).await.unwrap();
        }
        let tip = 1_800_000_000 + 2 * 60;

        for genesis_time in [1_798_000_000, 1_799_000_000 + 1, tip] {
            let refused = storage.claim_for_chain(1, genesis_time).await;
            assert!(matches!(refused, Err(NetworkError::Corrupt(_))), "genesis {genesis_time}");
        }
        assert_eq!(storage.chain_height().await.unwrap(), 3, "and nothing moved");

        let aside = storage.claim_for_chain(1, tip + 1).await.unwrap().expect("after it ended");
        assert!(aside.ends_with("vorige-keten-1-1799000000"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn heartbeats_come_back_until_their_interval_is_pruned() {
        let dir = temp_dir("heartbeats");
        let storage = Storage::new(&*dir);
        assert!(storage.load_heartbeats().await.unwrap().is_empty());

        let (a, b) = (KeyPair::generate().address(), KeyPair::generate().address());
        storage.append_heartbeat(1, 12, a).await.unwrap();
        storage.append_heartbeat(2, 24, b).await.unwrap();
        let mut loaded = storage.load_heartbeats().await.unwrap();
        loaded.sort_by_key(|(period, _)| *period);
        assert_eq!(loaded, vec![(12, a), (24, b)]);

        storage.prune_heartbeats(2).await.unwrap();
        assert_eq!(storage.load_heartbeats().await.unwrap(), vec![(24, b)]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn storage_proofs_come_back_until_their_interval_is_pruned() {
        let dir = temp_dir("storage-proofs");
        let storage = Storage::new(&*dir);
        assert!(storage.load_storage_proofs().await.unwrap().is_empty());

        let (a, b) = (KeyPair::generate().address(), KeyPair::generate().address());
        storage.append_storage_proof(1, a, 2).await.unwrap();
        storage.append_storage_proof(2, b, 1).await.unwrap();
        storage.append_heartbeat(2, 24, b).await.unwrap();
        let mut loaded = storage.load_storage_proofs().await.unwrap();
        loaded.sort_by_key(|(interval, _, _)| *interval);
        assert_eq!(loaded, vec![(1, a, 2), (2, b, 1)]);
        assert_eq!(storage.load_heartbeats().await.unwrap(), vec![(24, b)], "a proof is not a heartbeat");

        storage.prune_heartbeats(2).await.unwrap();
        assert_eq!(storage.load_storage_proofs().await.unwrap(), vec![(2, b, 1)]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn a_torn_heartbeat_record_only_ends_its_log() {
        let dir = temp_dir("heartbeats-torn");
        let storage = Storage::new(&*dir);
        let a = KeyPair::generate().address();
        storage.append_heartbeat(1, 12, a).await.unwrap();

        let path = dir.join("heartbeats-1.log");
        let mut bytes = std::fs::read(&path).unwrap();
        let whole = bytes.clone();
        bytes.extend_from_slice(&whole[..whole.len() / 2]);
        std::fs::write(&path, bytes).unwrap();

        assert_eq!(storage.load_heartbeats().await.unwrap(), vec![(12, a)]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn sample_block(proposer: &KeyPair, height: u64) -> Block {
        sample_block_from(proposer, &sample_sender(), height)
    }

    /// One sender for the whole test binary.
    ///
    /// Generating a Falcon-1024 keypair costs 17 ms, and the pruning
    /// tests below write five hundred blocks each. A fresh sender per
    /// block put ten minutes on this binary and bought nothing: these
    /// tests are about segment arithmetic, and do not care who paid.
    fn sample_sender() -> &'static KeyPair {
        static SENDER: std::sync::OnceLock<KeyPair> = std::sync::OnceLock::new();
        SENDER.get_or_init(|| KeyPair::from_seed(&[91u8; 32]))
    }

    fn sample_block_from(proposer: &KeyPair, sender: &KeyPair, height: u64) -> Block {
        // Nonce 0 every time, so every block carries the sender's key
        // and nothing here depends on a ledger having registered it.
        let tx =
            depan_core::Transaction::new_signed(sender, TEST_CHAIN, 0, Address([7u8; 20]), 100, 1_800_000_000).unwrap();
        Block::propose(proposer, TEST_CHAIN, height, 1_800_000_000 + height * 60, Hash256::ZERO, vec![tx]).unwrap()
    }

    #[tokio::test]
    async fn a_fresh_directory_holds_no_blocks() {
        let dir = temp_dir("fresh");
        let storage = Storage::new(&*dir);
        assert_eq!(storage.chain_height().await.unwrap(), 0);
        assert!(storage.block_at(0).await.unwrap().is_none());
        assert!(storage.blocks_from(0).await.unwrap().next().await.unwrap().is_none());
    }

    #[tokio::test]
    async fn appended_blocks_are_loaded_back_in_order() {
        let dir = temp_dir("append-order");
        let storage = Storage::new(&*dir);
        let proposer = KeyPair::generate();
        let block_0 = sample_block(&proposer, 0);
        let block_1 = sample_block(&proposer, 1);
        let block_2 = sample_block(&proposer, 2);

        storage.append_block(0, &block_0).await.unwrap();
        storage.append_block(1, &block_1).await.unwrap();
        storage.append_block(2, &block_2).await.unwrap();

        assert_eq!(storage.chain_height().await.unwrap(), 3);
        let mut reader = storage.blocks_from(0).await.unwrap();
        let mut heights = Vec::new();
        while let Some(block) = reader.next().await.unwrap() {
            heights.push(block.header.height);
        }
        assert_eq!(heights, vec![0, 1, 2]);

        // And any one of them on its own, without reading the others --
        // which is what lets a node serve block 40,000 without touching
        // the 39,999 before it.
        assert_eq!(storage.block_at(0).await.unwrap().unwrap().hash(), block_0.hash());
        assert_eq!(storage.block_at(2).await.unwrap().unwrap().hash(), block_2.hash());
        assert!(storage.block_at(3).await.unwrap().is_none());

        // Reading from the middle skips what came before.
        let mut tail = storage.blocks_from(2).await.unwrap();
        assert_eq!(tail.next().await.unwrap().unwrap().hash(), block_2.hash());
        assert!(tail.next().await.unwrap().is_none(), "and nothing after it");
    }

    #[tokio::test]
    async fn reputation_round_trips() {
        let dir = temp_dir("reputation");
        let storage = Storage::new(&*dir);
        assert_eq!(storage.load_reputation().await.unwrap().excluded_validators().count(), 0);

        let mut reputation = ValidatorReputation::new();
        let cheater = KeyPair::generate().address();
        reputation.record_fault(cheater, depan_core::FaultKind::Equivocation);
        storage.save_reputation(&reputation).await.unwrap();

        let loaded = storage.load_reputation().await.unwrap();
        assert!(loaded.is_excluded(&cheater));
    }

    #[tokio::test]
    async fn genesis_applied_marker_round_trips() {
        let dir = temp_dir("genesis-marker");
        let storage = Storage::new(&*dir);
        assert!(!storage.genesis_applied().await);
        storage.mark_genesis_applied().await.unwrap();
        assert!(storage.genesis_applied().await);
    }

    /// Round-based pruning never goes past what a snapshot covers, and
    /// the two bounds really are separate.
    ///
    /// Tested here rather than through a node because on a node they
    /// cannot be told apart: a snapshot is written every 128 blocks and
    /// a segment is 256, so by the time a whole segment exists a
    /// snapshot has always covered it. The bound is for a caller whose
    /// snapshot is older than that -- one that failed to write, or a
    /// future caller with different constants -- and at this level the
    /// two arguments can be moved independently.
    #[tokio::test]
    async fn round_pruning_stops_at_what_the_snapshot_covers() {
        let dir = temp_dir("prune-rounds");
        let storage = Storage::new(&*dir);
        let proposer = KeyPair::generate();
        // Two full segments plus a little, with one round in ten
        // carrying a block -- so these are 5120 rounds of history in
        // 512 blocks.
        let blocks = SEGMENT_BLOCKS * 2 + 8;
        for position in 0..blocks {
            let block = sample_block(&proposer, position as u64 * 10);
            storage.append_block(position, &block).await.unwrap();
        }

        // Everything is far outside a window of 50 rounds, so only the
        // snapshot bound is left to stop anything.
        let tip_round = (blocks as u64 - 1) * 10;
        let before_round = tip_round - 50;

        assert_eq!(
            storage.prune_before_round(before_round, 0).await.unwrap(),
            0,
            "nothing is covered, so nothing may go, however old it is"
        );
        assert_eq!(
            storage.prune_before_round(before_round, SEGMENT_BLOCKS).await.unwrap(),
            1,
            "one segment's worth is covered, so one segment goes"
        );
        assert_eq!(
            storage.prune_before_round(before_round, blocks).await.unwrap(),
            1,
            "and the next one once the snapshot reaches it"
        );
        assert_eq!(storage.first_position().await.unwrap(), SEGMENT_BLOCKS * 2);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The window itself: a segment stays while any of it is recent
    /// enough, however many blocks have been written since.
    #[tokio::test]
    async fn round_pruning_keeps_what_is_inside_the_window() {
        let dir = temp_dir("prune-window");
        let storage = Storage::new(&*dir);
        let proposer = KeyPair::generate();
        let blocks = SEGMENT_BLOCKS * 2;
        for position in 0..blocks {
            let block = sample_block(&proposer, position as u64 * 10);
            storage.append_block(position, &block).await.unwrap();
        }

        // A window reaching back past the first segment's last block
        // (round 2_550) keeps everything, even with the snapshot
        // covering the lot.
        assert_eq!(storage.prune_before_round(2_550, blocks).await.unwrap(), 0);
        // One round further and that segment is outside it.
        assert_eq!(storage.prune_before_round(2_551, blocks).await.unwrap(), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn credits_are_loaded_back_in_order() {
        let dir = temp_dir("credits-order");
        let storage = Storage::new(&*dir);
        assert_eq!(storage.load_credits().await.unwrap().len(), 0);

        let a = KeyPair::generate().address();
        let b = KeyPair::generate().address();
        storage.append_credit(a, 24_000_000_00000000).await.unwrap();
        storage.append_credit(b, 1_500_000_00000000).await.unwrap();

        let loaded = storage.load_credits().await.unwrap();
        assert_eq!(loaded, vec![(a, 24_000_000_00000000), (b, 1_500_000_00000000)]);
    }
}
