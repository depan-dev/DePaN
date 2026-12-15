//! What the chain decides about itself beyond payments and the list: the
//! anchor every quarter, the archive nodes, and updates to its own rules.
//! The designs are `docs/snapshot-ontwerp.md` §13 and
//! `docs/update-ontwerp.md`.

use std::collections::{BTreeMap, BTreeSet};

use depan_crypto::{sha256, Address, Hash256, KeyPair, PublicKey, Signature};
use serde::{Deserialize, Serialize};

use crate::chain::ChainId;
use crate::error::CoreError;
use crate::registry::COMMITTEE_INTERVAL_ROUNDS;

/// How many rounds lie between two anchors: 91 days.
pub const ANCHOR_INTERVAL_ROUNDS: u64 = 91 * 24 * 60;

/// How many archive nodes are paid at most: see [`Governance::paid_archives`].
pub const MAX_ARCHIVE_NODES: usize = 25;

/// How long before its anchor the vote on an update closes: three weeks.
pub const VOTE_CLOSES_BEFORE_ANCHOR_ROUNDS: u64 = 21 * 24 * 60;

/// Over how many intervals before the close the votes are counted.
pub const VOTE_WINDOW_INTERVALS: u64 = 24;

/// In how many of those a node has to have sent every heartbeat to count
/// as active.
pub const ACTIVE_MIN_FULL_HOURS: u8 = 20;

/// What share of the active nodes has to have installed an update.
pub const INSTALLED_PERCENT: u64 = 60;

/// What share of all active nodes has to vote for it.
pub const YES_PERCENT: u64 = 51;

/// Below how many active nodes a majority of the genesis members has to vote
/// for an update as well.
pub const GENESIS_APPROVAL_BELOW_NODES: u64 = 1_000;

/// How long a node may wait for an update before it goes off the list: a year.
pub const WAITING_LIMIT_ROUNDS: u64 = 365 * 24 * 60;

/// How many release keys there are, and how many have to sign.
pub const RELEASE_KEYS: usize = 3;
pub const RELEASE_SIGNATURES_NEEDED: usize = 2;

/// The updates this version of the code knows how to apply. A node that
/// finds an accepted update it doesn't know stops at its anchor, rather
/// than follow a chain of its own: see [`Governance::unknown_accepted`].
pub const KNOWN_UPDATES: &[u32] = &[crate::paykey::PAY_KEY_UPDATE];

/// Which anchor a round falls after: anchor `k` is at round `k` ×
/// [`ANCHOR_INTERVAL_ROUNDS`], and anchor 0 is the start of the chain.
pub fn anchor_number(round: u64) -> u64 {
    round / ANCHOR_INTERVAL_ROUNDS
}

/// The round anchor `k` is at.
pub fn anchor_round(k: u64) -> u64 {
    k.saturating_mul(ANCHOR_INTERVAL_ROUNDS)
}

/// Maps written as lists of pairs: JSON keys have to be strings, and an
/// address isn't one. Serialized by reference, so fingerprinting copies
/// nothing.
mod pairs {
    use std::collections::BTreeMap;

    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    pub fn serialize<S: Serializer, K: Serialize, V: Serialize>(map: &BTreeMap<K, V>, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_seq(map.iter())
    }

    pub fn deserialize<'de, D, K, V>(deserializer: D) -> Result<BTreeMap<K, V>, D::Error>
    where
        D: Deserializer<'de>,
        K: Deserialize<'de> + Ord,
        V: Deserialize<'de>,
    {
        Ok(Vec::<(K, V)>::deserialize(deserializer)?.into_iter().collect())
    }
}

fn put_with_length(buf: &mut Vec<u8>, bytes: &[u8]) {
    buf.extend_from_slice(&(bytes.len() as u64).to_be_bytes());
    buf.extend_from_slice(bytes);
}

/// Where an anchor lies: the last block before its round, and the state
/// after it. Recorded by the first block past the round (see
/// [`crate::NetworkRegistry::mark_anchor`]), whose votes vouch for exactly
/// that state, so every node records the same.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnchorPoint {
    pub number: u64,
    /// The anchor block's place in the chain, counted from 0.
    pub position: u64,
    /// Its round.
    pub height: u64,
    pub block: Hash256,
    pub state_root: Hash256,
}

impl AnchorPoint {
    fn signed_bytes(&self, chain_id: ChainId) -> Vec<u8> {
        let mut buf = b"depan-anchor-v1".to_vec();
        buf.extend_from_slice(&chain_id.to_be_bytes());
        buf.extend_from_slice(&self.number.to_be_bytes());
        buf.extend_from_slice(&self.position.to_be_bytes());
        buf.extend_from_slice(&self.height.to_be_bytes());
        buf.extend_from_slice(self.block.as_bytes());
        buf.extend_from_slice(self.state_root.as_bytes());
        buf
    }
}

/// An anchor a majority of the genesis members signed.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Anchor {
    pub point: AnchorPoint,
    pub signatures: Vec<(Address, Vec<u8>)>,
}

/// A genesis member's signature on an anchor, carried in a block.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct AnchorSignature {
    pub public_key: Vec<u8>,
    pub point: AnchorPoint,
    pub signature: Vec<u8>,
}

impl AnchorSignature {
    pub fn sign(keypair: &KeyPair, chain_id: ChainId, point: AnchorPoint) -> Self {
        AnchorSignature {
            public_key: keypair.public_key().to_bytes(),
            point,
            signature: keypair.sign(&point.signed_bytes(chain_id)).to_bytes(),
        }
    }

    pub fn verify(&self, chain_id: ChainId) -> Result<(), CoreError> {
        let key = PublicKey::from_bytes(&self.public_key)?;
        key.verify(&self.point.signed_bytes(chain_id), &Signature::from_bytes(&self.signature)?)?;
        Ok(())
    }

    pub fn hash_into(&self, buf: &mut Vec<u8>) {
        put_with_length(buf, &self.public_key);
        buf.extend_from_slice(&self.point.signed_bytes(ChainId(0)));
        put_with_length(buf, &self.signature);
    }
}

/// Whether `signatures` hold good signatures of at least
/// [`RELEASE_SIGNATURES_NEEDED`] different keys of `release_keys` on `message`.
fn signed_by_release_keys(release_keys: &[Vec<u8>], message: &[u8], signatures: &[(Vec<u8>, Vec<u8>)]) -> bool {
    let mut signers = BTreeSet::new();
    for (key, signature) in signatures {
        if !release_keys.contains(key) || signers.contains(key) {
            continue;
        }
        let (Ok(public_key), Ok(signature)) = (PublicKey::from_bytes(key), Signature::from_bytes(signature)) else {
            continue;
        };
        if public_key.verify(message, &signature).is_ok() {
            signers.insert(key.clone());
        }
    }
    signers.len() >= RELEASE_SIGNATURES_NEEDED
}

/// A new version, announced on the chain: see `docs/update-ontwerp.md` §4.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct UpdateProposal {
    pub id: u32,
    pub title: String,
    pub version: String,
    /// The git commit it was built from.
    pub commit: String,
    /// Per platform, the SHA-256 of what to install.
    pub binaries: Vec<(String, Hash256)>,
    /// The anchor its rule starts at.
    pub activation_anchor: u64,
    /// Where to read about it.
    pub info: Vec<String>,
    /// A new rule of the chain, voted on; or just a new version, announced.
    pub rule: bool,
    /// Release keys with their signatures.
    pub signatures: Vec<(Vec<u8>, Vec<u8>)>,
}

/// The largest a proposal's text fields may be together.
pub const MAX_PROPOSAL_TEXT_BYTES: usize = 4_096;

impl UpdateProposal {
    pub fn signed_bytes(&self, chain_id: ChainId) -> Vec<u8> {
        let mut buf = b"depan-update-proposal-v1".to_vec();
        buf.extend_from_slice(&chain_id.to_be_bytes());
        buf.extend_from_slice(&self.id.to_be_bytes());
        put_with_length(&mut buf, self.title.as_bytes());
        put_with_length(&mut buf, self.version.as_bytes());
        put_with_length(&mut buf, self.commit.as_bytes());
        buf.extend_from_slice(&(self.binaries.len() as u64).to_be_bytes());
        for (platform, hash) in &self.binaries {
            put_with_length(&mut buf, platform.as_bytes());
            buf.extend_from_slice(hash.as_bytes());
        }
        buf.extend_from_slice(&self.activation_anchor.to_be_bytes());
        buf.extend_from_slice(&(self.info.len() as u64).to_be_bytes());
        for link in &self.info {
            put_with_length(&mut buf, link.as_bytes());
        }
        buf.push(u8::from(self.rule));
        buf
    }

    /// Add `keypair`'s signature, as a release key.
    pub fn sign(&mut self, keypair: &KeyPair, chain_id: ChainId) {
        let signature = keypair.sign(&self.signed_bytes(chain_id)).to_bytes();
        self.signatures.push((keypair.public_key().to_bytes(), signature));
    }

    pub fn text_size(&self) -> usize {
        self.title.len()
            + self.version.len()
            + self.commit.len()
            + self.binaries.iter().map(|(platform, _)| platform.len() + 32).sum::<usize>()
            + self.info.iter().map(String::len).sum::<usize>()
    }

    pub fn signed_by(&self, chain_id: ChainId, release_keys: &[Vec<u8>]) -> bool {
        signed_by_release_keys(release_keys, &self.signed_bytes(chain_id), &self.signatures)
    }

    pub fn hash_into(&self, buf: &mut Vec<u8>) {
        buf.extend_from_slice(&self.signed_bytes(ChainId(0)));
        for (key, signature) in &self.signatures {
            put_with_length(buf, key);
            put_with_length(buf, signature);
        }
    }

    /// The round its vote closes.
    pub fn closing_round(&self) -> u64 {
        anchor_round(self.activation_anchor).saturating_sub(VOTE_CLOSES_BEFORE_ANCHOR_ROUNDS)
    }

    /// Whether the votes of `interval` count for it.
    pub fn counts_interval(&self, interval: u64) -> bool {
        let closing = self.closing_round() / COMMITTEE_INTERVAL_ROUNDS;
        self.rule && interval < closing && interval + VOTE_WINDOW_INTERVALS >= closing
    }
}

/// Taking back a proposal before its vote closes.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct UpdateWithdrawal {
    pub id: u32,
    pub signatures: Vec<(Vec<u8>, Vec<u8>)>,
}

impl UpdateWithdrawal {
    fn signed_bytes(chain_id: ChainId, id: u32) -> Vec<u8> {
        let mut buf = b"depan-update-withdrawal-v1".to_vec();
        buf.extend_from_slice(&chain_id.to_be_bytes());
        buf.extend_from_slice(&id.to_be_bytes());
        buf
    }

    pub fn sign(&mut self, keypair: &KeyPair, chain_id: ChainId) {
        let signature = keypair.sign(&Self::signed_bytes(chain_id, self.id)).to_bytes();
        self.signatures.push((keypair.public_key().to_bytes(), signature));
    }

    pub fn signed_by(&self, chain_id: ChainId, release_keys: &[Vec<u8>]) -> bool {
        signed_by_release_keys(release_keys, &Self::signed_bytes(chain_id, self.id), &self.signatures)
    }

    pub fn hash_into(&self, buf: &mut Vec<u8>) {
        buf.extend_from_slice(&self.id.to_be_bytes());
        for (key, signature) in &self.signatures {
            put_with_length(buf, key);
            put_with_length(buf, signature);
        }
    }
}

/// A node that waited for an update saying it has it now: see
/// `docs/update-ontwerp.md` §7.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Resume {
    pub public_key: Vec<u8>,
    /// The updates it carries.
    pub updates: Vec<u32>,
    pub interval: u64,
    pub signature: Vec<u8>,
}

impl Resume {
    fn signed_bytes(chain_id: ChainId, public_key: &[u8], updates: &[u32], interval: u64) -> Vec<u8> {
        let mut buf = b"depan-resume-v1".to_vec();
        buf.extend_from_slice(&chain_id.to_be_bytes());
        put_with_length(&mut buf, public_key);
        buf.extend_from_slice(&(updates.len() as u64).to_be_bytes());
        for id in updates {
            buf.extend_from_slice(&id.to_be_bytes());
        }
        buf.extend_from_slice(&interval.to_be_bytes());
        buf
    }

    pub fn sign(keypair: &KeyPair, chain_id: ChainId, updates: Vec<u32>, interval: u64) -> Self {
        let public_key = keypair.public_key().to_bytes();
        let signature = keypair.sign(&Self::signed_bytes(chain_id, &public_key, &updates, interval)).to_bytes();
        Resume {
            public_key,
            updates,
            interval,
            signature,
        }
    }

    pub fn verify(&self, chain_id: ChainId) -> Result<(), CoreError> {
        let key = PublicKey::from_bytes(&self.public_key)?;
        let message = Self::signed_bytes(chain_id, &self.public_key, &self.updates, self.interval);
        key.verify(&message, &Signature::from_bytes(&self.signature)?)?;
        Ok(())
    }

    pub fn hash_into(&self, buf: &mut Vec<u8>) {
        buf.extend_from_slice(&Self::signed_bytes(ChainId(0), &self.public_key, &self.updates, self.interval));
        put_with_length(buf, &self.signature);
    }
}

/// What a node's heartbeat says about one proposal: it has it installed,
/// and how its owner votes (`None`: no choice made, which is no vote for).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Stand {
    pub id: u32,
    pub vote: Option<bool>,
}

/// One node's record over a proposal's vote window.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VoteRecord {
    /// Window intervals it sent every heartbeat in.
    pub full_hours: u8,
    /// Its stand as of the newest interval it was judged in.
    pub installed: bool,
    pub yes: bool,
}

/// Where a proposal stands.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProposalStatus {
    Open,
    Withdrawn,
    Accepted,
    Rejected,
    /// Accepted, and its anchor reached.
    Active,
    /// A version without a new rule: announced, nothing to vote on.
    Announced,
}

/// How a vote came out.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Decision {
    pub active: u64,
    pub installed: u64,
    pub yes: u64,
    pub genesis_yes: u64,
    pub genesis: u64,
    pub accepted: bool,
    /// Who had it installed: they carry it from its anchor.
    pub installed_nodes: BTreeSet<Address>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProposalState {
    pub proposal: UpdateProposal,
    pub status: ProposalStatus,
    #[serde(with = "pairs")]
    pub records: BTreeMap<Address, VoteRecord>,
    pub decision: Option<Decision>,
}

/// An archive node's unbroken run of proven hours.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArchiveStreak {
    /// The interval it began in.
    pub since: u64,
    pub hours: u64,
}

/// What a node proved it stores, as its witnesses saw it: see
/// `docs/snapshot-ontwerp.md` §13.3 and §13.4.
pub const STORED_SINCE_ANCHOR: u8 = 1;
pub const STORED_EVERYTHING: u8 = 2;

/// The part of the list about anchors, archives and updates.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Governance {
    /// Who signs anchors: the genesis members as configured, for good. They
    /// keep signing when they leave the committee or the list.
    pub signers: Vec<(Address, Vec<u8>)>,
    pub release_keys: Vec<Vec<u8>>,
    /// The newest anchor recorded, with the signatures it has so far.
    pub anchor_point: Option<AnchorPoint>,
    pub anchor_signatures: Vec<(Address, Vec<u8>)>,
    /// Every anchor a majority signed, oldest first.
    pub anchors: Vec<Anchor>,
    #[serde(with = "pairs")]
    pub proposals: BTreeMap<u32, ProposalState>,
    /// Who waits for an update, since which round.
    #[serde(with = "pairs")]
    pub waiting: BTreeMap<Address, u64>,
    #[serde(with = "pairs")]
    pub archive_streaks: BTreeMap<Address, ArchiveStreak>,
    /// Validators proven to have signed two blocks at one height: see
    /// `NetworkRegistry::is_penalised`. Left out of the fingerprint while
    /// empty, so a chain on which nobody did keeps the state root it had.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub penalised: BTreeSet<Address>,
    /// Payment keys, the requests for them, and addresses shut to requests:
    /// see [`crate::paykey`]. Only addresses with something to say, and left
    /// out of the fingerprint while there are none, so a chain on which the
    /// rule never came keeps the state root it had.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty", with = "pairs")]
    pub pay_keys: BTreeMap<Address, crate::paykey::PayKeyState>,
}

impl Governance {
    /// The updates whose rules hold now.
    pub fn active_updates(&self) -> Vec<u32> {
        self.proposals.iter().filter(|(_, p)| p.status == ProposalStatus::Active).map(|(id, _)| *id).collect()
    }

    pub fn is_active(&self, id: u32) -> bool {
        self.proposals.get(&id).is_some_and(|p| p.status == ProposalStatus::Active)
    }

    pub fn is_waiting(&self, address: &Address) -> bool {
        self.waiting.contains_key(address)
    }

    /// An accepted update this code doesn't know, with the round its rule
    /// starts at: a node running it has to stop there.
    pub fn unknown_accepted(&self) -> Option<(&UpdateProposal, u64)> {
        self.proposals
            .values()
            .filter(|p| matches!(p.status, ProposalStatus::Accepted | ProposalStatus::Active) && p.proposal.rule)
            .find(|p| !KNOWN_UPDATES.contains(&p.proposal.id))
            .map(|p| (&p.proposal, anchor_round(p.proposal.activation_anchor)))
    }

    /// The anchor before the newest one, where a pool's duty to keep blocks
    /// starts: the chain's start until there are two.
    pub fn retention_start(&self) -> Option<AnchorPoint> {
        let n = self.anchors.len();
        (n >= 2).then(|| self.anchors[n - 2].point)
    }

    /// The archive nodes paid this hour, of those that proved it: the
    /// [`MAX_ARCHIVE_NODES`] with the longest runs, one per committee slot
    /// (`slot` says a node's, if it has one), the earliest start and then
    /// the address breaking ties.
    pub fn paid_archives<S: Ord>(&self, proven: &BTreeSet<Address>, slot: impl Fn(&Address) -> Option<S>) -> Vec<Address> {
        let mut ranked: Vec<(&Address, &ArchiveStreak)> =
            self.archive_streaks.iter().filter(|(address, _)| proven.contains(*address)).collect();
        ranked.sort_by(|(a, x), (b, y)| y.hours.cmp(&x.hours).then(x.since.cmp(&y.since)).then(a.cmp(b)));
        let mut slots = BTreeSet::new();
        let mut paid = Vec::new();
        for (address, _) in ranked {
            if paid.len() == MAX_ARCHIVE_NODES {
                break;
            }
            if slot(address).is_none_or(|slot| slots.insert(slot)) {
                paid.push(*address);
            }
        }
        paid
    }
}

/// What a node answers when asked to show it stores a block: one item of it
/// with the Merkle path to the block's `merkle_root`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct StorageProof {
    pub position: u64,
    /// The item's hash as the block's Merkle root has it, worked out from
    /// the item itself by the one who checks: see [`StorageItem::hash`].
    pub item: StorageItem,
    pub index: u64,
    pub count: u64,
    /// The siblings on the way up, lowest first.
    pub path: Vec<Hash256>,
}

/// One item of a block, whole.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum StorageItem {
    Transaction(crate::Transaction),
    Registration(crate::Registration),
    Report(crate::AttendanceReport),
}

impl StorageItem {
    pub fn hash(&self) -> Hash256 {
        match self {
            StorageItem::Transaction(tx) => tx.hash(),
            StorageItem::Registration(registration) => registration.hash(),
            StorageItem::Report(report) => report.hash(),
        }
    }
}

/// Which item of a block of `count` items a challenge with `pick` asks for.
pub fn challenged_item(pick: u64, count: u64) -> u64 {
    pick.checked_rem(count).unwrap_or(0)
}

/// What a witness asks of `node` in `interval`: which block, of `positions`
/// starting at `from`, and a number that picks the item in it. From the
/// seed, which nobody knows ahead of the interval, and both addresses, so
/// every witness asks something else.
pub fn storage_challenge(seed: &Hash256, interval: u64, node: &Address, witness: &Address, from: u64, positions: u64) -> Option<(u64, u64)> {
    if positions == 0 {
        return None;
    }
    let mut buf = b"depan-storage-challenge-v1".to_vec();
    buf.extend_from_slice(seed.as_bytes());
    buf.extend_from_slice(&interval.to_be_bytes());
    buf.extend_from_slice(&node.0);
    buf.extend_from_slice(&witness.0);
    let hash = sha256(&buf);
    let bytes = hash.as_bytes();
    let block = u64::from_be_bytes(bytes[..8].try_into().expect("eight bytes")) % positions;
    let pick = u64::from_be_bytes(bytes[8..16].try_into().expect("eight bytes"));
    Some((from + block, pick))
}

/// The Merkle path to item `index` of `leaves`, built the way
/// [`crate::merkle`] builds the root: an odd level pairs its last node with
/// itself.
pub fn merkle_path(leaves: &[Hash256], index: usize) -> Vec<Hash256> {
    let mut path = Vec::new();
    let mut level = leaves.to_vec();
    let mut index = index;
    while level.len() > 1 {
        let sibling = if index.is_multiple_of(2) { level.get(index + 1).unwrap_or(&level[index]) } else { &level[index - 1] };
        path.push(*sibling);
        level = level
            .chunks(2)
            .map(|pair| match pair {
                [a, b] => depan_crypto::sha256_concat(a, b),
                [a] => depan_crypto::sha256_concat(a, a),
                _ => unreachable!(),
            })
            .collect();
        index /= 2;
    }
    path
}

impl StorageProof {
    /// Whether this proves item `index` of the block whose Merkle root is
    /// `root`, for the challenge `pick`.
    pub fn proves(&self, root: &Hash256, pick: u64) -> bool {
        if self.count == 0 || self.index != challenged_item(pick, self.count) {
            return false;
        }
        // As many steps as a tree of `count` leaves has levels.
        let levels = 64 - (self.count - 1).leading_zeros() as usize;
        if self.count > 1 && self.path.len() != levels || self.count == 1 && !self.path.is_empty() {
            return false;
        }
        let mut value = self.item.hash();
        let mut index = self.index;
        for sibling in &self.path {
            value = if index.is_multiple_of(2) {
                depan_crypto::sha256_concat(&value, sibling)
            } else {
                depan_crypto::sha256_concat(sibling, &value)
            };
            index /= 2;
        }
        value == *root
    }
}
