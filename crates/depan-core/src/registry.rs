use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::net::{IpAddr, SocketAddr};

use depan_crypto::{sha256, Address, CryptoError, Hash256, KeyPair, PublicKey, Signature, PUBLIC_KEY_BYTES};
use serde::{Deserialize, Serialize};

use crate::attendance::{FULL_ATTENDANCE, HEARTBEATS_PER_INTERVAL, SILENT_INTERVALS_BEFORE_REMOVAL};
use crate::airdrop::Airdrop;
use crate::chain::ChainId;
use crate::genesis::MINING_POOL;
use crate::governance::{
    anchor_number, anchor_round, Anchor, AnchorPoint, AnchorSignature, ArchiveStreak, Decision, Governance, ProposalState, ProposalStatus,
    Resume, UpdateProposal, UpdateWithdrawal, VoteRecord, ACTIVE_MIN_FULL_HOURS, GENESIS_APPROVAL_BELOW_NODES, INSTALLED_PERCENT,
    MAX_PROPOSAL_TEXT_BYTES, RELEASE_KEYS, STORED_EVERYTHING, WAITING_LIMIT_ROUNDS, YES_PERCENT,
};
use crate::error::CoreError;
use crate::fault::EquivocationProof;
use crate::paykey::{key_hash, KeyRejection, KeyRequest, PayKeyState, PayKeys, PendingKey, KEY_FREEZE_ROUNDS, PAY_KEY_UPDATE};
use crate::transaction::KeyRegistry;

/// The port of a pool whose endpoint doesn't name one.
pub const DEFAULT_POOL_PORT: u16 = 7100;

/// How many pools a network may have at once.
pub const MAX_POOLS: usize = 10;

/// The fewest pools a network keeps. See [`pool_target`].
pub const MIN_POOLS: usize = 4;

/// What share of everybody on the list a network keeps as pools, in percent.
/// See [`pool_target`].
pub const POOL_SHARE_PERCENT: usize = 20;

/// How many reported intervals in a row a pool may go without a single
/// heartbeat before it goes off the list. Shorter than a node's
/// [`SILENT_INTERVALS_BEFORE_REMOVAL`]: without a pool nobody can join, and a
/// replacement is appointed as soon as one goes.
pub const POOL_SILENT_INTERVALS_BEFORE_REMOVAL: u32 = 6;

/// The outage at which a pool goes off the list for good. One outage is a
/// run of missed heartbeats, however long: a server that is down for a few
/// hours misses one, not dozens.
pub const MAX_POOL_OUTAGES: u32 = 100;

/// How long a node has to be on the list before it can stand as a pool: 60
/// days, counted from when it joined (or came back).
pub const POOL_CANDIDATE_LISTED_ROUNDS: u64 = 60 * 24 * 60;

/// How many reported hours in a row a candidate pool must have sent every
/// heartbeat: 7 days.
pub const POOL_CANDIDATE_FULL_HOURS: u32 = 7 * 24;

/// The same for a genesis address, which can stand straight away: a day.
pub const GENESIS_POOL_CANDIDATE_FULL_HOURS: u32 = 24;

/// What a candidate pool has to show before the pools approve it. Every pool
/// judges it from the chain alone, so they all come to the same answer and
/// nobody has to say yes by hand.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PoolCandidateRules {
    /// How many rounds a node has to be on the list. See
    /// [`POOL_CANDIDATE_LISTED_ROUNDS`].
    pub listed_rounds: u64,
    /// See [`POOL_CANDIDATE_FULL_HOURS`].
    pub full_hours: u32,
    /// See [`GENESIS_POOL_CANDIDATE_FULL_HOURS`].
    pub genesis_full_hours: u32,
}

impl PoolCandidateRules {
    /// No conditions at all, for a test network.
    pub const NONE: PoolCandidateRules = PoolCandidateRules {
        listed_rounds: 0,
        full_hours: 0,
        genesis_full_hours: 0,
    };
}

impl Default for PoolCandidateRules {
    fn default() -> Self {
        PoolCandidateRules {
            listed_rounds: POOL_CANDIDATE_LISTED_ROUNDS,
            full_hours: POOL_CANDIDATE_FULL_HOURS,
            genesis_full_hours: GENESIS_POOL_CANDIDATE_FULL_HOURS,
        }
    }
}

/// How many of `pools` pools have to approve a new one: at least one, and
/// one may always refuse -- so 1 of 1, 1 of 2, 2 of 3 and 3 of 4 -- and from
/// five pools on 80%, rounded up. A pool that is down or can't reach the
/// candidate therefore never blocks it on its own.
pub fn pool_approvals_needed(pools: usize) -> usize {
    if pools <= 4 {
        pools.saturating_sub(1).max(1)
    } else {
        (pools * 4).div_ceil(5)
    }
}

/// How many pools a network with `listed` addresses on its list (nodes,
/// starting members and pools, each counted once) should have: at least
/// [`MIN_POOLS`] and [`POOL_SHARE_PERCENT`] of them, at most [`MAX_POOLS`].
/// Below it, nodes are appointed: see [`NetworkRegistry::apply_attendance`].
pub fn pool_target(listed: usize) -> usize {
    (listed * POOL_SHARE_PERCENT).div_ceil(100).max(MIN_POOLS).min(MAX_POOLS)
}

/// How many registrations one block may carry. A consensus rule, like
/// [`crate::MAX_BLOCK_TRANSACTIONS`]. At a block a minute this still lets
/// nearly 29,000 nodes join a day, and it keeps a block's size close to what
/// its transactions alone would make it.
pub const MAX_BLOCK_REGISTRATIONS: usize = 20;

/// How long a signed registration stays usable. Without a limit, a claim
/// made years ago could be replayed once its signer has moved on.
pub const REGISTRATION_MAX_AGE_SECS: u64 = 60 * 60;

/// How far ahead of the block's own clock a registration may be dated.
pub const REGISTRATION_MAX_FUTURE_SECS: u64 = 5 * 60;

/// The longest a pool's URL or address may be.
pub const MAX_ENDPOINT_BYTES: usize = 255;

/// How many nodes vote on blocks at a time. Fewer are eligible: all of them.
pub const COMMITTEE_SIZE: usize = 101;

/// How many rounds one committee serves: an hour.
pub const COMMITTEE_INTERVAL_ROUNDS: u64 = 60;

/// From this interval on, a pool that is on the list as a node too -- a
/// genesis member that is also the genesis pool -- is in an interval's
/// participant list once. Before it, it was in twice, and the reports in
/// the blocks of those intervals were signed over that list, so they keep
/// it: see [`NetworkRegistry::participants`]. Interval 48 is two days after
/// the start: on the chain that started on 2026-11-18, Friday 20 November
/// 2026, 19:39 UTC. Every node has to run this rule before then.
pub const PARTICIPANTS_ONCE_FROM_INTERVAL: u64 = 48;

/// How long a new node waits before it can be drawn: 90 days of rounds.
pub const NEW_NODE_WAITING_ROUNDS: u64 = 90 * 24 * 60;

/// How many rounds a node waits that comes back after being taken off the list.
pub const RETURNING_NODE_WAITING_ROUNDS: u64 = 30 * 24 * 60;

/// Below this many pools, the genesis pool's approval is enough for a new
/// pool. Reaching it ends that for good, whatever happens to the count later.
const GENESIS_FALLBACK_BELOW_POOLS: usize = 3;

/// A pool's approval of a candidate pool.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct PoolApproval {
    pub pool: Address,
    pub signature: Vec<u8>,
}

/// A full node's signed claim "I am reachable here", plus the signature of
/// the pool that checked it. The node's address is the hash of `public_key`,
/// so there is nothing to keep consistent between the two.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct NodeRegistration {
    pub public_key: Vec<u8>,
    pub socket_addr: SocketAddr,
    pub timestamp: u64,
    pub signature: Vec<u8>,
    pub pool: Address,
    pub pool_signature: Vec<u8>,
}

impl NodeRegistration {
    fn claim_bytes(chain_id: ChainId, public_key: &[u8], socket_addr: &SocketAddr, timestamp: u64) -> Vec<u8> {
        let socket_addr = socket_addr.to_string();
        let mut buf = b"depan-node-registration-v1".to_vec();
        buf.extend_from_slice(&chain_id.to_be_bytes());
        put_with_length(&mut buf, public_key);
        put_with_length(&mut buf, socket_addr.as_bytes());
        buf.extend_from_slice(&timestamp.to_be_bytes());
        buf
    }

    fn attestation_bytes(&self, chain_id: ChainId) -> Vec<u8> {
        let claim = Self::claim_bytes(chain_id, &self.public_key, &self.socket_addr, self.timestamp);
        let mut buf = b"depan-node-attestation-v1".to_vec();
        buf.extend_from_slice(sha256(&claim).as_bytes());
        buf
    }

    /// The node's own half. Not valid on a chain until a pool has added
    /// its half with [`Self::attest`].
    pub fn sign(keypair: &KeyPair, chain_id: ChainId, socket_addr: SocketAddr, timestamp: u64) -> Self {
        let public_key = keypair.public_key().to_bytes();
        let claim = Self::claim_bytes(chain_id, &public_key, &socket_addr, timestamp);
        NodeRegistration {
            signature: keypair.sign(&claim).to_bytes(),
            public_key,
            socket_addr,
            timestamp,
            pool: Address([0; 20]),
            pool_signature: Vec::new(),
        }
    }

    /// A pool's statement that it reached this node at this address.
    pub fn attest(&mut self, pool: &KeyPair, chain_id: ChainId) {
        self.pool = pool.address();
        self.pool_signature = pool.sign(&self.attestation_bytes(chain_id)).to_bytes();
    }
}

/// What a node signs to prove it holds its key, when a pool calls it back at
/// the address it claims. The pool picks the nonce, so an old answer is no use,
/// and it is named, so an answer to one pool is no use to another.
pub fn join_challenge_bytes(chain_id: ChainId, pool: &Address, nonce: &[u8; 32]) -> Vec<u8> {
    let mut buf = b"depan-join-challenge-v1".to_vec();
    buf.extend_from_slice(&chain_id.to_be_bytes());
    buf.extend_from_slice(&pool.0);
    buf.extend_from_slice(nonce);
    buf
}

/// A candidate pool's signed claim, plus the approvals of existing pools.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct PoolRegistration {
    pub public_key: Vec<u8>,
    /// A URL or address, see [`endpoint_host`].
    pub endpoint: String,
    pub timestamp: u64,
    pub signature: Vec<u8>,
    pub approvals: Vec<PoolApproval>,
}

impl PoolRegistration {
    fn claim_bytes(chain_id: ChainId, public_key: &[u8], endpoint: &str, timestamp: u64) -> Vec<u8> {
        let mut buf = b"depan-pool-registration-v1".to_vec();
        buf.extend_from_slice(&chain_id.to_be_bytes());
        put_with_length(&mut buf, public_key);
        put_with_length(&mut buf, endpoint.as_bytes());
        buf.extend_from_slice(&timestamp.to_be_bytes());
        buf
    }

    fn approval_bytes(&self, chain_id: ChainId) -> Vec<u8> {
        let claim = Self::claim_bytes(chain_id, &self.public_key, &self.endpoint, self.timestamp);
        let mut buf = b"depan-pool-approval-v1".to_vec();
        buf.extend_from_slice(sha256(&claim).as_bytes());
        buf
    }

    pub fn sign(keypair: &KeyPair, chain_id: ChainId, endpoint: impl Into<String>, timestamp: u64) -> Self {
        let endpoint = endpoint.into();
        let public_key = keypair.public_key().to_bytes();
        let claim = Self::claim_bytes(chain_id, &public_key, &endpoint, timestamp);
        PoolRegistration {
            signature: keypair.sign(&claim).to_bytes(),
            public_key,
            endpoint,
            timestamp,
            approvals: Vec::new(),
        }
    }

    /// The candidate's address, if its key decodes.
    pub fn address(&self) -> Option<Address> {
        Some(PublicKey::from_bytes(&self.public_key).ok()?.to_address())
    }

    pub fn approve(&mut self, pool: &KeyPair, chain_id: ChainId) {
        let signature = pool.sign(&self.approval_bytes(chain_id)).to_bytes();
        self.approvals.push(PoolApproval {
            pool: pool.address(),
            signature,
        });
    }
}

/// How many intervals one hash chain lasts: see [`SeedCommitment`]. 16384
/// hours is almost two years; checking a reveal takes at most that many
/// hashes, a few milliseconds.
pub const SEED_CHAIN_LENGTH: u64 = 1 << 14;

/// A node may put a new hash chain on record once the one it has is in its
/// last eighth, or used up: not sooner, or it could pick among chains.
pub const SEED_CHAIN_RENEWAL: u64 = SEED_CHAIN_LENGTH / 8;

/// From how many intervals after its commitment a chain's reveals count:
/// the seed has then moved on from what its owner knew when it chose the
/// chain, at least if anybody revealed in between.
pub const SEED_CHAIN_DELAY: u64 = 2;

/// One step down a hash chain.
pub fn seed_chain_step(value: &Hash256) -> Hash256 {
    let mut buf = b"depan-seed-chain-v1".to_vec();
    buf.extend_from_slice(value.as_bytes());
    sha256(&buf)
}

/// The value of the hash chain from `secret` that is revealed for the
/// interval `steps` after its start: the chain is walked from the secret
/// `SEED_CHAIN_LENGTH - steps` times, so the commitment (`steps` = 0) is
/// the end of it and every reveal is a step back toward the secret. Nobody
/// can work out the next reveal from the last one, and nobody, its owner
/// included, can pick another one: one step forward from it has to give
/// the one before.
pub fn seed_chain_value(secret: &Hash256, steps: u64) -> Option<Hash256> {
    let mut value = *secret;
    for _ in 0..SEED_CHAIN_LENGTH.checked_sub(steps)? {
        value = seed_chain_step(&value);
    }
    Some(value)
}

/// A node's hash chain as the list has it: the end of it, and the interval
/// it was put on record for. See [`SeedCommitment`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RevealChain {
    pub commitment: Hash256,
    pub start: u64,
}

impl RevealChain {
    /// Whether its reveals count in `interval`.
    pub fn usable_in(&self, interval: u64) -> bool {
        interval >= self.start.saturating_add(SEED_CHAIN_DELAY) && interval - self.start < SEED_CHAIN_LENGTH
    }

    /// Whether `reveal` is this chain's value for `interval`.
    pub fn opens(&self, interval: u64, reveal: &Hash256) -> bool {
        if !self.usable_in(interval) {
            return false;
        }
        let mut value = *reveal;
        for _ in 0..interval - self.start {
            value = seed_chain_step(&value);
        }
        value == self.commitment
    }

    /// Whether a new chain may replace this one in `interval`.
    fn renewable_in(&self, interval: u64) -> bool {
        interval.saturating_sub(self.start) >= SEED_CHAIN_LENGTH - SEED_CHAIN_RENEWAL
    }
}

/// A committee member's promise of what it will add to the committee draw
/// (see [`NetworkRegistry::draw_committee`]): the end of a hash chain, of
/// which it reveals one step back in each interval it proposes in. Each
/// reveal is fixed by the commitment, so the proposer of the block that
/// settles the next committee cannot try one block after another until it
/// likes the draw, which it could while the draw used the block's hash. All
/// it can do is not propose, and let the next one in line reveal instead.
///
/// The chain comes from the node's own key (see
/// [`depan_crypto::KeyPair::derive_secret`]) and the interval it starts in,
/// so there is nothing to lose, and `interval` says which: a commitment
/// counts only in the block of that interval or the next, so an old one
/// can't be played back to put a chain on record that its owner is no
/// longer walking.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct SeedCommitment {
    pub public_key: Vec<u8>,
    pub interval: u64,
    pub commitment: Hash256,
    pub signature: Vec<u8>,
}

impl SeedCommitment {
    fn claim_bytes(chain_id: ChainId, public_key: &[u8], interval: u64, commitment: &Hash256) -> Vec<u8> {
        let mut buf = b"depan-seed-commitment-v1".to_vec();
        buf.extend_from_slice(&chain_id.to_be_bytes());
        put_with_length(&mut buf, public_key);
        buf.extend_from_slice(&interval.to_be_bytes());
        buf.extend_from_slice(commitment.as_bytes());
        buf
    }

    /// The secret `keypair` walks its chain from, for a chain starting in
    /// `interval`.
    pub fn secret(keypair: &KeyPair, interval: u64) -> Hash256 {
        let mut label = b"depan-seed-chain-secret-v1".to_vec();
        label.extend_from_slice(&interval.to_be_bytes());
        Hash256::from_bytes(keypair.derive_secret(&label))
    }

    /// `keypair`'s value for `interval` of the chain it started in `start`.
    pub fn reveal(keypair: &KeyPair, start: u64, interval: u64) -> Option<Hash256> {
        seed_chain_value(&Self::secret(keypair, start), interval.checked_sub(start)?)
    }

    pub fn sign(keypair: &KeyPair, chain_id: ChainId, interval: u64) -> Self {
        let public_key = keypair.public_key().to_bytes();
        let commitment = seed_chain_value(&Self::secret(keypair, interval), 0).expect("the end of the chain");
        SeedCommitment {
            signature: keypair.sign(&Self::claim_bytes(chain_id, &public_key, interval, &commitment)).to_bytes(),
            public_key,
            interval,
            commitment,
        }
    }
}

/// A request to change the list of nodes and pools, carried in a block.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub enum Registration {
    Node(NodeRegistration),
    Pool(PoolRegistration),
    SeedCommitment(SeedCommitment),
    AnchorSignature(AnchorSignature),
    UpdateProposal(UpdateProposal),
    UpdateWithdrawal(UpdateWithdrawal),
    Resume(Resume),
    /// Proof that a validator signed two blocks at one height. Puts it on
    /// record for good: see [`NetworkRegistry::is_penalised`]. Last, so
    /// blocks and messages written before it still decode.
    Equivocation(EquivocationProof),
    /// The words of an address asking for a new payment key: see
    /// [`crate::paykey`]. Only once update [`PAY_KEY_UPDATE`] is in force.
    KeyRequest(KeyRequest),
    /// The payment key in force turning such a request down.
    KeyRejection(KeyRejection),
}

impl Registration {
    /// Who this registers, or `None` if the key doesn't decode.
    pub fn address(&self) -> Option<Address> {
        let public_key = match self {
            Registration::Node(node) => &node.public_key,
            Registration::Pool(pool) => &pool.public_key,
            Registration::SeedCommitment(seed) => &seed.public_key,
            Registration::AnchorSignature(signature) => &signature.public_key,
            Registration::Resume(resume) => &resume.public_key,
            Registration::Equivocation(proof) => &proof.public_key,
            Registration::KeyRequest(request) => &request.recovery_key,
            Registration::KeyRejection(rejection) => return Some(rejection.address),
            Registration::UpdateProposal(_) | Registration::UpdateWithdrawal(_) => return None,
        };
        Some(PublicKey::from_bytes(public_key).ok()?.to_address())
    }

    /// Covers everything, signatures included, because this is what the
    /// block's Merkle root commits to: a relay must not be able to change
    /// any byte of a registration without the block being refused.
    pub fn hash(&self) -> Hash256 {
        let mut buf = b"depan-registration-v1".to_vec();
        match self {
            Registration::Node(node) => {
                buf.push(0);
                put_with_length(&mut buf, &node.public_key);
                put_with_length(&mut buf, node.socket_addr.to_string().as_bytes());
                buf.extend_from_slice(&node.timestamp.to_be_bytes());
                put_with_length(&mut buf, &node.signature);
                buf.extend_from_slice(&node.pool.0);
                put_with_length(&mut buf, &node.pool_signature);
            }
            Registration::Pool(pool) => {
                buf.push(1);
                put_with_length(&mut buf, &pool.public_key);
                put_with_length(&mut buf, pool.endpoint.as_bytes());
                buf.extend_from_slice(&pool.timestamp.to_be_bytes());
                put_with_length(&mut buf, &pool.signature);
                buf.extend_from_slice(&(pool.approvals.len() as u64).to_be_bytes());
                for approval in &pool.approvals {
                    buf.extend_from_slice(&approval.pool.0);
                    put_with_length(&mut buf, &approval.signature);
                }
            }
            Registration::SeedCommitment(seed) => {
                buf.push(2);
                put_with_length(&mut buf, &seed.public_key);
                buf.extend_from_slice(&seed.interval.to_be_bytes());
                buf.extend_from_slice(seed.commitment.as_bytes());
                put_with_length(&mut buf, &seed.signature);
            }
            Registration::AnchorSignature(signature) => {
                buf.push(3);
                signature.hash_into(&mut buf);
            }
            Registration::UpdateProposal(proposal) => {
                buf.push(4);
                proposal.hash_into(&mut buf);
            }
            Registration::UpdateWithdrawal(withdrawal) => {
                buf.push(5);
                withdrawal.hash_into(&mut buf);
            }
            Registration::Resume(resume) => {
                buf.push(6);
                resume.hash_into(&mut buf);
            }
            Registration::Equivocation(proof) => {
                buf.push(7);
                proof.hash_into(&mut buf);
            }
            Registration::KeyRequest(request) => {
                buf.push(8);
                request.hash_into(&mut buf);
            }
            Registration::KeyRejection(rejection) => {
                buf.push(9);
                rejection.hash_into(&mut buf);
            }
        }
        sha256(&buf)
    }

    /// Everything checkable without knowing the list: the signer's own
    /// signature and the size limits. Part of [`crate::Block::verify`], so a
    /// proposer that includes a forged claim has provably built a bad block.
    /// Whether the claim is acceptable right now is
    /// [`NetworkRegistry::check`]'s question.
    pub fn verify(&self, chain_id: ChainId) -> Result<(), CoreError> {
        match self {
            Registration::Node(node) => {
                let public_key = PublicKey::from_bytes(&node.public_key)?;
                let claim =
                    NodeRegistration::claim_bytes(chain_id, &node.public_key, &node.socket_addr, node.timestamp);
                public_key.verify(&claim, &Signature::from_bytes(&node.signature)?)?;
            }
            Registration::Pool(pool) => {
                if pool.endpoint.len() > MAX_ENDPOINT_BYTES {
                    return Err(CoreError::InvalidRegistration("pool endpoint is too long"));
                }
                if pool.approvals.len() > MAX_POOLS {
                    return Err(CoreError::InvalidRegistration("more approvals than there can be pools"));
                }
                let public_key = PublicKey::from_bytes(&pool.public_key)?;
                let claim = PoolRegistration::claim_bytes(chain_id, &pool.public_key, &pool.endpoint, pool.timestamp);
                public_key.verify(&claim, &Signature::from_bytes(&pool.signature)?)?;
            }
            Registration::SeedCommitment(seed) => {
                let public_key = PublicKey::from_bytes(&seed.public_key)?;
                let claim = SeedCommitment::claim_bytes(chain_id, &seed.public_key, seed.interval, &seed.commitment);
                public_key.verify(&claim, &Signature::from_bytes(&seed.signature)?)?;
            }
            Registration::AnchorSignature(signature) => signature.verify(chain_id)?,
            Registration::Resume(resume) => resume.verify(chain_id)?,
            Registration::Equivocation(proof) => {
                proof.verify(chain_id)?;
            }
            Registration::KeyRequest(request) => request.verify(chain_id)?,
            Registration::KeyRejection(rejection) => rejection.verify(chain_id)?,
            // Whose keys sign these is the list's to say: see [`NetworkRegistry::check`].
            Registration::UpdateProposal(proposal) => {
                if proposal.text_size() > MAX_PROPOSAL_TEXT_BYTES || proposal.signatures.len() > RELEASE_KEYS {
                    return Err(CoreError::InvalidRegistration("update proposal too large"));
                }
            }
            Registration::UpdateWithdrawal(withdrawal) => {
                if withdrawal.signatures.len() > RELEASE_KEYS {
                    return Err(CoreError::InvalidRegistration("too many signatures"));
                }
            }
        }
        Ok(())
    }
}

/// Why a registration can't be applied right now. Never a fault: two honest
/// nodes can both submit for the same IP address, and whoever comes second
/// simply loses. Such a registration has no effect, the way a payment that
/// can't be afforded has none.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum RegistryError {
    #[error("the registration is older than {REGISTRATION_MAX_AGE_SECS} seconds, or dated in the future")]
    OutOfDate,
    #[error("the public key does not decode")]
    BadKey,
    #[error("signed by a pool that isn't on the list")]
    UnknownPool,
    #[error("the pool's signature does not check out")]
    BadPoolSignature,
    #[error("another node is already registered on this IP address")]
    AddressTaken,
    #[error("this node has already registered with a newer or equal timestamp")]
    Superseded,
    #[error("the network already has {MAX_POOLS} pools")]
    TooManyPools,
    #[error("this address is already a pool")]
    AlreadyAPool,
    #[error("the pool's endpoint is empty or malformed")]
    BadEndpoint,
    #[error("another pool is already reachable on this host")]
    EndpointTaken,
    #[error("this address has been out {MAX_POOL_OUTAGES} times")]
    TooManyOutages,
    #[error("{got} valid approvals, {needed} needed")]
    NotEnoughApprovals { got: usize, needed: usize },
    #[error("a pool has to be on the list as a node for {needed_days} days first")]
    NotListedLongEnough { needed_days: u64 },
    #[error("{got} hours in a row with every heartbeat, {needed} needed")]
    NotEnoughAttendance { got: u32, needed: u32 },
    #[error("a seed commitment counts only in the interval it names or the next")]
    WrongInterval,
    #[error("only a genesis member or a node on the list draws seeds")]
    NotAMember,
    #[error("the hash chain on record is not near its end yet")]
    ChainNotUsedUp,
    #[error("not something the list is waiting for")]
    NotExpected,
    #[error("not signed by enough release keys")]
    NotReleased,
    #[error("this validator is already on record for signing two blocks at one height")]
    AlreadyPenalised,
    #[error("a block from a round still to come")]
    FromTheFuture,
    #[error("the rule this needs is not in force on this chain")]
    NotInForce,
    #[error("this address takes no requests for a new payment key until round {until}")]
    Frozen { until: u64 },
    #[error("not signed by the payment key in force")]
    WrongKey,
}

/// A full node on the list.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct NodeEntry {
    pub public_key: Vec<u8>,
    pub socket_addr: SocketAddr,
    /// The round of the block that first listed this node, which is what
    /// a waiting period counts from. An address change leaves it alone.
    pub joined_round: u64,
    /// The newest registration seen, so an older one can't undo it.
    pub last_timestamp: u64,
}

/// How an address has done over all the intervals reported while it was on
/// the list: what decides which nodes are appointed as pools, and when a pool
/// goes.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttendanceTrack {
    /// Reported intervals with every heartbeat.
    pub full_intervals: u32,
    /// Runs of missed heartbeats. A run goes on across intervals, and across
    /// ones nobody reported on, until a heartbeat ends it.
    pub outages: u32,
    /// Whether the newest reported heartbeat was missed.
    pub missing: bool,
    /// The newest reported intervals in a row with every heartbeat. An
    /// interval nobody reported on, because no block paid it, doesn't break it.
    #[serde(default)]
    pub full_streak: u32,
}

impl AttendanceTrack {
    fn record(&mut self, seen: u16) {
        if seen == FULL_ATTENDANCE {
            self.full_intervals = self.full_intervals.saturating_add(1);
            self.full_streak = self.full_streak.saturating_add(1);
        } else {
            self.full_streak = 0;
        }
        for bit in 0..HEARTBEATS_PER_INTERVAL {
            let missed = seen & (1 << bit) == 0;
            if missed && !self.missing {
                self.outages = self.outages.saturating_add(1);
            }
            self.missing = missed;
        }
    }
}

/// A pool on the list.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct PoolEntry {
    pub public_key: Vec<u8>,
    pub endpoint: String,
    pub joined_round: u64,
}

/// What applying one registration changed, kept so a rollback can undo it
/// exactly -- see [`NetworkRegistry::revert`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RegistryChange {
    Node { address: Address, previous: Option<NodeEntry> },
    Pool { address: Address, fallback_was_open: bool },
    Attendance(Box<AttendanceChange>),
    Returned(u64),
    /// A hash chain put on record, and the one it replaced: see [`SeedCommitment`].
    SeedChain { address: Address, previous: Option<RevealChain> },
    /// The committee seed before a reveal was mixed in: see [`NetworkRegistry::mix_seed`].
    Seed(Hash256),
    /// Anchors, archives or updates as they were before: see [`Governance`].
    Governance(Box<Governance>),
    /// One more paid hour: see [`NetworkRegistry::count_paid_hour`].
    PaidHour,
    /// The airdrop as it was before: see [`NetworkRegistry::airdrop`].
    Airdrop(Box<Airdrop>),
}

/// What applying an interval's attendance changed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AttendanceChange {
    silent_intervals: BTreeMap<Address, u32>,
    returning: BTreeSet<Address>,
    last_reported_interval: Option<u64>,
    distributed: u64,
    genesis_members: Vec<(Address, Vec<u8>)>,
    tracks: BTreeMap<Address, AttendanceTrack>,
    fallback_open: bool,
    removed_nodes: Vec<(Address, NodeEntry)>,
    removed_pools: Vec<(Address, PoolEntry)>,
    appointed_pools: Vec<Address>,
}

/// Which addresses count as one for the one-node-per-address rule: one IPv4
/// address, or one IPv6 `/64`, since a single home connection is usually
/// handed a whole `/64`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum AddressSlot {
    V4(u32),
    V6(u64),
}

impl AddressSlot {
    fn of(ip: IpAddr) -> Self {
        match ip {
            IpAddr::V4(v4) => AddressSlot::V4(v4.into()),
            // Otherwise `::ffff:1.2.3.4` would be a second slot for `1.2.3.4`.
            IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
                Some(v4) => AddressSlot::V4(v4.into()),
                None => AddressSlot::V6((u128::from(v6) >> 64) as u64),
            },
        }
    }
}

/// Which addresses count as one when drawing a committee: an IPv4 `/24` or an
/// IPv6 `/48`, about what one provider hands to one customer. Coarser than
/// [`AddressSlot`] on purpose, because this is where renting many addresses
/// would otherwise pay off.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
enum CommitteeSlot {
    V4(u32),
    V6(u64),
}

impl CommitteeSlot {
    fn of(ip: IpAddr) -> Self {
        match AddressSlot::of(ip) {
            AddressSlot::V4(v4) => CommitteeSlot::V4(v4 >> 8),
            AddressSlot::V6(prefix) => CommitteeSlot::V6(prefix >> 16),
        }
    }
}

/// The host part of a pool's endpoint, lowercased, which is what has to differ
/// between pools: `https://Pool.example:8080/x` gives `pool.example`.
pub fn endpoint_host(endpoint: &str) -> Option<String> {
    let rest = endpoint.split_once("://").map_or(endpoint, |(_, rest)| rest);
    let authority = rest.split(['/', '?', '#']).next()?;
    let host = if let Some(bracketed) = authority.strip_prefix('[') {
        bracketed.split_once(']')?.0
    } else if authority.matches(':').count() > 1 {
        // A bare IPv6 address: its colons aren't a port separator.
        authority
    } else {
        authority.split(':').next()?
    };
    let valid = !host.is_empty() && host.chars().all(|c| c.is_ascii_alphanumeric() || "-.:_".contains(c));
    valid.then(|| host.to_ascii_lowercase())
}

/// Where to connect to reach a pool, as `host:port`, for the same endpoint forms
/// as [`endpoint_host`].
pub fn endpoint_address(endpoint: &str) -> Option<String> {
    let host = endpoint_host(endpoint)?;
    let rest = endpoint.split_once("://").map_or(endpoint, |(_, rest)| rest);
    let authority = rest.split(['/', '?', '#']).next()?;
    let port = if let Some(bracketed) = authority.strip_prefix('[') {
        bracketed.split_once("]:").map(|(_, port)| port)
    } else if authority.matches(':').count() == 1 {
        authority.split_once(':').map(|(_, port)| port)
    } else {
        None
    };
    let port = match port {
        Some(port) => port.parse::<u16>().ok()?,
        None => DEFAULT_POOL_PORT,
    };
    Some(if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    })
}

/// The list of full nodes and pools, built only from what blocks carry, so
/// every node holds the same one at the same point in the chain.
///
/// Ordered maps throughout: anything drawn from this list later has to come
/// out in the same order on every node.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(from = "RegistryRecord", into = "RegistryRecord")]
pub struct NetworkRegistry {
    chain_id: ChainId,
    genesis_pool: Option<Address>,
    /// Whether the genesis pool alone can still approve a new pool. See
    /// [`GENESIS_FALLBACK_BELOW_POOLS`].
    fallback_open: bool,
    nodes: BTreeMap<Address, NodeEntry>,
    pools: BTreeMap<Address, PoolEntry>,
    /// Derived from `nodes`: who holds each address slot.
    slots: BTreeMap<AddressSlot, Address>,
    /// Who votes from the very first block, in the order they were configured
    /// (public keys encoded). They need no registration, since somebody has
    /// to certify the block that carries the first one.
    genesis_members: Vec<(Address, Vec<u8>)>,
    /// Registered nodes that don't have to wait: see [`Self::with_waiting_exempt`].
    waiting_exempt: BTreeSet<Address>,
    /// How many rounds a new node waits. See [`NEW_NODE_WAITING_ROUNDS`].
    waiting_rounds: u64,
    /// How many reported intervals in a row each node went without a single
    /// confirmed heartbeat. Only those with at least one.
    silent_intervals: BTreeMap<Address, u32>,
    /// Everybody's record over the reported intervals, kept after they leave
    /// the list so it is still there if they come back.
    tracks: BTreeMap<Address, AttendanceTrack>,
    /// Who was taken off the list at some point, so waits a different time
    /// if they come back. See [`RETURNING_NODE_WAITING_ROUNDS`].
    returning: BTreeSet<Address>,
    /// The newest interval whose attendance is on the chain. One block
    /// reports on an interval, and no other can after it.
    last_reported_interval: Option<u64>,
    /// How much of the mining pool has been paid out so far.
    distributed: u64,
    /// How much has come back from inactive addresses. See
    /// [`Self::mining_available`].
    returned: u64,
    /// How many hours have been paid out. See [`Self::count_paid_hour`].
    paid_hours: u64,
    /// The genesis participants, whose allocation unlocks by the paid hour.
    /// See [`Self::with_genesis_participants`].
    genesis_participants: Vec<Address>,
    /// Who has a place in the airdrop. See [`Self::airdrop`].
    airdrop: Airdrop,
    /// What a candidate pool has to show. See [`PoolCandidateRules`].
    pool_candidate_rules: PoolCandidateRules,
    /// What the committee is drawn with: see [`Self::draw_committee`].
    seed: Hash256,
    /// Every committee member's hash chain: see [`SeedCommitment`].
    reveal_chains: BTreeMap<Address, RevealChain>,
    /// Anchors, archives and updates: see [`Governance`].
    governance: Governance,
}

/// How a [`NetworkRegistry`] is written to disk. Pairs rather than maps,
/// because a snapshot is JSON and JSON keys have to be strings (see
/// `LedgerSnapshot::uptime_scores`).
#[derive(Clone, Serialize, Deserialize)]
struct RegistryRecord {
    chain_id: ChainId,
    genesis_pool: Option<Address>,
    fallback_open: bool,
    nodes: Vec<(Address, NodeEntry)>,
    pools: Vec<(Address, PoolEntry)>,
    genesis_members: Vec<(Address, Vec<u8>)>,
    waiting_exempt: Vec<Address>,
    waiting_rounds: u64,
    silent_intervals: Vec<(Address, u32)>,
    #[serde(default)]
    tracks: Vec<(Address, AttendanceTrack)>,
    returning: Vec<Address>,
    last_reported_interval: Option<u64>,
    distributed: u64,
    returned: u64,
    #[serde(default)]
    paid_hours: u64,
    #[serde(default)]
    genesis_participants: Vec<Address>,
    #[serde(default)]
    airdrop: Airdrop,
    #[serde(default)]
    pool_candidate_rules: PoolCandidateRules,
    #[serde(default)]
    seed: Hash256,
    #[serde(default)]
    reveal_chains: Vec<(Address, RevealChain)>,
    #[serde(default)]
    governance: Governance,
}

impl From<RegistryRecord> for NetworkRegistry {
    fn from(record: RegistryRecord) -> Self {
        let nodes: BTreeMap<Address, NodeEntry> = record.nodes.into_iter().collect();
        let slots = nodes
            .iter()
            .map(|(address, entry)| (AddressSlot::of(entry.socket_addr.ip()), *address))
            .collect();
        NetworkRegistry {
            chain_id: record.chain_id,
            genesis_pool: record.genesis_pool,
            fallback_open: record.fallback_open,
            nodes,
            pools: record.pools.into_iter().collect(),
            slots,
            genesis_members: record.genesis_members,
            waiting_exempt: record.waiting_exempt.into_iter().collect(),
            waiting_rounds: record.waiting_rounds,
            silent_intervals: record.silent_intervals.into_iter().collect(),
            tracks: record.tracks.into_iter().collect(),
            returning: record.returning.into_iter().collect(),
            last_reported_interval: record.last_reported_interval,
            distributed: record.distributed,
            returned: record.returned,
            paid_hours: record.paid_hours,
            genesis_participants: record.genesis_participants,
            airdrop: record.airdrop,
            pool_candidate_rules: record.pool_candidate_rules,
            seed: record.seed,
            reveal_chains: record.reveal_chains.into_iter().collect(),
            governance: record.governance,
        }
    }
}

impl From<NetworkRegistry> for RegistryRecord {
    fn from(registry: NetworkRegistry) -> Self {
        RegistryRecord {
            chain_id: registry.chain_id,
            genesis_pool: registry.genesis_pool,
            fallback_open: registry.fallback_open,
            nodes: registry.nodes.into_iter().collect(),
            pools: registry.pools.into_iter().collect(),
            genesis_members: registry.genesis_members,
            waiting_exempt: registry.waiting_exempt.into_iter().collect(),
            waiting_rounds: registry.waiting_rounds,
            silent_intervals: registry.silent_intervals.into_iter().collect(),
            tracks: registry.tracks.into_iter().collect(),
            returning: registry.returning.into_iter().collect(),
            last_reported_interval: registry.last_reported_interval,
            distributed: registry.distributed,
            returned: registry.returned,
            paid_hours: registry.paid_hours,
            genesis_participants: registry.genesis_participants,
            airdrop: registry.airdrop,
            pool_candidate_rules: registry.pool_candidate_rules,
            seed: registry.seed,
            reveal_chains: registry.reveal_chains.into_iter().collect(),
            governance: registry.governance,
        }
    }
}

/// What a [`NetworkRegistry`]'s fingerprint is made of: everything in it,
/// borrowed rather than copied, and without the public keys of the nodes and
/// pools. An address is the hash of its key and a registration only lists a
/// key under its own address, so the address already says which key it is.
/// The keys were nine tenths of what had to be hashed, and serializing the
/// list as it is written to disk copied all of it first: with a million nodes
/// that was gigabytes for every fingerprint.
#[derive(Serialize)]
pub struct RegistryFingerprint<'a> {
    chain_id: ChainId,
    genesis_pool: Option<Address>,
    fallback_open: bool,
    nodes: Vec<(&'a Address, &'a SocketAddr, u64, u64)>,
    pools: Vec<(&'a Address, &'a str, u64)>,
    genesis_members: &'a [(Address, Vec<u8>)],
    waiting_exempt: &'a BTreeSet<Address>,
    waiting_rounds: u64,
    silent_intervals: Vec<(&'a Address, u32)>,
    tracks: Vec<(&'a Address, &'a AttendanceTrack)>,
    returning: &'a BTreeSet<Address>,
    last_reported_interval: Option<u64>,
    distributed: u64,
    returned: u64,
    paid_hours: u64,
    genesis_participants: &'a [Address],
    airdrop: &'a Airdrop,
    pool_candidate_rules: &'a PoolCandidateRules,
    seed: Hash256,
    reveal_chains: Vec<(&'a Address, &'a RevealChain)>,
    governance: &'a Governance,
}

impl NetworkRegistry {
    /// See [`RegistryFingerprint`]. In a fixed order, so serializing it the
    /// same way gives the same bytes on every node.
    pub fn fingerprint_view(&self) -> RegistryFingerprint<'_> {
        RegistryFingerprint {
            chain_id: self.chain_id,
            genesis_pool: self.genesis_pool,
            fallback_open: self.fallback_open,
            nodes: self
                .nodes
                .iter()
                .map(|(address, entry)| (address, &entry.socket_addr, entry.joined_round, entry.last_timestamp))
                .collect(),
            pools: self.pools.iter().map(|(address, entry)| (address, entry.endpoint.as_str(), entry.joined_round)).collect(),
            genesis_members: &self.genesis_members,
            waiting_exempt: &self.waiting_exempt,
            waiting_rounds: self.waiting_rounds,
            silent_intervals: self.silent_intervals.iter().map(|(address, count)| (address, *count)).collect(),
            tracks: self.tracks.iter().collect(),
            returning: &self.returning,
            last_reported_interval: self.last_reported_interval,
            distributed: self.distributed,
            returned: self.returned,
            paid_hours: self.paid_hours,
            genesis_participants: &self.genesis_participants,
            airdrop: &self.airdrop,
            pool_candidate_rules: &self.pool_candidate_rules,
            seed: self.seed,
            reveal_chains: self.reveal_chains.iter().collect(),
            governance: &self.governance,
        }
    }

    /// The list as it stands before the first block: only the genesis pool,
    /// if this network has one. Without any pool nobody can join.
    pub fn new(chain_id: ChainId, genesis_pool: Option<(&PublicKey, &str)>) -> Self {
        let mut pools = BTreeMap::new();
        let genesis_address = genesis_pool.map(|(public_key, endpoint)| {
            let address = public_key.to_address();
            pools.insert(
                address,
                PoolEntry {
                    public_key: public_key.to_bytes(),
                    endpoint: endpoint.to_string(),
                    joined_round: 0,
                },
            );
            address
        });
        NetworkRegistry {
            chain_id,
            genesis_pool: genesis_address,
            fallback_open: true,
            nodes: BTreeMap::new(),
            pools,
            slots: BTreeMap::new(),
            genesis_members: Vec::new(),
            waiting_exempt: BTreeSet::new(),
            waiting_rounds: NEW_NODE_WAITING_ROUNDS,
            silent_intervals: BTreeMap::new(),
            tracks: BTreeMap::new(),
            returning: BTreeSet::new(),
            last_reported_interval: None,
            distributed: 0,
            returned: 0,
            paid_hours: 0,
            genesis_participants: Vec::new(),
            airdrop: Airdrop::default(),
            pool_candidate_rules: PoolCandidateRules::default(),
            seed: Self::first_seed(chain_id),
            reveal_chains: BTreeMap::new(),
            governance: Governance::default(),
        }
    }

    /// Who votes from the first block on, before anybody has registered.
    pub fn with_genesis_members(mut self, members: &[(Address, PublicKey)]) -> Self {
        self.genesis_members = members
            .iter()
            .map(|(address, public_key)| (*address, public_key.to_bytes()))
            .collect();
        self.governance.signers = self.genesis_members.clone();
        self
    }

    /// Addresses that can be drawn as soon as they have registered: the
    /// founder and the genesis addresses.
    pub fn with_waiting_exempt(mut self, addresses: impl IntoIterator<Item = Address>) -> Self {
        self.waiting_exempt = addresses.into_iter().collect();
        self
    }

    /// The genesis participants: every paid hour unlocks a part of their
    /// allocation, see [`crate::participant_unlocked_after`]. Part of the
    /// network's rules, so here: a node replaying the chain needs them.
    pub fn with_genesis_participants(mut self, addresses: impl IntoIterator<Item = Address>) -> Self {
        self.genesis_participants = addresses.into_iter().collect();
        self
    }

    /// The genesis members: who voted from the first block on, with their
    /// keys. A majority of them has to approve a block made with the last
    /// resort quorum, see [`crate::needs_genesis_approval`].
    pub fn genesis_members(&self) -> Vec<(Address, PublicKey)> {
        self.genesis_members
            .iter()
            .filter_map(|(address, key)| PublicKey::from_bytes(key).ok().map(|key| (*address, key)))
            .collect()
    }

    /// Whose allocation unlocks by the paid hour, besides the founder's.
    pub fn genesis_participants(&self) -> &[Address] {
        &self.genesis_participants
    }

    /// A different waiting time than [`NEW_NODE_WAITING_ROUNDS`], for a test
    /// network. Part of the network's rules: every node has to use the same.
    pub fn with_waiting_rounds(mut self, rounds: u64) -> Self {
        self.waiting_rounds = rounds;
        self
    }

    /// Other conditions for a candidate pool than the usual ones, for a test
    /// network. Part of the network's rules: every node has to use the same.
    pub fn with_pool_candidate_rules(mut self, rules: PoolCandidateRules) -> Self {
        self.pool_candidate_rules = rules;
        self
    }

    pub fn pool_candidate_rules(&self) -> PoolCandidateRules {
        self.pool_candidate_rules
    }

    /// How many more pools there is room for: what an application shows so a
    /// node knows when it can stand.
    pub fn free_pool_places(&self) -> usize {
        MAX_POOLS.saturating_sub(self.pools.len())
    }

    /// The public key of anybody who could be a committee member.
    pub fn key_of(&self, address: &Address) -> Option<PublicKey> {
        let encoded = self
            .genesis_members
            .iter()
            .find(|(member, _)| member == address)
            .map(|(_, key)| key)
            .or_else(|| self.nodes.get(address).map(|entry| &entry.public_key))?;
        PublicKey::from_bytes(encoded).ok()
    }

    /// Whether `ip` is the address of a node on the list.
    /// The key a heartbeat from `address` has to be signed with: a node's or
    /// a pool's.
    pub fn heartbeat_key(&self, address: &Address) -> Option<PublicKey> {
        self.key_of(address).or_else(|| self.pool_key(address))
    }

    /// Who is measured during `interval`: those on the list from its very
    /// start, nodes first and then pools. Somebody who joined halfway has not
    /// been able to send all its heartbeats, so it starts with the next one.
    pub fn measured_during(&self, interval: u64) -> (Vec<Address>, Vec<Address>) {
        let start_round = interval.saturating_mul(COMMITTEE_INTERVAL_ROUNDS);
        let mut nodes: BTreeSet<Address> = self.genesis_members.iter().map(|(address, _)| *address).collect();
        nodes.extend(
            self.nodes
                .iter()
                .filter(|(_, entry)| entry.joined_round <= start_round)
                .map(|(address, _)| *address),
        );
        // Who waits for an update is not measured: see [`Governance::waiting`].
        nodes.retain(|address| !self.governance.is_waiting(address));
        let pools = self
            .pools
            .iter()
            .filter(|(address, entry)| entry.joined_round <= start_round && !self.governance.is_waiting(address))
            .map(|(address, _)| *address)
            .collect();
        (nodes.into_iter().collect(), pools)
    }

    /// Who an interval's attendance reports are about, sorted: the order a
    /// report's bits go in. The nodes and pools of [`Self::measured_during`],
    /// each once from [`PARTICIPANTS_ONCE_FROM_INTERVAL`] on.
    pub fn participants(&self, interval: u64) -> Vec<Address> {
        let (mut participants, pools) = self.measured_during(interval);
        participants.extend(pools);
        participants.sort_unstable();
        if interval >= PARTICIPANTS_ONCE_FROM_INTERVAL {
            participants.dedup();
        }
        participants
    }

    pub fn last_reported_interval(&self) -> Option<u64> {
        self.last_reported_interval
    }

    /// How much of the mining pool has been paid out so far.
    pub fn distributed(&self) -> u64 {
        self.distributed
    }

    /// How much has come back from inactive addresses so far: out of
    /// circulation and into what mining can pay out again.
    pub fn returned(&self) -> u64 {
        self.returned
    }

    /// How much is left to pay out through mining: the pool, plus what came
    /// back from inactive addresses, minus what has been paid so far. Those coins
    /// can have started out anywhere, the genesis allocation included, which is
    /// why this can come to more than the pool it started as. It adds up to the
    /// total supply all the same, since a coin only comes back after leaving.
    pub fn mining_available(&self) -> u64 {
        MINING_POOL.saturating_add(self.returned).saturating_sub(self.distributed)
    }

    /// How many hours have been paid out so far: hours whose distribution a
    /// block carried. What the founder and the genesis participants have
    /// unlocked follows from it, see [`crate::founder_unlocked_after`].
    pub fn paid_hours(&self) -> u64 {
        self.paid_hours
    }

    /// The airdrop for early nodes: see [`crate::airdrop`].
    pub fn airdrop(&self) -> &Airdrop {
        &self.airdrop
    }

    /// Whether `address` holds coins from the start, so takes no part in the
    /// airdrop: the founder, the genesis participants, the genesis members
    /// and the genesis pool.
    fn is_genesis(&self, address: &Address) -> bool {
        self.waiting_exempt.contains(address)
            || self.genesis_participants.contains(address)
            || self.genesis_members.iter().any(|(member, _)| member == address)
            || self.genesis_pool.as_ref() == Some(address)
    }

    /// A node registered in `round`: give it its chance at the airdrop. Nothing
    /// for a genesis address, or one that had its chance.
    pub fn enrol_in_airdrop(&mut self, address: Address, round: u64) -> Option<RegistryChange> {
        if self.is_genesis(&address) {
            return None;
        }
        let before = self.airdrop.clone();
        self.airdrop.enrol(address, round).then(|| RegistryChange::Airdrop(Box::new(before)))
    }

    /// A paid hour, in the block at `round`: `earners` sent every heartbeat.
    /// Returns who gets what from the airdrop, and the change to undo it.
    pub fn pay_airdrop(&mut self, earners: &[Address], round: u64) -> (Vec<(Address, u64)>, RegistryChange) {
        let before = self.airdrop.clone();
        let credits = self.airdrop.pay_hour(earners, round);
        (credits, RegistryChange::Airdrop(Box::new(before)))
    }

    /// Count one more paid hour, in the block that carries its distribution.
    pub fn count_paid_hour(&mut self) -> RegistryChange {
        self.paid_hours = self.paid_hours.saturating_add(1);
        RegistryChange::PaidHour
    }

    /// Add what was taken from inactive addresses to what mining can pay out.
    pub fn return_to_mining(&mut self, amount: u64) -> RegistryChange {
        self.returned = self.returned.saturating_add(amount);
        RegistryChange::Returned(amount)
    }

    /// Put an interval's attendance on the list: `seen` holds the confirmed
    /// heartbeats of those in [`Self::measured_during`], `paid_out` what its
    /// distribution created, `round` the round of the block that carries it,
    /// and `excluded` who may not be appointed as a pool for misbehaving.
    ///
    /// A node goes after [`SILENT_INTERVALS_BEFORE_REMOVAL`] reported intervals
    /// in a row without a heartbeat, or at once if `emergency`: a committee
    /// that can't reach its quorum any more can't wait for that, since nothing
    /// else will get the chain moving. The nodes are never all removed: if
    /// nobody at all was seen, what is wrong is the measurement.
    ///
    /// A pool goes after [`POOL_SILENT_INTERVALS_BEFORE_REMOVAL`] such
    /// intervals, or at its [`MAX_POOL_OUTAGES`]th outage. An emergency doesn't
    /// touch pools, since they don't vote. Then, while there are fewer pools
    /// than [`pool_target`], the nodes with the best record that sent every
    /// heartbeat this interval are appointed, on their own key and address:
    /// nobody has to agree, because every node reaches the same choice from the
    /// same chain. The pools are never all removed without anybody to take over,
    /// since nobody could join any more.
    pub fn apply_attendance(
        &mut self,
        interval: u64,
        seen: &BTreeMap<Address, u16>,
        unjudged: &BTreeSet<Address>,
        emergency: bool,
        paid_out: u64,
        round: u64,
        excluded: &BTreeSet<Address>,
    ) -> RegistryChange {
        let (measured, measured_pools) = self.measured_during(interval);
        let mut change = AttendanceChange {
            silent_intervals: self.silent_intervals.clone(),
            returning: self.returning.clone(),
            last_reported_interval: self.last_reported_interval,
            distributed: self.distributed,
            genesis_members: self.genesis_members.clone(),
            tracks: self.tracks.clone(),
            fallback_open: self.fallback_open,
            removed_nodes: Vec::new(),
            removed_pools: Vec::new(),
            appointed_pools: Vec::new(),
        };
        self.last_reported_interval = Some(interval);
        self.distributed = self.distributed.saturating_add(paid_out);

        // A pool can be on the list as a node too: it is counted once.
        // Whom too few witnesses reported on is left as it was: not
        // held to have been away, nor credited with an hour.
        let everybody: BTreeSet<Address> = measured.iter().chain(&measured_pools).filter(|a| !unjudged.contains(a)).copied().collect();
        for address in &everybody {
            let heartbeats = seen.get(address).copied().unwrap_or(0);
            self.tracks.entry(*address).or_default().record(heartbeats);
            if heartbeats != 0 {
                self.silent_intervals.remove(address);
            } else {
                *self.silent_intervals.entry(*address).or_insert(0) += 1;
            }
        }
        let silent = |address: &Address| self.silent_intervals.get(address).copied().unwrap_or(0);
        let leaving: Vec<Address> = measured
            .iter()
            .filter(|address| !unjudged.contains(address))
            .filter(|address| seen.get(address).copied().unwrap_or(0) == 0 && (emergency || silent(address) >= SILENT_INTERVALS_BEFORE_REMOVAL))
            .copied()
            .collect();
        let leaving_pools: Vec<Address> = measured_pools
            .iter()
            .filter(|address| !unjudged.contains(address))
            .filter(|address| silent(address) >= POOL_SILENT_INTERVALS_BEFORE_REMOVAL || self.track_of(address).outages >= MAX_POOL_OUTAGES)
            .copied()
            .collect();

        if leaving.len() < measured.len() + self.unmeasured_nodes(&measured) {
            for address in leaving {
                self.silent_intervals.remove(&address);
                self.returning.insert(address);
                self.genesis_members.retain(|(member, _)| *member != address);
                if let Some(entry) = self.nodes.remove(&address) {
                    self.slots.remove(&AddressSlot::of(entry.socket_addr.ip()));
                    change.removed_nodes.push((address, entry));
                }
            }
        }
        for address in leaving_pools {
            if let Some(entry) = self.pools.remove(&address) {
                change.removed_pools.push((address, entry));
            }
        }
        change.appointed_pools = self.appoint_pools(interval, seen, round, excluded);
        if self.pools.is_empty() {
            self.pools.extend(change.removed_pools.drain(..));
        }
        for (address, _) in &change.removed_pools {
            if !self.nodes.contains_key(address) {
                self.silent_intervals.remove(address);
            }
        }
        RegistryChange::Attendance(Box::new(change))
    }

    /// Appoint nodes as pools until there are [`pool_target`] of them, and
    /// return who. Only a node that sent every heartbeat of `interval`, hasn't
    /// had [`MAX_POOL_OUTAGES`] outages, isn't `excluded` and doesn't share its
    /// host with a pool; the most full intervals first, then the fewest
    /// outages, the longest on the list, and a draw.
    fn appoint_pools(&mut self, interval: u64, seen: &BTreeMap<Address, u16>, round: u64, excluded: &BTreeSet<Address>) -> Vec<Address> {
        let mut listed: BTreeSet<Address> = self.nodes.keys().copied().collect();
        listed.extend(self.genesis_members.iter().map(|(address, _)| *address));
        listed.extend(self.pools.keys().copied());
        let wanted = pool_target(listed.len()).saturating_sub(self.pools.len());
        if wanted == 0 {
            return Vec::new();
        }

        let hosts: BTreeSet<String> = self.pools.values().filter_map(|pool| endpoint_host(&pool.endpoint)).collect();
        let mut candidates: Vec<_> = self
            .nodes
            .iter()
            .filter(|(address, entry)| {
                !self.pools.contains_key(*address)
                    && !excluded.contains(*address)
                    && seen.get(*address) == Some(&FULL_ATTENDANCE)
                    && self.track_of(address).outages < MAX_POOL_OUTAGES
                    && endpoint_host(&entry.socket_addr.ip().to_string()).is_some_and(|host| !hosts.contains(&host))
            })
            .map(|(address, entry)| {
                let track = self.track_of(address);
                let mut draw = b"depan-pool-appointment-v1".to_vec();
                draw.extend_from_slice(&interval.to_be_bytes());
                draw.extend_from_slice(&address.0);
                let rank = (std::cmp::Reverse(track.full_intervals), track.outages, entry.joined_round, sha256(&draw));
                (rank, *address, entry.clone())
            })
            .collect();
        candidates.sort_unstable_by(|a, b| a.0.cmp(&b.0));

        let mut appointed = Vec::new();
        for (_, address, entry) in candidates.into_iter().take(wanted) {
            self.pools.insert(
                address,
                PoolEntry {
                    public_key: entry.public_key,
                    endpoint: entry.socket_addr.to_string(),
                    joined_round: round,
                },
            );
            appointed.push(address);
        }
        if self.pools.len() >= GENESIS_FALLBACK_BELOW_POOLS {
            self.fallback_open = false;
        }
        appointed
    }

    /// How `address` has done over the reported intervals.
    pub fn track_of(&self, address: &Address) -> AttendanceTrack {
        self.tracks.get(address).copied().unwrap_or_default()
    }

    fn unmeasured_nodes(&self, measured: &[Address]) -> usize {
        self.nodes.keys().filter(|address| !measured.contains(address)).count()
    }

    /// Whether a node that can be reached at `socket_addr` still has to get on
    /// the list, or to tell it that it moved. Not a starting member, which
    /// needs no registration, and not a pool, which is on the list as that.
    pub fn needs_registration(&self, address: &Address, socket_addr: SocketAddr) -> bool {
        if self.pools.contains_key(address) || self.genesis_members.iter().any(|(member, _)| member == address) {
            return false;
        }
        self.nodes.get(address).is_none_or(|entry| entry.socket_addr != socket_addr)
    }

    pub fn is_listed_address(&self, ip: IpAddr) -> bool {
        self.slots
            .get(&AddressSlot::of(ip))
            .and_then(|address| self.nodes.get(address))
            .is_some_and(|entry| entry.socket_addr.ip() == ip)
    }

    /// Draw the committee for one interval, with `seed`: the list's own seed
    /// as the block that settles it leaves it (see [`Self::mix_seed`]). Every
    /// node holding that block holds the same list and seed, so they all draw
    /// the same committee, without any message.
    ///
    /// Eligibility is measured at the start of the interval rather than at
    /// the round asking, so a block in its second minute sees the same
    /// committee as one in its first.
    ///
    /// Genesis members are never held back by the one-per-block rule: they
    /// are configured by hand, and on a test network often share a machine.
    pub fn draw_committee(&self, interval: u64, seed: Hash256) -> Vec<(Address, PublicKey)> {
        let draw_seed = seed;
        let start_round = interval.saturating_mul(COMMITTEE_INTERVAL_ROUNDS);
        let mut seed = b"depan-committee-v1".to_vec();
        seed.extend_from_slice(draw_seed.as_bytes());
        seed.extend_from_slice(&interval.to_be_bytes());

        let genesis = self.genesis_members.iter().filter(|(address, _)| !self.governance.is_waiting(address)).map(|(address, _)| (*address, None));
        let registered = self.nodes.iter().filter_map(|(address, entry)| {
            let is_genesis = self.genesis_members.iter().any(|(member, _)| member == address);
            let waiting_rounds = if self.returning.contains(address) {
                self.waiting_rounds.min(RETURNING_NODE_WAITING_ROUNDS)
            } else {
                self.waiting_rounds
            };
            let waited = start_round >= entry.joined_round.saturating_add(waiting_rounds);
            let eligible = !is_genesis && (waited || self.waiting_exempt.contains(address)) && !self.governance.is_waiting(address);
            eligible.then(|| (*address, Some(CommitteeSlot::of(entry.socket_addr.ip()))))
        });
        let mut drawn: Vec<(Hash256, Address, Option<CommitteeSlot>)> = genesis
            .chain(registered)
            .map(|(address, slot)| {
                let mut input = seed.clone();
                input.extend_from_slice(&address.0);
                (sha256(&input), address, slot)
            })
            .collect();
        drawn.sort_unstable_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));

        let mut used_slots = HashSet::new();
        let mut members = BTreeSet::new();
        for (_, address, slot) in drawn {
            if members.len() == COMMITTEE_SIZE {
                break;
            }
            if slot.is_none_or(|slot| used_slots.insert(slot)) {
                members.insert(address);
            }
        }

        // In a fixed order, because the proposer order is computed from it:
        // genesis members as configured, then the rest by address.
        let genesis_first = self.genesis_members.iter().map(|(address, _)| *address).filter(|a| members.contains(a));
        let others = members.iter().copied().filter(|a| !self.genesis_members.iter().any(|(m, _)| m == a));
        genesis_first
            .chain(others)
            .filter_map(|address| Some((address, self.key_of(&address)?)))
            .collect()
    }

    pub fn nodes(&self) -> &BTreeMap<Address, NodeEntry> {
        &self.nodes
    }

    /// How many nodes are on the list, the genesis members included.
    pub fn listed_count(&self) -> usize {
        let genesis_not_registered = self.genesis_members.iter().filter(|(address, _)| !self.nodes.contains_key(address)).count();
        self.nodes.len() + genesis_not_registered
    }

    pub fn pools(&self) -> &BTreeMap<Address, PoolEntry> {
        &self.pools
    }

    /// Whether `registration` could be applied at time `now`. Its signer's
    /// own signature is assumed checked already: see [`Registration::verify`].
    /// `round` is the round it would be applied in, which is what a
    /// candidate pool's time on the list is measured against.
    pub fn check(&self, registration: &Registration, round: u64, now: u64) -> Result<(), RegistryError> {
        match registration {
            Registration::Node(node) => self.check_node(node, now),
            Registration::Pool(pool) => self.check_pool(pool, round, now),
            Registration::SeedCommitment(seed) => self.check_seed_commitment(seed, round),
            Registration::AnchorSignature(signature) => self.check_anchor_signature(signature),
            Registration::UpdateProposal(proposal) => self.check_update_proposal(proposal, round),
            Registration::UpdateWithdrawal(withdrawal) => self.check_update_withdrawal(withdrawal, round),
            Registration::Resume(resume) => self.check_resume(resume, round),
            Registration::Equivocation(proof) => self.check_equivocation(proof, round),
            Registration::KeyRequest(request) => self.check_key_request(request, round),
            Registration::KeyRejection(rejection) => self.check_key_rejection(rejection),
        }
    }

    fn check_fresh(timestamp: u64, now: u64) -> Result<(), RegistryError> {
        let too_old = timestamp.saturating_add(REGISTRATION_MAX_AGE_SECS) < now;
        let too_new = timestamp > now.saturating_add(REGISTRATION_MAX_FUTURE_SECS);
        if too_old || too_new {
            return Err(RegistryError::OutOfDate);
        }
        Ok(())
    }

    fn pool_key(&self, pool: &Address) -> Option<PublicKey> {
        PublicKey::from_bytes(&self.pools.get(pool)?.public_key).ok()
    }

    fn check_node(&self, node: &NodeRegistration, now: u64) -> Result<(), RegistryError> {
        Self::check_fresh(node.timestamp, now)?;
        let address = PublicKey::from_bytes(&node.public_key)
            .map_err(|_| RegistryError::BadKey)?
            .to_address();
        let pool_key = self.pool_key(&node.pool).ok_or(RegistryError::UnknownPool)?;
        verify_signature(&pool_key, &node.attestation_bytes(self.chain_id), &node.pool_signature)
            .map_err(|_| RegistryError::BadPoolSignature)?;

        if let Some(existing) = self.nodes.get(&address) {
            if node.timestamp <= existing.last_timestamp {
                return Err(RegistryError::Superseded);
            }
        }
        match self.slots.get(&AddressSlot::of(node.socket_addr.ip())) {
            Some(holder) if *holder != address => Err(RegistryError::AddressTaken),
            _ => Ok(()),
        }
    }

    /// How many distinct, valid approvals a candidate has.
    fn count_approvals(&self, pool: &PoolRegistration) -> (usize, bool) {
        let message = pool.approval_bytes(self.chain_id);
        let mut approved: Vec<Address> = Vec::new();
        for approval in &pool.approvals {
            if approved.contains(&approval.pool) {
                continue;
            }
            let Some(key) = self.pool_key(&approval.pool) else {
                continue;
            };
            if verify_signature(&key, &message, &approval.signature).is_ok() {
                approved.push(approval.pool);
            }
        }
        let by_genesis = self.genesis_pool.is_some_and(|genesis| approved.contains(&genesis));
        (approved.len(), by_genesis)
    }

    /// Everything about a candidate pool except who approved it, which is what
    /// a pool checks before it is asked for its own approval, in `round`.
    ///
    /// Besides room on the list and a host of its own, the candidate has to
    /// have been on the list as a node for [`PoolCandidateRules::listed_rounds`]
    /// and have sent every heartbeat in its newest
    /// [`PoolCandidateRules::full_hours`] reported hours. A genesis address can
    /// stand straight away, with [`PoolCandidateRules::genesis_full_hours`] of
    /// them.
    pub fn check_pool_candidate(&self, pool: &PoolRegistration, round: u64, now: u64) -> Result<(), RegistryError> {
        Self::check_fresh(pool.timestamp, now)?;
        let address = PublicKey::from_bytes(&pool.public_key)
            .map_err(|_| RegistryError::BadKey)?
            .to_address();
        if self.pools.contains_key(&address) {
            return Err(RegistryError::AlreadyAPool);
        }
        if self.pools.len() >= MAX_POOLS {
            return Err(RegistryError::TooManyPools);
        }
        let track = self.track_of(&address);
        if track.outages >= MAX_POOL_OUTAGES {
            return Err(RegistryError::TooManyOutages);
        }
        let rules = self.pool_candidate_rules;
        let needed = if self.is_genesis(&address) {
            rules.genesis_full_hours
        } else {
            if rules.listed_rounds > 0 {
                let listed_long_enough = self
                    .nodes
                    .get(&address)
                    .is_some_and(|entry| entry.joined_round.saturating_add(rules.listed_rounds) <= round);
                if !listed_long_enough {
                    return Err(RegistryError::NotListedLongEnough {
                        needed_days: rules.listed_rounds / (24 * 60),
                    });
                }
            }
            rules.full_hours
        };
        if track.full_streak < needed {
            return Err(RegistryError::NotEnoughAttendance {
                got: track.full_streak,
                needed,
            });
        }
        let host = endpoint_host(&pool.endpoint).ok_or(RegistryError::BadEndpoint)?;
        if self.pools.values().any(|p| endpoint_host(&p.endpoint).as_deref() == Some(&host)) {
            return Err(RegistryError::EndpointTaken);
        }
        Ok(())
    }

    /// Whether `seed` can go on record in the block at `round`: from a genesis
    /// member or a node on the list, made for this interval or the one
    /// before, and only once the chain on record, if any, is almost used up.
    fn check_seed_commitment(&self, seed: &SeedCommitment, round: u64) -> Result<(), RegistryError> {
        let interval = round / COMMITTEE_INTERVAL_ROUNDS;
        if seed.interval > interval || seed.interval.saturating_add(1) < interval {
            return Err(RegistryError::WrongInterval);
        }
        let address = PublicKey::from_bytes(&seed.public_key).map_err(|_| RegistryError::BadKey)?.to_address();
        if !self.nodes.contains_key(&address) && !self.genesis_members.iter().any(|(member, _)| *member == address) {
            return Err(RegistryError::NotAMember);
        }
        match self.reveal_chains.get(&address) {
            Some(chain) if !chain.renewable_in(interval) => Err(RegistryError::ChainNotUsedUp),
            _ => Ok(()),
        }
    }

    /// The seed a new chain starts from: anything every node agrees on will
    /// do, since nobody has revealed anything yet.
    fn first_seed(chain_id: ChainId) -> Hash256 {
        let mut buf = b"depan-committee-seed-v1".to_vec();
        buf.extend_from_slice(&chain_id.to_be_bytes());
        sha256(&buf)
    }

    /// What the next committee is drawn with: see [`Self::mix_seed`].
    pub fn seed(&self) -> Hash256 {
        self.seed
    }

    /// `address`'s hash chain, if it has one on record.
    pub fn reveal_chain(&self, address: &Address) -> Option<RevealChain> {
        self.reveal_chains.get(address).copied()
    }

    /// Whether `address` should put a (new) hash chain on record in
    /// `interval`: it draws seeds, and has none, or one that is nearly used up.
    pub fn wants_seed_commitment(&self, address: &Address, interval: u64) -> bool {
        let member = self.nodes.contains_key(address) || self.genesis_members.iter().any(|(m, _)| m == address);
        member && self.reveal_chains.get(address).is_none_or(|chain| chain.renewable_in(interval))
    }

    /// What the proposer of a block in `interval` has to reveal, as far as
    /// the list goes: `true` if it has a chain whose reveals count then.
    pub fn must_reveal(&self, proposer: &Address, interval: u64) -> bool {
        self.reveal_chains.get(proposer).is_some_and(|chain| chain.usable_in(interval))
    }

    /// Whether `reveal` is what the proposer of a block in `interval` had to
    /// put in it: its chain's value then if it has a chain that counts, and
    /// nothing if it doesn't. Nothing else will do, so a proposer has no say
    /// in what goes into the seed beyond proposing or not.
    pub fn reveal_is_right(&self, proposer: &Address, interval: u64, reveal: Option<&Hash256>) -> bool {
        match (self.reveal_chains.get(proposer).filter(|chain| chain.usable_in(interval)), reveal) {
            (Some(chain), Some(reveal)) => chain.opens(interval, reveal),
            (None, None) => true,
            _ => false,
        }
    }

    /// Mix the reveal of the block that settles the next committee into the
    /// seed. Without one the seed stays as it is: the draw still differs per
    /// interval, since the interval is part of it.
    pub fn mix_seed(&mut self, interval: u64, reveal: Option<&Hash256>) -> Option<RegistryChange> {
        let reveal = reveal?;
        let before = self.seed;
        let mut buf = b"depan-committee-seed-mix-v1".to_vec();
        buf.extend_from_slice(before.as_bytes());
        buf.extend_from_slice(&interval.to_be_bytes());
        buf.extend_from_slice(reveal.as_bytes());
        self.seed = sha256(&buf);
        Some(RegistryChange::Seed(before))
    }

    /// The archive nodes paid this hour, of `proven`: see
    /// [`Governance::paid_archives`]. One per committee slot, like the committee.
    pub fn paid_archives(&self, proven: &BTreeSet<Address>) -> Vec<Address> {
        self.governance.paid_archives(proven, |address| self.nodes.get(address).map(|entry| CommitteeSlot::of(entry.socket_addr.ip())))
    }

    /// Anchors, archives and updates: see [`Governance`].
    pub fn governance(&self) -> &Governance {
        &self.governance
    }

    /// The release keys, from `network.json`: see `docs/update-ontwerp.md` §3.
    pub fn with_release_keys(mut self, keys: Vec<Vec<u8>>) -> Self {
        self.governance.release_keys = keys;
        self
    }

    fn address_of(public_key: &[u8]) -> Result<Address, RegistryError> {
        Ok(PublicKey::from_bytes(public_key).map_err(|_| RegistryError::BadKey)?.to_address())
    }

    fn check_anchor_signature(&self, signature: &AnchorSignature) -> Result<(), RegistryError> {
        let address = Self::address_of(&signature.public_key)?;
        if !self.governance.signers.iter().any(|(signer, _)| *signer == address) {
            return Err(RegistryError::NotAMember);
        }
        if self.governance.anchor_point != Some(signature.point) {
            return Err(RegistryError::NotExpected);
        }
        if self.governance.anchor_signatures.iter().any(|(signer, _)| *signer == address) {
            return Err(RegistryError::Superseded);
        }
        Ok(())
    }

    fn check_update_proposal(&self, proposal: &UpdateProposal, round: u64) -> Result<(), RegistryError> {
        if !proposal.signed_by(self.chain_id, &self.governance.release_keys) {
            return Err(RegistryError::NotReleased);
        }
        if self.governance.proposals.contains_key(&proposal.id) {
            return Err(RegistryError::Superseded);
        }
        // Never the next anchor: at least a quarter to read and install.
        if proposal.activation_anchor < anchor_number(round) + 2 {
            return Err(RegistryError::WrongInterval);
        }
        Ok(())
    }

    fn check_update_withdrawal(&self, withdrawal: &UpdateWithdrawal, round: u64) -> Result<(), RegistryError> {
        if !withdrawal.signed_by(self.chain_id, &self.governance.release_keys) {
            return Err(RegistryError::NotReleased);
        }
        match self.governance.proposals.get(&withdrawal.id) {
            Some(state) if state.status == ProposalStatus::Open && round < state.proposal.closing_round() => Ok(()),
            _ => Err(RegistryError::NotExpected),
        }
    }

    fn check_resume(&self, resume: &Resume, round: u64) -> Result<(), RegistryError> {
        let address = Self::address_of(&resume.public_key)?;
        if !self.governance.is_waiting(&address) {
            return Err(RegistryError::NotExpected);
        }
        let interval = round / COMMITTEE_INTERVAL_ROUNDS;
        if resume.interval > interval || resume.interval.saturating_add(1) < interval {
            return Err(RegistryError::WrongInterval);
        }
        if !self.governance.active_updates().iter().all(|id| resume.updates.contains(id)) {
            return Err(RegistryError::NotExpected);
        }
        Ok(())
    }

    /// Proof against a validator that may sign blocks here -- a genesis member
    /// or a node on the list -- not on record yet, about a height that has
    /// come. What the proof itself says is [`EquivocationProof::verify`]'s to
    /// check; that its blocks are of this chain and not an earlier one under
    /// the same id, the node's, which knows when this one started.
    fn check_equivocation(&self, proof: &EquivocationProof, round: u64) -> Result<(), RegistryError> {
        let address = Self::address_of(&proof.public_key)?;
        if !self.nodes.contains_key(&address) && !self.genesis_members.iter().any(|(member, _)| *member == address) {
            return Err(RegistryError::NotAMember);
        }
        if self.governance.penalised.contains(&address) {
            return Err(RegistryError::AlreadyPenalised);
        }
        if proof.first.height > round {
            return Err(RegistryError::FromTheFuture);
        }
        Ok(())
    }

    /// Whether the chain holds proof that `address` signed two blocks at one
    /// height. Such a validator earns nothing from the next payout on and is
    /// never made a pool; every node refuses to vote for its blocks. It stays
    /// in the proposer order, so the order does not shift under blocks
    /// already ranked, and its turns pass like an absent member's.
    pub fn is_penalised(&self, address: &Address) -> bool {
        self.governance.penalised.contains(address)
    }

    /// Everybody [`Self::is_penalised`] holds for.
    pub fn penalised(&self) -> &BTreeSet<Address> {
        &self.governance.penalised
    }

    /// Whether the payment key rule is in force: see [`crate::paykey`].
    pub fn pay_keys_in_force(&self) -> bool {
        self.governance.is_active(PAY_KEY_UPDATE)
    }

    /// Where `address` stands with payment keys, if it has anything to say.
    pub fn pay_key_state(&self, address: &Address) -> Option<&PayKeyState> {
        self.governance.pay_keys.get(address)
    }

    /// The keys a payment is checked against: the payment key of an address
    /// that has one, `base`'s otherwise. Always this rather than `base`
    /// alone, so no place that checks a payment can forget the rule.
    pub fn payment_keys<'a, R: KeyRegistry + ?Sized>(&'a self, base: &'a R) -> PayKeys<'a, R> {
        PayKeys { changed: &self.governance.pay_keys, base }
    }

    /// The hash of the key that pays for `address` now, given the key its
    /// address is the hash of: what a [`KeyRequest`] names as `replaces`.
    pub fn key_in_force_hash(&self, address: &Address, recovery_key: &[u8]) -> Hash256 {
        match self.pay_key_state(address).and_then(|state| state.key.as_ref()) {
            Some(key) => key_hash(key),
            None => key_hash(recovery_key),
        }
    }

    /// A request for a new payment key, once the rule is in force: about the
    /// key in force now, for another key than the one it asks to replace,
    /// not while the address is shut to requests, and not the same request
    /// twice. That the address has paid before -- so its words' key is on
    /// record and its first payment can no longer come from the words -- is
    /// the node's to check, which has the ledger: see `Node`'s commit.
    fn check_key_request(&self, request: &KeyRequest, round: u64) -> Result<(), RegistryError> {
        if !self.pay_keys_in_force() {
            return Err(RegistryError::NotInForce);
        }
        let address = Self::address_of(&request.recovery_key)?;
        if request.replaces != self.key_in_force_hash(&address, &request.recovery_key) {
            return Err(RegistryError::NotExpected);
        }
        let state = self.pay_key_state(&address);
        if state.and_then(|state| state.key.as_ref()) == Some(&request.new_key) {
            return Err(RegistryError::NotExpected);
        }
        if let Some(until) = state.and_then(|state| state.frozen_until).filter(|until| round < *until) {
            return Err(RegistryError::Frozen { until });
        }
        if state.and_then(|state| state.request.as_ref()).is_some_and(|pending| pending.new_key == request.new_key) {
            return Err(RegistryError::Superseded);
        }
        Ok(())
    }

    /// A rejection of the request that waits, signed by the payment key in
    /// force: the address's own payment key, or the key it is the hash of
    /// while it has none.
    fn check_key_rejection(&self, rejection: &KeyRejection) -> Result<(), RegistryError> {
        if !self.pay_keys_in_force() {
            return Err(RegistryError::NotInForce);
        }
        let state = self.pay_key_state(&rejection.address);
        if state.and_then(|state| state.request.as_ref()).map(|pending| pending.id) != Some(rejection.request) {
            return Err(RegistryError::NotExpected);
        }
        let in_force = match state.and_then(|state| state.key.as_ref()) {
            Some(key) => *key == rejection.signer_key,
            None => Self::address_of(&rejection.signer_key)? == rejection.address,
        };
        if !in_force {
            return Err(RegistryError::WrongKey);
        }
        Ok(())
    }

    /// What the block at `round` settles about payment keys, after its own
    /// registrations: requests that waited long enough take effect, and
    /// addresses shut to requests open again. Returns what changed, and the
    /// addresses whose payment key changed -- whatever their old key signed
    /// and no block carried yet will never be valid now.
    pub fn settle_pay_keys(&mut self, round: u64) -> (Option<RegistryChange>, Vec<Address>) {
        let due = |state: &PayKeyState| {
            state.request.as_ref().is_some_and(|pending| round >= pending.due()) || state.frozen_until.is_some_and(|until| round >= until)
        };
        if !self.governance.pay_keys.values().any(due) {
            return (None, Vec::new());
        }
        let before = Box::new(self.governance.clone());
        let mut changed = Vec::new();
        self.governance.pay_keys.retain(|address, state| {
            if state.request.as_ref().is_some_and(|pending| round >= pending.due()) {
                let pending = state.request.take().expect("just checked");
                state.key = Some(pending.new_key);
                changed.push(*address);
            }
            if state.frozen_until.is_some_and(|until| round >= until) {
                state.frozen_until = None;
            }
            !state.is_empty()
        });
        (Some(RegistryChange::Governance(before)), changed)
    }

    /// Switch an update's rule on from the start, without a vote: for chains
    /// that exist only to test the rule, in memory. A real chain gets its
    /// rules from votes, see [`Self::settle_updates`].
    #[doc(hidden)]
    pub fn with_rule_in_force(mut self, id: u32) -> Self {
        let proposal = UpdateProposal {
            id,
            title: String::new(),
            version: String::new(),
            commit: String::new(),
            binaries: Vec::new(),
            activation_anchor: 0,
            info: Vec::new(),
            rule: true,
            signatures: Vec::new(),
        };
        self.governance.proposals.insert(
            id,
            ProposalState { proposal, status: ProposalStatus::Active, records: BTreeMap::new(), decision: None },
        );
        self
    }

    /// Apply one of the registrations about anchors and updates, already
    /// checked.
    fn apply_governance(&mut self, registration: &Registration, round: u64) {
        let governance = &mut self.governance;
        match registration {
            Registration::AnchorSignature(signature) => {
                let Ok(address) = Self::address_of(&signature.public_key) else {
                    return;
                };
                governance.anchor_signatures.push((address, signature.signature.clone()));
                if governance.anchor_signatures.len() * 2 > governance.signers.len() {
                    let anchor = Anchor {
                        point: signature.point,
                        signatures: governance.anchor_signatures.clone(),
                    };
                    match governance.anchors.last_mut() {
                        Some(last) if last.point.number == signature.point.number => *last = anchor,
                        _ => governance.anchors.push(anchor),
                    }
                }
            }
            Registration::UpdateProposal(proposal) => {
                let status = if proposal.rule { ProposalStatus::Open } else { ProposalStatus::Announced };
                governance.proposals.insert(
                    proposal.id,
                    ProposalState {
                        proposal: proposal.clone(),
                        status,
                        records: BTreeMap::new(),
                        decision: None,
                    },
                );
            }
            Registration::UpdateWithdrawal(withdrawal) => {
                if let Some(state) = governance.proposals.get_mut(&withdrawal.id) {
                    state.status = ProposalStatus::Withdrawn;
                }
            }
            Registration::Resume(resume) => {
                if let Ok(address) = Self::address_of(&resume.public_key) {
                    governance.waiting.remove(&address);
                }
            }
            Registration::Equivocation(proof) => {
                governance.penalised.insert(proof.offender());
            }
            Registration::KeyRequest(request) => {
                let Some(address) = request.address() else {
                    return;
                };
                let state = governance.pay_keys.entry(address).or_default();
                match state.request.take() {
                    // A second request within one wait: neither counts, and
                    // the address takes none for a while. See
                    // [`KEY_FREEZE_ROUNDS`].
                    Some(_) => state.frozen_until = Some(round.saturating_add(KEY_FREEZE_ROUNDS)),
                    None => {
                        state.frozen_until = None;
                        state.request = Some(PendingKey { id: request.id(), new_key: request.new_key.clone(), since: round });
                    }
                }
            }
            Registration::KeyRejection(rejection) => {
                if let Some(state) = governance.pay_keys.get_mut(&rejection.address) {
                    state.request = None;
                    if state.is_empty() {
                        governance.pay_keys.remove(&rejection.address);
                    }
                }
            }
            _ => {}
        }
    }

    /// Record where anchor `point.number` lies: by the first block past its
    /// round, whose votes vouch for `point.state_root`. The genesis members
    /// then sign it (see [`AnchorSignature`]).
    pub fn mark_anchor(&mut self, point: AnchorPoint) -> RegistryChange {
        let before = Box::new(self.governance.clone());
        self.governance.anchor_point = Some(point);
        self.governance.anchor_signatures.clear();
        RegistryChange::Governance(before)
    }

    /// How a proposal's vote came out, from the records of its window.
    fn decide(&self, state: &ProposalState) -> Decision {
        let active: Vec<&VoteRecord> = state
            .records
            .iter()
            .filter(|(address, record)| record.full_hours >= ACTIVE_MIN_FULL_HOURS && !self.governance.is_waiting(address))
            .map(|(_, record)| record)
            .collect();
        let active_count = active.len() as u64;
        let installed = active.iter().filter(|record| record.installed).count() as u64;
        let yes = active.iter().filter(|record| record.installed && record.yes).count() as u64;
        let genesis = self.governance.signers.len() as u64;
        let genesis_yes = self
            .governance
            .signers
            .iter()
            .filter(|(address, _)| state.records.get(address).is_some_and(|record| record.installed && record.yes))
            .count() as u64;
        let accepted = active_count > 0
            && installed * 100 >= INSTALLED_PERCENT * active_count
            && yes * 100 >= YES_PERCENT * active_count
            && (active_count >= GENESIS_APPROVAL_BELOW_NODES || genesis_yes * 2 > genesis);
        Decision {
            active: active_count,
            installed,
            yes,
            genesis_yes,
            genesis,
            accepted,
            installed_nodes: state.records.iter().filter(|(_, record)| record.installed).map(|(address, _)| *address).collect(),
        }
    }

    /// What the block at `round` settles about updates: votes that closed,
    /// rules that start, and nodes that waited a year. See
    /// `docs/update-ontwerp.md` §6 and §7.
    pub fn settle_updates(&mut self, round: u64) -> Vec<RegistryChange> {
        let closing: Vec<u32> = self
            .governance
            .proposals
            .iter()
            .filter(|(_, state)| state.status == ProposalStatus::Open && round >= state.proposal.closing_round())
            .map(|(id, _)| *id)
            .collect();
        let starting: Vec<u32> = self
            .governance
            .proposals
            .iter()
            .filter(|(_, state)| state.status == ProposalStatus::Accepted && round >= anchor_round(state.proposal.activation_anchor))
            .map(|(id, _)| *id)
            .collect();
        let expired: Vec<Address> = self
            .governance
            .waiting
            .iter()
            .filter(|(_, since)| round >= since.saturating_add(WAITING_LIMIT_ROUNDS))
            .map(|(address, _)| *address)
            .collect();
        if closing.is_empty() && starting.is_empty() && expired.is_empty() {
            return Vec::new();
        }

        let mut changes = vec![RegistryChange::Governance(Box::new(self.governance.clone()))];
        for id in closing {
            let decision = self.decide(&self.governance.proposals[&id]);
            let state = self.governance.proposals.get_mut(&id).expect("listed above");
            state.status = if decision.accepted { ProposalStatus::Accepted } else { ProposalStatus::Rejected };
            state.records.clear();
            state.decision = Some(decision);
        }
        for id in starting {
            let installed = self.governance.proposals[&id].decision.as_ref().map(|d| d.installed_nodes.clone()).unwrap_or_default();
            let everybody: Vec<Address> =
                self.nodes.keys().chain(self.genesis_members.iter().map(|(address, _)| address)).copied().collect();
            for address in everybody {
                if !installed.contains(&address) {
                    self.governance.waiting.entry(address).or_insert(round);
                }
            }
            if let Some(state) = self.governance.proposals.get_mut(&id) {
                state.status = ProposalStatus::Active;
            }
        }
        for address in expired {
            self.governance.waiting.remove(&address);
            if let Some(entry) = self.nodes.remove(&address) {
                self.slots.remove(&AddressSlot::of(entry.socket_addr.ip()));
                changes.push(RegistryChange::Node {
                    address,
                    previous: Some(entry),
                });
            }
        }
        changes
    }

    /// What an interval's reports add beyond the heartbeats: who proved it
    /// stores the whole chain (archive streaks, `docs/snapshot-ontwerp.md`
    /// §13.4), and how the nodes stand on proposals whose vote window this
    /// interval is in. `seen` are the nodes judged; the rest is left as it
    /// was.
    pub fn apply_extras(
        &mut self,
        interval: u64,
        seen: &BTreeMap<Address, u16>,
        stored: &BTreeMap<Address, u8>,
        votes: &BTreeMap<u32, BTreeMap<Address, (bool, bool)>>,
    ) -> RegistryChange {
        let before = Box::new(self.governance.clone());
        let governance = &mut self.governance;
        for address in seen.keys() {
            if stored.get(address) == Some(&STORED_EVERYTHING) {
                let streak = governance.archive_streaks.entry(*address).or_insert(ArchiveStreak { since: interval, hours: 0 });
                streak.hours += 1;
            } else {
                governance.archive_streaks.remove(address);
            }
        }
        for (id, state) in governance.proposals.iter_mut() {
            if state.status != ProposalStatus::Open || !state.proposal.counts_interval(interval) {
                continue;
            }
            let stands = votes.get(id);
            for (address, mask) in seen {
                let record = state.records.entry(*address).or_default();
                if *mask == FULL_ATTENDANCE {
                    record.full_hours = record.full_hours.saturating_add(1);
                }
                let (installed, yes) = stands.and_then(|stands| stands.get(address)).copied().unwrap_or((false, false));
                record.installed = installed;
                record.yes = installed && yes;
            }
        }
        RegistryChange::Governance(before)
    }

    fn check_pool(&self, pool: &PoolRegistration, round: u64, now: u64) -> Result<(), RegistryError> {
        self.check_pool_candidate(pool, round, now)?;

        let needed = pool_approvals_needed(self.pools.len());
        let (got, by_genesis) = self.count_approvals(pool);
        if got >= needed || (self.fallback_open && by_genesis) {
            Ok(())
        } else {
            Err(RegistryError::NotEnoughApprovals { got, needed })
        }
    }

    /// Apply `registration` from the block at `round`, dated `now`. On an
    /// error the list is unchanged.
    pub fn apply(&mut self, registration: &Registration, round: u64, now: u64) -> Result<RegistryChange, RegistryError> {
        self.check(registration, round, now)?;
        match registration {
            Registration::Node(node) => {
                // `check` has just decoded this key.
                let address = PublicKey::from_bytes(&node.public_key)
                    .map_err(|_| RegistryError::BadKey)?
                    .to_address();
                let previous = self.nodes.get(&address).cloned();
                if let Some(previous) = &previous {
                    self.slots.remove(&AddressSlot::of(previous.socket_addr.ip()));
                }
                self.slots.insert(AddressSlot::of(node.socket_addr.ip()), address);
                self.nodes.insert(
                    address,
                    NodeEntry {
                        public_key: node.public_key.clone(),
                        socket_addr: node.socket_addr,
                        joined_round: previous.as_ref().map_or(round, |p| p.joined_round),
                        last_timestamp: node.timestamp,
                    },
                );
                Ok(RegistryChange::Node { address, previous })
            }
            Registration::Pool(pool) => {
                let address = PublicKey::from_bytes(&pool.public_key)
                    .map_err(|_| RegistryError::BadKey)?
                    .to_address();
                let fallback_was_open = self.fallback_open;
                self.pools.insert(
                    address,
                    PoolEntry {
                        public_key: pool.public_key.clone(),
                        endpoint: pool.endpoint.clone(),
                        joined_round: round,
                    },
                );
                if self.pools.len() >= GENESIS_FALLBACK_BELOW_POOLS {
                    self.fallback_open = false;
                }
                Ok(RegistryChange::Pool {
                    address,
                    fallback_was_open,
                })
            }
            Registration::SeedCommitment(seed) => {
                let address = PublicKey::from_bytes(&seed.public_key)
                    .map_err(|_| RegistryError::BadKey)?
                    .to_address();
                let previous = self.reveal_chains.insert(
                    address,
                    RevealChain {
                        commitment: seed.commitment,
                        start: seed.interval,
                    },
                );
                Ok(RegistryChange::SeedChain { address, previous })
            }
            Registration::AnchorSignature(_)
            | Registration::UpdateProposal(_)
            | Registration::UpdateWithdrawal(_)
            | Registration::Resume(_)
            | Registration::Equivocation(_)
            | Registration::KeyRequest(_)
            | Registration::KeyRejection(_) => {
                let before = Box::new(self.governance.clone());
                self.apply_governance(registration, round);
                Ok(RegistryChange::Governance(before))
            }
        }
    }

    /// Undo a change. Changes have to be reverted newest first.
    pub fn revert(&mut self, change: RegistryChange) {
        match change {
            RegistryChange::Node { address, previous } => {
                if let Some(current) = self.nodes.remove(&address) {
                    self.slots.remove(&AddressSlot::of(current.socket_addr.ip()));
                }
                if let Some(previous) = previous {
                    self.slots.insert(AddressSlot::of(previous.socket_addr.ip()), address);
                    self.nodes.insert(address, previous);
                }
            }
            RegistryChange::Pool {
                address,
                fallback_was_open,
            } => {
                self.pools.remove(&address);
                self.fallback_open = fallback_was_open;
            }
            RegistryChange::Returned(amount) => {
                self.returned = self.returned.saturating_sub(amount);
            }
            RegistryChange::SeedChain { address, previous } => match previous {
                Some(previous) => {
                    self.reveal_chains.insert(address, previous);
                }
                None => {
                    self.reveal_chains.remove(&address);
                }
            },
            RegistryChange::Seed(before) => {
                self.seed = before;
            }
            RegistryChange::Governance(before) => {
                self.governance = *before;
            }
            RegistryChange::PaidHour => {
                self.paid_hours = self.paid_hours.saturating_sub(1);
            }
            RegistryChange::Airdrop(before) => {
                self.airdrop = *before;
            }
            RegistryChange::Attendance(change) => {
                let change = *change;
                self.silent_intervals = change.silent_intervals;
                self.returning = change.returning;
                self.last_reported_interval = change.last_reported_interval;
                self.distributed = change.distributed;
                self.genesis_members = change.genesis_members;
                self.tracks = change.tracks;
                self.fallback_open = change.fallback_open;
                for address in change.appointed_pools {
                    self.pools.remove(&address);
                }
                for (address, entry) in change.removed_nodes {
                    self.slots.insert(AddressSlot::of(entry.socket_addr.ip()), address);
                    self.nodes.insert(address, entry);
                }
                self.pools.extend(change.removed_pools);
            }
        }
    }
}

/// The largest a single registration can encode to: a pool candidate with a
/// signature from every pool there can be, and the fields around them.
pub const MAX_REGISTRATION_BYTES: usize =
    PUBLIC_KEY_BYTES + depan_crypto::SIGNATURE_BYTES * (MAX_POOLS + 1) + 32 * MAX_POOLS + MAX_ENDPOINT_BYTES + 128;

fn put_with_length(buf: &mut Vec<u8>, bytes: &[u8]) {
    buf.extend_from_slice(&(bytes.len() as u64).to_be_bytes());
    buf.extend_from_slice(bytes);
}

pub(crate) fn verify_signature(public_key: &PublicKey, message: &[u8], signature: &[u8]) -> Result<(), CryptoError> {
    public_key.verify(message, &Signature::from_bytes(signature)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    const CHAIN: ChainId = ChainId(7);
    const NOW: u64 = 1_000_000;

    struct Network {
        genesis: KeyPair,
        registry: NetworkRegistry,
    }

    fn network() -> Network {
        let genesis = KeyPair::generate();
        let registry = NetworkRegistry::new(CHAIN, Some((genesis.public_key(), "genesis.example:7100"))).with_pool_candidate_rules(PoolCandidateRules::NONE);
        Network { genesis, registry }
    }

    fn node_at(keypair: &KeyPair, addr: &str, timestamp: u64, pool: &KeyPair) -> Registration {
        let mut registration = NodeRegistration::sign(keypair, CHAIN, addr.parse().unwrap(), timestamp);
        registration.attest(pool, CHAIN);
        Registration::Node(registration)
    }

    fn pool_at(keypair: &KeyPair, endpoint: &str, approvers: &[&KeyPair]) -> Registration {
        let mut registration = PoolRegistration::sign(keypair, CHAIN, endpoint, NOW);
        for approver in approvers {
            registration.approve(approver, CHAIN);
        }
        Registration::Pool(registration)
    }

    use crate::attendance::FULL_ATTENDANCE;

    fn seen_nobody() -> BTreeMap<Address, u16> {
        BTreeMap::new()
    }

    fn seen(addresses: &[&KeyPair]) -> BTreeMap<Address, u16> {
        addresses.iter().map(|key| (key.address(), FULL_ATTENDANCE)).collect()
    }

    #[test]
    fn a_day_of_silence_takes_a_node_off_the_list_and_frees_its_address() {
        let mut n = network();
        let genesis = &n.genesis;
        let (gone, stays, next) = (KeyPair::generate(), KeyPair::generate(), KeyPair::generate());
        n.registry.apply(&node_at(&gone, "1.2.3.4:7100", NOW, &genesis), 0, NOW).unwrap();
        n.registry.apply(&node_at(&stays, "1.2.3.5:7100", NOW, &genesis), 0, NOW).unwrap();

        for interval in 0..u64::from(SILENT_INTERVALS_BEFORE_REMOVAL) - 1 {
            n.registry.apply_attendance(interval, &seen(&[&stays, &n.genesis]), &BTreeSet::new(), false, 0, 0, &BTreeSet::new());
            assert!(n.registry.nodes().contains_key(&gone.address()), "interval {interval}");
        }
        n.registry.apply_attendance(23, &seen(&[&stays, &n.genesis]), &BTreeSet::new(), false, 0, 0, &BTreeSet::new());
        assert!(!n.registry.nodes().contains_key(&gone.address()));
        assert!(n.registry.nodes().contains_key(&stays.address()));

        let genesis = &n.genesis;
        n.registry.apply(&node_at(&next, "1.2.3.4:7100", NOW, &genesis), 1500, NOW).unwrap();
    }

    #[test]
    fn one_heartbeat_starts_the_count_again() {
        let mut n = network();
        let genesis = &n.genesis;
        let (node, other) = (KeyPair::generate(), KeyPair::generate());
        n.registry.apply(&node_at(&node, "1.2.3.4:7100", NOW, &genesis), 0, NOW).unwrap();
        n.registry.apply(&node_at(&other, "1.2.3.5:7100", NOW, &genesis), 0, NOW).unwrap();

        for interval in 0..23 {
            n.registry.apply_attendance(interval, &seen(&[&other]), &BTreeSet::new(), false, 0, 0, &BTreeSet::new());
        }
        let once: BTreeMap<Address, u16> = [(node.address(), 1), (other.address(), FULL_ATTENDANCE)].into();
        n.registry.apply_attendance(23, &once, &BTreeSet::new(), false, 0, 0, &BTreeSet::new());
        for interval in 24..47 {
            n.registry.apply_attendance(interval, &seen(&[&other]), &BTreeSet::new(), false, 0, 0, &BTreeSet::new());
        }
        assert!(n.registry.nodes().contains_key(&node.address()));
    }

    #[test]
    fn in_an_emergency_a_silent_node_goes_at_once_even_a_starting_member() {
        let (founder, dead) = (KeyPair::generate(), KeyPair::generate());
        let members = [(founder.address(), founder.public_key().clone()), (dead.address(), dead.public_key().clone())];
        let mut registry = NetworkRegistry::new(CHAIN, None).with_genesis_members(&members);

        registry.apply_attendance(5, &seen(&[&founder]), &BTreeSet::new(), true, 0, 0, &BTreeSet::new());
        assert!(registry.key_of(&dead.address()).is_none());
        assert_eq!(registry.draw_committee(6, Hash256::ZERO).len(), 1);
    }

    #[test]
    fn the_list_is_never_emptied() {
        let (a, b) = (KeyPair::generate(), KeyPair::generate());
        let members = [(a.address(), a.public_key().clone()), (b.address(), b.public_key().clone())];
        let mut registry = NetworkRegistry::new(CHAIN, None).with_genesis_members(&members);

        registry.apply_attendance(5, &seen_nobody(), &BTreeSet::new(), true, 0, 0, &BTreeSet::new());
        assert_eq!(registry.draw_committee(6, Hash256::ZERO).len(), 2);
    }

    fn nobody_excluded() -> BTreeSet<Address> {
        BTreeSet::new()
    }

    #[test]
    fn six_silent_hours_take_a_pool_off_the_list_and_a_node_takes_over() {
        let mut n = network();
        let genesis_address = n.genesis.address();
        let genesis = &n.genesis;
        let (node, pool) = (KeyPair::generate(), KeyPair::generate());
        n.registry.apply(&node_at(&node, "1.2.3.4:7100", NOW, &genesis), 0, NOW).unwrap();
        n.registry.apply(&pool_at(&pool, "second.example", &[&genesis]), 0, NOW).unwrap();

        for interval in 0..POOL_SILENT_INTERVALS_BEFORE_REMOVAL as u64 - 1 {
            n.registry.apply_attendance(interval, &seen(&[&node, &pool]), &BTreeSet::new(), false, 0, 0, &nobody_excluded());
            assert!(n.registry.pools().contains_key(&genesis_address), "interval {interval}");
        }
        n.registry.apply_attendance(5, &seen(&[&node, &pool]), &BTreeSet::new(), false, 0, 0, &nobody_excluded());
        let pools: Vec<Address> = n.registry.pools().keys().copied().collect();
        assert!(!pools.contains(&genesis_address));
        assert!(pools.contains(&pool.address()));
        assert!(pools.contains(&node.address()), "appointed: there are fewer than {MIN_POOLS} pools");
        assert!(n.registry.nodes().contains_key(&node.address()), "and still a node");
        assert_eq!(n.registry.pools()[&node.address()].endpoint, "1.2.3.4:7100");
    }

    #[test]
    fn the_pools_are_never_all_removed_without_somebody_to_take_over() {
        let mut n = network();
        let genesis_address = n.genesis.address();
        for interval in 0..50 {
            n.registry.apply_attendance(interval, &seen_nobody(), &BTreeSet::new(), false, 0, 0, &nobody_excluded());
        }
        assert_eq!(n.registry.pools().keys().collect::<Vec<_>>(), vec![&genesis_address]);
    }

    #[test]
    fn an_emergency_does_not_touch_the_pools() {
        let mut n = network();
        let genesis = &n.genesis;
        let node = KeyPair::generate();
        n.registry.apply(&node_at(&node, "1.2.3.4:7100", NOW, &genesis), 0, NOW).unwrap();
        let pool = KeyPair::generate();
        n.registry.apply(&pool_at(&pool, "second.example", &[&genesis]), 0, NOW).unwrap();
        n.registry.apply_attendance(0, &seen(&[&node]), &BTreeSet::new(), true, 0, 0, &nobody_excluded());
        assert!(n.registry.pools().contains_key(&n.genesis.address()));
        assert!(n.registry.pools().contains_key(&pool.address()));
    }

    #[test]
    fn a_removed_pool_is_put_back_exactly() {
        let mut n = network();
        let genesis = &n.genesis;
        let pool = KeyPair::generate();
        n.registry.apply(&pool_at(&pool, "second.example", &[&genesis]), 0, NOW).unwrap();
        for interval in 0..5 {
            n.registry.apply_attendance(interval, &seen(&[&pool]), &BTreeSet::new(), false, 0, 0, &nobody_excluded());
        }
        let before = n.registry.clone();
        let change = n.registry.apply_attendance(5, &seen(&[&pool]), &BTreeSet::new(), false, 0, 0, &nobody_excluded());
        assert_eq!(n.registry.pools().len(), 1);
        n.registry.revert(change);
        assert_eq!(n.registry, before);
    }

    #[test]
    fn an_outage_is_a_run_of_missed_heartbeats_however_long() {
        let mut track = AttendanceTrack::default();
        track.record(FULL_ATTENDANCE & !0b1111); // the first four missed
        track.record(FULL_ATTENDANCE & !(0b11 << 10)); // the last two missed...
        track.record(0); // ...and a whole hour...
        track.record(FULL_ATTENDANCE & !0b1); // ...and the first: still the same one
        track.record(FULL_ATTENDANCE);
        assert_eq!(track.outages, 2);
        assert_eq!(track.full_intervals, 1);
        assert!(!track.missing);
    }

    #[test]
    fn a_pool_goes_at_its_hundredth_outage_and_cannot_come_back() {
        let mut n = network();
        let genesis = &n.genesis;
        let pool = KeyPair::generate();
        n.registry.apply(&pool_at(&pool, "second.example", &[&genesis]), 0, NOW).unwrap();

        let mut flaky = seen(&[&n.genesis]);
        flaky.insert(pool.address(), FULL_ATTENDANCE & !1);
        for interval in 0..u64::from(MAX_POOL_OUTAGES) - 1 {
            n.registry.apply_attendance(interval, &flaky, &BTreeSet::new(), false, 0, 0, &nobody_excluded());
        }
        assert!(n.registry.pools().contains_key(&pool.address()));
        n.registry.apply_attendance(99, &flaky, &BTreeSet::new(), false, 0, 0, &nobody_excluded());
        assert!(!n.registry.pools().contains_key(&pool.address()));
        assert_eq!(n.registry.track_of(&pool.address()).outages, MAX_POOL_OUTAGES);

        let mut again = PoolRegistration::sign(&pool, CHAIN, "second.example", NOW);
        again.approve(&n.genesis, CHAIN);
        assert_eq!(n.registry.check_pool_candidate(&again, 1, NOW), Err(RegistryError::TooManyOutages));
    }

    #[test]
    fn the_pool_target_is_a_fifth_of_the_list_between_four_and_ten() {
        assert_eq!(pool_target(0), MIN_POOLS);
        assert_eq!(pool_target(20), 4);
        assert_eq!(pool_target(21), 5);
        assert_eq!(pool_target(31), 7);
        assert_eq!(pool_target(50), MAX_POOLS);
        assert_eq!(pool_target(100_000), MAX_POOLS);
    }

    #[test]
    fn the_nodes_with_the_best_record_are_appointed_up_to_the_target() {
        let mut n = network();
        let nodes: Vec<KeyPair> = (0..30).map(|_| KeyPair::generate()).collect();
        for (i, node) in nodes.iter().enumerate() {
            n.registry.apply(&node_at(node, &format!("10.0.{i}.1:7100"), NOW, &n.genesis), 0, NOW).unwrap();
        }
        // The first ten build up two full hours more than the rest, while all
        // are held back from being appointed. One of them misbehaved.
        let mut everybody = seen(&nodes.iter().collect::<Vec<_>>());
        everybody.insert(n.genesis.address(), FULL_ATTENDANCE);
        let mut first_ten = everybody.clone();
        for node in &nodes[10..] {
            first_ten.insert(node.address(), FULL_ATTENDANCE & !1);
        }
        let all: BTreeSet<Address> = nodes.iter().map(KeyPair::address).collect();
        n.registry.apply_attendance(0, &first_ten, &BTreeSet::new(), false, 0, 0, &all);
        n.registry.apply_attendance(1, &first_ten, &BTreeSet::new(), false, 0, 0, &all);
        assert_eq!(n.registry.pools().len(), 1);

        // 31 on the list: 7 pools.
        let excluded: BTreeSet<Address> = [nodes[0].address()].into();
        let before = n.registry.clone();
        let change = n.registry.apply_attendance(2, &everybody, &BTreeSet::new(), false, 0, 120, &excluded);
        let pools = n.registry.pools().clone();
        assert_eq!(pools.len(), 7);
        assert!(!pools.contains_key(&nodes[0].address()));
        for address in pools.keys().filter(|a| **a != n.genesis.address()) {
            assert!(nodes[1..10].iter().any(|node| node.address() == *address), "only from the best record");
            assert_eq!(pools[address].joined_round, 120);
        }

        n.registry.revert(change);
        assert_eq!(n.registry, before);
    }

    #[test]
    fn who_still_has_to_register() {
        let mut n = network();
        let genesis = &n.genesis;
        let genesis_address = genesis.address();
        let node = KeyPair::generate();
        let here: SocketAddr = "1.2.3.4:7100".parse().unwrap();
        assert!(n.registry.needs_registration(&node.address(), here));
        n.registry.apply(&node_at(&node, "1.2.3.4:7100", NOW, &genesis), 0, NOW).unwrap();
        assert!(!n.registry.needs_registration(&node.address(), here));
        assert!(n.registry.needs_registration(&node.address(), "5.6.7.8:7100".parse().unwrap()), "it moved");
        assert!(!n.registry.needs_registration(&genesis_address, here), "a pool");

        let member = KeyPair::generate();
        let members = [(member.address(), member.public_key().clone())];
        let registry = NetworkRegistry::new(CHAIN, None).with_genesis_members(&members);
        assert!(!registry.needs_registration(&member.address(), here), "a starting member");
    }

    #[test]
    fn a_pool_can_be_reached_from_every_form_an_endpoint_takes() {
        assert_eq!(endpoint_address("pool.example").as_deref(), Some("pool.example:7100"));
        assert_eq!(endpoint_address("Pool.example:8080").as_deref(), Some("pool.example:8080"));
        assert_eq!(endpoint_address("https://pool.example:8080/x").as_deref(), Some("pool.example:8080"));
        assert_eq!(endpoint_address("1.2.3.4:7200").as_deref(), Some("1.2.3.4:7200"));
        assert_eq!(endpoint_address("[2001:db8::1]:7200").as_deref(), Some("[2001:db8::1]:7200"));
        assert_eq!(endpoint_address("2001:db8::1").as_deref(), Some("[2001:db8::1]:7100"));
        assert_eq!(endpoint_address("pool.example:notaport"), None);
    }

    #[test]
    fn who_comes_back_waits_the_shorter_time_and_counts_from_its_return() {
        let mut n = network();
        let genesis = &n.genesis;
        let (node, other) = (KeyPair::generate(), KeyPair::generate());
        n.registry.apply(&node_at(&other, "1.2.3.5:7100", NOW, &genesis), 0, NOW).unwrap();
        n.registry.apply(&node_at(&node, "1.2.3.4:7100", NOW, &genesis), 0, NOW).unwrap();
        n.registry.apply_attendance(0, &seen(&[&other]), &BTreeSet::new(), true, 0, 0, &BTreeSet::new());

        let genesis = &n.genesis;
        let back = 100 * COMMITTEE_INTERVAL_ROUNDS;
        n.registry.apply(&node_at(&node, "1.2.3.4:7100", NOW + 1, &genesis), back, NOW + 1).unwrap();

        let wait_over = (back + RETURNING_NODE_WAITING_ROUNDS).div_ceil(COMMITTEE_INTERVAL_ROUNDS);
        let on_committee = |registry: &NetworkRegistry, interval: u64| {
            registry.draw_committee(interval, Hash256::ZERO).iter().any(|(a, _)| *a == node.address())
        };
        assert!(!on_committee(&n.registry, wait_over - 1));
        assert!(on_committee(&n.registry, wait_over));
    }

    #[test]
    fn a_genesis_member_that_is_the_genesis_pool_is_a_participant_once_from_the_switch() {
        let mut n = network();
        let genesis = n.genesis.address();
        let other = KeyPair::generate();
        n.registry = n.registry.with_genesis_members(&[(genesis, n.genesis.public_key().clone()), (other.address(), other.public_key().clone())]);

        let before = n.registry.participants(PARTICIPANTS_ONCE_FROM_INTERVAL - 1);
        assert_eq!(before.iter().filter(|a| **a == genesis).count(), 2, "the reports already on the chain were signed over this list");
        assert!(before.windows(2).all(|pair| pair[0] <= pair[1]));

        let after = n.registry.participants(PARTICIPANTS_ONCE_FROM_INTERVAL);
        let mut expected = vec![genesis, other.address()];
        expected.sort_unstable();
        assert_eq!(after, expected);
    }

    #[test]
    fn who_joined_halfway_is_measured_from_the_next_interval() {
        let mut n = network();
        let genesis = &n.genesis;
        let node = KeyPair::generate();
        n.registry
            .apply(&node_at(&node, "1.2.3.4:7100", NOW, &genesis), COMMITTEE_INTERVAL_ROUNDS + 1, NOW)
            .unwrap();

        assert!(!n.registry.measured_during(1).0.contains(&node.address()));
        assert!(n.registry.measured_during(2).0.contains(&node.address()));
        assert_eq!(n.registry.measured_during(1).1, vec![n.genesis.address()]);
    }

    #[test]
    fn attendance_is_undone_exactly() {
        let (founder, dead) = (KeyPair::generate(), KeyPair::generate());
        let members = [(founder.address(), founder.public_key().clone()), (dead.address(), dead.public_key().clone())];
        let pool = KeyPair::generate();
        let mut registry = NetworkRegistry::new(CHAIN, Some((pool.public_key(), "pool.example"))).with_genesis_members(&members);
        let node = KeyPair::generate();
        registry.apply(&node_at(&node, "1.2.3.4:7100", NOW, &pool), 0, NOW).unwrap();
        let before = registry.clone();

        let change = registry.apply_attendance(5, &seen(&[&founder]), &BTreeSet::new(), true, 1234, 0, &BTreeSet::new());
        assert_ne!(registry, before);
        assert_eq!(registry.distributed(), 1234);
        assert_eq!(registry.last_reported_interval(), Some(5));

        registry.revert(change);
        assert_eq!(registry, before);
    }

    #[test]
    fn coins_that_come_back_can_be_paid_out_again_even_past_the_original_pool() {
        let mut registry = NetworkRegistry::new(CHAIN, None);
        assert_eq!(registry.mining_available(), MINING_POOL);

        registry.apply_attendance(0, &seen_nobody(), &BTreeSet::new(), false, 1_000, 0, &BTreeSet::new());
        assert_eq!(registry.mining_available(), MINING_POOL - 1_000);

        let before = registry.clone();
        let change = registry.return_to_mining(5_000);
        assert_eq!(registry.mining_available(), MINING_POOL + 4_000);
        let text = serde_json::to_string(&registry).unwrap();
        assert_eq!(serde_json::from_str::<NetworkRegistry>(&text).unwrap(), registry);

        registry.revert(change);
        assert_eq!(registry, before);
    }

    #[test]
    fn attendance_survives_a_snapshot() {
        let (founder, dead) = (KeyPair::generate(), KeyPair::generate());
        let members = [(founder.address(), founder.public_key().clone()), (dead.address(), dead.public_key().clone())];
        let mut registry = NetworkRegistry::new(CHAIN, None).with_genesis_members(&members);
        registry.apply_attendance(5, &seen(&[&founder]), &BTreeSet::new(), false, 77, 0, &BTreeSet::new());

        let text = serde_json::to_string(&registry).unwrap();
        let restored: NetworkRegistry = serde_json::from_str(&text).unwrap();
        assert_eq!(restored, registry);
    }

    #[test]
    fn a_node_attested_by_a_listed_pool_gets_on_the_list() {
        let mut n = network();
        let node = KeyPair::generate();
        let genesis = &n.genesis;
        n.registry.apply(&node_at(&node, "1.2.3.4:7100", NOW, &genesis), 5, NOW).unwrap();

        let entry = &n.registry.nodes()[&node.address()];
        assert_eq!(entry.socket_addr, "1.2.3.4:7100".parse().unwrap());
        assert_eq!(entry.joined_round, 5);
    }

    #[test]
    fn without_any_pool_nobody_can_join() {
        let mut registry = NetworkRegistry::new(CHAIN, None).with_pool_candidate_rules(PoolCandidateRules::NONE);
        let node = KeyPair::generate();
        let stranger = KeyPair::generate();
        assert_eq!(
            registry.apply(&node_at(&node, "1.2.3.4:7100", NOW, &stranger), 1, NOW),
            Err(RegistryError::UnknownPool)
        );
        assert_eq!(
            registry.apply(&pool_at(&stranger, "a.example", &[]), 1, NOW),
            Err(RegistryError::NotEnoughApprovals { got: 0, needed: 1 })
        );
    }

    #[test]
    fn a_pool_not_on_the_list_cannot_attest() {
        let mut n = network();
        let node = KeyPair::generate();
        let stranger = KeyPair::generate();
        assert_eq!(
            n.registry.apply(&node_at(&node, "1.2.3.4:7100", NOW, &stranger), 1, NOW),
            Err(RegistryError::UnknownPool)
        );
    }

    #[test]
    fn a_signature_for_another_node_or_chain_is_not_an_attestation() {
        let mut n = network();
        let genesis = &n.genesis;
        let node = KeyPair::generate();

        let mut wrong_chain = NodeRegistration::sign(&node, CHAIN, "1.2.3.4:7100".parse().unwrap(), NOW);
        wrong_chain.attest(&genesis, ChainId(8));
        assert_eq!(
            n.registry.apply(&Registration::Node(wrong_chain), 1, NOW),
            Err(RegistryError::BadPoolSignature)
        );

        let Registration::Node(mut moved) = node_at(&node, "1.2.3.4:7100", NOW, &genesis) else {
            unreachable!()
        };
        moved.socket_addr = "9.9.9.9:7100".parse().unwrap();
        assert_eq!(
            n.registry.apply(&Registration::Node(moved), 1, NOW),
            Err(RegistryError::BadPoolSignature)
        );
    }

    #[test]
    fn one_node_per_ipv4_address_whatever_the_port() {
        let mut n = network();
        let genesis = &n.genesis;
        let (a, b) = (KeyPair::generate(), KeyPair::generate());
        n.registry.apply(&node_at(&a, "1.2.3.4:7100", NOW, &genesis), 1, NOW).unwrap();

        assert_eq!(
            n.registry.apply(&node_at(&b, "1.2.3.4:9999", NOW, &genesis), 1, NOW),
            Err(RegistryError::AddressTaken)
        );
        assert_eq!(
            n.registry.apply(&node_at(&b, "[::ffff:1.2.3.4]:7100", NOW, &genesis), 1, NOW),
            Err(RegistryError::AddressTaken),
            "the same address written as IPv6 is the same address"
        );
        n.registry.apply(&node_at(&b, "1.2.3.5:7100", NOW, &genesis), 1, NOW).unwrap();
    }

    #[test]
    fn one_node_per_ipv6_slash_64() {
        let mut n = network();
        let genesis = &n.genesis;
        let (a, b) = (KeyPair::generate(), KeyPair::generate());
        n.registry.apply(&node_at(&a, "[2001:db8:0:1::1]:7100", NOW, &genesis), 1, NOW).unwrap();

        assert_eq!(
            n.registry.apply(&node_at(&b, "[2001:db8:0:1::2]:7100", NOW, &genesis), 1, NOW),
            Err(RegistryError::AddressTaken)
        );
        n.registry.apply(&node_at(&b, "[2001:db8:0:2::1]:7100", NOW, &genesis), 1, NOW).unwrap();
    }

    #[test]
    fn a_node_can_move_keeping_its_joined_round_and_freeing_its_old_address() {
        let mut n = network();
        let genesis = &n.genesis;
        let (a, b) = (KeyPair::generate(), KeyPair::generate());
        n.registry.apply(&node_at(&a, "1.2.3.4:7100", NOW, &genesis), 1, NOW).unwrap();
        n.registry.apply(&node_at(&a, "5.6.7.8:7100", NOW + 1, &genesis), 9, NOW + 1).unwrap();

        let entry = &n.registry.nodes()[&a.address()];
        assert_eq!(entry.socket_addr, "5.6.7.8:7100".parse().unwrap());
        assert_eq!(entry.joined_round, 1);
        n.registry.apply(&node_at(&b, "1.2.3.4:7100", NOW + 1, &genesis), 9, NOW + 1).unwrap();
    }

    #[test]
    fn an_old_registration_cannot_be_replayed() {
        let mut n = network();
        let genesis = &n.genesis;
        let a = KeyPair::generate();
        let first = node_at(&a, "1.2.3.4:7100", NOW, &genesis);
        n.registry.apply(&first, 1, NOW).unwrap();
        n.registry.apply(&node_at(&a, "5.6.7.8:7100", NOW + 1, &genesis), 2, NOW + 1).unwrap();

        assert_eq!(n.registry.apply(&first, 3, NOW + 2), Err(RegistryError::Superseded));
        assert_eq!(
            n.registry.apply(&first, 3, NOW + REGISTRATION_MAX_AGE_SECS + 1),
            Err(RegistryError::OutOfDate)
        );
    }

    #[test]
    fn a_registration_from_the_far_future_is_refused() {
        let mut n = network();
        let genesis = &n.genesis;
        let later = NOW + REGISTRATION_MAX_FUTURE_SECS + 1;
        assert_eq!(
            n.registry.apply(&node_at(&KeyPair::generate(), "1.2.3.4:7100", later, &genesis), 1, NOW),
            Err(RegistryError::OutOfDate)
        );
    }

    #[test]
    fn at_least_one_pool_approves_and_one_may_always_refuse_then_eighty_percent() {
        let needed: Vec<usize> = (1..=10).map(pool_approvals_needed).collect();
        assert_eq!(needed, vec![1, 1, 2, 3, 4, 5, 6, 7, 8, 8]);
    }

    #[test]
    fn the_only_pool_has_to_approve_and_of_two_either_will_do() {
        let mut n = network();
        let genesis = &n.genesis;
        let (a, b, c) = (KeyPair::generate(), KeyPair::generate(), KeyPair::generate());
        assert_eq!(
            n.registry.apply(&pool_at(&a, "a.example", &[]), 1, NOW),
            Err(RegistryError::NotEnoughApprovals { got: 0, needed: 1 })
        );
        n.registry.apply(&pool_at(&a, "a.example", &[&genesis]), 1, NOW).unwrap();
        // Two pools: `a` alone will do, the genesis pool may refuse.
        n.registry.apply(&pool_at(&b, "b.example", &[&a]), 1, NOW).unwrap();
        // Three: two of them.
        assert_eq!(
            n.registry.apply(&pool_at(&c, "c.example", &[&b]), 1, NOW),
            Err(RegistryError::NotEnoughApprovals { got: 1, needed: 2 })
        );
        n.registry.apply(&pool_at(&c, "c.example", &[&a, &b]), 1, NOW).unwrap();
    }

    #[test]
    fn approving_twice_counts_once() {
        let mut n = network();
        let genesis = &n.genesis;
        let (a, b) = (KeyPair::generate(), KeyPair::generate());
        n.registry.apply(&pool_at(&a, "a.example", &[&genesis]), 1, NOW).unwrap();
        n.registry.apply(&pool_at(&b, "b.example", &[&genesis]), 1, NOW).unwrap();

        let c = KeyPair::generate();
        assert_eq!(
            n.registry.apply(&pool_at(&c, "c.example", &[&a, &a, &a]), 1, NOW),
            Err(RegistryError::NotEnoughApprovals { got: 1, needed: 2 })
        );
    }

    const DAY: u64 = 24 * 60;

    /// Report `hours` intervals from `first` on, with `address` seen in full, and
    /// kept from being appointed a pool along the way.
    fn full_hours(registry: &mut NetworkRegistry, address: &Address, first: u64, hours: u64) {
        for interval in first..first + hours {
            let seen = BTreeMap::from([(*address, FULL_ATTENDANCE)]);
            registry.apply_attendance(interval, &seen, &BTreeSet::new(), false, 0, (interval + 1) * COMMITTEE_INTERVAL_ROUNDS, &BTreeSet::from([*address]));
        }
    }

    #[test]
    fn a_node_stands_after_sixty_days_on_the_list_with_a_week_of_every_heartbeat() {
        let mut n = network();
        n.registry = n.registry.clone().with_pool_candidate_rules(PoolCandidateRules::default());
        let genesis = &n.genesis;
        let node = KeyPair::generate();
        n.registry.apply(&node_at(&node, "1.2.3.4:7100", NOW, genesis), 0, NOW).unwrap();
        let candidate = PoolRegistration::sign(&node, CHAIN, "1.2.3.4:7102", NOW);

        full_hours(&mut n.registry, &node.address(), 0, 7 * 24);
        assert_eq!(
            n.registry.check_pool_candidate(&candidate, 60 * DAY - 1, NOW),
            Err(RegistryError::NotListedLongEnough { needed_days: 60 })
        );
        assert_eq!(n.registry.check_pool_candidate(&candidate, 60 * DAY, NOW), Ok(()));

        // One hour with a heartbeat missing, and the week starts over.
        let interval = 7 * 24;
        let seen = BTreeMap::from([(node.address(), FULL_ATTENDANCE & !1)]);
        n.registry.apply_attendance(interval, &seen, &BTreeSet::new(), false, 0, (interval + 1) * 60, &BTreeSet::from([node.address()]));
        full_hours(&mut n.registry, &node.address(), interval + 1, 7 * 24 - 1);
        assert_eq!(
            n.registry.check_pool_candidate(&candidate, 60 * DAY, NOW),
            Err(RegistryError::NotEnoughAttendance { got: 7 * 24 - 1, needed: 7 * 24 })
        );
        full_hours(&mut n.registry, &node.address(), interval + 7 * 24, 1);
        assert_eq!(n.registry.check_pool_candidate(&candidate, 60 * DAY, NOW), Ok(()));

        assert_eq!(
            n.registry.check_pool_candidate(&PoolRegistration::sign(&KeyPair::generate(), CHAIN, "5.6.7.8", NOW), 60 * DAY, NOW),
            Err(RegistryError::NotListedLongEnough { needed_days: 60 }),
            "not on the list at all"
        );
    }

    #[test]
    fn a_genesis_address_stands_straight_away_after_a_day_of_every_heartbeat() {
        let member = KeyPair::generate();
        let mut n = network();
        n.registry = n
            .registry
            .clone()
            .with_genesis_members(&[(member.address(), member.public_key().clone())])
            .with_pool_candidate_rules(PoolCandidateRules::default());
        let candidate = PoolRegistration::sign(&member, CHAIN, "1.2.3.4:7102", NOW);

        full_hours(&mut n.registry, &member.address(), 0, 23);
        assert_eq!(
            n.registry.check_pool_candidate(&candidate, 24 * 60, NOW),
            Err(RegistryError::NotEnoughAttendance { got: 23, needed: 24 })
        );
        full_hours(&mut n.registry, &member.address(), 23, 1);
        assert_eq!(n.registry.check_pool_candidate(&candidate, 24 * 60, NOW), Ok(()));
    }

    #[test]
    fn the_free_places_are_what_is_left_of_ten() {
        let mut n = network();
        assert_eq!(n.registry.free_pool_places(), MAX_POOLS - 1);
        n.registry.apply(&pool_at(&KeyPair::generate(), "a.example", &[&n.genesis]), 1, NOW).unwrap();
        assert_eq!(n.registry.free_pool_places(), MAX_POOLS - 2);
    }
    /// Eight of ten is the 80% rule at the largest size the list can be,
    /// checked one below: at nine pools, 8 approvals (7.2 rounded up) do.
    #[test]
    fn at_nine_pools_eight_approvals_are_needed_and_ten_is_the_maximum() {
        let mut n = network();
        let genesis = &n.genesis;
        let mut pools: Vec<KeyPair> = Vec::new();
        for i in 0..8 {
            let pool = KeyPair::generate();
            let approvers: Vec<&KeyPair> = std::iter::once(genesis).chain(pools.iter()).collect();
            n.registry
                .apply(&pool_at(&pool, &format!("p{i}.example"), &approvers), 1, NOW)
                .unwrap();
            pools.push(pool);
        }
        assert_eq!(n.registry.pools().len(), 9);

        let candidate = KeyPair::generate();
        let seven: Vec<&KeyPair> = pools.iter().take(7).collect();
        assert_eq!(
            n.registry.apply(&pool_at(&candidate, "tenth.example", &seven), 1, NOW),
            Err(RegistryError::NotEnoughApprovals { got: 7, needed: 8 })
        );
        let eight: Vec<&KeyPair> = pools.iter().take(8).collect();
        n.registry.apply(&pool_at(&candidate, "tenth.example", &eight), 1, NOW).unwrap();

        let all: Vec<&KeyPair> = std::iter::once(genesis).chain(pools.iter()).collect();
        assert_eq!(
            n.registry.apply(&pool_at(&KeyPair::generate(), "eleventh.example", &all), 1, NOW),
            Err(RegistryError::TooManyPools)
        );
    }

    #[test]
    fn each_pool_needs_its_own_host() {
        let mut n = network();
        let genesis = &n.genesis;
        let a = KeyPair::generate();
        for endpoint in ["GENESIS.example", "https://genesis.example:443/join", "genesis.example:1"] {
            assert_eq!(
                n.registry.apply(&pool_at(&a, endpoint, &[&genesis]), 1, NOW),
                Err(RegistryError::EndpointTaken),
                "{endpoint}"
            );
        }
    }

    #[test]
    fn hosts_are_read_from_every_form_an_endpoint_takes() {
        assert_eq!(endpoint_host("Pool.Example").as_deref(), Some("pool.example"));
        assert_eq!(endpoint_host("https://pool.example:8080/x?y").as_deref(), Some("pool.example"));
        assert_eq!(endpoint_host("1.2.3.4:7100").as_deref(), Some("1.2.3.4"));
        assert_eq!(endpoint_host("[2001:db8::1]:7100").as_deref(), Some("2001:db8::1"));
        assert_eq!(endpoint_host("2001:db8::1").as_deref(), Some("2001:db8::1"));
        assert_eq!(endpoint_host(""), None);
        assert_eq!(endpoint_host("https://"), None);
        assert_eq!(endpoint_host("not a host"), None);
    }

    #[test]
    fn reverting_restores_the_list_exactly() {
        let mut n = network();
        let genesis = &n.genesis;
        let (a, b) = (KeyPair::generate(), KeyPair::generate());
        let (p1, p2) = (KeyPair::generate(), KeyPair::generate());
        n.registry.apply(&node_at(&a, "1.2.3.4:7100", NOW, &genesis), 1, NOW).unwrap();
        n.registry.apply(&pool_at(&p1, "p1.example", &[&genesis]), 1, NOW).unwrap();
        let before = n.registry.clone();

        let changes = vec![
            n.registry.apply(&node_at(&a, "5.6.7.8:7100", NOW + 1, &genesis), 2, NOW + 1).unwrap(),
            n.registry.apply(&node_at(&b, "1.2.3.4:7100", NOW + 1, &genesis), 2, NOW + 1).unwrap(),
            // The third pool, which closes the genesis fallback.
            n.registry.apply(&pool_at(&p2, "p2.example", &[&genesis]), 2, NOW + 1).unwrap(),
        ];
        assert_ne!(n.registry, before);
        for change in changes.into_iter().rev() {
            n.registry.revert(change);
        }
        assert_eq!(n.registry, before);
    }

    #[test]
    fn the_fallback_stays_closed_after_a_snapshot() {
        let mut n = network();
        let genesis = &n.genesis;
        let (a, b) = (KeyPair::generate(), KeyPair::generate());
        n.registry.apply(&node_at(&a, "1.2.3.4:7100", NOW, &genesis), 1, NOW).unwrap();
        n.registry.apply(&pool_at(&a, "a.example", &[&genesis]), 1, NOW).unwrap();
        n.registry.apply(&pool_at(&b, "b.example", &[&genesis]), 1, NOW).unwrap();

        let json = serde_json::to_string(&n.registry).unwrap();
        let restored: NetworkRegistry = serde_json::from_str(&json).unwrap();
        assert_eq!(restored, n.registry);
        assert!(!restored.fallback_open);
    }

    #[test]
    fn verify_catches_a_forged_claim_and_oversized_fields() {
        let genesis = KeyPair::generate();
        let good = node_at(&KeyPair::generate(), "1.2.3.4:7100", NOW, &genesis);
        good.verify(CHAIN).unwrap();
        assert!(good.verify(ChainId(8)).is_err(), "signed for another chain");

        let Registration::Node(mut forged) = good else { unreachable!() };
        forged.timestamp += 1;
        assert!(Registration::Node(forged).verify(CHAIN).is_err());

        let long = "x".repeat(MAX_ENDPOINT_BYTES + 1);
        assert!(pool_at(&KeyPair::generate(), &long, &[]).verify(CHAIN).is_err());
    }

    fn with_nodes(n: &mut Network, count: u32) -> Vec<Address> {
        let mut addresses = Vec::new();
        for i in 0..count {
            let node = KeyPair::generate();
            let addr = format!("{}.{}.0.1:7100", 1 + i / 250, i % 250);
            n.registry.apply(&node_at(&node, &addr, NOW, &n.genesis), 0, NOW).unwrap();
            addresses.push(node.address());
        }
        addresses
    }

    fn addresses(committee: &[(Address, PublicKey)]) -> Vec<Address> {
        committee.iter().map(|(address, _)| *address).collect()
    }

    #[test]
    fn nobody_is_drawn_before_their_waiting_time_is_over() {
        let mut n = network();
        n.registry = n.registry.clone().with_waiting_rounds(120);
        let nodes = with_nodes(&mut n, 3);

        assert!(n.registry.draw_committee(1, Hash256::ZERO).is_empty(), "60 rounds in");
        assert_eq!(n.registry.draw_committee(2, Hash256::ZERO).len(), nodes.len(), "120 rounds in");
    }

    #[test]
    fn the_exempt_do_not_wait() {
        let mut n = network();
        let nodes = with_nodes(&mut n, 3);
        n.registry = n.registry.clone().with_waiting_exempt([nodes[1]]);
        assert_eq!(addresses(&n.registry.draw_committee(0, Hash256::ZERO)), vec![nodes[1]]);
    }

    #[test]
    fn genesis_members_sit_on_the_committee_in_the_order_they_were_configured() {
        let members: Vec<(Address, PublicKey)> = (0..7)
            .map(|_| {
                let key = KeyPair::generate();
                (key.address(), key.public_key().clone())
            })
            .collect();
        let registry = NetworkRegistry::new(CHAIN, None).with_genesis_members(&members);
        assert_eq!(addresses(&registry.draw_committee(0, Hash256::ZERO)), addresses(&members));
    }

    #[test]
    fn a_large_network_gets_a_committee_of_101_that_changes_every_interval() {
        let mut n = network();
        n.registry = n.registry.clone().with_waiting_rounds(0);
        with_nodes(&mut n, 300);

        let first = addresses(&n.registry.draw_committee(1, Hash256::ZERO));
        assert_eq!(first.len(), COMMITTEE_SIZE);
        assert_eq!(first, addresses(&n.registry.draw_committee(1, Hash256::ZERO)), "same input, same draw");
        assert_ne!(first, addresses(&n.registry.draw_committee(2, Hash256::ZERO)));
        assert_ne!(first, addresses(&n.registry.draw_committee(1, sha256(b"another block"))));
    }

    #[test]
    fn one_committee_seat_per_ipv4_24_or_ipv6_48() {
        let mut n = network();
        n.registry = n.registry.clone().with_waiting_rounds(0);
        for addr in ["1.2.3.4:7100", "1.2.3.5:7100", "1.2.4.4:7100", "[2001:db8:1:1::1]:7100", "[2001:db8:1:2::1]:7100"] {
            n.registry.apply(&node_at(&KeyPair::generate(), addr, NOW, &n.genesis), 0, NOW).unwrap();
        }
        assert_eq!(n.registry.nodes().len(), 5);
        assert_eq!(n.registry.draw_committee(0, Hash256::ZERO).len(), 3);
    }

    #[test]
    fn the_rules_for_the_draw_survive_a_snapshot() {
        let mut n = network();
        let nodes = with_nodes(&mut n, 2);
        let key = KeyPair::generate();
        n.registry = n
            .registry
            .clone()
            .with_genesis_members(&[(key.address(), key.public_key().clone())])
            .with_waiting_exempt([nodes[0]])
            .with_waiting_rounds(5);

        let json = serde_json::to_string(&n.registry).unwrap();
        let restored: NetworkRegistry = serde_json::from_str(&json).unwrap();
        assert_eq!(restored, n.registry);
    }

    #[test]
    fn a_hash_covers_the_signatures_too() {
        let genesis = KeyPair::generate();
        let good = node_at(&KeyPair::generate(), "1.2.3.4:7100", NOW, &genesis);
        let Registration::Node(mut changed) = good.clone() else { unreachable!() };
        changed.pool_signature[10] ^= 1;
        assert_ne!(good.hash(), Registration::Node(changed).hash());
    }

    #[test]
    fn the_largest_registration_fits_its_allowance() {
        let pools: Vec<KeyPair> = (0..MAX_POOLS).map(|_| KeyPair::generate()).collect();
        let mut pool = PoolRegistration::sign(&KeyPair::generate(), CHAIN, "x".repeat(MAX_ENDPOINT_BYTES), NOW);
        for approver in &pools {
            pool.approve(approver, CHAIN);
        }
        let encoded = pool.endpoint.len()
            + pool.public_key.len()
            + pool.signature.len()
            + pool.approvals.iter().map(|a| a.signature.len() + 20).sum::<usize>();
        assert!(encoded < MAX_REGISTRATION_BYTES, "{encoded}");
    }
}

#[cfg(test)]
mod seed_tests {
    use super::*;

    const CHAIN: ChainId = ChainId(8);
    const HOUR: u64 = COMMITTEE_INTERVAL_ROUNDS;

    fn with_member(member: &KeyPair) -> NetworkRegistry {
        NetworkRegistry::new(CHAIN, None).with_genesis_members(&[(member.address(), member.public_key().clone())])
    }

    fn commit(registry: &mut NetworkRegistry, member: &KeyPair, interval: u64) -> Result<RegistryChange, RegistryError> {
        let seed = Registration::SeedCommitment(SeedCommitment::sign(member, CHAIN, interval));
        seed.verify(CHAIN).unwrap();
        registry.apply(&seed, interval * HOUR, 0)
    }

    #[test]
    fn a_reveal_is_fixed_by_the_commitment_and_counts_from_two_intervals_on() {
        let member = KeyPair::generate();
        let mut registry = with_member(&member);
        assert!(registry.wants_seed_commitment(&member.address(), 3));
        commit(&mut registry, &member, 3).unwrap();
        assert!(!registry.wants_seed_commitment(&member.address(), 4));

        let address = member.address();
        assert!(!registry.must_reveal(&address, 4), "not the interval after yet");
        assert!(registry.reveal_is_right(&address, 4, None));
        let reveal = SeedCommitment::reveal(&member, 3, 5).unwrap();
        assert!(registry.must_reveal(&address, 5));
        assert!(registry.reveal_is_right(&address, 5, Some(&reveal)));
        assert!(!registry.reveal_is_right(&address, 5, None), "leaving it out won't do");
        assert!(!registry.reveal_is_right(&address, 6, Some(&reveal)), "another interval's");
        let other = SeedCommitment::reveal(&KeyPair::generate(), 3, 5).unwrap();
        assert!(!registry.reveal_is_right(&address, 5, Some(&other)));
        // Much later, one step after another.
        let later = SeedCommitment::reveal(&member, 3, 900).unwrap();
        assert!(registry.reveal_is_right(&address, 900, Some(&later)));
        assert_eq!(seed_chain_step(&later), SeedCommitment::reveal(&member, 3, 899).unwrap());
    }

    #[test]
    fn a_commitment_counts_only_near_its_interval_and_only_from_a_member() {
        let member = KeyPair::generate();
        let mut registry = with_member(&member);
        let old = Registration::SeedCommitment(SeedCommitment::sign(&member, CHAIN, 3));
        assert_eq!(registry.apply(&old, 5 * HOUR, 0), Err(RegistryError::WrongInterval));
        assert!(registry.apply(&old, 4 * HOUR + 59, 0).is_ok(), "the interval after is fine");

        let stranger = KeyPair::generate();
        assert_eq!(commit(&mut registry, &stranger, 3), Err(RegistryError::NotAMember));
    }

    #[test]
    fn a_new_chain_only_once_the_old_one_is_nearly_used_up() {
        let member = KeyPair::generate();
        let mut registry = with_member(&member);
        commit(&mut registry, &member, 0).unwrap();
        assert_eq!(commit(&mut registry, &member, 100), Err(RegistryError::ChainNotUsedUp));
        let late = SEED_CHAIN_LENGTH - SEED_CHAIN_RENEWAL;
        assert!(registry.wants_seed_commitment(&member.address(), late));
        let change = commit(&mut registry, &member, late).unwrap();
        assert_eq!(registry.reveal_chain(&member.address()).unwrap().start, late);
        registry.revert(change);
        assert_eq!(registry.reveal_chain(&member.address()).unwrap().start, 0, "undone exactly");
        assert!(!registry.reveal_chain(&member.address()).unwrap().usable_in(SEED_CHAIN_LENGTH));
    }

    #[test]
    fn mixing_a_reveal_changes_the_draw_and_is_undone_exactly() {
        let member = KeyPair::generate();
        let mut registry = with_member(&member);
        let before = registry.seed();
        assert!(registry.mix_seed(5, None).is_none(), "nothing revealed, nothing mixed");
        let change = registry.mix_seed(5, Some(&Hash256::from_bytes([9; 32]))).unwrap();
        assert_ne!(registry.seed(), before);
        registry.revert(change);
        assert_eq!(registry.seed(), before);
    }

    #[test]
    fn the_fingerprint_takes_the_seed_in() {
        let member = KeyPair::generate();
        let mut registry = with_member(&member);
        let view = serde_json::to_string(&registry.fingerprint_view()).unwrap();
        registry.mix_seed(1, Some(&Hash256::from_bytes([1; 32])));
        assert_ne!(serde_json::to_string(&registry.fingerprint_view()).unwrap(), view);
    }
}

#[cfg(test)]
mod governance_tests {
    use super::*;
    use crate::governance::{merkle_path, AnchorPoint, AnchorSignature, Resume, UpdateProposal, ANCHOR_INTERVAL_ROUNDS, VOTE_WINDOW_INTERVALS};
    use crate::merkle::merkle_root;
    use crate::{StorageItem, StorageProof, Transaction, MAX_ARCHIVE_NODES};

    const CHAIN: ChainId = ChainId(11);

    fn proposal(id: u32, anchor: u64, keys: &[&KeyPair]) -> UpdateProposal {
        let mut proposal = UpdateProposal {
            id,
            title: "Schema 2 naast schema 1".into(),
            version: "0.3.0".into(),
            commit: "abc123".into(),
            binaries: vec![("linux-x86_64".into(), Hash256::from_bytes([7; 32]))],
            activation_anchor: anchor,
            info: vec!["https://depan.org/updates/1".into()],
            rule: true,
            signatures: Vec::new(),
        };
        for key in keys {
            proposal.sign(key, CHAIN);
        }
        proposal
    }

    struct Setup {
        release: [KeyPair; 3],
        genesis: Vec<KeyPair>,
        registry: NetworkRegistry,
    }

    fn setup(genesis_count: usize) -> Setup {
        let release = [KeyPair::generate(), KeyPair::generate(), KeyPair::generate()];
        let genesis: Vec<KeyPair> = (0..genesis_count).map(|_| KeyPair::generate()).collect();
        let members: Vec<(Address, PublicKey)> = genesis.iter().map(|k| (k.address(), k.public_key().clone())).collect();
        let registry = NetworkRegistry::new(CHAIN, None)
            .with_genesis_members(&members)
            .with_release_keys(release.iter().map(|k| k.public_key().to_bytes()).collect());
        Setup { release, genesis, registry }
    }

    fn propose(s: &mut Setup, id: u32) {
        let accepted = Registration::UpdateProposal(proposal(id, 2, &[&s.release[0], &s.release[1]]));
        s.registry.apply(&accepted, 10, 0).unwrap();
    }

    /// The genesis members and 97 other nodes.
    fn hundred(s: &Setup) -> Vec<Address> {
        let mut nodes: Vec<Address> = s.genesis.iter().map(KeyPair::address).collect();
        nodes.extend((0..100 - nodes.len()).map(|_| KeyPair::generate().address()));
        nodes
    }

    /// Every one of `nodes` at full attendance through the window, with the
    /// stand `stand` gives it.
    fn vote(registry: &mut NetworkRegistry, id: u32, nodes: &[Address], stand: impl Fn(usize) -> (bool, bool)) {
        let closing = registry.governance().proposals[&id].proposal.closing_round() / COMMITTEE_INTERVAL_ROUNDS;
        let seen: BTreeMap<Address, u16> = nodes.iter().map(|a| (*a, FULL_ATTENDANCE)).collect();
        let votes: BTreeMap<u32, BTreeMap<Address, (bool, bool)>> =
            BTreeMap::from([(id, nodes.iter().enumerate().map(|(i, a)| (*a, stand(i))).collect())]);
        for interval in closing - VOTE_WINDOW_INTERVALS..closing {
            registry.apply_extras(interval, &seen, &BTreeMap::new(), &votes);
        }
    }

    fn closing(registry: &NetworkRegistry, id: u32) -> u64 {
        registry.governance().proposals[&id].proposal.closing_round()
    }

    #[test]
    fn a_proposal_needs_two_release_keys_and_a_quarter_ahead() {
        let mut s = setup(1);
        let one = Registration::UpdateProposal(proposal(1, 2, &[&s.release[0]]));
        assert_eq!(s.registry.apply(&one, 10, 0), Err(RegistryError::NotReleased));
        let stranger = KeyPair::generate();
        let forged = Registration::UpdateProposal(proposal(1, 2, &[&s.release[0], &stranger]));
        assert_eq!(s.registry.apply(&forged, 10, 0), Err(RegistryError::NotReleased));
        let next_anchor = Registration::UpdateProposal(proposal(1, 1, &[&s.release[0], &s.release[1]]));
        assert_eq!(s.registry.apply(&next_anchor, 10, 0), Err(RegistryError::WrongInterval));
        let good = Registration::UpdateProposal(proposal(1, 2, &[&s.release[0], &s.release[2]]));
        assert!(s.registry.apply(&good, 10, 0).is_ok());
        assert_eq!(s.registry.apply(&good, 11, 0), Err(RegistryError::Superseded));
    }

    #[test]
    fn sixty_percent_installed_and_51_of_all_active_for() {
        let mut s = setup(3);
        propose(&mut s, 1);
        let nodes = hundred(&s);
        vote(&mut s.registry, 1, &nodes, |i| (i < 60, i < 51));
        let at = closing(&s.registry, 1);
        s.registry.settle_updates(at);
        let state = &s.registry.governance().proposals[&1];
        assert_eq!(state.status, ProposalStatus::Accepted, "{:?}", state.decision);

        let mut s = setup(3);
        propose(&mut s, 1);
        let nodes = hundred(&s);
        vote(&mut s.registry, 1, &nodes, |i| (i < 80, i < 50));
        s.registry.settle_updates(at);
        assert_eq!(s.registry.governance().proposals[&1].status, ProposalStatus::Rejected, "50 of 100 for");

        let mut s = setup(3);
        propose(&mut s, 1);
        let nodes = hundred(&s);
        vote(&mut s.registry, 1, &nodes, |i| (i < 59, i < 59));
        s.registry.settle_updates(at);
        assert_eq!(s.registry.governance().proposals[&1].status, ProposalStatus::Rejected, "59 of 100 installed");
    }

    #[test]
    fn below_a_thousand_nodes_the_genesis_members_have_to_agree() {
        let mut s = setup(3);
        propose(&mut s, 4);
        let nodes = hundred(&s);
        vote(&mut s.registry, 4, &nodes, |i| (true, i >= 3));
        let at = closing(&s.registry, 4);
        s.registry.settle_updates(at);
        assert_eq!(s.registry.governance().proposals[&4].status, ProposalStatus::Rejected);
    }

    #[test]
    fn who_did_not_install_waits_loses_nothing_and_comes_back_or_goes_after_a_year() {
        let s = setup(1);
        let pool = KeyPair::generate();
        let mut registry = NetworkRegistry::new(CHAIN, Some((pool.public_key(), "pool.example:7100")))
            .with_genesis_members(&[(s.genesis[0].address(), s.genesis[0].public_key().clone())])
            .with_release_keys(s.release.iter().map(|k| k.public_key().to_bytes()).collect())
            .with_pool_candidate_rules(PoolCandidateRules::NONE);
        let id = 2;
        registry.apply(&Registration::UpdateProposal(proposal(id, 2, &[&s.release[1], &s.release[2]])), 10, 0).unwrap();
        let late = KeyPair::generate();
        let mut registration = NodeRegistration::sign(&late, CHAIN, "5.6.7.8:7100".parse().unwrap(), 1_000);
        registration.attest(&pool, CHAIN);
        registry.apply(&Registration::Node(registration), 20, 1_000).unwrap();

        vote(&mut registry, id, &[s.genesis[0].address()], |_| (true, true));
        let at = closing(&registry, id);
        registry.settle_updates(at);
        assert_eq!(registry.governance().proposals[&id].status, ProposalStatus::Accepted);

        let start = anchor_round(2);
        registry.settle_updates(start);
        assert!(registry.governance().is_active(id));
        assert!(registry.governance().is_waiting(&late.address()), "it never said it had the update");
        assert!(!registry.governance().is_waiting(&s.genesis[0].address()));
        assert!(!registry.measured_during(start / COMMITTEE_INTERVAL_ROUNDS + 1).0.contains(&late.address()));
        assert!(registry.nodes().contains_key(&late.address()), "still on the list");

        let interval = (start + 100) / COMMITTEE_INTERVAL_ROUNDS;
        let without = Registration::Resume(Resume::sign(&late, CHAIN, vec![], interval));
        assert_eq!(registry.apply(&without, start + 100, 0), Err(RegistryError::NotExpected));
        let resume = Registration::Resume(Resume::sign(&late, CHAIN, vec![id], interval));
        let change = registry.apply(&resume, start + 100, 0).unwrap();
        assert!(!registry.governance().is_waiting(&late.address()));
        registry.revert(change);
        assert!(registry.governance().is_waiting(&late.address()), "undone exactly");

        let changes = registry.settle_updates(start + WAITING_LIMIT_ROUNDS);
        assert!(!registry.nodes().contains_key(&late.address()));
        for change in changes.into_iter().rev() {
            registry.revert(change);
        }
        assert!(registry.nodes().contains_key(&late.address()), "undone exactly");
    }

    #[test]
    fn an_anchor_counts_with_a_majority_of_the_genesis_members_as_configured() {
        let mut s = setup(3);
        let point = AnchorPoint {
            number: 1,
            position: 41,
            height: ANCHOR_INTERVAL_ROUNDS - 5,
            block: Hash256::from_bytes([1; 32]),
            state_root: Hash256::from_bytes([2; 32]),
        };
        s.registry.mark_anchor(point);
        // A genesis member that has since left the list still signs.
        let gone = s.genesis[0].address();
        s.registry.genesis_members.retain(|(address, _)| *address != gone);
        let sign = |key: &KeyPair| Registration::AnchorSignature(AnchorSignature::sign(key, CHAIN, point));
        s.registry.apply(&sign(&s.genesis[0]), 100, 0).unwrap();
        assert!(s.registry.governance().anchors.is_empty(), "one of three");
        assert_eq!(s.registry.apply(&sign(&s.genesis[0]), 100, 0), Err(RegistryError::Superseded));
        assert_eq!(s.registry.apply(&sign(&KeyPair::generate()), 100, 0), Err(RegistryError::NotAMember));
        let other = AnchorPoint {
            state_root: Hash256::from_bytes([3; 32]),
            ..point
        };
        let wrong = Registration::AnchorSignature(AnchorSignature::sign(&s.genesis[1], CHAIN, other));
        assert_eq!(s.registry.apply(&wrong, 100, 0), Err(RegistryError::NotExpected));
        s.registry.apply(&sign(&s.genesis[1]), 100, 0).unwrap();
        assert_eq!(s.registry.governance().anchors.len(), 1);
        assert_eq!(s.registry.governance().anchors[0].point, point);
        assert_eq!(s.registry.governance().retention_start(), None, "a pool keeps everything until there are two");
    }

    #[test]
    fn twenty_five_archives_are_paid_the_longest_runs() {
        let mut s = setup(1);
        let nodes: Vec<Address> = (0..30).map(|_| KeyPair::generate().address()).collect();
        let proven: BTreeMap<Address, u8> = nodes.iter().map(|a| (*a, STORED_EVERYTHING)).collect();
        let seen: BTreeMap<Address, u16> = nodes.iter().map(|a| (*a, FULL_ATTENDANCE)).collect();
        let early: Vec<Address> = nodes[20..].to_vec();
        let early_proven: BTreeMap<Address, u8> = early.iter().map(|a| (*a, STORED_EVERYTHING)).collect();
        let early_seen: BTreeMap<Address, u16> = early.iter().map(|a| (*a, FULL_ATTENDANCE)).collect();
        for interval in 0..3 {
            s.registry.apply_extras(interval, &early_seen, &early_proven, &BTreeMap::new());
        }
        s.registry.apply_extras(3, &seen, &proven, &BTreeMap::new());
        let all: BTreeSet<Address> = nodes.iter().copied().collect();
        let paid = s.registry.paid_archives(&all);
        assert_eq!(paid.len(), MAX_ARCHIVE_NODES);
        assert!(early.iter().all(|a| paid.contains(a)), "the longest runs first");

        // One that didn't prove it this hour starts over.
        let mut without = proven.clone();
        without.remove(&early[0]);
        s.registry.apply_extras(4, &seen, &without, &BTreeMap::new());
        assert!(!s.registry.governance().archive_streaks.contains_key(&early[0]));
    }

    #[test]
    fn a_storage_proof_holds_for_the_item_asked_and_no_other() {
        let sender = KeyPair::generate();
        for count in [1usize, 2, 3, 5, 8, 13] {
            let items: Vec<StorageItem> = (0..count)
                .map(|n| StorageItem::Transaction(Transaction::new_signed(&sender, CHAIN, n as u64, sender.address(), 1, 0).unwrap()))
                .collect();
            let leaves: Vec<Hash256> = items.iter().map(StorageItem::hash).collect();
            let root = merkle_root(&leaves);
            for pick in [0u64, 1, 7, 12, 1_000_003] {
                let index = crate::challenged_item(pick, count as u64);
                let proof = StorageProof {
                    position: 9,
                    item: items[index as usize].clone(),
                    index,
                    count: count as u64,
                    path: merkle_path(&leaves, index as usize),
                };
                assert!(proof.proves(&root, pick), "{count} items, pick {pick}");
                assert!(!proof.proves(&Hash256::from_bytes([0; 32]), pick));
                if count > 1 {
                    let other = StorageProof {
                        item: items[(index as usize + 1) % count].clone(),
                        ..proof.clone()
                    };
                    assert!(!other.proves(&root, pick), "another item");
                }
            }
        }
    }
}

/// Proof of equivocation, put on record by a block: see
/// [`NetworkRegistry::is_penalised`].
#[cfg(test)]
mod equivocation_tests {
    use super::*;
    use crate::{Block, EquivocationProof};

    const CHAIN: ChainId = ChainId(12);

    /// A block may not be empty, so each carries one payment.
    fn block(signer: &KeyPair, height: u64, timestamp: u64) -> Block {
        let sender = KeyPair::from_seed(&[5; 32]);
        let tx = crate::Transaction::new_signed(&sender, CHAIN, 0, sender.address(), 1, timestamp).unwrap();
        Block::propose(signer, CHAIN, height, timestamp, Hash256::ZERO, vec![tx]).unwrap()
    }

    fn two_blocks(signer: &KeyPair, height: u64) -> (Block, Block) {
        let a = block(signer, height, 1_800_000_000);
        let b = block(signer, height, 1_800_000_001);
        (a, b)
    }

    #[test]
    fn a_proof_holds_only_for_two_signed_headers_at_one_height() {
        let offender = KeyPair::generate();
        let (a, b) = two_blocks(&offender, 5);
        let proof = EquivocationProof::from_blocks(offender.public_key(), &a, &b, CHAIN).expect("two blocks at one height");
        assert_eq!(proof.verify(CHAIN).unwrap(), offender.address());
        assert_eq!(
            EquivocationProof::from_blocks(offender.public_key(), &b, &a, CHAIN),
            Some(proof.clone()),
            "one pair gives one proof, whichever came first"
        );

        assert!(EquivocationProof::from_blocks(offender.public_key(), &a, &a, CHAIN).is_none(), "one block twice");
        assert!(proof.verify(ChainId(13)).is_err(), "another network");
        let later = block(&offender, 6, 1_800_000_060);
        assert!(EquivocationProof::from_blocks(offender.public_key(), &a, &later, CHAIN).is_none(), "two heights");

        let mut swapped = proof.clone();
        std::mem::swap(&mut swapped.first, &mut swapped.second);
        std::mem::swap(&mut swapped.first_signature, &mut swapped.second_signature);
        assert!(swapped.verify(CHAIN).is_err(), "out of order");

        let framed = KeyPair::generate();
        let mut forged = proof.clone();
        forged.public_key = framed.public_key().to_bytes();
        assert!(forged.verify(CHAIN).is_err(), "the headers name somebody else");
        forged.first.proposer = framed.address().0;
        forged.second.proposer = framed.address().0;
        assert!(forged.verify(CHAIN).is_err(), "and nobody can sign them in another's name");
        let mut tampered = proof.clone();
        tampered.second.timestamp += 1;
        assert!(tampered.verify(CHAIN).is_err(), "a header changed after signing");
    }

    #[test]
    fn a_proof_puts_a_member_on_record_once_and_a_revert_takes_it_off() {
        let offender = KeyPair::generate();
        let outsider = KeyPair::generate();
        let mut registry = NetworkRegistry::new(CHAIN, None).with_genesis_members(&[(offender.address(), offender.public_key().clone())]);
        let before = serde_json::to_string(&registry.fingerprint_view()).unwrap();
        assert!(!before.contains("penalised"), "a chain nobody is on record on keeps its state root");

        let (a, b) = two_blocks(&outsider, 5);
        let stranger = Registration::Equivocation(EquivocationProof::from_blocks(outsider.public_key(), &a, &b, CHAIN).unwrap());
        assert_eq!(registry.check(&stranger, 10, 0), Err(RegistryError::NotAMember));

        let (a, b) = two_blocks(&offender, 5);
        let proof = Registration::Equivocation(EquivocationProof::from_blocks(offender.public_key(), &a, &b, CHAIN).unwrap());
        assert!(proof.verify(CHAIN).is_ok());
        assert_eq!(registry.check(&proof, 4, 0), Err(RegistryError::FromTheFuture));

        let change = registry.apply(&proof, 10, 0).expect("a member, at a height that has come");
        assert!(registry.is_penalised(&offender.address()));
        assert_ne!(serde_json::to_string(&registry.fingerprint_view()).unwrap(), before, "and the state root says so");
        let (c, d) = two_blocks(&offender, 7);
        let again = Registration::Equivocation(EquivocationProof::from_blocks(offender.public_key(), &c, &d, CHAIN).unwrap());
        assert_eq!(registry.check(&again, 10, 0), Err(RegistryError::AlreadyPenalised));

        registry.revert(change);
        assert!(!registry.is_penalised(&offender.address()));
        assert_eq!(serde_json::to_string(&registry.fingerprint_view()).unwrap(), before);
    }

    #[test]
    fn a_proof_from_before_the_chain_began_says_nothing() {
        let offender = KeyPair::generate();
        let (a, b) = two_blocks(&offender, 5);
        let proof = EquivocationProof::from_blocks(offender.public_key(), &a, &b, CHAIN).unwrap();
        assert!(proof.stamped_since(1_800_000_000));
        assert!(!proof.stamped_since(1_800_000_001), "one of the two is older than this chain");
    }
}

/// Payment keys: requests, rejections and the wait. See [`crate::paykey`].
#[cfg(test)]
mod paykey_tests {
    use super::*;
    use crate::paykey::{key_hash, KEY_WAIT_ROUNDS};

    const CHAIN: ChainId = ChainId(12);

    fn in_force() -> NetworkRegistry {
        NetworkRegistry::new(CHAIN, None).with_rule_in_force(PAY_KEY_UPDATE)
    }

    fn fingerprint(registry: &NetworkRegistry) -> String {
        serde_json::to_string(&registry.fingerprint_view()).unwrap()
    }

    fn request(registry: &NetworkRegistry, words: &KeyPair, next: &KeyPair) -> Registration {
        let recovery = words.public_key().to_bytes();
        let replaces = registry.key_in_force_hash(&words.address(), &recovery);
        Registration::KeyRequest(KeyRequest::sign(words, CHAIN, next.public_key(), replaces))
    }

    fn pending_id(registry: &NetworkRegistry, address: &Address) -> Hash256 {
        registry.pay_key_state(address).and_then(|state| state.request.as_ref()).expect("a request waits").id
    }

    #[test]
    fn nothing_happens_until_the_rule_is_in_force() {
        let mut registry = NetworkRegistry::new(CHAIN, None);
        let words = KeyPair::generate();
        let asking = request(&registry, &words, &KeyPair::generate());
        assert!(asking.verify(CHAIN).is_ok(), "a good request in itself");
        assert_eq!(registry.apply(&asking, 10, 0), Err(RegistryError::NotInForce));
        let rejection = Registration::KeyRejection(KeyRejection::sign(&words, CHAIN, words.address(), Hash256::ZERO, None));
        assert_eq!(registry.apply(&rejection, 10, 0), Err(RegistryError::NotInForce));
        assert!(!fingerprint(&registry).contains("pay_keys"), "and the state root stays what it was");
    }

    #[test]
    fn a_new_key_counts_after_the_wait_and_then_alone_pays() {
        let mut registry = in_force();
        let before = fingerprint(&registry);
        assert!(!before.contains("pay_keys"));
        let words = KeyPair::generate();
        let next = KeyPair::generate();
        registry.apply(&request(&registry, &words, &next), 100, 0).unwrap();
        assert_ne!(fingerprint(&registry), before, "the request is on record");

        assert_eq!(registry.settle_pay_keys(100 + KEY_WAIT_ROUNDS - 1).1, Vec::<Address>::new(), "not a round early");
        let (change, changed) = registry.settle_pay_keys(100 + KEY_WAIT_ROUNDS);
        assert_eq!(changed, vec![words.address()]);
        assert_eq!(registry.pay_key_state(&words.address()).unwrap().key.as_deref(), Some(next.public_key().to_bytes().as_slice()));

        let ledger: std::collections::HashMap<Address, Vec<u8>> = [(words.address(), words.public_key().to_bytes())].into();
        let keys = registry.payment_keys(&ledger);
        let to = KeyPair::generate().address();
        let by_words = crate::Transaction::new_signed(&words, CHAIN, 3, to, 1, 0).unwrap();
        assert!(by_words.verify_signature(&keys).is_err(), "the words no longer pay");
        let first = crate::Transaction::new_signed(&words, CHAIN, 0, to, 1, 0).unwrap();
        assert!(matches!(first.verify_signature(&keys), Err(CoreError::KeyReplaced { .. })), "not even a first payment");
        let by_key = crate::Transaction::new_signed_as(&next, words.address(), CHAIN, 3, to, 1, 0, crate::PaymentReference::NONE).unwrap();
        assert!(by_key.verify_signature(&keys).is_ok(), "the payment key does");
        assert!(by_key.verify_signature(&ledger).is_err(), "and only by this rule");

        registry.revert(change.unwrap());
        assert!(registry.pay_key_state(&words.address()).unwrap().key.is_none());
    }

    #[test]
    fn a_request_counts_once() {
        let mut registry = in_force();
        let words = KeyPair::generate();
        let next = KeyPair::generate();
        let asking = request(&registry, &words, &next);
        registry.apply(&asking, 100, 0).unwrap();
        assert_eq!(registry.check(&asking, 101, 0), Err(RegistryError::Superseded), "the same request again");
        registry.settle_pay_keys(100 + KEY_WAIT_ROUNDS);
        assert_eq!(registry.check(&asking, 100 + KEY_WAIT_ROUNDS + 1, 0), Err(RegistryError::NotExpected), "about a key no longer in force");

        // A move: the next node asks, and the first node's request can't bring
        // its key back afterwards.
        let third = KeyPair::generate();
        let moving = request(&registry, &words, &third);
        registry.apply(&moving, 10_000, 0).unwrap();
        registry.settle_pay_keys(10_000 + KEY_WAIT_ROUNDS);
        let old = Registration::KeyRequest(KeyRequest::sign(&words, CHAIN, next.public_key(), key_hash(&words.public_key().to_bytes())));
        assert_eq!(registry.check(&old, 20_000, 0), Err(RegistryError::NotExpected));
    }

    #[test]
    fn the_key_in_force_turns_a_request_down_and_the_words_can_not() {
        let mut registry = in_force();
        let words = KeyPair::generate();
        let paying = KeyPair::generate();
        registry.apply(&request(&registry, &words, &paying), 100, 0).unwrap();
        registry.settle_pay_keys(100 + KEY_WAIT_ROUNDS);

        let thief = KeyPair::generate();
        registry.apply(&request(&registry, &words, &thief), 6_000, 0).unwrap();
        let id = pending_id(&registry, &words.address());
        let by_words = Registration::KeyRejection(KeyRejection::sign(&words, CHAIN, words.address(), id, None));
        assert_eq!(registry.check(&by_words, 6_001, 0), Err(RegistryError::WrongKey), "the words are what was stolen");
        let wrong_one = Registration::KeyRejection(KeyRejection::sign(&paying, CHAIN, words.address(), Hash256::ZERO, None));
        assert_eq!(registry.check(&wrong_one, 6_001, 0), Err(RegistryError::NotExpected));

        let safe = KeyPair::generate().address();
        let no = Registration::KeyRejection(KeyRejection::sign(&paying, CHAIN, words.address(), id, Some(safe)));
        registry.apply(&no, 6_001, 0).unwrap();
        assert!(registry.pay_key_state(&words.address()).unwrap().request.is_none());
        assert_eq!(registry.settle_pay_keys(6_000 + KEY_WAIT_ROUNDS).1, Vec::<Address>::new(), "nothing takes effect");
        assert_eq!(registry.pay_key_state(&words.address()).unwrap().key.as_deref(), Some(paying.public_key().to_bytes().as_slice()));
    }

    #[test]
    fn before_an_address_has_a_payment_key_its_words_turn_requests_down() {
        let mut registry = in_force();
        let words = KeyPair::generate();
        registry.apply(&request(&registry, &words, &KeyPair::generate()), 100, 0).unwrap();
        let id = pending_id(&registry, &words.address());
        let other = KeyPair::generate();
        let by_other = Registration::KeyRejection(KeyRejection::sign(&other, CHAIN, words.address(), id, None));
        assert_eq!(registry.check(&by_other, 101, 0), Err(RegistryError::WrongKey));
        let no = Registration::KeyRejection(KeyRejection::sign(&words, CHAIN, words.address(), id, None));
        registry.apply(&no, 101, 0).unwrap();
        assert!(registry.pay_key_state(&words.address()).is_none(), "nothing left to say about it");
        assert!(!fingerprint(&registry).contains("pay_keys"));
    }

    #[test]
    fn two_requests_in_one_wait_cancel_and_shut_the_address_for_a_while() {
        let mut registry = in_force();
        let words = KeyPair::generate();
        registry.apply(&request(&registry, &words, &KeyPair::generate()), 100, 0).unwrap();
        let second = request(&registry, &words, &KeyPair::generate());
        registry.apply(&second, 200, 0).unwrap();
        let state = registry.pay_key_state(&words.address()).unwrap().clone();
        assert!(state.request.is_none(), "neither counts");
        assert_eq!(state.frozen_until, Some(200 + KEY_FREEZE_ROUNDS));
        assert_eq!(registry.settle_pay_keys(100 + KEY_WAIT_ROUNDS).1, Vec::<Address>::new(), "the first never takes effect");

        let third = request(&registry, &words, &KeyPair::generate());
        assert_eq!(registry.check(&third, 300, 0), Err(RegistryError::Frozen { until: 200 + KEY_FREEZE_ROUNDS }));
        assert!(registry.check(&third, 200 + KEY_FREEZE_ROUNDS, 0).is_ok(), "the round it opens again");
        registry.settle_pay_keys(200 + KEY_FREEZE_ROUNDS);
        assert!(registry.pay_key_state(&words.address()).is_none(), "open again, with nothing to say");
        registry.apply(&third, 200 + KEY_FREEZE_ROUNDS + 1, 0).unwrap();
        assert!(registry.pay_key_state(&words.address()).unwrap().request.is_some(), "a new wait starts");

        let mut undo = in_force();
        undo.apply(&request(&undo, &words, &KeyPair::generate()), 100, 0).unwrap();
        let waiting = undo.pay_key_state(&words.address()).cloned();
        let change = undo.apply(&request(&undo, &words, &KeyPair::generate()), 200, 0).unwrap();
        undo.revert(change);
        assert_eq!(undo.pay_key_state(&words.address()).cloned(), waiting, "a revert brings the first request back");
    }
}
