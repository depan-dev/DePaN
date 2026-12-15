use std::collections::HashMap;

use depan_crypto::{sha256, Address, Hash256, KeyPair, PublicKey, Signature};
use serde::{Deserialize, Serialize};

use crate::attendance::{AttendanceReport, MAX_BLOCK_REPORTS, MAX_REPORT_BYTES};
use crate::chain::ChainId;
use crate::error::CoreError;
use crate::merkle::merkle_root;
use crate::registry::{Registration, MAX_BLOCK_REGISTRATIONS};
use crate::transaction::{KeyRegistry, Transaction};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockHeader {
    /// Which network this block was proposed for -- see [`ChainId`].
    /// Covered by the proposer's signature. A receiver checks it before
    /// judging anything else about the block: a block honestly proposed
    /// on another network isn't misbehavior here, so it must be dropped
    /// rather than held against its proposer (see `Node::placement`).
    pub chain_id: ChainId,
    pub height: u64,
    /// Unix timestamp in seconds when the block was proposed.
    pub timestamp: u64,
    pub parent_hash: [u8; 32],
    pub merkle_root: [u8; 32],
    pub proposer: [u8; 20],
    /// The proposer's step back down its hash chain, if it has one that
    /// counts: what the committee seed is mixed with (see
    /// [`crate::SeedCommitment`]). Signed with the rest of the header.
    #[serde(default)]
    pub seed_reveal: Option<Hash256>,
}

impl BlockHeader {
    /// What the proposer signs: [`Self::canonical_bytes`], after a label of its
    /// own on a chain whose id comes from its genesis. See
    /// [`crate::TransactionBody::signed_bytes`].
    pub fn signed_bytes(&self) -> Vec<u8> {
        if !self.chain_id.is_from_genesis() {
            return self.canonical_bytes();
        }
        let mut buf = b"depan-block-header-v2".to_vec();
        buf.extend_from_slice(&self.canonical_bytes());
        buf
    }

    /// Canonical, fixed-order byte encoding used for signing and hashing --
    /// see [`crate::transaction::TransactionBody::canonical_bytes`] for why
    /// this isn't a generic serializer.
    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(8 + 8 + 8 + 32 + 32 + 20);
        buf.extend_from_slice(&self.chain_id.to_be_bytes());
        buf.extend_from_slice(&self.height.to_be_bytes());
        buf.extend_from_slice(&self.timestamp.to_be_bytes());
        buf.extend_from_slice(&self.parent_hash);
        buf.extend_from_slice(&self.merkle_root);
        buf.extend_from_slice(&self.proposer);
        match &self.seed_reveal {
            Some(reveal) => {
                buf.push(1);
                buf.extend_from_slice(reveal.as_bytes());
            }
            None => buf.push(0),
        }
        buf
    }

    pub fn hash(&self) -> Hash256 {
        sha256(&self.canonical_bytes())
    }

    /// The largest [`Self::canonical_bytes`] can be: what a record in a
    /// node's `headers.log` takes.
    pub const MAX_CANONICAL_BYTES: usize = 8 + 8 + 8 + 32 + 32 + 20 + 33;

    /// Read back what [`Self::canonical_bytes`] wrote, ignoring anything
    /// after it. `None` if it doesn't decode.
    pub fn from_canonical(bytes: &[u8]) -> Option<BlockHeader> {
        let take = |at: usize, len: usize| bytes.get(at..at + len);
        let u64_at = |at: usize| Some(u64::from_be_bytes(take(at, 8)?.try_into().ok()?));
        let seed_reveal = match bytes.get(108)? {
            0 => None,
            1 => Some(Hash256::from_bytes(take(109, 32)?.try_into().ok()?)),
            _ => return None,
        };
        Some(BlockHeader {
            chain_id: ChainId(u64_at(0)?),
            height: u64_at(8)?,
            timestamp: u64_at(16)?,
            parent_hash: take(24, 32)?.try_into().ok()?,
            merkle_root: take(56, 32)?.try_into().ok()?,
            proposer: take(88, 20)?.try_into().ok()?,
            seed_reveal,
        })
    }
}

/// One validator's signature saying "this exact block is the one for its
/// round". Enough of these together form a block's quorum certificate --
/// see [`Block::has_quorum`].
///
/// A vote is also what earns a validator its share of the block's fees
/// and its uptime credit (see `Node::commit_block_locally`). It is the
/// right thing to pay for: certifying a block means having verified
/// every transaction in it and having seen it extend the same history,
/// which is strictly more than the per-transaction approvals this
/// replaced -- and unlike those, the proposer cannot choose who appears.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BlockVote {
    pub validator: Address,
    pub signature: Vec<u8>,
}

impl BlockVote {
    /// Prefixed so a signature made here can never be read as one made
    /// anywhere else -- both this and a fee attestation otherwise sign a
    /// bare 32-byte hash.
    ///
    /// With a `state_root` (see `docs/snapshot-ontwerp.md`), the vote also says what the state was
    /// before the block: the fingerprint of the ledger and the rest after its
    /// parent. A member that stands elsewhere signs something else, and its
    /// vote doesn't count towards this certificate. That is what makes a
    /// certificate proof of the state as well as of the block, without a
    /// field in the header that would change every block's encoding.
    fn signed_bytes(block_hash: Hash256, state_root: Option<Hash256>) -> Vec<u8> {
        let mut buf = Vec::with_capacity(19 + 32 + 32);
        match state_root {
            None => {
                buf.extend_from_slice(b"depan-block-vote-v1");
                buf.extend_from_slice(block_hash.as_bytes());
            }
            Some(state_root) => {
                buf.extend_from_slice(b"depan-block-vote-v2");
                buf.extend_from_slice(block_hash.as_bytes());
                buf.extend_from_slice(state_root.as_bytes());
            }
        }
        buf
    }

    pub fn sign(keypair: &KeyPair, block_hash: Hash256) -> Self {
        Self::sign_sealed(keypair, block_hash, None)
    }

    /// A vote that also vouches for the state before the block, see
    /// [`Self::signed_bytes`]. A node only counts votes with one;
    /// `None` remains as the plain primitive.
    pub fn sign_sealed(keypair: &KeyPair, block_hash: Hash256, state_root: Option<Hash256>) -> Self {
        BlockVote {
            validator: keypair.address(),
            signature: keypair.sign(&Self::signed_bytes(block_hash, state_root)).to_bytes(),
        }
    }

    pub fn verify(&self, block_hash: Hash256, public_key: &PublicKey) -> Result<(), CoreError> {
        self.verify_sealed(block_hash, None, public_key)
    }

    pub fn verify_sealed(&self, block_hash: Hash256, state_root: Option<Hash256>, public_key: &PublicKey) -> Result<(), CoreError> {
        if public_key.to_address() != self.validator {
            return Err(CoreError::InvalidSignature(
                depan_crypto::CryptoError::InvalidKeyEncoding(
                    "public_key does not match the voting validator's address".into(),
                ),
            ));
        }
        let signature = Signature::from_bytes(&self.signature)?;
        public_key.verify(&Self::signed_bytes(block_hash, state_root), &signature)?;
        Ok(())
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Block {
    pub header: BlockHeader,
    pub transactions: Vec<Transaction>,
    pub proposer_signature: Vec<u8>,
    /// The quorum certificate: validators who signed off on this block
    /// being their round's block. Not covered by [`Self::hash`] (which is
    /// the header alone), so votes can be gathered after the proposer has
    /// signed, and a block's identity doesn't change as they arrive.
    #[serde(default)]
    pub votes: Vec<BlockVote>,
    /// Changes to the list of nodes and pools. Covered by the header's
    /// Merkle root, after the transactions. See [`crate::NetworkRegistry`].
    #[serde(default)]
    pub registrations: Vec<Registration>,
    /// What the committee of the previous interval saw of the network, which
    /// is what that interval's distribution goes by. Covered by the Merkle
    /// root, after the registrations. See `Node::commit_block_locally`.
    #[serde(default)]
    pub reports: Vec<AttendanceReport>,
}

/// A block with its transactions replaced by their hashes.
///
/// This is how blocks travel between validators. A full block at the
/// transaction cap is 5.71 MB, and a proposer sends it to every
/// validator twice -- once asking for a vote, once announcing the
/// certified result -- which at 200 validators is over two gigabytes an
/// upload per round. As hashes it is about 35 KB.
///
/// The transactions don't need to travel, because they already have: a
/// validator was asked to approve each one when it was broadcast, so it
/// is holding them. A compact block says which ones, in which order; the
/// receiver looks them up and rebuilds (see [`Self::rebuild`]).
///
/// What makes this safe to accept from anyone is that the hash list
/// isn't trusted. The proposer signs the *header*, which carries the
/// Merkle root of the transactions it chose, so [`Self::rebuild`] can
/// check what it reassembled against that root before handing back
/// anything. A relayer that edits, reorders or drops a hash produces a
/// block that doesn't match the root and is refused -- and refused as a
/// bad relay, not as a bad proposer, since nothing the proposer signed
/// says anything about the hash list it never wrote.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CompactBlock {
    pub header: BlockHeader,
    pub transaction_hashes: Vec<Hash256>,
    pub proposer_signature: Vec<u8>,
    #[serde(default)]
    pub votes: Vec<BlockVote>,
    /// Carried whole, unlike transactions: nobody is asked about a
    /// registration before it lands in a block, so a receiver may well not
    /// hold it, and there are few enough per block that sending them costs
    /// little.
    #[serde(default)]
    pub registrations: Vec<Registration>,
    /// Carried whole, for the same reason.
    #[serde(default)]
    pub reports: Vec<AttendanceReport>,
}

/// Why a compact block couldn't be turned back into a block.
#[derive(Debug)]
pub enum RebuildError {
    /// Transactions the receiver doesn't hold. It can't rebuild this
    /// block, which is not an accusation about anyone -- it simply
    /// missed those broadcasts, and will pick the block up by syncing.
    Missing(Vec<Hash256>),
    /// What the hashes reassemble into doesn't match the Merkle root the
    /// proposer signed. Somewhere between the proposer and here, the
    /// list was changed. The proposer's signature says nothing about it,
    /// so this is never evidence against the proposer.
    MerkleRootMismatch,
}

/// How many transactions one block may carry.
///
/// A consensus rule, not a local preference: the count is part of the
/// block's own signed content, so a node rejecting an oversized block is
/// rejecting something its proposer provably built.
///
/// The number comes from the wire limit, not from the work: verifying a
/// transaction takes about 25 microseconds, a full block of 2000 about
/// 0.2 seconds with its certificate (`examples/benchmark.rs`). A sender's first transaction carries its
/// 1793-byte public key and a 1280-byte FN-DSA signature, so a little
/// over 3 KB, a later one about 1.4 KB; a block adds the proposer's
/// signature, one more per validator in its quorum certificate, and the
/// attendance reports. At 2000 first-time senders, a 200-validator set and
/// the largest reports that is about 11 MB, against a 16 MB message limit.
/// It was 1000 until November 2026: 17 transactions a second, now 33.
///
/// This used to be 100, because a transaction then also carried up to
/// twenty fee attestations -- 66 KB of signatures wrapped around a 5 KB
/// payment. Paying fee shares out of the certificate instead removed
/// them, and with them the thing that held throughput more than ten
/// times below the whitepaper's target of >1000 transactions per block.
pub const MAX_BLOCK_TRANSACTIONS: usize = 2000;

impl Block {
    /// Build and sign a new block from an already-ordered list of
    /// transactions. Ordering itself (orphans first, then new transactions
    /// sorted by [`sort_new_transactions`]) is a mempool/consensus concern
    /// and happens before this call -- this constructor only checks the
    /// result is well-formed.
    pub fn propose(
        proposer_keypair: &KeyPair,
        chain_id: ChainId,
        height: u64,
        timestamp: u64,
        parent_hash: Hash256,
        transactions: Vec<Transaction>,
    ) -> Result<Self, CoreError> {
        Self::propose_with_registrations(proposer_keypair, chain_id, height, timestamp, parent_hash, transactions, Vec::new())
    }

    /// The same, also carrying changes to the list of nodes and pools. A
    /// block with only registrations is allowed, because a new node has no
    /// coins to pay its way in with. It pays out nothing: a distribution
    /// only follows committed payments (see `Node::commit_block_locally`).
    pub fn propose_with_registrations(
        proposer_keypair: &KeyPair,
        chain_id: ChainId,
        height: u64,
        timestamp: u64,
        parent_hash: Hash256,
        transactions: Vec<Transaction>,
        registrations: Vec<Registration>,
    ) -> Result<Self, CoreError> {
        Self::propose_with_reports(proposer_keypair, chain_id, height, timestamp, parent_hash, transactions, registrations, Vec::new())
    }

    /// The same, also carrying what the previous committee saw. Those reports
    /// are no reason for a block of their own: an idle network makes no blocks.
    #[allow(clippy::too_many_arguments)]
    pub fn propose_with_reports(
        proposer_keypair: &KeyPair,
        chain_id: ChainId,
        height: u64,
        timestamp: u64,
        parent_hash: Hash256,
        transactions: Vec<Transaction>,
        registrations: Vec<Registration>,
        reports: Vec<AttendanceReport>,
    ) -> Result<Self, CoreError> {
        Self::propose_revealing(proposer_keypair, chain_id, height, timestamp, parent_hash, transactions, registrations, reports, None)
    }

    /// The same, with the proposer's reveal for the committee seed: see
    /// [`BlockHeader::seed_reveal`].
    #[allow(clippy::too_many_arguments)]
    pub fn propose_revealing(
        proposer_keypair: &KeyPair,
        chain_id: ChainId,
        height: u64,
        timestamp: u64,
        parent_hash: Hash256,
        transactions: Vec<Transaction>,
        registrations: Vec<Registration>,
        reports: Vec<AttendanceReport>,
        seed_reveal: Option<Hash256>,
    ) -> Result<Self, CoreError> {
        if transactions.is_empty() && registrations.is_empty() {
            return Err(CoreError::EmptyTransactions);
        }
        if registrations.len() > MAX_BLOCK_REGISTRATIONS {
            return Err(CoreError::TooManyRegistrations {
                count: registrations.len(),
                max: MAX_BLOCK_REGISTRATIONS,
            });
        }
        if transactions.len() > MAX_BLOCK_TRANSACTIONS {
            return Err(CoreError::TooManyTransactions {
                count: transactions.len(),
                max: MAX_BLOCK_TRANSACTIONS,
            });
        }

        let header = BlockHeader {
            chain_id,
            height,
            timestamp,
            parent_hash: *parent_hash.as_bytes(),
            merkle_root: *content_root(&transactions, &registrations, &reports).as_bytes(),
            proposer: proposer_keypair.address().0,
            seed_reveal,
        };
        let signature = proposer_keypair.sign(&header.signed_bytes());
        Ok(Block {
            header,
            transactions,
            proposer_signature: signature.to_bytes(),
            votes: Vec::new(),
            registrations,
            reports,
        })
    }

    /// How many committee members have to sign a block before it counts as
    /// the network's, out of `validator_count`:
    ///
    /// | Members | Votes needed |
    /// |---|---|
    /// | 1 to 6 | A simple majority |
    /// | From 7 | More than two thirds |
    ///
    /// Always more than half, so any two such groups share a member, and one
    /// member votes once a round: two blocks for a round can only both be
    /// certified if somebody signed twice, which is provable misbehaviour.
    /// From 7 members on, two such groups share more than a third of the
    /// committee, so it takes that many dishonest members to split the chain,
    /// not the two or three a bare majority would leave room for. The price
    /// is that the chain stops while a third of the committee is offline,
    /// until the emergency quorum (see `depan_core::emergency_quorum`).
    /// Below 7 two thirds and a majority hardly differ, and a network that
    /// small has to be able to run at all.
    pub fn quorum_size(validator_count: usize) -> usize {
        match validator_count {
            0..=6 => validator_count / 2 + 1,
            _ => validator_count * 2 / 3 + 1,
        }
    }

    /// The distinct registered validators whose vote on this block checks
    /// out. Re-verified from scratch every time rather than trusted from
    /// whatever arrived, exactly like fee attestations.
    pub fn valid_votes(&self, validators: &[(Address, PublicKey)]) -> Vec<Address> {
        self.valid_votes_sealed(validators, None)
    }

    /// The same, for votes that also vouch for `state_root`: see
    /// [`BlockVote::sign_sealed`].
    pub fn valid_votes_sealed(&self, validators: &[(Address, PublicKey)], state_root: Option<Hash256>) -> Vec<Address> {
        let hash = self.hash();
        let mut seen = std::collections::HashSet::new();
        let mut valid = Vec::new();
        for vote in &self.votes {
            if !seen.insert(vote.validator) {
                continue;
            }
            let Some(public_key) = validators.iter().find(|(a, _)| *a == vote.validator).map(|(_, pk)| pk) else {
                continue;
            };
            if vote.verify_sealed(hash, state_root, public_key).is_ok() {
                valid.push(vote.validator);
            }
        }
        valid
    }

    /// Whether enough validators signed this block for it to be the
    /// network's answer for its round, rather than one proposer's claim.
    pub fn has_quorum(&self, validators: &[(Address, PublicKey)]) -> bool {
        self.valid_votes(validators).len() >= Self::quorum_size(validators.len())
    }

    /// Strip everything from the certificate that proves nothing --
    /// repeated votes, votes from keys outside the registry, votes whose
    /// signature doesn't check out -- and report whether what's left
    /// still reaches a quorum. If it doesn't, the block is left
    /// untouched. A proposer calls this once before committing.
    ///
    /// Genuine votes beyond the threshold are *kept*, even though a
    /// certificate would prove just as much without them. They are what
    /// records who was up this round (see `Node::commit_block_locally`),
    /// and dropping the surplus would hand the proposer exactly the
    /// power the certificate is meant to take away from it: choosing
    /// which validators get credit. Size stays bounded anyway, since one
    /// validator can only be counted once.
    pub fn trim_certificate(&mut self, validators: &[(Address, PublicKey)]) -> bool {
        self.trim_certificate_to(validators, Self::quorum_size(validators.len()))
    }

    /// The same, against a number of votes other than the usual quorum: see
    /// [`crate::emergency_quorum`].
    pub fn trim_certificate_to(&mut self, validators: &[(Address, PublicKey)], needed: usize) -> bool {
        self.trim_certificate_sealed_to(validators, needed, None)
    }

    /// The same, for votes that also vouch for `state_root`: see
    /// [`BlockVote::sign_sealed`].
    pub fn trim_certificate_sealed_to(&mut self, validators: &[(Address, PublicKey)], needed: usize, state_root: Option<Hash256>) -> bool {
        let keep = self.valid_votes_sealed(validators, state_root);
        if keep.len() < needed {
            return false;
        }
        let keep: std::collections::HashSet<Address> = keep.into_iter().collect();
        let mut seen = std::collections::HashSet::new();
        self.votes
            .retain(|vote| keep.contains(&vote.validator) && seen.insert(vote.validator));
        true
    }

    pub fn hash(&self) -> Hash256 {
        self.header.hash()
    }

    pub fn proposer(&self) -> Address {
        Address(self.header.proposer)
    }

    /// This block with its transactions reduced to their hashes, for
    /// sending -- see [`CompactBlock`].
    pub fn to_compact(&self) -> CompactBlock {
        CompactBlock {
            header: self.header.clone(),
            transaction_hashes: self.transactions.iter().map(Transaction::hash).collect(),
            proposer_signature: self.proposer_signature.clone(),
            votes: self.votes.clone(),
            registrations: self.registrations.clone(),
            reports: self.reports.clone(),
        }
    }

    /// Verifies only the proposer's signature over this block's header --
    /// not transaction ordering, Merkle root, or per-transaction
    /// signatures (see [`Self::verify`] for the full check). Useful on
    /// its own as evidence of equivocation: two blocks with different
    /// content can each genuinely be signed by the same proposer for the
    /// same round, which [`Self::verify`] alone can't demonstrate since a
    /// proposer could construct one equivocating block that's otherwise
    /// perfectly well-formed.
    pub fn verify_proposer_signature(&self, proposer_public_key: &PublicKey) -> Result<(), CoreError> {
        if proposer_public_key.to_address() != self.proposer() {
            return Err(CoreError::InvalidSignature(
                depan_crypto::CryptoError::InvalidKeyEncoding(
                    "proposer_public_key does not match the block's proposer address".into(),
                ),
            ));
        }
        let signature = Signature::from_bytes(&self.proposer_signature)?;
        proposer_public_key.verify(&self.header.signed_bytes(), &signature)?;
        Ok(())
    }

    /// Verify block well-formedness: proposer signature, Merkle root
    /// integrity, structural transaction ordering, AND every individual
    /// transaction's own signature and fee. `proposer_public_key` must be looked
    /// up by the caller from its local validator registry (keyed by
    /// address) -- unlike an account's first transaction, blocks never
    /// carry the signer's public key inline, since the same proposer
    /// signs many blocks and the network already knows every validator's
    /// key from the list in the chain.
    ///
    /// Per-transaction signature checking matters here specifically
    /// because a receiving node calling this on a block from a peer (a
    /// live announcement, or fetched while syncing) has no other guarantee
    /// those transactions were ever individually validated -- the
    /// proposer's signature only proves the *set* wasn't tampered with
    /// after they signed it, not that any given transaction in that set
    /// was genuinely signed by its claimed sender. Skipping this would let
    /// a block "prove" a transfer that was never actually authorized. The
    /// fee is re-checked here for the same reason: otherwise a proposer
    /// could include a transaction every honest validator refused to vote
    /// for, and fee policy would only hold for senders who chose to honor
    /// it.
    ///
    /// This does not check transaction validity against ledger state
    /// (balances, nonces, double-spends) -- that's the ledger/state
    /// layer's job, and needs a `Ledger` this function doesn't have.
    ///
    /// `keys` is the one exception, and a narrow one: since only an
    /// account's first transaction carries its public key, verifying any
    /// later one needs the key that first one registered. Keys
    /// registered by transactions *earlier in this same block* count
    /// too, which is why this layers its own registry over the caller's
    /// rather than consulting it directly -- the caller's ledger has not
    /// applied this block yet, and will not until it has been verified.
    pub fn verify(&self, proposer_public_key: &PublicKey, keys: &impl KeyRegistry) -> Result<(), CoreError> {
        self.verify_proposer_signature(proposer_public_key)?;

        // Before anything else that can fail: see [`Self::has_duplicate_content`].
        // A block with a repeated item is refused, but that refusal never
        // says anything about its proposer -- see `Fault::verify`.
        if self.has_duplicate_content() {
            return Err(CoreError::DuplicateContent);
        }

        // Checked before anything per-transaction, so an oversized block
        // is refused without first verifying thousands of signatures.
        if self.transactions.len() > MAX_BLOCK_TRANSACTIONS {
            return Err(CoreError::TooManyTransactions {
                count: self.transactions.len(),
                max: MAX_BLOCK_TRANSACTIONS,
            });
        }

        if self.registrations.len() > MAX_BLOCK_REGISTRATIONS {
            return Err(CoreError::TooManyRegistrations {
                count: self.registrations.len(),
                max: MAX_BLOCK_REGISTRATIONS,
            });
        }

        // The size, here. Whose they are takes the committee they came from,
        // and a report that doesn't check out simply doesn't count.
        if self.reports.len() > MAX_BLOCK_REPORTS || self.reports.iter().any(|report| report.size() > MAX_REPORT_BYTES) {
            return Err(CoreError::TooManyReports);
        }

        if !is_correctly_ordered(&self.transactions) {
            return Err(CoreError::InvalidOrdering);
        }

        if content_root(&self.transactions, &self.registrations, &self.reports) != Hash256::from_bytes(self.header.merkle_root) {
            return Err(CoreError::MerkleRootMismatch);
        }

        let mut registered = BlockKeys::over(keys);
        for tx in &self.transactions {
            tx.verify(&registered)?;
            registered.remember(tx);
        }

        for registration in &self.registrations {
            registration.verify(self.header.chain_id)?;
        }

        Ok(())
    }

    /// Whether any transaction, registration or report occurs in this block
    /// more than once.
    ///
    /// The Merkle tree pads an odd level by repeating its last node, as
    /// Bitcoin's does, so the root does not pin down the list of items:
    /// `[A, B, C, D, E, F]` and `[A, B, C, D, E, F, E, F]` have the same
    /// root, and so the same header, hash and proposer signature. Anyone
    /// holding a block can append such a copy of its tail without any key.
    /// Every such variant repeats an item, and no honest block ever does,
    /// so refusing repeats leaves exactly one list per root: the one the
    /// proposer built. (The other classic ambiguity, a leaf read as an inner
    /// node, needs an item whose hashed encoding is 64 bytes; none is.)
    pub fn has_duplicate_content(&self) -> bool {
        let hashes = content_hashes(&self.transactions, &self.registrations, &self.reports);
        let mut seen = std::collections::HashSet::with_capacity(hashes.len());
        !hashes.into_iter().all(|hash| seen.insert(hash))
    }
}

/// The leaves of a block's Merkle tree, in order: its transactions, then its
/// registrations, then its reports.
fn content_hashes(transactions: &[Transaction], registrations: &[Registration], reports: &[AttendanceReport]) -> Vec<Hash256> {
    transactions
        .iter()
        .map(Transaction::hash)
        .chain(registrations.iter().map(Registration::hash))
        .chain(reports.iter().map(AttendanceReport::hash))
        .collect()
}

/// What a block's header commits to: its transactions, then its
/// registrations, then its reports. A block with only transactions gets the
/// root it always did.
fn content_root(transactions: &[Transaction], registrations: &[Registration], reports: &[AttendanceReport]) -> Hash256 {
    merkle_root(&content_hashes(transactions, registrations, reports))
}

/// The caller's key registry plus whatever this block registers as it is
/// walked, so an account's first and second transaction can both be in
/// one block and both verify.
///
/// The order is the block's own, which is checked above to be the
/// canonical one. A block that put nonce 1 before nonce 0 would fail
/// here for want of a key -- and would have failed at the ledger anyway,
/// since it commits transactions in the same order.
struct BlockKeys<'a, R: KeyRegistry> {
    base: &'a R,
    added: HashMap<Address, Vec<u8>>,
}

impl<'a, R: KeyRegistry> BlockKeys<'a, R> {
    fn over(base: &'a R) -> Self {
        Self {
            base,
            added: HashMap::new(),
        }
    }

    /// Record the key a first transaction carries. Called only after
    /// that transaction has verified, so the key is known to decode and
    /// to hash to the sender's address.
    fn remember(&mut self, tx: &Transaction) {
        if tx.body.nonce == 0 {
            self.added.insert(tx.from(), tx.body.sender_public_key.clone());
        }
    }
}

impl<R: KeyRegistry> KeyRegistry for BlockKeys<'_, R> {
    fn registered_key(&self, address: &Address) -> Option<std::borrow::Cow<'_, [u8]>> {
        self.added
            .get(address)
            .map(|key| std::borrow::Cow::Borrowed(key.as_slice()))
            .or_else(|| self.base.registered_key(address))
    }

    fn replaced(&self, address: &Address) -> bool {
        self.base.replaced(address)
    }
}

impl CompactBlock {
    /// Rebuild the block, looking each transaction up by hash.
    ///
    /// `lookup` is whatever the receiver is holding -- its pending pool,
    /// the last few blocks it committed, branches it is still weighing.
    /// Anything it can't find comes back as [`RebuildError::Missing`],
    /// listing exactly which.
    ///
    /// The result is checked against the Merkle root in the header
    /// before it is returned, so a block that comes out of here is one
    /// the proposer really did sign over. That check is the whole reason
    /// a hash list can be accepted from an unauthenticated relay: get it
    /// wrong in any way -- a substituted transaction, a reordering, one
    /// dropped -- and the root won't match.
    ///
    /// A rebuilt block is then verified exactly like one that arrived
    /// whole. Nothing here is a shortcut past [`Block::verify`].
    pub fn rebuild(&self, lookup: impl Fn(&Hash256) -> Option<Transaction>) -> Result<Block, RebuildError> {
        let mut transactions = Vec::with_capacity(self.transaction_hashes.len());
        let mut missing = Vec::new();
        for hash in &self.transaction_hashes {
            match lookup(hash) {
                Some(tx) => transactions.push(tx),
                None => missing.push(*hash),
            }
        }
        if !missing.is_empty() {
            return Err(RebuildError::Missing(missing));
        }

        // Re-derived from what was actually found, not from the hashes
        // as given: a lookup that returned the wrong transaction for a
        // hash would otherwise sail through.
        if content_root(&transactions, &self.registrations, &self.reports) != Hash256::from_bytes(self.header.merkle_root) {
            return Err(RebuildError::MerkleRootMismatch);
        }

        Ok(Block {
            header: self.header.clone(),
            transactions,
            proposer_signature: self.proposer_signature.clone(),
            votes: self.votes.clone(),
            registrations: self.registrations.clone(),
            reports: self.reports.clone(),
        })
    }

    pub fn hash(&self) -> Hash256 {
        self.header.hash()
    }

    pub fn proposer(&self) -> Address {
        Address(self.header.proposer)
    }
}

/// Checks the whitepaper's ordering rule for *new* transactions: ascending
/// by timestamp, ties broken by transaction hash. Orphaned transactions
/// carried over from a missed proposer round are expected to be prepended
/// separately, ahead of this sorted slice, by the mempool.
fn is_correctly_ordered(transactions: &[Transaction]) -> bool {
    transactions
        .windows(2)
        .all(|pair| (pair[0].body.timestamp, pair[0].hash()) <= (pair[1].body.timestamp, pair[1].hash()))
}

/// Sort transactions by (timestamp, hash) -- the ordering rule for new
/// (non-orphaned) transactions entering a block.
pub fn sort_new_transactions(transactions: &mut [Transaction]) {
    transactions.sort_by_key(|tx| (tx.body.timestamp, tx.hash()));
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Any network -- these tests only need signatures to be bound to
    /// one, not to a particular one.
    const TEST_CHAIN: ChainId = ChainId(42);
    use depan_crypto::Address as CryptoAddress;

    /// The sender behind [`sample_transactions`]. Fixed rather than
    /// random so a test can build the key registry those transactions
    /// need without the helper having to hand it back: they are at
    /// nonces 1 to 3, so none of them carries a public key.
    fn sample_sender() -> KeyPair {
        KeyPair::from_seed(&[77u8; 32])
    }

    /// What a ledger would hold once [`sample_sender`]'s first
    /// transaction had been committed.
    fn sample_registry() -> HashMap<CryptoAddress, Vec<u8>> {
        let sender = sample_sender();
        HashMap::from([(sender.address(), sender.public_key().to_bytes())])
    }

    fn sample_transactions(proposer_ts: u64) -> Vec<Transaction> {
        let sender = sample_sender();
        let receiver = KeyPair::generate();
        let mut txs = vec![
            Transaction::new_signed(&sender, TEST_CHAIN, 1, receiver.address(), 100, proposer_ts + 2).unwrap(),
            Transaction::new_signed(&sender, TEST_CHAIN, 2, receiver.address(), 100, proposer_ts).unwrap(),
            Transaction::new_signed(&sender, TEST_CHAIN, 3, receiver.address(), 100, proposer_ts + 1).unwrap(),
        ];
        sort_new_transactions(&mut txs);
        txs
    }

    #[test]
    fn proposed_block_verifies() {
        let proposer = KeyPair::generate();
        let txs = sample_transactions(1_800_000_000);
        let block = Block::propose(&proposer, TEST_CHAIN, 1, 1_800_000_060, Hash256::ZERO, txs).unwrap();
        assert!(block.verify(proposer.public_key(), &sample_registry()).is_ok());
    }

    #[test]
    fn wrong_proposer_key_fails_verification() {
        let proposer = KeyPair::generate();
        let impostor = KeyPair::generate();
        let txs = sample_transactions(1_800_000_000);
        let block = Block::propose(&proposer, TEST_CHAIN, 1, 1_800_000_060, Hash256::ZERO, txs).unwrap();
        assert!(block.verify(impostor.public_key(), &sample_registry()).is_err());
    }

    #[test]
    fn forged_transaction_signature_is_rejected_even_with_a_valid_proposer_and_merkle_root() {
        // A block can have a perfectly valid proposer signature and a
        // merkle root that correctly matches its (forged) contents -- the
        // proposer signature only proves the transaction *set* wasn't
        // altered after signing, not that each transaction was genuinely
        // authorized. verify() must catch this by checking every
        // transaction's own signature too.
        let proposer = KeyPair::generate();
        let real_sender = KeyPair::generate();
        let attacker = KeyPair::generate();
        let receiver = KeyPair::generate();

        let mut forged = Transaction::new_signed(&real_sender, TEST_CHAIN, 0, receiver.address(), 1_000_000, 1_800_000_000).unwrap();
        // Re-sign with the attacker's key but keep claiming to be
        // real_sender -- same forgery shape as
        // transaction::tests::spoofed_sender_address_fails_verification.
        forged.signature = attacker.sign(&forged.body.canonical_bytes()).to_bytes();

        let block = Block::propose(&proposer, TEST_CHAIN, 1, 1_800_000_060, Hash256::ZERO, vec![forged]).unwrap();
        // The merkle root and proposer signature are both valid for this
        // (forged) block -- only the transaction-signature check inside
        // verify() should reject it.
        assert!(matches!(
            block.verify(proposer.public_key(), &sample_registry()),
            Err(CoreError::InvalidSignature(_))
        ));
    }

    #[test]
    fn tampered_transactions_break_merkle_root() {
        let proposer = KeyPair::generate();
        let txs = sample_transactions(1_800_000_000);
        let mut block = Block::propose(&proposer, TEST_CHAIN, 1, 1_800_000_060, Hash256::ZERO, txs).unwrap();
        block.transactions.pop();
        assert!(matches!(
            block.verify(proposer.public_key(), &sample_registry()),
            Err(CoreError::MerkleRootMismatch)
        ));
    }

    #[test]
    fn out_of_order_transactions_are_rejected() {
        let proposer = KeyPair::generate();
        let mut txs = sample_transactions(1_800_000_000);
        txs.swap(0, 2);
        // Rebuild the block manually so the merkle root still matches
        // (verify() must catch bad ordering, not just a bad root).
        let tx_hashes: Vec<Hash256> = txs.iter().map(Transaction::hash).collect();
        let header = BlockHeader {
            chain_id: TEST_CHAIN,
            height: 1,
            timestamp: 1_800_000_060,
            parent_hash: *Hash256::ZERO.as_bytes(),
            merkle_root: *merkle_root(&tx_hashes).as_bytes(),
            proposer: proposer.address().0,
            seed_reveal: None,
        };
        let signature = proposer.sign(&header.canonical_bytes());
        let block = Block {
            header,
            transactions: txs,
            proposer_signature: signature.to_bytes(),
            votes: Vec::new(),
            registrations: Vec::new(),
            reports: Vec::new(),
        };
        assert!(matches!(
            block.verify(proposer.public_key(), &sample_registry()),
            Err(CoreError::InvalidOrdering)
        ));
    }

    #[test]
    fn empty_transactions_are_rejected_at_proposal_time() {
        let proposer = KeyPair::generate();
        let result = Block::propose(&proposer, TEST_CHAIN, 1, 1_800_000_060, Hash256::ZERO, vec![]);
        assert!(matches!(result, Err(CoreError::EmptyTransactions)));
    }

    #[test]
    fn proposer_address_matches_keypair() {
        let proposer = KeyPair::generate();
        let txs = sample_transactions(1_800_000_000);
        let block = Block::propose(&proposer, TEST_CHAIN, 1, 1_800_000_060, Hash256::ZERO, txs).unwrap();
        let expected: CryptoAddress = proposer.address();
        assert_eq!(block.proposer(), expected);
    }

    fn registry(keys: &[&KeyPair]) -> Vec<(CryptoAddress, PublicKey)> {
        keys.iter().map(|k| (k.address(), k.public_key().clone())).collect()
    }

    fn sample_block(proposer: &KeyPair) -> Block {
        let txs = sample_transactions(1_800_000_000);
        Block::propose(proposer, TEST_CHAIN, 1, 1_800_000_060, Hash256::ZERO, txs).unwrap()
    }

    #[test]
    fn quorum_size_follows_the_table_for_the_size_of_the_committee() {
        for (members, votes) in [
            (1, 1),
            (2, 2),
            (3, 2),
            (6, 4),
            (7, 5),
            (10, 7),
            (20, 14),
            (30, 21),
            (40, 27),
            (101, 68),
        ] {
            assert_eq!(Block::quorum_size(members), votes, "{members} members");
        }
    }

    #[test]
    fn two_quorums_always_share_a_member() {
        // Which is what makes two certified blocks for one round impossible
        // without someone double-signing.
        for n in 1..=200usize {
            let q = Block::quorum_size(n);
            assert!(q * 2 > n, "n={n} q={q}");
            assert!(q <= n, "n={n} q={q}");
        }
    }

    #[test]
    fn a_block_signed_by_enough_validators_has_quorum() {
        let proposer = KeyPair::generate();
        let b = KeyPair::generate();
        let c = KeyPair::generate();
        let validators = registry(&[&proposer, &b, &c]);

        let mut block = sample_block(&proposer);
        assert!(!block.has_quorum(&validators), "an unsigned block must not pass");

        let hash = block.hash();
        block.votes = vec![
            BlockVote::sign(&proposer, hash),
            BlockVote::sign(&b, hash),
            BlockVote::sign(&c, hash),
        ];
        assert!(block.has_quorum(&validators));
        assert_eq!(block.valid_votes(&validators).len(), 3);
    }

    #[test]
    fn votes_from_outsiders_and_duplicates_do_not_count_towards_quorum() {
        // The cheap ways to fake a certificate: send the same vote many
        // times, or have unregistered keys vote.
        let proposer = KeyPair::generate();
        let b = KeyPair::generate();
        let c = KeyPair::generate();
        let d = KeyPair::generate();
        let outsider = KeyPair::generate();
        let validators = registry(&[&proposer, &b, &c, &d]);

        let mut block = sample_block(&proposer);
        let hash = block.hash();
        block.votes = vec![
            BlockVote::sign(&proposer, hash),
            BlockVote::sign(&proposer, hash),
            BlockVote::sign(&b, hash),
            BlockVote::sign(&outsider, hash),
        ];
        assert_eq!(block.valid_votes(&validators), vec![proposer.address(), b.address()]);
        assert!(!block.has_quorum(&validators));
    }

    #[test]
    fn a_vote_for_one_block_does_not_certify_another() {
        // Certificates are per block hash, so a certificate can't be
        // lifted off a block and pasted onto a competing one.
        let proposer = KeyPair::generate();
        let b = KeyPair::generate();
        let c = KeyPair::generate();
        let validators = registry(&[&proposer, &b, &c]);

        let signed = sample_block(&proposer);
        let hash = signed.hash();
        let mut other = Block::propose(
            &proposer,
            TEST_CHAIN,
            1,
            1_800_000_120,
            Hash256::ZERO,
            sample_transactions(1_800_000_000),
        )
        .unwrap();
        assert_ne!(other.hash(), hash);

        other.votes = vec![
            BlockVote::sign(&proposer, hash),
            BlockVote::sign(&b, hash),
            BlockVote::sign(&c, hash),
        ];
        assert!(other.valid_votes(&validators).is_empty());
        assert!(!other.has_quorum(&validators));
    }

    #[test]
    fn a_vote_signature_cannot_be_reused_as_a_fee_attestation() {
        // Both sign a bare 32-byte hash, so without the domain tag a
        // validator voting on a block would unknowingly be attesting to
        // whatever transaction happens to hash the same way.
        let validator = KeyPair::generate();
        let hash = sample_block(&KeyPair::generate()).hash();
        let vote = BlockVote::sign(&validator, hash);
        let signature = Signature::from_bytes(&vote.signature).unwrap();
        assert!(
            validator.public_key().verify(hash.as_bytes(), &signature).is_err(),
            "a block vote must not verify over the bare hash"
        );
    }

    #[test]
    fn a_sealed_vote_counts_only_for_the_state_it_vouches_for() {
        let proposer = KeyPair::generate();
        let b = KeyPair::generate();
        let validators = vec![
            (proposer.address(), proposer.public_key().clone()),
            (b.address(), b.public_key().clone()),
        ];
        let mut block = sample_block(&proposer);
        let hash = block.hash();
        let ours = sha256(b"the state before this block");
        let theirs = sha256(b"some other state");
        block.votes = vec![
            BlockVote::sign_sealed(&proposer, hash, Some(ours)),
            BlockVote::sign_sealed(&b, hash, Some(theirs)),
        ];
        assert_eq!(block.valid_votes_sealed(&validators, Some(ours)), vec![proposer.address()]);
        assert_eq!(block.valid_votes_sealed(&validators, Some(theirs)), vec![b.address()]);
        // Nor does a sealed vote pass for a plain one, or the other way round.
        assert!(block.valid_votes(&validators).is_empty());
        block.votes = vec![BlockVote::sign(&proposer, hash)];
        assert!(block.valid_votes_sealed(&validators, Some(ours)).is_empty());

        block.votes = vec![
            BlockVote::sign_sealed(&proposer, hash, Some(ours)),
            BlockVote::sign_sealed(&b, hash, Some(theirs)),
        ];
        assert!(!block.trim_certificate_sealed_to(&validators, 2, Some(ours)), "one of two stands where we do");
        assert!(block.trim_certificate_sealed_to(&validators, 1, Some(ours)));
        assert_eq!(block.votes.len(), 1);
    }

    #[test]
    fn a_vote_carrying_someone_elses_address_is_rejected() {
        let validator = KeyPair::generate();
        let impostor = KeyPair::generate();
        let hash = sample_block(&KeyPair::generate()).hash();

        let mut vote = BlockVote::sign(&validator, hash);
        vote.validator = impostor.address();
        assert!(vote.verify(hash, validator.public_key()).is_err());
        assert!(vote.verify(hash, impostor.public_key()).is_err());
    }

    /// `count` valid transactions from one sender, correctly ordered --
    /// enough to push a block over [`MAX_BLOCK_TRANSACTIONS`] without
    /// paying for a fresh keypair per transaction.
    /// `count` structurally well-formed transactions whose signatures are
    /// junk, correctly ordered.
    ///
    /// Signing a thousand transactions takes tens of seconds, and
    /// these tests never need a valid one: the cap is checked *before*
    /// anything per-transaction is verified, which is exactly the
    /// property worth having -- an oversized block should cost a node
    /// nothing to refuse. If that ordering ever regressed, these tests
    /// would fail on the signatures instead of the count, which is the
    /// giveaway.
    fn many_transactions(count: usize) -> Vec<Transaction> {
        let sender = KeyPair::generate();
        let mut txs: Vec<Transaction> = (0..count)
            .map(|i| Transaction {
                body: crate::transaction::TransactionBody {
                    chain_id: TEST_CHAIN,
                    nonce: i as u64,
                    from: sender.address().0,
                    to: [7u8; 20],
                    amount: 100,
                    fee: crate::fee::calculate_fee(100).unwrap(),
                    timestamp: 1_800_000_000 + i as u64,
                    reference: crate::PaymentReference::NONE,
                    sender_public_key: sender.public_key().to_bytes(),
                },
                signature: Vec::new(),
            })
            .collect();
        sort_new_transactions(&mut txs);
        txs
    }

    #[test]
    fn a_block_cannot_be_proposed_over_the_transaction_cap() {
        let proposer = KeyPair::generate();
        let txs = many_transactions(MAX_BLOCK_TRANSACTIONS + 1);
        let result = Block::propose(&proposer, TEST_CHAIN, 1, 1_800_000_060, Hash256::ZERO, txs);
        assert!(matches!(result, Err(CoreError::TooManyTransactions { .. })));
    }

    #[test]
    fn an_oversized_block_is_refused_before_a_single_transaction_is_verified() {
        // Built by hand, since `propose` won't make one -- this is what a
        // modified node would send. The count is part of what the
        // proposer signed, so rejecting it needs nothing but the block.
        let proposer = KeyPair::generate();
        let txs = many_transactions(MAX_BLOCK_TRANSACTIONS + 1);
        let tx_hashes: Vec<Hash256> = txs.iter().map(Transaction::hash).collect();
        let header = BlockHeader {
            chain_id: TEST_CHAIN,
            height: 1,
            timestamp: 1_800_000_060,
            parent_hash: *Hash256::ZERO.as_bytes(),
            merkle_root: *merkle_root(&tx_hashes).as_bytes(),
            proposer: proposer.address().0,
            seed_reveal: None,
        };
        let signature = proposer.sign(&header.canonical_bytes());
        let block = Block {
            header,
            transactions: txs,
            proposer_signature: signature.to_bytes(),
            votes: Vec::new(),
            registrations: Vec::new(),
            reports: Vec::new(),
        };
        // Not `InvalidSignature`: every transaction in there has a junk
        // signature, so getting `TooManyTransactions` back is what proves
        // the count was checked first and none of them was verified.
        assert!(matches!(
            block.verify(proposer.public_key(), &sample_registry()),
            Err(CoreError::TooManyTransactions { .. })
        ));

        // Exactly at the cap is fine, so the boundary really is where it
        // says it is.
        let txs = many_transactions(MAX_BLOCK_TRANSACTIONS);
        assert!(Block::propose(&proposer, TEST_CHAIN, 1, 1_800_000_060, Hash256::ZERO, txs).is_ok());
    }

    #[test]
    fn trimming_keeps_every_genuine_vote_and_nothing_else() {
        let proposer = KeyPair::generate();
        let others: Vec<KeyPair> = (0..4).map(|_| KeyPair::generate()).collect();
        let outsider = KeyPair::generate();
        let mut registry = registry(&[&proposer]);
        registry.extend(others.iter().map(|k| (k.address(), k.public_key().clone())));
        let registered = registry.len(); // 5

        let mut block = sample_block(&proposer);
        let hash = block.hash();
        block.votes = std::iter::once(&proposer)
            .chain(others.iter())
            .map(|kp| BlockVote::sign(kp, hash))
            .chain(std::iter::once(BlockVote::sign(&proposer, hash))) // a duplicate
            .chain(std::iter::once(BlockVote::sign(&outsider, hash))) // and an outsider
            .collect();
        assert_eq!(block.votes.len(), 7);

        assert!(block.trim_certificate(&registry));
        assert_eq!(
            block.votes.len(),
            registered,
            "every validator that really voted stays -- that record is who was up this round"
        );
        assert!(block.has_quorum(&registry), "and it still proves the threshold");
        assert_eq!(block.valid_votes(&registry).len(), registered);
    }

    #[test]
    fn trimming_refuses_and_changes_nothing_when_there_is_no_quorum() {
        let proposer = KeyPair::generate();
        let b = KeyPair::generate();
        let c = KeyPair::generate();
        let d = KeyPair::generate();
        let validators = registry(&[&proposer, &b, &c, &d]);

        let mut block = sample_block(&proposer);
        let hash = block.hash();
        block.votes = vec![BlockVote::sign(&proposer, hash), BlockVote::sign(&b, hash)];
        let before = block.votes.len();

        assert!(!block.trim_certificate(&validators));
        assert_eq!(block.votes.len(), before, "a failed trim must not quietly discard evidence");
    }

    #[test]
    fn votes_are_not_covered_by_the_block_hash() {
        // Deliberate: votes sign the hash, so if they were part of it the
        // hash would change as each vote arrived and no two validators
        // could ever sign the same thing.
        let proposer = KeyPair::generate();
        let mut block = sample_block(&proposer);
        let before = block.hash();
        block.votes = vec![BlockVote::sign(&proposer, before)];
        assert_eq!(block.hash(), before);
        assert!(block.verify(proposer.public_key(), &sample_registry()).is_ok());
    }
}

#[cfg(test)]
mod compact_tests {
    use super::*;
    use std::collections::HashMap;

    const TEST_CHAIN: ChainId = ChainId(42);

    fn payments(sender: &KeyPair, count: usize) -> Vec<Transaction> {
        let receiver = KeyPair::generate();
        let mut txs: Vec<Transaction> = (0..count)
            .map(|i| {
                Transaction::new_signed(
                    sender,
                    TEST_CHAIN,
                    i as u64,
                    receiver.address(),
                    100 + i as u64,
                    1_800_000_000 + i as u64,
                )
                .unwrap()
            })
            .collect();
        sort_new_transactions(&mut txs);
        txs
    }

    /// A mempool: what a receiver is holding to rebuild from.
    fn pool(txs: &[Transaction]) -> HashMap<Hash256, Transaction> {
        txs.iter().map(|tx| (tx.hash(), tx.clone())).collect()
    }

    fn sample() -> (Block, KeyPair, Vec<Transaction>) {
        let proposer = KeyPair::generate();
        let sender = KeyPair::generate();
        let txs = payments(&sender, 5);
        let block = Block::propose(&proposer, TEST_CHAIN, 1, 1_800_000_060, Hash256::ZERO, txs.clone()).unwrap();
        (block, proposer, txs)
    }

    #[test]
    fn a_rebuilt_block_is_the_block_that_was_sent() {
        let (block, proposer, txs) = sample();
        let held = pool(&txs);

        let compact = block.to_compact();
        let rebuilt = compact.rebuild(|h| held.get(h).cloned()).unwrap();

        assert_eq!(rebuilt.hash(), block.hash());
        assert_eq!(rebuilt.transactions.len(), block.transactions.len());
        // `&()` and not a registry: these payments start at nonce 0, so
        // the first one in the block carries the sender's key and the
        // rest are checked against what it registered on the way past.
        assert!(
            rebuilt.verify(proposer.public_key(), &()).is_ok(),
            "and it verifies like any other block"
        );
    }

    #[test]
    fn a_compact_block_is_a_fraction_of_the_size() {
        // The whole reason this exists.
        let proposer = KeyPair::generate();
        let sender = KeyPair::generate();
        let txs = payments(&sender, 100);
        let block = Block::propose(&proposer, TEST_CHAIN, 1, 1_800_000_060, Hash256::ZERO, txs).unwrap();

        // Measured on the material itself rather than through a
        // serializer, which depan-core deliberately doesn't carry: what
        // a transaction costs to send is its signature and the sender's
        // public key, and what its hash costs is 32 bytes.
        let full: usize = block
            .transactions
            .iter()
            .map(|tx| tx.signature.len() + tx.body.sender_public_key.len())
            .sum();
        let compact = block.to_compact().transaction_hashes.len() * 32;
        // An order of magnitude, where this said two before FN-DSA
        // replaced ML-DSA. The saving did not shrink -- the block did.
        // A hash is 32 bytes whatever signs the thing it names, so the
        // ratio is just the signature getting smaller underneath it.
        assert!(
            compact * 10 < full,
            "a compact block should be an order smaller: {compact} against {full}"
        );
    }

    #[test]
    fn transactions_the_receiver_does_not_hold_are_named() {
        let (block, _, txs) = sample();
        // Holding everything except the third.
        let mut held = pool(&txs);
        let dropped = txs[2].hash();
        held.remove(&dropped);

        match block.to_compact().rebuild(|h| held.get(h).cloned()) {
            Err(RebuildError::Missing(missing)) => assert_eq!(missing, vec![dropped]),
            other => panic!("expected the missing transaction to be named, got {other:?}"),
        }
    }

    #[test]
    fn a_tampered_hash_list_is_refused_rather_than_rebuilt() {
        // A relayer swapping one hash for another transaction it holds.
        // The proposer signed a Merkle root over the set it chose, and
        // this isn't that set.
        let (block, _, txs) = sample();
        let intruder = payments(&KeyPair::generate(), 1).remove(0);
        let mut held = pool(&txs);
        held.insert(intruder.hash(), intruder.clone());

        let mut compact = block.to_compact();
        compact.transaction_hashes[1] = intruder.hash();

        assert!(
            matches!(
                compact.rebuild(|h| held.get(h).cloned()),
                Err(RebuildError::MerkleRootMismatch)
            ),
            "a substituted transaction must not rebuild"
        );
    }

    #[test]
    fn a_reordered_hash_list_is_refused() {
        let (block, _, txs) = sample();
        let held = pool(&txs);
        let mut compact = block.to_compact();
        compact.transaction_hashes.swap(0, 4);

        assert!(matches!(
            compact.rebuild(|h| held.get(h).cloned()),
            Err(RebuildError::MerkleRootMismatch)
        ));
    }

    #[test]
    fn a_shortened_hash_list_is_refused() {
        let (block, _, txs) = sample();
        let held = pool(&txs);
        let mut compact = block.to_compact();
        compact.transaction_hashes.pop();

        assert!(matches!(
            compact.rebuild(|h| held.get(h).cloned()),
            Err(RebuildError::MerkleRootMismatch)
        ));
    }

    #[test]
    fn a_lookup_that_answers_with_the_wrong_transaction_is_caught() {
        // The receiver's own pool being wrong, rather than the relay:
        // the hashes are untouched, but what comes back for one of them
        // isn't what it claims to be. Re-hashing what was found, instead
        // of trusting the hash that asked for it, is what catches this.
        let (block, _, txs) = sample();
        let intruder = payments(&KeyPair::generate(), 1).remove(0);
        let wanted = txs[0].hash();
        let held = pool(&txs);

        let result = block.to_compact().rebuild(|h| {
            if *h == wanted {
                Some(intruder.clone())
            } else {
                held.get(h).cloned()
            }
        });
        assert!(matches!(result, Err(RebuildError::MerkleRootMismatch)));
    }

    #[test]
    fn the_certificate_travels_with_the_compact_block() {
        let (mut block, proposer, txs) = sample();
        let validators: Vec<(Address, PublicKey)> = vec![(proposer.address(), proposer.public_key().clone())];
        let hash = block.hash();
        block.votes = vec![BlockVote::sign(&proposer, hash)];

        let held = pool(&txs);
        let rebuilt = block.to_compact().rebuild(|h| held.get(h).cloned()).unwrap();
        assert!(rebuilt.has_quorum(&validators), "a rebuilt block must still carry its certificate");
    }

    /// `count` first payments from as many senders, in block order.
    fn first_payments(count: usize) -> Vec<Transaction> {
        let receiver = KeyPair::generate();
        let mut txs: Vec<Transaction> = (0..count)
            .map(|i| Transaction::new_signed(&KeyPair::generate(), TEST_CHAIN, 0, receiver.address(), 1_000, 1_800_000_000 + i as u64).unwrap())
            .collect();
        sort_new_transactions(&mut txs);
        txs
    }

    #[test]
    fn a_block_with_its_tail_repeated_keeps_its_hash_but_is_refused() {
        // Both shapes the padding allows: a repeated pair, which also breaks
        // the ordering, and a repeated last item, which breaks nothing else.
        for (count, tail) in [(6, 4..6), (3, 2..3), (5, 4..5)] {
            let proposer = KeyPair::generate();
            let honest = Block::propose(&proposer, TEST_CHAIN, 1, 1_800_000_060, Hash256::ZERO, first_payments(count)).unwrap();
            assert!(honest.verify(proposer.public_key(), &()).is_ok());
            assert!(!honest.has_duplicate_content());

            let mut copied = honest.clone();
            let repeated = copied.transactions[tail].to_vec();
            copied.transactions.extend(repeated);
            assert_eq!(copied.hash(), honest.hash(), "the padding makes the root ambiguous");
            assert!(copied.has_duplicate_content());
            assert!(matches!(copied.verify(proposer.public_key(), &()), Err(CoreError::DuplicateContent)));
        }
    }
}
