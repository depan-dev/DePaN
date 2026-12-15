//! Core DePaN data structures: transactions, blocks, and the Merkle tree
//! that links them. Built on [`depan_crypto`] for signing/hashing.
//!
//! Deliberately out of scope here: consensus (proposer selection, 95%
//! approval) and networking -- those come next, on top of these types.

pub mod amount;
mod airdrop;
mod attendance;
mod block;
mod chain;
mod error;
mod fault;
mod fee;
mod genesis;
mod governance;
mod ledger;
mod merkle;
mod mining;
pub mod paykey;
mod peer_announcement;
mod reference;
mod registry;
mod reputation;
mod state_hash;
mod transaction;

pub use attendance::{
    emergency_quorum, first_witness, heartbeat_period, interval_of_period, is_witness, period_bit, tally_reports, tally_witnessed,
    witness_count, witnessed_by, witnesses_from, AttendanceReport, Heartbeat, ReportVotes, WitnessTally, HEARTBEAT_WITNESSES, MAX_STANDS,
    EMERGENCY_SILENCE_ROUNDS, FULL_ATTENDANCE, HEARTBEATS_PER_INTERVAL, HEARTBEAT_PERIOD_ROUNDS, LAST_RESORT_SILENCE_ROUNDS, needs_genesis_approval,
    MAX_ATTENDANCE_BYTES, MAX_BLOCK_REPORTS, MAX_HEARTBEAT_BYTES, MAX_REPORT_BYTES, participants_hash, SILENT_INTERVALS_BEFORE_REMOVAL,
};
pub use block::{
    sort_new_transactions, Block, BlockHeader, BlockVote, CompactBlock, RebuildError, MAX_BLOCK_TRANSACTIONS,
};
pub use airdrop::{Airdrop, AirdropPlace, AIRDROP_PER_HOUR, AIRDROP_PER_NODE, AIRDROP_WINDOW_ROUNDS};
pub use chain::{ChainId, GenesisIdentity};
pub use error::CoreError;
pub use fault::{EquivocationProof, Fault, FaultError, FaultKind};
pub use fee::{calculate_fee, split_fee, FEE_GRANULARITY, UNITS_PER_COIN};
pub use genesis::{
    apply_genesis, founder_unlocked_after, participant_unlocked_after, GenesisConfig, AIRDROP_POOL,
    FOUNDER_ALLOCATION, FOUNDER_UNLOCK_PER_HOUR, GENESIS_START_ALLOCATION, PARTICIPANT_UNLOCK_PER_HOUR,
    GENESIS_PARTICIPANTS_TOTAL, GENESIS_PARTICIPANT_COUNT, GENESIS_PARTICIPANT_SHARE,
    MINING_POOL, TOTAL_SUPPLY,
};
pub use ledger::{AccountRecord, AccountState, AccountStore, Ledger, LedgerChanges, LedgerError, SweptAccount, INACTIVE_AFTER_ROUNDS};
pub use merkle::merkle_root;
pub use paykey::{KeyRejection, KeyRequest, PayKeyState, PayKeys, PendingKey, KEY_FREEZE_ROUNDS, KEY_WAIT_ROUNDS, PAY_KEY_UPDATE};
pub use mining::{
    hourly_payout, HourlyPayout, HOURLY_ARCHIVE_SHARE, HOURLY_POOL_SHARE, MINING_DURATION_HOURS, MINING_RATE_PER_HOUR, ROUND_DURATION_SECS,
};
pub use peer_announcement::PeerAnnouncement;
pub use reference::PaymentReference;
pub use governance::{
    anchor_number, anchor_round, challenged_item, merkle_path, storage_challenge, Anchor, AnchorPoint, AnchorSignature, ArchiveStreak,
    Decision, Governance, ProposalState, ProposalStatus, Resume, Stand, StorageItem, StorageProof, UpdateProposal, UpdateWithdrawal,
    VoteRecord, ACTIVE_MIN_FULL_HOURS, ANCHOR_INTERVAL_ROUNDS, GENESIS_APPROVAL_BELOW_NODES, INSTALLED_PERCENT, KNOWN_UPDATES,
    MAX_ARCHIVE_NODES, RELEASE_KEYS, RELEASE_SIGNATURES_NEEDED, STORED_EVERYTHING, STORED_SINCE_ANCHOR, VOTE_CLOSES_BEFORE_ANCHOR_ROUNDS,
    VOTE_WINDOW_INTERVALS, WAITING_LIMIT_ROUNDS, YES_PERCENT,
};
pub use registry::{
    endpoint_address, endpoint_host, join_challenge_bytes, pool_approvals_needed, pool_target, AttendanceTrack, NetworkRegistry, NodeEntry, NodeRegistration, PoolApproval, PoolCandidateRules, PoolEntry, PoolRegistration, Registration,
    RegistryChange, RegistryError, COMMITTEE_INTERVAL_ROUNDS, COMMITTEE_SIZE, DEFAULT_POOL_PORT, MAX_BLOCK_REGISTRATIONS, MAX_ENDPOINT_BYTES,
    GENESIS_POOL_CANDIDATE_FULL_HOURS, MAX_POOLS, MAX_POOL_OUTAGES, MAX_REGISTRATION_BYTES, MIN_POOLS, NEW_NODE_WAITING_ROUNDS, PARTICIPANTS_ONCE_FROM_INTERVAL, POOL_CANDIDATE_FULL_HOURS,
    POOL_CANDIDATE_LISTED_ROUNDS, POOL_SHARE_PERCENT, POOL_SILENT_INTERVALS_BEFORE_REMOVAL,
    REGISTRATION_MAX_AGE_SECS, REGISTRATION_MAX_FUTURE_SECS, RETURNING_NODE_WAITING_ROUNDS, RegistryFingerprint, RevealChain,
    SeedCommitment, seed_chain_step, seed_chain_value, SEED_CHAIN_DELAY, SEED_CHAIN_LENGTH, SEED_CHAIN_RENEWAL,
};
pub use reputation::ValidatorReputation;
pub use state_hash::{bucket_of, derived_root, state_root, StateBuckets, StateItem, BUCKET_BYTES, LANES, STATE_BUCKETS};
pub use transaction::{KeyRegistry, Transaction, TransactionBody};

#[cfg(test)]
mod domain_tests {
    use super::*;
    use depan_crypto::{Hash256, KeyPair, PUBLIC_KEY_BYTES};

    /// The same key signs payments, block headers, votes, heartbeats and
    /// more. Every message starts with its own label, except payments and
    /// block headers on a chain whose id was picked by hand: they keep what
    /// they signed from the start. What keeps a signature on one from passing
    /// for the other there is that their encodings never have the same
    /// length -- which this pins, so a new field can't quietly break it.
    #[test]
    fn signed_encodings_never_meet() {
        let key = KeyPair::generate();
        let to = KeyPair::generate().address();
        let chain = ChainId(1);
        let first = Transaction::new_signed(&key, chain, 0, to, 1, 1_800_000_000).unwrap();
        let later = Transaction::new_signed(&key, chain, 1, to, 1, 1_800_000_000).unwrap();
        let payments = [first.body.canonical_bytes().len(), later.body.canonical_bytes().len()];
        assert_eq!(payments, [112 + PUBLIC_KEY_BYTES, 112], "a payment is 112 bytes, plus the key at nonce 0");

        let plain = Block::propose(&key, chain, 1, 1_800_000_060, Hash256::ZERO, vec![later.clone()]).unwrap();
        let mut revealing = plain.clone();
        revealing.header.seed_reveal = Some(Hash256::ZERO);
        let headers = [plain.header.canonical_bytes().len(), revealing.header.canonical_bytes().len()];
        assert_eq!(headers, [109, BlockHeader::MAX_CANONICAL_BYTES]);

        for header in headers {
            assert!(!payments.contains(&header), "a block header of {header} bytes could pass for a payment");
        }
    }

    /// On a chain whose id comes from its genesis, payments and headers carry
    /// a label: a signature over the bare encoding -- what the same key signs
    /// on a chain with an id picked by hand -- does not count there.
    #[test]
    fn on_a_chain_from_a_genesis_payments_and_headers_are_labelled() {
        let key = KeyPair::generate();
        let to = KeyPair::generate().address();
        let chain = ChainId::from_genesis(&GenesisIdentity { genesis_time: 1_800_000_000, ..GenesisIdentity::default() });
        let keys = std::collections::HashMap::from([(key.address(), key.public_key().to_bytes())]);

        let payment = Transaction::new_signed(&key, chain, 1, to, 1, 1_800_000_000).unwrap();
        assert!(payment.verify_signature(&keys).is_ok());
        assert_ne!(payment.body.signed_bytes(), payment.body.canonical_bytes());
        let mut bare = payment.clone();
        bare.signature = key.sign(&bare.body.canonical_bytes()).to_bytes();
        assert!(bare.verify_signature(&keys).is_err(), "a signature without the label");
        assert_eq!(bare.hash(), payment.hash(), "the label is not part of the hash");

        let block = Block::propose(&key, chain, 1, 1_800_000_060, Hash256::ZERO, vec![payment]).unwrap();
        assert!(block.verify_proposer_signature(key.public_key()).is_ok());
        let mut bare = block.clone();
        bare.proposer_signature = key.sign(&bare.header.canonical_bytes()).to_bytes();
        assert!(bare.verify_proposer_signature(key.public_key()).is_err());
    }
}
