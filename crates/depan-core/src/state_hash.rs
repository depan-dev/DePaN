//! A fingerprint of the ledger that is cheap to keep up to date: see
//! `docs/snapshot-ontwerp.md` §4.
//!
//! Addresses are spread over [`STATE_BUCKETS`] buckets by their first 12
//! bits. Each bucket holds an additive lattice hash (LtHash) of what is in
//! it: every item is stretched to [`LANES`] 16-bit numbers with SHAKE256,
//! and a bucket is the sum of its items, lane by lane, wrapping. Adding an
//! account and taking it out again are each one stretch and a sum, so a
//! block costs what it changed, never what the ledger holds, and the order
//! things happened in makes no difference to the result.
//!
//! The accounts root is the Merkle root over the buckets' digests. Being
//! per bucket is what lets a newcomer check a snapshot piece by piece later:
//! a bucket fetched from one peer can be checked on its own.
//!
//! A plain sum of 256-bit hashes would not do: with enough items, another
//! set with the same sum can be found. A thousand 16-bit lanes is the
//! construction that resists that, as used for the same purpose elsewhere.

use std::collections::BTreeSet;

use depan_crypto::{sha256, shake256, Address, Hash256};

use crate::ledger::AccountRecord;
use crate::merkle::merkle_root;

/// How many buckets the addresses are spread over.
pub const STATE_BUCKETS: usize = 4096;
/// 16-bit numbers per bucket.
pub const LANES: usize = 1024;
/// A bucket as bytes: its lanes, little-endian.
pub const BUCKET_BYTES: usize = LANES * 2;

/// Which bucket an address falls in: its first 12 bits. Addresses are
/// hashes, so the buckets fill evenly.
pub fn bucket_of(address: &Address) -> u16 {
    (u16::from(address.0[0]) << 4) | (u16::from(address.0[1]) >> 4)
}

/// One thing the fingerprint covers.
#[derive(Debug, Clone, Copy)]
pub enum StateItem<'a> {
    /// An account: balance, nonce, last activity.
    Account(&'a AccountRecord),
    /// The public key of an address that has sent. Only counted for an
    /// account whose nonce is past zero: a key registered by a block that was
    /// later taken back stays on record (see [`crate::Ledger::register_sender`]),
    /// but not every node saw that block, so it can't be part of what they
    /// all agree on.
    Key(&'a Address, &'a [u8]),
}

impl StateItem<'_> {
    fn address(&self) -> &Address {
        match self {
            StateItem::Account(record) => &record.address,
            StateItem::Key(address, _) => address,
        }
    }

    /// The item in a fixed byte order, so every node stretches the same bytes.
    fn canonical_bytes(&self) -> Vec<u8> {
        let mut buf = b"depan-state-item-v1".to_vec();
        match self {
            StateItem::Account(record) => {
                buf.push(1);
                buf.extend_from_slice(&record.address.0);
                buf.extend_from_slice(&record.balance.to_be_bytes());
                buf.extend_from_slice(&record.nonce.to_be_bytes());
                buf.extend_from_slice(&record.last_active.to_be_bytes());
            }
            StateItem::Key(address, key) => {
                buf.push(2);
                buf.extend_from_slice(&address.0);
                buf.extend_from_slice(&(key.len() as u32).to_be_bytes());
                buf.extend_from_slice(key);
            }
        }
        buf
    }

    fn element(&self) -> [u16; LANES] {
        let mut bytes = [0u8; BUCKET_BYTES];
        shake256(&self.canonical_bytes(), &mut bytes);
        let mut lanes = [0u16; LANES];
        for (lane, pair) in lanes.iter_mut().zip(bytes.chunks_exact(2)) {
            *lane = u16::from_le_bytes([pair[0], pair[1]]);
        }
        lanes
    }
}

/// The buckets, with a cache of their digests and a note of which changed
/// since they were last written.
#[derive(Clone)]
pub struct StateBuckets {
    /// `STATE_BUCKETS * LANES` numbers, bucket after bucket: 8 MB.
    lanes: Vec<u16>,
    digests: Vec<Option<Hash256>>,
    dirty: BTreeSet<u16>,
}

impl std::fmt::Debug for StateBuckets {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StateBuckets").field("dirty", &self.dirty.len()).finish()
    }
}

impl Default for StateBuckets {
    fn default() -> Self {
        Self::new()
    }
}

impl StateBuckets {
    /// Every bucket empty: the fingerprint of nothing.
    pub fn new() -> Self {
        StateBuckets {
            lanes: vec![0; STATE_BUCKETS * LANES],
            digests: vec![None; STATE_BUCKETS],
            dirty: BTreeSet::new(),
        }
    }

    /// Buckets as written by [`Self::dirty_buckets`]. `None` unless all of
    /// them are there and the right size: a partial set describes nothing.
    pub fn from_buckets(buckets: impl IntoIterator<Item = (u16, Vec<u8>)>) -> Option<Self> {
        let mut state = Self::new();
        let mut seen = vec![false; STATE_BUCKETS];
        for (bucket, bytes) in buckets {
            let index = usize::from(bucket);
            if index >= STATE_BUCKETS || bytes.len() != BUCKET_BYTES || seen[index] {
                return None;
            }
            seen[index] = true;
            let lanes = &mut state.lanes[index * LANES..(index + 1) * LANES];
            for (lane, pair) in lanes.iter_mut().zip(bytes.chunks_exact(2)) {
                *lane = u16::from_le_bytes([pair[0], pair[1]]);
            }
        }
        seen.iter().all(|s| *s).then_some(state)
    }

    pub fn add(&mut self, item: StateItem<'_>) {
        self.apply(item, false);
    }

    pub fn remove(&mut self, item: StateItem<'_>) {
        self.apply(item, true);
    }

    fn apply(&mut self, item: StateItem<'_>, take_out: bool) {
        let bucket = bucket_of(item.address());
        let index = usize::from(bucket);
        let element = item.element();
        let lanes = &mut self.lanes[index * LANES..(index + 1) * LANES];
        for (lane, value) in lanes.iter_mut().zip(element) {
            *lane = if take_out { lane.wrapping_sub(value) } else { lane.wrapping_add(value) };
        }
        self.digests[index] = None;
        self.dirty.insert(bucket);
    }

    /// One bucket's lanes, as bytes.
    pub fn bucket_bytes(&self, bucket: u16) -> Vec<u8> {
        let index = usize::from(bucket);
        self.lanes[index * LANES..(index + 1) * LANES]
            .iter()
            .flat_map(|lane| lane.to_le_bytes())
            .collect()
    }

    /// The buckets that changed since [`Self::clear_dirty`], to be written.
    pub fn dirty_buckets(&self) -> Vec<(u16, Vec<u8>)> {
        self.dirty.iter().map(|bucket| (*bucket, self.bucket_bytes(*bucket))).collect()
    }

    pub fn clear_dirty(&mut self) {
        self.dirty.clear();
    }

    /// Have every bucket written next time, as after building them from scratch.
    pub fn mark_all_dirty(&mut self) {
        self.dirty = (0..STATE_BUCKETS as u16).collect();
    }

    pub fn bucket_digest(&mut self, bucket: u16) -> Hash256 {
        let index = usize::from(bucket);
        if let Some(digest) = self.digests[index] {
            return digest;
        }
        let mut buf = b"depan-state-bucket-v1".to_vec();
        buf.extend_from_slice(&bucket.to_be_bytes());
        buf.extend_from_slice(&self.bucket_bytes(bucket));
        let digest = sha256(&buf);
        self.digests[index] = Some(digest);
        digest
    }

    /// The Merkle root over all bucket digests.
    pub fn root(&mut self) -> Hash256 {
        let leaves: Vec<Hash256> = (0..STATE_BUCKETS as u16).map(|bucket| self.bucket_digest(bucket)).collect();
        merkle_root(&leaves)
    }
}

/// The part of the state that isn't per address (list, committee, scores,
/// ...), from each part's bytes in a fixed order.
pub fn derived_root(parts: &[&[u8]]) -> Hash256 {
    let leaves: Vec<Hash256> = parts
        .iter()
        .enumerate()
        .map(|(index, bytes)| {
            let mut buf = b"depan-state-part-v1".to_vec();
            buf.extend_from_slice(&(index as u32).to_be_bytes());
            buf.extend_from_slice(bytes);
            sha256(&buf)
        })
        .collect();
    merkle_root(&leaves)
}

/// The whole state: the accounts and everything else.
pub fn state_root(accounts_root: &Hash256, derived_root: &Hash256) -> Hash256 {
    let mut buf = b"depan-state-root-v1".to_vec();
    buf.extend_from_slice(accounts_root.as_bytes());
    buf.extend_from_slice(derived_root.as_bytes());
    sha256(&buf)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn account(n: u8, balance: u64) -> AccountRecord {
        AccountRecord { address: Address([n; 20]), balance, nonce: 0, last_active: 3 }
    }

    #[test]
    fn the_order_things_are_added_in_makes_no_difference() {
        let (a, b, c) = (account(1, 10), account(2, 20), account(0x80, 30));
        let mut one = StateBuckets::new();
        let mut two = StateBuckets::new();
        for item in [&a, &b, &c] {
            one.add(StateItem::Account(item));
        }
        for item in [&c, &a, &b] {
            two.add(StateItem::Account(item));
        }
        assert_eq!(one.root(), two.root());
    }

    #[test]
    fn taking_out_what_was_added_gives_back_the_same_root() {
        let mut state = StateBuckets::new();
        state.add(StateItem::Account(&account(1, 10)));
        let before = state.root();
        let extra = account(2, 20);
        state.add(StateItem::Account(&extra));
        assert_ne!(state.root(), before);
        state.remove(StateItem::Account(&extra));
        assert_eq!(state.root(), before);
    }

    #[test]
    fn any_field_changes_the_root() {
        let base = account(1, 10);
        let root = |record: AccountRecord| {
            let mut state = StateBuckets::new();
            state.add(StateItem::Account(&record));
            state.root()
        };
        let reference = root(base.clone());
        assert_ne!(root(AccountRecord { balance: 11, ..base.clone() }), reference);
        assert_ne!(root(AccountRecord { nonce: 1, ..base.clone() }), reference);
        assert_ne!(root(AccountRecord { last_active: 4, ..base.clone() }), reference);
        assert_ne!(root(AccountRecord { address: Address([9; 20]), ..base }), reference);
    }

    #[test]
    fn a_key_and_an_account_are_different_items() {
        let address = Address([5; 20]);
        let mut with_key = StateBuckets::new();
        with_key.add(StateItem::Key(&address, &[1, 2, 3]));
        let mut other_key = StateBuckets::new();
        other_key.add(StateItem::Key(&address, &[1, 2, 4]));
        assert_ne!(with_key.root(), other_key.root());
        assert_ne!(with_key.root(), StateBuckets::new().root());
    }

    #[test]
    fn written_buckets_read_back_to_the_same_root() {
        let mut state = StateBuckets::new();
        state.add(StateItem::Account(&account(1, 10)));
        state.add(StateItem::Account(&account(0xff, 99)));
        state.mark_all_dirty();
        let written = state.dirty_buckets();
        assert_eq!(written.len(), STATE_BUCKETS);
        let mut back = StateBuckets::from_buckets(written.clone()).unwrap();
        assert_eq!(back.root(), state.root());
        // A partial set is no state at all.
        assert!(StateBuckets::from_buckets(written.into_iter().skip(1)).is_none());
    }

    #[test]
    fn only_the_touched_bucket_is_dirty() {
        let mut state = StateBuckets::new();
        state.add(StateItem::Account(&account(1, 10)));
        let dirty = state.dirty_buckets();
        assert_eq!(dirty.len(), 1);
        assert_eq!(dirty[0].0, bucket_of(&Address([1; 20])));
        state.clear_dirty();
        assert!(state.dirty_buckets().is_empty());
    }

    #[test]
    fn buckets_split_on_the_first_twelve_bits() {
        let mut a = [0u8; 20];
        a[0] = 0xab;
        a[1] = 0xcd;
        assert_eq!(bucket_of(&Address(a)), 0xabc);
        assert_eq!(bucket_of(&Address([0xff; 20])), 0xfff);
        assert_eq!(bucket_of(&Address([0; 20])), 0);
    }
}
