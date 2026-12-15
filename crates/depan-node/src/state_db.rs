//! The ledger on disk: accounts, sender keys, and what else a restart needs,
//! in one redb database per node (`state.redb` in its data directory). See
//! `docs/opslag-ontwerp.md`.
//!
//! The node writes it after every block, and after taking one back, in one
//! transaction: the accounts that changed, the keys put on record, and the
//! rest of the derived state (list, committee, scores, earnings) as a
//! record. In memory it then keeps only what changed since, and reads the
//! rest from here -- so its memory no longer grows with the number of
//! addresses.
//!
//! Taking a block back needs nothing special here. Undoing it in memory puts
//! every account it touched back to what it held, and that is written like
//! any other change.
//!
//! A block always reaches the block log before it reaches this database, so
//! after a crash this is at most behind the log, never ahead of it, and the
//! blocks it lacks are replayed.

use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use depan_core::{AccountRecord, AccountStore, LedgerChanges, StateBuckets};
use depan_crypto::{Address, Hash256};
use redb::{Database, ReadableTable, ReadableTableMetadata, TableDefinition};

use crate::error::NetworkError;

/// Address -> balance, nonce, last active (big-endian u64 each).
const ACCOUNTS: TableDefinition<&[u8], &[u8]> = TableDefinition::new("accounts");
/// Address -> encoded public key.
const KEYS: TableDefinition<&[u8], &[u8]> = TableDefinition::new("keys");
/// Last active (big-endian) followed by the address: who has been quiet
/// since when, in order. See [`depan_core::Ledger::inactive_accounts`].
const INACTIVE: TableDefinition<&[u8], ()> = TableDefinition::new("inactive");
/// "height", "tip", "derived", "earnings".
const META: TableDefinition<&str, &[u8]> = TableDefinition::new("meta");
/// Bucket number -> its lanes: the fingerprint of the accounts and keys
/// above, written with them. See [`depan_core::StateBuckets`].
/// The bucket number as two big-endian bytes, not a `u16`: redb 2.6.4
/// panics on a fixed-width key with values this size (2 kB).
const BUCKETS: TableDefinition<&[u8], &[u8]> = TableDefinition::new("buckets");

/// Size of redb's cache unless [`set_cache_mb`] says otherwise.
pub const DEFAULT_CACHE_MB: usize = 512;

static CACHE_MB: AtomicUsize = AtomicUsize::new(DEFAULT_CACHE_MB);

/// How much memory the database may use as its cache, for every node this
/// process opens from now on: `depan-node run --cache-mb`.
pub fn set_cache_mb(mb: usize) {
    CACHE_MB.store(mb.max(16), Ordering::Relaxed);
}

/// The cache size new databases are opened with, in MB.
pub fn cache_mb() -> usize {
    CACHE_MB.load(Ordering::Relaxed)
}

/// Where the database stands.
#[derive(Debug, Clone)]
pub struct Checkpoint {
    /// How many blocks it accounts for.
    pub height: usize,
    /// The last of them.
    pub tip: Option<Hash256>,
    /// The derived state as of that block: a `LedgerSnapshot` without
    /// accounts, as JSON.
    pub derived: Vec<u8>,
    /// The earnings record as of that block, as JSON.
    pub earnings: Option<Vec<u8>>,
}

pub struct StateDb {
    db: Database,
}

fn corrupt(e: impl std::fmt::Display) -> NetworkError {
    NetworkError::Corrupt(format!("state database: {e}"))
}

fn encode_account(record: &AccountRecord) -> [u8; 24] {
    let mut buf = [0u8; 24];
    buf[..8].copy_from_slice(&record.balance.to_be_bytes());
    buf[8..16].copy_from_slice(&record.nonce.to_be_bytes());
    buf[16..].copy_from_slice(&record.last_active.to_be_bytes());
    buf
}

fn decode_account(address: Address, bytes: &[u8]) -> Option<AccountRecord> {
    let field = |i: usize| bytes.get(i * 8..i * 8 + 8).map(|b| u64::from_be_bytes(b.try_into().expect("8 bytes")));
    Some(AccountRecord {
        address,
        balance: field(0)?,
        nonce: field(1)?,
        last_active: field(2)?,
    })
}

fn inactive_key(last_active: u64, address: &Address) -> [u8; 28] {
    let mut buf = [0u8; 28];
    buf[..8].copy_from_slice(&last_active.to_be_bytes());
    buf[8..].copy_from_slice(&address.0);
    buf
}

impl StateDb {
    /// Open the database at `path`, creating it if it isn't there.
    ///
    /// redb locks the file, so a second process can't open it: two nodes on
    /// one data directory is refused rather than corrupting it. Within one
    /// process a second open hands out the same database.
    pub fn open(path: &Path) -> Result<Arc<Self>, NetworkError> {
        static OPEN: std::sync::Mutex<Vec<(std::path::PathBuf, std::sync::Weak<StateDb>)>> = std::sync::Mutex::new(Vec::new());
        let key = std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf());
        let mut open = OPEN.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        open.retain(|(_, db)| db.strong_count() > 0);
        if let Some(db) = open.iter().find(|(p, _)| *p == key).and_then(|(_, db)| db.upgrade()) {
            return Ok(db);
        }
        let db = Self::open_new(path)?;
        open.push((key, Arc::downgrade(&db)));
        Ok(db)
    }

    fn open_new(path: &Path) -> Result<Arc<Self>, NetworkError> {
        let cache_mb = CACHE_MB.load(Ordering::Relaxed);
        let db = Database::builder()
            .set_cache_size(cache_mb.saturating_mul(1024 * 1024))
            .create(path)
            .map_err(corrupt)?;
        let txn = db.begin_write().map_err(corrupt)?;
        {
            txn.open_table(ACCOUNTS).map_err(corrupt)?;
            txn.open_table(KEYS).map_err(corrupt)?;
            txn.open_table(INACTIVE).map_err(corrupt)?;
            txn.open_table(META).map_err(corrupt)?;
            txn.open_table(BUCKETS).map_err(corrupt)?;
        }
        txn.commit().map_err(corrupt)?;
        Ok(Arc::new(StateDb { db }))
    }

    /// Where the database stands, or `None` if nothing was ever written.
    pub fn checkpoint(&self) -> Result<Option<Checkpoint>, NetworkError> {
        let txn = self.db.begin_read().map_err(corrupt)?;
        let meta = txn.open_table(META).map_err(corrupt)?;
        let get = |name: &str| -> Result<Option<Vec<u8>>, NetworkError> {
            Ok(meta.get(name).map_err(corrupt)?.map(|v| v.value().to_vec()))
        };
        let Some(height) = get("height")? else {
            return Ok(None);
        };
        let height = u64::from_be_bytes(height.as_slice().try_into().map_err(corrupt)?) as usize;
        let tip = match get("tip")? {
            Some(bytes) if bytes.len() == 32 => Some(Hash256::from_bytes(bytes.try_into().expect("32 bytes"))),
            _ => None,
        };
        Ok(Some(Checkpoint {
            height,
            tip,
            derived: get("derived")?.unwrap_or_default(),
            earnings: get("earnings")?,
        }))
    }

    /// Write `changes` to the accounts and keys, and where that leaves the
    /// database. All of it or none of it.
    pub fn write(
        &self,
        changes: &LedgerChanges,
        height: usize,
        tip: Option<Hash256>,
        derived: &[u8],
        earnings: Option<&[u8]>,
    ) -> Result<(), NetworkError> {
        let txn = self.db.begin_write().map_err(corrupt)?;
        {
            let mut accounts = txn.open_table(ACCOUNTS).map_err(corrupt)?;
            let mut inactive = txn.open_table(INACTIVE).map_err(corrupt)?;
            for (address, record) in &changes.accounts {
                let before = accounts
                    .get(address.0.as_slice())
                    .map_err(corrupt)?
                    .and_then(|v| decode_account(*address, v.value()));
                if before.as_ref() == record.as_ref() {
                    continue;
                }
                if let Some(before) = &before {
                    inactive.remove(inactive_key(before.last_active, address).as_slice()).map_err(corrupt)?;
                }
                match record {
                    Some(record) => {
                        accounts.insert(address.0.as_slice(), encode_account(record).as_slice()).map_err(corrupt)?;
                        inactive.insert(inactive_key(record.last_active, address).as_slice(), ()).map_err(corrupt)?;
                    }
                    None => {
                        accounts.remove(address.0.as_slice()).map_err(corrupt)?;
                    }
                }
            }
            let mut keys = txn.open_table(KEYS).map_err(corrupt)?;
            for (address, key) in &changes.keys {
                if keys.get(address.0.as_slice()).map_err(corrupt)?.is_none() {
                    keys.insert(address.0.as_slice(), key.as_slice()).map_err(corrupt)?;
                }
            }
            let mut buckets = txn.open_table(BUCKETS).map_err(corrupt)?;
            for (bucket, lanes) in &changes.buckets {
                buckets.insert(bucket.to_be_bytes().as_slice(), lanes.as_slice()).map_err(corrupt)?;
            }
            let mut meta = txn.open_table(META).map_err(corrupt)?;
            meta.insert("height", (height as u64).to_be_bytes().as_slice()).map_err(corrupt)?;
            match tip {
                Some(tip) => meta.insert("tip", tip.as_bytes().as_slice()).map_err(corrupt)?,
                None => meta.remove("tip").map_err(corrupt)?,
            };
            meta.insert("derived", derived).map_err(corrupt)?;
            match earnings {
                Some(earnings) => meta.insert("earnings", earnings).map_err(corrupt)?,
                None => meta.remove("earnings").map_err(corrupt)?,
            };
        }
        txn.commit().map_err(corrupt)
    }

    /// Empty it, before it is filled again from the start: whatever it held
    /// described a chain the node no longer has.
    pub fn clear(&self) -> Result<(), NetworkError> {
        let txn = self.db.begin_write().map_err(corrupt)?;
        txn.delete_table(ACCOUNTS).map_err(corrupt)?;
        txn.delete_table(KEYS).map_err(corrupt)?;
        txn.delete_table(INACTIVE).map_err(corrupt)?;
        txn.delete_table(META).map_err(corrupt)?;
        txn.delete_table(BUCKETS).map_err(corrupt)?;
        txn.open_table(ACCOUNTS).map_err(corrupt)?;
        txn.open_table(KEYS).map_err(corrupt)?;
        txn.open_table(INACTIVE).map_err(corrupt)?;
        txn.open_table(META).map_err(corrupt)?;
        txn.open_table(BUCKETS).map_err(corrupt)?;
        txn.commit().map_err(corrupt)
    }

    /// How many accounts and keys it holds, for the startup line.
    pub fn counts(&self) -> Result<(u64, u64), NetworkError> {
        let txn = self.db.begin_read().map_err(corrupt)?;
        let accounts = txn.open_table(ACCOUNTS).map_err(corrupt)?.len().map_err(corrupt)?;
        let keys = txn.open_table(KEYS).map_err(corrupt)?.len().map_err(corrupt)?;
        Ok((accounts, keys))
    }
}

impl AccountStore for StateDb {
    fn account(&self, address: &Address) -> Option<AccountRecord> {
        let txn = self.db.begin_read().ok()?;
        let table = txn.open_table(ACCOUNTS).ok()?;
        let value = table.get(address.0.as_slice()).ok()??;
        decode_account(*address, value.value())
    }

    fn key(&self, address: &Address) -> Option<Vec<u8>> {
        let txn = self.db.begin_read().ok()?;
        let table = txn.open_table(KEYS).ok()?;
        let value = table.get(address.0.as_slice()).ok()??;
        Some(value.value().to_vec())
    }

    fn inactive_since(&self, cutoff: u64) -> Vec<Address> {
        let Ok(txn) = self.db.begin_read() else {
            return Vec::new();
        };
        let Ok(table) = txn.open_table(INACTIVE) else {
            return Vec::new();
        };
        let end = inactive_key(cutoff, &Address([0xff; 20]));
        let Ok(range) = table.range::<&[u8]>(..=end.as_slice()) else {
            return Vec::new();
        };
        range
            .filter_map(|entry| entry.ok())
            .filter_map(|(key, _)| key.value().get(8..28).and_then(|a| a.try_into().ok()).map(Address))
            .collect()
    }

    fn state_buckets(&self) -> Option<StateBuckets> {
        let txn = self.db.begin_read().ok()?;
        let table = txn.open_table(BUCKETS).ok()?;
        let rows: Vec<(u16, Vec<u8>)> = table
            .iter()
            .ok()?
            .filter_map(|entry| entry.ok())
            .filter_map(|(bucket, lanes)| Some((u16::from_be_bytes(bucket.value().try_into().ok()?), lanes.value().to_vec())))
            .collect();
        StateBuckets::from_buckets(rows)
    }

    fn for_each_account(&self, visit: &mut dyn FnMut(AccountRecord)) {
        let Ok(txn) = self.db.begin_read() else {
            return;
        };
        let Ok(table) = txn.open_table(ACCOUNTS) else {
            return;
        };
        let Ok(rows) = table.iter() else {
            return;
        };
        for (address, value) in rows.filter_map(|entry| entry.ok()) {
            let Ok(address) = <[u8; 20]>::try_from(address.value()) else {
                continue;
            };
            if let Some(record) = decode_account(Address(address), value.value()) {
                visit(record);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp(name: &str) -> (crate::test_dir::TempDir, std::path::PathBuf) {
        let dir = crate::test_dir::TempDir::new(&format!("state-db-{name}"));
        std::fs::create_dir_all(&*dir).unwrap();
        let path = dir.join("state.redb");
        (dir, path)
    }

    fn record(n: u8, balance: u64, last_active: u64) -> (Address, Option<AccountRecord>) {
        let address = Address([n; 20]);
        (address, Some(AccountRecord { address, balance, nonce: 0, last_active }))
    }

    #[test]
    fn writes_replace_accounts_and_the_index_follows() {
        let (_dir, path) = temp("write");
        let db = StateDb::open(&path).unwrap();
        let first = LedgerChanges { accounts: vec![record(1, 100, 5), record(2, 50, 5)], keys: vec![(Address([1; 20]), vec![7; 4])], ..Default::default() };
        db.write(&first, 1, Some(Hash256::from_bytes([1; 32])), b"one", None).unwrap();
        assert_eq!(db.inactive_since(5).len(), 2);
        assert_eq!(db.inactive_since(4).len(), 0);

        let second = LedgerChanges { accounts: vec![record(1, 60, 9), (Address([2; 20]), None), record(3, 40, 9)], keys: vec![], ..Default::default() };
        db.write(&second, 2, Some(Hash256::from_bytes([2; 32])), b"two", Some(b"e")).unwrap();
        assert_eq!(db.account(&Address([1; 20])).unwrap().balance, 60);
        assert!(db.account(&Address([2; 20])).is_none());
        assert_eq!(db.inactive_since(5), Vec::<Address>::new(), "the old index entries are gone");
        assert_eq!(db.inactive_since(9), vec![Address([1; 20]), Address([3; 20])]);
        assert_eq!(db.key(&Address([1; 20])), Some(vec![7; 4]));

        let checkpoint = db.checkpoint().unwrap().unwrap();
        assert_eq!((checkpoint.height, checkpoint.derived.as_slice()), (2, b"two".as_slice()));
        assert_eq!(checkpoint.tip, Some(Hash256::from_bytes([2; 32])));
        assert_eq!(checkpoint.earnings.as_deref(), Some(b"e".as_slice()));
    }

    /// How it holds up with many accounts. Not part of a normal run: it
    /// writes a few hundred MB. `cargo test --release -p depan-node --lib
    /// state_db::tests::scale -- --ignored --nocapture`
    #[test]
    #[ignore]
    fn scale() {
        use std::time::Instant;
        const ACCOUNTS: u32 = 1_000_000;
        const KEYS: u32 = 200_000;
        const PER_BLOCK: u32 = 2_000;
        let (_dir, path) = temp("scale");
        let db = StateDb::open(&path).unwrap();
        let address = |n: u32| {
            let mut a = [0u8; 20];
            a[..4].copy_from_slice(&n.to_be_bytes());
            a[4..8].copy_from_slice(&n.wrapping_mul(2_654_435_761).to_be_bytes());
            Address(a)
        };

        let started = Instant::now();
        let mut height = 0;
        for chunk in (0..ACCOUNTS).step_by(PER_BLOCK as usize) {
            let accounts = (chunk..chunk + PER_BLOCK)
                .map(|n| {
                    let a = address(n);
                    (a, Some(AccountRecord { address: a, balance: u64::from(n), nonce: 1, last_active: u64::from(n % 5_000) }))
                })
                .collect();
            let keys = (chunk..chunk + PER_BLOCK).filter(|n| *n < KEYS).map(|n| (address(n), vec![9u8; 1_794])).collect();
            height += 1;
            db.write(&LedgerChanges { accounts, keys, ..Default::default() }, height, None, b"{}", None).unwrap();
        }
        let write = started.elapsed();
        let size = std::fs::metadata(&path).unwrap().len();

        let started = Instant::now();
        let lookups = 100_000u32;
        for i in 0..lookups {
            let n = i.wrapping_mul(7_919) % ACCOUNTS;
            assert_eq!(db.account(&address(n)).unwrap().balance, u64::from(n));
        }
        let lookup = started.elapsed() / lookups;

        let started = Instant::now();
        for i in 0..10_000u32 {
            assert!(db.key(&address(i.wrapping_mul(7_919) % KEYS)).is_some());
        }
        let key_lookup = started.elapsed() / 10_000;

        let started = Instant::now();
        let quiet = db.inactive_since(9).len();
        let inactive = started.elapsed();

        println!("{ACCOUNTS} accounts, {KEYS} keys, in {height} writes of {PER_BLOCK}: {write:?} ({:?} per write)", write / height as u32);
        println!("file: {:.0} MB", size as f64 / 1e6);
        println!("account lookup: {lookup:?}, key lookup: {key_lookup:?}");
        println!("inactive since round 9: {quiet} found in {inactive:?}");
        assert_eq!(quiet, (ACCOUNTS / 5_000 * 10) as usize);
        drop(db);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn it_reopens_where_it_was() {
        let (_dir, path) = temp("reopen");
        {
            let db = StateDb::open(&path).unwrap();
            assert!(db.checkpoint().unwrap().is_none());
            db.write(&LedgerChanges { accounts: vec![record(4, 9, 1)], keys: vec![], ..Default::default() }, 3, None, b"d", None).unwrap();
        }
        let db = StateDb::open(&path).unwrap();
        assert_eq!(db.checkpoint().unwrap().unwrap().height, 3);
        assert_eq!(db.account(&Address([4; 20])).unwrap().balance, 9);
        assert_eq!(db.counts().unwrap(), (1, 0));
    }

    #[test]
    fn a_ledger_over_it_reads_through_and_holds_only_changes() {
        use depan_core::Ledger;
        let (_dir, path) = temp("ledger");
        let db = StateDb::open(&path).unwrap();
        db.write(&LedgerChanges { accounts: vec![record(5, 1_000, 0)], keys: vec![], ..Default::default() }, 1, None, b"", None).unwrap();

        let mut ledger = Ledger::over(db.clone());
        assert_eq!(ledger.balance(&Address([5; 20])), 1_000, "read from disk");
        ledger.credit(Address([6; 20]), 5).unwrap();
        ledger.debit(Address([5; 20]), 100).unwrap();
        let changes = ledger.changes();
        assert_eq!(changes.accounts.len(), 2, "only what changed");
        db.write(&changes, 2, None, b"", None).unwrap();
        ledger.forget_written();
        assert!(ledger.changes().accounts.is_empty());
        assert_eq!(ledger.balance(&Address([5; 20])), 900);
        assert_eq!(ledger.balance(&Address([6; 20])), 5);
    }

    /// The same accounts in a ledger that never saw a disk.
    fn in_memory(credits: &[(u8, u64)]) -> Hash256 {
        let mut ledger = depan_core::Ledger::new();
        for (n, amount) in credits {
            ledger.credit(Address([*n; 20]), *amount).unwrap();
        }
        ledger.accounts_root()
    }

    #[test]
    fn the_fingerprint_written_with_the_accounts_is_read_back() {
        let (_dir, path) = temp("buckets");
        let db = StateDb::open(&path).unwrap();
        let mut ledger = depan_core::Ledger::over(db.clone());
        ledger.credit(Address([1; 20]), 10).unwrap();
        ledger.credit(Address([0x80; 20]), 20).unwrap();
        let root = ledger.accounts_root();
        db.write(&ledger.changes(), 1, None, b"", None).unwrap();
        ledger.forget_written();
        assert!(db.state_buckets().is_some(), "every bucket was written the first time");

        let mut again = depan_core::Ledger::over(db.clone());
        assert_eq!(again.accounts_root(), root, "from the buckets on disk");
        again.credit(Address([1; 20]), 5).unwrap();
        let changes = again.changes();
        assert_eq!(changes.buckets.len(), 1, "after that, only the bucket that changed");
        db.write(&changes, 2, None, b"", None).unwrap();
        again.forget_written();

        let mut third = depan_core::Ledger::over(db.clone());
        assert_eq!(third.accounts_root(), in_memory(&[(1, 15), (0x80, 20)]));
    }

    #[test]
    fn a_database_from_before_the_fingerprint_gets_one_from_its_accounts() {
        let (_dir, path) = temp("no-buckets");
        let db = StateDb::open(&path).unwrap();
        // Written the way a node did before there were buckets.
        let changes = LedgerChanges { accounts: vec![record(1, 10, 0), record(0x80, 20, 0)], ..Default::default() };
        db.write(&changes, 1, None, b"", None).unwrap();
        assert!(db.state_buckets().is_none());

        let mut ledger = depan_core::Ledger::over(db.clone());
        assert_eq!(ledger.accounts_root(), in_memory(&[(1, 10), (0x80, 20)]));
        db.write(&ledger.changes(), 1, None, b"", None).unwrap();
        assert!(db.state_buckets().is_some(), "and writes it at the next write");
    }
}
