use std::borrow::Cow;
use std::collections::HashMap;
use std::sync::Arc;

use depan_crypto::{Address, Hash256};

use crate::state_hash::{StateBuckets, StateItem};
use crate::transaction::{KeyRegistry, Transaction};

/// How many rounds without activity an address keeps its coins: 50 years.
pub const INACTIVE_AFTER_ROUNDS: u64 = 26_298_000;

/// Per-address account state: confirmed balance, the next expected nonce,
/// and (at most) one in-flight locked transaction.
///
/// Only one transaction per sender may be locked at a time -- a sender
/// can't queue a second payment until the first is either committed (block
/// finalized) or released (rejected / orphan timeout). This mirrors the
/// whitepaper's spend-lock design and keeps double-spend prevention to a
/// single check instead of tracking a set of concurrent locks per account.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct AccountState {
    pub balance: u64,
    pub nonce: u64,
    pub locked: u64,
    pub locked_nonce: Option<u64>,
    /// The round this address was last active in. An address credited outside
    /// any block, as at genesis, counts from round 0.
    pub last_active: u64,
}

/// What [`Ledger::sweep_inactive`] took, kept so a rollback can undo it exactly.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SweptAccount {
    pub address: Address,
    pub state: AccountState,
}

impl AccountState {
    /// Balance minus whatever is currently locked in a pending transaction.
    pub fn available(&self) -> u64 {
        self.balance.saturating_sub(self.locked)
    }
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum LedgerError {
    #[error("insufficient available balance: have {available}, need {required}")]
    InsufficientBalance { available: u64, required: u64 },
    #[error("invalid nonce: expected {expected}, got {actual}")]
    InvalidNonce { expected: u64, actual: u64 },
    #[error("account {address} already has a locked transaction pending")]
    AlreadyLocked { address: Address },
    #[error("no locked transaction matches this account/nonce")]
    NotLocked,
    #[error("amount + fee overflows u64")]
    AmountOverflow,
    #[error("balance overflow")]
    BalanceOverflow,
    #[error("cannot roll back: account state doesn't match the transaction being undone")]
    RollbackMismatch,
    #[error("first transaction from {address} carries a public key that cannot be decoded")]
    InvalidSenderKey { address: Address },
}

/// The account-balance database every full node maintains locally, per the
/// whitepaper: "de wallet houdt alle transacties bij en vertaalt deze ook
/// naar een saldo van de rekening." Transaction signatures are verified by
/// the caller (see [`Transaction::verify_signature`]) before any of these
/// methods are called -- the ledger only tracks balances, nonces, and
/// locks.
/// One account as it is worth writing down: what it holds, and where its
/// nonce is.
///
/// Locks are deliberately absent. A lock only means anything alongside
/// the pending transaction that took it, and pending transactions don't
/// survive a restart -- writing one down would bring back an account
/// unable to spend, with nothing left anywhere to release it.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct AccountRecord {
    pub address: Address,
    pub balance: u64,
    pub nonce: u64,
    pub last_active: u64,
}

/// Where the accounts and keys live that a [`Ledger`] doesn't hold in
/// memory: a database on disk, for a node with more addresses than fit in
/// its memory. See `docs/opslag-ontwerp.md`.
///
/// Only read from here. What the ledger changed is taken out with
/// [`Ledger::changes`] and written by whoever owns the store, all at once,
/// after which [`Ledger::forget_written`] lets the ledger drop it.
pub trait AccountStore: Send + Sync {
    /// The account as last written, without locks: those never leave memory.
    fn account(&self, address: &Address) -> Option<AccountRecord>;
    fn key(&self, address: &Address) -> Option<Vec<u8>>;
    /// Every address whose account, as last written, was last active in
    /// `cutoff` or before.
    fn inactive_since(&self, cutoff: u64) -> Vec<Address>;
    /// The state buckets as last written with the accounts (see
    /// [`LedgerChanges::buckets`]), or `None` if they never were.
    fn state_buckets(&self) -> Option<StateBuckets> {
        None
    }
    /// Every account as last written, in any order: for building the state
    /// buckets from scratch, once, when the store has none.
    fn for_each_account(&self, visit: &mut dyn FnMut(AccountRecord)) {
        let _ = visit;
    }
}

/// What a [`Ledger`] changed since it was last written to its store.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct LedgerChanges {
    /// `None`: the account is gone.
    pub accounts: Vec<(Address, Option<AccountRecord>)>,
    pub keys: Vec<(Address, Vec<u8>)>,
    /// The state buckets that changed with them, as
    /// [`StateBuckets::dirty_buckets`] gives them. Written together, so the
    /// buckets in a store always describe the accounts in it.
    pub buckets: Vec<(u16, Vec<u8>)>,
}

#[derive(Default)]
pub struct Ledger {
    /// Without a store: every account. With one: only what changed since
    /// it was last written, and accounts with a lock. `None` means the
    /// account was removed.
    accounts: HashMap<Address, Option<AccountState>>,
    /// Sender keys, put on record by each account's first transaction in
    /// an accepted block -- see
    /// [`crate::TransactionBody::sender_public_key`]. Encoded rather
    /// than decoded, for the reason given on [`KeyRegistry`]. With a store,
    /// only the ones not written yet.
    keys: HashMap<Address, Vec<u8>>,
    store: Option<Arc<dyn AccountStore>>,
    /// The fingerprint of the accounts and keys (see
    /// [`crate::state_hash`]), as of the last [`Self::refresh_state_hash`].
    /// `None` until something asks for it: a ledger nobody fingerprints
    /// doesn't pay the 8 MB.
    state: Option<StateBuckets>,
    /// Every address changed since the fingerprint was brought up to date,
    /// with what it counted for then: its account, and whether its key was
    /// counted. Kept only once there is a fingerprint or a store to have one.
    touched: HashMap<Address, (Option<AccountRecord>, bool)>,
}

fn record_of(address: Address, state: &AccountState) -> AccountRecord {
    AccountRecord {
        address,
        balance: state.balance,
        nonce: state.nonce,
        last_active: state.last_active,
    }
}

impl std::fmt::Debug for Ledger {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Ledger")
            .field("accounts_in_memory", &self.accounts.len())
            .field("keys_in_memory", &self.keys.len())
            .field("store", &self.store.is_some())
            .finish()
    }
}

impl KeyRegistry for Ledger {
    fn registered_key(&self, address: &Address) -> Option<Cow<'_, [u8]>> {
        if let Some(key) = self.keys.get(address) {
            return Some(Cow::Borrowed(key.as_slice()));
        }
        self.store.as_ref()?.key(address).map(Cow::Owned)
    }
}

fn unlocked(record: AccountRecord) -> AccountState {
    AccountState {
        balance: record.balance,
        nonce: record.nonce,
        locked: 0,
        locked_nonce: None,
        last_active: record.last_active,
    }
}

impl Ledger {
    pub fn new() -> Self {
        Self::default()
    }

    /// A ledger over `store`: it holds in memory only what changed since
    /// the store was last written.
    pub fn over(store: Arc<dyn AccountStore>) -> Self {
        Ledger {
            store: Some(store),
            ..Self::default()
        }
    }

    pub fn has_store(&self) -> bool {
        self.store.is_some()
    }

    /// The account as it stands now, from memory or from the store.
    fn lookup(&self, address: &Address) -> Option<AccountState> {
        match self.accounts.get(address) {
            Some(state) => *state,
            None => self.store.as_ref()?.account(address).map(unlocked),
        }
    }

    /// The account, brought into memory to be changed. `None` inside: it
    /// doesn't exist.
    fn slot(&mut self, address: Address) -> &mut Option<AccountState> {
        self.note(address);
        if !self.accounts.contains_key(&address) {
            let stored = self.store.as_ref().and_then(|store| store.account(&address)).map(unlocked);
            self.accounts.insert(address, stored);
        }
        self.accounts.get_mut(&address).expect("just inserted")
    }

    fn entry(&mut self, address: Address) -> &mut AccountState {
        self.slot(address).get_or_insert_with(AccountState::default)
    }

    /// An account with nothing in it -- no coins, no nonce, never active --
    /// is the same as none at all, and is kept as none: undoing what created
    /// it (a rolled-back payment, fee share or reward) then leaves the ledger
    /// exactly as it was, and its fingerprint with it. A node that never saw
    /// the undone block has no such account either.
    fn forget_if_empty(&mut self, address: Address) {
        if self.lookup(&address) == Some(AccountState::default()) {
            *self.slot(address) = None;
        }
    }

    fn existing(&mut self, address: &Address) -> Option<&mut AccountState> {
        self.lookup(address)?;
        self.slot(*address).as_mut()
    }

    /// Whether this account's key is part of the fingerprint: only once it
    /// has sent. See [`StateItem::Key`].
    fn key_counts(&self, record: &AccountRecord) -> bool {
        record.nonce >= 1 && self.registered_key(&record.address).is_some()
    }

    /// Remember what `address` counted for in the fingerprint, before it
    /// changes. Every change to an account comes through here first.
    fn note(&mut self, address: Address) {
        if (self.state.is_none() && self.store.is_none()) || self.touched.contains_key(&address) {
            return;
        }
        let before = self.lookup(&address).map(|state| record_of(address, &state));
        let had_key = before.as_ref().is_some_and(|record| self.key_counts(record));
        self.touched.insert(address, (before, had_key));
    }

    /// Bring the fingerprint up to date with every change since the last
    /// time. The first time, it comes from the store if the store has it, and
    /// is otherwise built from every account there is.
    pub fn refresh_state_hash(&mut self) {
        if self.state.is_none() {
            match self.store.as_ref().and_then(|store| store.state_buckets()) {
                Some(saved) => self.state = Some(saved),
                None => {
                    self.state = Some(self.state_from_scratch());
                    self.touched.clear();
                    return;
                }
            }
        }
        let touched = std::mem::take(&mut self.touched);
        let mut state = self.state.take().expect("set above");
        for (address, (before, had_key)) in touched {
            let after = self.lookup(&address).map(|account| record_of(address, &account));
            let has_key = after.as_ref().is_some_and(|record| self.key_counts(record));
            if before == after && had_key == has_key {
                continue;
            }
            // Keys never change once on record, so the one there now is the
            // one that was counted.
            let key = (had_key || has_key).then(|| self.registered_key(&address).map(Cow::into_owned)).flatten();
            if let Some(before) = &before {
                state.remove(StateItem::Account(before));
                if let (true, Some(key)) = (had_key, &key) {
                    state.remove(StateItem::Key(&address, key));
                }
            }
            if let Some(after) = &after {
                state.add(StateItem::Account(after));
                if let (true, Some(key)) = (has_key, &key) {
                    state.add(StateItem::Key(&address, key));
                }
            }
        }
        self.state = Some(state);
    }

    fn state_from_scratch(&self) -> StateBuckets {
        let mut state = StateBuckets::new();
        let add = |state: &mut StateBuckets, record: &AccountRecord| {
            state.add(StateItem::Account(record));
            if record.nonce >= 1 {
                if let Some(key) = self.registered_key(&record.address) {
                    state.add(StateItem::Key(&record.address, &key));
                }
            }
        };
        if let Some(store) = &self.store {
            store.for_each_account(&mut |record| {
                // What is in memory is newer than what was written.
                if !self.accounts.contains_key(&record.address) {
                    add(&mut state, &record);
                }
            });
        }
        for (address, account) in &self.accounts {
            if let Some(account) = account {
                add(&mut state, &record_of(*address, account));
            }
        }
        state.mark_all_dirty();
        state
    }

    /// The Merkle root over the state buckets: the fingerprint of every
    /// account and every counted key, as they stand now.
    pub fn accounts_root(&mut self) -> Hash256 {
        self.refresh_state_hash();
        self.state.as_mut().expect("refreshed").root()
    }

    /// Every account that holds something or has ever spent, in a form
    /// that can be written to disk -- see [`AccountRecord`]. Sorted by
    /// address, so the same ledger always produces the same bytes.
    ///
    /// Only the accounts in memory: with a store, that is just what
    /// changed, and the store itself is the record of the rest.
    pub fn accounts_snapshot(&self) -> Vec<AccountRecord> {
        let mut records: Vec<AccountRecord> = self
            .accounts
            .iter()
            .filter_map(|(address, state)| {
                state.map(|state| AccountRecord {
                    address: *address,
                    balance: state.balance,
                    nonce: state.nonce,
                    last_active: state.last_active,
                })
            })
            .collect();
        records.sort_unstable_by_key(|record| record.address);
        records
    }

    /// Rebuild a ledger from [`Self::accounts_snapshot`]. Every account
    /// comes back unlocked, which is the only correct answer: nothing is
    /// pending on a node that has just started.
    ///
    /// Sender keys are deliberately not in here. They never change, so
    /// they don't belong in a file that is rewritten from scratch every
    /// so often -- the caller restores them separately with
    /// [`Self::register_key`].
    pub fn from_accounts(records: &[AccountRecord]) -> Self {
        Ledger {
            accounts: records.iter().map(|record| (record.address, Some(unlocked(record.clone())))).collect(),
            ..Self::default()
        }
    }

    /// What changed since the store was last written: to be written to it
    /// all at once, after which [`Self::forget_written`] drops it from
    /// memory. Sorted, so the same changes always come out the same way.
    ///
    /// Brings the fingerprint up to date first, so the buckets written are
    /// the ones that go with these accounts.
    pub fn changes(&mut self) -> LedgerChanges {
        self.refresh_state_hash();
        let mut accounts: Vec<(Address, Option<AccountRecord>)> = self
            .accounts
            .iter()
            .map(|(address, state)| {
                let record = state.map(|state| AccountRecord {
                    address: *address,
                    balance: state.balance,
                    nonce: state.nonce,
                    last_active: state.last_active,
                });
                (*address, record)
            })
            .collect();
        accounts.sort_unstable_by_key(|(address, _)| *address);
        let mut keys: Vec<(Address, Vec<u8>)> = self.keys.iter().map(|(a, k)| (*a, k.clone())).collect();
        keys.sort_unstable_by_key(|(address, _)| *address);
        let buckets = self.state.as_ref().map(StateBuckets::dirty_buckets).unwrap_or_default();
        LedgerChanges { accounts, keys, buckets }
    }

    /// The store now holds everything [`Self::changes`] returned: keep in
    /// memory only the accounts with a lock, which the store knows nothing
    /// about. Without a store this does nothing: memory is all there is.
    pub fn forget_written(&mut self) {
        if self.store.is_none() {
            return;
        }
        if let Some(state) = &mut self.state {
            state.clear_dirty();
        }
        self.accounts.retain(|_, state| state.is_some_and(|state| state.locked_nonce.is_some()));
        self.keys.clear();
    }

    pub fn account(&self, address: &Address) -> AccountState {
        self.lookup(address).unwrap_or_default()
    }

    pub fn balance(&self, address: &Address) -> u64 {
        self.account(address).balance
    }

    pub fn available_balance(&self, address: &Address) -> u64 {
        self.account(address).available()
    }

    pub fn next_nonce(&self, address: &Address) -> u64 {
        self.account(address).nonce
    }

    /// Note that `address` was active in `round`, and return what it said
    /// before, for a rollback. Nothing to note for an address without an account:
    /// it has nothing to lose, and gets its round the moment it receives something.
    pub fn touch(&mut self, address: &Address, round: u64) -> Option<u64> {
        let account = self.existing(address)?;
        Some(std::mem::replace(&mut account.last_active, round))
    }

    /// Put back what [`Self::touch`] returned.
    pub fn set_last_active(&mut self, address: &Address, round: u64) {
        if let Some(account) = self.existing(address) {
            account.last_active = round;
        }
        self.forget_if_empty(*address);
    }

    /// The addresses that have been inactive for [`INACTIVE_AFTER_ROUNDS`] at
    /// `round`, and that sweeping would change: an address that once sent and
    /// holds nothing has nothing to give, and has to stay as it is.
    ///
    /// With a store, it is the store's index that says who has been quiet
    /// that long, not a walk through every account.
    pub fn inactive_accounts(&self, round: u64) -> Vec<Address> {
        let Some(cutoff) = round.checked_sub(INACTIVE_AFTER_ROUNDS) else {
            return Vec::new();
        };
        let mut candidates: Vec<Address> = self.accounts.keys().copied().collect();
        if let Some(store) = &self.store {
            candidates.extend(store.inactive_since(cutoff));
        }
        candidates.sort_unstable();
        candidates.dedup();
        candidates
            .into_iter()
            .filter(|address| {
                self.lookup(address)
                    .is_some_and(|state| state.last_active <= cutoff && (state.balance > 0 || state.nonce == 0))
            })
            .collect()
    }

    /// Take an inactive address's coins. One that never sent anything goes
    /// altogether. One that did keeps its nonce: that is the only thing stopping
    /// an old signed payment from being submitted again, once the address
    /// receives coins again. Its key is kept for the same reason it always is.
    pub fn sweep_inactive(&mut self, address: &Address) -> Option<SweptAccount> {
        let state = self.lookup(address)?;
        let slot = self.slot(*address);
        if state.nonce == 0 {
            *slot = None;
        } else if let Some(account) = slot {
            account.balance = 0;
            account.locked = 0;
            account.locked_nonce = None;
        }
        Some(SweptAccount {
            address: *address,
            state,
        })
    }

    /// Undo [`Self::sweep_inactive`].
    pub fn restore_swept(&mut self, swept: SweptAccount) {
        self.note(swept.address);
        self.accounts.insert(swept.address, Some(swept.state));
    }

    /// Add funds out of thin air: genesis allocation, mining/block rewards,
    /// or fee distribution to validators. Never used for ordinary
    /// sender-to-receiver transfers -- those go through
    /// [`Self::lock_for_transaction`] + [`Self::commit_transaction`].
    pub fn credit(&mut self, address: Address, amount: u64) -> Result<(), LedgerError> {
        let account = self.entry(address);
        account.balance = account
            .balance
            .checked_add(amount)
            .ok_or(LedgerError::BalanceOverflow)?;
        Ok(())
    }

    /// Called when a transaction reaches 95% validator consensus (t=10s in
    /// the whitepaper's flow): checks the nonce is next-in-sequence and the
    /// sender has enough available balance, then locks `amount + fee` so it
    /// can't be double-spent while the block is assembled.
    pub fn lock_for_transaction(&mut self, tx: &Transaction) -> Result<(), LedgerError> {
        let from = tx.from();
        let total = tx
            .body
            .amount
            .checked_add(tx.body.fee)
            .ok_or(LedgerError::AmountOverflow)?;

        let account = self.entry(from);
        if account.locked_nonce.is_some() {
            return Err(LedgerError::AlreadyLocked { address: from });
        }
        if tx.body.nonce != account.nonce {
            return Err(LedgerError::InvalidNonce {
                expected: account.nonce,
                actual: tx.body.nonce,
            });
        }
        let available = account.available();
        if available < total {
            return Err(LedgerError::InsufficientBalance {
                available,
                required: total,
            });
        }

        account.locked = total;
        account.locked_nonce = Some(tx.body.nonce);
        Ok(())
    }

    /// Called when the block containing a transaction is finalized (t=60s):
    /// moves `amount` from sender to receiver, takes the fee out of the
    /// sender's balance, and advances the sender's nonce.
    ///
    /// Accepts two cases for the sender's lock state: (a) this account has
    /// the transaction locked -- the normal path, after
    /// [`Self::lock_for_transaction`] -- or (b) nothing is locked and the
    /// transaction's nonce is exactly the account's next expected nonce.
    /// Case (b) lets a validator that missed the original broadcast (e.g.
    /// was offline during the consensus round) still apply a block it
    /// received and independently verified via `Block::verify`, without
    /// having gone through the lock step itself.
    pub fn commit_transaction(&mut self, tx: &Transaction) -> Result<(), LedgerError> {
        let from = tx.from();
        let to = tx.to();
        let total = tx
            .body
            .amount
            .checked_add(tx.body.fee)
            .ok_or(LedgerError::AmountOverflow)?;

        {
            let sender = self.entry(from);
            match sender.locked_nonce {
                Some(locked_nonce) if locked_nonce == tx.body.nonce => {}
                Some(locked_nonce) => {
                    return Err(LedgerError::InvalidNonce {
                        expected: locked_nonce,
                        actual: tx.body.nonce,
                    });
                }
                None if sender.nonce == tx.body.nonce => {}
                None => {
                    return Err(LedgerError::InvalidNonce {
                        expected: sender.nonce,
                        actual: tx.body.nonce,
                    });
                }
            }
            sender.balance = sender
                .balance
                .checked_sub(total)
                .ok_or(LedgerError::BalanceOverflow)?;
            sender.nonce += 1;
            sender.locked = 0;
            sender.locked_nonce = None;
        }

        let receiver = self.entry(to);
        receiver.balance = receiver
            .balance
            .checked_add(tx.body.amount)
            .ok_or(LedgerError::BalanceOverflow)?;

        Ok(())
    }

    /// Record the public key an account's first transaction carries, so
    /// every later transaction from it -- which carries none -- can be
    /// verified. See [`crate::TransactionBody::sender_public_key`].
    ///
    /// Deliberately separate from [`Self::commit_transaction`], and
    /// called whether or not that succeeds. Whether a key is on record
    /// is a fact about a transaction having been in a block this node
    /// verified and accepted; whether the money moved is a fact about
    /// balances. Tying the first to the second would let one
    /// disagreement about a balance make every later transaction from
    /// that sender permanently unverifiable -- a node one coin out of
    /// step would stop being able to follow the chain at all.
    ///
    /// Never undone on a rollback, and it needs no undoing: an address
    /// *is* the hash of its key, the key was checked against the
    /// address before it got here, and so re-registering can only ever
    /// write the same value. Registration is one-way and idempotent.
    /// Reports whether this put something new on record, so a caller
    /// that persists keys only has to write the ones it hasn't.
    pub fn register_sender(&mut self, tx: &Transaction) -> Result<bool, LedgerError> {
        if tx.body.nonce != 0 {
            return Ok(false);
        }
        let from = tx.from();
        // Length-checked rather than fully decoded: decoding is what
        // verification does with it, and doing it here as well would
        // cost every account an extra public key decode at every
        // startup, for nothing.
        if tx.body.sender_public_key.len() != depan_crypto::PUBLIC_KEY_BYTES {
            return Err(LedgerError::InvalidSenderKey { address: from });
        }
        Ok(self.register_key(from, tx.body.sender_public_key.clone()))
    }

    /// The keys on record in memory, sorted by address: for a ledger without
    /// a store, all of them. What a replayer saves to carry on with later.
    pub fn keys_in_memory(&self) -> Vec<(Address, Vec<u8>)> {
        let mut keys: Vec<(Address, Vec<u8>)> = self.keys.iter().map(|(a, k)| (*a, k.clone())).collect();
        keys.sort_unstable_by_key(|(address, _)| *address);
        keys
    }

    /// Put a key on record directly, for restoring what was registered
    /// before a restart. Reports whether it was new.
    pub fn register_key(&mut self, address: Address, public_key: Vec<u8>) -> bool {
        if self.keys.contains_key(&address) || self.store.as_ref().is_some_and(|store| store.key(&address).is_some()) {
            return false;
        }
        // Whether the key counts can change with it, for an account that sent.
        self.note(address);
        self.keys.insert(address, public_key);
        true
    }

    /// Exact inverse of [`Self::credit`]: takes funds back out, failing
    /// (and changing nothing) if the account no longer holds them. Used
    /// only to undo a block's fee shares and mining reward when that block
    /// is replaced (see `Node`'s tip replacement).
    pub fn debit(&mut self, address: Address, amount: u64) -> Result<(), LedgerError> {
        let account = self.entry(address);
        account.balance = account
            .balance
            .checked_sub(amount)
            .ok_or(LedgerError::InsufficientBalance {
                available: account.balance,
                required: amount,
            })?;
        self.forget_if_empty(address);
        Ok(())
    }

    /// Exact inverse of a successful [`Self::commit_transaction`]: gives
    /// the sender back `amount + fee`, takes `amount` back from the
    /// receiver, and steps the sender's nonce back. Validates everything
    /// before changing anything, so a failure never leaves a transaction
    /// half-undone.
    ///
    /// Leaves lock state alone -- committing cleared the sender's lock, and
    /// whoever is rolling back is responsible for re-establishing locks on
    /// whatever it puts back in its pending pool.
    pub fn rollback_transaction(&mut self, tx: &Transaction) -> Result<(), LedgerError> {
        let from = tx.from();
        let to = tx.to();
        let total = tx
            .body
            .amount
            .checked_add(tx.body.fee)
            .ok_or(LedgerError::AmountOverflow)?;
        let expected_nonce = tx
            .body
            .nonce
            .checked_add(1)
            .ok_or(LedgerError::RollbackMismatch)?;

        let mut sender = self.account(&from);
        if sender.nonce != expected_nonce {
            return Err(LedgerError::RollbackMismatch);
        }
        sender.nonce = tx.body.nonce;

        if from == to {
            // Committing a self-transfer only ever cost the fee.
            sender.balance = sender
                .balance
                .checked_add(tx.body.fee)
                .ok_or(LedgerError::BalanceOverflow)?;
            self.note(from);
            self.accounts.insert(from, Some(sender));
        } else {
            let mut receiver = self.account(&to);
            receiver.balance = receiver
                .balance
                .checked_sub(tx.body.amount)
                .ok_or(LedgerError::RollbackMismatch)?;
            sender.balance = sender
                .balance
                .checked_add(total)
                .ok_or(LedgerError::BalanceOverflow)?;
            self.note(from);
            self.note(to);
            self.accounts.insert(from, Some(sender));
            self.accounts.insert(to, Some(receiver));
        }
        self.forget_if_empty(from);
        self.forget_if_empty(to);
        // The sender's registered key deliberately stays -- see
        // [`Self::register_sender`]. It is that address's key whatever
        // happens to this transaction, and a replacement at nonce 0
        // carries it again anyway.
        Ok(())
    }

    /// Called when a locked transaction is rejected (didn't reach 95%
    /// consensus) or times out as an orphan (not picked up by any proposer
    /// within 2 minutes): releases the lock without moving funds. The
    /// nonce is NOT advanced, so the sender can retry with the same nonce.
    pub fn release_lock(&mut self, tx: &Transaction) -> Result<(), LedgerError> {
        let from = tx.from();
        let account = self.entry(from);
        if account.locked_nonce != Some(tx.body.nonce) {
            return Err(LedgerError::NotLocked);
        }
        account.locked = 0;
        account.locked_nonce = None;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEST_CHAIN: crate::ChainId = crate::ChainId(42);
    use depan_crypto::KeyPair;

    fn tx(sender: &KeyPair, nonce: u64, to: Address, amount: u64) -> Transaction {
        Transaction::new_signed(sender, TEST_CHAIN, nonce, to, amount, 1_800_000_000).unwrap()
    }

    /// What a rolled-back payment created is gone again, account and all: a
    /// node that never saw the payment has no account for the receiver
    /// either, and both have to come to the same state root.
    #[test]
    fn undoing_a_payment_leaves_no_empty_account_behind() {
        let sender = KeyPair::generate();
        let receiver = KeyPair::generate().address();
        let mut ledger = Ledger::new();
        ledger.credit(sender.address(), 1_000_000).unwrap();
        let before = ledger.accounts_root();

        let payment = tx(&sender, 0, receiver, 100);
        ledger.register_sender(&payment).unwrap();
        ledger.lock_for_transaction(&payment).unwrap();
        ledger.commit_transaction(&payment).unwrap();
        let touched = ledger.touch(&receiver, 7).unwrap();
        ledger.credit(receiver, 20).unwrap();
        assert_ne!(ledger.accounts_root(), before);

        ledger.debit(receiver, 20).unwrap();
        ledger.set_last_active(&receiver, touched);
        ledger.rollback_transaction(&payment).unwrap();
        assert_eq!(ledger.accounts_root(), before);
        assert_eq!(ledger.account(&receiver), AccountState::default());
    }

    #[test]
    fn an_address_goes_inactive_only_after_fifty_years_of_nothing() {
        let (mut ledger, a) = (Ledger::new(), KeyPair::generate().address());
        ledger.credit(a, 100).unwrap();
        assert!(ledger.inactive_accounts(INACTIVE_AFTER_ROUNDS - 1).is_empty());
        assert_eq!(ledger.inactive_accounts(INACTIVE_AFTER_ROUNDS), vec![a]);

        assert_eq!(ledger.touch(&a, 5), Some(0));
        assert!(ledger.inactive_accounts(INACTIVE_AFTER_ROUNDS + 4).is_empty());
        assert_eq!(ledger.inactive_accounts(INACTIVE_AFTER_ROUNDS + 5), vec![a]);
    }

    #[test]
    fn touching_an_address_without_an_account_creates_none() {
        let (mut ledger, a) = (Ledger::new(), KeyPair::generate().address());
        assert_eq!(ledger.touch(&a, 5), None);
        assert!(ledger.accounts_snapshot().is_empty());
    }

    #[test]
    fn an_address_that_never_sent_goes_altogether_and_can_be_put_back() {
        let (mut ledger, a) = (Ledger::new(), KeyPair::generate().address());
        ledger.credit(a, 100).unwrap();
        let swept = ledger.sweep_inactive(&a).unwrap();
        assert_eq!(swept.state.balance, 100);
        assert!(ledger.accounts_snapshot().is_empty());

        ledger.restore_swept(swept);
        assert_eq!(ledger.balance(&a), 100);
    }

    #[test]
    fn an_address_that_sent_keeps_its_nonce_so_an_old_payment_stays_dead() {
        let (sender, to) = (KeyPair::generate(), KeyPair::generate().address());
        let mut ledger = Ledger::new();
        ledger.credit(sender.address(), 1_000_000).unwrap();
        let old = tx(&sender, 0, to, 1_000);
        ledger.commit_transaction(&old).unwrap();

        let swept = ledger.sweep_inactive(&sender.address()).unwrap();
        assert_eq!(ledger.balance(&sender.address()), 0);
        assert_eq!(ledger.next_nonce(&sender.address()), 1);

        ledger.credit(sender.address(), 1_000_000).unwrap();
        assert!(ledger.lock_for_transaction(&old).is_err());
        assert!(ledger.commit_transaction(&old).is_err());
        ledger.debit(sender.address(), 1_000_000).unwrap();

        let balance = swept.state.balance;
        ledger.restore_swept(swept);
        assert_eq!(ledger.balance(&sender.address()), balance);
    }

    #[test]
    fn an_empty_address_that_sent_has_nothing_to_sweep() {
        let (sender, to) = (KeyPair::generate(), KeyPair::generate().address());
        let mut ledger = Ledger::new();
        let fee = crate::calculate_fee(1_000).unwrap();
        ledger.credit(sender.address(), 1_000 + fee).unwrap();
        ledger.commit_transaction(&tx(&sender, 0, to, 1_000)).unwrap();
        assert_eq!(ledger.balance(&sender.address()), 0);
        assert_eq!(ledger.inactive_accounts(INACTIVE_AFTER_ROUNDS), vec![to]);
    }

    #[test]
    fn the_last_activity_survives_a_snapshot() {
        let (mut ledger, a) = (Ledger::new(), KeyPair::generate().address());
        ledger.credit(a, 100).unwrap();
        ledger.touch(&a, 77);
        let restored = Ledger::from_accounts(&ledger.accounts_snapshot());
        assert_eq!(restored.account(&a).last_active, 77);
    }

    #[test]
    fn credit_increases_balance() {
        let mut ledger = Ledger::new();
        let addr = KeyPair::generate().address();
        ledger.credit(addr, 1_000).unwrap();
        assert_eq!(ledger.balance(&addr), 1_000);
    }

    #[test]
    fn lock_fails_on_insufficient_balance() {
        let mut ledger = Ledger::new();
        let sender = KeyPair::generate();
        let receiver = KeyPair::generate();
        ledger.credit(sender.address(), 50).unwrap();
        let t = tx(&sender, 0, receiver.address(), 1_000);
        assert_eq!(
            ledger.lock_for_transaction(&t),
            Err(LedgerError::InsufficientBalance {
                available: 50,
                required: t.body.amount + t.body.fee
            })
        );
    }

    #[test]
    fn lock_fails_on_wrong_nonce() {
        let mut ledger = Ledger::new();
        let sender = KeyPair::generate();
        let receiver = KeyPair::generate();
        ledger.credit(sender.address(), 1_000_000).unwrap();
        let t = tx(&sender, 5, receiver.address(), 100);
        assert_eq!(
            ledger.lock_for_transaction(&t),
            Err(LedgerError::InvalidNonce {
                expected: 0,
                actual: 5
            })
        );
    }

    #[test]
    fn cannot_lock_second_transaction_while_one_pending() {
        let mut ledger = Ledger::new();
        let sender = KeyPair::generate();
        let receiver = KeyPair::generate();
        ledger.credit(sender.address(), 1_000_000).unwrap();
        let t1 = tx(&sender, 0, receiver.address(), 100);
        ledger.lock_for_transaction(&t1).unwrap();

        let t2 = tx(&sender, 1, receiver.address(), 100);
        assert_eq!(
            ledger.lock_for_transaction(&t2),
            Err(LedgerError::AlreadyLocked {
                address: sender.address()
            })
        );
    }

    #[test]
    fn commit_moves_funds_and_advances_nonce() {
        let mut ledger = Ledger::new();
        let sender = KeyPair::generate();
        let receiver = KeyPair::generate();
        ledger.credit(sender.address(), 1_000_000).unwrap();
        let t = tx(&sender, 0, receiver.address(), 1_000);
        let total = t.body.amount + t.body.fee;

        ledger.lock_for_transaction(&t).unwrap();
        assert_eq!(ledger.available_balance(&sender.address()), 1_000_000 - total);

        ledger.commit_transaction(&t).unwrap();
        assert_eq!(ledger.balance(&sender.address()), 1_000_000 - total);
        assert_eq!(ledger.available_balance(&sender.address()), 1_000_000 - total);
        assert_eq!(ledger.balance(&receiver.address()), 1_000);
        assert_eq!(ledger.next_nonce(&sender.address()), 1);
        assert_eq!(ledger.account(&sender.address()).locked_nonce, None);
    }

    #[test]
    fn commit_without_prior_lock_still_applies_if_nonce_matches() {
        // Validators that missed the lock step (e.g. were offline during
        // the broadcast round) can still apply a block they've
        // independently verified, as long as the nonce lines up.
        let mut ledger = Ledger::new();
        let sender = KeyPair::generate();
        let receiver = KeyPair::generate();
        ledger.credit(sender.address(), 1_000_000).unwrap();
        let t = tx(&sender, 0, receiver.address(), 1_000);
        ledger.commit_transaction(&t).unwrap();
        assert_eq!(ledger.balance(&receiver.address()), 1_000);
        assert_eq!(ledger.next_nonce(&sender.address()), 1);
    }

    #[test]
    fn commit_with_wrong_nonce_and_no_lock_fails() {
        let mut ledger = Ledger::new();
        let sender = KeyPair::generate();
        let receiver = KeyPair::generate();
        ledger.credit(sender.address(), 1_000_000).unwrap();
        let t = tx(&sender, 5, receiver.address(), 1_000);
        assert_eq!(
            ledger.commit_transaction(&t),
            Err(LedgerError::InvalidNonce {
                expected: 0,
                actual: 5
            })
        );
    }

    #[test]
    fn release_lock_allows_retry_with_same_nonce() {
        let mut ledger = Ledger::new();
        let sender = KeyPair::generate();
        let receiver = KeyPair::generate();
        ledger.credit(sender.address(), 1_000_000).unwrap();
        let t = tx(&sender, 0, receiver.address(), 1_000);

        ledger.lock_for_transaction(&t).unwrap();
        ledger.release_lock(&t).unwrap();

        assert_eq!(ledger.available_balance(&sender.address()), 1_000_000);
        assert_eq!(ledger.next_nonce(&sender.address()), 0);

        // Same nonce can be locked again (e.g. retried after rejection).
        ledger.lock_for_transaction(&t).unwrap();
    }

    #[test]
    fn release_without_lock_fails() {
        let mut ledger = Ledger::new();
        let sender = KeyPair::generate();
        let receiver = KeyPair::generate();
        let t = tx(&sender, 0, receiver.address(), 1_000);
        assert_eq!(ledger.release_lock(&t), Err(LedgerError::NotLocked));
    }

    #[test]
    fn self_transfer_only_costs_the_fee() {
        let mut ledger = Ledger::new();
        let sender = KeyPair::generate();
        ledger.credit(sender.address(), 1_000_000).unwrap();
        let t = tx(&sender, 0, sender.address(), 1_000);
        let fee = t.body.fee;

        ledger.lock_for_transaction(&t).unwrap();
        ledger.commit_transaction(&t).unwrap();

        assert_eq!(ledger.balance(&sender.address()), 1_000_000 - fee);
    }

    #[test]
    fn full_lifecycle_lock_then_commit() {
        let mut ledger = Ledger::new();
        let sender = KeyPair::generate();
        let receiver = KeyPair::generate();
        ledger.credit(sender.address(), 5_000_000).unwrap();

        let t1 = tx(&sender, 0, receiver.address(), 1_000);
        ledger.lock_for_transaction(&t1).unwrap();
        ledger.commit_transaction(&t1).unwrap();

        // Sender is unlocked again and can send a second payment at nonce 1.
        let t2 = tx(&sender, 1, receiver.address(), 2_000);
        ledger.lock_for_transaction(&t2).unwrap();
        ledger.commit_transaction(&t2).unwrap();

        assert_eq!(ledger.balance(&receiver.address()), 3_000);
        assert_eq!(ledger.next_nonce(&sender.address()), 2);
    }

    #[test]
    fn rollback_exactly_undoes_a_commit() {
        let mut ledger = Ledger::new();
        let sender = KeyPair::generate();
        let receiver = KeyPair::generate();
        ledger.credit(sender.address(), 5_000_000).unwrap();

        let t = tx(&sender, 0, receiver.address(), 1_000);
        ledger.commit_transaction(&t).unwrap();
        ledger.rollback_transaction(&t).unwrap();

        assert_eq!(ledger.balance(&sender.address()), 5_000_000);
        assert_eq!(ledger.balance(&receiver.address()), 0);
        assert_eq!(ledger.next_nonce(&sender.address()), 0);
        // ...and the same transaction can be committed again afterwards.
        ledger.commit_transaction(&t).unwrap();
    }

    #[test]
    fn rollback_of_a_self_transfer_restores_the_fee() {
        let mut ledger = Ledger::new();
        let sender = KeyPair::generate();
        ledger.credit(sender.address(), 1_000_000).unwrap();

        let t = tx(&sender, 0, sender.address(), 1_000);
        ledger.commit_transaction(&t).unwrap();
        ledger.rollback_transaction(&t).unwrap();

        assert_eq!(ledger.balance(&sender.address()), 1_000_000);
        assert_eq!(ledger.next_nonce(&sender.address()), 0);
    }

    #[test]
    fn rollback_refuses_and_changes_nothing_if_the_receiver_already_spent_the_funds() {
        let mut ledger = Ledger::new();
        let sender = KeyPair::generate();
        let receiver = KeyPair::generate();
        let elsewhere = KeyPair::generate();
        ledger.credit(sender.address(), 5_000_000).unwrap();

        let t1 = tx(&sender, 0, receiver.address(), 1_000);
        ledger.commit_transaction(&t1).unwrap();
        // The receiver spends most of what it just received (900 + fee).
        let spend = tx(&receiver, 0, elsewhere.address(), 900);
        ledger.commit_transaction(&spend).unwrap();

        let sender_before = ledger.account(&sender.address());
        let receiver_before = ledger.account(&receiver.address());
        assert_eq!(ledger.rollback_transaction(&t1), Err(LedgerError::RollbackMismatch));
        assert_eq!(ledger.account(&sender.address()), sender_before);
        assert_eq!(ledger.account(&receiver.address()), receiver_before);
    }

    #[test]
    fn rollback_refuses_when_the_nonce_does_not_line_up() {
        let mut ledger = Ledger::new();
        let sender = KeyPair::generate();
        let receiver = KeyPair::generate();
        ledger.credit(sender.address(), 5_000_000).unwrap();

        let never_committed = tx(&sender, 0, receiver.address(), 1_000);
        assert_eq!(
            ledger.rollback_transaction(&never_committed),
            Err(LedgerError::RollbackMismatch)
        );
    }

    #[test]
    fn debit_is_the_exact_inverse_of_credit_and_never_goes_negative() {
        let mut ledger = Ledger::new();
        let who = KeyPair::generate().address();
        ledger.credit(who, 500).unwrap();
        ledger.debit(who, 200).unwrap();
        assert_eq!(ledger.balance(&who), 300);
        assert!(ledger.debit(who, 301).is_err());
        assert_eq!(ledger.balance(&who), 300);
    }

    /// The same accounts and keys, built from nothing.
    fn from_scratch(ledger: &Ledger, keys: &[(Address, Vec<u8>)]) -> Hash256 {
        let mut fresh = Ledger::from_accounts(&ledger.accounts_snapshot());
        for (address, key) in keys {
            fresh.register_key(*address, key.clone());
        }
        fresh.accounts_root()
    }

    #[test]
    fn the_fingerprint_kept_up_to_date_matches_one_built_from_scratch() {
        let mut ledger = Ledger::new();
        let sender = KeyPair::generate();
        let receiver = KeyPair::generate().address();
        ledger.credit(sender.address(), 5_000_000).unwrap();
        let start = ledger.accounts_root();

        let first = tx(&sender, 0, receiver, 1_000);
        let key = (sender.address(), first.body.sender_public_key.clone());
        assert!(ledger.register_sender(&first).unwrap());
        ledger.lock_for_transaction(&first).unwrap();
        ledger.commit_transaction(&first).unwrap();
        ledger.touch(&receiver, 7);
        let paid = ledger.accounts_root();
        assert_ne!(paid, start);
        assert_eq!(paid, from_scratch(&ledger, std::slice::from_ref(&key)), "the sender has sent: its key counts");

        // Taken back: the key stays on record but no longer counts, and the
        // receiver's account stays, empty.
        ledger.rollback_transaction(&first).unwrap();
        let undone = ledger.accounts_root();
        assert_eq!(undone, from_scratch(&ledger, &[]));
        assert_eq!(undone, from_scratch(&ledger, &[key]), "a key that doesn't count changes nothing");
    }

    #[test]
    fn locking_alone_leaves_the_fingerprint_as_it_was() {
        let mut ledger = Ledger::new();
        let sender = KeyPair::generate();
        ledger.credit(sender.address(), 5_000_000).unwrap();
        let before = ledger.accounts_root();
        let payment = tx(&sender, 0, KeyPair::generate().address(), 1_000);
        ledger.lock_for_transaction(&payment).unwrap();
        assert_eq!(ledger.accounts_root(), before, "a lock is the mempool's, not the chain's");
        ledger.release_lock(&payment).unwrap();
        assert_eq!(ledger.accounts_root(), before);
    }

    #[test]
    fn a_sweep_and_its_undoing_are_followed() {
        let mut ledger = Ledger::new();
        let quiet = KeyPair::generate().address();
        ledger.credit(quiet, 42).unwrap();
        let before = ledger.accounts_root();
        let swept = ledger.sweep_inactive(&quiet).unwrap();
        assert_eq!(ledger.accounts_root(), from_scratch(&ledger, &[]));
        assert_ne!(ledger.accounts_root(), before);
        ledger.restore_swept(swept);
        assert_eq!(ledger.accounts_root(), before);
    }
}
