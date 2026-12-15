//! The payment gate: one door every payment of this wallet goes through.
//!
//! The network already refuses two payments from one address at once: an
//! address holds at most one locked payment, and a nonce is spent once (see
//! `Ledger::lock_for_transaction`). What the network cannot say is *who* is
//! paying. The desktop app, the browser wallet, the node's console, the
//! `depan-node wallet send` command and, later, a paired phone all sign
//! with the same key. This keeps the account of which of them is paying,
//! and two rules with it:
//!
//! - **One payment at a time.** A second starts only once the first is in a
//!   block. From the same place it waits for that; from another place it is
//!   refused, and the refusal says who is paying what. Only one payment
//!   waits: a third is refused.
//! - **A payment this wallet never signed is reported.** Every payment
//!   signed here is written down *before* it is sent. A payment from this
//!   address in a block that is not on that list was signed elsewhere --
//!   the 24 words are in a second place -- and the node says so: on its
//!   console and to every screen that asks. It blocks nothing: whoever has
//!   the words can pay from a node of their own, so a stop here would
//!   hinder only the owner.
//!
//! Kept in a file beside the wallet, `<wallet>.paygate.json`, read and
//! written on every step rather than held in memory. Two processes can
//! sign for one wallet file -- the app's node and a `wallet send` in a
//! terminal -- and each has to see what the other is doing.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use depan_core::Transaction;
use depan_crypto::Address;
use serde::{Deserialize, Serialize};
use tokio::sync::Notify;
use tokio::time::timeout;

use crate::light::{PaymentResult, BLOCK_WAIT};
use crate::protocol::SentPayment;

/// How long a screen keeps showing a payment this wallet never signed: a
/// week, so someone who opens the app only now and then still sees it.
pub const NOTICE_SECS: u64 = 7 * 24 * 3600;

/// A payment still marked as on its way after this long was left by a
/// process that stopped halfway: [`crate::LightWallet::pay`] gives up well
/// before.
const STALE_SECS: u64 = BLOCK_WAIT.as_secs() + 120;

/// How often a waiting payment looks again, for the case where the one
/// ahead of it belongs to another process, whose end nothing here hears.
const WAIT_POLL: Duration = Duration::from_secs(5);

/// How many rounds a check looks back past what it already checked, so a
/// block that was replaced after the last look is seen again.
const RECHECK_ROUNDS: u64 = 120;

/// Signed payments remembered. Only the ones that can still show up in a
/// check matter, and a wallet pays at most once a round.
const KEEP_SIGNED: usize = 2000;

/// Foreign payments remembered, so one is reported once.
const KEEP_FOREIGN: usize = 200;

/// Where a payment comes from, as the person reads it.
pub mod source {
    /// The local API: the desktop app and the browser wallet.
    pub const APP: &str = "this computer's app";
    /// `depan-node wallet send`.
    pub const TERMINAL: &str = "the wallet command in a terminal";
    /// The `send` command in a running node's console.
    pub const CONSOLE: &str = "the node console";
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
struct State {
    /// Payments from rounds before this are not checked: they were made
    /// before this wallet kept a list.
    watch_from_round: u64,
    checked_to_round: u64,
    #[serde(default)]
    signed: Vec<Signed>,
    #[serde(default)]
    pending: Option<Pending>,
    #[serde(default)]
    last: Option<Finished>,
    /// The latest payment this wallet never signed.
    #[serde(default)]
    notice: Option<Foreign>,
    #[serde(default)]
    foreign: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
struct Signed {
    transaction: String,
    nonce: u64,
    source: String,
    at: u64,
}

/// The payment on its way.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Pending {
    pub source: String,
    pub to: String,
    pub amount: u64,
    /// Unix seconds.
    pub since: u64,
    /// Filled in once it is signed.
    pub transaction: Option<String>,
    ticket: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
struct Finished {
    ticket: u64,
    outcome: Outcome,
}

/// What became of a payment that went through the gate.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    InBlock,
    Refused,
    Dropped,
    Unknown,
    /// It stopped before an answer: an error, or nothing was sent at all.
    Failed,
}

impl From<PaymentResult> for Outcome {
    fn from(result: PaymentResult) -> Self {
        match result {
            PaymentResult::InBlock => Outcome::InBlock,
            PaymentResult::Refused => Outcome::Refused,
            PaymentResult::Dropped => Outcome::Dropped,
            PaymentResult::Unknown => Outcome::Unknown,
        }
    }
}

/// A payment from this address that this wallet never signed.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Foreign {
    /// When this wallet saw it, unix seconds.
    pub seen: u64,
    pub transaction: String,
    pub to: String,
    pub amount: u64,
    pub round: u64,
}

impl std::fmt::Display for Foreign {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "a payment of {} to {} (transaction {}, round {}) was made from this address, but not by this \
             wallet. Someone else has its 24 words. If that was not you, make a new wallet and move the \
             balance to it now",
            crate::amount::coins(self.amount),
            self.to,
            self.transaction,
            self.round
        )
    }
}

/// Why a payment may not start.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// Another place is paying right now.
    Busy(Pending),
    /// A payment from this place is already waiting for the one ahead.
    QueueFull,
    /// The payment this one waited for did not get into a block, so this
    /// one is not sent on its own: the person decides again.
    PreviousNotPaid(Outcome),
    /// The gate's file could not be read or written. Nothing is signed
    /// without it.
    File(String),
}

impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Refusal::Busy(pending) => write!(
                f,
                "not sent: a payment of {} from {} is already on its way. A second one can start once that \
                 one is in a block",
                crate::amount::coins(pending.amount),
                pending.source
            ),
            Refusal::QueueFull => write!(
                f,
                "not sent: one payment is on its way and another is already waiting for it. Try again once \
                 the first is in a block"
            ),
            Refusal::PreviousNotPaid(outcome) => write!(
                f,
                "not sent: the payment this one waited for was not paid ({}). Check the balance and send \
                 this one again if it is still wanted",
                match outcome {
                    Outcome::Refused => "the nodes refused it",
                    Outcome::Dropped => "no block carried it",
                    Outcome::Unknown => "no node answered",
                    Outcome::Failed | Outcome::InBlock => "it stopped with an error",
                }
            ),
            Refusal::File(e) => write!(f, "not sent: the payment gate's file: {e}"),
        }
    }
}

/// What the gate is doing now, for a screen.
#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct Status {
    /// A payment this wallet never signed, seen in the last [`NOTICE_SECS`].
    pub foreign: Option<ForeignView>,
    pub pending: Option<PendingView>,
}

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct ForeignView {
    pub seen: u64,
    pub transaction: String,
    pub to: String,
    pub amount: String,
    pub round: u64,
    pub message: String,
}

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct PendingView {
    pub source: String,
    pub to: String,
    pub amount: String,
    pub since: u64,
}

/// The gate of one wallet. See the module documentation.
pub struct PayGate {
    path: PathBuf,
    /// Between this process's own steps. Other processes are seen through
    /// the file.
    lock: Mutex<()>,
    /// Whether a payment from this process is waiting already.
    waiting: AtomicBool,
    finished: Notify,
}

impl PayGate {
    /// The gate file of the wallet at `wallet`: `wallet.paygate.json` beside
    /// `wallet.txt`.
    pub fn path_for(wallet: &Path) -> PathBuf {
        let stem = wallet
            .file_stem()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_else(|| "wallet".into());
        wallet.with_file_name(format!("{stem}.paygate.json"))
    }

    /// Open the gate at `path`, starting a new one if there is none. A new
    /// one checks payments from `now_round` on: what came before was made
    /// before this wallet kept a list, and cannot be told apart.
    pub fn open(path: PathBuf, now_round: u64) -> Result<Self, String> {
        let gate = PayGate {
            path,
            lock: Mutex::new(()),
            waiting: AtomicBool::new(false),
            finished: Notify::new(),
        };
        if !gate.path.exists() {
            gate.save(&State {
                watch_from_round: now_round,
                checked_to_round: now_round,
                ..State::default()
            })?;
        } else {
            gate.load()?;
        }
        Ok(gate)
    }

    /// Ask to pay `amount` to `to` from `source`. Waits while a payment from
    /// the same source is ahead, at most until that one is done.
    pub async fn admit(&self, source: &str, to: Address, amount: u64) -> Result<Ticket<'_>, Refusal> {
        let mut ahead = match self.try_admit(source, to, amount, now_unix())? {
            Admission::Granted(ticket) => return Ok(ticket),
            Admission::Behind(ticket) => ticket,
        };
        if self.waiting.swap(true, Ordering::SeqCst) {
            return Err(Refusal::QueueFull);
        }
        let _slot = WaitSlot(&self.waiting);
        loop {
            let _ = timeout(WAIT_POLL, self.finished.notified()).await;
            let state = self.locked_load().map_err(Refusal::File)?;
            if state.pending.as_ref().is_some_and(|p| p.ticket == ahead && !is_stale(p, now_unix())) {
                continue;
            }
            if let Some(last) = state.last.filter(|l| l.ticket == ahead) {
                if last.outcome != Outcome::InBlock {
                    return Err(Refusal::PreviousNotPaid(last.outcome));
                }
            }
            match self.try_admit(source, to, amount, now_unix())? {
                Admission::Granted(ticket) => return Ok(ticket),
                Admission::Behind(next) => ahead = next,
            }
        }
    }

    fn try_admit(&self, source: &str, to: Address, amount: u64, now: u64) -> Result<Admission<'_>, Refusal> {
        let _guard = self.lock.lock().unwrap_or_else(|e| e.into_inner());
        let mut state = self.load().map_err(Refusal::File)?;
        if let Some(pending) = state.pending.as_ref().filter(|p| !is_stale(p, now)) {
            if pending.source == source {
                return Ok(Admission::Behind(pending.ticket));
            }
            return Err(Refusal::Busy(pending.clone()));
        }
        let ticket = u64::from_le_bytes(depan_crypto::random_bytes32()[..8].try_into().expect("8 bytes"));
        state.pending = Some(Pending {
            source: source.to_string(),
            to: to.to_string(),
            amount,
            since: now,
            transaction: None,
            ticket,
        });
        self.save(&state).map_err(Refusal::File)?;
        Ok(Admission::Granted(Ticket { gate: self, id: ticket, done: false }))
    }

    /// Compare what the chain says this address paid with what this wallet
    /// signed. `sent` is what a node answered for rounds from
    /// [`Self::check_from_round`]; `now_round` is the round it was asked in.
    /// Returns the payment if this check found a new one.
    pub fn check(&self, sent: &[SentPayment], now_round: u64) -> Result<Option<Foreign>, String> {
        self.check_at(sent, now_round, now_unix())
    }

    fn check_at(&self, sent: &[SentPayment], now_round: u64, now: u64) -> Result<Option<Foreign>, String> {
        let _guard = self.lock.lock().unwrap_or_else(|e| e.into_inner());
        let mut state = self.load()?;
        let before = state.clone();
        let mut found = None;
        for payment in sent {
            if payment.round < state.watch_from_round {
                continue;
            }
            let hash = payment.transaction.to_string();
            if state.signed.iter().any(|s| s.transaction == hash) || state.foreign.contains(&hash) {
                continue;
            }
            state.foreign.push(hash.clone());
            let foreign = Foreign {
                seen: now,
                transaction: hash,
                to: payment.to.to_string(),
                amount: payment.amount,
                round: payment.round,
            };
            state.notice = Some(foreign.clone());
            found = Some(foreign);
        }
        trim(&mut state.foreign, KEEP_FOREIGN);
        state.checked_to_round = state.checked_to_round.max(now_round);
        if state != before {
            self.save(&state)?;
        }
        Ok(found)
    }

    /// The first round the next [`Self::check`] should ask about.
    pub fn check_from_round(&self) -> Result<u64, String> {
        let state = self.locked_load()?;
        Ok(state.checked_to_round.saturating_sub(RECHECK_ROUNDS).max(state.watch_from_round))
    }

    pub fn status(&self) -> Result<Status, String> {
        let state = self.locked_load()?;
        let now = now_unix();
        Ok(Status {
            foreign: state.notice.filter(|s| now.saturating_sub(s.seen) < NOTICE_SECS).map(|s| ForeignView {
                message: s.to_string(),
                seen: s.seen,
                transaction: s.transaction,
                to: s.to,
                amount: crate::amount::coins(s.amount),
                round: s.round,
            }),
            pending: state.pending.filter(|p| !is_stale(p, now)).map(|p| PendingView {
                source: p.source,
                to: p.to,
                amount: crate::amount::coins(p.amount),
                since: p.since,
            }),
        })
    }

    fn locked_load(&self) -> Result<State, String> {
        let _guard = self.lock.lock().unwrap_or_else(|e| e.into_inner());
        self.load()
    }

    fn load(&self) -> Result<State, String> {
        let text = crate::files::read_text(&self.path).map_err(|e| format!("reading {}: {e}", self.path.display()))?;
        serde_json::from_str(&text).map_err(|e| format!("reading {}: {e}", self.path.display()))
    }

    /// Through a file beside it and a rename, so a crash halfway never
    /// leaves half a list -- which would make this wallet's own payments
    /// look foreign.
    fn save(&self, state: &State) -> Result<(), String> {
        let text = serde_json::to_vec_pretty(state).map_err(|e| e.to_string())?;
        let mut temporary = self.path.clone().into_os_string();
        temporary.push(".tmp");
        let temporary = PathBuf::from(temporary);
        std::fs::write(&temporary, text).map_err(|e| format!("writing {}: {e}", temporary.display()))?;
        std::fs::rename(&temporary, &self.path).map_err(|e| format!("writing {}: {e}", self.path.display()))
    }

    fn update(&self, change: impl FnOnce(&mut State)) -> Result<(), String> {
        let _guard = self.lock.lock().unwrap_or_else(|e| e.into_inner());
        let mut state = self.load()?;
        change(&mut state);
        self.save(&state)
    }
}

enum Admission<'a> {
    Granted(Ticket<'a>),
    Behind(u64),
}

struct WaitSlot<'a>(&'a AtomicBool);

impl Drop for WaitSlot<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::SeqCst);
    }
}

/// Leave to pay, held for the length of one payment. Dropped without
/// [`Ticket::finish`], it counts as [`Outcome::Failed`].
pub struct Ticket<'a> {
    gate: &'a PayGate,
    id: u64,
    done: bool,
}

impl Ticket<'_> {
    /// Write the signed payment down. Call this **before** it is sent: a
    /// payment that reached the network but not this list would later look
    /// like someone else's.
    pub fn signed(&self, tx: &Transaction, source: &str) -> Result<(), String> {
        let id = self.id;
        let hash = tx.hash().to_string();
        self.gate.update(|state| {
            if let Some(pending) = state.pending.as_mut().filter(|p| p.ticket == id) {
                pending.transaction = Some(hash.clone());
            }
            state.signed.push(Signed {
                transaction: hash,
                nonce: tx.body.nonce,
                source: source.to_string(),
                at: now_unix(),
            });
            trim(&mut state.signed, KEEP_SIGNED);
        })
    }

    pub fn finish(mut self, outcome: Outcome) {
        self.close(outcome);
    }

    /// Let go of this ticket without ending it, for a caller that ends it
    /// from another task under the same id.
    fn forget(mut self) {
        self.done = true;
    }

    fn close(&mut self, outcome: Outcome) {
        if self.done {
            return;
        }
        self.done = true;
        let id = self.id;
        // A ticket that cannot write its end leaves the payment marked as on
        // its way until it is stale: slower, never unsafe.
        let _ = self.gate.update(|state| {
            if state.pending.as_ref().is_some_and(|p| p.ticket == id) {
                state.pending = None;
            }
            state.last = Some(Finished { ticket: id, outcome });
        });
        self.gate.finished.notify_waiters();
    }
}

impl Drop for Ticket<'_> {
    fn drop(&mut self) {
        self.close(Outcome::Failed);
    }
}

/// Why [`pay`] did not end in a result.
#[derive(Debug)]
pub enum PayError {
    Gate(Refusal),
    Network(crate::NetworkError),
}

impl std::fmt::Display for PayError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PayError::Gate(refusal) => refusal.fmt(f),
            PayError::Network(e) => write!(f, "the payment did not go through: {e}"),
        }
    }
}

impl std::error::Error for PayError {}

/// Look for payments this wallet never signed: ask a node what this address
/// paid since the last look, and compare. Returns a payment it never signed,
/// if this look found a new one. A node that does not answer is not an
/// error: the next look covers the same rounds.
pub async fn check(light: &crate::LightWallet, gate: &PayGate, now_round: u64) -> Result<Option<Foreign>, String> {
    let since = gate.check_from_round()?;
    match light.fetch_sent_payments(since).await {
        Ok((sent, _)) => gate.check(&sent, now_round),
        Err(_) => Ok(None),
    }
}

/// Pay through the gate: look for foreign payments, wait for or refuse on
/// account of another payment, sign, write it down, send, and wait for a
/// block -- every payment of a wallet goes this way.
pub async fn pay(
    light: &crate::LightWallet,
    gate: &PayGate,
    source: &str,
    now_round: u64,
    to: Address,
    amount: u64,
    reference: depan_core::PaymentReference,
) -> Result<PaymentResult, PayError> {
    check(light, gate, now_round).await.map_err(|e| PayError::Gate(Refusal::File(e)))?;
    let ticket = gate.admit(source, to, amount).await.map_err(PayError::Gate)?;
    let (tx, nonce) = light.prepare_payment(to, amount, reference).await.map_err(PayError::Network)?;
    ticket.signed(&tx, source).map_err(|e| PayError::Gate(Refusal::File(e)))?;
    let result = light.pay_prepared(tx, nonce).await;
    ticket.finish(result.into());
    Ok(result)
}

/// How often [`watch_node`] looks.
const NODE_WATCH: Duration = Duration::from_secs(30);

/// Keep looking, for as long as the node runs, for payments from its
/// address that this wallet did not sign. From the node's own chain, so a
/// node with no app open -- a NAS, a server -- reports it too.
pub async fn watch_node(node: std::sync::Arc<crate::Node>, gate: std::sync::Arc<PayGate>) {
    let address = node.address();
    loop {
        if let Ok(since) = gate.check_from_round() {
            let (sent, _) = node.payments_from(address, since).await;
            if let Ok(Some(foreign)) = gate.check(&sent, node.current_round()) {
                eprintln!("\nWARNING: {foreign}");
            }
        }
        tokio::time::sleep(NODE_WATCH).await;
    }
}

/// A payment from the node console, through the gate. Not waited for: the
/// console says what the nodes answered and goes on. The ticket is held in
/// the background until the payment is in a block or the nodes let go of
/// it, so nothing else pays in between.
pub async fn send_from_console(
    node: &std::sync::Arc<crate::Node>,
    gate: &std::sync::Arc<PayGate>,
    to: Address,
    amount: u64,
) -> Result<depan_consensus::ConsensusOutcome, PayError> {
    let ticket = gate.admit(source::CONSOLE, to, amount).await.map_err(PayError::Gate)?;
    let tx = node
        .sign_payment(to, amount, depan_core::PaymentReference::NONE)
        .await
        .map_err(PayError::Network)?;
    ticket.signed(&tx, source::CONSOLE).map_err(|e| PayError::Gate(Refusal::File(e)))?;
    let nonce = tx.body.nonce;
    let id = ticket.id;
    ticket.forget();
    let outcome = node.submit_transaction(tx).await;
    let refused_by_all = matches!(outcome, depan_consensus::ConsensusOutcome::Rejected { approvals: 0, .. });
    let (node, gate) = (std::sync::Arc::clone(node), std::sync::Arc::clone(gate));
    tokio::spawn(async move {
        let ticket = Ticket { gate: &gate, id, done: false };
        if refused_by_all {
            ticket.finish(Outcome::Refused);
            return;
        }
        let deadline = tokio::time::Instant::now() + BLOCK_WAIT;
        loop {
            if node.next_nonce(&node.address()).await > nonce {
                ticket.finish(Outcome::InBlock);
                return;
            }
            if tokio::time::Instant::now() >= deadline {
                ticket.finish(Outcome::Dropped);
                return;
            }
            tokio::time::sleep(Duration::from_secs(5)).await;
        }
    });
    Ok(outcome)
}

/// The round now, for a process that holds no chain to read it off.
pub fn round_now(genesis_time: u64) -> u64 {
    now_unix().saturating_sub(genesis_time) / depan_core::ROUND_DURATION_SECS
}

fn is_stale(pending: &Pending, now: u64) -> bool {
    now.saturating_sub(pending.since) > STALE_SECS
}

fn trim<T>(list: &mut Vec<T>, keep: usize) {
    if list.len() > keep {
        list.drain(..list.len() - keep);
    }
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock is set before 1970")
        .as_secs()
}

#[cfg(test)]
mod tests {
    use super::*;
    use depan_core::{ChainId, PaymentReference};
    use depan_crypto::KeyPair;

    fn gate(name: &str) -> PayGate {
        let path = std::env::temp_dir().join(format!("depan-paygate-{name}-{}.json", std::process::id()));
        let _ = std::fs::remove_file(&path);
        PayGate::open(path, 100).unwrap()
    }

    fn to() -> Address {
        KeyPair::from_seed(&[9u8; 32]).address()
    }

    fn payment(key: &KeyPair, nonce: u64) -> Transaction {
        Transaction::new_signed(key, ChainId(1), nonce, to(), 5, 1_800_000_000).unwrap()
    }

    fn on_chain(tx: &Transaction, round: u64) -> SentPayment {
        SentPayment {
            round,
            depth: 1,
            transaction: tx.hash(),
            to: Address(tx.body.to),
            amount: tx.body.amount,
            fee: tx.body.fee,
            reference: PaymentReference::NONE,
        }
    }

    #[tokio::test]
    async fn another_place_is_refused_while_a_payment_is_on_its_way() {
        let gate = gate("busy");
        let first = gate.admit(source::APP, to(), 10).await.unwrap();
        match gate.admit(source::TERMINAL, to(), 20).await {
            Err(Refusal::Busy(pending)) => {
                assert_eq!(pending.source, source::APP);
                assert_eq!(pending.amount, 10);
            }
            other => panic!("expected busy, got {:?}", other.map(|_| ())),
        }
        first.finish(Outcome::InBlock);
        assert!(gate.admit(source::TERMINAL, to(), 20).await.is_ok(), "free again once the first is in a block");
    }

    #[tokio::test]
    async fn the_same_place_waits_for_the_block_and_a_third_is_refused() {
        let gate = std::sync::Arc::new(gate("queue"));
        let first = gate.admit(source::APP, to(), 10).await.unwrap();
        let waiting = {
            let gate = std::sync::Arc::clone(&gate);
            tokio::spawn(async move { gate.admit(source::APP, to(), 20).await.map(|t| t.finish(Outcome::InBlock)) })
        };
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(matches!(gate.admit(source::APP, to(), 30).await, Err(Refusal::QueueFull)));
        first.finish(Outcome::InBlock);
        waiting.await.unwrap().expect("the waiting payment goes once the first is in a block");
    }

    #[tokio::test]
    async fn a_waiting_payment_is_not_sent_after_the_first_failed() {
        let gate = std::sync::Arc::new(gate("failed"));
        let first = gate.admit(source::APP, to(), 10).await.unwrap();
        let waiting = {
            let gate = std::sync::Arc::clone(&gate);
            tokio::spawn(async move { gate.admit(source::APP, to(), 20).await.map(|_| ()) })
        };
        tokio::time::sleep(Duration::from_millis(50)).await;
        first.finish(Outcome::Dropped);
        assert_eq!(waiting.await.unwrap(), Err(Refusal::PreviousNotPaid(Outcome::Dropped)));
    }

    #[tokio::test]
    async fn a_ticket_dropped_halfway_frees_the_gate() {
        let gate = gate("dropped");
        drop(gate.admit(source::APP, to(), 10).await.unwrap());
        assert!(gate.admit(source::TERMINAL, to(), 10).await.is_ok());
    }

    #[tokio::test]
    async fn a_payment_signed_elsewhere_is_reported_and_blocks_nothing() {
        let gate = gate("foreign");
        let key = KeyPair::from_seed(&[1u8; 32]);
        let own = payment(&key, 0);
        let ticket = gate.admit(source::APP, to(), 5).await.unwrap();
        ticket.signed(&own, source::APP).unwrap();
        ticket.finish(Outcome::InBlock);
        assert_eq!(gate.check(&[on_chain(&own, 101)], 102).unwrap(), None);

        let elsewhere = payment(&key, 1);
        let foreign = gate.check(&[on_chain(&own, 101), on_chain(&elsewhere, 103)], 104).unwrap().expect("reported");
        assert_eq!(foreign.transaction, elsewhere.hash().to_string());
        assert_eq!(gate.status().unwrap().foreign.unwrap().transaction, foreign.transaction);
        assert_eq!(gate.check(&[on_chain(&elsewhere, 103)], 105).unwrap(), None, "reported once");

        assert!(gate.admit(source::APP, to(), 1).await.is_ok(), "this wallet can still pay");
    }

    #[test]
    fn payments_from_before_the_list_was_kept_are_not_foreign() {
        let gate = gate("before");
        let old = payment(&KeyPair::from_seed(&[2u8; 32]), 0);
        assert_eq!(gate.check(&[on_chain(&old, 99)], 101).unwrap(), None);
    }

    #[tokio::test]
    async fn the_notice_survives_reopening_and_fades_after_a_week() {
        let path = std::env::temp_dir().join(format!("depan-paygate-reopen-{}.json", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let gate = PayGate::open(path.clone(), 100).unwrap();
        let elsewhere = payment(&KeyPair::from_seed(&[3u8; 32]), 0);
        gate.check_at(&[on_chain(&elsewhere, 101)], 101, now_unix()).unwrap().unwrap();
        drop(gate);

        let reopened = PayGate::open(path.clone(), 200).unwrap();
        assert!(reopened.status().unwrap().foreign.is_some());
        drop(reopened);

        let old = payment(&KeyPair::from_seed(&[4u8; 32]), 0);
        let _ = std::fs::remove_file(&path);
        let gate = PayGate::open(path, 100).unwrap();
        gate.check_at(&[on_chain(&old, 101)], 101, now_unix() - NOTICE_SECS).unwrap().unwrap();
        assert!(gate.status().unwrap().foreign.is_none());
    }

    #[tokio::test]
    async fn a_payment_left_by_a_stopped_process_does_not_block_forever() {
        let gate = gate("stale");
        let ticket = gate.admit(source::TERMINAL, to(), 10).await.unwrap();
        std::mem::forget(ticket);
        let later = now_unix() + STALE_SECS + 1;
        assert!(matches!(gate.try_admit(source::APP, to(), 1, later), Ok(Admission::Granted(_))));
    }

    #[test]
    fn the_file_sits_beside_the_wallet() {
        assert_eq!(PayGate::path_for(Path::new("/x/wallet.txt")), Path::new("/x/wallet.paygate.json"));    }
}
