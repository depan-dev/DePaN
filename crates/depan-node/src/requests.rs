//! What a payee is still waiting to be paid for.
//!
//! A payment request is the payee's own business and nothing the network
//! knows about: the chain carries only the opaque token (see
//! [`depan_core::PaymentReference`]). What the token is *for*, and what
//! it is *worth*, live here, beside the wallet that issued it.
//!
//! That split is deliberate. Putting the expected amount on the chain
//! would tell everyone what every shop is charging and for what, and it
//! would not even help: the payer is the one who signs the amount, so
//! nothing the request says can bind them. Checking what arrived
//! against what was asked is the payee's job, and this is what lets it
//! do that automatically instead of by eye.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::NetworkError;

/// One request this wallet issued and has not written off.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct OpenRequest {
    /// The token handed to whoever is paying, in its text form.
    pub reference: String,
    /// What was asked for, in smallest units. Zero for a request with
    /// no fixed amount -- a donation, a top-up of whatever the payer
    /// feels like -- which can be recorded but never "settled".
    pub expected: u64,
    /// Whatever the payee wants to recognise it by: an order number, a
    /// customer, a date. Never leaves this machine.
    #[serde(default)]
    pub note: String,
    /// The round this was issued in, so a stale request can be told
    /// from a fresh one.
    pub issued_round: u64,
    /// Every payment seen against this reference so far.
    ///
    /// Kept rather than recomputed, and this is the point of the book
    /// existing at all. A node answers questions about a *range* of
    /// recent rounds, so what has been paid towards an order is not
    /// something that can be re-derived later: ask tomorrow and the
    /// first instalment has scrolled out of reach. A payee that summed
    /// only what one answer contained would watch a fully paid order
    /// turn back into a half-paid one, which is the exact mistake this
    /// whole feature exists to prevent.
    #[serde(default)]
    pub seen: Vec<SeenPayment>,
}

/// A payment this wallet has already counted towards a request.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct SeenPayment {
    /// The transaction hash, in its text form -- what makes counting
    /// the same payment twice impossible across polls.
    pub transaction: String,
    pub amount: u64,
    pub round: u64,
    /// How deep it was when last seen. Only ever increases, so a
    /// payment once confirmed stays confirmed in this record.
    pub depth: u64,
}

impl OpenRequest {
    /// Everything counted towards this request so far.
    pub fn received(&self) -> u64 {
        self.seen.iter().fold(0u64, |total, p| total.saturating_add(p.amount))
    }
}

/// Every request a wallet has issued, as a file beside it.
///
/// Plain JSON and rewritten whole. There are as many entries as there
/// are unsettled orders, which is a human-scale number; the chain-sized
/// structures in this crate earn their append-only logs, and this does
/// not.
#[derive(Debug, Default, Serialize, Deserialize)]
pub struct RequestBook {
    requests: Vec<OpenRequest>,
}

impl RequestBook {
    /// Where a wallet's requests live: the wallet's own path with
    /// `.requests.json` in place of its extension, so one wallet's book
    /// never collides with another's in a shared directory.
    pub fn path_for(wallet: &Path) -> PathBuf {
        let stem = wallet
            .file_stem()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_else(|| "wallet".into());
        wallet.with_file_name(format!("{stem}.requests.json"))
    }

    /// Load the book, or an empty one if this wallet has never issued a
    /// request.
    pub fn load(path: &Path) -> Result<Self, NetworkError> {
        if !path.exists() {
            return Ok(Self::default());
        }
        let bytes = std::fs::read(path)?;
        Ok(serde_json::from_slice(&bytes)?)
    }

    pub fn save(&self, path: &Path) -> Result<(), NetworkError> {
        std::fs::write(path, serde_json::to_vec_pretty(self)?)?;
        Ok(())
    }

    pub fn is_empty(&self) -> bool {
        self.requests.is_empty()
    }

    pub fn iter(&self) -> impl Iterator<Item = &OpenRequest> {
        self.requests.iter()
    }

    /// Record a newly issued request.
    pub fn add(&mut self, request: OpenRequest) {
        self.requests.push(request);
    }

    /// Forget a request, settled or abandoned. Reports whether it was
    /// there.
    pub fn remove(&mut self, reference: &str) -> bool {
        let before = self.requests.len();
        self.requests.retain(|r| r.reference != reference);
        self.requests.len() != before
    }

    /// Fold what a node has just reported into the book, and report
    /// which payments were new.
    ///
    /// Matching is by reference, and payments against one reference
    /// accumulate rather than replace: paying in instalments is a thing
    /// people do, and two half payments against one order should settle
    /// it between them. A payment already recorded is recognised by its
    /// transaction hash, so polling twice counts it once -- and a
    /// payment whose reference matches no open request is simply not
    /// ours to record, which is the ordinary case for a transfer that
    /// answers nothing.
    ///
    /// Call this before [`Self::settle`], and save the book afterwards.
    pub fn record(&mut self, payments: &[crate::ReceivedPayment]) -> Vec<crate::ReceivedPayment> {
        let mut fresh = Vec::new();
        for payment in payments {
            if payment.reference.is_none() {
                continue;
            }
            let reference = payment.reference.to_string();
            let Some(request) = self.requests.iter_mut().find(|r| r.reference == reference) else {
                continue;
            };
            let transaction = payment.transaction.to_string();
            match request.seen.iter_mut().find(|p| p.transaction == transaction) {
                Some(already) => {
                    // Seen before, but it has settled deeper since.
                    // Depth only ever grows in this record, so an order
                    // once safe to act on never looks unsafe again.
                    already.depth = already.depth.max(payment.depth);
                }
                None => {
                    request.seen.push(SeenPayment {
                        transaction,
                        amount: payment.amount,
                        round: payment.round,
                        depth: payment.depth,
                    });
                    fresh.push(payment.clone());
                }
            }
        }
        fresh
    }

    /// Where each request stands, from what the book has recorded.
    ///
    /// Reads only the book, never a node's answer, which is what makes
    /// it independent of how far back the last question happened to
    /// look.
    pub fn settle(&self, safe_depth: u64) -> Vec<Settlement<'_>> {
        self.requests
            .iter()
            .map(|request| {
                let received = request.received();
                let count = request.seen.len();
                // The shallowest payment decides whether the lot can be
                // relied on: a settled total is only as firm as its
                // newest part.
                let shallowest = request.seen.iter().map(|p| p.depth).min().unwrap_or(0);
                Settlement {
                    request,
                    received,
                    payments: count,
                    confirmed: count > 0 && shallowest >= safe_depth,
                    state: SettlementState::of(request.expected, received, count),
                }
            })
            .collect()
    }

    /// The earliest round any open request was issued in -- how far
    /// back a payee has to ask to be sure of catching a payment it has
    /// not already recorded.
    pub fn earliest_issued_round(&self) -> Option<u64> {
        self.requests.iter().map(|r| r.issued_round).min()
    }
}

/// How far along one request is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SettlementState {
    /// Nothing has arrived carrying this token.
    Open,
    /// Something has, but less than was asked for.
    Short { missing: u64 },
    /// Exactly what was asked for.
    Settled,
    /// More than was asked for, which is the payer's mistake to
    /// resolve and not something to swallow quietly.
    Overpaid { extra: u64 },
    /// Money arrived against a request that named no amount, so there
    /// is nothing to be short of.
    Received,
}

impl SettlementState {
    fn of(expected: u64, received: u64, count: usize) -> Self {
        if count == 0 {
            return SettlementState::Open;
        }
        if expected == 0 {
            return SettlementState::Received;
        }
        match received.cmp(&expected) {
            std::cmp::Ordering::Less => SettlementState::Short {
                missing: expected - received,
            },
            std::cmp::Ordering::Equal => SettlementState::Settled,
            std::cmp::Ordering::Greater => SettlementState::Overpaid {
                extra: received - expected,
            },
        }
    }
}

/// One request and what has become of it.
#[derive(Clone, Debug)]
pub struct Settlement<'a> {
    pub request: &'a OpenRequest,
    /// Everything received against this reference, summed.
    pub received: u64,
    /// How many separate payments made that up.
    pub payments: usize,
    /// Whether every one of them is deep enough to be past the reach of
    /// a reorganization -- see [`crate::ReceivedPayment::depth`].
    pub confirmed: bool,
    pub state: SettlementState,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ReceivedPayment;
    use depan_core::PaymentReference;
    use depan_crypto::{sha256, Address};

    fn request(reference: &PaymentReference, expected: u64) -> OpenRequest {
        OpenRequest {
            reference: reference.to_string(),
            expected,
            note: "order 1".into(),
            issued_round: 0,
            seen: Vec::new(),
        }
    }

    /// `tag` makes each payment a distinct transaction, since it is the
    /// hash that stops one being counted twice.
    fn payment(reference: PaymentReference, amount: u64, depth: u64, tag: u8) -> ReceivedPayment {
        ReceivedPayment {
            round: 1,
            depth,
            transaction: sha256(&[tag]),
            from: Address([1u8; 20]),
            amount,
            reference,
        }
    }

    fn book_with(reference: &PaymentReference, expected: u64) -> RequestBook {
        let mut book = RequestBook::default();
        book.add(request(reference, expected));
        book
    }

    #[test]
    fn a_request_nothing_has_been_paid_towards_is_open() {
        let reference = PaymentReference::generate();
        let book = book_with(&reference, 300);

        let settled = book.settle(3);
        assert_eq!(settled[0].state, SettlementState::Open);
        assert_eq!(settled[0].received, 0);
        assert!(!settled[0].confirmed);
    }

    #[test]
    fn the_exact_amount_settles_it() {
        let reference = PaymentReference::generate();
        let mut book = book_with(&reference, 300);

        let fresh = book.record(&[payment(reference, 300, 5, 1)]);
        assert_eq!(fresh.len(), 1, "newly seen, so worth announcing");
        let settled = book.settle(3);
        assert_eq!(settled[0].state, SettlementState::Settled);
        assert!(settled[0].confirmed, "five blocks deep is past any reorganization");
    }

    #[test]
    fn too_little_says_how_much_is_missing() {
        // The answer a shop needs is not "no" but "how much short",
        // because the customer can still pay the rest.
        let reference = PaymentReference::generate();
        let mut book = book_with(&reference, 300);

        book.record(&[payment(reference, 120, 5, 1)]);
        let settled = book.settle(3);
        assert_eq!(settled[0].state, SettlementState::Short { missing: 180 });
        assert_eq!(settled[0].received, 120);
    }

    #[test]
    fn instalments_add_up() {
        let reference = PaymentReference::generate();
        let mut book = book_with(&reference, 300);

        book.record(&[payment(reference, 120, 9, 1), payment(reference, 180, 7, 2)]);
        let settled = book.settle(3);
        assert_eq!(settled[0].state, SettlementState::Settled);
        assert_eq!(settled[0].payments, 2);
    }

    #[test]
    fn an_instalment_that_has_scrolled_out_of_view_still_counts() {
        // The hole a live run found in the first version of this, and
        // the reason the book keeps what it has seen instead of
        // re-deriving it. A node answers about a range of recent
        // rounds; ask again later and the first instalment is no
        // longer in the answer. Summing only what the latest answer
        // contained turned a fully paid order back into a half-paid
        // one -- the exact mistake this whole feature exists to stop.
        let reference = PaymentReference::generate();
        let mut book = book_with(&reference, 300);

        book.record(&[payment(reference, 120, 2, 1)]);
        // Later: the node's window has moved on and only the second
        // instalment comes back.
        book.record(&[payment(reference, 180, 1, 2)]);

        let settled = book.settle(3);
        assert_eq!(settled[0].received, 300, "both instalments, though never seen together");
        assert_eq!(settled[0].state, SettlementState::Settled);
    }

    #[test]
    fn the_same_payment_seen_twice_is_counted_once() {
        // A payment stays inside the window for many polls.
        let reference = PaymentReference::generate();
        let mut book = book_with(&reference, 300);

        let arrival = payment(reference, 300, 0, 1);
        assert_eq!(book.record(&[arrival.clone()]).len(), 1);
        assert!(book.record(&[arrival]).is_empty(), "nothing new the second time");
        assert_eq!(book.settle(3)[0].received, 300);
    }

    #[test]
    fn a_payment_only_ever_settles_deeper() {
        // Polls see the same payment further from the tip each time,
        // so an order that became safe to act on must not look unsafe
        // again on a later answer.
        let reference = PaymentReference::generate();
        let mut book = book_with(&reference, 300);

        book.record(&[payment(reference, 300, 1, 1)]);
        assert!(!book.settle(3)[0].confirmed);
        book.record(&[payment(reference, 300, 6, 1)]);
        assert!(book.settle(3)[0].confirmed);
        // And a node answering with a staler view cannot undo that.
        book.record(&[payment(reference, 300, 2, 1)]);
        assert!(book.settle(3)[0].confirmed, "depth only grows in this record");
    }

    #[test]
    fn a_total_is_only_as_firm_as_its_newest_part() {
        let reference = PaymentReference::generate();
        let mut book = book_with(&reference, 300);

        book.record(&[payment(reference, 120, 9, 1), payment(reference, 180, 1, 2)]);
        let settled = book.settle(3);
        assert_eq!(settled[0].state, SettlementState::Settled);
        assert!(!settled[0].confirmed, "the newer half can still be rolled back");
    }

    #[test]
    fn overpaying_is_reported_rather_than_swallowed() {
        let reference = PaymentReference::generate();
        let mut book = book_with(&reference, 300);

        book.record(&[payment(reference, 500, 5, 1)]);
        assert_eq!(book.settle(3)[0].state, SettlementState::Overpaid { extra: 200 });
    }

    #[test]
    fn a_request_with_no_amount_cannot_be_short() {
        let reference = PaymentReference::generate();
        let mut book = book_with(&reference, 0);

        book.record(&[payment(reference, 7, 5, 1)]);
        assert_eq!(book.settle(3)[0].state, SettlementState::Received);
    }

    #[test]
    fn payments_against_another_token_do_not_count() {
        // Including the shop's own other orders: a reference settles
        // exactly the request it was issued for.
        let mine = PaymentReference::generate();
        let other = PaymentReference::generate();
        let mut book = book_with(&mine, 300);

        let fresh = book.record(&[payment(other, 300, 5, 1), payment(PaymentReference::NONE, 300, 5, 2)]);
        assert!(fresh.is_empty(), "neither is ours to record");
        assert_eq!(book.settle(3)[0].state, SettlementState::Open);
    }

    #[test]
    fn the_window_to_ask_for_reaches_the_oldest_open_request() {
        // What a payee has to ask a node for, so a payment it has not
        // recorded yet cannot fall between two polls.
        let mut book = RequestBook::default();
        assert_eq!(book.earliest_issued_round(), None);

        let old = PaymentReference::generate();
        let new = PaymentReference::generate();
        book.add(OpenRequest {
            reference: new.to_string(),
            expected: 1,
            note: String::new(),
            issued_round: 900,
            seen: Vec::new(),
        });
        book.add(OpenRequest {
            reference: old.to_string(),
            expected: 1,
            note: String::new(),
            issued_round: 12,
            seen: Vec::new(),
        });
        assert_eq!(book.earliest_issued_round(), Some(12));
    }

    #[test]
    fn a_book_round_trips_through_its_file() {
        let dir = std::env::temp_dir().join(format!("depan-book-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let wallet = dir.join("shop.txt");
        let path = RequestBook::path_for(&wallet);
        assert_eq!(path.file_name().unwrap(), "shop.requests.json");

        assert!(RequestBook::load(&path).unwrap().is_empty(), "nothing issued yet");

        let reference = PaymentReference::generate();
        let mut book = book_with(&reference, 300);
        book.record(&[payment(reference, 120, 4, 1)]);
        book.save(&path).unwrap();

        // What survives a restart is the part that cannot be asked for
        // again: which payments have already been counted.
        let mut reloaded = RequestBook::load(&path).unwrap();
        assert_eq!(reloaded.settle(3)[0].received, 120);
        assert!(
            reloaded.record(&[payment(reference, 120, 4, 1)]).is_empty(),
            "a payment counted before the restart is not counted again after it"
        );

        assert!(reloaded.remove(&reference.to_string()));
        assert!(!reloaded.remove(&reference.to_string()), "gone is gone");
        let _ = std::fs::remove_dir_all(&dir);
    }
}

