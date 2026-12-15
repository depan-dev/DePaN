//! What an address earned without anybody paying it: mining, fee shares, what
//! unlocked of a genesis allocation, and the airdrop.
//!
//! None of it is a transaction, so no block says "this address got this much".
//! Working it out again later takes the list of nodes as it stood at that block,
//! which a node no longer has. So a node writes it down as it commits, the one
//! moment everything needed is in hand.
//!
//! This is a record for people, not part of consensus. Nothing is derived from
//! it, and two nodes that know a different amount of it still agree on every
//! balance.

use std::collections::{HashMap, VecDeque};

use depan_core::COMMITTEE_INTERVAL_ROUNDS;
use depan_crypto::{Address, Hash256};
use serde::{Deserialize, Serialize};

/// How many hours with earnings a node keeps per address: thirty days of
/// earning every hour. The chain doesn't need this record, so it has no claim
/// on a node's memory beyond what a person would look back at.
const MAX_HOURS_PER_ADDRESS: usize = 30 * 24;

/// `known_from` before the first block after a restart that found no record.
const NOT_YET_KNOWN: u64 = u64::MAX;

/// What an address earned in one hour.
///
/// The hour is the one the block was in. Mining in it pays for the hour before:
/// the first block with a payment in an hour pays out the previous one.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct Earning {
    /// Which hour since genesis, counted from zero.
    pub interval: u64,
    pub mining: u64,
    pub fees: u64,
    pub vesting: u64,
    #[serde(default)]
    pub airdrop: u64,
}

/// Which kind of earning an amount is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum EarningKind {
    Mining,
    Fees,
    Vesting,
    Airdrop,
}

impl Earning {
    fn amount_mut(&mut self, kind: EarningKind) -> &mut u64 {
        match kind {
            EarningKind::Mining => &mut self.mining,
            EarningKind::Fees => &mut self.fees,
            EarningKind::Vesting => &mut self.vesting,
            EarningKind::Airdrop => &mut self.airdrop,
        }
    }

    fn is_empty(&self) -> bool {
        self.mining == 0 && self.fees == 0 && self.vesting == 0 && self.airdrop == 0
    }
}

/// [`EarningsBook`] as it goes to disk, next to the ledger snapshot.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct EarningsRecord {
    /// The ledger snapshot this goes with: see [`crate::storage::LedgerSnapshot`].
    pub height: usize,
    pub tip: Option<Hash256>,
    pub known_from: u64,
    /// Pairs rather than a map, for the reason given at
    /// [`crate::storage::LedgerSnapshot::uptime_scores`].
    pub earnings: Vec<(Address, Vec<Earning>)>,
}

/// Per address, what it earned, by the hour.
#[derive(Debug, Default)]
pub(crate) struct EarningsBook {
    /// The first round this book can speak for.
    known_from: u64,
    by_address: HashMap<Address, VecDeque<Earning>>,
}

impl EarningsBook {
    /// A book for a node that starts from a ledger snapshot but has no record of
    /// what was earned before it. It knows from the next block on.
    pub(crate) fn from_next_block() -> Self {
        Self {
            known_from: NOT_YET_KNOWN,
            by_address: HashMap::new(),
        }
    }

    pub(crate) fn from_record(record: EarningsRecord) -> Self {
        Self {
            known_from: record.known_from,
            by_address: record.earnings.into_iter().map(|(address, hours)| (address, hours.into())).collect(),
        }
    }

    pub(crate) fn to_record(&self, height: usize, tip: Option<Hash256>) -> EarningsRecord {
        let mut earnings: Vec<(Address, Vec<Earning>)> = self
            .by_address
            .iter()
            .map(|(address, hours)| (*address, hours.iter().cloned().collect()))
            .collect();
        earnings.sort_unstable_by_key(|(address, _)| *address);
        EarningsRecord {
            height,
            tip,
            known_from: self.known_from,
            earnings,
        }
    }

    /// A block at `round` is being committed.
    pub(crate) fn saw_block(&mut self, round: u64) {
        if self.known_from == NOT_YET_KNOWN {
            self.known_from = round;
        }
    }

    pub(crate) fn record(&mut self, address: Address, round: u64, kind: EarningKind, amount: u64) {
        let interval = round / COMMITTEE_INTERVAL_ROUNDS;
        let hours = self.by_address.entry(address).or_default();
        if hours.back().is_none_or(|last| last.interval != interval) {
            hours.push_back(Earning {
                interval,
                ..Earning::default()
            });
            if hours.len() > MAX_HOURS_PER_ADDRESS {
                hours.pop_front();
            }
        }
        if let Some(last) = hours.back_mut() {
            let total = last.amount_mut(kind);
            *total = total.saturating_add(amount);
        }
    }

    /// Take back what [`Self::record`] wrote, when its block is replaced. Only a
    /// block near the tip can be, so what it wrote is in the last hour listed.
    pub(crate) fn undo(&mut self, address: Address, round: u64, kind: EarningKind, amount: u64) {
        let interval = round / COMMITTEE_INTERVAL_ROUNDS;
        let Some(hours) = self.by_address.get_mut(&address) else {
            return;
        };
        let Some(last) = hours.back_mut().filter(|last| last.interval == interval) else {
            return;
        };
        let total = last.amount_mut(kind);
        *total = total.saturating_sub(amount);
        if last.is_empty() {
            hours.pop_back();
        }
        if hours.is_empty() {
            self.by_address.remove(&address);
        }
    }

    /// What `address` earned in the hours that reach `since_round` or later,
    /// oldest first, and whether that is all of it.
    pub(crate) fn of(&self, address: &Address, since_round: u64) -> (Vec<Earning>, bool) {
        let empty = VecDeque::new();
        let hours = self.by_address.get(address).unwrap_or(&empty);
        let wanted: Vec<Earning> = hours
            .iter()
            .filter(|hour| (hour.interval + 1).saturating_mul(COMMITTEE_INTERVAL_ROUNDS) > since_round)
            .cloned()
            .collect();
        let dropped_some = hours.len() >= MAX_HOURS_PER_ADDRESS
            && hours.front().is_some_and(|first| first.interval.saturating_mul(COMMITTEE_INTERVAL_ROUNDS) > since_round);
        (wanted, self.known_from <= since_round && !dropped_some)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use depan_crypto::KeyPair;

    const HOUR: u64 = COMMITTEE_INTERVAL_ROUNDS;

    #[test]
    fn amounts_add_up_per_hour_and_per_kind() {
        let mut book = EarningsBook::default();
        let a = KeyPair::generate().address();
        book.record(a, HOUR, EarningKind::Mining, 100);
        book.record(a, HOUR + 5, EarningKind::Fees, 2);
        book.record(a, HOUR + 6, EarningKind::Fees, 3);
        book.record(a, 2 * HOUR, EarningKind::Vesting, 7);

        let (hours, complete) = book.of(&a, 0);
        assert!(complete);
        assert_eq!(hours.len(), 2);
        assert_eq!((hours[0].interval, hours[0].mining, hours[0].fees, hours[0].vesting), (1, 100, 5, 0));
        assert_eq!((hours[1].interval, hours[1].mining, hours[1].fees, hours[1].vesting), (2, 0, 0, 7));

        assert_eq!(book.of(&a, 2 * HOUR - 1).0.len(), 2, "that round is in the first hour");
        assert_eq!(book.of(&a, 2 * HOUR).0.len(), 1);
    }

    #[test]
    fn undoing_leaves_what_was_there_before() {
        let mut book = EarningsBook::default();
        let a = KeyPair::generate().address();
        book.record(a, HOUR, EarningKind::Fees, 2);
        book.record(a, HOUR + 1, EarningKind::Fees, 3);
        book.record(a, 2 * HOUR, EarningKind::Mining, 9);

        book.undo(a, 2 * HOUR, EarningKind::Mining, 9);
        assert_eq!(book.of(&a, 0).0.len(), 1, "an hour with nothing left in it is gone");
        book.undo(a, HOUR + 1, EarningKind::Fees, 3);
        assert_eq!(book.of(&a, 0).0[0].fees, 2);
        book.undo(a, HOUR, EarningKind::Fees, 2);
        assert!(book.of(&a, 0).0.is_empty());
    }

    #[test]
    fn it_says_when_it_cannot_speak_for_the_rounds_asked_about() {
        let a = KeyPair::generate().address();
        let mut book = EarningsBook::from_next_block();
        assert!(!book.of(&a, 0).1, "nothing is known yet");
        book.saw_block(500);
        book.saw_block(501);
        assert!(!book.of(&a, 499).1);
        assert!(book.of(&a, 500).1);
    }

    #[test]
    fn old_hours_make_way_and_the_answer_says_so() {
        let mut book = EarningsBook::default();
        let a = KeyPair::generate().address();
        let hours = MAX_HOURS_PER_ADDRESS as u64 + 10;
        for hour in 0..hours {
            book.record(a, hour * HOUR, EarningKind::Fees, 1);
        }
        let (kept, complete) = book.of(&a, 0);
        assert_eq!(kept.len(), MAX_HOURS_PER_ADDRESS);
        assert_eq!(kept[0].interval, 10);
        assert!(!complete);
        assert!(book.of(&a, 10 * HOUR).1, "from there on it is complete");
    }

    #[test]
    fn a_record_comes_back_as_the_same_book() {
        let mut book = EarningsBook::default();
        let a = KeyPair::generate().address();
        book.record(a, HOUR, EarningKind::Mining, 100);
        let json = serde_json::to_vec(&book.to_record(4, None)).unwrap();
        let back = EarningsBook::from_record(serde_json::from_slice(&json).unwrap());
        assert_eq!(back.of(&a, 0), book.of(&a, 0));
    }
}
