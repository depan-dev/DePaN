//! Who may propose a block, beyond being on the committee.
//!
//! Two rules, both worked out from the chain alone so that every node draws
//! up the same order of proposers without asking anyone:
//!
//! - **Reliability.** A member whose turn came and went without its block,
//!   because a later one in the order made the round's block, loses half of
//!   its score; a member whose block made it gains some back. Below
//!   [`PROPOSER_THRESHOLD`] it no longer proposes. It keeps voting and
//!   earning: a proposer is paid no more than any other member. The score
//!   creeps back up by itself, so a member that fixed its connection gets
//!   another turn about a day later, and drops out again at once if it
//!   misses that one too.
//! - **Cooldown.** A member that made a block sits out the next
//!   [`cooldown_blocks`] blocks, so the turns don't all go to the few
//!   fastest machines.
//!
//! Members that either rule leaves out are not dropped from the order but
//! put behind everyone else, so a small committee always has someone whose
//! turn it is.
//!
//! Scores are whole numbers out of [`FULL_SCORE`] rather than floats: every
//! node has to come out at exactly the same value, after a reorganization
//! too.

use std::collections::BTreeMap;

use depan_crypto::Address;
use serde::{Deserialize, Serialize};

/// A member nobody has seen miss a turn.
pub(crate) const FULL_SCORE: u32 = 10_000;

/// Below this a member doesn't propose: half of [`FULL_SCORE`].
pub(crate) const PROPOSER_THRESHOLD: u32 = 5_000;

/// What a block that made it adds to its proposer's score.
const SUCCESS_STEP: u32 = 2_500;

/// How much a score recovers by itself in a day: from just under the
/// threshold back over it.
const RECOVERY_PER_DAY: u64 = 2_500;

const ROUNDS_PER_DAY: u64 = 24 * 60;

/// How many blocks a member sits out after making one: a quarter of the
/// nodes on the list, so on a list of 6 a member never makes two blocks in a
/// row, and on one of 404 it waits 101 blocks.
pub(crate) fn cooldown_blocks(listed: usize) -> u64 {
    (listed / 4) as u64
}

/// Each member's reliability and the last block it made. Derived from the
/// committed blocks, like the ledger.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct ProposerBook {
    /// Score and the round it was last changed in, for every member whose
    /// score isn't simply [`FULL_SCORE`].
    scores: BTreeMap<Address, (u32, u64)>,
    /// The number (counting from 1) of the last block each member made.
    last_proposed: BTreeMap<Address, u64>,
}

/// [`ProposerBook`] as it is written into a ledger snapshot: lists rather
/// than maps, since a JSON object can't have an address as its key.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProposerRecord {
    pub scores: Vec<(Address, u32, u64)>,
    pub last_proposed: Vec<(Address, u64)>,
}

impl ProposerBook {
    /// `address`'s score in `round`, with what it has recovered since it last
    /// changed.
    pub(crate) fn score(&self, address: &Address, round: u64) -> u32 {
        match self.scores.get(address) {
            None => FULL_SCORE,
            Some((score, since)) => {
                let recovered = round.saturating_sub(*since).saturating_mul(RECOVERY_PER_DAY) / ROUNDS_PER_DAY;
                (u64::from(*score) + recovered).min(u64::from(FULL_SCORE)) as u32
            }
        }
    }

    /// Whether `address` may propose in `round` as far as its score goes.
    pub(crate) fn is_reliable(&self, address: &Address, round: u64) -> bool {
        self.score(address, round) >= PROPOSER_THRESHOLD
    }

    /// Whether `address` is still sitting out after its last block, for a
    /// block numbered `next_block`.
    pub(crate) fn is_cooling(&self, address: &Address, next_block: u64, cooldown: u64) -> bool {
        self.last_proposed.get(address).is_some_and(|last| next_block.saturating_sub(*last) <= cooldown)
    }

    pub(crate) fn last_proposed(&self, address: &Address) -> Option<u64> {
        self.last_proposed.get(address).copied()
    }

    /// `address` had its turn in `round` and a later member's block filled it.
    pub(crate) fn missed(&mut self, address: Address, round: u64) {
        let score = self.score(&address, round) / 2;
        self.scores.insert(address, (score, round));
    }

    /// `address` made block number `block_number`, in `round`.
    pub(crate) fn proposed(&mut self, address: Address, round: u64, block_number: u64) {
        let score = (self.score(&address, round) + SUCCESS_STEP).min(FULL_SCORE);
        if score == FULL_SCORE {
            self.scores.remove(&address);
        } else {
            self.scores.insert(address, (score, round));
        }
        self.last_proposed.insert(address, block_number);
    }

    pub(crate) fn to_record(&self) -> ProposerRecord {
        ProposerRecord {
            scores: self.scores.iter().map(|(address, (score, since))| (*address, *score, *since)).collect(),
            last_proposed: self.last_proposed.iter().map(|(address, block)| (*address, *block)).collect(),
        }
    }

    pub(crate) fn from_record(record: &ProposerRecord) -> Self {
        ProposerBook {
            scores: record.scores.iter().map(|(address, score, since)| (*address, (*score, *since))).collect(),
            last_proposed: record.last_proposed.iter().copied().collect(),
        }
    }
}

/// Split the members who may propose into the ones in the running and the
/// ones that come after them all, for a block numbered `next_block` in
/// `round`. The first keep their weights for the draw; the second are in a
/// fixed order: the best score first, then whoever made a block longest ago.
pub(crate) fn partition(
    candidates: Vec<(Address, f64)>,
    book: &ProposerBook,
    round: u64,
    next_block: u64,
    cooldown: u64,
) -> (Vec<(Address, f64)>, Vec<Address>) {
    let (running, mut held_back): (Vec<_>, Vec<_>) = candidates
        .into_iter()
        .partition(|(address, _)| book.is_reliable(address, round) && !book.is_cooling(address, next_block, cooldown));
    held_back.sort_by(|(a, _), (b, _)| {
        book.score(b, round)
            .cmp(&book.score(a, round))
            .then_with(|| book.last_proposed(a).cmp(&book.last_proposed(b)))
            .then_with(|| a.cmp(b))
    });
    (running, held_back.into_iter().map(|(address, _)| address).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn address(n: u8) -> Address {
        Address([n; 20])
    }

    #[test]
    fn two_misses_in_a_row_keep_a_member_from_proposing_for_about_a_day() {
        let mut book = ProposerBook::default();
        let a = address(1);
        book.missed(a, 100);
        assert_eq!(book.score(&a, 100), 5_000);
        assert!(book.is_reliable(&a, 100), "one miss is bad luck");
        book.missed(a, 101);
        assert_eq!(book.score(&a, 101), 2_500);
        assert!(!book.is_reliable(&a, 101));
        assert!(!book.is_reliable(&a, 101 + ROUNDS_PER_DAY - 1));
        assert!(book.is_reliable(&a, 101 + ROUNDS_PER_DAY), "back in the running after a day");
        book.missed(a, 101 + ROUNDS_PER_DAY);
        assert!(!book.is_reliable(&a, 101 + ROUNDS_PER_DAY), "and out again at the next miss");
    }

    #[test]
    fn a_block_that_made_it_restores_the_score() {
        let mut book = ProposerBook::default();
        let a = address(1);
        book.missed(a, 10);
        book.proposed(a, 10, 1);
        assert_eq!(book.score(&a, 10), 7_500);
        book.proposed(a, 10, 2);
        assert_eq!(book.score(&a, 10), FULL_SCORE);
        assert_eq!(book.to_record().scores, Vec::new(), "a full score isn't worth keeping");
    }

    #[test]
    fn a_member_sits_out_a_quarter_of_the_list_after_a_block() {
        assert_eq!(cooldown_blocks(6), 1);
        assert_eq!(cooldown_blocks(3), 0);
        assert_eq!(cooldown_blocks(404), 101);
        let mut book = ProposerBook::default();
        let a = address(1);
        book.proposed(a, 5, 7);
        assert!(book.is_cooling(&a, 8, 1));
        assert!(!book.is_cooling(&a, 9, 1));
        assert!(!book.is_cooling(&a, 8, 0));
        assert!(!book.is_cooling(&address(2), 8, 1));
    }

    #[test]
    fn the_held_back_come_after_everyone_else_best_first() {
        let mut book = ProposerBook::default();
        let (fresh, cooling, weak, weaker) = (address(1), address(2), address(3), address(4));
        book.proposed(cooling, 1, 10);
        for _ in 0..2 {
            book.missed(weak, 1);
        }
        for _ in 0..3 {
            book.missed(weaker, 1);
        }
        let candidates = vec![(weaker, 1.0), (weak, 1.0), (cooling, 1.0), (fresh, 1.0)];
        let (running, held_back) = partition(candidates, &book, 1, 11, 1);
        assert_eq!(running, vec![(fresh, 1.0)]);
        assert_eq!(held_back, vec![cooling, weak, weaker]);
    }

    #[test]
    fn the_book_survives_a_snapshot() {
        let mut book = ProposerBook::default();
        book.missed(address(1), 3);
        book.proposed(address(2), 4, 9);
        assert_eq!(ProposerBook::from_record(&book.to_record()), book);
    }
}
