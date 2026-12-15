use depan_crypto::Address;

use crate::fee::UNITS_PER_COIN;
use crate::ledger::{Ledger, LedgerError};

/// Total DePaN supply, fixed forever: 1,000,000,000 coins. Every other
/// constant in this module sums to exactly this.
pub const TOTAL_SUPPLY: u64 = 1_000_000_000 * UNITS_PER_COIN;

/// The founder's allocation: [`GENESIS_START_ALLOCATION`] at the start, the
/// rest [`FOUNDER_UNLOCK_PER_HOUR`] at a time (see [`founder_unlocked_after`]).
pub const FOUNDER_ALLOCATION: u64 = 60_000_000 * UNITS_PER_COIN;

/// How many genesis-participant addresses split [`GENESIS_PARTICIPANTS_TOTAL`].
pub const GENESIS_PARTICIPANT_COUNT: usize = 5;

/// Total credited across all genesis participants, split evenly.
pub const GENESIS_PARTICIPANTS_TOTAL: u64 = 120_000_000 * UNITS_PER_COIN;

/// Each genesis participant's share: `120,000,000 / 5 = 24,000,000` coins.
pub const GENESIS_PARTICIPANT_SHARE: u64 = GENESIS_PARTICIPANTS_TOTAL / GENESIS_PARTICIPANT_COUNT as u64;

/// The airdrop for early nodes: up to 1,000 coins each, 1 per paid hour.
/// See [`crate::airdrop`].
pub const AIRDROP_POOL: u64 = 10_000_000 * UNITS_PER_COIN;

/// Reserved for block-proposer mining rewards (see [`crate::mining`]).
pub const MINING_POOL: u64 = 810_000_000 * UNITS_PER_COIN;

const _SUPPLY_ADDS_UP: () = assert!(
    FOUNDER_ALLOCATION + GENESIS_PARTICIPANTS_TOTAL + AIRDROP_POOL + MINING_POOL == TOTAL_SUPPLY
);

/// What the founder and each genesis participant hold from the start:
/// 1,000,000 coins each, 6,000,000 in all. The rest of their allocation
/// unlocks by the hour, see [`founder_unlocked_after`] and
/// [`participant_unlocked_after`].
pub const GENESIS_START_ALLOCATION: u64 = 1_000_000 * UNITS_PER_COIN;

/// What unlocks for the founder with every paid hour, until
/// [`FOUNDER_ALLOCATION`] is reached: 59,000,000 / 7,000, so 8,429 paid
/// hours, a little under a year if every hour is paid.
pub const FOUNDER_UNLOCK_PER_HOUR: u64 = 7_000 * UNITS_PER_COIN;

/// What unlocks for each genesis participant with every paid hour, until
/// [`GENESIS_PARTICIPANT_SHARE`] is reached: 23,000,000 / 2,750, so 8,364
/// paid hours, a little under a year if every hour is paid.
pub const PARTICIPANT_UNLOCK_PER_HOUR: u64 = 2_750 * UNITS_PER_COIN;

/// The addresses that hold coins from the start: the founder, and the
/// genesis participants.
pub struct GenesisConfig {
    pub genesis_participants: [Address; GENESIS_PARTICIPANT_COUNT],
}

/// Credit each genesis participant what it holds from the start,
/// [`GENESIS_START_ALLOCATION`]. The rest comes by the hour, see
/// [`participant_unlocked_after`].
pub fn apply_genesis(ledger: &mut Ledger, config: &GenesisConfig) -> Result<(), LedgerError> {
    for &participant in &config.genesis_participants {
        ledger.credit(participant, GENESIS_START_ALLOCATION)?;
    }
    Ok(())
}

/// How much of [`FOUNDER_ALLOCATION`] the founder has after `hours` paid
/// hours: [`GENESIS_START_ALLOCATION`] plus [`FOUNDER_UNLOCK_PER_HOUR`] for
/// each, up to the allocation.
///
/// A paid hour is one whose mining was paid out: the same beat, in the same
/// block, so an hour without a payment unlocks nothing and the year it takes
/// stretches out with it. Counted on the chain, never by the clock, so every
/// node credits the same at the same block -- and selling everything on day
/// one is not possible.
pub fn founder_unlocked_after(hours: u64) -> u64 {
    unlocked_after(hours, FOUNDER_UNLOCK_PER_HOUR, FOUNDER_ALLOCATION)
}

/// How much of [`GENESIS_PARTICIPANT_SHARE`] a genesis participant has after
/// `hours` paid hours, the same way as [`founder_unlocked_after`] at
/// [`PARTICIPANT_UNLOCK_PER_HOUR`].
pub fn participant_unlocked_after(hours: u64) -> u64 {
    unlocked_after(hours, PARTICIPANT_UNLOCK_PER_HOUR, GENESIS_PARTICIPANT_SHARE)
}

fn unlocked_after(hours: u64, per_hour: u64, allocation: u64) -> u64 {
    GENESIS_START_ALLOCATION.saturating_add(per_hour.saturating_mul(hours)).min(allocation)
}

#[cfg(test)]
mod tests {
    use super::*;
    use depan_crypto::KeyPair;

    fn addr() -> Address {
        KeyPair::generate().address()
    }

    #[test]
    fn apply_genesis_credits_each_participant_evenly() {
        let mut ledger = Ledger::new();
        let participants = [addr(), addr(), addr(), addr(), addr()];
        let config = GenesisConfig {
            genesis_participants: participants,
        };
        apply_genesis(&mut ledger, &config).unwrap();

        for p in &participants {
            assert_eq!(ledger.balance(p), GENESIS_START_ALLOCATION);
        }
        assert_eq!(GENESIS_START_ALLOCATION, 1_000_000 * UNITS_PER_COIN);
        assert_eq!(GENESIS_PARTICIPANT_SHARE, 24_000_000 * UNITS_PER_COIN);
    }

    #[test]
    fn a_million_each_at_the_start() {
        assert_eq!(founder_unlocked_after(0), 1_000_000 * UNITS_PER_COIN);
        assert_eq!(participant_unlocked_after(0), 1_000_000 * UNITS_PER_COIN);
        // The founder and the five participants: 6,000,000 in all.
        assert_eq!(GENESIS_START_ALLOCATION * (1 + GENESIS_PARTICIPANT_COUNT as u64), 6_000_000 * UNITS_PER_COIN);
    }

    #[test]
    fn then_7000_and_2750_for_every_paid_hour() {
        assert_eq!(founder_unlocked_after(1), 1_007_000 * UNITS_PER_COIN);
        assert_eq!(participant_unlocked_after(1), 1_002_750 * UNITS_PER_COIN);
        assert_eq!(founder_unlocked_after(1_000), 8_000_000 * UNITS_PER_COIN);
        assert_eq!(participant_unlocked_after(1_000), 3_750_000 * UNITS_PER_COIN);
    }

    #[test]
    fn up_to_the_allocation_in_a_little_under_a_year_of_paid_hours() {
        let year = 365 * 24;
        // The founder: 8,428 full hours, then the last 4,000.
        assert_eq!(founder_unlocked_after(8_428), FOUNDER_ALLOCATION - 4_000 * UNITS_PER_COIN);
        assert_eq!(founder_unlocked_after(8_429), FOUNDER_ALLOCATION);
        // A participant: 8,363 full hours, then the last 1,750.
        assert_eq!(participant_unlocked_after(8_363), GENESIS_PARTICIPANT_SHARE - 1_750 * UNITS_PER_COIN);
        assert_eq!(participant_unlocked_after(8_364), GENESIS_PARTICIPANT_SHARE);
        assert!(8_429 < year && 8_364 < year);
        // Never more.
        assert_eq!(founder_unlocked_after(year), FOUNDER_ALLOCATION);
        assert_eq!(founder_unlocked_after(u64::MAX), FOUNDER_ALLOCATION);
        assert_eq!(participant_unlocked_after(u64::MAX), GENESIS_PARTICIPANT_SHARE);
    }
}
