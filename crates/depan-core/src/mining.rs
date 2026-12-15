use crate::fee::UNITS_PER_COIN;
use crate::genesis::MINING_POOL;

/// Length of one block round in seconds. Lives here (rather than only in
/// depan-node, where rounds are actually driven) because the mining
/// schedule's math needs it and depan-core has no dependency on
/// depan-node to pull it from -- depan-node's own round timer is defined
/// in terms of this constant instead of duplicating "60".
pub const ROUND_DURATION_SECS: u64 = 60;

/// How many hours the mining pool is emitted over: `33,750 days * 24`.
pub const MINING_DURATION_HOURS: u64 = 33_750 * 24;

/// Emission rate: 1,000 coins per hour, constant (no halving).
pub const MINING_RATE_PER_HOUR: u64 = 1_000 * UNITS_PER_COIN;

const _POOL_MATCHES_RATE_AND_DURATION: () =
    assert!(MINING_RATE_PER_HOUR as u128 * MINING_DURATION_HOURS as u128 == MINING_POOL as u128);

/// What the pools share out of one hourly distribution. The rest of
/// [`MINING_RATE_PER_HOUR`] goes to the validators.
pub const HOURLY_POOL_SHARE: u64 = 50 * UNITS_PER_COIN;

/// What the archive nodes share out of one hourly distribution: see
/// `docs/snapshot-ontwerp.md` §13.4. Taken from what the validators got, so
/// an hour still pays [`MINING_RATE_PER_HOUR`] in all.
pub const HOURLY_ARCHIVE_SHARE: u64 = 50 * UNITS_PER_COIN;

/// What one hourly distribution pays. See [`hourly_payout`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HourlyPayout {
    pub per_pool: u64,
    pub per_archive: u64,
    pub per_validator: u64,
    /// The coins this distribution creates, to add to the running total
    /// passed as `already_emitted` next time.
    pub emitted: u64,
}

/// Split one hourly distribution evenly among the pools and validators that
/// earned it, given how much is `available` for mining: see
/// [`crate::NetworkRegistry::mining_available`].
///
/// Once less than a full hour's worth is left, the pools are paid first and
/// the validators get what remains, which is how the supply ends on exactly
/// its cap. A share with nobody to receive it, and whatever does not divide
/// evenly, is not created: it stays in the pool for a later distribution.
pub fn hourly_payout(available: u64, pool_count: usize, archive_count: usize, validator_count: usize) -> HourlyPayout {
    let budget = available.min(MINING_RATE_PER_HOUR);
    let pool_budget = budget.min(HOURLY_POOL_SHARE);
    let archive_budget = (budget - pool_budget).min(HOURLY_ARCHIVE_SHARE);
    let per_pool = pool_budget.checked_div(pool_count as u64).unwrap_or(0);
    let per_archive = archive_budget.checked_div(archive_count as u64).unwrap_or(0);
    let per_validator = (budget - pool_budget - archive_budget).checked_div(validator_count as u64).unwrap_or(0);
    HourlyPayout {
        per_pool,
        per_archive,
        per_validator,
        emitted: per_pool * pool_count as u64 + per_archive * archive_count as u64 + per_validator * validator_count as u64,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const COIN: u64 = UNITS_PER_COIN;

    #[test]
    fn pools_archives_and_validators_earn_the_same_at_ten_ten_and_180() {
        let payout = hourly_payout(MINING_POOL, 10, 10, 180);
        assert_eq!(payout.per_pool, 5 * COIN);
        assert_eq!(payout.per_archive, 5 * COIN);
        assert_eq!(payout.per_validator, 5 * COIN);
        assert_eq!(payout.emitted, MINING_RATE_PER_HOUR);
    }

    #[test]
    fn a_share_with_nobody_to_receive_it_is_not_created() {
        let no_pools = hourly_payout(MINING_POOL, 0, 0, 10);
        assert_eq!(no_pools.per_validator, 90 * COIN, "no archives either: their 50 stay in the pot");
        assert_eq!(no_pools.emitted, 900 * COIN);

        let twenty_five_archives = hourly_payout(MINING_POOL, 10, 25, 165);
        assert_eq!(twenty_five_archives.per_archive, 2 * COIN);
        assert_eq!(twenty_five_archives.per_validator, 900 * COIN / 165);

        let no_validators = hourly_payout(MINING_POOL, 10, 0, 0);
        assert_eq!(no_validators.per_pool, 5 * COIN);
        assert_eq!(no_validators.emitted, 50 * COIN);

        assert_eq!(hourly_payout(MINING_POOL, 0, 0, 0).emitted, 0);
    }

    #[test]
    fn what_does_not_divide_evenly_is_not_created() {
        let payout = hourly_payout(MINING_POOL, 3, 0, 7);
        assert_eq!(payout.emitted, payout.per_pool * 3 + payout.per_validator * 7);
        assert!(payout.emitted < MINING_RATE_PER_HOUR);
    }

    #[test]
    fn near_the_end_the_pools_are_paid_first_then_the_archives() {
        let left = |coins: u64| coins * COIN;

        let enough_for_all = hourly_payout(left(170), 2, 1, 7);
        assert_eq!(enough_for_all.per_pool, 25 * COIN);
        assert_eq!(enough_for_all.per_archive, 50 * COIN);
        assert_eq!(enough_for_all.per_validator, 10 * COIN);
        assert_eq!(enough_for_all.emitted, 170 * COIN);

        let only_pools = hourly_payout(left(30), 2, 0, 7);
        assert_eq!(only_pools.per_pool, 15 * COIN);
        assert_eq!(only_pools.per_validator, 0);
    }

    #[test]
    fn nothing_is_paid_once_the_pool_is_empty() {
        assert_eq!(hourly_payout(0, 10, 0, 190).emitted, 0);
    }

    #[test]
    fn emission_stops_exactly_at_the_pool_when_everything_divides() {
        let mut available = 2_500 * COIN;
        while hourly_payout(available, 10, 10, 180).emitted > 0 {
            available -= hourly_payout(available, 10, 10, 180).emitted;
        }
        assert_eq!(available, 0);
    }
}
