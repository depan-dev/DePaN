use crate::error::CoreError;

/// Smallest indivisible unit of DePaN (8 decimals, like satoshis):
/// 1 DePaN = 100_000_000 units.
pub const UNITS_PER_COIN: u64 = 100_000_000;

/// Smallest fee increment: 0.00000020 DePaN = 20 units.
pub const FEE_GRANULARITY: u64 = 20;


/// Fee rate: 0.01% = 1 basis point.
const FEE_RATE_DIVISOR: u64 = 10_000;

/// Compute the transaction fee: 0.01% of `amount`, rounded UP to the next
/// multiple of [`FEE_GRANULARITY`]. Never zero for a nonzero payment, which
/// keeps dust/spam transactions non-free.
pub fn calculate_fee(amount: u64) -> Result<u64, CoreError> {
    let raw_fee = amount / FEE_RATE_DIVISOR;
    let remainder = raw_fee % FEE_GRANULARITY;
    let rounded = if remainder == 0 {
        raw_fee
    } else {
        raw_fee
            .checked_add(FEE_GRANULARITY - remainder)
            .ok_or(CoreError::AmountOverflow)?
    };
    Ok(if rounded == 0 && amount > 0 {
        FEE_GRANULARITY
    } else {
        rounded
    })
}

/// Split `fee` evenly among `recipient_count` validators: what each one
/// gets, and what's left over.
///
/// The leftover is real money and has to go somewhere, so the caller
/// gives it to the proposer rather than letting it vanish (see
/// `Node::commit_block_locally`). It is always less than
/// `recipient_count` units -- at most a few hundred hundred-millionths
/// of a coin -- but "negligible" and "unaccounted for" are different
/// things in a ledger that has to add up on every node.
pub fn split_fee(fee: u64, recipient_count: usize) -> (u64, u64) {
    if recipient_count == 0 {
        return (0, fee);
    }
    let count = recipient_count as u64;
    (fee / count, fee % count)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fee_is_always_a_multiple_of_granularity() {
        for amount in [1, 100, 12_345, UNITS_PER_COIN, 50 * UNITS_PER_COIN] {
            let fee = calculate_fee(amount).unwrap();
            assert_eq!(fee % FEE_GRANULARITY, 0, "amount={amount} fee={fee}");
        }
    }

    #[test]
    fn tiny_payment_still_charges_minimum_fee() {
        assert_eq!(calculate_fee(1).unwrap(), FEE_GRANULARITY);
    }

    #[test]
    fn zero_amount_has_zero_fee() {
        assert_eq!(calculate_fee(0).unwrap(), 0);
    }

    #[test]
    fn hundred_coins_matches_whitepaper_example() {
        // 100 DePaN * 0.01% = 0.01 DePaN = 1_000_000 units, already a
        // multiple of 20.
        let fee = calculate_fee(100 * UNITS_PER_COIN).unwrap();
        assert_eq!(fee, 1_000_000);
    }

    #[test]
    fn a_split_always_adds_back_up_to_what_went_in() {
        // The whole point of returning the remainder: a ledger has to
        // balance, and "small enough to ignore" is not the same as
        // accounted for.
        for (fee, recipients) in [(1_000_000u64, 3usize), (20, 200), (0, 7), (999, 1), (12_345, 17)] {
            let (share, remainder) = split_fee(fee, recipients);
            assert_eq!(
                share * recipients as u64 + remainder,
                fee,
                "fee={fee} split {recipients} ways"
            );
            assert!(remainder < recipients as u64);
        }
    }

    #[test]
    fn a_fee_smaller_than_the_group_leaves_it_all_as_remainder() {
        // 20 units among 200 certifying validators: nobody's share is a
        // whole unit, so it all falls through to the proposer rather
        // than evaporating.
        assert_eq!(split_fee(20, 200), (0, 20));
    }

    #[test]
    fn splitting_among_nobody_leaves_everything_over() {
        assert_eq!(split_fee(1_000_000, 0), (0, 1_000_000));
    }
}
