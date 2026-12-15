//! Turning coins into units and back.
//!
//! Shared rather than written twice. Two copies of money formatting is
//! two chances to disagree about what a balance is, and the disagreement
//! would show up as a wrong number in front of somebody rather than as a
//! failing build. It lives here, not in the node, so the phone's core
//! (`depan-mobile`) reads and shows amounts with this same code.

use crate::UNITS_PER_COIN;

/// Smallest units from a decimal figure in whole coins: `"1.5"` is
/// 150 000 000.
///
/// At most eight decimal places, because that is what a unit is. A
/// ninth is an error rather than a rounding, since silently dropping
/// the end of an amount somebody typed is not a thing to do with money.
pub fn parse(text: &str) -> Result<u64, String> {
    let text = text.trim();
    let (whole, frac) = text.split_once('.').unwrap_or((text, ""));
    if frac.len() > 8 {
        return Err("at most 8 decimal places are supported".into());
    }
    if whole.is_empty() || !whole.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("invalid amount {text:?}"));
    }
    if !frac.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("invalid amount {text:?}"));
    }
    let whole: u64 = whole.parse().map_err(|_| format!("invalid amount {text:?}"))?;
    let frac: u64 = format!("{frac:0<8}")
        .parse()
        .map_err(|_| format!("invalid amount {text:?}"))?;
    whole
        .checked_mul(UNITS_PER_COIN)
        .and_then(|units| units.checked_add(frac))
        .ok_or_else(|| "amount overflow".into())
}

/// Just the decimal figure: `"1.50000000"`.
pub fn coins(units: u64) -> String {
    format!("{}.{:08}", units / UNITS_PER_COIN, units % UNITS_PER_COIN)
}

/// The figure with its name and the exact unit count, for a terminal
/// where there is room to be unambiguous.
pub fn describe(units: u64) -> String {
    format!("{} DePaN ({units} units)", coins(units))
}

/// What a payment will cost and leave behind, worked out before it is
/// signed, so nobody learns the fee from their balance afterwards.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Quote {
    pub amount: u64,
    pub fee: u64,
    /// What leaves the account: amount and fee together.
    pub total: u64,
    /// What is left after it, or `None` when the balance does not cover
    /// the total -- in which case no node would accept the payment.
    pub balance_after: Option<u64>,
}

/// Quote a payment of `amount` from an account holding `balance`.
///
/// The fee comes from [`crate::calculate_fee`], the same function
/// that sets the fee a payment is signed with and that every validator
/// checks it against, so what is shown is what will be taken -- not an
/// estimate kept in step by hand.
pub fn quote(amount: u64, balance: u64) -> Result<Quote, String> {
    if amount == 0 {
        return Err("a payment has to be for more than nothing".into());
    }
    let fee = crate::calculate_fee(amount).map_err(|e| e.to_string())?;
    let total = amount.checked_add(fee).ok_or("amount overflow")?;
    Ok(Quote { amount, fee, total, balance_after: balance.checked_sub(total) })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn whole_and_fractional_coins_round_trip() {
        for text in ["0", "1", "1.5", "0.00000001", "24000000.12345678"] {
            let units = parse(text).unwrap();
            assert_eq!(parse(&coins(units)).unwrap(), units, "{text}");
        }
        assert_eq!(parse("1.5").unwrap(), 150_000_000);
        assert_eq!(coins(150_000_000), "1.50000000");
    }

    #[test]
    fn a_ninth_decimal_is_refused_rather_than_rounded() {
        // Quietly dropping the end of an amount somebody typed is not
        // a thing to do with money.
        assert!(parse("1.123456789").is_err());
    }

    #[test]
    fn text_that_is_not_an_amount_is_refused() {
        for text in ["", ".", "-1", "1.-1", "abc", "1.2.3", "1e9", " "] {
            assert!(parse(text).is_err(), "{text:?} should not parse");
        }
    }

    #[test]
    fn an_amount_too_large_to_hold_is_refused() {
        assert!(parse("184467440738").is_err(), "that many coins overflow u64 units");
    }

    #[test]
    fn the_quote_for_ten_coins_is_what_the_first_real_payment_cost() {
        // 10 DePaN from 24 000 000 left 23 999 989.999 -- the number a
        // user had to work backwards from to find the fee. 0.01% of 10.
        let q = quote(parse("10").unwrap(), parse("24000000").unwrap()).unwrap();
        assert_eq!(coins(q.fee), "0.00100000");
        assert_eq!(coins(q.total), "10.00100000");
        assert_eq!(q.balance_after.map(coins).as_deref(), Some("23999989.99900000"));
    }

    #[test]
    fn the_quoted_fee_is_the_one_a_payment_is_signed_with() {
        // Not a second copy of the fee rule: the same one, for amounts
        // where rounding up and the minimum fee both come into it.
        for amount in [1, 19, 20, 199_999, 200_001, 150_000_000, 2_400_000_000_000_000] {
            assert_eq!(quote(amount, u64::MAX).unwrap().fee, crate::calculate_fee(amount).unwrap(), "{amount}");
        }
        assert_eq!(quote(1, u64::MAX).unwrap().fee, 20, "the smallest payment still pays the smallest fee");
    }

    #[test]
    fn the_fee_has_to_fit_in_the_balance_too() {
        // Exactly the amount is not enough: the fee comes on top.
        let amount = parse("10").unwrap();
        assert_eq!(quote(amount, amount).unwrap().balance_after, None);
        let q = quote(amount, amount + 100_000).unwrap();
        assert_eq!(q.balance_after, Some(0), "amount plus fee, exactly, leaves nothing");
    }

    #[test]
    fn a_payment_of_nothing_is_not_quoted() {
        assert!(quote(0, 100).is_err());
    }
}
