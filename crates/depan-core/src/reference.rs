use std::fmt;

use depan_crypto::{random_bytes32, CryptoError};
use serde::{Deserialize, Serialize};

/// An opaque 32-byte token a payee hands out with a payment request, so
/// the payment that comes back can be matched to whatever the request
/// was for -- a webshop order, an invoice, a top-up in an app.
///
/// What a bank calls a structured remittance reference, except that it
/// carries no meaning of its own. The payee generates one per request
/// and keeps its own mapping from token to order; the chain only ever
/// sees the token. That is deliberate: a block is public and an archive
/// node keeps it forever, so a readable message ("invoice 2026-114 for
/// the divorce") would be a permanent public record of what somebody
/// bought. A random token says nothing to anyone who was not already
/// party to the request.
///
/// # Why 32 bytes
///
/// Not because of how many are needed -- a trillion distinct values fit
/// in 40 bits. Because they are random, and random values collide by
/// the birthday bound long before they run out: a trillion tokens drawn
/// from 64 bits would collide thousands of times over, and two orders
/// sharing a reference is a payee crediting the wrong one. At 256 bits
/// the chance across a trillion tokens is about 1 in 10^15.
///
/// Guessability matters for the same reason and needs the same width. A
/// token short enough to enumerate is a token an attacker can attach to
/// their own payment to be credited for somebody else's order.
///
/// # Cost
///
/// A fixed 32 bytes, present on every transaction whether it carries a
/// reference or not. That is 0.93% of a transaction from a returning
/// sender, and about 32 KB on a full block of 3.85 MB.
///
/// Fixed rather than variable because one payment must have exactly one
/// encoding -- the lesson from
/// [`sender_public_key`](crate::TransactionBody::sender_public_key),
/// where two ways of writing the same payment would mean two hashes for
/// it. [`Self::NONE`] is all zeroes, which no generated token will ever
/// be.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct PaymentReference(pub [u8; 32]);

impl PaymentReference {
    /// No reference: an ordinary payment that answers no request.
    pub const NONE: PaymentReference = PaymentReference([0u8; 32]);

    /// A fresh token for one payment request, from the operating
    /// system's cryptographic random source.
    ///
    /// Random rather than a counter. A counter would be unique, which is
    /// half of what this needs: the other half is that nobody outside
    /// the request can produce or recognise the next one. A sequence
    /// also leaks how much business the payee is doing, to anyone
    /// reading the chain.
    pub fn generate() -> Self {
        PaymentReference(random_bytes32())
    }

    pub fn is_none(&self) -> bool {
        *self == Self::NONE
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl fmt::Display for PaymentReference {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", hex::encode(self.0))
    }
}

impl fmt::Debug for PaymentReference {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.is_none() {
            return write!(f, "PaymentReference(none)");
        }
        write!(f, "PaymentReference({})", hex::encode(self.0))
    }
}

impl std::str::FromStr for PaymentReference {
    type Err = CryptoError;

    /// Parses the [`Display`](fmt::Display) form: 64 hex characters.
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let bytes = hex::decode(s.trim())
            .map_err(|e| CryptoError::InvalidKeyEncoding(format!("invalid payment reference hex: {e}")))?;
        let bytes: [u8; 32] = bytes.try_into().map_err(|bytes: Vec<u8>| {
            CryptoError::InvalidKeyEncoding(format!(
                "a payment reference is 32 bytes (64 hex characters), got {}",
                bytes.len()
            ))
        })?;
        Ok(PaymentReference(bytes))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;
    use std::str::FromStr;

    #[test]
    fn a_generated_reference_is_not_none() {
        // All-zero means "no reference", so a generated one must never
        // be that -- and with 256 random bits it never will be.
        assert!(!PaymentReference::generate().is_none());
        assert!(PaymentReference::NONE.is_none());
    }

    #[test]
    fn generated_references_are_distinct() {
        // Not a test of the birthday bound, which no test can reach --
        // just that each call draws afresh rather than returning the
        // same value or a counter's worth of near-identical ones.
        let many: HashSet<PaymentReference> = (0..1000).map(|_| PaymentReference::generate()).collect();
        assert_eq!(many.len(), 1000);
    }

    #[test]
    fn a_reference_round_trips_through_its_text_form() {
        let reference = PaymentReference::generate();
        let text = reference.to_string();
        assert_eq!(text.len(), 64, "32 bytes as hex");
        assert_eq!(PaymentReference::from_str(&text).unwrap(), reference);
    }

    #[test]
    fn text_that_is_not_a_reference_is_refused() {
        // A payee pasting the wrong thing should hear about it rather
        // than get a reference that silently matches nothing.
        for bad in ["", "not hex at all", "abcd", &"ab".repeat(33)] {
            assert!(PaymentReference::from_str(bad).is_err(), "{bad:?} should not parse");
        }
    }

    #[test]
    fn debug_does_not_print_zeroes_for_no_reference() {
        assert_eq!(format!("{:?}", PaymentReference::NONE), "PaymentReference(none)");
    }
}
