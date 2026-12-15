use std::borrow::Cow;

use depan_crypto::{sha256, Address, CryptoError, Hash256, KeyPair, PublicKey, Signature};
use serde::{Deserialize, Serialize};

use crate::chain::ChainId;
use crate::reference::PaymentReference;
use crate::error::CoreError;
use crate::fee::calculate_fee;

/// Where a sender's public key comes from when the transaction doesn't
/// carry one -- see [`TransactionBody::sender_public_key`].
///
/// Narrower than handing verification a whole [`crate::Ledger`] on
/// purpose. It is the only piece of state a signature check needs, and a
/// block being verified also has to see the keys registered by
/// transactions earlier in that same block, which no ledger has applied
/// yet -- so the thing answering this question is not always a ledger.
/// Encoded, not decoded. Holding decoded keys would make verification
/// cheaper -- 5.7 us to decode against 21.8 us to verify with it --
/// but it moves that cost to startup and makes it per *account* rather
/// than per transaction, which is the "startup grows with the chain"
/// problem again wearing a different hat. Caching decoded keys is worth
/// doing on its own terms, with its own measurement; it is not this
/// change's business, and this change is about size.
pub trait KeyRegistry {
    /// Borrowed when the key is in memory, owned when it had to be read
    /// from disk.
    fn registered_key(&self, address: &Address) -> Option<Cow<'_, [u8]>>;

    /// Whether `address` has a payment key of its own (see
    /// [`crate::paykey`]): then its words no longer pay, not even the first
    /// payment, which would otherwise be checked against the key it carries.
    fn replaced(&self, _address: &Address) -> bool {
        false
    }
}

/// A registry that knows nothing, for callers with no ledger to hand:
/// tests, and anything that only ever deals with an account's first
/// transaction, which carries its own key.
impl KeyRegistry for () {
    fn registered_key(&self, _address: &Address) -> Option<Cow<'_, [u8]>> {
        None
    }
}

impl KeyRegistry for std::collections::HashMap<Address, Vec<u8>> {
    fn registered_key(&self, address: &Address) -> Option<Cow<'_, [u8]>> {
        self.get(address).map(|key| Cow::Borrowed(key.as_slice()))
    }
}

/// The signable content of a transaction (everything except the signature
/// itself).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct TransactionBody {
    /// Which network this payment is for -- see [`ChainId`]. Covered by
    /// the signature, so the same wallet signing the same nonce on two
    /// networks produces two transactions neither of which is valid on
    /// the other.
    pub chain_id: ChainId,
    pub nonce: u64,
    pub from: [u8; 20],
    pub to: [u8; 20],
    /// Amount in smallest units (see [`crate::fee::UNITS_PER_COIN`]).
    pub amount: u64,
    /// Fee in smallest units, see [`calculate_fee`].
    pub fee: u64,
    /// Unix timestamp in seconds, used for block ordering.
    pub timestamp: u64,
    /// The payee's own token for whatever this payment answers -- see
    /// [`PaymentReference`]. [`PaymentReference::NONE`] for a payment
    /// that answers nothing, which is the ordinary case.
    ///
    /// Covered by the signature, like everything else here, and that is
    /// the entire point of it: a reference the network would let anyone
    /// alter in flight is a reference a payee cannot act on. It also
    /// means the sender is the one who attaches it, from a request it
    /// was given -- nothing can staple a reference onto somebody else's
    /// payment afterwards.
    pub reference: PaymentReference,
    /// The sender's public key -- 1952 bytes of it, carried only by an
    /// account's *first* transaction, the one at nonce 0. Every later
    /// transaction leaves this empty and verifiers take the key from the
    /// registry the ledger built when that first one was committed.
    ///
    /// Repeating it was 32.5% of a full block. The rule is exactly
    /// "nonce 0 carries it, later nonces don't", and it is enforced
    /// rather than merely permitted, so one payment has exactly one
    /// encoding and therefore one hash -- a sender that could choose
    /// would be able to produce two transactions that spend the same
    /// funds and hash differently.
    ///
    /// It holds because an account's nonce only ever advances by
    /// committing a transaction *from* that account, and the first such
    /// transaction is the one that registers the key: nonce above zero
    /// and "the network knows this key" are the same statement.
    pub sender_public_key: Vec<u8>,
}

impl TransactionBody {
    /// What the sender signs. On a chain whose id comes from its genesis (see
    /// [`ChainId::is_from_genesis`]) that is [`Self::canonical_bytes`] after a
    /// label of its own, so no signature on a payment can ever be read as one
    /// on a block or a vote. Chains with an id picked by hand keep what they
    /// signed from the start; their payments and headers are told apart by
    /// length (see `depan_core`'s `signed_encodings_never_meet`). The hash is
    /// the same either way.
    pub fn signed_bytes(&self) -> Vec<u8> {
        if !self.chain_id.is_from_genesis() {
            return self.canonical_bytes();
        }
        let mut buf = b"depan-payment-v2".to_vec();
        buf.extend_from_slice(&self.canonical_bytes());
        buf
    }

    /// Canonical, fixed-order byte encoding used both for signing and for
    /// computing the transaction hash. This is hand-rolled rather than a
    /// generic serializer so every node derives byte-identical output
    /// regardless of platform or library version -- consensus-critical.
    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(8 + 8 + 20 + 20 + 8 + 8 + 8 + 32 + self.sender_public_key.len());
        buf.extend_from_slice(&self.chain_id.to_be_bytes());
        buf.extend_from_slice(&self.nonce.to_be_bytes());
        buf.extend_from_slice(&self.from);
        buf.extend_from_slice(&self.to);
        buf.extend_from_slice(&self.amount.to_be_bytes());
        buf.extend_from_slice(&self.fee.to_be_bytes());
        buf.extend_from_slice(&self.timestamp.to_be_bytes());
        buf.extend_from_slice(self.reference.as_bytes());
        // Last, because it is the one field whose length varies. Every
        // other field is fixed-size, so no two different bodies can
        // produce the same bytes by shifting a boundary around.
        buf.extend_from_slice(&self.sender_public_key);
        buf
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Transaction {
    pub body: TransactionBody,
    pub signature: Vec<u8>,
}

impl Transaction {
    /// Build and sign a new transaction. This only handles the sender's
    /// side (fee calculation + signing); balance and nonce sequencing are
    /// checked by full nodes during consensus, not here.
    pub fn new_signed(
        keypair: &KeyPair,
        chain_id: ChainId,
        nonce: u64,
        to: Address,
        amount: u64,
        timestamp: u64,
    ) -> Result<Self, CoreError> {
        Self::new_signed_with_reference(keypair, chain_id, nonce, to, amount, timestamp, PaymentReference::NONE)
    }

    /// The same, answering a payment request: `reference` is the token
    /// the payee handed out with it, so the payee can tell which request
    /// this payment settles. See [`PaymentReference`].
    #[allow(clippy::too_many_arguments)]
    pub fn new_signed_with_reference(
        keypair: &KeyPair,
        chain_id: ChainId,
        nonce: u64,
        to: Address,
        amount: u64,
        timestamp: u64,
        reference: PaymentReference,
    ) -> Result<Self, CoreError> {
        let fee = calculate_fee(amount)?;
        let body = TransactionBody {
            chain_id,
            nonce,
            from: keypair.address().0,
            to: to.0,
            amount,
            fee,
            timestamp,
            reference,
            // Only the first one. See the field's own documentation for
            // why the nonce is enough to decide this without asking
            // anybody -- a wallet needs the nonce to sign at all, so
            // this costs it no extra round trip.
            sender_public_key: if nonce == 0 {
                keypair.public_key().to_bytes()
            } else {
                Vec::new()
            },
        };
        let signature = keypair.sign(&body.signed_bytes());
        Ok(Transaction {
            body,
            signature: signature.to_bytes(),
        })
    }

    /// A payment from `from` signed with `payment_key`, the address's payment
    /// key (see [`crate::paykey`]) rather than the key its address is the
    /// hash of. Never the first payment of an address: an address only gets a
    /// payment key after it has paid once, and its first payment carries the
    /// key it is the hash of.
    #[allow(clippy::too_many_arguments)]
    pub fn new_signed_as(
        payment_key: &KeyPair,
        from: Address,
        chain_id: ChainId,
        nonce: u64,
        to: Address,
        amount: u64,
        timestamp: u64,
        reference: PaymentReference,
    ) -> Result<Self, CoreError> {
        if nonce == 0 {
            return Err(CoreError::MissingSenderKey { address: from });
        }
        let fee = calculate_fee(amount)?;
        let body = TransactionBody {
            chain_id,
            nonce,
            from: from.0,
            to: to.0,
            amount,
            fee,
            timestamp,
            reference,
            sender_public_key: Vec::new(),
        };
        let signature = payment_key.sign(&body.signed_bytes());
        Ok(Transaction {
            body,
            signature: signature.to_bytes(),
        })
    }

    pub fn from(&self) -> Address {
        Address(self.body.from)
    }

    pub fn to(&self) -> Address {
        Address(self.body.to)
    }

    pub fn hash(&self) -> Hash256 {
        sha256(&self.body.canonical_bytes())
    }

    /// Everything checkable about a transaction without consulting
    /// balances or nonces: its signature ([`Self::verify_signature`])
    /// and its fee ([`Self::verify_fee`]). This is what both the voting
    /// path and block verification use, so a rule can't be enforced on
    /// one and quietly skipped on the other.
    ///
    /// `keys` is the one thing this needs from outside. It used to need
    /// nothing at all, because every transaction carried its sender's
    /// public key; now only the first one does, and the rest have to be
    /// checked against the key that one registered.
    pub fn verify(&self, keys: &impl KeyRegistry) -> Result<(), CoreError> {
        self.verify_signature(keys)?;
        self.verify_fee()
    }

    /// Check the declared fee is exactly the policy fee for this amount
    /// (see [`calculate_fee`]). The fee is signed as part of the body, so
    /// nobody can alter it in flight -- but nothing stops a *sender* from
    /// signing whatever fee it likes, including zero, which is why every
    /// validator recomputes it rather than taking the transaction's word.
    ///
    /// Exact, not "at least": the whitepaper sets the fee as a fixed rate,
    /// not a bid, so every node derives the same number from the amount
    /// alone. That also keeps the fee a multiple of
    /// [`crate::fee::FEE_GRANULARITY`], which is what makes
    /// [`crate::split_fee`] divide evenly among attesting validators.
    pub fn verify_fee(&self) -> Result<(), CoreError> {
        let expected = calculate_fee(self.body.amount)?;
        if self.body.fee != expected {
            return Err(CoreError::InvalidFee {
                declared: self.body.fee,
                expected,
            });
        }
        Ok(())
    }

    /// Verify that the signature is valid AND that the key it was
    /// checked against is genuinely this sender's -- this stops someone
    /// signing with key B while claiming to be address A.
    pub fn verify_signature(&self, keys: &impl KeyRegistry) -> Result<(), CoreError> {
        let public_key = self.sender_key(keys)?;
        let signature = Signature::from_bytes(&self.signature)?;
        public_key.verify(&self.body.signed_bytes(), &signature)?;
        Ok(())
    }

    /// The key this transaction's signature has to be checked against,
    /// and the one rule that decides where it comes from.
    ///
    /// At nonce 0 the transaction carries it, and it is accepted only if
    /// it hashes to the claimed `from` address -- that check is what
    /// makes the registry trustworthy ever after, since an address *is*
    /// the hash of its key. At any later nonce the transaction must not
    /// carry one, and the answer comes from the registry.
    ///
    /// Both halves are rejections, not preferences. A later transaction
    /// that repeated the key would be a second valid encoding of the
    /// same payment, hashing differently; a first one that omitted it
    /// would be unverifiable by anyone.
    pub fn sender_key(&self, keys: &impl KeyRegistry) -> Result<PublicKey, CoreError> {
        let from = self.from();
        if self.body.nonce == 0 {
            if keys.replaced(&from) {
                return Err(CoreError::KeyReplaced { address: from });
            }
            if self.body.sender_public_key.is_empty() {
                return Err(CoreError::MissingSenderKey { address: from });
            }
            let public_key = PublicKey::from_bytes(&self.body.sender_public_key)?;
            if public_key.to_address() != from {
                return Err(CoreError::InvalidSignature(CryptoError::InvalidKeyEncoding(
                    "sender_public_key does not hash to the claimed from-address".into(),
                )));
            }
            return Ok(public_key);
        }
        if !self.body.sender_public_key.is_empty() {
            return Err(CoreError::RedundantSenderKey {
                address: from,
                nonce: self.body.nonce,
            });
        }
        // No address check on this branch, and none is needed: the key
        // only got on record by passing the one above, and an address is
        // the hash of its key.
        let encoded = keys.registered_key(&from).ok_or(CoreError::UnknownSender { address: from })?;
        Ok(PublicKey::from_bytes(&encoded)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Any network -- these tests only need signatures to be bound to
    /// one, not to a particular one.
    const TEST_CHAIN: ChainId = ChainId(42);

    fn now() -> u64 {
        1_800_000_000
    }

    /// A registry holding exactly the senders named, as the ledger would
    /// after their first transaction was committed.
    fn registry(senders: &[&KeyPair]) -> std::collections::HashMap<Address, Vec<u8>> {
        senders
            .iter()
            .map(|keypair| (keypair.address(), keypair.public_key().to_bytes()))
            .collect()
    }

    #[test]
    fn a_first_transaction_carries_its_key_and_verifies_against_nothing() {
        let sender = KeyPair::generate();
        let receiver = KeyPair::generate();
        let tx = Transaction::new_signed(&sender, TEST_CHAIN, 0, receiver.address(), 100, now()).unwrap();
        assert!(!tx.body.sender_public_key.is_empty(), "nonce 0 carries the key");
        assert!(tx.verify_signature(&()).is_ok(), "so nothing else is needed to check it");
    }

    #[test]
    fn a_later_transaction_carries_no_key_and_verifies_against_the_registry() {
        let sender = KeyPair::generate();
        let receiver = KeyPair::generate();
        let tx = Transaction::new_signed(&sender, TEST_CHAIN, 1, receiver.address(), 100, now()).unwrap();
        assert!(tx.body.sender_public_key.is_empty(), "nonce 1 leaves the key out");
        assert!(tx.verify_signature(&registry(&[&sender])).is_ok());
        assert!(
            matches!(tx.verify_signature(&()), Err(CoreError::UnknownSender { .. })),
            "and is unverifiable without it -- not quietly accepted"
        );
    }

    #[test]
    fn a_later_transaction_may_not_repeat_the_key() {
        // Allowing it would give one payment two encodings and so two
        // hashes: the same funds spent twice as far as anything keyed by
        // transaction hash can tell.
        let sender = KeyPair::generate();
        let receiver = KeyPair::generate();
        let mut tx = Transaction::new_signed(&sender, TEST_CHAIN, 1, receiver.address(), 100, now()).unwrap();
        tx.body.sender_public_key = sender.public_key().to_bytes();
        tx.signature = sender.sign(&tx.body.canonical_bytes()).to_bytes();
        // Genuinely signed by the right key, and still refused.
        assert!(matches!(
            tx.verify_signature(&registry(&[&sender])),
            Err(CoreError::RedundantSenderKey { nonce: 1, .. })
        ));
    }

    #[test]
    fn a_first_transaction_without_its_key_is_refused() {
        let sender = KeyPair::generate();
        let receiver = KeyPair::generate();
        let mut tx = Transaction::new_signed(&sender, TEST_CHAIN, 0, receiver.address(), 100, now()).unwrap();
        tx.body.sender_public_key = Vec::new();
        tx.signature = sender.sign(&tx.body.canonical_bytes()).to_bytes();
        // Even with the sender's key on record from somewhere else: an
        // account's first transaction is what *puts* it on record, and a
        // node syncing from scratch would have nothing to fall back on.
        assert!(matches!(
            tx.verify_signature(&registry(&[&sender])),
            Err(CoreError::MissingSenderKey { .. })
        ));
    }

    #[test]
    fn tampered_amount_fails_verification() {
        let sender = KeyPair::generate();
        let receiver = KeyPair::generate();
        let mut tx = Transaction::new_signed(&sender, TEST_CHAIN, 1, receiver.address(), 100, now()).unwrap();
        tx.body.amount = 1_000_000;
        assert!(tx.verify_signature(&registry(&[&sender])).is_err());
    }

    #[test]
    fn spoofed_sender_address_fails_verification() {
        let sender = KeyPair::generate();
        let receiver = KeyPair::generate();
        let attacker = KeyPair::generate();
        let mut tx = Transaction::new_signed(&sender, TEST_CHAIN, 0, receiver.address(), 100, now()).unwrap();
        // Attacker claims sender's address but signs with their own key.
        tx.body.sender_public_key = attacker.public_key().to_bytes();
        tx.signature = attacker.sign(&tx.body.canonical_bytes()).to_bytes();
        assert!(tx.verify_signature(&()).is_err());
    }

    #[test]
    fn a_later_transaction_cannot_be_signed_by_somebody_else() {
        // The registry is now what a signature is checked against, so
        // this is the version of the spoofing test that matters after
        // the key stops travelling: claim the sender's address, sign
        // with your own key, send nothing to identify yourself with.
        let sender = KeyPair::generate();
        let receiver = KeyPair::generate();
        let attacker = KeyPair::generate();
        let mut tx = Transaction::new_signed(&sender, TEST_CHAIN, 1, receiver.address(), 100, now()).unwrap();
        tx.signature = attacker.sign(&tx.body.canonical_bytes()).to_bytes();
        assert!(tx.verify_signature(&registry(&[&sender, &attacker])).is_err());
    }

    #[test]
    fn fee_is_populated_from_amount() {
        let sender = KeyPair::generate();
        let receiver = KeyPair::generate();
        let tx = Transaction::new_signed(&sender, TEST_CHAIN, 1, receiver.address(), 100, now()).unwrap();
        assert_eq!(tx.body.fee, calculate_fee(100).unwrap());
    }

    /// Re-sign `tx`'s body after tampering, so only the fee policy -- not
    /// the signature check -- can reject it. This is what a modified
    /// client would produce.
    fn resign(sender: &KeyPair, mut tx: Transaction, fee: u64) -> Transaction {
        tx.body.fee = fee;
        tx.signature = sender.sign(&tx.body.canonical_bytes()).to_bytes();
        tx
    }

    #[test]
    fn a_transaction_built_the_normal_way_passes_the_fee_policy() {
        let sender = KeyPair::generate();
        let receiver = KeyPair::generate();
        for amount in [0, 1, 999, 100_000, 12_345_678, u64::MAX / 2] {
            let tx = Transaction::new_signed(&sender, TEST_CHAIN, 0, receiver.address(), amount, now()).unwrap();
            assert!(tx.verify_fee().is_ok(), "amount {amount} should carry a policy-conforming fee");
            assert!(tx.verify(&()).is_ok());
        }
    }

    #[test]
    fn a_signed_but_underpaying_fee_is_rejected() {
        let sender = KeyPair::generate();
        let receiver = KeyPair::generate();
        let original = Transaction::new_signed(&sender, TEST_CHAIN, 0, receiver.address(), 100_000, now()).unwrap();
        let expected = original.body.fee;
        assert!(expected > 0);

        for fee in [0, expected - 1] {
            let tx = resign(&sender, original.clone(), fee);
            // The signature is genuine; only the policy catches this.
            assert!(tx.verify_signature(&()).is_ok());
            assert!(
                matches!(tx.verify(&()), Err(CoreError::InvalidFee { declared, expected: e }) if declared == fee && e == expected),
                "fee {fee} should have been rejected"
            );
        }
    }

    #[test]
    fn an_overpaying_fee_is_rejected_too() {
        // The fee is a fixed rate, not a bid: every node has to derive the
        // same number, and a fee that isn't a granularity multiple would
        // also stop splitting evenly among attesters.
        let sender = KeyPair::generate();
        let receiver = KeyPair::generate();
        let original = Transaction::new_signed(&sender, TEST_CHAIN, 0, receiver.address(), 100_000, now()).unwrap();
        let tx = resign(&sender, original.clone(), original.body.fee + crate::fee::FEE_GRANULARITY);
        assert!(matches!(tx.verify(&()), Err(CoreError::InvalidFee { .. })));
    }

    #[test]
    fn different_nonce_gives_different_hash() {
        let sender = KeyPair::generate();
        let receiver = KeyPair::generate();
        let tx1 = Transaction::new_signed(&sender, TEST_CHAIN, 1, receiver.address(), 100, now()).unwrap();
        let tx2 = Transaction::new_signed(&sender, TEST_CHAIN, 2, receiver.address(), 100, now()).unwrap();
        assert_ne!(tx1.hash(), tx2.hash());
    }

}
