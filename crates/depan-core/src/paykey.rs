//! The payment key: who may spend from an address, apart from who holds its
//! 24 words. See `docs/betaalsleutel-ontwerp.md`.
//!
//! Without this rule an address *is* its words: the key they derive signs its
//! payments. With it, an address can put a second key on record, the payment
//! key, kept on its owner's node. From then on only that key pays; the words
//! are a recovery key that can ask for a new payment key, which takes effect
//! [`KEY_WAIT_ROUNDS`] later, in plain view on the chain, and which the
//! payment key in force can turn down in the meantime.
//!
//! A chain rule, switched on by update [`PAY_KEY_UPDATE`] at an anchor (see
//! `docs/update-ontwerp.md`). Until then nobody can ask for anything, no
//! address has a payment key, and a payment is checked exactly as before.

use std::borrow::Cow;
use std::collections::BTreeMap;

use depan_crypto::{sha256, Address, Hash256, KeyPair, PublicKey, Signature, PUBLIC_KEY_BYTES, SIGNATURE_BYTES};
use serde::{Deserialize, Serialize};

use crate::chain::ChainId;
use crate::error::CoreError;
use crate::transaction::KeyRegistry;

/// The update that switches the rule on. The release keys give it this id
/// in their proposal; a version that knows the rule lists it in
/// [`crate::KNOWN_UPDATES`].
pub const PAY_KEY_UPDATE: u32 = 1;

/// How long a new payment key waits before it counts: 72 hours of rounds.
pub const KEY_WAIT_ROUNDS: u64 = 72 * 60;

/// How long an address stays shut to requests after two came in within one
/// wait: 72 hours too. Afterwards anybody with the words can ask again, and a
/// new wait starts.
pub const KEY_FREEZE_ROUNDS: u64 = 72 * 60;

fn put_with_length(buf: &mut Vec<u8>, bytes: &[u8]) {
    buf.extend_from_slice(&(bytes.len() as u64).to_be_bytes());
    buf.extend_from_slice(bytes);
}

/// The hash a request names for the key it replaces: of the encoded key.
pub fn key_hash(key: &[u8]) -> Hash256 {
    sha256(key)
}

/// A request, signed with an address's words, for a new payment key.
///
/// It names the key it replaces (`replaces`), so it counts once: after the
/// key changed, or after the address got a payment key at all, the same
/// request is no longer about the key in force. Without that, a request made
/// on an old node could be sent again a year after a move and, unless
/// somebody turned it down, bring the old node's key back.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct KeyRequest {
    /// The key from the words: the address is its hash.
    pub recovery_key: Vec<u8>,
    pub new_key: Vec<u8>,
    /// [`key_hash`] of the payment key in force when this was signed: the
    /// recovery key itself while the address has none of its own.
    pub replaces: Hash256,
    pub signature: Vec<u8>,
}

impl KeyRequest {
    fn signed_bytes(chain_id: ChainId, recovery_key: &[u8], new_key: &[u8], replaces: &Hash256) -> Vec<u8> {
        let mut buf = b"depan-key-request-v1".to_vec();
        buf.extend_from_slice(&chain_id.to_be_bytes());
        put_with_length(&mut buf, recovery_key);
        put_with_length(&mut buf, new_key);
        buf.extend_from_slice(replaces.as_bytes());
        buf
    }

    /// `words` asks for `new_key` to replace the key with hash `replaces`.
    pub fn sign(words: &KeyPair, chain_id: ChainId, new_key: &PublicKey, replaces: Hash256) -> Self {
        let recovery_key = words.public_key().to_bytes();
        let new_key = new_key.to_bytes();
        let signature = words.sign(&Self::signed_bytes(chain_id, &recovery_key, &new_key, &replaces)).to_bytes();
        KeyRequest { recovery_key, new_key, replaces, signature }
    }

    /// The address it is for, or `None` if the recovery key doesn't decode.
    pub fn address(&self) -> Option<Address> {
        Some(PublicKey::from_bytes(&self.recovery_key).ok()?.to_address())
    }

    /// What tells this request from another: what a rejection names.
    pub fn id(&self) -> Hash256 {
        let mut buf = Vec::new();
        self.hash_into(&mut buf);
        sha256(&buf)
    }

    /// Signed by the words of the address it names, for a key that decodes
    /// and isn't the words' own key.
    pub fn verify(&self, chain_id: ChainId) -> Result<(), CoreError> {
        if self.recovery_key.len() != PUBLIC_KEY_BYTES || self.new_key.len() != PUBLIC_KEY_BYTES || self.signature.len() != SIGNATURE_BYTES {
            return Err(CoreError::InvalidRegistration("key request with a key or signature of the wrong size"));
        }
        if self.new_key == self.recovery_key {
            return Err(CoreError::InvalidRegistration("the words can't be a payment key of their own address"));
        }
        PublicKey::from_bytes(&self.new_key)?;
        let words = PublicKey::from_bytes(&self.recovery_key)?;
        let message = Self::signed_bytes(chain_id, &self.recovery_key, &self.new_key, &self.replaces);
        words.verify(&message, &Signature::from_bytes(&self.signature)?)?;
        Ok(())
    }

    pub fn hash_into(&self, buf: &mut Vec<u8>) {
        buf.extend_from_slice(&Self::signed_bytes(ChainId(0), &self.recovery_key, &self.new_key, &self.replaces));
        put_with_length(buf, &self.signature);
    }
}

/// The payment key in force turning a request down: "that's not me". It can
/// at once move what the address holds to `move_to`, so whoever has the words
/// is left with the words of an empty address.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct KeyRejection {
    pub address: Address,
    /// [`KeyRequest::id`] of the request turned down.
    pub request: Hash256,
    pub move_to: Option<Address>,
    /// The payment key in force: the words' own key while the address has
    /// none of its own.
    pub signer_key: Vec<u8>,
    pub signature: Vec<u8>,
}

impl KeyRejection {
    fn signed_bytes(chain_id: ChainId, address: &Address, request: &Hash256, move_to: Option<&Address>) -> Vec<u8> {
        let mut buf = b"depan-key-rejection-v1".to_vec();
        buf.extend_from_slice(&chain_id.to_be_bytes());
        buf.extend_from_slice(&address.0);
        buf.extend_from_slice(request.as_bytes());
        match move_to {
            Some(to) => {
                buf.push(1);
                buf.extend_from_slice(&to.0);
            }
            None => buf.push(0),
        }
        buf
    }

    pub fn sign(payment_key: &KeyPair, chain_id: ChainId, address: Address, request: Hash256, move_to: Option<Address>) -> Self {
        let signature = payment_key.sign(&Self::signed_bytes(chain_id, &address, &request, move_to.as_ref())).to_bytes();
        KeyRejection {
            address,
            request,
            move_to,
            signer_key: payment_key.public_key().to_bytes(),
            signature,
        }
    }

    /// Signed by the key it names. Whether that is the payment key in force
    /// is the list's to say: see `NetworkRegistry::check`.
    pub fn verify(&self, chain_id: ChainId) -> Result<(), CoreError> {
        if self.signer_key.len() != PUBLIC_KEY_BYTES || self.signature.len() != SIGNATURE_BYTES {
            return Err(CoreError::InvalidRegistration("key rejection with a key or signature of the wrong size"));
        }
        if self.move_to == Some(self.address) {
            return Err(CoreError::InvalidRegistration("a rejection can't move an address's coins to itself"));
        }
        let key = PublicKey::from_bytes(&self.signer_key)?;
        let message = Self::signed_bytes(chain_id, &self.address, &self.request, self.move_to.as_ref());
        key.verify(&message, &Signature::from_bytes(&self.signature)?)?;
        Ok(())
    }

    pub fn hash_into(&self, buf: &mut Vec<u8>) {
        buf.extend_from_slice(&Self::signed_bytes(ChainId(0), &self.address, &self.request, self.move_to.as_ref()));
        put_with_length(buf, &self.signer_key);
        put_with_length(buf, &self.signature);
    }
}

/// A request waiting out [`KEY_WAIT_ROUNDS`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingKey {
    pub id: Hash256,
    pub new_key: Vec<u8>,
    /// The round of the block that carried it.
    pub since: u64,
}

impl PendingKey {
    /// The round from which it counts.
    pub fn due(&self) -> u64 {
        self.since.saturating_add(KEY_WAIT_ROUNDS)
    }
}

/// Where an address stands with payment keys. An address with nothing to say
/// has no entry at all.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PayKeyState {
    /// The payment key in force; `None`: the key from the words still pays.
    pub key: Option<Vec<u8>>,
    pub request: Option<PendingKey>,
    /// No requests before this round: two came in within one wait.
    pub frozen_until: Option<u64>,
}

impl PayKeyState {
    pub fn is_empty(&self) -> bool {
        self.key.is_none() && self.request.is_none() && self.frozen_until.is_none()
    }
}

/// Every key that may sign for an address: its payment key where it has one,
/// the key its first payment registered otherwise. What a payment is checked
/// against once the rule is in force; before, `changed` is empty and this is
/// `base` exactly.
pub struct PayKeys<'a, R: KeyRegistry + ?Sized> {
    pub changed: &'a BTreeMap<Address, PayKeyState>,
    pub base: &'a R,
}

impl<R: KeyRegistry + ?Sized> KeyRegistry for PayKeys<'_, R> {
    fn registered_key(&self, address: &Address) -> Option<Cow<'_, [u8]>> {
        match self.changed.get(address).and_then(|state| state.key.as_ref()) {
            Some(key) => Some(Cow::Borrowed(key.as_slice())),
            None => self.base.registered_key(address),
        }
    }

    fn replaced(&self, address: &Address) -> bool {
        self.changed.get(address).is_some_and(|state| state.key.is_some()) || self.base.replaced(address)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CHAIN: ChainId = ChainId(42);

    #[test]
    fn a_request_is_signed_by_the_words_for_another_key() {
        let words = KeyPair::generate();
        let next = KeyPair::generate();
        let replaces = key_hash(&words.public_key().to_bytes());
        let request = KeyRequest::sign(&words, CHAIN, next.public_key(), replaces);
        assert!(request.verify(CHAIN).is_ok());
        assert_eq!(request.address(), Some(words.address()));
        assert!(request.verify(ChainId(43)).is_err(), "another network");

        let mut changed = request.clone();
        changed.new_key = KeyPair::generate().public_key().to_bytes();
        assert!(changed.verify(CHAIN).is_err(), "a key swapped after signing");
        assert_ne!(changed.id(), request.id());

        let own = KeyRequest::sign(&words, CHAIN, words.public_key(), replaces);
        assert!(own.verify(CHAIN).is_err(), "the words can't be their own payment key");
    }

    #[test]
    fn a_rejection_is_signed_by_the_key_it_names() {
        let key = KeyPair::generate();
        let address = KeyPair::generate().address();
        let safe = KeyPair::generate().address();
        let rejection = KeyRejection::sign(&key, CHAIN, address, Hash256::ZERO, Some(safe));
        assert!(rejection.verify(CHAIN).is_ok());
        let mut moved = rejection.clone();
        moved.move_to = Some(KeyPair::generate().address());
        assert!(moved.verify(CHAIN).is_err(), "nobody can redirect the coins in flight");
        let to_itself = KeyRejection::sign(&key, CHAIN, address, Hash256::ZERO, Some(address));
        assert!(to_itself.verify(CHAIN).is_err());
    }

    #[test]
    fn the_proposal_draft_is_for_this_update() {
        let draft: crate::UpdateProposal = serde_json::from_str(include_str!("../../../docs/update-1-betaalsleutel.json")).unwrap();
        assert_eq!(draft.id, PAY_KEY_UPDATE);
        assert!(draft.rule, "a rule of the chain, voted on");
        assert!(crate::KNOWN_UPDATES.contains(&draft.id), "and this version carries it");
    }

    #[test]
    fn the_payment_key_comes_before_the_registered_one() {
        let words = KeyPair::generate();
        let paying = KeyPair::generate();
        let base: std::collections::HashMap<Address, Vec<u8>> = [(words.address(), words.public_key().to_bytes())].into();
        let mut changed = BTreeMap::new();
        let keys = PayKeys { changed: &changed, base: &base };
        assert_eq!(keys.registered_key(&words.address()).as_deref(), Some(words.public_key().to_bytes().as_slice()));
        assert!(!keys.replaced(&words.address()));

        changed.insert(words.address(), PayKeyState { key: Some(paying.public_key().to_bytes()), ..PayKeyState::default() });
        let keys = PayKeys { changed: &changed, base: &base };
        assert_eq!(keys.registered_key(&words.address()).as_deref(), Some(paying.public_key().to_bytes().as_slice()));
        assert!(keys.replaced(&words.address()));
    }
}
