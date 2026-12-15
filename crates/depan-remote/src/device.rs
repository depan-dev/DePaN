//! A phone's device key, and what it signs.
//!
//! ML-DSA-65 (FIPS 204), the scheme an iPhone keeps in its Secure Enclave
//! from iOS 26: the private key never leaves the phone, and using it takes
//! Face ID or the phone's code. The node keeps only the public key.
//!
//! Every statement starts with its own domain string and carries the
//! channel's [`crate::Session::binding`], so a signature is good for one
//! statement on one connection and nothing else. The context string of
//! ML-DSA is left empty: the domain is in the message, which is how the
//! phone's own signing call takes it.

use ml_dsa::{EncodedVerifyingKey, KeyExport, Keypair, MlDsa65, Signature, SigningKey, VerifyingKey};
use sha2::{Digest, Sha256};

use crate::RemoteError;

/// Size of an encoded device public key.
pub const DEVICE_KEY_BYTES: usize = 1952;

/// A device's public key, as the node keeps it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceKey(Vec<u8>);

impl DeviceKey {
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, RemoteError> {
        if bytes.len() != DEVICE_KEY_BYTES {
            return Err(RemoteError::BadDeviceKey);
        }
        Ok(DeviceKey(bytes.to_vec()))
    }

    pub fn from_hex(text: &str) -> Result<Self, RemoteError> {
        Self::from_bytes(&hex::decode(text.trim()).map_err(|_| RemoteError::BadDeviceKey)?)
    }

    pub fn to_hex(&self) -> String {
        hex::encode(&self.0)
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// The short name a node files the device under: 16 hex characters.
    pub fn id(&self) -> String {
        let mut h = Sha256::new();
        h.update(b"DePaN device id\0");
        h.update(&self.0);
        hex::encode(&h.finalize()[..8])
    }

    pub fn verify(&self, message: &[u8], signature: &[u8]) -> Result<(), RemoteError> {
        let encoded = EncodedVerifyingKey::<MlDsa65>::try_from(self.0.as_slice()).map_err(|_| RemoteError::BadDeviceKey)?;
        let key = VerifyingKey::<MlDsa65>::decode(&encoded);
        let signature = Signature::<MlDsa65>::try_from(signature).map_err(|_| RemoteError::BadSignature)?;
        if key.verify_with_context(message, &[], &signature) {
            Ok(())
        } else {
            Err(RemoteError::BadSignature)
        }
    }
}

/// What signs for a device. On an iPhone that is the Secure Enclave, from
/// Swift; here, [`SoftwareDeviceKey`].
pub trait DeviceSigner {
    fn public_key(&self) -> DeviceKey;
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, RemoteError>;
}

/// An ML-DSA-65 key held in memory: for tests, and for a phone without a
/// secure element that can hold one.
pub struct SoftwareDeviceKey(SigningKey<MlDsa65>);

impl SoftwareDeviceKey {
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        let mut s = ml_dsa::Seed::default();
        s.copy_from_slice(seed);
        SoftwareDeviceKey(SigningKey::from_seed(&s))
    }

    pub fn generate() -> Self {
        Self::from_seed(&depan_crypto::random_bytes32())
    }
}

impl DeviceSigner for SoftwareDeviceKey {
    fn public_key(&self) -> DeviceKey {
        DeviceKey(self.0.verifying_key().to_bytes().to_vec())
    }

    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, RemoteError> {
        let signature = self.0.expanded_key().sign_deterministic(message, &[]).map_err(|_| RemoteError::BadSignature)?;
        Ok(signature.encode().to_vec())
    }
}

/// "This device opens this connection."
pub fn hello_statement(binding: &[u8; 32]) -> Vec<u8> {
    [b"DePaN remote v1 hello\0".as_slice(), binding].concat()
}

/// "This device pairs with the one-time code `code`."
pub fn pair_statement(binding: &[u8; 32], code: &str) -> Vec<u8> {
    let code = crate::pairing::normalize_code(code);
    [b"DePaN remote v1 pair\0".as_slice(), binding, &Sha256::digest(code.as_bytes())].concat()
}

/// Signed with the *wallet* key from the 24 words: "the owner of this
/// wallet pairs this device", for pairing without a code.
pub fn words_statement(binding: &[u8; 32], device: &DeviceKey) -> Vec<u8> {
    [b"DePaN remote v1 pair by words\0".as_slice(), binding, &Sha256::digest(device.as_bytes())].concat()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_signature_verifies_for_its_statement_only() {
        let key = SoftwareDeviceKey::from_seed(&[5u8; 32]);
        let public = key.public_key();
        assert_eq!(public.as_bytes().len(), DEVICE_KEY_BYTES);
        let binding = [1u8; 32];
        let signature = key.sign(&hello_statement(&binding)).unwrap();
        public.verify(&hello_statement(&binding), &signature).unwrap();
        assert!(public.verify(&hello_statement(&[2u8; 32]), &signature).is_err(), "another connection");
        assert!(public.verify(&pair_statement(&binding, "X"), &signature).is_err(), "another statement");
        let other = SoftwareDeviceKey::from_seed(&[6u8; 32]).public_key();
        assert!(other.verify(&hello_statement(&binding), &signature).is_err(), "another device");
    }

    #[test]
    fn ids_are_short_and_stable() {
        let key = SoftwareDeviceKey::from_seed(&[5u8; 32]).public_key();
        assert_eq!(key.id().len(), 16);
        assert_eq!(key.id(), DeviceKey::from_hex(&key.to_hex()).unwrap().id());
    }
}
