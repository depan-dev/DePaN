//! Cryptographic primitives for DePaN: quantum-resistant signing (FN-DSA),
//! SHA-256 hashing, wallet addresses, and BIP39 mnemonic key derivation.

mod error;
mod hash;
mod keys;
mod mnemonic;
pub mod wallet_file;

pub use error::CryptoError;
pub use hash::{random_bytes32, sha256, sha256_concat, shake256, Hash256, Sha256Writer};
pub use keys::{Address, KeyPair, PublicKey, Scheme, Signature, PUBLIC_KEY_BYTES, SIGNATURE_BYTES};
pub use mnemonic::{generate_mnemonic, keypair_from_mnemonic, parse_mnemonic};

pub use bip39::Mnemonic;
