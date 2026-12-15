use sha2::{Digest, Sha256};
use std::fmt;

/// A 32-byte SHA-256 digest. Like [`crate::Address`] (and unlike
/// [`crate::PublicKey`]/[`crate::Signature`], which stay serde-free by
/// design), this carries no sensitive key material, so deriving
/// `Serialize`/`Deserialize` directly is safe -- needed so a hash can
/// travel as protocol message metadata (e.g. which transaction a set of
/// fee attestations is for) without a manual byte round-trip at the call
/// site.
#[derive(Clone, Copy, Default, PartialEq, Eq, Hash, PartialOrd, Ord, serde::Serialize, serde::Deserialize)]
pub struct Hash256(pub [u8; 32]);

impl Hash256 {
    pub const ZERO: Hash256 = Hash256([0u8; 32]);

    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Hash256(bytes)
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl AsRef<[u8]> for Hash256 {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Display for Hash256 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", hex::encode(self.0))
    }
}

impl fmt::Debug for Hash256 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Hash256({})", hex::encode(self.0))
    }
}

/// Hash a single byte slice with SHA-256.
pub fn sha256(data: &[u8]) -> Hash256 {
    let mut hasher = Sha256::new();
    hasher.update(data);
    Hash256(hasher.finalize().into())
}

/// SHA-256 over whatever is written to it, without holding it all: for
/// hashing something serialized straight into the hash.
#[derive(Default)]
pub struct Sha256Writer(Sha256);

impl Sha256Writer {
    pub fn new() -> Self {
        Sha256Writer(Sha256::new())
    }

    pub fn finish(self) -> Hash256 {
        Hash256(self.0.finalize().into())
    }
}

impl std::io::Write for Sha256Writer {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.update(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Fill `out` with SHAKE256 of `data`: as many bytes as asked for, from one
/// input. FN-DSA's own implementation, so this adds no dependency.
pub fn shake256(data: &[u8], out: &mut [u8]) {
    let mut shake = fn_dsa::SHAKE256::new();
    shake.inject(data);
    shake.flip();
    shake.extract(out);
}

/// 32 bytes from the operating system's cryptographic random source.
///
/// For values that have to be unguessable rather than merely distinct --
/// see [`depan_core::PaymentReference`](../depan_core/struct.PaymentReference.html).
/// Not for keys: those come from [`crate::KeyPair`], which goes through
/// FN-DSA's own generation.
///
/// Panics if the OS cannot supply randomness. There is no sensible way
/// to carry on without it: a predictable token is worse than no token,
/// and quietly falling back to a weaker source is how that happens.
pub fn random_bytes32() -> [u8; 32] {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes).expect("the operating system must be able to supply random bytes");
    bytes
}

/// Hash the concatenation of two 32-byte digests, as used when combining
/// Merkle tree sibling nodes.
pub fn sha256_concat(a: &Hash256, b: &Hash256) -> Hash256 {
    let mut hasher = Sha256::new();
    hasher.update(a.as_bytes());
    hasher.update(b.as_bytes());
    Hash256(hasher.finalize().into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_is_deterministic() {
        let a = sha256(b"depan");
        let b = sha256(b"depan");
        assert_eq!(a, b);
    }

    #[test]
    fn sha256_differs_on_different_input() {
        assert_ne!(sha256(b"depan"), sha256(b"DePaN"));
    }

    #[test]
    fn display_matches_hex_encode() {
        let h = sha256(b"depan");
        assert_eq!(h.to_string(), hex::encode(h.as_bytes()));
    }
}
