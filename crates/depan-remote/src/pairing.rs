//! Pairing: the QR code a node shows, its one-time code, and the three
//! check words both screens show.
//!
//! ```text
//! depan-pair:1?n=node.example.org:7101&fp=<64 hex>&c=K7QF9XMD2HWAPL4CQ3ZR&chain=1001
//! ```
//!
//! - `n`: where the node can be reached, host and port: its P2P port.
//! - `fp`: the fingerprint of its channel key, which the phone pins.
//! - `c`: the one-time code, 20 characters (100 bits), valid for five
//!   minutes and for one pairing. Shown as `K7QF-9XMD-2HWA-PL4C-Q3ZR` for
//!   typing.
//! - `chain`: the chain id, so a phone never pairs a test chain's node as
//!   a real one.

use sha2::{Digest, Sha256};

use crate::RemoteError;

/// The scheme of a pairing link.
pub const SCHEME: &str = "depan-pair:1";

/// Crockford's base32: no I, L, O or U, so nothing reads as something else.
const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

/// Characters in a code.
pub const CODE_CHARS: usize = 20;

/// What a pairing QR code says.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PairLink {
    pub node: String,
    pub fingerprint: [u8; 32],
    pub code: String,
    pub chain: u64,
}

impl PairLink {
    pub fn to_uri(&self) -> String {
        format!(
            "{SCHEME}?n={}&fp={}&c={}&chain={}",
            self.node,
            hex::encode(self.fingerprint),
            normalize_code(&self.code),
            self.chain
        )
    }

    pub fn parse(uri: &str) -> Result<Self, RemoteError> {
        let bad = |what: &str| RemoteError::BadLink(what.to_string());
        let rest = uri.trim().strip_prefix(SCHEME).ok_or_else(|| bad("not a DePaN pairing code"))?;
        let query = rest.strip_prefix('?').ok_or_else(|| bad("no details in it"))?;
        let (mut node, mut fingerprint, mut code, mut chain) = (None, None, None, None);
        for pair in query.split('&') {
            let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
            match key {
                "n" => node = Some(value.to_string()),
                "fp" => {
                    let bytes = hex::decode(value).map_err(|_| bad("fingerprint"))?;
                    fingerprint = Some(<[u8; 32]>::try_from(bytes).map_err(|_| bad("fingerprint"))?);
                }
                "c" => code = Some(normalize_code(value)),
                "chain" => chain = Some(value.parse().map_err(|_| bad("chain"))?),
                _ => {}
            }
        }
        let link = PairLink {
            node: node.filter(|n| !n.is_empty()).ok_or_else(|| bad("node address"))?,
            fingerprint: fingerprint.ok_or_else(|| bad("fingerprint"))?,
            code: code.ok_or_else(|| bad("code"))?,
            chain: chain.ok_or_else(|| bad("chain"))?,
        };
        if link.code.len() != CODE_CHARS {
            return Err(bad("code"));
        }
        Ok(link)
    }
}

/// A fresh one-time code.
pub fn new_code() -> String {
    let random = depan_crypto::random_bytes32();
    random[..CODE_CHARS].iter().map(|b| ALPHABET[(*b & 31) as usize] as char).collect()
}

/// A code as people type it: in groups of four, with dashes.
pub fn grouped(code: &str) -> String {
    let code = normalize_code(code);
    code.as_bytes().chunks(4).map(|c| std::str::from_utf8(c).unwrap_or("")).collect::<Vec<_>>().join("-")
}

/// A code as typed, read the way it was meant: dashes and spaces dropped,
/// lower case raised, and the letters that look like digits taken as them.
pub fn normalize_code(code: &str) -> String {
    code.chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| match c.to_ascii_uppercase() {
            'O' => '0',
            'I' | 'L' => '1',
            c => c,
        })
        .collect()
}

/// The hash a node keeps of a code instead of the code itself.
pub fn code_hash(code: &str) -> String {
    hex::encode(Sha256::digest(normalize_code(code).as_bytes()))
}

/// Three words from this connection, shown on the phone and on the node:
/// if they match, the phone talks to the node on the screen and to
/// nothing in between.
pub fn check_words(binding: &[u8; 32]) -> [&'static str; 3] {
    let digest = Sha256::digest([b"DePaN check words\0".as_slice(), binding].concat());
    let words = bip39::Language::English.word_list();
    let bits = u64::from_be_bytes(digest[..8].try_into().expect("8 bytes"));
    [0, 1, 2].map(|i| words[((bits >> (64 - 11 * (i + 1))) & 0x7ff) as usize])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_link_reads_back() {
        let link = PairLink { node: "nas.example:7101".into(), fingerprint: [7u8; 32], code: new_code(), chain: 1001 };
        assert_eq!(PairLink::parse(&link.to_uri()).unwrap(), link);
        assert!(PairLink::parse("bitcoin:abc").is_err());
    }

    #[test]
    fn a_typed_code_is_the_code() {
        let code = new_code();
        assert_eq!(code.len(), CODE_CHARS);
        assert_eq!(normalize_code(&grouped(&code).to_lowercase()), code);
        assert_eq!(normalize_code("o1-il"), "0111");
        assert_eq!(code_hash(&grouped(&code)), code_hash(&code));
    }

    #[test]
    fn check_words_are_three_and_follow_the_connection() {
        let a = check_words(&[1u8; 32]);
        assert_eq!(a, check_words(&[1u8; 32]));
        assert_ne!(a, check_words(&[2u8; 32]));
    }
}
