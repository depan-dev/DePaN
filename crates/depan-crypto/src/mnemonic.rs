use crate::error::CryptoError;
use crate::hash::sha256;
use crate::keys::KeyPair;
use bip39::Mnemonic;
use zeroize::Zeroize;

/// Number of words in a DePaN wallet mnemonic (24 words = 256 bits of
/// entropy, matching the security level of the MlDsa65 parameter set).
pub const WORD_COUNT: usize = 24;

/// Generate a new random 24-word BIP39 mnemonic for a wallet.
pub fn generate_mnemonic() -> Mnemonic {
    Mnemonic::generate(WORD_COUNT).expect("24 is a valid BIP39 word count")
}

/// Parse and validate a mnemonic phrase entered by a user.
pub fn parse_mnemonic(phrase: &str) -> Result<Mnemonic, CryptoError> {
    Mnemonic::parse(phrase).map_err(|e| CryptoError::InvalidMnemonic(e.to_string()))
}

/// Derive the wallet keypair for a mnemonic (+ optional BIP39 passphrase).
///
/// The BIP39 seed is 64 bytes; key derivation here takes a 32-byte seed,
/// so it's compressed with SHA-256. This keeps the mnemonic as the single
/// backup artifact a user needs to restore their wallet.
///
/// The seeds in between are wiped before it returns: a phone derives the
/// key from typed words once, to pair, and should keep nothing of them.
pub fn keypair_from_mnemonic(mnemonic: &Mnemonic, passphrase: &str) -> KeyPair {
    let mut bip39_seed = mnemonic.to_seed(passphrase);
    let mut seed32 = sha256(&bip39_seed).0;
    bip39_seed.zeroize();
    let keypair = KeyPair::from_seed(&seed32);
    seed32.zeroize();
    keypair
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generated_mnemonic_has_24_words() {
        let m = generate_mnemonic();
        assert_eq!(m.word_count(), WORD_COUNT);
    }

    #[test]
    fn same_mnemonic_gives_same_address() {
        let m = generate_mnemonic();
        let kp1 = keypair_from_mnemonic(&m, "");
        let kp2 = keypair_from_mnemonic(&m, "");
        assert_eq!(kp1.address(), kp2.address());
    }

    /// One known mnemonic, one known address, written down.
    ///
    /// `same_mnemonic_gives_same_address` only shows the derivation is
    /// deterministic within a run; this shows it is the *same*
    /// derivation it was yesterday. Recoverability rests on a chain of
    /// three things -- BIP39, the ChaCha20 stream the seed drives, and
    /// `fn-dsa`'s key generation -- and changing any of them silently
    /// turns every existing wallet's funds into funds nobody can reach.
    /// This is the test that refuses to let that happen quietly.
    ///
    /// If it fails, the question is never "what is the new address".
    ///
    /// It has been changed exactly once, deliberately, and this is the
    /// record of it. Tagging every encoded key with its signature scheme
    /// put the tag inside what an address is the hash of, which moved
    /// every address -- this one from
    /// `depan1bd5ec4eed3d856f0e3f4a7d01c9e615588c2ed69` to the value
    /// below. That was done before any network held anything worth
    /// keeping, which is the only time it could be. Done after, it would
    /// have been a migration of everybody's funds, not an edit to a test.
    ///
    /// Its *text* changed once more, when addresses got a checksum and
    /// came to be written as bech32m: the 20 bytes are still
    /// `f16d5e8dd710449eb388c91a082ac4f37bbbe3a6`, so this is the same
    /// wallet and the same funds, written so that a typo is caught.
    /// And once more when the prefix went from `depan1` (it was
    /// `depan179k4arwhzpzfavugeydqs2ky7damhcaxt64e93`) to `d3p4n1`: again
    /// the same bytes, only the prefix and so the checksum differ.
    /// The bech32m form below was computed independently, with the
    /// BIP-350 reference code, not taken from this crate's output.
    #[test]
    fn a_known_mnemonic_still_derives_its_known_address() {
        let phrase = "abandon abandon abandon abandon abandon abandon abandon abandon \
                      abandon abandon abandon abandon abandon abandon abandon abandon \
                      abandon abandon abandon abandon abandon abandon abandon art";
        let mnemonic = parse_mnemonic(phrase).expect("a valid BIP39 test vector");
        assert_eq!(
            keypair_from_mnemonic(&mnemonic, "").address().to_string(),
            "d3p4n179k4arwhzpzfavugeydqs2ky7damhcaxx3acyz"
        );
        assert_eq!(
            hex::encode(keypair_from_mnemonic(&mnemonic, "").address().0),
            "f16d5e8dd710449eb388c91a082ac4f37bbbe3a6",
            "the bytes underneath are the ones this test has always pinned"
        );
    }

    #[test]
    fn different_passphrase_gives_different_address() {
        let m = generate_mnemonic();
        let kp1 = keypair_from_mnemonic(&m, "");
        let kp2 = keypair_from_mnemonic(&m, "extra-passphrase");
        assert_ne!(kp1.address(), kp2.address());
    }

    #[test]
    fn roundtrip_phrase_parsing() {
        let m = generate_mnemonic();
        let phrase: String = m.words().collect::<Vec<_>>().join(" ");
        let parsed = parse_mnemonic(&phrase).unwrap();
        assert_eq!(
            keypair_from_mnemonic(&m, "").address(),
            keypair_from_mnemonic(&parsed, "").address()
        );
    }
}
