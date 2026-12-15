use std::fmt;
use std::sync::Mutex;

use fn_dsa::{
    signature_size, sign_key_size, vrfy_key_size, KeyPairGenerator, KeyPairGeneratorStandard,
    SigningKey as _, SigningKeyStandard, VerifyingKey as _, VerifyingKeyStandard, DOMAIN_NONE, FN_DSA_LOGN_1024,
    HASH_ID_RAW,
};
use rand_chacha::ChaCha20Rng;
use rand_chacha::rand_core::SeedableRng;

use zeroize::Zeroize;

use crate::error::CryptoError;
use crate::hash::{random_bytes32, sha256};

/// The FN-DSA (Falcon) parameter set used throughout DePaN: degree
/// 1024, NIST security category 5.
///
/// Chosen over ML-DSA-65, which this replaced, on a measurement rather
/// than a preference. At category 5 it is a *stronger* parameter set
/// than the category 3 it replaced, and smaller and faster on every
/// axis that a block pays for: a signature is 1280 bytes against 3309,
/// a public key 1793 against 1952, verification 35 µs against 45, and
/// decoding a public key 12.5 µs against 100. A full block went from
/// 3.90 MB to 1.58 MB, and a year of them from 1.95 TB to 0.79 TB.
///
/// What it costs is generating a keypair: 17 ms against 0.65 ms. A
/// wallet does that once and nobody notices; a test suite that makes
/// thousands of throwaway keys notices a great deal.
///
/// Two things to know before trusting this with anything real. FIPS 206
/// is not published yet, so the encoding may still change before the
/// standard is final. And Falcon signs using floating-point arithmetic,
/// which makes a constant-time implementation hard; the side-channel
/// risk is in *signing*, not in verifying.
///
/// The first of those no longer means starting the network again: see
/// [`Scheme`].
const LOGN: u32 = FN_DSA_LOGN_1024;

/// Which signature scheme a key or a signature belongs to, written as
/// the first byte of every encoded one.
///
/// What lets the network change its signature scheme without starting
/// again. The scheme in use is FN-DSA-1024 as the FIPS 206 *draft*
/// specifies it, and the standard is not final: if its encoding changes,
/// the final one gets a new tag beside this one. Nodes accept both for a
/// transition, people move their funds to an address whose key carries
/// the new tag, and then the old tag stops being accepted. Without the
/// tag, a changed encoding would be indistinguishable from a corrupt
/// one, and the only way forward would be a new chain.
///
/// The tag is part of what an [`Address`] is the hash of, on purpose: an
/// address commits to its scheme, so the same raw bytes offered under a
/// different scheme -- where they would mean something else -- are a
/// different address and cannot be passed off as this one.
///
/// Tag 0 is never a scheme, so a buffer of zeroes is never a key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scheme {
    /// FN-DSA-1024 per the FIPS 206 draft, via `fn-dsa` 0.4.
    FnDsa1024Draft,
    /// A second scheme that exists only in this crate's own tests.
    ///
    /// With one real scheme, a signature can never carry a different
    /// scheme from its key, so the rule that matters most during a
    /// migration -- one scheme's signature never verifies against
    /// another's key -- would be unreachable and untested until the day
    /// it was needed. A mutation check showed exactly that. This makes
    /// it reachable now. Invisible to every other crate.
    #[cfg(test)]
    TestOnly,
}

impl Scheme {
    /// The scheme new keys and signatures are made with.
    pub const CURRENT: Scheme = Scheme::FnDsa1024Draft;

    pub const fn tag(self) -> u8 {
        match self {
            Scheme::FnDsa1024Draft => 1,
            #[cfg(test)]
            Scheme::TestOnly => 255,
        }
    }

    pub const fn from_tag(tag: u8) -> Option<Scheme> {
        match tag {
            1 => Some(Scheme::FnDsa1024Draft),
            #[cfg(test)]
            255 => Some(Scheme::TestOnly),
            _ => None,
        }
    }
}

/// A signature and a public key as the scheme itself encodes them,
/// before the tag.
const RAW_SIGNATURE_BYTES: usize = 1280;
const RAW_PUBLIC_KEY_BYTES: usize = 1793;

/// Encoded size of a signature, in bytes: the scheme tag and the
/// FN-DSA-1024 signature after it.
///
/// Stated here because callers need it to reason about *size* rather
/// than to sign anything: a DePaN message is mostly signatures, so
/// bounding how large a message may be means counting them. See
/// `depan_node::protocol` and `depan_core::MAX_BLOCK_TRANSACTIONS`.
/// Checked against the parameter set at compile time below, so it
/// cannot quietly drift. When a second scheme arrives these become the
/// larger of the two, since a size cap has to fit either.
pub const SIGNATURE_BYTES: usize = 1 + RAW_SIGNATURE_BYTES;

/// Encoded size of a public key, in bytes: tag and key. See
/// [`SIGNATURE_BYTES`].
pub const PUBLIC_KEY_BYTES: usize = 1 + RAW_PUBLIC_KEY_BYTES;

/// A quantum-resistant (FN-DSA) private signing key.
///
/// Behind a `Mutex` because signing takes `&mut self` -- Falcon's
/// sampler carries state -- while every caller here holds a `KeyPair`
/// by shared reference, often inside an `Arc<Node>`. Signing is the one
/// operation a node does twice a round, so serialising it costs
/// nothing that matters.
///
/// Boxed because an expanded Falcon-1024 signing key is 116 KB. Left on
/// the stack it overflowed a test thread outright, and a `KeyPair` is
/// something tests make by the hundred. The heap is where a thing that
/// size belongs whatever the stack would tolerate.
pub struct PrivateKey(Mutex<Box<SigningKeyStandard>>);

/// A quantum-resistant (FN-DSA) public verifying key.
///
/// Kept encoded, and decoded for each verification. Decoding is 12.5 µs
/// against 35 µs to verify, so this is a third of the work rather than
/// the two thirds it was under ML-DSA -- and keeping the bytes is what
/// lets a key be cloned, compared and written down without a second
/// representation to keep in step.
#[derive(Clone)]
pub struct PublicKey {
    scheme: Scheme,
    raw: [u8; RAW_PUBLIC_KEY_BYTES],
}

/// An FN-DSA signature over a message.
pub struct Signature {
    scheme: Scheme,
    raw: [u8; RAW_SIGNATURE_BYTES],
}

pub struct KeyPair {
    private: PrivateKey,
    public: PublicKey,
    /// A digest of the encoded signing key: see [`Self::derive_secret`].
    secret: [u8; 32],
}

/// The signing key wipes itself (`fn-dsa` zeroizes on drop); this wipes
/// the digest kept next to it.
impl Drop for KeyPair {
    fn drop(&mut self) {
        self.secret.zeroize();
    }
}

impl KeyPair {
    /// Deterministically derive a keypair from a 32-byte seed, e.g. produced
    /// from a BIP39 mnemonic (see [`crate::mnemonic`]).
    ///
    /// Falcon's key generation draws from a random source rather than
    /// expanding a seed, so the seed is turned into one: a ChaCha20
    /// stream, which is deterministic given the same 32 bytes. That
    /// makes this chain of three things -- the mnemonic, ChaCha20, and
    /// `fn-dsa`'s generator -- what a wallet's recoverability rests on.
    /// Change any of them and the same words produce a different
    /// address, which is to say somebody's funds become unreachable.
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        let mut rng = ChaCha20Rng::from_seed(*seed);
        Self::from_rng(&mut rng)
    }

    /// Generate a fresh keypair from the OS random number generator.
    /// Intended for tests and throwaway keys; real wallets should derive
    /// keys from a BIP39 mnemonic via [`Self::from_seed`] so they can be
    /// backed up and restored.
    pub fn generate() -> Self {
        let mut rng = ChaCha20Rng::from_seed(random_bytes32());
        Self::from_rng(&mut rng)
    }

    fn from_rng(rng: &mut ChaCha20Rng) -> Self {
        let mut signing = vec![0u8; sign_key_size(LOGN)];
        let mut verifying = vec![0u8; vrfy_key_size(LOGN)];
        KeyPairGeneratorStandard::default().keygen(LOGN, rng, &mut signing, &mut verifying);

        let mut secret_input = b"depan-keypair-secret-v1".to_vec();
        secret_input.extend_from_slice(&signing);
        let secret = *crate::sha256(&secret_input).as_bytes();
        secret_input.zeroize();
        let decoded = SigningKeyStandard::decode(&signing).expect("a key we just generated decodes");
        signing.zeroize();
        let verifying: [u8; RAW_PUBLIC_KEY_BYTES] = verifying
            .try_into()
            .expect("the parameter set fixes the public key length");
        KeyPair {
            private: PrivateKey(Mutex::new(Box::new(decoded))),
            public: PublicKey {
                scheme: Scheme::CURRENT,
                raw: verifying,
            },
            secret,
        }
    }

    /// 32 bytes only this key's holder can work out, for `label`: the same
    /// for the same key and label, every time, and nothing about the key
    /// or any other label's bytes follows from them. For secrets a node
    /// needs to be able to make again, like its hash chain for the committee
    /// seed, so that losing a file never loses one.
    pub fn derive_secret(&self, label: &[u8]) -> [u8; 32] {
        let mut buf = b"depan-derived-secret-v1".to_vec();
        buf.extend_from_slice(&self.secret);
        buf.extend_from_slice(label);
        *crate::sha256(&buf).as_bytes()
    }

    pub fn sign(&self, message: &[u8]) -> Signature {
        let mut signature = [0u8; RAW_SIGNATURE_BYTES];
        let mut rng = ChaCha20Rng::from_seed(random_bytes32());
        self.private
            .0
            .lock()
            .expect("the signing key mutex is never poisoned -- nothing here panics while holding it")
            .sign(&mut rng, &DOMAIN_NONE, &HASH_ID_RAW, message, &mut signature);
        Signature {
            scheme: self.public.scheme,
            raw: signature,
        }
    }

    pub fn public_key(&self) -> &PublicKey {
        &self.public
    }

    pub fn address(&self) -> Address {
        self.public.to_address()
    }
}

impl PublicKey {
    /// Verify `signature` over `message`.
    ///
    /// A signature from one scheme never verifies against a key from
    /// another, even if the bytes would. The scheme is part of what the
    /// signer committed to -- through the address -- and checking under
    /// a different one would be checking a claim nobody made.
    pub fn verify(&self, message: &[u8], signature: &Signature) -> Result<(), CryptoError> {
        if signature.scheme != self.scheme {
            return Err(CryptoError::InvalidSignature);
        }
        let key = VerifyingKeyStandard::decode(&self.raw).ok_or(CryptoError::InvalidKeyEncoding(
            "public key bytes are the right length but not a valid key".into(),
        ))?;
        if key.verify(&signature.raw, &DOMAIN_NONE, &HASH_ID_RAW, message) {
            return Ok(());
        }
        Err(CryptoError::InvalidSignature)
    }

    pub fn scheme(&self) -> Scheme {
        self.scheme
    }

    /// Derive the wallet [`Address`] for this public key: the first 20
    /// bytes of SHA-256 over the *encoded* key, tag included -- so an
    /// address commits to its scheme. See [`Scheme`].
    pub fn to_address(&self) -> Address {
        let digest = sha256(&self.to_bytes());
        let mut bytes = [0u8; 20];
        bytes.copy_from_slice(&digest.as_bytes()[..20]);
        Address(bytes)
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(PUBLIC_KEY_BYTES);
        out.push(self.scheme.tag());
        out.extend_from_slice(&self.raw);
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        let (&tag, raw) = bytes
            .split_first()
            .ok_or_else(|| CryptoError::InvalidKeyEncoding("empty verifying key".into()))?;
        let scheme = Scheme::from_tag(tag).ok_or(CryptoError::UnknownScheme(tag))?;
        let raw: [u8; RAW_PUBLIC_KEY_BYTES] = raw
            .try_into()
            .map_err(|_| CryptoError::InvalidKeyEncoding("wrong verifying key length".into()))?;
        // Checked here rather than at every verification: a key that
        // isn't one should be refused where it enters the system, not
        // quietly carried around until something tries to use it.
        if VerifyingKeyStandard::decode(&raw).is_none() {
            return Err(CryptoError::InvalidKeyEncoding("malformed verifying key bytes".into()));
        }
        Ok(PublicKey { scheme, raw })
    }
}

impl Signature {
    pub fn scheme(&self) -> Scheme {
        self.scheme
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(SIGNATURE_BYTES);
        out.push(self.scheme.tag());
        out.extend_from_slice(&self.raw);
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        let (&tag, raw) = bytes
            .split_first()
            .ok_or_else(|| CryptoError::InvalidKeyEncoding("empty signature".into()))?;
        let scheme = Scheme::from_tag(tag).ok_or(CryptoError::UnknownScheme(tag))?;
        let raw: [u8; RAW_SIGNATURE_BYTES] = raw
            .try_into()
            .map_err(|_| CryptoError::InvalidKeyEncoding("wrong signature length".into()))?;
        Ok(Signature { scheme, raw })
    }
}

/// The sizes this module hardcodes, checked against what the parameter
/// set actually says rather than taken on trust. A constant that drifts
/// from the scheme would move every message size cap in the system onto
/// the wrong number.
const _: () = {
    assert!(RAW_SIGNATURE_BYTES == signature_size(LOGN));
    assert!(RAW_PUBLIC_KEY_BYTES == vrfy_key_size(LOGN));
    assert!(Scheme::CURRENT.tag() != 0, "tag 0 must never be a scheme");
};

/// A DePaN wallet address: the first 20 bytes of SHA-256(public_key).
///
/// Unlike [`PublicKey`]/[`Signature`], which stay serde-free by design
/// so key material never travels by accident, `Address` is just a
/// 20-byte hash with no
/// sensitive key material, so deriving `Serialize`/`Deserialize` directly
/// is safe and avoids callers manually round-tripping `[u8; 20]` at every
/// API boundary that needs to send an address over the wire.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, serde::Serialize, serde::Deserialize)]
pub struct Address(pub [u8; 20]);

/// The human-readable part of every address: the `d3p4n` in `d3p4n1…`.
/// Lower case, as bech32 writes it; all capitals is accepted too (QR codes).
const ADDRESS_HRP: bech32::Hrp = bech32::Hrp::parse_unchecked("d3p4n");

/// An address is written as bech32m (BIP-350): `d3p4n`, the separator
/// `1`, the 20 bytes in a 32-letter alphabet, then a 6-letter checksum.
///
/// The checksum is the point. Without one -- as this was until it was
/// first used by someone other than its author -- every mistyped
/// character produced another perfectly valid address, and a payment to
/// it was simply gone. bech32m is guaranteed to catch any error in up
/// to four characters, and all but about one in a billion beyond that,
/// and its alphabet leaves out `1`, `b`, `i` and `o`, the characters
/// most easily misread for others.
///
/// Only the text changes: the 20 bytes, what they hash and how they
/// travel between nodes are exactly what they were.
impl fmt::Display for Address {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        bech32::encode_lower_to_fmt::<bech32::Bech32m, _>(f, ADDRESS_HRP, &self.0).map_err(|_| fmt::Error)
    }
}

impl fmt::Debug for Address {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Address({self})")
    }
}

impl std::str::FromStr for Address {
    type Err = CryptoError;

    /// Parses the [`Display`](fmt::Display) format and nothing else.
    ///
    /// It used to accept bare hex without the `depan1` too, for
    /// convenience. An address is the one thing in a payment that must
    /// never be a convenience: anything accepted without its checksum is
    /// a typo that goes through.
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        use bech32::primitives::decode::{CheckedHrpstring, CheckedHrpstringError, ChecksumError};

        let s = s.trim();
        if is_old_hex_address(s) {
            return Err(CryptoError::InvalidAddress(
                "it is in the old format without a checksum, which is no longer accepted; \
                 ask for the address again"
                    .into(),
            ));
        }
        let parsed = CheckedHrpstring::new::<bech32::Bech32m>(s).map_err(|e| match e {
            CheckedHrpstringError::Checksum(ChecksumError::InvalidResidue(_)) => CryptoError::InvalidAddress(
                "its checksum does not match, so a character is wrong; check it against the original".into(),
            ),
            other => CryptoError::InvalidAddress(format!("it is not written the way an address is ({other})")),
        })?;
        if parsed.hrp() == OLD_ADDRESS_HRP {
            // Same 20 bytes, checksum verified under the old prefix: say
            // what it is written as now rather than taking it silently,
            // so the old form stops circulating.
            let bytes: Vec<u8> = parsed.byte_iter().collect();
            let now = <[u8; 20]>::try_from(bytes).map(|b| format!(", which is now written {}", Address(b))).unwrap_or_default();
            return Err(CryptoError::InvalidAddress(format!(
                "it starts with `depan1`, the prefix addresses had before they became `d3p4n1`{now}"
            )));
        }
        if parsed.hrp() != ADDRESS_HRP {
            return Err(CryptoError::InvalidAddress(format!(
                "it starts with `{}1`, so it belongs to some other network or coin, not DePaN",
                parsed.hrp()
            )));
        }
        let bytes: Vec<u8> = parsed.byte_iter().collect();
        let bytes: [u8; 20] = bytes.try_into().map_err(|bytes: Vec<u8>| {
            CryptoError::InvalidAddress(format!("it holds {} bytes, where an address holds 20", bytes.len()))
        })?;
        Ok(Address(bytes))
    }
}

/// The prefix addresses were written with until they became `d3p4n1`.
/// Recognised only to point at the new form, never accepted.
const OLD_ADDRESS_HRP: bech32::Hrp = bech32::Hrp::parse_unchecked("depan");

/// `depan1` and 40 hex characters: how addresses were written before
/// they had a checksum. Recognised only to say so by name, never parsed.
fn is_old_hex_address(s: &str) -> bool {
    s.strip_prefix("depan1")
        .is_some_and(|rest| rest.len() == 40 && rest.bytes().all(|b| b.is_ascii_hexdigit()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_stated_key_and_signature_sizes_are_the_real_ones() {
        // Everything that bounds a message's size counts in these, so a
        // drift here would silently loosen or break those bounds.
        let kp = KeyPair::generate();
        assert_eq!(kp.public_key().to_bytes().len(), PUBLIC_KEY_BYTES);
        assert_eq!(kp.sign(b"anything").to_bytes().len(), SIGNATURE_BYTES);
    }

    #[test]
    fn every_encoded_key_and_signature_says_its_scheme_first() {
        let kp = KeyPair::generate();
        assert_eq!(kp.public_key().to_bytes()[0], Scheme::CURRENT.tag());
        assert_eq!(kp.sign(b"anything").to_bytes()[0], Scheme::CURRENT.tag());
        assert_eq!(kp.public_key().scheme(), Scheme::CURRENT);
    }

    #[test]
    fn a_key_or_signature_from_an_unknown_scheme_is_refused_by_name() {
        // What a node running this version sees during a migration it
        // predates: not "corrupt", which would be wrong, but "a scheme I
        // do not know", which is what it is.
        let kp = KeyPair::generate();
        let mut key = kp.public_key().to_bytes();
        let mut sig = kp.sign(b"anything").to_bytes();
        key[0] = 2;
        sig[0] = 2;
        assert!(matches!(PublicKey::from_bytes(&key), Err(CryptoError::UnknownScheme(2))));
        assert!(matches!(Signature::from_bytes(&sig), Err(CryptoError::UnknownScheme(2))));
    }

    #[test]
    fn a_buffer_of_zeroes_is_never_a_key() {
        // Tag 0 is reserved so that an uninitialised or wiped buffer
        // fails as "no such scheme" rather than reaching the decoder.
        assert!(matches!(
            PublicKey::from_bytes(&[0u8; PUBLIC_KEY_BYTES]),
            Err(CryptoError::UnknownScheme(0))
        ));
    }

    #[test]
    fn an_address_commits_to_the_scheme() {
        // The address is the hash of the *tagged* key. The same raw
        // bytes under another scheme would hash differently, so they
        // could not be passed off as this address.
        let kp = KeyPair::from_seed(&[7u8; 32]);
        let tagged = kp.public_key().to_bytes();
        let mut untagged_hash = [0u8; 20];
        untagged_hash.copy_from_slice(&sha256(&tagged[1..]).as_bytes()[..20]);
        assert_ne!(kp.address().0, untagged_hash, "the tag is part of what the address is the hash of");

        let mut tagged_hash = [0u8; 20];
        tagged_hash.copy_from_slice(&sha256(&tagged).as_bytes()[..20]);
        assert_eq!(kp.address().0, tagged_hash);
    }

    #[test]
    fn a_signature_never_verifies_under_another_scheme() {
        // The rule a migration rests on. The signature bytes here are
        // genuine and would verify -- only the scheme they are labelled
        // with differs from the key's. That must be enough to refuse:
        // the signer committed to one scheme, and checking the bytes
        // under another is checking a claim nobody made.
        let kp = KeyPair::generate();
        let genuine = kp.sign(b"m");
        assert!(kp.public_key().verify(b"m", &genuine).is_ok(), "the bytes themselves are valid");

        let relabelled = Signature {
            scheme: Scheme::TestOnly,
            raw: genuine.raw,
        };
        assert!(
            matches!(kp.public_key().verify(b"m", &relabelled), Err(CryptoError::InvalidSignature)),
            "the same valid bytes under another scheme must not verify"
        );
    }

    #[test]
    fn a_key_round_trips_through_its_encoding() {
        let kp = KeyPair::generate();
        let decoded = PublicKey::from_bytes(&kp.public_key().to_bytes()).unwrap();
        assert_eq!(decoded.to_address(), kp.address());
        let sig = Signature::from_bytes(&kp.sign(b"m").to_bytes()).unwrap();
        assert!(decoded.verify(b"m", &sig).is_ok());
    }

    #[test]
    fn sign_and_verify_roundtrip() {
        let kp = KeyPair::generate();
        let msg = b"Alice pays Bob 10 DePaN";
        let sig = kp.sign(msg);
        assert!(kp.public_key().verify(msg, &sig).is_ok());
    }

    #[test]
    fn verify_rejects_tampered_message() {
        let kp = KeyPair::generate();
        let sig = kp.sign(b"Alice pays Bob 10 DePaN");
        assert!(kp
            .public_key()
            .verify(b"Alice pays Bob 99 DePaN", &sig)
            .is_err());
    }

    #[test]
    fn verify_rejects_wrong_key() {
        let kp1 = KeyPair::generate();
        let kp2 = KeyPair::generate();
        let sig = kp1.sign(b"hello");
        assert!(kp2.public_key().verify(b"hello", &sig).is_err());
    }

    #[test]
    fn from_seed_is_deterministic() {
        let seed = [7u8; 32];
        let kp1 = KeyPair::from_seed(&seed);
        let kp2 = KeyPair::from_seed(&seed);
        assert_eq!(kp1.address(), kp2.address());
    }

    #[test]
    fn address_display_then_parse_roundtrips() {
        let address = KeyPair::generate().address();
        let parsed: Address = address.to_string().parse().unwrap();
        assert_eq!(address, parsed);
    }

    /// The bech32 alphabet, in the order BIP-173 gives it.
    const BECH32_ALPHABET: &str = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";

    fn checksum_refusal(text: &str) -> bool {
        matches!(text.parse::<Address>(), Err(CryptoError::InvalidAddress(why)) if why.contains("checksum"))
    }

    #[test]
    fn an_address_is_written_as_bech32m_under_d3p4n() {
        // Pinned against an independent implementation (the BIP-350
        // reference code in Python), so this checks the encoding and not
        // merely that the crate agrees with itself.
        assert_eq!(Address([0xab; 20]).to_string(), "d3p4n14w46h2at4w46h2at4w46h2at4w46h2atpm4rc8");
        assert_eq!(Address([0; 20]).to_string(), "d3p4n1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqwk0fw8");
    }

    #[test]
    fn every_single_mistyped_character_is_caught() {
        // Exhaustive over one address: every position after the `1`,
        // every other letter of the alphabet. 38 positions x 31 wrong
        // letters, and none of them may come out as some other address.
        let address = Address([0xab; 20]).to_string();
        let data_start = "d3p4n1".len();
        let mut tried = 0;
        for position in data_start..address.len() {
            for wrong in BECH32_ALPHABET.chars().filter(|&c| c != address.as_bytes()[position] as char) {
                let mut typo = address.clone();
                typo.replace_range(position..position + 1, &wrong.to_string());
                assert!(checksum_refusal(&typo), "{typo} was accepted");
                tried += 1;
            }
        }
        assert_eq!(tried, 38 * 31);
    }

    #[test]
    fn two_swapped_neighbours_are_caught() {
        let address = KeyPair::from_seed(&[7u8; 32]).address().to_string();
        let bytes = address.as_bytes();
        for i in "d3p4n1".len()..address.len() - 1 {
            if bytes[i] == bytes[i + 1] {
                continue;
            }
            let mut swapped = bytes.to_vec();
            swapped.swap(i, i + 1);
            assert!(checksum_refusal(std::str::from_utf8(&swapped).unwrap()), "swap at {i} was accepted");
        }
    }

    #[test]
    fn a_dropped_or_extra_character_is_refused() {
        let address = Address([0xab; 20]).to_string();
        let mut dropped = address.clone();
        dropped.remove(20);
        let mut extra = address.clone();
        extra.insert(20, 'q');
        assert!(dropped.parse::<Address>().is_err());
        assert!(extra.parse::<Address>().is_err());
    }

    #[test]
    fn the_old_unchecked_forms_are_refused_by_name() {
        let address = Address([0xab; 20]);
        let old = format!("depan1{}", hex::encode(address.0));
        match old.parse::<Address>() {
            Err(CryptoError::InvalidAddress(why)) => assert!(why.contains("old format"), "{why}"),
            other => panic!("the old hex form must be refused, got {other:?}"),
        }
        assert!(hex::encode(address.0).parse::<Address>().is_err(), "bare hex is not an address");
    }

    #[test]
    fn the_old_depan1_prefix_is_refused_with_the_new_form() {
        // The old pinned vector for these bytes, under the old prefix.
        match "depan14w46h2at4w46h2at4w46h2at4w46h2atvsaze5".parse::<Address>() {
            Err(CryptoError::InvalidAddress(why)) => {
                assert!(why.contains("d3p4n14w46h2at4w46h2at4w46h2at4w46h2atpm4rc8"), "{why}")
            }
            other => panic!("the old prefix must be refused, got {other:?}"),
        }
    }

    #[test]
    fn another_coins_address_is_refused_by_name() {
        // A valid bech32m string with a different prefix -- what a
        // Bitcoin or other bech32 address pasted by mistake looks like.
        let bitcoin_style = bech32::encode::<bech32::Bech32m>(bech32::Hrp::parse("bc").unwrap(), &[0xab; 20]).unwrap();
        match bitcoin_style.parse::<Address>() {
            Err(CryptoError::InvalidAddress(why)) => assert!(why.contains("other network"), "{why}"),
            other => panic!("another prefix must be refused, got {other:?}"),
        }
    }

    #[test]
    fn the_older_bech32_checksum_is_not_accepted_for_bech32m() {
        let bech32_not_m = bech32::encode::<bech32::Bech32>(ADDRESS_HRP, &[0xab; 20]).unwrap();
        assert!(bech32_not_m.parse::<Address>().is_err());
    }

    #[test]
    fn an_address_read_out_of_a_qr_code_in_capitals_still_parses() {
        // QR codes encode capitals more compactly, so payment links are
        // often uppercased; BIP-173 allows it, mixed case it does not.
        let address = Address([0xab; 20]);
        assert_eq!(address.to_string().to_uppercase().parse::<Address>().unwrap(), address);
        let mut mixed = address.to_string();
        let letter = mixed.char_indices().skip("d3p4n1".len()).find(|(_, c)| c.is_ascii_lowercase()).unwrap().0;
        mixed.replace_range(letter..letter + 1, &mixed[letter..letter + 1].to_uppercase());
        assert!(mixed.parse::<Address>().is_err(), "{mixed} mixes cases and must be refused");
    }

    #[test]
    fn address_parse_rejects_wrong_length() {
        let result: Result<Address, _> = "d3p4n1abcd".parse();
        assert!(result.is_err());
    }

    #[test]
    fn different_seeds_give_different_addresses() {
        let kp1 = KeyPair::from_seed(&[1u8; 32]);
        let kp2 = KeyPair::from_seed(&[2u8; 32]);
        assert_ne!(kp1.address(), kp2.address());
    }
}
