//! The wallet file, encrypted.
//!
//! A wallet file used to be the 24-word mnemonic in plain text, which
//! made the file *the* wallet: anyone who could read it -- a backup, a
//! synced folder, a stolen laptop, another account on the same machine
//! -- could spend everything in it. It is now sealed under a passphrase.
//!
//! Two pieces, each doing one job:
//!
//! - **Argon2id** turns the passphrase into a key, deliberately slowly
//!   and with a lot of memory. A passphrase is something a person can
//!   remember, which means something a machine can guess; the point is
//!   to make every guess cost tens of milliseconds and 64 MiB rather
//!   than nanoseconds, so a stolen file has to be attacked one slow
//!   guess at a time and cannot be farmed out to a GPU cheaply.
//! - **XChaCha20-Poly1305** encrypts the mnemonic under that key and
//!   authenticates it. A file that has been edited -- one flipped byte
//!   anywhere in it -- fails to open rather than opening to a different,
//!   wrong mnemonic.
//!
//! What this protects: the file at rest. What it does not: a running
//! node or wallet holds the decrypted key in memory for as long as it
//! runs, because it has to sign. Encrypting the file is not the same as
//! protecting a compromised machine, and nothing here pretends to be.
//!
//! The address a mnemonic derives to is unchanged. This passphrase
//! locks the *file*; it is not BIP39's optional "25th word", which would
//! change every key derived from it and is still fixed at the empty
//! string -- so sealing an existing wallet moves no funds anywhere.

use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::XChaCha20Poly1305;
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

use crate::error::CryptoError;

/// The format tag, written into every sealed file and covered by the
/// authentication tag. A file without it is the old plain-text kind.
const FORMAT: &str = "depan-wallet-v1";

/// Argon2id cost: 64 MiB of memory, three passes, one lane.
///
/// Roughly the OWASP recommendation for password storage, and sized
/// for unlocking a wallet once at startup rather than for a server
/// checking logins thousands of times a second -- there is no reason to
/// make it cheap, and every reason to make a stolen file expensive.
/// Written into the file, so it can be raised later without breaking
/// wallets sealed under the old figure.
const MEMORY_KIB: u32 = 64 * 1024;
const PASSES: u32 = 3;
const LANES: u32 = 1;

/// The Argon2 costs a file is allowed to ask for when it is opened.
///
/// The parameters live in the file so they can be raised later, which
/// means the file decides how much memory and time unlocking it takes.
/// Unbounded, that is a file that can take a machine down: a probe that
/// set `memory_kib` to 4 GiB had the process commit 4.1 GB at once and
/// keep grinding, and larger figures would not have stopped there. Any
/// value outside these ranges is refused before Argon2 is ever asked.
///
/// Wide enough to leave room: today's 64 MiB can be raised sixteenfold
/// before a file sealed under the new figure would need this changed.
const MEMORY_KIB_RANGE: std::ops::RangeInclusive<u32> = 8 * 1024..=1024 * 1024;
const PASSES_RANGE: std::ops::RangeInclusive<u32> = 1..=16;
const LANES_RANGE: std::ops::RangeInclusive<u32> = 1..=16;

/// The shortest passphrase sealing will accept. Argon2id makes each
/// guess slow; it cannot make a four-character passphrase hard to
/// guess, only slower to guess.
pub const MIN_PASSPHRASE_CHARS: usize = 10;

#[derive(Serialize, Deserialize)]
struct Sealed {
    format: String,
    kdf: String,
    memory_kib: u32,
    passes: u32,
    lanes: u32,
    salt: String,
    nonce: String,
    ciphertext: String,
}

impl Sealed {
    /// Everything that is not the ciphertext, in a fixed order, as the
    /// associated data the authentication tag covers.
    ///
    /// Belt and braces today: every one of these already feeds the key
    /// or is checked by equality, so editing any of them fails on its
    /// own. It earns its place the day a field is added that does
    /// neither -- a label, a creation date -- which would otherwise be
    /// editable without anything noticing.
    fn header(&self) -> Vec<u8> {
        format!(
            "{}|{}|{}|{}|{}|{}|{}",
            self.format, self.kdf, self.memory_kib, self.passes, self.lanes, self.salt, self.nonce
        )
        .into_bytes()
    }
}

/// Whether file contents are a sealed wallet rather than an old
/// plain-text mnemonic. A loose check on purpose: it decides which path
/// to try, and [`open`] is the strict part.
pub fn is_sealed(contents: &str) -> bool {
    contents.trim_start().starts_with('{') && contents.contains(FORMAT)
}

/// Encrypt a mnemonic phrase under a passphrase, returning the file's
/// contents.
pub fn seal(phrase: &str, passphrase: &str) -> Result<String, CryptoError> {
    if passphrase.chars().count() < MIN_PASSPHRASE_CHARS {
        return Err(CryptoError::WeakPassphrase(format!(
            "use at least {MIN_PASSPHRASE_CHARS} characters"
        )));
    }

    let mut salt = [0u8; 16];
    getrandom::fill(&mut salt).expect("the operating system must be able to supply random bytes");
    let mut nonce = [0u8; 24];
    getrandom::fill(&mut nonce).expect("the operating system must be able to supply random bytes");

    let mut sealed = Sealed {
        format: FORMAT.into(),
        kdf: "argon2id".into(),
        memory_kib: MEMORY_KIB,
        passes: PASSES,
        lanes: LANES,
        salt: hex::encode(salt),
        nonce: hex::encode(nonce),
        ciphertext: String::new(),
    };

    let key = derive(passphrase, &salt, MEMORY_KIB, PASSES, LANES)?;
    let header = sealed.header();
    let ciphertext = cipher(&key)
        .encrypt(
            (&nonce).into(),
            Payload {
                msg: phrase.as_bytes(),
                aad: &header,
            },
        )
        .map_err(|_| CryptoError::UnreadableWalletFile("encryption failed".into()))?;
    sealed.ciphertext = hex::encode(ciphertext);

    serde_json::to_string_pretty(&sealed).map_err(|e| CryptoError::UnreadableWalletFile(e.to_string()))
}

/// Decrypt a sealed wallet file, returning the mnemonic phrase.
///
/// Wiped from memory when the returned value is dropped -- which does
/// not make the key that is derived from it any less present in the
/// process, but does mean the phrase itself does not linger.
pub fn open(contents: &str, passphrase: &str) -> Result<Zeroizing<String>, CryptoError> {
    let sealed: Sealed =
        serde_json::from_str(contents).map_err(|e| CryptoError::UnreadableWalletFile(e.to_string()))?;
    if sealed.format != FORMAT {
        return Err(CryptoError::UnreadableWalletFile(format!("format {:?}", sealed.format)));
    }
    if sealed.kdf != "argon2id" {
        return Err(CryptoError::UnreadableWalletFile(format!("key derivation {:?}", sealed.kdf)));
    }
    if !MEMORY_KIB_RANGE.contains(&sealed.memory_kib)
        || !PASSES_RANGE.contains(&sealed.passes)
        || !LANES_RANGE.contains(&sealed.lanes)
    {
        return Err(CryptoError::UnreadableWalletFile(format!(
            "key derivation costs outside what this version will spend \
             ({} KiB, {} passes, {} lanes)",
            sealed.memory_kib, sealed.passes, sealed.lanes
        )));
    }
    let salt = hex::decode(&sealed.salt).map_err(|_| CryptoError::UnreadableWalletFile("salt".into()))?;
    let nonce: [u8; 24] = hex::decode(&sealed.nonce)
        .ok()
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or_else(|| CryptoError::UnreadableWalletFile("nonce".into()))?;
    let ciphertext =
        hex::decode(&sealed.ciphertext).map_err(|_| CryptoError::UnreadableWalletFile("ciphertext".into()))?;

    let key = derive(passphrase, &salt, sealed.memory_kib, sealed.passes, sealed.lanes)?;
    let header = sealed.header();
    let mut plaintext = cipher(&key)
        .decrypt(
            (&nonce).into(),
            Payload {
                msg: &ciphertext,
                aad: &header,
            },
        )
        .map_err(|_| CryptoError::WrongPassphraseOrTampered)?;

    let phrase = String::from_utf8(plaintext.clone()).map_err(|_| CryptoError::WrongPassphraseOrTampered);
    plaintext.zeroize();
    Ok(Zeroizing::new(phrase?))
}

fn derive(
    passphrase: &str,
    salt: &[u8],
    memory_kib: u32,
    passes: u32,
    lanes: u32,
) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
    let params = Params::new(memory_kib, passes, lanes, Some(32))
        .map_err(|e| CryptoError::UnreadableWalletFile(format!("key derivation parameters: {e}")))?;
    let mut key = Zeroizing::new([0u8; 32]);
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(passphrase.as_bytes(), salt, key.as_mut())
        .map_err(|e| CryptoError::UnreadableWalletFile(format!("key derivation: {e}")))?;
    Ok(key)
}

fn cipher(key: &[u8; 32]) -> XChaCha20Poly1305 {
    XChaCha20Poly1305::new(key.into())
}

#[cfg(test)]
mod tests {
    use super::*;

    const PHRASE: &str = "abandon abandon abandon abandon abandon abandon abandon abandon \
                          abandon abandon abandon abandon abandon abandon abandon abandon \
                          abandon abandon abandon abandon abandon abandon abandon art";
    const PASSPHRASE: &str = "correct horse battery staple";

    #[test]
    fn a_sealed_wallet_opens_with_its_passphrase() {
        let file = seal(PHRASE, PASSPHRASE).unwrap();
        assert!(is_sealed(&file));
        assert_eq!(open(&file, PASSPHRASE).unwrap().as_str(), PHRASE);
    }

    #[test]
    fn the_phrase_does_not_appear_in_the_file() {
        // The whole point. Not one word of the mnemonic should be
        // readable in what is written to disk.
        let file = seal(PHRASE, PASSPHRASE).unwrap();
        assert!(!file.contains("abandon"), "the mnemonic is in the sealed file");
        assert!(!file.contains("art"), "nor any part of it");
    }

    #[test]
    fn the_wrong_passphrase_does_not_open_it() {
        let file = seal(PHRASE, PASSPHRASE).unwrap();
        assert!(matches!(
            open(&file, "correct horse battery stapler"),
            Err(CryptoError::WrongPassphraseOrTampered)
        ));
    }

    #[test]
    fn a_tampered_ciphertext_does_not_open() {
        // Authenticated, so a flipped byte is refused rather than
        // decrypted into a different, wrong mnemonic.
        let file = seal(PHRASE, PASSPHRASE).unwrap();
        let mut sealed: Sealed = serde_json::from_str(&file).unwrap();
        let mut bytes = hex::decode(&sealed.ciphertext).unwrap();
        bytes[3] ^= 0x01;
        sealed.ciphertext = hex::encode(bytes);
        let tampered = serde_json::to_string(&sealed).unwrap();
        assert!(matches!(open(&tampered, PASSPHRASE), Err(CryptoError::WrongPassphraseOrTampered)));
    }

    #[test]
    fn edited_parameters_do_not_open() {
        // What this does and does not show, because a mutation check
        // caught it claiming more. Changing the memory cost changes the
        // key Argon2 derives, so the file fails to open -- through the
        // key, not through the header being authenticated. Every header
        // field today either feeds the key or is checked by equality,
        // which makes the associated data redundant for them; it is kept
        // for any future field that does neither.
        //
        // Nor is this an attack on the passphrase. Someone holding the
        // file attacks it offline with whatever parameters they like,
        // and editing the ones written in it gains them nothing. The
        // only thing an edit achieves is a wallet its owner cannot open,
        // and that is what this checks is refused rather than misread.
        let file = seal(PHRASE, PASSPHRASE).unwrap();
        let mut sealed: Sealed = serde_json::from_str(&file).unwrap();
        // Inside the accepted range, so this reaches Argon2 and fails on
        // the key it derives. Values outside the range are refused
        // earlier -- see `a_file_cannot_make_unlocking_it_take_the_machine_down`.
        sealed.memory_kib = 128 * 1024;
        let weakened = serde_json::to_string(&sealed).unwrap();
        assert!(matches!(open(&weakened, PASSPHRASE), Err(CryptoError::WrongPassphraseOrTampered)));
    }

    #[test]
    fn a_file_cannot_make_unlocking_it_take_the_machine_down() {
        // Found by a probe ahead of fuzzing: the costs are read from
        // the file, so without a ceiling an edited or corrupted one could
        // commit gigabytes and grind for minutes, and a larger figure
        // could crash the process. Each of these is refused -- and
        // refused before Argon2 runs, which is what the timing checks.
        let file = seal(PHRASE, PASSPHRASE).unwrap();
        for (field, value) in [
            ("memory_kib", u32::MAX),
            ("memory_kib", 4 * 1024 * 1024),
            ("memory_kib", 1),
            ("passes", 1_000_000),
            ("passes", 0),
            ("lanes", 1_000),
        ] {
            let mut sealed: Sealed = serde_json::from_str(&file).unwrap();
            match field {
                "memory_kib" => sealed.memory_kib = value,
                "passes" => sealed.passes = value,
                _ => sealed.lanes = value,
            }
            let edited = serde_json::to_string(&sealed).unwrap();
            let started = std::time::Instant::now();
            assert!(
                matches!(open(&edited, PASSPHRASE), Err(CryptoError::UnreadableWalletFile(_))),
                "{field} = {value} should be refused"
            );
            assert!(
                started.elapsed() < std::time::Duration::from_millis(250),
                "{field} = {value} was refused only after {:?} -- Argon2 ran first",
                started.elapsed()
            );
        }
    }

    #[test]
    fn every_seal_is_different() {
        // Fresh salt and nonce each time: two files sealed from the same
        // mnemonic and passphrase share nothing an observer could match.
        let a = seal(PHRASE, PASSPHRASE).unwrap();
        let b = seal(PHRASE, PASSPHRASE).unwrap();
        assert_ne!(a, b);
    }

    #[test]
    fn a_short_passphrase_is_refused() {
        assert!(matches!(seal(PHRASE, "hunter2"), Err(CryptoError::WeakPassphrase(_))));
    }

    #[test]
    fn a_plain_mnemonic_is_not_mistaken_for_a_sealed_file() {
        // The old format, which loading still has to recognise.
        assert!(!is_sealed(PHRASE));
    }

    #[test]
    fn sealing_moves_no_funds() {
        // The file passphrase locks the file; it is not BIP39's 25th
        // word. An address before sealing and after opening must be the
        // same, or sealing an existing wallet would strand its money.
        let before = crate::keypair_from_mnemonic(&crate::parse_mnemonic(PHRASE).unwrap(), "").address();
        let file = seal(PHRASE, PASSPHRASE).unwrap();
        let reopened = open(&file, PASSPHRASE).unwrap();
        let after = crate::keypair_from_mnemonic(&crate::parse_mnemonic(&reopened).unwrap(), "").address();
        assert_eq!(before, after);
    }
}
