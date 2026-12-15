//! Time-based one-time codes (RFC 6238), for the node's optional 2FA: the
//! six digits an authenticator app shows. SHA-1, 30 seconds, six digits:
//! what every authenticator app does by default, and what the desktop app's
//! own 2FA (`DePaN.Security/Totp.cs`) does too.

use hmac::{Hmac, KeyInit, Mac};
use sha1::Sha1;

const STEP_SECS: u64 = 30;
const DIGITS: u32 = 6;
const BASE32: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

/// A new secret, in base32 as authenticator apps take it.
pub fn new_secret() -> String {
    base32_encode(&depan_crypto::random_bytes32()[..20])
}

/// The link an authenticator app reads from a QR code.
pub fn otpauth_uri(secret: &str, account: &str) -> String {
    format!("otpauth://totp/DePaN:{account}?secret={secret}&issuer=DePaN&digits=6&period=30")
}

/// Whether `code` is right at `now`, allowing one step either side for a
/// phone clock that is a little off.
pub fn verify(secret: &str, code: &str, now: u64) -> bool {
    let Some(key) = base32_decode(secret) else {
        return false;
    };
    let code = code.trim().replace(' ', "");
    if code.len() != DIGITS as usize || !code.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    let step = now / STEP_SECS;
    [step.wrapping_sub(1), step, step + 1].iter().any(|s| at_step(&key, *s) == code)
}

/// The code for `now`.
pub fn code_at(secret: &str, now: u64) -> Option<String> {
    Some(at_step(&base32_decode(secret)?, now / STEP_SECS))
}

fn at_step(key: &[u8], step: u64) -> String {
    let mut mac = <Hmac<Sha1> as KeyInit>::new_from_slice(key).expect("HMAC takes a key of any length");
    mac.update(&step.to_be_bytes());
    let digest = mac.finalize().into_bytes();
    let offset = (digest[19] & 0x0f) as usize;
    let value = u32::from_be_bytes(digest[offset..offset + 4].try_into().expect("4 bytes")) & 0x7fff_ffff;
    format!("{:0width$}", value % 10u32.pow(DIGITS), width = DIGITS as usize)
}

fn base32_encode(bytes: &[u8]) -> String {
    let mut out = String::new();
    let (mut buffer, mut bits) = (0u32, 0);
    for byte in bytes {
        buffer = (buffer << 8) | *byte as u32;
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(BASE32[((buffer >> bits) & 31) as usize] as char);
        }
    }
    if bits > 0 {
        out.push(BASE32[((buffer << (5 - bits)) & 31) as usize] as char);
    }
    out
}

fn base32_decode(text: &str) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let (mut buffer, mut bits) = (0u32, 0);
    for c in text.chars().filter(|c| !c.is_whitespace() && *c != '=') {
        let value = BASE32.iter().position(|b| *b as char == c.to_ascii_uppercase())? as u32;
        buffer = (buffer << 5) | value;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push((buffer >> bits) as u8);
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_rfc_6238_test_vector() {
        // RFC 6238 appendix B, SHA-1, with the last six digits.
        let secret = base32_encode(b"12345678901234567890");
        assert_eq!(code_at(&secret, 59).unwrap(), "287082");
        assert_eq!(code_at(&secret, 1_111_111_109).unwrap(), "081804");
        assert_eq!(code_at(&secret, 2_000_000_000).unwrap(), "279037");
    }

    #[test]
    fn a_code_is_good_for_a_step_either_side_and_no_more() {
        let secret = new_secret();
        let now = 1_800_000_000;
        let code = code_at(&secret, now).unwrap();
        assert!(verify(&secret, &code, now));
        assert!(verify(&secret, &code, now + 30));
        assert!(!verify(&secret, &code, now + 90));
        assert!(!verify(&secret, "12345", now));
        assert_eq!(base32_decode(&secret).unwrap().len(), 20);
    }
}
