//! The encrypted channel between a phone and its node.
//!
//! Its own small protocol rather than TLS, for two reasons. The node is
//! built for Linux with `rust-lld` and no C compiler (`deploy/build-linux.sh`),
//! and every TLS library for Rust leans on C for its cryptography (ring,
//! aws-lc). And the phone runs this same code in its Rust core, so the two
//! ends cannot drift apart.
//!
//! What it gives, in TLS terms:
//!
//! - **Confidentiality that a future quantum computer cannot break.** Both
//!   ends make fresh keys for every connection, and the secret comes from
//!   ML-KEM-768 *and* X25519 together (the same hybrid as TLS's
//!   `X25519MLKEM768`): someone who records the traffic today needs to
//!   break both.
//! - **The phone knows it reaches its own node.** The node signs the
//!   handshake with its channel key (FN-DSA-1024, like everything else
//!   here). The phone checks that key against the fingerprint from the
//!   pairing QR code -- pinned, no certificate authority, no domain name.
//! - **Forward secrecy.** Nothing kept on either side opens an old
//!   connection: the keys that did are gone when it closes.
//!
//! The phone proves who *it* is inside the channel, by signing
//! [`Session::binding`] with its device key (see `crate::messages`).
//!
//! ## Wire format
//!
//! ```text
//! phone → node  ClientHello  "DPRC" | version | x25519 (32) | ML-KEM ek (1184) | nonce (32)
//! node → phone  ServerHello  x25519 (32) | ML-KEM ct (1088) | nonce (32)
//!                            | u16 len | node key | u16 len | signature
//! both ways     records      u32 len | ChaCha20-Poly1305(record)
//! ```
//!
//! A ClientHello starts with `DPRC`. Read as the 4-byte big-endian length
//! a peer-to-peer message starts with, that is over a gigabyte -- far past
//! the 16 MB any peer may send -- so the node tells the two apart on one
//! port from the first four bytes.

use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::ChaCha20Poly1305;
use depan_crypto::{KeyPair, PublicKey, Signature};
use hkdf::Hkdf;
use ml_kem::kem::{Decapsulate, KeyExport, TryKeyInit};
use ml_kem::ml_kem_768::{DecapsulationKey, EncapsulationKey};
use ml_kem::{B32, Seed};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

use crate::RemoteError;

/// The first four bytes of every phone connection.
pub const MAGIC: [u8; 4] = *b"DPRC";

/// The version of this protocol. A node refuses one it does not know.
pub const VERSION: u8 = 1;

const X25519_BYTES: usize = 32;
const KEM_EK_BYTES: usize = 1184;
const KEM_CT_BYTES: usize = 1088;
const NONCE_BYTES: usize = 32;

/// Size of a ClientHello, which is always the same.
pub const CLIENT_HELLO_BYTES: usize = 4 + 1 + X25519_BYTES + KEM_EK_BYTES + NONCE_BYTES;

/// Upper bound on a ServerHello, for a reader that must not trust the
/// lengths in it.
pub const MAX_SERVER_HELLO_BYTES: usize = X25519_BYTES + KEM_CT_BYTES + NONCE_BYTES + 2 + 4096 + 2 + 4096;

/// Upper bound on one encrypted record. Far above any message here, far
/// below what would let a stranger tie up memory.
pub const MAX_RECORD_BYTES: usize = 1024 * 1024;

const TRANSCRIPT_DOMAIN: &[u8] = b"DePaN remote channel v1 transcript\0";
const SIGNATURE_DOMAIN: &[u8] = b"DePaN remote channel v1 node signature\0";
const FINGERPRINT_DOMAIN: &[u8] = b"DePaN remote channel v1 node key\0";

/// The fingerprint of a node's channel key: what the pairing QR code
/// carries, and what the phone pins.
pub fn fingerprint(node_key: &PublicKey) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(FINGERPRINT_DOMAIN);
    h.update(node_key.to_bytes());
    h.finalize().into()
}

/// One end of an open channel.
pub struct Session {
    send: Direction,
    receive: Direction,
    binding: [u8; 32],
}

struct Direction {
    cipher: ChaCha20Poly1305,
    counter: u64,
}

impl Direction {
    fn new(key: &[u8; 32]) -> Self {
        Direction { cipher: ChaCha20Poly1305::new(key.into()), counter: 0 }
    }

    fn nonce(&mut self) -> Result<[u8; 12], RemoteError> {
        let mut nonce = [0u8; 12];
        nonce[4..].copy_from_slice(&self.counter.to_be_bytes());
        self.counter = self.counter.checked_add(1).ok_or(RemoteError::Channel("too many records"))?;
        Ok(nonce)
    }
}

impl Session {
    /// Encrypt one record.
    pub fn seal(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, RemoteError> {
        let nonce = self.send.nonce()?;
        self.send
            .cipher
            .encrypt((&nonce).into(), plaintext)
            .map_err(|_| RemoteError::Channel("encryption failed"))
    }

    /// Decrypt the next record. A record that was changed, replayed,
    /// dropped or reordered does not open.
    pub fn open(&mut self, record: &[u8]) -> Result<Vec<u8>, RemoteError> {
        let nonce = self.receive.nonce()?;
        self.receive
            .cipher
            .decrypt((&nonce).into(), record)
            .map_err(|_| RemoteError::Channel("a record did not decrypt"))
    }

    /// Unique to this connection and the same at both ends. The phone signs
    /// it with its device key to prove who it is, which ties that proof to
    /// this connection: it is worth nothing on any other.
    pub fn binding(&self) -> [u8; 32] {
        self.binding
    }
}

/// The phone's side of a handshake under way.
pub struct ClientHandshake {
    x25519_secret: Zeroizing<[u8; 32]>,
    kem: DecapsulationKey,
    hello: Vec<u8>,
}

impl ClientHandshake {
    /// Start a handshake: returns the ClientHello to send.
    pub fn start() -> (Self, Vec<u8>) {
        let x25519_secret = Zeroizing::new(depan_crypto::random_bytes32());
        let x25519_public = x25519_dalek::x25519(*x25519_secret, x25519_dalek::X25519_BASEPOINT_BYTES);
        let mut seed = Seed::default();
        seed[..32].copy_from_slice(&depan_crypto::random_bytes32());
        seed[32..].copy_from_slice(&depan_crypto::random_bytes32());
        let kem = DecapsulationKey::from_seed(seed);
        seed.zeroize();

        let mut hello = Vec::with_capacity(CLIENT_HELLO_BYTES);
        hello.extend_from_slice(&MAGIC);
        hello.push(VERSION);
        hello.extend_from_slice(&x25519_public);
        hello.extend_from_slice(&kem.encapsulation_key().to_bytes());
        hello.extend_from_slice(&depan_crypto::random_bytes32());
        debug_assert_eq!(hello.len(), CLIENT_HELLO_BYTES);
        (ClientHandshake { x25519_secret, kem, hello: hello.clone() }, hello)
    }

    /// Finish with the node's answer. `expected` is the fingerprint from
    /// pairing; `None` only while pairing with the 24 words, when there is
    /// nothing to pin yet -- the caller then shows [`fingerprint`] of the
    /// returned key for the person to compare.
    pub fn finish(self, server_hello: &[u8], expected: Option<&[u8; 32]>) -> Result<(Session, PublicKey), RemoteError> {
        let parsed = ServerHello::parse(server_hello)?;
        let node_key = PublicKey::from_bytes(parsed.node_key).map_err(|_| RemoteError::Channel("bad node key"))?;
        if let Some(expected) = expected
            && &fingerprint(&node_key) != expected
        {
            return Err(RemoteError::WrongNode);
        }
        let transcript = transcript(&self.hello, parsed.unsigned);
        let signature = Signature::from_bytes(parsed.signature).map_err(|_| RemoteError::Channel("bad signature"))?;
        node_key
            .verify(&signed_message(&transcript), &signature)
            .map_err(|_| RemoteError::WrongNode)?;

        let x25519_shared = Zeroizing::new(x25519_dalek::x25519(*self.x25519_secret, parsed.x25519));
        if x25519_shared.iter().all(|b| *b == 0) {
            return Err(RemoteError::Channel("a weak key"));
        }
        let kem_shared = self
            .kem
            .decapsulate_slice(parsed.kem_ct)
            .map_err(|_| RemoteError::Channel("bad ML-KEM ciphertext"))?;
        let (c2n, n2c) = keys(&transcript, &kem_shared, &x25519_shared);
        Ok((
            Session { send: Direction::new(&c2n), receive: Direction::new(&n2c), binding: binding(&transcript) },
            node_key,
        ))
    }
}

/// The node's side: answer a ClientHello. Returns the ServerHello to send
/// and the open session.
pub fn respond(client_hello: &[u8], node_key: &KeyPair) -> Result<(Vec<u8>, Session), RemoteError> {
    if client_hello.len() != CLIENT_HELLO_BYTES || client_hello[..4] != MAGIC {
        return Err(RemoteError::Channel("not a phone connection"));
    }
    if client_hello[4] != VERSION {
        return Err(RemoteError::Channel("unknown protocol version"));
    }
    let mut at = 5;
    let their_x25519: [u8; 32] = client_hello[at..at + X25519_BYTES].try_into().expect("32 bytes");
    at += X25519_BYTES;
    let their_kem = EncapsulationKey::new_from_slice(&client_hello[at..at + KEM_EK_BYTES])
        .map_err(|_| RemoteError::Channel("bad ML-KEM key"))?;

    let x25519_secret = Zeroizing::new(depan_crypto::random_bytes32());
    let x25519_public = x25519_dalek::x25519(*x25519_secret, x25519_dalek::X25519_BASEPOINT_BYTES);
    let x25519_shared = Zeroizing::new(x25519_dalek::x25519(*x25519_secret, their_x25519));
    if x25519_shared.iter().all(|b| *b == 0) {
        return Err(RemoteError::Channel("a weak key"));
    }
    let mut m = B32::default();
    m.copy_from_slice(&depan_crypto::random_bytes32());
    let (kem_ct, kem_shared) = their_kem.encapsulate_deterministic(&m);
    m.zeroize();

    let key_bytes = node_key.public_key().to_bytes();
    let mut hello = Vec::with_capacity(MAX_SERVER_HELLO_BYTES);
    hello.extend_from_slice(&x25519_public);
    hello.extend_from_slice(&kem_ct);
    hello.extend_from_slice(&depan_crypto::random_bytes32());
    push_with_length(&mut hello, &key_bytes);
    let transcript = transcript(client_hello, &hello);
    let signature = node_key.sign(&signed_message(&transcript)).to_bytes();
    push_with_length(&mut hello, &signature);

    let (c2n, n2c) = keys(&transcript, &kem_shared, &x25519_shared);
    Ok((hello, Session { send: Direction::new(&n2c), receive: Direction::new(&c2n), binding: binding(&transcript) }))
}

struct ServerHello<'a> {
    x25519: [u8; 32],
    kem_ct: &'a [u8],
    node_key: &'a [u8],
    signature: &'a [u8],
    /// Everything before the signature: what it covers.
    unsigned: &'a [u8],
}

impl<'a> ServerHello<'a> {
    fn parse(bytes: &'a [u8]) -> Result<Self, RemoteError> {
        let short = RemoteError::Channel("a short answer from the node");
        let fixed = X25519_BYTES + KEM_CT_BYTES + NONCE_BYTES;
        if bytes.len() < fixed + 2 {
            return Err(short);
        }
        let x25519 = bytes[..X25519_BYTES].try_into().expect("32 bytes");
        let kem_ct = &bytes[X25519_BYTES..X25519_BYTES + KEM_CT_BYTES];
        let (node_key, after_key) = take_with_length(bytes, fixed).ok_or(short.clone())?;
        let (signature, end) = take_with_length(bytes, after_key).ok_or(short)?;
        if end != bytes.len() {
            return Err(RemoteError::Channel("a long answer from the node"));
        }
        Ok(ServerHello { x25519, kem_ct, node_key, signature, unsigned: &bytes[..after_key] })
    }
}

/// How long the ServerHello in `prefix` will be, once its first bytes are
/// in, so a reader knows how much more to read: `None` while that cannot
/// be told yet. A reader reads [`server_hello_needs`]'s answer in a loop.
pub fn server_hello_needs(prefix: &[u8]) -> Option<usize> {
    let fixed = X25519_BYTES + KEM_CT_BYTES + NONCE_BYTES;
    if prefix.len() < fixed + 2 {
        return Some(fixed + 2);
    }
    let key_len = u16::from_be_bytes([prefix[fixed], prefix[fixed + 1]]) as usize;
    let sig_at = fixed + 2 + key_len;
    if prefix.len() < sig_at + 2 {
        return Some(sig_at + 2);
    }
    let sig_len = u16::from_be_bytes([prefix[sig_at], prefix[sig_at + 1]]) as usize;
    let total = sig_at + 2 + sig_len;
    (total <= MAX_SERVER_HELLO_BYTES).then_some(total)
}

fn push_with_length(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&(bytes.len() as u16).to_be_bytes());
    out.extend_from_slice(bytes);
}

fn take_with_length(bytes: &[u8], at: usize) -> Option<(&[u8], usize)> {
    let len = u16::from_be_bytes([*bytes.get(at)?, *bytes.get(at + 1)?]) as usize;
    let start = at + 2;
    let value = bytes.get(start..start + len)?;
    Some((value, start + len))
}

fn transcript(client_hello: &[u8], server_unsigned: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(TRANSCRIPT_DOMAIN);
    h.update(client_hello);
    h.update(server_unsigned);
    h.finalize().into()
}

fn signed_message(transcript: &[u8; 32]) -> Vec<u8> {
    [SIGNATURE_DOMAIN, transcript.as_slice()].concat()
}

fn keys(transcript: &[u8; 32], kem_shared: &[u8], x25519_shared: &[u8; 32]) -> ([u8; 32], [u8; 32]) {
    let ikm = Zeroizing::new([kem_shared, x25519_shared.as_slice()].concat());
    let hkdf = Hkdf::<Sha256>::new(Some(transcript), &ikm);
    let mut c2n = [0u8; 32];
    let mut n2c = [0u8; 32];
    hkdf.expand(b"DePaN remote v1 phone to node", &mut c2n).expect("32 bytes is a valid length");
    hkdf.expand(b"DePaN remote v1 node to phone", &mut n2c).expect("32 bytes is a valid length");
    (c2n, n2c)
}

fn binding(transcript: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"DePaN remote v1 binding\0");
    h.update(transcript);
    h.finalize().into()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn connect(node: &KeyPair, pin: Option<&[u8; 32]>) -> Result<(Session, Session), RemoteError> {
        let (client, hello) = ClientHandshake::start();
        let (answer, server) = respond(&hello, node)?;
        assert_eq!(server_hello_needs(&answer[..10]), Some(X25519_BYTES + KEM_CT_BYTES + NONCE_BYTES + 2));
        assert_eq!(server_hello_needs(&answer), Some(answer.len()));
        let (client, _) = client.finish(&answer, pin)?;
        Ok((client, server))
    }

    #[test]
    fn both_ends_talk_and_share_a_binding() {
        let node = KeyPair::generate();
        let fp = fingerprint(node.public_key());
        let (mut phone, mut server) = connect(&node, Some(&fp)).unwrap();
        assert_eq!(phone.binding(), server.binding());
        for word in ["one", "two", "three"] {
            let sealed = phone.seal(word.as_bytes()).unwrap();
            assert_eq!(server.open(&sealed).unwrap(), word.as_bytes());
            let back = server.seal(b"ok").unwrap();
            assert_eq!(phone.open(&back).unwrap(), b"ok");
        }
    }

    #[test]
    fn another_node_is_refused() {
        let node = KeyPair::generate();
        let other = fingerprint(KeyPair::generate().public_key());
        assert!(matches!(connect(&node, Some(&other)), Err(RemoteError::WrongNode)));
    }

    #[test]
    fn a_changed_answer_is_refused() {
        let node = KeyPair::generate();
        let fp = fingerprint(node.public_key());
        let (client, hello) = ClientHandshake::start();
        let (mut answer, _) = respond(&hello, &node).unwrap();
        answer[40] ^= 1;
        assert!(client.finish(&answer, Some(&fp)).is_err());
    }

    #[test]
    fn a_replayed_or_changed_record_does_not_open() {
        let node = KeyPair::generate();
        let (mut phone, mut server) = connect(&node, None).unwrap();
        let first = phone.seal(b"pay 10").unwrap();
        let mut second = phone.seal(b"pay 20").unwrap();
        assert!(server.open(&second).is_err(), "out of order");
        let (mut phone, mut server) = connect(&node, None).unwrap();
        let first_again = phone.seal(b"pay 10").unwrap();
        assert_ne!(first, first_again, "fresh keys for every connection");
        server.open(&first_again).unwrap();
        assert!(server.open(&first_again).is_err(), "replayed");
        second = phone.seal(b"pay 20").unwrap();
        second[0] ^= 1;
        assert!(server.open(&second).is_err(), "changed");
    }

    #[test]
    fn a_peer_message_is_never_taken_for_a_phone() {
        assert!(u32::from_be_bytes(MAGIC) > 16 * 1024 * 1024);
    }
}
