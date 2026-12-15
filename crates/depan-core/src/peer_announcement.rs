use std::net::SocketAddr;

use depan_crypto::{Address, CryptoError, KeyPair, PublicKey, Signature};
use serde::{Deserialize, Serialize};

use crate::chain::ChainId;
use crate::error::CoreError;

/// A validator's self-signed claim "I am currently reachable at this
/// socket address, as of this timestamp" -- the unit of gossip-based peer
/// discovery (see `depan_node::Node::gossip_peers`). Self-authenticating
/// like [`crate::FeeAttestation`]/[`crate::Fault`]: a receiver verifies
/// the embedded signature against the public key it already has on file
/// for `address` (never a key the announcement itself supplies), so an
/// announcement can be safely relayed through any untrusted intermediate
/// peer -- forging one requires the target validator's own private key,
/// not just network position. This is what lets the *identity* of the
/// validator set stay a static, deliberately-configured allowlist (see
/// `Node`'s doc comment) while *reachability* for those already-trusted
/// identities is discovered and kept fresh dynamically: a receiver never
/// learns of a validator address it didn't already trust, only a better
/// (or corrected) way to reach one it did.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PeerAnnouncement {
    /// Which network this validator is announcing itself on -- see
    /// [`ChainId`]. Covered by the signature, so an announcement gossiped
    /// on one network can't be replayed on another to point its peers at
    /// an address of the attacker's choosing.
    pub chain_id: ChainId,
    pub address: Address,
    pub socket_addr: SocketAddr,
    pub timestamp: u64,
    pub signature: Vec<u8>,
}

impl PeerAnnouncement {
    /// Starts with its own label, like every other signed message: the same
    /// key signs payments, blocks, votes and this, and a label is what keeps a
    /// signature on one from ever counting as a signature on another. (Payments
    /// and block headers lack one only on a chain whose id was picked by hand;
    /// see [`crate::TransactionBody::signed_bytes`].)
    fn signed_bytes(chain_id: ChainId, address: &Address, socket_addr: &SocketAddr, timestamp: u64) -> Vec<u8> {
        let mut buf = Vec::with_capacity(26 + 8 + 20 + 48 + 8);
        buf.extend_from_slice(b"depan-peer-announcement-v1");
        buf.extend_from_slice(&chain_id.to_be_bytes());
        buf.extend_from_slice(&address.0);
        buf.extend_from_slice(socket_addr.to_string().as_bytes());
        buf.extend_from_slice(&timestamp.to_be_bytes());
        buf
    }

    pub fn sign(keypair: &KeyPair, chain_id: ChainId, socket_addr: SocketAddr, timestamp: u64) -> Self {
        let address = keypair.address();
        let signature = keypair.sign(&Self::signed_bytes(chain_id, &address, &socket_addr, timestamp));
        PeerAnnouncement {
            chain_id,
            address,
            socket_addr,
            timestamp,
            signature: signature.to_bytes(),
        }
    }

    /// Verify this announcement's signature against `public_key`, which
    /// the caller must already trust as belonging to `self.address` --
    /// e.g. a lookup in its own locally-configured validator registry, not
    /// a key this announcement supplied itself. An announcement is never
    /// trusted for an address outside that registry in the first place;
    /// see the caller in `depan_node::Node::record_announcement`.
    pub fn verify(&self, public_key: &PublicKey) -> Result<(), CoreError> {
        if public_key.to_address() != self.address {
            return Err(CoreError::InvalidSignature(CryptoError::InvalidKeyEncoding(
                "public_key does not match the announcing validator's address".into(),
            )));
        }
        let signature = Signature::from_bytes(&self.signature)?;
        let message = Self::signed_bytes(self.chain_id, &self.address, &self.socket_addr, self.timestamp);
        public_key.verify(&message, &signature)?;
        Ok(())
    }

    /// Whether this announcement is more recent than a previously stored
    /// timestamp for the same address -- used to reject a replayed or
    /// out-of-order-delivered old announcement from overwriting fresher
    /// information already on file.
    pub fn is_newer_than(&self, previous_timestamp: u64) -> bool {
        self.timestamp > previous_timestamp
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Any network -- these tests only need signatures to be bound to
    /// one, not to a particular one.
    const TEST_CHAIN: ChainId = ChainId(42);
    use depan_crypto::KeyPair;

    fn addr() -> SocketAddr {
        "127.0.0.1:7101".parse().unwrap()
    }

    #[test]
    fn genuine_announcement_verifies() {
        let kp = KeyPair::generate();
        let announcement = PeerAnnouncement::sign(&kp, TEST_CHAIN, addr(), 100);
        assert!(announcement.verify(kp.public_key()).is_ok());
    }

    #[test]
    fn tampered_socket_addr_is_rejected() {
        let kp = KeyPair::generate();
        let mut announcement = PeerAnnouncement::sign(&kp, TEST_CHAIN, addr(), 100);
        announcement.socket_addr = "127.0.0.1:9999".parse().unwrap();
        assert!(announcement.verify(kp.public_key()).is_err());
    }

    #[test]
    fn tampered_timestamp_is_rejected() {
        let kp = KeyPair::generate();
        let mut announcement = PeerAnnouncement::sign(&kp, TEST_CHAIN, addr(), 100);
        announcement.timestamp = 999;
        assert!(announcement.verify(kp.public_key()).is_err());
    }

    #[test]
    fn wrong_key_is_rejected() {
        let kp = KeyPair::generate();
        let impostor = KeyPair::generate();
        let announcement = PeerAnnouncement::sign(&kp, TEST_CHAIN, addr(), 100);
        assert!(announcement.verify(impostor.public_key()).is_err());
    }

    #[test]
    fn newer_timestamp_wins() {
        let kp = KeyPair::generate();
        let announcement = PeerAnnouncement::sign(&kp, TEST_CHAIN, addr(), 200);
        assert!(announcement.is_newer_than(100));
        assert!(!announcement.is_newer_than(200));
        assert!(!announcement.is_newer_than(300));
    }
}
