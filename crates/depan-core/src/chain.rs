use std::fmt;

use depan_crypto::{sha256, Address, Hash256};
use serde::{Deserialize, Serialize};

/// Which DePaN network something was signed for.
///
/// Every signature covers this (see [`crate::TransactionBody::canonical_bytes`],
/// [`crate::BlockHeader::canonical_bytes`], [`crate::PeerAnnouncement`]), so a
/// transaction signed for the testnet is not a valid transaction on any
/// other network even when the same wallet, with the same key and the same
/// nonce, exists on both. Without it, anyone who saw a testnet payment
/// could replay those exact bytes against mainnet and move real funds.
///
/// It's a distinct type rather than a bare `u64` so it can't be swapped
/// with the other network-wide number sitting next to it in almost every
/// constructor, the genesis timestamp -- that mix-up would compile fine
/// and silently produce a network whose signatures nobody else accepts.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ChainId(pub u64);

impl ChainId {
    pub fn to_be_bytes(self) -> [u8; 8] {
        self.0.to_be_bytes()
    }
}

impl fmt::Display for ChainId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl ChainId {
    /// Ids from here on are derived from a genesis: see [`Self::from_genesis`].
    /// Below it are the ids picked by hand before that, such as mainnet's 1
    /// and the testnet's 1001, which keep working as they did.
    pub const FROM_GENESIS: u64 = 1 << 52;

    /// The id of the chain that starts as `genesis` says: `2^52` plus 52 bits
    /// of its hash. Every signature covers the id, so this binds every
    /// signature to the genesis itself -- a chain started anew is a
    /// different chain, and nothing signed for one counts on another. Under
    /// `2^53`, so a JavaScript number holds it exactly.
    pub fn from_genesis(genesis: &GenesisIdentity) -> ChainId {
        let hash = genesis.hash();
        let mut first = [0u8; 8];
        first.copy_from_slice(&hash.as_bytes()[..8]);
        ChainId(Self::FROM_GENESIS | (u64::from_be_bytes(first) & (Self::FROM_GENESIS - 1)))
    }

    /// Whether this id was derived from a genesis, so has to match it, and
    /// payments and block headers on its chain carry a label of their own.
    pub fn is_from_genesis(self) -> bool {
        self.0 >> 52 == 1
    }

    /// That `genesis` is the one this id was derived from, if it was derived
    /// at all. An id picked by hand is taken as it is.
    pub fn check_genesis(self, genesis: &GenesisIdentity) -> Result<(), String> {
        if !self.is_from_genesis() {
            return Ok(());
        }
        let expected = Self::from_genesis(genesis);
        if self != expected {
            return Err(format!(
                "chain_id {self} does not belong to this genesis, whose id is {expected}: \
                 the file was changed after its id was derived. Derive it again with \
                 `depan-node init-network`, which starts a different chain."
            ));
        }
        Ok(())
    }
}

/// Everything a chain starts from, as far as it decides the chain: when, who
/// the starting members are and their keys, where the coins go, the first
/// pool, the rules a test network may change, and the release keys. Not
/// where the members can be reached: that may change without the chain
/// changing.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct GenesisIdentity {
    pub chain_name: String,
    pub genesis_time: u64,
    /// Address and encoded public key of each starting member, in the order
    /// of the file.
    pub members: Vec<(Address, Vec<u8>)>,
    pub founder: Option<Address>,
    pub genesis_participants: Vec<Address>,
    /// Encoded public key and endpoint.
    pub genesis_pool: Option<(Vec<u8>, String)>,
    pub committee_waiting_rounds: Option<u64>,
    /// Listed rounds, full hours, genesis full hours.
    pub pool_candidates: Option<(u64, u32, u32)>,
    pub release_keys: Vec<Vec<u8>>,
}

impl GenesisIdentity {
    /// Every field in a fixed order, lengths first where they vary.
    pub fn hash(&self) -> Hash256 {
        fn put(buf: &mut Vec<u8>, bytes: &[u8]) {
            buf.extend_from_slice(&(bytes.len() as u64).to_be_bytes());
            buf.extend_from_slice(bytes);
        }
        fn optional(buf: &mut Vec<u8>, present: bool) {
            buf.push(u8::from(present));
        }
        let mut buf = b"depan-genesis-v1".to_vec();
        put(&mut buf, self.chain_name.as_bytes());
        buf.extend_from_slice(&self.genesis_time.to_be_bytes());
        buf.extend_from_slice(&(self.members.len() as u64).to_be_bytes());
        for (address, public_key) in &self.members {
            buf.extend_from_slice(&address.0);
            put(&mut buf, public_key);
        }
        optional(&mut buf, self.founder.is_some());
        if let Some(founder) = &self.founder {
            buf.extend_from_slice(&founder.0);
        }
        buf.extend_from_slice(&(self.genesis_participants.len() as u64).to_be_bytes());
        for participant in &self.genesis_participants {
            buf.extend_from_slice(&participant.0);
        }
        optional(&mut buf, self.genesis_pool.is_some());
        if let Some((public_key, endpoint)) = &self.genesis_pool {
            put(&mut buf, public_key);
            put(&mut buf, endpoint.as_bytes());
        }
        optional(&mut buf, self.committee_waiting_rounds.is_some());
        if let Some(rounds) = self.committee_waiting_rounds {
            buf.extend_from_slice(&rounds.to_be_bytes());
        }
        optional(&mut buf, self.pool_candidates.is_some());
        if let Some((listed, full, genesis_full)) = self.pool_candidates {
            buf.extend_from_slice(&listed.to_be_bytes());
            buf.extend_from_slice(&full.to_be_bytes());
            buf.extend_from_slice(&genesis_full.to_be_bytes());
        }
        buf.extend_from_slice(&(self.release_keys.len() as u64).to_be_bytes());
        for key in &self.release_keys {
            put(&mut buf, key);
        }
        sha256(&buf)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn genesis() -> GenesisIdentity {
        GenesisIdentity {
            chain_name: "DePaCh".into(),
            genesis_time: 1_800_000_000,
            members: vec![(Address([1; 20]), vec![9; 4])],
            founder: Some(Address([1; 20])),
            ..GenesisIdentity::default()
        }
    }

    #[test]
    fn an_id_from_a_genesis_is_its_own_and_fits_a_javascript_number() {
        let id = ChainId::from_genesis(&genesis());
        assert!(id.is_from_genesis());
        assert!(id.0 < 1 << 53);
        assert_eq!(id.check_genesis(&genesis()), Ok(()));

        let mut later = genesis();
        later.genesis_time += 1;
        assert_ne!(ChainId::from_genesis(&later), id, "a chain started anew is another chain");
        assert!(id.check_genesis(&later).is_err());
        let mut other_pool = genesis();
        other_pool.genesis_pool = Some((vec![9; 4], "pool.example:7101".into()));
        assert_ne!(ChainId::from_genesis(&other_pool), id);
    }

    #[test]
    fn an_id_picked_by_hand_takes_any_genesis() {
        for id in [ChainId(1), ChainId(1001), ChainId(42)] {
            assert!(!id.is_from_genesis());
            assert_eq!(id.check_genesis(&genesis()), Ok(()));
        }
    }
}
