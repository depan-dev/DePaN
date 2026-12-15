//! Proof that a turn can no longer produce a block, so whoever voted in it
//! may vote again.
//!
//! A member votes at most once per turn: one proposer's place in one
//! round's order, on one parent. A member that did *not* vote in a turn may
//! sign a [`SkipStatement`] for it, and never votes in that turn after
//! that. Once `members - quorum + 1` of them have, the turn's block can't
//! gather a quorum any more: together with the quorum that would be one
//! member more than there are, unless somebody signed both, which is
//! provable. That set of statements is a [`SkipProof`], and it releases a
//! member's earlier vote. See `Node::vote_on_block`.
//!
//! None of this goes into a block. A proof travels with the proposal that
//! needs it and is checked by whoever is asked to vote.

use std::collections::BTreeSet;

use depan_core::{emergency_quorum, Block, ChainId};
use depan_crypto::{Address, Hash256, KeyPair, PublicKey, Signature};
use serde::{Deserialize, Serialize};

/// One proposer's turn: its place in the order of `round`, on top of
/// `parent`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Turn {
    pub round: u64,
    pub rank: u32,
    pub parent: Hash256,
}

/// How many turns one request may ask about: one round's slots.
pub const MAX_TURNS_PER_REQUEST: usize = 8;

/// "I did not vote in this turn, and I won't."
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SkipStatement {
    pub member: Address,
    pub turn: Turn,
    pub signature: Vec<u8>,
}

impl SkipStatement {
    fn signed_bytes(chain_id: ChainId, member: &Address, turn: &Turn) -> Vec<u8> {
        let mut buf = b"depan-skip-v1".to_vec();
        buf.extend_from_slice(&chain_id.to_be_bytes());
        buf.extend_from_slice(&member.0);
        buf.extend_from_slice(&turn.round.to_be_bytes());
        buf.extend_from_slice(&turn.rank.to_be_bytes());
        buf.extend_from_slice(turn.parent.as_bytes());
        buf
    }

    pub fn sign(keypair: &KeyPair, chain_id: ChainId, turn: Turn) -> Self {
        let member = keypair.address();
        let signature = keypair.sign(&Self::signed_bytes(chain_id, &member, &turn)).to_bytes();
        SkipStatement { member, turn, signature }
    }

    pub fn verify(&self, chain_id: ChainId, public_key: &PublicKey) -> bool {
        let Ok(signature) = Signature::from_bytes(&self.signature) else {
            return false;
        };
        public_key.verify(&Self::signed_bytes(chain_id, &self.member, &self.turn), &signature).is_ok()
    }
}

/// Enough [`SkipStatement`]s for one turn that its block can't be certified.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SkipProof {
    pub turn: Turn,
    pub statements: Vec<SkipStatement>,
}

impl SkipProof {
    /// Whether at least `needed` members of `committee` signed for this turn.
    pub fn holds(&self, chain_id: ChainId, committee: &[(Address, PublicKey)], needed: usize) -> bool {
        let mut signers = BTreeSet::new();
        for statement in &self.statements {
            if statement.turn != self.turn || signers.contains(&statement.member) {
                continue;
            }
            let Some((_, key)) = committee.iter().find(|(address, _)| *address == statement.member) else {
                continue;
            };
            if statement.verify(chain_id, key) {
                signers.insert(statement.member);
                if signers.len() >= needed {
                    return true;
                }
            }
        }
        needed == 0
    }
}

/// How many statements prove a turn dead, for a committee of `members` that
/// has been without a block for `silent_rounds`: one more than the members
/// left over once the smallest quorum that could certify a block then is
/// taken out.
pub fn skips_needed(members: usize, silent_rounds: u64) -> usize {
    let regular = Block::quorum_size(members);
    let smallest = emergency_quorum(members, silent_rounds).map_or(regular, |emergency| emergency.min(regular));
    (members + 1).saturating_sub(smallest)
}

#[cfg(test)]
mod tests {
    use super::*;

    const CHAIN: ChainId = ChainId(7);

    fn turn() -> Turn {
        Turn {
            round: 110,
            rank: 0,
            parent: Hash256::from_bytes([3; 32]),
        }
    }

    #[test]
    fn a_proof_and_a_quorum_never_fit_in_one_committee() {
        for members in 1..=120 {
            for silent in [0, 24 * 60, 3 * 24 * 60] {
                let quorum = Block::quorum_size(members);
                assert!(skips_needed(members, silent) + quorum > members, "{members} members, {silent} silent");
            }
        }
        assert_eq!(skips_needed(6, 0), 3);
        assert_eq!(skips_needed(101, 0), 34);
    }

    #[test]
    fn a_proof_counts_each_member_of_the_committee_once() {
        let keys: Vec<KeyPair> = (0..4).map(|_| KeyPair::generate()).collect();
        let committee: Vec<(Address, PublicKey)> = keys.iter().map(|k| (k.address(), k.public_key().clone())).collect();
        let outsider = KeyPair::generate();

        let statement = |key: &KeyPair| SkipStatement::sign(key, CHAIN, turn());
        let proof = SkipProof {
            turn: turn(),
            statements: vec![statement(&keys[0]), statement(&keys[0]), statement(&outsider)],
        };
        assert!(proof.holds(CHAIN, &committee, 1));
        assert!(!proof.holds(CHAIN, &committee, 2), "the same member twice, and an outsider, add nothing");

        let proof = SkipProof {
            turn: turn(),
            statements: vec![statement(&keys[0]), statement(&keys[1])],
        };
        assert!(proof.holds(CHAIN, &committee, 2));
        assert!(!proof.holds(ChainId(8), &committee, 1), "signed for another network");

        let mut other = turn();
        other.rank = 1;
        let proof = SkipProof {
            turn: other,
            statements: vec![statement(&keys[0])],
        };
        assert!(!proof.holds(CHAIN, &committee, 1), "a statement about another turn");
    }
}
