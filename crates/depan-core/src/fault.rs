use depan_crypto::{Address, Signature};
use depan_crypto::PublicKey;
use serde::{Deserialize, Serialize};

use crate::block::{Block, BlockHeader};
use crate::chain::ChainId;
use crate::error::CoreError;
use crate::transaction::KeyRegistry;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum FaultError {
    #[error("the two blocks were proposed by different addresses")]
    MismatchedProposers,
    #[error("proposer_public_key does not match the accused address")]
    WrongProposer,
    #[error("the two blocks are for different rounds -- not equivocation")]
    DifferentRounds,
    #[error("the two blocks are identical -- not equivocation, just the same block twice")]
    NotActuallyDifferent,
    #[error("this block actually passes verification -- not a fault")]
    NotActuallyInvalid,
    #[error("a signature in the evidence does not check out")]
    BadSignature,
    #[error("this block cannot be judged without a sender public key this node has never seen -- not proof of anything")]
    Unverifiable,
    #[error("this block repeats an item, so anybody could have made it from an honest one -- not proof of anything")]
    Ambiguous,
}

/// Self-contained, independently verifiable proof that a validator
/// misbehaved: anyone holding a `Fault` can call [`Fault::verify`] and get
/// the same answer no one needs to be trusted for, unlike a plain
/// accusation. This is what lets [`crate::ValidatorReputation`] exclude a
/// validator without a network-wide vote -- the evidence speaks for
/// itself.
///
/// DePaN has no stake to slash (Sybil resistance comes from limits on
/// addresses and a waiting time, not bonded capital -- see the whitepaper),
/// so the consequence of a
/// proven fault is exclusion from the validator set, not losing funds.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum Fault {
    /// The validator signed a block that fails [`Block::verify`] for
    /// reasons rooted entirely in the block's own signed content (bad
    /// transaction ordering, a Merkle root that doesn't match its
    /// transactions, or a transaction inside it with an invalid
    /// signature) -- never for reasons that depend on ledger state
    /// (insufficient balance, wrong nonce), since two honest nodes can
    /// transiently disagree about state but never about whether bytes
    /// hash correctly.
    InvalidBlock(Block),
    /// The validator signed two different blocks for the same round --
    /// only possible deliberately (or from a broken/modified
    /// implementation), since honest block production is one proposal
    /// per round by construction.
    Equivocation { block_a: Block, block_b: Block },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum FaultKind {
    InvalidBlock,
    Equivocation,
}

impl Fault {
    pub fn kind(&self) -> FaultKind {
        match self {
            Fault::InvalidBlock(_) => FaultKind::InvalidBlock,
            Fault::Equivocation { .. } => FaultKind::Equivocation,
        }
    }

    /// Verify this is genuine evidence of `proposer_public_key`'s owner
    /// misbehaving. Returns the offending address on success -- callers
    /// don't need to separately check it matches who they expected,
    /// since `verify` already confirmed `proposer_public_key` is the one
    /// implicated.
    ///
    /// `keys` is the verifier's own sender-key registry. Only an
    /// account's first transaction carries its public key, so judging a
    /// block containing any later one needs that registry -- and a
    /// verifier that happens not to have a key must say "I can't judge
    /// this" rather than "guilty". Getting that backwards would hand
    /// anyone a way to convict an honest proposer: wrap any perfectly
    /// good block as evidence, and a verifier missing one key would
    /// agree it was invalid.
    pub fn verify(&self, proposer_public_key: &PublicKey, keys: &impl KeyRegistry) -> Result<Address, FaultError> {
        match self {
            Fault::InvalidBlock(block) => {
                if proposer_public_key.to_address() != block.proposer() {
                    return Err(FaultError::WrongProposer);
                }
                // The evidence is only against a validator if *it* signed
                // this content. Without this check, anyone could fabricate
                // "proof" against any validator by forging a block in its
                // name -- `Block::verify` fails on a bad proposer signature
                // just like on bad content, and only the latter is the
                // proposer's doing.
                block
                    .verify_proposer_signature(proposer_public_key)
                    .map_err(|_| FaultError::BadSignature)?;
                // The proposer signed a Merkle root, and a root with a
                // repeated item is also the root of a list without it: see
                // [`Block::has_duplicate_content`]. Such a block may be a
                // copy of an honest one with its tail repeated by anybody,
                // so whatever else is wrong with it is not the proposer's
                // doing.
                if block.has_duplicate_content() {
                    return Err(FaultError::Ambiguous);
                }
                match block.verify(proposer_public_key, keys) {
                    Ok(()) => Err(FaultError::NotActuallyInvalid),
                    // A key this verifier doesn't have is a fact about
                    // the verifier, not about the proposer -- exactly
                    // the ledger-state class of reason this evidence
                    // deliberately never rests on.
                    Err(CoreError::UnknownSender { .. }) => Err(FaultError::Unverifiable),
                    Err(_) => Ok(block.proposer()),
                }
            }
            Fault::Equivocation { block_a, block_b } => {
                if block_a.proposer() != block_b.proposer() {
                    return Err(FaultError::MismatchedProposers);
                }
                if proposer_public_key.to_address() != block_a.proposer() {
                    return Err(FaultError::WrongProposer);
                }
                if block_a.header.height != block_b.header.height {
                    return Err(FaultError::DifferentRounds);
                }
                if block_a.hash() == block_b.hash() {
                    return Err(FaultError::NotActuallyDifferent);
                }
                block_a
                    .verify_proposer_signature(proposer_public_key)
                    .map_err(|_| FaultError::BadSignature)?;
                block_b
                    .verify_proposer_signature(proposer_public_key)
                    .map_err(|_| FaultError::BadSignature)?;
                Ok(block_a.proposer())
            }
        }
    }
}

/// The part of an [`Fault::Equivocation`] that goes into the chain: the two
/// headers and their signatures, with the key that made them. Small -- a
/// header is under 150 bytes -- and judged by nothing but those bytes, so
/// every node reaches the same verdict on it, which is what lets the chain
/// itself record who did it (see `NetworkRegistry::is_penalised`). Evidence
/// of an invalid block stays off the chain: it is the whole block, up to
/// megabytes, and whether it is invalid can depend on keys the ledger has.
///
/// The two headers are kept in order of hash, so one pair of blocks gives
/// exactly one proof and one registration hash.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EquivocationProof {
    pub public_key: Vec<u8>,
    pub first: BlockHeader,
    pub first_signature: Vec<u8>,
    pub second: BlockHeader,
    pub second_signature: Vec<u8>,
}

impl EquivocationProof {
    /// The proof that `public_key`'s owner signed both `a` and `b`. Checked:
    /// `None` unless it verifies on `chain_id`.
    pub fn from_blocks(public_key: &PublicKey, a: &Block, b: &Block, chain_id: ChainId) -> Option<Self> {
        let (first, second) = if a.hash() < b.hash() { (a, b) } else { (b, a) };
        let proof = EquivocationProof {
            public_key: public_key.to_bytes(),
            first: first.header.clone(),
            first_signature: first.proposer_signature.clone(),
            second: second.header.clone(),
            second_signature: second.proposer_signature.clone(),
        };
        proof.verify(chain_id).ok()?;
        Some(proof)
    }

    /// Who signed both, without checking anything.
    pub fn offender(&self) -> Address {
        Address(self.first.proposer)
    }

    /// Both headers are on `chain_id`, of one proposer whose key this is, at
    /// one height, different, in order, and signed by that key.
    pub fn verify(&self, chain_id: ChainId) -> Result<Address, CoreError> {
        let invalid = |why| Err(CoreError::InvalidRegistration(why));
        if self.public_key.len() != depan_crypto::PUBLIC_KEY_BYTES
            || self.first_signature.len() != depan_crypto::SIGNATURE_BYTES
            || self.second_signature.len() != depan_crypto::SIGNATURE_BYTES
        {
            return invalid("equivocation proof with a key or signature of the wrong size");
        }
        if self.first.chain_id != chain_id || self.second.chain_id != chain_id {
            return invalid("equivocation proof from another network");
        }
        let public_key = PublicKey::from_bytes(&self.public_key)?;
        let offender = public_key.to_address();
        if self.first.proposer != offender.0 || self.second.proposer != offender.0 {
            return invalid("equivocation proof names another proposer");
        }
        if self.first.height != self.second.height {
            return invalid("equivocation proof spans two heights");
        }
        if self.first.hash() >= self.second.hash() {
            return invalid("equivocation proof holds one header twice or out of order");
        }
        public_key.verify(&self.first.signed_bytes(), &Signature::from_bytes(&self.first_signature)?)?;
        public_key.verify(&self.second.signed_bytes(), &Signature::from_bytes(&self.second_signature)?)?;
        Ok(offender)
    }

    /// Whether both headers are dated from `genesis_time` on: a header of an
    /// earlier chain under the same chain_id is no proof against anybody on
    /// this one, since honest validators signed that height there too.
    pub fn stamped_since(&self, genesis_time: u64) -> bool {
        self.first.timestamp >= genesis_time && self.second.timestamp >= genesis_time
    }

    /// For the registration hash: every field, lengths first where they vary.
    pub fn hash_into(&self, buf: &mut Vec<u8>) {
        for bytes in [&self.public_key, &self.first.canonical_bytes(), &self.first_signature, &self.second.canonical_bytes(), &self.second_signature] {
            buf.extend_from_slice(&(bytes.len() as u64).to_be_bytes());
            buf.extend_from_slice(bytes);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Any network -- these tests only need signatures to be bound to
    /// one, not to a particular one.
    const TEST_CHAIN: crate::ChainId = crate::ChainId(42);
    use depan_crypto::KeyPair;

    fn signed_tx(sender: &KeyPair, nonce: u64, to: Address, amount: u64) -> crate::Transaction {
        crate::Transaction::new_signed(sender, TEST_CHAIN, nonce, to, amount, 1_800_000_000).unwrap()
    }

    #[test]
    fn invalid_block_fault_verifies_for_a_block_with_a_forged_transaction() {
        let proposer = KeyPair::generate();
        let real_sender = KeyPair::generate();
        let attacker = KeyPair::generate();
        let receiver = KeyPair::generate();

        let mut forged = signed_tx(&real_sender, 0, receiver.address(), 1_000);
        forged.signature = attacker.sign(&forged.body.canonical_bytes()).to_bytes();
        let block = Block::propose(&proposer, TEST_CHAIN, 1, 1_800_000_060, depan_crypto::Hash256::ZERO, vec![forged]).unwrap();

        let fault = Fault::InvalidBlock(block);
        assert_eq!(fault.verify(proposer.public_key(), &()), Ok(proposer.address()));
    }

    #[test]
    fn an_honest_block_with_its_tail_repeated_is_no_evidence() {
        // The proposer signed a Merkle root, and the padding of an odd level
        // makes [A..F] and [A..F, E, F] share it. The second fails on its
        // ordering, but anybody can make it from the first without a key.
        let proposer = KeyPair::generate();
        let receiver = KeyPair::generate();
        let mut txs: Vec<crate::Transaction> = (0..6)
            .map(|i| crate::Transaction::new_signed(&KeyPair::generate(), TEST_CHAIN, 0, receiver.address(), 1_000, 1_800_000_000 + i).unwrap())
            .collect();
        crate::sort_new_transactions(&mut txs);
        let honest = Block::propose(&proposer, TEST_CHAIN, 1, 1_800_000_060, depan_crypto::Hash256::ZERO, txs).unwrap();
        let mut copied = honest.clone();
        let tail = copied.transactions[4..6].to_vec();
        copied.transactions.extend(tail);
        assert_eq!(copied.hash(), honest.hash());
        assert!(copied.verify(proposer.public_key(), &()).is_err());
        assert_eq!(Fault::InvalidBlock(copied).verify(proposer.public_key(), &()), Err(FaultError::Ambiguous));
    }

    #[test]
    fn invalid_block_fault_is_rejected_when_the_proposer_never_signed_the_block() {
        let victim = KeyPair::generate();
        let forger = KeyPair::generate();
        let sender = KeyPair::generate();
        let receiver = KeyPair::generate();

        let tx = signed_tx(&sender, 0, receiver.address(), 100);
        let mut forged = Block::propose(&forger, TEST_CHAIN, 1, 1_800_000_060, depan_crypto::Hash256::ZERO, vec![tx]).unwrap();
        forged.header.proposer = victim.address().0; // signed by the forger, named for the victim

        let fault = Fault::InvalidBlock(forged);
        assert_eq!(fault.verify(victim.public_key(), &()), Err(FaultError::BadSignature));
    }

    #[test]
    fn invalid_block_fault_is_rejected_for_a_genuinely_valid_block() {
        let proposer = KeyPair::generate();
        let sender = KeyPair::generate();
        let receiver = KeyPair::generate();
        let tx = signed_tx(&sender, 0, receiver.address(), 100);
        let block = Block::propose(&proposer, TEST_CHAIN, 1, 1_800_000_060, depan_crypto::Hash256::ZERO, vec![tx]).unwrap();

        let fault = Fault::InvalidBlock(block);
        assert_eq!(fault.verify(proposer.public_key(), &()), Err(FaultError::NotActuallyInvalid));
    }

    #[test]
    fn a_valid_block_is_not_evidence_just_because_a_verifier_lacks_a_key() {
        // The trap this change opened. Since only an account's first
        // transaction carries its public key, a perfectly good block
        // full of later ones looks unverifiable to anybody who hasn't
        // got the keys -- and if that counted as proof, anyone could
        // convict an honest proposer by forwarding its own valid work
        // back at a node that had never seen the senders before.
        let proposer = KeyPair::generate();
        let sender = KeyPair::generate();
        let receiver = KeyPair::generate();

        let tx = signed_tx(&sender, 4, receiver.address(), 100);
        let block = Block::propose(&proposer, TEST_CHAIN, 1, 1_800_000_060, depan_crypto::Hash256::ZERO, vec![tx]).unwrap();
        let fault = Fault::InvalidBlock(block);

        assert_eq!(
            fault.verify(proposer.public_key(), &()),
            Err(FaultError::Unverifiable),
            "not knowing a key is a fact about the verifier, not about the proposer"
        );

        // And with the key on record the same block is simply valid, so
        // the evidence is refused on its merits.
        let keys = std::collections::HashMap::from([(sender.address(), sender.public_key().to_bytes())]);
        assert_eq!(fault.verify(proposer.public_key(), &keys), Err(FaultError::NotActuallyInvalid));
    }

    #[test]
    fn equivocation_fault_verifies_for_two_different_blocks_same_round() {
        let proposer = KeyPair::generate();
        let sender = KeyPair::generate();
        let receiver = KeyPair::generate();

        let tx_a = signed_tx(&sender, 0, receiver.address(), 100);
        let tx_b = signed_tx(&sender, 0, receiver.address(), 200);
        let block_a = Block::propose(&proposer, TEST_CHAIN, 5, 1_800_000_000, depan_crypto::Hash256::ZERO, vec![tx_a]).unwrap();
        let block_b = Block::propose(&proposer, TEST_CHAIN, 5, 1_800_000_000, depan_crypto::Hash256::ZERO, vec![tx_b]).unwrap();

        let fault = Fault::Equivocation { block_a, block_b };
        assert_eq!(fault.verify(proposer.public_key(), &()), Ok(proposer.address()));
    }

    #[test]
    fn equivocation_fault_rejected_when_blocks_are_identical() {
        let proposer = KeyPair::generate();
        let sender = KeyPair::generate();
        let receiver = KeyPair::generate();
        let tx = signed_tx(&sender, 0, receiver.address(), 100);
        let block = Block::propose(&proposer, TEST_CHAIN, 5, 1_800_000_000, depan_crypto::Hash256::ZERO, vec![tx]).unwrap();

        let fault = Fault::Equivocation {
            block_a: block.clone(),
            block_b: block,
        };
        assert_eq!(fault.verify(proposer.public_key(), &()), Err(FaultError::NotActuallyDifferent));
    }

    #[test]
    fn equivocation_fault_rejected_for_different_rounds() {
        let proposer = KeyPair::generate();
        let sender = KeyPair::generate();
        let receiver = KeyPair::generate();
        let tx_a = signed_tx(&sender, 0, receiver.address(), 100);
        let tx_b = signed_tx(&sender, 1, receiver.address(), 200);
        let block_a = Block::propose(&proposer, TEST_CHAIN, 5, 1_800_000_000, depan_crypto::Hash256::ZERO, vec![tx_a]).unwrap();
        let block_b = Block::propose(&proposer, TEST_CHAIN, 6, 1_800_000_060, depan_crypto::Hash256::ZERO, vec![tx_b]).unwrap();

        let fault = Fault::Equivocation { block_a, block_b };
        assert_eq!(fault.verify(proposer.public_key(), &()), Err(FaultError::DifferentRounds));
    }

    #[test]
    fn equivocation_fault_rejected_for_different_proposers() {
        let proposer_a = KeyPair::generate();
        let proposer_b = KeyPair::generate();
        let sender = KeyPair::generate();
        let receiver = KeyPair::generate();
        let tx = signed_tx(&sender, 0, receiver.address(), 100);
        let block_a = Block::propose(&proposer_a, TEST_CHAIN, 5, 1_800_000_000, depan_crypto::Hash256::ZERO, vec![tx.clone()]).unwrap();
        let block_b = Block::propose(&proposer_b, TEST_CHAIN, 5, 1_800_000_000, depan_crypto::Hash256::ZERO, vec![tx]).unwrap();

        let fault = Fault::Equivocation { block_a, block_b };
        assert_eq!(fault.verify(proposer_a.public_key(), &()), Err(FaultError::MismatchedProposers));
    }

    #[test]
    fn fault_verification_rejects_the_wrong_accused_key() {
        let proposer = KeyPair::generate();
        let impostor = KeyPair::generate();
        let sender = KeyPair::generate();
        let receiver = KeyPair::generate();
        let tx_a = signed_tx(&sender, 0, receiver.address(), 100);
        let tx_b = signed_tx(&sender, 0, receiver.address(), 200);
        let block_a = Block::propose(&proposer, TEST_CHAIN, 5, 1_800_000_000, depan_crypto::Hash256::ZERO, vec![tx_a]).unwrap();
        let block_b = Block::propose(&proposer, TEST_CHAIN, 5, 1_800_000_000, depan_crypto::Hash256::ZERO, vec![tx_b]).unwrap();

        let fault = Fault::Equivocation { block_a, block_b };
        assert_eq!(fault.verify(impostor.public_key(), &()), Err(FaultError::WrongProposer));
    }
}
