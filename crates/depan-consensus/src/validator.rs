use depan_core::{Ledger, Transaction};
use depan_crypto::{Address, KeyPair};

/// One simulated full node: an identity (keypair), its own local balance
/// database (see the whitepaper: "de wallet houdt alle transacties bij en
/// vertaalt deze ook naar een saldo van de rekening"), and the two
/// properties that drive Proof of Use consensus -- uptime score (weights
/// proposer selection) and whether it's currently responding at all
/// (simulates a node being offline / too slow to answer within 10s).
///
/// Who gets to be a validator is out of scope for this in-process
/// simulation: every `Validator` constructed here simply is one. See
/// `depan_core::NetworkRegistry` for how the real network decides.
pub struct Validator {
    keypair: KeyPair,
    pub ledger: Ledger,
    pub uptime_score: f64,
    pub online: bool,
}

impl Validator {
    pub fn new(keypair: KeyPair) -> Self {
        Validator {
            keypair,
            ledger: Ledger::new(),
            uptime_score: 1.0,
            online: true,
        }
    }

    pub fn address(&self) -> Address {
        self.keypair.address()
    }

    pub fn keypair(&self) -> &KeyPair {
        &self.keypair
    }

    /// One full node's response to a broadcast payment request: verify the
    /// transaction's signature, then check + lock funds against this
    /// validator's own ledger view. Returning `false` here is a "no" vote
    /// in consensus, distinct from not responding at all (see
    /// [`crate::network::SimulatedNetwork::submit_transaction`], which
    /// skips offline validators entirely rather than calling this).
    pub(crate) fn evaluate(&mut self, tx: &Transaction) -> bool {
        // Against this validator's own ledger, which is where the
        // sender's public key lives once its first transaction has been
        // committed -- only that first one carries its own.
        if tx.verify_signature(&self.ledger).is_err() {
            return false;
        }
        self.ledger.lock_for_transaction(tx).is_ok()
    }
}
