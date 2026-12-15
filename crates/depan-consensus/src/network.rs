use depan_core::{sort_new_transactions, Block, ChainId, Transaction};
use depan_crypto::{Address, Hash256};
use rand::rngs::StdRng;
use rand::SeedableRng;

use crate::proposer::select_proposer_order;
use crate::validator::Validator;

/// The network this simulation stands in for. A [`SimulatedNetwork`] is a
/// closed world -- it never exchanges anything with a real node -- so it
/// needs a [`ChainId`] only because everything signed carries one, not
/// because there's another network to be told apart from.
pub const SIMULATION_CHAIN: ChainId = ChainId(0);

/// Minimum number of *responding* validators before the 95% rule applies.
/// Below this, consensus requires unanimous (100%) approval -- with very
/// few responses, 95% would round down to "everyone", so this just makes
/// that explicit rather than relying on integer rounding.
const SMALL_NETWORK_SIZE: usize = 10;

/// How many rounds (block periods, ~60s each in the whitepaper) a
/// consensus-approved transaction may wait for inclusion before it's
/// dropped as a timed-out orphan (~2 minutes total: one round to be
/// picked up, one more before it times out).
const ORPHAN_TIMEOUT_ROUNDS: u64 = 2;

/// The 95%-of-responders rule from the whitepaper (100% under
/// [`SMALL_NETWORK_SIZE`] responders). Exposed publicly so real networking
/// code (outside the simulation) applies the exact same threshold rather
/// than reimplementing it.
pub fn consensus_reached(approvals: usize, responded: usize) -> bool {
    if responded == 0 {
        return false;
    }
    if responded < SMALL_NETWORK_SIZE {
        approvals == responded
    } else {
        // Integer arithmetic on purpose: consensus thresholds must be
        // exact and platform-independent, not subject to float rounding.
        approvals * 100 >= responded * 95
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConsensusOutcome {
    Approved { approvals: usize, responded: usize },
    Rejected { approvals: usize, responded: usize },
}

impl ConsensusOutcome {
    pub fn is_approved(&self) -> bool {
        matches!(self, ConsensusOutcome::Approved { .. })
    }
}

#[derive(Debug)]
pub enum RoundOutcome {
    BlockProduced {
        block: Block,
        included: usize,
        dropped_orphans: usize,
    },
    /// No block this round: either no validator was online to propose, or
    /// there were no pending transactions to include.
    NoBlock,
}

struct PendingTransaction {
    tx: Transaction,
    first_seen_round: u64,
}

/// An in-process simulation of the DePaN network: multiple [`Validator`]s
/// with no real sockets, driven one round at a time by the caller. This
/// exists to validate the consensus rules (95% approval, proposer
/// selection + fallback, spend-locking, orphan handling) before any real
/// networking is built.
pub struct SimulatedNetwork {
    validators: Vec<Validator>,
    pending: Vec<PendingTransaction>,
    chain: Vec<Block>,
    round: u64,
    rng: StdRng,
}

impl SimulatedNetwork {
    pub fn new(validators: Vec<Validator>) -> Self {
        Self::with_seed(validators, rand::random())
    }

    /// Same as [`Self::new`], but with a fixed RNG seed for reproducible
    /// simulation runs (proposer selection is randomized).
    pub fn with_seed(validators: Vec<Validator>, seed: u64) -> Self {
        SimulatedNetwork {
            validators,
            pending: Vec::new(),
            chain: Vec::new(),
            round: 0,
            rng: StdRng::seed_from_u64(seed),
        }
    }

    pub fn validators(&self) -> &[Validator] {
        &self.validators
    }

    /// Mutable access to the underlying validators, e.g. for test/genesis
    /// setup (crediting starting balances directly). Ordinary transfers
    /// should go through [`Self::submit_transaction`] instead.
    pub fn validators_mut(&mut self) -> &mut [Validator] {
        &mut self.validators
    }

    pub fn chain(&self) -> &[Block] {
        &self.chain
    }

    pub fn current_round(&self) -> u64 {
        self.round
    }

    fn last_block_hash(&self) -> Hash256 {
        self.chain.last().map(Block::hash).unwrap_or(Hash256::ZERO)
    }

    fn set_online(&mut self, address: Address, online: bool) {
        if let Some(v) = self.validators.iter_mut().find(|v| v.address() == address) {
            v.online = online;
        }
    }

    pub fn take_offline(&mut self, address: Address) {
        self.set_online(address, false);
    }

    pub fn bring_online(&mut self, address: Address) {
        self.set_online(address, true);
    }

    /// Broadcast a transaction to every online validator, simulating the
    /// whitepaper's t=0-10s validation window: each responding validator
    /// independently checks the transaction against its own ledger. If at
    /// least 95% of *responding* validators approve (100% if fewer than
    /// [`SMALL_NETWORK_SIZE`] responded), the transaction is
    /// consensus-approved, its funds are locked on every approving
    /// validator's ledger, and it enters the mempool for the current
    /// round. Otherwise, any locks taken during evaluation are rolled
    /// back.
    pub fn submit_transaction(&mut self, tx: Transaction) -> ConsensusOutcome {
        let mut responded = 0usize;
        let mut approvals = 0usize;
        let mut approving_indices = Vec::new();

        for (index, validator) in self.validators.iter_mut().enumerate() {
            if !validator.online {
                continue;
            }
            responded += 1;
            if validator.evaluate(&tx) {
                approvals += 1;
                approving_indices.push(index);
            }
        }

        if consensus_reached(approvals, responded) {
            self.pending.push(PendingTransaction {
                tx,
                first_seen_round: self.round,
            });
            ConsensusOutcome::Approved { approvals, responded }
        } else {
            for index in approving_indices {
                let _ = self.validators[index].ledger.release_lock(&tx);
            }
            ConsensusOutcome::Rejected { approvals, responded }
        }
    }

    /// Close out the current round (~60s in the whitepaper): pick a
    /// proposer (weighted by uptime, falling through offline candidates),
    /// assemble a block from any orphaned transactions (first, in their
    /// original order) followed by this round's newly-approved
    /// transactions (sorted by timestamp then hash), have the proposer
    /// sign it, and have every validator verify + commit it against its
    /// own ledger. Transactions that have waited [`ORPHAN_TIMEOUT_ROUNDS`]
    /// rounds without being included are dropped and their locks
    /// released.
    pub fn run_round(&mut self, timestamp: u64) -> RoundOutcome {
        let candidates: Vec<(Address, f64)> = self
            .validators
            .iter()
            .map(|v| (v.address(), v.uptime_score))
            .collect();
        let order = select_proposer_order(&candidates, &mut self.rng);
        let proposer_address = order.into_iter().find(|address| {
            self.validators
                .iter()
                .any(|v| v.address() == *address && v.online)
        });

        let Some(proposer_address) = proposer_address else {
            self.round += 1;
            return RoundOutcome::NoBlock;
        };

        let current_round = self.round;
        let mut orphans = Vec::new();
        let mut fresh = Vec::new();
        let mut dropped_orphans = 0usize;

        for pending in self.pending.drain(..) {
            let age = current_round - pending.first_seen_round;
            if age >= ORPHAN_TIMEOUT_ROUNDS {
                for validator in &mut self.validators {
                    let _ = validator.ledger.release_lock(&pending.tx);
                }
                dropped_orphans += 1;
            } else if age >= 1 {
                orphans.push(pending.tx);
            } else {
                fresh.push(pending.tx);
            }
        }

        sort_new_transactions(&mut fresh);
        let mut ordered = orphans;
        ordered.append(&mut fresh);

        if ordered.is_empty() {
            self.round += 1;
            return RoundOutcome::NoBlock;
        }

        let proposer_index = self
            .validators
            .iter()
            .position(|v| v.address() == proposer_address)
            .expect("proposer_address came from self.validators");

        let included = ordered.len();
        let block = Block::propose(
            self.validators[proposer_index].keypair(),
            SIMULATION_CHAIN,
            current_round,
            timestamp,
            self.last_block_hash(),
            ordered,
        )
        .expect("ordered is non-empty, checked above");

        let proposer_public_key = self.validators[proposer_index].keypair().public_key().clone();
        for validator in &mut self.validators {
            // Each against its own ledger: the sender keys a block's
            // later transactions are checked with are exactly the ones
            // that validator has already committed a first transaction
            // for.
            if block.verify(&proposer_public_key, &validator.ledger).is_err() {
                continue;
            }
            for tx in &block.transactions {
                let _ = validator.ledger.register_sender(tx);
                let _ = validator.ledger.commit_transaction(tx);
            }
        }

        self.chain.push(block.clone());
        self.round += 1;

        RoundOutcome::BlockProduced {
            block,
            included,
            dropped_orphans,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use depan_crypto::KeyPair;

    fn network_with_credited_sender(
        validator_count: usize,
        sender_credit: u64,
    ) -> (SimulatedNetwork, KeyPair, KeyPair) {
        let sender = KeyPair::generate();
        let receiver = KeyPair::generate();
        let mut validators: Vec<Validator> = (0..validator_count)
            .map(|_| Validator::new(KeyPair::generate()))
            .collect();
        for v in &mut validators {
            v.ledger.credit(sender.address(), sender_credit).unwrap();
        }
        (SimulatedNetwork::with_seed(validators, 1234), sender, receiver)
    }

    #[test]
    fn approved_transaction_is_included_and_committed_on_every_validator() {
        let (mut net, sender, receiver) = network_with_credited_sender(5, 1_000_000);
        let tx = Transaction::new_signed(&sender, SIMULATION_CHAIN, 0, receiver.address(), 1_000, 1_800_000_000).unwrap();

        assert!(net.submit_transaction(tx).is_approved());

        match net.run_round(1_800_000_060) {
            RoundOutcome::BlockProduced {
                included,
                dropped_orphans,
                ..
            } => {
                assert_eq!(included, 1);
                assert_eq!(dropped_orphans, 0);
            }
            RoundOutcome::NoBlock => panic!("expected a block"),
        }

        for v in net.validators() {
            assert_eq!(v.ledger.balance(&receiver.address()), 1_000);
            assert_eq!(v.ledger.next_nonce(&sender.address()), 1);
        }
    }

    #[test]
    fn insufficient_balance_is_rejected_and_nothing_is_locked() {
        let (mut net, sender, receiver) = network_with_credited_sender(5, 50);
        let tx = Transaction::new_signed(&sender, SIMULATION_CHAIN, 0, receiver.address(), 1_000, 1_800_000_000).unwrap();

        assert!(!net.submit_transaction(tx).is_approved());

        for v in net.validators() {
            assert_eq!(v.ledger.available_balance(&sender.address()), 50);
        }
    }

    #[test]
    fn offline_validator_is_excluded_from_the_vote_but_catches_up_at_commit() {
        let (mut net, sender, receiver) = network_with_credited_sender(3, 1_000_000);
        let offline = net.validators()[0].address();
        net.take_offline(offline);

        let tx = Transaction::new_signed(&sender, SIMULATION_CHAIN, 0, receiver.address(), 1_000, 1_800_000_000).unwrap();
        assert_eq!(
            net.submit_transaction(tx),
            ConsensusOutcome::Approved {
                approvals: 2,
                responded: 2
            }
        );

        net.bring_online(offline);
        net.run_round(1_800_000_060);

        for v in net.validators() {
            assert_eq!(v.ledger.balance(&receiver.address()), 1_000);
        }
    }

    #[test]
    fn orphaned_transaction_is_included_with_priority_next_round() {
        let (mut net, sender, receiver) = network_with_credited_sender(3, 1_000_000);
        let tx = Transaction::new_signed(&sender, SIMULATION_CHAIN, 0, receiver.address(), 1_000, 1_800_000_000).unwrap();
        net.submit_transaction(tx.clone());

        let addrs: Vec<Address> = net.validators().iter().map(Validator::address).collect();
        for a in &addrs {
            net.take_offline(*a);
        }
        assert!(matches!(net.run_round(1_800_000_060), RoundOutcome::NoBlock));

        for a in &addrs {
            net.bring_online(*a);
        }

        // A second transaction from a *different* sender: `sender`'s first
        // tx is still locked/pending, and only one in-flight tx per sender
        // is allowed (see Ledger::lock_for_transaction).
        let sender2 = KeyPair::generate();
        for v in net.validators_mut() {
            v.ledger.credit(sender2.address(), 1_000_000).unwrap();
        }
        let tx2 = Transaction::new_signed(&sender2, SIMULATION_CHAIN, 0, receiver.address(), 500, 1_800_000_120).unwrap();
        assert!(net.submit_transaction(tx2.clone()).is_approved());

        match net.run_round(1_800_000_120) {
            RoundOutcome::BlockProduced { block, included, .. } => {
                assert_eq!(included, 2);
                assert_eq!(block.transactions[0].hash(), tx.hash(), "orphan must come first");
                assert_eq!(block.transactions[1].hash(), tx2.hash());
            }
            RoundOutcome::NoBlock => panic!("expected a block"),
        }
    }

    #[test]
    fn orphan_is_dropped_after_two_full_rounds_without_inclusion() {
        let (mut net, sender, receiver) = network_with_credited_sender(3, 1_000_000);
        let tx = Transaction::new_signed(&sender, SIMULATION_CHAIN, 0, receiver.address(), 1_000, 1_800_000_000).unwrap();
        net.submit_transaction(tx);

        let addrs: Vec<Address> = net.validators().iter().map(Validator::address).collect();
        for a in &addrs {
            net.take_offline(*a);
        }
        assert!(matches!(net.run_round(1_800_000_060), RoundOutcome::NoBlock));
        assert!(matches!(net.run_round(1_800_000_120), RoundOutcome::NoBlock));

        for a in &addrs {
            net.bring_online(*a);
        }
        assert!(matches!(net.run_round(1_800_000_180), RoundOutcome::NoBlock));

        for v in net.validators() {
            assert_eq!(v.ledger.available_balance(&sender.address()), 1_000_000);
        }
    }

    #[test]
    fn new_transactions_in_a_round_are_ordered_by_timestamp() {
        let receiver = KeyPair::generate();
        let sender_a = KeyPair::generate();
        let sender_b = KeyPair::generate();
        let mut validators: Vec<Validator> = (0..3).map(|_| Validator::new(KeyPair::generate())).collect();
        for v in &mut validators {
            v.ledger.credit(sender_a.address(), 1_000_000).unwrap();
            v.ledger.credit(sender_b.address(), 1_000_000).unwrap();
        }
        let mut net = SimulatedNetwork::with_seed(validators, 55);

        let tx_later = Transaction::new_signed(&sender_a, SIMULATION_CHAIN, 0, receiver.address(), 100, 1_800_000_050).unwrap();
        let tx_earlier = Transaction::new_signed(&sender_b, SIMULATION_CHAIN, 0, receiver.address(), 100, 1_800_000_010).unwrap();
        net.submit_transaction(tx_later.clone());
        net.submit_transaction(tx_earlier.clone());

        match net.run_round(1_800_000_060) {
            RoundOutcome::BlockProduced { block, .. } => {
                assert_eq!(block.transactions[0].hash(), tx_earlier.hash());
                assert_eq!(block.transactions[1].hash(), tx_later.hash());
            }
            RoundOutcome::NoBlock => panic!("expected a block"),
        }
    }

    #[test]
    fn block_proposer_is_one_of_the_online_validators() {
        let (mut net, sender, receiver) = network_with_credited_sender(5, 1_000_000);
        let tx = Transaction::new_signed(&sender, SIMULATION_CHAIN, 0, receiver.address(), 100, 1_800_000_000).unwrap();
        net.submit_transaction(tx);
        let addrs: Vec<Address> = net.validators().iter().map(Validator::address).collect();

        match net.run_round(1_800_000_060) {
            RoundOutcome::BlockProduced { block, .. } => assert!(addrs.contains(&block.proposer())),
            RoundOutcome::NoBlock => panic!("expected a block"),
        }
    }
}
