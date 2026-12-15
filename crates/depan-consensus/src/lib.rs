//! In-process consensus simulation for DePaN: multiple [`Validator`]s
//! driven through rounds by [`SimulatedNetwork`], with no real networking.
//! Exists to validate the Proof of Use consensus rules -- 95% approval,
//! weighted proposer selection with fallback, spend-locking, and orphan
//! handling -- before real P2P networking is built on top.

mod network;
mod proposer;
mod validator;

pub use network::{consensus_reached, ConsensusOutcome, RoundOutcome, SimulatedNetwork, SIMULATION_CHAIN};
pub use proposer::select_proposer_order;
pub use validator::Validator;
