//! Real (TCP-based) peer-to-peer networking for DePaN, layered on top of
//! [`depan_core`] (data structures, ledger) and [`depan_consensus`]
//! (proposer selection, the 95% consensus rule) -- the same rules the
//! in-process simulation validated, now driven over real sockets between
//! independent [`Node`] instances instead of one process's global view.
//!
//! Each peer connection carries exactly one request/response pair (see
//! [`protocol`] and [`wire`]) rather than a persistent multiplexed
//! session -- simpler to get right, at the cost of a TCP handshake per
//! message. Who takes part is a list in the chain (see
//! [`depan_core::NetworkRegistry`]), joined through a pool, from which a
//! committee is drawn every hour. Nothing a peer merely claims changes it.
//! Validator *reachability*, on the other hand,
//! is dynamic: [`Node::gossip_peers`] keeps each validator's socket
//! address fresh via cryptographically self-authenticating gossip (see
//! [`depan_core::PeerAnnouncement`]), so a node only needs one working
//! peer address to discover or correct the rest.

pub use depan_core::amount;
pub mod device_api;
pub mod devices;
pub mod api;
mod broadcast;
mod clock;
mod earnings;
pub mod endpoint;
mod error;
pub mod files;
pub mod network_file;
pub mod http;
mod light;
mod limits;
mod node;
pub mod paygate;
pub mod paykeys;
pub mod portmap;
pub mod remote;
mod pool;
mod proposers;
mod protocol;
mod requests;
pub mod skip;
mod state_db;
pub mod stats;
pub(crate) mod storage;
#[doc(hidden)]
pub mod test_dir;
pub mod totp;
pub mod wallet_store;
pub mod wire;

pub use clock::Clock;
pub use state_db::{cache_mb, set_cache_mb, DEFAULT_CACHE_MB};
pub use earnings::Earning;
pub use error::NetworkError;
pub use light::{LightWallet, PaymentResult, BLOCK_WAIT};
pub use limits::ConnectionLimits;
pub use node::{
    CreditKind, Node, FAULT_EVIDENCE_WINDOW_ROUNDS, ReplayCheckpoint, ReplayEffect, Replayer, StateFingerprint, MAX_REORG_DEPTH, REPLAY_TAIL_BLOCKS, ROUND_DURATION,
    SENDER_SPACING_ROUNDS, UpdateOverview,
};
pub use protocol::{ReceivedPayment, Request, Response, SentPayment};
pub use requests::{OpenRequest, RequestBook, Settlement, SettlementState};
