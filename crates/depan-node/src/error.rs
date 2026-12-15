#[derive(Debug, thiserror::Error)]
pub enum NetworkError {
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    /// A message on the wire, or a record in an append-only log, that
    /// couldn't be encoded or decoded -- see [`crate::wire`].
    #[error("wire encoding error: {0}")]
    Wire(#[from] postcard::Error),
    /// A JSON snapshot file (reputation, vesting, the vote record) that
    /// couldn't be read or written. Those stay JSON deliberately: they
    /// are small, rewritten whole, and worth being able to open in an
    /// editor while debugging a node.
    #[error("snapshot serialization error: {0}")]
    Serde(#[from] serde_json::Error),
    #[error("message exceeds the maximum allowed size")]
    MessageTooLarge,
    /// Persisted state that doesn't add up -- a ledger snapshot naming a
    /// chain the blocks on disk don't continue, say. Refusing to start
    /// is the right answer: a node that guesses here serves balances
    /// nobody else agrees with.
    #[error("persisted state is inconsistent: {0}")]
    Corrupt(String),
    #[error("peer did not respond within the timeout")]
    Timeout,
    #[error("no peer responded to the request")]
    NoPeerResponded,
    #[error("peer sent an unexpected response type")]
    UnexpectedResponse,
    #[error(transparent)]
    Core(#[from] depan_core::CoreError),
    #[error(transparent)]
    Ledger(#[from] depan_core::LedgerError),
}
