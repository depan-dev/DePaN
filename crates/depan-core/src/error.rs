#[derive(Debug, thiserror::Error)]
pub enum CoreError {
    #[error("invalid transaction signature")]
    InvalidSignature(#[from] depan_crypto::CryptoError),
    #[error("amount overflow")]
    AmountOverflow,
    #[error("empty transaction list")]
    EmptyTransactions,
    #[error("block carries {count} transactions, more than the {max} a block may hold")]
    TooManyTransactions { count: usize, max: usize },
    #[error("block carries {count} registrations, more than the {max} a block may hold")]
    TooManyRegistrations { count: usize, max: usize },
    #[error("block carries more attendance reports than a block may hold")]
    TooManyReports,
    #[error("invalid registration: {0}")]
    InvalidRegistration(&'static str),
    #[error("block transactions are not correctly ordered (timestamp, then hash)")]
    InvalidOrdering,
    #[error("merkle root does not match block transactions")]
    MerkleRootMismatch,
    #[error("block carries the same transaction, registration or report more than once")]
    DuplicateContent,
    #[error("transaction declares a fee of {declared}, but the policy fee for its amount is {expected}")]
    InvalidFee { declared: u64, expected: u64 },
    #[error("first transaction from {address} carries no sender public key, so nothing can verify it")]
    MissingSenderKey { address: depan_crypto::Address },
    #[error("transaction from {address} at nonce {nonce} repeats a public key the network already has")]
    RedundantSenderKey { address: depan_crypto::Address, nonce: u64 },
    #[error("no public key on record for {address}, and this transaction does not carry one")]
    UnknownSender { address: depan_crypto::Address },
    #[error("{address} has a payment key of its own: the key its address is the hash of no longer pays")]
    KeyReplaced { address: depan_crypto::Address },
}
