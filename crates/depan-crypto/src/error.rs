#[derive(Debug, thiserror::Error)]
pub enum CryptoError {
    #[error("invalid signature")]
    InvalidSignature,
    #[error("invalid key encoding: {0}")]
    InvalidKeyEncoding(String),
    #[error("invalid mnemonic phrase: {0}")]
    InvalidMnemonic(String),
    /// Each reason is worded for the person reading it, who is about to
    /// send money: what is wrong, and what to do about it.
    #[error("not a valid DePaN address: {0}")]
    InvalidAddress(String),
    /// A key or signature tagged with a scheme this version does not
    /// know -- most likely one from a later version, during a migration
    /// this one predates.
    #[error("signature scheme {0} is not one this version supports")]
    UnknownScheme(u8),
    /// Deliberately one error for a wrong passphrase and a file that was
    /// altered: authenticated encryption cannot tell them apart, and
    /// pretending it could would be guessing.
    #[error("wrong passphrase, or the wallet file has been altered")]
    WrongPassphraseOrTampered,
    #[error("not a wallet file this version understands: {0}")]
    UnreadableWalletFile(String),
    #[error("passphrase too weak: {0}")]
    WeakPassphrase(String),
}
