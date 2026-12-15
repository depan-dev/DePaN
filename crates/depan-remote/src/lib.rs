//! The line between a phone and its node: see `docs/light-wallet-ontwerp.md`.
//!
//! - [`channel`]: the encrypted connection, post-quantum, pinned to the node.
//! - [`device`]: the phone's device key and what it signs.
//! - [`pairing`]: the pairing QR code, its one-time code, the check words.
//! - [`messages`]: what goes over the connection.
//! - [`client`]: the phone's end.

pub mod channel;
pub mod client;
pub mod device;
pub mod messages;
pub mod pairing;

pub use channel::Session;
pub use device::{DeviceKey, DeviceSigner, SoftwareDeviceKey};

#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum RemoteError {
    #[error("connection: {0}")]
    Channel(&'static str),
    /// The node's key is not the one pinned at pairing.
    #[error("this is not your node: its key does not match the one from pairing")]
    WrongNode,
    #[error("not a device key")]
    BadDeviceKey,
    #[error("the signature does not match")]
    BadSignature,
    #[error("pairing code: {0}")]
    BadLink(String),
    #[error("{0}")]
    Io(String),
}
