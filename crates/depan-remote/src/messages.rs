//! What a phone asks its node, and what the node answers: JSON, one
//! message per encrypted record.
//!
//! A connection goes: [`Request::Hello`] (or one of the two pairings),
//! then [`Request::Login`] with the PIN when the device has one, then
//! anything else. Account, history and quotes go through
//! [`Request::Api`]: the same calls, and the same answers, as the
//! desktop app's local API, limited to what a phone may see.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

/// A request from the phone.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Request {
    /// Is the node there? Answered before anything else, and cheap: the
    /// app asks every 15 seconds and just before a payment.
    Ping,
    /// Pair with the one-time code from the node's QR code. `signature`
    /// signs [`crate::device::pair_statement`] with the device key.
    Pair {
        code: String,
        name: String,
        device_key: String,
        signature: String,
        #[serde(default)]
        pin: Option<String>,
    },
    /// Pair with the 24 words, for when the phone cannot get at the node.
    /// `wallet_signature` signs [`crate::device::words_statement`] with
    /// the wallet key from the words; `signature` is the device's own, as
    /// for [`Request::Pair`] but over the code `""`.
    PairWithWords {
        name: String,
        device_key: String,
        signature: String,
        wallet_key: String,
        wallet_signature: String,
        #[serde(default)]
        pin: Option<String>,
    },
    /// Open the connection as a paired device: `signature` signs
    /// [`crate::device::hello_statement`].
    Hello { device: String, signature: String },
    /// Unlock with the PIN. The node counts wrong ones.
    Login { pin: String },
    /// One call of the local API: `GET /api/account`, `/api/payments`,
    /// `/api/sent`, `/api/receive`, `/api/quote`, `/api/requests`, and
    /// `POST /api/requests`.
    Api {
        method: String,
        path: String,
        #[serde(default)]
        query: BTreeMap<String, String>,
        #[serde(default)]
        body: Option<serde_json::Value>,
    },
    /// Pay. `signature` signs [`Order::statement`] with the device key.
    Pay {
        order: Order,
        signature: String,
        #[serde(default)]
        pin: Option<String>,
        #[serde(default)]
        totp: Option<String>,
    },
    /// What became of the order with this counter.
    Order { counter: u64 },
    /// Change this device's daily limit. Lowering always works; raising
    /// takes the PIN, and the 2FA code when the node has 2FA on.
    SetLimit {
        limit: String,
        #[serde(default)]
        pin: Option<String>,
        #[serde(default)]
        totp: Option<String>,
    },
}

/// A payment order.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Order {
    pub chain: u64,
    /// Goes up by at least one with every order from this device; the node
    /// carries out each counter once.
    pub counter: u64,
    pub to: String,
    /// In units (1 DePaN = 100,000,000).
    pub amount: u64,
    /// A payment request's 64-character reference, if it answers one.
    #[serde(default)]
    pub reference: Option<String>,
    /// Unix seconds, when the phone made it.
    pub time: u64,
}

impl Order {
    /// What the device key signs: every field, in a fixed layout, after
    /// the connection's binding.
    pub fn statement(&self, binding: &[u8; 32]) -> Vec<u8> {
        let mut out = b"DePaN remote v1 order\0".to_vec();
        out.extend_from_slice(binding);
        out.extend_from_slice(&self.chain.to_be_bytes());
        out.extend_from_slice(&self.counter.to_be_bytes());
        push(&mut out, self.to.as_bytes());
        out.extend_from_slice(&self.amount.to_be_bytes());
        push(&mut out, self.reference.as_deref().unwrap_or("").as_bytes());
        out.extend_from_slice(&self.time.to_be_bytes());
        out
    }
}

fn push(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
    out.extend_from_slice(bytes);
}

/// What a device may do.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Rights {
    View,
    Pay,
}

/// The node's view of the device asking, for its screens.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct DeviceView {
    pub id: String,
    pub name: String,
    pub rights: Rights,
    /// In units.
    pub daily_limit: u64,
    /// Paid today (UTC) from this device, in units.
    pub spent_today: u64,
    pub has_pin: bool,
    /// The last counter the node saw from this device: the next order
    /// takes a higher one.
    pub last_counter: u64,
}

/// What became of an order.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum OrderState {
    /// Signed and sent, waiting for a block.
    OnItsWay,
    Paid,
    /// Not paid: nothing was taken.
    NotPaid,
    /// No node answered: check the balance before paying again.
    Unknown,
    /// The node never saw this counter.
    NotFound,
}

/// Why the node said no.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    /// Phones are switched off on this node.
    Disabled,
    /// The code is wrong, used or expired.
    BadCode,
    /// Pairing was declined on the node.
    Declined,
    /// The node does not know this device, or no longer.
    UnknownDevice,
    BadSignature,
    /// Hello first.
    NotIdentified,
    /// Login with the PIN first.
    LoginNeeded,
    WrongPin,
    /// Too many wrong PINs: pair again.
    Locked,
    /// The 2FA code is missing or wrong.
    TotpNeeded,
    /// This device may only look.
    NotAllowed,
    /// The order is over the daily limit; with 2FA on, the 2FA code lets it through.
    OverLimit,
    /// The counter was used before.
    OldCounter,
    /// The order is for another chain.
    WrongChain,
    /// The payment gate refused it: another payment is on its way.
    Busy,
    BadRequest,
    Failed,
}

/// An answer from the node.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Response {
    Pong {
        /// The node's wallet address.
        address: String,
        chain: u64,
    },
    /// Paired: the device is known now, and the connection is open as it.
    Paired { device: DeviceView },
    /// The connection is open as this device. `login_needed`: send the PIN first.
    Welcome { device: DeviceView, login_needed: bool },
    LoggedIn,
    Api { status: u16, body: serde_json::Value },
    /// The order is taken: follow it with [`Request::Order`].
    Accepted { counter: u64 },
    Order { counter: u64, state: OrderState, message: String },
    Limit { device: DeviceView },
    Error {
        code: ErrorCode,
        message: String,
        /// With [`ErrorCode::WrongPin`]: how many tries are left.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        attempts_left: Option<u8>,
    },
}

impl Response {
    pub fn error(code: ErrorCode, message: impl Into<String>) -> Self {
        Response::Error { code, message: message.into(), attempts_left: None }
    }
}
