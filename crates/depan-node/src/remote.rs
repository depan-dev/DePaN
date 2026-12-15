//! Phones on the node's own port: the server end of [`depan_remote`].
//!
//! A phone connection starts with [`depan_remote::channel::MAGIC`], which
//! no peer-to-peer message can (see [`is_phone`]), so the node answers both
//! on one port and there is nothing extra to open in a router. Whether
//! phones are let in at all is read from [`DeviceBook`] for every
//! connection: `depan-node remote on|off` works on a running node.
//!
//! A phone never holds the wallet key. It signs *orders* with its own
//! device key, and the node checks them -- device known, PIN, daily
//! limit, a counter used once -- before it signs the payment itself,
//! through the same payment gate as every other payment of this wallet.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, OnceLock, Weak};
use std::time::Duration;

use depan_crypto::{Address, KeyPair, PublicKey};
use depan_remote::channel::{self, Session};
use depan_remote::device::{hello_statement, pair_statement, words_statement};
use depan_remote::messages::{ErrorCode, Order, OrderState, Request, Response, Rights};
use depan_remote::pairing::{check_words, code_hash};
use depan_remote::DeviceKey;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::{timeout, Instant};

use crate::api::{SendError, WalletApi};
use crate::devices::{self, now_unix, Device, DeviceBook, NodeInfo, OrderRecord, PairRequest, MAX_PIN_FAILURES};
use crate::light::PaymentResult;
use crate::paygate::PayError;

/// How long the phone gets to say hello.
const HANDSHAKE_WAIT: Duration = Duration::from_secs(10);

/// How long a quiet connection stays open. The app pings every 15 seconds
/// while it is open.
const IDLE: Duration = Duration::from_secs(5 * 60);

/// How often a pairing waiting for the person at the node looks again.
const APPROVAL_POLL: Duration = Duration::from_millis(500);

/// Longest device name kept.
const MAX_NAME_CHARS: usize = 40;

/// The phone channel of one node.
pub struct Remote {
    wallet: Arc<WalletApi>,
    book: Arc<DeviceBook>,
    key: KeyPair,
    wallet_key: PublicKey,
    address: Address,
    chain: u64,
    /// The node it belongs to, for the update proposals: see [`Self::set_node`].
    node: OnceLock<Weak<crate::Node>>,
}

/// What one connection knows about who is on the other end.
struct Conn {
    binding: [u8; 32],
    peer: SocketAddr,
    device: Option<String>,
    unlocked: bool,
}

enum PairBy {
    Code(String),
    Words { wallet_key: String, wallet_signature: String },
}

type Refused = Box<Response>;

fn refuse(code: ErrorCode, message: impl Into<String>) -> Refused {
    Box::new(Response::error(code, message))
}

impl Remote {
    /// `channel_key` is [`Self::channel_key`] of the wallet key, and
    /// `wallet_key` the wallet's public key.
    pub fn new(wallet: Arc<WalletApi>, book: DeviceBook, channel_key: KeyPair, wallet_key: PublicKey, chain: u64) -> Self {
        let address = wallet_key.to_address();
        Remote { wallet, book: Arc::new(book), key: channel_key, wallet_key, address, chain, node: OnceLock::new() }
    }

    /// The node behind this channel, so a phone can read the update
    /// proposals on the chain (`GET /api/updates`) and offer a newer app only
    /// when one carries a hash for it. Weak: the node holds this channel.
    pub fn set_node(&self, node: &Arc<crate::Node>) {
        let _ = self.node.set(Arc::downgrade(node));
    }

    /// The channel key belonging to a wallet key: made from it, so a node
    /// restored from its 24 words keeps its phones.
    pub fn channel_key(wallet_keypair: &KeyPair) -> KeyPair {
        KeyPair::from_seed(&wallet_keypair.derive_secret(b"DePaN remote channel key v1"))
    }

    pub fn fingerprint(&self) -> [u8; 32] {
        channel::fingerprint(self.key.public_key())
    }

    pub fn book(&self) -> &Arc<DeviceBook> {
        &self.book
    }

    /// Write down where this node is and what its key is, for `depan-node
    /// pair`, which cannot open the wallet to find out.
    pub fn publish(&self, listening: SocketAddr, reachable: Option<SocketAddr>) -> Result<(), String> {
        let info = NodeInfo {
            fingerprint: hex::encode(self.fingerprint()),
            address: self.address.to_string(),
            chain: self.chain,
            reachable: reachable.map(|a| a.to_string()),
            listening: listening.to_string(),
        };
        self.book.change(|d| d.node = Some(info))
    }

    /// Talk to one phone until it goes.
    pub async fn serve(self: Arc<Self>, mut stream: TcpStream, peer: SocketAddr) {
        if let Err(e) = self.talk(&mut stream, peer).await {
            eprintln!("depan-node: phone connection from {peer}: {e}");
        }
    }

    async fn talk(&self, stream: &mut TcpStream, peer: SocketAddr) -> Result<(), String> {
        if !self.book.read()?.enabled {
            return Ok(());
        }
        let mut hello = vec![0u8; channel::CLIENT_HELLO_BYTES];
        timeout(HANDSHAKE_WAIT, stream.read_exact(&mut hello))
            .await
            .map_err(|_| "no hello".to_string())?
            .map_err(|e| e.to_string())?;
        let (answer, mut session) = channel::respond(&hello, &self.key).map_err(|e| e.to_string())?;
        stream.write_all(&answer).await.map_err(|e| e.to_string())?;
        let mut conn = Conn { binding: session.binding(), peer, device: None, unlocked: false };
        loop {
            let mut len = [0u8; 4];
            match timeout(IDLE, stream.read_exact(&mut len)).await {
                Ok(Ok(_)) => {}
                // Gone, or quiet for too long: the phone has finished.
                _ => return Ok(()),
            }
            let len = u32::from_be_bytes(len) as usize;
            if len > channel::MAX_RECORD_BYTES {
                return Err("a record too large".into());
            }
            let mut record = vec![0u8; len];
            timeout(HANDSHAKE_WAIT, stream.read_exact(&mut record))
                .await
                .map_err(|_| "a record cut short".to_string())?
                .map_err(|e| e.to_string())?;
            let text = session.open(&record).map_err(|e| e.to_string())?;
            let response = match serde_json::from_slice::<Request>(&text) {
                Ok(request) => self.handle(&mut conn, request).await,
                Err(e) => Response::error(ErrorCode::BadRequest, format!("unreadable request: {e}")),
            };
            send(stream, &mut session, &response).await?;
        }
    }

    async fn handle(&self, conn: &mut Conn, request: Request) -> Response {
        let answer = match request {
            Request::Ping => Ok(Response::Pong { address: self.address.to_string(), chain: self.chain }),
            Request::Pair { code, name, device_key, signature, pin } => {
                self.pair(conn, PairBy::Code(code), name, device_key, signature, pin).await
            }
            Request::PairWithWords { name, device_key, signature, wallet_key, wallet_signature, pin } => {
                self.pair(conn, PairBy::Words { wallet_key, wallet_signature }, name, device_key, signature, pin).await
            }
            Request::Hello { device, signature } => self.hello(conn, &device, &signature),
            Request::Login { pin } => self.login(conn, &pin),
            Request::Api { method, path, query, body } => self.api(conn, &method, &path, query, body).await,
            Request::Pay { order, signature, pin, totp } => self.pay(conn, order, &signature, pin, totp),
            Request::Order { counter } => self.order(conn, counter),
            Request::SetLimit { limit, pin, totp } => self.set_limit(conn, &limit, pin, totp),
        };
        answer.unwrap_or_else(|refused| *refused)
    }

    async fn pair(
        &self,
        conn: &mut Conn,
        by: PairBy,
        name: String,
        device_key: String,
        signature: String,
        pin: Option<String>,
    ) -> Result<Response, Refused> {
        let book = self.book.read().map_err(|e| refuse(ErrorCode::Failed, e))?;
        if !book.enabled {
            return Err(refuse(ErrorCode::Disabled, "phones are switched off on this node"));
        }
        let name = clean_name(&name);
        let key = DeviceKey::from_hex(&device_key).map_err(|e| refuse(ErrorCode::BadRequest, e.to_string()))?;
        let code = match &by {
            PairBy::Code(code) => code.as_str(),
            PairBy::Words { .. } => "",
        };
        verify(&key, &pair_statement(&conn.binding, code), &signature)?;
        let pin = match pin.as_deref() {
            Some(pin) => Some(devices::hash_pin(pin).map_err(|e| refuse(ErrorCode::BadRequest, e))?),
            None => None,
        };
        let now = now_unix();
        let device = Device {
            id: key.id(),
            name: name.clone(),
            key: key.to_hex(),
            paired_at: now,
            paired_by: match by {
                PairBy::Code(_) => "qr".into(),
                PairBy::Words { .. } => "words".into(),
            },
            last_seen: now,
            last_ip: conn.peer.ip().to_string(),
            rights: Rights::Pay,
            daily_limit: book.default_limit,
            pin,
            pin_failures: 0,
            locked: false,
            last_counter: 0,
            spent_day: 0,
            spent: 0,
            orders: Vec::new(),
        };
        let id = device.id.clone();

        match by {
            PairBy::Words { wallet_key, wallet_signature } => {
                let wallet_key = hex::decode(wallet_key.trim())
                    .ok()
                    .and_then(|b| PublicKey::from_bytes(&b).ok())
                    .ok_or_else(|| refuse(ErrorCode::BadRequest, "not a wallet key"))?;
                if wallet_key.to_bytes() != self.wallet_key.to_bytes() {
                    return Err(refuse(ErrorCode::BadSignature, "those 24 words are not this node's wallet"));
                }
                let signature = hex::decode(wallet_signature.trim())
                    .ok()
                    .and_then(|b| depan_crypto::Signature::from_bytes(&b).ok())
                    .ok_or_else(|| refuse(ErrorCode::BadSignature, "not a wallet signature"))?;
                wallet_key
                    .verify(&words_statement(&conn.binding, &key), &signature)
                    .map_err(|_| refuse(ErrorCode::BadSignature, "the wallet signature does not match"))?;
                self.book.change(|d| add_device(d, device.clone())).map_err(|e| refuse(ErrorCode::Failed, e))?;
                eprintln!(
                    "\nPHONE PAIRED with the 24 words: \"{name}\" ({id}) from {}. If that was not you, run \
                     `depan-node devices revoke {id}` and move your balance to a new wallet.",
                    conn.peer.ip()
                );
            }
            PairBy::Code(code) => {
                let hash = code_hash(&code);
                let words = check_words(&conn.binding).map(String::from);
                let request = PairRequest { name: name.clone(), device: id.clone(), words };
                let confirm = self
                    .book
                    .change(|d| {
                        let code = d.codes.iter_mut().find(|c| {
                            c.hash == hash && c.expires > now && c.paired.is_none() && c.request.is_none()
                        })?;
                        if code.confirm {
                            code.request = Some(request);
                            return Some(true);
                        }
                        code.paired = Some(id.clone());
                        add_device(d, device.clone());
                        Some(false)
                    })
                    .map_err(|e| refuse(ErrorCode::Failed, e))?
                    .ok_or_else(|| refuse(ErrorCode::BadCode, "that code is wrong, used or expired: make a new one"))?;
                if confirm {
                    self.await_approval(&hash, &id, device.clone()).await?;
                }
                eprintln!("\nphone paired: \"{name}\" ({id}) from {}", conn.peer.ip());
            }
        }
        conn.device = Some(id);
        conn.unlocked = true;
        Ok(Response::Paired { device: device.view(now) })
    }

    /// Wait for the person at the node to say yes or no to a pairing.
    async fn await_approval(&self, hash: &str, id: &str, device: Device) -> Result<(), Refused> {
        loop {
            tokio::time::sleep(APPROVAL_POLL).await;
            let now = now_unix();
            let outcome = self
                .book
                .change(|d| {
                    let index = d.codes.iter().position(|c| c.hash == hash)?;
                    let code = &mut d.codes[index];
                    match code.approved {
                        Some(true) if code.paired.is_none() => {
                            code.paired = Some(id.to_string());
                            add_device(d, device.clone());
                            Some(Ok(()))
                        }
                        Some(false) => {
                            d.codes.remove(index);
                            Some(Err(refuse(ErrorCode::Declined, "the pairing was declined on the node")))
                        }
                        _ if code.expires <= now => Some(Err(refuse(ErrorCode::BadCode, "the code expired"))),
                        _ => None,
                    }
                })
                .map_err(|e| refuse(ErrorCode::Failed, e))?;
            match outcome {
                Some(result) => return result,
                None => {
                    if self.book.read().map(|d| !d.codes.iter().any(|c| c.hash == hash)).unwrap_or(true) {
                        return Err(refuse(ErrorCode::BadCode, "the code expired"));
                    }
                }
            }
        }
    }

    fn hello(&self, conn: &mut Conn, id: &str, signature: &str) -> Result<Response, Refused> {
        let book = self.book.read().map_err(|e| refuse(ErrorCode::Failed, e))?;
        if !book.enabled {
            return Err(refuse(ErrorCode::Disabled, "phones are switched off on this node"));
        }
        let device = book
            .device(id)
            .ok_or_else(|| refuse(ErrorCode::UnknownDevice, "this phone is not paired with the node, or no longer"))?;
        if device.locked {
            return Err(locked());
        }
        let key = DeviceKey::from_hex(&device.key).map_err(|e| refuse(ErrorCode::Failed, e.to_string()))?;
        verify(&key, &hello_statement(&conn.binding), signature)?;
        let now = now_unix();
        let ip = conn.peer.ip().to_string();
        let _ = self.book.change(|d| {
            if let Some(device) = d.device_mut(id) {
                device.last_seen = now;
                device.last_ip = ip;
            }
        });
        conn.device = Some(id.to_string());
        conn.unlocked = device.pin.is_none();
        Ok(Response::Welcome { device: device.view(now), login_needed: device.pin.is_some() })
    }

    fn login(&self, conn: &mut Conn, pin: &str) -> Result<Response, Refused> {
        let id = conn.device.clone().ok_or_else(not_identified)?;
        self.check_pin(&id, Some(pin))?;
        conn.unlocked = true;
        Ok(Response::LoggedIn)
    }

    /// Check the PIN of device `id`, when it has one; count a wrong one.
    fn check_pin(&self, id: &str, pin: Option<&str>) -> Result<(), Refused> {
        self.book
            .change(|d| {
                let device = d.device_mut(id).ok_or_else(|| refuse(ErrorCode::UnknownDevice, "no longer paired"))?;
                if device.locked {
                    return Err(locked());
                }
                let Some(stored) = &device.pin else {
                    return Ok(());
                };
                let Some(pin) = pin else {
                    return Err(refuse(ErrorCode::LoginNeeded, "the PIN is needed for this"));
                };
                if devices::pin_matches(stored, pin) {
                    device.pin_failures = 0;
                    return Ok(());
                }
                device.pin_failures = device.pin_failures.saturating_add(1);
                if device.pin_failures >= MAX_PIN_FAILURES {
                    device.locked = true;
                    eprintln!("\nphone locked after {MAX_PIN_FAILURES} wrong PINs: \"{}\" ({})", device.name, device.id);
                    return Err(locked());
                }
                Err(Box::new(Response::Error {
                    code: ErrorCode::WrongPin,
                    message: "wrong PIN".into(),
                    attempts_left: Some(MAX_PIN_FAILURES - device.pin_failures),
                }))
            })
            .map_err(|e| refuse(ErrorCode::Failed, e))?
    }

    /// The device on this connection, once it is identified and unlocked.
    fn ready(&self, conn: &Conn) -> Result<Device, Refused> {
        let id = conn.device.as_deref().ok_or_else(not_identified)?;
        let book = self.book.read().map_err(|e| refuse(ErrorCode::Failed, e))?;
        if !book.enabled {
            return Err(refuse(ErrorCode::Disabled, "phones are switched off on this node"));
        }
        let device = book.device(id).ok_or_else(|| refuse(ErrorCode::UnknownDevice, "no longer paired"))?;
        if device.locked {
            return Err(locked());
        }
        if !conn.unlocked {
            return Err(refuse(ErrorCode::LoginNeeded, "log in with the PIN first"));
        }
        Ok(device.clone())
    }

    async fn api(
        &self,
        conn: &Conn,
        method: &str,
        path: &str,
        query: std::collections::BTreeMap<String, String>,
        body: Option<serde_json::Value>,
    ) -> Result<Response, Refused> {
        self.ready(conn)?;
        if method == "GET" && path == "/api/updates" {
            let updates = match self.node.get().and_then(Weak::upgrade) {
                Some(node) => node.updates().await,
                None => Vec::new(),
            };
            return Ok(Response::Api { status: 200, body: serde_json::json!({ "updates": updates }) });
        }
        let body = body.map(|b| b.to_string().into_bytes()).unwrap_or_default();
        let (status, _, answer) = self.wallet.route_for_phone(method, path, query.into_iter().collect::<HashMap<_, _>>(), body).await;
        let body = serde_json::from_slice(&answer)
            .unwrap_or_else(|_| serde_json::Value::String(String::from_utf8_lossy(&answer).into_owned()));
        Ok(Response::Api { status, body })
    }

    fn pay(
        &self,
        conn: &Conn,
        order: Order,
        signature: &str,
        pin: Option<String>,
        totp: Option<String>,
    ) -> Result<Response, Refused> {
        let device = self.ready(conn)?;
        if device.rights != Rights::Pay {
            return Err(refuse(ErrorCode::NotAllowed, "this phone may look, not pay"));
        }
        if order.chain != self.chain {
            return Err(refuse(ErrorCode::WrongChain, "this order is for another chain"));
        }
        let key = DeviceKey::from_hex(&device.key).map_err(|e| refuse(ErrorCode::Failed, e.to_string()))?;
        verify(&key, &order.statement(&conn.binding), signature)?;
        self.check_pin(&device.id, pin.as_deref())?;
        let to: Address = order.to.trim().parse().map_err(|e| refuse(ErrorCode::BadRequest, format!("{e}")))?;
        if order.amount == 0 {
            return Err(refuse(ErrorCode::BadRequest, "an amount of zero is not a payment"));
        }
        let reference =
            crate::api::parse_reference(order.reference.as_deref()).map_err(|e| refuse(ErrorCode::BadRequest, e))?;
        // Said at once rather than after the order is taken: the gate would
        // refuse it in a moment anyway. One from this same phone waits.
        let source = format!("the phone \"{}\"", device.name);
        if let Ok(status) = self.wallet.gate().status()
            && let Some(pending) = status.pending
            && pending.source != source
        {
            return Err(refuse(
                ErrorCode::Busy,
                format!(
                    "not sent: a payment of {} from {} is already on its way. A second one can start once \
                     that one is in a block",
                    pending.amount, pending.source
                ),
            ));
        }

        let now = now_unix();
        let day = now / 86_400;
        let id = device.id.clone();
        self.book
            .change(|d| {
                let secret = d.totp.clone();
                let device = d.device_mut(&id).ok_or_else(|| refuse(ErrorCode::UnknownDevice, "no longer paired"))?;
                if order.counter <= device.last_counter {
                    return Err(refuse(ErrorCode::OldCounter, "this order was sent before"));
                }
                if device.spent_today(now).saturating_add(order.amount) > device.daily_limit {
                    match (secret, totp.as_deref()) {
                        (Some(secret), Some(code)) if crate::totp::verify(&secret, code, now) => {}
                        (Some(_), _) => {
                            return Err(refuse(ErrorCode::TotpNeeded, "over the daily limit: give the 2FA code to pay this"));
                        }
                        (None, _) => {
                            return Err(refuse(
                                ErrorCode::OverLimit,
                                "over this phone's daily limit: pay less, or raise the limit",
                            ));
                        }
                    }
                }
                device.last_counter = order.counter;
                device.spend(order.amount, now);
                device.record(OrderRecord {
                    counter: order.counter,
                    to: order.to.clone(),
                    amount: order.amount,
                    state: OrderState::OnItsWay,
                    message: "Signed and sent: waiting for a block.".into(),
                    at: now,
                });
                Ok(())
            })
            .map_err(|e| refuse(ErrorCode::Failed, e))??;

        let (wallet, book, counter, amount) = (Arc::clone(&self.wallet), Arc::clone(&self.book), order.counter, order.amount);
        tokio::spawn(async move {
            let (state, message) = match wallet.pay(&source, to, amount, reference).await {
                Ok(PaymentResult::InBlock) => (OrderState::Paid, "Paid: the payment is in a block.".to_string()),
                Ok(PaymentResult::Refused) => (OrderState::NotPaid, "Not paid: every node refused it.".into()),
                Ok(PaymentResult::Dropped) => (OrderState::NotPaid, "Not paid: no block carried it.".into()),
                Ok(PaymentResult::Unknown) => (
                    OrderState::Unknown,
                    "Unknown: no node answered. Check the balance before paying again.".into(),
                ),
                Err(SendError::Short(message)) => (OrderState::NotPaid, message),
                Err(SendError::Pay(PayError::Gate(refusal))) => (OrderState::NotPaid, refusal.to_string()),
                Err(SendError::Pay(e @ PayError::Network(_))) => (OrderState::NotPaid, e.to_string()),
            };
            let _ = book.change(|d| {
                if let Some(device) = d.device_mut(&id) {
                    if state == OrderState::NotPaid {
                        device.refund(amount, day);
                    }
                    if let Some(record) = device.orders.iter_mut().find(|o| o.counter == counter) {
                        record.state = state;
                        record.message = message;
                    }
                }
            });
        });
        Ok(Response::Accepted { counter: order.counter })
    }

    fn order(&self, conn: &Conn, counter: u64) -> Result<Response, Refused> {
        let device = self.ready(conn)?;
        Ok(match device.orders.iter().find(|o| o.counter == counter) {
            Some(o) => Response::Order { counter, state: o.state, message: o.message.clone() },
            None => Response::Order { counter, state: OrderState::NotFound, message: "The node never saw this order.".into() },
        })
    }

    fn set_limit(&self, conn: &Conn, limit: &str, pin: Option<String>, totp: Option<String>) -> Result<Response, Refused> {
        let device = self.ready(conn)?;
        let units = crate::amount::parse(limit).map_err(|e| refuse(ErrorCode::BadRequest, e))?;
        if units > device.daily_limit {
            if device.pin.is_some() && pin.is_none() {
                return Err(refuse(ErrorCode::LoginNeeded, "raising the limit takes the PIN"));
            }
            self.check_pin(&device.id, pin.as_deref())?;
            let secret = self.book.read().map_err(|e| refuse(ErrorCode::Failed, e))?.totp;
            if let Some(secret) = secret
                && !totp.as_deref().is_some_and(|code| crate::totp::verify(&secret, code, now_unix()))
            {
                return Err(refuse(ErrorCode::TotpNeeded, "raising the limit takes the 2FA code"));
            }
        }
        let now = now_unix();
        let view = self
            .book
            .change(|d| {
                let device = d.device_mut(&device.id)?;
                device.daily_limit = units;
                Some(device.view(now))
            })
            .map_err(|e| refuse(ErrorCode::Failed, e))?
            .ok_or_else(|| refuse(ErrorCode::UnknownDevice, "no longer paired"))?;
        Ok(Response::Limit { device: view })
    }
}

fn add_device(devices: &mut devices::Devices, device: Device) {
    devices.devices.retain(|d| d.id != device.id);
    devices.devices.push(device);
}

fn verify(key: &DeviceKey, statement: &[u8], signature: &str) -> Result<(), Refused> {
    let signature = hex::decode(signature.trim()).map_err(|_| refuse(ErrorCode::BadSignature, "not a signature"))?;
    key.verify(statement, &signature)
        .map_err(|_| refuse(ErrorCode::BadSignature, "the device signature does not match"))
}

fn not_identified() -> Refused {
    refuse(ErrorCode::NotIdentified, "say hello as a paired device first")
}

fn locked() -> Refused {
    refuse(ErrorCode::Locked, "this phone is locked after too many wrong PINs: pair it again")
}

fn clean_name(name: &str) -> String {
    let name: String = name.chars().filter(|c| !c.is_control()).take(MAX_NAME_CHARS).collect();
    let name = name.trim();
    if name.is_empty() { "Phone".into() } else { name.to_string() }
}

async fn send(stream: &mut TcpStream, session: &mut Session, response: &Response) -> Result<(), String> {
    let text = serde_json::to_vec(response).map_err(|e| e.to_string())?;
    let record = session.seal(&text).map_err(|e| e.to_string())?;
    stream.write_all(&(record.len() as u32).to_be_bytes()).await.map_err(|e| e.to_string())?;
    stream.write_all(&record).await.map_err(|e| e.to_string())?;
    stream.flush().await.map_err(|e| e.to_string())
}

/// Whether the connection is a phone's: its first bytes are the magic.
/// Answers on the first byte for a peer, whose message starts with a
/// length far below what the magic would mean.
pub async fn is_phone(stream: &TcpStream, wait: Duration) -> bool {
    let deadline = Instant::now() + wait;
    let magic = channel::MAGIC;
    let mut first = [0u8; 4];
    loop {
        let n = match tokio::time::timeout_at(deadline, stream.peek(&mut first)).await {
            Ok(Ok(n)) => n,
            _ => return false,
        };
        if n == 0 || first[..n] != magic[..n] {
            return false;
        }
        if n >= magic.len() {
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}
