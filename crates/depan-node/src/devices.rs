//! The phones paired with this wallet, and the switch that lets them in.
//!
//! Kept in `<wallet>.devices.json` beside the wallet file, and read on every
//! step rather than held in memory: `depan-node pair` and `depan-node
//! devices` change it from another process while the node runs, and the
//! node picks that up at once -- no restart, for pairing, revoking or
//! switching phones off.
//!
//! What is here is not secret: device *public* keys, a hash of each PIN,
//! and a hash of each pairing code. The one secret is the 2FA seed, which
//! is why the file is written readable by its owner only.

use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use argon2::Argon2;
use depan_remote::messages::{DeviceView, OrderState, Rights};
use serde::{Deserialize, Serialize};

/// A device's daily limit until someone sets another: 100 DePaN.
pub const DEFAULT_LIMIT: u64 = 100 * depan_core::UNITS_PER_COIN;

/// How long a pairing code is good for.
pub const CODE_SECS: u64 = 5 * 60;

/// Wrong PINs before the device is locked out and has to pair again.
pub const MAX_PIN_FAILURES: u8 = 5;

/// Orders remembered per device, for the phone to ask what became of one.
const KEEP_ORDERS: usize = 50;

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct Devices {
    /// Whether phones are let in at all. Off until someone turns it on.
    #[serde(default)]
    pub enabled: bool,
    /// What the running node says about itself, for `depan-node pair` --
    /// which runs without the wallet open, and so cannot work it out.
    #[serde(default)]
    pub node: Option<NodeInfo>,
    /// The 2FA seed, base32, when 2FA is on.
    #[serde(default)]
    pub totp: Option<String>,
    #[serde(default = "default_limit")]
    pub default_limit: u64,
    #[serde(default)]
    pub codes: Vec<Code>,
    #[serde(default)]
    pub devices: Vec<Device>,
}

fn default_limit() -> u64 {
    DEFAULT_LIMIT
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct NodeInfo {
    /// Hex: the fingerprint a pairing QR code carries.
    pub fingerprint: String,
    pub address: String,
    pub chain: u64,
    /// Where others reach this node, when it knows.
    pub reachable: Option<String>,
    pub listening: String,
}

/// A pairing code handed out and not yet used.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Code {
    /// SHA-256 of the code: the code itself is only on the screen.
    pub hash: String,
    pub expires: u64,
    /// Whether the person at the node is asked first, with check words.
    pub confirm: bool,
    /// A phone that used the code and waits for the answer.
    #[serde(default)]
    pub request: Option<PairRequest>,
    /// The answer to that request.
    #[serde(default)]
    pub approved: Option<bool>,
    /// The device it paired, once it has: the code is spent.
    #[serde(default)]
    pub paired: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct PairRequest {
    pub name: String,
    pub device: String,
    pub words: [String; 3],
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Device {
    pub id: String,
    pub name: String,
    /// The ML-DSA-65 public key, hex.
    pub key: String,
    pub paired_at: u64,
    /// `qr` or `words`.
    pub paired_by: String,
    #[serde(default)]
    pub last_seen: u64,
    #[serde(default)]
    pub last_ip: String,
    pub rights: Rights,
    pub daily_limit: u64,
    /// Salt and Argon2id hash of the PIN, when the device has one.
    #[serde(default)]
    pub pin: Option<String>,
    #[serde(default)]
    pub pin_failures: u8,
    #[serde(default)]
    pub locked: bool,
    #[serde(default)]
    pub last_counter: u64,
    /// The UTC day `spent` counts, as days since 1970.
    #[serde(default)]
    pub spent_day: u64,
    #[serde(default)]
    pub spent: u64,
    #[serde(default)]
    pub orders: Vec<OrderRecord>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct OrderRecord {
    pub counter: u64,
    pub to: String,
    pub amount: u64,
    pub state: OrderState,
    pub message: String,
    pub at: u64,
}

impl Device {
    pub fn spent_today(&self, now: u64) -> u64 {
        if self.spent_day == now / 86_400 { self.spent } else { 0 }
    }

    /// Count `amount` as paid today.
    pub fn spend(&mut self, amount: u64, now: u64) {
        let today = now / 86_400;
        if self.spent_day != today {
            self.spent_day = today;
            self.spent = 0;
        }
        self.spent = self.spent.saturating_add(amount);
    }

    /// Take back `amount` paid on `day`, for an order that did not go through.
    pub fn refund(&mut self, amount: u64, day: u64) {
        if self.spent_day == day {
            self.spent = self.spent.saturating_sub(amount);
        }
    }

    pub fn record(&mut self, order: OrderRecord) {
        self.orders.retain(|o| o.counter != order.counter);
        self.orders.push(order);
        if self.orders.len() > KEEP_ORDERS {
            self.orders.drain(..self.orders.len() - KEEP_ORDERS);
        }
    }

    pub fn view(&self, now: u64) -> DeviceView {
        DeviceView {
            id: self.id.clone(),
            name: self.name.clone(),
            rights: self.rights,
            daily_limit: self.daily_limit,
            spent_today: self.spent_today(now),
            has_pin: self.pin.is_some(),
            last_counter: self.last_counter,
        }
    }
}

impl Devices {
    pub fn device(&self, id: &str) -> Option<&Device> {
        self.devices.iter().find(|d| d.id == id)
    }

    pub fn device_mut(&mut self, id: &str) -> Option<&mut Device> {
        self.devices.iter_mut().find(|d| d.id == id)
    }

    /// Codes past their time, and spent codes nobody collected, go.
    pub fn tidy(&mut self, now: u64) {
        self.codes.retain(|c| c.expires > now || (c.paired.is_some() && c.expires + CODE_SECS > now));
    }
}

/// A pairing code just made: what to show the person at the node.
#[derive(Clone, Debug)]
pub struct NewPairing {
    /// Which code this is, without being it: the hash the book keeps.
    pub id: String,
    pub link: depan_remote::pairing::PairLink,
    pub expires: u64,
    /// Whether `link.node` is an address only this network reaches.
    pub local_only: bool,
}

/// Where a pairing code stands, for whoever is showing it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PairingState {
    /// Nobody used it yet.
    Waiting,
    /// A phone used it and waits for a yes or no at the node.
    Asking { name: String, words: [String; 3] },
    /// Allowed; the phone is being written down.
    Allowed,
    Paired { id: String, name: String },
    /// Expired, declined or withdrawn.
    Gone,
}

impl DeviceBook {
    /// Hand out a new pairing code for this wallet's node. `host` overrides
    /// where the phone is told to connect; `confirm` asks the person at the
    /// node first, with the check words.
    pub fn start_pairing(&self, host: Option<String>, confirm: bool) -> Result<NewPairing, String> {
        use depan_remote::pairing::{self, PairLink};
        let devices = self.read()?;
        let Some(info) = devices.node.clone() else {
            return Err(format!(
                "start the node with this wallet first: it writes down what pairing needs in {}",
                self.path().display()
            ));
        };
        if !devices.enabled {
            return Err("phones are off: turn them on first".into());
        }
        let host = host
            .map(|h| h.trim().to_string())
            .filter(|h| !h.is_empty())
            .or(info.reachable.clone())
            .unwrap_or(info.listening.clone());
        if !host.contains(':') {
            return Err(format!("'{host}': give it as host:port"));
        }
        // 0.0.0.0 is where the node listens, not where a phone finds it:
        // this machine's address on the network instead.
        let host = match host.parse::<std::net::SocketAddr>() {
            Ok(a) if a.ip().is_unspecified() => match lan_ip() {
                Some(ip) => std::net::SocketAddr::new(ip, a.port()).to_string(),
                None => host,
            },
            _ => host,
        };
        let local_only = host.parse::<std::net::SocketAddr>().is_ok_and(|a| {
            a.ip().is_unspecified() || a.ip().is_loopback() || crate::endpoint::is_private(a.ip())
        });
        let fingerprint: [u8; 32] = hex::decode(&info.fingerprint)
            .ok()
            .and_then(|b| b.try_into().ok())
            .ok_or("the node's key in the devices file is unreadable")?;
        let code = pairing::new_code();
        let id = pairing::code_hash(&code);
        let expires = now_unix() + CODE_SECS;
        self.change(|d| {
            d.codes.push(Code { hash: id.clone(), expires, confirm, request: None, approved: None, paired: None })
        })?;
        Ok(NewPairing { id, link: PairLink { node: host, fingerprint, code, chain: info.chain }, expires, local_only })
    }

    pub fn pairing_state(&self, id: &str) -> Result<PairingState, String> {
        let d = self.read()?;
        let Some(code) = d.codes.iter().find(|c| c.hash == id) else {
            return Ok(PairingState::Gone);
        };
        Ok(match (&code.paired, &code.request, code.approved) {
            (Some(device), _, _) => PairingState::Paired {
                id: device.clone(),
                name: d.device(device).map(|x| x.name.clone()).unwrap_or_default(),
            },
            _ if code.expires <= now_unix() => PairingState::Gone,
            (None, Some(_), Some(true)) => PairingState::Allowed,
            (None, Some(_), Some(false)) => PairingState::Gone,
            (None, Some(request), None) => {
                PairingState::Asking { name: request.name.clone(), words: request.words.clone() }
            }
            _ => PairingState::Waiting,
        })
    }

    /// The person at the node says yes or no to the phone asking. False if
    /// no phone is asking with this code.
    pub fn answer_pairing(&self, id: &str, allow: bool) -> Result<bool, String> {
        self.change(|d| match d.codes.iter_mut().find(|c| c.hash == id) {
            Some(c) if c.request.is_some() && c.approved.is_none() && c.paired.is_none() => {
                c.approved = Some(allow);
                true
            }
            _ => false,
        })
    }

    /// Withdraw a code: a phone that has not used it yet cannot any more,
    /// and a phone that is asking is told no.
    pub fn cancel_pairing(&self, id: &str) -> Result<(), String> {
        self.change(|d| match d.codes.iter_mut().find(|c| c.hash == id) {
            Some(c) if c.request.is_some() && c.paired.is_none() => c.approved = Some(false),
            Some(c) if c.paired.is_none() => c.expires = 0,
            _ => {}
        })
    }

    /// Forget a code once whoever showed it is done with it.
    pub fn forget_pairing(&self, id: &str) -> Result<(), String> {
        self.change(|d| d.codes.retain(|c| c.hash != id))
    }
}

/// This machine's address on its network: the one the system would send
/// from to the internet. A UDP "connect" only picks a route; nothing is sent.
fn lan_ip() -> Option<std::net::IpAddr> {
    let socket = std::net::UdpSocket::bind("0.0.0.0:0").ok()?;
    socket.connect("192.0.2.1:9").ok()?;
    Some(socket.local_addr().ok()?.ip()).filter(|ip| !ip.is_unspecified())
}

/// The file, and the lock between this process's own steps.
pub struct DeviceBook {
    path: PathBuf,
    lock: Mutex<()>,
}

impl DeviceBook {
    /// `wallet.devices.json` beside `wallet.txt`.
    pub fn path_for(wallet: &Path) -> PathBuf {
        let stem = wallet.file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_else(|| "wallet".into());
        wallet.with_file_name(format!("{stem}.devices.json"))
    }

    pub fn new(path: PathBuf) -> Self {
        DeviceBook { path, lock: Mutex::new(()) }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// What is in the file now: an empty book if there is none.
    pub fn read(&self) -> Result<Devices, String> {
        let _guard = self.lock.lock().unwrap_or_else(|e| e.into_inner());
        self.load()
    }

    /// Read, change and write back.
    pub fn change<T>(&self, change: impl FnOnce(&mut Devices) -> T) -> Result<T, String> {
        let _guard = self.lock.lock().unwrap_or_else(|e| e.into_inner());
        let mut devices = self.load()?;
        let before = devices.clone();
        let result = change(&mut devices);
        devices.tidy(now_unix());
        if devices != before {
            self.save(&devices)?;
        }
        Ok(result)
    }

    fn load(&self) -> Result<Devices, String> {
        match crate::files::read_text(&self.path) {
            Ok(text) => serde_json::from_str(&text).map_err(|e| format!("reading {}: {e}", self.path.display())),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Devices { default_limit: DEFAULT_LIMIT, ..Devices::default() }),
            Err(e) => Err(format!("reading {}: {e}", self.path.display())),
        }
    }

    fn save(&self, devices: &Devices) -> Result<(), String> {
        let text = serde_json::to_vec_pretty(devices).map_err(|e| e.to_string())?;
        let mut temporary = self.path.clone().into_os_string();
        temporary.push(".tmp");
        let temporary = PathBuf::from(temporary);
        write_private(&temporary, &text).map_err(|e| format!("writing {}: {e}", temporary.display()))?;
        std::fs::rename(&temporary, &self.path).map_err(|e| format!("writing {}: {e}", self.path.display()))
    }
}

fn write_private(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(path)?.write_all(bytes)
}

/// A PIN as the app takes it: 4 to 12 digits.
pub fn check_pin_shape(pin: &str) -> Result<(), String> {
    if (4..=12).contains(&pin.len()) && pin.bytes().all(|b| b.is_ascii_digit()) {
        Ok(())
    } else {
        Err("a PIN is 4 to 12 digits".into())
    }
}

/// What the book keeps of a PIN: a salt and an Argon2id hash.
pub fn hash_pin(pin: &str) -> Result<String, String> {
    check_pin_shape(pin)?;
    let salt = depan_crypto::random_bytes32();
    let hash = pin_hash(pin, &salt)?;
    Ok(format!("{}${}", hex::encode(salt), hex::encode(hash)))
}

pub fn pin_matches(stored: &str, pin: &str) -> bool {
    let Some((salt, hash)) = stored.split_once('$') else {
        return false;
    };
    let (Ok(salt), Ok(hash)) = (hex::decode(salt), hex::decode(hash)) else {
        return false;
    };
    match pin_hash(pin, &salt) {
        // Compared without stopping at the first difference.
        Ok(computed) => computed.len() == hash.len() && computed.iter().zip(&hash).fold(0u8, |acc, (a, b)| acc | (a ^ b)) == 0,
        Err(_) => false,
    }
}

fn pin_hash(pin: &str, salt: &[u8]) -> Result<[u8; 32], String> {
    let mut out = [0u8; 32];
    Argon2::default().hash_password_into(pin.as_bytes(), salt, &mut out).map_err(|e| e.to_string())?;
    Ok(out)
}

pub fn now_unix() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_pin_matches_itself_only() {
        let stored = hash_pin("482913").unwrap();
        assert!(pin_matches(&stored, "482913"));
        assert!(!pin_matches(&stored, "482914"));
        assert!(hash_pin("12a4").is_err());
        assert!(hash_pin("123").is_err());
    }

    #[test]
    fn spending_starts_again_each_day() {
        let mut device = Device {
            id: "x".into(),
            name: "x".into(),
            key: String::new(),
            paired_at: 0,
            paired_by: "qr".into(),
            last_seen: 0,
            last_ip: String::new(),
            rights: Rights::Pay,
            daily_limit: DEFAULT_LIMIT,
            pin: None,
            pin_failures: 0,
            locked: false,
            last_counter: 0,
            spent_day: 0,
            spent: 0,
            orders: Vec::new(),
        };
        let day = 20_000 * 86_400;
        device.spend(10, day);
        device.spend(5, day + 100);
        assert_eq!(device.spent_today(day + 200), 15);
        assert_eq!(device.spent_today(day + 86_400), 0);
        device.refund(5, day / 86_400);
        assert_eq!(device.spent_today(day), 10);
    }

    #[test]
    fn the_book_starts_empty_and_keeps_what_it_is_given() {
        let dir = crate::test_dir::TempDir::new("devices-book");
        std::fs::create_dir_all(&*dir).unwrap();
        let book = DeviceBook::new(DeviceBook::path_for(&dir.join("wallet.txt")));
        let empty = book.read().unwrap();
        assert!(!empty.enabled);
        assert_eq!(empty.default_limit, DEFAULT_LIMIT);
        book.change(|d| d.enabled = true).unwrap();
        assert!(DeviceBook::new(book.path().to_path_buf()).read().unwrap().enabled);
    }
}
