//! `/api/devices`: the phones of this wallet, for the desktop app's
//! *Apparaten* screen -- the same things `depan-node remote`, `pair` and
//! `devices` do in a terminal, on the same file ([`DeviceBook`]).
//!
//! Only on the local API, behind its token: whoever can ask here already
//! holds the wallet. That is why raising a limit asks nothing more here,
//! while a phone has to give its PIN and the 2FA code for it.

use depan_remote::messages::Rights;
use serde::Deserialize;

use crate::amount;
use crate::api::Answer;
use crate::devices::{now_unix, Device, DeviceBook, PairingState};
use crate::http::HttpRequest;
use crate::remote::Remote;

/// Orders shown per phone.
const SHOWN_ORDERS: usize = 10;

pub async fn route(remote: &Remote, request: &HttpRequest) -> Answer {
    let book = remote.book();
    let result = match (request.method.as_str(), request.path.as_str()) {
        ("GET", "/api/devices") => list(book),
        ("POST", "/api/devices/remote") => switch(book, request),
        ("POST", "/api/devices/pair") => pair(book, request),
        ("GET", "/api/devices/pair") => pairing(book, request),
        ("POST", "/api/devices/pair/answer") => answer(book, request),
        ("POST", "/api/devices/pair/cancel") => cancel(book, request),
        ("POST", "/api/devices/revoke") => revoke(book, request),
        ("POST", "/api/devices/limit") => limit(book, request),
        ("POST", "/api/devices/rights") => rights(book, request),
        ("POST", "/api/devices/unlock") => unlock(book, request),
        ("POST", "/api/devices/default-limit") => default_limit(book, request),
        ("POST", "/api/devices/two-factor/new") => Ok(new_two_factor(book)),
        ("POST", "/api/devices/two-factor") => two_factor(book, request),
        _ => Err((404, "no such thing here".to_string())),
    };
    match result {
        Ok(value) => json(200, value),
        Err((status, message)) => json(status, serde_json::json!({ "error": message })),
    }
}

type Outcome = Result<serde_json::Value, (u16, String)>;

fn json(status: u16, value: serde_json::Value) -> Answer {
    (status, "application/json".into(), value.to_string().into_bytes())
}

fn broken(e: String) -> (u16, String) {
    (500, e)
}

fn body<T: for<'de> Deserialize<'de>>(request: &HttpRequest) -> Result<T, (u16, String)> {
    serde_json::from_slice(&request.body).map_err(|e| (400, format!("unreadable request: {e}")))
}

fn no_such_phone() -> (u16, String) {
    (404, "no paired phone with that id".into())
}

fn list(book: &DeviceBook) -> Outcome {
    let d = book.read().map_err(broken)?;
    let now = now_unix();
    Ok(serde_json::json!({
        "enabled": d.enabled,
        "two_factor": d.totp.is_some(),
        "default_limit": amount::coins(d.default_limit),
        "default_limit_units": d.default_limit,
        "node": d.node.as_ref().map(|n| serde_json::json!({
            "fingerprint": n.fingerprint,
            "address": n.address,
            "reachable": n.reachable,
            "listening": n.listening,
        })),
        "devices": d.devices.iter().map(|x| device(x, now)).collect::<Vec<_>>(),
    }))
}

fn device(x: &Device, now: u64) -> serde_json::Value {
    serde_json::json!({
        "id": x.id,
        "name": x.name,
        "paired_at": x.paired_at,
        "paired_by": x.paired_by,
        "last_seen": x.last_seen,
        "last_ip": x.last_ip,
        "rights": x.rights,
        "daily_limit": amount::coins(x.daily_limit),
        "daily_limit_units": x.daily_limit,
        "spent_today": amount::coins(x.spent_today(now)),
        "has_pin": x.pin.is_some(),
        "locked": x.locked,
        "orders": x.orders.iter().rev().take(SHOWN_ORDERS).map(|o| serde_json::json!({
            "counter": o.counter,
            "to": o.to,
            "amount": amount::coins(o.amount),
            "state": o.state,
            "message": o.message,
            "at": o.at,
        })).collect::<Vec<_>>(),
    })
}

#[derive(Deserialize)]
struct Switch {
    on: bool,
}

fn switch(book: &DeviceBook, request: &HttpRequest) -> Outcome {
    let Switch { on } = body(request)?;
    book.change(|d| d.enabled = on).map_err(broken)?;
    Ok(serde_json::json!({ "enabled": on }))
}

#[derive(Deserialize)]
struct Pair {
    /// Where the phone should connect, `host:port`; the node's own
    /// public address when left out.
    #[serde(default)]
    node: Option<String>,
    /// Ask before the phone is let in, with check words. On unless said.
    #[serde(default = "yes")]
    confirm: bool,
}

fn yes() -> bool {
    true
}

fn pair(book: &DeviceBook, request: &HttpRequest) -> Outcome {
    let Pair { node, confirm } = body(request)?;
    let pairing = book.start_pairing(node, confirm).map_err(|e| (409, e))?;
    Ok(serde_json::json!({
        "id": pairing.id,
        "uri": pairing.link.to_uri(),
        "node": pairing.link.node,
        "code": depan_remote::pairing::grouped(&pairing.link.code),
        "expires": pairing.expires,
        "now": now_unix(),
        "local_only": pairing.local_only,
    }))
}

fn pairing(book: &DeviceBook, request: &HttpRequest) -> Outcome {
    let id = request.query("id").unwrap_or_default();
    let state = book.pairing_state(id).map_err(broken)?;
    if matches!(state, PairingState::Paired { .. }) {
        // Shown once is enough: the phone is in the list from now on.
        book.forget_pairing(id).map_err(broken)?;
    }
    Ok(match state {
        PairingState::Waiting => serde_json::json!({ "state": "waiting" }),
        PairingState::Asking { name, words } => serde_json::json!({ "state": "asking", "name": name, "words": words }),
        PairingState::Allowed => serde_json::json!({ "state": "allowed" }),
        PairingState::Paired { id, name } => serde_json::json!({ "state": "paired", "device": id, "name": name }),
        PairingState::Gone => serde_json::json!({ "state": "gone" }),
    })
}

#[derive(Deserialize)]
struct Reply {
    id: String,
    allow: bool,
}

fn answer(book: &DeviceBook, request: &HttpRequest) -> Outcome {
    let Reply { id, allow } = body(request)?;
    if !book.answer_pairing(&id, allow).map_err(broken)? {
        return Err((409, "no phone is waiting for an answer on that code".into()));
    }
    Ok(serde_json::json!({ "answered": allow }))
}

#[derive(Deserialize)]
struct Id {
    id: String,
}

fn cancel(book: &DeviceBook, request: &HttpRequest) -> Outcome {
    let Id { id } = body(request)?;
    book.cancel_pairing(&id).map_err(broken)?;
    Ok(serde_json::json!({ "cancelled": true }))
}

fn revoke(book: &DeviceBook, request: &HttpRequest) -> Outcome {
    let Id { id } = body(request)?;
    let found = book
        .change(|d| {
            let before = d.devices.len();
            d.devices.retain(|x| x.id != id);
            d.devices.len() != before
        })
        .map_err(broken)?;
    if !found {
        return Err(no_such_phone());
    }
    Ok(serde_json::json!({ "revoked": id }))
}

#[derive(Deserialize)]
struct Limit {
    id: String,
    amount: String,
}

fn limit(book: &DeviceBook, request: &HttpRequest) -> Outcome {
    let Limit { id, amount: text } = body(request)?;
    let units = amount::parse(text.trim()).map_err(|e| (400, e.to_string()))?;
    let found = book.change(|d| d.device_mut(&id).map(|x| x.daily_limit = units).is_some()).map_err(broken)?;
    if !found {
        return Err(no_such_phone());
    }
    Ok(serde_json::json!({ "daily_limit": amount::coins(units) }))
}

#[derive(Deserialize)]
struct SetRights {
    id: String,
    rights: Rights,
}

fn rights(book: &DeviceBook, request: &HttpRequest) -> Outcome {
    let SetRights { id, rights } = body(request)?;
    let found = book.change(|d| d.device_mut(&id).map(|x| x.rights = rights).is_some()).map_err(broken)?;
    if !found {
        return Err(no_such_phone());
    }
    Ok(serde_json::json!({ "rights": rights }))
}

fn unlock(book: &DeviceBook, request: &HttpRequest) -> Outcome {
    let Id { id } = body(request)?;
    let found = book
        .change(|d| {
            d.device_mut(&id)
                .map(|x| {
                    x.locked = false;
                    x.pin_failures = 0;
                })
                .is_some()
        })
        .map_err(broken)?;
    if !found {
        return Err(no_such_phone());
    }
    Ok(serde_json::json!({ "unlocked": id }))
}

#[derive(Deserialize)]
struct DefaultLimit {
    amount: String,
}

fn default_limit(book: &DeviceBook, request: &HttpRequest) -> Outcome {
    let DefaultLimit { amount: text } = body(request)?;
    let units = amount::parse(text.trim()).map_err(|e| (400, e.to_string()))?;
    book.change(|d| d.default_limit = units).map_err(broken)?;
    Ok(serde_json::json!({ "default_limit": amount::coins(units) }))
}

/// A fresh 2FA key to scan. Nothing is stored until a code from it comes
/// back through [`two_factor`]: a key nobody scanned never locks anyone out.
fn new_two_factor(book: &DeviceBook) -> serde_json::Value {
    let account = book.read().ok().and_then(|d| d.node).map(|n| n.address).unwrap_or_else(|| "wallet".into());
    let secret = crate::totp::new_secret();
    serde_json::json!({ "secret": secret, "uri": crate::totp::otpauth_uri(&secret, &account) })
}

#[derive(Deserialize)]
struct TwoFactor {
    on: bool,
    /// The six digits the authenticator app shows now.
    code: String,
    /// Turning on: the key from `two-factor/new` the code was made with.
    #[serde(default)]
    secret: Option<String>,
}

fn two_factor(book: &DeviceBook, request: &HttpRequest) -> Outcome {
    let TwoFactor { on, code, secret } = body(request)?;
    let current = book.read().map_err(broken)?.totp;
    let now = now_unix();
    match (on, current) {
        (true, Some(_)) => Err((409, "2FA for phones is on already".into())),
        (false, None) => Err((409, "2FA for phones is off already".into())),
        (true, None) => {
            let secret = secret.ok_or((400, "no key to turn on".to_string()))?;
            if !crate::totp::verify(&secret, &code, now) {
                return Err((400, "that code does not match: 2FA stays off".into()));
            }
            book.change(|d| d.totp = Some(secret)).map_err(broken)?;
            Ok(serde_json::json!({ "two_factor": true }))
        }
        (false, Some(secret)) => {
            if !crate::totp::verify(&secret, &code, now) {
                return Err((400, "that code does not match: 2FA stays on".into()));
            }
            book.change(|d| d.totp = None).map_err(broken)?;
            Ok(serde_json::json!({ "two_factor": false }))
        }
    }
}
