//! Integration tests, over real TCP, for phones: a node that answers its
//! peers and its phones on one port, pairing by code and by the 24 words,
//! the PIN, a signed order that ends in a block, the daily limit, and
//! revoking.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use depan_core::ChainId;
use depan_crypto::{Address, KeyPair};
use depan_node::api::WalletApi;
use depan_node::devices::{Code, DeviceBook, CODE_SECS};
use depan_node::paygate::PayGate;
use depan_node::remote::Remote;
use depan_node::{Clock, LightWallet, Node, RequestBook};
use depan_remote::client::Connection;
use depan_remote::device::{hello_statement, pair_statement, words_statement};
use depan_remote::messages::{ErrorCode, Order, OrderState, Request, Response};
use depan_remote::pairing::{code_hash, new_code};
use depan_remote::{DeviceSigner, RemoteError, SoftwareDeviceKey};
use tokio::net::TcpListener;

const TEST_CHAIN: ChainId = ChainId(42);
const GENESIS_TIME: u64 = 1_700_000_000;
const ROUND: u64 = 4;
const BALANCE: u64 = 10_000_000;
const AMOUNT: u64 = 100_000;
const SEED: [u8; 32] = [21u8; 32];
const PIN: &str = "482913";
const WAIT: Duration = Duration::from_secs(20);

fn late_in(round: u64) -> u64 {
    GENESIS_TIME + round * 60 + 55
}

struct Setup {
    node: Arc<Node>,
    addr: SocketAddr,
    book: Arc<DeviceBook>,
    fingerprint: [u8; 32],
    wallet: Arc<WalletApi>,
    _dir: TempDir,
}

struct TempDir(PathBuf);

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

async fn setup(name: &str) -> Setup {
    let dir = std::env::temp_dir().join(format!("depan-remote-it-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let wallet_path = dir.join("wallet.txt");

    let keypair = KeyPair::generate();
    let validators = vec![(keypair.address(), keypair.public_key().clone())];
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let mut node = Node::new(keypair, TEST_CHAIN, validators, GENESIS_TIME).with_clock(Clock::manual(late_in(ROUND)));
    node.set_listen_addr(addr);
    let node = Arc::new(node);
    let listening = node.clone();
    tokio::spawn(async move {
        let _ = listening.listen(listener).await;
    });
    tokio::time::sleep(Duration::from_millis(50)).await;

    let owner = KeyPair::from_seed(&SEED);
    node.credit_genesis(owner.address(), BALANCE).await.unwrap();
    let gate = Arc::new(PayGate::open(PayGate::path_for(&wallet_path), 0).unwrap());
    let wallet = Arc::new(WalletApi::new(
        LightWallet::new(KeyPair::from_seed(&SEED), TEST_CHAIN, vec![addr])
            .with_block_wait(Duration::from_secs(20), Duration::from_millis(50)),
        GENESIS_TIME,
        RequestBook::path_for(&wallet_path),
        gate,
    ));
    let remote = Arc::new(Remote::new(
        Arc::clone(&wallet),
        DeviceBook::new(DeviceBook::path_for(&wallet_path)),
        Remote::channel_key(&owner),
        owner.public_key().clone(),
        TEST_CHAIN.0,
    ));
    remote.set_node(&node);
    remote.publish(addr, None).unwrap();
    let fingerprint = remote.fingerprint();
    let book = Arc::clone(remote.book());
    node.set_remote(remote);
    Setup { node, addr, book, fingerprint, wallet, _dir: TempDir(dir) }
}

/// Hand out a code the way `depan-node pair --no-confirm` does.
fn code_for(book: &DeviceBook) -> String {
    let code = new_code();
    let hash = code_hash(&code);
    let expires = depan_node::devices::now_unix() + CODE_SECS;
    book.change(|d| d.codes.push(Code { hash, expires, confirm: false, request: None, approved: None, paired: None }))
        .unwrap();
    code
}

fn open(addr: SocketAddr, fingerprint: &[u8; 32]) -> Result<Connection, RemoteError> {
    Connection::open(&addr.to_string(), Some(fingerprint), WAIT)
}

fn pair(conn: &mut Connection, key: &SoftwareDeviceKey, code: &str, pin: Option<&str>) -> Response {
    let signature = key.sign(&pair_statement(&conn.binding(), code)).unwrap();
    conn.call(&Request::Pair {
        code: code.into(),
        name: "iPhone van test".into(),
        device_key: key.public_key().to_hex(),
        signature: hex::encode(signature),
        pin: pin.map(String::from),
    })
    .unwrap()
}

fn hello(conn: &mut Connection, key: &SoftwareDeviceKey) -> Response {
    let signature = key.sign(&hello_statement(&conn.binding())).unwrap();
    conn.call(&Request::Hello { device: key.public_key().id(), signature: hex::encode(signature) }).unwrap()
}

fn error_code(response: &Response) -> Option<ErrorCode> {
    match response {
        Response::Error { code, .. } => Some(*code),
        _ => None,
    }
}

fn blocking<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> tokio::task::JoinHandle<T> {
    tokio::task::spawn_blocking(f)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_phone_pairs_logs_in_and_pays_through_the_node() {
    let s = setup("pay").await;
    let (addr, fp) = (s.addr, s.fingerprint);
    let to: Address = KeyPair::generate().address();

    // Off until it is turned on: the node does not answer a phone at all.
    assert!(blocking(move || open(addr, &fp)).await.unwrap().is_err());
    s.book.change(|d| d.enabled = true).unwrap();

    // Not this node: the pinned key does not match.
    let other = [9u8; 32];
    assert!(matches!(blocking(move || open(addr, &other)).await.unwrap(), Err(RemoteError::WrongNode)));

    // Pair with a code, once.
    let code = code_for(&s.book);
    let phone = Arc::new(SoftwareDeviceKey::from_seed(&[1u8; 32]));
    let (p, c) = (Arc::clone(&phone), code.clone());
    let paired = blocking(move || {
        let mut conn = open(addr, &fp).unwrap();
        assert!(matches!(conn.call(&Request::Ping).unwrap(), Response::Pong { chain: 42, .. }));
        let first = pair(&mut conn, &p, &c, Some(PIN));
        let mut again = open(addr, &fp).unwrap();
        let second = pair(&mut again, &SoftwareDeviceKey::from_seed(&[2u8; 32]), &c, None);
        (first, second)
    })
    .await
    .unwrap();
    assert!(matches!(paired.0, Response::Paired { .. }), "{:?}", paired.0);
    assert_eq!(error_code(&paired.1), Some(ErrorCode::BadCode), "a code pairs one phone");

    // Hello, the PIN, then the account.
    let p = Arc::clone(&phone);
    let (welcome, before_login, wrong, right, account, updates) = blocking(move || {
        let mut conn = open(addr, &fp).unwrap();
        let welcome = hello(&mut conn, &p);
        let api = Request::Api { method: "GET".into(), path: "/api/account".into(), query: Default::default(), body: None };
        let before_login = conn.call(&api).unwrap();
        let wrong = conn.call(&Request::Login { pin: "000000".into() }).unwrap();
        let right = conn.call(&Request::Login { pin: PIN.into() }).unwrap();
        let account = conn.call(&api).unwrap();
        let updates = Request::Api { method: "GET".into(), path: "/api/updates".into(), query: Default::default(), body: None };
        let updates = conn.call(&updates).unwrap();
        (welcome, before_login, wrong, right, account, updates)
    })
    .await
    .unwrap();
    // The update proposals, for the app's weekly look for a newer version: none here.
    match updates {
        Response::Api { status: 200, body } => assert_eq!(body["updates"], serde_json::json!([]), "{body}"),
        other => panic!("expected the update proposals, got {other:?}"),
    }
    assert!(matches!(welcome, Response::Welcome { login_needed: true, .. }), "{welcome:?}");
    assert_eq!(error_code(&before_login), Some(ErrorCode::LoginNeeded));
    assert!(matches!(wrong, Response::Error { code: ErrorCode::WrongPin, attempts_left: Some(4), .. }), "{wrong:?}");
    assert_eq!(right, Response::LoggedIn);
    match account {
        Response::Api { status: 200, body } => assert_eq!(body["balance_units"], BALANCE, "{body}"),
        other => panic!("expected the account, got {other:?}"),
    }

    // A signed order: accepted, signed by the node, in a block.
    let p = Arc::clone(&phone);
    let follow = blocking(move || {
        let mut conn = open(addr, &fp).unwrap();
        hello(&mut conn, &p);
        conn.call(&Request::Login { pin: PIN.into() }).unwrap();
        let order = Order { chain: 42, counter: 1, to: to.to_string(), amount: AMOUNT, reference: None, time: 0 };
        let signature = hex::encode(p.sign(&order.statement(&conn.binding())).unwrap());
        let accepted = conn.call(&Request::Pay { order: order.clone(), signature: signature.clone(), pin: Some(PIN.into()), totp: None }).unwrap();
        assert_eq!(accepted, Response::Accepted { counter: 1 });
        let again = conn.call(&Request::Pay { order, signature, pin: Some(PIN.into()), totp: None }).unwrap();
        assert_eq!(error_code(&again), Some(ErrorCode::OldCounter), "an order is carried out once");

        let big = Order { chain: 42, counter: 2, to: to.to_string(), amount: 200 * 100_000_000, reference: None, time: 0 };
        let signature = hex::encode(p.sign(&big.statement(&conn.binding())).unwrap());
        let over = conn.call(&Request::Pay { order: big, signature, pin: Some(PIN.into()), totp: None }).unwrap();
        assert_eq!(error_code(&over), Some(ErrorCode::OverLimit), "over 100 DePaN a day");

        let forged = Order { chain: 42, counter: 3, to: to.to_string(), amount: AMOUNT, reference: None, time: 0 };
        let wrong_key = SoftwareDeviceKey::from_seed(&[7u8; 32]);
        let signature = hex::encode(wrong_key.sign(&forged.statement(&conn.binding())).unwrap());
        let forged = conn.call(&Request::Pay { order: forged, signature, pin: Some(PIN.into()), totp: None }).unwrap();
        assert_eq!(error_code(&forged), Some(ErrorCode::BadSignature));

        for _ in 0..400 {
            match conn.call(&Request::Order { counter: 1 }).unwrap() {
                Response::Order { state: OrderState::OnItsWay, .. } => std::thread::sleep(Duration::from_millis(50)),
                other => return other,
            }
        }
        panic!("the order never finished");
    });
    for _ in 0..400 {
        if s.node.pending_count().await == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(s.node.run_round(ROUND, 0).await.unwrap().is_some());
    match follow.await.unwrap() {
        Response::Order { state: OrderState::Paid, .. } => {}
        other => panic!("expected paid, got {other:?}"),
    }
    assert_eq!(s.node.balance(&to).await, AMOUNT, "the payment went over the same port, peer to peer");
    let book = s.book.read().unwrap();
    assert_eq!(book.device(&phone.public_key().id()).unwrap().spent_today(depan_node::devices::now_unix()), AMOUNT);

    // Revoked: nothing from the next request on.
    s.book.change(|d| d.devices.clear()).unwrap();
    let p = Arc::clone(&phone);
    let gone = blocking(move || {
        let mut conn = open(addr, &fp).unwrap();
        hello(&mut conn, &p)
    })
    .await
    .unwrap();
    assert_eq!(error_code(&gone), Some(ErrorCode::UnknownDevice));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pairing_with_the_24_words_takes_this_wallets_words() {
    let s = setup("words").await;
    s.book.change(|d| d.enabled = true).unwrap();
    let (addr, fp) = (s.addr, s.fingerprint);
    let (right, wrong) = blocking(move || {
        let attempt = |wallet: KeyPair, seed: u8| {
            // With the words there is nothing to pin yet: the app shows the
            // fingerprint for the person to compare.
            let mut conn = Connection::open(&addr.to_string(), None, WAIT).unwrap();
            assert_eq!(conn.fingerprint(), fp);
            let phone = SoftwareDeviceKey::from_seed(&[seed; 32]);
            let signature = phone.sign(&pair_statement(&conn.binding(), "")).unwrap();
            let wallet_signature = wallet.sign(&words_statement(&conn.binding(), &phone.public_key()));
            conn.call(&Request::PairWithWords {
                name: "Pixel".into(),
                device_key: phone.public_key().to_hex(),
                signature: hex::encode(signature),
                wallet_key: hex::encode(wallet.public_key().to_bytes()),
                wallet_signature: hex::encode(wallet_signature.to_bytes()),
                pin: None,
            })
            .unwrap()
        };
        (attempt(KeyPair::from_seed(&SEED), 3), attempt(KeyPair::generate(), 4))
    })
    .await
    .unwrap();
    assert!(matches!(right, Response::Paired { .. }), "{right:?}");
    assert_eq!(error_code(&wrong), Some(ErrorCode::BadSignature), "another wallet's words");
    let book = s.book.read().unwrap();
    assert_eq!(book.devices.len(), 1);
    assert_eq!(book.devices[0].paired_by, "words");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn five_wrong_pins_lock_the_phone() {
    let s = setup("pin").await;
    s.book.change(|d| d.enabled = true).unwrap();
    let code = code_for(&s.book);
    let (addr, fp) = (s.addr, s.fingerprint);
    let last = blocking(move || {
        let phone = SoftwareDeviceKey::from_seed(&[5u8; 32]);
        let mut conn = open(addr, &fp).unwrap();
        pair(&mut conn, &phone, &code, Some(PIN));
        let mut conn = open(addr, &fp).unwrap();
        hello(&mut conn, &phone);
        for _ in 0..4 {
            conn.call(&Request::Login { pin: "111111".into() }).unwrap();
        }
        let fifth = conn.call(&Request::Login { pin: "111111".into() }).unwrap();
        assert_eq!(error_code(&fifth), Some(ErrorCode::Locked));
        // The right PIN is no help now, on a new connection either.
        let mut conn = open(addr, &fp).unwrap();
        hello(&mut conn, &phone)
    })
    .await
    .unwrap();
    assert_eq!(error_code(&last), Some(ErrorCode::Locked));
}

fn local(method: &str, path: &str, body: serde_json::Value) -> depan_node::http::HttpRequest {
    let body = if method == "GET" { Vec::new() } else { body.to_string().into_bytes() };
    let head = format!(
        "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:8577\r\nX-Depan-Token: t0ken\r\nContent-Length: {}",
        body.len()
    );
    depan_node::http::HttpRequest::parse(&head, body).unwrap()
}

async fn ask(api: &depan_node::api::Api, method: &str, path: &str, body: serde_json::Value) -> (u16, serde_json::Value) {
    let (status, _, bytes) = api.route(&local(method, path, body)).await;
    (status, serde_json::from_slice(&bytes).unwrap())
}

/// What the desktop app's *Apparaten* screen does, through the local API:
/// switch phones on, show a code, answer the phone's check words, and
/// manage the phone afterwards.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_desktop_app_pairs_and_manages_a_phone_through_the_api() {
    use depan_node::api::{Api, NodeApi};
    use depan_remote::pairing::{check_words, PairLink};
    use serde_json::json;

    let s = setup("api").await;
    let api = Api::new("t0ken".into(), Arc::clone(&s.wallet), Some(NodeApi::new(Arc::clone(&s.node), None, vec![], s.addr)));

    let (status, list) = ask(&api, "GET", "/api/devices", json!({})).await;
    assert_eq!(status, 200);
    assert_eq!(list["enabled"], false);
    assert_eq!(list["default_limit"], "100.00000000");
    assert_eq!(ask(&api, "POST", "/api/devices/pair", json!({})).await.0, 409, "no code while phones are off");
    assert_eq!(ask(&api, "POST", "/api/devices/remote", json!({ "on": true })).await.0, 200);

    // A code, with the question first.
    let (status, pairing) = ask(&api, "POST", "/api/devices/pair", json!({})).await;
    assert_eq!(status, 200, "{pairing}");
    assert_eq!(pairing["local_only"], true);
    let id = pairing["id"].as_str().unwrap().to_string();
    let link = PairLink::parse(pairing["uri"].as_str().unwrap()).unwrap();
    assert_eq!(link.fingerprint, s.fingerprint);
    assert_eq!(ask(&api, "GET", &format!("/api/devices/pair?id={id}"), json!({})).await.1["state"], "waiting");

    let (addr, fingerprint) = (s.addr, s.fingerprint);
    let key = SoftwareDeviceKey::from_seed(&[5u8; 32]);
    let device = key.public_key().id();
    let (words_tx, words_rx) = std::sync::mpsc::channel();
    let code = link.code.clone();
    let phone = blocking(move || {
        let mut conn = open(addr, &fingerprint).unwrap();
        words_tx.send(check_words(&conn.binding()).map(String::from)).unwrap();
        pair(&mut conn, &key, &code, Some(PIN))
    });
    let words = words_rx.recv().unwrap();
    let asking = loop {
        let (_, state) = ask(&api, "GET", &format!("/api/devices/pair?id={id}"), json!({})).await;
        if state["state"] == "asking" {
            break state;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    };
    assert_eq!(asking["name"], "iPhone van test");
    assert_eq!(asking["words"], json!(words), "the screen shows the words the phone shows");
    assert_eq!(ask(&api, "POST", "/api/devices/pair/answer", json!({ "id": id, "allow": true })).await.0, 200);
    assert!(matches!(phone.await.unwrap(), Response::Paired { .. }));
    let (_, state) = ask(&api, "GET", &format!("/api/devices/pair?id={id}"), json!({})).await;
    assert_eq!(state, json!({ "state": "paired", "device": device, "name": "iPhone van test" }));
    assert_eq!(ask(&api, "GET", &format!("/api/devices/pair?id={id}"), json!({})).await.1["state"], "gone");

    // The list, and changing the phone.
    let (_, list) = ask(&api, "GET", "/api/devices", json!({})).await;
    let phone = &list["devices"][0];
    assert_eq!(phone["id"], device);
    assert_eq!(phone["rights"], "pay");
    assert_eq!(phone["has_pin"], true);
    assert_eq!(phone["paired_by"], "qr");
    assert_eq!(ask(&api, "POST", "/api/devices/limit", json!({ "id": device, "amount": "25" })).await.0, 200);
    assert_eq!(ask(&api, "POST", "/api/devices/rights", json!({ "id": device, "rights": "view" })).await.0, 200);
    assert_eq!(ask(&api, "POST", "/api/devices/default-limit", json!({ "amount": "50" })).await.0, 200);
    let (_, list) = ask(&api, "GET", "/api/devices", json!({})).await;
    assert_eq!(list["devices"][0]["daily_limit"], "25.00000000");
    assert_eq!(list["devices"][0]["rights"], "view");
    assert_eq!(list["default_limit"], "50.00000000");
    assert_eq!(ask(&api, "POST", "/api/devices/limit", json!({ "id": "nope", "amount": "1" })).await.0, 404);

    // A second phone, declined at the screen.
    let (_, pairing) = ask(&api, "POST", "/api/devices/pair", json!({})).await;
    let id = pairing["id"].as_str().unwrap().to_string();
    let code = PairLink::parse(pairing["uri"].as_str().unwrap()).unwrap().code;
    let phone = blocking(move || {
        let mut conn = open(addr, &fingerprint).unwrap();
        pair(&mut conn, &SoftwareDeviceKey::from_seed(&[6u8; 32]), &code, None)
    });
    while ask(&api, "GET", &format!("/api/devices/pair?id={id}"), json!({})).await.1["state"] != "asking" {
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(ask(&api, "POST", "/api/devices/pair/answer", json!({ "id": id, "allow": false })).await.0, 200);
    assert_eq!(error_code(&phone.await.unwrap()), Some(ErrorCode::Declined));
    assert_eq!(ask(&api, "GET", "/api/devices", json!({})).await.1["devices"].as_array().unwrap().len(), 1);

    // A code withdrawn before any phone used it.
    let (_, pairing) = ask(&api, "POST", "/api/devices/pair", json!({ "node": "depan.example.org:7101" })).await;
    assert_eq!(pairing["node"], "depan.example.org:7101");
    assert_eq!(pairing["local_only"], false);
    let id = pairing["id"].as_str().unwrap();
    assert_eq!(ask(&api, "POST", "/api/devices/pair/cancel", json!({ "id": id })).await.0, 200);
    assert_eq!(ask(&api, "GET", &format!("/api/devices/pair?id={id}"), json!({})).await.1["state"], "gone");

    // 2FA: a key, turned on only with a code that matches it.
    let (_, new) = ask(&api, "POST", "/api/devices/two-factor/new", json!({})).await;
    let secret = new["secret"].as_str().unwrap();
    assert!(new["uri"].as_str().unwrap().starts_with("otpauth://totp/"));
    let now = depan_node::devices::now_unix();
    let code = depan_node::totp::code_at(secret, now).unwrap();
    let wrong = if code == "000000" { "111111" } else { "000000" };
    let bad = ask(&api, "POST", "/api/devices/two-factor", json!({ "on": true, "code": wrong, "secret": secret })).await;
    assert_eq!(bad.0, 400);
    let on = ask(&api, "POST", "/api/devices/two-factor", json!({ "on": true, "code": code, "secret": secret })).await;
    assert_eq!(on.0, 200, "{}", on.1);
    assert_eq!(ask(&api, "GET", "/api/devices", json!({})).await.1["two_factor"], true);
    let off = ask(&api, "POST", "/api/devices/two-factor", json!({ "on": false, "code": code })).await;
    assert_eq!(off.0, 200, "{}", off.1);

    // Revoke, and phones off.
    assert_eq!(ask(&api, "POST", "/api/devices/revoke", json!({ "id": device })).await.0, 200);
    assert_eq!(ask(&api, "POST", "/api/devices/remote", json!({ "on": false })).await.0, 200);
    let (_, list) = ask(&api, "GET", "/api/devices", json!({})).await;
    assert_eq!(list["enabled"], false);
    assert!(list["devices"].as_array().unwrap().is_empty());
}
