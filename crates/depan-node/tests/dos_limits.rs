//! Tests, over real TCP on 127.0.0.1, that a node's listener can't be
//! starved by a single client: stalled and half-sent requests are cut off,
//! and connections over the per-source or total cap, or over a source's
//! rate, are refused. Every test uses deliberately tiny limits so it runs
//! fast and doesn't depend on timing margins.
//!
//! (Everything here connects from 127.0.0.1, so "per source address" and
//! "total" are the same population -- each test sets the limit it means to
//! exercise low and the other high.)

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use depan_core::ChainId;
use depan_crypto::KeyPair;
use depan_node::wire::{read_message, write_message};
use depan_node::{ConnectionLimits, Node, Request, Response};

/// Any network -- these tests only need signatures bound to one.
const TEST_CHAIN: ChainId = ChainId(42);
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;

async fn serve(limits: ConnectionLimits) -> SocketAddr {
    let keypair = KeyPair::generate();
    let validators = vec![(keypair.address(), keypair.public_key().clone())];
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let node = Arc::new(Node::new(keypair, TEST_CHAIN, validators, 0).with_limits(limits));
    tokio::spawn(async move {
        let _ = node.listen(listener).await;
    });
    tokio::time::sleep(Duration::from_millis(50)).await;
    addr
}

/// A `Ping`, answered with `Some(Pong)` -- or `None` if the connection was
/// refused or cut before an answer arrived.
async fn ping(addr: SocketAddr) -> Option<Response> {
    let mut stream = TcpStream::connect(addr).await.ok()?;
    // The server may already have hung up on us; either failure below means "refused".
    write_message(&mut stream, &Request::Ping).await.ok()?;
    timeout(Duration::from_secs(3), read_message(&mut stream)).await.ok()?.ok()
}

/// Whether the server closes `stream` (EOF or a reset) within `within`.
async fn closed_within(stream: &mut TcpStream, within: Duration) -> bool {
    let mut byte = [0u8; 1];
    match timeout(within, stream.read(&mut byte)).await {
        Ok(Ok(0)) | Ok(Err(_)) => true,
        Ok(Ok(_)) => false,
        Err(_) => false, // still open when time ran out
    }
}

fn limits() -> ConnectionLimits {
    ConnectionLimits {
        read_timeout: Duration::from_secs(30),
        ..ConnectionLimits::default()
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_connection_that_says_nothing_is_cut_off_after_the_read_timeout() {
    let addr = serve(ConnectionLimits {
        read_timeout: Duration::from_millis(300),
        ..limits()
    })
    .await;

    let mut idle = TcpStream::connect(addr).await.unwrap();
    let started = Instant::now();
    assert!(closed_within(&mut idle, Duration::from_secs(3)).await, "the idle connection was never closed");
    assert!(started.elapsed() < Duration::from_secs(2), "took {:?}", started.elapsed());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_peer_that_claims_a_huge_message_and_never_sends_it_is_cut_off() {
    let addr = serve(ConnectionLimits {
        read_timeout: Duration::from_millis(300),
        ..limits()
    })
    .await;

    let mut stalled = TcpStream::connect(addr).await.unwrap();
    // "About to send 10 MB" -- and then nothing.
    stalled.write_all(&(10u32 * 1024 * 1024).to_be_bytes()).await.unwrap();
    assert!(closed_within(&mut stalled, Duration::from_secs(3)).await);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_peer_trickling_bytes_cannot_hold_a_connection_past_the_deadline() {
    let addr = serve(ConnectionLimits {
        read_timeout: Duration::from_millis(400),
        ..limits()
    })
    .await;

    // Sends a valid-looking prefix, then one byte at a time, each well
    // inside any per-read idle timeout -- only a deadline on the *whole*
    // request stops this.
    let mut trickler = TcpStream::connect(addr).await.unwrap();
    trickler.write_all(&1000u32.to_be_bytes()).await.unwrap();
    let started = Instant::now();
    let mut cut_off = false;
    while started.elapsed() < Duration::from_secs(3) {
        if trickler.write_all(b"x").await.is_err() {
            cut_off = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    // A write to a closed socket can succeed once before failing, so also
    // accept the server having closed its end.
    assert!(cut_off || closed_within(&mut trickler, Duration::from_millis(500)).await);
    assert!(started.elapsed() < Duration::from_secs(2), "held on for {:?}", started.elapsed());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_source_cannot_hold_more_than_its_share_of_connections_and_gets_them_back() {
    let addr = serve(ConnectionLimits {
        max_connections_per_ip: 3,
        ..limits()
    })
    .await;

    // Three stalled connections use up this source's whole allowance.
    let mut held = Vec::new();
    for _ in 0..3 {
        held.push(TcpStream::connect(addr).await.unwrap());
    }
    tokio::time::sleep(Duration::from_millis(100)).await;

    let mut fourth = TcpStream::connect(addr).await.unwrap();
    assert!(
        closed_within(&mut fourth, Duration::from_secs(2)).await,
        "a fourth connection from the same source should have been refused outright"
    );
    assert!(ping(addr).await.is_none(), "so should a real request while the source is at its cap");

    // Releasing them frees the slots.
    drop(held);
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(matches!(ping(addr).await, Some(Response::Pong)), "capacity should be back");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_total_connection_cap_is_enforced_across_sources() {
    let addr = serve(ConnectionLimits {
        max_connections: 2,
        max_connections_per_ip: 100,
        ..limits()
    })
    .await;

    let _a = TcpStream::connect(addr).await.unwrap();
    let _b = TcpStream::connect(addr).await.unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;

    let mut third = TcpStream::connect(addr).await.unwrap();
    assert!(closed_within(&mut third, Duration::from_secs(2)).await);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_source_sending_requests_faster_than_its_rate_is_refused() {
    let addr = serve(ConnectionLimits {
        requests_per_second: 0.01,
        burst: 5.0,
        ..limits()
    })
    .await;

    for i in 0..5 {
        assert!(matches!(ping(addr).await, Some(Response::Pong)), "request {i} is within the burst");
    }
    assert!(ping(addr).await.is_none(), "the burst is spent and the refill rate is negligible");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ordinary_traffic_is_unaffected_by_the_default_limits() {
    let addr = serve(ConnectionLimits::default()).await;
    for _ in 0..200 {
        assert!(matches!(ping(addr).await, Some(Response::Pong)));
    }
}

/// A message is bounded by what *kind* of message it claims to be, not
/// only by the global limit. Before this, any request could announce
/// 10 MB and a node would buffer all of it before finding out it was a
/// `Ping` -- one length prefix buying megabytes of someone else's memory.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_tiny_request_claiming_a_huge_body_is_cut_off_early() {
    let addr = serve(ConnectionLimits::default()).await;

    // The tag byte for `Ping`, then a claim of 9 MB -- inside the global
    // limit, nowhere near what a `Ping` is allowed.
    let ping_tag = postcard::to_allocvec(&Request::Ping).unwrap()[0];
    let claimed = 9 * 1024 * 1024u32;
    let mut stream = TcpStream::connect(addr).await.unwrap();
    stream.write_all(&claimed.to_be_bytes()).await.unwrap();
    stream.write_all(&[ping_tag]).await.unwrap();

    // The node should hang up on the strength of the tag alone, without
    // waiting for the 9 MB that was promised and never sent.
    assert!(
        closed_within(&mut stream, Duration::from_secs(3)).await,
        "the node kept the connection open waiting for a body a Ping may not have"
    );

    // And it is still serving everyone else.
    assert!(matches!(ping(addr).await, Some(Response::Pong)));
}

/// Anybody can send a join challenge, and each answer is a post-quantum
/// signature. A node answers a bounded number a minute, and an empty answer
/// -- "not reachable", to the pool asking -- once that is spent.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn join_challenges_are_answered_within_a_budget_per_minute() {
    let keypair = KeyPair::generate();
    let public_key = keypair.public_key().clone();
    let validators = vec![(keypair.address(), public_key.clone())];
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let clock = depan_node::Clock::manual(1_800_000_000);
    let node = Arc::new(
        Node::new(keypair, TEST_CHAIN, validators, 0)
            .with_limits(ConnectionLimits { requests_per_second: 10_000.0, burst: 10_000.0, ..limits() })
            .with_clock(clock.clone()),
    );
    tokio::spawn(async move {
        let _ = node.listen(listener).await;
    });
    tokio::time::sleep(Duration::from_millis(50)).await;

    let pool = KeyPair::generate().address();
    let ask = |nonce: [u8; 32]| async move {
        let mut stream = TcpStream::connect(addr).await.unwrap();
        write_message(&mut stream, &Request::JoinChallenge { pool, nonce }).await.unwrap();
        match read_message(&mut stream).await.unwrap() {
            Response::JoinAnswer { signature } => signature,
            other => panic!("unexpected answer {other:?}"),
        }
    };

    let mut answered = 0;
    for i in 0..40u8 {
        let signature = ask([i; 32]).await;
        if signature.is_empty() {
            break;
        }
        let message = depan_core::join_challenge_bytes(TEST_CHAIN, &pool, &[i; 32]);
        public_key.verify(&message, &depan_crypto::Signature::from_bytes(&signature).unwrap()).unwrap();
        answered += 1;
    }
    assert_eq!(answered, 30, "a budget, then nothing");
    assert!(ask([99; 32]).await.is_empty());

    clock.set(1_800_000_060);
    assert!(!ask([100; 32]).await.is_empty(), "a new minute, a new budget");
}
