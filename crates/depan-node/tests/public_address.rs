//! Integration tests, over real TCP on 127.0.0.1, for a node whose address
//! changes: one that finds its own public address by asking peers
//! (`--public auto`), and a starting member configured by host name.
//!
//! Who a node is never changes here: that is its key. Only where it can be
//! reached does.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use depan_core::ChainId;
use depan_crypto::{Address, KeyPair, PublicKey};
use depan_node::endpoint::Endpoint;
use depan_node::{Node, Request, Response};
use depan_node::wire::{read_message, write_message};
use tokio::net::{TcpListener, TcpStream};

const TEST_CHAIN: ChainId = ChainId(42);

async fn bind() -> (TcpListener, SocketAddr) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    (listener, addr)
}

fn serve(node: Arc<Node>, listener: TcpListener) {
    tokio::spawn(async move {
        let _ = node.listen(listener).await;
    });
}

fn pair() -> (KeyPair, KeyPair, Vec<(Address, PublicKey)>) {
    let (a, b) = (KeyPair::generate(), KeyPair::generate());
    let validators = vec![(a.address(), a.public_key().clone()), (b.address(), b.public_key().clone())];
    (a, b, validators)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_node_answers_where_a_connection_comes_from() {
    let (a, _, validators) = pair();
    let (listener, addr) = bind().await;
    let mut node = Node::new(a, TEST_CHAIN, validators, 0);
    node.set_listen_addr(addr);
    serve(Arc::new(node), listener);
    tokio::time::sleep(Duration::from_millis(50)).await;

    let mut stream = TcpStream::connect(addr).await.unwrap();
    write_message(&mut stream, &Request::WhereAmI).await.unwrap();
    let answer: Response = read_message(&mut stream).await.unwrap();
    let Response::YouAre(seen) = answer else { panic!("expected YouAre, got {answer:?}") };
    assert!(seen.ip().is_loopback(), "{seen}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_node_with_public_auto_follows_a_new_address_and_tells_its_peers() {
    let (a, b, validators) = pair();
    let (address_a, address_b) = (a.address(), b.address());
    let (listener_a, addr_a) = bind().await;
    let (listener_b, addr_b) = bind().await;

    let mut node_a = Node::new(a, TEST_CHAIN, validators.clone(), 0);
    node_a.set_listen_addr(addr_a);
    let node_a = Arc::new(node_a);

    // B was on an address its provider has since taken back: it still
    // believes the old one, and A has never heard of it at all.
    let stale: SocketAddr = format!("198.51.100.9:{}", addr_b.port()).parse().unwrap();
    let mut node_b = Node::new(b, TEST_CHAIN, validators, 0);
    node_b.set_public_auto(addr_b.port());
    node_b.set_listen_addr(stale);
    node_b.add_peer(address_a, addr_a);
    let node_b = Arc::new(node_b);

    serve(node_a.clone(), listener_a);
    serve(node_b.clone(), listener_b);
    tokio::time::sleep(Duration::from_millis(50)).await;

    assert_eq!(node_b.refresh_public_addr().await, Some(addr_b), "A sees B at 127.0.0.1");
    assert_eq!(node_b.public_addr(), Some(addr_b));
    assert_eq!(node_b.refresh_public_addr().await, None, "nothing changed the second time");

    node_b.gossip_peers().await;
    let a_knows_b = node_a.known_peers().await.into_iter().find(|(address, _)| *address == address_b);
    assert_eq!(a_knows_b, Some((address_b, addr_b)), "B announced its new address to A");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn without_public_auto_a_node_keeps_the_address_it_was_given() {
    let (a, b, validators) = pair();
    let (listener_a, addr_a) = bind().await;
    let mut node_a = Node::new(a, TEST_CHAIN, validators.clone(), 0);
    node_a.set_listen_addr(addr_a);
    serve(Arc::new(node_a), listener_a);

    let given: SocketAddr = "203.0.113.7:7100".parse().unwrap();
    let mut node_b = Node::new(b, TEST_CHAIN, validators.clone(), 0);
    node_b.set_listen_addr(given);
    node_b.add_peer(validators[0].0, addr_a);
    tokio::time::sleep(Duration::from_millis(50)).await;

    assert_eq!(node_b.refresh_public_addr().await, None);
    assert_eq!(node_b.public_addr(), Some(given));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn with_nobody_to_ask_a_node_with_public_auto_keeps_what_it_has() {
    let (_, b, validators) = pair();
    let start: SocketAddr = "203.0.113.7:7100".parse().unwrap();
    let mut node_b = Node::new(b, TEST_CHAIN, validators, 0);
    node_b.set_public_auto(7100);
    node_b.set_listen_addr(start);

    assert_eq!(node_b.refresh_public_addr().await, None);
    assert_eq!(node_b.public_addr(), Some(start));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_starting_member_configured_by_host_name_is_found_once_the_name_resolves() {
    let (a, b, validators) = pair();
    let address_a = a.address();
    let (listener_a, addr_a) = bind().await;
    let mut node_a = Node::new(a, TEST_CHAIN, validators.clone(), 0);
    node_a.set_listen_addr(addr_a);
    serve(Arc::new(node_a), listener_a);

    // At startup the name didn't resolve (DNS not up yet, say).
    let named = Endpoint::parse(&format!("localhost:{}", addr_a.port())).unwrap();
    let mut node_b = Node::new(b, TEST_CHAIN, validators, 0);
    node_b.add_peer_endpoint(address_a, named, None);
    assert!(node_b.known_peers().await.is_empty());

    assert_eq!(node_b.refresh_seed_peers().await, 1);
    let found = node_b.known_peers().await;
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].0, address_a);
    assert!(found[0].1.ip().is_loopback());
    assert_eq!(found[0].1.port(), addr_a.port());
    assert_eq!(node_b.refresh_seed_peers().await, 0, "the same answer again is no change");
}
