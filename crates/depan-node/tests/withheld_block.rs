//! Can a payment a merchant has already seen in a certified block be taken
//! back? These tests try it with the nodes' own votes ([`Node::vote_on_block`]),
//! not hand-made certificates: every voter below follows the rules.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use depan_consensus::select_proposer_order;
use depan_core::{Block, ChainId, Transaction};
use depan_crypto::{sha256, Address, Hash256, KeyPair, PublicKey};
use depan_node::wire::{read_message, write_message};
use depan_node::{Node, Request, Response};
use rand::rngs::StdRng;
use rand::{RngCore, SeedableRng};
use tokio::net::{TcpListener, TcpStream};

const TEST_CHAIN: ChainId = ChainId(42);

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs()
}

fn shared_key() -> (KeyPair, KeyPair) {
    let mut seed = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut seed);
    (KeyPair::from_seed(&seed), KeyPair::from_seed(&seed))
}

fn entry(kp: &KeyPair) -> (Address, PublicKey) {
    (kp.address(), kp.public_key().clone())
}

fn first_in_line(round: u64, parent: Hash256, validators: &[(Address, PublicKey)]) -> Address {
    let candidates: Vec<(Address, f64)> = validators.iter().map(|(a, _)| (*a, 1.0)).collect();
    let mut seed_input = Vec::new();
    seed_input.extend_from_slice(parent.as_bytes());
    seed_input.extend_from_slice(&round.to_be_bytes());
    let mut rng = StdRng::from_seed(*sha256(&seed_input).as_bytes());
    select_proposer_order(&candidates, &mut rng)[0]
}

async fn serve(node: Node) -> (Arc<Node>, SocketAddr) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let node = Arc::new(node);
    let listen_node = node.clone();
    tokio::spawn(async move {
        let _ = listen_node.listen(listener).await;
    });
    tokio::time::sleep(Duration::from_millis(50)).await;
    (node, addr)
}

async fn announce(addr: SocketAddr, block: &Block) -> bool {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    write_message(&mut stream, &Request::AnnounceWholeBlock(block.clone())).await.unwrap();
    matches!(read_message(&mut stream).await.unwrap(), Response::BlockAck { accepted: true })
}

struct Network {
    nodes: Vec<(Arc<Node>, SocketAddr)>,
    signers: Vec<KeyPair>,
    validators: Vec<(Address, PublicKey)>,
}

impl Network {
    /// Three validators, a few seconds into round `round`, so that round and
    /// the next can both be voted on; `customer` holds 1,000,000.
    async fn start(round: u64, customer: &KeyPair) -> Network {
        let genesis = now() - round * 60 - 5;
        let (pairs, signers): (Vec<KeyPair>, Vec<KeyPair>) = (0..3).map(|_| shared_key()).unzip();
        let validators: Vec<(Address, PublicKey)> = pairs.iter().map(entry).collect();
        let mut nodes = Vec::new();
        for kp in pairs {
            let served = serve(Node::new(kp, TEST_CHAIN, validators.clone(), genesis)).await;
            served.0.credit_genesis(customer.address(), 1_000_000).await.unwrap();
            nodes.push(served);
        }
        Network { nodes, signers, validators }
    }

    /// `transactions` in a block for `round` on `parent`, by whoever is first
    /// in line, with every vote the nodes are willing to give it.
    async fn propose(&self, round: u64, parent: Hash256, transactions: Vec<Transaction>) -> Block {
        let proposer = first_in_line(round, parent, &self.validators);
        let proposer = self.signers.iter().find(|kp| kp.address() == proposer).unwrap();
        let mut block = Block::propose(proposer, TEST_CHAIN, round, now(), parent, transactions).unwrap();
        for (node, _) in &self.nodes {
            if let Some(vote) = node.vote_on_block(&block).await {
                block.votes.push(vote);
            }
        }
        block
    }

    async fn announce(&self, block: &Block) -> usize {
        let mut accepted = 0;
        for (_, addr) in &self.nodes {
            accepted += announce(*addr, block).await as usize;
        }
        accepted
    }

    async fn balances(&self, address: &Address) -> Vec<u64> {
        let mut balances = Vec::new();
        for (node, _) in &self.nodes {
            balances.push(node.balance(address).await);
        }
        balances
    }
}

/// A validator whose turn it is proposes a block that sends the customer's
/// coins to the customer's own second address, collects the votes for it,
/// and keeps it to itself. The next round the customer pays a merchant on
/// the same parent. Without a lock the same honest voters certified that
/// block too, the merchant saw the payment, and releasing the withheld block
/// took it back. Now they refuse, so the payment never looks settled.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_withheld_certified_block_cannot_take_back_a_payment_the_merchant_saw() {
    let round = 5;
    let (customer, stash, merchant) = (KeyPair::generate(), KeyPair::generate(), KeyPair::generate());
    let network = Network::start(round, &customer).await;
    let away = Transaction::new_signed(&customer, TEST_CHAIN, 0, stash.address(), 900_000, now()).unwrap();
    let pay = Transaction::new_signed(&customer, TEST_CHAIN, 0, merchant.address(), 500_000, now()).unwrap();

    let withheld = network.propose(round, Hash256::ZERO, vec![away]).await;
    assert_eq!(withheld.votes.len(), 3, "an ordinary block, every voter signs it");

    let payment = network.propose(round + 1, Hash256::ZERO, vec![pay]).await;
    assert!(payment.votes.is_empty(), "nobody certifies a block that skips the one they voted for");
    assert_eq!(network.announce(&payment).await, 0);
    assert_eq!(network.balances(&merchant.address()).await, vec![0, 0, 0], "so the merchant never sees it as paid");

    // When the withheld block does come out, it is simply the chain.
    assert_eq!(network.announce(&withheld).await, 3);
    assert_eq!(network.balances(&stash.address()).await, vec![900_000; 3]);
}

/// The lock only holds back blocks that skip the voted one: the next block
/// on top of it gets its votes as usual.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_block_after_the_one_voted_for_is_certified_as_usual() {
    let round = 5;
    let (customer, merchant) = (KeyPair::generate(), KeyPair::generate());
    let network = Network::start(round, &customer).await;
    // Another customer pays in the second block: one sender gets one payment
    // into three blocks.
    let other = KeyPair::generate();
    for (node, _) in &network.nodes {
        node.credit_genesis(other.address(), 1_000_000).await.unwrap();
    }
    let pay = |from: &KeyPair, amount: u64| Transaction::new_signed(from, TEST_CHAIN, 0, merchant.address(), amount, now()).unwrap();

    let first = network.propose(round, Hash256::ZERO, vec![pay(&customer, 100)]).await;
    assert_eq!(network.announce(&first).await, 3);
    let second = network.propose(round + 1, first.hash(), vec![pay(&other, 200)]).await;
    assert_eq!(second.votes.len(), 3);
    assert_eq!(network.announce(&second).await, 3);
    assert_eq!(network.balances(&merchant.address()).await, vec![300; 3]);
}
