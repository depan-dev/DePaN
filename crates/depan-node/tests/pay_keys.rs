//! The payment key on a chain in memory: see `depan_core::paykey` and
//! `docs/betaalsleutel-ontwerp.md`. One node, rounds driven by hand, the rule
//! switched on from the start instead of by a vote.
//!
//! What has to hold: once the new key is in force only it pays, the words
//! don't, not even through the node's own wallet; a request made with the
//! words can be turned down by the key in force, which can move the balance
//! out of reach at the same time; a chain without the rule refuses all of it.

use std::sync::Arc;
use std::time::Duration;

use depan_core::{
    ChainId, KeyRejection, KeyRequest, NetworkRegistry, PaymentReference, Registration, Transaction, KEY_WAIT_ROUNDS, PAY_KEY_UPDATE,
};
use depan_crypto::{Address, KeyPair, PublicKey};
use depan_node::{Clock, LightWallet, Node};

const CHAIN: ChainId = ChainId(42);
const GENESIS: u64 = 1_700_000_000;
const COIN: u64 = depan_core::UNITS_PER_COIN;

struct Chain {
    node: Arc<Node>,
    clock: Clock,
    round: u64,
}

impl Chain {
    async fn new(rule: bool, validator: KeyPair) -> Chain {
        let clock = Clock::manual(GENESIS + 55);
        let validators: Vec<(Address, PublicKey)> = vec![(validator.address(), validator.public_key().clone())];
        let mut registry = NetworkRegistry::new(CHAIN, None);
        if rule {
            registry = registry.with_rule_in_force(PAY_KEY_UPDATE);
        }
        let node = Node::new(validator, CHAIN, validators, GENESIS).with_clock(clock.clone()).with_registry(registry);
        for filler in fillers() {
            node.credit_genesis(filler.address(), 1_000 * COIN).await.unwrap();
        }
        Chain { node: Arc::new(node), clock, round: 0 }
    }

    /// The next block, `skip` rounds after the last one. A block is never
    /// empty, so each carries a payment of its own, from one of four payers
    /// taking turns (a sender pays once in three rounds).
    async fn block_after(&mut self, skip: u64) {
        self.round += skip.max(1);
        self.clock.set(GENESIS + self.round * 60 + 55);
        let filler = &fillers()[(self.round % 4) as usize];
        let nonce = self.node.next_nonce(&filler.address()).await;
        let tx = Transaction::new_signed(filler, CHAIN, nonce, filler.address(), 1, GENESIS + self.round * 60).unwrap();
        assert!(self.pay(tx).await);
        self.node.run_round(self.round, 0).await.unwrap().expect("the only validator proposes");
    }

    /// Whether the node took the payment in: alone on its chain, it has no
    /// peers whose votes the outcome could count.
    async fn pay(&self, tx: Transaction) -> bool {
        let before = self.node.pending_count().await;
        self.node.submit_transaction(tx).await;
        self.node.pending_count().await > before
    }
}

fn fillers() -> [KeyPair; 4] {
    [0u8, 1, 2, 3].map(|i| KeyPair::from_seed(&[200 + i; 32]))
}

fn payment(from: &KeyPair, nonce: u64, to: Address, amount: u64) -> Transaction {
    Transaction::new_signed(from, CHAIN, nonce, to, amount, GENESIS + nonce).unwrap()
}

fn payment_as(key: &KeyPair, from: Address, nonce: u64, to: Address, amount: u64) -> Transaction {
    Transaction::new_signed_as(key, from, CHAIN, nonce, to, amount, GENESIS + nonce, PaymentReference::NONE).unwrap()
}

/// `words` asks for `next`, about the key in force on `chain`.
async fn request(chain: &Chain, words: &KeyPair, next: &KeyPair) -> Registration {
    let registry = chain.node.registry().await;
    let replaces = registry.key_in_force_hash(&words.address(), &words.public_key().to_bytes());
    Registration::KeyRequest(KeyRequest::sign(words, CHAIN, next.public_key(), replaces))
}

async fn pending_id(chain: &Chain, address: &Address) -> depan_crypto::Hash256 {
    chain.node.pay_key_state(address).await.and_then(|state| state.request).expect("a request waits").id
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_payment_key_pays_the_words_no_longer_do_and_a_thief_is_turned_down() {
    let mut chain = Chain::new(true, KeyPair::generate()).await;
    let owner = KeyPair::generate();
    let paying = KeyPair::generate();
    let shop = KeyPair::generate().address();
    chain.node.credit_genesis(owner.address(), 1_000 * COIN).await.unwrap();

    // An address that never paid can't ask yet: its first payment would
    // still come from the words.
    assert!(!chain.node.submit_registration(request(&chain, &owner, &paying).await).await);
    assert!(chain.pay(payment(&owner, 0, shop, COIN)).await);
    chain.block_after(1).await;

    assert!(chain.node.submit_registration(request(&chain, &owner, &paying).await).await);
    chain.block_after(1).await;
    let pending = chain.node.pay_key_state(&owner.address()).await.and_then(|state| state.request).expect("on record");
    assert_eq!(pending.due(), chain.round + KEY_WAIT_ROUNDS);

    // While it waits, the words still pay.
    chain.block_after(3).await;
    assert!(chain.pay(payment(&owner, 1, shop, COIN)).await);
    chain.block_after(1).await;
    assert_eq!(chain.node.next_nonce(&owner.address()).await, 2);
    chain.block_after(3).await;

    // The last block before the new key: the words pay once more. The next
    // payment they sign has to wait three rounds, so it is still held when
    // the new key takes effect -- and dropped then, rather than proposed in a
    // block nobody would accept.
    assert!(chain.pay(payment(&owner, 2, shop, COIN)).await, "still the words' turn");
    chain.round = pending.due() - 2;
    chain.block_after(1).await;
    assert_eq!(chain.node.next_nonce(&owner.address()).await, 3);
    assert!(chain.pay(payment(&owner, 3, shop, COIN)).await, "held, waiting its turn");
    assert_eq!(chain.node.pending_count().await, 1);
    chain.block_after(1).await;
    assert_eq!(chain.round, pending.due());
    assert_eq!(chain.node.pending_count().await, 0, "dropped with the old key");
    assert_eq!(chain.node.next_nonce(&owner.address()).await, 3);
    let in_force = chain.node.pay_key_state(&owner.address()).await.and_then(|state| state.key);
    assert_eq!(in_force.as_deref(), Some(paying.public_key().to_bytes().as_slice()));
    chain.block_after(3).await;

    assert!(!chain.pay(payment(&owner, 3, shop, COIN)).await, "the words no longer pay");
    assert!(chain.pay(payment_as(&paying, owner.address(), 3, shop, COIN)).await, "the payment key does");
    chain.block_after(1).await;
    assert_eq!(chain.node.next_nonce(&owner.address()).await, 4);

    // Somebody else with the words asks for a key of their own. The key in
    // force turns it down and puts the coins somewhere the words can't reach.
    let thief = KeyPair::generate();
    assert!(chain.node.submit_registration(request(&chain, &owner, &thief).await).await);
    chain.block_after(1).await;
    let id = pending_id(&chain, &owner.address()).await;
    let by_words = Registration::KeyRejection(KeyRejection::sign(&owner, CHAIN, owner.address(), id, None));
    assert!(!chain.node.submit_registration(by_words).await, "the words can't turn it down");

    let safe = KeyPair::generate().address();
    let left = chain.node.balance(&owner.address()).await;
    let no = Registration::KeyRejection(KeyRejection::sign(&paying, CHAIN, owner.address(), id, Some(safe)));
    assert!(chain.node.submit_registration(no).await);
    chain.block_after(1).await;
    assert_eq!(chain.node.balance(&safe).await, left, "everything moved");
    assert_eq!(chain.node.balance(&owner.address()).await, 0);

    chain.block_after(KEY_WAIT_ROUNDS + 1).await;
    let state = chain.node.pay_key_state(&owner.address()).await.unwrap();
    assert!(state.request.is_none());
    assert_eq!(state.key.as_deref(), Some(paying.public_key().to_bytes().as_slice()), "the thief's key never came");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn without_the_rule_nothing_changes() {
    let mut chain = Chain::new(false, KeyPair::generate()).await;
    let owner = KeyPair::generate();
    chain.node.credit_genesis(owner.address(), 10 * COIN).await.unwrap();
    assert!(chain.pay(payment(&owner, 0, owner.address(), COIN)).await);
    chain.block_after(1).await;
    assert!(!chain.node.submit_registration(request(&chain, &owner, &KeyPair::generate()).await).await);
    assert!(!chain.node.pay_keys_in_force().await);
    assert_eq!(chain.node.pay_key_state(&owner.address()).await, None);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_node_and_a_light_wallet_sign_with_the_payment_key_they_hold() {
    // The node's own address: its validator key is the key from its words.
    let words_of_the_node = KeyPair::from_seed(&[9; 32]);
    let mut chain = Chain::new(true, KeyPair::from_seed(&[9; 32])).await;
    let me = words_of_the_node.address();
    chain.node.credit_genesis(me, 100 * COIN).await.unwrap();
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let listening = Arc::clone(&chain.node);
    tokio::spawn(async move {
        let _ = listening.listen(listener).await;
    });
    tokio::time::sleep(Duration::from_millis(50)).await;

    let shop = KeyPair::generate().address();
    chain.node.send(shop, COIN).await.unwrap();
    chain.block_after(1).await;

    let wallet = LightWallet::new(KeyPair::from_seed(&[9; 32]), CHAIN, vec![addr]);
    let (in_force, state) = wallet.fetch_pay_key().await.unwrap();
    assert!(in_force);
    assert_eq!(state, None);
    let next = Arc::new(KeyPair::generate());
    let (_, taken) = wallet.request_pay_key(&next).await.unwrap();
    assert_eq!(taken, 1);
    chain.block_after(1).await;
    chain.block_after(KEY_WAIT_ROUNDS).await;
    assert!(wallet.fetch_pay_key().await.unwrap().1.unwrap().key.is_some());

    // Neither holds the key: both say so instead of signing in vain.
    let refused = chain.node.send(shop, COIN).await;
    assert!(matches!(refused, Err(depan_node::NetworkError::Core(depan_core::CoreError::KeyReplaced { .. }))), "{refused:?}");
    assert!(matches!(wallet.send(shop, COIN).await, Err(depan_node::NetworkError::Core(depan_core::CoreError::KeyReplaced { .. }))));

    chain.node.set_pay_keys(vec![Arc::clone(&next)]);
    chain.node.send(shop, COIN).await.unwrap();
    assert_eq!(chain.node.pending_count().await, 1);
    chain.block_after(3).await;
    assert_eq!(chain.node.next_nonce(&me).await, 2);

    let wallet = wallet.with_pay_keys(vec![next]);
    assert!(wallet.send(shop, COIN).await.unwrap().is_approved());
    chain.block_after(3).await;
    assert_eq!(chain.node.next_nonce(&me).await, 3);
}
