//! Regression tests for vulnerabilities found in a security review. Each
//! asserts the *secure* behavior. Fixed findings run as ordinary tests;
//! any still open stay `#[ignore]`d with a reason (run them with
//! `cargo test --test security_findings -- --ignored` to see them fail),
//! and lose the `#[ignore]` once fixed.
//!
//! The attacker in each is a registered validator (or a wallet a
//! modified client controls), never anything that needed a broken
//! signature: every block and transaction here is genuinely, correctly
//! signed. That's the point -- these are gaps in what *valid* input is
//! allowed to do, not in signature checking.

use depan_core::ChainId;

/// Any network -- these tests only need signatures bound to one.
const TEST_CHAIN: ChainId = ChainId(42);

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use depan_core::{Block, BlockVote, PeerAnnouncement, Transaction, TransactionBody};
use depan_crypto::{Hash256, KeyPair};
use depan_node::wire::{read_message, write_message};
use depan_node::{Node, Request, Response};
use rand::RngCore;

use tokio::net::{TcpListener, TcpStream};

const GENESIS_TIME: u64 = 1_700_000_000;

async fn send_request(addr: SocketAddr, request: &Request) -> Response {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    write_message(&mut stream, request).await.unwrap();
    read_message(&mut stream).await.unwrap()
}

/// An honest observer node that trusts `attacker` as a registered
/// validator, exactly like every real node would.
async fn observer_trusting(attacker: &KeyPair) -> (Arc<Node>, SocketAddr) {
    let (node, addr, _) = observer_trusting_with_key(attacker).await;
    (node, addr)
}

/// Two handles on one key, since a [`KeyPair`] deliberately isn't
/// `Clone`: one for the node, one to sign that node's vote by hand.
fn shared_key() -> (KeyPair, KeyPair) {
    let mut seed = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut seed);
    (KeyPair::from_seed(&seed), KeyPair::from_seed(&seed))
}

/// Attach a quorum certificate signed by `voters`.
/// The votes vouch for the state at the block's parent as `node` has it.
async fn certify(node: &Node, mut block: Block, voters: &[&KeyPair]) -> Block {
    let hash = block.hash();
    let seal = node.seal_for(&block).await;
    block.votes = voters.iter().map(|kp| BlockVote::sign_sealed(kp, hash, seal)).collect();
    block
}

/// As [`observer_trusting`], and also hands back the observer's own key
/// so a test can sign the observer's vote by hand.
async fn observer_trusting_with_key(attacker: &KeyPair) -> (Arc<Node>, SocketAddr, KeyPair) {
    let (observer, observer_key) = shared_key();
    let validators = vec![
        (observer.address(), observer.public_key().clone()),
        (attacker.address(), attacker.public_key().clone()),
    ];
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let node = Arc::new(Node::new(observer, TEST_CHAIN, validators, GENESIS_TIME));
    let listen_node = node.clone();
    tokio::spawn(async move {
        let _ = listen_node.listen(listener).await;
    });
    tokio::time::sleep(Duration::from_millis(50)).await;
    (node, addr, observer_key)
}

/// FINDING 1 (critical, FIXED): `apply_block` never checked a block was
/// for a round that had actually happened, or that its proposer was ever
/// the selected candidate for it, so any registered validator could mine a
/// block for any height it liked -- including rounds in the future -- and
/// be paid that round's mining reward, repeatedly. One dishonest validator
/// could drain the mining pool. See `Node::placement`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_validator_cannot_mine_rewards_for_rounds_that_have_not_happened() {
    let attacker = KeyPair::generate();
    let (node, addr) = observer_trusting(&attacker).await;

    let sender = KeyPair::generate();
    let receiver = KeyPair::generate();
    let future_round = node.current_round() + 1_000_000;
    let tx = Transaction::new_signed(&sender, TEST_CHAIN, 0, receiver.address(), 1, 1_800_000_000).unwrap();
    let block = Block::propose(&attacker, TEST_CHAIN, future_round, 1_800_000_000, Hash256::ZERO, vec![tx]).unwrap();

    let response = send_request(addr, &Request::AnnounceWholeBlock(block)).await;
    let mined = node.balance(&attacker.address()).await;
    assert!(
        mined == 0 && !matches!(response, Response::BlockAck { accepted: true }),
        "a block for round {future_round}, {} rounds in the future, was accepted and paid {mined} units",
        future_round - node.current_round()
    );
}

/// FINDING 2 (critical, FIXED): `commit_block_locally` ignored a failed
/// `commit_transaction` but still credited the transaction's fee to
/// whoever attested to it, so a validator could put a transaction from an
/// account with no balance into its own block, attest to it itself, and be
/// credited the full fee out of thin air -- the fee being 0.01% of an
/// amount it simply made up. The same hole let it mine a block of nothing
/// but junk transactions every round for the mining reward, so a block in
/// which nothing committed now pays nothing at all.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unfunded_transaction_cannot_mint_a_fee_for_anyone() {
    // Fully certified, so nothing else stands in the way: the attacker
    // and the observer both sign it, which is a quorum of the two
    // registered validators. All that decides the outcome is whether a
    // transaction that moved no money still pays a fee.
    let (attacker, attacker_key) = shared_key();
    let (node, addr, observer_key) = observer_trusting_with_key(&attacker).await;

    let broke_sender = KeyPair::generate(); // never credited anywhere
    let receiver = KeyPair::generate();
    let made_up_amount = 1_000_000_000_000_000u64; // 10,000,000 coins the sender doesn't have
    let tx =
        Transaction::new_signed(&broke_sender, TEST_CHAIN, 0, receiver.address(), made_up_amount, 1_800_000_000)
            .unwrap();
    let fee = tx.body.fee;
    assert!(fee > 0, "the made-up amount should carry a made-up fee worth stealing");

    let round = node.current_round();
    let block = certify(&node, Block::propose(&attacker, TEST_CHAIN, round, 1_800_000_000, Hash256::ZERO, vec![tx]).unwrap(), &[&attacker_key, &observer_key]).await;
    send_request(addr, &Request::AnnounceWholeBlock(block)).await;

    for who in [attacker_key.address(), observer_key.address()] {
        let balance = node.balance(&who).await;
        assert_eq!(
            balance, 0,
            "nothing in that block committed, so nothing is owed -- {who} was credited {balance} units (fee {fee}, minted from an unfunded transaction)"
        );
    }
}

/// The same rule where it is actually hard: a block that *does* commit
/// something, alongside a transaction that doesn't.
///
/// The all-or-nothing case above is caught by "a block in which nothing
/// committed pays nothing at all". This one isn't: the block pays, and
/// the question is whether the failed transaction's fee is quietly in
/// the pot. A proposer that could mix one real payment with junk would
/// mint a fee per junk transaction, bounded only by how many fit.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_failed_transaction_in_a_paying_block_adds_nothing_to_the_pot() {
    let (attacker, attacker_key) = shared_key();
    let (node, addr, observer_key) = observer_trusting_with_key(&attacker).await;

    let funded = KeyPair::generate();
    let broke = KeyPair::generate(); // never credited anywhere
    let receiver = KeyPair::generate();
    node.credit_genesis(funded.address(), 1_000_000).await.unwrap();

    let good = Transaction::new_signed(&funded, TEST_CHAIN, 0, receiver.address(), 100_000, 1_800_000_000).unwrap();
    let junk =
        Transaction::new_signed(&broke, TEST_CHAIN, 0, receiver.address(), 1_000_000_000_000_000, 1_800_000_001)
            .unwrap();
    let real_fee = good.body.fee;
    let minted_fee = junk.body.fee;
    assert!(minted_fee > real_fee, "the junk transaction should be the tempting one");

    let mut txs = vec![good, junk];
    depan_core::sort_new_transactions(&mut txs);
    let round = node.current_round();
    let block = certify(&node, Block::propose(&attacker, TEST_CHAIN, round, 1_800_000_000, Hash256::ZERO, txs).unwrap(), &[&attacker_key, &observer_key]).await;
    let response = send_request(addr, &Request::AnnounceWholeBlock(block)).await;
    assert!(matches!(response, Response::BlockAck { accepted: true }));

    let credited =
        node.balance(&attacker_key.address()).await + node.balance(&observer_key.address()).await;
    assert_eq!(
        credited,
        real_fee,
        "only the payment that actually moved money should have paid a fee -- {minted_fee} units were mintable from the one that didn't"
    );
}

/// FINDING 3 (medium, FIXED): nothing enforced that a transaction's
/// declared `fee` matched the fee policy -- `verify_signature` only checks
/// the signature, and validators locked whatever `fee` the body said, so a
/// modified wallet could sign a body with `fee: 0` and have it approved
/// like any other transaction. Validators now recompute the policy fee
/// from the amount (`Transaction::verify_fee`) instead of trusting the
/// transaction's own claim.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_transaction_paying_less_than_the_policy_fee_is_not_approved() {
    let attacker = KeyPair::generate(); // stands in for any node, only needed to build the observer
    let (node, addr) = observer_trusting(&attacker).await;

    let cheapskate = KeyPair::generate();
    let receiver = KeyPair::generate();
    node.credit_genesis(cheapskate.address(), 1_000_000).await.unwrap();

    let body = TransactionBody {
        chain_id: TEST_CHAIN,
        nonce: 0,
        from: cheapskate.address().0,
        to: receiver.address().0,
        amount: 100_000,
        fee: 0, // policy would charge amount / 10_000, rounded up to a multiple of 20
        timestamp: 1_800_000_000,
        reference: depan_core::PaymentReference::NONE,
        sender_public_key: cheapskate.public_key().to_bytes(),
    };
    let signature = cheapskate.sign(&body.canonical_bytes()).to_bytes();
    let tx = Transaction {
        body,
        signature,

    };

    let response = send_request(addr, &Request::ProposeTransaction(tx)).await;
    let Response::TransactionVote { approve, .. } = response else {
        panic!("expected a vote");
    };
    assert!(!approve, "a zero-fee transaction was approved");
}

/// FINDING 4 (critical, FIXED): `Fault::InvalidBlock` was checked with
/// `Block::verify`, which includes the *proposer signature* -- so a block
/// whose signature was simply forged counted as proof the named validator
/// misbehaved. Anyone who can open a TCP connection could permanently
/// exclude any validator by announcing one garbage block in its name, and
/// the exclusion then spreads to every node via `ReportFault`. Evidence
/// against a validator has to show *it* signed the invalid content.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_forged_block_cannot_get_a_validator_excluded() {
    let victim = KeyPair::generate();
    let (node, addr) = observer_trusting(&victim).await;

    // Anyone can build this: a block signed by a key that isn't the
    // victim's, with the victim's address written into the header.
    let attacker = KeyPair::generate();
    let sender = KeyPair::generate();
    let tx = Transaction::new_signed(&sender, TEST_CHAIN, 0, KeyPair::generate().address(), 1, 1_800_000_000).unwrap();
    let mut forged = Block::propose(&attacker, TEST_CHAIN, 5, 1_800_000_000, Hash256::ZERO, vec![tx]).unwrap();
    forged.header.proposer = victim.address().0;

    let response = send_request(addr, &Request::AnnounceWholeBlock(forged)).await;
    assert!(!matches!(response, Response::BlockAck { accepted: true }));
    assert!(
        !node.is_validator_excluded(&victim.address()).await,
        "the victim never signed anything, yet one forged block got it permanently excluded"
    );
}

/// FINDING 5 (medium, FIXED with finding 3): enforcing the fee only where
/// validators *vote* would leave the obvious bypass open -- a proposer
/// putting a transaction nobody voted for straight into its own block. Fee
/// policy is part of `Block::verify`, so such a block is refused, and
/// since that's judged purely on the block's own signed content it counts
/// as a provable fault against the proposer.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_proposer_cannot_smuggle_an_underpaying_transaction_into_a_block() {
    let attacker = KeyPair::generate();
    let (node, addr) = observer_trusting(&attacker).await;

    let sender = KeyPair::generate();
    let receiver = KeyPair::generate();
    node.credit_genesis(sender.address(), 1_000_000).await.unwrap();

    // Genuinely signed by its sender, but paying nothing.
    let body = TransactionBody {
        chain_id: TEST_CHAIN,
        nonce: 0,
        from: sender.address().0,
        to: receiver.address().0,
        amount: 100_000,
        fee: 0,
        timestamp: 1_800_000_000,
        reference: depan_core::PaymentReference::NONE,
        sender_public_key: sender.public_key().to_bytes(),
    };
    let signature = sender.sign(&body.canonical_bytes()).to_bytes();
    let free_ride = Transaction {
        body,
        signature,

    };

    let round = node.current_round();
    let block = Block::propose(&attacker, TEST_CHAIN, round, 1_800_000_000, Hash256::ZERO, vec![free_ride]).unwrap();
    let response = send_request(addr, &Request::AnnounceWholeBlock(block)).await;

    assert!(!matches!(response, Response::BlockAck { accepted: true }));
    assert_eq!(node.chain_len().await, 0, "the block must not be committed");
    assert_eq!(node.balance(&receiver.address()).await, 0, "the free transfer must not have happened");
    assert!(
        node.is_validator_excluded(&attacker.address()).await,
        "including a transaction that breaks fee policy is provable from the block alone"
    );
}

/// FINDING 6 (medium, FIXED): nothing bound a signature to a particular
/// DePaN network, so the exact bytes of a testnet payment could be
/// replayed against any other network where that wallet held a balance --
/// and a wallet signing for a testnet is exactly what people do with keys
/// they later reuse. Every signature now covers a `ChainId`: transactions,
/// blocks, and peer announcements.
const OTHER_CHAIN: ChainId = ChainId(TEST_CHAIN.0 + 1);

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_payment_signed_for_another_network_is_not_approved() {
    let attacker = KeyPair::generate();
    let (node, addr) = observer_trusting(&attacker).await;

    let sender = KeyPair::generate();
    let receiver = KeyPair::generate();
    node.credit_genesis(sender.address(), 1_000_000).await.unwrap();

    // Perfectly valid -- on the network it was signed for.
    let foreign = Transaction::new_signed(&sender, OTHER_CHAIN, 0, receiver.address(), 100_000, 1_800_000_000).unwrap();
    assert!(
        foreign.verify(&()).is_ok(),
        "it's a genuine transaction, just not ours -- and a first one, so it carries its own key"
    );

    let response = send_request(addr, &Request::ProposeTransaction(foreign)).await;
    let Response::TransactionVote { approve, .. } = response else {
        panic!("expected a vote");
    };
    assert!(!approve, "a transaction signed for another network was approved");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_block_from_another_network_is_dropped_without_blaming_its_proposer() {
    let victim = KeyPair::generate();
    let (node, addr) = observer_trusting(&victim).await;

    let sender = KeyPair::generate();
    let receiver = KeyPair::generate();
    node.credit_genesis(sender.address(), 1_000_000).await.unwrap();

    // A block the victim genuinely proposed on another network, replayed
    // here. Treating it as an invalid block would hand an attacker a way
    // to get any validator excluded using nothing but that validator's own
    // honest work on a different chain.
    let tx = Transaction::new_signed(&sender, OTHER_CHAIN, 0, receiver.address(), 100, 1_800_000_000).unwrap();
    let foreign_block =
        Block::propose(&victim, OTHER_CHAIN, node.current_round(), 1_800_000_000, Hash256::ZERO, vec![tx]).unwrap();

    let response = send_request(addr, &Request::AnnounceWholeBlock(foreign_block)).await;
    assert!(!matches!(response, Response::BlockAck { accepted: true }));
    assert_eq!(node.chain_len().await, 0);
    assert!(
        !node.is_validator_excluded(&victim.address()).await,
        "a block from another network must not count as misbehavior here"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_peer_announcement_from_another_network_is_ignored() {
    let other_validator = KeyPair::generate();
    let (node, addr) = observer_trusting(&other_validator).await;

    // Genuinely signed by a validator this node trusts -- but for a
    // different network, so it says nothing about where to reach it here.
    let elsewhere: SocketAddr = "203.0.113.9:7101".parse().unwrap();
    let foreign = PeerAnnouncement::sign(&other_validator, OTHER_CHAIN, elsewhere, 1_800_000_000);
    assert!(foreign.verify(other_validator.public_key()).is_ok());

    let response = send_request(addr, &Request::Gossip(foreign)).await;
    assert!(matches!(response, Response::Peers(_)), "the request itself is answered normally");
    assert!(
        !node.known_peers().await.iter().any(|(_, a)| *a == elsewhere),
        "an address announced on another network must not enter this node's peer table"
    );
}

/// FINDING 7 (medium, FIXED -- then removed outright): fee shares used to
/// be paid per transaction to whoever had signed an attestation for it,
/// delivered by an unauthenticated `AttachFeeAttestations` message that
/// *replaced* the set. Anyone able to open a connection could blank it
/// out, denying the validators who did the work their fee, or keep only
/// their own and take the whole thing. Merging instead of replacing fixed
/// that; paying out of the block's quorum certificate instead removed the
/// message, the attestations and the attack surface together.
///
/// What's left to assert is that there is no longer any way to influence
/// who gets paid from outside a block: the answer is derived from the
/// certificate the receiving node re-verifies against its own registry.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn nothing_outside_a_block_can_change_who_its_fees_go_to() {
    let attacker = KeyPair::generate();
    let (node, addr) = observer_trusting(&attacker).await;

    let sender = KeyPair::generate();
    let receiver = KeyPair::generate();
    node.credit_genesis(sender.address(), 1_000_000).await.unwrap();

    // The node votes on the payment, the way any validator would.
    let tx = Transaction::new_signed(&sender, TEST_CHAIN, 0, receiver.address(), 100_000, 1_800_000_000).unwrap();
    let vote = send_request(addr, &Request::ProposeTransaction(tx.clone())).await;
    assert!(matches!(vote, Response::TransactionVote { approve: true }));

    // There is no message left that says anything about fee recipients.
    // The only thing that decides them is the certificate on the block,
    // which the attacker cannot produce: it would need this node's
    // signature, and this node only signs a block it would accept.
    let round = node.current_round();
    let uncertified = Block::propose(&attacker, TEST_CHAIN, round, 1_800_000_000, Hash256::ZERO, vec![tx]).unwrap();
    let response = send_request(addr, &Request::AnnounceWholeBlock(uncertified)).await;
    assert!(
        !matches!(response, Response::BlockAck { accepted: true }),
        "a block nobody certified must not be applied, let alone pay anyone"
    );
    assert_eq!(node.balance(&attacker.address()).await, 0);
}

/// FINDING (critical, FIXED): the Merkle tree pads an odd level by
/// repeating its last node, so `[A..F]` and `[A..F, E, F]` have the same
/// root, header, hash and proposer signature. The second fails on its
/// ordering, and counted as proof that the proposer had signed invalid
/// content -- so anyone holding one honest block could get its proposer
/// excluded with a single `ReportFault`, needing no key at all. A block
/// that repeats an item is now refused and never counts as evidence.
#[tokio::test]
async fn an_honest_block_with_its_tail_repeated_cannot_get_its_proposer_excluded() {
    let victim = KeyPair::generate();
    let (node, addr) = observer_trusting(&victim).await;

    let receiver = KeyPair::generate();
    let mut txs: Vec<Transaction> = (0..6)
        .map(|i| Transaction::new_signed(&KeyPair::generate(), TEST_CHAIN, 0, receiver.address(), 1_000, 1_800_000_000 + i).unwrap())
        .collect();
    depan_core::sort_new_transactions(&mut txs);
    let honest = Block::propose(&victim, TEST_CHAIN, node.current_round(), 1_800_000_060, Hash256::ZERO, txs).unwrap();

    let mut copied = honest.clone();
    let tail = copied.transactions[4..6].to_vec();
    copied.transactions.extend(tail);
    assert_eq!(copied.hash(), honest.hash());

    let response = send_request(addr, &Request::ReportFault(depan_core::Fault::InvalidBlock(copied.clone()))).await;
    assert!(matches!(response, Response::FaultAck { accepted: false }));
    let response = send_request(addr, &Request::AnnounceWholeBlock(copied)).await;
    assert!(!matches!(response, Response::BlockAck { accepted: true }));
    assert!(
        !node.is_validator_excluded(&victim.address()).await,
        "an honest proposer was excluded over a copy of its own block anyone could make"
    );
}

// FINDING (critical, FIXED): signatures bind the chain id, not the genesis.
// A chain started over under the same id, with the same keys, begins every
// account at nonce 0 again, so each payment of the earlier chain was valid
// again here, and each of its blocks next to this chain's block for the same
// round was proof of equivocation. Anything stamped before this chain began
// now belongs to an earlier one: a payment never commits, a block is never
// evidence.

/// A payment of an earlier chain under this id: what anybody who kept it
/// could submit again.
fn signed_before_genesis(sender: &KeyPair, to: depan_crypto::Address) -> Transaction {
    Transaction::new_signed(sender, TEST_CHAIN, 0, to, 100_000, GENESIS_TIME - 3_600).unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_payment_of_a_chain_started_over_is_not_approved() {
    let (node, addr) = observer_trusting(&KeyPair::generate()).await;
    let sender = KeyPair::generate();
    let receiver = KeyPair::generate();
    node.credit_genesis(sender.address(), 1_000_000).await.unwrap();

    let old = signed_before_genesis(&sender, receiver.address());
    let response = send_request(addr, &Request::ProposeTransaction(old)).await;
    assert!(matches!(response, Response::TransactionVote { approve: false }));

    // Refused without locking anything: the sender's own payment still goes.
    let new = Transaction::new_signed(&sender, TEST_CHAIN, 0, receiver.address(), 100_000, GENESIS_TIME + 60).unwrap();
    let response = send_request(addr, &Request::ProposeTransaction(new)).await;
    assert!(matches!(response, Response::TransactionVote { approve: true }));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_payment_of_a_chain_started_over_never_commits_from_a_block() {
    let (proposer, proposer_key) = shared_key();
    let (node, addr, observer_key) = observer_trusting_with_key(&proposer).await;

    let victim = KeyPair::generate();
    let payer = KeyPair::generate();
    let thief = KeyPair::generate();
    let receiver = KeyPair::generate();
    node.credit_genesis(victim.address(), 1_000_000).await.unwrap();
    node.credit_genesis(payer.address(), 1_000_000).await.unwrap();

    let old = signed_before_genesis(&victim, thief.address());
    let good = Transaction::new_signed(&payer, TEST_CHAIN, 0, receiver.address(), 100_000, 1_800_000_000).unwrap();
    let mut txs = vec![old, good];
    depan_core::sort_new_transactions(&mut txs);
    let round = node.current_round();
    let block = certify(&node, Block::propose(&proposer, TEST_CHAIN, round, 1_800_000_000, Hash256::ZERO, txs).unwrap(), &[&proposer_key, &observer_key]).await;
    let response = send_request(addr, &Request::AnnounceWholeBlock(block)).await;
    assert!(matches!(response, Response::BlockAck { accepted: true }));

    assert_eq!(node.balance(&receiver.address()).await, 100_000, "the payment of this chain went through");
    assert_eq!(node.balance(&thief.address()).await, 0, "the payment of the earlier chain must not");
    assert_eq!(node.balance(&victim.address()).await, 1_000_000);
}

#[tokio::test]
async fn a_block_of_a_chain_started_over_is_no_evidence_of_equivocation() {
    let victim = KeyPair::generate();
    let (node, addr) = observer_trusting(&victim).await;
    let receiver = KeyPair::generate();
    let tx = |at: u64| Transaction::new_signed(&KeyPair::generate(), TEST_CHAIN, 0, receiver.address(), 1_000, at).unwrap();

    // Round 5 on the chain before this one, and round 5 on this one: both
    // honestly proposed by the victim.
    let earlier = Block::propose(&victim, TEST_CHAIN, 5, GENESIS_TIME - 86_400 + 300, Hash256::ZERO, vec![tx(GENESIS_TIME - 86_400)]).unwrap();
    let now = Block::propose(&victim, TEST_CHAIN, 5, GENESIS_TIME + 300, Hash256::ZERO, vec![tx(GENESIS_TIME + 240)]).unwrap();

    let fault = depan_core::Fault::Equivocation { block_a: now.clone(), block_b: earlier.clone() };
    let response = send_request(addr, &Request::ReportFault(fault)).await;
    assert!(matches!(response, Response::FaultAck { accepted: false }));
    let fault = depan_core::Fault::Equivocation { block_a: earlier, block_b: now };
    let response = send_request(addr, &Request::ReportFault(fault)).await;
    assert!(matches!(response, Response::FaultAck { accepted: false }));
    assert!(!node.is_validator_excluded(&victim.address()).await);
}

#[tokio::test]
async fn a_fault_on_another_network_is_no_evidence_here() {
    // The victim really did sign an invalid block -- on another network,
    // under its rules. That is not this chain's business.
    let victim = KeyPair::generate();
    let (node, addr) = observer_trusting(&victim).await;
    let sender = KeyPair::generate();
    let mut forged = Transaction::new_signed(&sender, ChainId(7), 0, KeyPair::generate().address(), 1_000, 1_800_000_000).unwrap();
    forged.signature = KeyPair::generate().sign(&forged.body.canonical_bytes()).to_bytes();
    let invalid = Block::propose(&victim, ChainId(7), node.current_round(), 1_800_000_000, Hash256::ZERO, vec![forged]).unwrap();
    assert!(depan_core::Fault::InvalidBlock(invalid.clone()).verify(victim.public_key(), &()).is_ok(), "genuine evidence, on its own network");

    let response = send_request(addr, &Request::ReportFault(depan_core::Fault::InvalidBlock(invalid))).await;
    assert!(matches!(response, Response::FaultAck { accepted: false }));
    assert!(!node.is_validator_excluded(&victim.address()).await);
}

/// FINDING (high, FIXED): a node's record of faults is its own -- evidence
/// reaches some nodes and not others -- yet it decided whether a block was
/// applied, the proposer order (and so which blocks were valid and who was
/// marked for a missed turn), and who was paid each hour. Nodes that had
/// heard of a fault and nodes that hadn't computed different state roots,
/// after which their votes stopped counting for each other. A fault now
/// works through votes alone: the node refuses to certify the proposer's
/// blocks, and applies one the network certified like any other node.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_fault_only_this_node_knows_of_does_not_split_it_from_the_network() {
    let (accused, accused_key) = shared_key();
    let (node, addr, observer_key) = observer_trusting_with_key(&accused).await;

    // Genuine evidence, which only this node has heard.
    let real_sender = KeyPair::generate();
    let mut forged = Transaction::new_signed(&real_sender, TEST_CHAIN, 0, KeyPair::generate().address(), 1_000, 1_800_000_000).unwrap();
    forged.signature = KeyPair::generate().sign(&forged.body.canonical_bytes()).to_bytes();
    let invalid = Block::propose(&accused_key, TEST_CHAIN, node.current_round().saturating_sub(1), 1_800_000_000, Hash256::ZERO, vec![forged]).unwrap();
    let response = send_request(addr, &Request::ReportFault(depan_core::Fault::InvalidBlock(invalid))).await;
    assert!(matches!(response, Response::FaultAck { accepted: true }));
    assert!(node.is_validator_excluded(&accused_key.address()).await);

    // The accused's next block, which the rest of the network certifies.
    let sender = KeyPair::generate();
    let receiver = KeyPair::generate();
    node.credit_genesis(sender.address(), 1_000_000).await.unwrap();
    let tx = Transaction::new_signed(&sender, TEST_CHAIN, 0, receiver.address(), 100_000, 1_800_000_000).unwrap();
    let round = node.current_round();
    let block = Block::propose(&accused_key, TEST_CHAIN, round, 1_800_000_000, Hash256::ZERO, vec![tx]).unwrap();

    // A block the network certified is the network's, and this node
    // applies it exactly as one that never heard of the fault.
    let certified = certify(&node, block, &[&accused, &observer_key]).await;
    let response = send_request(addr, &Request::AnnounceWholeBlock(certified)).await;
    assert!(matches!(response, Response::BlockAck { accepted: true }), "parted ways with the network over a fault only it had");
    assert_eq!(node.chain_len().await, 1);
    assert_eq!(node.balance(&receiver.address()).await, 100_000);
}

/// FINDING (medium, FIXED with the Merkle finding): with the root
/// ambiguous, a peer could deliver a certified block with its last item
/// repeated -- same hash, same certificate -- before the real one arrived.
/// With `[A, B, C, C]` nothing else failed, so a node applied it, stored
/// that body and served it to everyone syncing from it, under the hash of
/// a block that never held it. A block that repeats an item is now
/// refused, and the real one is still applied when it comes.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_certified_block_with_its_tail_repeated_is_refused_and_the_real_one_kept() {
    let (proposer, proposer_key) = shared_key();
    let (node, addr, observer_key) = observer_trusting_with_key(&proposer).await;

    let receiver = KeyPair::generate();
    let mut txs = Vec::new();
    for i in 0..3 {
        let sender = KeyPair::generate();
        node.credit_genesis(sender.address(), 1_000_000).await.unwrap();
        txs.push(Transaction::new_signed(&sender, TEST_CHAIN, 0, receiver.address(), 1_000, 1_800_000_000 + i).unwrap());
    }
    depan_core::sort_new_transactions(&mut txs);
    let round = node.current_round();
    let honest = certify(&node, Block::propose(&proposer, TEST_CHAIN, round, 1_800_000_000, Hash256::ZERO, txs).unwrap(), &[&proposer_key, &observer_key]).await;

    let mut copied = honest.clone();
    let last = copied.transactions[2].clone();
    copied.transactions.push(last);
    assert_eq!(copied.hash(), honest.hash(), "same hash, same certificate");

    let response = send_request(addr, &Request::AnnounceWholeBlock(copied)).await;
    assert!(!matches!(response, Response::BlockAck { accepted: true }), "a body with a repeated item must not be applied");
    assert_eq!(node.chain_len().await, 0);

    let response = send_request(addr, &Request::AnnounceWholeBlock(honest)).await;
    assert!(matches!(response, Response::BlockAck { accepted: true }));
    assert_eq!(node.block_at(0).await.unwrap().transactions.len(), 3, "the stored body is the proposer's");
    assert!(!node.is_validator_excluded(&proposer_key.address()).await);
}

/// FINDING (medium, FIXED): `Block::verify` holds the rules of the version
/// running, not those in force when a block was made, and a release can
/// tighten them. An honest block from before such a release could then fail
/// it, and as evidence get its proposer excluded for following the rules of
/// its day. An invalid block now counts as evidence only for the last
/// `FAULT_EVIDENCE_WINDOW_ROUNDS` rounds; equivocation is wrong under every
/// version and is unaffected.
#[tokio::test]
async fn an_old_block_is_not_judged_by_todays_rules() {
    let accused = KeyPair::generate();
    let (node, addr) = observer_trusting(&accused).await;
    // Stands in for a block that broke no rule then and breaks one now.
    let invalid_at = |height: u64| {
        let mut forged = Transaction::new_signed(&KeyPair::generate(), TEST_CHAIN, 0, KeyPair::generate().address(), 1_000, 1_800_000_000).unwrap();
        forged.signature = KeyPair::generate().sign(&forged.body.canonical_bytes()).to_bytes();
        Block::propose(&accused, TEST_CHAIN, height, 1_800_000_000, Hash256::ZERO, vec![forged]).unwrap()
    };
    let round = node.current_round();

    let old = invalid_at(round - depan_node::FAULT_EVIDENCE_WINDOW_ROUNDS - 1);
    let response = send_request(addr, &Request::ReportFault(depan_core::Fault::InvalidBlock(old))).await;
    assert!(matches!(response, Response::FaultAck { accepted: false }));
    assert!(!node.is_validator_excluded(&accused.address()).await);

    // The same fault, recent: that one stands.
    let recent = invalid_at(round - depan_node::FAULT_EVIDENCE_WINDOW_ROUNDS + 1);
    let response = send_request(addr, &Request::ReportFault(depan_core::Fault::InvalidBlock(recent))).await;
    assert!(matches!(response, Response::FaultAck { accepted: true }));
}
