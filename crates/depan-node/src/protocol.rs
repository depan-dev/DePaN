use crate::earnings::Earning;
use crate::skip::{SkipProof, SkipStatement, Turn, MAX_TURNS_PER_REQUEST};
use depan_core::AttendanceReport;
use depan_core::Block;
use depan_core::CompactBlock;
use depan_core::BlockVote;
use depan_core::Fault;
use depan_core::NodeRegistration;
use depan_core::PoolApproval;
use depan_core::PoolRegistration;
use depan_core::Heartbeat;
use depan_core::PaymentReference;
use depan_core::PeerAnnouncement;
use depan_core::Registration;
use depan_core::Transaction;
use depan_core::MAX_ATTENDANCE_BYTES;
use depan_core::MAX_BLOCK_REGISTRATIONS;
use depan_core::MAX_BLOCK_TRANSACTIONS;
use depan_core::MAX_HEARTBEAT_BYTES;
use depan_core::MAX_REGISTRATION_BYTES;
use depan_crypto::{Address, Hash256, PUBLIC_KEY_BYTES, SIGNATURE_BYTES};
use serde::{Deserialize, Serialize};
use std::net::SocketAddr;

/// Messages a node sends to a peer. Each request gets exactly one
/// [`Response`] over a short-lived TCP connection (see [`crate::wire`]) --
/// simpler than a persistent multiplexed connection, at the cost of a
/// fresh TCP handshake per message. Fine for a testnet; a production node
/// would keep peer connections open.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum Request {
    /// Broadcast a transaction for the receiving node to validate against
    /// its own ledger (t=0-10s in the whitepaper's flow).
    ProposeTransaction(Transaction),
    /// Announce a finalized block. The proposer's public key is *not*
    /// carried here (unlike a transaction's `sender_public_key`): the
    /// receiver looks it up in its own validator registry by
    /// ``block.proposer()``, which both saves re-sending a 1793-byte key
    /// on every block and, more importantly, means a block from an
    /// address outside the known validator set is rejected outright
    /// rather than trusted just because *some* key was supplied that
    /// happens to hash to it.
    ///
    /// Sent compactly: transaction hashes rather than transactions,
    /// which the receiver rebuilds from what it is already holding (see
    /// [`CompactBlock`]). A receiver that can't rebuild simply doesn't
    /// apply it and picks the block up on its next sync, where
    /// [`Request::GetBlock`] still hands over whole blocks -- a node
    /// catching up has no mempool to rebuild from.
    AnnounceBlock(CompactBlock),
    /// How many blocks does the responder have? Used to detect this node
    /// is behind and needs to sync.
    GetChainHeight,
    /// Fetch a single historical block by height, for catch-up sync.
    GetBlock { height: u64 },
    /// A light wallet's query for its current balance + nonce, since it
    /// keeps no ledger of its own.
    GetAccount(Address),
    /// Self-contained proof that a validator misbehaved (see
    /// [`depan_core::Fault`]) -- the receiver independently re-verifies
    /// it before recording anything, never just trusting the sender.
    ReportFault(Fault),
    /// One round of peer-address gossip: the sender includes its own
    /// current, freshly-signed [`PeerAnnouncement`] (so the receiver
    /// learns, or refreshes, where to reach the sender) and expects back
    /// everything the receiver currently knows about other validators'
    /// reachability. Every entry, in either direction, is independently
    /// re-verified against the receiver's own locally-configured
    /// validator registry before being trusted -- nothing here is taken
    /// on the sender's word alone, and an address outside that registry
    /// is never learned this way, only a better way to reach one already
    /// in it. See `depan_node::Node::gossip_peers`.
    Gossip(PeerAnnouncement),
    /// Ask a validator to sign off on a block the sender has just
    /// proposed, before it is committed anywhere. The responder votes
    /// only for a block that fits its *own* view of the chain, which is
    /// what makes a quorum of votes mean "this is the network's block for
    /// this round" rather than "one proposer says so" -- see
    /// `Node::vote_on_block`.
    ///
    /// The block travels unsigned-for here: it carries no votes yet, and
    /// the responder ignores any it does carry. It also travels
    /// compactly -- see [`Request::AnnounceBlock`]. A validator that
    /// can't rebuild it doesn't vote, which costs the proposer one
    /// signature towards its quorum and nothing else.
    VoteOnBlock(CompactBlock),
    Ping,
    /// The fallback for both of the compact forms above: the whole
    /// block, sent only after a receiver has answered
    /// [`Response::NeedWholeBlock`].
    ///
    /// Without this, a node that couldn't rebuild would simply ignore
    /// the block -- and ignoring is not the same as checking. A proposer
    /// that put a transaction nobody holds into its block would have its
    /// block dropped everywhere and never be found out, where before
    /// compaction it would have been excluded for proposing something
    /// invalid. Sending the whole thing on request keeps every rule that
    /// examines a block working exactly as it did, and costs the extra
    /// bandwidth only in the case that actually needs it.
    AnnounceWholeBlock(Block),
    VoteOnWholeBlock(Block),
    /// What has been paid to `address` since round `since_round`, so a
    /// payee can match payments against the requests it issued -- see
    /// [`depan_core::PaymentReference`].
    ///
    /// New variants go at the end: the size caps below are looked up by
    /// variant index, so inserting one anywhere else silently moves
    /// every cap after it onto the wrong message.
    ///
    /// Deliberately a question about a *range of rounds* rather than
    /// "everything you have". A payee polls, so what it wants is the
    /// handful of blocks since it last asked, which is work a node can
    /// do without keeping an index of every payment it ever saw.
    GetPayments { address: Address, since_round: u64 },
    /// A registration for the list of nodes and pools, to be held until
    /// the receiver's turn to propose. See `Node::submit_registration`.
    ProposeRegistration(Registration),
    /// "I am here." See `Node::send_heartbeat`.
    Heartbeat(Heartbeat),
    /// Ask a member of the committee of an interval that has ended what it
    /// saw during it, for the block that reports on it.
    GetAttendanceReport { interval: u64 },
    /// Ask a pool to add its half to this registration, and pass it on. It
    /// calls back first: see `Node::attest_registration`.
    RequestAttestation(NodeRegistration),
    /// A pool calling a node back at the address it claims.
    JoinChallenge { pool: Address, nonce: [u8; 32] },
    /// Ask a pool to approve a candidate pool. See `Node::approve_pool_request`.
    RequestPoolApproval(PoolRegistration),
    /// A transaction some node already took in, passed along so that whoever
    /// is proposing has it. Judged like [`Self::ProposeTransaction`], but the
    /// receiver doesn't pass it on again: one node doing that for the
    /// committee is a hundred messages per payment, every member doing it is
    /// ten thousand. See `Node::forward_transaction`.
    RelayTransaction(Transaction),
    /// What `address` has paid since round `since_round`, so a wallet can show
    /// where its money went. The same kind of question as
    /// [`Self::GetPayments`], from the other side of the payment.
    GetSentPayments { address: Address, since_round: u64 },
    /// What `address` earned without being paid: mining, fee shares and vesting,
    /// by the hour. See `depan_node::Node::earnings_of`.
    GetEarnings { address: Address, since_round: u64 },
    /// "What address do you see this connection come from?" How a node
    /// with `--public auto` notices that its provider gave it a new address.
    /// Last in the list, so every tag before it keeps its number.
    WhereAmI,
    /// Ask committee members to sign that they did not vote in these turns,
    /// and won't: see [`crate::skip`]. Answered with [`Response::Skips`].
    SkipStatements(Vec<Turn>),
    /// A block again, now with the proof that the turns the receiver
    /// answered [`Response::NeedSkipProofs`] about are dead.
    VoteWithProofs(Block, Vec<SkipProof>),
    /// A witness asking an archive node or a pool to show it stores the block
    /// at `position`: one item of it, picked by `pick`, with its Merkle path.
    /// See `docs/snapshot-ontwerp.md` §13.4.
    StorageChallenge { position: u64, pick: u64 },
    /// Where `address` stands with payment keys: see `depan_core::paykey`.
    /// Answered with [`Response::PayKey`].
    GetPayKey(Address),
}

/// One payment from the address that was asked about.
///
/// Only what a block carried: a payment that never reached one was never on
/// the chain, and no node can say anything about it afterwards.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct SentPayment {
    /// The round of the block this was committed in.
    pub round: u64,
    /// How many blocks the responder has committed on top of this one. See
    /// [`ReceivedPayment::depth`].
    pub depth: u64,
    pub transaction: Hash256,
    pub to: Address,
    pub amount: u64,
    pub fee: u64,
    pub reference: PaymentReference,
}

/// One payment to the address that was asked about.
///
/// Carries the transaction hash as well as the reference, because the
/// reference is the payee's own token and the hash is the network's: one
/// identifies the order, the other identifies the payment, and
/// reconciliation wants both.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ReceivedPayment {
    /// The round of the block this was committed in.
    pub round: u64,
    /// How many blocks the responder has committed on top of this one.
    /// Zero means it is the tip.
    ///
    /// What tells a payment that has arrived from one that can be
    /// relied on. A node will roll back at most
    /// [`depan_node::MAX_REORG_DEPTH`](crate::MAX_REORG_DEPTH) of its
    /// own blocks to adopt a competing branch, so a payment with at
    /// least that many on top is past the reach of the deepest
    /// reorganization the rules allow. Anything shallower has arrived
    /// and may still move -- which, for a shop about to hand over
    /// goods, is the difference that matters.
    pub depth: u64,
    pub transaction: Hash256,
    pub from: Address,
    pub amount: u64,
    pub reference: PaymentReference,
}

/// The largest a single transaction can encode to: the sender's public
/// key, its signature, and the small fixed fields around them.
const MAX_TRANSACTION_BYTES: u32 = (PUBLIC_KEY_BYTES + SIGNATURE_BYTES + 256) as u32;

/// One quorum vote: a validator address and its signature.
const VOTE_BYTES: u32 = (SIGNATURE_BYTES + 20 + 16) as u32;

/// One skip statement: a member, a turn and a signature.
const SKIP_STATEMENT_BYTES: u32 = (SIGNATURE_BYTES + 20 + 64) as u32;

impl Request {
    /// The largest encoded message accepted for the kind of request that
    /// `tag` names -- the first byte of an encoded [`Request`], which is
    /// the variant index postcard writes before anything else.
    ///
    /// Without this, every request may be as large as the global message
    /// limit: a `Ping` could claim 10 MB and a node would buffer all of
    /// it before discovering it was a `Ping`. Since the tag arrives
    /// first, it can be read on its own and the rest refused before a
    /// byte of it is allocated. That is what makes flooding a node cost
    /// the sender real bandwidth rather than one cheap length prefix.
    ///
    /// `validator_count` sizes the block-bearing variants, whose
    /// certificates carry one signature per certifying validator.
    /// An unknown tag gets the smallest cap there is: it can't be a
    /// message this node understands, so there is no reason to read it.
    pub fn max_encoded_size(tag: u8, validator_count: usize) -> u32 {
        let certificate = VOTE_BYTES.saturating_mul(validator_count as u32);
        let registrations = (MAX_REGISTRATION_BYTES * MAX_BLOCK_REGISTRATIONS + MAX_ATTENDANCE_BYTES) as u32;
        // A block as it travels: 32 bytes per transaction instead of the
        // transaction. Two orders of magnitude below a whole one.
        let compact =
            40u32.saturating_mul(MAX_BLOCK_TRANSACTIONS as u32) + registrations + certificate + SIGNATURE_BYTES as u32 + 1024;
        // A whole one, which only fault evidence still carries.
        let whole = MAX_TRANSACTION_BYTES.saturating_mul(MAX_BLOCK_TRANSACTIONS as u32)
            + registrations
            + certificate
            + SIGNATURE_BYTES as u32
            + 1024;
        match tag {
            t if t == Self::TAG_PROPOSE_TRANSACTION => MAX_TRANSACTION_BYTES,
            t if t == Self::TAG_RELAY_TRANSACTION => MAX_TRANSACTION_BYTES,
            t if t == Self::TAG_ANNOUNCE_BLOCK => compact,
            t if t == Self::TAG_VOTE_ON_BLOCK => compact,
            t if t == Self::TAG_ANNOUNCE_WHOLE_BLOCK => whole,
            t if t == Self::TAG_VOTE_ON_WHOLE_BLOCK => whole,
            // Two whole blocks: equivocation evidence is a pair, and it
            // has to be self-contained -- a receiver with no mempool of
            // the accused's choosing can't rebuild anything.
            t if t == Self::TAG_REPORT_FAULT => whole.saturating_mul(2),
            t if t == Self::TAG_GOSSIP => (SIGNATURE_BYTES + 256) as u32,
            t if t == Self::TAG_PROPOSE_REGISTRATION => MAX_REGISTRATION_BYTES as u32,
            t if t == Self::TAG_HEARTBEAT => MAX_HEARTBEAT_BYTES as u32,
            t if t == Self::TAG_REQUEST_ATTESTATION => MAX_REGISTRATION_BYTES as u32,
            t if t == Self::TAG_REQUEST_POOL_APPROVAL => MAX_REGISTRATION_BYTES as u32,
            t if t == Self::TAG_SKIP_STATEMENTS => 1024,
            // A whole block and a proof for each turn of a round, each signed
            // by up to the whole committee.
            t if t == Self::TAG_VOTE_WITH_PROOFS => {
                let proofs = (MAX_TURNS_PER_REQUEST as u32).saturating_mul(SKIP_STATEMENT_BYTES.saturating_mul(validator_count as u32));
                whole.saturating_add(proofs)
            }
            _ => 128,
        }
    }

    // Variant indices, as postcard writes them. Pinned by
    // `tags_match_the_variant_order` below rather than trusted: silently
    // renumbering these would silently move every size cap onto the wrong
    // message.
    const TAG_PROPOSE_TRANSACTION: u8 = 0;
    const TAG_ANNOUNCE_BLOCK: u8 = 1;
    const TAG_REPORT_FAULT: u8 = 5;
    const TAG_GOSSIP: u8 = 6;
    const TAG_VOTE_ON_BLOCK: u8 = 7;
    const TAG_ANNOUNCE_WHOLE_BLOCK: u8 = 9;
    const TAG_VOTE_ON_WHOLE_BLOCK: u8 = 10;
    const TAG_PROPOSE_REGISTRATION: u8 = 12;
    const TAG_HEARTBEAT: u8 = 13;
    const TAG_REQUEST_ATTESTATION: u8 = 15;
    const TAG_REQUEST_POOL_APPROVAL: u8 = 17;
    const TAG_RELAY_TRANSACTION: u8 = 18;
    const TAG_SKIP_STATEMENTS: u8 = 22;
    const TAG_VOTE_WITH_PROOFS: u8 = 23;
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum Response {
    /// Whether the responding validator finds this transaction
    /// acceptable: correctly signed, paying the policy fee, and
    /// spendable against its own ledger. A plain yes or no -- what a
    /// validator earns for its work is settled later, by its vote on the
    /// block the transaction ends up in, not by this answer.
    TransactionVote { approve: bool },
    BlockAck { accepted: bool },
    ChainHeight(u64),
    BlockAt(Option<Block>),
    Account { balance: u64, nonce: u64 },
    FaultAck { accepted: bool },
    /// Everything the responder currently knows about how to reach other
    /// validators (see [`Request::Gossip`]) -- always includes a
    /// freshly-signed self-announcement of the responder itself, so the
    /// requester's view of the responder's own address is never more than
    /// one round-trip stale.
    Peers(Vec<PeerAnnouncement>),
    /// `Some` if the responder is willing to certify the block, `None`
    /// if it isn't -- a refusal is never an accusation, only "not from
    /// where I stand": most refusals are a node that is behind, or one
    /// that has already voted in this round.
    ///
    /// A vote is also a claim on the block's fees and its uptime credit,
    /// which is why it is worth answering even for a block this node did
    /// not propose.
    Vote(Option<BlockVote>),
    Pong,
    /// "I don't hold everything in that block, send it whole."
    ///
    /// Never an accusation: a validator that rejected one of the
    /// transactions, or simply missed its broadcast, has nothing to
    /// rebuild from. The sender answers with
    /// [`Request::AnnounceWholeBlock`] or [`Request::VoteOnWholeBlock`],
    /// once.
    NeedWholeBlock,
    /// The answer to [`Request::GetPayments`], oldest first.
    ///
    /// `reached_since_round` says whether the responder got all the way
    /// back to the round that was asked for. `false` means it stopped
    /// early -- it has pruned that far back, or the range was wider than
    /// one answer holds -- so `payments` is the recent end of the range
    /// and not all of it. A payee that treats a truncated answer as
    /// complete would quietly decide an order was never paid.
    Payments {
        payments: Vec<ReceivedPayment>,
        reached_since_round: bool,
    },
    RegistrationAck { accepted: bool },
    /// With the tip and state root of the member that answers, so the sender
    /// can compare as well: see [`depan_core::Heartbeat`].
    HeartbeatAck { accepted: bool, tip: Hash256, state_root: Hash256 },
    AttendanceReport(Option<AttendanceReport>),
    /// The signature a [`Request::JoinChallenge`] asks for.
    JoinAnswer { signature: Vec<u8> },
    /// A pool's approval, or `None` if it isn't giving one.
    PoolApproval(Option<PoolApproval>),
    /// The answer to [`Request::GetSentPayments`], oldest first.
    /// `reached_since_round` means what it does in [`Self::Payments`].
    SentPayments {
        payments: Vec<SentPayment>,
        reached_since_round: bool,
    },
    /// The answer to [`Request::GetEarnings`], oldest first.
    /// `reached_since_round` means what it does in [`Self::Payments`].
    Earnings {
        earnings: Vec<Earning>,
        reached_since_round: bool,
    },
    /// The answer to [`Request::WhereAmI`]: the address and port the
    /// connection arrived from. Only the address means anything to the
    /// asker; the port is whatever its side picked for this connection.
    YouAre(SocketAddr),
    /// "I voted in these turns of this round or a recent one: show me they
    /// can no longer produce a block, and I will vote for this one."
    NeedSkipProofs(Vec<Turn>),
    /// The answer to [`Request::SkipStatements`]: a statement for each turn
    /// the responder did not vote in.
    Skips(Vec<SkipStatement>),
    /// The answer to a [`Request::StorageChallenge`], or `None` if this node
    /// doesn't have that block.
    StorageProof(Option<depan_core::StorageProof>),
    /// The answer to [`Request::GetPayKey`]: whether the rule is in force on
    /// the responder's chain, and the address's state there, `None` while it
    /// has nothing to say.
    PayKey { in_force: bool, state: Option<depan_core::PayKeyState> },
}

#[cfg(test)]
mod tests {
    use super::*;
    use depan_crypto::KeyPair;

    fn tag_of(request: &Request) -> u8 {
        postcard::to_allocvec(request).unwrap()[0]
    }

    /// The size caps are looked up by variant index, so the indices have
    /// to be the ones postcard actually writes. Reordering the enum
    /// without touching the constants would quietly hand a `Ping` a
    /// block-sized allowance, or a block a 128-byte one.
    #[test]
    fn tags_match_the_variant_order() {
        let kp = KeyPair::generate();
        let announcement = depan_core::PeerAnnouncement::sign(
            &kp,
            depan_core::ChainId(1),
            "127.0.0.1:1".parse().unwrap(),
            0,
        );
        assert_eq!(tag_of(&Request::GetChainHeight), 2);
        assert_eq!(tag_of(&Request::GetBlock { height: 0 }), 3);
        assert_eq!(tag_of(&Request::GetAccount(kp.address())), 4);
        assert_eq!(tag_of(&Request::Gossip(announcement)), Request::TAG_GOSSIP);
        assert_eq!(tag_of(&Request::Ping), 8);
        let registration = depan_core::NodeRegistration::sign(&kp, depan_core::ChainId(1), "127.0.0.1:1".parse().unwrap(), 0);
        assert_eq!(
            tag_of(&Request::ProposeRegistration(Registration::Node(registration))),
            Request::TAG_PROPOSE_REGISTRATION
        );
        let beat = Heartbeat::sign(&kp, depan_core::ChainId(1), 0, depan_crypto::Hash256::ZERO, depan_crypto::Hash256::ZERO);
        assert_eq!(tag_of(&Request::Heartbeat(beat.clone())), Request::TAG_HEARTBEAT);
        assert!(postcard::to_allocvec(&Request::Heartbeat(beat)).unwrap().len() <= MAX_HEARTBEAT_BYTES);
        assert_eq!(tag_of(&Request::GetAttendanceReport { interval: 1 }), 14);
        let claim = depan_core::NodeRegistration::sign(&kp, depan_core::ChainId(1), "127.0.0.1:1".parse().unwrap(), 0);
        assert_eq!(tag_of(&Request::RequestAttestation(claim)), Request::TAG_REQUEST_ATTESTATION);
        let challenge = Request::JoinChallenge { pool: kp.address(), nonce: [0; 32] };
        assert_eq!(tag_of(&challenge), 16);
        assert!(postcard::to_allocvec(&challenge).unwrap().len() <= 128);
        let candidate = depan_core::PoolRegistration::sign(&kp, depan_core::ChainId(1), "pool.example", 0);
        assert_eq!(tag_of(&Request::RequestPoolApproval(candidate)), Request::TAG_REQUEST_POOL_APPROVAL);
        let tx = depan_core::Transaction::new_signed(&kp, depan_core::ChainId(1), 0, kp.address(), 1, 0).unwrap();
        assert_eq!(tag_of(&Request::RelayTransaction(tx)), Request::TAG_RELAY_TRANSACTION);
        let sent = Request::GetSentPayments { address: kp.address(), since_round: u64::MAX };
        assert_eq!(tag_of(&sent), 19);
        assert!(postcard::to_allocvec(&sent).unwrap().len() <= 128);
        let earnings = Request::GetEarnings { address: kp.address(), since_round: u64::MAX };
        assert_eq!(tag_of(&earnings), 20);
        assert!(postcard::to_allocvec(&earnings).unwrap().len() <= 128);
        assert_eq!(tag_of(&Request::WhereAmI), 21);
        assert_eq!(tag_of(&Request::SkipStatements(Vec::new())), Request::TAG_SKIP_STATEMENTS);
        let tx = depan_core::Transaction::new_signed(&kp, depan_core::ChainId(1), 0, kp.address(), 1, 0).unwrap();
        let block = Block::propose(&kp, depan_core::ChainId(1), 1, 0, depan_crypto::Hash256::ZERO, vec![tx]).unwrap();
        assert_eq!(tag_of(&Request::VoteWithProofs(block, Vec::new())), Request::TAG_VOTE_WITH_PROOFS);
    }

    #[test]
    fn each_kind_of_message_gets_an_allowance_that_fits_it() {
        let ping = Request::max_encoded_size(tag_of(&Request::Ping), 200);
        let compact = Request::max_encoded_size(Request::TAG_ANNOUNCE_BLOCK, 200);
        let whole = Request::max_encoded_size(Request::TAG_ANNOUNCE_WHOLE_BLOCK, 200);

        // Derived from the parameter set rather than typed out. These
        // were absolute byte ranges calibrated to ML-DSA, and they
        // failed the moment FN-DSA replaced it -- for the wrong reason,
        // since nothing about what the caps have to *hold* had changed.
        let certificate = 200 * SIGNATURE_BYTES;
        let hashes = MAX_BLOCK_TRANSACTIONS * 32;
        let transactions = MAX_BLOCK_TRANSACTIONS * (SIGNATURE_BYTES + PUBLIC_KEY_BYTES);

        assert!(ping <= 128, "a Ping has no business being {ping} bytes");
        assert!(
            compact as usize > hashes + certificate,
            "a compact block must fit a hash per transaction and a full certificate, got {compact}"
        );
        assert!(
            whole as usize > transactions + certificate,
            "a whole block must fit a full block of first-time senders, got {whole}"
        );
        assert!(
            whole < crate::wire::MAX_MESSAGE_BYTES,
            "and still come in under the global message limit, got {whole}"
        );
        // Registrations and reports travel whole in both, so it is what the
        // transactions come to that sets the two apart.
        assert!(
            (whole - compact) as usize > 30 * hashes,
            "the whole-block fallback should dwarf the compact form -- that's the point"
        );
    }

    #[test]
    fn an_unrecognised_tag_gets_the_smallest_allowance() {
        // Nothing this node understands, so nothing worth reading.
        assert_eq!(Request::max_encoded_size(200, 200), 128);
    }

    #[test]
    fn the_certificate_allowance_grows_with_the_validator_set() {
        let small = Request::max_encoded_size(Request::TAG_ANNOUNCE_BLOCK, 4);
        let large = Request::max_encoded_size(Request::TAG_ANNOUNCE_BLOCK, 1_000);
        assert!(large > small, "a bigger validator set means a bigger certificate");
    }
}
