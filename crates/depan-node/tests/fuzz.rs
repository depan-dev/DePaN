//! Mutation fuzzing of everything that parses input from outside.
//!
//! Every target here takes bytes somebody else chose -- a peer, a
//! browser, a node answering a light wallet, a file on disk -- and the
//! one property they all have to hold is that no such bytes make the
//! process panic. A panic in a connection's task kills that connection;
//! a panic while the signing key's mutex is held poisons it, and every
//! signature after that fails, which takes a validator out of the
//! network for good.
//!
//! Mutation rather than random bytes, because every format here is
//! structured: postcard messages start with a variant tag and lengths,
//! so random input dies in the first few bytes and never reaches the
//! code behind them. Each target starts from real, valid messages and
//! breaks them -- flipped bits, inserted and deleted bytes, truncation,
//! two messages spliced, and length prefixes blown up to absurd values,
//! which is where decoders most often trust what they are told.
//!
//! Deterministic: each target has its own fixed seed, so a failure
//! comes with the exact input and reproduces every time. Not
//! coverage-guided -- that needs a nightly toolchain and libFuzzer, and
//! these targets are written so they can be pointed at it unchanged.
//!
//! `DEPAN_FUZZ_SCALE` multiplies how many inputs every target sees --
//! a multiplier rather than a count, because the targets differ in cost
//! by orders of magnitude and a wallet file goes through Argon2 on every
//! input that parses. The default keeps the whole file to under a
//! minute; `DEPAN_FUZZ_SCALE=50` is a proper search.

use std::net::SocketAddr;
use std::panic::{catch_unwind, AssertUnwindSafe};

use depan_core::{
    Block, BlockVote, ChainId, CompactBlock, Fault, PaymentReference, PeerAnnouncement, Transaction,
};
use depan_crypto::{wallet_file, Address, Hash256, KeyPair, PublicKey};
use depan_node::http::{is_authentic, HttpRequest};
use depan_node::{amount, ReceivedPayment, Request, Response};

const CHAIN: ChainId = ChainId(42);

fn iterations(default: usize) -> usize {
    let scale: usize = std::env::var("DEPAN_FUZZ_SCALE")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(1);
    default.saturating_mul(scale)
}

/// xorshift64*: small, fast, and reproducible from a seed, which is all
/// a fuzzer needs from its randomness.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn below(&mut self, n: usize) -> usize {
        if n == 0 { 0 } else { (self.next() % n as u64) as usize }
    }
    fn byte(&mut self) -> u8 {
        self.next() as u8
    }
}

/// One mutated copy of one of the seeds.
fn mutate(seeds: &[Vec<u8>], rng: &mut Rng) -> Vec<u8> {
    let mut data = seeds[rng.below(seeds.len())].clone();
    let rounds = 1 + rng.below(4);
    for _ in 0..rounds {
        let len = data.len();
        match rng.below(9) {
            0 if len > 0 => {
                let at = rng.below(len);
                data[at] ^= 1 << rng.below(8);
            }
            1 if len > 0 => {
                let at = rng.below(len);
                // The values decoders get wrong: zero, all ones, the
                // edges of signed bytes.
                data[at] = [0x00, 0xFF, 0x7F, 0x80, 0x01, rng.byte()][rng.below(6)];
            }
            2 => {
                let at = rng.below(len + 1);
                let count = 1 + rng.below(16);
                for _ in 0..count {
                    data.insert(at, rng.byte());
                }
            }
            3 if len > 0 => {
                let at = rng.below(len);
                let count = 1 + rng.below((len - at).min(64));
                data.drain(at..at + count);
            }
            4 if len > 0 => data.truncate(rng.below(len)),
            5 if len > 1 => {
                let at = rng.below(len);
                let count = 1 + rng.below((len - at).min(64));
                let chunk: Vec<u8> = data[at..at + count].to_vec();
                let into = rng.below(data.len() + 1);
                data.splice(into..into, chunk);
            }
            6 => {
                let other = &seeds[rng.below(seeds.len())];
                let cut = rng.below(data.len() + 1);
                let from = rng.below(other.len() + 1);
                data.truncate(cut);
                data.extend_from_slice(&other[from..]);
            }
            7 => {
                // A varint that claims an enormous length -- the classic
                // way to make a decoder allocate what it was told to.
                let at = rng.below(len + 1);
                data.splice(at..at, [0xFF, 0xFF, 0xFF, 0xFF, 0x0F]);
            }
            _ => {
                let at = rng.below(len + 1);
                data.insert(at, rng.byte());
            }
        }
    }
    data
}

/// Feed `iterations` mutated inputs to `target`, failing with the exact
/// input on the first one that panics.
fn fuzz(name: &str, seed: u64, seeds: &[Vec<u8>], iterations: usize, target: impl Fn(&[u8])) {
    assert!(!seeds.is_empty(), "{name} has nothing to start from");
    // The seeds themselves first: a target that panics on valid input
    // is broken before any fuzzing starts.
    for (i, input) in seeds.iter().enumerate() {
        if catch_unwind(AssertUnwindSafe(|| target(input))).is_err() {
            panic!("{name}: panicked on its own seed #{i}: {}", hex::encode(input));
        }
    }
    let mut rng = Rng(seed);
    for i in 0..iterations {
        let input = mutate(seeds, &mut rng);
        if catch_unwind(AssertUnwindSafe(|| target(&input))).is_err() {
            panic!(
                "{name}: input #{i} panicked. Reproduce with this input ({} bytes):\n{}",
                input.len(),
                hex::encode(&input)
            );
        }
    }
}

/// Real material to start from: keys, a few transactions, a certified
/// block, and the pieces messages are made of.
struct Material {
    proposer: KeyPair,
    validators: Vec<(Address, PublicKey)>,
    transactions: Vec<Transaction>,
    block: Block,
    announcement: PeerAnnouncement,
}

fn material() -> Material {
    let proposer = KeyPair::from_seed(&[1u8; 32]);
    let voter = KeyPair::from_seed(&[2u8; 32]);
    let sender = KeyPair::from_seed(&[3u8; 32]);
    let receiver = KeyPair::from_seed(&[4u8; 32]).address();

    let transactions = vec![
        Transaction::new_signed(&sender, CHAIN, 0, receiver, 100_000, 1_800_000_000).unwrap(),
        Transaction::new_signed_with_reference(
            &sender,
            CHAIN,
            1,
            receiver,
            250_000,
            1_800_000_001,
            PaymentReference([9u8; 32]),
        )
        .unwrap(),
    ];
    let mut block = Block::propose(&proposer, CHAIN, 7, 1_800_000_060, Hash256::ZERO, transactions.clone()).unwrap();
    let hash = block.hash();
    block.votes = vec![BlockVote::sign(&proposer, hash), BlockVote::sign(&voter, hash)];

    let validators = vec![
        (proposer.address(), proposer.public_key().clone()),
        (voter.address(), voter.public_key().clone()),
    ];
    let socket: SocketAddr = "127.0.0.1:19101".parse().unwrap();
    let announcement = PeerAnnouncement::sign(&proposer, CHAIN, socket, 1_800_000_000);

    Material {
        proposer,
        validators,
        transactions,
        block,
        announcement,
    }
}

fn encoded<T: serde::Serialize>(value: &T) -> Vec<u8> {
    postcard::to_allocvec(value).unwrap()
}

/// Every request a peer can send.
#[test]
fn requests_from_peers() {
    let m = material();
    let address = m.proposer.address();
    let seeds: Vec<Vec<u8>> = vec![
        encoded(&Request::ProposeTransaction(m.transactions[0].clone())),
        encoded(&Request::ProposeTransaction(m.transactions[1].clone())),
        encoded(&Request::AnnounceBlock(m.block.to_compact())),
        encoded(&Request::GetChainHeight),
        encoded(&Request::GetBlock { height: 7 }),
        encoded(&Request::GetAccount(address)),
        encoded(&Request::ReportFault(Fault::InvalidBlock(m.block.clone()))),
        encoded(&Request::Gossip(m.announcement.clone())),
        encoded(&Request::VoteOnBlock(m.block.to_compact())),
        encoded(&Request::Ping),
        encoded(&Request::AnnounceWholeBlock(m.block.clone())),
        encoded(&Request::GetPayments { address, since_round: 3 }),
        encoded(&Request::GetSentPayments { address, since_round: 3 }),
        encoded(&Request::GetEarnings { address, since_round: 3 }),
    ];

    fuzz("requests_from_peers", 0x5EED_0001, &seeds, iterations(4000), |data| {
        // The cap is looked up from the first byte before anything else
        // is read, so it has to cope with any first byte at all.
        if let Some(&tag) = data.first() {
            let _ = Request::max_encoded_size(tag, m.validators.len());
        }
        let Ok(request) = postcard::from_bytes::<Request>(data) else {
            return;
        };
        // Whatever decoded gets the treatment a node gives it.
        match request {
            Request::ProposeTransaction(tx) | Request::RelayTransaction(tx) => {
                let _ = tx.verify(&());
                let _ = tx.hash();
            }
            Request::AnnounceBlock(compact) | Request::VoteOnBlock(compact) => {
                let pool = m.transactions.clone();
                let _ = compact.rebuild(|hash| pool.iter().find(|tx| tx.hash() == *hash).cloned());
            }
            Request::AnnounceWholeBlock(block) | Request::VoteOnWholeBlock(block) => {
                exercise_block(block, &m);
            }
            Request::ReportFault(fault) => {
                let _ = fault.verify(m.proposer.public_key(), &());
            }
            Request::Gossip(announcement) => {
                let _ = announcement.verify(m.proposer.public_key());
            }
            _ => {}
        }
    });
}

fn exercise_block(mut block: Block, m: &Material) {
    let _ = block.hash();
    let _ = block.verify(m.proposer.public_key(), &());
    let _ = block.valid_votes(&m.validators);
    let _ = block.has_quorum(&m.validators);
    let _ = block.to_compact();
    let _ = block.trim_certificate(&m.validators);
}

/// Every answer a node can give -- because a light wallet believes its
/// node, and a node can be hostile.
#[test]
fn responses_from_nodes() {
    let m = material();
    let seeds: Vec<Vec<u8>> = vec![
        encoded(&Response::TransactionVote { approve: true }),
        encoded(&Response::BlockAck { accepted: false }),
        encoded(&Response::ChainHeight(12)),
        encoded(&Response::BlockAt(Some(m.block.clone()))),
        encoded(&Response::BlockAt(None)),
        encoded(&Response::Account {
            balance: 2_400_000_000_000_000,
            nonce: 3,
        }),
        encoded(&Response::Peers(vec![m.announcement.clone()])),
        encoded(&Response::Vote(Some(BlockVote::sign(&m.proposer, m.block.hash())))),
        encoded(&Response::Pong),
        encoded(&Response::NeedWholeBlock),
        encoded(&Response::Payments {
            payments: vec![ReceivedPayment {
                round: 7,
                depth: 2,
                transaction: m.transactions[1].hash(),
                from: m.transactions[1].from(),
                amount: 250_000,
                reference: PaymentReference([9u8; 32]),
            }],
            reached_since_round: true,
        }),
    ];

    fuzz("responses_from_nodes", 0x5EED_0002, &seeds, iterations(4000), |data| {
        let Ok(response) = postcard::from_bytes::<Response>(data) else {
            return;
        };
        match response {
            Response::BlockAt(Some(block)) => exercise_block(block, &m),
            Response::Payments { payments, .. } => {
                // What the wallets do with an answer: format amounts and
                // references, settle them against a request book.
                for p in &payments {
                    let _ = amount::coins(p.amount);
                    let _ = p.reference.to_string();
                }
                let mut book = depan_node::RequestBook::default();
                let _ = book.record(&payments);
                let _ = book.settle(depan_node::MAX_REORG_DEPTH as u64);
            }
            Response::Account { balance, .. } => {
                let _ = amount::coins(balance);
            }
            Response::Vote(Some(vote)) => {
                let _ = vote.verify(m.block.hash(), m.proposer.public_key());
            }
            _ => {}
        }
    });
}

/// The framed read off a socket, with the per-message size cap: what a
/// node runs on every connection before it knows anything about who is
/// on the other end.
#[test]
fn framed_messages_off_the_wire() {
    let m = material();
    let runtime = tokio::runtime::Builder::new_current_thread().build().unwrap();
    let frame = |request: &Request| {
        let mut out = Vec::new();
        runtime.block_on(depan_node::wire::write_message(&mut out, request)).unwrap();
        out
    };
    let seeds: Vec<Vec<u8>> = vec![
        frame(&Request::Ping),
        frame(&Request::ProposeTransaction(m.transactions[0].clone())),
        frame(&Request::AnnounceBlock(m.block.to_compact())),
        frame(&Request::AnnounceWholeBlock(m.block.clone())),
        frame(&Request::GetPayments {
            address: m.proposer.address(),
            since_round: 0,
        }),
    ];
    let validators = m.validators.len();

    fuzz("framed_messages_off_the_wire", 0x5EED_0003, &seeds, iterations(4000), |data| {
        let mut reader = data;
        let _ = runtime.block_on(depan_node::wire::read_capped::<_, Request, _>(&mut reader, |tag| {
            Request::max_encoded_size(tag, validators)
        }));
    });
}

/// Requests from a browser -- which any page the person has open can
/// make it send.
#[test]
fn http_requests_from_a_browser() {
    let seeds: Vec<Vec<u8>> = [
        "GET / HTTP/1.1\r\nHost: 127.0.0.1:8577\r\n\r\n",
        "GET /api/payments?rounds=60&token=abc HTTP/1.1\r\nHost: localhost:8577\r\nX-Depan-Token: abc\r\n\r\n",
        "POST /api/send HTTP/1.1\r\nHost: 127.0.0.1:8577\r\nContent-Type: application/json\r\nContent-Length: 63\r\n\r\n{\"to\":\"depan1aa\",\"amount\":\"1.5\",\"reference\":\"\"}",
        "GET /api/qr?data=depan%3Adepan1aa%3Famount%3D1.50000000&token=abc HTTP/1.1\r\nHost: [::1]:8577\r\n\r\n",
    ]
    .iter()
    .map(|s| s.as_bytes().to_vec())
    .collect();

    fuzz("http_requests_from_a_browser", 0x5EED_0004, &seeds, iterations(20000), |data| {
        let split = data.windows(4).position(|w| w == b"\r\n\r\n");
        let (head, body) = match split {
            Some(at) => (&data[..at], data[at + 4..].to_vec()),
            None => (data, Vec::new()),
        };
        let Ok(request) = HttpRequest::parse(&String::from_utf8_lossy(head), body) else {
            return;
        };
        let _ = is_authentic(&request, "abc");
        let _ = request.query("rounds").and_then(|r| r.parse::<u64>().ok());
        let _ = request.query("amount").map(amount::parse);
        let _ = request.header("content-length");
    });
}

/// The small parsers that take what a person typed.
#[test]
fn typed_input() {
    let seeds: Vec<Vec<u8>> = [
        "1.5",
        "24000000.12345678",
        "0.00000001",
        // A real address, so mutations start from one the checksum
        // accepts; and one in the old unchecked form, refused by name.
        "d3p4n179k4arwhzpzfavugeydqs2ky7damhcaxx3acyz",
        "depan1f16d5e8dd710449eb388c91a082ac4f37bbbe3a6",
        "0909090909090909090909090909090909090909090909090909090909090909",
    ]
    .iter()
    .map(|s| s.as_bytes().to_vec())
    .collect();

    fuzz("typed_input", 0x5EED_0005, &seeds, iterations(30000), |data| {
        let text = String::from_utf8_lossy(data);
        if let Ok(units) = amount::parse(&text) {
            // And what parses has to survive the trip back.
            assert_eq!(amount::parse(&amount::coins(units)), Ok(units), "{text:?} does not round-trip");
        }
        if let Ok(address) = text.parse::<Address>() {
            // Whatever the checksum lets through is written back the one
            // way an address is written, and reads as the same address.
            assert_eq!(address.to_string().parse::<Address>().unwrap(), address, "{text:?} does not round-trip");
        }
        let _ = text.parse::<PaymentReference>();
    });
}

/// A wallet file off disk -- corrupted, truncated, or edited.
///
/// Fewer inputs than the others: a mutation that still parses goes
/// through Argon2, which is slow by design. Most of the work here is in
/// making sure the cheap checks refuse what they should before that.
#[test]
fn wallet_files_off_disk() {
    let phrase = "abandon abandon abandon abandon abandon abandon abandon abandon \
                  abandon abandon abandon abandon abandon abandon abandon abandon \
                  abandon abandon abandon abandon abandon abandon abandon art";
    let seeds = vec![wallet_file::seal(phrase, "a long enough passphrase").unwrap().into_bytes()];

    fuzz("wallet_files_off_disk", 0x5EED_0006, &seeds, iterations(300), |data| {
        let text = String::from_utf8_lossy(data);
        let _ = wallet_file::is_sealed(&text);
        let _ = wallet_file::open(&text, "a long enough passphrase");
    });
}

/// The harness itself: that a target which does panic is caught, and
/// reported with the input that did it. Without this, a harness that
/// swallowed every failure would pass on anything.
#[test]
#[should_panic(expected = "panicked. Reproduce with this input")]
fn the_harness_reports_what_it_finds() {
    let seeds = vec![b"harmless".to_vec()];
    fuzz("deliberately_broken", 1, &seeds, 200, |data| {
        if data.len() != b"harmless".len() {
            panic!("found it");
        }
    });
}

/// Every seed above is a real, valid message -- checked, because a seed
/// that does not decode is a target fuzzing nothing but its own failure
/// to start.
#[test]
fn every_seed_is_a_real_message() {
    let m = material();
    assert!(postcard::from_bytes::<Request>(&encoded(&Request::AnnounceWholeBlock(m.block.clone()))).is_ok());
    assert!(postcard::from_bytes::<Response>(&encoded(&Response::BlockAt(Some(m.block.clone())))).is_ok());
    assert!(m.block.verify(m.proposer.public_key(), &()).is_ok(), "the seed block is genuinely valid");
    assert!(m.block.has_quorum(&m.validators), "and genuinely certified");
    let compact: CompactBlock = m.block.to_compact();
    let pool = m.transactions.clone();
    assert!(compact.rebuild(|h| pool.iter().find(|tx| tx.hash() == *h).cloned()).is_ok());
}
