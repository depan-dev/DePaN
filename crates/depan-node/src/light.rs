use std::net::SocketAddr;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use depan_consensus::ConsensusOutcome;
use depan_core::{ChainId, KeyRejection, KeyRequest, PayKeyState, PaymentReference, Registration, Transaction};
use depan_crypto::{Address, KeyPair};
use tokio::net::TcpStream;
use tokio::task::JoinSet;
use tokio::time::{sleep, timeout, Instant};

use crate::broadcast::{broadcast_and_tally, VOTE_TIMEOUT};
use crate::error::NetworkError;
use crate::node::LOCK_TIMEOUT;
use crate::protocol::{ReceivedPayment, Request, Response, SentPayment};
use crate::earnings::Earning;
use crate::wire::{read_message, write_message};

/// How long [`LightWallet::pay`] waits for a block. Past the time a node holds
/// a payment, so that "not in a block" means no node can still put it in one.
/// The margin covers a forwarded copy arriving later than the wallet's own, and
/// a block already on its way when the last node let go.
pub const BLOCK_WAIT: Duration = LOCK_TIMEOUT.saturating_add(Duration::from_secs(30));

/// How often [`LightWallet::pay`] asks whether the payment is in a block.
const BLOCK_POLL: Duration = Duration::from_secs(5);

/// What became of a payment, as opposed to what nodes said on receiving it.
///
/// A node's yes only means it holds the payment for now. If no block comes
/// before it lets go, as when the chain stands still because a committee member
/// is away, the payment is gone and nothing was taken.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PaymentResult {
    /// It is in a block: the nodes count this wallet's payment as made.
    InBlock,
    /// Every node asked said no, so none holds it. Nothing was taken.
    Refused,
    /// No block carried it and the nodes have let go of it. Nothing was taken.
    Dropped,
    /// No node answered at the end of the wait, so this wallet can't tell. Check
    /// the balance before paying again.
    Unknown,
}

/// A DePaN light wallet: an identity and a list of full-node peers, no
/// local ledger. Matches the whitepaper's mobile wallet -- "de wallet
/// houdt alle transacties bij" is the full node's job; a light wallet
/// instead queries a full node for its current balance/nonce on demand,
/// and broadcasts payments to peers the same way [`crate::Node`] does
/// (minus the self-lock-on-own-ledger step, since there's no ledger here).
pub struct LightWallet {
    keypair: KeyPair,
    /// Payment keys this wallet holds for its address: the one in force, and
    /// one that waits to take effect. See `depan_core::paykey`.
    pay_keys: std::sync::Mutex<Vec<std::sync::Arc<KeyPair>>>,
    /// Which network this wallet signs for -- see [`ChainId`]. A payment
    /// signed here is not valid on any other DePaN network, even one where
    /// this same key holds a balance.
    chain_id: ChainId,
    peers: Vec<SocketAddr>,
    block_wait: Duration,
    block_poll: Duration,
}

impl LightWallet {
    pub fn new(keypair: KeyPair, chain_id: ChainId, peers: Vec<SocketAddr>) -> Self {
        LightWallet {
            keypair,
            pay_keys: std::sync::Mutex::new(Vec::new()),
            chain_id,
            peers,
            block_wait: BLOCK_WAIT,
            block_poll: BLOCK_POLL,
        }
    }

    /// Wait this long for a block instead of [`BLOCK_WAIT`], for tests. Shorter
    /// than a node holds a payment, [`PaymentResult::Dropped`] is not true.
    pub fn with_block_wait(mut self, wait: Duration, poll: Duration) -> Self {
        self.block_wait = wait;
        self.block_poll = poll;
        self
    }

    pub fn address(&self) -> Address {
        self.keypair.address()
    }

    /// Sign with these payment keys once one of them is in force for this
    /// wallet's address. See `depan_core::paykey`.
    pub fn with_pay_keys(self, keys: Vec<std::sync::Arc<KeyPair>>) -> Self {
        self.set_pay_keys(keys);
        self
    }

    /// [`Self::with_pay_keys`] on a wallet in use: a node reads its payment
    /// key files again as they change.
    pub fn set_pay_keys(&self, keys: Vec<std::sync::Arc<KeyPair>>) {
        *self.pay_keys.lock().unwrap_or_else(|poisoned| poisoned.into_inner()) = keys;
    }

    /// Whether the payment key rule is in force, and where this wallet's
    /// address stands with it, as the first peer that answers sees it. A peer
    /// that doesn't know the question counts as one on which it isn't.
    pub async fn fetch_pay_key(&self) -> Result<(bool, Option<PayKeyState>), NetworkError> {
        let address = self.address();
        let mut answered = false;
        for peer_addr in &self.peers {
            let attempt = async {
                let mut stream = TcpStream::connect(peer_addr).await?;
                write_message(&mut stream, &Request::GetPayKey(address)).await?;
                match read_message(&mut stream).await? {
                    Response::PayKey { in_force, state } => Ok((in_force, state)),
                    _ => Err(NetworkError::UnexpectedResponse),
                }
            };
            match timeout(VOTE_TIMEOUT, attempt).await {
                Ok(Ok(answer)) => return Ok(answer),
                Ok(Err(NetworkError::UnexpectedResponse | NetworkError::Wire(_) | NetworkError::Io(_))) => answered = true,
                _ => {}
            }
        }
        if answered {
            return Ok((false, None));
        }
        Err(NetworkError::NoPeerResponded)
    }

    /// The payment key that signs this wallet's payments now, if its address
    /// has one in force (`None`: the key from the words still pays). An error
    /// if it has one this wallet doesn't hold.
    fn signer(&self, state: Option<&PayKeyState>) -> Result<Option<std::sync::Arc<KeyPair>>, NetworkError> {
        let Some(key) = state.and_then(|state| state.key.as_ref()) else {
            return Ok(None);
        };
        let keys = self.pay_keys.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        match keys.iter().find(|pair| pair.public_key().to_bytes() == *key) {
            Some(pair) => Ok(Some(std::sync::Arc::clone(pair))),
            None => Err(NetworkError::Core(depan_core::CoreError::KeyReplaced { address: self.address() })),
        }
    }

    /// Ask, with this wallet's words, for `new_key` to become its payment key.
    /// It takes effect [`depan_core::KEY_WAIT_ROUNDS`] after a block carries it,
    /// unless the payment key in force turns it down first. Returns the
    /// request, and how many peers took it.
    pub async fn request_pay_key(&self, new_key: &KeyPair) -> Result<(KeyRequest, usize), NetworkError> {
        let (_, state) = self.fetch_pay_key().await?;
        let replaces = match state.as_ref().and_then(|state| state.key.as_ref()) {
            Some(key) => depan_core::paykey::key_hash(key),
            None => depan_core::paykey::key_hash(&self.keypair.public_key().to_bytes()),
        };
        let request = KeyRequest::sign(&self.keypair, self.chain_id, new_key.public_key(), replaces);
        let taken = self.submit_registration(Registration::KeyRequest(request.clone())).await;
        Ok((request, taken))
    }

    /// Turn down the request for a new payment key that waits, with the
    /// payment key in force, and move everything this address can spend to
    /// `move_to` if one is given. Returns how many peers took it, or `None` if
    /// no request waits.
    pub async fn reject_pay_key(&self, move_to: Option<Address>) -> Result<Option<usize>, NetworkError> {
        let (_, state) = self.fetch_pay_key().await?;
        let Some(pending) = state.as_ref().and_then(|state| state.request.as_ref()) else {
            return Ok(None);
        };
        let rejection = match self.signer(state.as_ref())? {
            Some(paying) => KeyRejection::sign(&paying, self.chain_id, self.address(), pending.id, move_to),
            None => KeyRejection::sign(&self.keypair, self.chain_id, self.address(), pending.id, move_to),
        };
        Ok(Some(self.submit_registration(Registration::KeyRejection(rejection)).await))
    }

    /// Hand a registration to every peer; returns how many took it.
    async fn submit_registration(&self, registration: Registration) -> usize {
        let mut asked = JoinSet::new();
        for &peer_addr in &self.peers {
            let registration = registration.clone();
            asked.spawn(async move {
                let attempt = async {
                    let mut stream = TcpStream::connect(peer_addr).await?;
                    write_message(&mut stream, &Request::ProposeRegistration(registration)).await?;
                    match read_message(&mut stream).await? {
                        Response::RegistrationAck { accepted } => Ok(accepted),
                        _ => Err(NetworkError::UnexpectedResponse),
                    }
                };
                matches!(timeout(VOTE_TIMEOUT, attempt).await, Ok(Ok(true)))
            });
        }
        let mut taken = 0;
        while let Some(answer) = asked.join_next().await {
            if answer.unwrap_or(false) {
                taken += 1;
            }
        }
        taken
    }

    /// Ask a full-node peer for this wallet's current `(balance, nonce)`.
    /// Tries peers in order and returns the first successful answer.
    pub async fn fetch_account(&self) -> Result<(u64, u64), NetworkError> {
        for &peer_addr in &self.peers {
            if let Ok(account) = Self::query_account(peer_addr, self.address()).await {
                return Ok(account);
            }
        }
        Err(NetworkError::NoPeerResponded)
    }

    async fn query_account(peer_addr: SocketAddr, address: Address) -> Result<(u64, u64), NetworkError> {
        let attempt = async {
            let mut stream = TcpStream::connect(peer_addr).await?;
            write_message(&mut stream, &Request::GetAccount(address)).await?;
            match read_message(&mut stream).await? {
                Response::Account { balance, nonce } => Ok((balance, nonce)),
                _ => Err(NetworkError::UnexpectedResponse),
            }
        };
        timeout(VOTE_TIMEOUT, attempt).await.map_err(|_| NetworkError::Timeout)?
    }

    /// What has been paid to this wallet since round `since_round`, with
    /// the reference each payment carried -- how a payee matches
    /// payments to the requests it issued. The second value is `false`
    /// if the answering node could not look back as far as asked, in
    /// which case this is the recent end of the range and not all of it.
    pub async fn fetch_payments(&self, since_round: u64) -> Result<(Vec<ReceivedPayment>, bool), NetworkError> {
        let address = self.address();
        for peer_addr in &self.peers {
            let attempt = async {
                let mut stream = TcpStream::connect(peer_addr).await?;
                write_message(&mut stream, &Request::GetPayments { address, since_round }).await?;
                match read_message(&mut stream).await? {
                    Response::Payments {
                        payments,
                        reached_since_round,
                    } => Ok((payments, reached_since_round)),
                    _ => Err(NetworkError::UnexpectedResponse),
                }
            };
            if let Ok(Ok(answer)) = timeout(VOTE_TIMEOUT, attempt).await {
                return Ok(answer);
            }
        }
        Err(NetworkError::Timeout)
    }

    /// What this wallet has paid since round `since_round`, with the same
    /// meaning for the second value as in [`Self::fetch_payments`]. Comes from
    /// the chain, so a wallet restored from its words has it too.
    pub async fn fetch_sent_payments(&self, since_round: u64) -> Result<(Vec<SentPayment>, bool), NetworkError> {
        let address = self.address();
        for peer_addr in &self.peers {
            let attempt = async {
                let mut stream = TcpStream::connect(peer_addr).await?;
                write_message(&mut stream, &Request::GetSentPayments { address, since_round }).await?;
                match read_message(&mut stream).await? {
                    Response::SentPayments {
                        payments,
                        reached_since_round,
                    } => Ok((payments, reached_since_round)),
                    _ => Err(NetworkError::UnexpectedResponse),
                }
            };
            if let Ok(Ok(answer)) = timeout(VOTE_TIMEOUT, attempt).await {
                return Ok(answer);
            }
        }
        Err(NetworkError::Timeout)
    }

    /// What this wallet's address earned without being paid: mining, fee shares
    /// and vesting, by the hour, from the hour that holds `since_round` onwards.
    /// The second value says whether that is all of it.
    pub async fn fetch_earnings(&self, since_round: u64) -> Result<(Vec<Earning>, bool), NetworkError> {
        let address = self.address();
        for peer_addr in &self.peers {
            let attempt = async {
                let mut stream = TcpStream::connect(peer_addr).await?;
                write_message(&mut stream, &Request::GetEarnings { address, since_round }).await?;
                match read_message(&mut stream).await? {
                    Response::Earnings {
                        earnings,
                        reached_since_round,
                    } => Ok((earnings, reached_since_round)),
                    _ => Err(NetworkError::UnexpectedResponse),
                }
            };
            if let Ok(Ok(answer)) = timeout(VOTE_TIMEOUT, attempt).await {
                return Ok(answer);
            }
        }
        Err(NetworkError::Timeout)
    }

    /// Build, sign, and broadcast a payment, without waiting to see what becomes
    /// of it. Fetches the current nonce from a peer first, since a light wallet
    /// has no local ledger to track its own nonce.
    pub async fn send(&self, to: Address, amount: u64) -> Result<ConsensusOutcome, NetworkError> {
        let (tx, _) = self.build_payment(to, amount, PaymentReference::NONE).await?;
        Ok(self.submit_transaction(tx).await)
    }

    /// Make a payment and wait to see whether it ends up in a block, for at
    /// most [`BLOCK_WAIT`]. `reference` is the token a payee handed out with a
    /// payment request, if this settles one. See [`PaymentReference`].
    ///
    /// The vote doesn't decide the result. One node refusing while another holds
    /// the payment is a rejection by the vote's rule, but the one holding it can
    /// still put it in a block, so only a no from everyone ends the wait early.
    pub async fn pay(&self, to: Address, amount: u64, reference: PaymentReference) -> Result<PaymentResult, NetworkError> {
        let (tx, nonce) = self.build_payment(to, amount, reference).await?;
        Ok(self.pay_prepared(tx, nonce).await)
    }

    /// Build and sign a payment without sending it, with the nonce it carries:
    /// for a caller that has to write it down first (see
    /// [`crate::paygate::Ticket::signed`]) and then hands it to
    /// [`Self::pay_prepared`].
    pub async fn prepare_payment(
        &self,
        to: Address,
        amount: u64,
        reference: PaymentReference,
    ) -> Result<(Transaction, u64), NetworkError> {
        self.build_payment(to, amount, reference).await
    }

    /// The second half of [`Self::pay`]: send a payment from
    /// [`Self::prepare_payment`] and wait for a block.
    pub async fn pay_prepared(&self, tx: Transaction, nonce: u64) -> PaymentResult {
        match self.submit_transaction(tx).await {
            ConsensusOutcome::Rejected { approvals: 0, responded } if responded == self.peers.len() => {
                PaymentResult::Refused
            }
            _ => self.wait_for_block(nonce).await,
        }
    }

    /// An account's nonce only moves when a block carries its payment; holding
    /// one doesn't touch it. So a nonce past the payment's means the block is
    /// there. Every peer is asked, because one that is behind would otherwise
    /// make a payment that went through look lost.
    async fn wait_for_block(&self, nonce: u64) -> PaymentResult {
        let deadline = Instant::now() + self.block_wait;
        loop {
            let highest = self.highest_nonce().await;
            if highest.is_some_and(|seen| seen > nonce) {
                return PaymentResult::InBlock;
            }
            let now = Instant::now();
            if now >= deadline {
                return match highest {
                    Some(_) => PaymentResult::Dropped,
                    None => PaymentResult::Unknown,
                };
            }
            sleep(self.block_poll.min(deadline - now)).await;
        }
    }

    /// The highest nonce any peer reports for this wallet, or `None` if no peer
    /// answered.
    async fn highest_nonce(&self) -> Option<u64> {
        let address = self.address();
        let mut asked = JoinSet::new();
        for &peer_addr in &self.peers {
            asked.spawn(Self::query_account(peer_addr, address));
        }
        let mut highest = None;
        while let Some(answer) = asked.join_next().await {
            if let Ok(Ok((_, nonce))) = answer {
                highest = highest.max(Some(nonce));
            }
        }
        highest
    }

    async fn build_payment(
        &self,
        to: Address,
        amount: u64,
        reference: PaymentReference,
    ) -> Result<(Transaction, u64), NetworkError> {
        let (_, nonce) = self.fetch_account().await?;
        // Asked every time, also by a wallet that holds no payment key: the
        // words of an address with one no longer pay, and a forgotten old
        // node should say so rather than see every node refuse without a word.
        let (_, state) = self.fetch_pay_key().await?;
        let tx = match self.signer(state.as_ref())? {
            Some(paying) => Transaction::new_signed_as(&paying, self.address(), self.chain_id, nonce, to, amount, now_unix(), reference)?,
            None => Transaction::new_signed_with_reference(&self.keypair, self.chain_id, nonce, to, amount, now_unix(), reference)?,
        };
        Ok((tx, nonce))
    }

    /// Broadcast an already-built transaction to every known peer and
    /// tally votes -- same rule as [`crate::Node::submit_transaction`].
    ///
    /// One round trip and nothing to follow up: what a validator earns
    /// for its work is settled when the block carrying this transaction
    /// is certified, not here. This used to also collect fee
    /// attestations and forward them to every peer, and had to await
    /// those forwards because a one-shot CLI process would otherwise
    /// exit and drop them mid-flight.
    pub async fn submit_transaction(&self, tx: Transaction) -> ConsensusOutcome {
        broadcast_and_tally(&self.peers, &Request::ProposeTransaction(tx)).await
    }
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock is set before 1970")
        .as_secs()
}
