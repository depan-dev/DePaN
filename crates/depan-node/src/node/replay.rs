//! Replaying committed blocks outside a running node.
//!
//! What a block does to balances is not written in the block: fee shares,
//! mining, vesting, the airdrop and the sweep of inactive addresses all
//! follow from the rules, applied to the state the chain had reached. A
//! program that wants every balance -- the explorer -- therefore has to
//! apply the blocks the way a node does, and the only way to be sure it
//! does is to run the very same code. [`Replayer`] is that code, the
//! node's own [`Node::commit_block_locally`], with no network, no disk
//! and no mempool around it.
//!
//! A replayer trusts the blocks it is given: it does not check their
//! signatures or certificates. It is meant to be fed by one node its
//! owner trusts, which checked all of that before committing them.
//!
//! One thing a node knows that no block says: which validators it caught
//! misbehaving (see [`depan_core::Fault`]), which is never put on the
//! chain. A replayer starts with nobody excluded, so on a network where a
//! validator was excluded its figures can differ from a node's. The
//! explorer compares its balances with the node's for that reason.

use serde::{Deserialize, Serialize};

use super::*;
use crate::storage::LedgerSnapshot;
use depan_core::AccountRecord;

/// What one block did to balances, as [`Replayer::apply`] reports it.
#[derive(Debug, Clone)]
pub enum ReplayEffect {
    /// A payment carried by the block, in block order. `committed` is
    /// false for one the ledger refused: it is on the chain, but moved
    /// nothing and paid no fee.
    Payment { tx: Transaction, committed: bool },
    /// Coins created for `address`.
    Credit { address: Address, amount: u64, kind: CreditKind },
    /// An address inactive for fifty years: its balance went back to mining.
    Swept { address: Address, amount: u64 },
    /// Everything `from` could spend, moved to `to` by its payment key as it
    /// turned down a request for a new one: see `depan_core::paykey`.
    Moved { from: Address, to: Address, amount: u64 },
}

/// Where created coins came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CreditKind {
    /// What the founder and the genesis participants hold from the start.
    Genesis,
    Mining,
    Fees,
    Vesting,
    Airdrop,
}

impl CreditKind {
    /// A short lowercase name, stable enough to store.
    pub fn name(self) -> &'static str {
        match self {
            CreditKind::Genesis => "genesis",
            CreditKind::Mining => "mining",
            CreditKind::Fees => "fees",
            CreditKind::Vesting => "vesting",
            CreditKind::Airdrop => "airdrop",
        }
    }
}

impl From<EarningKind> for CreditKind {
    fn from(kind: EarningKind) -> Self {
        match kind {
            EarningKind::Mining => CreditKind::Mining,
            EarningKind::Fees => CreditKind::Fees,
            EarningKind::Vesting => CreditKind::Vesting,
            EarningKind::Airdrop => CreditKind::Airdrop,
        }
    }
}

/// Everything a [`Replayer`] needs to carry on later without replaying
/// what it already did, except the last few blocks themselves, which the
/// caller hands back to [`Replayer::resume`]. The same state a node writes
/// to `ledger.json`.
#[derive(Clone, Serialize, Deserialize)]
pub struct ReplayCheckpoint {
    snapshot: LedgerSnapshot,
    /// The senders' public keys, in hex. They are part of the state root,
    /// which votes vouch for, and the blocks
    /// that carried them are not handed back to [`Replayer::resume`].
    #[serde(default)]
    keys: Vec<(Address, String)>,
}

impl ReplayCheckpoint {
    /// How many blocks it accounts for.
    pub fn height(&self) -> u64 {
        self.snapshot.height as u64
    }

    /// The hash of the last block it accounts for.
    pub fn tip(&self) -> Option<Hash256> {
        self.snapshot.tip
    }

    pub fn to_json(&self) -> Result<String, String> {
        serde_json::to_string(self).map_err(|e| e.to_string())
    }

    pub fn from_json(text: &str) -> Result<Self, String> {
        serde_json::from_str(text).map_err(|e| e.to_string())
    }
}

/// How many of the most recent blocks [`Replayer::resume`] wants back.
pub const REPLAY_TAIL_BLOCKS: usize = CHAIN_TAIL_BLOCKS;

/// Applies committed blocks, in order, the way a node does. See the module
/// documentation.
pub struct Replayer {
    state: NodeState,
}

impl Replayer {
    fn empty_state(registry: NetworkRegistry, founder: Option<Address>, genesis_time: u64) -> NodeState {
        NodeState {
            ledger: Ledger::new(),
            pending: HashMap::new(),
            registry,
            pending_registrations: HashMap::new(),
            committee: None,
            reporters: None,
            next_committee: None,
            root_cache: None,
            roots: Vec::new(),
            keeps_roots: true,
            keeps_whole_chain: false,
            storage_proofs: BTreeMap::new(),
            challenged: BTreeMap::new(),
            stands: BTreeMap::new(),
            my_votes: BTreeMap::new(),
            root_mismatches: 0,
            heartbeats: HashMap::new(),
            last_heartbeat_period: None,
            last_join_period: None,
            pool_requests: HashMap::new(),
            chain: Vec::new(),
            committed: 0,
            founder,
            genesis_time,
            reputation: ValidatorReputation::new(),
            uptime_scores: HashMap::new(),
            proposers: ProposerBook::default(),
            undo: Vec::new(),
            candidates: HashMap::new(),
            votes: VoteRecord::default(),
            snapshot_height: 0,
            db: None,
            earnings: EarningsBook::from_next_block(),
        }
    }

    /// Start before the first block, from what a node of this network is
    /// configured with -- the same values `depan-node run` reads from
    /// `network.json` and passes to [`Node::load_with_registry`]. With a
    /// `genesis`, the founder and the participants are credited what they
    /// hold from the start, as [`Node::apply_genesis_if_needed`] does;
    /// those credits are returned.
    pub fn new(
        validators: &[(Address, PublicKey)],
        registry: NetworkRegistry,
        founder: Option<Address>,
        genesis: Option<&GenesisConfig>,
        genesis_time: u64,
    ) -> (Self, Vec<ReplayEffect>) {
        let mut state = Self::empty_state(registry.with_genesis_members(validators), founder, genesis_time);
        let mut effects = Vec::new();
        if let Some(genesis) = genesis {
            for address in founder.into_iter().chain(genesis.genesis_participants.iter().copied()) {
                if state.ledger.credit(address, GENESIS_START_ALLOCATION).is_ok() {
                    effects.push(ReplayEffect::Credit {
                        address,
                        amount: GENESIS_START_ALLOCATION,
                        kind: CreditKind::Genesis,
                    });
                }
            }
        }
        (Replayer { state }, effects)
    }

    /// Carry on from a checkpoint. `tail` is the last blocks it accounts
    /// for, oldest first -- [`REPLAY_TAIL_BLOCKS`] of them, or all of them
    /// on a shorter chain -- since applying the next block looks back at
    /// them. The last one has to be the checkpoint's tip.
    pub fn resume(checkpoint: ReplayCheckpoint, founder: Option<Address>, genesis_time: u64, tail: Vec<Block>) -> Result<Self, String> {
        let s = checkpoint.snapshot;
        let wanted = s.height.min(CHAIN_TAIL_BLOCKS);
        if tail.len() != wanted {
            return Err(format!("{} recent block(s) are needed to resume, {} given", wanted, tail.len()));
        }
        if tail.last().map(Block::hash) != s.tip {
            return Err("the blocks given do not end at the checkpoint's last block".into());
        }
        let mut state = Self::empty_state(s.registry.clone(), founder, genesis_time);
        state.ledger = Ledger::from_accounts(&s.accounts);
        for (address, key) in &checkpoint.keys {
            let key = hex::decode(key).map_err(|_| format!("the saved key of {address} is not hex"))?;
            state.ledger.register_key(*address, key);
        }
        state.uptime_scores = s.uptime_scores.iter().copied().collect();
        state.proposers = ProposerBook::from_record(&s.proposers);
        state.committee = s.committee.as_ref().map(Committee::from_record);
        state.reporters = s.reporters.as_ref().map(Committee::from_record);
        state.next_committee = s.next_committee.as_ref().map(Committee::from_record);
        state.committed = s.height;
        state.chain = tail;
        Ok(Replayer { state })
    }

    /// The fingerprint of the state replayed so far, which should be the
    /// node's at the same height: see [`Node::state_fingerprint`].
    pub fn state_fingerprint(&mut self) -> StateFingerprint {
        Node::fingerprint(&mut self.state)
    }

    /// How many blocks have been applied.
    pub fn height(&self) -> u64 {
        self.state.committed as u64
    }

    /// The hash of the last block applied.
    pub fn tip(&self) -> Option<Hash256> {
        self.state.chain.last().map(Block::hash)
    }

    /// Apply the next block, and say what it did. Refused, changing
    /// nothing, when it does not build on the last one.
    pub fn apply(&mut self, block: Block) -> Result<Vec<ReplayEffect>, String> {
        if let Some(tip) = self.state.chain.last() {
            if Hash256::from_bytes(block.header.parent_hash) != tip.hash() {
                return Err(format!(
                    "block {} (round {}) does not build on the block before it",
                    self.state.committed, block.header.height
                ));
            }
        }
        Node::commit_block_locally(&mut self.state, &block);
        // Nothing is ever rolled back here: the undo record is only read.
        let undo = self.state.undo.pop();
        self.state.undo.clear();

        let mut committed = HashSet::new();
        let mut others = Vec::new();
        for effect in undo.map(|undo| undo.effects).unwrap_or_default() {
            match effect {
                LedgerEffect::Committed(tx) => {
                    committed.insert(tx.hash());
                }
                LedgerEffect::Credited(address, amount, kind, _) => others.push(ReplayEffect::Credit {
                    address,
                    amount,
                    kind: kind.into(),
                }),
                LedgerEffect::Swept(swept) => others.push(ReplayEffect::Swept {
                    address: swept.address,
                    amount: swept.state.balance,
                }),
                LedgerEffect::Moved { from, to, amount } => others.push(ReplayEffect::Moved { from, to, amount }),
                LedgerEffect::Touched(..) => {}
            }
        }
        let mut effects: Vec<ReplayEffect> = block
            .transactions
            .iter()
            .map(|tx| ReplayEffect::Payment {
                committed: committed.contains(&tx.hash()),
                tx: tx.clone(),
            })
            .collect();
        effects.extend(others);
        // Nothing to pay out from here, and it would only grow.
        self.state.earnings = EarningsBook::from_next_block();
        self.state.push_block(block);
        Ok(effects)
    }

    /// Balance, nonce and last active round of one address.
    pub fn account(&self, address: &Address) -> AccountRecord {
        let state = self.state.ledger.account(address);
        AccountRecord {
            address: *address,
            balance: state.balance,
            nonce: state.nonce,
            last_active: state.last_active,
        }
    }

    /// Every account the ledger holds, sorted by address.
    pub fn accounts(&self) -> Vec<AccountRecord> {
        self.state.ledger.accounts_snapshot()
    }

    /// What it takes to [`Self::resume`] from here.
    pub fn checkpoint(&self) -> ReplayCheckpoint {
        let state = &self.state;
        ReplayCheckpoint {
            snapshot: LedgerSnapshot {
                height: state.committed,
                tip: state.chain.last().map(Block::hash),
                accounts: state.ledger.accounts_snapshot(),
                uptime_scores: {
                    let mut scores: Vec<(Address, f64)> = state.uptime_scores.iter().map(|(a, s)| (*a, *s)).collect();
                    scores.sort_unstable_by_key(|(address, _)| *address);
                    scores
                },
                registry: state.registry.clone(),
                committee: state.committee.as_ref().map(Committee::to_record),
                reporters: state.reporters.as_ref().map(Committee::to_record),
                next_committee: state.next_committee.as_ref().map(Committee::to_record),
                proposers: state.proposers.to_record(),
            },
            keys: state.ledger.keys_in_memory().into_iter().map(|(address, key)| (address, hex::encode(key))).collect(),
        }
    }
}
