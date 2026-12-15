//! Runnable CLI for DePaN. Three subcommands:
//!
//! - `keygen` generates a wallet (BIP39 mnemonic) and prints the address +
//!   public key to add to a shared `network.json`.
//! - `run` starts a full node (listener + sync + block-round scheduler)
//!   using an existing wallet and network config, then drops into an
//!   interactive REPL for testing payments by hand across multiple
//!   terminals/machines.
//! - `wallet` is a light wallet: query a balance or send a payment by
//!   querying full nodes listed in `network.json`, without running a node
//!   or keeping a ledger of its own.
//!
//! See `crates/depan-node/README.md` for a walkthrough.

use std::collections::HashSet;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{bail, Context, Result};
use clap::{Parser, Subcommand};
use depan_core::{ChainId, NetworkRegistry, PaymentReference};
use depan_crypto::{generate_mnemonic, keypair_from_mnemonic, parse_mnemonic, Address, PublicKey};
use depan_node::devices::DeviceBook;
use depan_node::endpoint::{is_private, Endpoint};
use depan_node::remote::Remote;
use depan_node::{amount, wallet_store, MAX_REORG_DEPTH, OpenRequest, ReceivedPayment, RequestBook, Settlement, SettlementState, LightWallet, Node, PaymentResult, SentPayment};
use serde::Deserialize;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::net::TcpListener;

#[derive(Parser)]
#[command(name = "depan-node", version, about = "DePaN full node")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Generate a new wallet, encrypted under a passphrase, and print its
    /// address + public key.
    Keygen {
        #[arg(long, default_value = "wallet.txt")]
        wallet: PathBuf,
        /// Read the passphrase as one line of standard input, for a program
        /// that starts this one and has asked the person itself.
        #[arg(long)]
        passphrase_stdin: bool,
        /// Print the result as one JSON object -- address, public key and the
        /// 24 words -- for a program to read, instead of for a person.
        #[arg(long)]
        json: bool,
    },
    /// Restore a wallet from its 24 words into a new encrypted file.
    ///
    /// The words are asked for without echo, or with `--passphrase-stdin`
    /// read from standard input: the passphrase on the first line, the
    /// words on the second.
    Restore {
        #[arg(long, default_value = "wallet.txt")]
        wallet: PathBuf,
        #[arg(long)]
        passphrase_stdin: bool,
        /// Print the address as JSON, for a program to read.
        #[arg(long)]
        json: bool,
    },
    /// Check a passphrase against a wallet file, and print its address if
    /// it opens. Nothing is started and nothing is asked of the network:
    /// for the desktop app, to let someone back in after it locked itself
    /// while the node kept running. Exits with an error if it does not open.
    Check {
        #[arg(long, default_value = "wallet.txt")]
        wallet: PathBuf,
        #[arg(long)]
        passphrase_stdin: bool,
        /// Print the address as JSON, for a program to read.
        #[arg(long)]
        json: bool,
    },
    /// Encrypt an older plain-text wallet file in place. Its address is
    /// unchanged; only the file is locked.
    Encrypt {
        #[arg(long, default_value = "wallet.txt")]
        wallet: PathBuf,
    },
    /// Start a full node using an existing wallet and network config.
    Run {
        #[arg(long, default_value = "wallet.txt")]
        wallet: PathBuf,
        #[arg(long, default_value = "network.json")]
        config: PathBuf,
        /// Directory to persist chain/ledger state in, so it survives a
        /// restart. Defaults to "<wallet file stem>.data" next to the
        /// wallet, so multiple nodes sharing a working directory (e.g. a
        /// local test) don't collide.
        #[arg(long)]
        data_dir: Option<PathBuf>,
        /// Where to listen, for a node that isn't one of the validators in
        /// the config (those listen on the address listed there).
        #[arg(long)]
        listen: Option<SocketAddr>,
        /// Where to listen unless the config lists this node: then the port
        /// listed there wins. For a program that starts nodes without knowing
        /// their address before the wallet is open -- the desktop app, which
        /// may be handed a starting member's words. A listed node that
        /// listened elsewhere would publish one port and listen on another.
        #[arg(long, value_name = "ADDRESS:PORT", conflicts_with = "listen")]
        default_listen: Option<SocketAddr>,
        /// The address others can reach this node at, when that is not the
        /// one it listens on: behind a router, or in a container. For example
        /// `--listen 0.0.0.0:7100 --public 203.0.113.7:7100`, with that port
        /// forwarded to this machine.
        ///
        /// `--public auto` is for a connection whose address the provider
        /// changes now and then: the node asks its peers where they see it
        /// come from, every round, and moves along when that changes. The
        /// port is the one it listens on, so forward that same port.
        #[arg(long, value_parser = parse_public)]
        public: Option<Public>,
        /// `on`: ask the router to open the port by itself (UPnP or
        /// NAT-PMP), so nobody has to forward it by hand. With
        /// `--default-listen` and `--public auto` the node also moves to the
        /// next free port when its port is taken -- by a second node on
        /// this machine, or by another machine behind the same router --
        /// and keeps that port for its next start. What the router said is
        /// in the API's `/api/node`, as `port_map`. Off unless given.
        #[arg(long, value_name = "on|off", default_value = "off", value_parser = ["on", "off"])]
        port_map: String,
        /// How much history to keep on disk, as a span of time:
        /// `12h`, `7d`, `6w`, `5y`. Anything older is deleted once a
        /// ledger snapshot accounts for it, which bounds the data
        /// directory instead of letting it grow with the chain.
        /// Defaults to `3d`.
        ///
        /// Pass `all` for an archive node, which keeps everything: a
        /// network wants at least one, because a newcomer syncing from
        /// the beginning can only get the early blocks from a node that
        /// still has them.
        ///
        /// At the very busiest -- a full block every round -- a day
        /// costs about 5.4 GB, so `3d` is around 17 GB and `5y` around
        /// 10 TB. A quieter chain costs proportionally less, and the
        /// window still means what it says, because it is measured in
        /// rounds rather than in blocks.
        #[arg(long, value_name = "SPAN")]
        retention: Option<String>,
        /// Serve the local JSON API on this loopback port: the wallet of
        /// this node's own address, and the node's status, peers, list of
        /// nodes and pools, and standing as a pool. What the desktop app and
        /// the browser wallet page talk to. A fresh token is written to
        /// `api.token` in the data directory at every start.
        #[arg(long, value_name = "PORT")]
        api: Option<u16>,
        /// Serve a public, read-only summary of the chain on this address:
        /// when it started, how much has been mined and is in circulation,
        /// how many nodes and pools are on the list. No address and no
        /// balance: for a website to show. `GET /chain` answers with JSON,
        /// see `depan_node::stats`. Off unless given.
        #[arg(long, value_name = "ADDRESS:PORT")]
        stats: Option<SocketAddr>,
        /// How much memory the ledger database may use as its cache, in MB.
        /// Balances and keys live on disk (`state.redb` in the data
        /// directory); this is what is kept of them in memory to read them
        /// fast. More helps on a big chain, never needed for a small one.
        #[arg(long, value_name = "MB", default_value_t = depan_node::DEFAULT_CACHE_MB)]
        cache_mb: usize,
        /// Read the wallet's passphrase as the first line of standard input,
        /// for a program that starts this node and has asked the person
        /// itself.
        #[arg(long)]
        passphrase_stdin: bool,
    },
    /// Start a new chain from a network.json: set its chain_id to the one
    /// derived from its genesis (see `depan_core::ChainId::from_genesis`),
    /// which binds every signature on it to that genesis. Run once, on the
    /// file all starting members will use; changing the genesis afterwards
    /// makes nodes refuse the file, and deriving again makes another chain.
    InitNetwork {
        #[arg(long, default_value = "network.json")]
        config: PathBuf,
    },
    /// Show which chain a network.json describes: its id and genesis hash.
    NetworkId {
        #[arg(long, default_value = "network.json")]
        config: PathBuf,
    },
    /// Check whether the router opens a port by itself (UPnP or NAT-PMP),
    /// the way `run --port-map on` asks it to. Opens the port, says how it
    /// went, and closes it again unless `--keep` is given.
    OpenPort {
        #[arg(long, default_value_t = 7100)]
        port: u16,
        /// Leave the port open (until the router's lease runs out).
        #[arg(long)]
        keep: bool,
    },
    /// Light wallet: query balance or send a payment without running a
    /// full node -- queries the full nodes listed in the network config.
    Wallet {
        #[arg(long, default_value = "wallet.txt")]
        wallet: PathBuf,
        #[arg(long, default_value = "network.json")]
        config: PathBuf,
        #[command(subcommand)]
        action: WalletAction,
    },
    /// Release keys and update proposals: see `docs/update-ontwerp.md`. A
    /// release key is a wallet file (`keygen`) that never holds coins.
    Release {
        #[command(subcommand)]
        action: ReleaseAction,
    },
    /// Vote on an update proposal, for the node with this data directory:
    /// `voor` or `tegen`. Only for an update this version carries: install
    /// first, then vote. A running node picks it up within five minutes; in
    /// its own window, `vote <id> voor` does the same.
    Vote {
        #[arg(long)]
        data_dir: PathBuf,
        id: u32,
        choice: String,
    },
    /// Let phones in (`on`), keep them out (`off`), or show which (`status`).
    /// Works on a running node, without a restart. Off until turned on.
    Remote {
        #[arg(long, default_value = "wallet.txt", global = true)]
        wallet: PathBuf,
        #[command(subcommand)]
        action: RemoteAction,
    },
    /// Pair a phone: shows a QR code for the DePaN app, valid for five
    /// minutes and for one phone. The node must be running, with phones on.
    Pair {
        #[arg(long, default_value = "wallet.txt")]
        wallet: PathBuf,
        /// Where the phone reaches this node, `host:port`, when that is not
        /// what the node knows itself as: a DuckDNS name, say.
        #[arg(long, value_name = "HOST:PORT")]
        node: Option<String>,
        /// Pair without asking here first. The code alone then decides.
        #[arg(long)]
        no_confirm: bool,
    },
    /// The phones paired with this wallet: list them, revoke one, change
    /// what one may do, and 2FA for raising limits.
    Devices {
        #[arg(long, default_value = "wallet.txt", global = true)]
        wallet: PathBuf,
        #[command(subcommand)]
        action: Option<DevicesAction>,
    },
}

#[derive(Subcommand)]
enum RemoteAction {
    On,
    Off,
    Status,
}

#[derive(Subcommand)]
enum DevicesAction {
    /// List the paired phones (the default).
    List,
    /// Unpair a phone: it can do nothing from its next request on.
    Revoke { id: String },
    /// Set a phone's daily limit, in DePaN.
    Limit { id: String, amount: String },
    /// What a phone may do: `view` or `pay`.
    Rights { id: String, rights: String },
    /// The daily limit new phones get, in DePaN.
    DefaultLimit { amount: String },
    /// Let a phone in again after too many wrong PINs.
    Unlock { id: String },
    /// 2FA (an authenticator app's six digits) for paying over the daily
    /// limit and raising a limit from the phone: `on` or `off`.
    TwoFactor { state: String },
}

#[derive(Subcommand)]
enum ReleaseAction {
    /// Show a release key's public key, for `release_keys` in network.json.
    Key {
        #[arg(long)]
        key: PathBuf,
    },
    /// Sign an update proposal (JSON) with a release key, in place.
    Sign {
        #[arg(long)]
        key: PathBuf,
        #[arg(long, default_value = "network.json")]
        config: PathBuf,
        proposal: PathBuf,
    },
    /// Sign the withdrawal of proposal `id` with a release key, adding to
    /// `file` (made if it isn't there).
    Withdraw {
        #[arg(long)]
        key: PathBuf,
        #[arg(long, default_value = "network.json")]
        config: PathBuf,
        id: u32,
        file: PathBuf,
    },
    /// Hand a signed proposal or withdrawal to the nodes in network.json.
    Submit {
        #[arg(long, default_value = "network.json")]
        config: PathBuf,
        file: PathBuf,
    },
}

#[derive(Subcommand)]
enum WalletAction {
    /// Show this wallet's current balance + nonce.
    Balance,
    /// Sign and broadcast a payment.
    Send {
        address: String,
        amount: String,
        /// The payment reference the payee gave out with its request,
        /// as 64 hex characters -- see `wallet request`. Left out for an
        /// ordinary payment that answers no request.
        #[arg(long, value_name = "HEX")]
        reference: Option<String>,
    },
    /// Generate a payment request: a fresh, unique reference token to
    /// hand to whoever is paying, together with this wallet's address.
    ///
    /// This is what a webshop or an app does at checkout. The token is
    /// 32 random bytes and means nothing by itself -- the payee keeps
    /// its own mapping from token to order, and the chain only ever sees
    /// the token. Issue one per request and never reuse one, or two
    /// orders will look like the same payment.
    Request {
        /// What the request is for, in whole coins. Recorded alongside
        /// the token so `payments` can check what arrives against it.
        /// Nothing on the network enforces it -- the payer is the one
        /// who signs the amount -- which is exactly why the payee has
        /// to check.
        amount: Option<String>,
        /// Whatever you want to recognise this request by later: an
        /// order number, a customer, a date. Kept on this machine and
        /// never sent anywhere.
        #[arg(long, default_value = "")]
        note: String,
    },
    /// List payments received by this wallet, with the reference each
    /// one carried, and check them against the requests this wallet
    /// issued.
    Payments {
        /// Look back this many rounds from now. A payee polling for what
        /// has just arrived wants a small number; a node answers at most
        /// 256 blocks' worth and says when it stopped early.
        #[arg(long, default_value = "60")]
        rounds: u64,
    },
    /// List payments this wallet has made. Only what a block carried: a
    /// payment that never reached one is not on the chain.
    Sent {
        /// Look back this many rounds from now. A node answers at most 256
        /// blocks' worth and says when it stopped early.
        #[arg(long, default_value = "60")]
        rounds: u64,
    },
    /// What this address earned without being paid, by the hour: mining, its
    /// share of fees, and the founder's vesting.
    Earned {
        /// Look back this many rounds from now.
        #[arg(long, default_value = "1440")]
        rounds: u64,
    },
    /// Watch for payments as they arrive, printing each one as it lands
    /// and whether it settles an outstanding request.
    ///
    /// What a mobile app would show as a notification. It polls, since
    /// a light wallet keeps no connection open and a node pushes
    /// nothing at it.
    Watch {
        /// How long between polls, in seconds. A block is a round
        /// long, so there is nothing to gain from going much below it.
        #[arg(long, default_value = "15")]
        every: u64,
        /// Look back this many rounds on the first poll, so payments
        /// that arrived just before watching started are not missed.
        #[arg(long, default_value = "10")]
        rounds: u64,
    },
    /// Forget a request -- paid, cancelled, or abandoned.
    Forget { reference: String },
    /// This address's payment key: which key pays, and requests for a new
    /// one. Once an address has one, only it pays and the 24 words can only
    /// ask for a new one, which takes effect 72 hours later.
    #[command(subcommand)]
    Paykey(PayKeyAction),
}

#[derive(Subcommand)]
enum PayKeyAction {
    /// What the chain says about this address's payment key.
    Status,
    /// Ask, with the words, for a new payment key, kept beside the wallet
    /// file. What to do from a new machine, or after losing the node that
    /// held the old one.
    Request,
    /// Turn down the request that waits, with the payment key in force.
    Reject {
        /// Move everything this address can spend here at the same time, so
        /// whoever has the words is left with an empty address.
        #[arg(long, value_name = "ADDRESS")]
        move_to: Option<String>,
    },
}

#[derive(Deserialize)]
struct NetworkConfig {
    /// Which DePaN network this config describes (see
    /// `depan_core::ChainId`). Deliberately required rather than
    /// defaulting: everything a node signs is bound to it, so a config
    /// that quietly fell back to some default would put a testnet and
    /// mainnet in the same replay domain -- exactly what it exists to
    /// prevent.
    chain_id: ChainId,
    genesis_time: u64,
    validators: Vec<ValidatorConfig>,
    /// Optional -- a network can run without ever configuring genesis
    /// allocation (e.g. a quick local test where everyone just uses
    /// `credit` in the REPL instead).
    genesis: Option<GenesisSection>,
    /// The first pool of the list of nodes and pools. Without one, nobody can
    /// join and the validators above stay the whole committee.
    genesis_pool: Option<GenesisPoolConfig>,
    /// How many rounds a new node waits before it can be drawn for the
    /// committee. 90 days if left out, and only worth shortening on a test
    /// network. Every node of a network has to use the same value.
    committee_waiting_rounds: Option<u64>,
    /// What a node needs to stand as a pool: days on the list as a node, and
    /// hours in a row with every heartbeat, for others and for a genesis
    /// address. 60 days, 7 days and a day if left out, and only worth changing
    /// on a test network. Every node of a network has to use the same values.
    pool_candidates: Option<depan_core::PoolCandidateRules>,
    /// The public keys (hex) that sign update proposals, two of the three
    /// needed: see `docs/update-ontwerp.md` §3.
    #[serde(default)]
    release_keys: Vec<String>,
    /// The id and genesis hash, as `load_config` checked them.
    #[serde(skip)]
    chain: Option<depan_node::network_file::ChainIdentity>,
}

#[derive(Deserialize)]
struct GenesisPoolConfig {
    public_key: String,
    /// URL or address, with its own host: see `depan_core::endpoint_host`.
    endpoint: String,
}

#[derive(Deserialize)]
struct ValidatorConfig {
    name: String,
    /// Where to find this starting member when a node starts: `ip:port`, or
    /// `host:port` for one whose address changes, such as a dynamic DNS name.
    /// Who it is is `address` and `public_key`; this only says where to knock.
    #[serde(deserialize_with = "deserialize_endpoint")]
    socket_addr: Endpoint,
    address: String,
    public_key: String,
}

fn deserialize_endpoint<'de, D: serde::Deserializer<'de>>(deserializer: D) -> std::result::Result<Endpoint, D::Error> {
    let text = String::deserialize(deserializer)?;
    Endpoint::parse(&text).map_err(serde::de::Error::custom)
}

/// What `--public` says: a fixed address, or `auto`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Public {
    Fixed(SocketAddr),
    Auto,
}

fn parse_public(text: &str) -> std::result::Result<Public, String> {
    if text.eq_ignore_ascii_case("auto") {
        return Ok(Public::Auto);
    }
    text.parse().map(Public::Fixed).map_err(|_| format!("'{text}' is neither ip:port nor auto"))
}

/// Where `run` was told to listen.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Listen {
    /// `--listen`: here, whatever the config says.
    Here(SocketAddr),
    /// `--default-listen`: here, unless the config lists this node.
    UnlessListed(SocketAddr),
    /// Neither: where the config lists this node.
    AsListed,
}

impl Listen {
    /// The explicit address to listen on, given whether the config lists this node.
    fn resolve(self, listed: bool) -> Option<SocketAddr> {
        match self {
            Listen::Here(addr) => Some(addr),
            Listen::UnlessListed(addr) if !listed => Some(addr),
            Listen::UnlessListed(_) | Listen::AsListed => None,
        }
    }
}

/// How a node arrives at the address it gives others.
#[derive(Debug, Clone, PartialEq, Eq)]
enum PublicAddr {
    Fixed(SocketAddr),
    /// Found by asking peers, at this port. `start_from` is a first guess
    /// until they answer: the address this node's own host name points at.
    Auto { port: u16, start_from: Option<Endpoint> },
}

#[derive(Deserialize)]
struct GenesisSection {
    /// Receives the founder's 60,000,000-coin allocation: 1,000,000 at the
    /// start, then 7,000 with every paid hour (see
    /// `depan_core::founder_unlocked_after`).
    founder: String,
    /// Exactly 5 addresses of 24,000,000 coins each: 1,000,000 at the start,
    /// then 2,750 with every paid hour (see `depan_core::participant_unlocked_after`).
    genesis_participants: Vec<String>,
}

fn main() -> Result<()> {
    // On a thread of its own: `run_node` is a large future in a debug build,
    // too large for the 1 MB a main thread gets on Windows.
    std::thread::Builder::new()
        .stack_size(16 * 1024 * 1024)
        .spawn(|| tokio::runtime::Builder::new_multi_thread().enable_all().build()?.block_on(run()))?
        .join()
        .map_err(|_| anyhow::anyhow!("the main thread panicked"))?
}

async fn run() -> Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Command::Keygen { wallet, passphrase_stdin, json } => {
            if passphrase_stdin {
                wallet_store::read_passphrase_from_stdin();
            }
            if json { run_keygen_json(&wallet) } else { run_keygen(&wallet) }
        }
        Command::Restore { wallet, passphrase_stdin, json } => {
            if passphrase_stdin {
                wallet_store::read_passphrase_from_stdin();
            }
            run_restore(&wallet, passphrase_stdin, json)
        }
        Command::Check { wallet, passphrase_stdin, json } => {
            if passphrase_stdin {
                wallet_store::read_passphrase_from_stdin();
            }
            let loaded = wallet_store::load(&wallet).map_err(|e| anyhow::anyhow!(e))?;
            let address = loaded.keypair.address();
            if json {
                println!("{}", serde_json::json!({ "address": address.to_string() }));
            } else {
                println!("The passphrase opens {}: address {address}", wallet.display());
            }
            Ok(())
        }
        Command::Encrypt { wallet } => run_encrypt(&wallet),
        Command::InitNetwork { config } => {
            let text = depan_node::files::read_text(&config).with_context(|| format!("reading {}", config.display()))?;
            let (derived, chain) = depan_node::network_file::derive(&text).map_err(|e| anyhow::anyhow!(e))?;
            std::fs::write(&config, derived).with_context(|| format!("writing {}", config.display()))?;
            println!("{}: chain_id {} (genesis {})", config.display(), chain.chain_id, chain.genesis_hash);
            println!("Give every starting member this same file. Any change to its genesis now makes nodes refuse it.");
            Ok(())
        }
        Command::NetworkId { config } => {
            let text = depan_node::files::read_text(&config).with_context(|| format!("reading {}", config.display()))?;
            let chain = depan_node::network_file::check(&text).map_err(|e| anyhow::anyhow!(e))?;
            let bound = if chain.chain_id.is_from_genesis() { "derived from its genesis" } else { "picked by hand, not bound to the genesis" };
            println!("chain_id {} ({bound})", chain.chain_id);
            println!("genesis  {}", chain.genesis_hash);
            Ok(())
        }
        Command::Run { wallet, config, data_dir, listen, default_listen, public, port_map, retention, api, stats, cache_mb, passphrase_stdin } => {
            depan_node::set_cache_mb(cache_mb);
            if passphrase_stdin {
                wallet_store::read_passphrase_from_stdin();
            }
            let data_dir = data_dir.unwrap_or_else(|| {
                let stem = wallet.file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_else(|| "wallet".into());
                PathBuf::from(format!("{stem}.data"))
            });
            let retention = retention.as_deref().map(parse_retention).transpose()?;
            let listen = match (listen, default_listen) {
                (Some(addr), _) => Listen::Here(addr),
                (None, Some(addr)) => Listen::UnlessListed(addr),
                (None, None) => Listen::AsListed,
            };
            run_node(&wallet, &config, &data_dir, listen, public, port_map == "on", retention, api, stats).await
        }
        Command::OpenPort { port, keep } => match depan_node::portmap::open(port).await {
            Ok(mapping) => {
                let outside = mapping.external_ip.map(|ip| ip.to_string()).unwrap_or_else(|| "?".into());
                println!(
                    "open: {outside}:{} -> this machine's port {} via {} (lease {}s)",
                    mapping.external_port,
                    mapping.internal_port,
                    mapping.method.name(),
                    mapping.lease_secs
                );
                if !keep {
                    depan_node::portmap::close(&mapping).await;
                    println!("closed again");
                }
                Ok(())
            }
            Err(failure) => bail!("port {port} not opened: {failure}"),
        },
        Command::Wallet { wallet, config, action } => run_wallet(&wallet, &config, action).await,
        Command::Release { action } => run_release(action).await,
        Command::Remote { wallet, action } => run_remote(&wallet, action),
        Command::Pair { wallet, node, no_confirm } => run_pair(&wallet, node, no_confirm).await,
        Command::Devices { wallet, action } => run_devices(&wallet, action.unwrap_or(DevicesAction::List)),
        Command::Vote { data_dir, id, choice } => {
            let yes = match choice.as_str() {
                "voor" | "for" | "yes" | "ja" => true,
                "tegen" | "against" | "no" | "nee" => false,
                other => bail!("'{other}': kies voor of tegen"),
            };
            if !depan_core::KNOWN_UPDATES.contains(&id) {
                bail!("update {id} is niet geinstalleerd: installeer eerst de versie die het voorstel noemt");
            }
            let path = data_dir.join("votes.json");
            let mut votes: std::collections::BTreeMap<u32, bool> =
                std::fs::read(&path).ok().and_then(|bytes| serde_json::from_slice(&bytes).ok()).unwrap_or_default();
            votes.insert(id, yes);
            std::fs::write(&path, serde_json::to_vec_pretty(&votes)?)?;
            println!("Stem op update {id}: {}", if yes { "voor" } else { "tegen" });
            Ok(())
        }
    }
}

/// Read a retention span -- `12h`, `7d`, `6w`, `5y`, or `all` -- as a
/// number of rounds.
///
/// Rounds rather than blocks because that is what the window means: a
/// round is a fixed slice of time whether or not anybody filled it, so
/// `7d` is seven days on a busy chain and on a quiet one alike. A count
/// of blocks would only be seven days on the busiest possible chain.
///
/// No bare numbers. "`--retention 4320`" would be read by most people
/// as some number of days, and it is no trouble to insist on a unit.
fn parse_retention(span: &str) -> Result<u64> {
    const ROUNDS_PER_MINUTE: u64 = 60 / depan_core::ROUND_DURATION_SECS;

    let span = span.trim();
    if span.eq_ignore_ascii_case("all") {
        return Ok(u64::MAX);
    }
    let (number, unit) = span.split_at(span.len().saturating_sub(1));
    let minutes_per_unit = match unit {
        "m" | "M" => 1,
        "h" | "H" => 60,
        "d" | "D" => 24 * 60,
        "w" | "W" => 7 * 24 * 60,
        "y" | "Y" => 365 * 24 * 60,
        _ => bail!("--retention takes a span like 12h, 7d, 6w, 5y, or `all` -- got {span:?}"),
    };
    let number: u64 = number
        .parse()
        .with_context(|| format!("--retention takes a span like 7d -- {number:?} is not a number"))?;
    if number == 0 {
        bail!("--retention of zero would keep nothing; pass `all` for an archive node");
    }
    number
        .checked_mul(minutes_per_unit)
        .and_then(|minutes| minutes.checked_mul(ROUNDS_PER_MINUTE))
        .context("--retention span is too large to count in rounds")
}

/// A round count read back as the span of time it is, for the startup
/// banner -- what was asked for, not what was typed, so a typo that
/// parsed is visible.
fn describe_rounds(rounds: u64) -> String {
    let minutes = rounds * depan_core::ROUND_DURATION_SECS / 60;
    for (unit, per) in [("year", 365 * 24 * 60), ("week", 7 * 24 * 60), ("day", 24 * 60), ("hour", 60)] {
        if minutes >= per && minutes % per == 0 {
            let n = minutes / per;
            return format!("{n} {unit}{}", if n == 1 { "" } else { "s" });
        }
    }
    format!("{minutes} minute{}", if minutes == 1 { "" } else { "s" })
}

fn run_keygen(wallet_path: &Path) -> Result<()> {
    let mnemonic = generate_mnemonic();
    let phrase = zeroize::Zeroizing::new(mnemonic.words().collect::<Vec<_>>().join(" "));

    println!("Choose a passphrase for {}.", wallet_path.display());
    println!("It encrypts the file. Without it the file cannot be opened -- and nothing");
    println!("can recover it, so keep it somewhere other than beside the file.");
    let passphrase = wallet_store::new_passphrase().map_err(|e| anyhow::anyhow!(e))?;
    let sealed = depan_crypto::wallet_file::seal(&phrase, &passphrase).map_err(|e| anyhow::anyhow!("{e}"))?;
    wallet_store::write_new(wallet_path, &sealed).map_err(|e| anyhow::anyhow!(e))?;

    let keypair = keypair_from_mnemonic(&mnemonic, "");
    println!();
    println!("Wallet written to {}, encrypted.", wallet_path.display());
    println!();
    println!("Write down these 24 words and keep them offline. They are the wallet:");
    println!("with them and nothing else, it can be restored anywhere. The file and its");
    println!("passphrase are a convenience on top of that, not a substitute for it.");
    println!();
    for (i, word) in mnemonic.words().enumerate() {
        print!("{:>2}. {:<10}", i + 1, word);
        if (i + 1) % 4 == 0 {
            println!();
        }
    }
    println!();
    println!("address:    {}", keypair.address());
    println!("public_key: {}", hex::encode(keypair.public_key().to_bytes()));
    println!();
    println!("Add an entry for this node to network.json (name, socket_addr, the");
    println!("address and public_key above) so other nodes can find and verify it.");
    Ok(())
}

/// `keygen --json`: the same wallet, reported as one JSON object on standard
/// output for the program that started this one.
///
/// The words are in it, because a new wallet's words have to reach the
/// person once, and the program asking is the one that shows them. They go
/// over the pipe between the two and nowhere else -- not into a file, not
/// into a log.
fn run_keygen_json(wallet_path: &Path) -> Result<()> {
    let mnemonic = generate_mnemonic();
    let phrase = zeroize::Zeroizing::new(mnemonic.words().collect::<Vec<_>>().join(" "));
    let passphrase = wallet_store::new_passphrase().map_err(|e| anyhow::anyhow!(e))?;
    let sealed = depan_crypto::wallet_file::seal(&phrase, &passphrase).map_err(|e| anyhow::anyhow!("{e}"))?;
    wallet_store::write_new(wallet_path, &sealed).map_err(|e| anyhow::anyhow!(e))?;

    let keypair = keypair_from_mnemonic(&mnemonic, "");
    let words: Vec<&str> = mnemonic.words().collect();
    let out = zeroize::Zeroizing::new(
        serde_json::json!({
            "address": keypair.address().to_string(),
            "public_key": hex::encode(keypair.public_key().to_bytes()),
            "words": words,
        })
        .to_string(),
    );
    println!("{}", *out);
    Ok(())
}

/// Write a new sealed wallet from 24 words someone already has.
fn run_restore(wallet_path: &Path, from_stdin: bool, json: bool) -> Result<()> {
    if !json {
        println!("Choose a passphrase for {}.", wallet_path.display());
    }
    let passphrase = wallet_store::new_passphrase().map_err(|e| anyhow::anyhow!(e))?;
    let words = if from_stdin {
        wallet_store::stdin_line().map_err(|e| anyhow::anyhow!(e))?
    } else {
        zeroize::Zeroizing::new(
            rpassword::prompt_password("The 24 words, separated by spaces (not shown): ")
                .context("could not read the words")?,
        )
    };
    // Spaces, tabs and line breaks between the words all count as one gap,
    // and capitals are the same word: it was written down by hand.
    let phrase = zeroize::Zeroizing::new(
        words.split_whitespace().map(str::to_lowercase).collect::<Vec<_>>().join(" "),
    );
    let mnemonic = parse_mnemonic(&phrase).map_err(|e| anyhow::anyhow!("those are not 24 valid words: {e}"))?;
    let sealed = depan_crypto::wallet_file::seal(&phrase, &passphrase).map_err(|e| anyhow::anyhow!("{e}"))?;
    wallet_store::write_new(wallet_path, &sealed).map_err(|e| anyhow::anyhow!(e))?;

    let address = keypair_from_mnemonic(&mnemonic, "").address();
    if json {
        println!("{}", serde_json::json!({ "address": address.to_string() }));
    } else {
        println!("Wallet restored to {}, encrypted.", wallet_path.display());
        println!("address: {address}");
    }
    Ok(())
}

/// Seal an old plain-text wallet file in place.
fn run_encrypt(wallet_path: &Path) -> Result<()> {
    let contents = zeroize::Zeroizing::new(
        depan_node::files::read_text(wallet_path).with_context(|| format!("reading {}", wallet_path.display()))?,
    );
    if depan_crypto::wallet_file::is_sealed(&contents) {
        println!("{} is already encrypted.", wallet_path.display());
        return Ok(());
    }
    parse_mnemonic(contents.trim())
        .map_err(|e| anyhow::anyhow!("{} does not hold a valid mnemonic: {e}", wallet_path.display()))?;

    println!("Choose a passphrase for {}.", wallet_path.display());
    let passphrase = wallet_store::new_passphrase().map_err(|e| anyhow::anyhow!(e))?;
    let sealed =
        depan_crypto::wallet_file::seal(contents.trim(), &passphrase).map_err(|e| anyhow::anyhow!("{e}"))?;
    wallet_store::seal_in_place(wallet_path, &sealed, &passphrase).map_err(|e| anyhow::anyhow!(e))?;

    println!("{} is encrypted now. Its address is unchanged.", wallet_path.display());
    println!();
    println!("The plain-text version may still exist: in backups, in a synced folder's");
    println!("history, or in disk blocks the file system has not reused yet. Encrypting");
    println!("the file now does nothing about copies made before. If the old file was");
    println!("ever somewhere it should not have been, move the funds to a new wallet.");
    Ok(())
}

async fn run_pay_key(
    light: &LightWallet,
    files: &depan_node::paykeys::PayKeyFiles,
    ours: &[Arc<depan_crypto::KeyPair>],
    genesis_time: u64,
    action: PayKeyAction,
) -> Result<()> {
    let (in_force, state) = light.fetch_pay_key().await?;
    if let Some(key) = state.as_ref().and_then(|state| state.key.as_ref())
        && files.settle(key).map_err(|e| anyhow::anyhow!(e))?
    {
        println!("De betaalsleutel die wachtte, geldt nu.");
    }
    let now = depan_node::paygate::round_now(genesis_time);
    match action {
        PayKeyAction::Status => {
            println!("adres: {}", light.address());
            for line in depan_node::paykeys::describe(in_force, state.as_ref(), ours, now) {
                println!("{line}");
            }
        }
        PayKeyAction::Request => {
            if !in_force {
                bail!("de regel van de betaalsleutel geldt nog niet op deze keten");
            }
            if state.as_ref().is_some_and(|state| state.request.is_some()) {
                bail!(
                    "er wacht al een aanvraag; een tweede maakt ze allebei ongeldig en sluit het adres 72 uur. \
                     Is die van iemand anders: `wallet paykey reject --move-to <adres>`"
                );
            }
            let key = files.create().map_err(|e| anyhow::anyhow!(e))?;
            let (_, taken) = light.request_pay_key(&key).await?;
            if taken == 0 {
                bail!("geen node nam de aanvraag aan -- heeft dit adres al eens betaald? Een adres dat nooit betaalde, kan nog geen betaalsleutel krijgen");
            }
            println!("Aangevraagd bij {taken} node(s). De nieuwe betaalsleutel staat naast de wallet en geldt 72 uur nadat een blok de aanvraag draagt.");
            println!("Draait deze wallet op een node: die neemt de sleutel binnen een minuut over.");
        }
        PayKeyAction::Reject { move_to } => {
            let move_to = move_to.map(|text| text.parse::<Address>().map_err(|e| anyhow::anyhow!("{e}"))).transpose()?;
            match light.reject_pay_key(move_to).await? {
                None => println!("Er wacht geen aanvraag."),
                Some(0) => bail!("geen node nam de afwijzing aan"),
                Some(taken) => println!("Afgewezen bij {taken} node(s); ze telt zodra een blok de afwijzing draagt."),
            }
        }
    }
    Ok(())
}

fn load_config(config_path: &Path) -> Result<NetworkConfig> {
    let config_text = depan_node::files::read_text(config_path)
        .with_context(|| format!("reading network config {}", config_path.display()))?;
    // A chain_id derived from a genesis has to be that genesis's: see
    // `depan_core::ChainId::check_genesis`.
    let chain = depan_node::network_file::check(&config_text)
        .map_err(|e| anyhow::anyhow!(e))
        .with_context(|| format!("in {}", config_path.display()))?;
    let mut config: NetworkConfig =
        serde_json::from_str(&config_text).with_context(|| format!("parsing {}", config_path.display()))?;
    config.chain = Some(chain);
    Ok(config)
}

/// Where to listen, and the address to give others, from what the config says
/// about this node and the flags it was started with.
///
/// The config's address is what the rest of the network already has for a
/// starting member, so it stays what is published unless `--public` overrides it.
/// A starting member listed by host name listens on every local address at that
/// port, and finds its public address itself, since a host name is listed
/// precisely because the address behind it changes.
fn node_addresses(
    configured: Option<&Endpoint>,
    listen: Option<SocketAddr>,
    public: Option<Public>,
) -> std::result::Result<(SocketAddr, PublicAddr), String> {
    let configured_listen = configured.map(|endpoint| match endpoint {
        Endpoint::Ip(addr) => *addr,
        Endpoint::Host { port, .. } => SocketAddr::from(([0, 0, 0, 0], *port)),
    });
    let listen_addr = listen
        .or(configured_listen)
        .ok_or("not one of the validators, so it needs --listen <address:port>")?;
    let public_addr = match (public, configured) {
        (Some(Public::Fixed(addr)), _) => PublicAddr::Fixed(addr),
        (Some(Public::Auto), Some(endpoint)) => PublicAddr::Auto { port: endpoint.port(), start_from: Some(endpoint.clone()) },
        (Some(Public::Auto), None) => PublicAddr::Auto { port: listen_addr.port(), start_from: None },
        (None, Some(Endpoint::Ip(addr))) => PublicAddr::Fixed(*addr),
        (None, Some(endpoint)) => PublicAddr::Auto { port: endpoint.port(), start_from: Some(endpoint.clone()) },
        (None, None) => PublicAddr::Fixed(listen_addr),
    };
    if let PublicAddr::Fixed(addr) = &public_addr {
        if addr.ip().is_unspecified() {
            return Err(format!(
                "{addr} means every local address, which nobody can connect to -- \
                 pass --public <address:port>, or --public auto"
            ));
        }
    }
    Ok((listen_addr, public_addr))
}

async fn run_node(
    wallet_path: &Path,
    config_path: &Path,
    data_dir: &Path,
    listen: Listen,
    public: Option<Public>,
    port_map: bool,
    retention: Option<u64>,
    api_port: Option<u16>,
    stats_addr: Option<SocketAddr>,
) -> Result<()> {
    // The node's own address also gets a wallet -- for the API and for
    // paired phones -- which signs with a key of its own derived from the
    // same words.
    // The payment keys beside the wallet go to both, shared: see
    // `depan_core::paykey`.
    let (keypair, wallet_keypair, pay_keys, pay_key_files) = {
        let (loaded, spare) = wallet_store::load_twice(wallet_path).map_err(|e| anyhow::anyhow!(e))?;
        if loaded.was_plain_text {
            eprintln!("{}", wallet_store::plain_text_warning(wallet_path));
        }
        let pay_keys: Vec<Arc<depan_crypto::KeyPair>> = loaded.pay_keys.into_iter().map(Arc::new).collect();
        let files = depan_node::paykeys::PayKeyFiles::new(wallet_path.to_path_buf(), loaded.passphrase);
        (loaded.keypair, spare, pay_keys, files)
    };
    let own_address = keypair.address();
    let config = load_config(config_path)?;
    if let Some(chain) = config.chain {
        println!("chain {} (genesis {})", chain.chain_id, chain.genesis_hash);
    }

    let mut validators = Vec::with_capacity(config.validators.len());
    let mut peers: Vec<(Address, &str, &Endpoint)> = Vec::with_capacity(config.validators.len().saturating_sub(1));
    let mut self_listen_addr = None;

    for v in &config.validators {
        let address: Address = v
            .address
            .parse()
            .with_context(|| format!("bad address for validator '{}'", v.name))?;
        let pk_bytes =
            hex::decode(&v.public_key).with_context(|| format!("bad public_key hex for validator '{}'", v.name))?;
        let public_key = PublicKey::from_bytes(&pk_bytes)
            .map_err(|e| anyhow::anyhow!("bad public_key for validator '{}': {e}", v.name))?;

        if address == own_address {
            self_listen_addr = Some(&v.socket_addr);
        } else {
            peers.push((address, v.name.as_str(), &v.socket_addr));
        }
        validators.push((address, public_key));
    }

    // Only a port the node was given as a default may move: a listed
    // member's port is what the network has for it, and `--listen` is a choice.
    let default_port = matches!(listen, Listen::UnlessListed(_)) && self_listen_addr.is_none();
    let listen = listen.resolve(self_listen_addr.is_some());
    let (listen_addr, public_addr) = node_addresses(self_listen_addr, listen, public).map_err(|problem| {
        anyhow::anyhow!("this wallet's address ({own_address}) in {}: {problem}", config_path.display())
    })?;
    let movable = default_port && port_map && matches!(public_addr, PublicAddr::Auto { .. });
    let (listener, listen_addr, mapping, port_status) = open_listener(listen_addr, port_map, movable, data_dir).await?;
    let public_addr = match public_addr {
        PublicAddr::Auto { start_from, .. } if movable => PublicAddr::Auto { port: listen_addr.port(), start_from },
        other => other,
    };
    let port_status: depan_node::portmap::SharedStatus = Arc::new(std::sync::RwLock::new(port_status));
    if let PublicAddr::Fixed(addr) = &public_addr {
        if is_private(addr.ip()) {
            eprintln!(
                "WARNING: {addr} is a private address, so only reachable from this network. \
                 Behind a router, pass the address the outside world sees with --public, or --public auto."
            );
        }
    }

    let genesis_pool = match &config.genesis_pool {
        Some(pool) => {
            let bytes = hex::decode(&pool.public_key).context("bad public_key hex for genesis_pool")?;
            let public_key =
                PublicKey::from_bytes(&bytes).map_err(|e| anyhow::anyhow!("bad public_key for genesis_pool: {e}"))?;
            if depan_core::endpoint_host(&pool.endpoint).is_none() {
                bail!("genesis_pool endpoint '{}' has no usable host", pool.endpoint);
            }
            Some((public_key, pool.endpoint.as_str()))
        }
        None => None,
    };

    let mut registry = NetworkRegistry::new(
        config.chain_id,
        genesis_pool.as_ref().map(|(public_key, endpoint)| (public_key, *endpoint)),
    );
    if let Some(rounds) = config.committee_waiting_rounds {
        registry = registry.with_waiting_rounds(rounds);
    }
    if let Some(rules) = config.pool_candidates {
        registry = registry.with_pool_candidate_rules(rules);
    }
    if !config.release_keys.is_empty() {
        let keys = config
            .release_keys
            .iter()
            .map(|key| hex::decode(key).with_context(|| format!("bad release key in {}", config_path.display())))
            .collect::<Result<Vec<_>>>()?;
        registry = registry.with_release_keys(keys);
    }
    if let Some(genesis) = &config.genesis {
        // Parsed for real further down, with a proper error for each.
        let exempt = std::iter::once(&genesis.founder)
            .chain(&genesis.genesis_participants)
            .filter_map(|address| address.parse::<Address>().ok());
        registry = registry.with_waiting_exempt(exempt);
        let participants = genesis.genesis_participants.iter().filter_map(|address| address.parse::<Address>().ok());
        registry = registry.with_genesis_participants(participants);
    }

    let founder = match &config.genesis {
        Some(genesis) => Some(
            genesis
                .founder
                .parse::<Address>()
                .with_context(|| format!("bad founder address in {}", config_path.display()))?,
        ),
        None => None,
    };
    let mut node = Node::load_with_registry(
        keypair,
        config.chain_id,
        validators,
        config.genesis_time,
        registry,
        founder,
        data_dir,
    )
    .await
    .with_context(|| format!("loading persisted state from {}", data_dir.display()))?;
    if let Some(rounds) = retention {
        node = node.with_retention_rounds(rounds);
    }
    match &public_addr {
        PublicAddr::Fixed(addr) => node.set_listen_addr(*addr),
        PublicAddr::Auto { port, start_from } => {
            node.set_public_auto(*port);
            // The router knows its outside address; peers confirm it later.
            if let Some(ip) = mapping.as_ref().and_then(|m| m.external_ip) {
                node.set_listen_addr(SocketAddr::new(ip, *port));
            }
            // A first guess, corrected as soon as a peer answers.
            if let Some(endpoint) = start_from {
                if let Some(addr) = endpoint.resolve().await {
                    if !addr.ip().is_unspecified() {
                        node.set_listen_addr(SocketAddr::new(addr.ip(), *port));
                    }
                }
            }
        }
    }
    let mut peer_lines = Vec::with_capacity(peers.len());
    for (address, name, endpoint) in &peers {
        let resolved = endpoint.resolve().await;
        peer_lines.push(match resolved {
            Some(addr) if matches!(endpoint, Endpoint::Host { .. }) => format!("{name} ({endpoint} = {addr})"),
            Some(_) => format!("{name} ({endpoint})"),
            None => {
                eprintln!("WARNING: {endpoint} for '{name}' doesn't resolve right now; trying again later");
                format!("{name} ({endpoint}, not resolved yet)")
            }
        });
        node.add_peer_endpoint(*address, (*endpoint).clone(), resolved);
    }

    let node = Arc::new(node);
    node.set_pay_keys(pay_keys.clone());

    let blocks_loaded = node.chain_len().await;
    if blocks_loaded > 0 {
        println!("loaded {blocks_loaded} block(s) from {}", data_dir.display());
    }

    if let Some(genesis) = &config.genesis {
        if genesis.genesis_participants.len() != depan_core::GENESIS_PARTICIPANT_COUNT {
            bail!(
                "network.json's genesis.genesis_participants must list exactly {} addresses, found {}",
                depan_core::GENESIS_PARTICIPANT_COUNT,
                genesis.genesis_participants.len()
            );
        }
        let mut participants = Vec::with_capacity(genesis.genesis_participants.len());
        for a in &genesis.genesis_participants {
            participants.push(a.parse::<Address>().with_context(|| format!("bad genesis_participants address '{a}'"))?);
        }
        let genesis_config = depan_core::GenesisConfig {
            genesis_participants: participants.try_into().expect("length checked above"),
        };
        if node.apply_genesis_if_needed(&genesis_config).await? {
            println!(
                "applied genesis allocation: {} to each of {} participants{}; the rest unlocks per paid hour",
                format_amount(depan_core::GENESIS_START_ALLOCATION),
                depan_core::GENESIS_PARTICIPANT_COUNT,
                if founder.is_some() { " and the founder" } else { "" }
            );
        } else {
            println!("genesis allocation already applied (persisted from a previous run) -- skipping");
        }
    }

    println!("depan-node starting");
    if cfg!(feature = "testnet-mint") {
        // Loud, every start, because the difference between this build
        // and a real one is that this one can conjure balances out of
        // nothing -- and that should never be something you have to go
        // and check.
        println!("  *** TESTNET BUILD: `credit` mints coins locally ***");
    }
    println!("  address:   {own_address}");
    println!("  listening: {listen_addr}");
    match &public_addr {
        PublicAddr::Fixed(addr) if *addr != listen_addr => println!("  reachable: {addr}"),
        PublicAddr::Fixed(_) => {}
        PublicAddr::Auto { port, .. } => match node.public_addr() {
            Some(addr) => println!("  reachable: {addr} for now (port {port}; asking peers, follows a new address)"),
            None => println!("  reachable: at port {port}, address still to learn from peers"),
        },
    }
    {
        let status = port_status.read().unwrap_or_else(|poisoned| poisoned.into_inner()).clone();
        match status.state {
            "open" => println!(
                "  router:    port {} opened by the router ({}), outside {}",
                status.port,
                status.method.unwrap_or("?"),
                status.external.as_deref().unwrap_or("?")
            ),
            "direct" => println!("  router:    none in between, this machine has a public address"),
            "failed" => println!(
                "  router:    did not open port {}: {}. Forward it by hand (TCP) to this machine.",
                status.port,
                status.detail.as_deref().unwrap_or("?")
            ),
            _ => {}
        }
    }
    println!("  data dir:  {}", data_dir.display());
    if let Some((accounts, keys)) = node.stored_counts().await {
        println!("  ledger:    {accounts} accounts and {keys} keys on disk (state.redb), cache {} MB", depan_node::cache_mb());
    }
    let state = node.state_fingerprint().await;
    println!("  state:     {} at block {}", state.root, state.height);
    match retention {
        Some(u64::MAX) => println!("  keeping:   every block ever committed (archive node)"),
        Some(rounds) => println!("  keeping:   the last {} on disk", describe_rounds(rounds)),
        None => {}
    }
    println!("  peers:     {}", peer_lines.len());
    for line in &peer_lines {
        println!("    - {line}");
    }
    println!();

    let listen_node = Arc::clone(&node);
    tokio::spawn(async move {
        if let Err(err) = listen_node.listen(listener).await {
            eprintln!("listener stopped: {err}");
        }
    });
    // Give the listener a moment to actually start accepting before
    // syncing -- peers we ask for blocks may also want to reach us.
    tokio::time::sleep(Duration::from_millis(100)).await;

    // Before the sync, which can take a while: an app waiting on the API
    // can show a node that is catching up rather than one that never answers.
    // Every payment of this wallet goes through one gate, the console's and
    // the app's alike, and the node keeps looking for payments it did not sign.
    let gate = Arc::new(
        depan_node::paygate::PayGate::open(depan_node::paygate::PayGate::path_for(wallet_path), node.current_round())
            .map_err(anyhow::Error::msg)?,
    );
    tokio::spawn(depan_node::paygate::watch_node(Arc::clone(&node), Arc::clone(&gate)));
    let own = if listen_addr.ip().is_unspecified() {
        SocketAddr::new(std::net::Ipv4Addr::LOCALHOST.into(), listen_addr.port())
    } else {
        listen_addr
    };
    let channel_key = Remote::channel_key(&wallet_keypair);
    let wallet_key = wallet_keypair.public_key().clone();
    let wallet = Arc::new(depan_node::api::WalletApi::new(
        LightWallet::new(wallet_keypair, config.chain_id, vec![own]).with_pay_keys(pay_keys),
        config.genesis_time,
        RequestBook::path_for(wallet_path),
        Arc::clone(&gate),
    ));
    start_remote(&node, &wallet, wallet_path, channel_key, wallet_key, config.chain_id.0, listen_addr);
    if let Some(port) = api_port {
        start_api(&node, &config, data_dir, listen_addr, port, Arc::clone(&wallet), founder, Arc::clone(&port_status)).await?;
    }
    if let Some(addr) = stats_addr {
        start_stats(&node, &config, addr, founder.is_some()).await?;
    }

    // Before anything is announced: with `--public auto`, where this node
    // really is now, rather than where its host name pointed.
    node.refresh_public_addr().await;
    let caught_up = node.sync_with_peers().await;
    if caught_up > 0 {
        println!("synced {caught_up} block(s) from peers");
    }
    let discovered = node.gossip_peers().await;
    if discovered > 0 {
        println!("learned or corrected {discovered} peer address(es) via gossip");
    }

    let round_node = Arc::clone(&node);
    tokio::spawn(run_round_scheduler(round_node));

    let pay_key_files = Arc::new(pay_key_files);
    tokio::spawn(depan_node::paykeys::watch(Arc::clone(&node), Arc::clone(&wallet), depan_node::paykeys::PayKeyFiles::clone_of(&pay_key_files)));
    if let Some(mapping) = &mapping {
        tokio::spawn(depan_node::portmap::keep(mapping.clone(), Arc::clone(&port_status)));
    }
    let stopped = run_repl(node, gate, pay_key_files).await;
    // Stopped through the API the process just exits; the router's lease
    // then closes the port within the hour.
    if let Some(mapping) = &mapping {
        depan_node::portmap::close(mapping).await;
    }
    stopped
}

/// How many ports past the default a node tries when that one is taken.
const PORT_TRIES: u16 = 10;
/// Where a node that moved off its default port remembers the one it took.
const PORT_FILE: &str = "listen.port";

/// The port kept in [`PORT_FILE`], if it is one a node with this default
/// moved to. A port kept from another default -- the app's port setting was
/// changed since -- does not count: the new default does.
fn remembered_port(text: &str, base: u16) -> Option<u16> {
    let port = text.trim().parse::<u16>().ok()?;
    (port >= base && u32::from(port) < u32::from(base) + u32::from(PORT_TRIES)).then_some(port)
}

/// Bind the listener, and with `port_map` ask the router to open its port.
///
/// When the port may move (`movable`), a port in use on this machine, or one
/// the router already sends to another machine, is skipped for the next one,
/// up to [`PORT_TRIES`] past the default. The port that worked is kept in the
/// data directory and tried first at the next start, so the node keeps its
/// address and the router its mapping.
async fn open_listener(
    listen_addr: SocketAddr,
    port_map: bool,
    movable: bool,
    data_dir: &Path,
) -> Result<(TcpListener, SocketAddr, Option<depan_node::portmap::Mapping>, depan_node::portmap::Status)> {
    use depan_node::portmap::{self, Failure, Status};

    let base = listen_addr.port();
    let mut ports = Vec::new();
    if movable {
        if let Some(remembered) = std::fs::read_to_string(data_dir.join(PORT_FILE)).ok().and_then(|t| remembered_port(&t, base)) {
            ports.push(remembered);
        }
    }
    ports.push(base);
    if movable {
        ports.extend((1..PORT_TRIES).filter_map(|step| base.checked_add(step)));
    }
    let mut seen = std::collections::HashSet::new();
    ports.retain(|port| *port != 0 && seen.insert(*port));

    let remember = |port: u16| {
        if movable {
            let _ = std::fs::create_dir_all(data_dir);
            let _ = std::fs::write(data_dir.join(PORT_FILE), port.to_string());
        }
    };
    let asks_router = port_map && !listen_addr.ip().is_loopback();
    for (i, port) in ports.iter().copied().enumerate() {
        let last = i + 1 == ports.len();
        let addr = SocketAddr::new(listen_addr.ip(), port);
        let listener = match TcpListener::bind(addr).await {
            Ok(listener) => listener,
            Err(e) if movable && !last && e.kind() == std::io::ErrorKind::AddrInUse => {
                println!("port {port} is in use on this machine; trying the next one");
                continue;
            }
            Err(e) => return Err(e).with_context(|| format!("binding listen address {addr}")),
        };
        if !asks_router {
            remember(port);
            return Ok((listener, addr, None, Status::off(port)));
        }
        match portmap::open(port).await {
            Ok(mapping) => {
                remember(port);
                let status = Status::opened(&mapping);
                return Ok((listener, addr, Some(mapping), status));
            }
            Err(Failure::Taken) if movable && !last => {
                println!("the router already sends port {port} to another machine; trying the next one");
            }
            Err(failure) => {
                remember(port);
                return Ok((listener, addr, None, Status::failed(port, &failure)));
            }
        }
    }
    bail!("no free port from {base} to {}", base.saturating_add(PORT_TRIES - 1))
}

/// Serve the local JSON API (see [`depan_node::api`]) beside the node.
///
/// Its wallet asks this node and no other: what the app shows is what this
/// node holds, and a payment it takes in goes on to the committee from
/// here, as one from any wallet would.
async fn start_api(
    node: &Arc<Node>,
    config: &NetworkConfig,
    data_dir: &Path,
    listen_addr: SocketAddr,
    port: u16,
    wallet: Arc<depan_node::api::WalletApi>,
    founder: Option<Address>,
    port_status: depan_node::portmap::SharedStatus,
) -> Result<()> {
    let participants = config
        .genesis
        .as_ref()
        .map(|g| g.genesis_participants.iter().filter_map(|a| a.parse::<Address>().ok()).collect())
        .unwrap_or_default();

    let listener = depan_node::api::bind_loopback(port).await.map_err(|e| anyhow::anyhow!(e))?;
    let token = hex::encode(depan_crypto::random_bytes32());
    std::fs::create_dir_all(data_dir).ok();
    let token_file = data_dir.join("api.token");
    depan_node::api::write_token_file(&token_file, &token).map_err(|e| anyhow::anyhow!(e))?;

    let node_api =
        depan_node::api::NodeApi::new(Arc::clone(node), founder, participants, listen_addr)
            .with_data_dir(data_dir.to_path_buf())
            .with_port_map(port_status);
    let api = Arc::new(depan_node::api::Api::new(token, wallet, Some(node_api)).with_chain(config.chain));
    tokio::spawn(async move {
        if let Err(err) = api.serve(listener).await {
            eprintln!("api stopped: {err}");
        }
    });
    println!("  api:       http://127.0.0.1:{port} (token in {})", token_file.display());
    Ok(())
}

/// Serve the public chain summary (see [`depan_node::stats`]) on `addr`.
async fn start_stats(node: &Arc<Node>, config: &NetworkConfig, addr: SocketAddr, has_founder: bool) -> Result<()> {
    let participants = config.genesis.as_ref().map(|g| g.genesis_participants.len() as u64).unwrap_or(0);
    let genesis = depan_node::stats::Genesis {
        chain_id: config.chain_id.0,
        genesis_time: config.genesis_time,
        has_founder,
        participants,
    };
    let listener = tokio::net::TcpListener::bind(addr).await.with_context(|| format!("--stats cannot listen on {addr}"))?;
    let stats = Arc::new(depan_node::stats::StatsApi::new(Arc::clone(node), genesis));
    tokio::spawn(async move {
        if let Err(err) = stats.serve(listener).await {
            eprintln!("stats stopped: {err}");
        }
    });
    println!("  stats:     http://{addr}/chain (public, read-only)");
    Ok(())
}

async fn run_wallet(wallet_path: &Path, config_path: &Path, action: WalletAction) -> Result<()> {
    let loaded = wallet_store::load(wallet_path).map_err(|e| anyhow::anyhow!(e))?;
    if loaded.was_plain_text {
        eprintln!("{}", wallet_store::plain_text_warning(wallet_path));
    }
    let keypair = loaded.keypair;
    let pay_key_files = depan_node::paykeys::PayKeyFiles::new(wallet_path.to_path_buf(), loaded.passphrase);
    let pay_keys: Vec<Arc<depan_crypto::KeyPair>> = loaded.pay_keys.into_iter().map(Arc::new).collect();
    let config = load_config(config_path)?;
    let mut peers = Vec::with_capacity(config.validators.len());
    for v in &config.validators {
        match v.socket_addr.resolve().await {
            Some(addr) => peers.push(addr),
            None => eprintln!("WARNING: {} for '{}' doesn't resolve right now; skipping it", v.socket_addr, v.name),
        }
    }
    let light = LightWallet::new(keypair, config.chain_id, peers).with_pay_keys(pay_keys.clone());

    match action {
        WalletAction::Paykey(action) => return run_pay_key(&light, &pay_key_files, &pay_keys, config.genesis_time, action).await,
        WalletAction::Balance => {
            let (balance, nonce) = light.fetch_account().await?;
            println!("address: {}", light.address());
            println!("balance: {}", format_amount(balance));
            println!("nonce:   {nonce}");
        }
        WalletAction::Send {
            address,
            amount,
            reference,
        } => {
            let to: Address = address.parse().map_err(|e| anyhow::anyhow!("{e}"))?;
            let amount = parse_amount(&amount)?;
            let reference = match reference {
                Some(text) => text
                    .parse::<PaymentReference>()
                    .map_err(|e| anyhow::anyhow!("invalid --reference: {e}"))?,
                None => PaymentReference::NONE,
            };

            // What it costs and leaves, before it is signed -- not
            // something to be worked out from the balance afterwards.
            let (balance, _) = light.fetch_account().await?;
            let q = depan_node::amount::quote(amount, balance).map_err(anyhow::Error::msg)?;
            println!("to:            {to}");
            println!("amount:        {}", depan_node::amount::describe(q.amount));
            println!("fee:           {}", depan_node::amount::describe(q.fee));
            println!("leaves:        {}", depan_node::amount::describe(q.total));
            let Some(after) = q.balance_after else {
                bail!(
                    "not enough: this needs {} and the balance is {}",
                    depan_node::amount::coins(q.total),
                    depan_node::amount::coins(balance)
                );
            };
            println!("balance after: {}", depan_node::amount::describe(after));
            println!(
                "Sending, and waiting for a block. This usually takes a minute or two, at most {} seconds.",
                depan_node::BLOCK_WAIT.as_secs()
            );
            let gate = depan_node::paygate::PayGate::open(
                depan_node::paygate::PayGate::path_for(wallet_path),
                current_round(&config),
            )
            .map_err(anyhow::Error::msg)?;
            let result = depan_node::paygate::pay(
                &light,
                &gate,
                depan_node::paygate::source::TERMINAL,
                current_round(&config),
                to,
                amount,
                reference,
            )
            .await?;
            match result {
                PaymentResult::InBlock => println!("Paid: the payment is in a block."),
                PaymentResult::Refused => bail!(
                    "not paid: every node refused it, and nothing was taken. If an earlier payment \
                     is still waiting for a block, wait for that one first"
                ),
                PaymentResult::Dropped => bail!(
                    "not paid: no block carried it and the nodes have let go of it, so nothing was \
                     taken. The network may be standing still. You can pay again"
                ),
                PaymentResult::Unknown => bail!(
                    "unknown: no node answered, so this wallet can't tell whether it was paid. \
                     Check your balance before paying again"
                ),
            }
        }
        WalletAction::Request { amount, note } => {
            let reference = PaymentReference::generate();
            let expected = match &amount {
                Some(amount) => parse_amount(amount)?,
                None => 0,
            };
            let issued_round = current_round(&config);

            // Recorded before it is printed: a token handed to a payer
            // that this wallet has no record of is one it can never
            // check a payment against.
            let book_path = RequestBook::path_for(wallet_path);
            let mut book = RequestBook::load(&book_path)?;
            book.add(OpenRequest {
                reference: reference.to_string(),
                expected,
                note: note.clone(),
                issued_round,
                seen: Vec::new(),
            });
            book.save(&book_path)?;

            println!("Payment request");
            println!();
            println!("  pay to:    {}", light.address());
            if expected > 0 {
                println!("  amount:    {}", format_amount(expected));
            }
            if !note.is_empty() {
                println!("  note:      {note}");
            }
            println!("  reference: {reference}");
            println!();
            println!("The payer runs:");
            let amount_arg = amount.clone().unwrap_or_else(|| "<amount>".into());
            println!("  depan-node wallet send {} {amount_arg} --reference {reference}", light.address());
            println!();
            println!("Recorded in {}. Run `wallet payments` to see what has", book_path.display());
            println!("been paid against it; the token means nothing to anyone else, which");
            println!("is the point. Issue a fresh one per request -- reusing one makes two");
            println!("payments indistinguishable.");
        }
        WalletAction::Payments { rounds } => {
            let book_path = RequestBook::path_for(wallet_path);
            let mut book = RequestBook::load(&book_path)?;
            let now = current_round(&config);
            // Back to the oldest request still open, or the flag,
            // whichever reaches further. A payment that arrived while
            // nobody was looking has to be caught the first time
            // anybody looks, and that may be long after it landed.
            let since = book
                .earliest_issued_round()
                .unwrap_or(u64::MAX)
                .min(now.saturating_sub(rounds));
            let (payments, complete) = light.fetch_payments(since).await?;
            book.record(&payments);
            book.save(&book_path)?;

            println!("payments to {} since round {since} (now {now})", light.address());
            println!();
            if payments.is_empty() {
                println!("  nothing in that window");
            }
            for payment in &payments {
                println!("  {}", describe_payment(payment));
            }

            if !book.is_empty() {
                println!();
                println!("open requests:");
                for settlement in book.settle(MAX_REORG_DEPTH as u64) {
                    println!("  {}", describe_settlement(&settlement));
                }
            }

            if !complete {
                println!();
                println!("The answering node could not look back as far as round {since}, so the");
                println!("list above is the recent end of that range and not all of it. What this");
                println!("wallet recorded on earlier runs still counts towards the requests below;");
                println!("a payment it never saw at all is the one to worry about. Poll more often,");
                println!("or ask a node that keeps more history (`--retention`).");
            }
        }
        WalletAction::Sent { rounds } => {
            let now = current_round(&config);
            let since = now.saturating_sub(rounds);
            let (payments, complete) = light.fetch_sent_payments(since).await?;

            println!("payments from {} since round {since} (now {now})", light.address());
            println!();
            if payments.is_empty() {
                println!("  nothing in that window");
            }
            for payment in &payments {
                println!("  {}", describe_sent_payment(payment));
            }
            if !complete {
                println!();
                println!("The answering node could not look back as far as round {since}, so the");
                println!("list above is the recent end of that range and not all of it.");
            }
        }
        WalletAction::Earned { rounds } => {
            let now = current_round(&config);
            let since = now.saturating_sub(rounds);
            let (earnings, complete) = light.fetch_earnings(since).await?;

            println!("earned by {} since round {since} (now {now})", light.address());
            println!();
            if earnings.is_empty() {
                println!("  nothing in that window");
            }
            for earning in &earnings {
                println!("  {}", describe_earning(earning));
            }
            if !earnings.is_empty() {
                let total = |pick: fn(&depan_node::Earning) -> u64| earnings.iter().map(pick).sum::<u64>();
                println!();
                println!("  total mining  {}", format_amount(total(|e| e.mining)));
                println!("  total fees    {}", format_amount(total(|e| e.fees)));
                println!("  total vesting {}", format_amount(total(|e| e.vesting)));
                println!("  total airdrop {}", format_amount(total(|e| e.airdrop)));
            }
            if !complete {
                println!();
                println!("The answering node does not know what was earned that far back, so the");
                println!("list above is the recent end of that range and not all of it.");
            }
        }
        WalletAction::Watch { every, rounds } => {
            let book_path = RequestBook::path_for(wallet_path);
            println!("watching {} -- Ctrl+C to stop", light.address());
            println!();
            // Payments with no reference belong to no request, so the
            // book cannot tell them apart across polls; this does.
            let mut announced: HashSet<depan_crypto::Hash256> = HashSet::new();
            let mut first = true;
            loop {
                let mut book = RequestBook::load(&book_path).unwrap_or_default();
                let now = current_round(&config);
                let since = if first {
                    book.earliest_issued_round()
                        .unwrap_or(u64::MAX)
                        .min(now.saturating_sub(rounds))
                } else {
                    now.saturating_sub(rounds)
                };
                match light.fetch_payments(since).await {
                    Ok((payments, _)) => {
                        // The book decides what is new: a payment stays
                        // in range for many polls, and announcing it
                        // every time is how a notification becomes
                        // noise nobody reads.
                        let fresh = book.record(&payments);
                        let _ = book.save(&book_path);
                        let settlements = book.settle(MAX_REORG_DEPTH as u64);
                        for payment in &payments {
                            let is_fresh = fresh.iter().any(|f| f.transaction == payment.transaction);
                            let unreferenced = payment.reference.is_none() && announced.insert(payment.transaction);
                            if !is_fresh && !unreferenced {
                                continue;
                            }
                            println!("payment received: {}", describe_payment(payment));
                            let reference = payment.reference.to_string();
                            for settlement in settlements.iter().filter(|s| s.request.reference == reference) {
                                println!("  -> {}", describe_settlement(settlement));
                            }
                        }
                    }
                    // A poll that fails is a peer that didn't answer,
                    // not a reason to stop watching.
                    Err(e) => eprintln!("(could not reach a node: {e})"),
                }
                first = false;
                tokio::time::sleep(Duration::from_secs(every.max(1))).await;
            }
        }
        WalletAction::Forget { reference } => {
            let book_path = RequestBook::path_for(wallet_path);
            let mut book = RequestBook::load(&book_path)?;
            if book.remove(&reference) {
                book.save(&book_path)?;
                println!("forgotten: {reference}");
            } else {
                println!("no such request: {reference}");
            }
        }
    }
    Ok(())
}

/// The round number as the network counts it: how many round lengths
/// have passed since genesis. The same arithmetic `Node::current_round`
/// does, which a light wallet has to repeat because it holds no chain
/// to read it off.
fn current_round(config: &NetworkConfig) -> u64 {
    now_unix().saturating_sub(config.genesis_time) / depan_core::ROUND_DURATION_SECS
}

fn describe_earning(earning: &depan_node::Earning) -> String {
    let mut parts = Vec::new();
    let kinds = [
        ("mining", earning.mining),
        ("fees", earning.fees),
        ("vesting", earning.vesting),
        ("airdrop", earning.airdrop),
    ];
    for (name, amount) in kinds {
        if amount > 0 {
            parts.push(format!("{name} {}", format_amount(amount)));
        }
    }
    format!("hour {:<6} {}", earning.interval, parts.join(", "))
}

fn describe_sent_payment(payment: &SentPayment) -> String {
    let standing = if payment.depth >= MAX_REORG_DEPTH as u64 {
        "confirmed".to_string()
    } else {
        format!("{} of {} blocks deep", payment.depth, MAX_REORG_DEPTH)
    };
    format!(
        "round {:<8} {:>18}  fee {}  to {}  ({standing})",
        payment.round,
        format_amount(payment.amount),
        format_amount(payment.fee),
        payment.to
    )
}

fn describe_payment(payment: &ReceivedPayment) -> String {
    let reference = if payment.reference.is_none() {
        "-".to_string()
    } else {
        payment.reference.to_string()
    };
    let standing = if payment.depth >= MAX_REORG_DEPTH as u64 {
        "confirmed".to_string()
    } else {
        format!("{} of {} blocks deep", payment.depth, MAX_REORG_DEPTH)
    };
    format!(
        "round {:<8} {:>18}  from {}  ref {}  ({standing})",
        payment.round,
        format_amount(payment.amount),
        payment.from,
        reference
    )
}

fn describe_settlement(settlement: &Settlement<'_>) -> String {
    let note = if settlement.request.note.is_empty() {
        String::new()
    } else {
        format!("  [{}]", settlement.request.note)
    };
    let short_reference: String = settlement.request.reference.chars().take(12).collect();
    let state = match settlement.state {
        SettlementState::Open => format!("nothing paid yet, waiting for {}", format_amount(settlement.request.expected)),
        SettlementState::Short { missing } => format!(
            "PART PAID: {} of {}, still short {}",
            format_amount(settlement.received),
            format_amount(settlement.request.expected),
            format_amount(missing)
        ),
        SettlementState::Settled => format!("PAID IN FULL: {}", format_amount(settlement.received)),
        SettlementState::Overpaid { extra } => format!(
            "OVERPAID: {} against {}, {} too much",
            format_amount(settlement.received),
            format_amount(settlement.request.expected),
            format_amount(extra)
        ),
        SettlementState::Received => format!("received {}, no amount was asked", format_amount(settlement.received)),
    };
    let standing = match (settlement.payments, settlement.confirmed) {
        (0, _) => String::new(),
        (_, true) => "  (confirmed)".to_string(),
        (_, false) => "  (not yet confirmed -- can still be rolled back)".to_string(),
    };
    format!("{short_reference}...{note}  {state}{standing}")
}

/// Polls once a second for the round number to advance (see
/// `Node::current_round`), then syncs with peers (self-healing against
/// any live block announcement this node happened to miss, e.g. from a
/// brief connectivity blip) and runs that round. Simpler than computing
/// the exact next boundary from outside `Node`, at the cost of up to ~1s
/// of jitter -- negligible next to the 60s round length.
///
/// Sync and gossip only happen once per *round* change, but
/// `run_round` is also re-attempted on every *slot* change within the
/// same round (see `Node::current_slot`) -- that's what lets proposer
/// fallback actually happen: if the primary pick hasn't produced a block
/// by the time the next slot starts, this node re-checks whether it's
/// now the fallback candidate's turn.
async fn run_round_scheduler(node: Arc<Node>) {
    // Halfway through a round, so its block has reached everyone by then.
    const HEARTBEAT_FROM_SLOT: usize = 3;
    // How often starting members listed by host name are looked up again.
    // Gossip usually has their new address sooner; this is for when it hasn't.
    const SEED_LOOKUP_EVERY_ROUNDS: u64 = 10;

    let mut last_round = node.current_round();
    let mut last_attempted: Option<(u64, usize)> = None;
    loop {
        tokio::time::sleep(Duration::from_secs(1)).await;
        let round = node.current_round();
        if round != last_round {
            last_round = round;

            // A new address from the provider is noticed within a round,
            // and announced by the gossip right below.
            node.refresh_public_addr().await;
            if round % SEED_LOOKUP_EVERY_ROUNDS == 0 {
                node.refresh_seed_peers().await;
            }
            let caught_up = node.sync_with_peers().await;
            if caught_up > 0 {
                println!("\nsynced {caught_up} block(s) from peers");
            }
            // Beside the round, not before it: gossip waits for its slowest
            // peer, and nothing this round's proposal needs comes from it.
            let gossiping = Arc::clone(&node);
            tokio::spawn(async move {
                let discovered = gossiping.gossip_peers().await;
                if discovered > 0 {
                    println!("\nlearned or corrected {discovered} peer address(es) via gossip");
                }
            });
        }

        let slot = node.current_slot();
        if slot >= HEARTBEAT_FROM_SLOT {
            node.send_heartbeat().await;
            if let Some(reason) = node.unknown_update_due().await {
                eprintln!("\n{reason}");
                std::process::exit(3);
            }
            node.reload_votes().await;
            if node.commit_seed_if_needed().await {
                println!("\nhash chain for the committee seed passed to the committee, waiting for a block");
            }
            if node.sign_anchor_if_needed().await {
                println!("\nanchor signed and passed to the committee");
            }
            if node.resume_if_waiting().await {
                println!("\nthis node carries the updates in force again: back in the draw once a block takes it");
            }
            match node.register_if_needed().await {
                Some(true) => println!("\nregistration passed on by a pool, waiting for a block"),
                Some(false) => eprintln!("\nno pool took this node's registration, trying again in 5 minutes"),
                None => {}
            }
        }
        if last_attempted == Some((round, slot)) {
            continue;
        }
        last_attempted = Some((round, slot));

        match node.run_round(round, slot).await {
            Ok(Some(block)) => println!(
                "\n[round {round} slot {slot}] proposed a block with {} transaction(s), certified by {} validator(s){}",
                block.transactions.len(),
                block.votes.len(),
                if slot > 0 { " (proposer fallback)" } else { "" }
            ),
            Ok(None) => {}
            Err(err) => eprintln!("\n[round {round} slot {slot}] error: {err}"),
        }
    }
}

async fn run_repl(node: Arc<Node>, gate: Arc<depan_node::paygate::PayGate>, pay_key_files: Arc<depan_node::paykeys::PayKeyFiles>) -> Result<()> {
    println!("Type 'help' for commands.\n> ");
    let mut lines = BufReader::new(tokio::io::stdin()).lines();
    let mut explicit_quit = false;

    while let Some(line) = lines.next_line().await? {
        let parts: Vec<&str> = line.split_whitespace().collect();
        match parts.as_slice() {
            [] => {}
            ["help"] => print_help(),
            ["address"] => println!("{}", node.address()),
            ["balance"] => println!("{}", format_amount(node.balance(&node.address()).await)),
            ["balance", addr] => match addr.parse::<Address>() {
                Ok(a) => println!("{}", format_amount(node.balance(&a).await)),
                Err(e) => println!("invalid address: {e}"),
            },
            ["nonce"] => println!("{}", node.next_nonce(&node.address()).await),
            ["send", addr, amount] => match (addr.parse::<Address>(), parse_amount(amount)) {
                (Ok(to), Ok(amount)) => match depan_node::paygate::send_from_console(&node, &gate, to, amount).await {
                    Ok(outcome) => {
                        println!("{outcome:?}");
                        if outcome.is_approved() {
                            println!("Not paid yet: nodes hold it until a block carries it. Check with `balance`.");
                        }
                    }
                    Err(e) => println!("error: {e}"),
                },
                _ => println!("usage: send <address> <amount-in-DePaN>"),
            },
            #[cfg(feature = "testnet-mint")]
            ["credit", addr, amount] => match (addr.parse::<Address>(), parse_amount(amount)) {
                (Ok(a), Ok(amount)) => match node.credit_genesis(a, amount).await {
                    Ok(()) => println!(
                        "credited {} to {a} (local ledger only -- testnet shortcut, not broadcast)",
                        format_amount(amount)
                    ),
                    Err(e) => println!("error: {e}"),
                },
                _ => println!("usage: credit <address> <amount-in-DePaN>  (testnet only)"),
            },
            // Named explicitly rather than falling through to "unknown
            // command", so an operator who reaches for them on a build
            // that can't mint learns why instead of doubting the spelling.
            #[cfg(not(feature = "testnet-mint"))]
            ["credit", ..] => {
                println!("this build has no minting commands -- see the `testnet-mint` feature")
            }
            ["updates"] => {
                let updates = node.updates().await;
                if updates.is_empty() {
                    println!("Geen updatevoorstellen in de keten.");
                }
                for update in updates {
                    let vote = match update.my_vote {
                        Some(true) => "voor",
                        Some(false) => "tegen",
                        None => "geen keuze",
                    };
                    println!(
                        "update {} \"{}\" versie {} ({}), anker {}, stemming sluit in ronde {}: {}, {}",
                        update.id,
                        update.title,
                        update.version,
                        update.status,
                        update.activation_anchor,
                        update.closing_round,
                        if update.installed { "geinstalleerd" } else { "niet geinstalleerd" },
                        vote
                    );
                    for link in &update.info {
                        println!("    {link}");
                    }
                }
            }
            ["vote", id, choice] => {
                let yes = match *choice {
                    "voor" | "for" | "yes" | "ja" => Some(true),
                    "tegen" | "against" | "no" | "nee" => Some(false),
                    _ => None,
                };
                match (id.parse::<u32>(), yes) {
                    (Ok(id), Some(yes)) => match node.set_vote(id, yes).await {
                        Ok(()) => println!("Stem op update {id}: {}", if yes { "voor" } else { "tegen" }),
                        Err(err) => println!("{err}"),
                    },
                    _ => println!("gebruik: vote <id> voor|tegen"),
                }
            }
            ["paykey"] => {
                let ours = pay_key_files.load().unwrap_or_default();
                let state = node.pay_key_state(&node.address()).await;
                for line in depan_node::paykeys::describe(node.pay_keys_in_force().await, state.as_ref(), &ours, node.current_round()) {
                    println!("{line}");
                }
            }
            ["paykey", "request"] => {
                let state = node.pay_key_state(&node.address()).await;
                if !node.pay_keys_in_force().await {
                    println!("De regel van de betaalsleutel geldt nog niet op deze keten.");
                } else if state.as_ref().is_some_and(|state| state.request.is_some()) {
                    println!("Er wacht al een aanvraag. Een tweede zou ze allebei ongeldig maken en het adres 72 uur sluiten.");
                } else {
                    match pay_key_files.create() {
                        Ok(key) => {
                            node.set_pay_keys(pay_key_files.load().unwrap_or_default());
                            if node.request_pay_key(key.public_key()).await {
                                println!("Aangevraagd. De nieuwe betaalsleutel geldt 72 uur nadat een blok de aanvraag draagt.");
                                println!("Tot dan betaalt de sleutel die nu geldt; daarna alleen de nieuwe.");
                            } else {
                                println!("Deze node nam de aanvraag niet aan: heeft dit adres al eens betaald?");
                            }
                        }
                        Err(e) => println!("{e}"),
                    }
                }
            }
            ["paykey", "reject", rest @ ..] => {
                let move_to = match rest {
                    [] => Ok(None),
                    [addr] => addr.parse::<Address>().map(Some).map_err(|e| e.to_string()),
                    _ => Err("gebruik: paykey reject [<adres>]".to_string()),
                };
                match move_to {
                    Ok(move_to) => match node.reject_pay_key(move_to).await {
                        Ok(true) => println!(
                            "Afgewezen{}. Ze telt zodra een blok de afwijzing draagt.",
                            move_to.map(|to| format!(", en je saldo gaat naar {to}")).unwrap_or_default()
                        ),
                        Ok(false) => println!("Deze node nam de afwijzing niet aan."),
                        Err(e) => println!("{e}"),
                    },
                    Err(e) => println!("{e}"),
                }
            }
            ["chain"] => {
                let state = node.state_fingerprint().await;
                println!("chain height: {}", node.chain_len().await);
                println!("state root:   {} (at block {})", state.root, state.height);
            }
            ["peers"] => {
                let mut known = node.known_peers().await;
                known.sort_by_key(|(address, _)| *address);
                println!("{} known peer(s):", known.len());
                for (address, addr) in known {
                    println!("  - {address} @ {addr}");
                }
            }
            ["validators"] => {
                let excluded = node.excluded_validators().await;
                if excluded.is_empty() {
                    println!("no validators excluded");
                } else {
                    println!("excluded validators (proven fault -- see depan_core::Fault):");
                    for address in excluded {
                        println!("  - {address}");
                    }
                }
                println!("uptime scores (proposer-selection weight, see README):");
                let mut addresses = node.validator_addresses();
                addresses.sort();
                for address in addresses {
                    println!("  - {address}: {:.4}", node.uptime_score(&address).await);
                }
            }
            ["committee"] => {
                let committee = node.committee().await;
                println!("{} committee member(s) this hour:", committee.len());
                for address in committee {
                    println!("  - {address}");
                }
            }
            ["registry"] => {
                let registry = node.registry().await;
                println!(
                    "{} pool(s), room for {} more:",
                    registry.pools().len(),
                    registry.free_pool_places()
                );
                for (address, pool) in registry.pools() {
                    println!("  - {address} @ {} (since round {})", pool.endpoint, pool.joined_round);
                }
                println!("{} node(s):", registry.nodes().len());
                for (address, entry) in registry.nodes() {
                    println!("  - {address} @ {} (since round {})", entry.socket_addr, entry.joined_round);
                }
            }
            ["pool-apply", endpoint] => match node.apply_as_pool(endpoint).await {
                Ok(()) => println!("enough approvals, waiting for a block"),
                Err(e) => println!("not accepted: {e}"),
            },
            ["quit"] | ["exit"] => {
                explicit_quit = true;
                break;
            }
            _ => println!("unknown command, type 'help'"),
        }
        print!("> ");
        use std::io::Write;
        std::io::stdout().flush().ok();
    }

    if !explicit_quit {
        // stdin closed (EOF) without an explicit quit -- e.g. no TTY, or
        // input was redirected from a finite file. The node itself (
        // listener + round scheduler, both running as spawned background
        // tasks) should keep going rather than exiting with it; only an
        // explicit quit/exit or Ctrl+C should stop the process.
        println!("\nstdin closed; node keeps running in the background. Press Ctrl+C to stop.");
        tokio::signal::ctrl_c().await.ok();
    }
    println!("shutting down");
    Ok(())
}

fn print_help() {
    println!("commands:");
    println!("  address                    show this node's own address");
    println!("  balance [<address>]        show balance (defaults to own address)");
    println!("  nonce                      show this node's next transaction nonce");
    println!("  send <address> <amount>    sign and broadcast a payment (amount in DePaN, e.g. 1.5)");
    #[cfg(feature = "testnet-mint")]
    {
        println!("  credit <address> <amount>  testnet-only: credit an address directly (not broadcast)");
    }
    println!("  chain                      show local chain height and state root");
    println!("  updates                    update proposals on the chain, and this node's part in them");
    println!("  vote <id> voor|tegen       vote on an update this version carries");
    println!("  paykey                     this address's payment key, and requests for a new one");
    println!("  paykey request             ask for a new payment key (takes effect after 72 hours)");
    println!("  paykey reject [<address>]  turn a request down, moving the balance to <address>");
    println!("  peers                      show known peer addresses (gossip-corrected)");
    println!("  validators                 show excluded validators and everyone's uptime score");
    println!("  registry                   show the nodes and pools listed in the chain, and room for more pools");
    println!("  committee                  show who votes on blocks this hour");
    println!("  pool-apply <endpoint>      stand as a pool, reachable there (once a day)");
    println!("  quit / exit                stop this node");
}

/// Parses a decimal DePaN amount (e.g. "1.5") into smallest units. See
/// [`depan_core::UNITS_PER_COIN`].
fn parse_amount(s: &str) -> Result<u64> {
    amount::parse(s).map_err(|e| anyhow::anyhow!(e))
}

fn format_amount(units: u64) -> String {
    amount::describe(units)
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock is set before 1970")
        .as_secs()
}

#[cfg(test)]
mod address_tests {
    use super::*;

    fn addr(text: &str) -> SocketAddr {
        text.parse().unwrap()
    }

    fn ip(text: &str) -> Endpoint {
        Endpoint::Ip(addr(text))
    }

    fn fixed(text: &str) -> PublicAddr {
        PublicAddr::Fixed(addr(text))
    }

    #[test]
    fn a_starting_member_listens_and_is_reached_where_the_config_says() {
        let here = addr("1.2.3.4:7100");
        assert_eq!(node_addresses(Some(&ip("1.2.3.4:7100")), None, None), Ok((here, fixed("1.2.3.4:7100"))));
    }

    #[test]
    fn a_starting_member_behind_a_router_listens_locally_and_stays_known_by_the_config() {
        let local = addr("0.0.0.0:7100");
        assert_eq!(
            node_addresses(Some(&ip("1.2.3.4:7100")), Some(local), None),
            Ok((local, fixed("1.2.3.4:7100")))
        );
    }

    #[test]
    fn a_starting_member_listed_by_host_name_listens_everywhere_and_finds_its_address() {
        let named = Endpoint::parse("node.example.org:7101").unwrap();
        assert_eq!(
            node_addresses(Some(&named), None, None),
            Ok((addr("0.0.0.0:7101"), PublicAddr::Auto { port: 7101, start_from: Some(named.clone()) }))
        );
        // Unless it is told where it is.
        assert_eq!(
            node_addresses(Some(&named), None, Some(Public::Fixed(addr("203.0.113.7:7101")))),
            Ok((addr("0.0.0.0:7101"), fixed("203.0.113.7:7101")))
        );
    }

    #[test]
    fn behind_a_router_a_node_publishes_another_address_than_it_listens_on() {
        let (local, public) = (addr("0.0.0.0:7100"), addr("203.0.113.7:7200"));
        assert_eq!(node_addresses(None, Some(local), Some(Public::Fixed(public))), Ok((local, PublicAddr::Fixed(public))));
    }

    #[test]
    fn a_remembered_port_counts_only_for_the_default_it_moved_from() {
        assert_eq!(remembered_port("7101\n", 7100), Some(7101));
        assert_eq!(remembered_port("7100", 7100), Some(7100));
        assert_eq!(remembered_port("7109", 7100), Some(7109));
        // The default was changed to 7200 since: 7101 is from before.
        assert_eq!(remembered_port("7101", 7200), None);
        assert_eq!(remembered_port("7110", 7100), None);
        assert_eq!(remembered_port("7099", 7100), None);
        assert_eq!(remembered_port("65535", 65530), Some(65535));
        assert_eq!(remembered_port("rommel", 7100), None);
    }

    #[test]
    fn a_default_listen_gives_way_to_the_port_the_config_lists() {
        let home = addr("0.0.0.0:7100");
        // A new node: the default is where it listens.
        assert_eq!(Listen::UnlessListed(home).resolve(false), Some(home));
        // A starting member's words on the same PC: the listed port, so
        // what it publishes and where it listens are the same port.
        assert_eq!(Listen::UnlessListed(home).resolve(true), None);
        let named = Endpoint::parse("node.example.org:7202").unwrap();
        assert_eq!(
            node_addresses(Some(&named), Listen::UnlessListed(home).resolve(true), Some(Public::Auto)),
            Ok((addr("0.0.0.0:7202"), PublicAddr::Auto { port: 7202, start_from: Some(named.clone()) }))
        );
        // --listen still means what it says.
        assert_eq!(Listen::Here(home).resolve(true), Some(home));
        assert_eq!(Listen::AsListed.resolve(true), None);
    }

    #[test]
    fn with_public_auto_a_node_publishes_the_port_it_listens_on() {
        let local = addr("0.0.0.0:7100");
        assert_eq!(
            node_addresses(None, Some(local), Some(Public::Auto)),
            Ok((local, PublicAddr::Auto { port: 7100, start_from: None }))
        );
    }

    #[test]
    fn without_public_a_node_is_reached_where_it_listens() {
        let here = addr("203.0.113.7:7100");
        assert_eq!(node_addresses(None, Some(here), None), Ok((here, PublicAddr::Fixed(here))));
    }

    #[test]
    fn nobody_can_be_told_to_connect_to_every_local_address() {
        assert!(node_addresses(None, Some(addr("0.0.0.0:7100")), None).unwrap_err().contains("--public"));
        assert!(node_addresses(None, Some(addr("[::]:7100")), None).is_err());
        assert!(node_addresses(None, Some(addr("1.2.3.4:7100")), Some(Public::Fixed(addr("0.0.0.0:7100")))).is_err());
    }

    #[test]
    fn a_node_outside_the_config_has_to_say_where_to_listen() {
        assert!(node_addresses(None, None, None).unwrap_err().contains("--listen"));
        assert!(node_addresses(None, None, Some(Public::Fixed(addr("1.2.3.4:7100")))).is_err());
        assert!(node_addresses(None, None, Some(Public::Auto)).is_err());
    }

    #[test]
    fn public_takes_an_address_or_auto() {
        assert_eq!(parse_public("auto"), Ok(Public::Auto));
        assert_eq!(parse_public("AUTO"), Ok(Public::Auto));
        assert_eq!(parse_public("203.0.113.7:7100"), Ok(Public::Fixed(addr("203.0.113.7:7100"))));
        assert!(parse_public("somewhere").is_err());
    }

    #[test]
    fn a_config_with_a_host_name_parses() {
        let config: ValidatorConfig = serde_json::from_str(
            r#"{"name":"nas","socket_addr":"node.example.org:7101","address":"x","public_key":"y"}"#,
        )
        .unwrap();
        assert_eq!(config.socket_addr, Endpoint::Host { host: "node.example.org".into(), port: 7101 });
        let bad = serde_json::from_str::<ValidatorConfig>(r#"{"name":"nas","socket_addr":"nas","address":"x","public_key":"y"}"#);
        assert!(bad.is_err(), "no port");
    }
}

/// `depan-node release ...`: see `docs/update-ontwerp.md` §3 and §4.
async fn run_release(action: ReleaseAction) -> Result<()> {
    use depan_core::{Registration, UpdateProposal, UpdateWithdrawal};
    match action {
        ReleaseAction::Key { key } => {
            let loaded = wallet_store::load(&key).map_err(|e| anyhow::anyhow!(e))?;
            println!("{}", hex::encode(loaded.keypair.public_key().to_bytes()));
            Ok(())
        }
        ReleaseAction::Sign { key, config, proposal } => {
            let chain_id = load_config(&config)?.chain_id;
            let mut update: UpdateProposal = serde_json::from_str(&std::fs::read_to_string(&proposal)?)
                .with_context(|| format!("{} is not an update proposal", proposal.display()))?;
            let loaded = wallet_store::load(&key).map_err(|e| anyhow::anyhow!(e))?;
            let mine = loaded.keypair.public_key().to_bytes();
            update.signatures.retain(|(key, _)| *key != mine);
            update.sign(&loaded.keypair, chain_id);
            std::fs::write(&proposal, serde_json::to_vec_pretty(&update)?)?;
            println!("Getekend: update {} \"{}\", nu {} handtekening(en).", update.id, update.title, update.signatures.len());
            Ok(())
        }
        ReleaseAction::Withdraw { key, config, id, file } => {
            let chain_id = load_config(&config)?.chain_id;
            let mut withdrawal: UpdateWithdrawal = match std::fs::read_to_string(&file) {
                Ok(text) => serde_json::from_str(&text)?,
                Err(_) => UpdateWithdrawal { id, signatures: Vec::new() },
            };
            if withdrawal.id != id {
                bail!("{} trekt update {} in, niet {id}", file.display(), withdrawal.id);
            }
            let loaded = wallet_store::load(&key).map_err(|e| anyhow::anyhow!(e))?;
            let mine = loaded.keypair.public_key().to_bytes();
            withdrawal.signatures.retain(|(key, _)| *key != mine);
            withdrawal.sign(&loaded.keypair, chain_id);
            std::fs::write(&file, serde_json::to_vec_pretty(&withdrawal)?)?;
            println!("Intrekking van update {id} getekend, nu {} handtekening(en).", withdrawal.signatures.len());
            Ok(())
        }
        ReleaseAction::Submit { config, file } => {
            let config = load_config(&config)?;
            let text = std::fs::read_to_string(&file)?;
            let registration = if let Ok(proposal) = serde_json::from_str::<UpdateProposal>(&text) {
                Registration::UpdateProposal(proposal)
            } else {
                Registration::UpdateWithdrawal(serde_json::from_str::<UpdateWithdrawal>(&text).context("not a proposal or a withdrawal")?)
            };
            let mut reached = 0;
            for validator in &config.validators {
                let Some(addr) = validator.socket_addr.resolve().await else {
                    continue;
                };
                let sent = tokio::time::timeout(Duration::from_secs(10), async {
                    let mut stream = tokio::net::TcpStream::connect(addr).await.ok()?;
                    depan_node::wire::write_message(&mut stream, &depan_node::Request::ProposeRegistration(registration.clone())).await.ok()?;
                    depan_node::wire::read_message::<_, depan_node::Response>(&mut stream).await.ok()
                })
                .await
                .ok()
                .flatten();
                if sent.is_some() {
                    reached += 1;
                }
            }
            if reached == 0 {
                bail!("geen enkele node uit de config bereikt");
            }
            println!("Doorgegeven aan {reached} node(s). Het staat in de keten zodra een blok het meeneemt.");
            Ok(())
        }
    }
}

/// Answer phones on the node's own port, and keep `depan-node pair` told
/// where this node is: see [`depan_node::remote`].
fn start_remote(
    node: &Arc<Node>,
    wallet: &Arc<depan_node::api::WalletApi>,
    wallet_path: &Path,
    channel_key: depan_crypto::KeyPair,
    wallet_key: PublicKey,
    chain: u64,
    listen_addr: SocketAddr,
) {
    let book = DeviceBook::new(DeviceBook::path_for(wallet_path));
    let remote = Arc::new(Remote::new(Arc::clone(wallet), book, channel_key, wallet_key, chain));
    remote.set_node(node);
    if let Err(e) = remote.publish(listen_addr, node.public_addr()) {
        eprintln!("phones: {e}");
    }
    let on = remote.book().read().map(|d| d.enabled).unwrap_or(false);
    println!(
        "  phones:    {} (`depan-node remote on|off`, `depan-node pair`)",
        if on { "on" } else { "off" }
    );
    node.set_remote(Arc::clone(&remote));
    let node = Arc::clone(node);
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(Duration::from_secs(60)).await;
            let _ = remote.publish(listen_addr, node.public_addr());
        }
    });
}

fn device_book(wallet: &Path) -> DeviceBook {
    DeviceBook::new(DeviceBook::path_for(wallet))
}

fn run_remote(wallet: &Path, action: RemoteAction) -> Result<()> {
    let book = device_book(wallet);
    match action {
        RemoteAction::On | RemoteAction::Off => {
            let on = matches!(action, RemoteAction::On);
            book.change(|d| d.enabled = on).map_err(anyhow::Error::msg)?;
            if on {
                println!("Phones are on: paired phones can reach this wallet's node, and `depan-node pair` pairs a new one.");
            } else {
                println!("Phones are off: no phone gets in, paired or not. Their pairing is kept.");
            }
        }
        RemoteAction::Status => {
            let d = book.read().map_err(anyhow::Error::msg)?;
            println!("phones:    {}", if d.enabled { "on" } else { "off" });
            println!("paired:    {}", d.devices.len());
            println!("2FA:       {}", if d.totp.is_some() { "on" } else { "off" });
            match &d.node {
                Some(info) => {
                    println!("node:      {} on {}", info.address, info.reachable.as_deref().unwrap_or(&info.listening));
                    println!("key:       {}", info.fingerprint);
                }
                None => println!("node:      not started yet with this wallet"),
            }
        }
    }
    Ok(())
}

async fn run_pair(wallet: &Path, node: Option<String>, no_confirm: bool) -> Result<()> {
    use depan_node::devices::{PairingState, CODE_SECS};

    let book = device_book(wallet);
    let pairing = book.start_pairing(node, !no_confirm).map_err(|e| {
        if e.starts_with("phones are off") {
            anyhow::anyhow!("phones are off: turn them on with `depan-node remote on --wallet {}`", wallet.display())
        } else {
            anyhow::Error::msg(e)
        }
    })?;
    let host = &pairing.link.node;
    if pairing.local_only {
        println!("Note: {host} is only reachable on this network. For a phone elsewhere, give `--node <host:port>`.");
    }
    println!("{}", terminal_qr(&pairing.link.to_uri())?);
    println!("Scan this in the DePaN app: Pair with your node -> Scan QR.");
    println!("Cannot scan? Type:  {host}   code {}", depan_remote::pairing::grouped(&pairing.link.code));
    println!("Valid for {} minutes, for one phone.", CODE_SECS / 60);

    let id = pairing.id;
    loop {
        tokio::time::sleep(Duration::from_millis(500)).await;
        match book.pairing_state(&id).map_err(anyhow::Error::msg)? {
            PairingState::Waiting | PairingState::Allowed => {}
            PairingState::Paired { id: device, name } => {
                book.forget_pairing(&id).map_err(anyhow::Error::msg)?;
                println!("Paired: \"{name}\" ({device}). `depan-node devices` lists it, and revokes it.");
                return Ok(());
            }
            PairingState::Gone => {
                book.forget_pairing(&id).map_err(anyhow::Error::msg)?;
                bail!("the code expired: run `depan-node pair` again");
            }
            PairingState::Asking { name, words } => {
                println!();
                println!("\"{name}\" wants to pair.");
                println!("Check words on the phone:  {}", words.join(" . "));
                println!("Only allow it if they are the same words, in the same order. Allow? [y/N]");
                let answer = tokio::task::spawn_blocking(|| {
                    let mut line = String::new();
                    std::io::stdin().read_line(&mut line).map(|_| line)
                })
                .await??;
                let yes = matches!(answer.trim().to_lowercase().as_str(), "y" | "yes" | "j" | "ja");
                // False when the code ran out, or was answered elsewhere
                // (the desktop app), while this one waited for a key.
                let answered = book.answer_pairing(&id, yes).map_err(anyhow::Error::msg)?;
                if !yes && answered {
                    println!("Declined: the phone is told so, and the code is gone.");
                    return Ok(());
                }
            }
        }
    }
}

fn run_devices(wallet: &Path, action: DevicesAction) -> Result<()> {
    let book = device_book(wallet);
    let now = now_unix();
    let changed = |found: bool, what: &str| -> Result<()> {
        if found {
            println!("{what}");
            Ok(())
        } else {
            bail!("no paired phone with that id: `depan-node devices` lists them")
        }
    };
    match action {
        DevicesAction::List => {
            let d = book.read().map_err(anyhow::Error::msg)?;
            println!(
                "phones {} . 2FA {} . new phones get a limit of {} a day",
                if d.enabled { "on" } else { "off" },
                if d.totp.is_some() { "on" } else { "off" },
                amount::coins(d.default_limit)
            );
            if d.devices.is_empty() {
                println!("No phones paired. `depan-node pair` pairs one.");
            }
            for x in &d.devices {
                println!();
                println!("{}  \"{}\"{}", x.id, x.name, if x.locked { "  LOCKED (wrong PINs)" } else { "" });
                println!(
                    "  may {}, limit {} a day, {} paid today, PIN {}",
                    match x.rights {
                        depan_remote::messages::Rights::Pay => "pay",
                        depan_remote::messages::Rights::View => "only look",
                    },
                    amount::coins(x.daily_limit),
                    amount::coins(x.spent_today(now)),
                    if x.pin.is_some() { "yes" } else { "no" }
                );
                println!(
                    "  paired {} ago by {}, last seen {} ago from {}",
                    ago(now, x.paired_at),
                    if x.paired_by == "words" { "the 24 words" } else { "QR code" },
                    ago(now, x.last_seen),
                    x.last_ip
                );
            }
        }
        DevicesAction::Revoke { id } => {
            let found = book
                .change(|d| {
                    let before = d.devices.len();
                    d.devices.retain(|x| x.id != id);
                    d.devices.len() != before
                })
                .map_err(anyhow::Error::msg)?;
            changed(found, "Revoked: that phone can do nothing from its next request on.")?;
        }
        DevicesAction::Limit { id, amount: text } => {
            let units = amount::parse(&text).map_err(anyhow::Error::msg)?;
            let found = book
                .change(|d| d.device_mut(&id).map(|x| x.daily_limit = units).is_some())
                .map_err(anyhow::Error::msg)?;
            changed(found, &format!("Daily limit now {}.", amount::coins(units)))?;
        }
        DevicesAction::Rights { id, rights } => {
            let rights = match rights.as_str() {
                "pay" | "betalen" => depan_remote::messages::Rights::Pay,
                "view" | "kijken" => depan_remote::messages::Rights::View,
                other => bail!("'{other}': choose view or pay"),
            };
            let found = book
                .change(|d| d.device_mut(&id).map(|x| x.rights = rights).is_some())
                .map_err(anyhow::Error::msg)?;
            changed(found, "Changed.")?;
        }
        DevicesAction::DefaultLimit { amount: text } => {
            let units = amount::parse(&text).map_err(anyhow::Error::msg)?;
            book.change(|d| d.default_limit = units).map_err(anyhow::Error::msg)?;
            println!("New phones get a limit of {} a day.", amount::coins(units));
        }
        DevicesAction::Unlock { id } => {
            let found = book
                .change(|d| {
                    d.device_mut(&id)
                        .map(|x| {
                            x.locked = false;
                            x.pin_failures = 0;
                        })
                        .is_some()
                })
                .map_err(anyhow::Error::msg)?;
            changed(found, "Unlocked: the phone can log in with its PIN again.")?;
        }
        DevicesAction::TwoFactor { state } => match state.as_str() {
            "on" | "aan" => {
                let d = book.read().map_err(anyhow::Error::msg)?;
                if d.totp.is_some() {
                    bail!("2FA is on already");
                }
                let account = d.node.map(|n| n.address).unwrap_or_else(|| "wallet".into());
                let secret = depan_node::totp::new_secret();
                println!("{}", terminal_qr(&depan_node::totp::otpauth_uri(&secret, &account))?);
                println!("Scan this with an authenticator app, or type the key: {secret}");
                println!("Then give the six digits it shows:");
                let code = read_line()?;
                if !depan_node::totp::verify(&secret, &code, now_unix()) {
                    bail!("that code does not match: 2FA stays off. Try again");
                }
                book.change(|d| d.totp = Some(secret)).map_err(anyhow::Error::msg)?;
                println!("2FA is on.");
            }
            "off" | "uit" => {
                let Some(secret) = book.read().map_err(anyhow::Error::msg)?.totp else {
                    bail!("2FA is off already");
                };
                println!("The six digits from the authenticator app:");
                let code = read_line()?;
                if !depan_node::totp::verify(&secret, &code, now_unix()) {
                    bail!("that code does not match: 2FA stays on");
                }
                book.change(|d| d.totp = None).map_err(anyhow::Error::msg)?;
                println!("2FA is off.");
            }
            other => bail!("'{other}': choose on or off"),
        },
    }
    Ok(())
}

fn read_line() -> Result<String> {
    let mut line = String::new();
    std::io::stdin().read_line(&mut line)?;
    Ok(line.trim().to_string())
}

fn ago(now: u64, then: u64) -> String {
    let secs = now.saturating_sub(then);
    match secs {
        0..120 => format!("{secs} s"),
        120..7200 => format!("{} min", secs / 60),
        7200..172_800 => format!("{} h", secs / 3600),
        _ => format!("{} days", secs / 86_400),
    }
}

/// A QR code in the terminal, in half blocks: two rows of modules a line.
/// Light on dark, for a terminal with a dark background; phone cameras
/// read it either way round.
fn terminal_qr(text: &str) -> Result<String> {
    use qrcode::render::unicode::Dense1x2;
    let code = qrcode::QrCode::new(text.as_bytes()).context("making the QR code")?;
    Ok(code.render::<Dense1x2>().dark_color(Dense1x2::Light).light_color(Dense1x2::Dark).quiet_zone(true).build())
}
