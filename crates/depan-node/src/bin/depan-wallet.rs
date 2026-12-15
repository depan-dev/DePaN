//! A light wallet with a browser for a face.
//!
//! The light wallet already does everything a person needs -- balance,
//! sending, received payments, references -- but only from a terminal,
//! and only to someone who can speak the node's binary protocol. A
//! browser can speak neither. This holds the key, speaks the protocol,
//! and serves a page.
//!
//! It listens on the loopback interface only, and every call carries a
//! token printed at startup. Both matter: a browser will let any page
//! you happen to have open POST to `127.0.0.1` without asking anybody,
//! so a wallet that signs payments on request is a wallet any website
//! can empty. See [`depan_node::http::is_authentic`].
//!
//! The routes themselves live in [`depan_node::api`], shared with
//! `depan-node run --api`, so the page gets the same answers from either.

use std::path::PathBuf;
use std::sync::Arc;

use anyhow::{Context, Result};
use clap::Parser;
use depan_core::ChainId;
use depan_crypto::random_bytes32;
use depan_node::api::{bind_loopback, Api, WalletApi};
use depan_node::paygate::PayGate;
use depan_node::{wallet_store, LightWallet, RequestBook};
use serde::Deserialize;

#[derive(Parser)]
#[command(name = "depan-wallet", version, about = "DePaN light wallet, in a browser")]
struct Cli {
    #[arg(long, default_value = "wallet.txt")]
    wallet: PathBuf,
    #[arg(long, default_value = "network.json")]
    config: PathBuf,
    /// Loopback port to serve on. Never anything else: this process
    /// holds a private key and signs on request.
    #[arg(long, default_value = "8577")]
    port: u16,
}

#[derive(Deserialize)]
struct NetworkConfig {
    chain_id: ChainId,
    genesis_time: u64,
    validators: Vec<ValidatorConfig>,
}

#[derive(Deserialize)]
struct ValidatorConfig {
    socket_addr: String,
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();

    let loaded = wallet_store::load(&cli.wallet).map_err(|e| anyhow::anyhow!(e))?;
    if loaded.was_plain_text {
        eprintln!("{}", wallet_store::plain_text_warning(&cli.wallet));
        eprintln!();
    }

    let config_text = depan_node::files::read_text(&cli.config).with_context(|| format!("reading {}", cli.config.display()))?;
    // A chain_id derived from a genesis has to be that genesis's, or this
    // wallet would sign for a chain nobody runs.
    let chain = depan_node::network_file::check(&config_text)
        .map_err(|e| anyhow::anyhow!(e))
        .with_context(|| format!("in {}", cli.config.display()))?;
    let config: NetworkConfig = serde_json::from_str(&config_text).with_context(|| format!("parsing {}", cli.config.display()))?;
    let peers = depan_node::endpoint::resolve_all(config.validators.iter().map(|v| &v.socket_addr)).await;

    let token = hex::encode(random_bytes32());
    let now_round = depan_node::paygate::round_now(config.genesis_time);
    let gate = PayGate::open(PayGate::path_for(&cli.wallet), now_round).map_err(anyhow::Error::msg)?;
    let wallet = WalletApi::new(
        LightWallet::new(loaded.keypair, config.chain_id, peers)
            .with_pay_keys(loaded.pay_keys.into_iter().map(Arc::new).collect()),
        config.genesis_time,
        RequestBook::path_for(&cli.wallet),
        Arc::new(gate),
    );
    let address = wallet.address();

    // Loopback, spelled out rather than taken from a flag. There is no
    // argument for which this should be reachable from a network.
    let listener = bind_loopback(cli.port).await.map_err(|e| anyhow::anyhow!(e))?;
    println!("DePaN wallet for {address}");
    println!();
    println!("  http://127.0.0.1:{}/?token={token}", cli.port);
    println!();
    println!("Open that in a browser. The link carries a one-time token for this");
    println!("run; the page drops it from the address bar as soon as it loads, and");
    println!("a new one is issued every time this starts. Without it nothing here");
    println!("answers -- which is what stops another site you have open from");
    println!("spending your money.");

    Arc::new(Api::new(token, wallet, None).with_chain(Some(chain))).serve(listener).await?;
    Ok(())
}
