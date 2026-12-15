//! A wallet's payment keys on this machine: the files they live in, what the
//! chain says about them, and the node watching over them. The rule itself is
//! `depan_core::paykey`; the design `docs/betaalsleutel-ontwerp.md`.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use depan_core::{PayKeyState, KEY_WAIT_ROUNDS};
use depan_crypto::{Hash256, KeyPair};
use zeroize::Zeroizing;

use crate::wallet_store;

/// How often a running node looks at its address's payment keys.
const WATCH_EVERY: Duration = Duration::from_secs(60);

/// The payment key files beside one wallet, with what opens them.
pub struct PayKeyFiles {
    wallet: PathBuf,
    passphrase: Option<Zeroizing<String>>,
}

impl PayKeyFiles {
    /// `passphrase`: what opened the wallet, `None` for a plain-text one.
    pub fn new(wallet: PathBuf, passphrase: Option<Zeroizing<String>>) -> Self {
        PayKeyFiles { wallet, passphrase }
    }

    /// The same files with the same passphrase, for a second owner.
    pub fn clone_of(other: &PayKeyFiles) -> Self {
        PayKeyFiles { wallet: other.wallet.clone(), passphrase: other.passphrase.clone() }
    }

    fn passphrase(&self) -> Option<&str> {
        self.passphrase.as_deref().map(String::as_str)
    }

    /// The payment keys in the files now, the one in force first.
    pub fn load(&self) -> Result<Vec<Arc<KeyPair>>, String> {
        Ok(wallet_store::open_pay_keys(&self.wallet, self.passphrase())?.into_iter().map(Arc::new).collect())
    }

    /// A new payment key, kept as the one that waits.
    pub fn create(&self) -> Result<KeyPair, String> {
        wallet_store::new_pay_key(&self.wallet, self.passphrase())
    }

    /// If the key that waited is the one the chain now has in force, make it
    /// the one in force here too. Returns whether it did.
    pub fn settle(&self, in_force: &[u8]) -> Result<bool, String> {
        let [_, next] = wallet_store::pay_key_paths(&self.wallet);
        if !next.exists() {
            return Ok(false);
        }
        let keys = wallet_store::open_pay_keys(&self.wallet, self.passphrase())?;
        // The waiting one is last: see `open_pay_keys`.
        if keys.last().is_some_and(|key| key.public_key().to_bytes() == in_force) {
            wallet_store::promote_pay_key(&self.wallet)?;
            return Ok(true);
        }
        Ok(false)
    }
}

/// Whether `key` is one of `keys`.
pub fn holds(keys: &[Arc<KeyPair>], key: &[u8]) -> bool {
    keys.iter().any(|pair| pair.public_key().to_bytes() == key)
}

/// What the chain says about an address's payment keys, in a few lines for a
/// person, as of round `now`.
pub fn describe(in_force: bool, state: Option<&PayKeyState>, ours: &[Arc<KeyPair>], now: u64) -> Vec<String> {
    if !in_force {
        return vec!["De regel van de betaalsleutel geldt nog niet op deze keten: de 24 woorden betalen.".into()];
    }
    let mut lines = Vec::new();
    match state.and_then(|state| state.key.as_ref()) {
        None => lines.push("Geen betaalsleutel: de 24 woorden betalen nog. `paykey request` vraagt er een aan.".into()),
        Some(key) if holds(ours, key) => lines.push(format!("Betaalsleutel in gebruik: {} (op deze machine).", short(key))),
        Some(key) => lines.push(format!(
            "Betaalsleutel in gebruik: {} -- NIET op deze machine. Deze wallet kan niet betalen.",
            short(key)
        )),
    }
    if let Some(pending) = state.and_then(|state| state.request.as_ref()) {
        let left = pending.due().saturating_sub(now);
        let whose = if holds(ours, &pending.new_key) { "van deze machine" } else { "NIET van deze machine" };
        lines.push(format!(
            "Aanvraag voor een nieuwe betaalsleutel {} ({whose}): geldt vanaf ronde {}, nog {}.",
            short(&pending.new_key),
            pending.due(),
            hours(left)
        ));
        if !holds(ours, &pending.new_key) {
            lines.push("Was jij dit niet, wijs ze dan af: `paykey reject <adres om je saldo naartoe te zetten>`.".into());
        }
    }
    if let Some(until) = state.and_then(|state| state.frozen_until).filter(|until| *until > now) {
        lines.push(format!(
            "Twee aanvragen kwamen tegelijk: geen van beide telt, en tot ronde {until} (nog {}) neemt dit adres er geen.",
            hours(until - now)
        ));
    }
    lines
}

fn short(key: &[u8]) -> String {
    let hash = depan_core::paykey::key_hash(key);
    hex::encode(&hash.as_bytes()[..6])
}

fn hours(rounds: u64) -> String {
    let total_minutes = rounds;
    format!("{} u {:02} min", total_minutes / 60, total_minutes % 60)
}

/// Keep a running node's payment keys in step with its files and the chain:
/// read the files again (a `depan-node wallet paykey request` may have
/// written one), hand the keys to the node and its wallet, make a waiting key
/// the one in force once the chain says so, and say -- loudly, once -- when a
/// request for this address comes from somewhere else.
pub async fn watch(node: Arc<crate::Node>, wallet: Arc<crate::api::WalletApi>, files: PayKeyFiles) {
    let address = node.address();
    let mut told: Option<Hash256> = None;
    let mut known: Option<Vec<u8>> = None;
    loop {
        let state = node.pay_key_state(&address).await;
        if let Some(key) = state.as_ref().and_then(|state| state.key.as_ref())
            && let Ok(true) = files.settle(key)
        {
            println!("\nDe nieuwe betaalsleutel geldt nu. Vanaf nu betaalt alleen die nog, niet de 24 woorden.");
        }
        if let Ok(keys) = files.load() {
            node.set_pay_keys(keys.clone());
            wallet.light().set_pay_keys(keys.clone());
            let key = state.as_ref().and_then(|state| state.key.clone());
            if key.is_some() && key != known {
                if !holds(&keys, key.as_deref().unwrap_or_default()) {
                    eprintln!("\nWARNING: dit adres heeft een betaalsleutel die niet op deze node staat. Deze node kan niet meer betalen.");
                }
                known = key;
            }
            if let Some(pending) = state.as_ref().and_then(|state| state.request.as_ref())
                && told != Some(pending.id)
            {
                told = Some(pending.id);
                if holds(&keys, &pending.new_key) {
                    println!("\nJe aanvraag voor een nieuwe betaalsleutel staat in de keten; ze geldt vanaf ronde {}.", pending.due());
                } else {
                    eprintln!(
                        "\nWARNING: iemand vraagt met je 24 woorden een nieuwe betaalsleutel aan. Over {} betaalt alleen die nog.\n\
                         Was jij dit niet: `paykey reject <adres>` wijst ze af en zet je saldo op dat adres.",
                        hours(KEY_WAIT_ROUNDS.min(pending.due().saturating_sub(node.current_round())))
                    );
                }
            }
        }
        tokio::time::sleep(WATCH_EVERY).await;
    }
}
