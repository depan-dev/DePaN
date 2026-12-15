//! What in `network.json` makes a chain the chain it is, read the same way by
//! every program that opens the file: the node, the light wallet and the
//! explorer. See [`depan_core::GenesisIdentity`].
//!
//! Read from the raw JSON rather than from each program's own view of the
//! file, so a field one of them doesn't use still counts, and so
//! `depan-node init-network` derives exactly what the others check.

use depan_core::{ChainId, GenesisIdentity};
use depan_crypto::{Address, Hash256};
use serde_json::Value;

/// The chain a `network.json` describes: its id and the hash of its genesis.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChainIdentity {
    pub chain_id: ChainId,
    pub genesis_hash: Hash256,
}

/// The genesis that `config` (a parsed `network.json`) describes.
pub fn genesis_identity(config: &Value) -> Result<GenesisIdentity, String> {
    let text = |value: &Value, what: &str| value.as_str().map(str::to_string).ok_or_else(|| format!("{what} is not a string"));
    let hex_of = |value: &Value, what: &str| hex::decode(text(value, what)?).map_err(|e| format!("{what} is not hex: {e}"));
    let address_of = |value: &Value, what: &str| -> Result<Address, String> {
        text(value, what)?.parse().map_err(|e| format!("{what} is not an address: {e}"))
    };
    let number = |value: &Value, what: &str| value.as_u64().ok_or_else(|| format!("{what} is not a whole number"));

    let mut genesis = GenesisIdentity {
        chain_name: match config.get("chain_name") {
            Some(name) => text(name, "chain_name")?,
            None => String::new(),
        },
        genesis_time: number(config.get("genesis_time").ok_or("genesis_time is missing")?, "genesis_time")?,
        ..GenesisIdentity::default()
    };
    for (index, member) in config.get("validators").and_then(Value::as_array).ok_or("validators is missing")?.iter().enumerate() {
        let what = format!("validators[{index}]");
        genesis.members.push((
            address_of(member.get("address").unwrap_or(&Value::Null), &format!("{what}.address"))?,
            hex_of(member.get("public_key").unwrap_or(&Value::Null), &format!("{what}.public_key"))?,
        ));
    }
    if let Some(section) = config.get("genesis").filter(|v| !v.is_null()) {
        genesis.founder = Some(address_of(section.get("founder").unwrap_or(&Value::Null), "genesis.founder")?);
        for participant in section.get("genesis_participants").and_then(Value::as_array).ok_or("genesis.genesis_participants is missing")? {
            genesis.genesis_participants.push(address_of(participant, "a genesis participant")?);
        }
    }
    if let Some(pool) = config.get("genesis_pool").filter(|v| !v.is_null()) {
        genesis.genesis_pool = Some((
            hex_of(pool.get("public_key").unwrap_or(&Value::Null), "genesis_pool.public_key")?,
            text(pool.get("endpoint").unwrap_or(&Value::Null), "genesis_pool.endpoint")?,
        ));
    }
    if let Some(rounds) = config.get("committee_waiting_rounds").filter(|v| !v.is_null()) {
        genesis.committee_waiting_rounds = Some(number(rounds, "committee_waiting_rounds")?);
    }
    if let Some(rules) = config.get("pool_candidates").filter(|v| !v.is_null()) {
        let field = |name: &str| number(rules.get(name).unwrap_or(&Value::Null), &format!("pool_candidates.{name}"));
        let small = |name: &str| field(name).and_then(|n| u32::try_from(n).map_err(|_| format!("pool_candidates.{name} is too large")));
        genesis.pool_candidates = Some((field("listed_rounds")?, small("full_hours")?, small("genesis_full_hours")?));
    }
    if let Some(keys) = config.get("release_keys").and_then(Value::as_array) {
        for key in keys {
            genesis.release_keys.push(hex_of(key, "a release key")?);
        }
    }
    Ok(genesis)
}

/// The chain `text` (a `network.json`) describes, refused if its `chain_id`
/// was derived from a genesis other than the one in the file: see
/// [`ChainId::check_genesis`].
pub fn check(text: &str) -> Result<ChainIdentity, String> {
    let config: Value = serde_json::from_str(text).map_err(|e| e.to_string())?;
    let genesis = genesis_identity(&config)?;
    let chain_id = ChainId(config.get("chain_id").and_then(Value::as_u64).ok_or("chain_id is missing")?);
    chain_id.check_genesis(&genesis)?;
    Ok(ChainIdentity { chain_id, genesis_hash: genesis.hash() })
}

/// `text` (a `network.json`) with its `chain_id` derived from its genesis,
/// and the chain that makes. Whatever `chain_id` it had is replaced, and an
/// `activation_height`, which belongs to a chain that changed rules on the
/// way, goes: a chain derived anew starts with every rule.
pub fn derive(text: &str) -> Result<(String, ChainIdentity), String> {
    let mut config: Value = serde_json::from_str(text).map_err(|e| e.to_string())?;
    let genesis = genesis_identity(&config)?;
    let chain_id = ChainId::from_genesis(&genesis);
    let object = config.as_object_mut().ok_or("network.json is not an object")?;
    object.insert("chain_id".into(), Value::from(chain_id.0));
    object.remove("activation_height");
    let mut out = serde_json::to_string_pretty(&config).map_err(|e| e.to_string())?;
    out.push('\n');
    Ok((out, ChainIdentity { chain_id, genesis_hash: genesis.hash() }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use depan_crypto::KeyPair;

    fn file(chain_id: u64, genesis_time: u64) -> String {
        let member = KeyPair::from_seed(&[3; 32]);
        serde_json::json!({
            "chain_id": chain_id,
            "chain_name": "DePaCh",
            "activation_height": 6000,
            "genesis_time": genesis_time,
            "validators": [{
                "name": "a",
                "socket_addr": "127.0.0.1:7101",
                "address": member.address().to_string(),
                "public_key": hex::encode(member.public_key().to_bytes()),
            }],
            "genesis_pool": { "public_key": hex::encode(member.public_key().to_bytes()), "endpoint": "127.0.0.1:7101" },
            "release_keys": [],
        })
        .to_string()
    }

    #[test]
    fn a_derived_id_checks_out_until_the_genesis_is_changed() {
        let (derived, identity) = derive(&file(1, 1_800_000_000)).unwrap();
        assert!(identity.chain_id.is_from_genesis());
        assert!(!derived.contains("activation_height"));
        assert_eq!(check(&derived).unwrap(), identity);

        let moved = derived.replace("\"socket_addr\": \"127.0.0.1:7101\"", "\"socket_addr\": \"10.0.0.1:7101\"");
        assert_ne!(moved, derived);
        assert_eq!(check(&moved).map(|c| c.chain_id), Ok(identity.chain_id), "where a member is reached is no part of it");

        let later = derived.replace("1800000000", "1800000060");
        assert!(check(&later).is_err(), "a genesis changed after its id was derived");
        let (again, other) = derive(&later).unwrap();
        assert_ne!(other.chain_id, identity.chain_id, "derived again, it is another chain");
        assert!(check(&again).is_ok());
    }

    #[test]
    fn an_id_picked_by_hand_is_taken_as_it_is() {
        let identity = check(&file(1, 1_800_000_000)).unwrap();
        assert_eq!(identity.chain_id, ChainId(1));
    }
}
