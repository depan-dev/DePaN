use std::collections::HashMap;

use depan_crypto::Address;
use serde::{Deserialize, Serialize};

use crate::fault::FaultKind;

/// Tracks proven misbehavior per validator. A validator is excluded the
/// moment it has *any* recorded fault -- no strikes, no threshold.
/// Equivocation and invalid-block-proposal (see [`crate::Fault`]) both
/// require either deliberate malice or a broken implementation; an
/// honest, correctly-implemented node cannot produce either by accident,
/// so tolerating even one is tolerating a proven-bad actor.
///
/// This is DePaN's answer to "what stops someone running modified node
/// software from cheating": not preventing the modification (impossible
/// to enforce for software the operator controls), but making cheating
/// self-defeating -- any output a modified node produces still has to
/// pass the same cryptographic checks an honest node's output does, and
/// producing output that fails is itself proof good enough to exclude it,
/// checkable by anyone without trusting whoever reports it.
#[derive(Debug, Default, Serialize, Deserialize)]
pub struct ValidatorReputation {
    #[serde(with = "faults_as_pairs")]
    faults: HashMap<Address, Vec<FaultKind>>,
}

/// `HashMap<Address, _>` can't serialize directly to JSON: object keys
/// must be strings, and `Address`'s natural representation is a byte
/// array, not a string. Serializes as a plain array of `[address,
/// fault_list]` pairs instead.
mod faults_as_pairs {
    use std::collections::HashMap;

    use depan_crypto::Address;
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    use super::FaultKind;

    pub fn serialize<S: Serializer>(faults: &HashMap<Address, Vec<FaultKind>>, serializer: S) -> Result<S::Ok, S::Error> {
        let pairs: Vec<(&Address, &Vec<FaultKind>)> = faults.iter().collect();
        pairs.serialize(serializer)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<HashMap<Address, Vec<FaultKind>>, D::Error> {
        let pairs: Vec<(Address, Vec<FaultKind>)> = Vec::deserialize(deserializer)?;
        Ok(pairs.into_iter().collect())
    }
}

impl ValidatorReputation {
    pub fn new() -> Self {
        Self::default()
    }

    /// Record a proven fault against `address`. Callers must have already
    /// called [`crate::Fault::verify`] and confirmed it names this
    /// address -- this just does the bookkeeping.
    pub fn record_fault(&mut self, address: Address, kind: FaultKind) {
        self.faults.entry(address).or_default().push(kind);
    }

    pub fn is_excluded(&self, address: &Address) -> bool {
        self.faults.contains_key(address)
    }

    pub fn faults_for(&self, address: &Address) -> &[FaultKind] {
        self.faults.get(address).map(Vec::as_slice).unwrap_or(&[])
    }

    pub fn excluded_validators(&self) -> impl Iterator<Item = &Address> {
        self.faults.keys()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use depan_crypto::KeyPair;

    fn addr() -> Address {
        KeyPair::generate().address()
    }

    #[test]
    fn validator_with_no_faults_is_not_excluded() {
        let reputation = ValidatorReputation::new();
        assert!(!reputation.is_excluded(&addr()));
    }

    #[test]
    fn a_single_fault_excludes_immediately() {
        let mut reputation = ValidatorReputation::new();
        let cheater = addr();
        reputation.record_fault(cheater, FaultKind::InvalidBlock);
        assert!(reputation.is_excluded(&cheater));
    }

    #[test]
    fn faults_are_tracked_independently_per_validator() {
        let mut reputation = ValidatorReputation::new();
        let cheater = addr();
        let honest = addr();
        reputation.record_fault(cheater, FaultKind::Equivocation);

        assert!(reputation.is_excluded(&cheater));
        assert!(!reputation.is_excluded(&honest));
        assert_eq!(reputation.faults_for(&cheater), &[FaultKind::Equivocation]);
        assert_eq!(reputation.faults_for(&honest), &[]);
    }

    #[test]
    fn multiple_faults_for_the_same_validator_all_accumulate() {
        let mut reputation = ValidatorReputation::new();
        let cheater = addr();
        reputation.record_fault(cheater, FaultKind::InvalidBlock);
        reputation.record_fault(cheater, FaultKind::Equivocation);
        assert_eq!(reputation.faults_for(&cheater), &[FaultKind::InvalidBlock, FaultKind::Equivocation]);
    }

    #[test]
    fn excluded_validators_lists_everyone_with_a_fault() {
        let mut reputation = ValidatorReputation::new();
        let a = addr();
        let b = addr();
        reputation.record_fault(a, FaultKind::InvalidBlock);
        reputation.record_fault(b, FaultKind::Equivocation);

        let mut excluded: Vec<Address> = reputation.excluded_validators().copied().collect();
        excluded.sort();
        let mut expected = vec![a, b];
        expected.sort();
        assert_eq!(excluded, expected);
    }
}
