use depan_crypto::{sha256_concat, Hash256};

/// Compute the Merkle root of an ordered list of leaf hashes (e.g.
/// transaction hashes in block order). An empty list roots to the zero
/// hash; a single leaf is its own root. Odd levels duplicate the last node,
/// matching Bitcoin's convention.
pub fn merkle_root(leaves: &[Hash256]) -> Hash256 {
    if leaves.is_empty() {
        return Hash256::ZERO;
    }

    let mut level: Vec<Hash256> = leaves.to_vec();
    while level.len() > 1 {
        let mut next = Vec::with_capacity(level.len().div_ceil(2));
        for pair in level.chunks(2) {
            let combined = match pair {
                [a, b] => sha256_concat(a, b),
                [a] => sha256_concat(a, a),
                _ => unreachable!("chunks(2) never yields more than 2 elements"),
            };
            next.push(combined);
        }
        level = next;
    }
    level[0]
}

#[cfg(test)]
mod tests {
    use super::*;
    use depan_crypto::sha256;

    fn leaf(s: &str) -> Hash256 {
        sha256(s.as_bytes())
    }

    #[test]
    fn empty_root_is_zero() {
        assert_eq!(merkle_root(&[]), Hash256::ZERO);
    }

    #[test]
    fn single_leaf_is_its_own_root() {
        let a = leaf("tx1");
        assert_eq!(merkle_root(&[a]), a);
    }

    #[test]
    fn two_leaves_combine_once() {
        let a = leaf("tx1");
        let b = leaf("tx2");
        assert_eq!(merkle_root(&[a, b]), sha256_concat(&a, &b));
    }

    #[test]
    fn odd_leaf_count_duplicates_last() {
        let a = leaf("tx1");
        let b = leaf("tx2");
        let c = leaf("tx3");
        let expected = sha256_concat(&sha256_concat(&a, &b), &sha256_concat(&c, &c));
        assert_eq!(merkle_root(&[a, b, c]), expected);
    }

    #[test]
    fn order_matters() {
        let a = leaf("tx1");
        let b = leaf("tx2");
        assert_ne!(merkle_root(&[a, b]), merkle_root(&[b, a]));
    }

    #[test]
    fn is_deterministic() {
        let leaves: Vec<_> = ["tx1", "tx2", "tx3", "tx4", "tx5"].iter().map(|s| leaf(s)).collect();
        assert_eq!(merkle_root(&leaves), merkle_root(&leaves));
    }
}
