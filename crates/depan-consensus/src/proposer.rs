use depan_crypto::Address;
use rand::Rng;

/// Weighted-random ordering of proposer candidates for one round: each
/// candidate's `weight` (their uptime score) makes them proportionally
/// more likely to sort earlier. The caller tries candidates in order and
/// falls through to the next if one turns out to be offline -- see the
/// whitepaper's proposer-timeout/fallback rule.
///
/// Uses the Efraimidis-Spirakis algorithm for weighted sampling without
/// replacement: draw `key = -ln(u) / weight` for `u ~ Uniform(0, 1)` per
/// candidate, then sort ascending by key.
pub fn select_proposer_order<R: Rng>(candidates: &[(Address, f64)], rng: &mut R) -> Vec<Address> {
    let mut keyed: Vec<(f64, Address)> = candidates
        .iter()
        .map(|(address, weight)| {
            let u: f64 = rng.gen_range(f64::EPSILON..1.0);
            let weight = weight.max(f64::EPSILON);
            let key = -u.ln() / weight;
            (key, *address)
        })
        .collect();
    keyed.sort_by(|a, b| a.0.partial_cmp(&b.0).expect("keys are finite"));
    keyed.into_iter().map(|(_, address)| address).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use depan_crypto::KeyPair;
    use rand::SeedableRng;
    use rand::rngs::StdRng;

    #[test]
    fn produces_a_permutation_of_all_candidates() {
        let addrs: Vec<Address> = (0..5).map(|_| KeyPair::generate().address()).collect();
        let candidates: Vec<(Address, f64)> = addrs.iter().map(|a| (*a, 1.0)).collect();
        let mut rng = StdRng::seed_from_u64(42);
        let order = select_proposer_order(&candidates, &mut rng);

        assert_eq!(order.len(), addrs.len());
        for a in &addrs {
            assert!(order.contains(a));
        }
    }

    #[test]
    fn zero_weight_candidate_is_never_picked_first_over_many_trials() {
        let strong = KeyPair::generate().address();
        let zero = KeyPair::generate().address();
        let candidates = vec![(strong, 1000.0), (zero, 0.0)];
        let mut rng = StdRng::seed_from_u64(7);

        let mut zero_first_count = 0;
        for _ in 0..200 {
            if select_proposer_order(&candidates, &mut rng)[0] == zero {
                zero_first_count += 1;
            }
        }
        // With weight 1000 vs ~0, `strong` should win almost every round.
        assert!(zero_first_count < 5, "zero-weight candidate won {zero_first_count}/200 rounds");
    }

    #[test]
    fn is_deterministic_for_a_given_seed() {
        let addrs: Vec<Address> = (0..4).map(|_| KeyPair::generate().address()).collect();
        let candidates: Vec<(Address, f64)> = addrs.iter().map(|a| (*a, 0.5)).collect();

        let mut rng1 = StdRng::seed_from_u64(99);
        let mut rng2 = StdRng::seed_from_u64(99);
        assert_eq!(
            select_proposer_order(&candidates, &mut rng1),
            select_proposer_order(&candidates, &mut rng2)
        );
    }
}
