use enigma::t52::*;

#[test]
fn period_exact_product() {
    assert_eq!(period(), 893_622_318_929_520_960u128);
    // Pairwise coprime sizes.
    for i in 0..10 {
        for j in i + 1..10 {
            let (mut a, mut b) = (WHEEL_SIZES[i], WHEEL_SIZES[j]);
            while b != 0 {
                let r = a % b;
                a = b;
                b = r;
            }
            assert_eq!(a, 1, "sizes {} {} not coprime", WHEEL_SIZES[i], WHEEL_SIZES[j]);
        }
    }
}

#[test]
fn reciprocity_both_variants() {
    for variant in [T52Variant::Ab, T52Variant::C] {
        for seed in [1940u64, 1941, 1942, 7] {
            let d = t52_demo(seed, variant, 800);
            assert_eq!(d.machine.decipher(&d.starts, &d.cipher), d.plain);
        }
    }
}

#[test]
fn not_self_reciprocal_same_direction() {
    // Unlike Lorenz, enciphering twice in the same direction does not
    // decipher: the relay order must reverse.
    let d = t52_demo(1940, T52Variant::Ab, 400);
    let twice = d.machine.encipher(&d.starts, &d.cipher);
    assert_ne!(twice, d.plain);
}

#[test]
fn relay_permutations_30_distinct() {
    assert_eq!(distinct_permutations(), 30);
    // Every swap word gives a genuine permutation of 0..32, inverted by
    // the reverse relay order.
    for s in 0..32u8 {
        let mut seen = [false; 32];
        for v in 0..32u8 {
            let p = permute(v, s);
            assert!(!seen[p as usize]);
            seen[p as usize] = true;
            assert_eq!(permute_inv(p, s), v);
        }
    }
}

#[test]
fn weight_preservation_and_depth_invariants() {
    let cs = contrast_stats(1940, T52Variant::Ab, 4000);
    assert_eq!(cs.t52_weight_preserved_frac, 1.0);
    assert!(cs.t52_depth_mismatch > 0.5);
    assert_eq!(cs.lorenz_depth_mismatch, 0.0);
    let dep = depth_demo(1940, T52Variant::Ab, 4000);
    assert_eq!(dep.weight_equal_frac, 1.0);
    assert_eq!(dep.equal_cipher, dep.equal_both);
    assert!(dep.equal_cipher > 0);
}

#[test]
fn pattern_recovery_exact_at_1000() {
    let d = attack_demo(1940, 1000, 1000);
    assert_eq!(d.pins_correct, d.pins_total);
    assert_eq!(d.pins_total, 629);
    assert_eq!(d.matches, 1000);
}

#[test]
fn fresh_message_qep_search_and_stale_control() {
    let d = attack_demo(1940, 1000, 1000);
    assert!(d.fresh_match_pct >= 95.0, "{}", d.fresh_match_pct);
    assert_eq!(d.fresh_offsets_found, d.fresh_offsets_true);
    assert!(d.stale_match_pct < 25.0, "{}", d.stale_match_pct);
}

#[test]
fn recovery_reliability_by_length() {
    let rows = attack_trials(1940, &[300, 500, 1000], 6);
    assert_eq!(rows[2].exact, 6);
    // Shorter known plaintext: most pins still right, exactness not yet.
    assert!(rows[0].pins_correct as f64 / rows[0].pins_total as f64 > 0.95);
}
