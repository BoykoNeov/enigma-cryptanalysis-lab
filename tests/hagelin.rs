use enigma::hagelin::*;

#[test]
fn period_exact() {
    assert_eq!(period(), 101_405_850);
}

#[test]
fn reciprocity_seeded() {
    for seed in [1u64, 209, 1943, 777, 31337] {
        let d = demo(seed, 1000);
        assert_eq!(apply(&d.cipher, &d.d), d.plain);
    }
}

#[test]
fn displacement_depends_only_on_mask() {
    let machine = generate_machine(209);
    let f = displacement_table(&machine.lugs);
    assert!(f.iter().all(|&v| v <= 27));
    let distinct = {
        let mut seen = [false; 28];
        for &v in &f {
            seen[v as usize] = true;
        }
        seen.iter().filter(|&&x| x).count()
    };
    assert!(distinct <= 64);
    // Stream displacement always equals table entry for its mask.
    let s = stream(&machine, &demo_starts(209), 5000);
    for t in 0..5000 {
        assert_eq!(s.d[t], f[s.mask[t] as usize]);
    }
}

#[test]
fn displacement_moments_match_table() {
    let ss = shift_stats(209, 50_000);
    assert!((ss.mean - ss.table_mean).abs() < 0.35, "{} vs {}", ss.mean, ss.table_mean);
    assert!((ss.sd - ss.table_sd).abs() < 0.35, "{} vs {}", ss.sd, ss.table_sd);
    assert!(ss.distinct <= 64);
    assert!(ss.entropy_bits < 4.7);
}

#[test]
fn known_plaintext_recovery_exact() {
    let atk = attack_demo(209, 1000, 800);
    assert_eq!(atk.pins_correct, atk.pins_total);
    assert_eq!(atk.cost, 0);
    assert!(atk.fresh_match_pct >= 95.0);
    assert!(atk.stale_match_pct < 25.0);
}

#[test]
fn starts_recovery_exact() {
    let sd = starts_demo(209, 800, 80);
    assert!(sd.exact, "found {:?} true {:?}", sd.found_starts, sd.true_starts);
    assert!(sd.match_pct > 99.0);
}

#[test]
fn depth_identity_and_crib() {
    let dep = depth_demo(209, 2000);
    assert_eq!(dep.identity_frac, 1.0);
    assert!(dep.hits.iter().any(|h| h.4), "a true crib hit should rank in top 8");
}

#[test]
fn residue_detection_signal_band() {
    let d = demo(209, 4000);
    let pat = residue_detect(&d.cipher);
    let truth = true_pattern(&d.machine, &d.starts);
    let acc = pins_correct(&pat, &truth);
    assert!((72..=98).contains(&acc), "acc {acc}/131");
}

#[test]
fn keyspace_arithmetic() {
    let ks = keyspace();
    assert_eq!(ks.starts, 101_405_850);
    assert!(ks.total_effective_log10 < ks.total_nominal_log10);
    assert!(ks.lug_categories_log10 < ks.lugs_nominal_log10);
    // Starts are absorbed by pin rotation (D166): pins + lugs only.
    assert!((ks.total_effective_log10 - 47.75).abs() < 0.01);
}

/// A start shift equals a rotated pin pattern: rotating each wheel's
/// pins by k and starting k positions earlier enciphers identically,
/// so the starts add nothing to the effective keyspace.
#[test]
fn start_shift_absorbed_by_pin_rotation() {
    for seed in [1u64, 209, 1943] {
        let d = demo(seed, 600);
        let mut rot = d.machine.clone();
        let mut starts = d.starts;
        for w in 0..6 {
            let k = (seed as usize * 7 + w * 5 + 3) % SIZES[w];
            rot.pins[w].rotate_left(k);
            starts[w] = (d.starts[w] + SIZES[w] - k) % SIZES[w];
        }
        assert_ne!(starts, d.starts);
        let s = stream(&rot, &starts, 600);
        assert_eq!(apply(&d.plain, &s.d), d.cipher, "seed {seed}");
    }
}
