use enigma::lorenz::*;
use enigma::turingery::*;

#[test]
fn chi_delta_recovery_exact_sz40() {
    let pins = generate_pins(1942);
    let settings = demo_settings(1942, LorenzModel::Sz40, false);
    let ks = lorenz_keystream(&pins, &settings, 4000, None);
    let rec = recover_wheels(&ks.key, LorenzModel::Sz40);
    let sc = score_recovery(&pins, &settings, &rec.pins);
    assert_eq!(sc.chi_delta_correct, 150);
    assert_eq!(sc.chi_correct, 150);
    // No-step characters: delta-K equals delta-chi on ~53% of deltas.
    assert!(rec.delta_match_frac > 0.50 && rec.delta_match_frac < 0.56);
}

#[test]
fn all_twelve_patterns_exact_and_keystream_regenerated() {
    let pins = generate_pins(1942);
    let settings = demo_settings(1942, LorenzModel::Sz40, false);
    let ks = lorenz_keystream(&pins, &settings, 4000, None);
    let rec = recover_wheels(&ks.key, LorenzModel::Sz40);
    let sc = score_recovery(&pins, &settings, &rec.pins);
    assert!(sc.all_exact(), "{sc:?}");
    assert!(rec.key_match_frac > 0.999);
    // Recovered machine at zero starts regenerates the keystream.
    let zero = LorenzSettings {
        model: LorenzModel::Sz40,
        p5: false,
        chi_start: [0; 5],
        psi_start: [0; 5],
        mu_start: [0; 2],
    };
    let ks2 = lorenz_keystream(&rec.pins, &zero, 4000, None);
    assert_eq!(ks2.key, ks.key);
}

#[test]
fn complement_ambiguity_equivalence() {
    // Joint chi_j + psi_j complement leaves keystream unchanged,
    // including the even chi4 wheel.
    let pins = generate_pins(1942);
    let settings = demo_settings(1942, LorenzModel::Sz40, false);
    let ks = lorenz_keystream(&pins, &settings, 2000, None);
    for j in 0..5 {
        let mut flipped = pins.clone();
        for p in flipped.chi[j].iter_mut() {
            *p ^= 1;
        }
        for p in flipped.psi[j].iter_mut() {
            *p ^= 1;
        }
        let ks2 = lorenz_keystream(&flipped, &settings, 2000, None);
        assert_eq!(ks.key, ks2.key, "impulse {}", j + 1);
    }
}

#[test]
fn accuracy_vs_keystream_length() {
    let rows = turingery_trials(1942, LorenzModel::Sz40, &[500, 1000, 2000, 4000], 12);
    // Measured: 500: 4/12 exact, 1000: 11/12, 2000: 12/12, 4000: 12/12.
    assert_eq!(rows[3].exact_days, 12);
    assert!(rows[2].exact_days >= 10);
    assert!(rows[0].exact_days < rows[3].exact_days);
    // Chi pins mostly right even at 500 chars (delta vote signal).
    assert!(rows[0].chi_correct as f64 / rows[0].chi_total as f64 > 0.75);
}

#[test]
fn payoff_fresh_message_with_recovered_patterns_only() {
    // The payoff claim: recovered patterns do exactly as well as the
    // true ones on a fresh message. Whether that message then breaks
    // is the Colossus stage's own reliability at this length (SZ40 at
    // 4,000 chars: 7/10 seeds 1940-1949; payoff >= 95% on 6/10).
    let d = turingery_demo(1942, LorenzModel::Sz40, 4000, 4000);
    assert!(d.score.all_exact());
    let with_true = lorenz_attack(&d.true_pins, LorenzModel::Sz40, &d.fresh_cipher);
    let pct = |p: &[u8]| {
        100.0 * p.iter().zip(d.fresh_plain.iter()).filter(|(a, b)| a == b).count() as f64
            / d.fresh_plain.len() as f64
    };
    // Both fail on this message (search lands on different wrong
    // starts); neither breaks it, so recovered patterns lose nothing.
    assert!(pct(&with_true.plain) < 95.0 && d.fresh_match_pct < 95.0);
    let d = turingery_demo(1940, LorenzModel::Sz40, 4000, 4000);
    assert!(d.score.all_exact());
    assert!(d.fresh_match_pct >= 95.0, "match {}", d.fresh_match_pct);
    // Peak with recovered patterns comparable to true patterns.
    let rec_frac = d.attack_recovered.count12.top.0 as f64
        / d.attack_recovered.count12.n_deltas.max(1) as f64;
    assert!((rec_frac - d.true_peak_frac).abs() < 0.01);
}

#[test]
fn pattern_change_negative_control() {
    let d = turingery_demo(1942, LorenzModel::Sz40, 4000, 4000);
    assert!(d.stale_peak_frac < 0.54, "stale peak {}", d.stale_peak_frac);
}

#[test]
fn sz42a_limitation_defeats_delta_vote() {
    // Measured partial recovery: limitation hides chi2 delta pins.
    let pins = generate_pins(1942);
    let settings = demo_settings(1942, LorenzModel::Sz42a, false);
    let ks = lorenz_keystream(&pins, &settings, 4000, None);
    let rec = recover_wheels(&ks.key, LorenzModel::Sz42a);
    let sc = score_recovery(&pins, &settings, &rec.pins);
    let chi_acc = sc.chi_correct as f64 / sc.chi_total as f64;
    assert!(chi_acc > 0.55 && chi_acc < 0.98, "chi acc {chi_acc}");
    assert!(!sc.all_exact());
    assert!(rec.key_match_frac < 0.5);
}

#[test]
fn short_keystream_partial_not_faked() {
    // 500 chars: recovery runs, reports partial match, does not claim
    // exactness it does not have (seeded case is inexact).
    let pins = generate_pins(1942);
    let settings = demo_settings(1942, LorenzModel::Sz40, false);
    let ks = lorenz_keystream(&pins, &settings, 500, None);
    let rec = recover_wheels(&ks.key, LorenzModel::Sz40);
    let sc = score_recovery(&pins, &settings, &rec.pins);
    if sc.all_exact() {
        assert!(rec.key_match_frac > 0.999);
    } else {
        assert!(rec.key_match_frac < 0.999);
    }
}

#[test]
fn recovered_patterns_give_identical_counts() {
    // D171: recovered patterns differ from the truth only by rotation
    // and complement, so every Colossus count is the same multiset.
    // Seed 1948 has a tied chi4 top; since D177 both tied starts go
    // through the psi stage, so both runs break the message.
    let d = turingery_demo(1948, LorenzModel::Sz40, 4000, 4000);
    assert!(d.score.all_exact());
    let sorted = |c: &Count12| {
        let mut v: Vec<u32> = c.counts.iter().flatten().copied().collect();
        v.sort_unstable();
        v
    };
    let ct = count12_model(&d.true_pins, LorenzModel::Sz40, &d.fresh_cipher);
    let cr = count12_model(&d.recovery.pins, LorenzModel::Sz40, &d.fresh_cipher);
    assert_eq!(ct.top.0, cr.top.0);
    assert_eq!(sorted(&ct), sorted(&cr));
    let at = lorenz_attack(&d.true_pins, LorenzModel::Sz40, &d.fresh_cipher);
    let ar = &d.attack_recovered;
    for j in 0..5 {
        assert_eq!(at.single_tops[j].0, ar.single_tops[j].0, "chi{} top", j + 1);
        assert_eq!(at.single_tops[j].2, ar.single_tops[j].2, "chi{} runner-up", j + 1);
    }
    // The chi4 top is tied; the lowest index alone gave true patterns
    // 61.5% here. Trying both breaks it with either pattern set.
    assert_eq!(at.single_tops[3].0, at.single_tops[3].2);
    let pct = |p: &[u8]| {
        100.0 * p.iter().zip(d.fresh_plain.iter()).filter(|(a, b)| a == b).count() as f64
            / d.fresh_plain.len() as f64
    };
    assert_eq!(pct(&at.plain), 100.0);
    assert_eq!(pct(&ar.plain), 100.0);
}

#[test]
fn exact_score_implies_regeneration() {
    // score_recovery scores chi and psi complements independently;
    // exactness must still mean the keystream regenerates (D171).
    for model in [LorenzModel::Sz40, LorenzModel::Sz42a] {
        for s in 0..12u64 {
            for &len in &[600usize, 1500] {
                let pins = generate_pins(s);
                let st = demo_settings(s, model, false);
                let ks = lorenz_keystream(&pins, &st, len, None);
                let rec = recover_wheels(&ks.key, model);
                let sc = score_recovery(&pins, &st, &rec.pins);
                assert_eq!(sc.all_exact(), rec.key_match_frac > 0.999, "{model:?} seed {s} len {len}");
            }
        }
    }
}
