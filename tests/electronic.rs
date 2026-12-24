use enigma::electronic as el;

#[test]
fn primitive_polys_and_period() {
    for reg in 0..3 {
        assert!(el::primitive_verified(reg), "register {reg} not primitive");
        assert_eq!(el::poly_order(reg), (1u64 << el::REG_N[reg]) - 1);
    }
    assert_eq!(el::geffe_period(), 590_291_235_291_367_866_367u128);
    // Each register alone cycles with period 2^n - 1.
    for reg in 0..3 {
        let mut r = el::Lfsr::new(reg, 1);
        let period = (1u32 << el::REG_N[reg]) - 1;
        for _ in 0..period {
            r.step();
        }
        assert_eq!(r.state, 1, "register {reg} period");
    }
}

#[test]
fn round_trip_both_modes() {
    for seed in [1978u64, 7, 999] {
        for mode in [el::Mode::Geffe, el::Mode::AltStep] {
            let d = el::demo(seed, mode, 2000);
            assert_eq!(el::decipher(mode, &d.key, &d.cipher), d.plain);
            assert!(d.key.states.iter().all(|&s| s != 0));
        }
    }
    let d = el::encipher_text(1978, el::Mode::Geffe, "COMBINED OPERATIONS BEGIN AT DAWN");
    assert_eq!(
        el::decipher(el::Mode::Geffe, &d.key, &d.cipher),
        d.plain
    );
}

#[test]
fn geffe_bias_and_altstep_flat() {
    let g = el::bias_stats(1978, el::Mode::Geffe, 200_000);
    assert!((g.agree[1] - 0.75).abs() < 0.01);
    assert!((g.agree[2] - 0.75).abs() < 0.01);
    assert!((g.agree[0] - 0.5).abs() < 0.01);
    let a = el::bias_stats(1978, el::Mode::AltStep, 200_000);
    assert!(a.agree.iter().all(|x| (x - 0.5).abs() < 0.01));
}

#[test]
fn linear_complexity_plateau_vs_profile() {
    let key = el::generate_key(1978);
    let ks = el::keystream(el::Mode::Geffe, &key, 8000);
    let prof = el::lc_profile(&ks, &[4000, 8000]);
    assert_eq!(prof[0].1, 1087);
    assert_eq!(prof[1].1, 1087);
    let ks = el::keystream(el::Mode::AltStep, &key, 8000);
    let prof = el::lc_profile(&ks, &[8000]);
    assert!((prof[0].1 as f64 - 4000.0).abs() < 200.0);
}

#[test]
fn berlekamp_massey_attack() {
    let g = el::bm_attack(1978, el::Mode::Geffe, 2200, 1000);
    assert_eq!(g.lc, 1087);
    assert_eq!(g.predict_match_pct, 100.0);
    // 2*LC = 2,174 bits is exactly enough; one bit fewer and
    // the prediction falls to chance (measured 50.6%).
    let edge = el::bm_attack(1978, el::Mode::Geffe, 2174, 1000);
    assert_eq!(edge.predict_match_pct, 100.0);
    let short = el::bm_attack(1978, el::Mode::Geffe, 2173, 1000);
    assert!(short.predict_match_pct < 60.0);
    let a = el::bm_attack(1978, el::Mode::AltStep, 4000, 1000);
    assert!(a.predict_match_pct > 40.0 && a.predict_match_pct < 60.0);
}

#[test]
fn correlation_chunk_matches_scalar() {
    // Bit-sliced search must agree with a scalar brute force
    // on a small candidate range.
    let key = el::generate_key(1978);
    let z = el::keystream(el::Mode::Geffe, &key, 300);
    let (found, matches, candidates) = el::correlation_chunk(&z, 1, 5000);
    assert_eq!(candidates, 4999);
    let mut scalar_best = (0u32, 0usize);
    for st in 1..5000u32 {
        let mut r = el::Lfsr::new(1, st);
        let m = (0..300).filter(|&i| r.step() == z[i]).count();
        if m > scalar_best.1 {
            scalar_best = (st, m);
        }
    }
    assert_eq!((found, matches), scalar_best);
}

#[test]
fn correlation_attack_exact_at_300() {
    let a = el::correlation_attack(1978, 300);
    assert!(a.exact);
    assert_eq!(a.candidates, 131_071);
    assert!((a.agreement - 0.75).abs() < 0.08);
    assert!((a.wrong_agreement - 0.5).abs() < 0.08);
}

#[test]
fn depth_and_wrong_key() {
    let d = el::depth_stats(1978, el::Mode::Geffe);
    assert!(d.zero_frac > 0.04);
    assert!(d.wrong_key_score < d.true_score - 0.5);
}

#[test]
fn keyspace_arithmetic() {
    let rows = el::keyspace_rows();
    assert!((rows[0].log10 - 69.0 * std::f64::consts::LOG10_2).abs() < 0.01);
    assert!((rows[1].log10 - 20.77).abs() < 0.01);
}
