use enigma::lorenz::*;

#[test]
fn periods_exact() {
    assert_eq!(chi_period(), 22_041_682);
    assert_eq!(psi_period(), 43 * 47 * 51 * 53 * 59);
    assert_eq!(total_period(), chi_period() * psi_period() * 61 * 37);
    assert!(total_period() > 16_000_000_000_000_000_000);
}

#[test]
fn ita2_round_trip_figures_and_shifts() {
    let text = "WETTER 1234 DRUCK 1008.5 STEIGEND, WIND NW 6 X LAGE RUHIG";
    let codes = encode_ita2(text);
    assert_eq!(decode_ita2(&codes), text);
    // Doubled space in the code stream.
    let codes = encode_ita2("A B");
    assert_eq!(codes, vec![24, CODE_SPACE, CODE_SPACE, 19]);
    // E = 10000 impulse order, space = 00100, T = 00001.
    assert_eq!(encode_ita2("E"), vec![0b10000]);
    assert_eq!(encode_ita2("T"), vec![0b00001]);
}

#[test]
fn reciprocity_all_models() {
    for (model, p5) in [
        (LorenzModel::Sz40, false),
        (LorenzModel::Sz42a, false),
        (LorenzModel::Sz42b, false),
        (LorenzModel::Sz42a, true),
        (LorenzModel::Sz42b, true),
    ] {
        let d = lorenz_demo(1943, model, p5, 800);
        assert_eq!(lorenz_decipher(&d.pins, &d.settings, &d.cipher), d.plain);
    }
}

#[test]
fn chi_steps_every_char_psi_irregular() {
    let pins = generate_pins(1943);
    let settings = demo_settings(1943, LorenzModel::Sz40, false);
    let ks = lorenz_keystream(&pins, &settings, 5000, None);
    for w in ks.positions.windows(2) {
        for j in 0..5 {
            assert_eq!(w[1][j], (w[0][j] + 1) % CHI_SIZES[j]);
        }
        assert_eq!(w[1][5], (w[0][5] + 1) % 61);
    }
    let frac = ks.psi_stepped.iter().filter(|&&s| s).count() as f64 / 5000.0;
    assert!(frac > 0.3 && frac < 0.7, "psi step frac {frac}");
    // SZ42A limitation: psi steps more often than SZ40.
    let s42 = demo_settings(1943, LorenzModel::Sz42a, false);
    let ks42 = lorenz_keystream(&pins, &s42, 5000, None);
    let frac42 = ks42.psi_stepped.iter().filter(|&&s| s).count() as f64 / 5000.0;
    assert!(frac42 > frac, "sz42a {frac42} vs sz40 {frac}");
}

#[test]
fn depth_identity_and_crib() {
    let d = depth_demo(1941, 4000);
    for i in 0..d.xor.len() {
        assert_eq!(d.xor[i], d.plain1[i] ^ d.plain2[i]);
        assert_eq!(d.cipher1[i] ^ d.key[i], d.plain1[i]);
    }
    let hits = depth_crib_drag(&d);
    assert!(hits.iter().take(5).any(|h| h.matches_truth));
}

#[test]
fn delta_bias_measured() {
    let dp = delta12_dot_fraction_plain();
    assert!(dp > 0.55, "dP dot fraction {dp}");
}

#[test]
fn break_in_and_full_attack() {
    let d = lorenz_demo(1943, LorenzModel::Sz40, false, 4000);
    let atk = lorenz_attack(&d.pins, LorenzModel::Sz40, &d.cipher);
    assert_eq!(atk.count12.top.1, d.settings.chi_start[0]);
    assert_eq!(atk.count12.top.2, d.settings.chi_start[1]);
    assert_eq!(atk.chi_start, d.settings.chi_start);
    let matches = atk.plain.iter().zip(d.plain.iter()).filter(|(a, b)| a == b).count();
    assert!(matches as f64 / d.plain.len() as f64 >= 0.95);
}

#[test]
fn otp_negative_control() {
    let c = lorenz_otp_control(1943, 4000);
    assert!((c.top.0 as f64 / c.n_deltas as f64) < 0.535);
}

#[test]
fn sz42a_limitation_aware_attack() {
    // Plain 1+2 counting fails on SZ42A (psi steps too often); the
    // limitation-masked count recovers it at longer length, but as a
    // rate, not a certainty. Measured over seeds 1940-1949: all five
    // chi exact 6/10 at 8,000 chars, 9/10 at 12,000. Asserted here on
    // the first five seeds at 12,000 (measured 4/5).
    let mut exact = 0;
    for seed in 1940u64..1945 {
        let d = lorenz_demo(seed, LorenzModel::Sz42a, false, 12_000);
        let atk = lorenz_attack(&d.pins, LorenzModel::Sz42a, &d.cipher);
        if atk.chi_start == d.settings.chi_start {
            exact += 1;
            let same = atk.plain.iter().zip(d.plain.iter()).filter(|(a, b)| a == b).count();
            assert!(same as f64 / d.plain.len() as f64 >= 0.95, "seed {seed}");
        }
    }
    assert!(exact >= 4, "SZ42A exact {exact}/5 at 12,000");
}


#[test]
fn tied_single_wheel_tops_are_all_tried() {
    // D177: seed 1906 at 1,000 chars has a tied chi4 top. Every tied
    // start is carried through the psi stage; the attack's score is the
    // best of them, and with no tie there is exactly one combination.
    let d = lorenz_demo(1906, LorenzModel::Sz40, false, 1000);
    let c12 = count12_model(&d.pins, LorenzModel::Sz40, &d.cipher);
    let sg = single_chi_settings(&d.pins, LorenzModel::Sz40, &d.cipher, [c12.top.1, c12.top.2]);
    let combos = sg.combinations();
    assert!(combos.len() >= 2, "{:?}", sg.tied);
    let atk = lorenz_attack(&d.pins, LorenzModel::Sz40, &d.cipher);
    for cs in &combos {
        assert!(psi_stage(&d.pins, LorenzModel::Sz40, &d.cipher, *cs).score <= atk.plain_score + 1e-9);
    }
    assert!(combos.contains(&atk.chi_start));
    assert_eq!(resolve_chi(&d.pins, LorenzModel::Sz40, &d.cipher, &sg), atk.chi_start);
    let d = lorenz_demo(1943, LorenzModel::Sz40, false, 4000);
    let c12 = count12_model(&d.pins, LorenzModel::Sz40, &d.cipher);
    let sg = single_chi_settings(&d.pins, LorenzModel::Sz40, &d.cipher, [c12.top.1, c12.top.2]);
    assert_eq!(sg.combinations().len(), 1);
}
