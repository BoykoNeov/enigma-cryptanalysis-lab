use enigma::japanese as jp;
use enigma::purple as pu;

#[test]
fn red_closure_and_roundtrip() {
    for seed in [1931u64, 7, 42] {
        let d = jp::red_demo(seed, 1500);
        assert!(d
            .plain
            .iter()
            .zip(d.cipher.iter())
            .all(|(&p, &c)| jp::RED_SIXES.contains(&p) == jp::RED_SIXES.contains(&c)));
        assert_eq!(jp::red_decipher(&d.wiring, &d.key, &d.cipher), d.plain);
        assert!((4..=6).contains(&d.key.disabled.len()));
        assert!(d.key.disabled.iter().all(|t| d.wiring.removable.contains(t)));
    }
}

#[test]
fn red_break_wheel_arithmetic() {
    // Per 47-tooth cycle: rotor advances exactly 47 in 47-k
    // letters; full state period 60*(47-k) letters.
    let d = jp::red_demo(1931, 8);
    let k = d.key.disabled.len();
    let cycle = 47 - k;
    let (pos, steps) = jp::red_rotor_sequence(&d.key, cycle);
    assert_eq!(steps.iter().map(|&s| s as usize).sum::<usize>(), 47);
    assert_eq!(pos.len(), cycle);
    assert_eq!(jp::red_period(k), 60 * cycle);
    // After one full period the rotor position repeats.
    let (pos2, _) = jp::red_rotor_sequence(&d.key, jp::red_period(k) + 1);
    assert_eq!(pos2[0], pos2[jp::red_period(k)]);
}

#[test]
fn red_attack_recovers_plaintext() {
    let a = jp::red_attack_demo(1931, 500, 1, 12_000);
    assert!(a.match_pct > 99.0, "match {}", a.match_pct);
    // Only the equivalence class is determined (red_plug_shift).
    assert!(a.plug_equivalent);
}

#[test]
fn red_shifted_plugboard_enciphers_identically() {
    let d = jp::red_demo(1931, 400);
    let w = &d.wiring;
    for k in 1..6 {
        let mut key = d.key.clone();
        for i in 0..6 {
            key.six_plug[i] = d.key.six_plug[w.six_wheel[(w.six_wheel.iter().position(|&x| x == i as u8).unwrap() + k) % 6] as usize];
        }
        assert_ne!(key.six_plug, d.key.six_plug);
        assert_eq!(jp::red_encipher(w, &key, &d.plain).0, d.cipher, "six shift {k}");
        assert_eq!(jp::red_plug_shift(&w.six_wheel, &key.six_plug, &d.key.six_plug), Some(k));
    }
    let mut key = d.key.clone();
    for i in 0..20 {
        key.twenty_plug[i] = d.key.twenty_plug[w.twenty_wheel[(w.twenty_wheel.iter().position(|&x| x == i as u8).unwrap() + 7) % 20] as usize];
    }
    assert_eq!(jp::red_encipher(w, &key, &d.plain).0, d.cipher);
    let mut other = d.key.clone();
    other.six_plug.swap(0, 1);
    assert!(jp::red_plug_shift(&w.six_wheel, &other.six_plug, &d.key.six_plug).is_none());
}

/// D168: the plugboard shift classes do not absorb the starts. A
/// relabelling commutes with every rotor position, so no shift pair
/// reproduces the cipher from a different rotor start; and a break
/// start on a disabled tooth is not a twin of the next tooth (the
/// extra steps come after the letter).
#[test]
fn red_starts_not_absorbed() {
    let d = jp::red_demo(1931, 300);
    let w = &d.wiring;
    let shift = |wheel: &[u8], plug: &[u8], k: usize| -> Vec<u8> {
        let n = wheel.len();
        (0..n)
            .map(|i| plug[wheel[(wheel.iter().position(|&x| x == i as u8).unwrap() + k) % n] as usize])
            .collect()
    };
    for r in 1..60usize {
        let mut key = d.key.clone();
        key.rotor_start = ((d.key.rotor_start as usize + r) % 60) as u8;
        for a in 0..6 {
            for b in 0..20 {
                key.six_plug.copy_from_slice(&shift(&w.six_wheel, &d.key.six_plug, a));
                key.twenty_plug.copy_from_slice(&shift(&w.twenty_wheel, &d.key.twenty_plug, b));
                assert_ne!(jp::red_encipher(w, &key, &d.plain).0, d.cipher, "rotor +{r} shifts {a},{b}");
            }
        }
    }
    for &t in &d.key.disabled {
        let mut a = d.key.clone();
        a.break_start = t;
        let ca = jp::red_encipher(w, &a, &d.plain).0;
        for dr in 0..60usize {
            let mut b = a.clone();
            b.break_start = ((t as usize + 1) % jp::BREAK_POSITIONS) as u8;
            b.rotor_start = ((a.rotor_start as usize + dr) % 60) as u8;
            assert_ne!(jp::red_encipher(w, &b, &d.plain).0, ca, "tooth {t} rotor +{dr}");
        }
    }
}

#[test]
fn red_trials_beat_purple_at_500() {
    let red = jp::red_trials(1931, &[500], 4);
    assert_eq!(red[0].attack_exact, 4);
    let fixed = jp::purple_fixed_sixes_trials(1931, &[500], 4);
    let purple = pu::trials(1931, &[500], 4, true);
    println!(
        "500 chars, 4 trials: red {}/4 fixed {}/4 purple {}/4 (means {:.1}/{:.1}/{:.1})",
        red[0].attack_exact,
        fixed[0].attack_exact,
        purple[0].attack_exact,
        red[0].mean_match_pct,
        fixed[0].mean_match_pct,
        purple[0].mean_match_pct
    );
    assert!(fixed[0].attack_exact >= purple[0].attack_exact);
}

#[test]
fn red_pipeline_fails_on_purple() {
    let pct = jp::red_pipeline_on_purple(1940, 2000);
    println!("red pipeline on purple: {pct:.1}%");
    assert!(pct < 25.0);
}

#[test]
fn coral_no_split_roundtrip_and_metric_counts() {
    let d = jp::coral_demo(1943, 2000);
    assert_eq!(jp::coral_decipher(&d.wiring, &d.key, &d.cipher), d.plain);
    // No closure: vowels encipher to consonants and vice versa.
    let crosses = d
        .plain
        .iter()
        .zip(d.cipher.iter())
        .filter(|(&p, &c)| jp::RED_SIXES.contains(&p) != jp::RED_SIXES.contains(&c))
        .count();
    assert!(crosses > 200, "crossings {crosses}");
    assert_eq!(jp::metric_counts(), [15_625, 625, 25]);
    // Metric positions repeat with period 15,625.
    let a = jp::metric_positions(&d.key.starts, d.key.motion, 123);
    let b = jp::metric_positions(&d.key.starts, d.key.motion, 123 + 15_625);
    assert_eq!(a, b);
}

#[test]
fn coral_attack_and_setting_search() {
    let a = jp::coral_attack_demo(1943, 2000, 1, 12_000);
    assert!(a.match_pct > 99.0, "match {}", a.match_pct);
    assert!(a.plug_exact);
    let (starts, motion, _sc, tried) = jp::coral_setting_search(&a.demo, 200);
    assert_eq!(starts, a.demo.key.starts);
    assert_eq!(motion, a.demo.key.motion);
    assert_eq!(tried, 46_875);
}

#[test]
fn jade_case_closure_and_roundtrip() {
    let d = jp::jade_demo(1942, 2000);
    assert!(d
        .plain
        .iter()
        .zip(d.cipher.iter())
        .all(|(&p, &c)| (p >= 25) == (c >= 25)));
    assert_eq!(jp::jade_decipher(&d.wiring, &d.key, &d.cipher), d.plain);
    // Hand-set banks never move.
    assert!(d.positions.iter().all(|p| p[3] == d.key.starts[3] && p[4] == d.key.starts[4]));
}

#[test]
fn jade_crib_search_unique() {
    let d = jp::jade_demo(1942, 200);
    let r = jp::jade_crib_search(&d, 6);
    assert_eq!(r.candidates, 29_296_875);
    assert_eq!(r.stops, 1);
    assert!(r.exact);
}

#[test]
fn family_keyspace_rows() {
    let rows = jp::family_rows();
    assert_eq!(rows.len(), 4);
    // Red < Coral < Jade < Purple nominal totals, as computed.
    assert!(rows[0].total_log10 < rows[2].total_log10);
    assert!(rows[2].total_log10 < rows[3].total_log10);
    assert!(rows[3].total_log10 < rows[1].total_log10);
    assert!((rows[0].total_log10 - 27.79).abs() < 0.05);
    assert!((rows[1].total_log10 - 32.98).abs() < 0.05);
}
