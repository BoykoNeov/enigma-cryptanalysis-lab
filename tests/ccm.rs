use enigma::ccm as cc;

#[test]
fn cross_host_interop_both_directions() {
    for seed in [1943u64, 1944, 1952] {
        for hermes in [false, true] {
            let d = cc::demo(seed, 600, hermes);
            let cipher_t = cc::run_host(cc::Host::Typex, &d.wiring, &d.key, &d.plain, false).0;
            let cipher_s = cc::run_host(cc::Host::Sigaba, &d.wiring, &d.key, &d.plain, false).0;
            assert_eq!(cipher_t, cipher_s, "seed {seed} hermes {hermes}");
            assert_eq!(cipher_t, d.cipher);
            let back_s = cc::run_host(cc::Host::Sigaba, &d.wiring, &d.key, &cipher_t, true).0;
            let back_t = cc::run_host(cc::Host::Typex, &d.wiring, &d.key, &cipher_s, true).0;
            assert_eq!(back_s, d.plain);
            assert_eq!(back_t, d.plain);
            // Non-reciprocal: encipher mode on cipher is not deciphering.
            let enc_again = cc::run_host(cc::Host::Sigaba, &d.wiring, &d.key, &d.cipher, false).0;
            assert_ne!(enc_again, d.plain);
        }
    }
}

#[test]
fn indicator_recovers_message_start() {
    let d = cc::demo(1943, 100, false);
    let recovered = cc::run_at(&d.wiring, &d.key, d.daily_alignment, &d.indicator, true).0;
    assert_eq!(recovered, d.key.start.to_vec());
}

#[test]
fn notch_counts_even_8_to_16() {
    let w = cc::generate_wiring(1943);
    for rotor in &w.rotors {
        for set in [&rotor.notch_left, &rotor.notch_right] {
            let k = set.iter().filter(|&&b| b).count();
            assert!(cc::NOTCH_COUNTS.contains(&k), "notch count {k}");
        }
    }
}

#[test]
fn centre_wheel_always_steps() {
    let d = cc::demo(1943, 8, false);
    let mut pos = d.key.start;
    for _ in 0..5000 {
        let moved = cc::step(&d.wiring, &d.key, &mut pos);
        assert!(moved[2], "centre wheel must step every letter");
    }
}

#[test]
fn period_only_338_or_4394() {
    for hermes in [false, true] {
        let survey = cc::period_survey(1943, 200, hermes);
        assert_eq!(survey.other, 0, "hermes {hermes}");
        assert_eq!(survey.short_338 + survey.intended_4394, 200);
        // The short cycle is structural, not rare.
        assert!(
            (20..=80).contains(&survey.short_338),
            "hermes {hermes} short {}",
            survey.short_338
        );
    }
}

#[test]
fn stepping_frequencies_near_cam_density() {
    let d = cc::demo(1943, 8, false);
    let st = cc::stepping_stats(&d.wiring, &d.key, 200_000);
    assert_eq!(st.freq[2], 1.0);
    assert_eq!(st.dist[0], 0.0);
    // Wheels 2 and 4 are governed by the centre wheel, which visits
    // every position equally: cam density is exact. The end wheels'
    // governors dwell unevenly, so density is only approximate there.
    for seed in [1943u64, 1944, 1950] {
        for hermes in [false, true] {
            let d = cc::demo(seed, 8, hermes);
            let st = cc::stepping_stats(&d.wiring, &d.key, 200_000);
            for s in [1, 3] {
                assert!((st.freq[s] - st.theory[s]).abs() < 0.001, "seed {seed} hermes {hermes} wheel {}", s + 1);
            }
            for s in [0, 4] {
                assert!((st.freq[s] - st.theory[s]).abs() < 0.08, "seed {seed} hermes {hermes} wheel {}", s + 1);
            }
        }
    }
    for s in 0..5 {
        assert!(
            (st.freq[s] - st.theory[s]).abs() < if s == 0 || s == 4 { 0.08 } else { 0.001 },
            "wheel {} measured {} theory {}",
            s + 1,
            st.freq[s],
            st.theory[s]
        );
    }
}

#[test]
fn keyspace_arithmetic() {
    let rows = cc::keyspace_rows();
    assert_eq!(rows[0].total, 967_680);
    assert!((rows[2].log10 - 13.06).abs() < 0.01, "nominal {}", rows[2].log10);
    assert_eq!(rows[3].total, 59_535_360);
    assert!((rows[4].log10 - 20.14).abs() < 0.01);
    assert!((rows[5].log10 - 30.80).abs() < 0.01);
}

#[test]
fn crib_search_stops_and_control() {
    let d = cc::demo(1943, 600, false);
    let crib10 = cc::crib_search(&d.wiring, &d.key, &d.cipher, &d.plain[..10], None);
    assert_eq!(crib10.candidates, 11_881_376);
    assert_eq!(crib10.stops, vec![d.key.start]);
    // Chunked search equals full search.
    let mut chunked = Vec::new();
    let mut candidates = 0u64;
    for chunk in 0..26u8 {
        let r = cc::crib_search(&d.wiring, &d.key, &d.cipher, &d.plain[..10], Some(chunk));
        chunked.extend(r.stops);
        candidates += r.candidates;
    }
    assert_eq!(candidates, 11_881_376);
    assert_eq!(chunked, crib10.stops);
    // Wrong wheel order: no stops.
    let mut wk = d.key.clone();
    wk.order.swap(0, 1);
    assert!(cc::crib_search(&d.wiring, &wk, &d.cipher, &d.plain[..10], None)
        .stops
        .is_empty());
}

#[test]
fn annealing_measured_limit_600() {
    let d = cc::demo(1943, 600, false);
    let atk = cc::attack_anneal(&d.wiring, &d.key, &d.cipher, 1943, 6, 12_000);
    assert!(cc::match_pct(&atk.plain, &d.plain) < 25.0);
}

#[test]
fn short_period_depth_leak() {
    let (short, _tried) = cc::demo_short_period(1943, 13_520, false);
    assert_eq!(short.period, 338);
    let dep = cc::depth_attack(&short.cipher, 338);
    assert!(dep.column_ioc > 0.06, "IoC {}", dep.column_ioc);
    assert!(
        cc::match_pct(&dep.plain, &short.plain) > 15.0,
        "recovery {:.1}%",
        cc::match_pct(&dep.plain, &short.plain)
    );
    // Control: intended-period key, same column spacing.
    let (dn, _) = cc::demo_with_period(1944, 13_520, false, cc::PERIOD_INTENDED);
    assert_eq!(dn.period, 4_394);
    let depn = cc::depth_attack(&dn.cipher, 338);
    assert!(depn.column_ioc < 0.05, "control IoC {}", depn.column_ioc);
}

#[test]
fn period_formula_and_crossing_identity() {
    // The structural argument in the module docs: period is 338 x
    // (1 or 13) from the end-wheel advances over 338 letters, and
    // crossing the end drives never changes a key's period.
    for ws in [1943u64, 1, 77, 1000] {
        let w = cc::generate_wiring(ws);
        for t in 0..150u64 {
            let mut k = cc::generate_key(ws.wrapping_mul(31).wrapping_add(t * 7777), false);
            let p = cc::period(&w, &k);
            assert_eq!(cc::period_from_cams(&w, &k), p, "wiring {ws} key {t}");
            let [m1, m5] = cc::end_advances_338(&w, &k);
            assert!(m1 % 2 == 0 && m5 % 2 == 0, "end advances are even");
            k.hermes = true;
            assert_eq!(cc::period(&w, &k), p, "crossing changed period, wiring {ws} key {t}");
        }
    }
    let s = cc::period_survey(1943, 200, false);
    assert_eq!((s.formula_agrees, s.same_when_crossed), (200, 200));
}

#[test]
fn end_wheel_rate_closed_form() {
    // Long-run end-wheel rate = cam density + (n_e - n_o)(C_e - 13)/338,
    // exactly; over 338 x 13 letters it is m/338 with no residual.
    for seed in [1943u64, 1944, 1950, 7] {
        for hermes in [false, true] {
            let d = cc::demo(seed, 8, hermes);
            let st = cc::stepping_stats(&d.wiring, &d.key, 338 * 13 * 4);
            let [m1, m5] = cc::end_advances_338(&d.wiring, &d.key);
            assert!((st.freq[0] - m1 as f64 / 338.0).abs() < 1e-12);
            assert!((st.freq[4] - m5 as f64 / 338.0).abs() < 1e-12);
            // Rate equals cam density exactly iff 13 divides the advance.
            for (f, th, m) in [(st.freq[0], st.theory[0], m1), (st.freq[4], st.theory[4], m5)] {
                assert_eq!((f - th).abs() < 1e-12, m % 13 == 0, "seed {seed} hermes {hermes}");
            }
        }
    }
}

#[test]
#[should_panic(expected = "always 338 or 4,394")]
fn demo_with_period_rejects_impossible_target() {
    cc::demo_with_period(1943, 10, false, 1000);
}

#[test]
fn large_seeds_do_not_overflow() {
    let d = cc::demo(u64::MAX, 120, false);
    let atk = cc::attack_anneal(&d.wiring, &d.key, &d.cipher, u64::MAX, 2, 200);
    assert_eq!(atk.plain.len(), 120);
    let (dn, _) = cc::demo_with_period(u64::MAX, 50, false, cc::PERIOD_INTENDED);
    assert_eq!(dn.period, 4_394);
}
