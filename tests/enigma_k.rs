use enigma::enigma_k::*;
use enigma::machine::{clean_text, letters, Rng};

#[test]
fn reciprocity_no_self_both_variants_all_ukw_offsets() {
    let mut rng = Rng::new(1927);
    for variant in 0..2 {
        for stepping in [STEP_STANDARD, STEP_SWISS_ARMY] {
            for _ in 0..30 {
                let st = KSettings {
                    variant,
                    stepping,
                    order: orders()[rng.below(6)],
                    rings: [rng.below(26) as u8, rng.below(26) as u8, rng.below(26) as u8],
                    ukw_ring: rng.below(26) as u8,
                    pos: [
                        rng.below(26) as u8,
                        rng.below(26) as u8,
                        rng.below(26) as u8,
                        rng.below(26) as u8,
                    ],
                };
                let msg = clean_text("WETTERVORHERSAGEFUERDIENACHTUNDMORGENFRUEH");
                let (c, _) = encipher_k(&st, &msg);
                let (back, _) = encipher_k(&st, &c);
                assert_eq!(back, msg);
                assert!(c.iter().zip(msg.iter()).all(|(a, b)| a != b));
            }
        }
        // Every UKW offset: no letter enciphers to itself at any
        // of the 26 reflector settings (fixed start, all inputs).
        for ukw in 0..26u8 {
            let st = KSettings {
                variant,
                stepping: STEP_STANDARD,
                order: [0, 1, 2],
                rings: [0, 0, 0],
                ukw_ring: 0,
                pos: [ukw, 0, 0, 0],
            };
            for x in 0..26u8 {
                assert_ne!(press(&st, x).output, x, "variant {variant} ukw {ukw}");
            }
        }
    }
}

#[test]
fn ukw_window_ring_equivalence_676_to_26() {
    // Shifting UKW window and ring together changes nothing,
    // for every shift, both variants, standard stepping.
    let msg = clean_text("DERANGRIFFBEGINNTUMSECHSUHRMORGENS");
    for variant in 0..2 {
        let base = KSettings {
            variant,
            stepping: STEP_STANDARD,
            order: [2, 0, 1],
            rings: [3, 17, 9],
            ukw_ring: 5,
            pos: [11, 4, 20, 7],
        };
        let (c0, _) = encipher_k(&base, &msg);
        for shift in 1..26u8 {
            let mut st = base.clone();
            st.ukw_ring = (st.ukw_ring + shift) % 26;
            st.pos[0] = (st.pos[0] + shift) % 26;
            assert_eq!(st.ukw_offset(), base.ukw_offset());
            assert_eq!(encipher_k(&st, &msg).0, c0, "shift {shift}");
        }
    }
}

#[test]
fn left_window_ring_equivalence_standard() {
    // Left window/ring shift together: electrical offset fixed,
    // nothing left of L steps (UKW fixed), so identical forever.
    let msg = vec![4u8; 5000];
    let base = demo(1939, 8, 1, STEP_STANDARD).daily;
    let (c0, _) = encipher_k(&base, &msg);
    let mut st = base.clone();
    st.rings[0] = (st.rings[0] + 7) % 26;
    st.pos[1] = (st.pos[1] + 7) % 26;
    assert_eq!(encipher_k(&st, &msg).0, c0);
}

#[test]
fn stepping_periods_and_double_step() {
    for order in orders() {
        assert_eq!(period(order, STEP_STANDARD, [0, 0, 0, 0]), 16_900);
        assert_eq!(period(order, STEP_SWISS_ARMY, [0, 0, 0, 0]), 17_576);
    }
    // Double-step: order I,II,III (turnovers Y,E,N). Windows
    // L=A M=D R=M: R steps to N (its turnover), next press M
    // steps (carried) to E (its own turnover), next press M
    // steps again with L (double step).
    let mut pos = [0u8, 0, 3, 12]; // UKW A, L A, M D, R M
    let m1 = step(&mut pos, [0, 1, 2], STEP_STANDARD);
    assert_eq!(letters(&pos), "AADN");
    assert_eq!(m1, [false, false, false, true]);
    let m2 = step(&mut pos, [0, 1, 2], STEP_STANDARD);
    assert_eq!(letters(&pos), "AAEO");
    assert_eq!(m2, [false, false, true, true]);
    let m3 = step(&mut pos, [0, 1, 2], STEP_STANDARD);
    assert_eq!(letters(&pos), "ABFP");
    assert_eq!(m3, [false, true, true, true]);
    // UKW never moves in standard stepping.
    let mut pos = [7u8, 0, 0, 0];
    for _ in 0..5000 {
        step(&mut pos, [0, 1, 2], STEP_STANDARD);
        assert_eq!(pos[0], 7);
    }
    // Swiss Army: right never moves, middle always does.
    let mut pos = [0u8, 0, 0, 9];
    for _ in 0..5000 {
        let moved = step(&mut pos, [0, 1, 2], STEP_SWISS_ARMY);
        assert!(!moved[3] && moved[2]);
        assert_eq!(pos[3], 9);
    }
}

#[test]
fn keyspace_arithmetic() {
    let rows = keyspace_rows();
    assert_eq!(rows.len(), 5);
    // K / Swiss nominal: 6 * 26^8.
    assert_eq!(rows[0].total, 6 * 26u128.pow(8));
    assert_eq!(rows[1].total, rows[0].total);
    assert!((rows[0].log10 - 12.10).abs() < 0.01, "{}", rows[0].log10);
    // G row reconciles with v0.9 accounting.
    assert_eq!(rows[4].total, 48_190_861_056);
    // Plugboard factor dwarfs the whole K nominal keyspace.
    assert!(rows[2].plugboard > rows[0].total);
    assert_eq!(effective_trajectories(), 6 * 26u128.pow(6));
    assert_eq!(effective_trajectories(), 1_853_494_656);
}

#[test]
fn attack_exact_and_reflector_cost() {
    for variant in 0..2 {
        let d = demo(1939, 200, variant, STEP_STANDARD);
        let atk = attack(&d.cipher, variant, d.daily.rings, None, None, 120);
        assert_eq!(atk.order, d.daily.order, "variant {variant}");
        assert!(
            equivalent_start(d.daily.order, STEP_STANDARD, atk.pos, d.msgkey),
            "variant {variant}: {:?} vs {:?}",
            atk.pos,
            d.msgkey
        );
        assert_eq!(atk.ukw_offset, d.daily.ukw_offset(), "variant {variant}");
        assert_eq!(atk.plain, d.plain);
        assert_eq!(atk.candidates, 2_741_856);
        // Known UKW: exactly 26x fewer candidates, same recovery.
        let known = attack(
            &d.cipher,
            variant,
            d.daily.rings,
            None,
            Some(d.daily.ukw_offset()),
            120,
        );
        assert_eq!(known.candidates * 26, atk.candidates);
        assert_eq!(known.plain, d.plain);
    }
}

/// Double-stepping gives some message keys a twin that one keypress
/// takes to the same windows: identical ciphertext from the first
/// letter, so the attack may return either. Seed 69 (Swiss K) has
/// such a key.
#[test]
fn double_step_twin_starts() {
    for order in orders() {
        let mut twins = 0;
        let mut swiss = std::collections::HashSet::new();
        for a in 0..26u8 {
            for b in 0..26u8 {
                for c in 0..26u8 {
                    let m = [a, b, c];
                    let alt = [(a + 1) % 26, (b + 1) % 26, c];
                    let back = [(a + 25) % 26, (b + 25) % 26, c];
                    if equivalent_start(order, STEP_STANDARD, m, alt)
                        || equivalent_start(order, STEP_STANDARD, m, back)
                    {
                        twins += 1;
                    }
                    let mut p = [0, a, b, c];
                    step(&mut p, order, STEP_SWISS_ARMY);
                    swiss.insert(p);
                }
            }
        }
        assert_eq!(twins, 1300, "order {order:?}");
        assert_eq!(swiss.len(), 17_576, "Swiss Army stepping is one-to-one");
    }
    let d = demo(69, 200, 1, STEP_STANDARD);
    let twin = [(d.msgkey[0] + 25) % 26, (d.msgkey[1] + 25) % 26, d.msgkey[2]];
    assert!(equivalent_start(d.daily.order, STEP_STANDARD, twin, d.msgkey));
    let alt = KSettings {
        pos: [d.daily.pos[0], twin[0], twin[1], twin[2]],
        ..d.daily.clone()
    };
    assert_eq!(encipher_k(&alt, &d.cipher).0, d.plain);
    let atk = attack(&d.cipher, 1, d.daily.rings, None, Some(d.daily.ukw_offset()), 120);
    assert!(equivalent_start(d.daily.order, STEP_STANDARD, atk.pos, d.msgkey));
    assert_eq!(atk.plain, d.plain);
}

#[test]
fn wrong_variant_control_fails() {
    let (score, match_pct) = wrong_variant_control(1939, 200, 1);
    assert!(score < -4.5, "score {score}");
    assert!(match_pct < 25.0, "match {match_pct}");
}

#[test]
fn indicator_round_trip() {
    for variant in 0..2 {
        let d = demo(1927, 300, variant, STEP_STANDARD);
        let (ind_back, _) = encipher_k(&d.daily, &d.indicator);
        assert_eq!(&ind_back[..3], &d.msgkey);
        assert_eq!(&ind_back[3..], &d.msgkey);
        let body = KSettings {
            pos: [d.daily.pos[0], d.msgkey[0], d.msgkey[1], d.msgkey[2]],
            ..d.daily.clone()
        };
        assert_eq!(encipher_k(&body, &d.cipher).0, d.plain);
    }
}

/// Known answers from an independent implementation (Daniel Palloks'
/// Universal Enigma v2.61, same wheels and stepping). A reversed
/// entry wheel stays reciprocal, so only outside vectors catch it.
#[test]
fn matches_independent_simulator() {
    let letters = |s: &str| s.bytes().map(|b| b - b'A').collect::<Vec<u8>>();
    let plain = letters("WETTERBERICHTNORDSEEABCDEFGHIJKLMNOPQRSTUVWXYZWETTERBERICHTNORDSEE");
    let cases: [(usize, [usize; 3], [u8; 3], u8, [u8; 4], &str); 4] = [
        (0, [0, 1, 2], [0, 0, 0], 0, [0, 0, 0, 0], "TPGRIEXBZTMIPIXYGUQXCHREALHSZUBEUYNUKSGYNGPFBFEIEMPWXHHMFNVHFKUYGI"),
        (0, [2, 0, 1], [3, 17, 9], 5, [11, 24, 3, 2], "ENBCGLMFFSJVQEEWBQNVLPEUBKXNCYUWCRHTZFHWFZRZEJRRPANXMTTKTZRKAJUJFJ"),
        (1, [0, 1, 2], [0, 0, 0], 0, [0, 0, 0, 0], "TWMHCAPMFRJZJFTVHVXUGTWRSETOGHONWSJXRQJUVIYRRMVVLIFBUQEYISBHPCMFPT"),
        (1, [1, 2, 0], [1, 22, 13], 4, [7, 8, 12, 23], "NKKQBCTWDOSZSEBOVCMAJYJONDHSWNUUZFWXHUOLFFTGLOUBCJNYGHSWXJZJGKTCWN"),
    ];
    for (variant, order, rings, ukw_ring, pos, want) in cases {
        let s = enigma::enigma_k::KSettings { variant, stepping: 0, order, rings, ukw_ring, pos };
        assert_eq!(enigma::enigma_k::encipher_k(&s, &plain).0, letters(want), "{s:?}");
    }
}
