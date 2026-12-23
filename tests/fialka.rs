use enigma::fialka as fk;

#[test]
fn round_trip_both_modes_adjustable_and_fixed() {
    for seed in [1956u64, 1968, 1978] {
        for adjustable in [true, false] {
            let d = fk::demo(seed, 600, adjustable);
            let back = fk::run(&d.wiring, &d.key, &d.cipher, true).0;
            assert_eq!(back, d.plain, "seed {seed} adjustable {adjustable}");
            // Coding mode on the ciphertext is not deciphering:
            // the magic-circuit 3-cycle runs the wrong way.
            let enc_again = fk::run(&d.wiring, &d.key, &d.cipher, false).0;
            assert_ne!(enc_again, d.plain);
        }
    }
}

#[test]
fn flipped_cores_round_trip() {
    let mut d = fk::demo(1956, 300, true);
    d.key.flipped = [true; 10];
    let cipher = fk::run(&d.wiring, &d.key, &d.plain, false).0;
    let back = fk::run(&d.wiring, &d.key, &cipher, true).0;
    assert_eq!(back, d.plain);
}

#[test]
fn reflector_cycle_structure() {
    let w = fk::generate_wiring(1956);
    // Fixed point at contact 13 (index 12).
    assert_eq!(w.reflector[fk::MAGIC_FIXED as usize], fk::MAGIC_FIXED);
    // Cycle decomposition: one 1-cycle, one 3-cycle, 13 2-cycles.
    let mut seen = [false; 30];
    let mut cycles = Vec::new();
    for i in 0..30 {
        if seen[i] {
            continue;
        }
        let mut len = 0;
        let mut x = i;
        while !seen[x] {
            seen[x] = true;
            x = w.reflector[x] as usize;
            len += 1;
        }
        cycles.push(len);
    }
    cycles.sort();
    let mut expected = vec![1usize, 3];
    expected.extend(std::iter::repeat(2).take(13));
    expected.sort();
    assert_eq!(cycles, expected);
}

#[test]
fn self_encipherment_rate_near_one_thirtieth() {
    let rate = fk::self_rate(1956, 6000, true);
    assert!((0.02..0.05).contains(&rate), "rate {rate}");
}

#[test]
fn card_determinism_and_divergence() {
    let d = fk::demo(1956, 600, true);
    let again = fk::run(&d.wiring, &d.key, &d.plain, false).0;
    assert_eq!(again, d.cipher);
    let mut other = d.key.clone();
    other.card = fk::generate_key(1978, true).card;
    let diverged = fk::run(&d.wiring, &other, &d.plain, false).0;
    assert!(fk::match_pct(&diverged, &d.cipher) < 15.0);
}

#[test]
fn stepping_chain_heads_always_step() {
    let d = fk::demo(1956, 8, true);
    let mut pos = d.key.pos;
    for _ in 0..5000 {
        let before = pos;
        let moved = fk::step(&d.wiring, &d.key, &mut pos);
        assert!(moved[1] && moved[8], "chain heads must step");
        // Directions: even slots backward, odd slots forward.
        for s in 0..10 {
            if moved[s] {
                let delta = (pos[s] as i32 - before[s] as i32).rem_euclid(30);
                let expected = if s % 2 == 1 { 29 } else { 1 };
                assert_eq!(delta, expected, "slot {}", s + 1);
            } else {
                assert_eq!(pos[s], before[s]);
            }
        }
        // Chain propagation: a slot steps only if every earlier
        // slot in its chain stepped.
        for chain in [fk::CHAIN_EVEN, fk::CHAIN_ODD] {
            let mut stopped = false;
            for &slot in chain.iter() {
                if stopped {
                    assert!(!moved[slot]);
                }
                if !moved[slot] {
                    stopped = true;
                }
            }
        }
    }
}

#[test]
fn stepping_frequencies_near_chain_theory() {
    let d = fk::demo(1956, 8, true);
    let st = fk::stepping_stats(&d.wiring, &d.key, 300_000, 2_000_000);
    assert_eq!(st.freq[1], 1.0);
    assert_eq!(st.freq[8], 1.0);
    for s in 0..10 {
        assert!(
            (st.freq[s] - st.theory[s]).abs() < 0.05,
            "slot {} measured {} theory {}",
            s + 1,
            st.freq[s],
            st.theory[s]
        );
    }
}

#[test]
fn keyspace_arithmetic() {
    let rows = fk::keyspace_rows();
    assert!((rows[0].log10 - 32.42).abs() < 0.01, "card {}", rows[0].log10);
    assert!((rows[1].log10 - 53.75).abs() < 0.01);
    assert!((rows[2].log10 - 107.64).abs() < 0.01);
    assert!((rows[3].log10 - 78.10).abs() < 0.01);
    assert!((rows[4].log10 - 14.77).abs() < 0.01);
}

#[test]
fn component_exhaustive_exact() {
    let d = fk::demo(1956, 600, true);
    let a = fk::attack_component(&d.wiring, &d.key, &d.cipher, &[1, 8]);
    assert_eq!(a.pos, d.key.pos);
    assert_eq!(a.evals, 900);
}

#[test]
fn crib_search_stops_and_controls() {
    let d = fk::demo(1956, 600, true);
    let crib10 = fk::crib_search(&d.wiring, &d.key, &d.cipher, &d.plain[..10], None);
    assert_eq!(crib10.candidates, 810_000);
    assert_eq!(crib10.stops, vec![d.key.pos]);
    // Chunked search equals full search.
    let mut chunked = Vec::new();
    let mut candidates = 0u64;
    for chunk in 0..30u8 {
        let r = fk::crib_search(&d.wiring, &d.key, &d.cipher, &d.plain[..10], Some(chunk));
        chunked.extend(r.stops);
        candidates += r.candidates;
    }
    assert_eq!(candidates, 810_000);
    assert_eq!(chunked, crib10.stops);
    // Wrong card / wrong pin ring: no stops.
    // The swap must touch a contact the crib uses (wrong_card_key).
    let wk = fk::wrong_card_key(&d.wiring, &d.key, &d.plain);
    assert_ne!(wk.card, d.key.card);
    assert!(fk::crib_search(&d.wiring, &wk, &d.cipher, &d.plain[..8], None)
        .stops
        .is_empty());
    let mut wp = d.key.clone();
    wp.pin_off[1] = (wp.pin_off[1] + 1) % 30;
    assert!(fk::crib_search(&d.wiring, &wp, &d.cipher, &d.plain[..8], None)
        .stops
        .is_empty());
}

#[test]
fn annealing_measured_limit() {
    let d = fk::demo(1956, 600, true);
    let a_known = fk::attack_anneal(&d.wiring, &d.key, &d.cipher, false, 1956, 4, 4_000);
    assert!(fk::match_pct(&a_known.plain, &d.plain) < 25.0);
    let a_unknown = fk::attack_anneal(&d.wiring, &d.key, &d.cipher, true, 1956, 4, 4_000);
    assert!(fk::match_pct(&a_unknown.plain, &d.plain) < 25.0);
}

#[test]
fn parse_and_display_cyrillic() {
    let v = fk::parse_text("Посол сообщает: ёлка, объект-это тест!");
    // Ё folds to Е; Ъ and Э are not on the ring and drop out.
    assert_eq!(fk::display(&v), "ПОСОЛСООБЩАЕТЕЛКАОБЕКТТОТЕСТ");
    assert_eq!(fk::ALPHABET.len(), 30);
    assert_eq!(fk::ALPHABET[29], 'Й');
}

#[test]
fn published_series_wiring_permutations_and_pin_counts() {
    for (series, counts) in [
        (fk::Series::Polish3K, [13, 17, 7, 23, 7, 13, 23, 7, 17, 13]),
        (fk::Series::Czech6K, [19, 11, 7, 19, 7, 17, 17, 11, 7, 23]),
        // v0.37.0: Crypto Museum XML (validated against the
        // 3K/6K data above before use).
        (fk::Series::Soviet68, [17, 23, 11, 19, 7, 17, 13, 7, 11, 11]),
        (fk::Series::Hungarian5K, [11, 7, 7, 7, 11, 11, 13, 19, 17, 19]),
    ] {
        let w = fk::wiring_for(series, 0);
        assert_eq!(w.pin_counts, counts, "{series:?} pin counts");
        assert!(
            counts.iter().all(|c| fk::PIN_COUNTS.contains(c)),
            "{series:?} pin counts in documented set"
        );
        for rotor in 0..10 {
            let mut seen = [false; 30];
            for &c in w.cores[rotor].iter() {
                assert!(!seen[c as usize], "{series:?} rotor {rotor} not a permutation");
                seen[c as usize] = true;
            }
            assert_eq!(
                w.pins[rotor].iter().filter(|&&p| p).count(),
                counts[rotor],
                "{series:?} rotor {rotor} pin positions"
            );
        }
        // Fixed wiring is a permutation too.
        for fixed in [w.keyboard, w.entry, w.reflector] {
            let mut seen = [false; 30];
            for &c in fixed.iter() {
                assert!(!seen[c as usize]);
                seen[c as usize] = true;
            }
        }
    }
}

#[test]
fn published_flipped_cores_match_reversed_maze_tables() {
    // Independent cross-check: flipping each published core by
    // x -> -W^-1(-x) must reproduce the Guerrero Romero &
    // Perera reversed-maze tables on all 300 contacts/series.
    for series in [fk::Series::Polish3K, fk::Series::Czech6K] {
        let w = fk::wiring_for(series, 0);
        let rev = fk::reversed_table(series).unwrap();
        for rotor in 0..10 {
            let mut inv = [0i32; 30];
            for (i, &c) in w.cores[rotor].iter().enumerate() {
                inv[c as usize] = i as i32;
            }
            for x in 0..30i32 {
                let flipped = (-inv[(-x).rem_euclid(30) as usize]).rem_euclid(30) as u8 + 1;
                assert_eq!(
                    flipped, rev[x as usize][rotor],
                    "{series:?} rotor {rotor} input {}",
                    x + 1
                );
            }
        }
    }
}

#[test]
fn published_twenty_step_tables_exact() {
    for series in [
        fk::Series::Polish3K,
        fk::Series::Czech6K,
        fk::Series::Soviet68,
        fk::Series::Hungarian5K,
    ] {
        let got = fk::step_table(series);
        let expected = fk::published_step_table(series).unwrap();
        assert_eq!(got.len(), 21);
        for (i, (g, e)) in got.iter().zip(expected.iter()).enumerate() {
            assert_eq!(g, e, "{series:?} step {i}");
        }
    }
}

#[test]
fn published_series_round_trip_both_modes() {
    for series in [
        fk::Series::Polish3K,
        fk::Series::Czech6K,
        fk::Series::Soviet68,
        fk::Series::Hungarian5K,
    ] {
        for seed in [1956u64, 1968, 1978] {
            for adjustable in [true, false] {
                let d = fk::demo_series(seed, 600, adjustable, series);
                let back = fk::run(&d.wiring, &d.key, &d.cipher, true).0;
                assert_eq!(back, d.plain, "{series:?} seed {seed} adjustable {adjustable}");
                let enc_again = fk::run(&d.wiring, &d.key, &d.cipher, false).0;
                assert_ne!(enc_again, d.plain, "{series:?} modes must differ");
            }
        }
        // All cores flipped still round-trips (mirrored inverse).
        let mut d = fk::demo_series(1956, 300, true, series);
        d.key.flipped = [true; 10];
        let cipher = fk::run(&d.wiring, &d.key, &d.plain, false).0;
        assert_eq!(fk::run(&d.wiring, &d.key, &cipher, true).0, d.plain);
        // Self-encipherment near 1/30 under published wiring.
        let rate = fk::self_rate_series(1956, 6000, true, series);
        assert!((0.02..0.05).contains(&rate), "{series:?} self rate {rate}");
    }
}

#[test]
fn published_reflector_structure() {
    let w = fk::wiring_for(fk::Series::Polish3K, 0);
    assert_eq!(w.reflector[fk::MAGIC_FIXED as usize], fk::MAGIC_FIXED);
    // Magic cycle 16 -> 18 -> 24 -> 16 (1-based).
    assert_eq!(w.reflector[15], 17);
    assert_eq!(w.reflector[17], 23);
    assert_eq!(w.reflector[23], 15);
    // Known pairs (1-based): 1-23, 2-6, 3-20, 4-28.
    for (a, b) in [(1usize, 23usize), (2, 6), (3, 20), (4, 28)] {
        assert_eq!(w.reflector[a - 1] as usize, b - 1);
        assert_eq!(w.reflector[b - 1] as usize, a - 1);
    }
    // Identical fixed wiring on all published series.
    for series in [
        fk::Series::Czech6K,
        fk::Series::Soviet68,
        fk::Series::Hungarian5K,
    ] {
        let other = fk::wiring_for(series, 0);
        assert_eq!(w.reflector, other.reflector, "{series:?}");
        assert_eq!(w.keyboard, other.keyboard, "{series:?}");
        assert_eq!(w.entry, other.entry, "{series:?}");
        // No reversed-maze table published for 68/5K: the
        // flipped transform is documented, not cross-checked.
        if series != fk::Series::Czech6K {
            assert!(fk::reversed_table(series).is_none());
        }
    }
}

#[test]
fn series_parse_ids_and_default() {
    assert_eq!(fk::Series::parse("68"), fk::Series::Soviet68);
    assert_eq!(fk::Series::parse("5K"), fk::Series::Hungarian5K);
    assert_eq!(fk::Series::parse("3k"), fk::Series::Polish3K);
    assert_eq!(fk::Series::parse("6k"), fk::Series::Czech6K);
    assert_eq!(fk::Series::parse("lab"), fk::Series::LabSeeded);
    // Default stays Polish 3K.
    assert_eq!(fk::Series::parse(""), fk::Series::Polish3K);
    assert_eq!(fk::Series::Soviet68.id(), "68");
    assert_eq!(fk::Series::Hungarian5K.id(), "5k");
    assert!(fk::Series::Soviet68.published());
    assert!(fk::Series::Hungarian5K.published());
}

/// The effective keyspace counts 30^2 per slot, not 30^3: a window
/// shift absorbed by core offset + pin ring (published series) or
/// ring + pin ring (lab series) enciphers identically.
#[test]
fn window_shift_absorbed_by_offsets() {
    for series in [fk::Series::LabSeeded, fk::Series::Polish3K, fk::Series::Czech6K, fk::Series::Soviet68, fk::Series::Hungarian5K] {
        for seed in 0..12u64 {
            let d = fk::demo_series(seed, 200, true, series);
            let mut k2 = d.key.clone();
            for s in 0..10 {
                let t = ((seed as usize + s * 7) % 29 + 1) as i32;
                let sh = |v: u8, by: i32| ((v as i32 + by).rem_euclid(30)) as u8;
                k2.pos[s] = sh(k2.pos[s], t);
                if series.published() {
                    k2.core_off[s] = sh(k2.core_off[s], t);
                    k2.pin_off[s] = sh(k2.pin_off[s], -t);
                } else {
                    k2.rings[s] = sh(k2.rings[s], t);
                    k2.pin_off[s] = sh(k2.pin_off[s], t);
                }
            }
            assert_ne!(k2, d.key);
            assert_eq!(fk::run(&d.wiring, &k2, &d.plain, false).0, d.cipher, "{series:?} seed {seed}");
        }
    }
}

#[test]
fn crib_longer_than_cipher_does_not_panic() {
    let d = fk::demo_series(5, 4, false, fk::Series::Polish3K);
    let crib = fk::plain_letters(12, 0);
    let r = fk::crib_search(&d.wiring, &d.key, &d.cipher, &crib, Some(0));
    assert_eq!(r.candidates, 27_000);
}
