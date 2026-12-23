use enigma::enigma_g::*;

#[test]
fn constants_consistent() {
    assert_eq!(ROTOR_NAMES_G, ["I", "II", "III"]);
    assert_eq!(NOTCH_COUNTS, [17, 15, 11]);
    for r in 0..3 {
        assert_eq!(TURNOVER[r].len(), NOTCH_COUNTS[r]);
        let mut letters: Vec<u8> = TURNOVER[r].bytes().collect();
        letters.sort_unstable();
        letters.dedup();
        assert_eq!(letters.len(), NOTCH_COUNTS[r], "turnover letters unique");
    }
    assert_eq!(ETW.len(), 26);
    assert_eq!(WIRING_SET_NAMES.len(), 2);
    let ords = orders();
    assert_eq!(ords.len(), 6);
    for o in &ords {
        let mut sorted = *o;
        sorted.sort_unstable();
        assert_eq!(sorted, [0, 1, 2]);
    }
}

#[test]
fn reciprocity_and_no_self_both_wirings() {
    for wiring in 0..2 {
        for seed in [1u64, 1943, 777, 31337] {
            let d = demo(seed, 300, wiring);
            // Whole-message reciprocity at the message key.
            let body = GSettings {
                pos: d.msgkey,
                ..d.daily.clone()
            };
            assert_eq!(encipher_g(&body, &d.cipher).0, d.plain);
            // Per-letter: no self-encipherment, and pressing the
            // output letter at the same settings returns the input.
            let mut s = d.daily.clone();
            for _ in 0..40 {
                for x in 0..26u8 {
                    let tr = press(&s, x);
                    assert_ne!(tr.output, x, "self-encipherment wiring {wiring}");
                    assert_eq!(press(&s, tr.output).output, x);
                    assert_eq!(tr.stages.len(), 10);
                    assert_eq!(tr.stages[0], ("key", x));
                    assert_eq!(tr.stages[9].0, "ETW back / lamp");
                    assert_eq!(tr.stages[9].1, tr.output);
                }
                s.pos = press(&s, 0).pos_after;
            }
        }
    }
}

#[test]
fn stepping_propagation() {
    // Order L=I, M=II, R=III. Turnover letters used: III has U,
    // II has S, I has S. B is not a turnover letter of II or III;
    // D is not a turnover letter of I.
    let order = [0, 1, 2];
    let u = b'U' - b'A';
    let s = b'S' - b'A';
    let b = b'B' - b'A';
    let d = b'D' - b'A';

    // Right not at turnover: only the right rotor moves, even with
    // middle and left sitting on turnover letters (motion does not
    // propagate through a stationary rotor).
    let mut pos = [0, s, s, b];
    assert_eq!(step(&mut pos, order), [false, false, false, true]);
    assert_eq!(pos, [0, s, s, b + 1]);

    // Right at turnover, middle not: middle moves, left and UKW do not.
    let mut pos = [0, s, b, u];
    assert_eq!(step(&mut pos, order), [false, false, true, true]);
    assert_eq!(pos, [0, s, b + 1, u + 1]);

    // Right and middle at turnover, left not: left moves, UKW does not.
    let mut pos = [7, d, s, u];
    assert_eq!(step(&mut pos, order), [false, true, true, true]);
    assert_eq!(pos, [7, d + 1, s + 1, u + 1]);

    // All three at turnover: the UKW moves too (and wraps).
    let mut pos = [25, s, s, u];
    assert_eq!(step(&mut pos, order), [true, true, true, true]);
    assert_eq!(pos, [0, s + 1, s + 1, u + 1]);
}

#[test]
fn advance_frequencies_match_theory() {
    // L=III (11), M=I (17), R=II (15): theory M=15/26,
    // L=15/26*17/26, UKW=L*11/26.
    let stats = stepping_stats([2, 0, 1], [0, 0, 0, 0], 260_000);
    assert_eq!(stats.advance[3], 260_000, "right rotor always advances");
    for i in 0..4 {
        let freq = stats.advance[i] as f64 / stats.n as f64;
        assert!(
            (freq - stats.theory[i]).abs() < 0.01,
            "slot {i}: freq {freq} vs theory {}",
            stats.theory[i]
        );
    }
    assert_eq!(stats.patterns.iter().sum::<u64>(), 260_000);
    for (idx, &count) in stats.patterns.iter().enumerate() {
        if ![1usize, 3, 7, 15].contains(&idx) {
            assert_eq!(count, 0, "pattern {idx} must be impossible");
        }
    }
    assert!(stats.cycle > 0 && stats.cycle <= 456_976);
}

#[test]
fn indicator_round_trip() {
    for wiring in 0..2 {
        let d = demo(1943, 200, wiring);
        assert_eq!(d.indicator.len(), 8);
        // Receiver: decipher the indicator at the Grundstellung and
        // recover the message key twice.
        let recovered = encipher_g(&d.daily, &d.indicator).0;
        assert_eq!(&recovered[..4], &d.msgkey[..]);
        assert_eq!(&recovered[4..], &d.msgkey[..]);
        // Then set rotors to the message key and read the body.
        let body = GSettings {
            pos: d.msgkey,
            ..d.daily.clone()
        };
        assert_eq!(encipher_g(&body, &d.cipher).0, d.plain);
    }
}

#[test]
fn encipher_text_round_trip_and_fallback() {
    let d = encipher_text(42, 200, 1, "Wettervorhersage fuer morgen");
    assert_eq!(d.plain.len(), 26);
    let body = GSettings {
        pos: d.msgkey,
        ..d.daily.clone()
    };
    assert_eq!(encipher_g(&body, &d.cipher).0, d.plain);
    // Empty text falls back to the demo plaintext.
    let fallback = encipher_text(42, 200, 1, "123 !!!");
    assert_eq!(fallback.plain, demo(42, 200, 1).plain);
    assert_eq!(fallback.indicator, d.indicator);
}

#[test]
fn keyspace_arithmetic() {
    let ks = keyspace();
    assert_eq!(ks.orders, 6);
    assert_eq!(ks.rings, 17_576);
    assert_eq!(ks.positions, 456_976);
    assert_eq!(ks.total, 6 * 17_576 * 456_976);
    // The Wehrmacht plugboard alone exceeds the whole G keyspace.
    assert!(ks.wehrmacht_plug10 > ks.total);
    assert!(ks.wehrmacht_total > ks.wehrmacht_plug10);
}

#[test]
fn attack_chunk_recovers_exact_start() {
    let d = demo(1943, 200, 1);
    let atk = attack_chunk(&d.cipher, 1, d.daily.rings, d.daily.order, 80);
    assert_eq!(atk.candidates, 456_976);
    assert_eq!(atk.pos, d.msgkey);
    assert_eq!(atk.plain, d.plain);
}

#[test]
fn attack_unknown_order_recovers_exactly() {
    let d = demo(777, 300, 1);
    let atk = attack(&d.cipher, 1, d.daily.rings, None, 80);
    assert_eq!(atk.candidates, 6 * 456_976);
    assert_eq!(atk.order, d.daily.order);
    assert_eq!(atk.pos, d.msgkey);
    assert_eq!(atk.plain, d.plain);
}

#[test]
fn wrong_wiring_control_finds_nothing() {
    let (score, match_pct) = wrong_wiring_control(1943, 120);
    // True plaintext scores roughly -3.2..-3.6; the best of 2.7M
    // wrong-wiring candidates should stay near chance (measured
    // about -5.6 with this corpus's quadgram floor).
    assert!(score < -4.0, "wrong-wiring best score {score}");
    assert!(match_pct < 20.0, "wrong-wiring match {match_pct}%");
}

/// Known answers from an independent implementation (Daniel Palloks'
/// Universal Enigma v2.61, same wheels and stepping). A reversed
/// entry wheel stays reciprocal, so only outside vectors catch it.
#[test]
fn matches_independent_simulator() {
    let letters = |s: &str| s.bytes().map(|b| b - b'A').collect::<Vec<u8>>();
    let plain = letters("WETTERBERICHTNORDSEEABCDEFGHIJKLMNOPQRSTUVWXYZWETTERBERICHTNORDSEE");
    let cases: [(usize, [usize; 3], [u8; 3], u8, [u8; 4], &str); 3] = [
        (0, [0, 1, 2], [0, 0, 0], 0, [0, 0, 0, 0], "RYSEYLENQKDFBFQHLMQCOHUJWVKWGUIXPCAZGHBRWHAGNSVJQHBUPFNHEVGSZIWIZN"),
        (1, [0, 1, 2], [0, 0, 0], 0, [0, 0, 0, 0], "XQAQTWNAICPQMRKEVCAAHEHPFVVAREZMJZWVEKFRSTTMKQRDCANXGOKADJOPCEJLYT"),
        (1, [2, 0, 1], [3, 17, 9], 0, [11, 24, 3, 2], "ENSOYYTKBVLGAIQKAWAUIWYXBAQBFKHRQJTVTXAIRYGRMUYFICDKJNQDJXGJVJRVAB"),
    ];
    for (variant, order, rings, ukw_ring, pos, want) in cases {
        assert_eq!(ukw_ring, 0, "the lab's G has no reflector ring");
        let s = enigma::enigma_g::GSettings { wiring: variant, order, rings, pos };
        assert_eq!(enigma::enigma_g::encipher_g(&s, &plain).0, letters(want), "{s:?}");
    }
}
