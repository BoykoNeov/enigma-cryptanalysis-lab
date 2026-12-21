use enigma::purple::*;

#[test]
fn period_and_stepping_counts() {
    assert_eq!(PERIOD, 15_625);
    // Over one full period: sixes steps every char, middle 1/25,
    // slow 1/625, fast the rest -- independent of starts/motion.
    for motion in [[0, 1, 2], [2, 0, 1], [1, 2, 0]] {
        let counts = stepping_counts(&[3, 7, 24, 11], &motion, PERIOD);
        assert_eq!(counts, [15_625, 14_975, 625, 25], "motion {motion:?}");
    }
    // State repeats after one period: same plaintext letter at
    // position i and i+PERIOD enciphers identically.
    let d = demo(1940, 10);
    let plain = vec![4u8; PERIOD + 50];
    let (cipher, trace) = encipher(&d.wiring, &d.key, &plain);
    assert_eq!(trace.positions[0], trace.positions[PERIOD]);
    assert_eq!(cipher[..50], cipher[PERIOD..PERIOD + 50]);
}

#[test]
fn sixes_twenties_closure_and_roundtrip() {
    for seed in [1u64, 1940, 97, 12345] {
        let d = demo(seed, 1500);
        let set = sixes_set(&d.key.plug);
        for (&p, &c) in d.plain.iter().zip(d.cipher.iter()) {
            assert_eq!(set.contains(&p), set.contains(&c), "seed {seed}");
        }
        let back = decipher(&d.wiring, &d.key, &d.cipher);
        assert_eq!(back, d.plain, "seed {seed}");
    }
}

#[test]
fn sixes_identification_demo() {
    let d = demo(1940, 2000);
    let id = identify_sixes(&d.cipher);
    assert_eq!(id.set, sixes_set(&d.key.plug));
    assert!(id.score > id.runner_up_score);
    assert_eq!(sixes_rank(&d.cipher, &sixes_set(&d.key.plug)), 1);
}

#[test]
fn sixes_order_and_start_recovery() {
    let d = demo(1940, 2000);
    let id = identify_sixes(&d.cipher);
    let sol = solve_sixes(&d.cipher, &id.set, &d.wiring);
    assert_eq!(sol.order, d.key.plug[..6]);
    assert_eq!(sol.start, d.key.starts[0]);
    for (i, &p) in d.plain.iter().enumerate() {
        if sol.plain_sixes[i] != 255 {
            assert_eq!(sol.plain_sixes[i], p);
        }
    }
}

#[test]
fn full_attack_known_indicator() {
    let a = attack_demo(1940, 2000, 3, 20_000, true);
    assert!(a.sixes_exact);
    assert!(a.match_pct > 99.0, "match {:.1}%", a.match_pct);
    assert!(a.wrong_key_match_pct < 25.0);
}

#[test]
fn keyspace_arithmetic() {
    let ks = keyspace();
    assert_eq!(ks.starts, 390_625);
    assert_eq!(ks.motion, 6);
    // 26! plugboard ~ 4.03e26, log10 ~ 26.6
    assert!((ks.plugboard_log10 - 26.605).abs() < 0.01);
}
