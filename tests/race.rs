use enigma::machine::*;
use enigma::race::*;
use enigma::*;

#[test]
fn challenge_code_round_trip_and_tamper() {
    for (seed, diff) in [(7u64, 1u32), (7, 2), (123456, 3), (0, 2)] {
        let code = challenge_code(seed, diff);
        assert_eq!(parse_challenge_code(&code), Some((seed, diff)));
        assert_eq!(parse_challenge_code(&code.to_lowercase()), Some((seed, diff)));
    }
    assert_eq!(parse_challenge_code("RACE1-7-2-0000"), None);
    assert_eq!(parse_challenge_code("RACE1-7-9-1234"), None);
    assert_eq!(parse_challenge_code("hello"), None);
}

#[test]
fn same_seed_identical_challenge() {
    let t = Tables::new();
    for diff in 1..=3 {
        let a = generate(&t, 42, diff);
        let b = generate(&t, 42, diff);
        assert_eq!(a.cipher, b.cipher);
        assert_eq!(a.plain, b.plain);
        assert_eq!(a.settings.rotors, b.settings.rotors);
        assert_eq!(a.settings.rings, b.settings.rings);
        assert_eq!(a.settings.pos, b.settings.pos);
        assert_eq!(a.settings.plug, b.settings.plug);
        assert_eq!(a.code, b.code);
        assert_eq!(a.crib, a.plain[..16].to_vec());
        // Cipher decrypts back under true settings.
        let (back, _) = encipher(&t, &a.settings, &a.cipher);
        assert_eq!(back, a.plain);
    }
    let a = generate(&t, 42, 2);
    let b = generate(&t, 43, 2);
    assert_ne!(a.cipher, b.cipher);
}

#[test]
fn scoring_exact_cases() {
    assert_eq!(score_points(100.0, 0.0, 0), 1000);
    assert_eq!(score_points(100.0, 60.0, 1), 780);
    assert_eq!(score_points(50.0, 10.0, 0), 480);
    assert_eq!(score_points(10.0, 500.0, 3), 0);
    assert_eq!(score_points(0.0, 0.0, 0), 0);
}

#[test]
fn result_code_round_trip() {
    let rc = result_code(7, 2, 780, 60, 1);
    assert_eq!(parse_result_code(&rc), Some((7, 2, 780, 60, 1)));
    assert_eq!(parse_result_code("RACER1-7-2-780-60-1-0000"), None);
}

#[test]
fn anneal_bot_deterministic_and_recovers_diff1() {
    let t = Tables::new();
    let ch = generate(&t, 7, 1);
    let a = anneal_restart(&t, &ch.cipher, &ch.settings, 1, 7, 0, 12000);
    let b = anneal_restart(&t, &ch.cipher, &ch.settings, 1, 7, 0, 12000);
    assert_eq!(a.plain, b.plain);
    assert_eq!(a.quad, b.quad);
    // Best of the bot's 8 seeded restarts recovers difficulty 1.
    let best = (0..8)
        .map(|r| anneal_restart(&t, &ch.cipher, &ch.settings, 1, 7, r, 12000))
        .max_by(|x, y| x.quad.partial_cmp(&y.quad).unwrap())
        .unwrap();
    assert!(match_pct(&best.plain, &ch.plain) >= 90.0);
}

#[test]
fn bombe_stop_transport_round_trip() {
    let t = Tables::new();
    let ch = generate(&t, 7, 1);
    let (stops, _tl, _e) = enigma::attacks::bombe_run(
        &t,
        &ch.cipher,
        &ch.crib,
        0,
        ch.settings.rotors,
        ch.settings.rings,
        0,
        ch.settings.pos[0]..ch.settings.pos[0] + 1,
    );
    assert!(!stops.is_empty());
    for st in &stops {
        let (pos, ded) = decode_known_stop(&encode_known_stop(st)).unwrap();
        assert_eq!(pos, st.pos);
        assert_eq!(ded, st.deduced);
    }
    // Finish from the true left slice recovers the message.
    let enc: Vec<_> = stops
        .iter()
        .map(|st| decode_known_stop(&encode_known_stop(st)).unwrap())
        .collect();
    let f = bombe_finish_known(&t, &ch.cipher, &ch.settings, &enc).unwrap();
    assert!(match_pct(&f.plain, &ch.plain) >= 95.0);
}

#[test]
fn race_call_protocol() {
    let out = call("op=race_new\nseed=7\ndiff=2");
    assert!(out.contains("code=RACE1-7-2-"), "{out}");
    let code = out
        .lines()
        .find_map(|l| l.strip_prefix("code="))
        .unwrap()
        .to_string();
    let out2 = call(&format!("op=race_new\ncode={code}"));
    let cipher = |s: &str| {
        s.lines()
            .find_map(|l| l.strip_prefix("cipher="))
            .unwrap()
            .to_string()
    };
    assert_eq!(cipher(&out), cipher(&out2));
    let bad = call("op=race_new\ncode=RACE1-7-2-0000");
    assert!(bad.starts_with("error="), "{bad}");
    let pts = call("op=race_points\nmatch_pct=100\nsecs=60\nhints=1");
    assert!(pts.contains("points=780"), "{pts}");
}
