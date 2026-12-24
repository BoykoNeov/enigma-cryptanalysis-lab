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

#[test]
fn bots_start_from_givens_only() {
    let t = Tables::new();
    for diff in 1..=3u32 {
        let ch = generate(&t, 7, diff);
        let g = givens_settings(&ch);
        assert_eq!(g.plug, identity_plug(), "plugboard never given");
        assert_eq!(g.pos == ch.settings.pos, diff == 1 || ch.settings.pos == [0, 0, 0]);
        if diff == 3 {
            assert_eq!(g.rotors, Settings::default().rotors);
            assert_eq!(g.rings, [0, 0, 0]);
        } else {
            assert_eq!((g.rotors, g.rings), (ch.settings.rotors, ch.settings.rings));
        }
    }
    // Difficulty-1 hill-climb bot from an empty plugboard still recovers
    // the message (v0.38.0-0.38.11 started the climb at the true plugboard).
    let out = call("op=race_hill\nseed=7\ndiff=1\nstage=plug");
    assert!(out.contains("match_pct=100.0"), "{out}");
}

#[test]
fn race_hints_reveal_unknowns_only() {
    let t = Tables::new();
    for seed in [7u64, 42] {
        for (diff, extra, pairs) in [(1u32, 0usize, 5usize), (2, 1, 8), (3, 3, 10)] {
            let ch = generate(&t, seed, diff);
            let hs = hints(&ch);
            assert_eq!(hs.len(), extra + pairs, "diff {diff}");
            let rotors = format!("Rotor order is");
            let start = format!("Start position is");
            assert_eq!(hs.iter().any(|h| h.starts_with(&rotors)), diff == 3);
            assert_eq!(hs.iter().any(|h| h.starts_with(&start)), diff >= 2);
            assert!(hs.iter().all(|h| !h.contains(&letters(&ch.crib))));
        }
    }
    let ok = call("op=race_hint\nseed=7\ndiff=1\nlevel=5");
    assert!(ok.contains("exhausted=0") && ok.contains("max=5"), "{ok}");
    let done = call("op=race_hint\nseed=7\ndiff=1\nlevel=6");
    assert!(done.contains("exhausted=1"), "{done}");
    let zero = call("op=race_hint\nseed=7\ndiff=1\nlevel=0");
    assert!(zero.contains("exhausted=1"), "{zero}");
}

#[test]
fn scoring_clamps_inputs() {
    assert_eq!(score_points(100.0, -50.0, 0), 1000);
    assert_eq!(score_points(150.0, 0.0, 0), 1000);
    assert_eq!(score_points(f64::NAN, 0.0, 0), 0);
    assert_eq!(score_points(100.0, f64::NAN, 0), 1000);
    assert_eq!(score_points(100.0, f64::INFINITY, 0), 0);
    // race_score: points and result code use the same clamped time.
    let ch = generate(&Tables::new(), 7, 1);
    let f = settings_to_fields(&ch.settings);
    let q: String = f.iter().map(|(k, v)| format!("\n{k}={v}")).collect();
    let out = call(&format!("op=race_score\nseed=7\ndiff=1\nsecs=-50\nhints=0{q}"));
    assert!(out.contains("points=1000"), "{out}");
    let rc = out.lines().find_map(|l| l.strip_prefix("result_code=")).unwrap();
    assert_eq!(parse_result_code(rc), Some((7, 1, 1000, 0, 0)));
}

#[test]
fn checksum_catches_every_single_character_typo() {
    // FNV-1a's low 16 bits are a bijection of the 16-bit state per byte,
    // so a change confined to one byte of the hashed input is always
    // detected; a hex digit is half a seed byte, a diff digit its byte.
    for (seed, diff) in [(7u64, 2u32), (0xDEADBEEF, 3), (u64::MAX, 1), (0, 1)] {
        let code = challenge_code(seed, diff).into_bytes();
        for i in 0..code.len() {
            if code[i] == b'-' {
                continue;
            }
            for &c in b"0123456789ABCDEF" {
                if c == code[i] {
                    continue;
                }
                let mut m = code.clone();
                m[i] = c;
                let s = String::from_utf8(m).unwrap();
                assert_eq!(parse_challenge_code(&s), None, "{s}");
            }
        }
    }
}

#[test]
fn full_stop_transport_is_lossless() {
    // Difficulty 3, true rotor order only (the full search over all 60
    // is the CLI/UI bot): finishing from wire-format stops equals
    // finishing from the originals.
    let t = Tables::new();
    let ch = generate(&t, 7, 3);
    let r = enigma::attacks::bombe_full_search(&t, &ch.cipher, &ch.crib, 0, 0, &[ch.settings.rotors]);
    assert!(!r.stops.is_empty());
    let wire: Vec<_> = r.stops.iter().map(|s| decode_full_stop(&encode_full_stop(s)).unwrap()).collect();
    let a = bombe_finish_full(&t, &ch.cipher, ch.crib.len(), &r.stops).unwrap();
    let b = bombe_finish_full(&t, &ch.cipher, ch.crib.len(), &wire).unwrap();
    assert_eq!((a.plain.clone(), a.quad, a.expanded), (b.plain, b.quad, b.expanded));
    assert!(match_pct(&a.plain, &ch.plain) >= 99.9);
}
