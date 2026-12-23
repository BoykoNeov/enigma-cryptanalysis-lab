use enigma::analysis::*;
use enigma::attacks::*;
use enigma::machine::*;
use enigma::*;

#[test]
fn published_vector_bdzgo() {
    let t = Tables::new();
    let (ct, _) = encipher(&t, &Settings::default(), &clean_text("AAAAA"));
    assert_eq!(letters(&ct), "BDZGO");
}

#[test]
fn double_stepping_adv_aew_bfx() {
    let mut pos = [0, 3, 21];
    step([0, 1, 2], &mut pos);
    assert_eq!(letters(&pos), "AEW");
    step([0, 1, 2], &mut pos);
    assert_eq!(letters(&pos), "BFX");
}

#[test]
fn reciprocity_and_no_self_encipherment() {
    let t = Tables::new();
    let mut rng = Rng::new(9);
    for _ in 0..50 {
        let mut ids: Vec<usize> = (0..8).collect();
        rng.shuffle(&mut ids);
        let s = Settings {
            rotors: [ids[0], ids[1], ids[2]],
            rings: [rng.below(26) as u8, rng.below(26) as u8, rng.below(26) as u8],
            pos: [rng.below(26) as u8, rng.below(26) as u8, rng.below(26) as u8],
            plug: plug_from_pairs(&[(0, 12), (4, 19), (7, 21), (10, 3), (18, 25)]),
            ..Default::default()
        };
        let msg = pool_text(200, 1);
        let (ct, _) = encipher(&t, &s, &msg);
        assert!(ct.iter().zip(msg.iter()).all(|(a, b)| a != b));
        let (back, _) = encipher(&t, &s, &ct);
        assert_eq!(back, msg);
    }
}

#[test]
fn plugboard_combinations_exact() {
    assert_eq!(plugboard_combinations(10), 150_738_274_937_250);
    assert_eq!(plugboard_combinations(0), 1);
    assert_eq!(plugboard_combinations(13), 7_905_853_580_625);
}

#[test]
fn m4_greek_rotor_and_reciprocity() {
    let t = Tables::new();
    let s = Settings {
        rotors: [1, 3, 4],
        greek: Some((8, 5, 2)),
        reflector: 2,
        rings: [4, 9, 1],
        pos: [20, 7, 13],
        plug: plug_from_pairs(&[(0, 19), (1, 11), (2, 6), (3, 15), (4, 25)]),
    };
    let msg = pool_text(300, 2);
    let (ct, _) = encipher(&t, &s, &msg);
    let (back, _) = encipher(&t, &s, &ct);
    assert_eq!(back, msg);
}

#[test]
fn ioc_german_vs_ciphertext() {
    let t = Tables::new();
    let plain = pool_text(1500, 0);
    let (cipher, _) = encipher(&t, &hill_demo(&t).0, &plain);
    assert!(index_of_coincidence(&plain) > 0.070);
    assert!(index_of_coincidence(&cipher) < 0.045);
}

#[test]
fn hill_climb_recovers_demo() {
    let t = Tables::new();
    let (true_s, true_plain, cipher) = hill_demo(&t);
    let results = hill_attack(&t, &cipher, &[true_s.rotors], 0, true_s.rings, 40, 12);
    let best = &results[0];
    let matches = best
        .plain
        .iter()
        .zip(true_plain.iter())
        .filter(|(a, b)| a == b)
        .count();
    assert!(
        matches as f64 / true_plain.len() as f64 >= 0.95,
        "recovered only {}/{}",
        matches,
        true_plain.len()
    );
}

#[test]
fn plugboard_climb_at_true_rotors() {
    let t = Tables::new();
    let (true_s, true_plain, cipher) = hill_demo(&t);
    let mut s = true_s.clone();
    s.plug = identity_plug();
    let (plug, score, plain) = plugboard_climb(&t, &cipher, &s);
    assert_eq!(plug, true_s.plug);
    assert_eq!(plain, true_plain);
    assert!(score > -3.8);
}

#[test]
fn bombe_stop_contains_true_position() {
    let t = Tables::new();
    let (s, _plain, cipher, crib) = bombe_demo(&t);
    let (stops, _tl, _edges) = bombe_run(&t, &cipher, &crib, 0, s.rotors, s.rings, s.reflector, 0..26);
    assert!(stops.iter().any(|st| st.pos == s.pos), "stops: {:?}", stops.len());
    assert!(stops.len() < 100, "too many stops: {}", stops.len());
}

#[test]
fn crib_drag_rejects_self_encipherment() {
    let t = Tables::new();
    let (_s, _p, cipher, crib) = bombe_demo(&t);
    let offsets = crib_drag(&cipher, &crib);
    assert!(offsets.contains(&0));
    for &off in &offsets {
        assert!((0..crib.len()).all(|i| cipher[off + i] != crib[i]));
    }
}

#[test]
fn indicator_characteristic_plugboard_independent() {
    let t = Tables::new();
    let day = scenarios().into_iter().find(|s| s.id == "indicator").unwrap().settings;
    let mut no_plug = day.clone();
    no_plug.plug = identity_plug();
    assert_eq!(
        indicator_characteristic(&t, &day),
        indicator_characteristic(&t, &no_plug)
    );
}

#[test]
fn puzzle_roundtrip_and_check() {
    let t = Tables::new();
    let p = puzzle_generate(&t, 7, 2);
    let (back, _) = encipher(&t, &p.settings, &p.cipher);
    assert_eq!(back, p.plain);
    // Same seed regenerates the same challenge.
    let p2 = puzzle_generate(&t, 7, 2);
    assert_eq!(p.cipher, p2.cipher);
}

#[test]
fn protocol_press_matches_cli_vector() {
    let out = call("op=enc\ntext=AAAAA\n");
    assert!(out.contains("cipher=BDZGO"), "{out}");
    let out = call("op=press\nletter=A\n");
    assert!(out.contains("out=B"), "{out}");
    assert!(out.contains("pos_after=AAB"), "{out}");
}

#[test]
fn step_classes_cover_all_ring_pairs() {
    for len in [12usize, 16, 20, 24] {
        let classes = step_classes([0, 1, 2], len);
        let members: usize = classes.iter().map(|c| c.members.len()).sum();
        assert_eq!(members, 676, "len {len}");
    }
    assert_eq!(step_classes([0, 1, 2], 16).len(), 48);
}

#[test]
fn left_ring_equivalence_enciphers_identically() {
    let t = Tables::new();
    let (s, plain, cipher, _crib) = bombe_demo(&t);
    let mut s2 = s.clone();
    s2.rings[0] = (s2.rings[0] + 7) % 26;
    s2.pos[0] = (s2.pos[0] + 7) % 26;
    let (c2, _) = encipher(&t, &s2, &plain);
    assert_eq!(c2, cipher);
}

#[test]
fn full_search_one_order_recovers_via_triage() {
    // One order, unknown rings+start: trajectory search + triage must
    // recover middle/right rings and the plaintext exactly.
    let t = Tables::new();
    let (s, plain, cipher, crib) = bombe_demo(&t);
    let r = bombe_full_search(&t, &cipher, &crib, 0, 0, &[s.rotors]);
    assert_eq!(r.candidates, 48 * 17576);
    assert!(r.stop_positions >= 1);
    let (results, expanded) = bombe_triage(&t, &cipher, crib.len(), 0, 0, &r.stops, 24);
    assert!(expanded >= r.stops.len());
    let best = &results[0];
    assert_eq!(best.settings.rotors, s.rotors);
    assert_eq!(best.settings.rings[1], s.rings[1]);
    assert_eq!(best.settings.rings[2], s.rings[2]);
    assert_eq!(best.plain, plain);
}

#[test]
fn back_step_inverts_stepping() {
    for offset in [0usize, 1, 5, 40] {
        let starts = back_step([0, 1, 2], [16, 22, 4], offset);
        assert!(!starts.is_empty());
        for st in starts {
            let mut pos = st;
            for _ in 0..offset {
                step([0, 1, 2], &mut pos);
            }
            assert_eq!(pos, [16, 22, 4]);
        }
    }
}

#[test]
fn both_notches_engaged_step_middle_rotor_once() {
    // Middle II at E and right III at V: both pawls engage the middle
    // rotor, which still moves a single position.
    let mut pos = [0u8, 4, 21];
    step([0, 1, 2], &mut pos);
    assert_eq!(pos, [1, 5, 22]);
}

#[test]
fn encipher_matches_traced_presses() {
    let t = Tables::new();
    let s = Settings {
        rotors: [5, 6, 7],
        greek: Some((8, 3, 7)),
        reflector: 2,
        rings: [1, 2, 3],
        pos: [24, 12, 11],
        plug: plug_from_pairs(&[(0, 5), (2, 9), (13, 25)]),
    };
    let text: Vec<u8> = (0..2000).map(|i| (i * 7 % 26) as u8).collect();
    let mut cur = s.clone();
    let traced: Vec<u8> = text
        .iter()
        .map(|&c| {
            let tr = press(&t, &cur, c);
            cur.pos = tr.pos_after;
            tr.output
        })
        .collect();
    assert_eq!(encipher(&t, &s, &text), (traced, cur.pos));
}

#[test]
fn menu_loops_lists_each_loop_once() {
    // A-B, B-C, C-A is one loop, whichever way round it is walked.
    let edges = build_menu(&[0, 1, 2], &[1, 2, 0]);
    assert_eq!(menu_loops(&edges, 10), vec!["ABCA".to_string()]);
}

#[test]
fn protocol_survives_out_of_range_input() {
    for req in [
        "op=screen",
        "op=bombe\nleft=999999999",
        "op=lorenz_count12\na0=100",
        "op=lorenz_finish\nchi_start=99,99,99,99,99\nmu_start=100,100\npsi_start=99,99,99,99,99",
        "op=elec_attack\nchunk=25",
        "op=a52_attack\nchunk=25",
        "op=comp128_attack\nchunk=25",
        "op=reduced_attack\nchunk=25",
        "op=gcm_enc\nnonce_bits=0\ntag_bits=0",
    ] {
        let _ = call(req); // must not panic
    }
}
