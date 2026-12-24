use enigma::machine::*;
use enigma::naval::*;
use enigma::*;

#[test]
fn bigram_and_indicator_roundtrip() {
    for table in 0..9 {
        let map = bigram_table(1942, table);
        for v in 0..676u16 {
            assert_ne!(map[v as usize], v);
            assert_eq!(map[map[v as usize] as usize], v);
        }
    }
    let map = bigram_table(7, 4);
    let ind = indicator_encode(&map, [1, 2, 3, 4], [20, 21, 22, 23]);
    assert_eq!(indicator_decode(&map, ind), ([1, 2, 3, 4], [20, 21, 22, 23]));
}

#[test]
fn naval_procedure_month_roundtrip() {
    let t = Tables::new();
    let sheet = generate_key_sheet(1942, 0);
    let book = generate_book(1942);
    for day in 1..=31usize {
        let plain = pool_text(96, day);
        let msg = send_message(&t, &sheet, &book, day, day % 40, &plain);
        let (d, key, back) =
            receive_message(&t, &sheet, msg.indicator, &msg.cipher, day).expect("receive");
        assert_eq!(d, day);
        assert_eq!(key, msg.message_key);
        assert_eq!(back, plain);
    }
}

#[test]
fn kenngruppen_unique_and_identify() {
    let book = generate_book(1942);
    for table in &book.tables {
        let mut seen = std::collections::HashSet::new();
        for col in table {
            assert_eq!(col.len(), 40);
            for g in col {
                assert!(seen.insert(*g));
            }
        }
    }
    let sheet = generate_key_sheet(1942, 0);
    for day in 1..=31usize {
        assert_eq!(identify_day(&sheet, sheet.schluessel[day - 1]), Some(day));
    }
}

#[test]
fn weather_short_signal_roundtrip() {
    let w = Weather {
        station: [20, 10],
        wind_dir: 11,
        wind_force: 6,
        pressure: 1008,
        temp: -3,
        visibility: 7,
        cloud: 5,
        sea: 4,
        hour: 6,
    };
    let enc = weather_encode(&w);
    assert_eq!(weather_decode(&enc), w);
    assert_eq!(enc[12], b'W' - b'A');
    assert_eq!(enc[13], b'X' - b'A');
    assert_eq!(&enc[14..], &enc[..10]);
}

#[test]
fn naval_keyspace_arithmetic() {
    let nk = naval_keyspace();
    assert_eq!(nk.orders, 336);
    assert_eq!(nk.positions, 456_976);
    assert_eq!(nk.bombe_runs_m4, 8736);
    assert_eq!(nk.bombe_runs_short, 336);
    assert_eq!(nk.bombe_runs_m3, 60);
    // D170: 26^2 effective rings, matching machine::keyspace and the
    // MODEL family table (Greek and left rings absorbed exactly).
    assert_eq!(nk.rings_effective, 676);
    assert_eq!(nk.rings_effective, keyspace().rings_effective);
}

/// D170: the Greek ring is absorbed by the Greek window and the left
/// ring by the left window, exactly, on M4 (naval rotors included).
#[test]
fn m4_greek_and_left_rings_absorbed() {
    let t = Tables::new();
    let base = Settings {
        rotors: [5, 6, 7],
        greek: Some((8, 3, 11)),
        reflector: 2,
        rings: [4, 9, 13],
        pos: [7, 22, 1],
        plug: plug_from_pairs(&[(0, 5), (2, 9)]),
    };
    let text: Vec<u8> = (0..2000).map(|i| (i * 7 % 26) as u8).collect();
    let c0 = encipher(&t, &base, &text).0;
    for d in 1..26u8 {
        let mut s = base.clone();
        s.rings[0] = (base.rings[0] + d) % 26;
        s.pos[0] = (base.pos[0] + d) % 26;
        assert_eq!(encipher(&t, &s, &text).0, c0, "left shift {d}");
        let mut g = base.clone();
        g.greek = Some((8, (3 + d) % 26, (11 + d) % 26));
        assert_eq!(encipher(&t, &g, &text).0, c0, "greek shift {d}");
    }
}

/// D170: only Beta + B-thin and Gamma + C-thin reduce to M3 (B / C)
/// with the Greek wheel at A; the sheets issue only those pairs, so
/// every short signal really is M3-compatible.
#[test]
fn m4_pairs_m3_compatible_and_sheets_paired() {
    let t = Tables::new();
    let text = clean_text("WETTERVORHERSAGEBISKAYAXXNORDWESTSECHSXX");
    let m3_twin = |greek: usize, refl: usize| -> Option<usize> {
        (0..2usize).find(|&m3r| {
            [([0u8, 0, 0], [0u8, 0, 0]), ([5, 17, 3], [2, 9, 21])].iter().all(|&(pos, rings)| {
                let m4 = Settings { rotors: [0, 1, 2], greek: Some((greek, 0, 0)), reflector: refl, rings, pos, ..Default::default() };
                let m3 = Settings { rotors: [0, 1, 2], reflector: m3r, rings, pos, ..Default::default() };
                encipher(&t, &m4, &text).0 == encipher(&t, &m3, &text).0
            })
        })
    };
    assert_eq!(m3_twin(8, 2), Some(0));
    assert_eq!(m3_twin(9, 3), Some(1));
    assert_eq!(m3_twin(8, 3), None);
    assert_eq!(m3_twin(9, 2), None);
    for seed in [1940u64, 1942, 1943] {
        for net in 0..4 {
            let sheet = generate_key_sheet(seed, net);
            assert!(sheet.inner.iter().all(|i| i.reflector == i.greek - 6), "seed {seed} net {net}");
        }
    }
}

#[test]
fn m4_bombe_attack_demo() {
    let t = Tables::new();
    let atk = naval_attack_demo(&t, 1942, 13);
    assert!(atk.truth_in_m3_stops, "M3-mode stops {:?}", atk.stops_m3_mode.len());
    assert!(atk.truth_in_m4_stops);
    assert!(atk.stops_greek_unknown >= atk.stops_m3_mode.len());
}
