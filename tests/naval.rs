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
}

#[test]
fn m4_bombe_attack_demo() {
    let t = Tables::new();
    let atk = naval_attack_demo(&t, 1942, 13);
    assert!(atk.truth_in_m3_stops, "M3-mode stops {:?}", atk.stops_m3_mode.len());
    assert!(atk.truth_in_m4_stops);
    assert!(atk.stops_greek_unknown >= atk.stops_m3_mode.len());
}
