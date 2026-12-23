use enigma::bomba::*;
use enigma::machine::*;
use enigma::zygalski::*;

#[test]
fn bomba_stops_match_brute_force() {
    let t = Tables::new();
    let (day, triple, sweep) = bomba_demo(&t).expect("demo triple");
    // Independent recomputation through the machine encipher path.
    let mut brute: Vec<[u8; 3]> = Vec::new();
    for l in 0..26u8 {
        for m in 0..26u8 {
            for r in 0..26u8 {
                let rings = [l, m, r];
                let all = triple.females.iter().all(|f| {
                    let s = Settings {
                        rotors: day.order,
                        rings,
                        pos: f.grund,
                        ..Default::default()
                    };
                    let mut text = [0u8; 6];
                    text[f.typ] = triple.letter;
                    text[f.typ + 3] = triple.letter;
                    let (out, _) = encipher(&t, &s, &text);
                    out[f.typ] == out[f.typ + 3]
                });
                if all {
                    brute.push(rings);
                }
            }
        }
    }
    assert_eq!(brute, sweep.stops);
    assert!(sweep.stops.contains(&day.rings));
    assert!(sweep.stops.len() <= 8, "stops {}", sweep.stops.len());
    // Each pair alone is simultaneous at ~1/26 of positions.
    for c in sweep.pair_counts {
        let f = c as f64 / 17576.0;
        assert!((f - 1.0 / 26.0).abs() < 0.01, "pair freq {f}");
    }
}

#[test]
fn bomba_plugged_letter_misses_truth() {
    let t = Tables::new();
    let day = generate_day(&t, BOMBA_DEMO_SEED, ERA_SHEETS, BOMBA_DEMO_MESSAGES, false, 0);
    let females = extract_females(&day.public());
    let triples = find_triples(&females, 400);
    let table = PermTable::new(&t, day.order);
    let mut checked = 0;
    for tr in triples.iter().filter(|tr| tr.distinct_types) {
        let (mask, _) = simultaneity(&table, tr, day.rings);
        if day.plug[tr.letter as usize] == tr.letter {
            assert_eq!(mask, 0b111, "unplugged letter must stop at truth");
        } else {
            assert_ne!(mask, 0b111, "plugged letter must not stop at truth");
        }
        checked += 1;
    }
    assert!(checked >= 3, "checked {checked} triples");
}

#[test]
fn bomba_finish_recovers_day() {
    let t = Tables::new();
    let (day, _triple, sweep) = bomba_demo(&t).expect("demo triple");
    let table = PermTable::new(&t, day.order);
    let rec = finish_candidates(&t, &day.public(), &table, &sweep.stops).expect("recovery");
    assert_eq!(rec.rings, day.rings);
    assert!(match_percent(&t, &day, &rec) >= 95.0);
}

#[test]
fn bomba_triple_availability_formula() {
    // Formula sanity: more traffic -> more usable triples; more plug
    // pairs -> fewer (letter less often unplugged).
    assert!(expected_usable_triples(600, 7) > expected_usable_triples(200, 7));
    assert!(expected_usable_triples(400, 10) < expected_usable_triples(400, 5));
    assert!(expected_usable_frac(140, 7) < 0.2);
    assert!(expected_usable_frac(600, 7) > 0.8);
}

/// D169: protocol fields are clamped. `days=0` gave NaN fractions and a
/// huge `n`/`days` could stall the browser; an out-of-range era is
/// clamped to the post-1940 negative control instead of passing through.
#[test]
fn protocol_bomba_stats_clamped() {
    let out = enigma::call("op=bomba_stats\nn=400\npairs=99\nsim=1\ndays=0");
    assert!(!out.contains("NaN"), "{out}");
    assert!(out.contains("sim_days=1"), "{out}");
    assert!(out.contains("pairs=13"), "{out}");
    let out = enigma::call("op=bomba_stats\nn=999999999");
    assert!(out.contains("n=2000"), "{out}");
    let out = enigma::call("op=zy_day\nseed=1938\nera=9\nn=20");
    assert!(out.contains("era=2"), "{out}");
}
