use enigma::machine::*;
use enigma::zygalski::*;
use enigma::*;

#[test]
fn female_frequency_one_in_26() {
    let t = Tables::new();
    let mut rng = Rng::new(1938);
    let base = Settings {
        rotors: [0, 1, 2],
        rings: [1, 3, 5],
        plug: plug_from_pairs(&[(0, 12), (4, 19), (7, 21), (10, 3), (18, 25), (1, 9), (5, 14)]),
        ..Default::default()
    };
    let n = 26000usize;
    let mut counts = [0usize; 3];
    for _ in 0..n {
        let mut s = base.clone();
        s.pos = [
            rng.below(26) as u8,
            rng.below(26) as u8,
            rng.below(26) as u8,
        ];
        let key = [
            rng.below(26) as u8,
            rng.below(26) as u8,
            rng.below(26) as u8,
        ];
        let (ind, _) = encipher(&t, &s, &[key[0], key[1], key[2], key[0], key[1], key[2]]);
        for k in 0..3 {
            if ind[k] == ind[k + 3] {
                counts[k] += 1;
            }
        }
    }
    for c in counts {
        let f = c as f64 / n as f64;
        assert!((f - 1.0 / 26.0).abs() < 0.006, "female freq {f}");
    }
}

#[test]
fn sheet_holes_brute_force_plugboard_independent() {
    let t = Tables::new();
    let order = [1usize, 0, 2];
    let left = 5u8;
    let table = PermTable::new(&t, order);
    let holes = sheet_holes(&table, left);
    let brute = |plug: [u8; 26]| -> [bool; 676] {
        let mut out = [false; 676];
        for m in 0..26u8 {
            for r in 0..26u8 {
                let s = Settings {
                    rotors: order,
                    pos: [left, m, r],
                    plug,
                    ..Default::default()
                };
                out[m as usize * 26 + r as usize] = (0..26u8).any(|a| {
                    let (ind, _) = encipher(&t, &s, &[a, 0, 0, a, 0, 0]);
                    ind[0] == ind[3]
                });
            }
        }
        out
    };
    assert_eq!(holes, brute(identity_plug()));
    let plug = plug_from_pairs(&[(0, 12), (4, 19), (7, 21), (10, 3), (18, 25), (1, 9), (5, 14)]);
    assert_eq!(holes, brute(plug));
    let count = holes.iter().filter(|&&h| h).count();
    assert!((200..=340).contains(&count), "holes {count}");
}

#[test]
fn sheets_stack_truth_survives_and_solve_recovers() {
    let t = Tables::new();
    let day = generate_day(&t, 1938, ERA_SHEETS, 140, false, 0);
    let public = day.public();
    let females = extract_females(&public);
    assert!(females.len() >= 8, "females {}", females.len());
    // Every extracted female really is one.
    for f in &females {
        let ind = &public.indicator[f.msg];
        assert_eq!(ind[f.typ], ind[f.typ + 3]);
        assert_eq!(ind[f.typ], f.letter);
    }
    let table = PermTable::new(&t, day.order);
    let stack = stack_order(&table, &females);
    assert!(
        stack.survivors.contains(&day.rings),
        "true rings must survive the stack"
    );
    // Prefix counts are non-increasing and collapse hard.
    assert!(stack.prefix_counts.windows(2).all(|w| w[0] >= w[1]));
    assert_eq!(stack.prefix_counts[0], 17576);
    let report = solve_day(&t, &public, 0);
    assert!(report.solved, "sheets-era day must solve");
    let rec = report.best.expect("recovery");
    assert_eq!(rec.order, day.order);
    assert_eq!(rec.rings, day.rings);
    assert!(match_percent(&t, &day, &rec) >= 95.0);
}

#[test]
fn stack_truth_survives_other_seeds() {
    let t = Tables::new();
    for seed in [1u64, 2, 3, 42] {
        let day = generate_day(&t, seed, ERA_SHEETS, 100, false, 0);
        let females = extract_females(&day.public());
        let table = PermTable::new(&t, day.order);
        let stack = stack_order(&table, &females);
        assert!(
            stack.survivors.contains(&day.rings),
            "seed {seed}: truth eliminated"
        );
    }
}

#[test]
fn characteristic_search_contains_truth_and_solves() {
    let t = Tables::new();
    let day = generate_day(&t, 1932, ERA_CHARACTERISTIC, 140, false, 0);
    let public = day.public();
    let obs = observed_characteristic(&public.indicator);
    assert_eq!(obs.conflicts, 0);
    let _structures = obs.structures.expect("characteristic complete at 140 messages");
    let table = PermTable::new(&t, day.order);
    let mut obs_perms = [[0u8; 26]; 3];
    for k in 0..3 {
        for i in 0..26 {
            obs_perms[k][i] = obs.maps[k][i] as u8;
        }
    }
    let (cands, _total) = characteristic_search(&table, &obs_perms, 100000);
    let eff = [
        (day.daily_grund[0] + 26 - day.rings[0]) % 26,
        (day.daily_grund[1] + 26 - day.rings[1]) % 26,
        (day.daily_grund[2] + 26 - day.rings[2]) % 26,
    ];
    assert!(cands.iter().any(|c| {
        c.eff_grund == eff && c.grund_mr == [day.daily_grund[1], day.daily_grund[2]]
    }));
    let report = solve_day(&t, &public, 0);
    assert!(report.solved, "characteristic-era day must solve");
    let rec = report.best.expect("recovery");
    assert_eq!(rec.order, day.order);
    assert_eq!(rec.rings, day.rings);
    assert_eq!(rec.daily_grund, Some(day.daily_grund));
    assert!(match_percent(&t, &day, &rec) >= 95.0);
}

#[test]
fn post1940_negative_control() {
    let t = Tables::new();
    let day = generate_day(&t, 1940, ERA_POST1940, 140, false, 0);
    let report = solve_day(&t, &day.public(), 0);
    assert!(!report.solved, "post-1940 traffic must not solve");
}

#[test]
fn catalogue_arithmetic_december_1938() {
    let t = Tables::new();
    let stats6 = catalogue_stats(&t, &era_orders(0));
    assert_eq!(stats6.orders, 6);
    assert_eq!(stats6.sheets, 156);
    assert_eq!(stats6.positions, 105456);
    // ~40% density; physical 51x51 sheets ~1000 holes each.
    let density = stats6.holes_26 as f64 / stats6.positions as f64;
    assert!((0.35..0.45).contains(&density), "density {density}");
    let per_sheet_51 = stats6.holes_51 as f64 / stats6.sheets as f64;
    assert!((800.0..1200.0).contains(&per_sheet_51), "holes/sheet {per_sheet_51}");
    assert_eq!(era_orders(1).len(), 60);
    assert_eq!(era_orders(1).len() * 26, 1560);
    assert_eq!(era_orders(1).len() * 17576, 1054560);
}

#[test]
fn protocol_zygalski_ops() {
    let out = call("op=zy_day\nseed=1938\nera=1\nn=140\nlazy=0\npool=0");
    assert!(out.contains("females="), "{out}");
    assert!(out.contains("true_rings="), "{out}");
    let out = call("op=zy_day\nseed=7\nera=1\nn=140\nchallenge=1");
    assert!(!out.contains("true_rings="), "challenge must hide truth: {out}");
    let out = call("op=zy_sheet\nrotors=I,II,III\nleft=A");
    assert!(out.contains("holes_count="), "{out}");
    let out = call("op=zy_stack\nseed=1938\nera=1\nn=140\nrotors=I,II,III\nleft_ring=A\nused=3");
    assert!(out.contains("prefix="), "{out}");
    assert!(out.contains("grid="), "{out}");
    let out = call("op=zy_check\nseed=7\nn=140\nrotors=I,II,III\nrings=AAA");
    assert!(out.contains("exact="), "{out}");
}

#[test]
fn sheets_era_solve_rate() {
    // Measured (v0.38.2 finisher, seeds 1936-1945): 8/10 days solve at
    // 140 messages, 10/10 at 200. Before v0.38.2 the finisher climbed
    // only the first four constraint plugboards: 5/10 and 8/10.
    let t = Tables::new();
    let solved = (1936u64..1946)
        .filter(|&s| {
            let day = generate_day(&t, s, ERA_SHEETS, 200, false, 0);
            solve_day(&t, &day.public(), 0).solved
        })
        .count();
    assert!(solved >= 9, "solved {solved}/10 at 200 messages");
}
