use enigma::machine::{clean_text, letters, Rng};
use enigma::sigaba as sg;
use enigma::typex as tx;

#[test]
fn typex_enigma_compat_reproduces_bdzgo() {
    let (w, k) = tx::enigma_compat();
    let c = tx::encipher(&w, &k, &[0, 0, 0, 0, 0]).0;
    assert_eq!(letters(&c), "BDZGO");
    // And the full Enigma double-step sequence ADV -> AEW -> BFX
    // in the stepping windows (stationary pair stays AA).
    let mut key = k.clone();
    key.pos = [0, 3, 21, 0, 0]; // A D V
    let (_, end1) = tx::encipher(&w, &key, &[0]);
    assert_eq!(letters(&end1), "AEWAA");
    key.pos = end1;
    let (_, end2) = tx::encipher(&w, &key, &[0]);
    assert_eq!(letters(&end2), "BFXAA");
}

#[test]
fn typex_reciprocity_no_self_stationary_never_move() {
    for seed in [1937u64, 1943, 1950, 1960] {
        for nc in tx::NOTCH_COUNTS {
            let d = tx::demo(seed, 500, nc);
            let (back, end) = tx::encipher(&d.wiring, &d.key, &d.cipher);
            assert_eq!(back, d.plain, "seed {seed} notches {nc}");
            assert!(d.cipher.iter().zip(d.plain.iter()).all(|(a, b)| a != b));
            // Stationary slots never move, however long the run.
            assert_eq!(end[3], d.key.pos[3]);
            assert_eq!(end[4], d.key.pos[4]);
        }
    }
}

#[test]
fn typex_stepping_freq_increases_with_notch_count() {
    // Nested notch sets (same seed): more notches -> middle and
    // left advance more often, exact cycle frequencies.
    let stats: Vec<_> = tx::NOTCH_COUNTS
        .iter()
        .map(|&nc| tx::stepping_stats(&tx::demo(1943, 8, nc).key, 100_000))
        .collect();
    assert!(stats[0].cycle_freq[1] < stats[1].cycle_freq[1]);
    assert!(stats[1].cycle_freq[1] < stats[2].cycle_freq[1]);
    assert!(stats[0].cycle_freq[0] < stats[1].cycle_freq[0]);
    assert!(stats[1].cycle_freq[0] < stats[2].cycle_freq[0]);
    for s in &stats {
        assert_eq!(s.cycle_freq[2], 1.0);
        assert!(s.period > 0 && s.period <= 17_576);
        for i in 0..3 {
            let measured = s.counts[i] as f64 / s.n as f64;
            assert!((measured - s.cycle_freq[i]).abs() < 0.01);
        }
    }
}

#[test]
fn typex_keyspace_arithmetic() {
    let rows = tx::keyspace_rows();
    assert_eq!(rows[2].total, 26u128.pow(5));
    assert_eq!(rows[2].total, 11_881_376);
    assert!((rows[0].log10 - 20.14).abs() < 0.01);
    assert!((rows[1].log10 - 15.89).abs() < 0.01);
    // Enigma I row reconciles with the family table.
    let family = enigma::enigma_k::keyspace_rows();
    assert_eq!(rows[3].total, family[2].total);
    assert_eq!(rows[4].total, family[2].plugboard);
    // Nominal Typex keyspace is smaller than Enigma I's.
    assert!(rows[0].total < rows[3].total);
}

#[test]
fn typex_component_attacks_exact_anneal_fails() {
    let d = tx::demo(1943, 600, 7);
    let a_static = tx::attack_static(&d.wiring, &d.key, &d.cipher[..200]);
    assert_eq!(a_static.pos, d.key.pos);
    assert_eq!(a_static.candidates, 676);
    let a_step = tx::attack_stepping(&d.wiring, &d.key, &d.cipher[..200]);
    // Exact up to start equivalence (same positions after one press).
    assert!(tx::equivalent_start(&d.key, a_step.pos, d.key.pos), "{:?} vs {:?}", a_step.pos, d.key.pos);
    assert_eq!(tx::encipher_at(&d.wiring, &d.key, a_step.pos, &d.cipher).0, d.plain);
    assert_eq!(a_step.candidates, 17_576);
    // All five positions unknown: annealing measured failing.
    let a_anneal = tx::attack_anneal(&d.wiring, &d.key, &d.cipher, 1943, 6, 12_000);
    assert_ne!(a_anneal.pos, d.key.pos);
    assert!(tx::match_pct(&a_anneal.plain, &d.plain) < 25.0);
}

#[test]
fn sigaba_round_trip_modes_distinct_self_encipherment_possible() {
    for seed in [1940u64, 1942, 1950] {
        let d = sg::demo(seed, 600);
        let back = sg::run(&d.wiring, &d.key, d.start, &d.cipher, true).0;
        assert_eq!(back, d.plain, "seed {seed}");
        // Encipher mode does not decipher (no reflector).
        let again = sg::run(&d.wiring, &d.key, d.start, &d.cipher, false).0;
        assert_ne!(again, d.plain);
    }
    // Self-encipherment happens (impossible on reflector
    // machines): measured rate near 1/26.
    let d = sg::demo(1942, 8);
    let m = sg::measured_stats(&d.wiring, &d.key, d.start, 175_760);
    assert!(m.self_rate > 0.02 && m.self_rate < 0.06, "{}", m.self_rate);
}

#[test]
fn sigaba_control_odometer_manual_endpoints() {
    // CSP 1100(C) stepping checks, all forward orientation:
    // step 1 ONNNO, step 10,000 OZYTO.
    let mut key = sg::demo(1942, 8).key;
    key.control_flip = [false; 5];
    let mut pos = [14u8; 5];
    sg::step_control(&key, &mut pos);
    assert_eq!(letters(&pos), "ONNNO");
    for _ in 1..10_000 {
        sg::step_control(&key, &mut pos);
    }
    assert_eq!(letters(&pos), "OZYTO");
    // Full odometer period: 26^3 steps return to OOOOO.
    let mut pos = [14u8; 5];
    for _ in 0..17_576 {
        sg::step_control(&key, &mut pos);
    }
    assert_eq!(letters(&pos), "OOOOO");
}

#[test]
fn sigaba_mask_always_one_to_four_and_distribution() {
    let d = sg::demo(1942, 8);
    let theory = sg::stepping_theory(&d.key);
    assert_eq!(theory.dist[0], 0.0);
    let sum: f64 = theory.dist.iter().sum();
    assert!((sum - 1.0).abs() < 1e-9);
    assert!(theory.mean_stepping > 2.0 && theory.mean_stepping < 3.5);
    let measured = sg::measured_stats(&d.wiring, &d.key, d.start, 175_760);
    assert_eq!(measured.dist[0], 0.0);
    for k in 1..5 {
        assert!(
            (theory.dist[k] - measured.dist[k]).abs() < 0.01,
            "k={k} theory {} measured {}",
            theory.dist[k],
            measured.dist[k]
        );
    }
    for s in 0..5 {
        assert!((theory.per_slot[s] - measured.per_slot_freq[s]).abs() < 0.01);
    }
    // Every mask from the maze steps 1..=4 rotors, by
    // construction, over a long seeded run of control states.
    let mut rng = Rng::new(99);
    for _ in 0..2000 {
        let mut cpos = [0u8; 5];
        for p in cpos.iter_mut() {
            *p = rng.below(26) as u8;
        }
        let info = sg::stepping_mask(&d.wiring, &d.key, cpos);
        let k = info.mask.iter().filter(|&&m| m).count();
        assert!((1..=4).contains(&k), "mask steps {k}");
        assert!(!info.index_in[0], "index input 0 must stay dead");
    }
}

#[test]
fn sigaba_indicator_setup_deterministic_and_enciphered() {
    let d = sg::demo(1942, 100);
    // Same indicator + daily key -> same start (receiver side).
    let start2 = sg::setup_from_indicator(&d.wiring, &d.key, d.indicator);
    assert_eq!(start2, d.start);
    assert_eq!(d.start.control_pos, d.indicator);
    // Cipher start is not the indicator and not zeroized: the
    // setup stepping moved it (for this seed).
    assert_ne!(d.start.cipher_pos, d.indicator);
    assert_ne!(d.start.cipher_pos, [14; 5]);
    // A different indicator gives a different cipher start.
    let mut other = d.indicator;
    other[0] = (other[0] + 1) % 26;
    let start3 = sg::setup_from_indicator(&d.wiring, &d.key, other);
    assert_ne!(start3.cipher_pos, d.start.cipher_pos);
}

#[test]
fn sigaba_keyspace_arithmetic() {
    let rows = sg::keyspace_rows();
    assert!((rows[0].log10 - 30.80).abs() < 0.01);
    assert!((rows[1].log10 - 16.65).abs() < 0.01);
    assert_eq!(rows[2].total, 11_881_376);
    assert_eq!(rows[4].total, 30u128.pow(16));
    assert!((sg::mask_sequences_log10(16) - 23.63).abs() < 0.01);
}

#[test]
fn sigaba_crib_search_stops_and_wrong_stepping_control() {
    let d = sg::demo(1942, 600);
    let masks = sg::mask_sequence(&d.wiring, &d.key, d.start.control_pos, d.cipher.len());
    let crib5 = sg::crib_search(&d.wiring, &d.key, &d.cipher, &d.plain[..5], 0, &masks, None);
    assert!(crib5.stops.contains(&d.start.cipher_pos));
    assert_eq!(crib5.candidates, 11_881_376);
    let crib10 = sg::crib_search(&d.wiring, &d.key, &d.cipher, &d.plain[..10], 0, &masks, None);
    assert_eq!(crib10.stops, vec![d.start.cipher_pos]);
    // Chunked search (browser) agrees with the full search.
    let mut chunked_stops = Vec::new();
    let mut chunked_candidates = 0u64;
    for chunk in 0..26u8 {
        let r = sg::crib_search(
            &d.wiring,
            &d.key,
            &d.cipher,
            &d.plain[..10],
            0,
            &masks,
            Some(chunk),
        );
        chunked_stops.extend(r.stops);
        chunked_candidates += r.candidates;
    }
    assert_eq!(chunked_stops, crib10.stops);
    assert_eq!(chunked_candidates, crib10.candidates);
    // Wrong stepping sequence: no stops at all.
    let mut wrong_control = d.start.control_pos;
    wrong_control[2] = (wrong_control[2] + 1) % 26;
    let wrong_masks = sg::mask_sequence(&d.wiring, &d.key, wrong_control, d.cipher.len());
    let wrong = sg::crib_search(&d.wiring, &d.key, &d.cipher, &d.plain[..10], 0, &wrong_masks, None);
    assert!(wrong.stops.is_empty());
    // Wrong crib (stepping known) also finds nothing at 10.
    let bad_crib = clean_text("KEINEBESON");
    let bad = sg::crib_search(&d.wiring, &d.key, &d.cipher, &bad_crib, 0, &masks, None);
    assert!(!bad.stops.contains(&d.start.cipher_pos));
}

#[test]
fn sigaba_annealing_measured_limit_both_scopes() {
    let d = sg::demo(1942, 600);
    let a_known = sg::attack_anneal(&d.wiring, &d.key, d.start, &d.cipher, false, 1942, 4, 6_000);
    assert!(sg::match_pct(&a_known.plain, &d.plain) < 25.0);
    let a_unknown = sg::attack_anneal(&d.wiring, &d.key, d.start, &d.cipher, true, 1942, 4, 4_000);
    assert!(sg::match_pct(&a_unknown.plain, &d.plain) < 25.0);
}

#[test]
fn typex_middle_rotor_steps_at_most_once_per_letter() {
    // All notches engaged: middle and right still move one position.
    let mut key = tx::generate_key(1943, 9);
    key.notches = [[true; 26]; 3];
    let mut pos = [0u8; 5];
    let moved = tx::step(&key, &mut pos);
    assert_eq!(pos, [1, 1, 1, 0, 0]);
    assert_eq!(moved, [true, true, true, false, false]);
}
