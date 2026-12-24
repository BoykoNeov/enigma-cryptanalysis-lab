use enigma::origins as og;

#[test]
fn kryha_round_trip_and_period() {
    for seed in [1924u64, 7, 999] {
        let d = og::kryha_demo(seed, 1000);
        assert_eq!(og::kryha_run(&d.key, &d.cipher, true), d.plain);
        assert_eq!(d.key.kicks.iter().map(|&k| k as u32).sum::<u32>(), 111);
        assert_eq!(d.period, 442);
        // Shift sequence repeats at 442 and not at 221.
        let s = og::kryha_shifts(&d.key, 884);
        assert_eq!(&s[..442], &s[442..]);
        assert_ne!(&s[..221], &s[221..442]);
    }
}

#[test]
fn kryha_depth_coincidence() {
    let d = og::kryha_demo(1924, 4420);
    assert!(og::shift_coincidence(&d.cipher, 442) > 0.06);
    // Lag 442 stands out (0.079-0.081 over seeds 1924-1927). Other
    // lags are key-dependent: lag 1 measured 0.034-0.051, lag 221 up
    // to 0.045 (random 0.0385, sigma ~0.003), so assert a clear gap.
    assert!(og::shift_coincidence(&d.cipher, 221) < 0.06);
    assert!(og::shift_coincidence(&d.cipher, 1) < 0.06);
}

#[test]
fn kryha_exhaustive_start_and_control() {
    let d = og::kryha_demo(1924, 200);
    let res = og::kryha_attack_start(&d.key, &d.cipher);
    assert!(res.exact);
    assert_eq!(res.candidates, 442);
    let wrong = og::kryha_attack_start(&og::kryha_generate_key(1933), &d.cipher);
    assert!(wrong.score < res.score - 1.0);
}

#[test]
fn kryha_alphabet_annealing_falls_at_1135() {
    let d = og::kryha_demo(1924, 1135);
    let atk = og::kryha_attack_anneal(&d.key, &d.cipher, 1924, 8, 30_000);
    assert!(og::match_pct(&atk.plain, &d.plain) >= 95.0);
}

#[test]
fn kryha_keyspace_rows() {
    let rows = og::kryha_keyspace_rows();
    assert!((rows[0].log10 - 53.21).abs() < 0.01);
    assert!((rows[1].log10 - 51.80).abs() < 0.01);
    assert_eq!(rows[2].total, "442");
    assert!((rows[4].log10 - 23.33).abs() < 0.01);
}

#[test]
fn hebern_round_trip_and_period() {
    for seed in [1923u64, 5, 12345] {
        let d = og::hebern_demo(seed, 1000);
        assert_eq!(
            og::hebern_run(&d.wiring, &d.key, d.key.start, &d.cipher, true),
            d.plain
        );
        let mut state = og::HebernState {
            pos: d.key.start,
            count: 0,
        };
        for _ in 0..16_900 {
            let (_, next, _) = og::hebern_press(&d.wiring, &d.key, state, 0, false);
            state = next;
        }
        assert_eq!(state.pos, d.key.start);
        assert_eq!(og::hebern_period(&d.key), 16_900);
    }
}

#[test]
fn hebern_stepping_frequencies() {
    let d = og::hebern_demo(1923, 8);
    let st = og::hebern_stepping_stats(&d.key, 169_000);
    assert!((st.freq[0] - 1.0 / 26.0).abs() < 0.001);
    assert_eq!(st.freq[1], 0.0);
    assert!((st.freq[2] - 1.0 / 650.0).abs() < 0.0002);
    assert_eq!(st.freq[3], 0.0);
    assert_eq!(st.freq[4], 1.0);
    // The slow step never falls on a medium step (the
    // documented 650-not-676 design). With 650 = 25 x 26 it
    // would do so on all 26 slow steps of a period if the
    // offsets agreed mod 26; the generator excludes that.
    let coincidences = (0..16_900u64)
        .filter(|&c| {
            let m = og::hebern_moved(&d.key, c);
            m[0] && m[2]
        })
        .count();
    assert_eq!(coincidences, 0);
}

#[test]
fn hebern_slow_never_meets_medium() {
    // About 1 seed in 26 drew agreeing offsets before the
    // generator excluded them (seed 1923 among them).
    for seed in 0..2_600u64 {
        let k = og::hebern_generate_key(seed);
        assert!(!og::hebern_slow_meets_medium(k.ctrl), "seed {seed}");
        assert!(k.ctrl[0] < 26 && k.ctrl[1] < 650);
        let met = (0..650u64).any(|c| {
            let m = og::hebern_moved(&k, c);
            m[0] && m[2]
        });
        assert!(!met, "seed {seed}");
    }
    // The predicate is exact: agreeing offsets meet on every
    // slow step of a period.
    let mut k = og::hebern_generate_key(1923);
    k.ctrl = [7, 7 + 26 * 3];
    let met = (0..16_900u64)
        .filter(|&c| {
            let m = og::hebern_moved(&k, c);
            m[0] && m[2]
        })
        .count();
    assert!(og::hebern_slow_meets_medium(k.ctrl));
    assert_eq!(met, 26);
}

#[test]
fn hebern_exhaustive_and_crib() {
    let d = og::hebern_demo(1923, 200);
    let ex = og::hebern_attack_exhaustive_chunk(&d.wiring, &d.key, &d.cipher, None);
    assert!(ex.exact);
    assert_eq!(ex.candidates, 17_576);
    assert!(og::match_pct(&ex.plain, &d.plain) >= 99.5);
    let crib = og::hebern_crib_search(&d.wiring, &d.key, &d.cipher, &d.plain[..6], None);
    assert_eq!(crib.stops, vec![d.key.start]);
    let mut wk = d.key.clone();
    wk.order.swap(0, 1);
    let wrong = og::hebern_crib_search(&d.wiring, &wk, &d.cipher, &d.plain[..6], None);
    assert!(wrong.stops.is_empty());
}

#[test]
fn hebern_annealing_limit_and_keyspace() {
    let d = og::hebern_demo(1923, 600);
    let atk = og::hebern_attack_anneal(&d.wiring, &d.key, &d.cipher, 1923, 4, 4_000);
    assert!(og::match_pct(&atk.plain, &d.plain) < 25.0);
    let rows = og::hebern_keyspace_rows();
    assert!((rows[3].log10 - 10.66).abs() < 0.01);
    assert_eq!(rows[4].total, "16,900");
}

#[test]
fn kryha_adjustable_round_trip_and_period() {
    for seed in [1924u64, 7, 999] {
        let d = og::kryha_adj_demo(seed, 2000);
        assert_eq!(og::kryha_adj_run(&d.key, &d.cipher, true), d.plain);
        assert_eq!(d.key.teeth.iter().map(|&t| t as u32).sum::<u32>(), 179);
        assert_eq!(d.key.kicks().iter().sum::<u32>(), 179);
        assert_eq!(d.key.kicks().len(), d.key.stopping_points());
        assert!((20..=30).contains(&d.key.stopping_points()));
        assert_eq!(d.period, 26 * d.key.stopping_points() as u64);
        // Shift sequence repeats at the period.
        let s = og::kryha_adj_shifts(&d.key, (d.period * 2) as usize);
        assert_eq!(&s[..d.period as usize], &s[d.period as usize..]);
    }
    // Extreme patterns: s=1 -> 26, s=52 -> 1,352.
    let mut key = og::kryha_adj_generate_key(1924);
    key.open = [false; 52];
    key.open[0] = true;
    assert_eq!(key.period(), 26);
    assert_eq!(key.kicks(), vec![179]);
    key.open = [true; 52];
    assert_eq!(key.period(), 1352);
    assert_eq!(key.kicks().len(), 52);
}

#[test]
fn kryha_adjustable_survey_and_leak() {
    let survey = og::kryha_adj_period_survey(1924, 2000);
    assert!((survey.mean_period - 676.0).abs() < 40.0);
    assert!(survey.max_period <= 1352);
    assert!(survey.frac_le_standard < 0.03);
    assert!((survey.theory_le_standard - 0.009).abs() < 0.002);
    assert!(survey.frac_typical > 0.75);
    let d = og::kryha_adj_demo(1924, 8000);
    assert!(og::shift_coincidence(&d.cipher, d.period as usize) > 0.06);
    assert!(og::shift_coincidence(&d.cipher, 442) < 0.045);
    // Multiples of s score as high as s; read the smallest near-max.
    for seed in [1924u64, 1925, 1926, 1927] {
        let d = og::kryha_adj_demo(seed, 8000);
        let scan = og::kryha_adj_period_scan(&d.cipher);
        assert_eq!(og::kryha_adj_period_estimate(&scan), d.key.stopping_points(), "seed {seed}");
    }
}

#[test]
fn kryha_adjustable_attacks() {
    let d = og::kryha_adj_demo(1924, 200);
    let res = og::kryha_adj_attack_start(&d.key, &d.cipher);
    assert!(res.exact);
    assert_eq!(res.candidates, d.period);
    let wrong = og::kryha_adj_attack_start(&og::kryha_adj_generate_key(1933), &d.cipher);
    assert!(wrong.score < res.score - 1.0);
    let d1135 = og::kryha_adj_demo(1924, 1135);
    let atk = og::kryha_adj_attack_anneal(&d1135.key, &d1135.cipher, 1924, 8, 30_000);
    assert!(og::match_pct(&atk.plain, &d1135.plain) >= 95.0);
    let rows = og::kryha_adj_keyspace_rows();
    assert!((rows[0].log10 - 15.65).abs() < 0.01);
    assert_eq!(rows[4].total, "1,352");
}

#[test]
fn hebern1_reciprocal_period_and_depth() {
    for seed in [1923u64, 5, 12345] {
        let d = og::hebern1_demo(seed, 1000);
        // Reciprocal: identical process deciphers.
        assert_eq!(og::hebern1_run(&d.key, d.key.start, &d.cipher), d.plain);
        // Involution with no fixed points => no self-encipherment.
        for x in 0..26 {
            assert_eq!(d.key.wiring[d.key.wiring[x] as usize] as usize, x);
            assert_ne!(d.key.wiring[x] as usize, x);
        }
        assert!(d.cipher.iter().zip(d.plain.iter()).all(|(a, b)| a != b));
        assert_eq!(d.period, 26);
    }
    let d = og::hebern1_demo(1923, 5200);
    assert!(og::shift_coincidence(&d.cipher, 26) > 0.06);
    assert!(og::column_ioc(&d.cipher, 26) > 0.06);
}

#[test]
fn hebern1_attacks_and_keyspace() {
    let d = og::hebern1_demo(1923, 200);
    let res = og::hebern1_attack_start(&d.key, &d.cipher);
    assert!(res.exact);
    assert_eq!(res.candidates, 26);
    let wrong = og::hebern1_attack_start(&og::hebern1_generate_key(1932), &d.cipher);
    assert!(wrong.score < res.score - 1.0);
    let (contacts, pairs) = og::hebern1_known_plaintext(&d.key, &d.plain, &d.cipher);
    assert_eq!((contacts, pairs), (26, 13));
    let atk = og::hebern1_attack_anneal(&d.cipher, 1923, 8, 20_000);
    assert!(og::match_pct(&atk.plain, &d.plain) >= 95.0);
    // Recovered wiring is still a reciprocal pairing.
    for x in 0..26 {
        assert_eq!(atk.wiring[atk.wiring[x] as usize] as usize, x);
    }
    let rows = og::hebern1_keyspace_rows();
    assert!((rows[0].log10 - 12.90).abs() < 0.01);
    assert!((rows[2].log10 - 14.31).abs() < 0.01);
}

#[test]
fn origins_contrast_rows_consistent() {
    let rows = og::origins_contrast_rows();
    assert_eq!(rows.len(), 7);
    assert_eq!(rows[0].period, "26");
    assert_eq!(rows[1].period, "442");
    assert!(rows[3].name.contains("Liliput"));
    assert!(rows[4].name.contains("Diplomat"));
    assert!(rows[4].period.contains("none"));
    assert!((rows[4].keyspace_log10 - 58.50).abs() < 0.01);
    assert!((rows[6].keyspace_log10 - 23.33).abs() < 0.01);
    // Adjustable nominal = alphabets + hole patterns.
    assert!((rows[2].keyspace_log10 - 68.86).abs() < 0.01);
}

#[test]
fn diplomat_round_trip_and_autokey_determinism() {
    let d = og::diplomat_demo(1924, 2000);
    assert_eq!(d.key.kicks_in.iter().map(|&k| k as u32).sum::<u32>(), 111);
    assert_eq!(d.key.kicks_out.iter().map(|&k| k as u32).sum::<u32>(), 127);
    assert_eq!(og::diplomat_run(&d.key, &d.cipher, true), d.plain);
    // Same key + same plaintext = same ciphertext.
    assert_eq!(og::diplomat_run(&d.key, &d.plain, false), d.cipher);
    // One plaintext letter changed so its hit decision flips: the
    // stepping state changes, so later ciphertext changes too. But
    // plaintext-autokey stepping can resynchronise when the outer
    // step difference compensates, and it often does: measured over
    // 120 flips on seeds 1924-1927, 63 changed <= 20 later letters
    // (median 18). So assert divergence plus a resync rate band, not
    // "stays diverged".
    let mut resynced = 0;
    let mut flips = 0;
    for pos in (10..400).step_by(13) {
        let a = d.trace[pos].outer_phase as i32;
        let window: Vec<u8> = (0..3)
            .map(|col| d.key.plain_alpha[(col - a).rem_euclid(26) as usize])
            .collect();
        let replacement = if d.trace[pos].hit {
            (0..26u8).find(|x| !window.contains(x)).unwrap()
        } else {
            window[0]
        };
        let mut other = d.plain.clone();
        other[pos] = replacement;
        let oc = og::diplomat_run(&d.key, &other, false);
        let diff = oc[pos + 1..].iter().zip(d.cipher[pos + 1..].iter()).filter(|(a, b)| a != b).count();
        assert!(diff >= 1, "flip at {pos} changed nothing later");
        flips += 1;
        if diff <= 20 {
            resynced += 1;
        }
    }
    let rate = resynced as f64 / flips as f64;
    assert!((0.2..=0.8).contains(&rate), "resync rate {rate}");
    // Inner segment is count-driven; outer advances only
    // on hits.
    for (i, t) in d.trace.iter().enumerate() {
        assert_eq!(t.seg_in, (d.key.seg_in + i) % og::DIPLOMAT_SEGMENTS);
        assert_eq!(t.hit, t.kick_out > 0);
    }
    let hits = d.trace.iter().filter(|t| t.hit).count();
    assert!(hits > 50 && hits < 400, "hits {hits}");
}

#[test]
fn diplomat_keyspace_rows() {
    let rows = og::diplomat_keyspace_rows();
    assert!((rows[0].log10 - 53.21).abs() < 0.01);
    assert_eq!(rows[1].total, "195,364");
    assert!((rows[2].log10 - 58.50).abs() < 0.01);
    assert_eq!(rows[3].total, "3");
}

#[test]
fn diplomat_coincidence_scan_flat() {
    let st = og::diplomat_stats(1924);
    assert!(st.scan_max < 0.055, "scan max {}", st.scan_max);
    assert!(st.coinc442 < 0.05);
    assert!(st.hit_rate < 3.0 / 26.0, "hit rate {}", st.hit_rate);
    assert!(st.longest_outer_gap > 50);
}

#[test]
fn diplomat_error_and_depth() {
    let e = og::diplomat_error_stats(1924);
    assert!(e.frac_single > 0.5, "single {}", e.frac_single);
    assert!(e.frac_resync > 0.8, "resync {}", e.frac_resync);
    assert!(e.dropped_match_after < 10.0, "dropped {}", e.dropped_match_after);
    let dep = og::diplomat_depth_stats(1924);
    // Measured 0.034-0.283 over seeds 1924-1943 (mean 0.117); a
    // non-autokey machine in depth agrees 1.000.
    assert!(dep.offset_agreement < 0.35, "offset agreement {}", dep.offset_agreement);
    assert!(dep.prefix_first_divergence >= 100);
}

#[test]
fn diplomat_component_attacks_exact() {
    let d = og::diplomat_demo(1924, 200);
    let res = og::diplomat_attack_start_chunk(&d.key, &d.cipher, None);
    assert!(res.exact && res.candidates == 195_364);
    assert_eq!(res.plain, d.plain);
    let wrong = og::diplomat_attack_start_chunk(&og::diplomat_generate_key(1933), &d.cipher, None);
    assert!(wrong.score < res.score - 1.0);
    let (true_hits, rec_hits, exact, examined) =
        og::diplomat_known_plaintext(&d.key, &d.plain, &d.cipher);
    assert_eq!(rec_hits, true_hits);
    assert_eq!(exact, examined);
    // Chunked search agrees with the full search.
    let chunk = og::diplomat_attack_start_chunk(&d.key, &d.cipher, Some(d.key.seg_in));
    assert!(chunk.exact);
}

#[test]
fn diplomat_annealing_measured_limit() {
    let d = og::diplomat_demo(1924, 600);
    let atk = og::diplomat_attack_anneal(&d.key, &d.cipher, 1924, 8, 30_000);
    let mp = og::match_pct(&atk.plain, &d.plain);
    assert!(mp < 25.0, "annealing {mp}% (adjustable Kryha reaches 100% here)");
}

#[test]
fn liliput_historical_preset_and_interop() {
    let hist = og::liliput_historical_key();
    assert_eq!(og::kryha_alpha_string(&hist.inner.plain_alpha), og::LILIPUT_HIST_PLAIN);
    assert_eq!(og::kryha_alpha_string(&hist.inner.cipher_alpha), og::LILIPUT_HIST_CIPHER);
    assert_eq!(hist.stopping_points(), 26);
    assert_eq!(hist.period(), 676);
    assert_eq!(hist.start_hole, 1);
    assert!(hist.step_before_first);
    // Even numbers closed, odd open (holes numbered 1..52).
    for (i, &o) in hist.inner.open.iter().enumerate() {
        assert_eq!(o, i % 2 == 0, "hole {}", i + 1);
    }
    // A opposite A at the documented setting: both
    // published components carry A at the same index.
    assert_eq!(
        hist.inner.plain_alpha.iter().position(|&c| c == 0),
        hist.inner.cipher_alpha.iter().position(|&c| c == 0)
    );
    // Interop exact both directions, same effective key.
    let d = og::liliput_demo(1943, 2000, true);
    let adj = og::liliput_to_adjustable(&d.key);
    assert_eq!(og::kryha_adj_run(&adj, &d.cipher, true), d.plain);
    let adj_cipher = og::kryha_adj_run(&adj, &d.plain, false);
    assert_eq!(adj_cipher, d.cipher);
    assert_eq!(
        og::liliput_run(&og::adjustable_to_liliput(&adj), &adj_cipher, true),
        d.plain
    );
    // Shift sequence repeats at 676.
    let shifts = og::liliput_shifts(&hist, 1352);
    assert_eq!(&shifts[..676], &shifts[676..]);
}

#[test]
fn liliput_seeded_round_trip_and_keyspace() {
    for seed in [1943u64, 7, 999] {
        let d = og::liliput_demo(seed, 2000, false);
        assert_eq!(og::liliput_run(&d.key, &d.cipher, true), d.plain);
        assert!((20..=30).contains(&d.key.stopping_points()));
        assert_eq!(d.period, 26 * d.key.stopping_points() as u64);
        assert_eq!(d.key.inner.teeth.iter().map(|&t| t as u32).sum::<u32>(), 179);
        let adj = og::liliput_to_adjustable(&d.key);
        assert_eq!(og::kryha_adj_run(&adj, &d.cipher, true), d.plain);
    }
    let rows = og::liliput_keyspace_rows();
    assert!((rows[0].log10 - 15.65).abs() < 0.01);
    assert!((rows[1].log10 - 14.70).abs() < 0.01);
    assert!((rows[3].log10 - 68.86).abs() < 0.01);
    assert_eq!(rows[4].total, "676");
}

#[test]
fn liliput_leak_and_family_table() {
    let d = og::liliput_demo(1943, 8000, true);
    let c676 = og::shift_coincidence(&d.cipher, 676);
    assert!(c676 > 0.06, "leak {c676}");
    assert!(og::shift_coincidence(&d.cipher, 442) < c676);
    let fam = og::kryha_family_rows();
    assert_eq!(fam.len(), 4);
    assert!(fam[0].name.contains("Standard"));
    assert!(fam[1].name.contains("Adjustable"));
    assert!(fam[2].name.contains("Liliput"));
    assert!(fam[3].name.contains("Diplomat"));
    assert!(fam[3].status.contains("unbuilt"));
    // Diplomat (unbuilt) is the only family member with
    // no period leak; the produced three all leak.
    assert!(fam[3].leak < fam[0].leak);
    assert!(fam[3].leak < fam[1].leak);
    assert!(fam[3].leak < fam[2].leak);
    assert!((fam[2].leak - c676).abs() < 1e-9);
}

#[test]
fn liliput_depth_attack_recovers_components() {
    let hist = og::liliput_historical_key();
    let depth = og::liliput_depth_messages(&hist);
    assert_eq!(depth.ciphers.len(), 8);
    assert_eq!(depth.total, 2300);
    let sec = og::liliput_secondary_stats(&hist, &depth.ciphers);
    assert_eq!(sec.groups, 26);
    assert!(sec.mean_ioc > 0.055, "secondary IoC {}", sec.mean_ioc);
    let atk = og::liliput_depth_attack(&hist, &depth, 1943, 8, 30_000);
    assert!(atk.match_pct >= 95.0, "depth {}%", atk.match_pct);
    assert!(
        atk.component_plain + atk.component_cipher >= 48,
        "components {}/26 + {}/26",
        atk.component_plain,
        atk.component_cipher
    );
}

#[test]
fn liliput_component_attacks() {
    let d200 = og::liliput_demo(1943, 200, true);
    let res = og::liliput_attack_start(&d200.key, &d200.cipher);
    assert!(res.exact && res.candidates == 676);
    let wrong = og::liliput_attack_start(&og::liliput_generate_key(1952), &d200.cipher);
    assert!(wrong.score < res.score - 1.0);
    let d600 = og::liliput_demo(1943, 600, true);
    let atk = og::liliput_attack_anneal(&d600.key, &d600.cipher, 1943, 8, 30_000);
    assert!(og::match_pct(&atk.plain, &d600.plain) >= 95.0);
}

#[test]
fn liliput_slip_and_closing_extra_holes() {
    let hist = og::liliput_historical_key();
    let slip = og::liliput_slip_stats(&hist);
    // Offset difference after a slip always equals a
    // kick (never 0 mod 26 here), so the unaware
    // decipherment matches essentially nothing.
    assert!(slip.mean_match_after < 25.0, "slip {}", slip.mean_match_after);
    let close = og::liliput_close_extra_rows(&hist);
    assert_eq!(close[0].period, 624);
    assert_eq!(close[1].period, 572);
    assert_eq!(close[2].period, 520);
    for r in &close {
        assert!(r.updated_round_trip);
        assert!(r.stale_match_pct < 25.0);
        assert_eq!(r.period, 26 * r.stopping_points as u64);
    }
}
