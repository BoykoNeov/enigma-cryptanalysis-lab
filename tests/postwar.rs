use enigma::postwar as pw;

#[test]
fn nema_published_stepping_sequence() {
    // Sullivan & Weierud Fig. 7: configuration
    // 12A-13B-14C-15D-22/1, start AAAAAAAAAA, window
    // letters left-to-right for steps 0..26.
    let key = pw::NemaKey {
        variant: pw::NemaVariant::War,
        contact: [0, 1, 2, 3],
        rings: [12, 13, 14, 15],
        pos: [0; 10],
    };
    let expected = [
        "AAAAAAAAAA", "ZZAAZZAAZZ", "YYAAYYAAYY", "YXAAXXAAYX",
        "YWAAWWAAXW", "YVAAVVAAWV", "XUAAUUAAWU", "WTAATTAAVT",
        "VSAASSAAVS", "URZZSRZZVR", "TQZZRQZZUQ", "SPZZQPZZTP",
        "ROZZPOZZTO", "QNZZONZZSN", "PMZZOMZZSM", "OLZZNLZZSL",
        "NKZZNKZZRK", "NJYYNJYYQJ", "MIYYMIYYQI", "LHYXMHXXQH",
        "KGXWLGXWPG", "JFXWLFXWOF", "IEXWKEXWNE", "HDXWKDXWND",
        "HCXWKCXWNC", "GBXWJBXWMB", "FAWVJAWVLA",
    ];
    let mut pos = key.pos;
    for (step, want) in expected.iter().enumerate() {
        assert_eq!(&pw::nema_windows(&pos), want, "step {step}");
        pw::nema_step(&key, &mut pos);
    }
}

#[test]
fn nema_reciprocal_no_self_encipher() {
    for seed in [1947u64, 1948, 1950] {
        for variant in [pw::NemaVariant::War, pw::NemaVariant::Training] {
            let d = pw::nema_demo(seed, 600, variant);
            let back = pw::nema_run(&d.key, d.key.pos, &d.cipher).0;
            assert_eq!(back, d.plain, "seed {seed} {variant:?}");
            assert!(
                d.cipher.iter().zip(d.plain.iter()).all(|(a, b)| a != b),
                "reflector machine: no self-encipherment"
            );
        }
    }
}

#[test]
fn nema_period_17576_survey() {
    let d = pw::nema_demo(1947, 8, pw::NemaVariant::War);
    assert_eq!(d.period, 17_576);
    let survey = pw::nema_period_survey(1947, 40, pw::NemaVariant::War);
    assert_eq!(survey.max_period, 17_576);
    assert!(survey.full_17576 >= 30, "survey {survey:?}");
}

#[test]
fn nema_notch_counts_coprime() {
    for (id, want) in [
        (1u8, 5usize), (12, 21), (13, 19), (14, 17), (15, 15),
        (17, 11), (18, 23), (22, 15), (16, 23), (19, 21),
        (20, 19), (21, 17), (23, 23), (2, 5),
    ] {
        let pat = pw::nema_notch_ring(id).unwrap();
        assert_eq!(pat.len(), 26);
        assert_eq!(pat.bytes().filter(|&b| b == b'1').count(), want, "ring {id}");
        assert_eq!(gcd(want, 26), 1, "ring {id} count coprime to 26");
    }
}

fn gcd(a: usize, b: usize) -> usize {
    if b == 0 { a } else { gcd(b, a % b) }
}

#[test]
fn kl7_round_trip_and_reentry() {
    for seed in [1952u64, 1953, 1960] {
        let d = pw::kl7_demo(seed, 600);
        let back = pw::kl7_run(&d.wiring, &d.key, d.key.start, &d.cipher, true).0;
        assert_eq!(back, d.plain, "seed {seed}");
        // Non-reciprocal: encipher mode on cipher is not deciphering.
        let enc_again = pw::kl7_run(&d.wiring, &d.key, d.key.start, &d.cipher, false).0;
        assert_ne!(enc_again, d.plain);
        // Re-entry actually happens: mean passes > 1.
        assert!(d.mean_passes > 1.1, "mean passes {}", d.mean_passes);
        assert!(d.max_passes >= 2);
    }
}

#[test]
fn kl7_static_rotor_never_steps() {
    let d = pw::kl7_demo(1952, 8);
    let mut pos = d.key.start;
    for _ in 0..1000 {
        let mv = pw::kl7_mask(&d.wiring, &d.key, pos);
        assert!(!mv[pw::KL7_STATIC]);
        assert!(mv[4], "centre slot steps every letter");
        for s in 0..8 {
            if mv[s] {
                pos[s] = (pos[s] + 1) % 36;
            }
        }
    }
    assert_eq!(pos[pw::KL7_STATIC], d.key.start[pw::KL7_STATIC]);
}

#[test]
fn kl7_period_no_short_cycle() {
    // CCM collapsed to 338 on ~23% of keys. The KL-7 model has no
    // 338-style collapse, but it is not free of short periods:
    // measured over 8 wirings x 12 keys (cap 200,000), 21/96 repeat
    // and the shortest is 1,296.
    let mut repeated = 0;
    let mut trials = 0;
    let mut min = u64::MAX;
    for seed in 1948u64..1956 {
        let s = pw::kl7_period_survey(seed, 12, 200_000);
        repeated += s.repeated;
        trials += s.trials;
        min = min.min(s.min_period.unwrap_or(u64::MAX));
    }
    assert!(min > 338 * 2, "min period {min}");
    assert!(repeated * 2 < trials, "repeated {repeated}/{trials}");
}

#[test]
fn keyspace_arithmetic() {
    let nema = pw::nema_keyspace_rows();
    assert_eq!(nema[0].total, 360);
    assert_eq!(nema[1].total, 360);
    assert!((nema[3].log10 - 19.26).abs() < 0.01, "{}", nema[3].log10);
    let kl7 = pw::kl7_keyspace_rows();
    assert_eq!(kl7[0].total, 19_958_400);
    assert!((kl7[2].log10 - 18.19).abs() < 0.01, "{}", kl7[2].log10);
    assert!((kl7[3].log10 - 13.06).abs() < 0.01);
    assert!((kl7[5].log10 - 30.80).abs() < 0.01);
}

/// The twin of a KL-7 start, if any: same windows after the first
/// step. Candidates differ from the post-step windows by 0 or 1 per
/// movable slot (slot 4 always steps, slot 3 is static).
fn kl7_twin(d: &pw::Kl7Demo) -> Option<[u8; 8]> {
    let a = d.key.start;
    let mv = pw::kl7_mask(&d.wiring, &d.key, a);
    let mut post = a;
    for s in 0..8 {
        if mv[s] {
            post[s] = (post[s] + 1) % 36;
        }
    }
    let free = [0usize, 1, 2, 5, 6, 7];
    (0..64u32).find_map(|m| {
        let mut b = post;
        b[4] = (post[4] + 35) % 36;
        for (j, &s) in free.iter().enumerate() {
            if m >> j & 1 == 1 {
                b[s] = (post[s] + 35) % 36;
            }
        }
        (b != a && pw::kl7_equivalent_start(&d.wiring, &d.key, a, b)).then_some(b)
    })
}

/// KL-7 (modelled) steps before the signal and its crossed cam
/// mask is not one-to-one, so some starts have a twin that
/// enciphers identically from the first letter.
#[test]
fn kl7_twin_starts_encipher_identically() {
    let mut with_twin = 0;
    for seed in 0..400u64 {
        let d = pw::kl7_demo(seed, 120);
        if let Some(b) = kl7_twin(&d) {
            with_twin += 1;
            let a = d.key.start;
            assert!(b[5] != a[5] || b[6] != a[6] || b[7] != a[7]);
            assert_eq!(pw::kl7_run(&d.wiring, &d.key, b, &d.plain, false).0, d.cipher);
            assert_eq!(pw::kl7_run(&d.wiring, &d.key, b, &d.cipher, true).0, d.plain);
        }
    }
    assert_eq!(with_twin, 38);
    // Seed 1952 (the documented anchor) has no twin.
    assert_eq!(kl7_twin(&pw::kl7_demo(1952, 8)), None);
}
