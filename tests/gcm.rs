//! AES-128-GCM forbidden-attack tests (v0.34.0).
//! Vectors: McGrew-Viega AES-128 cases 1-4
//! (SP 800-38D construction, 96-bit nonce),
//! cross-checked OpenSSL EVP AES-128-GCM.

use enigma::aes_siv::{ghash_mul, hex};
use enigma::gcm as m;

#[test]
fn gcm_mcgrew_viega_vectors() {
    let v = m::gcm_vectors();
    assert!(v.ok, "{}", v.detail);
}

#[test]
fn ghash_bit_reverse_mapping() {
    // rev(ghash_mul(x, y)) = gf_mul(rev(x), rev(y))
    // mod x^128+x^7+x^2+x+1, on fixed pairs.
    for (x, y) in [
        ("00000000000000000000000000000001", "80000000000000000000000000000000"),
        ("66e94bd4ef8a2c3b884cfa59ca342b2e", "ff000000000000000000000000000000"),
        ("25629347589242761d31f826ba4b757b", "4f4f95668c83dfb6401762bb2d01a262"),
    ] {
        let xb: [u8; 16] = enigma::aes_siv::unhex(x).try_into().unwrap();
        let yb: [u8; 16] = enigma::aes_siv::unhex(y).try_into().unwrap();
        assert_eq!(
            m::fe_from_block(&ghash_mul(&xb, &yb)),
            m::gf_mul(m::fe_from_block(&xb), m::fe_from_block(&yb))
        );
        assert_eq!(m::block_from_fe(m::fe_from_block(&xb)), xb);
    }
    let a = m::fe_from_block(&[0x42u8; 16]);
    assert_eq!(m::gf_mul(a, m::gf_inv(a)), 1);
    assert!(m::gf_trace(a) <= 1);
}

#[test]
fn round_trip_and_tamper() {
    for text in ["", "A", "HELLO GCM THIS MESSAGE USES A FRESH NONCE"] {
        let d = m::demo(2006, text);
        assert!(d.opened_ok);
        assert!(d.tamper_tag_rejected && d.tamper_aad_rejected);
        assert!(d.wrong_nonce_rejected && d.wrong_key_rejected);
        if !text.is_empty() {
            assert!(d.tamper_ct_rejected);
        }
    }
}

#[test]
fn forbidden_attack_recovers_h_and_forges() {
    let a = m::forbidden_attack(2006);
    assert!(a.recovered_exact);
    assert_eq!(a.xor_agreement, 1.0);
    assert_eq!(a.degree, 4); // 5 GHASH blocks, leading AAD block cancels (same AAD)
    assert!(a.true_in_candidates);
    assert!(a.candidates.len() <= a.degree);
    assert_eq!(a.collapse.len(), 5);
    assert_eq!(*a.collapse.last().unwrap(), 1);
    assert!(a.survivor_is_true);
    let s = a.survivor.as_ref().unwrap();
    assert_eq!(hex(&s.h), hex(&a.true_h));
    assert_eq!(hex(&s.mask), hex(&a.true_mask));
    assert!(a.forgery_accepted);
    assert!(a.universal_accepted);
    // Key itself not recovered: fresh nonce rejects.
    assert!(a.fresh_nonce_forgery_rejected);
    assert!(a.tampered_forgery_rejected);
}

#[test]
fn unequal_lengths_and_fresh_nonce_control() {
    let a = m::forbidden_attack(2006);
    assert_eq!(a.unequal_degree, 7); // longer message: 2 AAD + 4 CT + 1 length block
    assert!(a.unequal_survivors == 1);
    assert!(a.unequal_forgery_accepted);
    assert_eq!(a.control_survivors, 0);
    assert!(a.control_forgery_rejected);
    assert!((a.control_xor_agreement - 0.5).abs() < 0.1);
}

#[test]
fn constructed_roots_exact() {
    let (distinct, roots, _muls) = m::constructed_roots();
    assert_eq!(roots.len(), 7);
    assert_eq!(roots, distinct);
}

#[test]
fn degenerate_identical_messages() {
    let d = m::demo(2006, "SAME MESSAGE TWICE UNDER ONE NONCE");
    let obs = m::Obs {
        aad: d.aad.clone(),
        ct: d.sealed.ciphertext.clone(),
        tag: d.sealed.tag,
    };
    let pair = m::attack_pair(&obs, &obs, 2006);
    assert!(pair.degenerate);
    assert!(pair.candidates.is_empty());
}

#[test]
fn distribution_all_trials_forge() {
    let dist = m::dist_partial(2006, 0, m::DIST_TRIALS);
    assert_eq!(dist.trials, 64);
    assert_eq!(dist.true_in_candidates, 64);
    assert_eq!(dist.survivors_eq1, 64);
    assert_eq!(dist.forgery_accepted, 64);
    assert!(dist.candidates_max <= 10);
    assert_eq!(dist.reproduce_both, dist.candidates_total);
}

#[test]
fn dist_partials_sum_to_full() {
    // Chunked aggregation (browser) must equal the
    // one-shot measurement (CLI/anchors).
    let full = m::dist_partial(2006, 0, m::DIST_TRIALS);
    let mut trials = 0;
    let mut total = 0;
    let mut forge = 0;
    for start in (0..m::DIST_TRIALS).step_by(8) {
        let p = m::dist_partial(2006, start, 8);
        trials += p.trials;
        total += p.candidates_total;
        forge += p.forgery_accepted;
    }
    assert_eq!(trials, full.trials);
    assert_eq!(total, full.candidates_total);
    assert_eq!(forge, full.forgery_accepted);
}

#[test]
fn scaling_degrees() {
    let rows = m::scaling_rows(2006);
    assert_eq!(rows.len(), 3);
    // Same AAD both messages: leading block cancels,
    // degree = blocks - 1.
    assert_eq!(rows[0].degree, 2);
    assert_eq!(rows[1].degree, 5);
    assert_eq!(rows[2].degree, 17);
    assert!(rows.iter().all(|r| r.true_recovered));
    assert!(rows.iter().all(|r| r.candidates <= r.degree));
}

// ---- v0.36.0: other nonce lengths + truncated tags ----

#[test]
fn non96_vectors_exact() {
    let v = m::gcm_vectors_non96();
    assert!(v.ok, "{}", v.detail);
}

#[test]
fn demo_iv_round_trip_all_lengths() {
    for nonce_bits in [64usize, 96, 128, 256, 480] {
        for tag_bits in [128usize, 96, 64, 32] {
            let d = m::demo_iv(2006, "HELLO GCM OTHER LENGTHS", nonce_bits, tag_bits);
            assert!(d.opened_ok, "{nonce_bits}/{tag_bits}");
            assert!(d.tamper_tag_rejected && d.wrong_nonce_rejected && d.wrong_key_rejected);
            assert_eq!(d.sealed.tag_out.len(), tag_bits / 8);
            assert_eq!(d.nonce.len(), nonce_bits / 8);
        }
    }
    // 96-bit J0 is the direct form; others GHASH-derived.
    let h = [7u8; 16];
    assert_eq!(m::j0_of(&h, &[1u8; 12])[15], 1);
    assert_ne!(m::j0_of(&h, &[1u8; 8]), m::j0_of(&h, &[1u8; 16]));
}

#[test]
fn non96_reuse_attack_all_lengths() {
    for r in m::non96_rows(2006) {
        assert!(r.true_in_candidates, "{}-bit", r.nonce_bits);
        assert!(r.survivor_is_true && r.recovered_exact);
        assert!(r.forgery_accepted && r.universal_accepted);
        assert_eq!(r.fresh_control_survivors, 0);
        assert!(r.fresh_forgery_rejected);
        assert_eq!(r.collapse.last(), Some(&1));
    }
}

#[test]
fn truncated_exact_scaled() {
    let e124 = m::truncated_exact(2006, 124);
    assert_eq!(e124.completions, 16);
    assert!(e124.true_in_candidates);
    assert_eq!(e124.survivors_after_third, 1);
    assert_eq!(e124.forgery_accepted_count, 1);
    assert!((8..=32).contains(&e124.candidates));
    let e120 = m::truncated_exact(2006, 120);
    assert_eq!(e120.completions, 256);
    assert!(e120.true_in_candidates);
    assert_eq!(e120.survivors_after_third, 1);
    assert_eq!(e120.forgery_accepted_count, 1);
    assert!((128..=512).contains(&e120.candidates));
}

#[test]
fn truncated_monomial_exact_counts() {
    assert_eq!(m::truncated_monomial(2006, 116), (4096, 4096, true));
    assert_eq!(m::truncated_monomial(2006, 112), (65536, 65536, true));
}

#[test]
fn truncated_pool_collapse() {
    let p8 = m::truncated_pool_partial(2006, 8, 0, 262_144);
    assert!(p8.survivors[0] > 512 && p8.survivors[0] < 2048, "{:?}", p8.survivors);
    assert_eq!(p8.survivors[4], 1);
    // Chunked aggregation equals one-shot.
    let mut agg = vec![0usize; 5];
    for start in (0..262_144).step_by(65_536) {
        let part = m::truncated_pool_partial(2006, 8, start, 65_536);
        for i in 0..5 {
            agg[i] += part.survivors[i];
        }
    }
    assert_eq!(agg, p8.survivors);
    let p16 = m::truncated_pool_partial(2006, 16, 0, 262_144);
    assert!(p16.survivors[0] >= 1 && p16.survivors[0] <= 16);
    assert_eq!(p16.survivors[4], 1);
}

#[test]
fn blind_guessing_matches_inverse_power() {
    let b8 = m::blind_guessing(2006, 8, 65_536);
    assert!((b8.successes as f64 - 256.0).abs() < 80.0, "{}", b8.successes);
    assert!(b8.opener_accepts_success);
    let b16 = m::blind_guessing(2006, 16, 65_536);
    assert!(b16.successes <= 6, "{}", b16.successes);
}

#[test]
fn trunc_and_birthday_rows() {
    let rows = m::trunc_rows();
    assert_eq!(rows[1].t, 96);
    assert_eq!(rows[1].spurious_log2, vec![32, -64, -160, -256, -352]);
    assert_eq!(rows[3].spurious_log2[3], 0); // t32, N=5: ~1 spurious
    assert_eq!(rows[3].blind_log2, -32);
    let b = m::birthday_rows36();
    let get = |bits: usize, l: u32| {
        b.iter()
            .find(|r| r.nonce_bits == bits && r.log2_messages == l)
            .unwrap()
            .prob
    };
    assert!((get(96, 32) - 1.164e-10).abs() < 0.1e-10);
    assert!((get(96, 48) - 0.3935).abs() < 0.01);
    assert!(get(192, 32) < 1e-38);
    assert!(get(64, 32) > 0.39);
    // J0 ceiling: 128-bit row below 96-bit at same n.
    assert!(get(128, 48) < get(96, 48));
}

#[test]
fn contrast_rows_match_live_measurements() {
    // The contrast table quotes other modules' seeded
    // results as text; re-measure them so the quotes
    // cannot drift from the code (D174: they had).
    use enigma::aes_siv::{self as siv, Scheme};
    use enigma::poly1305 as p;
    let rows = m::contrast_rows();
    let find = |name: &str| rows.iter().find(|r| r.name.starts_with(name)).unwrap().reuse;
    for (name, scheme) in [("AES-SIV", Scheme::Siv), ("AES-128-GCM-SIV", Scheme::GcmSiv)] {
        let mu = siv::misuse(siv::DEFAULT_SEED, scheme);
        let want = format!("XOR agreement {:.4}", mu.xor_agreement);
        assert!(find(name).contains(&want), "{name}: {want} not in row");
    }
    let demo = p::multi_demo(p::DEFAULT_SEED);
    let first = demo.assessment.rows[0].reproducing_all;
    let second = demo.assessment.rows[1].reproducing_all;
    let want = format!("collapse {first} -> {second} at N=3");
    assert!(find("ChaCha20-Poly1305").contains(&want), "{want}");
}
