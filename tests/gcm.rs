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
