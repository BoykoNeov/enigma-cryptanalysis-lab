//! AES-SIV / AES-128-GCM-SIV misuse-resistance tests
//! (v0.33.0). Vectors from FIPS 197, RFC 4493,
//! RFC 5297 Appendix A, RFC 8452 sections 7/8,
//! Appendix A and Appendix C.1.

use enigma::aes_siv as m;

#[test]
fn aes128_fips197_vector_and_inverse() {
    let v = m::aes_vector();
    assert!(v.ok, "{}", v.detail);
}

#[test]
fn cmac_rfc4493_vectors() {
    let v = m::cmac_vectors();
    assert!(v.ok, "{}", v.detail);
}

#[test]
fn siv_rfc5297_appendix_a_vectors() {
    let v = m::siv_vectors();
    assert!(v.ok, "{}", v.detail);
}

#[test]
fn polyval_ghash_relation_rfc8452() {
    let v = m::polyval_ghash_vectors();
    assert!(v.ok, "{}", v.detail);
}

#[test]
fn gcmsiv_rfc8452_vectors() {
    let v = m::gcmsiv_vectors();
    assert!(v.ok, "{}", v.detail);
}

#[test]
fn round_trip_and_tamper_both_schemes() {
    for text in ["", "A", "HELLO MISUSE RESISTANCE, FRESH NONCE HERE"] {
        let d = m::siv_demo(2019, text);
        assert!(d.opened_ok);
        assert!(d.tamper_iv_rejected && d.tamper_aad_rejected);
        assert!(d.wrong_nonce_rejected && d.wrong_key_rejected);
        if !text.is_empty() {
            assert!(d.tamper_ct_rejected);
        }
        let g = m::gcmsiv_demo(2019, text);
        assert!(g.opened_ok);
        assert!(g.tamper_tag_rejected && g.tamper_aad_rejected);
        assert!(g.wrong_nonce_rejected && g.wrong_key_rejected);
        if !text.is_empty() {
            assert!(g.tamper_ct_rejected);
        }
    }
}

#[test]
fn nonce_reuse_equality_only_no_two_time_pad() {
    for scheme in [m::Scheme::Siv, m::Scheme::GcmSiv] {
        let r = m::misuse(2019, scheme);
        assert!(r.equality_leak, "{} equality leak", scheme.name());
        assert!(r.deterministic_equality);
        assert_eq!(r.tag_differs, r.trials);
        assert!(
            (r.xor_agreement - 0.5).abs() < 0.02,
            "{} xor agreement {}",
            scheme.name(),
            r.xor_agreement
        );
        for (label, v) in [
            ("plaintext", r.aval_plain),
            ("aad", r.aval_aad),
            ("nonce", r.aval_nonce),
        ] {
            assert!(
                (v - 64.0).abs() < 4.0,
                "{} {label} avalanche {v}",
                scheme.name()
            );
        }
    }
}

#[test]
fn forgery_attempts_all_rejected() {
    for scheme in [m::Scheme::Siv, m::Scheme::GcmSiv] {
        let f = m::forgery_attempts(2019, scheme);
        assert_eq!(f.attempts, 8);
        assert_eq!(f.rejected, f.attempts, "{}: {:?}", scheme.name(), f.names);
    }
}

#[test]
fn misuse_partials_sum_to_full() {
    // Chunked aggregation (browser) must equal the
    // one-shot measurement (CLI/anchors).
    for scheme in [m::Scheme::Siv, m::Scheme::GcmSiv] {
        let full = m::misuse_partial(2019, scheme, 0, m::MISUSE_TRIALS);
        let mut trials = 0;
        let mut agree = 0u64;
        let mut aval = 0u64;
        for start in (0..m::MISUSE_TRIALS).step_by(64) {
            let p = m::misuse_partial(2019, scheme, start, 64);
            trials += p.trials;
            agree += p.xor_agree_bits;
            aval += p.aval_plain_sum;
        }
        assert_eq!(trials, full.trials);
        assert_eq!(agree, full.xor_agree_bits);
        assert_eq!(aval, full.aval_plain_sum);
    }
}
