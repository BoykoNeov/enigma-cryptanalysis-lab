//! Reduced-round margin tests (v0.35.0): ChaCha8/12,
//! XChaCha8/12 (HChaChaR + ChaChaR, kernel/RustCrypto
//! definition), Salsa20/8/12 reference. Measurement
//! angle only; construction traces stay in
//! Cryptographer.

use enigma::chacha as cc;
use enigma::reduced as rd;
use enigma::salsa as ss;
use enigma::xchacha as xc;

fn clean(h: &str) -> String {
    h.replace('\n', "")
}

#[test]
fn chacha8_12_zero_vectors_draft_tc1() {
    assert_eq!(rd::hex(&rd::chacha_zero(8)), clean(rd::CHACHA8_ZERO_HEX));
    assert_eq!(rd::hex(&rd::chacha_zero(12)), clean(rd::CHACHA12_ZERO_HEX));
    // 20-round zero block is the RFC 8439 A.1 value.
    assert_eq!(rd::hex(&rd::chacha_zero(20)), clean(cc::RFC_ZERO_HEX));
}

#[test]
fn salsa8_12_cross_checked_libsodium() {
    assert_eq!(rd::hex(&rd::salsa_zero(8)), clean(rd::SALSA8_ZERO_HEX));
    assert_eq!(rd::hex(&rd::salsa_zero(12)), clean(rd::SALSA12_ZERO_HEX));
    assert_eq!(rd::hex(&rd::salsa_seq(8)), clean(rd::SALSA8_SEQ_HEX));
    assert_eq!(rd::hex(&rd::salsa_seq(12)), clean(rd::SALSA12_SEQ_HEX));
    assert_eq!(rd::hex(&rd::salsa_zero(20)), clean(ss::ZERO_HEX));
}

#[test]
fn hchacha_reduced_cross_checked_and_20_is_draft() {
    assert_eq!(rd::hex(&rd::hchacha_draft(8)), rd::HCHACHA8_DRAFT_HEX);
    assert_eq!(rd::hex(&rd::hchacha_draft(12)), rd::HCHACHA12_DRAFT_HEX);
    assert_eq!(rd::hex(&rd::hchacha_draft(20)), xc::DRAFT_HCHACHA_OUT_HEX);
    // Subkeys differ by round count (derivation really
    // is reduced, not silently 20).
    assert_ne!(rd::hchacha_draft(8), rd::hchacha_draft(12));
    assert_ne!(rd::hchacha_draft(12), rd::hchacha_draft(20));
}

#[test]
fn xchacha_reduced_aead_cross_checked_hybrid_differs() {
    let x8 = rd::xchacha_draft_aead(8);
    let x12 = rd::xchacha_draft_aead(12);
    let x20 = rd::xchacha_draft_aead(20);
    assert_eq!(rd::hex(&x8.ciphertext), clean(rd::XCHACHA8_AEAD_CT_HEX));
    assert_eq!(rd::hex(&x8.tag), rd::XCHACHA8_AEAD_TAG_HEX);
    assert_eq!(rd::hex(&x12.ciphertext), clean(rd::XCHACHA12_AEAD_CT_HEX));
    assert_eq!(rd::hex(&x12.tag), rd::XCHACHA12_AEAD_TAG_HEX);
    // R=20 reproduces the draft AEAD exactly.
    assert_eq!(rd::hex(&x20.tag), xc::DRAFT_AEAD_TAG_HEX);
    // Nonstandard HChaCha20+ChaChaR hybrid differs.
    assert_eq!(rd::hex(&rd::hybrid_draft_aead(8).tag), rd::HYBRID8_AEAD_TAG_HEX);
    assert_eq!(rd::hex(&rd::hybrid_draft_aead(12).tag), rd::HYBRID12_AEAD_TAG_HEX);
    assert_ne!(rd::hybrid_draft_aead(12).tag, x12.tag);
}

#[test]
fn reduced_round_trip_and_wrong_rounds_rejected() {
    for &r in &rd::VARIANTS {
        let d = rd::demo(2008, "REDUCED ROUND TEST MESSAGE", r);
        assert!(d.chacha_round_trip && d.salsa_round_trip);
        assert!(d.xchacha_opened_ok && d.xchacha_tamper_rejected);
        assert!(d.wrong_rounds_rejected);
    }
    // Empty plaintext AEAD round-trip at 8/12.
    let (key, nonce) = xc::generate(2008);
    for &r in &[8usize, 12] {
        let sealed = xc::seal_rounds(&key, &nonce, b"AAD", b"", r);
        assert_eq!(
            xc::open_rounds(&key, &nonce, b"AAD", &sealed.ciphertext, &sealed.tag, r),
            Some(Vec::new())
        );
    }
}

#[test]
fn chunk_partials_compose_exactly() {
    // Avalanche partials sum to the full run.
    let full = rd::x_avalanche_partial(2008, 0, 64);
    let a = rd::x_avalanche_partial(2008, 0, 32);
    let b = rd::x_avalanche_partial(2008, 32, 32);
    for i in 0..3 {
        assert_eq!(full[i], a[i] + b[i]);
    }
    let (hk_full, hi_full) = rd::hchacha_avalanche_rounds_partial(2018, 0, 64);
    let (hk_a, hi_a) = rd::hchacha_avalanche_rounds_partial(2018, 0, 32);
    let (hk_b, hi_b) = rd::hchacha_avalanche_rounds_partial(2018, 32, 32);
    for r in 0..=20 {
        assert_eq!(hk_full[r], hk_a[r] + hk_b[r]);
        assert_eq!(hi_full[r], hi_a[r] + hi_b[r]);
    }
    // Bias partials compose per output bit.
    let full = rd::x_bias_partial(2008, 0, 2048, 12, 0);
    let a = rd::x_bias_partial(2008, 0, 1024, 12, 0);
    let b = rd::x_bias_partial(2008, 1024, 1024, 12, 0);
    for i in 0..512 {
        assert_eq!(full[i], a[i] + b[i]);
    }
}

#[test]
fn margin_arithmetic_and_finals_at_floor() {
    // Seeded headline numbers (seed 2008, v0.26/v0.29
    // budgets): finals ideal/floor, margin arithmetic.
    let m = rd::measurement(2008);
    assert_eq!(m.chacha_saturation, Some(3));
    assert_eq!(m.salsa_saturation, Some(4));
    assert_eq!(m.chacha_bias_death, Some(4));
    assert_eq!(m.salsa_bias_death, Some(4));
    assert_eq!(m.hchacha_key_saturation, Some(3));
    assert_eq!(m.hchacha_input_saturation, Some(3));
    assert_eq!(m.margin.len(), 9);
    for row in &m.margin {
        assert!((row.avalanche_final - 256.0).abs() < 12.0, "{}", row.variant);
        assert!(row.bias_final < 2.0 * row.noise_floor, "{}", row.variant);
        assert_eq!(row.beyond_saturation, row.rounds - row.saturation_round);
        assert_eq!(row.beyond_bias_death, row.rounds - row.bias_death_round);
    }
    // 8-round variants: +4 beyond bias death.
    assert_eq!(m.margin[0].beyond_bias_death, 4); // ChaCha8
    assert_eq!(m.margin[3].beyond_bias_death, 4); // Salsa20/8
    assert_eq!(m.margin[6].beyond_bias_death, 4); // XChaCha8
    assert_eq!(m.margin[7].beyond_bias_death, 8); // XChaCha12
    for spot in &m.bm {
        assert!(spot.bm_predict_pct > 40.0 && spot.bm_predict_pct < 60.0);
        assert!((spot.lc[4].1 as f64 - 4000.0).abs() < 400.0);
    }
}

#[test]
fn protocol_ops_reduced() {
    let out = enigma::call("op=reduced_enc\nseed=2008\nrounds=12\ntext=HELLO REDUCED");
    assert!(out.contains("rounds=12"), "{out}");
    assert!(out.contains("round_trip=true"), "{out}");
    assert!(out.contains("wrong_rounds_rejected=true"), "{out}");
    let chunk = enigma::call("op=reduced_attack\nseed=2008\nchunk=0");
    assert!(chunk.contains("chacha_sums="), "{chunk}");
    assert!(chunk.contains("h_key_sums="), "{chunk}");
    let bias = enigma::call("op=reduced_attack\nseed=2008\nchunk=100");
    assert!(bias.contains("family=chacha"), "{bias}");
    let margin = enigma::call(
        "op=reduced_margin\nnoise_floor=0.0117\nm=chacha,8,256.4,0.0120,271;salsa,12,255.7,0.0128,410;xchacha,12,254.9,0.0113,26",
    );
    assert!(margin.contains("margin=ChaCha8|8|"), "{margin}");
    assert!(margin.contains("margin=XChaCha12|12|"), "{margin}");
}
