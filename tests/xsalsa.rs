use enigma::poly1305 as pp;
use enigma::xsalsa as xs;

#[test]
fn nacl_secretbox_vector_exact() {
    // Published NaCl tests/secretbox vector; cross-checked
    // PyNaCl/libsodium identical (see src/xsalsa.rs).
    let sealed = xs::nacl_vector();
    assert_eq!(
        xs::hex(&sealed.boxed),
        xs::NACL_BOXED_HEX.replace('\n', "")
    );
    assert_eq!(sealed.boxed.len(), 131 + 16);
    assert_eq!(&sealed.boxed[..16], &sealed.tag[..]);
    // Subkey / keystream prefix cross-checked by
    // composition, labelled as such in the module.
    assert_eq!(xs::hex(&sealed.subkey), xs::NACL_SUBKEY_HEX);
    let k = pp::hex_to_bytes(xs::NACL_KEY_HEX);
    let n = pp::hex_to_bytes(xs::NACL_NONCE_HEX);
    let mut key = [0u8; 32];
    let mut nonce = [0u8; 24];
    key.copy_from_slice(&k);
    nonce.copy_from_slice(&n);
    assert_eq!(
        xs::hex(&xs::keystream(&key, &nonce, 64)),
        xs::NACL_KS64_HEX.replace('\n', "")
    );
    assert_eq!(
        xs::open(&key, &nonce, &sealed.boxed).unwrap(),
        pp::hex_to_bytes(xs::NACL_PLAIN_HEX)
    );
}

#[test]
fn zero_hsalsa_xsalsa_crosschecked() {
    assert_eq!(xs::hex(&xs::hsalsa20(&[0u8; 32], &[0u8; 16])), xs::ZERO_HSALSA_HEX);
    assert_eq!(
        xs::hex(&xs::keystream(&[0u8; 32], &[0u8; 24], 64)),
        xs::ZERO_XSALSA_KS_HEX.replace('\n', "")
    );
    // XSalsa20 is Salsa20 under the HSalsa20 subkey with
    // nonce[16..24]: composition identity.
    let (key, nonce) = xs::generate(2008);
    let mut n8 = [0u8; 8];
    n8.copy_from_slice(&nonce[16..24]);
    assert_eq!(
        xs::keystream(&key, &nonce, 200),
        enigma::salsa::keystream(&xs::subkey(&key, &nonce), &n8, 0, 200)
    );
}

#[test]
fn secretbox_round_trip_and_tamper_controls() {
    for text in ["", "A", "HELLO SECRETBOX THIS MESSAGE USES A FRESH NONCE"] {
        let d = xs::demo(2008, text);
        assert!(d.opened_ok, "round-trip {text:?}");
        assert_eq!(d.sealed.boxed.len(), text.len() + 16);
        assert!(d.tamper_ct_rejected);
        assert!(d.tamper_tag_rejected);
        assert!(d.wrong_key_rejected);
        assert!(d.wrong_nonce_rejected);
    }
    // Short boxed input rejects, never panics.
    let (key, nonce) = xs::generate(1);
    assert!(xs::open(&key, &nonce, &[0u8; 15]).is_none());
    assert!(xs::open(&key, &nonce, &[]).is_none());
    // Empty plaintext seals to a bare tag and opens.
    let sealed = xs::seal(&key, &nonce, &[]);
    assert_eq!(sealed.boxed.len(), 16);
    assert_eq!(xs::open(&key, &nonce, &sealed.boxed), Some(Vec::new()));
}

#[test]
fn nonce_reuse_forgery_accepted() {
    let demo = xs::reuse_demo(2008);
    assert_eq!(demo.case.plain1.len(), 48);
    assert!(demo.case.plain2_recovery_exact);
    assert_eq!(demo.case.recovered_plain2, demo.case.plain2);
    assert_eq!(demo.recovery.degree, 3);
    assert_eq!(demo.assessment.survivors, 1);
    assert!(demo.assessment.r_matches);
    assert!(demo.assessment.s_matches);
    assert!(demo.assessment.forgery_accepted);
    assert_eq!(
        demo.assessment.forged_opened_plain.as_deref(),
        Some(demo.case.plain3_forged.as_slice())
    );
    // Fresh-nonce control: no survivor, no forgery, and
    // known-P1 recovery fails.
    assert!(!demo.control_case.plain2_recovery_exact);
    assert_eq!(demo.control_assessment.survivors, 0);
    assert!(!demo.control_assessment.forgery_accepted);
}

#[test]
fn chunked_root_hex_assessment_matches_full() {
    // UI path: per-delta chunks, root hexes transported,
    // assessment in core must match the full recovery.
    let case = xs::reuse_case(2008, false);
    let mut hexes = Vec::new();
    let mut roots_found = 0;
    for delta in -4i32..=4 {
        let dr = pp::recover_general_delta(&case.cipher1, &case.tag1, &case.cipher2, &case.tag2, delta, 2008);
        roots_found += dr.candidates.len();
        for c in &dr.candidates {
            hexes.push(pp::fe_hex(&c.r));
        }
    }
    let full = pp::recover_general(&case.cipher1, &case.tag1, &case.cipher2, &case.tag2, 2008);
    assert_eq!(roots_found, full.roots_found);
    let a = xs::assess_root_hexes(&case, &hexes);
    assert_eq!(a.survivors, 1);
    assert!(a.r_matches && a.s_matches && a.forgery_accepted);
}

#[test]
fn birthday_bounds_core_computed() {
    let (p64, _) = xs::collision_prob(64, 32.0);
    let (p96, l96) = xs::collision_prob(96, 32.0);
    let (p192, l192) = xs::collision_prob(192, 32.0);
    // 2^32 random 64-bit nonces: collision likely.
    assert!(p64 > 0.38 && p64 < 0.40, "p64 {p64}");
    // 96-bit ~2^-33, 192-bit ~2^-129.
    assert!((p96.log2() + 33.0).abs() < 0.1, "p96 {p96:e}");
    assert!((p192.log2() + 129.0).abs() < 0.1, "p192 {p192:e}");
    assert!(l96 < -9.0 && l192 < -38.0);
    // Monotone in messages, antitone in nonce bits.
    assert!(xs::collision_prob(64, 48.0).0 > 0.999);
    assert!(xs::collision_prob(192, 48.0).0 < 1e-28);
    assert_eq!(xs::birthday_rows().len(), 9);
}

#[test]
fn hsalsa_avalanche_spot_check() {
    let st = xs::stats(2008);
    assert_eq!(st.avalanche_trials, 512);
    assert!(
        (st.hsalsa_key_mean_bits - 128.0).abs() < 8.0,
        "key {}",
        st.hsalsa_key_mean_bits
    );
    assert!(
        (st.hsalsa_input_mean_bits - 128.0).abs() < 8.0,
        "input {}",
        st.hsalsa_input_mean_bits
    );
    // Chunked partials compose exactly.
    let (a1, b1) = xs::hsalsa_avalanche_partial(2008, 0, 64);
    let (a2, b2) = xs::hsalsa_avalanche_partial(2008, 64, 64);
    let (a, b) = xs::hsalsa_avalanche_partial(2008, 0, 128);
    assert_eq!(a1 + a2, a);
    assert_eq!(b1 + b2, b);
}

#[test]
fn contrast_and_keyspace_rows() {
    let rows = xs::aead_contrast_rows();
    assert_eq!(rows.len(), 2);
    assert!(rows[0].nonce.contains("96-bit"));
    assert!(rows[1].nonce.contains("192-bit"));
    assert!(rows[1].poly_key_derivation.contains("offset 32"));
    assert_eq!(xs::xsalsa_keyspace_rows().len(), 4);
}
