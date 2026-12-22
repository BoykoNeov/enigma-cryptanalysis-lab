use enigma::poly1305 as pp;
use enigma::xchacha as xc;
use enigma::xsalsa as xs;

#[test]
fn draft_hchacha_vector_exact() {
    // draft-arciszewski-xchacha-03 section 2.2.1
    // (published; expired draft, not an RFC).
    assert_eq!(
        xc::hex(&xc::draft_hchacha_vector()),
        xc::DRAFT_HCHACHA_OUT_HEX
    );
}

#[test]
fn draft_aead_vector_exact() {
    // Draft Appendix A.1/A.3.1; cross-checked identical
    // against PyNaCl/libsodium
    // crypto_aead_xchacha20poly1305_ietf_encrypt
    // (ciphertext||tag), seeded demo too -- see
    // src/xchacha.rs. Cross-check is not a dependency.
    let sealed = xc::draft_aead_vector();
    assert_eq!(
        xc::hex(&sealed.ciphertext),
        xc::DRAFT_AEAD_CIPHER_HEX.replace('\n', "")
    );
    assert_eq!(xc::hex(&sealed.tag), xc::DRAFT_AEAD_TAG_HEX);
    assert_eq!(xc::hex(&sealed.poly_key), xc::DRAFT_AEAD_POLY_KEY_HEX);
    // ciphertext || tag framing (contrast secretbox).
    assert_eq!(&sealed.sealed[..sealed.ciphertext.len()], &sealed.ciphertext[..]);
    assert_eq!(&sealed.sealed[sealed.ciphertext.len()..], &sealed.tag[..]);
    // Opens back to the sunscreen plaintext.
    let key_v = pp::hex_to_bytes(xc::DRAFT_AEAD_KEY_HEX);
    let nonce_v = pp::hex_to_bytes(xc::DRAFT_AEAD_NONCE_HEX);
    let mut key = [0u8; 32];
    let mut nonce = [0u8; 24];
    key.copy_from_slice(&key_v);
    nonce.copy_from_slice(&nonce_v);
    assert_eq!(
        xc::open(
            &key,
            &nonce,
            &pp::hex_to_bytes(xc::DRAFT_AEAD_AAD_HEX),
            &sealed.ciphertext,
            &sealed.tag
        )
        .unwrap(),
        enigma::chacha::RFC_PLAIN.as_bytes()
    );
}

#[test]
fn draft_stream_vector_exact_and_composition() {
    // Draft Appendix A.2/A.3.2, counter 1, nonce last
    // byte 58; first 64 keystream bytes asserted.
    assert_eq!(
        xc::hex(&xc::draft_stream_keystream64()),
        xc::DRAFT_STREAM_KS64_HEX.replace('\n', "")
    );
    // XChaCha20 is ChaCha20 under the HChaCha20 subkey
    // with nonce 00000000||nonce[16..24]: composition
    // identity, and AEAD is RFC 8439 AEAD under the same.
    let (key, nonce) = xc::generate(2018);
    assert_eq!(
        xc::keystream(&key, &nonce, 1, 200),
        enigma::chacha::keystream(&xc::subkey(&key, &nonce), &xc::derived_nonce(&nonce), 1, 200)
    );
    let inner = pp::aead_seal(
        &xc::subkey(&key, &nonce),
        &xc::derived_nonce(&nonce),
        xc::DEMO_AAD,
        b"composition check",
    );
    let outer = xc::seal(&key, &nonce, xc::DEMO_AAD, b"composition check");
    assert_eq!(inner.ciphertext, outer.ciphertext);
    assert_eq!(inner.tag, outer.tag);
    assert_eq!(xc::derived_nonce(&nonce)[..4], [0, 0, 0, 0]);
    assert_eq!(&xc::derived_nonce(&nonce)[4..], &nonce[16..24]);
}

#[test]
fn aead_round_trip_and_tamper_controls() {
    for text in ["", "A", "HELLO XCHACHA THIS MESSAGE USES A FRESH NONCE"] {
        let d = xc::demo(2018, text);
        assert!(d.opened_ok, "round-trip {text:?}");
        assert_eq!(d.sealed.sealed.len(), text.len() + 16);
        assert!(d.tamper_ct_rejected);
        assert!(d.tamper_tag_rejected);
        assert!(d.tamper_aad_rejected);
        assert!(d.wrong_key_rejected);
        assert!(d.wrong_nonce_rejected);
    }
    // Empty plaintext seals to a bare tag and opens;
    // wrong AAD on it still rejects.
    let (key, nonce) = xc::generate(1);
    let sealed = xc::seal(&key, &nonce, xc::DEMO_AAD, &[]);
    assert_eq!(sealed.sealed.len(), 16);
    assert_eq!(
        xc::open(&key, &nonce, xc::DEMO_AAD, &sealed.ciphertext, &sealed.tag),
        Some(Vec::new())
    );
    assert!(xc::open(&key, &nonce, b"other aad", &sealed.ciphertext, &sealed.tag).is_none());
}

#[test]
fn nonce_reuse_forgery_accepted() {
    let demo = xc::reuse_demo(2018);
    assert_eq!(demo.case.plain1.len(), 48);
    assert_eq!(demo.case.mac1.len(), 80);
    assert_eq!(demo.recovery.degree, 4);
    assert!(demo.case.subkey_same && demo.case.derived_nonce_same && demo.case.poly_key_same);
    assert_eq!(demo.case.keystream_agreement, 1.0);
    assert!(demo.case.plain2_recovery_exact);
    assert_eq!(demo.case.recovered_plain2, demo.case.plain2);
    assert_eq!(demo.assessment.survivors, 1);
    assert!(demo.assessment.r_matches);
    assert!(demo.assessment.s_matches);
    assert!(demo.assessment.forgery_accepted);
    assert_eq!(
        demo.assessment.forged_opened_plain.as_deref(),
        Some(demo.case.plain3_forged.as_slice())
    );
    // Fresh-nonce control: no survivor, no forgery,
    // known-P1 recovery fails.
    assert!(!demo.control_case.plain2_recovery_exact);
    assert_eq!(demo.control_assessment.survivors, 0);
    assert!(!demo.control_assessment.forgery_accepted);
}

#[test]
fn partial_reuse_controls() {
    // Draft 2.1 claim measured: either half alone is
    // safe.
    let demo = xc::reuse_demo(2018);
    // Prefix only: same subkey, different derived nonce.
    assert!(demo.prefix_case.subkey_same);
    assert!(!demo.prefix_case.derived_nonce_same);
    assert!(!demo.prefix_case.poly_key_same);
    assert!((demo.prefix_case.keystream_agreement - 0.5).abs() < 0.1);
    assert!(!demo.prefix_case.plain2_recovery_exact);
    assert_eq!(demo.prefix_assessment.survivors, 0);
    assert!(!demo.prefix_assessment.forgery_accepted);
    // Tail only: different subkey, same derived nonce.
    assert!(!demo.tail_case.subkey_same);
    assert!(demo.tail_case.derived_nonce_same);
    assert!(!demo.tail_case.poly_key_same);
    assert!((demo.tail_case.keystream_agreement - 0.5).abs() < 0.1);
    assert!(!demo.tail_case.plain2_recovery_exact);
    assert_eq!(demo.tail_assessment.survivors, 0);
    assert!(!demo.tail_assessment.forgery_accepted);
}

#[test]
fn chunked_root_hex_assessment_matches_full() {
    // UI path: per-delta chunks on MAC inputs, root
    // hexes transported, assessment in core.
    let case = xc::reuse_case(2018, xc::ReuseKind::Full);
    let mut hexes = Vec::new();
    let mut roots_found = 0;
    for delta in -4i32..=4 {
        let dr = pp::recover_general_delta(&case.mac1, &case.tag1, &case.mac2, &case.tag2, delta, 2018);
        roots_found += dr.candidates.len();
        for c in &dr.candidates {
            hexes.push(pp::fe_hex(&c.r));
        }
    }
    let full = pp::recover_general(&case.mac1, &case.tag1, &case.mac2, &case.tag2, 2018);
    assert_eq!(roots_found, full.roots_found);
    let a = xc::assess_root_hexes(&case, &hexes);
    assert_eq!(a.survivors, 1);
    assert!(a.r_matches && a.s_matches && a.forgery_accepted);
}

#[test]
fn birthday_pair_identical() {
    // XSalsa20 and XChaCha20: both 192-bit, identical
    // collision probabilities, core-computed.
    let rows = xc::birthday_rows();
    assert_eq!(rows.len(), 12);
    for m in [20.0f64, 32.0, 48.0] {
        let p_xs = rows
            .iter()
            .find(|r| r.name.starts_with("XSalsa20") && r.messages_log2 == m)
            .unwrap()
            .prob;
        let p_xc = rows
            .iter()
            .find(|r| r.name.starts_with("XChaCha20") && r.messages_log2 == m)
            .unwrap()
            .prob;
        assert_eq!(p_xs, p_xc);
        assert_eq!(p_xc, xs::collision_prob(192, m).0);
    }
    let (p192, _) = xs::collision_prob(192, 32.0);
    assert!((p192.log2() + 129.0).abs() < 0.1, "p192 {p192:e}");
    let (p64, _) = xs::collision_prob(64, 32.0);
    assert!(p64 > 0.38 && p64 < 0.40);
}

#[test]
fn hchacha_avalanche_and_subkey_collision() {
    let st = xc::stats(2018);
    assert_eq!(st.avalanche_trials, 512);
    assert!(
        (st.hchacha_key_mean_bits - 128.0).abs() < 8.0,
        "key {}",
        st.hchacha_key_mean_bits
    );
    assert!(
        (st.hchacha_input_mean_bits - 128.0).abs() < 8.0,
        "input {}",
        st.hchacha_input_mean_bits
    );
    // Chunked partials compose exactly.
    let (a1, b1) = xc::hchacha_avalanche_partial(2018, 0, 64);
    let (a2, b2) = xc::hchacha_avalanche_partial(2018, 64, 64);
    let (a, b) = xc::hchacha_avalanche_partial(2018, 0, 128);
    assert_eq!(a1 + a2, a);
    assert_eq!(b1 + b2, b);
    // Scaled-down birthday: 24-bit prefix collision at
    // birthday scale, full subkeys differ, prefixes
    // really agree.
    let c = &st.collision;
    assert_eq!(c.prefix_bits, 24);
    assert!(c.full_subkeys_differ);
    assert_eq!(&c.subkey_a[..3], &c.subkey_b[..3]);
    assert_ne!(c.input_a, c.input_b);
    assert!(
        (c.trials as f64) < 20.0 * c.expected_trials,
        "trials {} expected {:.0}",
        c.trials,
        c.expected_trials
    );
}

#[test]
fn variant_and_keyspace_rows() {
    let rows = xc::variant_rows();
    assert_eq!(rows.len(), 4);
    assert!(rows[0].nonce.contains("64-bit"));
    assert!(rows[1].nonce.contains("96-bit"));
    assert!(rows[2].nonce.contains("192-bit"));
    assert!(rows[3].nonce.contains("192-bit"));
    assert!(rows[2].tag.contains("prepended"));
    assert!(rows[3].tag.contains("appended"));
    assert!(rows[3].name.contains("draft-arciszewski-xchacha-03"));
    assert_eq!(xc::xchacha_keyspace_rows().len(), 4);
    // v0.29.0 core-referenced diffusion constants.
    assert_eq!(xc::V029_SALSA_SATURATION_ROUND, 4);
    assert_eq!(xc::V029_CHACHA_SATURATION_ROUND, 3);
    assert!(xc::V029_SALSA_R3_BIAS > xc::V029_CHACHA_R3_BIAS);
}
