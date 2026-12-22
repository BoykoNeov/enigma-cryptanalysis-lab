use enigma::poly1305 as p;

#[test]
fn rfc8439_poly1305_vector_exact() {
    let (key, tag) = p::rfc_poly_vector();
    assert_eq!(p::hex(&tag), p::RFC_POLY_TAG_HEX);
    let (r, s) = p::split_key(&key);
    assert_eq!(p::fe_hex(&r), p::RFC_POLY_R_HEX);
    assert_eq!(p::hex(&s), p::RFC_POLY_S_HEX);
    assert!(p::verify(&key, p::RFC_POLY_MSG.as_bytes(), &tag));
}

#[test]
fn rfc8439_aead_vector_exact() {
    let sealed = p::rfc_aead_vector();
    assert_eq!(p::hex(&sealed.one_time_key), p::RFC_AEAD_OTK_HEX);
    assert_eq!(sealed.ciphertext.len(), 114);
    assert_eq!(
        p::hex(&sealed.ciphertext),
        p::RFC_AEAD_CIPHER_HEX.replace('\n', "")
    );
    assert_eq!(p::hex(&sealed.tag), p::RFC_AEAD_TAG_HEX);
    // MAC input: AAD 12 + pad 4 + ct 114 + pad 14 + 16 lengths.
    assert_eq!(sealed.mac_input.len(), 160);
}

#[test]
fn field_arithmetic_identities() {
    let x = p::fe_from_u64(123_456_789);
    let xi = p::inv_mod(&x).unwrap();
    assert_eq!(p::mul_mod(&x, &xi), p::ONE);
    let sq = p::mul_mod(&x, &x);
    let root = p::sqrt_mod(&sq).unwrap();
    assert!(root == x || root == p::neg_mod(&x));
    // 2^130 = 5 (mod p): block encoding of 16 zero bytes
    // is 2^128; times 4 is 2^130, i.e. 5.
    let two128 = p::fe_from_block(&[0u8; 16]);
    assert_eq!(p::mul_mod(&two128, &p::fe_from_u64(4)), p::fe_from_u64(5));
    assert_eq!(p::inv_mod(&p::ZERO), None);
    // Non-residue check: sqrt either fails or squares back.
    let a = p::fe_from_u64(2);
    if let Some(r) = p::sqrt_mod(&a) {
        assert_eq!(p::mul_mod(&r, &r), a);
    }
}

#[test]
fn clamp_accounting() {
    assert_eq!(p::clamp_bits_cleared(), 22);
    assert_eq!(p::r_entropy_bits(), 106);
    let (key, _) = p::generate(2005);
    let (r, _) = p::split_key(&key);
    assert!(p::is_clamped(&r));
    // r < 2^124: top byte below 16.
    assert!(p::fe_low16(&r)[15] < 16);
    // Unclamped value is rejected by the filter.
    let mut raw = [0xffu8; 16];
    raw[15] = 0x1f;
    assert!(!p::is_clamped(&p::fe_from_bytes16(&raw)));
}

#[test]
fn aead_round_trip_and_tamper_reject() {
    let d = p::demo(2005, "HELLO AEAD THIS MESSAGE USES A FRESH NONCE");
    assert!(d.opened_ok);
    assert!(d.tamper_ct_rejected);
    assert!(d.tamper_tag_rejected);
    assert!(d.tamper_aad_rejected);
    assert!(d.wrong_key_rejected);
    assert!(d.wrong_nonce_rejected);
    // Empty plaintext / empty AAD edge.
    let (key, nonce) = p::generate(7);
    let sealed = p::aead_seal(&key, &nonce, b"", b"");
    assert_eq!(
        p::aead_open(&key, &nonce, b"", &sealed.ciphertext, &sealed.tag),
        Some(Vec::new())
    );
    // Long message, multi-block.
    let msg = vec![b'x'; 1000];
    let sealed = p::aead_seal(&key, &nonce, b"aad", &msg);
    assert_eq!(
        p::aead_open(&key, &nonce, b"aad", &sealed.ciphertext, &sealed.tag),
        Some(msg)
    );
}

#[test]
fn one_time_key_reuse_recovers_r_and_forges() {
    let ru = p::reuse_demo(2005);
    assert_eq!(ru.msg1.len(), 32);
    assert_eq!(ru.msg2.len(), 32);
    assert!(ru.recovery.roots_found >= 2);
    assert_eq!(ru.survivors, 1, "survivors {}", ru.survivors);
    assert!(ru.recovered_r_matches);
    assert_eq!(ru.forged_tag3, Some(ru.true_tag3));
    assert!(ru.forgery_accepted);
    assert!(!ru.control_forgery_accepted);
    // Different seed, same exact recovery.
    let ru2 = p::reuse_demo(42);
    assert_eq!(ru2.survivors, 1);
    assert!(ru2.recovered_r_matches);
    assert!(ru2.forgery_accepted);
}

#[test]
fn aead_nonce_reuse_compound_break() {
    let ae = p::aead_reuse_demo(2005);
    assert!(ae.plain2_recovery_exact);
    assert_eq!(ae.recovered_plain2, ae.plain2);
    assert_eq!(ae.survivors, 1, "survivors {}", ae.survivors);
    assert!(ae.recovered_r_matches);
    assert!(ae.forgery_accepted);
    assert_eq!(
        ae.forged_opened_plain.as_deref(),
        Some(ae.plain3_forged.as_slice())
    );
    assert!(!ae.control_forgery_accepted);
}

#[test]
fn truncated_tag_guessing_rate() {
    let row = p::guess_row(2005, 65_536, 12);
    assert_eq!(row.trials, 65_536);
    assert!((row.expected - 16.0).abs() < 1e-9);
    // Poisson(16): generous band, seeded value asserted
    // in anchors.
    assert!(
        row.successes >= 4 && row.successes <= 36,
        "successes {}",
        row.successes
    );
    // Chunked partials compose exactly.
    let whole = p::guess_partial(2005, 0, 4096, 12);
    let a = p::guess_partial(2005, 0, 2048, 12);
    let b = p::guess_partial(2005, 2048, 2048, 12);
    assert_eq!(whole, a + b);
}

#[test]
fn forgery_bound_and_contrast_rows() {
    // 8*1/2^106 = 2^-103 for one block.
    assert!((p::forgery_bound_log2(16) + 103.0).abs() < 1e-9);
    // 114 bytes = 8 blocks: 8*8/2^106 = 2^-100.
    assert!((p::forgery_bound_log2(114) + 100.0).abs() < 1e-9);
    let rows = p::mac_contrast_rows();
    assert_eq!(rows.len(), 4);
    assert!(rows[1].name.contains("Poly1305"));
    assert!(rows[2].name.contains("AEAD"));
    let ks = p::poly_keyspace_rows();
    assert!((ks[0].log10 - 31.91).abs() < 0.01);
}
