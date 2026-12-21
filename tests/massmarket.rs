use enigma::massmarket as mm;

#[test]
fn a51_published_vector_exact() {
    let (stages, ab, ba) = mm::a51_test_vector();
    assert_eq!(
        stages,
        [
            [0x4030d, 0x1fa05c, 0x3668e1],
            [0x64a2, 0x2bc0e5, 0x72df8d],
            [0x1da4b, 0x2cb2f9, 0x8be5f]
        ]
    );
    assert_eq!(mm::hex_bytes(&ab), "534eaa582fe8151ab6e1855a728c00");
    assert_eq!(mm::hex_bytes(&ba), "24fd35a35d5fb6526d32f906df1ac0");
    for reg in 0..3 {
        assert!(mm::a51_primitive_verified(reg), "A5/1 register {reg}");
    }
}

#[test]
fn a51_round_trip_and_frame_sensitivity() {
    for seed in [1987u64, 7, 999] {
        let d = mm::a51_demo(seed, "HELLO GSM THIS CALL IS ENCRYPTED WITH A51 AND MORE TEXT FOLLOWS HERE");
        let (back, _) = mm::a51_crypt(&d.key, d.frame, &d.cipher);
        assert_eq!(back, d.plain);
        // Next frame number gives unrelated keystream.
        let (_, _, a) = mm::a51_frame_keystream(&d.key, d.frame);
        let (_, _, b) = mm::a51_frame_keystream(&d.key, d.frame.wrapping_add(1));
        let matches = a.iter().zip(b.iter()).filter(|(x, y)| x == y).count();
        assert!(matches > 70 && matches < 160, "frame sensitivity {matches}/228");
    }
}

#[test]
fn a51_clocking_and_lc() {
    let st = mm::a51_stats(1987, 200_000);
    assert!(st.clock_rates.iter().all(|r| (r - 0.75).abs() < 0.01));
    assert!((st.all_three_rate - 0.25).abs() < 0.01);
    assert!((st.weight - 0.5).abs() < 0.01);
    assert!((st.lc[4].1 as f64 - 4000.0).abs() < 400.0);
    assert!(st.wrong_key_match_pct > 35.0 && st.wrong_key_match_pct < 65.0);
}

#[test]
fn a51_component_r3_block() {
    let (key, frame) = mm::a51_generate(1987);
    let base = mm::A51::setup(&key, frame);
    let block = 1u32 << 20;
    let lo = base.regs[2] & !(block - 1);
    let comp = mm::a51_guess_r3_chunk(1987, lo, lo + block, 114);
    assert!(comp.exact);
    assert_eq!(comp.survivors, vec![base.regs[2]]);
    // Full search: survivors include truth, all equivalent.
    let full = mm::a51_guess_r3_chunk(1987, 0, 1 << 23, 228);
    assert!(full.survivors.contains(&base.regs[2]));
    assert!(full.survivors.len() <= 4);
    assert!(full.equivalent);
    // Wrong R1/R2 scope control: no survivor expected in
    // a small block when the given registers are wrong.
    let wrong = mm::a51_guess_r3_chunk(1988, lo, lo + 4096, 114);
    assert!(!wrong.exact || wrong.survivors.len() <= 1);
}

#[test]
fn a51_tmto_demo() {
    let r = mm::a51_tmto(1987, 15);
    assert_eq!(r.table_entries, 32768);
    assert!(r.hit_exact);
    assert!(r.miss_outside);
    assert!(r.distinct_fingerprints <= r.table_entries);
}

#[test]
fn e0_spec_sample_set4_exact() {
    let (trace, ks) = mm::e0_test_vector();
    assert_eq!(trace.after39, [0x147b3e1, 0x6109b044, 0x1e30c970c, 0x7a520bcac6]);
    assert_eq!(trace.after139, [0x9b37d4, 0x4d2cfed2, 0x3bed35bb, 0x11b19bbe56]);
    assert_eq!(trace.after239, [0x1b3799e, 0x31fea756, 0x1d874e6a8, 0x22dd6dd940]);
    assert_eq!(trace.held, (3, 0));
    assert_eq!(mm::hex_bytes(&trace.z_octets), "3fb167d22fa61fb9e6844307d81ee7c3");
    assert_eq!(trace.loaded, [0xe62f3f, 0x6c84a6b1, 0x11e431f67, 0x61e707b9d2]);
    assert_eq!(mm::hex_bytes(&ks), "94996fe0bf0774253339d8a1c0a52994");
    for reg in 0..4 {
        assert!(mm::e0_primitive_verified(reg), "E0 register {reg}");
    }
    assert!(mm::e0_register_period() > (1u128 << 100));
}

#[test]
fn e0_session_key_examples() {
    let k_enc: u128 = 0xa2b230a493f281bb61a85b82a9d4a30e;
    assert_eq!(mm::e0_remainder(k_enc, 1), 0x9f);
    assert_eq!(
        mm::e0_session_key(k_enc, 1),
        0x7aa16f3959836ba322049a7b87f1d8a5u128
    );
    assert_eq!(mm::e0_session_key(k_enc, 16), k_enc);
    // Shorter effective length = fewer possible sessions.
    assert_eq!(mm::e0_session_from_remainder(0x9f, 1), mm::e0_session_key(k_enc, 1));
}

#[test]
fn e0_round_trip() {
    for eff_len in [1usize, 2, 16] {
        let d = mm::e0_demo(1998, eff_len, "Bluetooth E0 demo packet payload");
        let back: Vec<u8> = d
            .cipher
            .iter()
            .zip(d.keystream.iter())
            .map(|(c, k)| c ^ k)
            .collect();
        assert_eq!(back, d.plain);
    }
}

#[test]
fn e0_bias_and_lc() {
    let st = mm::e0_stats(1998, 200_000);
    assert!(st.agree.iter().all(|a| (a - 0.5).abs() < 0.01));
    assert!((st.xor_agree - 0.5).abs() < 0.01);
    assert!((st.weight - 0.5).abs() < 0.01);
    assert!((st.lc[4].1 as f64 - 4000.0).abs() < 400.0);
    let csum: f64 = st.c_dist.iter().sum();
    assert!((csum - 1.0).abs() < 1e-9);
}

#[test]
fn e0_knob_enumeration() {
    let k1 = mm::e0_knob_chunk(1998, 1, 0, 256);
    assert!(k1.exact);
    assert_eq!(k1.candidates, 256);
    let (k_enc, _, _) = mm::e0_generate(1998);
    let true_rem2 = mm::e0_remainder(k_enc, 2);
    let lo = true_rem2 & !2047u128;
    let k2 = mm::e0_knob_chunk(1998, 2, lo, lo + 2048);
    assert!(k2.exact);
}

#[test]
fn e0_component_r1_block() {
    let (k_enc, addr, clk) = mm::e0_generate(1998);
    let (base, _) = mm::e0_init(
        &mm::u128_to_bytes(mm::e0_session_key(k_enc, 16)),
        &addr,
        clk,
    );
    let block = 1u64 << 21;
    let lo = base.regs[0] & !(block - 1);
    let comp = mm::e0_guess_r1_chunk(1998, lo, lo + block, 64);
    assert!(comp.exact);
    assert_eq!(comp.survivors, vec![base.regs[0]]);
}

#[test]
fn massmarket_keyspace_arithmetic() {
    let rows = mm::massmarket_keyspace_rows();
    assert!((rows[0].log10 - 64.0 * std::f64::consts::LOG10_2).abs() < 0.01);
    assert!((rows[3].log10 - 8.0 * std::f64::consts::LOG10_2).abs() < 0.01);
    let contrast = mm::massmarket_contrast_rows();
    assert_eq!(contrast.len(), 4);
}
