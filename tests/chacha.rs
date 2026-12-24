use enigma::chacha as cc;

#[test]
fn rfc8439_vectors_exact() {
    assert_eq!(
        cc::hex(&cc::rfc_block_vector()),
        cc::RFC_BLOCK_HEX.replace('\n', "")
    );
    assert_eq!(
        cc::hex(&cc::rfc_zero_vector()),
        cc::RFC_ZERO_HEX.replace('\n', "")
    );
    let cipher = cc::rfc_encryption_vector();
    assert_eq!(cipher.len(), 114);
    assert_eq!(cc::hex(&cipher), cc::RFC_CIPHER_HEX.replace('\n', ""));
}

#[test]
fn round_trip_all_round_counts() {
    let (key, nonce) = cc::generate(2008);
    let msg = b"ROUND TRIP ACROSS REDUCED AND FULL ROUND COUNTS, WITH A SECOND BLOCK TOO!!";
    for rounds in 1..=20usize {
        let cipher = cc::crypt_rounds(&key, &nonce, 1, msg, rounds);
        assert_eq!(cc::crypt_rounds(&key, &nonce, 1, &cipher, rounds), msg.to_vec());
    }
    // ChaCha20 is exactly the 20-round parameterisation.
    assert_eq!(
        cc::crypt(&key, &nonce, 1, msg),
        cc::crypt_rounds(&key, &nonce, 1, msg, 20)
    );
    assert_eq!(cc::block(&key, &nonce, 1), cc::block_rounds(&key, &nonce, 1, 20));
}

#[test]
fn counter_and_nonce_sensitivity() {
    let (key, nonce) = cc::generate(7);
    let base = cc::keystream(&key, &nonce, 1, 256);
    let mut nonce2 = nonce;
    nonce2[11] ^= 0x80;
    for alt in [
        cc::keystream(&key, &nonce2, 1, 256),
        cc::keystream(&key, &nonce, 2, 256),
    ] {
        let flipped: u32 = base
            .iter()
            .zip(alt.iter())
            .map(|(a, b)| (a ^ b).count_ones())
            .sum();
        // Ideal half of 2048 bits; generous band.
        assert!(flipped > 850 && flipped < 1200, "flipped {flipped}/2048");
    }
}

#[test]
fn avalanche_saturates_by_round_3() {
    let rows = cc::avalanche(2008, 256);
    assert!(rows[1].mean_bits < 80.0, "r1 {}", rows[1].mean_bits);
    assert!(
        rows[2].mean_bits > 120.0 && rows[2].mean_bits < 240.0,
        "r2 {}",
        rows[2].mean_bits
    );
    for r in [3usize, 4, 7, 12, 20] {
        assert!(
            (rows[r].mean_bits - 256.0).abs() < 16.0,
            "r{r} {}",
            rows[r].mean_bits
        );
    }
    let sat = cc::avalanche_saturation(&rows, 250.0).unwrap();
    assert!(sat <= 4, "saturation round {sat}");
    // Chunked partial sums compose exactly.
    let whole = cc::avalanche_partial(2008, 0, 64);
    let a = cc::avalanche_partial(2008, 0, 32);
    let b = cc::avalanche_partial(2008, 32, 32);
    for r in 0..21 {
        assert_eq!(whole[r], a[r] + b[r], "round {r}");
    }
}

#[test]
fn differential_bias_dies_after_round_3() {
    let rows = cc::bias_scan(2008, 8192, 8);
    assert!(rows[0].max_bias > 0.49, "r1 {}", rows[0].max_bias);
    assert!(rows[1].max_bias > 0.49, "r2 {}", rows[1].max_bias);
    // Round 3 measures ~0.050 (0.049-0.053 over 12 seeds at 65,536
    // samples): exactly 3x the 8,192-sample floor, so 3x was a coin
    // toss. Alive = above 2x floor, the mirror of bias_death_round.
    assert!(
        rows[2].max_bias > 2.0 * rows[2].noise_floor,
        "r3 {} floor {}",
        rows[2].max_bias,
        rows[2].noise_floor
    );
    for r in [3usize, 4, 6, 7] {
        assert!(
            rows[r].max_bias < 2.5 * rows[r].noise_floor,
            "round {} max bias {} floor {}",
            r + 1,
            rows[r].max_bias,
            rows[r].noise_floor
        );
    }
    // Chunked counts compose exactly.
    let whole = cc::bias_partial(2008, 0, 512, 3);
    let a = cc::bias_partial(2008, 0, 256, 3);
    let b = cc::bias_partial(2008, 256, 256, 3);
    for i in 0..512 {
        assert_eq!(whole[i], a[i] + b[i], "bit {i}");
    }
}

#[test]
fn bm_and_correlation_fail() {
    let st = cc::stats(2008, 200_000);
    assert!((st.weight - 0.5).abs() < 0.01);
    assert!(st.lag_max_bias < 0.01, "lag {}", st.lag_max_bias);
    assert!(
        (st.lc[4].1 as f64 - 4000.0).abs() < 400.0,
        "LC at 8000 = {}",
        st.lc[4].1
    );
    assert!(
        st.bm_predict_pct > 40.0 && st.bm_predict_pct < 60.0,
        "BM predict {}%",
        st.bm_predict_pct
    );
    assert!(st.io_max_bias < 0.03, "io bias {}", st.io_max_bias);
    assert!(st.wrong_key_match_pct > 35.0 && st.wrong_key_match_pct < 65.0);
}

#[test]
fn nonce_reuse_two_time_pad() {
    let ru = cc::reuse_demo(2008);
    assert!(ru.identity_exact);
    assert_eq!(ru.xor_cipher, ru.xor_plain);
    assert_eq!(ru.drag_best_offset, ru.crib_offset);
    assert_eq!(ru.drag_recovered, ru.drag_true_fragment);
    assert!(ru.drag_score > ru.drag_second_score);
    assert_eq!(ru.known_plain_recovery_pct, 100.0);
    assert!(ru.control_best_score < ru.drag_score);
    // Different seed, same identities.
    let ru2 = cc::reuse_demo(42);
    assert!(ru2.identity_exact);
    assert_eq!(ru2.drag_recovered, ru2.drag_true_fragment);
}

#[test]
fn crib_drag_negative_control() {
    // Random xor (no reused pad): drag must not produce
    // an all-readable fragment at the top score a true
    // depth gives (2 points per crib byte).
    let (key, nonce) = cc::generate(99);
    let junk = cc::keystream(&key, &nonce, 5, 200);
    let (_, frag, score, _) = cc::crib_drag(&junk, b"FIRST LIGHT");
    assert!(score < 2 * 11, "score {score} frag {frag:?}");
}

#[test]
fn contrast_and_keyspace_rows() {
    let rows = cc::modern_contrast_rows();
    assert_eq!(rows.len(), 3);
    assert!(rows[0].name.contains("Geffe"));
    assert!(rows[1].name.contains("A5/1"));
    assert!(rows[2].name.contains("ChaCha20"));
    let ks = cc::chacha_keyspace_rows();
    assert!((ks[0].log10 - 77.06).abs() < 0.01);
    assert!((ks[1].log10 - 28.90).abs() < 0.01);
}

#[test]
fn noise_max_quantile_above_per_bit_floor() {
    // Max of 512 pure-noise bits at 16,384 samples:
    // median ~3.2 sigma, 99% ~4.3 sigma (sigma 0.0039),
    // so the 3-sigma per-bit floor 0.0117 is exceeded by
    // noise alone about half the time (D174).
    let med = cc::noise_max_quantile(16_384, 512, 0.5);
    let q95 = cc::noise_max_quantile(16_384, 512, 0.95);
    let q99 = cc::noise_max_quantile(16_384, 512, 0.99);
    assert!((med - 0.0125).abs() < 0.0002, "{med}");
    assert!((q95 - 0.0152).abs() < 0.0002, "{q95}");
    assert!((q99 - 0.0167).abs() < 0.0002, "{q99}");
    assert!(med > 3.0 / (2.0 * 128.0) && med < q95 && q95 < q99);
    // One bit: the median of |Z| is 0.674 sigma.
    let one = cc::noise_max_quantile(16_384, 1, 0.5) * 256.0;
    assert!((one - 0.6745).abs() < 0.001, "{one}");
}
