use enigma::chacha as cc;
use enigma::salsa as ss;

#[test]
fn estream_and_crosschecked_vectors_exact() {
    let ev = ss::estream_vector();
    assert_eq!(ss::hex(&ev[..64]), ss::ESTREAM_BLOCK0_HEX.replace('\n', ""));
    assert_eq!(ss::hex(&ev[192..]), ss::ESTREAM_BLOCK3_HEX.replace('\n', ""));
    // Zero/sequential blocks cross-checked against
    // PyCryptodome's independent Salsa20.
    assert_eq!(ss::hex(&ss::zero_vector()), ss::ZERO_HEX.replace('\n', ""));
    assert_eq!(
        ss::hex(&ss::sequential_vector()),
        ss::SEQUENTIAL_HEX.replace('\n', "")
    );
    // Spec quarter-round worked example.
    assert_eq!(
        ss::quarterround_words([0, 0, 0, 1]),
        [0x0004_8044, 0x0000_0080, 0x0001_0000, 0x2010_0001]
    );
}

#[test]
fn round_trip_all_round_counts() {
    let (key, nonce) = ss::generate(2008);
    let msg = b"ROUND TRIP ACROSS REDUCED AND FULL ROUND COUNTS, WITH A SECOND BLOCK TOO!!";
    for rounds in 1..=20usize {
        let cipher = ss::crypt_rounds(&key, &nonce, 0, msg, rounds);
        assert_eq!(ss::crypt_rounds(&key, &nonce, 0, &cipher, rounds), msg.to_vec());
    }
    assert_eq!(
        ss::crypt(&key, &nonce, 0, msg),
        ss::crypt_rounds(&key, &nonce, 0, msg, 20)
    );
    assert_eq!(ss::block(&key, &nonce, 0), ss::block_rounds(&key, &nonce, 0, 20));
    // 64-bit counter carries into the high word.
    let ks = ss::keystream(&key, &nonce, u64::from(u32::MAX), 128);
    assert_eq!(&ks[64..], &ss::block(&key, &nonce, 1u64 << 32)[..]);
}

#[test]
fn counter_and_nonce_sensitivity() {
    let (key, nonce) = ss::generate(7);
    let base = ss::keystream(&key, &nonce, 0, 256);
    let mut nonce2 = nonce;
    nonce2[7] ^= 0x80;
    for alt in [
        ss::keystream(&key, &nonce2, 0, 256),
        ss::keystream(&key, &nonce, 1, 256),
    ] {
        let flipped: u32 = base
            .iter()
            .zip(alt.iter())
            .map(|(a, b)| (a ^ b).count_ones())
            .sum();
        assert!(flipped > 850 && flipped < 1200, "flipped {flipped}/2048");
    }
}

#[test]
fn avalanche_slower_than_chacha_same_trials() {
    let sav = ss::avalanche(2008, 256);
    let cav = cc::avalanche(2008, 256);
    // Identical trial material: ChaCha ahead at r1-r3.
    for r in 1..=3 {
        assert!(
            sav[r].mean_bits < cav[r].mean_bits,
            "r{r} salsa {} chacha {}",
            sav[r].mean_bits,
            cav[r].mean_bits
        );
    }
    assert!(sav[3].mean_bits < 250.0, "salsa r3 {}", sav[3].mean_bits);
    assert_eq!(cc::avalanche_saturation(&sav, 250.0), Some(4));
    assert_eq!(cc::avalanche_saturation(&cav, 250.0), Some(3));
    for r in [4usize, 8, 12, 20] {
        assert!((sav[r].mean_bits - 256.0).abs() < 16.0, "salsa r{r}");
        assert!((cav[r].mean_bits - 256.0).abs() < 16.0, "chacha r{r}");
    }
    // Chunked partial sums compose exactly.
    let whole = ss::avalanche_partial(2008, 0, 64);
    let a = ss::avalanche_partial(2008, 0, 32);
    let b = ss::avalanche_partial(2008, 32, 32);
    for r in 0..21 {
        assert_eq!(whole[r], a[r] + b[r], "round {r}");
    }
}

#[test]
fn bias_r3_salsa_near_deterministic_chacha_residual() {
    let sb = ss::bias_scan(2008, 8192, 8);
    let cb = cc::bias_scan(2008, 8192, 8);
    assert!(sb[0].max_bias > 0.49 && sb[1].max_bias > 0.49);
    // The headline: at round 3 Salsa still has a
    // near-deterministic output bit, ChaCha only a
    // residual bias; both die by round 4.
    assert!(sb[2].max_bias > 0.45, "salsa r3 {}", sb[2].max_bias);
    // Round 3 measures ~0.050 (0.049-0.053 over 12 seeds at 65,536
    // samples): exactly 3x the 8,192-sample floor, so 3x was a coin
    // toss. Alive = above 2x floor, the mirror of bias_death_round.
    assert!(
        cb[2].max_bias > 2.0 * cb[2].noise_floor && cb[2].max_bias < 0.15,
        "chacha r3 {}",
        cb[2].max_bias
    );
    assert!(sb[2].mean_abs_bias > 5.0 * cb[2].mean_abs_bias);
    assert_eq!(ss::bias_death_round(&sb), Some(4));
    assert_eq!(ss::bias_death_round(&cb), Some(4));
    for r in [3usize, 7] {
        assert!(sb[r].max_bias < 2.5 * sb[r].noise_floor, "salsa r{}", r + 1);
    }
    // Chunked counts compose exactly.
    let whole = ss::bias_partial(2008, 0, 512, 3);
    let a = ss::bias_partial(2008, 0, 256, 3);
    let b = ss::bias_partial(2008, 256, 256, 3);
    for i in 0..512 {
        assert_eq!(whole[i], a[i] + b[i], "bit {i}");
    }
}

#[test]
fn bm_and_correlation_fail() {
    let st = ss::stats(2008, 200_000);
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
    let ru = ss::reuse_demo(2008);
    assert!(ru.identity_exact);
    assert_eq!(ru.xor_cipher, ru.xor_plain);
    assert_eq!(ru.drag_best_offset, ru.crib_offset);
    assert_eq!(ru.drag_recovered, ru.drag_true_fragment);
    assert!(ru.drag_score > ru.drag_second_score);
    assert_eq!(ru.known_plain_recovery_pct, 100.0);
    assert!(ru.control_best_score < ru.drag_score);
    let ru2 = ss::reuse_demo(42);
    assert!(ru2.identity_exact);
    assert_eq!(ru2.drag_recovered, ru2.drag_true_fragment);
}

#[test]
fn comparison_headline_and_keyspace() {
    // Smaller spot check of the comparison assembly via
    // the same functions comparison() uses (full
    // comparison runs in anchors/CLI).
    let ks = ss::salsa_keyspace_rows();
    assert!((ks[0].log10 - 77.06).abs() < 0.01);
    assert!((ks[1].log10 - 19.27).abs() < 0.01);
    // Same seeded key as ChaCha, nonce is its prefix.
    let (skey, snonce) = ss::generate(2008);
    let (ckey, cnonce) = cc::generate(2008);
    assert_eq!(skey, ckey);
    assert_eq!(&snonce[..], &cnonce[..8]);
}
