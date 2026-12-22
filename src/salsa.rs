//! Salsa20 vs ChaCha20, measurement angle only (v0.29.0).
//!
//! DIVISION OF LABOUR (Boyko's overlap rule, 2026-12-21;
//! CRYPTOGRAPHER-OVERLAP.md): Boyko's Cryptographer repo
//! (github.com/BoykoNeov/Cryptographer) already develops
//! Salsa20/20 and ChaCha20 CONSTRUCTION as step-by-step
//! trace explorers. This lab must not develop the same
//! topics twice, so there is deliberately NO quarter-round
//! trace explorer here for either cipher. What this module
//! does is the lab's own angle, measured cryptanalysis:
//! the identical instruments already pointed at ChaCha20
//! in src/chacha.rs (avalanche vs rounds, reduced-round
//! differential bias, Berlekamp-Massey / correlation
//! failure, nonce-reuse crib dragging) pointed at Salsa20
//! with the same seeds, same trial keys, same flipped bits
//! and same sample sizes, so the quarter-round difference
//! Bernstein introduced in ChaCha is measured rather than
//! asserted. For how either cipher is built, see
//! Cryptographer; for what the lab's instruments do to
//! them, see here.
//!
//! Implementation: written for this lab from Bernstein,
//! "The Salsa20 core" / "Salsa20 specification" (2005,
//! cr.yp.to/snuffle/spec.pdf), the eSTREAM submission.
//! No code copied from Cryptographer (BNCL-1.0 vs this
//! MIT lab); Cryptographer credited and cross-linked.
//! State (4x4 words, little-endian): constants
//! "expand 32-byte k" on the diagonal (words 0, 5, 10,
//! 15), 256-bit key in words 1-4 and 11-14, 64-bit nonce
//! in words 6-7, 64-bit block counter in words 8-9.
//! Quarter-round (spec section 3):
//!   z1 = y1 ^ ((y0+y3) <<< 7),  z2 = y2 ^ ((z1+y0) <<< 9),
//!   z3 = y3 ^ ((z2+z1) <<< 13), z0 = y0 ^ ((z3+z2) <<< 18).
//! A double round is columnround then rowround (spec
//! sections 4-6); Salsa20/20 is ten double rounds, then
//! the initial state is added back (feed-forward) and
//! serialised little-endian: 64 keystream bytes per block.
//! Reduced-round SalsaR for R in 1..=20 uses the identical
//! construction with R rounds, odd R ending on a column
//! round -- the same counting convention as ChaChaR in
//! src/chacha.rs (even R = R/2 double rounds, so Salsa20/8
//! and Salsa20/12 keep their literature meanings).
//!
//! Test vectors: eSTREAM/ECRYPT verified test vectors,
//! Salsa20/20 256-bit set 1 vector 0 (key 80 00..00, IV
//! zero): first keystream block and bytes 192..255 (block
//! counter 3) exact. All-zero key/nonce block and a
//! sequential key/nonce block cross-checked against
//! PyCryptodome (independent implementation; installed
//! only for the cross-check, not a dependency) with
//! identical output. The spec's quarter-round worked
//! example quarterround(0,0,0,1) is also asserted.
//!
//! Fair-comparison protocol (the point of the module):
//! every instrument reuses ChaCha's seeded trial material
//! verbatim -- same seed (2008), same random key, same
//! flipped key bit per avalanche trial, same random
//! key/nonce per bias sample with nonce bit 0 flipped,
//! 512 avalanche trials, 16,384 bias samples per round,
//! noise floor 3/(2 sqrt(samples)) as in chacha.rs. The
//! only adaptation is forced by the ciphers themselves:
//! Salsa20's nonce is 64-bit where ChaCha20's (RFC 8439)
//! is 96-bit, so Salsa20 takes the first 8 bytes of the
//! same seeded 12-byte nonce. Saturation round is defined
//! exactly as for ChaCha (first round whose mean flipped
//! output bits reach 250 of 512); bias death round is the
//! first round whose max single-bit bias falls below
//! twice the sampling noise floor. Scope, stated plainly:
//! one input difference, single output bits, no parity
//! combinations -- the published differential literature
//! (Aumasson-Fischer-Khazaei-Meier-Rechberger 2008,
//! Salsa20/7 and Salsa20/8 key recovery; Dey-Garai-Maitra
//! 2023, ChaCha7 differential-linear) uses chosen
//! differences, neutral bits / linear approximations and
//! enormous data. That is cited, not claimed, and nothing
//! here touches Salsa20/20 or ChaCha20 as deployed: both
//! keep large round margins beyond anything measured or
//! published against reduced-round variants.

use crate::chacha::{self as cc, AvalancheRow, BiasRow, Reuse, Stats};
use crate::electronic::{berlekamp_massey, bm_predict, lc_profile};
use crate::machine::Rng;
use crate::massmarket::hex_bytes;
use crate::origins::KeyspaceRow;

pub const CONSTANTS: [u32; 4] = [0x6170_7865, 0x3320_646e, 0x7962_2d32, 0x6b20_6574];
/// Salsa20's year; the comparison itself runs at ChaCha's
/// seed 2008 so the trial material is identical.
pub const DEFAULT_SEED: u64 = 2005;
pub const COMPARE_SEED: u64 = cc::DEFAULT_SEED;

fn load32(b: &[u8]) -> u32 {
    u32::from_le_bytes([b[0], b[1], b[2], b[3]])
}

/// Initial state: constants on the diagonal, key words
/// 1-4/11-14, nonce words 6-7, counter words 8-9
/// (Salsa20 specification section 8). Displayed in the UI
/// only as the four labelled rows; the round-by-round
/// trace is Cryptographer's, deliberately not reproduced.
pub fn initial_state(key: &[u8; 32], nonce: &[u8; 8], counter: u64) -> [u32; 16] {
    let mut s = [0u32; 16];
    s[0] = CONSTANTS[0];
    s[5] = CONSTANTS[1];
    s[10] = CONSTANTS[2];
    s[15] = CONSTANTS[3];
    for i in 0..4 {
        s[1 + i] = load32(&key[4 * i..4 * i + 4]);
        s[11 + i] = load32(&key[16 + 4 * i..16 + 4 * i + 4]);
    }
    s[6] = load32(&nonce[0..4]);
    s[7] = load32(&nonce[4..8]);
    s[8] = counter as u32;
    s[9] = (counter >> 32) as u32;
    s
}

/// Spec quarter-round on four words (section 3).
pub fn quarterround_words(y: [u32; 4]) -> [u32; 4] {
    let z1 = y[1] ^ y[0].wrapping_add(y[3]).rotate_left(7);
    let z2 = y[2] ^ z1.wrapping_add(y[0]).rotate_left(9);
    let z3 = y[3] ^ z2.wrapping_add(z1).rotate_left(13);
    let z0 = y[0] ^ z3.wrapping_add(z2).rotate_left(18);
    [z0, z1, z2, z3]
}

fn quarter_round(s: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    let z = quarterround_words([s[a], s[b], s[c], s[d]]);
    s[a] = z[0];
    s[b] = z[1];
    s[c] = z[2];
    s[d] = z[3];
}

/// One Salsa round: column round on even rounds, row
/// round on odd rounds (0-based), spec sections 4-6
/// ordering. Two rounds = one double round.
fn round(s: &mut [u32; 16], r: usize) {
    if r % 2 == 0 {
        // columnround
        quarter_round(s, 0, 4, 8, 12);
        quarter_round(s, 5, 9, 13, 1);
        quarter_round(s, 10, 14, 2, 6);
        quarter_round(s, 15, 3, 7, 11);
    } else {
        // rowround
        quarter_round(s, 0, 1, 2, 3);
        quarter_round(s, 5, 6, 7, 4);
        quarter_round(s, 10, 11, 8, 9);
        quarter_round(s, 15, 12, 13, 14);
    }
}

/// The 20-round Salsa core WITHOUT feed-forward,
/// exposed for HSalsa20 (src/xsalsa.rs), which runs the
/// same rounds on a differently laid-out state and
/// outputs selected words with no addition. This is the
/// one shared round implementation; HSalsa20 must not
/// grow a second copy that could drift.
pub fn core_rounds(mut state: [u32; 16], rounds: usize) -> [u32; 16] {
    for r in 0..rounds {
        round(&mut state, r);
    }
    state
}

/// Block function with a round parameter: `rounds`
/// rounds (1..=20 in the lab; 0 is the feed-forward
/// alone, kept as the avalanche baseline), then add the
/// initial state and serialise little-endian.
pub fn block_rounds(key: &[u8; 32], nonce: &[u8; 8], counter: u64, rounds: usize) -> [u8; 64] {
    let init = initial_state(key, nonce, counter);
    let mut s = init;
    for r in 0..rounds {
        round(&mut s, r);
    }
    let mut out = [0u8; 64];
    for i in 0..16 {
        out[4 * i..4 * i + 4].copy_from_slice(&s[i].wrapping_add(init[i]).to_le_bytes());
    }
    out
}

/// Salsa20/20 block function.
pub fn block(key: &[u8; 32], nonce: &[u8; 8], counter: u64) -> [u8; 64] {
    block_rounds(key, nonce, counter, 20)
}

/// Keystream of `len` bytes from `counter` upward
/// (64-bit counter, spec section 9).
pub fn keystream_rounds(
    key: &[u8; 32],
    nonce: &[u8; 8],
    counter: u64,
    len: usize,
    rounds: usize,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(len);
    let mut c = counter;
    while out.len() < len {
        out.extend_from_slice(&block_rounds(key, nonce, c, rounds));
        c = c.wrapping_add(1);
    }
    out.truncate(len);
    out
}

pub fn keystream(key: &[u8; 32], nonce: &[u8; 8], counter: u64, len: usize) -> Vec<u8> {
    keystream_rounds(key, nonce, counter, len, 20)
}

/// Encrypt = decrypt: XOR with the keystream.
pub fn crypt_rounds(
    key: &[u8; 32],
    nonce: &[u8; 8],
    counter: u64,
    data: &[u8],
    rounds: usize,
) -> Vec<u8> {
    let ks = keystream_rounds(key, nonce, counter, data.len(), rounds);
    data.iter().zip(ks.iter()).map(|(a, b)| a ^ b).collect()
}

pub fn crypt(key: &[u8; 32], nonce: &[u8; 8], counter: u64, data: &[u8]) -> Vec<u8> {
    crypt_rounds(key, nonce, counter, data, 20)
}

// ------------------------------------------------------------ test vectors

/// eSTREAM/ECRYPT verified test vectors, Salsa20/20
/// 256-bit set 1 vector 0: key 80 00..00, IV (nonce)
/// zero. Returns keystream bytes 0..256, so block 0 and
/// the counter-3 block (bytes 192..255) are both pinned.
pub fn estream_vector() -> Vec<u8> {
    let mut key = [0u8; 32];
    key[0] = 0x80;
    keystream(&key, &[0u8; 8], 0, 256)
}

pub const ESTREAM_BLOCK0_HEX: &str = "e3be8fdd8beca2e3ea8ef9475b29a6e7003951e1097a5c38d23b7a5fad9f6844\
b22c97559e2723c7cbbd3fe4fc8d9a0744652a83e72a9c461876af4d7ef1a117";

pub const ESTREAM_BLOCK3_HEX: &str = "57be81f47b17d9ae7c4ff15429a73e10acf250ed3a90a93c711308a74c6216a9\
ed84cd126da7f28e8abf8bb63517e1ca98e712f4fb2e1a6aed9fdc73291faa17";

/// All-zero key/nonce/counter block. Cross-checked
/// against PyCryptodome's Salsa20 (independent
/// implementation) with identical output; not claimed
/// as a published vector.
pub fn zero_vector() -> [u8; 64] {
    block(&[0u8; 32], &[0u8; 8], 0)
}

pub const ZERO_HEX: &str = "9a97f65b9b4c721b960a672145fca8d4e32e67f9111ea979ce9c4826806aeee6\
3de9c0da2bd7f91ebcb2639bf989c6251b29bf38d39a9bdce7c55f4b2ac12a39";

/// Sequential key 00..1f, nonce 00..07, counter 0.
/// Cross-checked against PyCryptodome identically.
pub fn sequential_vector() -> [u8; 64] {
    let mut key = [0u8; 32];
    let mut nonce = [0u8; 8];
    for (i, k) in key.iter_mut().enumerate() {
        *k = i as u8;
    }
    for (i, n) in nonce.iter_mut().enumerate() {
        *n = i as u8;
    }
    block(&key, &nonce, 0)
}

pub const SEQUENTIAL_HEX: &str = "2ead0f5f185729ced672b3a928e454f72fdb44a87b9cd8d219e4ec14aef9c6b\
c77bf057f5659d7753848f8d3fe769ca5fdd8057d46326990e5f136e2fcb7bb7c";

// ------------------------------------------------------------ seeded demo

/// Seeded key+nonce: the same key ChaCha's demo derives
/// from the seed, nonce = first 8 bytes of ChaCha's
/// 12-byte nonce, so demos and instruments share trial
/// material across the two ciphers.
pub fn generate(seed: u64) -> ([u8; 32], [u8; 8]) {
    let (key, nonce12) = cc::generate(seed);
    let mut nonce = [0u8; 8];
    nonce.copy_from_slice(&nonce12[..8]);
    (key, nonce)
}

pub struct Demo {
    pub key: [u8; 32],
    pub nonce: [u8; 8],
    pub counter: u64,
    pub rounds: usize,
    pub plain: Vec<u8>,
    pub cipher: Vec<u8>,
    pub keystream: Vec<u8>,
    pub state: [u32; 16],
}

pub fn demo(seed: u64, text: &str, rounds: usize) -> Demo {
    let (key, nonce) = generate(seed);
    let counter = 0;
    let plain = text.as_bytes().to_vec();
    let ks = keystream_rounds(&key, &nonce, counter, plain.len(), rounds);
    let cipher: Vec<u8> = plain.iter().zip(ks.iter()).map(|(a, b)| a ^ b).collect();
    Demo {
        key,
        nonce,
        counter,
        rounds,
        plain,
        cipher,
        keystream: ks,
        state: initial_state(&key, &nonce, counter),
    }
}

// ------------------------------------------------------------ avalanche
// Identical trial material to chacha.rs: the per-trial
// RNG stream, key, nonce bytes and flipped key bit are
// generated exactly as ChaCha's avalanche_trial does;
// Salsa20 uses the first 8 nonce bytes.

fn avalanche_trial(seed: u64, trial: usize) -> ([u8; 32], [u8; 8], usize) {
    let mut rng = Rng::new(
        seed ^ 0x4156_414c_414e_4345 ^ (trial as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15),
    );
    let mut key = [0u8; 32];
    let mut nonce12 = [0u8; 12];
    for b in key.iter_mut().chain(nonce12.iter_mut()) {
        *b = rng.next() as u8;
    }
    let bit = rng.below(256);
    let mut nonce = [0u8; 8];
    nonce.copy_from_slice(&nonce12[..8]);
    (key, nonce, bit)
}

/// Sum of flipped output bits over trials
/// `start..start+trials`, for rounds 0..=20. Flips one
/// random KEY bit per trial (same bit as ChaCha's trial).
pub fn avalanche_partial(seed: u64, start: usize, trials: usize) -> [u64; 21] {
    let mut sums = [0u64; 21];
    for t in start..start + trials {
        let (key, nonce, bit) = avalanche_trial(seed, t);
        let mut key2 = key;
        key2[bit / 8] ^= 1 << (bit % 8);
        for (r, sum) in sums.iter_mut().enumerate() {
            let a = block_rounds(&key, &nonce, 0, r);
            let b = block_rounds(&key2, &nonce, 0, r);
            *sum += a
                .iter()
                .zip(b.iter())
                .map(|(x, y)| (x ^ y).count_ones() as u64)
                .sum::<u64>();
        }
    }
    sums
}

pub fn avalanche(seed: u64, trials: usize) -> Vec<AvalancheRow> {
    let sums = avalanche_partial(seed, 0, trials);
    sums.iter()
        .enumerate()
        .map(|(r, &s)| AvalancheRow {
            rounds: r,
            mean_bits: s as f64 / trials as f64,
        })
        .collect()
}

// ------------------------------------------------- differential bias scan
// Identical samples to chacha.rs: same RNG stream, same
// random key, nonce = first 8 bytes of ChaCha's 12, flip
// nonce bit 0, count unchanged output bits.

pub fn bias_partial(seed: u64, start: usize, samples: usize, rounds: usize) -> Vec<u32> {
    let mut counts = vec![0u32; 512];
    for t in start..start + samples {
        let mut rng = Rng::new(
            seed ^ 0x4249_4153_5343_414e ^ (t as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15),
        );
        let mut key = [0u8; 32];
        let mut nonce12 = [0u8; 12];
        for b in key.iter_mut().chain(nonce12.iter_mut()) {
            *b = rng.next() as u8;
        }
        let mut nonce = [0u8; 8];
        nonce.copy_from_slice(&nonce12[..8]);
        let a = block_rounds(&key, &nonce, 0, rounds);
        nonce[0] ^= 1;
        let b = block_rounds(&key, &nonce, 0, rounds);
        for i in 0..512 {
            let ba = (a[i / 8] >> (i % 8)) & 1;
            let bb = (b[i / 8] >> (i % 8)) & 1;
            if ba == bb {
                counts[i] += 1;
            }
        }
    }
    counts
}

pub fn bias_scan(seed: u64, samples: usize, max_rounds: usize) -> Vec<BiasRow> {
    (1..=max_rounds)
        .map(|r| cc::bias_row(r, samples, &bias_partial(seed, 0, samples, r)))
        .collect()
}

/// First round whose max bias is below twice the noise
/// floor (the lab's bias-death definition, applied to
/// both ciphers identically).
pub fn bias_death_round(rows: &[BiasRow]) -> Option<usize> {
    rows.iter()
        .find(|r| r.max_bias < 2.0 * r.noise_floor)
        .map(|r| r.rounds)
}

// ------------------------------------------- BM / correlation failure

fn keystream_bits(key: &[u8; 32], nonce: &[u8; 8], nbits: usize) -> Vec<u8> {
    let bytes = keystream(key, nonce, 0, nbits.div_ceil(8));
    (0..nbits)
        .map(|i| (bytes[i / 8] >> (i % 8)) & 1)
        .collect()
}

/// Same statistics, same budgets, same seeded key as
/// chacha::stats (nonce truncated to 8 bytes).
pub fn stats(seed: u64, nbits: usize) -> Stats {
    let (key, nonce) = generate(seed);
    let bits = keystream_bits(&key, &nonce, nbits);
    let weight = bits.iter().map(|&b| b as f64).sum::<f64>() / nbits as f64;
    let agree_lag = |k: usize| -> f64 {
        let n = nbits - k;
        bits[..n]
            .iter()
            .zip(bits[k..].iter())
            .filter(|(a, b)| a == b)
            .count() as f64
            / n as f64
    };
    let delta_agree = agree_lag(1);
    let lag_max_bias = (1..=8)
        .map(|k| (agree_lag(k) - 0.5).abs())
        .fold(0.0f64, f64::max);
    let lc = lc_profile(&bits[..8000.min(nbits)], &[500, 1000, 2000, 4000, 8000]);
    let train = 2200usize;
    let predict = 1000usize;
    let (bm_lc, poly) = berlekamp_massey(&bits[..train]);
    let predicted = bm_predict(&poly, &bits[..train], predict);
    let bm_predict_pct = 100.0
        * predicted
            .iter()
            .zip(bits[train..train + predict].iter())
            .filter(|(a, b)| a == b)
            .count() as f64
            / predict as f64;
    let mut key2 = key;
    key2[0] ^= 1;
    let bits2 = keystream_bits(&key2, &nonce, 10_000);
    let wrong_key_match_pct = 100.0
        * bits[..10_000]
            .iter()
            .zip(bits2.iter())
            .filter(|(a, b)| a == b)
            .count() as f64
            / 10_000.0;
    let io_samples = 8192usize;
    let mut io_counts = [0u32; 256];
    for t in 0..io_samples {
        let mut rng = Rng::new(
            seed ^ 0x494f_434f_5252_454c ^ (t as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15),
        );
        let mut k = [0u8; 32];
        let mut n12 = [0u8; 12];
        for b in k.iter_mut().chain(n12.iter_mut()) {
            *b = rng.next() as u8;
        }
        let mut n = [0u8; 8];
        n.copy_from_slice(&n12[..8]);
        let out_bit = block(&k, &n, 0)[0] & 1;
        for i in 0..256 {
            if ((k[i / 8] >> (i % 8)) & 1) == out_bit {
                io_counts[i] += 1;
            }
        }
    }
    let io_max_bias = io_counts
        .iter()
        .map(|&c| (c as f64 / io_samples as f64 - 0.5).abs())
        .fold(0.0f64, f64::max);
    Stats {
        nbits,
        weight,
        delta_agree,
        lag_max_bias,
        lc,
        bm_train_bits: train,
        bm_lc,
        bm_predict_bits: predict,
        bm_predict_pct,
        wrong_key_match_pct,
        io_max_bias,
        io_samples,
    }
}

// ------------------------------------------------------- nonce reuse
// Same lab-composed plaintexts and crib as ChaCha's
// reuse demo, shared crib-drag machinery; only the pad
// generator (and nonce length) differ.

pub fn reuse_demo(seed: u64) -> Reuse {
    let (key, nonce) = generate(seed);
    let len = cc::REUSE_P1.len().min(cc::REUSE_P2.len());
    let plain1 = cc::REUSE_P1.as_bytes()[..len].to_vec();
    let plain2 = cc::REUSE_P2.as_bytes()[..len].to_vec();
    let cipher1 = crypt(&key, &nonce, 0, &plain1);
    let cipher2 = crypt(&key, &nonce, 0, &plain2);
    let xor_cipher: Vec<u8> = cipher1
        .iter()
        .zip(cipher2.iter())
        .map(|(a, b)| a ^ b)
        .collect();
    let xor_plain: Vec<u8> = plain1
        .iter()
        .zip(plain2.iter())
        .map(|(a, b)| a ^ b)
        .collect();
    let identity_exact = xor_cipher == xor_plain;
    let crib = "SAIL AT FIRST LIGHT".to_string();
    let crib_offset = cc::REUSE_P1.find(&crib).unwrap_or(0);
    let (drag_best_offset, drag_recovered, drag_score, drag_second_score) =
        cc::crib_drag(&xor_cipher, crib.as_bytes());
    let drag_true_fragment = plain2[crib_offset..crib_offset + crib.len()].to_vec();
    let recovered2: Vec<u8> = cipher2
        .iter()
        .zip(cipher1.iter().zip(plain1.iter()))
        .map(|(c2, (c1, p1))| c2 ^ c1 ^ p1)
        .collect();
    let known_plain_recovery_pct = 100.0
        * recovered2
            .iter()
            .zip(plain2.iter())
            .filter(|(a, b)| a == b)
            .count() as f64
            / len as f64;
    let mut nonce2 = nonce;
    nonce2[0] = nonce2[0].wrapping_add(1);
    let cipher2_wrong = crypt(&key, &nonce2, 0, &plain2);
    let xor_wrong: Vec<u8> = cipher1
        .iter()
        .zip(cipher2_wrong.iter())
        .map(|(a, b)| a ^ b)
        .collect();
    let (_, control_frag, control_best_score, _) = cc::crib_drag(&xor_wrong, crib.as_bytes());
    let control_printable_frac = control_frag
        .iter()
        .filter(|&&b| b == b' ' || b.is_ascii_uppercase())
        .count() as f64
        / control_frag.len().max(1) as f64;
    // Reuse.nonce is ChaCha's 12-byte field; store the
    // 8-byte Salsa nonce zero-padded and say so wherever
    // it is displayed (CLI/UI print the demo nonce, not
    // this field, for Salsa).
    let mut nonce_field = [0u8; 12];
    nonce_field[..8].copy_from_slice(&nonce);
    Reuse {
        key,
        nonce: nonce_field,
        plain1,
        plain2,
        cipher1,
        cipher2,
        xor_cipher,
        xor_plain,
        identity_exact,
        crib,
        crib_offset,
        drag_best_offset,
        drag_recovered,
        drag_true_fragment,
        drag_score,
        drag_second_score,
        known_plain_recovery_pct,
        control_best_score,
        control_printable_frac,
    }
}

// ------------------------------------------------------- comparison

pub struct Comparison {
    pub seed: u64,
    pub avalanche_trials: usize,
    pub bias_samples: usize,
    pub salsa_avalanche: Vec<AvalancheRow>,
    pub chacha_avalanche: Vec<AvalancheRow>,
    pub salsa_saturation: Option<usize>,
    pub chacha_saturation: Option<usize>,
    pub salsa_bias: Vec<BiasRow>, // rounds 1..=8
    pub chacha_bias: Vec<BiasRow>,
    pub salsa_bias_death: Option<usize>,
    pub chacha_bias_death: Option<usize>,
    /// Bias spot checks at deployed-relevant reduced
    /// rounds 12 and 20 (same samples), both ciphers.
    pub salsa_bias_spot: Vec<BiasRow>,
    pub chacha_bias_spot: Vec<BiasRow>,
    pub salsa_stats: Stats,
    pub chacha_stats: Stats,
    pub salsa_reuse: Reuse,
    pub chacha_reuse: Reuse,
}

/// Headline comparison generated from the core: same
/// seed, same trials/samples for both ciphers.
pub fn comparison(seed: u64) -> Comparison {
    let avalanche_trials = 512;
    let bias_samples = 16_384;
    let salsa_avalanche = avalanche(seed, avalanche_trials);
    let chacha_avalanche = cc::avalanche(seed, avalanche_trials);
    let salsa_bias = bias_scan(seed, bias_samples, 8);
    let chacha_bias = cc::bias_scan(seed, bias_samples, 8);
    let spot = |rounds: usize, salsa: bool| {
        let counts = if salsa {
            bias_partial(seed, 0, bias_samples, rounds)
        } else {
            cc::bias_partial(seed, 0, bias_samples, rounds)
        };
        cc::bias_row(rounds, bias_samples, &counts)
    };
    Comparison {
        seed,
        avalanche_trials,
        bias_samples,
        salsa_saturation: cc::avalanche_saturation(&salsa_avalanche, 250.0),
        chacha_saturation: cc::avalanche_saturation(&chacha_avalanche, 250.0),
        salsa_bias_death: bias_death_round(&salsa_bias),
        chacha_bias_death: bias_death_round(&chacha_bias),
        salsa_avalanche,
        chacha_avalanche,
        salsa_bias,
        chacha_bias,
        salsa_bias_spot: vec![spot(12, true), spot(20, true)],
        chacha_bias_spot: vec![spot(12, false), spot(20, false)],
        salsa_stats: stats(seed, 200_000),
        chacha_stats: cc::stats(seed, 200_000),
        salsa_reuse: reuse_demo(seed),
        chacha_reuse: cc::reuse_demo(seed),
    }
}

pub fn salsa_keyspace_rows() -> Vec<KeyspaceRow> {
    vec![
        KeyspaceRow {
            name: "Salsa20 key",
            total: "2^256".into(),
            log10: 256.0 * std::f64::consts::LOG10_2,
            note: "256-bit key (128-bit variant exists, not modelled); brute force is not the attack surface",
        },
        KeyspaceRow {
            name: "Nonce space per key",
            total: "2^64".into(),
            log10: 64.0 * std::f64::consts::LOG10_2,
            note: "64-bit nonce -- too short for random choice (birthday ~2^32); use a counter or XSalsa20's 192-bit nonce",
        },
        KeyspaceRow {
            name: "Blocks per (key, nonce)",
            total: "2^64 blocks".into(),
            log10: 64.0 * std::f64::consts::LOG10_2,
            note: "64-bit counter; message length below 2^70 bytes by spec",
        },
        KeyspaceRow {
            name: "Reduced-round margin",
            total: "20 rounds deployed; literature /8".into(),
            log10: 0.0,
            note: "Aumasson et al. 2008 key recovery on Salsa20/8 (cited, not claimed); Salsa20/12 was the eSTREAM portfolio choice, /20 the margin",
        },
    ]
}

pub fn hex(b: &[u8]) -> String {
    hex_bytes(b)
}
