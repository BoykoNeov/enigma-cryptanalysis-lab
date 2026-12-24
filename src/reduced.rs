//! Reduced-round margin measurement (v0.35.0):
//! ChaCha8/12, XChaCha8/12, Salsa20/8/12 reference.
//!
//! DIVISION OF LABOUR (Boyko's overlap rule, 2026-12-21;
//! CRYPTOGRAPHER-OVERLAP.md): construction traces of
//! ChaCha20/Salsa20 are his Cryptographer repo and are
//! not duplicated here. This module is measurement
//! only: the v0.26.0/v0.29.0 instruments (avalanche,
//! single-bit differential bias, Berlekamp-Massey /
//! linear complexity) pointed at the reduced-round
//! variants that actually exist in the wild, asking
//! how many rounds of margin each variant keeps
//! beyond the point where those instruments stop
//! seeing anything. No quarter-round trace.
//!
//! SCOPE FACT, VERIFIED AND CORRECTED: the brief for
//! this version assumed that in libsodium's
//! XChaCha12/8 the HChaCha20 subkey derivation stays
//! at 20 rounds and only the inner ChaCha is reduced.
//! That is not what any deployed definition does:
//! - libsodium has NO reduced-round ChaCha/XChaCha
//!   variant at all (exported symbols checked
//!   2026-12-22: crypto_stream_chacha20[_ietf],
//!   crypto_stream_xchacha20, crypto_aead_
//!   xchacha20poly1305_ietf, crypto_core_hchacha20 --
//!   all 20 rounds; its reduced-round exports are
//!   Salsa20/8 and Salsa20/12, used below as the
//!   cross-check). So there is no libsodium
//!   XChaCha12/8 AEAD to cross-check against; stated
//!   plainly wherever the AEAD values appear.
//! - Linux kernel XChaCha12 (the Adiantum variant,
//!   Eric Biggers 2018) reduces BOTH stages:
//!   crypto/chacha.c computes the subkey with
//!   `hchacha_block(&state, subctx.key, ctx->nrounds)`
//!   and then sets `subctx.nrounds = ctx->nrounds`,
//!   with nrounds = 12 for xchacha12. The commit
//!   message calls XChaCha12 "the XSalsa construction
//!   applied to ChaCha12" / "identical to XChaCha20
//!   except for the number of rounds".
//! - RustCrypto's chacha20 crate defines XChaCha12
//!   and XChaCha8 the same way (`hchacha::<R12>` /
//!   `hchacha::<R8>` + ChaCha12/8 inner), and its
//!   chacha20poly1305 crate's XChaCha12Poly1305 /
//!   XChaCha8Poly1305 (feature `reduced-round`,
//!   explicitly non-standardised) build on that.
//! So XChaChaR here = HChaChaR subkey + ChaChaR
//! inner, both at R rounds. The HChaCha20 + ChaChaR
//! hybrid is measured only as a labelled nonstandard
//! contrast (its subkey/tag differ; its diffusion is
//! indistinguishable by these instruments, which is
//! itself part of the answer).
//!
//! Deployment context, cited carefully: ChaCha12 as
//! such is NOT a TLS/QUIC variant -- TLS 1.3, QUIC,
//! WireGuard and SSH all run ChaCha20-Poly1305 at 20
//! rounds. Reduced rounds live elsewhere: XChaCha12
//! inside Adiantum disk/file encryption (Linux
//! kernel, Android entry-level devices), ChaCha12
//! as Rust's CSPRNG and ChaCha8 as Go's runtime
//! PRNG (PRNG use, not AEAD), Salsa20/12 as the
//! eSTREAM portfolio choice and Salsa20/8 in
//! libsodium's stream API. Aumasson's "Too Much
//! Crypto" (2019) argues 8 rounds suffice; that is
//! cited as an argument, not adopted as a claim.
//!
//! Instruments, identical budgets to v0.26.0/v0.29.0
//! for comparability: seed 2008, 512 avalanche trials
//! (one random key bit, mean flipped output bits of
//! 512), 16,384 differential-bias samples per round
//! (flip nonce bit 0, key random/unknown, scan all
//! 512 output bits, per-bit noise floor 3 sigma = 0.0117,
//! bias death = first round below twice the floor),
//! BM trained on 2,200 known keystream bits predicting
//! 1,000, LC profile to 8,000 bits. XChaCha forces
//! two adaptations, stated: its avalanche/bias trial
//! material is generated at the same seed/budget with
//! a 24-byte nonce (own domain separator), and its
//! bias scan runs BOTH input differences -- nonce
//! bit 0 (prefix: through HChaChaR subkey derivation)
//! and nonce bit 128 (tail: derived-nonce bit, inner
//! ChaChaR only) -- because the two paths have
//! different round counts in front of them. HChaChaR
//! subkey avalanche (key bit / input bit, mean of
//! 256, ideal 128) is measured per round 0..=20 at
//! the v0.31.0 budget (seed 2018 material, 512
//! trials) so the derivation's own saturation round
//! is measured, not assumed.
//!
//! Interpretation, narrow: this quantifies margin
//! against THESE instruments. Mean avalanche saturates
//! at round 3 (ChaCha) / 4 (Salsa) and single-bit bias
//! dies at round 4 for both cores (v0.29.0), so every
//! variant here -- even 8 rounds -- sits several
//! rounds beyond both. That does NOT mean 8 rounds is
//! "as safe as 20": the published attacks use chosen
//! differences, parity combinations and enormous data
//! (ChaCha7 differential-linear ~2^207, Dey-Garai-
//! Maitra/Dey 2023; Salsa20/8 key recovery, Aumasson
//! et al. 2008 -- both cited, not claimed, and neither
//! reproduced here). The margin table therefore
//! reports rounds beyond instrument-death AND the
//! literature reach side by side, and the deployed
//! 20-round variants are untouched by anything here.

use crate::chacha as cc;
use crate::electronic::{berlekamp_massey, bm_predict, lc_profile};
use crate::machine::Rng;
use crate::massmarket::hex_bytes;
use crate::salsa as ss;
use crate::xchacha as xc;

pub const DEFAULT_SEED: u64 = 2008;
pub const AVALANCHE_TRIALS: usize = 512;
pub const BIAS_SAMPLES: usize = 16_384;
pub const VARIANTS: [usize; 3] = [8, 12, 20];

// ------------------------------------------------------------ vectors
// ChaCha8/12: draft-strombergson-chacha-test-vectors-01
// (Strombergson 2013, EXPIRED Internet-Draft, labelled
// as such) TC1, 256-bit all-zero key, all-zero 64-bit
// IV, keystream block 0. The draft uses Bernstein's
// original 64-bit-nonce/64-bit-counter layout; at the
// all-zero point that state is identical to the IETF
// 96-bit-nonce state (counter word and nonce words all
// zero either way), so TC1 block 0 pins the lab's IETF
// block function at 8/12 rounds exactly. Non-zero
// draft cases do NOT transfer between layouts and are
// not claimed.
pub const CHACHA8_ZERO_HEX: &str = "3e00ef2f895f40d67f5bb8e81f09a5a12c840ec3ce9a7f3b181be188ef711a1e\
984ce172b9216f419f445367456d5619314a42a3da86b001387bfdb80e0cfe42";
pub const CHACHA12_ZERO_HEX: &str = "9bf49a6a0755f953811fce125f2683d50429c3bb49e074147e0089a52eae155f\
0564f879d27ae3c02ce82834acfa8c793a629f2ca0de6919610be82f411326be";

// Salsa20/8 and Salsa20/12: cross-checked against
// libsodium crypto_stream_salsa208 /
// crypto_stream_salsa2012 (the reduced-round variants
// libsodium actually exports), identical output,
// 2026-12-22. Labelled cross-checked, not published
// vectors.
pub const SALSA8_ZERO_HEX: &str = "9f591da5f99c235445ea91866ead681b977c4ffa036d770fbca79d41fb014178c\
f8ecf3164e5e77d7495dc0195081edb2f45c8a1b17d2bec8df3ef9fb7618075";
pub const SALSA12_ZERO_HEX: &str = "bd78a2f8118a563c761db4f2fbe055da97f90988d27594d9c5dfd13a3efeaa3f\
68f0d2564850adf5017433968e4b3405ac49a39532124fcd6f47e415c7028a83";
pub const SALSA8_SEQ_HEX: &str = "6f305a9a55da5f8a79a7e372135db532d05c6574de2623a23edb4d955062cbd68\
d9324c1db60747f6713d9d2f9c446a743ba8351e9c7cc064a114dce38de5c56";
pub const SALSA12_SEQ_HEX: &str = "06c9dd540af341e7e77e5d604594247d13accb164c02b45db37d1abdcddb501e7\
bdf1a99c6ac8ad2d71c14424f03a056acfb41cfbaea8c84881e7fcbf0576c33";

// HChaCha8/12 on the draft-arciszewski-xchacha-03
// section 2.2.1 inputs (key 00..1f, input
// 00000009 0000004a 00000000 31415927): cross-checked
// against an independent Python implementation written
// from the draft/RFC text for this version, identical
// output. Labelled cross-checked, NOT published (the
// draft publishes only the 20-round value, asserted in
// v0.31.0 anchors).
pub const HCHACHA8_DRAFT_HEX: &str =
    "753f897b219bb3fcbfb19707b3c39e5f332316b0a7cf3c5511e9cb13ccb6badb";
pub const HCHACHA12_DRAFT_HEX: &str =
    "0086ac4411543fe27005e85ab8854f5daac9cc4e5811e8487f2c90452624d5fe";

// XChaCha8/12-Poly1305 on the draft Appendix A.1 inputs
// (key 80..9f, nonce 404142..5657, AAD
// 50515253c0c1c2c3c4c5c6c7, sunscreen plaintext):
// cross-checked against the same independent Python
// implementation, identical ciphertext+tag. There is
// no libsodium reduced-round AEAD to cross-check
// against (see module header) and no published vector
// is claimed. The R=20 values are the draft's own,
// asserted since v0.31.0.
pub const XCHACHA8_AEAD_CT_HEX: &str = "e8d3cdd892148d476a97be2e6564240b7e416f42d86a535c61efef00a2c301e9\
a56c97fa6002d1c2aaf3f59bc6901a3ec623d6dfe6e5b19c28bfdae5ee44b2fd4cf4d721c2e3ce1c455740535385b85276bf2179378133c91d3ce6144eec4d9b46d0939dabbca5b281fa14f3b03b75357970";
pub const XCHACHA8_AEAD_TAG_HEX: &str = "8a998abd74866cefcc7782890918c7df";
pub const XCHACHA12_AEAD_CT_HEX: &str = "a72fecf89d872db14763f044e9cbeeb28a9e4dea987d6227c2221d19fa387418c\
c6e1155c50e6224196a395fb4a18f70e6835982d420b7c147c27629ab0e52ea5d8bf877e3841b55903530453e059c033c5a9a3e72ef5277a0970575057a874f0ed2a5c9dfec3572679e5848e535642e1a2e";
pub const XCHACHA12_AEAD_TAG_HEX: &str = "7e3887c50317d0e2f9c0c7c1d71e1b25";
// Labelled nonstandard contrast: HChaCha20 subkey +
// ChaChaR inner on the same draft inputs (tag only).
pub const HYBRID8_AEAD_TAG_HEX: &str = "6aa8ca0e76a79186fcba3a70b86c9a5b";
pub const HYBRID12_AEAD_TAG_HEX: &str = "1f817b9fcb788f29fe9f6c7c62e14e6c";

pub fn chacha_zero(rounds: usize) -> [u8; 64] {
    cc::block_rounds(&[0u8; 32], &[0u8; 12], 0, rounds)
}
pub fn salsa_zero(rounds: usize) -> [u8; 64] {
    ss::block_rounds(&[0u8; 32], &[0u8; 8], 0, rounds)
}
pub fn salsa_seq(rounds: usize) -> [u8; 64] {
    let mut key = [0u8; 32];
    let mut nonce = [0u8; 8];
    for (i, k) in key.iter_mut().enumerate() {
        *k = i as u8;
    }
    for (i, n) in nonce.iter_mut().enumerate() {
        *n = i as u8;
    }
    ss::block_rounds(&key, &nonce, 0, rounds)
}
pub fn hchacha_draft(rounds: usize) -> [u8; 32] {
    let mut key = [0u8; 32];
    for (i, k) in key.iter_mut().enumerate() {
        *k = i as u8;
    }
    let input = [0, 0, 0, 9, 0, 0, 0, 0x4a, 0, 0, 0, 0, 0x31, 0x41, 0x59, 0x27];
    xc::hchacha_rounds(&key, &input, rounds)
}

/// XChaChaR-Poly1305 on the draft Appendix A.1 inputs.
pub fn xchacha_draft_aead(rounds: usize) -> xc::Sealed {
    let mut key = [0u8; 32];
    for (i, k) in key.iter_mut().enumerate() {
        *k = 0x80 + i as u8;
    }
    let mut nonce = [0u8; 24];
    for (i, n) in nonce.iter_mut().enumerate() {
        *n = 0x40 + i as u8;
    }
    let aad = [0x50, 0x51, 0x52, 0x53, 0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7];
    xc::seal_rounds(&key, &nonce, &aad, cc::RFC_PLAIN.as_bytes(), rounds)
}

/// Labelled nonstandard hybrid: HChaCha20 subkey +
/// ChaChaR-Poly1305 inner, same draft inputs. No
/// deployed definition does this; measured so the
/// scope correction is a number, not an assertion.
pub fn hybrid_draft_aead(rounds: usize) -> crate::poly1305::Sealed {
    let mut key = [0u8; 32];
    for (i, k) in key.iter_mut().enumerate() {
        *k = 0x80 + i as u8;
    }
    let mut nonce = [0u8; 24];
    for (i, n) in nonce.iter_mut().enumerate() {
        *n = 0x40 + i as u8;
    }
    let aad = [0x50, 0x51, 0x52, 0x53, 0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7];
    let sub = xc::subkey(&key, &nonce); // HChaCha20
    crate::poly1305::aead_seal_rounds(
        &sub,
        &xc::derived_nonce(&nonce),
        &aad,
        cc::RFC_PLAIN.as_bytes(),
        rounds,
    )
}

// ------------------------------------------------------------ demo

pub struct Demo {
    pub rounds: usize,
    pub plain: Vec<u8>,
    /// ChaChaR stream encipherment (seeded key/nonce).
    pub chacha_cipher: Vec<u8>,
    pub chacha_round_trip: bool,
    /// Salsa20/R stream encipherment (same seeded key).
    pub salsa_cipher: Vec<u8>,
    pub salsa_round_trip: bool,
    /// XChaChaR-Poly1305 seal (seeded key/nonce24).
    pub xchacha_sealed: xc::Sealed,
    pub xchacha_opened_ok: bool,
    pub xchacha_tamper_rejected: bool,
    /// Same message sealed at the other two variant
    /// round counts must NOT open at this count.
    pub wrong_rounds_rejected: bool,
}

pub fn demo(seed: u64, text: &str, rounds: usize) -> Demo {
    let rounds = if VARIANTS.contains(&rounds) { rounds } else { 20 };
    let plain = text.as_bytes().to_vec();
    let (key, nonce12) = cc::generate(seed);
    let chacha_cipher = cc::crypt_rounds(&key, &nonce12, 1, &plain, rounds);
    let chacha_round_trip =
        cc::crypt_rounds(&key, &nonce12, 1, &chacha_cipher, rounds) == plain;
    let (_, nonce8) = ss::generate(seed);
    let salsa_cipher = ss::crypt_rounds(&key, &nonce8, 0, &plain, rounds);
    let salsa_round_trip =
        ss::crypt_rounds(&key, &nonce8, 0, &salsa_cipher, rounds) == plain;
    let (xkey, xnonce) = xc::generate(seed);
    let sealed = xc::seal_rounds(&xkey, &xnonce, xc::DEMO_AAD, &plain, rounds);
    let opened_ok = xc::open_rounds(
        &xkey,
        &xnonce,
        xc::DEMO_AAD,
        &sealed.ciphertext,
        &sealed.tag,
        rounds,
    )
    .as_deref()
        == Some(plain.as_slice());
    let mut bad_tag = sealed.tag;
    bad_tag[0] ^= 1;
    let tamper_rejected = xc::open_rounds(
        &xkey,
        &xnonce,
        xc::DEMO_AAD,
        &sealed.ciphertext,
        &bad_tag,
        rounds,
    )
    .is_none();
    let wrong_rounds_rejected = VARIANTS
        .iter()
        .filter(|&&r| r != rounds)
        .all(|&r| {
            xc::open_rounds(&xkey, &xnonce, xc::DEMO_AAD, &sealed.ciphertext, &sealed.tag, r)
                .is_none()
        });
    Demo {
        rounds,
        plain,
        chacha_cipher,
        chacha_round_trip,
        salsa_cipher,
        salsa_round_trip,
        xchacha_sealed: sealed,
        xchacha_opened_ok: opened_ok,
        xchacha_tamper_rejected: tamper_rejected,
        wrong_rounds_rejected,
    }
}

// ------------------------------------------------- XChaCha instruments
// Same seed/budget as chacha.rs; trial material has a
// 24-byte nonce (own domain separator -- the one
// adaptation the construction forces, stated).

fn x_trial(seed: u64, trial: usize) -> ([u8; 32], [u8; 24], usize) {
    let mut rng = Rng::new(
        seed ^ 0x5852_4544_5543_4544 ^ (trial as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15),
    );
    let mut key = [0u8; 32];
    let mut nonce = [0u8; 24];
    for b in key.iter_mut().chain(nonce.iter_mut()) {
        *b = rng.next() as u8;
    }
    let bit = rng.below(256);
    (key, nonce, bit)
}

fn x_block(key: &[u8; 32], nonce: &[u8; 24], rounds: usize) -> [u8; 64] {
    let ks = xc::keystream_rounds(key, nonce, 1, 64, rounds);
    let mut out = [0u8; 64];
    out.copy_from_slice(&ks);
    out
}

/// Sum of flipped output bits over trials
/// start..start+trials at each variant round count
/// (index into VARIANTS), flipping one random KEY bit.
/// The flip passes through HChaChaR derivation and
/// the ChaChaR inner cipher.
pub fn x_avalanche_partial(seed: u64, start: usize, trials: usize) -> [u64; 3] {
    let mut sums = [0u64; 3];
    for t in start..start + trials {
        let (key, nonce, bit) = x_trial(seed, t);
        let mut key2 = key;
        key2[bit / 8] ^= 1 << (bit % 8);
        for (i, &r) in VARIANTS.iter().enumerate() {
            let a = x_block(&key, &nonce, r);
            let b = x_block(&key2, &nonce, r);
            sums[i] += a
                .iter()
                .zip(b.iter())
                .map(|(x, y)| (x ^ y).count_ones() as u64)
                .sum::<u64>();
        }
    }
    sums
}

/// Agreement counts per output bit over samples
/// start..start+samples: random key/nonce24, flip
/// nonce bit `flip_bit` (0 = prefix, through
/// HChaChaR; 128 = first tail bit, derived-nonce bit,
/// inner ChaChaR only), count unchanged output bits.
pub fn x_bias_partial(
    seed: u64,
    start: usize,
    samples: usize,
    rounds: usize,
    flip_bit: usize,
) -> Vec<u32> {
    let mut counts = vec![0u32; 512];
    for t in start..start + samples {
        let mut rng = Rng::new(
            seed ^ 0x5842_4941_5353_4341 ^ (t as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15),
        );
        let mut key = [0u8; 32];
        let mut nonce = [0u8; 24];
        for b in key.iter_mut().chain(nonce.iter_mut()) {
            *b = rng.next() as u8;
        }
        let a = x_block(&key, &nonce, rounds);
        nonce[flip_bit / 8] ^= 1 << (flip_bit % 8);
        let b = x_block(&key, &nonce, rounds);
        for i in 0..512 {
            if ((a[i / 8] >> (i % 8)) & 1) == ((b[i / 8] >> (i % 8)) & 1) {
                counts[i] += 1;
            }
        }
    }
    counts
}

pub fn x_bias_row(seed: u64, samples: usize, rounds: usize, flip_bit: usize) -> cc::BiasRow {
    cc::bias_row(rounds, samples, &x_bias_partial(seed, 0, samples, rounds, flip_bit))
}

// ------------------------------------------- HChaChaR subkey avalanche
// Per-round version of the v0.31.0 HChaCha20 spot
// check: same trial material generation (seed domain
// 0x4843484143484156, key+input+bits), sums for rounds
// 0..=20 so the derivation's saturation round is
// measured. Ideal mean 128 of 256.

pub fn hchacha_avalanche_rounds_partial(
    seed: u64,
    start: usize,
    trials: usize,
) -> ([u64; 21], [u64; 21]) {
    let mut key_sums = [0u64; 21];
    let mut input_sums = [0u64; 21];
    for t in start..start + trials {
        let mut rng = Rng::new(
            seed ^ 0x4843_4841_4348_4156 ^ (t as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15),
        );
        let mut key = [0u8; 32];
        let mut input = [0u8; 16];
        for b in key.iter_mut().chain(input.iter_mut()) {
            *b = rng.next() as u8;
        }
        let kbit = rng.below(256);
        let ibit = rng.below(128);
        let mut key2 = key;
        key2[kbit / 8] ^= 1 << (kbit % 8);
        let mut input2 = input;
        input2[ibit / 8] ^= 1 << (ibit % 8);
        let flipped = |a: &[u8; 32], b: &[u8; 32]| -> u64 {
            a.iter()
                .zip(b.iter())
                .map(|(x, y)| (x ^ y).count_ones() as u64)
                .sum()
        };
        for r in 0..=20usize {
            let base = xc::hchacha_rounds(&key, &input, r);
            key_sums[r] += flipped(&base, &xc::hchacha_rounds(&key2, &input, r));
            input_sums[r] += flipped(&base, &xc::hchacha_rounds(&key, &input2, r));
        }
    }
    (key_sums, input_sums)
}

/// First round whose mean flipped subkey bits reach
/// `threshold` of 256 (lab uses 125, the analogue of
/// the 250-of-512 block saturation definition).
pub fn hchacha_saturation(means: &[f64], threshold: f64) -> Option<usize> {
    means.iter().position(|&m| m >= threshold)
}

// ------------------------------------------------- BM / LC spot check

pub struct BmSpot {
    pub family: &'static str,
    pub rounds: usize,
    pub weight: f64,
    pub lag_max_bias: f64,
    pub lc: Vec<(usize, usize)>,
    pub bm_lc: usize,
    pub bm_predict_pct: f64,
}

fn bm_spot(family: &'static str, rounds: usize, keystream: Vec<u8>) -> BmSpot {
    let nbits = 200_000usize;
    let bits: Vec<u8> = (0..nbits)
        .map(|i| (keystream[i / 8] >> (i % 8)) & 1)
        .collect();
    let weight = bits.iter().map(|&b| b as f64).sum::<f64>() / nbits as f64;
    let lag_max_bias = (1..=8usize)
        .map(|k| {
            let n = nbits - k;
            let agree = bits[..n]
                .iter()
                .zip(bits[k..].iter())
                .filter(|(a, b)| a == b)
                .count() as f64
                / n as f64;
            (agree - 0.5).abs()
        })
        .fold(0.0f64, f64::max);
    let lc = lc_profile(&bits[..8000], &[500, 1000, 2000, 4000, 8000]);
    let (bm_lc, poly) = berlekamp_massey(&bits[..2200]);
    let predicted = bm_predict(&poly, &bits[..2200], 1000);
    let bm_predict_pct = 100.0
        * predicted
            .iter()
            .zip(bits[2200..3200].iter())
            .filter(|(a, b)| a == b)
            .count() as f64
        / 1000.0;
    BmSpot {
        family,
        rounds,
        weight,
        lag_max_bias,
        lc,
        bm_lc,
        bm_predict_pct,
    }
}

/// BM/LC spot check at one variant: family is
/// "chacha" | "salsa" | "xchacha", rounds in VARIANTS.
/// Same seeded keys as the 20-round stats panels
/// (seed 2008; Salsa nonce = first 8 bytes, XChaCha
/// key/nonce from its own generator at the same seed).
pub fn bm_spot_check(seed: u64, family: &str, rounds: usize) -> BmSpot {
    let nbytes = 200_000usize.div_ceil(8);
    match family {
        "salsa" => {
            let (key, nonce) = ss::generate(seed);
            bm_spot(
                "Salsa20",
                rounds,
                ss::keystream_rounds(&key, &nonce, 0, nbytes, rounds),
            )
        }
        "xchacha" => {
            let (key, nonce) = xc::generate(seed);
            bm_spot(
                "XChaCha",
                rounds,
                xc::keystream_rounds(&key, &nonce, 1, nbytes, rounds),
            )
        }
        _ => {
            let (key, nonce) = cc::generate(seed);
            bm_spot(
                "ChaCha",
                rounds,
                cc::keystream_rounds(&key, &nonce, 1, nbytes, rounds),
            )
        }
    }
}

// ------------------------------------------------------------ margin

pub struct MarginRow {
    pub variant: String,
    pub rounds: usize,
    /// Mean flipped output bits of 512 at the final
    /// round (512 avalanche trials, one key bit).
    pub avalanche_final: f64,
    /// Max single-bit differential bias at the final
    /// round (16,384 samples, nonce bit 0; for
    /// XChaCha the worse of prefix/tail paths).
    pub bias_final: f64,
    pub bias_bit: usize,
    pub noise_floor: f64,
    pub saturation_round: usize,
    pub bias_death_round: usize,
    pub beyond_saturation: usize,
    pub beyond_bias_death: usize,
    /// Where this variant actually lives, cited.
    pub deployment: &'static str,
    /// Published attack reach, cited not claimed.
    pub literature: &'static str,
}

/// Margin rows from measured inputs. `measured` is
/// (family, rounds, avalanche_final, bias_final,
/// bias_bit) for the nine variants in VARIANTS order
/// per family; saturation/death are the measured
/// core values (ChaCha 3/4, Salsa 4/4; XChaCha
/// inherits the ChaCha core's, with its final bias
/// measured directly on both nonce paths).
pub fn margin_rows(
    measured: &[(&str, usize, f64, f64, usize)],
    noise_floor: f64,
) -> Vec<MarginRow> {
    let meta = |family: &str, rounds: usize| -> (String, usize, usize, &'static str, &'static str) {
        match (family, rounds) {
            ("chacha", 8) => ("ChaCha8".into(), 3, 4,
                "PRNG use (Go runtime); RustCrypto ChaCha8Poly1305, non-standardised",
                "ChaCha7 differential-linear ~2^207 (cited) -- 1 round below"),
            ("chacha", 12) => ("ChaCha12".into(), 3, 4,
                "PRNG use (Rust CSPRNG); RustCrypto ChaCha12Poly1305, non-standardised; NOT a TLS/QUIC variant",
                "ChaCha7 differential-linear ~2^207 (cited) -- 5 rounds below"),
            ("chacha", _) => ("ChaCha20".into(), 3, 4,
                "deployed: TLS 1.3 / QUIC / WireGuard / SSH ChaCha20-Poly1305 (RFC 8439)",
                "ChaCha7 differential-linear ~2^207 (cited) -- 13 rounds below"),
            ("salsa", 8) => ("Salsa20/8".into(), 4, 4,
                "libsodium crypto_stream_salsa208",
                "Salsa20/8 key recovery, Aumasson et al. 2008 (cited) -- at this round count, infeasible data/time"),
            ("salsa", 12) => ("Salsa20/12".into(), 4, 4,
                "eSTREAM portfolio choice; libsodium crypto_stream_salsa2012",
                "best cited reach Salsa20/8 (cited) -- 4 rounds below"),
            ("salsa", _) => ("Salsa20/20".into(), 4, 4,
                "deployed: NaCl/libsodium secretbox core (XSalsa20)",
                "best cited reach Salsa20/8 (cited) -- 12 rounds below"),
            ("xchacha", 8) => ("XChaCha8".into(), 3, 4,
                "RustCrypto XChaCha8/XChaCha8Poly1305, non-standardised; no libsodium variant",
                "ChaCha7 differential-linear ~2^207 (cited) -- 1 round below (inner cipher)"),
            ("xchacha", 12) => ("XChaCha12".into(), 3, 4,
                "deployed: Adiantum disk/file encryption (Linux kernel/Android); RustCrypto XChaCha12Poly1305",
                "ChaCha7 differential-linear ~2^207 (cited) -- 5 rounds below (inner cipher)"),
            _ => ("XChaCha20".into(), 3, 4,
                "deployed: libsodium XChaCha20-Poly1305, WireGuard-adjacent/Go (expired draft, widely deployed)",
                "ChaCha7 differential-linear ~2^207 (cited) -- 13 rounds below (inner cipher)"),
        }
    };
    measured
        .iter()
        .map(|&(family, rounds, avalanche_final, bias_final, bias_bit)| {
            let (variant, saturation_round, bias_death_round, deployment, literature) =
                meta(family, rounds);
            MarginRow {
                variant,
                rounds,
                avalanche_final,
                bias_final,
                bias_bit,
                noise_floor,
                saturation_round,
                bias_death_round,
                beyond_saturation: rounds.saturating_sub(saturation_round),
                beyond_bias_death: rounds.saturating_sub(bias_death_round),
                deployment,
                literature,
            }
        })
        .collect()
}

pub struct Measurement {
    pub seed: u64,
    pub chacha_avalanche: Vec<cc::AvalancheRow>,
    pub salsa_avalanche: Vec<cc::AvalancheRow>,
    /// XChaCha avalanche means at VARIANTS.
    pub x_avalanche_final: [f64; 3],
    /// HChaChaR subkey avalanche means, rounds 0..=20.
    pub hchacha_key_means: Vec<f64>,
    pub hchacha_input_means: Vec<f64>,
    pub hchacha_key_saturation: Option<usize>,
    pub hchacha_input_saturation: Option<usize>,
    /// Bias rows rounds 1..=8 plus finals 12/20.
    pub chacha_bias: Vec<cc::BiasRow>,
    pub salsa_bias: Vec<cc::BiasRow>,
    /// XChaCha final-round bias, prefix path (bit 0).
    pub x_bias_prefix: Vec<cc::BiasRow>,
    /// XChaCha final-round bias, tail path (bit 128).
    pub x_bias_tail: Vec<cc::BiasRow>,
    pub chacha_saturation: Option<usize>,
    pub salsa_saturation: Option<usize>,
    pub chacha_bias_death: Option<usize>,
    pub salsa_bias_death: Option<usize>,
    pub margin: Vec<MarginRow>,
    pub bm: Vec<BmSpot>,
}

/// Full reduced-round measurement at the v0.26/v0.29
/// budgets. This is the CLI/stats path; the browser
/// runs the same partials chunked and aggregates.
pub fn measurement(seed: u64) -> Measurement {
    let chacha_avalanche = cc::avalanche(seed, AVALANCHE_TRIALS);
    let salsa_avalanche = ss::avalanche(seed, AVALANCHE_TRIALS);
    let x_sums = x_avalanche_partial(seed, 0, AVALANCHE_TRIALS);
    let x_avalanche_final = [
        x_sums[0] as f64 / AVALANCHE_TRIALS as f64,
        x_sums[1] as f64 / AVALANCHE_TRIALS as f64,
        x_sums[2] as f64 / AVALANCHE_TRIALS as f64,
    ];
    let (hk, hi) = hchacha_avalanche_rounds_partial(xc::DEFAULT_SEED, 0, AVALANCHE_TRIALS);
    let hchacha_key_means: Vec<f64> = hk
        .iter()
        .map(|&s| s as f64 / AVALANCHE_TRIALS as f64)
        .collect();
    let hchacha_input_means: Vec<f64> = hi
        .iter()
        .map(|&s| s as f64 / AVALANCHE_TRIALS as f64)
        .collect();
    let mut chacha_bias = cc::bias_scan(seed, BIAS_SAMPLES, 8);
    let mut salsa_bias = ss::bias_scan(seed, BIAS_SAMPLES, 8);
    for &r in &[12usize, 20] {
        chacha_bias.push(cc::bias_row(
            r,
            BIAS_SAMPLES,
            &cc::bias_partial(seed, 0, BIAS_SAMPLES, r),
        ));
        salsa_bias.push(cc::bias_row(
            r,
            BIAS_SAMPLES,
            &ss::bias_partial(seed, 0, BIAS_SAMPLES, r),
        ));
    }
    let x_bias_prefix: Vec<cc::BiasRow> = VARIANTS
        .iter()
        .map(|&r| x_bias_row(seed, BIAS_SAMPLES, r, 0))
        .collect();
    let x_bias_tail: Vec<cc::BiasRow> = VARIANTS
        .iter()
        .map(|&r| x_bias_row(seed, BIAS_SAMPLES, r, 128))
        .collect();
    let chacha_saturation = cc::avalanche_saturation(&chacha_avalanche, 250.0);
    let salsa_saturation = cc::avalanche_saturation(&salsa_avalanche, 250.0);
    let chacha_bias_death = ss::bias_death_round(&chacha_bias[..8]);
    let salsa_bias_death = ss::bias_death_round(&salsa_bias[..8]);
    let bias_at = |rows: &[cc::BiasRow], rounds: usize| -> cc::BiasRow {
        let b = rows.iter().find(|b| b.rounds == rounds).unwrap();
        cc::BiasRow { rounds: b.rounds, samples: b.samples, max_bias: b.max_bias, max_bit: b.max_bit, mean_abs_bias: b.mean_abs_bias, noise_floor: b.noise_floor }
    };
    let mut measured: Vec<(&str, usize, f64, f64, usize)> = Vec::new();
    for &r in &VARIANTS {
        let b = bias_at(&chacha_bias, r);
        measured.push(("chacha", r, chacha_avalanche[r].mean_bits, b.max_bias, b.max_bit));
    }
    for &r in &VARIANTS {
        let b = bias_at(&salsa_bias, r);
        measured.push(("salsa", r, salsa_avalanche[r].mean_bits, b.max_bias, b.max_bit));
    }
    for (i, &r) in VARIANTS.iter().enumerate() {
        let (p, t) = (&x_bias_prefix[i], &x_bias_tail[i]);
        let worse = if p.max_bias >= t.max_bias { p } else { t };
        measured.push(("xchacha", r, x_avalanche_final[i], worse.max_bias, worse.max_bit));
    }
    let noise_floor = chacha_bias[0].noise_floor;
    let margin = margin_rows(&measured, noise_floor);
    let mut bm = Vec::new();
    for family in ["chacha", "salsa", "xchacha"] {
        for &r in &VARIANTS {
            bm.push(bm_spot_check(seed, family, r));
        }
    }
    Measurement {
        seed,
        chacha_saturation,
        salsa_saturation,
        chacha_bias_death,
        salsa_bias_death,
        hchacha_key_saturation: hchacha_saturation(&hchacha_key_means, 125.0),
        hchacha_input_saturation: hchacha_saturation(&hchacha_input_means, 125.0),
        chacha_avalanche,
        salsa_avalanche,
        x_avalanche_final,
        hchacha_key_means,
        hchacha_input_means,
        chacha_bias,
        salsa_bias,
        x_bias_prefix,
        x_bias_tail,
        margin,
        bm,
    }
}

pub fn hex(b: &[u8]) -> String {
    hex_bytes(b)
}
