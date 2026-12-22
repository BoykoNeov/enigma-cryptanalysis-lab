//! XSalsa20-Poly1305 secretbox, reuse-forgery angle
//! only (v0.30.0).
//!
//! DIVISION OF LABOUR (Boyko's overlap rule, 2026-12-21;
//! CRYPTOGRAPHER-OVERLAP.md): construction traces of
//! modern primitives are his Cryptographer repo
//! (github.com/BoykoNeov/Cryptographer) and are not
//! duplicated here. This module is the lab's angle:
//! measured nonce-reuse forgery against NaCl's
//! secretbox, plus the birthday arithmetic that is the
//! reason XSalsa20 exists. Implemented from Bernstein,
//! "Extending the Salsa20 nonce" (XSalsa20 paper, 2008)
//! and Bernstein et al., "Cryptography in NaCl" (2009),
//! sections 7-9. No code copied from Cryptographer;
//! Cryptographer credited and cross-linked.
//!
//! Construction, exactly:
//! - HSalsa20(key, input16): Salsa20 state with constants
//!   on the diagonal (words 0,5,10,15), key in words
//!   1-4/11-14, the 16-byte input in words 6,7,8,9 (the
//!   nonce+counter positions); 20 rounds (the shared
//!   salsa::core_rounds); NO feed-forward addition; the
//!   subkey is words 0,5,10,15,6,7,8,9 serialised
//!   little-endian, in that order.
//! - XSalsa20(key, nonce24): subkey =
//!   HSalsa20(key, nonce[0..16]); then plain Salsa20
//!   under the subkey with nonce[16..24] as its 64-bit
//!   nonce and a 64-bit counter from 0.
//! - NaCl secretbox (crypto_secretbox_xsalsa20poly1305):
//!   the first 32 XSalsa20 keystream bytes are the
//!   one-time Poly1305 key; encryption XORs the plaintext
//!   with keystream bytes from offset 32 on; the tag is
//!   Poly1305 over the CIPHERTEXT ONLY (no AAD, no length
//!   block -- unlike RFC 8439 AEAD). Clean framing here:
//!   boxed = tag (16 bytes) || ciphertext, which is
//!   libsodium's crypto_secretbox_easy layout. Mapping to
//!   the padded C API, stated precisely: the original
//!   crypto_secretbox_xsalsa20poly1305 takes a message
//!   buffer whose first ZEROBYTES=32 bytes are zero and
//!   produces a buffer whose first BOXZEROBYTES=16 bytes
//!   are zero, followed by tag||ciphertext; the 32 zero
//!   plaintext bytes are exactly what makes keystream
//!   bytes 0..32 land on zeros (so they can be taken as
//!   the Poly1305 key) and encryption start at offset
//!   32. Stripping the 16 leading zero bytes gives the
//!   tag||ciphertext framing used here; the bytes are
//!   otherwise identical. Open verifies the tag before
//!   decrypting and produces plaintext only on success.
//!
//! Vectors: the NaCl secretbox test vector (NaCl
//! tests/secretbox.c / secretbox.out: 131-byte plaintext,
//! boxed output tag||ciphertext) is asserted EXACT and
//! was cross-checked against PyNaCl 1.6.2 / libsodium
//! (crypto_secretbox and SecretBox) with identical
//! output. The HSalsa20 subkey and XSalsa20 keystream
//! prefix for that key/nonce, and the all-zero
//! HSalsa20/XSalsa20 values, are labelled CROSS-CHECKED,
//! not published vectors: they are pinned by composition
//! (PyNaCl/libsodium secretbox exact + PyCryptodome
//! Salsa20 under the derived subkey reproducing the
//! ciphertext body). Installed only for cross-checks,
//! not dependencies.
//!
//! What is measured:
//! - Nonce reuse compound failure, at general length:
//!   same (key, nonce) reuses BOTH the XSalsa20
//!   keystream (known P1 recovers P2 byte-exact) AND the
//!   Poly1305 one-time key (first 32 keystream bytes).
//!   The tag is over the ciphertext, which the attacker
//!   sees, so the v0.28.0 general root finder
//!   (poly1305::recover_general, Cantor-Zassenhaus over
//!   GF(2^130-5)) recovers r from the two ciphertexts
//!   directly -- no MAC-input reconstruction, no AAD /
//!   length block to know. s follows; a chosen third
//!   plaintext is encrypted with the recovered keystream
//!   and tagged with the recovered (r, s); the real
//!   opener accepts. Fresh-nonce control: 0 survivors.
//! - Why the 192-bit nonce exists: random-nonce
//!   collision probability 1 - exp(-n(n-1)/(2*2^b))
//!   computed in the core for b = 64 (Salsa20), 96
//!   (ChaCha20 RFC 8439), 192 (XSalsa20) at n = 2^32
//!   messages and neighbours. At 2^32 random nonces a
//!   64-bit nonce collides with probability ~0.39 --
//!   reuse is likely, not freak -- while 192-bit stays
//!   ~2^-129. That gap, not cipher strength, is what
//!   HSalsa20 buys: nonces safe to pick at random.
//! - HSalsa20 subkey avalanche spot check: flip one key
//!   bit / one input bit, mean flipped subkey bits of
//!   256 over seeded trials (ideal 128).
//!
//! Scope: reuse is a protocol failure, not a break of
//! XSalsa20, Salsa20 or Poly1305 with fresh nonces; the
//! forgery bound and clamp accounting are v0.27.0's.
//! No constant-time claim for the arithmetic.

use crate::machine::Rng;
use crate::massmarket::hex_bytes;
use crate::origins::KeyspaceRow;
use crate::poly1305 as pp;
use crate::salsa;

/// XSalsa20's paper year; demos run at this seed unless
/// the caller overrides.
pub const DEFAULT_SEED: u64 = 2008;

fn load32(b: &[u8]) -> u32 {
    u32::from_le_bytes([b[0], b[1], b[2], b[3]])
}

/// HSalsa20 initial state: constants diagonal, key
/// 1-4/11-14, 16-byte input in words 6,7,8,9.
pub fn hsalsa_state(key: &[u8; 32], input: &[u8; 16]) -> [u32; 16] {
    let mut s = [0u32; 16];
    s[0] = salsa::CONSTANTS[0];
    s[5] = salsa::CONSTANTS[1];
    s[10] = salsa::CONSTANTS[2];
    s[15] = salsa::CONSTANTS[3];
    for i in 0..4 {
        s[1 + i] = load32(&key[4 * i..4 * i + 4]);
        s[11 + i] = load32(&key[16 + 4 * i..16 + 4 * i + 4]);
        s[6 + i] = load32(&input[4 * i..4 * i + 4]);
    }
    s
}

/// HSalsa20: 20 shared Salsa rounds, no feed-forward,
/// output words 0,5,10,15,6,7,8,9 little-endian.
pub fn hsalsa20(key: &[u8; 32], input: &[u8; 16]) -> [u8; 32] {
    let s = salsa::core_rounds(hsalsa_state(key, input), 20);
    let mut out = [0u8; 32];
    for (j, &w) in [0usize, 5, 10, 15, 6, 7, 8, 9].iter().enumerate() {
        out[4 * j..4 * j + 4].copy_from_slice(&s[w].to_le_bytes());
    }
    out
}

pub fn subkey(key: &[u8; 32], nonce: &[u8; 24]) -> [u8; 32] {
    let mut input = [0u8; 16];
    input.copy_from_slice(&nonce[..16]);
    hsalsa20(key, &input)
}

fn nonce8(nonce: &[u8; 24]) -> [u8; 8] {
    let mut n = [0u8; 8];
    n.copy_from_slice(&nonce[16..24]);
    n
}

/// XSalsa20 keystream, `len` bytes from counter 0.
pub fn keystream(key: &[u8; 32], nonce: &[u8; 24], len: usize) -> Vec<u8> {
    salsa::keystream(&subkey(key, nonce), &nonce8(nonce), 0, len)
}

/// Encrypt = decrypt at keystream offset 0 (raw
/// XSalsa20; secretbox below offsets by 32).
pub fn crypt(key: &[u8; 32], nonce: &[u8; 24], data: &[u8]) -> Vec<u8> {
    salsa::crypt(&subkey(key, nonce), &nonce8(nonce), 0, data)
}

// ------------------------------------------------------------ secretbox

pub struct Sealed {
    pub ciphertext: Vec<u8>,
    pub tag: [u8; 16],
    /// tag || ciphertext (crypto_secretbox_easy layout;
    /// the padded C API prepends 16 zero bytes).
    pub boxed: Vec<u8>,
    pub subkey: [u8; 32],
    /// First 32 keystream bytes = Poly1305 one-time key.
    pub poly_key: [u8; 32],
}

pub fn seal(key: &[u8; 32], nonce: &[u8; 24], plaintext: &[u8]) -> Sealed {
    let sub = subkey(key, nonce);
    let ks = salsa::keystream(&sub, &nonce8(nonce), 0, 32 + plaintext.len());
    let mut poly_key = [0u8; 32];
    poly_key.copy_from_slice(&ks[..32]);
    let ciphertext: Vec<u8> = plaintext
        .iter()
        .zip(ks[32..].iter())
        .map(|(a, b)| a ^ b)
        .collect();
    let tag = pp::tag(&poly_key, &ciphertext);
    let mut boxed = tag.to_vec();
    boxed.extend_from_slice(&ciphertext);
    Sealed {
        ciphertext,
        tag,
        boxed,
        subkey: sub,
        poly_key,
    }
}

/// Open boxed = tag||ciphertext: verify first, decrypt
/// only on success.
pub fn open(key: &[u8; 32], nonce: &[u8; 24], boxed: &[u8]) -> Option<Vec<u8>> {
    if boxed.len() < 16 {
        return None;
    }
    let (tag_bytes, ciphertext) = boxed.split_at(16);
    let mut tag = [0u8; 16];
    tag.copy_from_slice(tag_bytes);
    let sub = subkey(key, nonce);
    let ks = salsa::keystream(&sub, &nonce8(nonce), 0, 32 + ciphertext.len());
    let mut poly_key = [0u8; 32];
    poly_key.copy_from_slice(&ks[..32]);
    if !pp::verify(&poly_key, ciphertext, &tag) {
        return None;
    }
    Some(
        ciphertext
            .iter()
            .zip(ks[32..].iter())
            .map(|(a, b)| a ^ b)
            .collect(),
    )
}

// ------------------------------------------------------------ vectors

/// NaCl tests/secretbox.c vector (published): key,
/// nonce, 131-byte plaintext, boxed tag||ciphertext.
/// Cross-checked PyNaCl/libsodium identical.
pub const NACL_KEY_HEX: &str =
    "1b27556473e985d462cd51197a9a46c76009549eac6474f206c4ee0844f68389";
pub const NACL_NONCE_HEX: &str = "69696ee955b62b73cd62bda875fc73d68219e0036b7a0b37";
pub const NACL_PLAIN_HEX: &str = "be075fc53c81f2d5cf141316ebeb0c7b5228c52a4c62cbd44b66849b64244ffc\
e5ecbaaf33bd751a1ac728d45e6c61296cdc3c01233561f41db66cce314adb31\
0e3be8250c46f06dceea3a7fa1348057e2f6556ad6b1318a024a838f21af1fde\
048977eb48f59ffd4924ca1c60902e52f0a089bc76897040e082f93776384864\
5e0705";
pub const NACL_BOXED_HEX: &str = "f3ffc7703f9400e52a7dfb4b3d3305d98e993b9f48681273c29650ba32fc76ce\
48332ea7164d96a4476fb8c531a1186ac0dfc17c98dce87b4da7f011ec48c9727\
1d2c20f9b928fe2270d6fb863d51738b48eeee314a7cc8ab932164548e526ae9\
0224368517acfeabd6bb3732bc0e9da99832b61ca01b6de56244a9e88d5f9b37\
973f622a43d14a6599b1f654cb45a74e355a5";
/// HSalsa20 subkey for the NaCl vector key/nonce[0..16].
/// CROSS-CHECKED by composition (PyNaCl secretbox exact
/// + PyCryptodome Salsa20 under this subkey), not
/// claimed as a published vector.
pub const NACL_SUBKEY_HEX: &str =
    "dc908dda0b9344a953629b733820778880f3ceb421bb61b91cbd4c3e66256ce4";
/// XSalsa20 keystream bytes 0..64 for the NaCl vector
/// (bytes 0..32 are its Poly1305 key). Cross-checked as
/// above.
pub const NACL_KS64_HEX: &str = "eea6a7251c1e72916d11c2cb214d3c252539121d8e234e652d651fa4c8cff880\
309e645a74e9e0a60d8243acd9177ab51a1beb8d5a2f5d700c093c5e55855796";
/// All-zero HSalsa20 / XSalsa20 keystream block.
/// Cross-checked by the same composition; not claimed
/// published.
pub const ZERO_HSALSA_HEX: &str =
    "351f86faa3b988468a850122b65b0acece9c4826806aeee63de9c0da2bd7f91e";
pub const ZERO_XSALSA_KS_HEX: &str = "ba6e26df4b2ea2cf64d2d3636623b5f45c8636d9998d194d605ac3ba3cff151\
2c63ebbfffe85ce2cebdef7dc42f494576d05bdd7b929ebb045f2a793f740277d";

pub fn nacl_vector() -> Sealed {
    let k = pp::hex_to_bytes(NACL_KEY_HEX);
    let n = pp::hex_to_bytes(NACL_NONCE_HEX);
    let mut key = [0u8; 32];
    let mut nonce = [0u8; 24];
    key.copy_from_slice(&k);
    nonce.copy_from_slice(&n);
    seal(&key, &nonce, &pp::hex_to_bytes(NACL_PLAIN_HEX))
}

// ------------------------------------------------------------ seeded demo

pub fn generate(seed: u64) -> ([u8; 32], [u8; 24]) {
    let mut rng = Rng::new(seed ^ 0x5853_414c_5341_3230);
    let mut key = [0u8; 32];
    let mut nonce = [0u8; 24];
    for b in key.iter_mut().chain(nonce.iter_mut()) {
        *b = rng.next() as u8;
    }
    (key, nonce)
}

pub struct Demo {
    pub key: [u8; 32],
    pub nonce: [u8; 24],
    pub plain: Vec<u8>,
    pub sealed: Sealed,
    pub opened_ok: bool,
    pub tamper_ct_rejected: bool,
    pub tamper_tag_rejected: bool,
    pub wrong_key_rejected: bool,
    pub wrong_nonce_rejected: bool,
}

pub fn demo(seed: u64, text: &str) -> Demo {
    let (key, nonce) = generate(seed);
    let plain = text.as_bytes().to_vec();
    let sealed = seal(&key, &nonce, &plain);
    let opened_ok = open(&key, &nonce, &sealed.boxed).as_deref() == Some(plain.as_slice());
    let mut bad = sealed.boxed.clone();
    if bad.len() > 16 {
        bad[16] ^= 1;
    } else {
        bad.push(1);
    }
    let tamper_ct_rejected = open(&key, &nonce, &bad).is_none();
    let mut bad_tag = sealed.boxed.clone();
    bad_tag[0] ^= 1;
    let tamper_tag_rejected = open(&key, &nonce, &bad_tag).is_none();
    let mut key2 = key;
    key2[0] ^= 1;
    let wrong_key_rejected = open(&key2, &nonce, &sealed.boxed).is_none();
    let mut nonce2 = nonce;
    nonce2[0] ^= 1;
    let wrong_nonce_rejected = open(&key, &nonce2, &sealed.boxed).is_none();
    Demo {
        key,
        nonce,
        plain,
        sealed,
        opened_ok,
        tamper_ct_rejected,
        tamper_tag_rejected,
        wrong_key_rejected,
        wrong_nonce_rejected,
    }
}

// ------------------------------------------------- nonce-reuse forgery
// 48-byte messages: ciphertext degree 3 in the general
// solver (not the two-block quadratic special case).

pub const REUSE_P1: &str = "SAIL AT DAWN WITH THE TIDE, CARRY SEALED ORDERS!";
pub const REUSE_P2: &str = "WEATHER IS TURNING BAD, HOLD IN PORT UNTIL DAWN!";
pub const REUSE_P3: &str = "OPEN THE GATE AT ONCE AND LET THE CONVOY THROUGH";

pub struct ReuseCase {
    pub control: bool,
    pub key: [u8; 32],
    pub nonce: [u8; 24],
    pub plain1: Vec<u8>,
    pub plain2: Vec<u8>,
    pub plain3_forged: Vec<u8>,
    pub cipher1: Vec<u8>,
    pub tag1: [u8; 16],
    pub cipher2: Vec<u8>,
    pub tag2: [u8; 16],
    pub recovered_plain2: Vec<u8>,
    pub plain2_recovery_exact: bool,
    pub true_r: pp::Fe,
    pub true_s: [u8; 16],
}

/// Seeded reuse case. Control: second message sealed
/// under nonce+1 (fresh nonce), so neither keystream
/// nor Poly1305 key is reused; the same attack must
/// produce no survivor and no accepted forgery.
pub fn reuse_case(seed: u64, control: bool) -> ReuseCase {
    let (key, nonce) = generate(seed);
    let plain1 = REUSE_P1.as_bytes().to_vec();
    let plain2 = REUSE_P2.as_bytes().to_vec();
    let plain3 = REUSE_P3.as_bytes().to_vec();
    let s1 = seal(&key, &nonce, &plain1);
    let nonce2 = if control {
        let mut n = nonce;
        n[0] = n[0].wrapping_add(1);
        n
    } else {
        nonce
    };
    let s2 = seal(&key, &nonce2, &plain2);
    let recovered_plain2: Vec<u8> = s2
        .ciphertext
        .iter()
        .zip(s1.ciphertext.iter().zip(plain1.iter()))
        .map(|(c2, (c1, p1))| c2 ^ c1 ^ p1)
        .collect();
    let (true_r, true_s) = pp::split_key(&s1.poly_key);
    ReuseCase {
        control,
        key,
        nonce,
        plain2_recovery_exact: recovered_plain2 == plain2,
        plain1,
        plain2,
        plain3_forged: plain3,
        cipher1: s1.ciphertext,
        tag1: s1.tag,
        cipher2: s2.ciphertext,
        tag2: s2.tag,
        recovered_plain2,
        true_r,
        true_s,
    }
}

pub struct ReuseAssessment {
    pub unique_roots: usize,
    pub reproducing_both: usize,
    pub clamped_candidates: usize,
    pub survivors: usize,
    pub recovered_r: Option<pp::Fe>,
    pub recovered_s: Option<[u8; 16]>,
    pub r_matches: bool,
    pub s_matches: bool,
    pub forged_cipher3: Vec<u8>,
    pub forged_tag3: Option<[u8; 16]>,
    pub forgery_accepted: bool,
    pub forged_opened_plain: Option<Vec<u8>>,
}

/// Assess candidates against a case: clamp + both-tags
/// filter, recover (r, s), forge the chosen third
/// message (keystream from known P1/C1, tag from
/// recovered (r, s) over the forged ciphertext), and
/// hand it to the real opener.
pub fn assess_candidates(case: &ReuseCase, candidates: &[pp::Candidate]) -> ReuseAssessment {
    let survivors: Vec<&pp::Candidate> = candidates
        .iter()
        .filter(|c| c.clamped && c.reproduces_both)
        .collect();
    let first = survivors.first().copied();
    let keystream: Vec<u8> = case
        .cipher1
        .iter()
        .zip(case.plain1.iter())
        .map(|(c, p)| c ^ p)
        .collect();
    let forged_cipher3: Vec<u8> = case
        .plain3_forged
        .iter()
        .zip(keystream.iter())
        .map(|(p, k)| p ^ k)
        .collect();
    let forged_tag3 = first.map(|c| pp::tag_rs(&c.r, &c.s, &forged_cipher3));
    let forged_opened_plain = forged_tag3.and_then(|t| {
        let mut boxed = t.to_vec();
        boxed.extend_from_slice(&forged_cipher3);
        open(&case.key, &case.nonce, &boxed)
    });
    ReuseAssessment {
        unique_roots: candidates.len(),
        reproducing_both: candidates.iter().filter(|c| c.reproduces_both).count(),
        clamped_candidates: candidates.iter().filter(|c| c.clamped).count(),
        survivors: survivors.len(),
        recovered_r: first.map(|c| c.r),
        recovered_s: first.map(|c| c.s),
        r_matches: first.map(|c| c.r == case.true_r).unwrap_or(false),
        s_matches: first.map(|c| c.s == case.true_s).unwrap_or(false),
        forgery_accepted: forged_opened_plain.as_deref()
            == Some(case.plain3_forged.as_slice()),
        forged_cipher3,
        forged_tag3,
        forged_opened_plain,
    }
}

/// UI final chunk: rebuild candidates from root hexes
/// collected per delta chunk, deduplicate and assess in
/// the core (JS transports hexes only).
pub fn assess_root_hexes(case: &ReuseCase, root_hexes: &[String]) -> ReuseAssessment {
    let mut candidates: Vec<pp::Candidate> = Vec::new();
    for h in root_hexes {
        if let Some(r) = pp::fe_from_hex(h) {
            if candidates.iter().any(|c: &pp::Candidate| c.r == r) {
                continue;
            }
            let p1 = pp::poly_eval(&r, &case.cipher1);
            let p1_low = p1[0] as u128 | ((p1[1] as u128) << 64);
            let s = u128::from_le_bytes(case.tag1)
                .wrapping_sub(p1_low)
                .to_le_bytes();
            candidates.push(pp::Candidate {
                delta: 0,
                r,
                s,
                clamped: pp::is_clamped(&r),
                reproduces_both: pp::tag_rs(&r, &s, &case.cipher1) == case.tag1
                    && pp::tag_rs(&r, &s, &case.cipher2) == case.tag2,
            });
        }
    }
    assess_candidates(case, &candidates)
}

pub struct ReuseDemo {
    pub case: ReuseCase,
    pub recovery: pp::GeneralRecovery,
    pub assessment: ReuseAssessment,
    pub control_case: ReuseCase,
    pub control_recovery: pp::GeneralRecovery,
    pub control_assessment: ReuseAssessment,
}

pub fn reuse_demo(seed: u64) -> ReuseDemo {
    let case = reuse_case(seed, false);
    let recovery = pp::recover_general(&case.cipher1, &case.tag1, &case.cipher2, &case.tag2, seed);
    let assessment = assess_candidates(&case, &recovery.candidates);
    let control_case = reuse_case(seed, true);
    let control_recovery = pp::recover_general(
        &control_case.cipher1,
        &control_case.tag1,
        &control_case.cipher2,
        &control_case.tag2,
        seed,
    );
    let control_assessment = assess_candidates(&control_case, &control_recovery.candidates);
    ReuseDemo {
        case,
        recovery,
        assessment,
        control_case,
        control_recovery,
        control_assessment,
    }
}

// ------------------------------------------------------------ birthday

pub struct BirthdayRow {
    pub name: &'static str,
    pub nonce_bits: usize,
    pub messages_log2: f64,
    /// Collision probability for random nonces.
    pub prob: f64,
    pub log10_prob: f64,
}

/// P(at least one collision) for n = 2^messages_log2
/// uniform random nonces in 2^bits:
/// 1 - exp(-n(n-1)/(2*2^bits)). Computed via the
/// exponent x = n(n-1)/2^(bits+1) in log space so the
/// 192-bit row does not underflow to a fake exact 0 in
/// log10 (prob itself may underflow only far beyond the
/// rows shown).
pub fn collision_prob(nonce_bits: usize, messages_log2: f64) -> (f64, f64) {
    // log2(x), x = n(n-1) / 2^(bits+1), n = 2^m:
    // log2(x) = 2m - (bits+1) + log2(1 - 2^-m).
    let m = messages_log2;
    let log2_x = 2.0 * m - (nonce_bits as f64 + 1.0) + (1.0 - 2f64.powf(-m)).log2();
    let x = 2f64.powf(log2_x);
    let prob = if x < 1e-4 {
        // 1 - exp(-x) = x - x^2/2 + ...; x alone is
        // accurate to relative x/2 < 5e-5 here, and the
        // series keeps log10 honest.
        x * (1.0 - x / 2.0)
    } else {
        1.0 - (-x).exp()
    };
    (prob, prob.log10())
}

pub fn birthday_rows() -> Vec<BirthdayRow> {
    let mut rows = Vec::new();
    for (name, bits) in [
        ("Salsa20 nonce", 64usize),
        ("ChaCha20 nonce (RFC 8439)", 96),
        ("XSalsa20 nonce", 192),
    ] {
        for m in [20.0f64, 32.0, 48.0] {
            let (prob, log10_prob) = collision_prob(bits, m);
            rows.push(BirthdayRow {
                name,
                nonce_bits: bits,
                messages_log2: m,
                prob,
                log10_prob,
            });
        }
    }
    rows
}

// ------------------------------------------------- HSalsa20 avalanche

/// Sum of flipped subkey bits over trials
/// start..start+trials, flipping one random KEY bit
/// (key_sum) and, on the same trial material, one
/// random INPUT bit (input_sum). Ideal mean 128/256.
pub fn hsalsa_avalanche_partial(seed: u64, start: usize, trials: usize) -> (u64, u64) {
    let mut key_sum = 0u64;
    let mut input_sum = 0u64;
    for t in start..start + trials {
        let mut rng = Rng::new(
            seed ^ 0x4853_414c_5341_4156 ^ (t as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15),
        );
        let mut key = [0u8; 32];
        let mut input = [0u8; 16];
        for b in key.iter_mut().chain(input.iter_mut()) {
            *b = rng.next() as u8;
        }
        let kbit = rng.below(256);
        let ibit = rng.below(128);
        let base = hsalsa20(&key, &input);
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
        key_sum += flipped(&base, &hsalsa20(&key2, &input));
        input_sum += flipped(&base, &hsalsa20(&key, &input2));
    }
    (key_sum, input_sum)
}

pub struct Stats {
    pub avalanche_trials: usize,
    pub hsalsa_key_mean_bits: f64,
    pub hsalsa_input_mean_bits: f64,
    pub birthday: Vec<BirthdayRow>,
}

pub fn stats(seed: u64) -> Stats {
    let trials = 512;
    let (ks, is) = hsalsa_avalanche_partial(seed, 0, trials);
    Stats {
        avalanche_trials: trials,
        hsalsa_key_mean_bits: ks as f64 / trials as f64,
        hsalsa_input_mean_bits: is as f64 / trials as f64,
        birthday: birthday_rows(),
    }
}

// ------------------------------------------------------- contrast table

pub struct AeadContrastRow {
    pub name: &'static str,
    pub nonce: &'static str,
    pub key: &'static str,
    pub tag: &'static str,
    pub poly_key_derivation: &'static str,
    pub mac_input: &'static str,
    pub reuse: &'static str,
}

pub fn aead_contrast_rows() -> Vec<AeadContrastRow> {
    vec![
        AeadContrastRow {
            name: "ChaCha20-Poly1305 (RFC 8439 2.8, v0.27.0)",
            nonce: "96-bit (12 B); random choice needs care well before 2^48 messages",
            key: "256-bit",
            tag: "128-bit Poly1305, appended (ciphertext || tag)",
            poly_key_derivation: "first 32 bytes of ChaCha20 block at counter 0; encryption from counter 1",
            mac_input: "AAD || pad16 || ciphertext || pad16 || len(AAD) || len(ct) (AAD supported)",
            reuse: "compound: keystream + Poly1305 key reused; recovery needs known MAC inputs",
        },
        AeadContrastRow {
            name: "XSalsa20-Poly1305 secretbox (NaCl, v0.30.0)",
            nonce: "192-bit (24 B); safe to pick at random (collision ~2^-129 at 2^32 messages)",
            key: "256-bit (HSalsa20 subkey from key + nonce[0..16])",
            tag: "128-bit Poly1305, prepended (tag || ciphertext; padded API adds 16 zero bytes)",
            poly_key_derivation: "first 32 XSalsa20 keystream bytes; encryption from keystream offset 32",
            mac_input: "ciphertext only (no AAD, no length block)",
            reuse: "compound: keystream + Poly1305 key reused; recovery straight from the two ciphertexts",
        },
    ]
}

pub fn xsalsa_keyspace_rows() -> Vec<KeyspaceRow> {
    vec![
        KeyspaceRow {
            name: "XSalsa20 key",
            total: "2^256".into(),
            log10: 256.0 * std::f64::consts::LOG10_2,
            note: "256-bit key; HSalsa20 subkey also 256-bit, avalanche ~128/256 bits per flipped input bit",
        },
        KeyspaceRow {
            name: "Nonce space per key",
            total: "2^192".into(),
            log10: 192.0 * std::f64::consts::LOG10_2,
            note: "192-bit nonce: random choice safe; collision ~2^-129 at 2^32 messages (Salsa20 64-bit: ~0.39)",
        },
        KeyspaceRow {
            name: "Blocks per (key, nonce)",
            total: "2^64 blocks".into(),
            log10: 64.0 * std::f64::consts::LOG10_2,
            note: "Salsa20 64-bit counter under the subkey; secretbox spends keystream bytes 0..32 on the Poly1305 key",
        },
        KeyspaceRow {
            name: "Tag",
            total: "2^128 (16 bytes)".into(),
            log10: 128.0 * std::f64::consts::LOG10_2,
            note: "Poly1305 over ciphertext only; forgery bound 8*ceil(L/16)/2^106 as v0.27.0 (clamped r)",
        },
    ]
}

pub fn hex(b: &[u8]) -> String {
    hex_bytes(b)
}
