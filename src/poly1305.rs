//! Poly1305 + ChaCha20-Poly1305 AEAD, forgery angle
//! only (v0.27.0; general long-message root finding
//! v0.28.0).
//!
//! DIVISION OF LABOUR (Boyko's overlap rule, 2026-12-21;
//! CRYPTOGRAPHER-OVERLAP.md): Boyko chose this expansion
//! to complete the ChaCha20-Poly1305 AEAD attack story
//! begun in v0.26.0. Construction / trace exploration of
//! modern primitives is his Cryptographer repo
//! (github.com/BoykoNeov/Cryptographer); this lab does
//! measurement and forgery only, and cross-links it.
//! Boyko is copyright holder of both repos and said the
//! licence does not matter for his own repos; even so,
//! this module is implemented here in Rust from the
//! public standard, RFC 8439 (Nir & Langley, 2018),
//! sections 2.5-2.8, and Cryptographer is credited.
//! Poly1305 itself: Bernstein, "The Poly1305-AES
//! message-authentication code" (FSE 2005).
//!
//! What is measured here:
//! - Exact Poly1305 (clamp r, arithmetic mod
//!   p = 2^130 - 5, zero-crate: three u64 limbs with
//!   u128 products and the fold 2^130 = 5 (mod p)) and
//!   the RFC 8439 section 2.8 AEAD construction
//!   (one-time key = first 32 bytes of the ChaCha20
//!   block at counter 0, encryption from counter 1,
//!   tag over AAD || pad16 || ciphertext || pad16 ||
//!   len(AAD) || len(ciphertext), lengths 64-bit
//!   little-endian). Anchored to the RFC's own vectors:
//!   section 2.5.2 Poly1305 tag and section 2.8.2 AEAD
//!   ciphertext + tag, both exact; the section 2.5.2
//!   tag was also cross-checked against OpenSSL 3.0.13
//!   (`openssl mac -macopt hexkey:... Poly1305`).
//! - One-time-key reuse: two messages under the same
//!   (r, s) give a polynomial equation for r. The tag
//!   is (P(r) + s) mod 2^128, so subtracting two tags
//!   leaves P1(r) - P2(r) = (t1 - t2) + delta*2^128
//!   (mod p) for an unknown small integer delta in
//!   -4..=4 (the dropped top bits). For two-block
//!   messages this is a quadratic over GF(p), solved
//!   exactly here: p = 3 (mod 4), so square roots are
//!   a^((p+1)/4) = a^(2^128 - 1). Candidates are
//!   filtered by the clamp and by reproducing both
//!   tags; the survivor's s follows from either tag,
//!   and a tag for a third message is then forged and
//!   verified. That was the v0.27.0 two-block scope;
//!   v0.28.0 (below) removes it.
//! - AEAD nonce reuse as a compound failure: the same
//!   (key, nonce) reuses BOTH the ChaCha20 keystream
//!   (v0.26.0 two-time pad) and the Poly1305 one-time
//!   key. With short messages (empty AAD, <= 16-byte
//!   ciphertext, so the MAC input is two blocks) the
//!   quadratic recovery above applies to the known MAC
//!   inputs, and the attacker forges a complete third
//!   AEAD message -- chosen plaintext encrypted with
//!   the recovered keystream, tag forged with the
//!   recovered (r, s) -- which the real opener accepts.
//! - Forgery probability: Bernstein's bound for one
//!   forgery attempt against messages of at most L
//!   bytes is 8*ceil(L/16) / 2^106 (the difference
//!   polynomial has at most ceil(L/16) roots, the tag
//!   truncation gives up to 8 target values, and the
//!   clamp leaves exactly 2^106 possible r values:
//!   22 of 128 bits are forced zero, so r < 2^124 with
//!   106 bits of entropy). Measured at small scale by
//!   guessing truncated tags: a t-bit truncated tag is
//!   guessed with probability 2^-t per attempt, and
//!   the seeded count is compared with that rate.
//!   Wrong-key, wrong-tag and tamper controls reject.
//!
//! - General root finding (v0.28.0, Boyko chose):
//!   the same tag-difference equation at arbitrary
//!   message length. With q = ceil(L/16) blocks the
//!   difference polynomial has degree at most q (the
//!   constant term carries the tag difference). The
//!   dropped-top-bits delta still ranges over
//!   -4..=4 at ANY length: P(r) is reduced mod p
//!   before the pad is added, so tag = (P(r)+s)
//!   mod 2^128 with P(r) < p < 2^130 and s < 2^128
//!   gives P(r)+s = tag + m*2^128 for m in 0..=4,
//!   and delta = m1-m2. Roots of each delta
//!   polynomial over GF(p) are found properly:
//!   g = gcd(f, x^p - x) is exactly the product of
//!   the distinct linear factors of f over GF(p)
//!   (x^p - x splits with every field element as a
//!   simple root), computed by binary polynomial
//!   exponentiation mod f; g is then split into
//!   linear factors by Cantor-Zassenhaus
//!   equal-degree splitting (random a, gcd(g,
//!   a^((p-1)/2) - 1), seeded RNG). Zero-crate,
//!   reusing the limb field arithmetic above.
//!   Complexity per delta: O(log p * d^2) field
//!   multiplications for x^p mod f (130 squarings
//!   of degree-<d polynomials, naive multiply +
//!   reduce), O(d^2) for the gcd, and splitting
//!   work governed by k = number of roots found
//!   (expected small; see below), not by d.
//!   Measured at 16/64/256/1024 bytes (degree
//!   1/4/16/64): roots over the nine deltas,
//!   unique roots reproducing both tags (automatic
//!   for any root, since s is derived from tag 1 --
//!   the clamp is the real discriminator),
//!   clamped survivors, s recovery, third-message
//!   forgery accepted at each length, work counts
//!   (field multiplications) for scaling, plus a
//!   different-key control. Candidate counts vs
//!   Bernstein: the worst case is degree-many roots
//!   per delta (<= 9d candidates; Bernstein's bound
//!   numerator is 8*ceil(L/16), the same linear-in-
//!   degree worst case), but for random messages
//!   the expected root count is about one per delta
//!   regardless of degree (each field element is a
//!   root with probability ~1/p), so the measured
//!   candidate count stays O(1) while the work
//!   grows ~d^2. Root count ~ degree happens for
//!   constructed/adversarial polynomials, shown
//!   exactly by a degree-16 product of 16 known
//!   linear factors returning all 16 roots.
//!
//! This is a teaching/measurement implementation, not
//! production cryptography: tag comparison folds all
//! bytes, but no constant-time claim is made for the
//! limb arithmetic.

use crate::chacha;
use crate::machine::Rng;
use crate::massmarket::hex_bytes;
use crate::origins::KeyspaceRow;

pub const DEFAULT_SEED: u64 = 2005;

// ------------------------------------------------------------ GF(p)
// p = 2^130 - 5. Values are three little-endian u64
// limbs, always reduced (< p). Products use u128.

pub type Fe = [u64; 3];

pub const P: Fe = [u64::MAX - 4, u64::MAX, 3];
pub const ZERO: Fe = [0, 0, 0];
pub const ONE: Fe = [1, 0, 0];

fn cmp_fe(a: &Fe, b: &Fe) -> core::cmp::Ordering {
    for i in (0..3).rev() {
        match a[i].cmp(&b[i]) {
            core::cmp::Ordering::Equal => continue,
            o => return o,
        }
    }
    core::cmp::Ordering::Equal
}

fn sub_raw(a: &Fe, b: &Fe) -> Fe {
    // a >= b assumed.
    let mut out = [0u64; 3];
    let mut borrow = 0u64;
    for i in 0..3 {
        let (d1, b1) = a[i].overflowing_sub(b[i]);
        let (d2, b2) = d1.overflowing_sub(borrow);
        out[i] = d2;
        borrow = (b1 || b2) as u64;
    }
    out
}

pub fn add_mod(a: &Fe, b: &Fe) -> Fe {
    let mut out = [0u64; 3];
    let mut carry = 0u128;
    for i in 0..3 {
        let t = a[i] as u128 + b[i] as u128 + carry;
        out[i] = t as u64;
        carry = t >> 64;
    }
    if cmp_fe(&out, &P) != core::cmp::Ordering::Less {
        out = sub_raw(&out, &P);
    }
    out
}

pub fn sub_mod(a: &Fe, b: &Fe) -> Fe {
    if cmp_fe(a, b) == core::cmp::Ordering::Less {
        // a + p - b, computed limbwise (a + p < 2^131
        // fits the three limbs).
        let mut t = [0u64; 3];
        let mut carry = 0u128;
        for i in 0..3 {
            let v = a[i] as u128 + P[i] as u128 + carry;
            t[i] = v as u64;
            carry = v >> 64;
        }
        sub_raw(&t, b)
    } else {
        sub_raw(a, b)
    }
}

pub fn neg_mod(a: &Fe) -> Fe {
    if *a == ZERO {
        ZERO
    } else {
        sub_raw(&P, a)
    }
}

/// Reduce a six-limb value modulo p by folding at
/// 2^130: x = lo + hi*2^130 = lo + 5*hi (mod p).
fn reduce_wide(x: &[u64; 6]) -> Fe {
    let mut cur = *x;
    // Two folds suffice for x < p^2 < 2^260; loop a
    // fixed few times and finish with conditional
    // subtraction so the result is certainly < p.
    for _ in 0..3 {
        if cur[2] < 4 && cur[3] == 0 && cur[4] == 0 && cur[5] == 0 {
            break;
        }
        let lo: Fe = [cur[0], cur[1], cur[2] & 0x3];
        let hi: [u64; 4] = [
            (cur[2] >> 2) | (cur[3] << 62),
            (cur[3] >> 2) | (cur[4] << 62),
            (cur[4] >> 2) | (cur[5] << 62),
            cur[5] >> 2,
        ];
        // cur = lo + 5*hi
        let mut next = [0u64; 6];
        let mut carry = 0u128;
        for i in 0..4 {
            let lo_i = if i < 3 { lo[i] as u128 } else { 0 };
            let t = lo_i + 5 * hi[i] as u128 + carry;
            next[i] = t as u64;
            carry = t >> 64;
        }
        next[4] = carry as u64;
        cur = next;
    }
    let mut out: Fe = [cur[0], cur[1], cur[2]];
    while cmp_fe(&out, &P) != core::cmp::Ordering::Less {
        out = sub_raw(&out, &P);
    }
    out
}

pub fn mul_mod(a: &Fe, b: &Fe) -> Fe {
    let mut prod = [0u64; 6];
    for i in 0..3 {
        let mut carry = 0u128;
        for j in 0..3 {
            let t = prod[i + j] as u128 + a[i] as u128 * b[j] as u128 + carry;
            prod[i + j] = t as u64;
            carry = t >> 64;
        }
        prod[i + 3] = carry as u64;
    }
    reduce_wide(&prod)
}

/// a^e mod p, exponent as three limbs.
pub fn pow_mod(a: &Fe, e: &Fe) -> Fe {
    let mut result = ONE;
    let mut base = *a;
    for i in 0..192 {
        if (e[i / 64] >> (i % 64)) & 1 == 1 {
            result = mul_mod(&result, &base);
        }
        if i != 191 {
            base = mul_mod(&base, &base);
        }
    }
    result
}

pub fn inv_mod(a: &Fe) -> Option<Fe> {
    if *a == ZERO {
        return None;
    }
    // p - 2 = 2^130 - 7.
    let e: Fe = [u64::MAX - 6, u64::MAX, 3];
    Some(pow_mod(a, &e))
}

/// Square root mod p. p = 3 (mod 4), so a root, if one
/// exists, is a^((p+1)/4) = a^(2^128 - 1). Returns
/// None for non-residues (checked by squaring).
pub fn sqrt_mod(a: &Fe) -> Option<Fe> {
    if *a == ZERO {
        return Some(ZERO);
    }
    let e: Fe = [u64::MAX, u64::MAX, 0]; // 2^128 - 1
    let r = pow_mod(a, &e);
    if mul_mod(&r, &r) == *a {
        Some(r)
    } else {
        None
    }
}

pub fn fe_from_u64(v: u64) -> Fe {
    [v, 0, 0]
}

/// Little-endian bytes (<= 16) plus an optional extra
/// 1 bit at position 8*len -- the Poly1305 block
/// encoding. Result is < 2^129, reduced mod p.
pub fn fe_from_block(block: &[u8]) -> Fe {
    let mut limbs = [0u64; 6];
    for (i, &byte) in block.iter().enumerate() {
        limbs[i / 8] |= (byte as u64) << (8 * (i % 8));
    }
    let bit = 8 * block.len();
    limbs[bit / 64] |= 1u64 << (bit % 64);
    reduce_wide(&limbs)
}

pub fn fe_from_bytes16(b: &[u8; 16]) -> Fe {
    let mut out = [0u64; 3];
    out[0] = u64::from_le_bytes(b[0..8].try_into().unwrap());
    out[1] = u64::from_le_bytes(b[8..16].try_into().unwrap());
    out
}

/// Low 128 bits as 16 little-endian bytes.
pub fn fe_low16(a: &Fe) -> [u8; 16] {
    let mut out = [0u8; 16];
    out[0..8].copy_from_slice(&a[0].to_le_bytes());
    out[8..16].copy_from_slice(&a[1].to_le_bytes());
    out
}

pub fn fe_hex(a: &Fe) -> String {
    if a[2] == 0 {
        format!("{:016x}{:016x}", a[1], a[0])
    } else {
        format!("{:x}{:016x}{:016x}", a[2], a[1], a[0])
    }
}

// ------------------------------------------------------------ Poly1305

/// RFC 8439 section 2.5.1 clamp: top four bits of
/// r[3], r[7], r[11], r[15] clear; bottom two bits of
/// r[4], r[8], r[12] clear. 22 bits forced zero, so
/// r < 2^124 and there are exactly 2^106 clamped r.
pub fn clamp_r_bytes(key_r: &[u8; 16]) -> [u8; 16] {
    let mut r = *key_r;
    r[3] &= 15;
    r[7] &= 15;
    r[11] &= 15;
    r[15] &= 15;
    r[4] &= 252;
    r[8] &= 252;
    r[12] &= 252;
    r
}

pub fn clamp_bits_cleared() -> usize {
    4 * 4 + 3 * 2
}

pub fn r_entropy_bits() -> usize {
    128 - clamp_bits_cleared()
}

pub fn is_clamped(r: &Fe) -> bool {
    if r[2] != 0 {
        return false;
    }
    let b = fe_low16(r);
    clamp_r_bytes(&b) == b
}

pub fn split_key(key: &[u8; 32]) -> (Fe, [u8; 16]) {
    let mut rb = [0u8; 16];
    rb.copy_from_slice(&key[0..16]);
    let r = fe_from_bytes16(&clamp_r_bytes(&rb));
    let mut s = [0u8; 16];
    s.copy_from_slice(&key[16..32]);
    (r, s)
}

/// Polynomial value P(r) = sum c_i r^(q+1-i) mod p,
/// evaluated as acc = (acc + c_i) * r per block.
pub fn poly_eval(r: &Fe, msg: &[u8]) -> Fe {
    let mut acc = ZERO;
    for block in msg.chunks(16) {
        acc = mul_mod(&add_mod(&acc, &fe_from_block(block)), r);
    }
    acc
}

/// Tag from explicit (r, s): (P(r) + s) mod 2^128,
/// little-endian. s is the raw 16-byte pad.
pub fn tag_rs(r: &Fe, s: &[u8; 16], msg: &[u8]) -> [u8; 16] {
    let acc = poly_eval(r, msg);
    let sum = (acc[0] as u128 | ((acc[1] as u128) << 64))
        .wrapping_add(u128::from_le_bytes(*s));
    sum.to_le_bytes()
}

pub fn tag(key: &[u8; 32], msg: &[u8]) -> [u8; 16] {
    let (r, s) = split_key(key);
    tag_rs(&r, &s, msg)
}

/// Verify by recomputing and folding all byte
/// differences (no early exit; no constant-time claim
/// for the arithmetic itself).
pub fn verify(key: &[u8; 32], msg: &[u8], given: &[u8; 16]) -> bool {
    let want = tag(key, msg);
    let mut diff = 0u8;
    for i in 0..16 {
        diff |= want[i] ^ given[i];
    }
    diff == 0
}

// ------------------------------------------------------------ AEAD

pub fn one_time_key(key: &[u8; 32], nonce: &[u8; 12]) -> [u8; 32] {
    let block = chacha::block(key, nonce, 0);
    let mut otk = [0u8; 32];
    otk.copy_from_slice(&block[0..32]);
    otk
}

fn pad16_len(len: usize) -> usize {
    if len % 16 == 0 {
        0
    } else {
        16 - len % 16
    }
}

/// RFC 8439 section 2.8 MAC input:
/// AAD || pad16(AAD) || ciphertext || pad16(ct) ||
/// len(AAD) as u64 LE || len(ct) as u64 LE.
pub fn mac_data(aad: &[u8], ciphertext: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(
        aad.len() + pad16_len(aad.len()) + ciphertext.len() + pad16_len(ciphertext.len()) + 16,
    );
    out.extend_from_slice(aad);
    out.resize(out.len() + pad16_len(aad.len()), 0);
    out.extend_from_slice(ciphertext);
    out.resize(out.len() + pad16_len(ciphertext.len()), 0);
    out.extend_from_slice(&(aad.len() as u64).to_le_bytes());
    out.extend_from_slice(&(ciphertext.len() as u64).to_le_bytes());
    out
}

pub struct Sealed {
    pub ciphertext: Vec<u8>,
    pub tag: [u8; 16],
    pub one_time_key: [u8; 32],
    pub mac_input: Vec<u8>,
}

pub fn aead_seal(key: &[u8; 32], nonce: &[u8; 12], aad: &[u8], plaintext: &[u8]) -> Sealed {
    let otk = one_time_key(key, nonce);
    let ciphertext = chacha::crypt(key, nonce, 1, plaintext);
    let mac_input = mac_data(aad, &ciphertext);
    let tag = tag(&otk, &mac_input);
    Sealed {
        ciphertext,
        tag,
        one_time_key: otk,
        mac_input,
    }
}

/// Open: verify the tag first; plaintext is produced
/// only on success.
pub fn aead_open(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    ciphertext: &[u8],
    given_tag: &[u8; 16],
) -> Option<Vec<u8>> {
    let otk = one_time_key(key, nonce);
    if !verify(&otk, &mac_data(aad, ciphertext), given_tag) {
        return None;
    }
    Some(chacha::crypt(key, nonce, 1, ciphertext))
}

// ------------------------------------------------------------ RFC vectors

pub const RFC_POLY_KEY_HEX: &str =
    "85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b";
pub const RFC_POLY_MSG: &str = "Cryptographic Forum Research Group";
pub const RFC_POLY_TAG_HEX: &str = "a8061dc1305136c6c22b8baf0c0127a9";
pub const RFC_POLY_R_HEX: &str = "0806d5400e52447c036d555408bed685";
// s as stored bytes (little-endian pad); as an integer
// it is 0x1bf54941aff6bf4afdb20dfb8a800301.
pub const RFC_POLY_S_HEX: &str = "0103808afb0db2fd4abff6af4149f51b";

pub const RFC_AEAD_AAD_HEX: &str = "50515253c0c1c2c3c4c5c6c7";
pub const RFC_AEAD_NONCE_HEX: &str = "070000004041424344454647";
pub const RFC_AEAD_OTK_HEX: &str =
    "7bac2b252db447af09b67a55a4e955840ae1d6731075d9eb2a9375783ed553ff";
pub const RFC_AEAD_CIPHER_HEX: &str = "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d63\
dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b3692\
ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc3ff\
4def08e4b7a9de576d26586cec64b6116";
pub const RFC_AEAD_TAG_HEX: &str = "1ae10b594f09e26a7e902ecbd0600691";

pub fn hex_to_bytes(s: &str) -> Vec<u8> {
    let clean: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    (0..clean.len() / 2)
        .map(|i| u8::from_str_radix(&clean[2 * i..2 * i + 2], 16).unwrap_or(0))
        .collect()
}

pub fn rfc_poly_vector() -> ([u8; 32], [u8; 16]) {
    let k = hex_to_bytes(RFC_POLY_KEY_HEX);
    let mut key = [0u8; 32];
    key.copy_from_slice(&k);
    (key, tag(&key, RFC_POLY_MSG.as_bytes()))
}

pub fn rfc_aead_vector() -> Sealed {
    let mut key = [0u8; 32];
    for (i, b) in key.iter_mut().enumerate() {
        *b = 0x80 + i as u8;
    }
    let n = hex_to_bytes(RFC_AEAD_NONCE_HEX);
    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(&n);
    let aad = hex_to_bytes(RFC_AEAD_AAD_HEX);
    aead_seal(&key, &nonce, &aad, chacha::RFC_PLAIN.as_bytes())
}

// ------------------------------------------------------------ seeded demo

pub fn generate(seed: u64) -> ([u8; 32], [u8; 12]) {
    // Distinct stream from chacha::generate so the two
    // demos do not share key material by accident.
    let mut rng = Rng::new(seed ^ 0x504f_4c59_3133_3035);
    let mut key = [0u8; 32];
    let mut nonce = [0u8; 12];
    for b in key.iter_mut().chain(nonce.iter_mut()) {
        *b = rng.next() as u8;
    }
    (key, nonce)
}

pub struct Demo {
    pub key: [u8; 32],
    pub nonce: [u8; 12],
    pub aad: Vec<u8>,
    pub plain: Vec<u8>,
    pub sealed: Sealed,
    pub opened_ok: bool,
    pub tamper_ct_rejected: bool,
    pub tamper_tag_rejected: bool,
    pub tamper_aad_rejected: bool,
    pub wrong_key_rejected: bool,
    pub wrong_nonce_rejected: bool,
}

pub fn demo(seed: u64, text: &str) -> Demo {
    let (key, nonce) = generate(seed);
    let aad = b"enigma-lab aead demo".to_vec();
    let plain = text.as_bytes().to_vec();
    let sealed = aead_seal(&key, &nonce, &aad, &plain);
    let opened_ok =
        aead_open(&key, &nonce, &aad, &sealed.ciphertext, &sealed.tag).as_deref()
            == Some(plain.as_slice());
    let mut bad_ct = sealed.ciphertext.clone();
    if bad_ct.is_empty() {
        bad_ct.push(1);
    } else {
        bad_ct[0] ^= 1;
    }
    let tamper_ct_rejected = aead_open(&key, &nonce, &aad, &bad_ct, &sealed.tag).is_none();
    let mut bad_tag = sealed.tag;
    bad_tag[0] ^= 1;
    let tamper_tag_rejected =
        aead_open(&key, &nonce, &aad, &sealed.ciphertext, &bad_tag).is_none();
    let tamper_aad_rejected =
        aead_open(&key, &nonce, b"enigma-lab aead demx", &sealed.ciphertext, &sealed.tag)
            .is_none();
    let mut key2 = key;
    key2[0] ^= 1;
    let wrong_key_rejected =
        aead_open(&key2, &nonce, &aad, &sealed.ciphertext, &sealed.tag).is_none();
    let mut nonce2 = nonce;
    nonce2[0] ^= 1;
    let wrong_nonce_rejected =
        aead_open(&key, &nonce2, &aad, &sealed.ciphertext, &sealed.tag).is_none();
    Demo {
        key,
        nonce,
        aad,
        plain,
        sealed,
        opened_ok,
        tamper_ct_rejected,
        tamper_tag_rejected,
        tamper_aad_rejected,
        wrong_key_rejected,
        wrong_nonce_rejected,
    }
}

// ------------------------------------------------- one-time-key reuse

/// Coefficients of a two-block message: P(r) = c1 r^2 +
/// c2 r. A one-block message is padded with a zero
/// second coefficient by treating c1 as the r term --
/// handled by the caller only for exactly two blocks;
/// this returns None otherwise.
pub fn two_block_coeffs(msg: &[u8]) -> Option<(Fe, Fe)> {
    if msg.len() <= 16 || msg.len() > 32 {
        return None;
    }
    Some((
        fe_from_block(&msg[0..16]),
        fe_from_block(&msg[16..]),
    ))
}

pub struct Candidate {
    pub delta: i32,
    pub r: Fe,
    pub s: [u8; 16],
    pub clamped: bool,
    pub reproduces_both: bool,
}

pub struct ReuseRecovery {
    /// All roots found over delta = -4..=4 (before
    /// filtering), deduplicated by r.
    pub roots_found: usize,
    pub clamped_candidates: usize,
    pub candidates: Vec<Candidate>,
}

/// Recover (r, s) candidates from two messages tagged
/// under the SAME one-time key. Both messages must be
/// two blocks (17..=32 bytes) -- the exact quadratic
/// scope stated in the module docs. Method: for each
/// delta in -4..=4 solve A r^2 + B r - D = 0 (mod p)
/// with A = c11 - c21, B = c12 - c22,
/// D = (t1 - t2) + delta*2^128; square roots via
/// a^(2^128-1) since p = 3 (mod 4). s is derived from
/// the first tag; candidates are marked clamped /
/// reproduces-both for the caller to filter.
pub fn recover_reuse(
    msg1: &[u8],
    tag1: &[u8; 16],
    msg2: &[u8],
    tag2: &[u8; 16],
) -> Option<ReuseRecovery> {
    let (c11, c12) = two_block_coeffs(msg1)?;
    let (c21, c22) = two_block_coeffs(msg2)?;
    let a = sub_mod(&c11, &c21);
    let b = sub_mod(&c12, &c22);
    let t1 = u128::from_le_bytes(*tag1);
    let t2 = u128::from_le_bytes(*tag2);
    // (t1 - t2) mod p, via signed handling in Fe.
    let tdiff = sub_mod(
        &fe_from_bytes16(tag1),
        &fe_from_bytes16(tag2),
    );
    let two128: Fe = [0, 0, 1]; // 2^128
    let mut candidates: Vec<Candidate> = Vec::new();
    let mut roots_found = 0usize;
    for delta in -4i32..=4 {
        let d = if delta >= 0 {
            add_mod(&tdiff, &mul_mod(&fe_from_u64(delta as u64), &two128))
        } else {
            sub_mod(&tdiff, &mul_mod(&fe_from_u64((-delta) as u64), &two128))
        };
        // disc = B^2 + 4 A D
        let disc = add_mod(
            &mul_mod(&b, &b),
            &mul_mod(&fe_from_u64(4), &mul_mod(&a, &d)),
        );
        let Some(root) = sqrt_mod(&disc) else {
            continue;
        };
        let roots: Vec<Fe> = if a == ZERO {
            // Linear fallback B r = D (identical first
            // blocks); not the demo path.
            match inv_mod(&b) {
                Some(binv) => vec![mul_mod(&d, &binv)],
                None => Vec::new(),
            }
        } else {
            let denom_inv = inv_mod(&mul_mod(&fe_from_u64(2), &a))?;
            let neg_b = neg_mod(&b);
            vec![
                mul_mod(&add_mod(&neg_b, &root), &denom_inv),
                mul_mod(&sub_mod(&neg_b, &root), &denom_inv),
            ]
        };
        for r in roots {
            roots_found += 1;
            if candidates.iter().any(|c: &Candidate| c.r == r) {
                continue;
            }
            // s = t1 - P1(r) (mod 2^128)
            let p1 = poly_eval(&r, msg1);
            let p1_low = p1[0] as u128 | ((p1[1] as u128) << 64);
            let s = t1.wrapping_sub(p1_low).to_le_bytes();
            let _ = t2;
            let reproduces_both =
                tag_rs(&r, &s, msg1) == *tag1 && tag_rs(&r, &s, msg2) == *tag2;
            candidates.push(Candidate {
                delta,
                r,
                s,
                clamped: is_clamped(&r),
                reproduces_both,
            });
        }
    }
    let clamped_candidates = candidates.iter().filter(|c| c.clamped).count();
    Some(ReuseRecovery {
        roots_found,
        clamped_candidates,
        candidates,
    })
}

pub const REUSE_M1: &str = "TRANSFER 100 COINS TO ALICE NOW!";
pub const REUSE_M2: &str = "TRANSFER 900 COINS TO MALLORY!! ";
pub const REUSE_M3: &str = "TRANSFER 999 COINS TO ATTACKER! ";

pub struct ReuseDemo {
    pub key: [u8; 32],
    pub true_r: Fe,
    pub msg1: Vec<u8>,
    pub msg2: Vec<u8>,
    pub msg3: Vec<u8>,
    pub tag1: [u8; 16],
    pub tag2: [u8; 16],
    pub true_tag3: [u8; 16],
    pub recovery: ReuseRecovery,
    /// Candidates passing clamp + both tags.
    pub survivors: usize,
    pub recovered_r_matches: bool,
    pub forged_tag3: Option<[u8; 16]>,
    pub forgery_accepted: bool,
    /// Control: same procedure but msg2 tagged under a
    /// DIFFERENT one-time key -- survivors that also
    /// forge msg3 correctly under the first key.
    pub control_survivors: usize,
    pub control_forgery_accepted: bool,
}

pub fn reuse_demo(seed: u64) -> ReuseDemo {
    let (key, _nonce) = generate(seed);
    let (true_r, _s) = split_key(&key);
    let msg1 = REUSE_M1.as_bytes().to_vec();
    let msg2 = REUSE_M2.as_bytes().to_vec();
    let msg3 = REUSE_M3.as_bytes().to_vec();
    let tag1 = tag(&key, &msg1);
    let tag2 = tag(&key, &msg2);
    let true_tag3 = tag(&key, &msg3);
    let recovery = recover_reuse(&msg1, &tag1, &msg2, &tag2).expect("two-block demo");
    let survivors: Vec<&Candidate> = recovery
        .candidates
        .iter()
        .filter(|c| c.clamped && c.reproduces_both)
        .collect();
    let recovered_r_matches = survivors.iter().any(|c| c.r == true_r);
    let forged_tag3 = survivors
        .first()
        .map(|c| tag_rs(&c.r, &c.s, &msg3));
    let forgery_accepted = forged_tag3.map(|t| verify(&key, &msg3, &t)).unwrap_or(false);
    // Control: second tag under a different key.
    let (key2, _) = generate(seed ^ 0x5eed);
    let tag2_wrong = tag(&key2, &msg2);
    let control = recover_reuse(&msg1, &tag1, &msg2, &tag2_wrong).expect("two-block demo");
    let control_survivors = control
        .candidates
        .iter()
        .filter(|c| c.clamped && c.reproduces_both)
        .count();
    let control_forgery_accepted = control
        .candidates
        .iter()
        .filter(|c| c.clamped && c.reproduces_both)
        .any(|c| verify(&key, &msg3, &tag_rs(&c.r, &c.s, &msg3)));
    ReuseDemo {
        key,
        true_r,
        msg1,
        msg2,
        msg3,
        tag1,
        tag2,
        true_tag3,
        survivors: survivors.len(),
        recovery,
        recovered_r_matches,
        forged_tag3,
        forgery_accepted,
        control_survivors,
        control_forgery_accepted,
    }
}

// ------------------------------------------- AEAD nonce-reuse compound

pub const AEAD_REUSE_P1: &str = "SAIL AT DAWN!!!!";
pub const AEAD_REUSE_P2: &str = "WEATHER IS BAD!!";
pub const AEAD_REUSE_P3: &str = "OPEN THE GATE!!!";

pub struct AeadReuseDemo {
    pub key: [u8; 32],
    pub nonce: [u8; 12],
    pub plain1: Vec<u8>,
    pub plain2: Vec<u8>,
    pub plain3_forged: Vec<u8>,
    pub cipher1: Vec<u8>,
    pub cipher2: Vec<u8>,
    pub tag1: [u8; 16],
    pub tag2: [u8; 16],
    /// Keystream-reuse payoff: P2 from known P1.
    pub recovered_plain2: Vec<u8>,
    pub plain2_recovery_exact: bool,
    pub recovery: ReuseRecovery,
    pub survivors: usize,
    pub recovered_r_matches: bool,
    pub forged_cipher3: Vec<u8>,
    pub forged_tag3: Option<[u8; 16]>,
    /// The real opener accepts the forged third message.
    pub forgery_accepted: bool,
    pub forged_opened_plain: Option<Vec<u8>>,
    /// Control: second message under nonce+1; the same
    /// recovery against its MAC input/tag must not
    /// produce an accepted forgery under the first nonce.
    pub control_survivors: usize,
    pub control_forgery_accepted: bool,
}

pub fn aead_reuse_demo(seed: u64) -> AeadReuseDemo {
    let (key, nonce) = generate(seed);
    let aad: &[u8] = b"";
    let plain1 = AEAD_REUSE_P1.as_bytes().to_vec();
    let plain2 = AEAD_REUSE_P2.as_bytes().to_vec();
    let plain3 = AEAD_REUSE_P3.as_bytes().to_vec();
    // Same key + same nonce for both: keystream AND
    // one-time Poly1305 key are both reused.
    let s1 = aead_seal(&key, &nonce, aad, &plain1);
    let s2 = aead_seal(&key, &nonce, aad, &plain2);
    let (true_r, _s) = split_key(&s1.one_time_key);
    // Keystream reuse: known P1 recovers P2 exactly.
    let recovered_plain2: Vec<u8> = s2
        .ciphertext
        .iter()
        .zip(s1.ciphertext.iter().zip(plain1.iter()))
        .map(|(c2, (c1, p1))| c2 ^ c1 ^ p1)
        .collect();
    let plain2_recovery_exact = recovered_plain2 == plain2;
    // Poly1305 key reuse: MAC inputs are known (empty
    // AAD, 16-byte ciphertext, length block = 32 bytes
    // = two blocks, the exact quadratic scope).
    let recovery =
        recover_reuse(&s1.mac_input, &s1.tag, &s2.mac_input, &s2.tag).expect("two-block mac");
    let survivors: Vec<&Candidate> = recovery
        .candidates
        .iter()
        .filter(|c| c.clamped && c.reproduces_both)
        .collect();
    let recovered_r_matches = survivors.iter().any(|c| c.r == true_r);
    // Forge a third message: chosen plaintext encrypted
    // with the recovered keystream (from known P1/C1),
    // tag forged with recovered (r, s).
    let keystream: Vec<u8> = s1
        .ciphertext
        .iter()
        .zip(plain1.iter())
        .map(|(c, p)| c ^ p)
        .collect();
    let forged_cipher3: Vec<u8> = plain3
        .iter()
        .zip(keystream.iter())
        .map(|(p, k)| p ^ k)
        .collect();
    let forged_tag3 = survivors
        .first()
        .map(|c| tag_rs(&c.r, &c.s, &mac_data(aad, &forged_cipher3)));
    let forged_opened_plain = forged_tag3
        .and_then(|t| aead_open(&key, &nonce, aad, &forged_cipher3, &t));
    let forgery_accepted = forged_opened_plain.as_deref() == Some(plain3.as_slice());
    // Control: second message under a fresh nonce.
    let mut nonce2 = nonce;
    nonce2[0] = nonce2[0].wrapping_add(1);
    let s2c = aead_seal(&key, &nonce2, aad, &plain2);
    let control =
        recover_reuse(&s1.mac_input, &s1.tag, &s2c.mac_input, &s2c.tag).expect("two-block mac");
    let control_survivors = control
        .candidates
        .iter()
        .filter(|c| c.clamped && c.reproduces_both)
        .count();
    let control_forgery_accepted = control
        .candidates
        .iter()
        .filter(|c| c.clamped && c.reproduces_both)
        .any(|c| {
            let t = tag_rs(&c.r, &c.s, &mac_data(aad, &forged_cipher3));
            aead_open(&key, &nonce, aad, &forged_cipher3, &t).is_some()
        });
    AeadReuseDemo {
        key,
        nonce,
        plain1,
        plain2,
        plain3_forged: plain3,
        cipher1: s1.ciphertext,
        cipher2: s2.ciphertext,
        tag1: s1.tag,
        tag2: s2.tag,
        recovered_plain2,
        plain2_recovery_exact,
        survivors: survivors.len(),
        recovery,
        recovered_r_matches,
        forged_cipher3,
        forged_tag3,
        forgery_accepted,
        forged_opened_plain,
        control_survivors,
        control_forgery_accepted,
    }
}

// ------------------------------------------- forgery probability

/// Bernstein bound, one forgery attempt, messages of
/// at most `len_bytes` bytes: 8*ceil(L/16) / 2^106.
/// Returned as log2 of the bound.
pub fn forgery_bound_log2(len_bytes: usize) -> f64 {
    let blocks = len_bytes.div_ceil(16).max(1) as f64;
    (8.0 * blocks).log2() - 106.0
}

pub struct GuessRow {
    pub tag_bits: usize,
    pub trials: usize,
    pub successes: usize,
    pub expected: f64,
    pub measured_rate: f64,
    pub theory_rate: f64,
}

/// Truncated-tag guessing, trials `start..start+trials`
/// seeded independently of chunking: each trial draws
/// a fresh one-time key and message, computes the true
/// tag, and guesses the low `tag_bits` bits uniformly.
/// Success rate should be 2^-tag_bits.
pub fn guess_partial(seed: u64, start: usize, trials: usize, tag_bits: usize) -> usize {
    let mask: u128 = if tag_bits >= 128 {
        u128::MAX
    } else {
        (1u128 << tag_bits) - 1
    };
    let mut successes = 0usize;
    for t in start..start + trials {
        let mut rng = Rng::new(
            seed ^ 0x4755_4553_5354_4147 ^ (t as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15),
        );
        let mut key = [0u8; 32];
        for b in key.iter_mut() {
            *b = rng.next() as u8;
        }
        let msg = b"FORGERY GUESS TRIAL MESSAGE";
        let true_tag = u128::from_le_bytes(tag(&key, msg)) & mask;
        let guess = ((rng.next() as u128) | ((rng.next() as u128) << 64)) & mask;
        if guess == true_tag {
            successes += 1;
        }
    }
    successes
}

pub fn guess_row(seed: u64, trials: usize, tag_bits: usize) -> GuessRow {
    let successes = guess_partial(seed, 0, trials, tag_bits);
    GuessRow {
        tag_bits,
        trials,
        successes,
        expected: trials as f64 / (1u128 << tag_bits) as f64,
        measured_rate: successes as f64 / trials as f64,
        theory_rate: 1.0 / (1u128 << tag_bits) as f64,
    }
}

pub struct Stats {
    pub clamp_bits_cleared: usize,
    pub r_entropy_bits: usize,
    pub guess12: GuessRow,
    pub bound_rows: Vec<(usize, f64)>, // (message bytes, log2 bound)
    pub wrong_key_reject: bool,
    pub wrong_tag_reject: bool,
    pub tamper_reject: bool,
}

pub fn stats(seed: u64) -> Stats {
    let d = demo(seed, "HELLO AEAD THIS MESSAGE USES A FRESH NONCE");
    Stats {
        clamp_bits_cleared: clamp_bits_cleared(),
        r_entropy_bits: r_entropy_bits(),
        guess12: guess_row(seed, 65_536, 12),
        bound_rows: [16usize, 32, 114, 1024, 16_384]
            .iter()
            .map(|&l| (l, forgery_bound_log2(l)))
            .collect(),
        wrong_key_reject: d.wrong_key_rejected,
        wrong_tag_reject: d.tamper_tag_rejected,
        tamper_reject: d.tamper_ct_rejected && d.tamper_aad_rejected,
    }
}

// ------------------------------------------------------- contrast table

pub struct MacContrastRow {
    pub name: &'static str,
    pub object: &'static str,
    pub fresh_key: &'static str,
    pub reuse: &'static str,
    pub guessing: &'static str,
}

pub fn mac_contrast_rows() -> Vec<MacContrastRow> {
    vec![
        MacContrastRow {
            name: "ChaCha20 stream (v0.26.0)",
            object: "keystream XOR; confidentiality only, no integrity",
            fresh_key: "BM/correlation at chance; bias gone by round 4 at stated samples",
            reuse: "nonce reuse = two-time pad: C1 xor C2 = P1 xor P2 exact, crib drag recovers fragments",
            guessing: "256-bit key; guessing is not the attack surface",
        },
        MacContrastRow {
            name: "Poly1305 one-time MAC (v0.27.0)",
            object: "polynomial evaluation mod 2^130-5 masked by one-time pad s; integrity only",
            fresh_key: "one forgery attempt <= 8*ceil(L/16)/2^106 (Bernstein); truncated-tag guessing measured at 2^-t",
            reuse: "key reuse = polynomial equation in r: candidates from roots mod p, clamp filter, third tag forged exact",
            guessing: "128-bit tag, but r has only 106 bits after clamp; bound denominator is 2^106, not 2^128",
        },
        MacContrastRow {
            name: "ChaCha20-Poly1305 AEAD (RFC 8439 2.8)",
            object: "counter 0 derives Poly1305 key, counter 1+ encrypts; tag covers AAD, ciphertext, lengths",
            fresh_key: "confidentiality from ChaCha20, integrity from Poly1305, per-nonce one-time keys",
            reuse: "nonce reuse is compound: keystream reuse AND Poly1305 key reuse together = full break, forged message accepted",
            guessing: "tag guessing 2^-128 blind; forgery bound 8*ceil(L/16)/2^106 for a changed message",
        },
        MacContrastRow {
            name: "LFSR generations (Geffe/A5/1/E0, earlier tabs)",
            object: "bit-serial keystreams, no MAC at all",
            fresh_key: "Geffe falls to BM/correlation exact; A5/1/E0 resist those, fall to tradeoff/enumeration at stated scope",
            reuse: "depth / indicator reuse leaks period and structure (CCM 338, Kryha 442)",
            guessing: "key sizes 54-64 bits in GSM generation: enumeration is the attack surface",
        },
    ]
}

pub fn poly_keyspace_rows() -> Vec<KeyspaceRow> {
    vec![
        KeyspaceRow {
            name: "Poly1305 r after clamp",
            total: "2^106".into(),
            log10: 106.0 * std::f64::consts::LOG10_2,
            note: "22 of 128 bits forced zero (r < 2^124, 106 bits entropy); denominator of the forgery bound",
        },
        KeyspaceRow {
            name: "Poly1305 s pad",
            total: "2^128".into(),
            log10: 128.0 * std::f64::consts::LOG10_2,
            note: "one-time pad masking the polynomial value; reuse cancels it in the tag difference",
        },
        KeyspaceRow {
            name: "Tag",
            total: "2^128 (16 bytes)".into(),
            log10: 128.0 * std::f64::consts::LOG10_2,
            note: "blind guessing 2^-128; changed-message forgery bound 8*ceil(L/16)/2^106 is the tighter statement",
        },
        KeyspaceRow {
            name: "AEAD nonce space per key",
            total: "2^96".into(),
            log10: 96.0 * std::f64::consts::LOG10_2,
            note: "nonce must never repeat: reuse breaks confidentiality and integrity together",
        },
    ]
}

pub fn hex(b: &[u8]) -> String {
    hex_bytes(b)
}

// --------------------------------- general root finding (v0.28.0)
//
// Polynomials over GF(p), p = 2^130 - 5, coefficients
// low-to-high, trimmed (zero polynomial = empty vec).
// Root finding: g = gcd(f, x^p - x) keeps exactly the
// distinct linear factors of f over GF(p); Cantor-
// Zassenhaus equal-degree splitting (seeded random a,
// gcd(g, a^((p-1)/2) - 1)) separates them. Naive
// multiply/reduce: per delta O(log p * d^2) field
// multiplications, d = degree. Work is counted in
// field multiplications so scaling is measured in the
// core, identically on CLI/WASM/GUI (wall time is
// measured by the caller, never inside the core, so
// WASM has no clock dependency).

pub type Poly = Vec<Fe>;

#[derive(Clone, Copy, Default, Debug)]
pub struct RootWork {
    /// Field multiplications inside polynomial
    /// multiply/reduce/divide steps (counted, not
    /// estimated).
    pub fe_muls: u64,
    pub poly_mulmods: u64,
    pub gcd_calls: u64,
    pub split_attempts: u64,
}

impl RootWork {
    pub fn add(&mut self, other: &RootWork) {
        self.fe_muls += other.fe_muls;
        self.poly_mulmods += other.poly_mulmods;
        self.gcd_calls += other.gcd_calls;
        self.split_attempts += other.split_attempts;
    }
}

fn poly_trim(a: &mut Poly) {
    while a.last() == Some(&ZERO) {
        a.pop();
    }
}

pub fn poly_degree(a: &Poly) -> Option<usize> {
    if a.is_empty() {
        None
    } else {
        Some(a.len() - 1)
    }
}

fn poly_sub(a: &Poly, b: &Poly) -> Poly {
    let mut out = vec![ZERO; a.len().max(b.len())];
    for (i, c) in a.iter().enumerate() {
        out[i] = add_mod(&out[i], c);
    }
    for (i, c) in b.iter().enumerate() {
        out[i] = sub_mod(&out[i], c);
    }
    poly_trim(&mut out);
    out
}

fn poly_scale(a: &Poly, s: &Fe, work: &mut RootWork) -> Poly {
    if *s == ZERO {
        return Vec::new();
    }
    if *s == ONE {
        return a.clone();
    }
    work.fe_muls += a.len() as u64;
    let mut out: Poly = a.iter().map(|c| mul_mod(c, s)).collect();
    poly_trim(&mut out);
    out
}

fn poly_monic(a: &Poly, work: &mut RootWork) -> Poly {
    match a.last() {
        None => Vec::new(),
        Some(&lead) => {
            if lead == ONE {
                a.clone()
            } else {
                let inv = inv_mod(&lead).expect("nonzero leading coefficient");
                poly_scale(a, &inv, work)
            }
        }
    }
}

/// Naive product; squaring exploits symmetry (cross
/// terms doubled), roughly halving the field muls.
fn poly_mul(a: &Poly, b: &Poly, work: &mut RootWork) -> Poly {
    if a.is_empty() || b.is_empty() {
        return Vec::new();
    }
    let mut out = vec![ZERO; a.len() + b.len() - 1];
    if a == b {
        for i in 0..a.len() {
            if a[i] == ZERO {
                continue;
            }
            work.fe_muls += 1;
            out[2 * i] = add_mod(&out[2 * i], &mul_mod(&a[i], &a[i]));
            for j in i + 1..a.len() {
                if a[j] == ZERO {
                    continue;
                }
                work.fe_muls += 1;
                let t = mul_mod(&a[i], &a[j]);
                let t2 = add_mod(&t, &t);
                out[i + j] = add_mod(&out[i + j], &t2);
            }
        }
    } else {
        for (i, ca) in a.iter().enumerate() {
            if *ca == ZERO {
                continue;
            }
            for (j, cb) in b.iter().enumerate() {
                if *cb == ZERO {
                    continue;
                }
                work.fe_muls += 1;
                out[i + j] = add_mod(&out[i + j], &mul_mod(ca, cb));
            }
        }
    }
    poly_trim(&mut out);
    out
}

/// Remainder of a modulo m (m nonzero). Generic
/// leading coefficient (one inversion per call).
fn poly_rem(a: &Poly, m: &Poly, work: &mut RootWork) -> Poly {
    let dm = poly_degree(m).expect("modulus nonzero");
    if poly_degree(a).map_or(true, |da| da < dm) {
        return a.clone();
    }
    let lead_inv = inv_mod(m.last().unwrap()).expect("nonzero leading coefficient");
    let mut r = a.clone();
    while let Some(dr) = poly_degree(&r) {
        if dr < dm {
            break;
        }
        let coeff = if lead_inv == ONE {
            r[dr]
        } else {
            work.fe_muls += 1;
            mul_mod(&r[dr], &lead_inv)
        };
        let shift = dr - dm;
        if coeff != ZERO {
            for j in 0..=dm {
                if m[j] == ZERO {
                    continue;
                }
                work.fe_muls += 1;
                let t = mul_mod(&coeff, &m[j]);
                r[shift + j] = sub_mod(&r[shift + j], &t);
            }
        }
        poly_trim(&mut r);
    }
    r
}

fn poly_div_exact(a: &Poly, m: &Poly, work: &mut RootWork) -> Poly {
    // Quotient of a / m, assumed exact (splitting step).
    let dm = poly_degree(m).expect("divisor nonzero");
    let da = poly_degree(a).expect("dividend nonzero");
    assert!(da >= dm);
    let lead_inv = inv_mod(m.last().unwrap()).expect("nonzero leading coefficient");
    let mut r = a.clone();
    let mut q = vec![ZERO; da - dm + 1];
    while let Some(dr) = poly_degree(&r) {
        if dr < dm {
            break;
        }
        let coeff = if lead_inv == ONE {
            r[dr]
        } else {
            work.fe_muls += 1;
            mul_mod(&r[dr], &lead_inv)
        };
        let shift = dr - dm;
        q[shift] = coeff;
        if coeff != ZERO {
            for j in 0..=dm {
                if m[j] == ZERO {
                    continue;
                }
                work.fe_muls += 1;
                let t = mul_mod(&coeff, &m[j]);
                r[shift + j] = sub_mod(&r[shift + j], &t);
            }
        }
        poly_trim(&mut r);
    }
    debug_assert!(r.is_empty(), "division in splitting must be exact");
    poly_trim(&mut q);
    q
}

fn poly_mulmod(a: &Poly, b: &Poly, m: &Poly, work: &mut RootWork) -> Poly {
    work.poly_mulmods += 1;
    let prod = poly_mul(a, b, work);
    poly_rem(&prod, m, work)
}

/// base^exp mod m, exponent as field limbs (up to
/// 2^130). Binary square-and-multiply.
fn poly_powmod(base: &Poly, exp: &Fe, m: &Poly, work: &mut RootWork) -> Poly {
    let mut result: Poly = vec![ONE];
    let mut cur = poly_rem(base, m, work);
    for i in 0..130 {
        if (exp[i / 64] >> (i % 64)) & 1 == 1 {
            result = poly_mulmod(&result, &cur, m, work);
        }
        if i != 129 {
            cur = poly_mulmod(&cur, &cur, m, work);
        }
    }
    result
}

fn poly_gcd(a: &Poly, b: &Poly, work: &mut RootWork) -> Poly {
    work.gcd_calls += 1;
    let mut x = a.clone();
    let mut y = b.clone();
    while !y.is_empty() {
        let r = poly_rem(&x, &y, work);
        x = y;
        y = r;
    }
    poly_monic(&x, work)
}

pub fn poly_eval_fe(f: &Poly, x: &Fe) -> Fe {
    let mut acc = ZERO;
    for c in f.iter().rev() {
        acc = add_mod(&mul_mod(&acc, x), c);
    }
    acc
}

/// Expand prod (x - r_i): known-answer polynomials for
/// anchors/tests (constructed worst case, root count
/// equal to degree).
pub fn poly_from_roots(roots: &[Fe]) -> Poly {
    let mut work = RootWork::default();
    let mut f: Poly = vec![ONE];
    for r in roots {
        f = poly_mul(&f, &vec![neg_mod(r), ONE], &mut work);
    }
    f
}

pub struct RootSet {
    /// Distinct roots in GF(p), sorted by limbs.
    pub roots: Vec<Fe>,
    /// True only for the zero polynomial (every field
    /// element is a root; caller must treat as
    /// degenerate, never as a candidate list).
    pub degenerate: bool,
    /// Degree of gcd(f, x^p - x) = number of distinct
    /// roots in GF(p).
    pub gcd_degree: usize,
    pub work: RootWork,
}

fn random_fe(rng: &mut Rng) -> Fe {
    // Seeded splitting randomness only; the tiny bias
    // from folding [p, 2^130) onto [0, 5) is immaterial
    // and stated here rather than hidden.
    let v: Fe = [rng.next(), rng.next(), rng.next() & 0x3];
    if cmp_fe(&v, &P) != core::cmp::Ordering::Less {
        sub_raw(&v, &P)
    } else {
        v
    }
}

/// All distinct roots of f in GF(p). Algorithm:
/// g = gcd(f, x^p - x) (distinct linear factors only,
/// so repeated roots appear once), then Cantor-
/// Zassenhaus equal-degree splitting of g with seeded
/// random polynomials a: gcd(g, a^((p-1)/2) - 1)
/// collects the factors where a(root) is a quadratic
/// residue. Expected attempts per split are O(1);
/// a generous cap guards the loop, and every returned
/// root is verified by evaluation before returning.
pub fn find_roots(f_in: &Poly, seed: u64) -> RootSet {
    let mut work = RootWork::default();
    if f_in.is_empty() {
        return RootSet {
            roots: Vec::new(),
            degenerate: true,
            gcd_degree: 0,
            work,
        };
    }
    let f = poly_monic(f_in, &mut work);
    let d = poly_degree(&f).unwrap();
    if d == 0 {
        return RootSet {
            roots: Vec::new(),
            degenerate: false,
            gcd_degree: 0,
            work,
        };
    }
    if d == 1 {
        let root = neg_mod(&f[0]);
        return RootSet {
            roots: vec![root],
            degenerate: false,
            gcd_degree: 1,
            work,
        };
    }
    // h = x^p mod f; g = gcd(f, h - x).
    let x: Poly = vec![ZERO, ONE];
    let h = poly_powmod(&x, &P, &f, &mut work);
    let hmx = poly_sub(&h, &x);
    let g = poly_gcd(&f, &hmx, &mut work);
    let gcd_degree = poly_degree(&g).unwrap_or(0);
    if gcd_degree == 0 {
        return RootSet {
            roots: Vec::new(),
            degenerate: false,
            gcd_degree,
            work,
        };
    }
    // (p - 1) / 2 = 2^129 - 3.
    let half: Fe = [u64::MAX - 2, u64::MAX, 1];
    let mut rng = Rng::new(seed ^ 0x4341_4e54_4f52_5a41); // "CANTORZA"
    let mut roots: Vec<Fe> = Vec::new();
    let mut stack: Vec<Poly> = vec![g];
    while let Some(g) = stack.pop() {
        let dg = poly_degree(&g).unwrap_or(0);
        if dg == 0 {
            continue;
        }
        if dg == 1 {
            roots.push(neg_mod(&g[0]));
            continue;
        }
        // Split g (product of dg distinct linear
        // factors) into two proper factors.
        let mut split: Option<Poly> = None;
        for _ in 0..256 {
            work.split_attempts += 1;
            let mut a: Poly = (0..dg).map(|_| random_fe(&mut rng)).collect();
            poly_trim(&mut a);
            if a.is_empty() {
                continue;
            }
            let b = poly_powmod(&a, &half, &g, &mut work);
            let bm1 = poly_sub(&b, &vec![ONE]);
            if bm1.is_empty() {
                continue;
            }
            let d1 = poly_gcd(&g, &bm1, &mut work);
            let dd = poly_degree(&d1).unwrap_or(0);
            if dd > 0 && dd < dg {
                split = Some(d1);
                break;
            }
        }
        let d1 = split.expect("Cantor-Zassenhaus splitting failed after 256 attempts");
        let d2 = poly_div_exact(&g, &d1, &mut work);
        stack.push(d1);
        stack.push(d2);
    }
    roots.sort();
    roots.dedup();
    debug_assert!(roots.iter().all(|r| poly_eval_fe(&f, r) == ZERO));
    assert_eq!(roots.len(), gcd_degree);
    RootSet {
        roots,
        degenerate: false,
        gcd_degree,
        work,
    }
}

/// Parse a hex field element (as produced by fe_hex).
/// None on bad digits or a value >= p.
pub fn fe_from_hex(s: &str) -> Option<Fe> {
    if s.is_empty() || s.len() > 33 {
        return None;
    }
    let mut v: Fe = ZERO;
    for ch in s.chars() {
        let digit = ch.to_digit(16)? as u64;
        // v = v * 16 + digit, limbwise with overflow
        // detection beyond 130 bits.
        let mut carry = digit as u128;
        for limb in v.iter_mut() {
            let t = (*limb as u128) * 16 + carry;
            *limb = t as u64;
            carry = t >> 64;
        }
        if carry != 0 || v[2] > 3 {
            return None;
        }
    }
    if cmp_fe(&v, &P) == core::cmp::Ordering::Less {
        Some(v)
    } else {
        None
    }
}

// ------------------------- general-length key reuse

/// Coefficients of P(r) for a message: block i
/// (0-based, q blocks) contributes c_i * r^(q-i), so
/// coeff[k] for k = 1..=q is c_{q-k}; coeff[0] = 0.
fn message_coeffs(msg: &[u8]) -> Poly {
    let q = msg.len().div_ceil(16);
    let mut coeff = vec![ZERO; q + 1];
    for (i, block) in msg.chunks(16).enumerate() {
        coeff[q - i] = fe_from_block(block);
    }
    poly_trim(&mut coeff);
    coeff
}

/// Difference polynomial for one delta:
/// P1(r) - P2(r) - ((t1 - t2) + delta * 2^128) = 0
/// (mod p). Delta in -4..=4 at any length (see module
/// docs: m = floor((P+s)/2^128) lies in 0..=4 because
/// P < 2^130 and s < 2^128; delta = m1 - m2).
pub fn difference_poly(
    msg1: &[u8],
    tag1: &[u8; 16],
    msg2: &[u8],
    tag2: &[u8; 16],
    delta: i32,
) -> Poly {
    let mut f = poly_sub(&message_coeffs(msg1), &message_coeffs(msg2));
    let tdiff = sub_mod(&fe_from_bytes16(tag1), &fe_from_bytes16(tag2));
    let two128: Fe = [0, 0, 1];
    let d = if delta >= 0 {
        add_mod(&tdiff, &mul_mod(&fe_from_u64(delta as u64), &two128))
    } else {
        sub_mod(&tdiff, &mul_mod(&fe_from_u64((-delta) as u64), &two128))
    };
    if f.is_empty() {
        f = vec![ZERO];
    }
    f[0] = sub_mod(&f[0], &d);
    poly_trim(&mut f);
    f
}

fn candidate_from_root(
    delta: i32,
    r: Fe,
    msg1: &[u8],
    tag1: &[u8; 16],
    msg2: &[u8],
    tag2: &[u8; 16],
) -> Candidate {
    // s = t1 - P1(r) (mod 2^128), so tag1 is
    // reproduced automatically. Tag2 is NOT: a root
    // satisfies P1-P2 = tdiff + delta*2^128 only mod
    // p, and p = -5 (mod 2^128), so a spurious root
    // can reproduce tag2 + 5k for k != 0. Reproducing
    // both tags is a real filter, then the clamp.
    let p1 = poly_eval(&r, msg1);
    let p1_low = p1[0] as u128 | ((p1[1] as u128) << 64);
    let s = u128::from_le_bytes(*tag1)
        .wrapping_sub(p1_low)
        .to_le_bytes();
    Candidate {
        delta,
        r,
        s,
        clamped: is_clamped(&r),
        reproduces_both: tag_rs(&r, &s, msg1) == *tag1 && tag_rs(&r, &s, msg2) == *tag2,
    }
}

pub struct DeltaRecovery {
    pub delta: i32,
    pub degree: usize,
    pub gcd_degree: usize,
    pub degenerate: bool,
    pub candidates: Vec<Candidate>,
    pub work: RootWork,
}

/// Roots for a single delta -- the UI chunk unit, so a
/// degree-64 recovery is nine bounded core calls with
/// progress/cancel between them.
pub fn recover_general_delta(
    msg1: &[u8],
    tag1: &[u8; 16],
    msg2: &[u8],
    tag2: &[u8; 16],
    delta: i32,
    seed: u64,
) -> DeltaRecovery {
    let f = difference_poly(msg1, tag1, msg2, tag2, delta);
    let degree = poly_degree(&f).unwrap_or(0);
    let rs = find_roots(
        &f,
        seed ^ (delta as i64 as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15),
    );
    DeltaRecovery {
        delta,
        degree,
        gcd_degree: rs.gcd_degree,
        degenerate: rs.degenerate,
        candidates: rs
            .roots
            .iter()
            .map(|&r| candidate_from_root(delta, r, msg1, tag1, msg2, tag2))
            .collect(),
        work: rs.work,
    }
}

pub struct GeneralRecovery {
    /// Roots counted over all nine deltas, duplicates
    /// across deltas included (same convention as the
    /// v0.27.0 quadratic solver's roots_found).
    pub roots_found: usize,
    /// Deduplicated candidates (roots over all deltas);
    /// reproducing both tags + clamp are the filters.
    pub candidates: Vec<Candidate>,
    pub clamped_candidates: usize,
    pub degree: usize,
    pub degenerate: bool,
    pub work: RootWork,
}

/// Full general recovery: all nine deltas, arbitrary
/// message lengths (equal or not). Identical messages
/// with identical tags are degenerate (zero polynomial
/// for delta = 0) and reported as such, never as a
/// candidate list.
pub fn recover_general(
    msg1: &[u8],
    tag1: &[u8; 16],
    msg2: &[u8],
    tag2: &[u8; 16],
    seed: u64,
) -> GeneralRecovery {
    let mut roots_found = 0usize;
    let mut candidates: Vec<Candidate> = Vec::new();
    let mut work = RootWork::default();
    let mut degree = 0usize;
    let mut degenerate = false;
    for delta in -4i32..=4 {
        let dr = recover_general_delta(msg1, tag1, msg2, tag2, delta, seed);
        degree = degree.max(dr.degree);
        degenerate |= dr.degenerate;
        work.add(&dr.work);
        roots_found += dr.candidates.len();
        for c in dr.candidates {
            if !candidates.iter().any(|k: &Candidate| k.r == c.r) {
                candidates.push(c);
            }
        }
    }
    let clamped_candidates = candidates.iter().filter(|c| c.clamped).count();
    GeneralRecovery {
        roots_found,
        candidates,
        clamped_candidates,
        degree,
        degenerate,
        work,
    }
}

pub const LONG_LENGTHS: [usize; 4] = [16, 64, 256, 1024];

pub struct LongCase {
    pub len: usize,
    pub control: bool,
    pub key: [u8; 32],
    pub true_r: Fe,
    pub msg1: Vec<u8>,
    pub msg2: Vec<u8>,
    pub msg3: Vec<u8>,
    pub tag1: [u8; 16],
    pub tag2: [u8; 16],
    pub true_tag3: [u8; 16],
}

/// Seeded long-message case: same one-time key at
/// every length (so r is fixed while degree grows),
/// seeded random messages. Control: tag2 under a
/// different one-time key.
pub fn long_case(seed: u64, len: usize, control: bool) -> LongCase {
    let (key, _nonce) = generate(seed);
    let (true_r, _s) = split_key(&key);
    let mut rng = Rng::new(
        seed ^ 0x4c4f_4e47_504f_4c59 ^ (len as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15),
    );
    let mut draw = |n: usize| -> Vec<u8> { (0..n).map(|_| rng.next() as u8).collect() };
    let msg1 = draw(len);
    let msg2 = draw(len);
    let msg3 = draw(len);
    let tag1 = tag(&key, &msg1);
    let tag2 = if control {
        let (key2, _) = generate(seed ^ 0x5eed);
        tag(&key2, &msg2)
    } else {
        tag(&key, &msg2)
    };
    let true_tag3 = tag(&key, &msg3);
    LongCase {
        len,
        control,
        key,
        true_r,
        msg1,
        msg2,
        msg3,
        tag1,
        tag2,
        true_tag3,
    }
}

pub struct LongAssessment {
    pub unique_roots: usize,
    pub reproducing_both: usize,
    pub clamped_candidates: usize,
    /// Clamped + reproducing both tags.
    pub survivors: usize,
    pub recovered_r: Option<Fe>,
    pub recovered_s: Option<[u8; 16]>,
    pub r_matches: bool,
    pub s_matches: bool,
    pub forged_tag3: Option<[u8; 16]>,
    pub forgery_accepted: bool,
}

/// Assess a deduplicated candidate list against a
/// case: filter (reproducing both + clamped), recover
/// (r, s), forge msg3, verify
/// against the real key. Shared by the full recovery
/// and by the UI final chunk (which receives the root
/// hexes collected per delta chunk and re-derives
/// everything in the core -- no JS crypto, no JS
/// counting of survivors).
pub fn assess_candidates(case: &LongCase, candidates: &[Candidate]) -> LongAssessment {
    let survivors: Vec<&Candidate> = candidates
        .iter()
        .filter(|c| c.clamped && c.reproduces_both)
        .collect();
    let (_, true_s) = split_key(&case.key);
    let first = survivors.first().copied();
    let forged_tag3 = first.map(|c| tag_rs(&c.r, &c.s, &case.msg3));
    LongAssessment {
        unique_roots: candidates.len(),
        reproducing_both: candidates.iter().filter(|c| c.reproduces_both).count(),
        clamped_candidates: candidates.iter().filter(|c| c.clamped).count(),
        survivors: survivors.len(),
        recovered_r: first.map(|c| c.r),
        recovered_s: first.map(|c| c.s),
        r_matches: first.map(|c| c.r == case.true_r).unwrap_or(false),
        s_matches: first.map(|c| c.s == true_s).unwrap_or(false),
        forgery_accepted: forged_tag3
            .map(|t| verify(&case.key, &case.msg3, &t))
            .unwrap_or(false),
        forged_tag3,
    }
}

/// UI final chunk: rebuild candidates from root hexes
/// collected over the delta chunks, deduplicate in
/// the core, assess. Bad hex entries are ignored
/// (counted nowhere); roots that do not reproduce
/// both tags are reported via reproducing_both.
pub fn assess_root_hexes(case: &LongCase, root_hexes: &[String]) -> LongAssessment {
    let mut candidates: Vec<Candidate> = Vec::new();
    for h in root_hexes {
        if let Some(r) = fe_from_hex(h) {
            if !candidates.iter().any(|c: &Candidate| c.r == r) {
                candidates.push(candidate_from_root(
                    0,
                    r,
                    &case.msg1,
                    &case.tag1,
                    &case.msg2,
                    &case.tag2,
                ));
            }
        }
    }
    assess_candidates(case, &candidates)
}

pub struct LongDemo {
    pub case: LongCase,
    pub recovery: GeneralRecovery,
    pub assessment: LongAssessment,
    /// Worst-case candidate ceiling: degree roots per
    /// delta, nine deltas.
    pub worst_case_candidates: usize,
    /// Bernstein bound numerator 8*ceil(L/16): the
    /// same linear-in-degree worst case, over 2^106.
    pub bernstein_numerator: usize,
}

pub fn long_demo(seed: u64, len: usize, control: bool) -> LongDemo {
    let case = long_case(seed, len, control);
    let recovery = recover_general(&case.msg1, &case.tag1, &case.msg2, &case.tag2, seed);
    let assessment = assess_candidates(&case, &recovery.candidates);
    LongDemo {
        worst_case_candidates: 9 * recovery.degree,
        bernstein_numerator: 8 * len.div_ceil(16),
        case,
        recovery,
        assessment,
    }
}

pub struct KnownAnswerRoots {
    pub cubic_roots: Vec<Fe>,
    pub cubic_found: Vec<Fe>,
    pub repeated_found: Vec<Fe>,
    pub no_root_found: usize,
    pub degree16_roots: Vec<Fe>,
    pub degree16_found: Vec<Fe>,
    pub degree16_work: RootWork,
}

/// Known-answer root sets: constructed polynomials
/// whose roots are known by construction, including
/// the degree-16 product of 16 linear factors (root
/// count = degree: the adversarial/worst case, as
/// opposed to ~1 root per delta for random messages).
pub fn known_answer_roots(seed: u64) -> KnownAnswerRoots {
    let cubic_roots = vec![fe_from_u64(2), fe_from_u64(12_345), neg_mod(&fe_from_u64(7))];
    let cubic_found = find_roots(&poly_from_roots(&cubic_roots), seed).roots;
    // (x - 5)^2 (x - 9): distinct roots {5, 9} once.
    let repeated = poly_from_roots(&[fe_from_u64(5), fe_from_u64(5), fe_from_u64(9)]);
    let repeated_found = find_roots(&repeated, seed).roots;
    // x^2 - 2: 2 is a non-residue mod p (p = 3 mod 8),
    // so no roots -- checked independently via
    // sqrt_mod in anchors/tests.
    let no_root: Poly = vec![neg_mod(&fe_from_u64(2)), ZERO, ONE];
    let no_root_found = find_roots(&no_root, seed).roots.len();
    let degree16_roots: Vec<Fe> = (1..=16u64)
        .map(|i| fe_from_u64(i * 1_000_003 + 17))
        .collect();
    let d16 = find_roots(&poly_from_roots(&degree16_roots), seed);
    KnownAnswerRoots {
        cubic_roots,
        cubic_found,
        repeated_found,
        no_root_found,
        degree16_roots,
        degree16_found: d16.roots,
        degree16_work: d16.work,
    }
}
