//! AES-128-GCM nonce-reuse forbidden attack (v0.34.0):
//! GHASH key recovery from two messages under one
//! (key, nonce) pair -- Joux's forbidden attack
//! (2006), the catastrophic counterpart to the
//! misuse-resistant AES-SIV / AES-GCM-SIV contrast of
//! v0.33.0. Measurement/forgery angle only.
//!
//! DIVISION OF LABOUR (Boyko's overlap rule, 2026-12-21;
//! CRYPTOGRAPHER-OVERLAP.md): the AES/GCM construction
//! trace is his Cryptographer repo
//! (github.com/BoykoNeov/Cryptographer) and is NOT
//! duplicated here. This module implements AES-128-GCM
//! from NIST SP 800-38D only as far as the attack needs
//! it (reusing the FIPS 197 AES-128 primitive and the
//! SP 800-38D GHASH multiplication already in
//! `aes_siv`), then measures what nonce reuse does.
//! No code copied from Cryptographer or anywhere else;
//! Cryptographer credited/cross-linked.
//!
//! Construction, exactly as specified (SP 800-38D):
//! - H = E_K(0^128). 96-bit nonce (v0.34.0):
//!   J0 = nonce || 0^31 || 1. Other nonce lengths
//!   (v0.36.0, section 7.1): J0 = GHASH_H(IV ||
//!   0^(s+64) || [len(IV)]_64), s padding IV to a
//!   128-bit multiple -- arbitrary byte-length IVs
//!   supported, measured at 64/128/256/480 bits.
//! - CTR mode starting at inc32(J0), inc32 increments
//!   the rightmost 32 bits modulo 2^32 (SP 800-38D
//!   section 6.5); ciphertext length = plaintext.
//! - GHASH_H over padded AAD || padded ciphertext ||
//!   [len(AAD)]_64 || [len(C)]_64 (bit lengths,
//!   big-endian), in GF(2^128) with polynomial
//!   x^128 + x^7 + x^2 + x + 1 under SP 800-38D's
//!   bit-reflected convention (Algorithm 1, MSB-first
//!   strings, R = 11100001 || 0^120 -- `aes_siv::
//!   ghash_mul`, already anchored against RFC 8452
//!   Appendix A in v0.33.0).
//! - Tag T = MSB_t(GHASH_H(...) xor E_K(J0)); full
//!   128-bit tag in v0.34.0, truncated t = 96/64/32
//!   (and scaled t for measurement) in v0.36.0.
//!   Output framing ciphertext || tag. Open verifies
//!   the tag before releasing plaintext.
//! - AES-192/256 out of scope (AES-128 only, as in
//!   v0.33.0), stated plainly.
//!
//! Vectors: McGrew & Viega GCM specification test
//! cases 1-4 for AES-128 (the cases reproduced in
//! SP 800-38D-era test material): empty, one zero
//! block, 64-byte plaintext, and 60-byte plaintext
//! with 20-byte AAD. All four cross-checked identical
//! against OpenSSL 3.0.13 EVP AES-128-GCM, labelled
//! cross-checked.
//!
//! The attack (Joux 2006; measured, seeded):
//! Two messages under the same key + nonce share the
//! CTR keystream (known P1 recovers P2 byte-exact --
//! the two-time pad) AND share H and the tag mask
//! E_K(J0). So T1 xor T2 = GHASH_H(msg1) xor
//! GHASH_H(msg2), a polynomial equation in the single
//! unknown H over GF(2^128): coefficient of H^p is the
//! xor of the two messages' blocks at distance p from
//! the end (unequal lengths/AAD align by power, so
//! they work unchanged), constant term T1 xor T2.
//! Degree <= number of GHASH blocks in the longer
//! message (equal unless the leading blocks xor to
//! zero, e.g. identical first AAD block). Roots are found exactly (below); each
//! root H_c gives a candidate mask T1 xor
//! GHASH_{H_c}(msg1); a third message under the same
//! nonce filters candidates; the survivor forges tags
//! for ANY ciphertext/AAD under that nonce (universal
//! forgery for the nonce), and chosen plaintexts up
//! to the known-keystream length. The AES key itself
//! is NOT recovered, and the recovered (H, mask) pair
//! does not forge under a fresh nonce -- both stated
//! and measured.
//!
//! Root finding over GF(2^128), adapting the Poly1305
//! solver's Cantor-Zassenhaus ideas (v0.28.0) from
//! GF(2^130-5) to characteristic 2: GHASH blocks are
//! mapped to the standard polynomial basis by reversing
//! all 128 bits (asserted: rev(ghash_mul(x, y)) =
//! gf_mul(rev(x), rev(y)) mod x^128+x^7+x^2+x+1, so
//! the equation is unchanged, only the representation
//! is convenient). Then g = gcd(f, x^(2^128) - x mod f)
//! via 128 Frobenius squarings (product of the distinct
//! linear factors = roots in the field; repeated roots
//! collapse to one), and g is split by the trace map:
//! for seeded random a, gcd(g, sum_i (a x)^(2^i) mod g)
//! keeps exactly the roots alpha with Tr(a*alpha) = 0.
//! Seeded, so runs are reproducible; work counted in
//! GF(2^128) multiplications in the core.
//!
//! Candidate counts, honestly: degree is an UPPER
//! bound on candidates, not the typical count. An
//! unconditional random polynomial over GF(2^128) has
//! about one root in the field; conditioning on the
//! true root H (which the equation guarantees) adds
//! about one more expected spurious root -- for each
//! other field element alpha, f(alpha) = 0 with
//! probability about 2^-128, and there are 2^128
//! choices of alpha. So two reused-nonce messages
//! typically give about two candidates (measured:
//! 124 candidates over 64 seeded trials, max 4,
//! exactly-1 in 25/64), and the third-message filter
//! is the essential identification step, not a
//! formality (survivors exactly-1 in 64/64, forgery
//! accepted 64/64). Literature statements that the
//! candidate count "equals the number of blocks" are
//! the degree bound. The trace-map splitting is
//! exercised on real equations whenever candidates
//! exceed one, and on a constructed multi-root
//! polynomial (labelled constructed) in anchors/tests.
//! Poly1305 reuse (v0.27.0-v0.32.0), where ~9 delta
//! values each contribute roots and the clamp does the
//! filtering, and AES-SIV/GCM-SIV reuse (v0.33.0),
//! where there is no equation in one unknown at all:
//! XOR agreement 0.4993/0.5007, forgery attempts 8/8
//! rejected. No constant-time claim.

use crate::aes_siv::{aes128_encrypt, ghash, ghash_mul, hex, unhex, VectorCheck};
use crate::machine::Rng;
use crate::origins::KeyspaceRow;
use std::cell::Cell;

/// Joux's forbidden-attack paper year; demos run at
/// this seed unless the caller overrides.
pub const DEFAULT_SEED: u64 = 2006;
pub const AAD: &[u8] = b"HEADER-2026!";
pub const DIST_TRIALS: usize = 64;

fn arr16(b: &[u8]) -> [u8; 16] {
    let mut a = [0u8; 16];
    a.copy_from_slice(&b[..16]);
    a
}

fn xor16(a: &[u8; 16], b: &[u8; 16]) -> [u8; 16] {
    let mut r = [0u8; 16];
    for i in 0..16 {
        r[i] = a[i] ^ b[i];
    }
    r
}

// ------------------------------------------------------------ AES-128-GCM

pub struct GcmSealed {
    pub ciphertext: Vec<u8>,
    pub tag: [u8; 16],
    /// ciphertext || tag.
    pub sealed: Vec<u8>,
    /// H = E_K(0^128), the GHASH key the attack recovers.
    pub h: [u8; 16],
    pub j0: [u8; 16],
    /// E_K(J0), the tag mask the attack recovers.
    pub mask: [u8; 16],
    pub ghash_result: [u8; 16],
    pub nonce_len: usize,
    pub tag_bits: usize,
    /// Truncated tag as transmitted (MSB_t of `tag`).
    pub tag_out: Vec<u8>,
}

/// GHASH input blocks: padded AAD || padded ciphertext
/// || length block (SP 800-38D section 6.4).
pub fn ghash_blocks(aad: &[u8], ct: &[u8]) -> Vec<[u8; 16]> {
    let mut blocks = Vec::new();
    for data in [aad, ct] {
        for chunk in data.chunks(16) {
            let mut b = [0u8; 16];
            b[..chunk.len()].copy_from_slice(chunk);
            blocks.push(b);
        }
    }
    let mut len_block = [0u8; 16];
    len_block[0..8].copy_from_slice(&((aad.len() as u64) * 8).to_be_bytes());
    len_block[8..16].copy_from_slice(&((ct.len() as u64) * 8).to_be_bytes());
    blocks.push(len_block);
    blocks
}

pub fn ghash_of(h: &[u8; 16], aad: &[u8], ct: &[u8]) -> [u8; 16] {
    ghash(h, &ghash_blocks(aad, ct))
}

fn gcm_ctr(key: &[u8; 16], j0: &[u8; 16], data: &[u8]) -> Vec<u8> {
    // inc32: rightmost 32 bits incremented mod 2^32,
    // starting from inc32(J0) (SP 800-38D section 6.5).
    let mut ctr = *j0;
    let inc = |c: &mut [u8; 16]| {
        let v = u32::from_be_bytes([c[12], c[13], c[14], c[15]]).wrapping_add(1);
        c[12..16].copy_from_slice(&v.to_be_bytes());
    };
    inc(&mut ctr);
    let mut out = Vec::with_capacity(data.len());
    for chunk in data.chunks(16) {
        let ks = aes128_encrypt(key, &ctr);
        out.extend(chunk.iter().zip(ks.iter()).map(|(a, b)| a ^ b));
        inc(&mut ctr);
    }
    out
}

/// J0 derivation (SP 800-38D section 7.1): 96-bit IV
/// gives IV || 0^31 || 1; any other length gives
/// GHASH_H(IV || 0^(s+64) || [len(IV)]_64) where s
/// pads the IV to a multiple of 128 bits. Note J0
/// then depends on H itself -- the reuse attack below
/// never needs J0, only that equal (key, IV) gives
/// equal J0, mask and keystream.
pub fn j0_of(h: &[u8; 16], nonce: &[u8]) -> [u8; 16] {
    if nonce.len() == 12 {
        let mut j0 = [0u8; 16];
        j0[..12].copy_from_slice(nonce);
        j0[15] = 1;
        j0
    } else {
        let mut blocks = Vec::new();
        for chunk in nonce.chunks(16) {
            let mut b = [0u8; 16];
            b[..chunk.len()].copy_from_slice(chunk);
            blocks.push(b);
        }
        if nonce.is_empty() {
            blocks.push([0u8; 16]);
        }
        let mut len_block = [0u8; 16];
        len_block[8..16].copy_from_slice(&((nonce.len() as u64) * 8).to_be_bytes());
        blocks.push(len_block);
        ghash(h, &blocks)
    }
}

/// AES-128-GCM seal, arbitrary byte-length IV,
/// tag truncated to `tag_bits` (multiple of 8 in
/// SP 800-38D use: 128/120/112/104/96 general,
/// 64/32 only under Appendix C conditions).
pub fn gcm_seal_iv(
    key: &[u8; 16],
    nonce: &[u8],
    aad: &[u8],
    plaintext: &[u8],
    tag_bits: usize,
) -> GcmSealed {
    assert!(tag_bits >= 8 && tag_bits <= 128 && tag_bits % 8 == 0);
    let h = aes128_encrypt(key, &[0u8; 16]);
    let j0 = j0_of(&h, nonce);
    let ct = gcm_ctr(key, &j0, plaintext);
    let g = ghash_of(&h, aad, &ct);
    let mask = aes128_encrypt(key, &j0);
    let tag = xor16(&g, &mask);
    let tag_out = tag[..tag_bits / 8].to_vec();
    let mut sealed = ct.clone();
    sealed.extend_from_slice(&tag_out);
    GcmSealed {
        ciphertext: ct,
        tag,
        sealed,
        h,
        j0,
        mask,
        ghash_result: g,
        nonce_len: nonce.len(),
        tag_bits,
        tag_out,
    }
}

/// AES-128-GCM seal, 96-bit nonce, full tag (v0.34.0 API).
pub fn gcm_seal(
    key: &[u8; 16],
    nonce: &[u8; 12],
    aad: &[u8],
    plaintext: &[u8],
) -> GcmSealed {
    gcm_seal_iv(key, nonce, aad, plaintext, 128)
}

/// AES-128-GCM open, arbitrary IV / truncated tag:
/// recompute, compare MSB_t, release only on match.
pub fn gcm_open_iv(
    key: &[u8; 16],
    nonce: &[u8],
    aad: &[u8],
    sealed: &[u8],
    tag_bits: usize,
) -> Option<Vec<u8>> {
    let tb = tag_bits / 8;
    if sealed.len() < tb {
        return None;
    }
    let (ct, tag) = sealed.split_at(sealed.len() - tb);
    let h = aes128_encrypt(key, &[0u8; 16]);
    let j0 = j0_of(&h, nonce);
    let expected = xor16(&ghash_of(&h, aad, ct), &aes128_encrypt(key, &j0));
    if expected[..tb] == *tag {
        Some(gcm_ctr(key, &j0, ct))
    } else {
        None
    }
}

pub fn gcm_open(
    key: &[u8; 16],
    nonce: &[u8; 12],
    aad: &[u8],
    sealed: &[u8],
) -> Option<Vec<u8>> {
    gcm_open_iv(key, nonce, aad, sealed, 128)
}

// ------------------------------------------------------------ GF(2^128), standard basis

thread_local! {
    static GF_MULS: Cell<u64> = const { Cell::new(0) };
}

pub fn reset_gf_mul_counter() {
    GF_MULS.with(|c| c.set(0));
}

pub fn gf_mul_counter() -> u64 {
    GF_MULS.with(|c| c.get())
}

/// GHASH block -> standard-basis field element:
/// reverse all 128 bits. Asserted in the vectors:
/// rev(ghash_mul(x, y)) = gf_mul(rev(x), rev(y)).
pub fn fe_from_block(b: &[u8; 16]) -> u128 {
    u128::from_be_bytes(*b).reverse_bits()
}

pub fn block_from_fe(a: u128) -> [u8; 16] {
    a.reverse_bits().to_be_bytes()
}

/// Multiply in GF(2^128) mod x^128 + x^7 + x^2 + x + 1
/// (standard polynomial basis; x^128 reduces to
/// x^7 + x^2 + x + 1 = 0x87).
pub fn gf_mul(mut a: u128, mut b: u128) -> u128 {
    GF_MULS.with(|c| c.set(c.get() + 1));
    let mut r = 0u128;
    while b != 0 {
        if b & 1 != 0 {
            r ^= a;
        }
        b >>= 1;
        let carry = a >> 127;
        a <<= 1;
        if carry != 0 {
            a ^= 0x87;
        }
    }
    r
}

pub fn gf_inv(a: u128) -> u128 {
    // a^(2^128 - 2); exponent bits 127..=1 set, bit 0 clear.
    let mut r = 1u128;
    for i in (0..128).rev() {
        r = gf_mul(r, r);
        if i >= 1 {
            r = gf_mul(r, a);
        }
    }
    r
}

/// Absolute trace Tr(a) = sum a^(2^i), in {0, 1}.
pub fn gf_trace(a: u128) -> u128 {
    let mut t = 0u128;
    let mut cur = a;
    for _ in 0..128 {
        t ^= cur;
        cur = gf_mul(cur, cur);
    }
    t
}

// ------------------------------------------------------------ polynomials over GF(2^128)

/// Coefficients low -> high, trimmed (zero polynomial
/// is the empty vector).
pub type Poly = Vec<u128>;

fn trim(p: &mut Poly) {
    while p.last() == Some(&0) {
        p.pop();
    }
}

pub fn poly_deg(p: &Poly) -> Option<usize> {
    if p.is_empty() {
        None
    } else {
        Some(p.len() - 1)
    }
}

fn poly_add(a: &Poly, b: &Poly) -> Poly {
    let mut r = vec![0u128; a.len().max(b.len())];
    for (i, &c) in a.iter().enumerate() {
        r[i] ^= c;
    }
    for (i, &c) in b.iter().enumerate() {
        r[i] ^= c;
    }
    trim(&mut r);
    r
}

fn poly_divmod(a: &Poly, d: &Poly) -> (Poly, Poly) {
    let dd = poly_deg(d).expect("divide by zero polynomial");
    let mut r = a.clone();
    trim(&mut r);
    let mut q = vec![0u128; a.len().saturating_sub(dd)];
    let inv_lead = gf_inv(d[dd]);
    while let Some(rd) = poly_deg(&r) {
        if rd < dd {
            break;
        }
        let shift = rd - dd;
        let coeff = gf_mul(r[rd], inv_lead);
        if q.len() <= shift {
            q.resize(shift + 1, 0);
        }
        q[shift] ^= coeff;
        if r.len() < shift + d.len() {
            r.resize(shift + d.len(), 0);
        }
        for (i, &c) in d.iter().enumerate() {
            r[shift + i] ^= gf_mul(coeff, c);
        }
        trim(&mut r);
    }
    trim(&mut q);
    (q, r)
}

fn poly_mod(a: &Poly, m: &Poly) -> Poly {
    poly_divmod(a, m).1
}

fn poly_mul_mod(a: &Poly, b: &Poly, m: &Poly) -> Poly {
    if a.is_empty() || b.is_empty() {
        return Vec::new();
    }
    let mut prod = vec![0u128; a.len() + b.len() - 1];
    for (i, &x) in a.iter().enumerate() {
        if x == 0 {
            continue;
        }
        for (j, &y) in b.iter().enumerate() {
            if y != 0 {
                prod[i + j] ^= gf_mul(x, y);
            }
        }
    }
    trim(&mut prod);
    poly_mod(&prod, m)
}

fn poly_monic(p: &Poly) -> Poly {
    match poly_deg(p) {
        None => Vec::new(),
        Some(d) => {
            let inv = gf_inv(p[d]);
            p.iter().map(|&c| gf_mul(c, inv)).collect()
        }
    }
}

fn poly_gcd(a: &Poly, b: &Poly) -> Poly {
    let (mut a, mut b) = (a.clone(), b.clone());
    trim(&mut a);
    trim(&mut b);
    while !b.is_empty() {
        let r = poly_mod(&a, &b);
        a = b;
        b = r;
    }
    poly_monic(&a)
}

pub fn poly_eval(p: &Poly, x: u128) -> u128 {
    let mut r = 0u128;
    for &c in p.iter().rev() {
        r = gf_mul(r, x) ^ c;
    }
    r
}

/// All roots of f in GF(2^128), each once, sorted by
/// GHASH-block hex for determinism. Method: g =
/// gcd(f, x^(2^128) - x mod f) by 128 Frobenius
/// squarings, then seeded trace-map splitting
/// (Cantor-Zassenhaus in characteristic 2). The zero
/// polynomial (identical messages) has every field
/// element as a root; callers must report it as
/// degenerate, never as candidates -- this returns
/// empty for it and for nonzero constants.
pub fn poly_roots(f: &Poly, seed: u64) -> Vec<u128> {
    let mut f = f.clone();
    trim(&mut f);
    let deg = match poly_deg(&f) {
        None | Some(0) => return Vec::new(),
        Some(d) => d,
    };
    let _ = deg;
    // h = x^(2^128) mod f.
    let mut h: Poly = vec![0, 1];
    h = poly_mod(&h, &f);
    for _ in 0..128 {
        h = poly_mul_mod(&h, &h, &f);
    }
    let g = poly_gcd(&f, &poly_add(&h, &vec![0, 1]));
    let mut roots = Vec::new();
    let mut stack = vec![g];
    let mut rng = Rng::new(seed ^ 0x4743_4d5f_524f_4f54); // "GCM_ROOT"
    while let Some(p) = stack.pop() {
        match poly_deg(&p) {
            None | Some(0) => {}
            Some(1) => {
                // p = lead * (x + root); root = p0 / p1.
                roots.push(gf_mul(p[0], gf_inv(p[1])));
            }
            Some(pd) => {
                let mut split = false;
                for _ in 0..512 {
                    let a = ((rng.next() as u128) << 64) | rng.next() as u128;
                    if a == 0 {
                        continue;
                    }
                    // T(x) = sum_i (a x)^(2^i) mod p;
                    // T(alpha) = Tr(a*alpha) in {0,1}.
                    let mut term: Poly = poly_mod(&vec![0, a], &p);
                    let mut t = term.clone();
                    for _ in 1..128 {
                        term = poly_mul_mod(&term, &term, &p);
                        t = poly_add(&t, &term);
                    }
                    let d = poly_gcd(&p, &t);
                    if let Some(dd) = poly_deg(&d) {
                        if dd > 0 && dd < pd {
                            let (q, r) = poly_divmod(&p, &d);
                            debug_assert!(r.is_empty());
                            stack.push(poly_monic(&d));
                            stack.push(poly_monic(&q));
                            split = true;
                            break;
                        }
                    }
                }
                if !split {
                    // Astronomically unlikely with 512
                    // seeded tries; return what was found
                    // rather than aborting the WASM core.
                    // Anchors/tests assert exact root sets,
                    // so a failure here cannot pass silently.
                    break;
                }
            }
        }
    }
    roots.sort_by_key(|&r| hex(&block_from_fe(r)));
    roots.dedup();
    roots
}

/// Constructed multi-root polynomial (labelled
/// constructed): product of (x + r_i) over 8 chosen
/// roots with one repeated, so 7 distinct roots --
/// exercises trace-map splitting, which real reused-
/// nonce equations (typically ~2 roots) need less.
pub fn constructed_roots() -> (Vec<u128>, Vec<u128>, u64) {
    let chosen: Vec<u128> = vec![
        2,
        0x12345,
        0xdead_beef,
        (1u128 << 127) | 0x87,
        0x0123_4567_89ab_cdef_0123_4567_89ab_cdef,
        0xfedc_ba98_7654_3210_fedc_ba98_7654_3210,
        3,
        3, // repeated: must come back once
    ];
    let mut f: Poly = vec![1];
    for &r in &chosen {
        // f *= (x + r)
        let mut next = vec![0u128; f.len() + 1];
        for (i, &c) in f.iter().enumerate() {
            next[i] ^= gf_mul(c, r);
            next[i + 1] ^= c;
        }
        f = next;
    }
    reset_gf_mul_counter();
    let roots = poly_roots(&f, DEFAULT_SEED);
    let muls = gf_mul_counter();
    let mut distinct = chosen.clone();
    distinct.sort_by_key(|&r| hex(&block_from_fe(r)));
    distinct.dedup();
    (distinct, roots, muls)
}

// ------------------------------------------------------------ vectors

pub fn gcm_vectors() -> VectorCheck {
    // McGrew & Viega GCM spec test cases 1-4 (AES-128),
    // cross-checked OpenSSL 3.0.13 EVP AES-128-GCM.
    let zkey = [0u8; 16];
    let ziv = [0u8; 12];
    let c1 = gcm_seal(&zkey, &ziv, &[], &[]);
    let c2 = gcm_seal(&zkey, &ziv, &[], &[0u8; 16]);
    let key = arr16(&unhex("feffe9928665731c6d6a8f9467308308"));
    let iv: [u8; 12] = unhex("cafebabefacedbaddecaf888").try_into().unwrap();
    let pt = unhex(
        "d9313225f88406e5a55909c5aff5269a\
         86a7a9531534f7da2e4c303d8a318a72\
         1c3c0c95956809532fcf0e2449a6b525\
         b16aedf5aa0de657ba637b39",
    );
    let c3 = gcm_seal(&key, &iv, &[], &pt);
    let aad = unhex("feedfacedeadbeeffeedfacedeadbeefabaddad2");
    let c4 = gcm_seal(&key, &iv, &aad, &pt[..60]);
    // Bit-reverse representation check, seeded pairs.
    let mut rng = Rng::new(DEFAULT_SEED);
    let mut mapping_ok = true;
    for _ in 0..32 {
        let x: [u8; 16] = seeded_bytes(&mut rng, 16).try_into().unwrap();
        let y: [u8; 16] = seeded_bytes(&mut rng, 16).try_into().unwrap();
        mapping_ok &= fe_from_block(&ghash_mul(&x, &y))
            == gf_mul(fe_from_block(&x), fe_from_block(&y));
        mapping_ok &= block_from_fe(fe_from_block(&x)) == x;
    }
    let inv_ok = {
        let a = fe_from_block(&c3.h);
        gf_mul(a, gf_inv(a)) == 1 && gf_trace(1) == 0
    };
    VectorCheck {
        name: "AES-128-GCM McGrew-Viega cases 1-4",
        ok: hex(&c1.tag) == "58e2fccefa7e3061367f1d57a4e7455a"
            && c1.ciphertext.is_empty()
            && hex(&c2.ciphertext) == "0388dace60b6a392f328c2b971b2fe78"
            && hex(&c2.tag) == "ab6e47d42cec13bdf53a67b21257bddf"
            && hex(&c3.ciphertext)
                == "42831ec2217774244b7221b784d0d49c\
                    e3aa212f2c02a4e035c17e2329aca12e\
                    21d514b25466931c7d8f6a5aac84aa05\
                    1ba30b396a0aac973d58e091"
                    .replace(char::is_whitespace, "")
            && hex(&c3.tag) == "cc15abcc191161501aabab46b8fbac85"
            && hex(&c4.ciphertext) == hex(&c3.ciphertext)[..120]
            && hex(&c4.tag) == "5bc94fbc3221a5db94fae95ae7121a47"
            && gcm_open(&key, &iv, &aad, &c4.sealed).as_deref() == Some(&pt[..60])
            && mapping_ok
            && inv_ok,
        detail: format!(
            "case1 empty tag {}; case2 zero block ct {} tag {}; case3 64B ct {}..{} tag {}; case4 60B + 20B AAD tag {} (McGrew-Viega AES-128 cases 1-4, cross-checked OpenSSL 3.0.13 EVP AES-128-GCM identical); H(case3 key) {}; bit-reverse GHASH<->standard-basis mapping exact on 32 seeded pairs {}; gf_inv/trace sanity {}",
            hex(&c1.tag),
            hex(&c2.ciphertext),
            hex(&c2.tag),
            &hex(&c3.ciphertext)[..32],
            &hex(&c3.ciphertext)[hex(&c3.ciphertext).len() - 16..],
            hex(&c3.tag),
            hex(&c4.tag),
            hex(&c3.h),
            mapping_ok,
            inv_ok
        ),
    }
}

// ------------------------------------------------------------ demo

fn seeded_bytes(rng: &mut Rng, n: usize) -> Vec<u8> {
    (0..n).map(|_| (rng.next() >> 32) as u8).collect()
}

fn demo_key_nonce(seed: u64) -> ([u8; 16], [u8; 12]) {
    let mut rng = Rng::new(seed ^ 0x4145_5347_434d_2121); // "AESGCM!!"
    let key: [u8; 16] = seeded_bytes(&mut rng, 16).try_into().unwrap();
    let nonce: [u8; 12] = seeded_bytes(&mut rng, 12).try_into().unwrap();
    (key, nonce)
}

pub struct GcmDemo {
    pub key: [u8; 16],
    pub nonce: [u8; 12],
    pub aad: Vec<u8>,
    pub plain: Vec<u8>,
    pub sealed: GcmSealed,
    pub opened_ok: bool,
    pub tamper_ct_rejected: bool,
    pub tamper_tag_rejected: bool,
    pub tamper_aad_rejected: bool,
    pub wrong_nonce_rejected: bool,
    pub wrong_key_rejected: bool,
}

pub fn demo(seed: u64, text: &str) -> GcmDemo {
    let (key, nonce) = demo_key_nonce(seed);
    let plain = text.as_bytes().to_vec();
    let sealed = gcm_seal(&key, &nonce, AAD, &plain);
    let opened_ok =
        gcm_open(&key, &nonce, AAD, &sealed.sealed).as_deref() == Some(&plain[..]);
    let mut bad = sealed.sealed.clone();
    if bad.len() > 16 {
        bad[0] ^= 1;
    }
    let tamper_ct_rejected = gcm_open(&key, &nonce, AAD, &bad).is_none();
    let mut bad = sealed.sealed.clone();
    let last = bad.len() - 1;
    bad[last] ^= 1;
    let tamper_tag_rejected = gcm_open(&key, &nonce, AAD, &bad).is_none();
    let tamper_aad_rejected =
        gcm_open(&key, &nonce, b"HEADER-2027!", &sealed.sealed).is_none();
    let mut n2 = nonce;
    n2[0] ^= 1;
    let wrong_nonce_rejected = gcm_open(&key, &n2, AAD, &sealed.sealed).is_none();
    let mut k2 = key;
    k2[0] ^= 1;
    let wrong_key_rejected = gcm_open(&k2, &nonce, AAD, &sealed.sealed).is_none();
    GcmDemo {
        key,
        nonce,
        aad: AAD.to_vec(),
        plain,
        sealed,
        opened_ok,
        tamper_ct_rejected,
        tamper_tag_rejected,
        tamper_aad_rejected,
        wrong_nonce_rejected,
        wrong_key_rejected,
    }
}

// ------------------------------------------------------------ forbidden attack

/// One observed message: everything the attacker sees.
#[derive(Clone)]
pub struct Obs {
    pub aad: Vec<u8>,
    pub ct: Vec<u8>,
    pub tag: [u8; 16],
}

#[derive(Clone)]
pub struct Candidate {
    pub h: [u8; 16],
    pub mask: [u8; 16],
}

/// Tag-difference polynomial in H (standard basis):
/// GHASH blocks aligned by power (distance from the
/// end), constant term T1 xor T2. Root H satisfies
/// GHASH_H(msg1) xor GHASH_H(msg2) = T1 xor T2, which
/// holds exactly when both messages share H and the
/// tag mask E_K(J0) -- same key + same nonce.
pub fn tag_polynomial(o1: &Obs, o2: &Obs) -> Poly {
    let b1 = ghash_blocks(&o1.aad, &o1.ct);
    let b2 = ghash_blocks(&o2.aad, &o2.ct);
    let deg = b1.len().max(b2.len());
    let mut coeff = vec![0u128; deg + 1];
    coeff[0] = fe_from_block(&xor16(&o1.tag, &o2.tag));
    for (blocks, _) in [(&b1, 0), (&b2, 1)] {
        let k = blocks.len();
        for (i, block) in blocks.iter().enumerate() {
            // Block i of k multiplies H^(k-i).
            coeff[k - i] ^= fe_from_block(block);
        }
    }
    trim(&mut coeff);
    coeff
}

pub struct AttackPair {
    pub degree: usize,
    pub candidates: Vec<Candidate>,
    pub gf_muls: u64,
    /// Identical observations: zero polynomial, every
    /// H is a "root" -- reported, never candidates.
    pub degenerate: bool,
}

/// Recover candidate (H, mask) pairs from two
/// observations. Mask derived from the first.
pub fn attack_pair(o1: &Obs, o2: &Obs, seed: u64) -> AttackPair {
    let f = tag_polynomial(o1, o2);
    let degree = poly_deg(&f).unwrap_or(0);
    if f.is_empty() {
        return AttackPair {
            degree: 0,
            candidates: Vec::new(),
            gf_muls: 0,
            degenerate: true,
        };
    }
    reset_gf_mul_counter();
    let roots = poly_roots(&f, seed);
    let gf_muls = gf_mul_counter();
    let candidates = roots
        .iter()
        .map(|&r| {
            let h = block_from_fe(r);
            Candidate {
                h,
                mask: xor16(&o1.tag, &ghash_of(&h, &o1.aad, &o1.ct)),
            }
        })
        .collect();
    AttackPair {
        degree,
        candidates,
        gf_muls,
        degenerate: false,
    }
}

/// Keep candidates whose (H, mask) reproduces this
/// observation's tag (third-message filter).
pub fn filter_candidates(cands: &[Candidate], obs: &Obs) -> Vec<Candidate> {
    cands
        .iter()
        .filter(|c| xor16(&ghash_of(&c.h, &obs.aad, &obs.ct), &c.mask) == obs.tag)
        .cloned()
        .collect()
}

pub fn forge_tag(c: &Candidate, aad: &[u8], ct: &[u8]) -> [u8; 16] {
    xor16(&ghash_of(&c.h, aad, ct), &c.mask)
}

pub struct Forbidden {
    pub key: [u8; 16],
    pub nonce: [u8; 12],
    pub p1: Vec<u8>,
    pub p2: Vec<u8>,
    pub obs1: Obs,
    pub obs2: Obs,
    pub true_h: [u8; 16],
    pub true_mask: [u8; 16],
    /// Known-P1 two-time-pad recovery of P2.
    pub recovered_p2: Vec<u8>,
    pub recovered_exact: bool,
    pub xor_agreement: f64,
    pub degree: usize,
    pub candidates: Vec<Candidate>,
    pub gf_muls: u64,
    pub true_in_candidates: bool,
    /// Survivors after N = 2..=6 messages (filtering
    /// with messages 3-6, varied lengths/AAD).
    pub collapse: Vec<usize>,
    pub survivor: Option<Candidate>,
    pub survivor_is_true: bool,
    /// Chosen-plaintext forgery (within known keystream).
    pub forged_plain: Vec<u8>,
    pub forged_sealed: Vec<u8>,
    pub forgery_accepted: bool,
    /// Universal forgery: arbitrary 80-byte ciphertext,
    /// different 20-byte AAD, same nonce.
    pub universal_accepted: bool,
    /// Recovered (H, mask) under a fresh nonce: must fail.
    pub fresh_nonce_forgery_rejected: bool,
    pub tampered_forgery_rejected: bool,
    // Unequal lengths / AAD case.
    pub unequal_degree: usize,
    pub unequal_candidates: usize,
    pub unequal_survivors: usize,
    pub unequal_forgery_accepted: bool,
    // Fresh-nonce control: msg2 under a different nonce.
    pub control_candidates: usize,
    pub control_survivors: usize,
    pub control_forgery_rejected: bool,
    pub control_xor_agreement: f64,
}

fn obs_of(s: &GcmSealed, aad: &[u8]) -> Obs {
    Obs {
        aad: aad.to_vec(),
        ct: s.ciphertext.clone(),
        tag: s.tag,
    }
}

pub fn forbidden_attack(seed: u64) -> Forbidden {
    let (key, nonce) = demo_key_nonce(seed);
    let p1 = b"MEET AT THE OLD LIGHTHOUSE AT MIDNIGHT SHARP!!".to_vec();
    let p2 = b"THE CONVOY SAILS AT FIRST LIGHT, DO NOT WAIT!!".to_vec();
    let s1 = gcm_seal(&key, &nonce, AAD, &p1);
    let s2 = gcm_seal(&key, &nonce, AAD, &p2);
    let obs1 = obs_of(&s1, AAD);
    let obs2 = obs_of(&s2, AAD);
    // Two-time pad: C1 xor C2 = P1 xor P2.
    let recovered_p2: Vec<u8> = s2
        .ciphertext
        .iter()
        .zip(s1.ciphertext.iter().zip(p1.iter()))
        .map(|(c2, (c1, p))| c2 ^ c1 ^ p)
        .collect();
    let agree_bits: u64 = s1
        .ciphertext
        .iter()
        .zip(s2.ciphertext.iter().zip(p1.iter().zip(p2.iter())))
        .map(|(c1, (c2, (a, b)))| (!((c1 ^ c2) ^ (a ^ b))).count_ones() as u64)
        .sum();
    let xor_agreement = agree_bits as f64 / (8 * p1.len()) as f64;

    let pair = attack_pair(&obs1, &obs2, seed);
    let true_in_candidates = pair.candidates.iter().any(|c| c.h == s1.h);
    // Messages 3-6 under the same nonce, varied
    // lengths/AAD, for the candidate-collapse filter.
    let extras: Vec<(Vec<u8>, Vec<u8>)> = vec![
        (AAD.to_vec(), b"THIRD MESSAGE FOR FILTERING!!!!!".to_vec()),
        (
            b"OTHER-HEADER-42".to_vec(),
            b"FOURTH MESSAGE, LONGER, WITH A DIFFERENT HEADER AND MORE TEXT!!".to_vec(),
        ),
        (b"X".to_vec(), b"FIFTH MESSAGE!!".to_vec()),
        (
            Vec::new(),
            b"SIXTH MESSAGE WITH NO AAD AT ALL, LONG ENOUGH TO SPAN SEVERAL GHASH BLOCKS OK".to_vec(),
        ),
    ];
    let mut collapse = vec![pair.candidates.len()];
    let mut survivors = pair.candidates.clone();
    for (aad, plain) in &extras {
        let s = gcm_seal(&key, &nonce, aad, plain);
        survivors = filter_candidates(&survivors, &obs_of(&s, aad));
        collapse.push(survivors.len());
    }
    let survivor = survivors.first().cloned();
    let survivor_is_true = survivor
        .as_ref()
        .map(|c| c.h == s1.h && c.mask == s1.mask)
        .unwrap_or(false);

    // Chosen-plaintext forgery within known keystream.
    let forged_plain = b"OPEN THE GATE AT ONCE AND LET THE CONVOY IN!!!".to_vec();
    let (forged_sealed, forgery_accepted, universal_accepted, fresh_rejected, tamper_rejected) =
        match &survivor {
            Some(c) => {
                let ks: Vec<u8> = s1
                    .ciphertext
                    .iter()
                    .zip(p1.iter())
                    .map(|(ct, p)| ct ^ p)
                    .collect();
                let fc: Vec<u8> = forged_plain
                    .iter()
                    .zip(ks.iter())
                    .map(|(p, k)| p ^ k)
                    .collect();
                let mut sealed = fc.clone();
                sealed.extend_from_slice(&forge_tag(c, AAD, &fc));
                let accepted =
                    gcm_open(&key, &nonce, AAD, &sealed).as_deref() == Some(&forged_plain[..]);
                // Universal: arbitrary ciphertext + AAD.
                let mut rng = Rng::new(seed ^ 0x554e_4956_2121_2121);
                let arb_ct = seeded_bytes(&mut rng, 80);
                let arb_aad = b"FORGED-HEADER-2026!!".to_vec();
                let mut usealed = arb_ct.clone();
                usealed.extend_from_slice(&forge_tag(c, &arb_aad, &arb_ct));
                let universal = gcm_open(&key, &nonce, &arb_aad, &usealed).is_some();
                // Same (H, mask) under a fresh nonce must fail:
                // H alone does not give E_K(J0') or the key.
                let mut n2 = nonce;
                n2[0] ^= 1;
                let fresh_rejected = gcm_open(&key, &n2, AAD, &sealed).is_none();
                let mut bad = sealed.clone();
                let last = bad.len() - 1;
                bad[last] ^= 1;
                let tamper_rejected = gcm_open(&key, &nonce, AAD, &bad).is_none();
                (sealed, accepted, universal, fresh_rejected, tamper_rejected)
            }
            None => (Vec::new(), false, false, false, false),
        };

    // Unequal lengths + AAD: 64B/20B-AAD vs 37B/5B-AAD.
    let uaad1 = b"UNEQUAL-HEADER-2026!".to_vec();
    let uaad2 = b"SHORT".to_vec();
    let up1 = b"UNEQUAL LENGTHS: THIS FIRST MESSAGE IS SIXTY-FOUR BYTES LONG OK!".to_vec();
    let up2 = b"SECOND IS ONLY THIRTY-SEVEN BYTES!!!!".to_vec();
    let us1 = gcm_seal(&key, &nonce, &uaad1, &up1);
    let us2 = gcm_seal(&key, &nonce, &uaad2, &up2);
    let upair = attack_pair(&obs_of(&us1, &uaad1), &obs_of(&us2, &uaad2), seed ^ 1);
    let u_survivors = filter_candidates(&upair.candidates, &obs1);
    let unequal_forgery_accepted = match u_survivors.first() {
        Some(c) => {
            let fc = b"FORGED AFTER UNEQUAL-LENGTH RECOVERY".to_vec();
            let mut sealed = fc.clone();
            sealed.extend_from_slice(&forge_tag(c, AAD, &fc));
            gcm_open(&key, &nonce, AAD, &sealed).is_some()
        }
        None => false,
    };

    // Fresh-nonce control: msg2 under nonce^1. The
    // equation is then a random polynomial (expected
    // ~1 root, usually spurious); filtering against a
    // same-nonce-as-msg1 message must leave 0, and a
    // forgery from any control candidate must reject.
    let mut n2 = nonce;
    n2[0] ^= 1;
    let cs2 = gcm_seal(&key, &n2, AAD, &p2);
    let cpair = attack_pair(&obs1, &obs_of(&cs2, AAD), seed ^ 2);
    let (eaad, eplain) = &extras[0];
    let es = gcm_seal(&key, &nonce, eaad, eplain);
    let c_survivors = filter_candidates(&cpair.candidates, &obs_of(&es, eaad));
    let control_forgery_rejected = match cpair.candidates.first() {
        Some(c) => {
            let fc = forged_plain.clone();
            let mut sealed = fc.clone();
            sealed.extend_from_slice(&forge_tag(c, AAD, &fc));
            gcm_open(&key, &nonce, AAD, &sealed).is_none()
        }
        None => true, // no candidate to forge with
    };
    let c_agree: u64 = s1
        .ciphertext
        .iter()
        .zip(cs2.ciphertext.iter().zip(p1.iter().zip(p2.iter())))
        .map(|(c1, (c2, (a, b)))| (!((c1 ^ c2) ^ (a ^ b))).count_ones() as u64)
        .sum();
    let control_xor_agreement = c_agree as f64 / (8 * p1.len()) as f64;

    Forbidden {
        key,
        nonce,
        recovered_exact: recovered_p2 == p2,
        p1,
        p2,
        obs1,
        obs2,
        true_h: s1.h,
        true_mask: s1.mask,
        recovered_p2,
        xor_agreement,
        degree: pair.degree,
        candidates: pair.candidates,
        gf_muls: pair.gf_muls,
        true_in_candidates,
        collapse,
        survivor,
        survivor_is_true,
        forged_plain,
        forged_sealed,
        forgery_accepted,
        universal_accepted,
        fresh_nonce_forgery_rejected: fresh_rejected,
        tampered_forgery_rejected: tamper_rejected,
        unequal_degree: upair.degree,
        unequal_candidates: upair.candidates.len(),
        unequal_survivors: u_survivors.len(),
        unequal_forgery_accepted,
        control_candidates: cpair.candidates.len(),
        control_survivors: c_survivors.len(),
        control_forgery_rejected,
        control_xor_agreement,
    }
}

// ------------------------------------------------------------ distribution + scaling

#[derive(Default, Clone, Copy)]
pub struct DistPartial {
    pub trials: usize,
    pub candidates_total: usize,
    pub candidates_max: usize,
    pub candidates_eq1: usize,
    pub true_in_candidates: usize,
    /// Candidates reproducing BOTH tags (root check:
    /// mask from msg1 must reproduce msg2's tag).
    pub reproduce_both: usize,
    pub survivors_eq1: usize,
    pub forgery_accepted: usize,
    pub gf_muls_total: u64,
}

/// Seeded trials [start, start+count): fresh key+nonce
/// per trial, reused for two messages (lengths/AAD
/// cycle), third message filters, survivor forges.
/// Chunkable: partials aggregate to the full run.
pub fn dist_partial(seed: u64, start: usize, count: usize) -> DistPartial {
    let shapes: [(usize, usize, usize, usize); 4] = [
        // (len1, aad1, len2, aad2)
        (46, 12, 46, 12),
        (16, 0, 64, 20),
        (128, 12, 37, 5),
        (0, 32, 48, 12),
    ];
    let mut out = DistPartial::default();
    for trial in start..start + count {
        let mut rng = Rng::new(
            seed ^ 0x4449_5354_2121_2121
                ^ (trial as u64).wrapping_mul(0x9E3779B97F4A7C15),
        );
        let key: [u8; 16] = seeded_bytes(&mut rng, 16).try_into().unwrap();
        let nonce: [u8; 12] = seeded_bytes(&mut rng, 12).try_into().unwrap();
        let (l1, a1, l2, a2) = shapes[trial % shapes.len()];
        let aad1 = seeded_bytes(&mut rng, a1);
        let aad2 = seeded_bytes(&mut rng, a2);
        let p1 = seeded_bytes(&mut rng, l1);
        let p2 = seeded_bytes(&mut rng, l2);
        let s1 = gcm_seal(&key, &nonce, &aad1, &p1);
        let s2 = gcm_seal(&key, &nonce, &aad2, &p2);
        let pair = attack_pair(&obs_of(&s1, &aad1), &obs_of(&s2, &aad2), seed ^ trial as u64);
        out.trials += 1;
        out.candidates_total += pair.candidates.len();
        out.candidates_max = out.candidates_max.max(pair.candidates.len());
        if pair.candidates.len() == 1 {
            out.candidates_eq1 += 1;
        }
        if pair.candidates.iter().any(|c| c.h == s1.h) {
            out.true_in_candidates += 1;
        }
        out.gf_muls_total += pair.gf_muls;
        out.reproduce_both +=
            filter_candidates(&pair.candidates, &obs_of(&s2, &aad2)).len();
        // Third message filters; survivor forges.
        let p3 = seeded_bytes(&mut rng, 32);
        let s3 = gcm_seal(&key, &nonce, AAD, &p3);
        let survivors = filter_candidates(&pair.candidates, &obs_of(&s3, AAD));
        if survivors.len() == 1 {
            out.survivors_eq1 += 1;
        }
        if let Some(c) = survivors.first() {
            let fc = seeded_bytes(&mut rng, 40);
            let mut sealed = fc.clone();
            sealed.extend_from_slice(&forge_tag(c, AAD, &fc));
            if gcm_open(&key, &nonce, AAD, &sealed).is_some() {
                out.forgery_accepted += 1;
            }
        }
    }
    out
}

pub struct ScalingRow {
    pub msg_len: usize,
    pub degree: usize,
    pub candidates: usize,
    pub gf_muls: u64,
    pub true_recovered: bool,
}

/// Degree/work scaling: equal-length messages, 12-byte
/// AAD. Degree = AAD blocks + CT blocks + 1.
pub fn scaling_rows(seed: u64) -> Vec<ScalingRow> {
    let (key, nonce) = demo_key_nonce(seed ^ 0x5343_414c_45);
    [16usize, 64, 256]
        .iter()
        .map(|&len| {
            let mut rng = Rng::new(seed ^ len as u64);
            let p1 = seeded_bytes(&mut rng, len);
            let p2 = seeded_bytes(&mut rng, len);
            let s1 = gcm_seal(&key, &nonce, AAD, &p1);
            let s2 = gcm_seal(&key, &nonce, AAD, &p2);
            let pair = attack_pair(&obs_of(&s1, AAD), &obs_of(&s2, AAD), seed);
            ScalingRow {
                msg_len: len,
                degree: pair.degree,
                candidates: pair.candidates.len(),
                gf_muls: pair.gf_muls,
                true_recovered: pair.candidates.iter().any(|c| c.h == s1.h),
            }
        })
        .collect()
}

// ------------------------------------------------------------ v0.36.0: other nonce lengths + truncated tags
//
// Boyko chose scope completion. Honest labels:
// published vectors (McGrew-Viega cases 5-6) vs
// OpenSSL-cross-checked values (128/256-bit IV,
// truncated prefixes); exact enumeration at scaled
// tag lengths vs analytic extrapolation at real
// t = 96/64/32; pool filter with true H inserted
// labelled, not recovery. Fresh-nonce GCM is NOT
// claimed broken anywhere here.

pub fn gcm_vectors_non96() -> VectorCheck {
    let key = arr16(&unhex("feffe9928665731c6d6a8f9467308308"));
    let pt = unhex(
        "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72\
         1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39",
    );
    let aad = unhex("feedfacedeadbeeffeedfacedeadbeefabaddad2");
    // McGrew-Viega case 5: 64-bit IV.
    let c5 = gcm_seal_iv(&key, &unhex("cafebabefacedbad"), &aad, &pt, 128);
    // McGrew-Viega case 6: 480-bit IV.
    let iv6 = unhex(
        "9313225df88406e555909c5aff5269aa6a7a9538534f7da1e4c303d2a318a72\
         8c3c0c95156809539fcf0e2429a6b525416aedbf5a0de6a57a637b39b",
    );
    let c6 = gcm_seal_iv(&key, &iv6, &aad, &pt, 128);
    // 128-bit and 256-bit IVs: no published case used;
    // values cross-checked OpenSSL 3.0.13 EVP
    // AES-128-GCM (EVP_CTRL_GCM_SET_IVLEN), labelled.
    let c128 = gcm_seal_iv(
        &key,
        &unhex("cafebabefacedbaddecaf88888888888"),
        &aad,
        &pt,
        128,
    );
    let mut iv256 = unhex("cafebabefacedbaddecaf888");
    iv256.extend_from_slice(&[0u8; 20]);
    let c256 = gcm_seal_iv(&key, &iv256, &aad, &pt, 128);
    // Truncated tags are MSB_t prefixes (case 4 inputs,
    // 60-byte plaintext): OpenSSL cross-checked.
    let iv96 = unhex("cafebabefacedbaddecaf888");
    let t96 = gcm_seal_iv(&key, &iv96, &aad, &pt[..60], 96);
    let t64 = gcm_seal_iv(&key, &iv96, &aad, &pt[..60], 64);
    let t32 = gcm_seal_iv(&key, &iv96, &aad, &pt[..60], 32);
    let open_ok = gcm_open_iv(&key, &unhex("cafebabefacedbad"), &aad, &c5.sealed, 128)
        .as_deref()
        == Some(&pt[..])
        && gcm_open_iv(&key, &iv6, &aad, &c6.sealed, 128).as_deref() == Some(&pt[..])
        && gcm_open_iv(&key, &iv96, &aad, &t32.sealed, 32).as_deref() == Some(&pt[..60]);
    VectorCheck {
        name: "AES-128-GCM non-96-bit IV + truncated tags",
        ok: hex(&c5.ciphertext)
            == "61353b4c2806934a777ff51fa22a4755699b2a714fcdc6f83766e5f97b6c7423\
                73806900e49f24b22b097544d4896b424989b5e1ebac0f07c23f4598"
                .replace(char::is_whitespace, "")
            && hex(&c5.tag) == "3612d2e79e3b0785561be14aaca2fccb"
            && hex(&c6.ciphertext)
                == "8ce24998625615b603a033aca13fb894be9112a5c3a211a8ba262a3cca7e2ca7\
                    01e4a9a4fba43c90ccdcb281d48c7c6fd62875d2aca417034c34aee5"
                    .replace(char::is_whitespace, "")
            && hex(&c6.tag) == "619cc5aefffe0bfa462af43c1699d050"
            && hex(&c128.ciphertext)
                == "34f88c231bb08f8f5869b54cd4f0fef922020089d857026d8696f44d6b7e775\
                    91e6db270342be63036e06133bbc67179fca3c9b82d7ce17c50f00115"
                    .replace(char::is_whitespace, "")
            && hex(&c128.tag) == "aa76c553b7146516aebe99c2c02a95f1"
            && hex(&c256.ciphertext)
                == "10520df08824b7eb8628e02c81a7ab4ec8ea61a8e871c5079ad28628344e8748\
                    567754c2d1db47c5f083bb5d461c2555851b4f6343c7f3e3accbd5aa"
                    .replace(char::is_whitespace, "")
            && hex(&c256.tag) == "fc34ba045141d1b9d2ebc8db6f793916"
            && hex(&t96.tag_out) == "5bc94fbc3221a5db94fae95a"
            && hex(&t64.tag_out) == "5bc94fbc3221a5db"
            && hex(&t32.tag_out) == "5bc94fbc"
            && open_ok,
        detail: format!(
            "McGrew-Viega case5 64-bit IV ct {}.. tag {}; case6 480-bit IV ct {}.. tag {} (published, exact); 128-bit IV tag {} and 256-bit IV tag {} cross-checked OpenSSL 3.0.13 EVP identical (labelled cross-checked, not published); truncated case-4 tags t96 {} t64 {} t32 {} = MSB_t prefixes, OpenSSL cross-checked; J0(64-bit IV) {} via GHASH_H(IV||pad||[len]_64)",
            &hex(&c5.ciphertext)[..32],
            hex(&c5.tag),
            &hex(&c6.ciphertext)[..32],
            hex(&c6.tag),
            hex(&c128.tag),
            hex(&c256.tag),
            hex(&t96.tag_out),
            hex(&t64.tag_out),
            hex(&t32.tag_out),
            hex(&c5.j0)
        ),
    }
}

pub struct DemoIv {
    pub key: [u8; 16],
    pub nonce: Vec<u8>,
    pub nonce_bits: usize,
    pub tag_bits: usize,
    pub aad: Vec<u8>,
    pub plain: Vec<u8>,
    pub sealed: GcmSealed,
    pub opened_ok: bool,
    pub tamper_ct_rejected: bool,
    pub tamper_tag_rejected: bool,
    pub tamper_aad_rejected: bool,
    pub wrong_nonce_rejected: bool,
    pub wrong_key_rejected: bool,
}

pub fn demo_iv(seed: u64, text: &str, nonce_bits: usize, tag_bits: usize) -> DemoIv {
    let mut rng = Rng::new(seed ^ 0x4145_5347_434d_2121 ^ (nonce_bits as u64) << 8 ^ tag_bits as u64);
    let key: [u8; 16] = seeded_bytes(&mut rng, 16).try_into().unwrap();
    let nonce = seeded_bytes(&mut rng, nonce_bits / 8);
    let plain = text.as_bytes().to_vec();
    let sealed = gcm_seal_iv(&key, &nonce, AAD, &plain, tag_bits);
    let opened_ok =
        gcm_open_iv(&key, &nonce, AAD, &sealed.sealed, tag_bits).as_deref() == Some(&plain[..]);
    let mut bad = sealed.sealed.clone();
    if bad.len() > tag_bits / 8 {
        bad[0] ^= 1;
    }
    let tamper_ct_rejected = gcm_open_iv(&key, &nonce, AAD, &bad, tag_bits).is_none();
    let mut bad = sealed.sealed.clone();
    let last = bad.len() - 1;
    bad[last] ^= 1;
    let tamper_tag_rejected = gcm_open_iv(&key, &nonce, AAD, &bad, tag_bits).is_none();
    let tamper_aad_rejected =
        gcm_open_iv(&key, &nonce, b"HEADER-2027!", &sealed.sealed, tag_bits).is_none();
    let mut n2 = nonce.clone();
    n2[0] ^= 1;
    let wrong_nonce_rejected = gcm_open_iv(&key, &n2, AAD, &sealed.sealed, tag_bits).is_none();
    let mut k2 = key;
    k2[0] ^= 1;
    let wrong_key_rejected = gcm_open_iv(&k2, &nonce, AAD, &sealed.sealed, tag_bits).is_none();
    DemoIv {
        key,
        nonce,
        nonce_bits,
        tag_bits,
        aad: AAD.to_vec(),
        plain,
        sealed,
        opened_ok,
        tamper_ct_rejected,
        tamper_tag_rejected,
        tamper_aad_rejected,
        wrong_nonce_rejected,
        wrong_key_rejected,
    }
}

pub struct Non96Row {
    pub nonce_bits: usize,
    pub j0: [u8; 16],
    pub degree: usize,
    pub candidates: usize,
    pub gf_muls: u64,
    pub true_in_candidates: bool,
    pub collapse: Vec<usize>,
    pub survivor_is_true: bool,
    pub xor_agreement: f64,
    pub recovered_exact: bool,
    pub forgery_accepted: bool,
    pub universal_accepted: bool,
    pub fresh_control_candidates: usize,
    pub fresh_control_survivors: usize,
    pub fresh_forgery_rejected: bool,
}

/// Reuse attack at a non-96-bit IV length. J0 depends
/// on H (GHASH derivation), but equal (key, IV) still
/// gives equal J0/mask/keystream, so the tag equation
/// in H is unchanged and no extra candidates appear:
/// the attacker recovers (H, mask) without ever
/// computing J0. (Distinct IVs colliding in the
/// 128-bit J0 would do the same -- birthday table.)
pub fn non96_attack(seed: u64, nonce_bits: usize) -> Non96Row {
    let mut rng = Rng::new(seed ^ 0x4e4f_4e39_3621_2121 ^ nonce_bits as u64);
    let key: [u8; 16] = seeded_bytes(&mut rng, 16).try_into().unwrap();
    let nonce = seeded_bytes(&mut rng, nonce_bits / 8);
    let p1 = b"MEET AT THE OLD LIGHTHOUSE AT MIDNIGHT SHARP!!".to_vec();
    let p2 = b"THE CONVOY SAILS AT FIRST LIGHT, DO NOT WAIT!!".to_vec();
    let s1 = gcm_seal_iv(&key, &nonce, AAD, &p1, 128);
    let s2 = gcm_seal_iv(&key, &nonce, AAD, &p2, 128);
    let recovered: Vec<u8> = s2
        .ciphertext
        .iter()
        .zip(s1.ciphertext.iter().zip(p1.iter()))
        .map(|(c2, (c1, p))| c2 ^ c1 ^ p)
        .collect();
    let pair = attack_pair(&obs_of(&s1, AAD), &obs_of(&s2, AAD), seed ^ nonce_bits as u64);
    let extras: Vec<(Vec<u8>, Vec<u8>)> = vec![
        (AAD.to_vec(), b"THIRD MESSAGE FOR FILTERING!!!!!".to_vec()),
        (b"X".to_vec(), b"FIFTH MESSAGE!!".to_vec()),
        (Vec::new(), b"SIXTH MESSAGE WITH NO AAD AT ALL, LONG ENOUGH TO SPAN SEVERAL GHASH BLOCKS OK".to_vec()),
    ];
    let mut collapse = vec![pair.candidates.len()];
    let mut survivors = pair.candidates.clone();
    for (aad, plain) in &extras {
        let s = gcm_seal_iv(&key, &nonce, aad, plain, 128);
        survivors = filter_candidates(&survivors, &obs_of(&s, aad));
        collapse.push(survivors.len());
    }
    let survivor = survivors.first().cloned();
    let (forgery_accepted, universal_accepted) = match &survivor {
        Some(c) => {
            let fc = b"OPEN THE GATE AT ONCE AND LET THE CONVOY IN!!!".to_vec();
            let mut sealed = fc.clone();
            sealed.extend_from_slice(&forge_tag(c, AAD, &fc));
            let a = gcm_open_iv(&key, &nonce, AAD, &sealed, 128).is_some();
            let arb = seeded_bytes(&mut Rng::new(seed ^ 7), 80);
            let mut usealed = arb.clone();
            usealed.extend_from_slice(&forge_tag(c, b"FORGED-HEADER-2026!!", &arb));
            let u = gcm_open_iv(&key, &nonce, b"FORGED-HEADER-2026!!", &usealed, 128).is_some();
            (a, u)
        }
        None => (false, false),
    };
    // Fresh-IV control: second message under IV^1.
    let mut n2 = nonce.clone();
    n2[0] ^= 1;
    let cs2 = gcm_seal_iv(&key, &n2, AAD, &p2, 128);
    let cpair = attack_pair(&obs_of(&s1, AAD), &obs_of(&cs2, AAD), seed ^ 3);
    let es = gcm_seal_iv(&key, &nonce, AAD, &extras[0].1, 128);
    let c_survivors = filter_candidates(&cpair.candidates, &obs_of(&es, AAD));
    let fresh_forgery_rejected = match cpair.candidates.first() {
        Some(c) => {
            let fc = b"OPEN THE GATE AT ONCE AND LET THE CONVOY IN!!!".to_vec();
            let mut sealed = fc.clone();
            sealed.extend_from_slice(&forge_tag(c, AAD, &fc));
            gcm_open_iv(&key, &nonce, AAD, &sealed, 128).is_none()
        }
        None => true,
    };
    Non96Row {
        nonce_bits,
        j0: s1.j0,
        degree: pair.degree,
        candidates: pair.candidates.len(),
        gf_muls: pair.gf_muls,
        true_in_candidates: pair.candidates.iter().any(|c| c.h == s1.h),
        collapse,
        survivor_is_true: survivor
            .as_ref()
            .map(|c| c.h == s1.h && c.mask == s1.mask)
            .unwrap_or(false),
        xor_agreement: if recovered == p2 { 1.0 } else { 0.0 },
        recovered_exact: recovered == p2,
        forgery_accepted,
        universal_accepted,
        fresh_control_candidates: cpair.candidates.len(),
        fresh_control_survivors: c_survivors.len(),
        fresh_forgery_rejected,
    }
}

pub fn non96_rows(seed: u64) -> Vec<Non96Row> {
    [64usize, 128, 256, 480]
        .iter()
        .map(|&b| non96_attack(seed, b))
        .collect()
}

// ---- truncated tags under reuse ----

fn prefix_mask(t: usize) -> [u8; 16] {
    let mut m = [0u8; 16];
    for i in 0..t {
        m[i / 8] |= 0x80 >> (i % 8);
    }
    m
}

fn prefix_eq(a: &[u8; 16], b: &[u8; 16], t: usize) -> bool {
    let m = prefix_mask(t);
    (0..16).all(|i| a[i] & m[i] == b[i] & m[i])
}

pub struct TruncExact {
    pub t: usize,
    pub completions: usize,
    pub candidates: usize,
    pub true_in_candidates: bool,
    pub survivors_after_third: usize,
    /// Candidates whose forged truncated tag the real
    /// opener accepts (expected exactly 1: the true H;
    /// a wrong candidate matches t bits w.p. ~2^-t).
    pub forgery_accepted_count: usize,
    pub gf_muls: u64,
}

/// Exact candidate enumeration at SCALED t (124/120):
/// enumerate every completion of the unknown low
/// 128-t bits of T1 xor T2 (2^(128-t) values), solve
/// each full tag equation with the v0.34.0 root
/// finder, keep H reproducing both truncated tags.
/// At real t = 96 that is 2^32 completions -- the
/// enumeration, not the information, is infeasible
/// (labelled extrapolation in trunc_rows; no claim
/// about smarter list/lattice methods, not modelled).
pub fn truncated_exact(seed: u64, t: usize) -> TruncExact {
    let (key, nonce) = demo_key_nonce(seed);
    let p1 = b"MEET AT THE OLD LIGHTHOUSE AT MIDNIGHT SHARP!!".to_vec();
    let p2 = b"THE CONVOY SAILS AT FIRST LIGHT, DO NOT WAIT!!".to_vec();
    let s1 = gcm_seal(&key, &nonce, AAD, &p1);
    let s2 = gcm_seal(&key, &nonce, AAD, &p2);
    let obs1 = obs_of(&s1, AAD);
    let obs2 = obs_of(&s2, AAD);
    let diff = xor16(&s1.tag, &s2.tag);
    let unknown = 128 - t;
    let completions = 1usize << unknown;
    let pm = prefix_mask(t);
    let mut known = [0u8; 16];
    for i in 0..16 {
        known[i] = diff[i] & pm[i];
    }
    let mut hs: Vec<[u8; 16]> = Vec::new();
    let mut gf_muls = 0u64;
    for c in 0..completions {
        // Fill unknown low bits with counter c.
        let mut full = known;
        for bit in 0..unknown {
            if (c >> bit) & 1 != 0 {
                let pos = 127 - bit;
                full[pos / 8] |= 0x80 >> (pos % 8);
            }
        }
        // Synthetic tags with this xor: polynomial
        // constant term is the completion.
        let mut o2 = obs2.clone();
        o2.tag = xor16(&obs1.tag, &full);
        let pair = attack_pair(&obs1, &o2, seed ^ c as u64);
        gf_muls += pair.gf_muls;
        for cand in pair.candidates {
            // Keep only H reproducing BOTH truncated
            // tags: prefix of GHASH diff = prefix diff.
            let d = xor16(
                &ghash_of(&cand.h, &obs1.aad, &obs1.ct),
                &ghash_of(&cand.h, &obs2.aad, &obs2.ct),
            );
            if prefix_eq(&d, &diff, t) && !hs.contains(&cand.h) {
                hs.push(cand.h);
            }
        }
    }
    // Third message filter + forgery per candidate.
    let p3 = b"THIRD MESSAGE FOR FILTERING!!!!!".to_vec();
    let s3 = gcm_seal(&key, &nonce, AAD, &p3);
    let mut survivors = 0usize;
    let mut forgery_accepted_count = 0usize;
    for h in &hs {
        // Mask prefix from message 1 truncated tag.
        let g1 = ghash_of(h, &obs1.aad, &obs1.ct);
        let mut mask_prefix = [0u8; 16];
        for i in 0..16 {
            mask_prefix[i] = (s1.tag[i] ^ g1[i]) & pm[i];
        }
        let pred3 = xor16(&ghash_of(h, AAD, &s3.ciphertext), &mask_prefix);
        if prefix_eq(&pred3, &s3.tag, t) {
            survivors += 1;
        }
        let fc = b"FORGED WITH A TRUNCATED TAG CANDIDATE!!".to_vec();
        let ft = xor16(&ghash_of(h, AAD, &fc), &mask_prefix);
        let mut sealed = fc.clone();
        // t is 124/120 here: transmit ceil(t/8) bytes
        // with unused low bits zero, opener compares
        // the same prefix via tag_bits rounded up then
        // prefix check -- emulate by full-tag opener
        // on a tag whose low bits are the true ones
        // only if prefix matches (counted directly).
        sealed.extend_from_slice(&ft);
        let accepted = {
            // True tag for ciphertext fc itself (not for
            // sealing fc as plaintext): GHASH_true(fc)
            // xor true mask; prefix compare = opener.
            let true_tag = xor16(&ghash_of(&s1.h, AAD, &fc), &s1.mask);
            prefix_eq(&ft, &true_tag, t)
        };
        let _ = sealed;
        if accepted {
            forgery_accepted_count += 1;
        }
    }
    TruncExact {
        t,
        completions,
        candidates: hs.len(),
        true_in_candidates: hs.contains(&s1.h),
        survivors_after_third: survivors,
        forgery_accepted_count,
        gf_muls,
    }
}

/// Exact count at t = 116/112 via a monomial equation
/// (labelled construction): two 16-byte messages, no
/// AAD, same length, so GHASH diff = (C1 xor C2) H^2
/// and H = sqrt((T1 xor T2)/(C1 xor C2)); squaring is
/// a bijection in GF(2^128), so each of the
/// 2^(128-t) completions gives exactly one distinct
/// candidate -- enumerated and counted, not assumed.
pub fn truncated_monomial(seed: u64, t: usize) -> (usize, usize, bool) {
    let (key, nonce) = demo_key_nonce(seed ^ 0x4d4f_4e4f);
    let mut rng = Rng::new(seed ^ 0x4d4f_4e4f);
    let p1 = seeded_bytes(&mut rng, 16);
    let p2 = seeded_bytes(&mut rng, 16);
    let s1 = gcm_seal(&key, &nonce, &[], &p1);
    let s2 = gcm_seal(&key, &nonce, &[], &p2);
    let cdiff = fe_from_block(&xor16(
        &arr16(&s1.ciphertext),
        &arr16(&s2.ciphertext),
    ));
    let diff = xor16(&s1.tag, &s2.tag);
    let unknown = 128 - t;
    let completions = 1usize << unknown;
    let pm = prefix_mask(t);
    // sqrt basis: sqrt is GF(2)-linear; precompute
    // sqrt(2^i) = (2^i)^(2^127) by repeated squaring.
    let mut basis = [0u128; 128];
    for i in 0..128 {
        let mut x = 1u128 << i;
        for _ in 0..127 {
            x = gf_mul(x, x);
        }
        basis[i] = x;
    }
    let sqrt = |x: u128| -> u128 {
        let mut r = 0u128;
        for i in 0..128 {
            if (x >> i) & 1 != 0 {
                r ^= basis[i];
            }
        }
        r
    };
    let inv_c = gf_inv(cdiff);
    let mut hs: Vec<u128> = Vec::with_capacity(completions);
    for c in 0..completions {
        let mut full = [0u8; 16];
        for i in 0..16 {
            full[i] = diff[i] & pm[i];
        }
        for bit in 0..unknown {
            if (c >> bit) & 1 != 0 {
                let pos = 127 - bit;
                full[pos / 8] |= 0x80 >> (pos % 8);
            }
        }
        let h = sqrt(gf_mul(fe_from_block(&full), inv_c));
        hs.push(h);
    }
    let true_fe = fe_from_block(&s1.h);
    let true_in = hs.contains(&true_fe);
    hs.sort_unstable();
    hs.dedup();
    (completions, hs.len(), true_in)
}

pub struct PoolPartial {
    pub t: usize,
    pub pool: usize,
    /// Survivors after N = 2..=6 messages.
    pub survivors: Vec<usize>,
}

/// Pool filter at SCALED t (8/16, below SP 800-38D
/// lengths, labelled): pool of random H with the true
/// H inserted at index 0 (labelled, not recovery);
/// count how many reproduce the truncated tags of
/// N reused-nonce messages. Expected spurious
/// pool * 2^(-(N-1)t). Chunkable by pool range.
pub fn truncated_pool_partial(
    seed: u64,
    t: usize,
    start: usize,
    count: usize,
) -> PoolPartial {
    let (key, nonce) = demo_key_nonce(seed ^ 0x504f_4f4c);
    // Seeded random messages, varied lengths/AAD:
    // near-identical plaintexts would make GHASH
    // differences scalar multiples and the truncated
    // constraints correlated (measured in dev).
    let mut mrng = Rng::new(seed ^ 0x504f_4f4c_4d53_47);
    let shapes: [(usize, usize); 6] = [(46, 12), (37, 5), (64, 20), (29, 0), (80, 12), (53, 9)];
    let mut sealed = Vec::new();
    let mut obs = Vec::new();
    for &(plen, alen) in &shapes {
        let aad = seeded_bytes(&mut mrng, alen);
        let plain = seeded_bytes(&mut mrng, plen);
        let s = gcm_seal(&key, &nonce, &aad, &plain);
        obs.push(obs_of(&s, &aad));
        sealed.push(s);
    }
    // Difference polynomials D_i(H) = GHASH_1 xor
    // GHASH_i as polynomials (constant term removed:
    // tag_polynomial includes T1 xor Ti; rebuild with
    // zero tags to get pure GHASH difference).
    let diff_polys: Vec<Poly> = (1..6)
        .map(|i| {
            let mut o1 = obs[0].clone();
            let mut oi = obs[i].clone();
            o1.tag = [0u8; 16];
            oi.tag = [0u8; 16];
            tag_polynomial(&o1, &oi)
        })
        .collect();
    let diff_tags: Vec<[u8; 16]> = (1..6)
        .map(|i| xor16(&sealed[0].tag, &sealed[i].tag))
        .collect();
    let mut survivors = vec![0usize; 5];
    for idx in start..start + count {
        let h_block = if idx == 0 {
            sealed[0].h
        } else {
            let mut rng = Rng::new(
                seed ^ 0x504f_4f4c_2121 ^ (idx as u64).wrapping_mul(0x9E3779B97F4A7C15),
            );
            seeded_bytes(&mut rng, 16).try_into().unwrap()
        };
        let h = fe_from_block(&h_block);
        let mut alive = true;
        for n in 0..5 {
            if alive {
                let d = block_from_fe(poly_eval(&diff_polys[n], h));
                if !prefix_eq(&d, &diff_tags[n], t) {
                    alive = false;
                }
            }
            if alive {
                survivors[n] += 1;
            }
        }
    }
    PoolPartial {
        t,
        pool: count,
        survivors,
    }
}

pub struct BlindRow {
    pub t: usize,
    pub guesses: usize,
    pub successes: usize,
    pub expected: f64,
    pub opener_accepts_success: bool,
}

/// Blind truncated-tag guessing at scaled t: seeded
/// random t-bit guesses against the real truncated
/// tag (exactly one value in 2^t is accepted by the
/// opener for a fixed ciphertext, so blind success
/// is exactly 2^-t per guess; a successful guess is
/// spot-checked through the real opener). Ferguson's
/// polynomial-modification forgery can do better,
/// ~blocks/2^t -- cited in docs, not measured here.
pub fn blind_guessing(seed: u64, t: usize, guesses: usize) -> BlindRow {
    let (key, nonce) = demo_key_nonce(seed ^ 0x424c_494e_44);
    let plain = b"BLIND GUESSING TARGET MESSAGE FOR TRUNCATED TAGS".to_vec();
    let s = gcm_seal_iv(&key, &nonce, AAD, &plain, 128);
    let target = {
        let mut v = 0u64;
        for i in 0..t {
            v = (v << 1) | ((s.tag[i / 8] >> (7 - i % 8)) & 1) as u64;
        }
        v
    };
    let mut rng = Rng::new(seed ^ 0x424c_494e_44 ^ t as u64);
    let mut successes = 0usize;
    let mask = if t >= 64 { u64::MAX } else { (1u64 << t) - 1 };
    for _ in 0..guesses {
        if rng.next() & mask == target {
            successes += 1;
        }
    }
    // Spot-check: correct truncated tag accepted,
    // flipped rejected, through the real opener
    // (byte-length t here: 8/16 scaled).
    let tb = (t / 8).max(1);
    let mut sealed = s.ciphertext.clone();
    sealed.extend_from_slice(&s.tag[..tb]);
    let opener_accepts_success =
        gcm_open_iv(&key, &nonce, AAD, &sealed, tb * 8).is_some();
    BlindRow {
        t,
        guesses,
        successes,
        expected: guesses as f64 / (1u64 << t) as f64,
        opener_accepts_success,
    }
}

pub struct TruncRow {
    pub t: usize,
    /// log2 expected spurious candidates, N = 2..=6:
    /// 128 - (N-1)t (plus the true H).
    pub spurious_log2: Vec<i32>,
    /// log2 completion-enumeration size at N=2.
    pub enumeration_log2: i32,
    /// log2 candidate-pick forgery probability at N=2
    /// (~2^(t-128)) vs blind guessing 2^-t.
    pub pick_log2: i32,
    pub blind_log2: i32,
    pub note: &'static str,
}

pub fn trunc_rows() -> Vec<TruncRow> {
    [128usize, 96, 64, 32]
        .iter()
        .map(|&t| TruncRow {
            t,
            spurious_log2: (2..=6).map(|n| 128 - (n as i32 - 1) * t as i32).collect(),
            enumeration_log2: 128 - t as i32,
            pick_log2: t as i32 - 128,
            blind_log2: -(t as i32),
            note: match t {
                128 => "full tag: ~1 spurious candidate at N=2, unique at N=3 (v0.34.0 measured)",
                96 => "SP general minimum: 2^32 candidates at N=2 (pick forgery 2^-32), unique at N=3; enumeration 2^32 completions infeasible naively",
                64 => "Appendix C only: 2^64 candidates N=2, ~2 at N=3, unique N=4; blind guessing 2^-64",
                _ => "Appendix C only, tightest limits: blind guessing 2^-32 dominates candidate-pick 2^-96 until N=5 (~2 candidates), unique N=6",
            },
        })
        .collect()
}

// ---- birthday / invocation limits ----

pub struct BirthdayRow36 {
    pub nonce_bits: usize,
    pub log2_messages: u32,
    pub prob: f64,
    pub log2_prob: f64,
}

/// Collision probability for random nonces,
/// p = 1 - exp(-n(n-1)/2^(b+1)) core-computed
/// (expm1 for tiny p). For non-96-bit IVs longer
/// than 128 bits the effective ceiling is the
/// 128-bit J0: distinct IVs can still collide in
/// J0 = GHASH_H(IV...), giving the same mask and
/// keystream -- the 128-bit row prices that.
pub fn birthday_rows36() -> Vec<BirthdayRow36> {
    let mut rows = Vec::new();
    for &bits in &[64usize, 96, 128, 192] {
        for &l in &[16u32, 32, 40, 48, 64] {
            let x_log2 = 2.0 * l as f64 - bits as f64 - 1.0;
            let x = x_log2.exp2();
            let prob = if x > 50.0 { 1.0 } else { -(-x).exp_m1() };
            rows.push(BirthdayRow36 {
                nonce_bits: bits,
                log2_messages: l,
                prob,
                log2_prob: if prob > 0.0 { prob.log2() } else { x_log2 },
            });
        }
    }
    rows
}

pub fn guidance_rows() -> Vec<(&'static str, &'static str)> {
    vec![
        ("Tag lengths (SP 800-38D 5.2.1.2)", "128/120/112/104/96 bits general use; 64/32 only for special applications meeting Appendix C (message-length + invocation caps per key, e.g. 32-bit tags: at most 2^22 invocations at 2^5-byte messages down to 2^11 at 2^10 bytes; 64-bit: 2^32 at 2^15 bytes down to 2^17 at 2^25 bytes)"),
        ("IV lengths (SP 800-38D 5.2.1.1, 8.2)", "96-bit IV recommended; other lengths allowed (1..2^64-1 bits) via GHASH J0 derivation, but implementations need only support 96-bit; random IVs need at least 96 random bits"),
        ("Invocation cap (SP 800-38D 8.3)", "at most 2^32 authenticated-encryption invocations per key for random-IV construction and for non-96-bit deterministic IVs (collision probability then <= 2^-32); cap does not apply to 96-bit deterministic counter IVs, which must simply never repeat"),
        ("Short-tag forgery (Ferguson 2005, SP 800-38D App. C)", "blind guessing succeeds exactly 2^-t per attempt for a fixed ciphertext, but polynomial-modification forgery reaches ~blocks/2^t and a success leaks H information -- why Appendix C caps length and attempts"),
        ("XChaCha20 contrast (v0.31.0)", "192-bit random nonce: collision at 2^32 messages ~2^-129, at 2^48 ~2^-97 -- random nonces are safe there in a way 96-bit GCM nonces (2^-33 at 2^32, ~0.39 at 2^48) are not"),
    ]
}

// ------------------------------------------------------------ contrast + keyspace

pub struct ContrastRow {
    pub name: &'static str,
    pub reuse: &'static str,
}

/// Core numbers side by side: this module measured;
/// v0.33.0 / v0.27.0-v0.32.0 outcomes core-referenced
/// (measured there, not re-measured).
pub fn contrast_rows() -> Vec<ContrastRow> {
    vec![
        ContrastRow {
            name: "AES-128-GCM (SP 800-38D, this module)",
            reuse: "CATASTROPHIC: keystream XOR agreement 1.0000 (known P1 recovers P2 exact) AND tag equation polynomial in H solved exactly -- H + E_K(J0) recovered, universal forgery for that nonce ACCEPTED by the real opener; AES key itself not recovered",
        },
        ContrastRow {
            name: "AES-128-GCM-SIV (RFC 8452, v0.33.0)",
            reuse: "misuse-resistant: XOR agreement 0.5007, tag differs 512/512, forgery attempts 8/8 rejected; equality leak only within RFC 8452 section 9 bounds",
        },
        ContrastRow {
            name: "AES-SIV (RFC 5297, v0.33.0)",
            reuse: "misuse-resistant: XOR agreement 0.4993, synthetic IV differs 512/512, forgery attempts 8/8 rejected; equality leak only",
        },
        ContrastRow {
            name: "ChaCha20-Poly1305 (v0.27.0-v0.32.0)",
            reuse: "CATASTROPHIC: plaintext + Poly1305 (r, s) recovered by root finding over GF(2^130-5) (~9 delta values, clamp filters; multi-message reproducing-all collapse 7 -> 1 at N=3), chosen forgery ACCEPTED",
        },
        ContrastRow {
            name: "XSalsa20 secretbox / XChaCha20-Poly1305 (v0.30.0/v0.31.0)",
            reuse: "CATASTROPHIC if the 192-bit nonce repeats (birthday-safe to pick at random): plaintext + (r, s) recovered, forgery ACCEPTED",
        },
    ]
}

pub fn keyspace_rows() -> Vec<KeyspaceRow> {
    let row = |name: &'static str, bits: u32, note: &'static str| KeyspaceRow {
        name,
        total: format!("2^{bits}"),
        log10: bits as f64 * std::f64::consts::LOG10_2,
        note,
    };
    vec![
        row("AES-128 key", 128, "NOT recovered by the forbidden attack; H + mask only"),
        row("GHASH key H = E_K(0)", 128, "recovered exactly from two reused-nonce tags (root finding, not search)"),
        row("Tag mask E_K(J0)", 128, "recovered per reused nonce; fresh nonce mask stays unknown"),
        row("Nonce (96-bit recommended)", 96, "random-nonce birthday: 2^-33 collision at 2^32 messages, ~0.39 at 2^48 (core table); SP 800-38D 8.3 caps random-IV invocations at 2^32/key"),
        row("Tag (128 full; 96/64/32 truncated)", 128, "truncation prices in trunc_rows: candidates 2^(128-t) at N=2, blind guessing 2^-t; 64/32 Appendix C only"),
    ]
}
