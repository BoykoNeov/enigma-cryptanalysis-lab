//! Nonce-misuse-resistant AEAD contrast (v0.33.0):
//! AES-SIV (RFC 5297) and AES-128-GCM-SIV (RFC 8452),
//! measurement angle only.
//!
//! DIVISION OF LABOUR (Boyko's overlap rule, 2026-12-21;
//! CRYPTOGRAPHER-OVERLAP.md): the AES construction trace
//! (round-by-round state explorer, editable S-box) is
//! his Cryptographer repo
//! (github.com/BoykoNeov/Cryptographer) and is NOT
//! duplicated here. This module implements the AES-128
//! primitive from FIPS 197 only as far as the two AEADs
//! need it, then measures what nonce reuse does to them
//! -- the exact failure that destroyed ChaCha20-Poly1305
//! / XSalsa20 secretbox / XChaCha20-Poly1305 in
//! v0.27.0-v0.32.0 (known P1 recovers P2, Poly1305
//! (r, s) recovered by root finding, chosen forgery
//! accepted). No code copied from Cryptographer or
//! anywhere else; Cryptographer credited/cross-linked.
//!
//! Constructions, exactly as specified:
//! - AES-128 (FIPS 197): 10 rounds, S-box computed from
//!   the GF(2^8) inverse + affine transform (not a
//!   transcribed table), key expansion, inverse cipher
//!   for the decrypt-direction check. AES-192/256 are
//!   out of scope: both AEADs here run AES-128
//!   (AEAD_AES_SIV_CMAC_256 = two AES-128 keys;
//!   AEAD_AES_128_GCM_SIV = one AES-128 key-generating
//!   key). Stated plainly, not silently narrowed.
//! - AES-CMAC (RFC 4493 / SP 800-38B): subkeys by
//!   doubling in GF(2^128) with Rb = 0x87, K1 for a
//!   complete final block, K2 + 10* padding otherwise.
//! - AES-SIV (RFC 5297): key split K1 (S2V/CMAC) ||
//!   K2 (CTR); V = S2V(K1, AD_1..AD_n, plaintext) with
//!   the dbl/xor chain and xorend/pad final step;
//!   CTR starting at V with bits 63 and 31 cleared,
//!   full 128-bit big-endian counter increment; output
//!   V || C. Nonce-based use puts the nonce last in the
//!   AD vector; deterministic use omits it. Decrypt
//!   CTR-decrypts, recomputes V and compares before
//!   releasing plaintext.
//! - POLYVAL (RFC 8452 section 3): GF(2^128) with
//!   x^128 + x^127 + x^126 + x^121 + 1, little-endian
//!   bit convention (LSB of byte 0 = x^0),
//!   S_j = dot(S_{j-1} + X_j, H), dot(a, b) =
//!   a * b * x^-128. The Appendix A GHASH relation is
//!   implemented and asserted on the RFC's worked
//!   example in both directions (GHASH multiplication
//!   per SP 800-38D, byte-reversal + mulX).
//! - AES-128-GCM-SIV (RFC 8452 sections 4-6): per-nonce
//!   record keys derived by AES-encrypting
//!   LE32(counter) || nonce for counter 0..3 and taking
//!   the first 8 bytes of each block (auth key from
//!   counters 0,1; encryption key from 2,3); POLYVAL
//!   over padded AAD || padded PLAINTEXT || length
//!   block (LE64 bit lengths -- plaintext, not
//!   ciphertext, unlike AES-GCM); tag = AES_enc(S_s xor
//!   nonce, MSB of last byte cleared); CTR with initial
//!   counter = tag with that bit set, incrementing the
//!   first 32 bits little-endian; output C || tag.
//!   Decrypt derives the unauthenticated plaintext,
//!   recomputes the tag and compares before releasing
//!   it (RFC 8452 section 9 MUST NOT release early --
//!   this implementation does not).
//!
//! Vectors (asserted exact in anchors/tests):
//! - FIPS 197 AES-128: key 000102..0f, plaintext
//!   00112233..ff -> 69c4e0d8..c55a, and the inverse.
//! - RFC 4493 CMAC: subkeys L/K1/K2 and all four
//!   examples (0/16/40/64 bytes); cross-checked with
//!   OpenSSL 3.0.13 `openssl mac CMAC` (empty + 16-byte
//!   examples identical), labelled cross-checked.
//! - RFC 5297 Appendix A.1 (deterministic, one AD) and
//!   A.2 (nonce-based, AD1 + AD2 + nonce): CMAC(zero),
//!   V, CTR start, ciphertext and full V || C exact.
//!   Both outputs cross-checked identical against
//!   OpenSSL 3.0.13 AES-128-SIV via EVP (ctypes,
//!   AAD components in order), labelled cross-checked.
//! - RFC 8452 section 7 field examples, section 8
//!   worked example ("Hello world" / "example", derived
//!   keys, POLYVAL result, tag, ciphertext), Appendix A
//!   POLYVAL/GHASH worked example both directions, and
//!   Appendix C.1 AES-128 vectors: 0/8/12/16/32-byte
//!   plaintexts with empty AAD and 8/16/32-byte
//!   plaintexts with 1-byte AAD (record keys, POLYVAL
//!   result, tag and full result exact). No local
//!   GCM-SIV implementation was available to cross-check
//!   (OpenSSL 3.0.13 has none, python `cryptography`
//!   not installed) -- stated plainly; the RFC vectors
//!   are the anchor.
//!
//! What is measured (seeded, same protocol both
//! schemes; 512 trials, 48-byte messages):
//! - Equality leak, asserted: same key + nonce +
//!   plaintext + AAD seals byte-identically (the one
//!   leak both RFCs promise), and deterministic SIV
//!   (no nonce at all) does the same by design.
//! - Same nonce, different plaintexts: synthetic
//!   IV/tag differs; ciphertext-XOR vs plaintext-XOR
//!   bit agreement ~1/2 (no two-time pad -- the
//!   known-P1 recovery that was exact for ChaCha/
//!   Salsa now recovers ~half the bits, i.e. nothing);
//!   1-bit plaintext/AAD/nonce changes flip ~64/128
//!   synthetic-IV/tag bits (avalanche).
//! - Forgery attempts, counted: transplanted tag/IV,
//!   swapped ciphertext, XOR-delta chosen-message
//!   forgery (the stream-cipher trick), bit flips in
//!   ciphertext/tag/AAD/nonce/key -- every attempt
//!   rejected by the real opener. The Poly1305 root
//!   finder is inapplicable by construction: there is
//!   no reused polynomial MAC key and no equation in
//!   one unknown -- the tag is an AES output over a
//!   plaintext-dependent synthetic IV, so two tags
//!   give no solvable system (explained, not faked as
//!   a failed run of the finder).
//! - Honest bounds: RFC 8452 section 9 says the only
//!   security loss on nonce repeat is equality of
//!   plaintexts showing -- but the quantitative usage
//!   bounds (advantage <= 2^-32) shrink as repeats
//!   grow (256 repeats: 2^29 1-GiB messages; 1,024
//!   repeats: 2^25; random nonces: 2^32 8-GiB), and
//!   fixed-nonce use is explicitly not recommended.
//!   AES-SIV's statement (RFC 5297 sections 1.3.2/7):
//!   authenticity retained, confidentiality reduced
//!   only to revealing that the same plaintext + AD
//!   was protected under the same nonce + key. Neither
//!   is "reuse is free"; both are "reuse is not
//!   catastrophic", unlike every AEAD measured before
//!   in this lab. No constant-time claim.

use crate::machine::Rng;
use crate::massmarket::hex_bytes;
use crate::origins::KeyspaceRow;

/// RFC 8452 year; demos run at this seed unless the
/// caller overrides.
pub const DEFAULT_SEED: u64 = 2019;
pub const AAD: &[u8] = b"HEADER-2026!";
pub const MISUSE_TRIALS: usize = 512;
pub const MISUSE_MSG_LEN: usize = 48;

pub fn hex(b: &[u8]) -> String {
    hex_bytes(b)
}

pub fn unhex(s: &str) -> Vec<u8> {
    let s: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap_or(0))
        .collect()
}

fn arr16(b: &[u8]) -> [u8; 16] {
    let mut a = [0u8; 16];
    a.copy_from_slice(&b[..16]);
    a
}

// ------------------------------------------------------------ AES-128

fn gf_mul(mut a: u8, mut b: u8) -> u8 {
    let mut r = 0u8;
    while b != 0 {
        if b & 1 != 0 {
            r ^= a;
        }
        let hi = a & 0x80;
        a <<= 1;
        if hi != 0 {
            a ^= 0x1b;
        }
        b >>= 1;
    }
    r
}

fn gf_inv(a: u8) -> u8 {
    if a == 0 {
        return 0;
    }
    // a^254 by square-and-multiply.
    let mut r = 1u8;
    let mut base = a;
    let mut e = 254u16;
    while e != 0 {
        if e & 1 != 0 {
            r = gf_mul(r, base);
        }
        base = gf_mul(base, base);
        e >>= 1;
    }
    r
}

/// AES S-box computed per FIPS 197 section 5.1.1:
/// multiplicative inverse in GF(2^8) then the affine
/// transform. Computed, not transcribed.
fn sbox_compute(x: u8) -> u8 {
    let inv = gf_inv(x);
    let mut s = inv;
    for i in 1..=4 {
        s ^= inv.rotate_left(i);
    }
    s ^ 0x63
}

fn sbox_table() -> &'static [u8; 256] {
    static TABLE: std::sync::OnceLock<[u8; 256]> = std::sync::OnceLock::new();
    TABLE.get_or_init(|| {
        let mut t = [0u8; 256];
        for (i, v) in t.iter_mut().enumerate() {
            *v = sbox_compute(i as u8);
        }
        t
    })
}

pub fn sbox(x: u8) -> u8 {
    sbox_table()[x as usize]
}

pub fn inv_sbox(x: u8) -> u8 {
    static TABLE: std::sync::OnceLock<[u8; 256]> = std::sync::OnceLock::new();
    TABLE.get_or_init(|| {
        let mut t = [0u8; 256];
        for i in 0..256 {
            t[sbox_table()[i] as usize] = i as u8;
        }
        t
    })[x as usize]
}

fn expand_key(key: &[u8; 16]) -> [[u8; 16]; 11] {
    let mut w = [[0u8; 4]; 44];
    for i in 0..4 {
        w[i].copy_from_slice(&key[4 * i..4 * i + 4]);
    }
    let mut rcon = 1u8;
    for i in 4..44 {
        let mut t = w[i - 1];
        if i % 4 == 0 {
            t = [sbox(t[1]) ^ rcon, sbox(t[2]), sbox(t[3]), sbox(t[0])];
            rcon = gf_mul(rcon, 2);
        }
        for j in 0..4 {
            w[i][j] = w[i - 4][j] ^ t[j];
        }
    }
    let mut rk = [[0u8; 16]; 11];
    for r in 0..11 {
        for c in 0..4 {
            rk[r][4 * c..4 * c + 4].copy_from_slice(&w[4 * r + c]);
        }
    }
    rk
}

fn add_rk(s: &mut [u8; 16], rk: &[u8; 16]) {
    for i in 0..16 {
        s[i] ^= rk[i];
    }
}

fn shift_rows(s: &mut [u8; 16]) {
    // State is column-major: s[4*c + r]. Row r rotates
    // left by r columns.
    let t = *s;
    for r in 0..4 {
        for c in 0..4 {
            s[4 * c + r] = t[4 * ((c + r) % 4) + r];
        }
    }
}

fn inv_shift_rows(s: &mut [u8; 16]) {
    let t = *s;
    for r in 0..4 {
        for c in 0..4 {
            s[4 * c + r] = t[4 * ((c + 4 - r) % 4) + r];
        }
    }
}

fn mix_columns(s: &mut [u8; 16]) {
    for c in 0..4 {
        let a = [s[4 * c], s[4 * c + 1], s[4 * c + 2], s[4 * c + 3]];
        s[4 * c] = gf_mul(a[0], 2) ^ gf_mul(a[1], 3) ^ a[2] ^ a[3];
        s[4 * c + 1] = a[0] ^ gf_mul(a[1], 2) ^ gf_mul(a[2], 3) ^ a[3];
        s[4 * c + 2] = a[0] ^ a[1] ^ gf_mul(a[2], 2) ^ gf_mul(a[3], 3);
        s[4 * c + 3] = gf_mul(a[0], 3) ^ a[1] ^ a[2] ^ gf_mul(a[3], 2);
    }
}

fn inv_mix_columns(s: &mut [u8; 16]) {
    for c in 0..4 {
        let a = [s[4 * c], s[4 * c + 1], s[4 * c + 2], s[4 * c + 3]];
        s[4 * c] = gf_mul(a[0], 14) ^ gf_mul(a[1], 11) ^ gf_mul(a[2], 13) ^ gf_mul(a[3], 9);
        s[4 * c + 1] = gf_mul(a[0], 9) ^ gf_mul(a[1], 14) ^ gf_mul(a[2], 11) ^ gf_mul(a[3], 13);
        s[4 * c + 2] = gf_mul(a[0], 13) ^ gf_mul(a[1], 9) ^ gf_mul(a[2], 14) ^ gf_mul(a[3], 11);
        s[4 * c + 3] = gf_mul(a[0], 11) ^ gf_mul(a[1], 13) ^ gf_mul(a[2], 9) ^ gf_mul(a[3], 14);
    }
}

/// AES-128 block encryption (FIPS 197).
pub fn aes128_encrypt(key: &[u8; 16], block: &[u8; 16]) -> [u8; 16] {
    let rk = expand_key(key);
    let mut s = *block;
    add_rk(&mut s, &rk[0]);
    for r in 1..10 {
        for b in s.iter_mut() {
            *b = sbox(*b);
        }
        shift_rows(&mut s);
        mix_columns(&mut s);
        add_rk(&mut s, &rk[r]);
    }
    for b in s.iter_mut() {
        *b = sbox(*b);
    }
    shift_rows(&mut s);
    add_rk(&mut s, &rk[10]);
    s
}

/// AES-128 inverse cipher (FIPS 197 section 5.3).
/// Neither AEAD needs it (both are CTR-based); it is
/// here so the primitive is checked in both directions.
pub fn aes128_decrypt(key: &[u8; 16], block: &[u8; 16]) -> [u8; 16] {
    let rk = expand_key(key);
    let mut s = *block;
    add_rk(&mut s, &rk[10]);
    for r in (1..10).rev() {
        inv_shift_rows(&mut s);
        for b in s.iter_mut() {
            *b = inv_sbox(*b);
        }
        add_rk(&mut s, &rk[r]);
        inv_mix_columns(&mut s);
    }
    inv_shift_rows(&mut s);
    for b in s.iter_mut() {
        *b = inv_sbox(*b);
    }
    add_rk(&mut s, &rk[0]);
    s
}

// ------------------------------------------------------------ CMAC

/// Doubling in GF(2^128), Rb = 0x87 (RFC 4493 / 5297
/// section 2.3): left shift, conditional xor.
pub fn dbl(x: &[u8; 16]) -> [u8; 16] {
    let mut out = [0u8; 16];
    let mut carry = 0u8;
    for i in (0..16).rev() {
        out[i] = (x[i] << 1) | carry;
        carry = x[i] >> 7;
    }
    if carry != 0 {
        out[15] ^= 0x87;
    }
    out
}

pub struct CmacSubkeys {
    pub l: [u8; 16],
    pub k1: [u8; 16],
    pub k2: [u8; 16],
}

pub fn cmac_subkeys(key: &[u8; 16]) -> CmacSubkeys {
    let l = aes128_encrypt(key, &[0u8; 16]);
    let k1 = dbl(&l);
    let k2 = dbl(&k1);
    CmacSubkeys { l, k1, k2 }
}

/// AES-CMAC (RFC 4493).
pub fn cmac(key: &[u8; 16], msg: &[u8]) -> [u8; 16] {
    let sk = cmac_subkeys(key);
    let n = if msg.is_empty() { 1 } else { (msg.len() + 15) / 16 };
    let mut last = [0u8; 16];
    if !msg.is_empty() && msg.len() % 16 == 0 {
        last.copy_from_slice(&msg[msg.len() - 16..]);
        for i in 0..16 {
            last[i] ^= sk.k1[i];
        }
    } else {
        let rem = &msg[(n - 1) * 16..];
        last[..rem.len()].copy_from_slice(rem);
        last[rem.len()] = 0x80;
        for i in 0..16 {
            last[i] ^= sk.k2[i];
        }
    }
    let mut x = [0u8; 16];
    for i in 0..n - 1 {
        for j in 0..16 {
            x[j] ^= msg[16 * i + j];
        }
        x = aes128_encrypt(key, &x);
    }
    for j in 0..16 {
        x[j] ^= last[j];
    }
    aes128_encrypt(key, &x)
}

// ------------------------------------------------------------ AES-SIV

/// S2V (RFC 5297 section 2.4) over the component
/// vector; the plaintext is the last component.
pub fn s2v(key: &[u8; 16], components: &[&[u8]]) -> [u8; 16] {
    if components.is_empty() {
        let mut one = [0u8; 16];
        one[15] = 1;
        return cmac(key, &one);
    }
    let mut d = cmac(key, &[0u8; 16]);
    for comp in &components[..components.len() - 1] {
        d = dbl(&d);
        let c = cmac(key, comp);
        for i in 0..16 {
            d[i] ^= c[i];
        }
    }
    let last = components[components.len() - 1];
    let t: Vec<u8> = if last.len() >= 16 {
        // xorend: D xored onto the final 16 bytes.
        let mut t = last.to_vec();
        let off = t.len() - 16;
        for i in 0..16 {
            t[off + i] ^= d[i];
        }
        t
    } else {
        let dd = dbl(&d);
        let mut t = [0u8; 16];
        t[..last.len()].copy_from_slice(last);
        t[last.len()] = 0x80;
        for i in 0..16 {
            t[i] ^= dd[i];
        }
        t.to_vec()
    };
    cmac(key, &t)
}

fn siv_ctr(key: &[u8; 16], v: &[u8; 16], data: &[u8]) -> Vec<u8> {
    let mut ctr = *v;
    ctr[8] &= 0x7f; // clear bit 63
    ctr[12] &= 0x7f; // clear bit 31
    let mut out = Vec::with_capacity(data.len());
    for chunk in data.chunks(16) {
        let ks = aes128_encrypt(key, &ctr);
        out.extend(chunk.iter().zip(ks.iter()).map(|(a, b)| a ^ b));
        // Full 128-bit big-endian increment (RFC 5297
        // section 2.5; the cleared bits keep the counter
        // from wrapping into the IV's top bits early).
        for i in (0..16).rev() {
            ctr[i] = ctr[i].wrapping_add(1);
            if ctr[i] != 0 {
                break;
            }
        }
    }
    out
}

pub struct SivSealed {
    pub iv: [u8; 16],
    pub ciphertext: Vec<u8>,
    /// V || C (RFC 5297 output framing).
    pub sealed: Vec<u8>,
    pub cmac_zero: [u8; 16],
}

/// AES-SIV seal, AEAD_AES_SIV_CMAC_256 (two AES-128
/// keys: K1 = key[0..16] for S2V, K2 = key[16..32]
/// for CTR). `ad` is the associated-data vector; for
/// nonce-based use the nonce is its last component,
/// for deterministic use there is no nonce component.
pub fn siv_seal(key: &[u8; 32], ad: &[&[u8]], plaintext: &[u8]) -> SivSealed {
    let k1 = arr16(&key[0..16]);
    let k2 = arr16(&key[16..32]);
    let mut comps: Vec<&[u8]> = ad.to_vec();
    comps.push(plaintext);
    let v = s2v(&k1, &comps);
    let ct = siv_ctr(&k2, &v, plaintext);
    let mut sealed = v.to_vec();
    sealed.extend_from_slice(&ct);
    SivSealed {
        iv: v,
        ciphertext: ct,
        sealed,
        cmac_zero: cmac(&k1, &[0u8; 16]),
    }
}

/// AES-SIV open: CTR-decrypt, recompute V over the
/// recovered plaintext, release only on exact match.
pub fn siv_open(key: &[u8; 32], ad: &[&[u8]], sealed: &[u8]) -> Option<Vec<u8>> {
    if sealed.len() < 16 {
        return None;
    }
    let k1 = arr16(&key[0..16]);
    let k2 = arr16(&key[16..32]);
    let v = arr16(&sealed[..16]);
    let pt = siv_ctr(&k2, &v, &sealed[16..]);
    let mut comps: Vec<&[u8]> = ad.to_vec();
    comps.push(&pt);
    if s2v(&k1, &comps) == v {
        Some(pt)
    } else {
        None
    }
}

// ------------------------------------------------------------ POLYVAL / GHASH

fn load_le(b: &[u8; 16]) -> u128 {
    u128::from_le_bytes(*b)
}

/// Multiply by x in POLYVAL's field
/// (x^128 + x^127 + x^126 + x^121 + 1).
fn polyval_mul_x(a: u128) -> u128 {
    let hi = a >> 127;
    let mut r = a << 1;
    if hi != 0 {
        r ^= (1u128 << 127) | (1u128 << 126) | (1u128 << 121) | 1;
    }
    r
}

pub fn polyval_mul(a: &[u8; 16], b: &[u8; 16]) -> [u8; 16] {
    let (x, mut y) = (load_le(a), load_le(b));
    let mut cur = x;
    let mut r = 0u128;
    while y != 0 {
        if y & 1 != 0 {
            r ^= cur;
        }
        cur = polyval_mul_x(cur);
        y >>= 1;
    }
    r.to_le_bytes()
}

/// dot(a, b) = a * b * x^-128 (RFC 8452 section 3);
/// x^-128 = x^127 + x^124 + x^121 + x^114 + 1.
pub fn polyval_dot(a: &[u8; 16], b: &[u8; 16]) -> [u8; 16] {
    let inv = ((1u128 << 127) | (1u128 << 124) | (1u128 << 121) | (1u128 << 114) | 1)
        .to_le_bytes();
    polyval_mul(&polyval_mul(a, b), &inv)
}

pub fn polyval(h: &[u8; 16], blocks: &[[u8; 16]]) -> [u8; 16] {
    let mut s = [0u8; 16];
    for x in blocks {
        for i in 0..16 {
            s[i] ^= x[i];
        }
        s = polyval_dot(&s, h);
    }
    s
}

/// GHASH field multiplication (SP 800-38D algorithm 1):
/// MSB-first bit convention, R = 11100001 || 0^120.
pub fn ghash_mul(x: &[u8; 16], h: &[u8; 16]) -> [u8; 16] {
    let mut z = [0u8; 16];
    let mut v = *h;
    for i in 0..128 {
        if (x[i / 8] >> (7 - i % 8)) & 1 != 0 {
            for j in 0..16 {
                z[j] ^= v[j];
            }
        }
        let lsb = v[15] & 1;
        // v >>= 1 across the big-endian byte string.
        let mut carry = 0u8;
        for j in 0..16 {
            let next = v[j] & 1;
            v[j] = (v[j] >> 1) | (carry << 7);
            carry = next;
        }
        if lsb != 0 {
            v[0] ^= 0xe1;
        }
    }
    z
}

pub fn ghash(h: &[u8; 16], blocks: &[[u8; 16]]) -> [u8; 16] {
    let mut s = [0u8; 16];
    for x in blocks {
        for i in 0..16 {
            s[i] ^= x[i];
        }
        s = ghash_mul(&s, h);
    }
    s
}

pub fn byte_reverse(b: &[u8; 16]) -> [u8; 16] {
    let mut r = [0u8; 16];
    for i in 0..16 {
        r[i] = b[15 - i];
    }
    r
}

/// mulX_POLYVAL (RFC 8452 Appendix A).
pub fn mulx_polyval(b: &[u8; 16]) -> [u8; 16] {
    polyval_mul_x(load_le(b)).to_le_bytes()
}

/// mulX_GHASH (RFC 8452 Appendix A): multiply by x in
/// GHASH's convention = ghash_mul with the element x,
/// whose GHASH string is 0100...0 with the MSB-first
/// convention (bit for x^1 is the second bit).
pub fn mulx_ghash(b: &[u8; 16]) -> [u8; 16] {
    let mut x = [0u8; 16];
    x[0] = 0x40;
    ghash_mul(&x, b)
}

// ------------------------------------------------------------ AES-128-GCM-SIV

pub struct GcmSivKeys {
    pub auth_key: [u8; 16],
    pub enc_key: [u8; 16],
}

/// Per-nonce record keys (RFC 8452 section 4):
/// AES(key, LE32(counter) || nonce)[:8], counters
/// 0,1 -> auth key, 2,3 -> encryption key.
pub fn gcmsiv_derive_keys(key: &[u8; 16], nonce: &[u8; 12]) -> GcmSivKeys {
    let mut parts = [[0u8; 8]; 4];
    for c in 0..4u32 {
        let mut block = [0u8; 16];
        block[0..4].copy_from_slice(&c.to_le_bytes());
        block[4..16].copy_from_slice(nonce);
        parts[c as usize].copy_from_slice(&aes128_encrypt(key, &block)[..8]);
    }
    let mut auth_key = [0u8; 16];
    auth_key[..8].copy_from_slice(&parts[0]);
    auth_key[8..].copy_from_slice(&parts[1]);
    let mut enc_key = [0u8; 16];
    enc_key[..8].copy_from_slice(&parts[2]);
    enc_key[8..].copy_from_slice(&parts[3]);
    GcmSivKeys { auth_key, enc_key }
}

fn pad16(data: &[u8]) -> Vec<[u8; 16]> {
    data.chunks(16)
        .map(|c| {
            let mut b = [0u8; 16];
            b[..c.len()].copy_from_slice(c);
            b
        })
        .collect()
}

fn gcmsiv_tag(
    keys: &GcmSivKeys,
    nonce: &[u8; 12],
    aad: &[u8],
    plaintext: &[u8],
) -> ([u8; 16], [u8; 16]) {
    let mut blocks = pad16(aad);
    blocks.extend(pad16(plaintext));
    let mut len_block = [0u8; 16];
    len_block[0..8].copy_from_slice(&((aad.len() as u64) * 8).to_le_bytes());
    len_block[8..16].copy_from_slice(&((plaintext.len() as u64) * 8).to_le_bytes());
    blocks.push(len_block);
    let s = polyval(&keys.auth_key, &blocks);
    let mut masked = s;
    for i in 0..12 {
        masked[i] ^= nonce[i];
    }
    masked[15] &= 0x7f;
    (aes128_encrypt(&keys.enc_key, &masked), s)
}

fn gcmsiv_ctr(enc_key: &[u8; 16], tag: &[u8; 16], data: &[u8]) -> Vec<u8> {
    let mut ctr = *tag;
    ctr[15] |= 0x80;
    let mut out = Vec::with_capacity(data.len());
    for chunk in data.chunks(16) {
        let ks = aes128_encrypt(enc_key, &ctr);
        out.extend(chunk.iter().zip(ks.iter()).map(|(a, b)| a ^ b));
        // Increment first 32 bits little-endian, wrapping.
        let c = u32::from_le_bytes([ctr[0], ctr[1], ctr[2], ctr[3]]).wrapping_add(1);
        ctr[0..4].copy_from_slice(&c.to_le_bytes());
    }
    out
}

pub struct GcmSivSealed {
    pub ciphertext: Vec<u8>,
    pub tag: [u8; 16],
    /// ciphertext || tag (RFC 8452 framing).
    pub sealed: Vec<u8>,
    pub auth_key: [u8; 16],
    pub enc_key: [u8; 16],
    pub polyval_result: [u8; 16],
}

/// AEAD_AES_128_GCM_SIV seal (RFC 8452 sections 4, 6).
pub fn gcmsiv_seal(
    key: &[u8; 16],
    nonce: &[u8; 12],
    aad: &[u8],
    plaintext: &[u8],
) -> GcmSivSealed {
    let keys = gcmsiv_derive_keys(key, nonce);
    let (tag, s) = gcmsiv_tag(&keys, nonce, aad, plaintext);
    let ct = gcmsiv_ctr(&keys.enc_key, &tag, plaintext);
    let mut sealed = ct.clone();
    sealed.extend_from_slice(&tag);
    GcmSivSealed {
        ciphertext: ct,
        tag,
        sealed,
        auth_key: keys.auth_key,
        enc_key: keys.enc_key,
        polyval_result: s,
    }
}

/// AEAD_AES_128_GCM_SIV open: derive keys, CTR-decrypt
/// to unauthenticated plaintext, recompute the tag,
/// release the plaintext only on exact match.
pub fn gcmsiv_open(
    key: &[u8; 16],
    nonce: &[u8; 12],
    aad: &[u8],
    sealed: &[u8],
) -> Option<Vec<u8>> {
    if sealed.len() < 16 {
        return None;
    }
    let (ct, tag) = sealed.split_at(sealed.len() - 16);
    let tag = arr16(tag);
    let keys = gcmsiv_derive_keys(key, nonce);
    let pt = gcmsiv_ctr(&keys.enc_key, &tag, ct);
    let (expected, _) = gcmsiv_tag(&keys, nonce, aad, &pt);
    if expected == tag {
        Some(pt)
    } else {
        None
    }
}

// ------------------------------------------------------------ vectors

pub struct VectorCheck {
    pub name: &'static str,
    pub ok: bool,
    pub detail: String,
}

pub fn aes_vector() -> VectorCheck {
    let key = arr16(&unhex("000102030405060708090a0b0c0d0e0f"));
    let pt = arr16(&unhex("00112233445566778899aabbccddeeff"));
    let ct = aes128_encrypt(&key, &pt);
    let back = aes128_decrypt(&key, &ct);
    // FIPS 197 Appendix B / C.1; also the all-zero vector.
    let zero = aes128_encrypt(&[0u8; 16], &[0u8; 16]);
    VectorCheck {
        name: "FIPS 197 AES-128",
        ok: hex(&ct) == "69c4e0d86a7b0430d8cdb78070b4c55a"
            && back == pt
            && hex(&zero) == "66e94bd4ef8a2c3b884cfa59ca342b2e"
            && sbox(0x53) == 0xed,
        detail: format!(
            "key 000102..0f pt 001122..ff -> {} (FIPS 197 69c4e0d8..c55a); inverse exact {}; zero vector {}; S-box(0x53)={:02x} (FIPS 197 example ed)",
            hex(&ct),
            back == pt,
            hex(&zero),
            sbox(0x53)
        ),
    }
}

pub fn cmac_vectors() -> VectorCheck {
    let key = arr16(&unhex("2b7e151628aed2a6abf7158809cf4f3c"));
    let sk = cmac_subkeys(&key);
    let m16 = unhex("6bc1bee22e409f96e93d7e117393172a");
    let m40 = unhex(
        "6bc1bee22e409f96e93d7e117393172a\
         ae2d8a571e03ac9c9eb76fac45af8e51\
         30c81c46a35ce411",
    );
    let m64 = unhex(
        "6bc1bee22e409f96e93d7e117393172a\
         ae2d8a571e03ac9c9eb76fac45af8e51\
         30c81c46a35ce411e5fbc1191a0a52ef\
         f69f2445df4f9b17ad2b417be66c3710",
    );
    let tags = [
        hex(&cmac(&key, &[])),
        hex(&cmac(&key, &m16)),
        hex(&cmac(&key, &m40)),
        hex(&cmac(&key, &m64)),
    ];
    VectorCheck {
        name: "RFC 4493 AES-CMAC",
        ok: hex(&sk.l) == "7df76b0c1ab899b33e42f047b91b546f"
            && hex(&sk.k1) == "fbeed618357133667c85e08f7236a8de"
            && hex(&sk.k2) == "f7ddac306ae266ccf90bc11ee46d513b"
            && tags[0] == "bb1d6929e95937287fa37d129b756746"
            && tags[1] == "070a16b46b4d4144f79bdd9dd04a287c"
            && tags[2] == "dfa66747de9ae63030ca32611497c827"
            && tags[3] == "51f0bebf7e3b9d92fc49741779363cfe",
        detail: format!(
            "L {} K1 {} K2 {}; examples 0/16/40/64 B tags {} / {} / {} / {} (RFC 4493 section 4; 0+16 B cross-checked OpenSSL 3.0.13 CMAC identical)",
            hex(&sk.l), hex(&sk.k1), hex(&sk.k2), tags[0], tags[1], tags[2], tags[3]
        ),
    }
}

pub fn siv_vectors() -> VectorCheck {
    // A.1 deterministic: one AD component, no nonce.
    let key1: [u8; 32] = unhex(
        "fffefdfcfbfaf9f8f7f6f5f4f3f2f1f0\
         f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff",
    )
    .try_into()
    .unwrap();
    let ad1 = unhex("101112131415161718191a1b1c1d1e1f2021222324252627");
    let pt1 = unhex("112233445566778899aabbccddee");
    let a1 = siv_seal(&key1, &[&ad1], &pt1);
    // A.2 nonce-based: AD1, AD2, nonce (last AD component).
    let key2: [u8; 32] = unhex(
        "7f7e7d7c7b7a79787776757473727170\
         404142434445464748494a4b4c4d4e4f",
    )
    .try_into()
    .unwrap();
    let ad2a = unhex(
        "00112233445566778899aabbccddeeff\
         deaddadadeaddadaffeeddccbbaa9988\
         7766554433221100",
    );
    let ad2b = unhex("102030405060708090a0");
    let nonce2 = unhex("09f911029d74e35bd84156c5635688c0");
    let pt2 = b"this is some plaintext to encrypt using SIV-AES".to_vec();
    let a2 = siv_seal(&key2, &[&ad2a, &ad2b, &nonce2], &pt2);
    let ok = hex(&a1.cmac_zero) == "0e04dfafc1efbf040140582859bf073a"
        && hex(&a1.iv) == "85632d07c6e8f37f950acd320a2ecc93"
        && hex(&a1.ciphertext) == "40c02b9690c4dc04daef7f6afe5c"
        && hex(&a1.sealed)
            == "85632d07c6e8f37f950acd320a2ecc9340c02b9690c4dc04daef7f6afe5c"
        && hex(&a2.cmac_zero) == "c8b43b5974960e7ce6a5dd85231e591a"
        && hex(&a2.iv) == "7bdb6e3b432667eb06f4d14bff2fbd0f"
        && hex(&a2.sealed)
            == "7bdb6e3b432667eb06f4d14bff2fbd0f\
                cb900f2fddbe404326601965c889bf17\
                dba77ceb094fa663b7a3f748ba8af829\
                ea64ad544a272e9c485b62a3fd5c0d"
                .replace(char::is_whitespace, "")
        && siv_open(&key1, &[&ad1], &a1.sealed).as_deref() == Some(&pt1[..])
        && siv_open(&key2, &[&ad2a, &ad2b, &nonce2], &a2.sealed).as_deref()
            == Some(&pt2[..]);
    VectorCheck {
        name: "RFC 5297 Appendix A AES-SIV",
        ok,
        detail: format!(
            "A.1 deterministic IV {} C {}; A.2 nonce-based IV {} sealed {} ({} bytes); CMAC(zero) A.1 {} A.2 {}; both open exact; cross-checked OpenSSL 3.0.13 EVP AES-128-SIV identical",
            hex(&a1.iv),
            hex(&a1.ciphertext),
            hex(&a2.iv),
            hex(&a2.sealed),
            a2.sealed.len(),
            hex(&a1.cmac_zero),
            hex(&a2.cmac_zero)
        ),
    }
}

pub fn polyval_ghash_vectors() -> VectorCheck {
    // RFC 8452 section 7 field examples.
    let a = arr16(&unhex("66e94bd4ef8a2c3b884cfa59ca342b2e"));
    let b = arr16(&unhex("ff000000000000000000000000000000"));
    let prod = polyval_mul(&a, &b);
    let dot = polyval_dot(&a, &b);
    // Appendix A worked example, both directions.
    let h = arr16(&unhex("25629347589242761d31f826ba4b757b"));
    let x1 = arr16(&unhex("4f4f95668c83dfb6401762bb2d01a262"));
    let x2 = arr16(&unhex("d1a24ddd2721d006bbe45f20d3c9f362"));
    let pv = polyval(&h, &[x1, x2]);
    let gkey = mulx_ghash(&byte_reverse(&h));
    let via_ghash = byte_reverse(&ghash(&gkey, &[byte_reverse(&x1), byte_reverse(&x2)]));
    let gh = ghash(&h, &[x1, x2]);
    let pkey = mulx_polyval(&byte_reverse(&h));
    let via_polyval =
        byte_reverse(&polyval(&pkey, &[byte_reverse(&x1), byte_reverse(&x2)]));
    // Appendix A mulX examples.
    let e = arr16(&unhex("9c98c04df9387ded828175a92ba652d8"));
    VectorCheck {
        name: "RFC 8452 POLYVAL/GHASH",
        ok: hex(&prod) == "37856175e9dc9df26ebc6d6171aa0ae9"
            && hex(&dot) == "ebe563401e7e91ea3ad6426b8140c394"
            && hex(&pv) == "f7a3b47b846119fae5b7866cf5e5b77e"
            && via_ghash == pv
            && hex(&gkey) == "dcbaa5dd137c188ebb21492c23c9b112"
            && hex(&gh) == "bd9b3997046731fb96251b91f9c99d7a"
            && via_polyval == gh
            && hex(&pkey) == "f6ea96744df0633aec8424b18e26c54a"
            && hex(&mulx_ghash(&e)) == "4e4c6026fc9c3ef6c140bad495d3296c"
            && hex(&mulx_polyval(&e)) == "3931819bf271fada0503eb52574ca572",
        detail: format!(
            "section 7 a*b {} dot(a,b) {}; Appendix A POLYVAL {} = ByteReverse(GHASH(mulX_GHASH(ByteReverse(H)), ...)) {}; GHASH {} via POLYVAL {}; mulX gkey {} pkey {} mulx_ghash {} mulx_polyval {}",
            hex(&prod), hex(&dot), hex(&pv), via_ghash == pv, hex(&gh), via_polyval == gh,
            hex(&gkey), hex(&pkey), hex(&mulx_ghash(&e)), hex(&mulx_polyval(&e))
        ),
    }
}

pub fn gcmsiv_vectors() -> VectorCheck {
    // Section 8 worked example.
    let key = arr16(&unhex("ee8e1ed9ff2540ae8f2ba9f50bc2f27c"));
    let nonce: [u8; 12] = unhex("752abad3e0afb5f434dc4310").try_into().unwrap();
    let worked = gcmsiv_seal(&key, &nonce, b"example", b"Hello world");
    // Appendix C.1: key 01||0^15, nonce 03||0^11.
    let k = arr16(&unhex("01000000000000000000000000000000"));
    let n: [u8; 12] = unhex("030000000000000000000000").try_into().unwrap();
    let cases: Vec<(Vec<u8>, Vec<u8>, &str)> = vec![
        (vec![], vec![], "dc20e2d83f25705bb49e439eca56de25"),
        (
            unhex("0100000000000000"),
            vec![],
            "b5d839330ac7b786578782fff6013b815b287c22493a364c",
        ),
        (
            unhex("010000000000000000000000"),
            vec![],
            "7323ea61d05932260047d942a4978db357391a0bc4fdec8b0d106639",
        ),
        (
            unhex("01000000000000000000000000000000"),
            vec![],
            "743f7c8077ab25f8624e2e948579cf77303aaf90f6fe21199c6068577437a0c4",
        ),
        (
            unhex(
                "01000000000000000000000000000000\
                 02000000000000000000000000000000",
            ),
            vec![],
            "84e07e62ba83a6585417245d7ec413a9fe427d6315c09b57ce45f2e3936a94451a8e45dcd4578c667cd86847bf6155ff",
        ),
        (
            unhex("0200000000000000"),
            vec![1],
            "1e6daba35669f4273b0a1a2560969cdf790d99759abd1508",
        ),
        (
            unhex("02000000000000000000000000000000"),
            vec![1],
            "e2b0c5da79a901c1745f700525cb335b8f8936ec039e4e4bb97ebd8c4457441f",
        ),
        (
            unhex(
                "02000000000000000000000000000000\
                 03000000000000000000000000000000",
            ),
            vec![1],
            "620048ef3c1e73e57e02bb8562c416a319e73e4caac8e96a1ecb2933145a1d71e6af6a7f87287da059a71684ed3498e1",
        ),
    ];
    let mut all = hex(&worked.auth_key) == "310728d9911f1f3837b24316c3fab9a0"
        && hex(&worked.enc_key) == "a4c5ae6249963279c100be4d7e2c6edd"
        && hex(&worked.polyval_result) == "ad7fcf0b5169851662672f3c5f95138f"
        && hex(&worked.tag) == "4fbcdeb7e4793f4a1d7e4faa70100af1"
        && hex(&worked.sealed) == "5d349ead175ef6b1def6fd4fbcdeb7e4793f4a1d7e4faa70100af1";
    let mut tags = Vec::new();
    for (pt, aad, expect) in &cases {
        let s = gcmsiv_seal(&k, &n, aad, pt);
        all &= hex(&s.sealed) == expect.replace(char::is_whitespace, "")
            && hex(&s.auth_key) == "d9b360279694941ac5dbc6987ada7377"
            && hex(&s.enc_key) == "4004a0dcd862f2a57360219d2d44ef6c"
            && gcmsiv_open(&k, &n, aad, &s.sealed).as_deref() == Some(&pt[..]);
        tags.push(hex(&s.tag));
    }
    VectorCheck {
        name: "RFC 8452 AES-128-GCM-SIV",
        ok: all,
        detail: format!(
            "section 8 worked example auth key {} enc key {} POLYVAL {} tag {} sealed {}; Appendix C.1 {} cases (0/8/12/16/32 B no AAD, 8/16/32 B AAD=01) record keys d9b36027../4004a0dc.., tags {}..{} exact; no local GCM-SIV cross-check available (OpenSSL 3.0.13 has none) -- RFC vectors are the anchor",
            hex(&worked.auth_key),
            hex(&worked.enc_key),
            hex(&worked.polyval_result),
            hex(&worked.tag),
            hex(&worked.sealed),
            cases.len(),
            &tags[0][..8],
            &tags[tags.len() - 1][..8]
        ),
    }
}

// ------------------------------------------------------------ demos

fn seeded_bytes(rng: &mut Rng, n: usize) -> Vec<u8> {
    (0..n).map(|_| (rng.next() >> 32) as u8).collect()
}

pub struct SivDemo {
    pub key: [u8; 32],
    pub nonce: [u8; 16],
    pub aad: Vec<u8>,
    pub plain: Vec<u8>,
    pub sealed: SivSealed,
    pub deterministic: SivSealed,
    pub opened_ok: bool,
    pub tamper_ct_rejected: bool,
    pub tamper_iv_rejected: bool,
    pub tamper_aad_rejected: bool,
    pub wrong_nonce_rejected: bool,
    pub wrong_key_rejected: bool,
}

pub fn siv_demo(seed: u64, text: &str) -> SivDemo {
    let mut rng = Rng::new(seed ^ 0x4145_535f_5349_5621); // "AES_SIV!"
    let key: [u8; 32] = seeded_bytes(&mut rng, 32).try_into().unwrap();
    let nonce: [u8; 16] = seeded_bytes(&mut rng, 16).try_into().unwrap();
    let plain = text.as_bytes().to_vec();
    let sealed = siv_seal(&key, &[AAD, &nonce], &plain);
    let deterministic = siv_seal(&key, &[AAD], &plain);
    let opened_ok = siv_open(&key, &[AAD, &nonce], &sealed.sealed).as_deref()
        == Some(&plain[..]);
    let mut bad = sealed.sealed.clone();
    if bad.len() > 16 {
        bad[16] ^= 1;
    }
    let tamper_ct_rejected = siv_open(&key, &[AAD, &nonce], &bad).is_none();
    let mut bad = sealed.sealed.clone();
    bad[0] ^= 1;
    let tamper_iv_rejected = siv_open(&key, &[AAD, &nonce], &bad).is_none();
    let tamper_aad_rejected =
        siv_open(&key, &[b"HEADER-2027!", &nonce], &sealed.sealed).is_none();
    let mut n2 = nonce;
    n2[0] ^= 1;
    let wrong_nonce_rejected = siv_open(&key, &[AAD, &n2], &sealed.sealed).is_none();
    let mut k2 = key;
    k2[0] ^= 1;
    let wrong_key_rejected = siv_open(&k2, &[AAD, &nonce], &sealed.sealed).is_none();
    SivDemo {
        key,
        nonce,
        aad: AAD.to_vec(),
        plain,
        sealed,
        deterministic,
        opened_ok,
        tamper_ct_rejected,
        tamper_iv_rejected,
        tamper_aad_rejected,
        wrong_nonce_rejected,
        wrong_key_rejected,
    }
}

pub struct GcmSivDemo {
    pub key: [u8; 16],
    pub nonce: [u8; 12],
    pub aad: Vec<u8>,
    pub plain: Vec<u8>,
    pub sealed: GcmSivSealed,
    pub opened_ok: bool,
    pub tamper_ct_rejected: bool,
    pub tamper_tag_rejected: bool,
    pub tamper_aad_rejected: bool,
    pub wrong_nonce_rejected: bool,
    pub wrong_key_rejected: bool,
}

pub fn gcmsiv_demo(seed: u64, text: &str) -> GcmSivDemo {
    let mut rng = Rng::new(seed ^ 0x4743_4d53_4956_2121); // "GCMSIV!!"
    let key: [u8; 16] = seeded_bytes(&mut rng, 16).try_into().unwrap();
    let nonce: [u8; 12] = seeded_bytes(&mut rng, 12).try_into().unwrap();
    let plain = text.as_bytes().to_vec();
    let sealed = gcmsiv_seal(&key, &nonce, AAD, &plain);
    let opened_ok =
        gcmsiv_open(&key, &nonce, AAD, &sealed.sealed).as_deref() == Some(&plain[..]);
    let mut bad = sealed.sealed.clone();
    if bad.len() > 16 {
        bad[0] ^= 1;
    }
    let tamper_ct_rejected = gcmsiv_open(&key, &nonce, AAD, &bad).is_none();
    let mut bad = sealed.sealed.clone();
    let last = bad.len() - 1;
    bad[last] ^= 1;
    let tamper_tag_rejected = gcmsiv_open(&key, &nonce, AAD, &bad).is_none();
    let tamper_aad_rejected =
        gcmsiv_open(&key, &nonce, b"HEADER-2027!", &sealed.sealed).is_none();
    let mut n2 = nonce;
    n2[0] ^= 1;
    let wrong_nonce_rejected = gcmsiv_open(&key, &n2, AAD, &sealed.sealed).is_none();
    let mut k2 = key;
    k2[0] ^= 1;
    let wrong_key_rejected = gcmsiv_open(&k2, &nonce, AAD, &sealed.sealed).is_none();
    GcmSivDemo {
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

// ------------------------------------------------------------ misuse measurement

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Scheme {
    Siv,
    GcmSiv,
}

impl Scheme {
    pub fn name(&self) -> &'static str {
        match self {
            Scheme::Siv => "AES-SIV (RFC 5297)",
            Scheme::GcmSiv => "AES-128-GCM-SIV (RFC 8452)",
        }
    }
    pub fn tag_name(&self) -> &'static str {
        match self {
            Scheme::Siv => "synthetic IV",
            Scheme::GcmSiv => "tag",
        }
    }
}

struct MisuseBase {
    siv_key: [u8; 32],
    siv_nonce: [u8; 16],
    gcm_key: [u8; 16],
    gcm_nonce: [u8; 12],
}

fn misuse_base(seed: u64) -> MisuseBase {
    let d1 = siv_demo(seed, "");
    let d2 = gcmsiv_demo(seed, "");
    MisuseBase {
        siv_key: d1.key,
        siv_nonce: d1.nonce,
        gcm_key: d2.key,
        gcm_nonce: d2.nonce,
    }
}

/// Seal and split into (tag/IV, ciphertext) for either
/// scheme under its demo key/nonce (nonce/AAD variants
/// passed explicitly for the avalanche flips).
fn seal_split(
    base: &MisuseBase,
    scheme: Scheme,
    aad: &[u8],
    nonce_flip: bool,
    plain: &[u8],
) -> ([u8; 16], Vec<u8>, Vec<u8>) {
    match scheme {
        Scheme::Siv => {
            let mut nonce = base.siv_nonce;
            if nonce_flip {
                nonce[0] ^= 1;
            }
            let s = siv_seal(&base.siv_key, &[aad, &nonce], plain);
            (s.iv, s.ciphertext, s.sealed)
        }
        Scheme::GcmSiv => {
            let mut nonce = base.gcm_nonce;
            if nonce_flip {
                nonce[0] ^= 1;
            }
            let s = gcmsiv_seal(&base.gcm_key, &nonce, aad, plain);
            (s.tag, s.ciphertext, s.sealed)
        }
    }
}

fn open_split(
    base: &MisuseBase,
    scheme: Scheme,
    aad: &[u8],
    nonce_flip: bool,
    key_flip: bool,
    sealed: &[u8],
) -> Option<Vec<u8>> {
    match scheme {
        Scheme::Siv => {
            let mut nonce = base.siv_nonce;
            if nonce_flip {
                nonce[0] ^= 1;
            }
            let mut key = base.siv_key;
            if key_flip {
                key[0] ^= 1;
            }
            siv_open(&key, &[aad, &nonce], sealed)
        }
        Scheme::GcmSiv => {
            let mut nonce = base.gcm_nonce;
            if nonce_flip {
                nonce[0] ^= 1;
            }
            let mut key = base.gcm_key;
            if key_flip {
                key[0] ^= 1;
            }
            gcmsiv_open(&key, &nonce, aad, sealed)
        }
    }
}

#[derive(Default, Clone, Copy)]
pub struct MisusePartial {
    pub trials: usize,
    pub xor_agree_bits: u64,
    pub xor_total_bits: u64,
    pub tag_differs: usize,
    pub aval_plain_sum: u64,
    pub aval_aad_sum: u64,
    pub aval_nonce_sum: u64,
}

fn hamming(a: &[u8], b: &[u8]) -> u64 {
    a.iter().zip(b.iter()).map(|(x, y)| (x ^ y).count_ones() as u64).sum()
}

/// Seeded misuse trials [start, start+count): same
/// nonce, two random 48-byte plaintexts; XOR agreement
/// and 1-bit avalanche of the synthetic IV/tag.
/// Chunkable: partials sum to the full measurement.
pub fn misuse_partial(seed: u64, scheme: Scheme, start: usize, count: usize) -> MisusePartial {
    let base = misuse_base(seed);
    let mut out = MisusePartial::default();
    for trial in start..start + count {
        let mut rng = Rng::new(
            seed ^ 0x4d49_5355_5345_2121
                ^ ((scheme as u64) << 56)
                ^ (trial as u64).wrapping_mul(0x9E3779B97F4A7C15),
        );
        let p1 = seeded_bytes(&mut rng, MISUSE_MSG_LEN);
        let p2 = seeded_bytes(&mut rng, MISUSE_MSG_LEN);
        let (t1, c1, _) = seal_split(&base, scheme, AAD, false, &p1);
        let (t2, c2, _) = seal_split(&base, scheme, AAD, false, &p2);
        if t1 != t2 {
            out.tag_differs += 1;
        }
        for i in 0..MISUSE_MSG_LEN {
            let agree = !((c1[i] ^ c2[i]) ^ (p1[i] ^ p2[i]));
            out.xor_agree_bits += agree.count_ones() as u64;
            out.xor_total_bits += 8;
        }
        // Avalanche: one plaintext bit, one AAD bit, one
        // nonce bit (positions seeded per trial).
        let mut p1f = p1.clone();
        let bit = rng.below(MISUSE_MSG_LEN * 8);
        p1f[bit / 8] ^= 1 << (bit % 8);
        let (tf, _, _) = seal_split(&base, scheme, AAD, false, &p1f);
        out.aval_plain_sum += hamming(&t1, &tf);
        let mut aadf = AAD.to_vec();
        let abit = rng.below(AAD.len() * 8);
        aadf[abit / 8] ^= 1 << (abit % 8);
        let (tf, _, _) = seal_split(&base, scheme, &aadf, false, &p1);
        out.aval_aad_sum += hamming(&t1, &tf);
        let (tf, _, _) = seal_split(&base, scheme, AAD, true, &p1);
        out.aval_nonce_sum += hamming(&t1, &tf);
        out.trials += 1;
    }
    out
}

pub struct ForgeryAttempts {
    pub attempts: usize,
    pub rejected: usize,
    pub names: Vec<&'static str>,
}

/// Counted forgery attempts against the real opener,
/// including the two tricks that worked on the
/// stream/Poly1305 AEADs: transplanting the other
/// message's tag/IV, and the XOR-delta chosen-message
/// forgery (C3 = C1 xor P1 xor P3, tag1 kept).
pub fn forgery_attempts(seed: u64, scheme: Scheme) -> ForgeryAttempts {
    let base = misuse_base(seed);
    let p1 = b"MEET AT THE OLD LIGHTHOUSE AT MIDNIGHT SHARP!!".to_vec();
    let p2 = b"THE CONVOY SAILS AT FIRST LIGHT, DO NOT WAIT!!".to_vec();
    let p3 = b"OPEN THE GATE AT ONCE AND LET THE CONVOY IN!!!".to_vec();
    let (t1, c1, sealed1) = seal_split(&base, scheme, AAD, false, &p1);
    let (t2, c2, sealed2) = seal_split(&base, scheme, AAD, false, &p2);
    let frame = |tag: &[u8; 16], ct: &[u8]| -> Vec<u8> {
        match scheme {
            Scheme::Siv => {
                let mut v = tag.to_vec();
                v.extend_from_slice(ct);
                v
            }
            Scheme::GcmSiv => {
                let mut v = ct.to_vec();
                v.extend_from_slice(tag);
                v
            }
        }
    };
    let mut attempts: Vec<(&'static str, Option<Vec<u8>>)> = Vec::new();
    // 1. Transplant tag/IV from message 2 onto message 1.
    attempts.push((
        "transplanted tag/IV from other message (same nonce)",
        open_split(&base, scheme, AAD, false, false, &frame(&t2, &c1)),
    ));
    // 2. Swap ciphertexts, keep tag 1.
    attempts.push((
        "swapped ciphertext under tag 1",
        open_split(&base, scheme, AAD, false, false, &frame(&t1, &c2)),
    ));
    // 3. XOR-delta chosen-message forgery.
    let c3: Vec<u8> = c1
        .iter()
        .zip(p1.iter().zip(p3.iter()))
        .map(|(c, (a, b))| c ^ a ^ b)
        .collect();
    attempts.push((
        "XOR-delta chosen-message forgery (stream-cipher trick)",
        open_split(&base, scheme, AAD, false, false, &frame(&t1, &c3)),
    ));
    // 4-5. Bit flips in ciphertext and tag/IV.
    let mut bad = sealed1.clone();
    let ct_pos = match scheme {
        Scheme::Siv => 16,
        Scheme::GcmSiv => 0,
    };
    bad[ct_pos] ^= 1;
    attempts.push((
        "ciphertext bit flip",
        open_split(&base, scheme, AAD, false, false, &bad),
    ));
    let mut bad = sealed1.clone();
    let tag_pos = match scheme {
        Scheme::Siv => 0,
        Scheme::GcmSiv => bad.len() - 1,
    };
    bad[tag_pos] ^= 1;
    attempts.push((
        "tag/IV bit flip",
        open_split(&base, scheme, AAD, false, false, &bad),
    ));
    // 6-8. Wrong AAD / nonce / key.
    attempts.push((
        "wrong AAD",
        open_split(&base, scheme, b"HEADER-2027!", false, false, &sealed1),
    ));
    attempts.push((
        "wrong nonce (1 bit)",
        open_split(&base, scheme, AAD, true, false, &sealed1),
    ));
    attempts.push((
        "wrong key (1 bit)",
        open_split(&base, scheme, AAD, false, true, &sealed1),
    ));
    let _ = sealed2;
    ForgeryAttempts {
        attempts: attempts.len(),
        rejected: attempts.iter().filter(|(_, r)| r.is_none()).count(),
        names: attempts.iter().map(|(n, _)| *n).collect(),
    }
}

pub struct Misuse {
    pub scheme: Scheme,
    pub trials: usize,
    /// Same nonce+plaintext+AAD seals byte-identically.
    pub equality_leak: bool,
    /// Deterministic (no-nonce) SIV equality; for
    /// GCM-SIV this is the same-nonce statement again.
    pub deterministic_equality: bool,
    pub tag_differs: usize,
    pub xor_agreement: f64,
    pub aval_plain: f64,
    pub aval_aad: f64,
    pub aval_nonce: f64,
    pub forgery: ForgeryAttempts,
}

/// Equality leak + forgery attempts only (the cheap
/// half of the misuse measurement; chunked UI runs
/// this separately from the 512-trial statistics).
pub fn equality_and_forgery(seed: u64, scheme: Scheme) -> (bool, bool, ForgeryAttempts) {
    let base = misuse_base(seed);
    let p = b"MEET AT THE OLD LIGHTHOUSE AT MIDNIGHT SHARP!!".to_vec();
    let (_, _, s1) = seal_split(&base, scheme, AAD, false, &p);
    let (_, _, s2) = seal_split(&base, scheme, AAD, false, &p);
    let deterministic_equality = match scheme {
        Scheme::Siv => {
            siv_seal(&base.siv_key, &[AAD], &p).sealed
                == siv_seal(&base.siv_key, &[AAD], &p).sealed
        }
        Scheme::GcmSiv => s1 == s2,
    };
    (s1 == s2, deterministic_equality, forgery_attempts(seed, scheme))
}

pub fn misuse(seed: u64, scheme: Scheme) -> Misuse {
    let (equality_leak, deterministic_equality, forgery) =
        equality_and_forgery(seed, scheme);
    let part = misuse_partial(seed, scheme, 0, MISUSE_TRIALS);
    Misuse {
        scheme,
        trials: part.trials,
        equality_leak,
        deterministic_equality,
        tag_differs: part.tag_differs,
        xor_agreement: part.xor_agree_bits as f64 / part.xor_total_bits as f64,
        aval_plain: part.aval_plain_sum as f64 / part.trials as f64,
        aval_aad: part.aval_aad_sum as f64 / part.trials as f64,
        aval_nonce: part.aval_nonce_sum as f64 / part.trials as f64,
        forgery,
    }
}

// ------------------------------------------------------------ contrast + bounds

pub struct ContrastRow {
    pub name: &'static str,
    pub nonce: &'static str,
    pub reuse: &'static str,
}

/// The lab's reuse story in one table: core-referenced
/// outcomes from v0.27.0-v0.32.0 (measured there, not
/// re-measured) vs this module's measured misuse.
pub fn contrast_rows() -> Vec<ContrastRow> {
    vec![
        ContrastRow {
            name: "ChaCha20-Poly1305 (v0.27.0)",
            nonce: "96-bit",
            reuse: "catastrophic; known P1 recovers P2 exact; (r, s) recovered by root finding; chosen forgery ACCEPTED",
        },
        ContrastRow {
            name: "XSalsa20 secretbox (v0.30.0)",
            nonce: "192-bit",
            reuse: "catastrophic if it happens (birthday-safe to pick at random); plaintext + (r, s) recovered; forgery ACCEPTED",
        },
        ContrastRow {
            name: "XChaCha20-Poly1305 (v0.31.0)",
            nonce: "192-bit",
            reuse: "catastrophic if it happens; plaintext + (r, s) from reconstructed MAC inputs; forgery ACCEPTED under same AAD",
        },
        ContrastRow {
            name: "AES-SIV (RFC 5297, this module)",
            nonce: "128-bit AD component, or none (deterministic)",
            reuse: "misuse-resistant; equality of (plaintext, AD, nonce) leaks only; no two-time pad; forgery attempts rejected",
        },
        ContrastRow {
            name: "AES-128-GCM-SIV (RFC 8452, this module)",
            nonce: "96-bit",
            reuse: "misuse-resistant; equality leaks only per RFC 8452 section 9, but quantitative usage bounds shrink with repeat count; forgery attempts rejected",
        },
    ]
}

pub struct BoundRow {
    pub regime: &'static str,
    pub limit: &'static str,
}

/// RFC 8452 section 9 usage bounds (advantage <= 2^-32,
/// short AAD): the honest fine print behind "only
/// equality leaks".
pub fn gcmsiv_bound_rows() -> Vec<BoundRow> {
    vec![
        BoundRow {
            regime: "random nonces",
            limit: "2^32 messages of 8 GiB; 2^48 of 32 MiB; 2^64 of 128 KiB",
        },
        BoundRow {
            regime: "up to 256 repeats of one nonce",
            limit: "2^29 messages of 1 GiB; 2^35 of 128 MiB; 2^49 of 1 MiB; 2^61 of 16 KiB",
        },
        BoundRow {
            regime: "up to 1,024 repeats of one nonce",
            limit: "2^25 messages of 1 GiB; 2^31 of 128 MiB; 2^45 of 1 MiB; 2^57 of 16 KiB",
        },
        BoundRow {
            regime: "fixed nonce as policy",
            limit: "NOT recommended (RFC 8452 section 9); equality of plaintexts is revealed",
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
        row("AES-128 key (GCM-SIV key-generating key)", 128, "per-nonce record keys derived; AES-256 variant out of scope here"),
        row("AES-SIV key AEAD_AES_SIV_CMAC_256", 256, "two independent AES-128 keys K1 (S2V) + K2 (CTR)"),
        row("AES-SIV nonce (AD component)", 128, "RFC 5297: random nonce at least 128 bits; reuse degrades to equality leak"),
        row("AES-GCM-SIV nonce", 96, "random recommended; reuse degrades to equality leak within section 9 bounds"),
        row("synthetic IV / tag", 128, "forgery guessing ~2^-128 per attempt; attempts counted in the measurement"),
    ]
}
