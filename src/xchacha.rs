//! XChaCha20 / HChaCha20, extended-nonce measurement
//! and forgery angle only (v0.31.0).
//!
//! DIVISION OF LABOUR (Boyko's overlap rule, 2026-12-21;
//! CRYPTOGRAPHER-OVERLAP.md): construction traces of
//! modern primitives are his Cryptographer repo
//! (github.com/BoykoNeov/Cryptographer) and are not
//! duplicated here. This module completes the
//! extended-nonce pair begun by XSalsa20 secretbox
//! (v0.30.0): the same 192-bit random-nonce idea on the
//! ChaCha side, measured the same way -- nonce-reuse
//! compound forgery, HChaCha20 subkey avalanche,
//! partial-reuse controls, birthday arithmetic, and a
//! four-variant contrast. No quarter-round trace.
//!
//! Specification status, stated plainly: XChaCha20 is
//! defined by draft-arciszewski-xchacha-03 (Arciszewski,
//! 2018-12-18), an EXPIRED Internet-Draft (expired
//! 2019-06-21), NOT an RFC. There is no authoritative
//! RFC for it; the construction is nevertheless widely
//! deployed as specified there (libsodium
//! crypto_aead_xchacha20poly1305_ietf and
//! crypto_stream_xchacha20, WireGuard, Go
//! chacha20poly1305.NewX, Monocypher, Tink -- the
//! draft's own deployment list). Implemented here from
//! the draft text; no code copied from Cryptographer
//! or anywhere else; Cryptographer credited and
//! cross-linked.
//!
//! Construction, exactly as the draft:
//! - HChaCha20(key, input16) (draft section 2.2): the
//!   ChaCha state with constants in words 0-3, key in
//!   words 4-11, the 16-byte input in words 12-15 (the
//!   counter+nonce positions -- HChaCha20 has no
//!   counter); 20 ChaCha rounds (the shared
//!   chacha::core_rounds); NO feed-forward addition;
//!   the subkey is the first row (words 0-3) and last
//!   row (words 12-15) serialised little-endian,
//!   concatenated. (Contrast HSalsa20, whose output
//!   words are 0,5,10,15,6,7,8,9 -- the Salsa diagonal
//!   layout; HChaCha20 takes whole rows.)
//! - XChaCha20(key, nonce24) (draft section 2.3):
//!   subkey = HChaCha20(key, nonce[0..16]); then IETF
//!   ChaCha20 (RFC 8439, 96-bit nonce) under the subkey
//!   with nonce 00000000 || nonce[16..24]. Stream
//!   encryption in the draft's pseudocode starts at
//!   counter 1; the raw keystream here is counter-
//!   parameterised so the Appendix A.2 vector (counter
//!   1) is asserted as published.
//! - AEAD_XChaCha20_Poly1305 (draft section 2): the
//!   RFC 8439 section 2.8 AEAD under the subkey and
//!   derived nonce -- Poly1305 one-time key from the
//!   counter-0 block, encryption from counter 1, MAC
//!   input AAD || pad16 || ciphertext || pad16 ||
//!   LE lengths. This is NOT secretbox framing: the
//!   tag covers AAD + ciphertext + lengths and is
//!   conventionally appended (ciphertext || tag in
//!   libsodium's _ietf layout), where NaCl secretbox
//!   tags the ciphertext only and prepends. The lab
//!   keeps both framings side by side so the contrast
//!   is measured, not asserted.
//!
//! Vectors (all asserted exact in anchors/tests):
//! - Draft section 2.2.1 HChaCha20 test vector: key
//!   00..1f, input 00000009 0000004a 00000000 31415927,
//!   subkey 82413b42...26d3ecdc (published).
//! - Draft Appendix A.1/A.3.1 AEAD vector: key 80..9f,
//!   nonce24 404142...5657, AAD 50515253c0c1c2c3c4c5c6c7,
//!   sunscreen plaintext, Poly1305 key 7b191f80...,
//!   ciphertext bd6d179d...b52e, tag c0875924...cf49
//!   (published). Cross-checked identical against
//!   PyNaCl/libsodium
//!   crypto_aead_xchacha20poly1305_ietf_encrypt
//!   (ciphertext||tag byte-identical), installed only
//!   for the cross-check, not a dependency.
//! - Draft Appendix A.2/A.3.2 XChaCha20 stream vector:
//!   same key, nonce24 404142...5658 (last byte 58, not
//!   57), counter 1, keystream prefix 29624b4b...
//!   (published; first 64 bytes asserted here, the
//!   draft prints 304).
//! - All-zero HChaCha20 / XChaCha20 values are labelled
//!   CROSS-CHECKED by composition (AEAD vector exact +
//!   libsodium), not claimed as published vectors.
//!
//! What is measured (seeded, same instruments as
//! v0.30.0):
//! - Nonce-reuse compound failure at general length:
//!   same (key, nonce24) reuses the subkey, the derived
//!   nonce, hence BOTH the ChaCha20 keystream (known P1
//!   recovers P2 byte-exact) AND the Poly1305 one-time
//!   key (counter-0 block). Unlike secretbox, the tag
//!   covers the RFC 8439 MAC input, so the attacker
//!   must reconstruct it -- AAD is public, lengths are
//!   visible, so they can: the v0.28.0 general root
//!   finder (poly1305::recover_general) runs on the two
//!   MAC inputs (48-byte messages + 12-byte AAD give an
//!   80-byte MAC input, 5 blocks, degree 4), recovers (r, s), and
//!   a chosen third plaintext under the same AAD is
//!   encrypted with the recovered keystream and tagged
//!   with the recovered (r, s); the real opener
//!   accepts. AAD does not save a reused nonce.
//!   Fresh-nonce control: 0 survivors, forgery
//!   rejected, known-P1 recovery fails.
//! - Partial reuse (the draft section 2.1 claim,
//!   measured): reusing only nonce[0..16] (same subkey,
//!   different tail) or only nonce[16..24] (different
//!   subkey, same derived nonce) must NOT reuse the
//!   keystream or the Poly1305 key. Measured: keystream
//!   agreement ~1/2, known-P1 recovery fails, and the
//!   root finder on the two MAC inputs finds no clamped
//!   survivor. Either half alone is safe; only the full
//!   192-bit repeat is fatal -- which is what the
//!   birthday bound prices.
//! - HChaCha20 subkey avalanche: flip one key bit /
//!   one input bit, mean flipped subkey bits of 256
//!   over seeded trials (ideal 128), same protocol as
//!   the HSalsa20 spot check.
//! - Subkey collision, small scale: a birthday search
//!   on a truncated (24-bit) HChaCha20 subkey prefix
//!   over varying nonce prefixes finds a collision in
//!   ~2^12 trials, as birthday arithmetic predicts;
//!   the full 256-bit subkey puts the same event at
//!   ~2^128 derivations. Labelled a scaled-down
//!   measurement, not a subkey attack. (Related-nonce
//!   structure beyond this: the draft section 3
//!   security argument reduces XChaCha20 to HChaCha20
//!   as a PRF + ChaCha20, following Bernstein's XSalsa20
//!   cascade proof; cited, not re-proved here.)
//! - Birthday table extended: XSalsa20 and XChaCha20
//!   both carry 192-bit nonces, so their random-nonce
//!   collision probabilities are IDENTICAL (asserted
//!   equal, core-computed) -- at 2^32 messages both are
//!   ~2^-129 while 64-bit Salsa20 is ~0.39 and 96-bit
//!   ChaCha20 ~2^-33. The extended-nonce pair differs
//!   not in nonce arithmetic but in the core cipher:
//!   v0.29.0 measured, same seed/trials/samples, Salsa
//!   avalanche saturation round 4 vs ChaCha round 3
//!   and round-3 single-bit bias 0.4966 vs 0.0540, bias
//!   death round 4 for both (core-referenced constants
//!   below; not re-measured here).
//!
//! Scope: reuse is a protocol failure, not a break of
//! XChaCha20, ChaCha20 or Poly1305 with fresh nonces;
//! the forgery bound and clamp accounting are
//! v0.27.0's. No constant-time claim.

use crate::chacha;
use crate::machine::Rng;
use crate::massmarket::hex_bytes;
use crate::origins::KeyspaceRow;
use crate::poly1305 as pp;
use crate::xsalsa;

/// Draft year; demos run at this seed unless the
/// caller overrides (XSalsa20 demos use 2008, its
/// paper year -- the pair stays distinguishable).
pub const DEFAULT_SEED: u64 = 2018;

/// v0.29.0 Salsa-vs-ChaCha headline measurements,
/// core-referenced (seed 2008, identical trials/
/// samples; see src/salsa.rs comparison()). Cited
/// here for the extended-nonce contrast, not
/// re-measured: the pair's difference is core
/// diffusion, not nonce size.
pub const V029_SALSA_SATURATION_ROUND: usize = 4;
pub const V029_CHACHA_SATURATION_ROUND: usize = 3;
pub const V029_SALSA_R3_BIAS: f64 = 0.4966;
pub const V029_CHACHA_R3_BIAS: f64 = 0.0540;
pub const V029_BIAS_DEATH_ROUND: usize = 4;

fn load32(b: &[u8]) -> u32 {
    u32::from_le_bytes([b[0], b[1], b[2], b[3]])
}

/// HChaCha20 initial state: constants words 0-3, key
/// words 4-11, 16-byte input words 12-15 (draft 2.2).
pub fn hchacha_state(key: &[u8; 32], input: &[u8; 16]) -> [u32; 16] {
    let mut s = [0u32; 16];
    s[..4].copy_from_slice(&chacha::CONSTANTS);
    for i in 0..8 {
        s[4 + i] = load32(&key[4 * i..4 * i + 4]);
    }
    for i in 0..4 {
        s[12 + i] = load32(&input[4 * i..4 * i + 4]);
    }
    s
}

/// HChaCha20: 20 shared ChaCha rounds, no feed-forward,
/// output = first row || last row, little-endian.
pub fn hchacha20(key: &[u8; 32], input: &[u8; 16]) -> [u8; 32] {
    hchacha_rounds(key, input, 20)
}

/// HChaChaR (v0.35.0): the subkey derivation at R
/// rounds. This is how the deployed reduced-round
/// XChaCha variants are actually defined: Linux
/// kernel XChaCha12 (Adiantum; crypto/chacha.c
/// `hchacha_block(&state, subctx.key, ctx->nrounds)`,
/// then `subctx.nrounds = ctx->nrounds`) and
/// RustCrypto XChaCha8/12 (`hchacha::<R>`) reduce
/// BOTH the subkey derivation and the inner stream.
/// libsodium has no reduced-round XChaCha variant at
/// all (only XChaCha20). A hypothetical
/// HChaCha20 + ChaChaR hybrid is a different,
/// nonstandard construction; the lab measures it
/// only as a labelled contrast (src/reduced.rs).
pub fn hchacha_rounds(key: &[u8; 32], input: &[u8; 16], rounds: usize) -> [u8; 32] {
    let s = chacha::core_rounds(hchacha_state(key, input), rounds);
    let mut out = [0u8; 32];
    for (j, &w) in [0usize, 1, 2, 3, 12, 13, 14, 15].iter().enumerate() {
        out[4 * j..4 * j + 4].copy_from_slice(&s[w].to_le_bytes());
    }
    out
}

pub fn subkey(key: &[u8; 32], nonce: &[u8; 24]) -> [u8; 32] {
    subkey_rounds(key, nonce, 20)
}

/// Subkey at R rounds: HChaChaR(key, nonce[0..16]).
pub fn subkey_rounds(key: &[u8; 32], nonce: &[u8; 24], rounds: usize) -> [u8; 32] {
    let mut input = [0u8; 16];
    input.copy_from_slice(&nonce[..16]);
    hchacha_rounds(key, &input, rounds)
}

/// Derived IETF nonce: 00000000 || nonce[16..24].
pub fn derived_nonce(nonce: &[u8; 24]) -> [u8; 12] {
    let mut n = [0u8; 12];
    n[4..12].copy_from_slice(&nonce[16..24]);
    n
}

/// XChaCha20 keystream, `len` bytes from `counter`
/// (draft pseudocode and Appendix A.2 use counter 1;
/// the AEAD reserves counter 0 for the Poly1305 key).
pub fn keystream(key: &[u8; 32], nonce: &[u8; 24], counter: u32, len: usize) -> Vec<u8> {
    keystream_rounds(key, nonce, counter, len, 20)
}

/// XChaChaR keystream (v0.35.0): HChaChaR subkey,
/// then ChaChaR under the derived nonce -- both
/// stages at R rounds, per the kernel/RustCrypto
/// definition above.
pub fn keystream_rounds(
    key: &[u8; 32],
    nonce: &[u8; 24],
    counter: u32,
    len: usize,
    rounds: usize,
) -> Vec<u8> {
    chacha::keystream_rounds(
        &subkey_rounds(key, nonce, rounds),
        &derived_nonce(nonce),
        counter,
        len,
        rounds,
    )
}

/// Encrypt = decrypt (raw XChaCha20 stream).
pub fn crypt(key: &[u8; 32], nonce: &[u8; 24], counter: u32, data: &[u8]) -> Vec<u8> {
    crypt_rounds(key, nonce, counter, data, 20)
}

/// Encrypt = decrypt (raw XChaChaR stream).
pub fn crypt_rounds(
    key: &[u8; 32],
    nonce: &[u8; 24],
    counter: u32,
    data: &[u8],
    rounds: usize,
) -> Vec<u8> {
    chacha::crypt_rounds(
        &subkey_rounds(key, nonce, rounds),
        &derived_nonce(nonce),
        counter,
        data,
        rounds,
    )
}

// ------------------------------------------------------------ AEAD

pub struct Sealed {
    pub ciphertext: Vec<u8>,
    pub tag: [u8; 16],
    /// ciphertext || tag (libsodium _ietf layout;
    /// contrast secretbox tag || ciphertext).
    pub sealed: Vec<u8>,
    pub subkey: [u8; 32],
    pub derived_nonce: [u8; 12],
    /// Poly1305 one-time key (counter-0 block, RFC 8439).
    pub poly_key: [u8; 32],
    pub mac_input: Vec<u8>,
}

/// AEAD_XChaCha20_Poly1305 seal: RFC 8439 section 2.8
/// under the HChaCha20 subkey / derived nonce.
pub fn seal(key: &[u8; 32], nonce: &[u8; 24], aad: &[u8], plaintext: &[u8]) -> Sealed {
    seal_rounds(key, nonce, aad, plaintext, 20)
}

/// XChaChaR-Poly1305 seal (v0.35.0): HChaChaR subkey
/// + ChaChaR-Poly1305 AEAD under the derived nonce.
/// At R=20 this is exactly the draft AEAD above; at
/// R=12/8 it is the RustCrypto reduced-round AEAD
/// construction (non-standardised, stated plainly).
pub fn seal_rounds(
    key: &[u8; 32],
    nonce: &[u8; 24],
    aad: &[u8],
    plaintext: &[u8],
    rounds: usize,
) -> Sealed {
    let sub = subkey_rounds(key, nonce, rounds);
    let dn = derived_nonce(nonce);
    let inner = pp::aead_seal_rounds(&sub, &dn, aad, plaintext, rounds);
    let mut sealed = inner.ciphertext.clone();
    sealed.extend_from_slice(&inner.tag);
    Sealed {
        ciphertext: inner.ciphertext,
        tag: inner.tag,
        sealed,
        subkey: sub,
        derived_nonce: dn,
        poly_key: inner.one_time_key,
        mac_input: inner.mac_input,
    }
}

/// Open ciphertext+tag: verify first, decrypt only on
/// success (RFC 8439 opener under subkey/derived nonce).
pub fn open(
    key: &[u8; 32],
    nonce: &[u8; 24],
    aad: &[u8],
    ciphertext: &[u8],
    tag: &[u8; 16],
) -> Option<Vec<u8>> {
    open_rounds(key, nonce, aad, ciphertext, tag, 20)
}

/// XChaChaR-Poly1305 open: verify first, decrypt only
/// on success, at the seal's round count.
pub fn open_rounds(
    key: &[u8; 32],
    nonce: &[u8; 24],
    aad: &[u8],
    ciphertext: &[u8],
    tag: &[u8; 16],
    rounds: usize,
) -> Option<Vec<u8>> {
    pp::aead_open_rounds(
        &subkey_rounds(key, nonce, rounds),
        &derived_nonce(nonce),
        aad,
        ciphertext,
        tag,
        rounds,
    )
}

// ------------------------------------------------------------ vectors

/// Draft 2.2.1 HChaCha20 vector (published).
pub const DRAFT_HCHACHA_KEY_HEX: &str =
    "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
pub const DRAFT_HCHACHA_INPUT_HEX: &str = "000000090000004a0000000031415927";
pub const DRAFT_HCHACHA_OUT_HEX: &str =
    "82413b4227b27bfed30e42508a877d73a0f9e4d58a74a853c12ec41326d3ecdc";

/// Draft Appendix A.1/A.3.1 AEAD vector (published;
/// cross-checked PyNaCl/libsodium identical).
pub const DRAFT_AEAD_KEY_HEX: &str =
    "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f";
pub const DRAFT_AEAD_NONCE_HEX: &str = "404142434445464748494a4b4c4d4e4f5051525354555657";
pub const DRAFT_AEAD_AAD_HEX: &str = "50515253c0c1c2c3c4c5c6c7";
pub const DRAFT_AEAD_POLY_KEY_HEX: &str =
    "7b191f80f361f099094f6f4b8fb97df847cc6873a8f2b190dd73807183f907d5";
pub const DRAFT_AEAD_CIPHER_HEX: &str = "bd6d179d3e83d43b9576579493c0e939572a1700252bfaccbed2902c21396cbb\
731c7f1b0b4aa6440bf3a82f4eda7e39ae64c6708c54c216cb96b72e1213b452\
2f8c9ba40db5d945b11b69b982c1bb9e3f3fac2bc369488f76b2383565d3fff9\
21f9664c97637da9768812f615c68b13b52e";
pub const DRAFT_AEAD_TAG_HEX: &str = "c0875924c1c7987947deafd8780acf49";

/// Draft Appendix A.2/A.3.2 stream vector (published):
/// same key, nonce last byte 58, counter 1; first 64
/// keystream bytes of the 304 printed.
pub const DRAFT_STREAM_NONCE_HEX: &str = "404142434445464748494a4b4c4d4e4f5051525354555658";
pub const DRAFT_STREAM_KS64_HEX: &str = "29624b4b1b140ace53740e405b2168540fd7d630c1f536fecd722fc3cddba7f4\
cca98cf9e47e5e64d115450f9b125b54449ff76141ca620a1f9cfcab2a1a8a25";

fn bytes32(hex: &str) -> [u8; 32] {
    let v = pp::hex_to_bytes(hex);
    let mut out = [0u8; 32];
    out.copy_from_slice(&v);
    out
}

fn bytes24(hex: &str) -> [u8; 24] {
    let v = pp::hex_to_bytes(hex);
    let mut out = [0u8; 24];
    out.copy_from_slice(&v);
    out
}

pub fn draft_hchacha_vector() -> [u8; 32] {
    let input = pp::hex_to_bytes(DRAFT_HCHACHA_INPUT_HEX);
    let mut inp = [0u8; 16];
    inp.copy_from_slice(&input);
    hchacha20(&bytes32(DRAFT_HCHACHA_KEY_HEX), &inp)
}

pub fn draft_aead_vector() -> Sealed {
    seal(
        &bytes32(DRAFT_AEAD_KEY_HEX),
        &bytes24(DRAFT_AEAD_NONCE_HEX),
        &pp::hex_to_bytes(DRAFT_AEAD_AAD_HEX),
        chacha::RFC_PLAIN.as_bytes(),
    )
}

pub fn draft_stream_keystream64() -> Vec<u8> {
    keystream(
        &bytes32(DRAFT_AEAD_KEY_HEX),
        &bytes24(DRAFT_STREAM_NONCE_HEX),
        1,
        64,
    )
}

// ------------------------------------------------------------ seeded demo

pub fn generate(seed: u64) -> ([u8; 32], [u8; 24]) {
    let mut rng = Rng::new(seed ^ 0x5843_4841_4348_4132);
    let mut key = [0u8; 32];
    let mut nonce = [0u8; 24];
    for b in key.iter_mut().chain(nonce.iter_mut()) {
        *b = rng.next() as u8;
    }
    (key, nonce)
}

/// Demo AAD: public header, as in real AEAD use. The
/// reuse attack below knows it -- that is the point.
pub const DEMO_AAD: &[u8] = b"HEADER-2026!";

pub struct Demo {
    pub key: [u8; 32],
    pub nonce: [u8; 24],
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
    let aad = DEMO_AAD.to_vec();
    let plain = text.as_bytes().to_vec();
    let sealed = seal(&key, &nonce, &aad, &plain);
    let opened_ok =
        open(&key, &nonce, &aad, &sealed.ciphertext, &sealed.tag).as_deref()
            == Some(plain.as_slice());
    let mut bad_ct = sealed.ciphertext.clone();
    if bad_ct.is_empty() {
        bad_ct.push(1);
    } else {
        bad_ct[0] ^= 1;
    }
    let tamper_ct_rejected = open(&key, &nonce, &aad, &bad_ct, &sealed.tag).is_none();
    let mut bad_tag = sealed.tag;
    bad_tag[0] ^= 1;
    let tamper_tag_rejected = open(&key, &nonce, &aad, &sealed.ciphertext, &bad_tag).is_none();
    let mut bad_aad = aad.clone();
    bad_aad[0] ^= 1;
    let tamper_aad_rejected =
        open(&key, &nonce, &bad_aad, &sealed.ciphertext, &sealed.tag).is_none();
    let mut key2 = key;
    key2[0] ^= 1;
    let wrong_key_rejected = open(&key2, &nonce, &aad, &sealed.ciphertext, &sealed.tag).is_none();
    let mut nonce2 = nonce;
    nonce2[0] ^= 1;
    let wrong_nonce_rejected =
        open(&key, &nonce2, &aad, &sealed.ciphertext, &sealed.tag).is_none();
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

// ------------------------------------------------- nonce-reuse forgery
// 48-byte messages + 12-byte AAD: MAC input 80 bytes
// (5 blocks), degree 4 in the general solver. Same plaintexts as
// the XSalsa20 secretbox case (v0.30.0) so the pair is
// directly comparable; framing differs (AEAD vs
// secretbox), outcome must not.

pub const REUSE_P1: &str = xsalsa::REUSE_P1;
pub const REUSE_P2: &str = xsalsa::REUSE_P2;
pub const REUSE_P3: &str = xsalsa::REUSE_P3;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ReuseKind {
    /// Full 192-bit nonce repeat: fatal.
    Full,
    /// Fresh nonce (first byte +1): control.
    Fresh,
    /// Only nonce[0..16] reused (same subkey, tail +1).
    PrefixOnly,
    /// Only nonce[16..24] reused (prefix byte +1, same
    /// derived nonce, different subkey).
    TailOnly,
}

pub struct ReuseCase {
    pub kind: ReuseKind,
    pub key: [u8; 32],
    pub nonce: [u8; 24],
    pub nonce2: [u8; 24],
    pub aad: Vec<u8>,
    pub plain1: Vec<u8>,
    pub plain2: Vec<u8>,
    pub plain3_forged: Vec<u8>,
    pub cipher1: Vec<u8>,
    pub tag1: [u8; 16],
    pub mac1: Vec<u8>,
    pub cipher2: Vec<u8>,
    pub tag2: [u8; 16],
    pub mac2: Vec<u8>,
    pub subkey_same: bool,
    pub derived_nonce_same: bool,
    pub poly_key_same: bool,
    /// Keystream agreement fraction between the two
    /// seals (1.0 = same pad; ~0.5 = unrelated).
    pub keystream_agreement: f64,
    pub recovered_plain2: Vec<u8>,
    pub plain2_recovery_exact: bool,
    pub true_r: pp::Fe,
    pub true_s: [u8; 16],
}

pub fn reuse_case(seed: u64, kind: ReuseKind) -> ReuseCase {
    let (key, nonce) = generate(seed);
    let aad = DEMO_AAD.to_vec();
    let plain1 = REUSE_P1.as_bytes().to_vec();
    let plain2 = REUSE_P2.as_bytes().to_vec();
    let plain3 = REUSE_P3.as_bytes().to_vec();
    let s1 = seal(&key, &nonce, &aad, &plain1);
    let mut nonce2 = nonce;
    match kind {
        ReuseKind::Full => {}
        ReuseKind::Fresh | ReuseKind::TailOnly => {
            nonce2[0] = nonce2[0].wrapping_add(1);
        }
        ReuseKind::PrefixOnly => {
            nonce2[16] = nonce2[16].wrapping_add(1);
        }
    }
    let s2 = seal(&key, &nonce2, &aad, &plain2);
    let recovered_plain2: Vec<u8> = s2
        .ciphertext
        .iter()
        .zip(s1.ciphertext.iter().zip(plain1.iter()))
        .map(|(c2, (c1, p1))| c2 ^ c1 ^ p1)
        .collect();
    // Keystream bytes actually used for encryption
    // (counter 1 onward), recovered from P/C pairs.
    let ks1: Vec<u8> = s1
        .ciphertext
        .iter()
        .zip(plain1.iter())
        .map(|(c, p)| c ^ p)
        .collect();
    let ks2: Vec<u8> = s2
        .ciphertext
        .iter()
        .zip(plain2.iter())
        .map(|(c, p)| c ^ p)
        .collect();
    let agree_bits: u64 = ks1
        .iter()
        .zip(ks2.iter())
        .map(|(a, b)| 8 - (a ^ b).count_ones() as u64)
        .sum();
    let keystream_agreement = agree_bits as f64 / (8 * ks1.len()) as f64;
    let (true_r, true_s) = pp::split_key(&s1.poly_key);
    ReuseCase {
        kind,
        key,
        nonce,
        nonce2,
        aad,
        plain2_recovery_exact: recovered_plain2 == plain2,
        plain1,
        plain2,
        plain3_forged: plain3,
        cipher1: s1.ciphertext,
        tag1: s1.tag,
        mac1: s1.mac_input,
        cipher2: s2.ciphertext,
        tag2: s2.tag,
        mac2: s2.mac_input,
        subkey_same: s1.subkey == s2.subkey,
        derived_nonce_same: s1.derived_nonce == s2.derived_nonce,
        poly_key_same: s1.poly_key == s2.poly_key,
        keystream_agreement,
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

/// Assess candidates: clamp + both-tags filter on the
/// reconstructed MAC inputs, recover (r, s), forge the
/// chosen third message under the same AAD (keystream
/// from known P1/C1, tag from recovered (r, s) over
/// the forged MAC input), hand it to the real opener
/// under the first nonce.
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
    let forged_mac = pp::mac_data(&case.aad, &forged_cipher3);
    let forged_tag3 = first.map(|c| pp::tag_rs(&c.r, &c.s, &forged_mac));
    let forged_opened_plain = forged_tag3
        .and_then(|t| open(&case.key, &case.nonce, &case.aad, &forged_cipher3, &t));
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
/// collected per delta chunk, deduplicate and assess
/// in the core (JS transports hexes only). s is derived
/// from MAC input 1, as in the full solver.
pub fn assess_root_hexes(case: &ReuseCase, root_hexes: &[String]) -> ReuseAssessment {
    let mut candidates: Vec<pp::Candidate> = Vec::new();
    for h in root_hexes {
        if let Some(r) = pp::fe_from_hex(h) {
            if candidates.iter().any(|c: &pp::Candidate| c.r == r) {
                continue;
            }
            let p1 = pp::poly_eval(&r, &case.mac1);
            let p1_low = p1[0] as u128 | ((p1[1] as u128) << 64);
            let s = u128::from_le_bytes(case.tag1)
                .wrapping_sub(p1_low)
                .to_le_bytes();
            candidates.push(pp::Candidate {
                delta: 0,
                r,
                s,
                clamped: pp::is_clamped(&r),
                reproduces_both: pp::tag_rs(&r, &s, &case.mac1) == case.tag1
                    && pp::tag_rs(&r, &s, &case.mac2) == case.tag2,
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
    pub prefix_case: ReuseCase,
    pub prefix_assessment: ReuseAssessment,
    pub tail_case: ReuseCase,
    pub tail_assessment: ReuseAssessment,
}

fn assess_case(seed: u64, case: &ReuseCase) -> (pp::GeneralRecovery, ReuseAssessment) {
    let recovery = pp::recover_general(&case.mac1, &case.tag1, &case.mac2, &case.tag2, seed);
    let assessment = assess_candidates(case, &recovery.candidates);
    (recovery, assessment)
}

pub fn reuse_demo(seed: u64) -> ReuseDemo {
    let case = reuse_case(seed, ReuseKind::Full);
    let (recovery, assessment) = assess_case(seed, &case);
    let control_case = reuse_case(seed, ReuseKind::Fresh);
    let (control_recovery, control_assessment) = assess_case(seed, &control_case);
    let prefix_case = reuse_case(seed, ReuseKind::PrefixOnly);
    let (_, prefix_assessment) = assess_case(seed, &prefix_case);
    let tail_case = reuse_case(seed, ReuseKind::TailOnly);
    let (_, tail_assessment) = assess_case(seed, &tail_case);
    ReuseDemo {
        case,
        recovery,
        assessment,
        control_case,
        control_recovery,
        control_assessment,
        prefix_case,
        prefix_assessment,
        tail_case,
        tail_assessment,
    }
}

// ------------------------------------------------- HChaCha20 avalanche

/// Sum of flipped subkey bits over trials
/// start..start+trials, flipping one random KEY bit
/// (key_sum) and, on the same trial material, one
/// random INPUT bit (input_sum). Ideal mean 128/256.
/// Same protocol shape as xsalsa::hsalsa_avalanche_partial.
pub fn hchacha_avalanche_partial(seed: u64, start: usize, trials: usize) -> (u64, u64) {
    let mut key_sum = 0u64;
    let mut input_sum = 0u64;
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
        let base = hchacha20(&key, &input);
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
        key_sum += flipped(&base, &hchacha20(&key2, &input));
        input_sum += flipped(&base, &hchacha20(&key, &input2));
    }
    (key_sum, input_sum)
}

// ------------------------------------------- truncated subkey collision

pub struct SubkeyCollision {
    pub prefix_bits: usize,
    /// Derivations until (and including) the colliding
    /// one.
    pub trials: usize,
    /// Birthday expectation ~ sqrt(pi/2) * 2^(bits/2).
    pub expected_trials: f64,
    pub input_a: [u8; 16],
    pub input_b: [u8; 16],
    pub subkey_a: [u8; 32],
    pub subkey_b: [u8; 32],
    /// Full subkeys differ (only the prefix collided).
    pub full_subkeys_differ: bool,
}

/// Scaled-down birthday measurement: vary the HChaCha20
/// input (nonce prefix) under one seeded key until two
/// subkeys agree on their first `prefix_bits` bits.
/// At 24 bits this takes ~2^12 derivations; the same
/// event for the full 256-bit subkey needs ~2^128 --
/// the measurement validates the arithmetic, it is not
/// a subkey attack. Deterministic in `seed`.
pub fn subkey_prefix_collision(seed: u64, prefix_bits: usize) -> SubkeyCollision {
    let (key, _) = generate(seed);
    let mask: u32 = if prefix_bits >= 32 {
        u32::MAX
    } else {
        (1u32 << prefix_bits) - 1
    };
    let mut seen: std::collections::HashMap<u32, ([u8; 16], [u8; 32])> =
        std::collections::HashMap::new();
    let mut trials = 0usize;
    loop {
        let mut input = [0u8; 16];
        input[..8].copy_from_slice(&(trials as u64).to_le_bytes());
        input[8..].copy_from_slice(&seed.to_le_bytes());
        let sub = hchacha20(&key, &input);
        trials += 1;
        let prefix = u32::from_le_bytes([sub[0], sub[1], sub[2], sub[3]]) & mask;
        if let Some((input_a, subkey_a)) = seen.get(&prefix) {
            return SubkeyCollision {
                prefix_bits,
                trials,
                expected_trials: (std::f64::consts::PI / 2.0).sqrt()
                    * 2f64.powf(prefix_bits as f64 / 2.0),
                input_a: *input_a,
                input_b: input,
                subkey_a: *subkey_a,
                subkey_b: sub,
                full_subkeys_differ: *subkey_a != sub,
            };
        }
        seen.insert(prefix, (input, sub));
    }
}

// ------------------------------------------------------------ birthday

/// Extended birthday rows: Salsa20 64 / ChaCha20 96 /
/// XSalsa20 192 / XChaCha20 192. The two 192-bit rows
/// are computed by the same core function and are
/// identical -- asserted in anchors/tests.
pub fn birthday_rows() -> Vec<xsalsa::BirthdayRow> {
    let mut rows = Vec::new();
    for (name, bits) in [
        ("Salsa20 nonce", 64usize),
        ("ChaCha20 nonce (RFC 8439)", 96),
        ("XSalsa20 nonce", 192),
        ("XChaCha20 nonce (draft)", 192),
    ] {
        for m in [20.0f64, 32.0, 48.0] {
            let (prob, log10_prob) = xsalsa::collision_prob(bits, m);
            rows.push(xsalsa::BirthdayRow {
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

pub struct Stats {
    pub avalanche_trials: usize,
    pub hchacha_key_mean_bits: f64,
    pub hchacha_input_mean_bits: f64,
    pub birthday: Vec<xsalsa::BirthdayRow>,
    pub collision: SubkeyCollision,
}

pub fn stats(seed: u64) -> Stats {
    let trials = 512;
    let (ks, is) = hchacha_avalanche_partial(seed, 0, trials);
    Stats {
        avalanche_trials: trials,
        hchacha_key_mean_bits: ks as f64 / trials as f64,
        hchacha_input_mean_bits: is as f64 / trials as f64,
        birthday: birthday_rows(),
        collision: subkey_prefix_collision(seed, 24),
    }
}

// ------------------------------------------------------- contrast table

pub struct VariantRow {
    pub name: &'static str,
    pub nonce: &'static str,
    pub key: &'static str,
    pub tag: &'static str,
    pub framing: &'static str,
    pub reuse: &'static str,
}

/// The four variants side by side (brief: ChaCha20-
/// Poly1305, XSalsa20-Poly1305, XChaCha20-Poly1305,
/// plus the Salsa20 stream they descend from).
pub fn variant_rows() -> Vec<VariantRow> {
    vec![
        VariantRow {
            name: "Salsa20 stream (Bernstein 2005, v0.29.0)",
            nonce: "64-bit (8 B); random choice collides ~0.39 by 2^32 messages -- counter or extend",
            key: "256-bit (128-bit variant not modelled)",
            tag: "none (stream only, no integrity)",
            framing: "keystream XOR from counter 0; 64-bit counter",
            reuse: "two-time pad: C1 xor C2 = P1 xor P2 exact",
        },
        VariantRow {
            name: "ChaCha20-Poly1305 AEAD (RFC 8439 2.8, v0.27.0)",
            nonce: "96-bit (12 B); random choice ~2^-33 collision at 2^32 messages, care at scale",
            key: "256-bit",
            tag: "128-bit Poly1305, appended (ciphertext || tag)",
            framing: "Poly1305 key = counter-0 block[0..32], encryption from counter 1; MAC over AAD||pad||ct||pad||lengths",
            reuse: "compound: keystream + Poly1305 key reused; (r, s) recovered from known MAC inputs, forgery accepted",
        },
        VariantRow {
            name: "XSalsa20-Poly1305 secretbox (NaCl, v0.30.0)",
            nonce: "192-bit (24 B) via HSalsa20; random choice ~2^-129 at 2^32 messages",
            key: "256-bit (HSalsa20 subkey from key + nonce[0..16])",
            tag: "128-bit Poly1305, prepended (tag || ciphertext; padded API adds 16 zero bytes)",
            framing: "Poly1305 key = keystream bytes 0..32, encryption from keystream offset 32, MAC over ciphertext only, no AAD",
            reuse: "compound: keystream + Poly1305 key reused; (r, s) recovered straight from the ciphertexts, forgery accepted",
        },
        VariantRow {
            name: "XChaCha20-Poly1305 AEAD (draft-arciszewski-xchacha-03, v0.31.0)",
            nonce: "192-bit (24 B) via HChaCha20; random choice ~2^-129 at 2^32 messages (identical to XSalsa20)",
            key: "256-bit (HChaCha20 subkey from key + nonce[0..16])",
            tag: "128-bit Poly1305, appended (ciphertext || tag, libsodium _ietf layout)",
            framing: "RFC 8439 AEAD under subkey + nonce 00000000||nonce[16..24], MAC over AAD||pad||ct||pad||lengths",
            reuse: "compound: keystream + Poly1305 key reused; AAD does not save it -- (r, s) recovered from reconstructed MAC inputs, forgery accepted",
        },
    ]
}

pub fn xchacha_keyspace_rows() -> Vec<KeyspaceRow> {
    vec![
        KeyspaceRow {
            name: "XChaCha20 key",
            total: "2^256".into(),
            log10: 256.0 * std::f64::consts::LOG10_2,
            note: "256-bit key; HChaCha20 subkey also 256-bit, avalanche ~128/256 bits per flipped input bit",
        },
        KeyspaceRow {
            name: "Nonce space per key",
            total: "2^192".into(),
            log10: 192.0 * std::f64::consts::LOG10_2,
            note: "192-bit nonce: random choice safe; collision ~2^-129 at 2^32 messages, identical to XSalsa20 (ChaCha20 96-bit: ~2^-33)",
        },
        KeyspaceRow {
            name: "Blocks per (key, nonce)",
            total: "2^32 blocks = 256 GiB".into(),
            log10: 32.0 * std::f64::consts::LOG10_2,
            note: "IETF ChaCha20 32-bit counter under the subkey; AEAD reserves counter 0 for the Poly1305 key",
        },
        KeyspaceRow {
            name: "Tag",
            total: "2^128 (16 bytes)".into(),
            log10: 128.0 * std::f64::consts::LOG10_2,
            note: "Poly1305 over AAD||pad||ct||pad||lengths; forgery bound 8*ceil(L/16)/2^106 as v0.27.0 (clamped r)",
        },
    ]
}

pub fn hex(b: &[u8]) -> String {
    hex_bytes(b)
}
