//! Mass-market shift registers: A5/1 (GSM) and E0
//! (Bluetooth) (v0.23.0).
//!
//! The electronic generation of v0.22.0 was classified
//! and modelled representatively. This generation is
//! the opposite: algorithms that shipped in billions of
//! consumer devices, were kept secret or standardised
//! without public cryptanalysis, and fell in public.
//! Both are implemented exactly as documented/leaked,
//! and both are anchored to published test vectors
//! reproduced bit for bit (see below) -- the strongest
//! provenance in the lab after Enigma BDZGO and the
//! Fialka/Nema published tables.
//!
//! A5/1 (GSM voice/data encryption, designed 1987,
//! leaked 1994, reverse-engineered and published by
//! Briceno, Goldberg and Wagner 1999): three LFSRs of
//! 19/22/23 bits (64 bits of state), majority clocking
//! (each register clocks when its clocking bit agrees
//! with the majority of the three, so each clocks 3/4
//! of the time), output = XOR of the three top bits.
//! Per frame: 64-bit session key Kc and 22-bit frame
//! number are clocked in bit by bit (regular clocking,
//! XOR into bit 0 of each register), 100 majority
//! clocks are discarded, then 228 keystream bits are
//! produced -- 114 for each direction of the burst.
//! TEST VECTOR (BGW pedagogical implementation, stated
//! by its authors to be verified against official A5/1
//! test vectors): key 12 23 45 67 89 AB CD EF, frame
//! 0x134, A->B keystream 534eaa582fe8151ab6e1855a728c00,
//! B->A 24fd35a35d5fb6526d32f906df1ac0 (114 bits each,
//! MSB first), with published intermediate register
//! states after key, frame and warm-up loading. This
//! module reproduces all of them exactly (anchor).
//! Documented weakenings around it (modelled in full
//! in v0.25.0, below): the COMP128 key generation in
//! many SIMs effectively reduced Kc to 54 bits (10 bits
//! zero; BGW), and A5/2, the export variant with a
//! fourth register controlling the clocking of the
//! other three, was deliberately weaker and fell to
//! real-time ciphertext-only attack
//! (Barkan-Biham-Keller 2003). A5/1 itself fell to
//! time-memory tradeoff (Biryukov-Shamir-Wagner 2000,
//! precomputation about 2^48 in the original paper;
//! Nohl's 2009 rainbow tables, about 2 TB, made key
//! recovery from seconds of known keystream a lookup).
//!
//! E0 (Bluetooth BR/EDR encryption, defined in the
//! Bluetooth Core Specification Vol 2 Part H, sample
//! data Part G): four LFSRs of 25/31/33/39 bits (128
//! bits) feeding a summation combiner with two 2-bit
//! blend (carry) registers -- integer addition of the
//! four output bits is the nonlinearity. Per packet:
//! 128-bit session key, 48-bit master address and
//! 26-bit master clock are shifted into the registers
//! (208 input bits in a specified arrangement, feedback
//! switches closing as each register fills), the
//! combiner runs 200 clocks, the last 128 output bits
//! are parallel-loaded back into the registers, and
//! keystream generation proper begins. The effective
//! key length (1..16 bytes, negotiated) reduces the
//! session key through polynomial arithmetic
//! K_session = g2 * (K_enc mod g1), so a 1-byte
//! effective key leaves only 256 possible session keys
//! -- the hole the KNOB attack (Antonioli-Tippenhauer-
//! Rasmussen 2019) forced devices into by tampering
//! with the unprotected negotiation. TEST VECTOR:
//! Bluetooth specification sample data set 4 --
//! K_session 2187f04aba9031d0780d4c53e0153a63, address
//! 2c7f94560f1b, clock bytes 5f1a0002 -- register
//! contents after clocks 39/139/239, the 16 parallel-
//! load octets, the loaded registers and the first
//! keystream bytes 94996fe0bf0774253339d8a1c0a52994
//! all reproduced exactly (anchor). Conventions follow
//! the specification as transcribed in the E0 guide
//! checked against all four sample sets (accessed
//! 2026-12-21); octet 0 is the first byte written and
//! bits enter registers lowest-bit first, keystream
//! bits pack into bytes lowest-bit first.
//!
//! Measured headlines (asserted in anchors): majority
//! clocking rates 0.75 per register and all-three
//! 0.25, yet linear complexity ~N/2 for both ciphers
//! (irregular clocking and the summation combiner do
//! the job alternating-step did in v0.22 -- BM no
//! longer applies); E0 combiner agreement with each
//! input and with the XOR of inputs ~0.50 (no Geffe-
//! style 0.75 correlation to divide and conquer at
//! first order; the published correlation attacks are
//! conditional and need many frames, stated as scope).
//! What breaks them instead is scale and protocol:
//! A5/1's 64-bit state admits time-memory tradeoff
//! (small-scale table built and looked up here,
//! labelled scale) and component guess-and-determine
//! (largest register recovered up to equivalent state
//! given the other two, scope stated); E0's negotiated key length
//! admits outright enumeration at 1-2 effective bytes
//! (KNOB, exact recovery measured), and its smallest
//! register is recoverable given the rest (scope
//! stated). Full key recovery at production parameters
//! is NOT claimed in this lab; the literature attacks
//! are cited with their costs.

use crate::electronic::{lc_profile, poly_order_deg};
use crate::machine::{fmt_int, Rng};
use crate::origins::KeyspaceRow;
use std::collections::HashMap;

pub fn hex_bytes(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

pub fn bits_msb_string(bits: &[u8]) -> String {
    bits.iter().map(|b| if *b == 1 { '1' } else { '0' }).collect()
}

fn parity(x: u32) -> u8 {
    (x.count_ones() & 1) as u8
}

// ============================================================ A5/1

pub const A51_N: [usize; 3] = [19, 22, 23];
pub const A51_TAPMASK: [u32; 3] = [0x72000, 0x300000, 0x700080];
pub const A51_CLOCKBIT: [u32; 3] = [0x100, 0x400, 0x400];
pub const A51_OUTBIT: [u32; 3] = [0x40000, 0x200000, 0x400000];
/// Feedback polynomials (exponents below the degree):
/// x^19+x^18+x^17+x^14+1, x^22+x^21+1, x^23+x^22+x^21+x^8+1.
pub const A51_POLY: [&[usize]; 3] = [&[18, 17, 14, 0], &[21, 0], &[22, 21, 8, 0]];

pub fn a51_primitive_verified(reg: usize) -> bool {
    poly_order_deg(A51_N[reg], A51_POLY[reg]) == (1u64 << A51_N[reg]) - 1
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct A51 {
    pub regs: [u32; 3],
}

impl A51 {
    pub fn from_regs(regs: [u32; 3]) -> A51 {
        A51 { regs }
    }
    fn clock_reg(&mut self, i: usize) {
        let fb = parity(self.regs[i] & A51_TAPMASK[i]);
        self.regs[i] = ((self.regs[i] << 1) | fb as u32) & ((1u32 << A51_N[i]) - 1);
    }
    /// Majority clock; returns which registers clocked.
    pub fn majority_clock(&mut self) -> [bool; 3] {
        let c = [
            self.regs[0] & A51_CLOCKBIT[0] != 0,
            self.regs[1] & A51_CLOCKBIT[1] != 0,
            self.regs[2] & A51_CLOCKBIT[2] != 0,
        ];
        let maj = (c[0] as u8 + c[1] as u8 + c[2] as u8) >= 2;
        let mut clocked = [false; 3];
        for i in 0..3 {
            if c[i] == maj {
                self.clock_reg(i);
                clocked[i] = true;
            }
        }
        clocked
    }
    pub fn output(&self) -> u8 {
        parity(self.regs[0] & A51_OUTBIT[0])
            ^ parity(self.regs[1] & A51_OUTBIT[1])
            ^ parity(self.regs[2] & A51_OUTBIT[2])
    }
    /// One keystream bit: majority-clock, then read the
    /// XOR of the top bits (BGW convention).
    pub fn next_bit(&mut self) -> u8 {
        self.majority_clock();
        self.output()
    }
    pub fn bits(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| self.next_bit()).collect()
    }
    /// Key + frame loading with stage snapshots:
    /// (after key, after frame, after 100 warm-up clocks).
    pub fn setup_stages(key: &[u8; 8], frame: u32) -> (A51, [[u32; 3]; 3]) {
        let mut a = A51 { regs: [0; 3] };
        for i in 0..64 {
            for j in 0..3 {
                a.clock_reg(j);
            }
            let bit = (key[i / 8] >> (i % 8)) & 1;
            for j in 0..3 {
                a.regs[j] ^= bit as u32;
            }
        }
        let after_key = a.regs;
        for i in 0..22 {
            for j in 0..3 {
                a.clock_reg(j);
            }
            let bit = (frame >> i) & 1;
            for j in 0..3 {
                a.regs[j] ^= bit;
            }
        }
        let after_frame = a.regs;
        for _ in 0..100 {
            a.majority_clock();
        }
        let after_warm = a.regs;
        (a, [after_key, after_frame, after_warm])
    }
    pub fn setup(key: &[u8; 8], frame: u32) -> A51 {
        A51::setup_stages(key, frame).0
    }
}

/// 228 keystream bits of one frame, packed MSB first
/// into two 114-bit bursts (15 bytes each, last byte
/// holding 2 bits in its top positions).
pub fn a51_frame_keystream(key: &[u8; 8], frame: u32) -> ([u8; 15], [u8; 15], Vec<u8>) {
    let mut a = A51::setup(key, frame);
    let bits = a.bits(228);
    let pack = |half: &[u8]| -> [u8; 15] {
        let mut out = [0u8; 15];
        for (i, &b) in half.iter().enumerate() {
            out[i / 8] |= b << (7 - (i % 8));
        }
        out
    };
    (pack(&bits[..114]), pack(&bits[114..]), bits)
}

/// BGW published test vector, reproduced exactly.
pub fn a51_test_vector() -> ([[u32; 3]; 3], [u8; 15], [u8; 15]) {
    let key = [0x12, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF];
    let (_, stages) = A51::setup_stages(&key, 0x134);
    let (ab, ba, _) = a51_frame_keystream(&key, 0x134);
    (stages, ab, ba)
}

pub fn a51_generate(seed: u64) -> ([u8; 8], u32) {
    let mut rng = Rng::new(seed ^ 0x4135_3147_534D_4B63);
    let mut key = [0u8; 8];
    for b in key.iter_mut() {
        *b = rng.next() as u8;
    }
    let frame = (rng.next() as u32) & ((1 << 22) - 1);
    (key, frame)
}

pub struct A51Demo {
    pub key: [u8; 8],
    pub frame: u32,
    pub stages: [[u32; 3]; 3],
    pub atob: [u8; 15],
    pub btoa: [u8; 15],
    pub plain: Vec<u8>,
    pub cipher: Vec<u8>,
    pub keystream_bits: Vec<u8>,
}

/// Encipher bytes: bits MSB first, XOR with keystream;
/// successive 228-bit frames increment the frame number
/// (stated lab convention for messages past one frame).
pub fn a51_crypt(key: &[u8; 8], frame: u32, data: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let mut out = Vec::with_capacity(data.len());
    let mut ks_bits = Vec::new();
    let mut f = frame;
    let mut idx = 0usize;
    while idx < data.len() {
        let (_, _, bits) = a51_frame_keystream(key, f);
        ks_bits.extend_from_slice(&bits);
        // 228 bits cover 28 full bytes; use whole bytes
        // per frame to keep byte alignment (stated).
        for &byte in data[idx..].iter().take(28) {
            let mut k = 0u8;
            for j in 0..8 {
                k |= bits[(out.len() - idx) * 8 + j] << (7 - j);
            }
            out.push(byte ^ k);
        }
        idx += 28.min(data.len() - idx);
        f = f.wrapping_add(1) & ((1 << 22) - 1);
    }
    (out, ks_bits)
}

pub fn a51_demo(seed: u64, text: &str) -> A51Demo {
    let (key, frame) = a51_generate(seed);
    let (_, stages) = A51::setup_stages(&key, frame);
    let (atob, btoa, _) = a51_frame_keystream(&key, frame);
    let plain = text.as_bytes().to_vec();
    let (cipher, keystream_bits) = a51_crypt(&key, frame, &plain);
    A51Demo {
        key,
        frame,
        stages,
        atob,
        btoa,
        plain,
        cipher,
        keystream_bits,
    }
}

pub struct A51Stats {
    pub nbits: usize,
    pub clock_rates: [f64; 3],
    pub all_three_rate: f64,
    pub weight: f64,
    pub delta_agree: f64,
    pub lc: Vec<(usize, usize)>,
    pub wrong_key_match_pct: f64,
}

pub fn a51_stats(seed: u64, nbits: usize) -> A51Stats {
    let (key, frame) = a51_generate(seed);
    let mut a = A51::setup(&key, frame);
    let mut clocked = [0usize; 3];
    let mut all3 = 0usize;
    let mut weight = 0usize;
    let mut delta = 0usize;
    let mut prev: Option<u8> = None;
    let mut zs = Vec::with_capacity(nbits);
    for _ in 0..nbits {
        let cl = a.majority_clock();
        for i in 0..3 {
            if cl[i] {
                clocked[i] += 1;
            }
        }
        if cl.iter().all(|&x| x) {
            all3 += 1;
        }
        let z = a.output();
        weight += z as usize;
        if let Some(p) = prev {
            if p == z {
                delta += 1;
            }
        }
        prev = Some(z);
        zs.push(z);
    }
    let lc = lc_profile(&zs[..8000.min(nbits)], &[500, 1000, 2000, 4000, 8000]);
    // Wrong-key control on the demo frame keystream.
    let (_, _, true_bits) = a51_frame_keystream(&key, frame);
    let (wrong_key, _) = a51_generate(seed.wrapping_add(9));
    let (_, _, wrong_bits) = a51_frame_keystream(&wrong_key, frame);
    let matches = true_bits
        .iter()
        .zip(wrong_bits.iter())
        .filter(|(x, y)| x == y)
        .count();
    A51Stats {
        nbits,
        clock_rates: [
            clocked[0] as f64 / nbits as f64,
            clocked[1] as f64 / nbits as f64,
            clocked[2] as f64 / nbits as f64,
        ],
        all_three_rate: all3 as f64 / nbits as f64,
        weight: weight as f64 / nbits as f64,
        delta_agree: delta as f64 / (nbits - 1) as f64,
        lc,
        wrong_key_match_pct: 100.0 * matches as f64 / true_bits.len() as f64,
    }
}

// ------------------------------------------ A5/1 attacks (scoped)

pub struct A51Component {
    pub candidates: usize,
    pub survivors: Vec<u32>,
    pub true_r3: u32,
    pub exact: bool,
    /// All survivors produce keystream identical to the
    /// truth for the next 512 bits (equivalent states:
    /// majority clocking merges distinct R3 states).
    pub equivalent: bool,
    pub bits_checked: usize,
}

/// Guess-and-determine component, scope stated: R1 and
/// R2 post-warm-up states GIVEN, recover R3 (the largest
/// register, 23 bits) from the frame keystream by
/// exhaustive search over candidates in [lo, hi) with
/// early exit on first mismatched bit. Full range is
/// 2^23 = 8,388,608 candidates. Measured at demo seed:
/// full search leaves 2 survivors including the truth --
/// distinct R3 states that majority clocking merges into
/// identical future keystream (equivalent states), so
/// recovery is exact up to equivalence, stated as such.
pub fn a51_guess_r3_chunk(seed: u64, lo: u32, hi: u32, bits_checked: usize) -> A51Component {
    let (key, frame) = a51_generate(seed);
    let base = A51::setup(&key, frame);
    let true_r3 = base.regs[2];
    let mut truth = base;
    let z = truth.bits(bits_checked);
    let mut survivors = Vec::new();
    for cand in lo..hi {
        let mut a = A51::from_regs([base.regs[0], base.regs[1], cand]);
        let mut ok = true;
        for &zb in &z {
            if a.next_bit() != zb {
                ok = false;
                break;
            }
        }
        if ok {
            survivors.push(cand);
        }
    }
    let equivalent = survivors.iter().all(|&cand| {
        let mut a = A51::from_regs([base.regs[0], base.regs[1], cand]);
        let mut t = base;
        a.bits(512) == t.bits(512)
    });
    A51Component {
        candidates: (hi - lo) as usize,
        exact: survivors == vec![true_r3],
        equivalent,
        survivors,
        true_r3,
        bits_checked,
    }
}

pub struct A51Tmto {
    pub table_entries: usize,
    pub distinct_fingerprints: usize,
    pub collisions: usize,
    pub hit_exact: bool,
    pub miss_outside: bool,
    pub fingerprint_bits: usize,
}

/// Time-memory tradeoff at labelled small scale: build a
/// table from the first 32 keystream bits (frame 0) to
/// the key counter for 2^table_bits keys (key = counter
/// in the low bytes over a seeded base), then look up a
/// target inside the table (hit, exact) and one outside
/// (miss). The production attack (BSW 2000 / Nohl 2009)
/// is the same idea at 2^48-ish precomputation and
/// terabyte tables; this demo measures the mechanism,
/// not the production scale.
pub fn a51_tmto(seed: u64, table_bits: usize) -> A51Tmto {
    let (base_key, _) = a51_generate(seed);
    let key_of = |counter: u64| -> [u8; 8] {
        let mut k = base_key;
        let c = counter.to_le_bytes();
        for i in 0..8 {
            k[i] ^= c[i];
        }
        k
    };
    let fingerprint = |counter: u64| -> u32 {
        let mut a = A51::setup(&key_of(counter), 0);
        let mut fp = 0u32;
        for _ in 0..32 {
            fp = (fp << 1) | a.next_bit() as u32;
        }
        fp
    };
    let entries = 1usize << table_bits;
    let mut table: HashMap<u32, u64> = HashMap::with_capacity(entries);
    let mut collisions = 0usize;
    for counter in 0..entries as u64 {
        let fp = fingerprint(counter);
        if table.insert(fp, counter).is_some() {
            collisions += 1;
        }
    }
    let target_in = (entries as u64) / 3 + 17;
    let hit_exact = table.get(&fingerprint(target_in)) == Some(&target_in)
        || {
            // A fingerprint collision can shadow the exact
            // entry; verify by full keystream instead.
            match table.get(&fingerprint(target_in)) {
                Some(&found) => {
                    let (_, _, a) = a51_frame_keystream(&key_of(found), 0);
                    let (_, _, b) = a51_frame_keystream(&key_of(target_in), 0);
                    a == b
                }
                None => false,
            }
        };
    let target_out = entries as u64 + 12345;
    let miss_outside = match table.get(&fingerprint(target_out)) {
        None => true,
        Some(&found) => {
            let (_, _, a) = a51_frame_keystream(&key_of(found), 0);
            let (_, _, b) = a51_frame_keystream(&key_of(target_out), 0);
            a != b
        }
    };
    A51Tmto {
        table_entries: entries,
        distinct_fingerprints: table.len(),
        collisions,
        hit_exact,
        miss_outside,
        fingerprint_bits: 32,
    }
}

// ============================================================ E0

pub const E0_N: [usize; 4] = [25, 31, 33, 39];
/// Feedback tap bits, newest bit = bit 0 (specification
/// polynomials read in the other direction).
pub const E0_TAPS: [&[usize]; 4] = [
    &[7, 11, 19, 24],
    &[11, 15, 23, 30],
    &[3, 23, 27, 32],
    &[3, 27, 35, 38],
];
pub const E0_OUT_BIT: [usize; 4] = [23, 23, 31, 31];
pub const E0_INPUT_BITS: [usize; 4] = [49, 55, 49, 55];
/// Specification polynomials (exponents below degree):
/// t^25+t^20+t^12+t^8+1, t^31+t^24+t^16+t^12+1,
/// t^33+t^28+t^24+t^4+1, t^39+t^36+t^28+t^4+1.
pub const E0_POLY: [&[usize]; 4] = [
    &[20, 12, 8, 0],
    &[24, 16, 12, 0],
    &[28, 24, 4, 0],
    &[36, 28, 4, 0],
];

pub fn e0_primitive_verified(reg: usize) -> bool {
    poly_order_deg(E0_N[reg], E0_POLY[reg]) == (1u64 << E0_N[reg]) - 1
}

/// Exact period of the four registers together: lcm of
/// 2^n-1 (all primitive, computed not assumed). The
/// combiner blend state can only lengthen the keystream
/// period by a small factor; this is the register part.
pub fn e0_register_period() -> u128 {
    fn gcd(a: u128, b: u128) -> u128 {
        if b == 0 {
            a
        } else {
            gcd(b, a % b)
        }
    }
    let mut l: u128 = 1;
    for &n in &E0_N {
        let p = (1u128 << n) - 1;
        l = l / gcd(l, p) * p;
    }
    l
}

// Effective-key-length polynomials g1/g2 (Bluetooth Core
// Specification Vol 2 Part H, Table 4.4, as transcribed
// in the guide checked against the sample data).
pub const E0_G1: [u128; 17] = [
    0,
    0x11d,
    0x1003f,
    0x10000db,
    0x1000000af,
    0x10000000039,
    0x1000000000291,
    0x100000000000095,
    0x1000000000000001b,
    0x1000000000000000609,
    0x100000000000000000215,
    0x1000000000000000000013b,
    0x10000000000000000000000dd,
    0x10000000000000000000000049d,
    0x1000000000000000000000000014f,
    0x10000000000000000000000000000e7,
    0, // len 16: g1 = x^128, remainder is K_enc itself (special-cased)
];
pub const E0_G2: [u128; 17] = [
    0,
    0xe275a0abd218d4cf928b9bbf6cb08f,
    0x1e3f63d7659b37f18c258cff6efef,
    0x1bef66c6c3ab1030a5a1919808b,
    0x16ab89969de17467fd3736ad9,
    0x163063291da50ec55715247,
    0x2c9352aa6cc054468311,
    0xb3f7fffce279f3a073,
    0xa1ab815bc7ec8025,
    0x2c98011d8b04d,
    0x58e24f9a4bb,
    0xca76024d7,
    0x1c9c26b9,
    0x26d9e3,
    0x4377,
    0x89,
    0x1,
];

fn poly_mod(mut a: u128, m: u128) -> u128 {
    let dm = 128 - m.leading_zeros();
    while a != 0 && 128 - a.leading_zeros() >= dm {
        a ^= m << ((128 - a.leading_zeros()) - dm);
    }
    a
}

fn poly_mul(a: u128, b: u128) -> u128 {
    let mut r: u128 = 0;
    let mut aa = a;
    let mut bb = b;
    while bb != 0 {
        if bb & 1 == 1 {
            r ^= aa;
        }
        aa <<= 1;
        bb >>= 1;
    }
    r
}

/// K_session = g2(x) * (K_enc(x) mod g1(x)) for effective
/// key length `len` bytes (1..=16). Keys as integers in
/// the specification's written (MSO-first) hex order;
/// for len 16 this is the identity.
pub fn e0_session_key(k_enc: u128, len: usize) -> u128 {
    if len == 16 {
        return k_enc;
    }
    poly_mul(E0_G2[len], poly_mod(k_enc, E0_G1[len]))
}

/// K_enc mod g1 for effective length `len` (the KNOB
/// enumeration variable; identity at len 16).
pub fn e0_remainder(k_enc: u128, len: usize) -> u128 {
    if len == 16 {
        k_enc
    } else {
        poly_mod(k_enc, E0_G1[len])
    }
}

/// Session key from a remainder directly (the KNOB
/// enumeration variable): K_session = g2 * r.
pub fn e0_session_from_remainder(remainder: u128, len: usize) -> u128 {
    poly_mul(E0_G2[len], remainder)
}

pub fn u128_to_bytes(v: u128) -> [u8; 16] {
    v.to_be_bytes()
}
pub fn bytes_to_u128(b: &[u8; 16]) -> u128 {
    u128::from_be_bytes(*b)
}

fn t2(c: u8) -> u8 {
    ((c & 1) << 1) | (((c >> 1) & 1) ^ (c & 1))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct E0 {
    pub regs: [u64; 4],
    pub c: u8,
    pub c_prev: u8,
}

impl E0 {
    pub fn shift_in(&mut self, i: usize, inp: u8, closed: bool) {
        let reg = self.regs[i];
        let new = if closed {
            let mut f = 0u8;
            for &b in E0_TAPS[i] {
                f ^= ((reg >> b) & 1) as u8;
            }
            f ^ inp
        } else {
            inp
        };
        self.regs[i] = ((reg << 1) | new as u64) & ((1u64 << E0_N[i]) - 1);
    }
    /// Summation combiner: z = x1^x2^x3^x4^c0,
    /// s = (x1+x2+x3+x4+c)/2 floor,
    /// c' = s ^ c ^ T2(c_prev) (T1 is the identity).
    pub fn combine(&mut self) -> (u8, [u8; 4]) {
        let x = [
            ((self.regs[0] >> E0_OUT_BIT[0]) & 1) as u8,
            ((self.regs[1] >> E0_OUT_BIT[1]) & 1) as u8,
            ((self.regs[2] >> E0_OUT_BIT[2]) & 1) as u8,
            ((self.regs[3] >> E0_OUT_BIT[3]) & 1) as u8,
        ];
        let z = x[0] ^ x[1] ^ x[2] ^ x[3] ^ (self.c & 1);
        let s = ((x[0] + x[1] + x[2] + x[3] + self.c) >> 1) & 3;
        let new_c = s ^ self.c ^ t2(self.c_prev);
        self.c_prev = self.c;
        self.c = new_c;
        (z, x)
    }
    pub fn next_bit(&mut self) -> u8 {
        let (z, _) = self.combine();
        for i in 0..4 {
            self.shift_in(i, 0, true);
        }
        z
    }
    pub fn bits(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| self.next_bit()).collect()
    }
    /// Keystream bytes, first bit = lowest bit of byte 0
    /// (specification packing).
    pub fn keystream_bytes(&mut self, n: usize) -> Vec<u8> {
        let bits = self.bits(n * 8);
        (0..n)
            .map(|j| (0..8).fold(0u8, |acc, b| acc | (bits[8 * j + b] << b)))
            .collect()
    }
}

pub struct E0InitTrace {
    pub after39: [u64; 4],
    pub after139: [u64; 4],
    pub after239: [u64; 4],
    pub held: (u8, u8),
    pub z_octets: [u8; 16],
    pub loaded: [u64; 4],
}

fn e0_load_sequences(k: &[u8; 16], addr: &[u8; 6], clk: u32) -> [Vec<u8>; 4] {
    let cl: Vec<u8> = (0..26).map(|b| ((clk >> b) & 1) as u8).collect();
    let bl = |v: u8| -> Vec<u8> { (0..8).map(|b| (v >> b) & 1).collect() };
    let mut s1 = vec![cl[24]];
    for j in [0, 4, 8, 12] {
        s1.extend(bl(k[j]));
    }
    s1.extend_from_slice(&cl[8..16]);
    s1.extend(bl(addr[2]));
    let mut s2 = vec![1, 0, 0];
    s2.extend_from_slice(&cl[0..4]);
    for j in [1, 5, 9, 13] {
        s2.extend(bl(k[j]));
    }
    s2.extend(bl(addr[0]));
    s2.extend(bl(addr[3]));
    let mut s3 = vec![cl[25]];
    for j in [2, 6, 10, 14] {
        s3.extend(bl(k[j]));
    }
    s3.extend_from_slice(&cl[16..24]);
    s3.extend(bl(addr[4]));
    let mut s4 = vec![1, 1, 1];
    s4.extend_from_slice(&cl[4..8]);
    for j in [3, 7, 11, 15] {
        s4.extend(bl(k[j]));
    }
    s4.extend(bl(addr[1]));
    s4.extend(bl(addr[5]));
    [s1, s2, s3, s4]
}

/// Full per-packet initialization: 239 setup clocks,
/// parallel load of the last 128 of 200 combiner bits.
/// Returns the generator ready for keystream plus trace.
pub fn e0_init(k_session: &[u8; 16], addr: &[u8; 6], clk: u32) -> (E0, E0InitTrace) {
    let seqs = e0_load_sequences(k_session, addr, clk);
    let mut e = E0 {
        regs: [0; 4],
        c: 0,
        c_prev: 0,
    };
    let mut z_bits: Vec<u8> = Vec::new();
    let mut held = (0u8, 0u8);
    let mut after39 = [0u64; 4];
    let mut after139 = [0u64; 4];
    let mut after239 = [0u64; 4];
    for t in 1..240usize {
        for i in 0..4 {
            let inp = if t - 1 < E0_INPUT_BITS[i] {
                seqs[i][t - 1]
            } else {
                0
            };
            e.shift_in(i, inp, t > E0_N[i]);
        }
        match t {
            39 => after39 = e.regs,
            139 => after139 = e.regs,
            239 => after239 = e.regs,
            _ => {}
        }
        if t == 39 {
            e.c = 0;
            e.c_prev = 0;
            e.combine();
        } else if t >= 40 {
            held = (e.c, e.c_prev);
            z_bits.push(e.combine().0);
        }
    }
    let last = &z_bits[z_bits.len() - 128..];
    let mut zb = [0u8; 16];
    for j in 0..16 {
        for b in 0..8 {
            zb[j] |= last[8 * j + b] << b;
        }
    }
    e.regs[0] = zb[0] as u64 | (zb[4] as u64) << 8 | (zb[8] as u64) << 16 | ((zb[12] & 1) as u64) << 24;
    e.regs[1] = zb[1] as u64 | (zb[5] as u64) << 8 | (zb[9] as u64) << 16 | ((zb[12] >> 1) as u64) << 24;
    e.regs[2] = zb[2] as u64
        | (zb[6] as u64) << 8
        | (zb[10] as u64) << 16
        | (zb[13] as u64) << 24
        | ((zb[15] & 1) as u64) << 32;
    e.regs[3] = zb[3] as u64
        | (zb[7] as u64) << 8
        | (zb[11] as u64) << 16
        | (zb[14] as u64) << 24
        | ((zb[15] >> 1) as u64) << 32;
    e.c = held.0;
    e.c_prev = held.1;
    let loaded = e.regs;
    (
        e,
        E0InitTrace {
            after39,
            after139,
            after239,
            held,
            z_octets: zb,
            loaded,
        },
    )
}

/// Bluetooth specification sample data set 4.
pub fn e0_test_vector() -> (E0InitTrace, Vec<u8>) {
    let k: [u8; 16] = [
        0x21, 0x87, 0xf0, 0x4a, 0xba, 0x90, 0x31, 0xd0, 0x78, 0x0d, 0x4c, 0x53, 0xe0, 0x15, 0x3a,
        0x63,
    ];
    let addr: [u8; 6] = [0x2c, 0x7f, 0x94, 0x56, 0x0f, 0x1b];
    let clk = u32::from_le_bytes([0x5f, 0x1a, 0x00, 0x02]);
    let (mut e, trace) = e0_init(&k, &addr, clk);
    let ks = e.keystream_bytes(16);
    (trace, ks)
}

pub fn e0_generate(seed: u64) -> (u128, [u8; 6], u32) {
    let mut rng = Rng::new(seed ^ 0x4530_424C_5545_544F);
    let k_enc = ((rng.next() as u128) << 64) | rng.next() as u128;
    let mut addr = [0u8; 6];
    for b in addr.iter_mut() {
        *b = rng.next() as u8;
    }
    let clk = (rng.next() as u32) & ((1 << 26) - 1);
    (k_enc, addr, clk)
}

pub struct E0Demo {
    pub k_enc: u128,
    pub eff_len: usize,
    pub k_session: u128,
    pub addr: [u8; 6],
    pub clk: u32,
    pub trace: E0InitTrace,
    pub plain: Vec<u8>,
    pub cipher: Vec<u8>,
    pub keystream: Vec<u8>,
}

pub fn e0_demo(seed: u64, eff_len: usize, text: &str) -> E0Demo {
    let (k_enc, addr, clk) = e0_generate(seed);
    let k_session = e0_session_key(k_enc, eff_len);
    let (mut e, trace) = e0_init(&u128_to_bytes(k_session), &addr, clk);
    let plain = text.as_bytes().to_vec();
    let keystream = e.keystream_bytes(plain.len());
    let cipher: Vec<u8> = plain
        .iter()
        .zip(keystream.iter())
        .map(|(p, k)| p ^ k)
        .collect();
    E0Demo {
        k_enc,
        eff_len,
        k_session,
        addr,
        clk,
        trace,
        plain,
        cipher,
        keystream,
    }
}

pub struct E0Stats {
    pub nbits: usize,
    pub agree: [f64; 4],
    pub xor_agree: f64,
    pub weight: f64,
    pub c_dist: [f64; 4],
    pub lc: Vec<(usize, usize)>,
    pub wrong_key_match_pct: f64,
}

pub fn e0_stats(seed: u64, nbits: usize) -> E0Stats {
    let (k_enc, addr, clk) = e0_generate(seed);
    let k_session = e0_session_key(k_enc, 16);
    let (mut e, _) = e0_init(&u128_to_bytes(k_session), &addr, clk);
    let mut agree = [0usize; 4];
    let mut xor_agree = 0usize;
    let mut weight = 0usize;
    let mut c_count = [0usize; 4];
    let mut zs = Vec::with_capacity(nbits);
    for _ in 0..nbits {
        let c_before = e.c;
        let (z, x) = e.combine();
        for i in 0..4 {
            if z == x[i] {
                agree[i] += 1;
            }
        }
        if z == (x[0] ^ x[1] ^ x[2] ^ x[3]) {
            xor_agree += 1;
        }
        weight += z as usize;
        c_count[c_before as usize] += 1;
        zs.push(z);
        for i in 0..4 {
            e.shift_in(i, 0, true);
        }
    }
    let lc = lc_profile(&zs[..8000.min(nbits)], &[500, 1000, 2000, 4000, 8000]);
    // Wrong-key control.
    let (wrong_enc, _, _) = e0_generate(seed.wrapping_add(9));
    let (mut e_true, _) = e0_init(&u128_to_bytes(k_session), &addr, clk);
    let (mut e_wrong, _) = e0_init(
        &u128_to_bytes(e0_session_key(wrong_enc, 16)),
        &addr,
        clk,
    );
    let tb = e_true.bits(228);
    let wb = e_wrong.bits(228);
    let matches = tb.iter().zip(wb.iter()).filter(|(a, b)| a == b).count();
    E0Stats {
        nbits,
        agree: [
            agree[0] as f64 / nbits as f64,
            agree[1] as f64 / nbits as f64,
            agree[2] as f64 / nbits as f64,
            agree[3] as f64 / nbits as f64,
        ],
        xor_agree: xor_agree as f64 / nbits as f64,
        weight: weight as f64 / nbits as f64,
        c_dist: [
            c_count[0] as f64 / nbits as f64,
            c_count[1] as f64 / nbits as f64,
            c_count[2] as f64 / nbits as f64,
            c_count[3] as f64 / nbits as f64,
        ],
        lc,
        wrong_key_match_pct: 100.0 * matches as f64 / tb.len() as f64,
    }
}

// ------------------------------------------ E0 attacks (scoped)

pub struct E0Knob {
    pub eff_len: usize,
    pub candidates: usize,
    pub survivors: Vec<u128>,
    pub true_remainder: u128,
    pub exact: bool,
}

/// KNOB enumeration, scope stated: address and clock
/// known (they are public in Bluetooth), effective key
/// length forced to `eff_len` bytes, first 64 keystream
/// bits known. Enumerate remainders in [lo, hi) -- the
/// whole space is 2^(8*eff_len) -- derive the session
/// key, initialize, match keystream with early exit.
pub fn e0_knob_chunk(seed: u64, eff_len: usize, lo: u128, hi: u128) -> E0Knob {
    let (k_enc, addr, clk) = e0_generate(seed);
    let true_remainder = e0_remainder(k_enc, eff_len);
    let k_session = e0_session_key(k_enc, eff_len);
    let (mut e_true, _) = e0_init(&u128_to_bytes(k_session), &addr, clk);
    let z = e_true.bits(64);
    let mut survivors = Vec::new();
    let mut r = lo;
    while r < hi {
        let ks = e0_session_from_remainder(r, eff_len);
        let (mut e, _) = e0_init(&u128_to_bytes(ks), &addr, clk);
        let mut ok = true;
        for &zb in &z {
            if e.next_bit() != zb {
                ok = false;
                break;
            }
        }
        if ok {
            survivors.push(r);
        }
        r += 1;
    }
    E0Knob {
        eff_len,
        candidates: (hi - lo) as usize,
        exact: survivors == vec![true_remainder],
        survivors,
        true_remainder,
    }
}

pub struct E0Component {
    pub candidates: usize,
    pub survivors: Vec<u64>,
    pub true_r1: u64,
    pub exact: bool,
    pub bits_checked: usize,
}

/// Component guess-and-determine, scope stated: LFSR2-4
/// and both blend registers GIVEN at keystream start,
/// recover LFSR1 (smallest register, 25 bits) from
/// keystream by exhaustive search over [lo, hi) with
/// early exit. Full range is 2^25 = 33,554,432.
pub fn e0_guess_r1_chunk(seed: u64, lo: u64, hi: u64, bits_checked: usize) -> E0Component {
    let (k_enc, addr, clk) = e0_generate(seed);
    let k_session = e0_session_key(k_enc, 16);
    let (base, _) = e0_init(&u128_to_bytes(k_session), &addr, clk);
    let true_r1 = base.regs[0];
    let mut truth = base;
    let z = truth.bits(bits_checked);
    let mut survivors = Vec::new();
    for cand in lo..hi {
        let mut e = base;
        e.regs[0] = cand;
        let mut ok = true;
        for &zb in &z {
            if e.next_bit() != zb {
                ok = false;
                break;
            }
        }
        if ok {
            survivors.push(cand);
        }
    }
    E0Component {
        candidates: (hi - lo) as usize,
        exact: survivors == vec![true_r1],
        survivors,
        true_r1,
        bits_checked,
    }
}

// ------------------------------------------------- keyspace / contrast

pub fn massmarket_keyspace_rows() -> Vec<KeyspaceRow> {
    vec![
        KeyspaceRow {
            name: "A5/1 session key Kc (64 bits)",
            total: fmt_int(1u128 << 64),
            log10: 64.0 * std::f64::consts::LOG10_2,
            note: "state is also 64 bits (19+22+23); frame number public",
        },
        KeyspaceRow {
            name: "A5/1 effective Kc under COMP128 weakening (54 bits)",
            total: fmt_int(1u128 << 54),
            log10: 54.0 * std::f64::consts::LOG10_2,
            note: "documented: 10 key bits zero in many SIMs (BGW)",
        },
        KeyspaceRow {
            name: "E0 encryption key (128 bits, eff. length 16)",
            total: "2^128".into(),
            log10: 128.0 * std::f64::consts::LOG10_2,
            note: "registers 128 bits + 4 blend bits; address/clock public",
        },
        KeyspaceRow {
            name: "E0 session keys at effective length 1 byte (KNOB)",
            total: "256".into(),
            log10: 8.0 * std::f64::consts::LOG10_2,
            note: "enumerated exactly in this lab; negotiation unprotected",
        },
        KeyspaceRow {
            name: "E0 register period (lcm of 2^n-1, exact)",
            total: fmt_int(e0_register_period()),
            log10: (e0_register_period() as f64).log10(),
            note: "period is not security, again: key length negotiation is",
        },
    ]
}

pub struct MassContrastRow {
    pub name: &'static str,
    pub key_bits: &'static str,
    pub period: String,
    pub lc: &'static str,
    pub attack: &'static str,
}

pub fn massmarket_contrast_rows() -> Vec<MassContrastRow> {
    vec![
        MassContrastRow {
            name: "Electronic representative, Geffe (v0.22 lab model)",
            key_bits: "69",
            period: format!("{} (lcm)", fmt_int(crate::electronic::geffe_period())),
            lc: "1087 plateau",
            attack: "BM from 2,174 known bits; correlation R2 from ~200 bits",
        },
        MassContrastRow {
            name: "Electronic representative, alternating-step (v0.22)",
            key_bits: "69",
            period: "irregular clocking".into(),
            lc: "~N/2, no plateau",
            attack: "bias ~50%; BM at chance",
        },
        MassContrastRow {
            name: "A5/1 GSM (1987, leaked/reverse-engineered)",
            key_bits: "64 (54 effective, COMP128)",
            period: "per-frame rekey; 228 bits/frame".into(),
            lc: "~N/2 measured",
            attack: "time-memory tradeoff (BSW 2000; Nohl tables 2009); component R3 up to equivalence here",
        },
        MassContrastRow {
            name: "E0 Bluetooth BR/EDR (specification)",
            key_bits: "128, negotiated down to 8 (KNOB)",
            period: format!("{} register lcm", fmt_int(e0_register_period())),
            lc: "~N/2 measured",
            attack: "conditional correlation (literature); KNOB enumeration exact here at 1-2 bytes",
        },
    ]
}

// ============================================================
// v0.25.0: the deliberate weakenings -- A5/2 + COMP128.
//
// Boyko chose this from the menu; checked against his
// Cryptographer repo first (CRYPTOGRAPHER-OVERLAP.md):
// no A5/COMP128 there, zero overlap, no BNCL code used.
//
// A5/2 (GSM export variant, designed weaker for use
// outside the original GSM countries; SAGE report
// 1996, reverse-engineered and published by Briceno,
// Goldberg and Wagner 1999, implementation stated by
// its authors to be verified against official test
// vectors): A5/1's three registers unchanged, but
// clocking control is moved OUT of them into a fourth
// 17-bit register R4 that produces no keystream: bits
// 10/3/7 of R4 vote by majority on whether R1/R2/R3
// clock, R4 clocks always. Output adds a majority
// function of three bits of each register (one
// complemented) to the top-bit XOR, delayed one clock.
// Key/frame loading as A5/1 into all four registers,
// except that on the last frame bit one bit of each
// register is force-set to 1 (R1 bit 15, R2 bit 16,
// R3 bit 18, R4 bit 10 -- the same bits that feed the
// output majorities / clocking vote). 100 warm-up
// clocks, delay bit preloaded, 228 bits/frame.
// TEST VECTOR (BGW): key 00fcffffffffffff, frame
// 0x21, A->B f4512cac13593764460b722dadd500, B->A
// 4800d4328e16a14dcd7b9722265100 -- reproduced exactly
// (anchor). The weakening is structural, and measured
// here: the clocking schedule depends ONLY on R4, so
// it is separable from the keystream registers --
// guess R4 (2^17 states, the hinge) and the schedule
// is known in advance, leaving keystream bits as
// quadratic equations in the 64 unknown R1/R2/R3 bits
// (majority is quadratic). Barkan-Biham-Keller (2003)
// turned that into a real-time ciphertext-only break
// with about 2^16 work; Goldberg-Wagner-Green had
// announced a 16-bit work factor in 1999. Components
// measured here, scopes stated: R4 recovered exactly
// over its full 2^17 space given R1/R2/R3 + delay bit;
// R1 recovered over 2^19 given the rest; the quadratic
// system from one frame counted exactly (equations vs
// distinct monomials -- naive linearization alone is
// underdetermined, which is why BBK needed their
// refinement; cited, not claimed). A5/2 was withdrawn
// from handsets in 2006-07 and banned by 3GPP.
//
// COMP128-1 (the A3/A8 algorithm in most GSM SIMs;
// leaked GSM security study 1988, reverse-engineered
// and verified against a real SIM by Briceno, Goldberg
// and Wagner 1998): Ki (128 bits) + RAND (128 bits),
// 8 rounds of a 5-level butterfly compression
// (tables T0..T4 of 512/256/128/64/32 entries, values
// shrinking 8->4 bits -- a narrow pipe: each round's
// 32 bytes compress to 32 nibbles), bit permutation
// between rounds. Output: SRES = first 32 bits, Kc =
// last 54 bits followed by TEN ZERO BITS. That
// truncation is the deliberate weakening: A5 is keyed
// with 54 bits of entropy, a factor 1,024 below the
// nominal 64, in COMP128-1 and COMP128-2 alike
// (COMP128-3, same stronger compression as -2,
// generates all 64 bits; -2/-3 noted, not modelled).
// TEST VECTORS: Ki=RAND=00112233...eeff gives SRES
// 04a66ba8, Kc f87eb8222cea3400 (published example
// from the libosmocore-derived Python package,
// cross-checked); Ki 8299e45d...e705, RAND
// 0cccf010...a48c gives SRES ba2d7182 (independent
// runnable example). Both exact (anchor). The other
// flaw is the butterfly itself: insufficient diffusion
// lets chosen-RAND collisions leak Ki a few bytes at
// a time (Wagner-Goldberg 1998, SIM cloning in hours
// with about 2^17.5 chosen challenges; cited).
// Measured here: Kc low-10-bits-zero over seeded
// inputs, output diffusion per flipped RAND bit,
// SRES birthday collision under chosen RANDs (32-bit
// response, collision after ~2^16 queries -- the
// oracle the cloning attack abuses), and a Kc
// enumeration component at stated scope (top bits
// given) quantifying the 54-bit search space against
// 64. Full Ki recovery is NOT claimed.

pub const A52_N: [usize; 4] = [19, 22, 23, 17];
pub const A52_TAPMASK: [u32; 4] = [0x72000, 0x300000, 0x700080, 0x10800];
/// R4 bits voting on R1/R2/R3 clocking respectively.
pub const A52_R4_VOTE: [usize; 3] = [10, 3, 7];
/// Bit force-set to 1 in each register on the last
/// frame-loading clock.
pub const A52_FORCED: [usize; 4] = [15, 16, 18, 10];
/// Feedback polynomials (exponents below the degree, as
/// for A5/1): R1-R3 as A5/1; R4 x^17+x^12+1 (tap bits
/// 16 and 11 in BGW numbering, as in A52_TAPMASK).
pub const A52_POLY: [&[usize]; 4] = [&[18, 17, 14, 0], &[21, 0], &[22, 21, 8, 0], &[12, 0]];

pub fn a52_primitive_verified(reg: usize) -> bool {
    poly_order_deg(A52_N[reg], A52_POLY[reg]) == (1u64 << A52_N[reg]) - 1
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct A52 {
    pub regs: [u32; 4],
    pub delay: u8,
}

fn maj3(a: u8, b: u8, c: u8) -> u8 {
    if a + b + c >= 2 {
        1
    } else {
        0
    }
}

impl A52 {
    pub fn from_regs(regs: [u32; 4], delay: u8) -> A52 {
        A52 { regs, delay }
    }
    fn clock_reg(&mut self, i: usize, loaded_bit: u32) {
        let fb = parity(self.regs[i] & A52_TAPMASK[i]);
        self.regs[i] =
            (((self.regs[i] << 1) | fb as u32) & ((1u32 << A52_N[i]) - 1)) | loaded_bit;
    }
    /// One clock; returns which of R1/R2/R3 clocked.
    /// R4 always clocks. `all` forces R1-R3 (loading);
    /// `loaded` force-sets the A52_FORCED bits.
    pub fn clock(&mut self, all: bool, loaded: bool) -> [bool; 3] {
        let vote = [
            ((self.regs[3] >> A52_R4_VOTE[0]) & 1) as u8,
            ((self.regs[3] >> A52_R4_VOTE[1]) & 1) as u8,
            ((self.regs[3] >> A52_R4_VOTE[2]) & 1) as u8,
        ];
        let m = maj3(vote[0], vote[1], vote[2]);
        let mut clocked = [false; 3];
        for i in 0..3 {
            if all || vote[i] == m {
                let lb = if loaded { 1u32 << A52_FORCED[i] } else { 0 };
                self.clock_reg(i, lb);
                clocked[i] = true;
            }
        }
        let lb4 = if loaded { 1u32 << A52_FORCED[3] } else { 0 };
        self.clock_reg(3, lb4);
        clocked
    }
    /// Output bit from current state (before delay):
    /// top-bit XOR plus one majority per register.
    pub fn output_now(&self) -> u8 {
        let r = &self.regs;
        let top = (((r[0] >> 18) ^ (r[1] >> 21) ^ (r[2] >> 22)) & 1) as u8;
        top ^ maj3(
            ((r[0] >> 15) & 1) as u8,
            1 - ((r[0] >> 14) & 1) as u8,
            ((r[0] >> 12) & 1) as u8,
        ) ^ maj3(
            1 - ((r[1] >> 16) & 1) as u8,
            ((r[1] >> 13) & 1) as u8,
            ((r[1] >> 9) & 1) as u8,
        ) ^ maj3(
            ((r[2] >> 18) & 1) as u8,
            ((r[2] >> 16) & 1) as u8,
            1 - ((r[2] >> 13) & 1) as u8,
        )
    }
    pub fn getbit(&mut self) -> u8 {
        let now = self.delay;
        self.delay = self.output_now();
        now
    }
    pub fn next_bit(&mut self) -> u8 {
        self.clock(false, false);
        self.getbit()
    }
    pub fn bits(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| self.next_bit()).collect()
    }
    /// Key + frame loading with stage snapshots:
    /// (after key, after frame, after 100 warm-up).
    pub fn setup_stages(key: &[u8; 8], frame: u32) -> (A52, [[u32; 4]; 3]) {
        let mut a = A52 {
            regs: [0; 4],
            delay: 0,
        };
        for i in 0..64 {
            a.clock(true, false);
            let bit = ((key[i / 8] >> (i % 8)) & 1) as u32;
            for j in 0..4 {
                a.regs[j] ^= bit;
            }
        }
        let after_key = a.regs;
        for i in 0..22 {
            a.clock(true, i == 21);
            let bit = (frame >> i) & 1;
            for j in 0..4 {
                a.regs[j] ^= bit;
            }
        }
        let after_frame = a.regs;
        for _ in 0..100 {
            a.clock(false, false);
        }
        let after_warm = a.regs;
        a.delay = 0;
        a.getbit();
        (a, [after_key, after_frame, after_warm])
    }
    pub fn setup(key: &[u8; 8], frame: u32) -> A52 {
        A52::setup_stages(key, frame).0
    }
}

pub fn a52_frame_keystream(key: &[u8; 8], frame: u32) -> ([u8; 15], [u8; 15], Vec<u8>) {
    let mut a = A52::setup(key, frame);
    let bits = a.bits(228);
    let pack = |half: &[u8]| -> [u8; 15] {
        let mut out = [0u8; 15];
        for (i, &b) in half.iter().enumerate() {
            out[i / 8] |= b << (7 - (i % 8));
        }
        out
    };
    (pack(&bits[..114]), pack(&bits[114..]), bits)
}

/// BGW published A5/2 test vector, reproduced exactly.
pub fn a52_test_vector() -> ([[u32; 4]; 3], [u8; 15], [u8; 15]) {
    let key = [0x00, 0xfc, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff];
    let (_, stages) = A52::setup_stages(&key, 0x21);
    let (ab, ba, _) = a52_frame_keystream(&key, 0x21);
    (stages, ab, ba)
}

pub fn a52_generate(seed: u64) -> ([u8; 8], u32) {
    let mut rng = Rng::new(seed ^ 0x4135_3245_5850_4F52);
    let mut key = [0u8; 8];
    for b in key.iter_mut() {
        *b = rng.next() as u8;
    }
    let frame = (rng.next() as u32) & ((1 << 22) - 1);
    (key, frame)
}

pub struct A52Demo {
    pub key: [u8; 8],
    pub frame: u32,
    pub stages: [[u32; 4]; 3],
    pub atob: [u8; 15],
    pub btoa: [u8; 15],
    pub plain: Vec<u8>,
    pub cipher: Vec<u8>,
    pub keystream_bits: Vec<u8>,
}

pub fn a52_crypt(key: &[u8; 8], frame: u32, data: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let mut out = Vec::with_capacity(data.len());
    let mut ks_bits = Vec::new();
    let mut f = frame;
    let mut idx = 0usize;
    while idx < data.len() {
        let (_, _, bits) = a52_frame_keystream(key, f);
        ks_bits.extend_from_slice(&bits);
        for &byte in data[idx..].iter().take(28) {
            let mut k = 0u8;
            for j in 0..8 {
                k |= bits[(out.len() - idx) * 8 + j] << (7 - j);
            }
            out.push(byte ^ k);
        }
        idx += 28.min(data.len() - idx);
        f = f.wrapping_add(1) & ((1 << 22) - 1);
    }
    (out, ks_bits)
}

pub fn a52_demo(seed: u64, text: &str) -> A52Demo {
    let (key, frame) = a52_generate(seed);
    let (_, stages) = A52::setup_stages(&key, frame);
    let (atob, btoa, _) = a52_frame_keystream(&key, frame);
    let plain = text.as_bytes().to_vec();
    let (cipher, keystream_bits) = a52_crypt(&key, frame, &plain);
    A52Demo {
        key,
        frame,
        stages,
        atob,
        btoa,
        plain,
        cipher,
        keystream_bits,
    }
}

pub struct A52Stats {
    pub nbits: usize,
    pub clock_rates: [f64; 3],
    pub all_three_rate: f64,
    pub weight: f64,
    pub delta_agree: f64,
    pub lc: Vec<(usize, usize)>,
    pub wrong_key_match_pct: f64,
    /// Clocking-pattern agreement over 10,000 clocks:
    /// same R4 state, different R1-R3 (separability --
    /// must be exactly 1) vs different R4 (~chance).
    pub schedule_same_r4: f64,
    pub schedule_diff_r4: f64,
}

fn a52_schedule(r4_start: u32, n: usize) -> Vec<[bool; 3]> {
    let mut a = A52::from_regs([0, 0, 0, r4_start], 0);
    (0..n).map(|_| a.clock(false, false)).collect()
}

pub fn a52_stats(seed: u64, nbits: usize) -> A52Stats {
    let (key, frame) = a52_generate(seed);
    let mut a = A52::setup(&key, frame);
    let mut clocked = [0usize; 3];
    let mut all3 = 0usize;
    let mut weight = 0usize;
    let mut delta = 0usize;
    let mut prev: Option<u8> = None;
    let mut zs = Vec::with_capacity(nbits);
    for _ in 0..nbits {
        let cl = a.clock(false, false);
        for i in 0..3 {
            if cl[i] {
                clocked[i] += 1;
            }
        }
        if cl.iter().all(|&x| x) {
            all3 += 1;
        }
        let z = a.getbit();
        weight += z as usize;
        if let Some(p) = prev {
            if p == z {
                delta += 1;
            }
        }
        prev = Some(z);
        zs.push(z);
    }
    let lc = lc_profile(&zs[..8000.min(nbits)], &[500, 1000, 2000, 4000, 8000]);
    let (_, _, true_bits) = a52_frame_keystream(&key, frame);
    let (wrong_key, _) = a52_generate(seed.wrapping_add(9));
    let (_, _, wrong_bits) = a52_frame_keystream(&wrong_key, frame);
    let matches = true_bits
        .iter()
        .zip(wrong_bits.iter())
        .filter(|(x, y)| x == y)
        .count();
    // Separability: schedule depends only on R4.
    let base = A52::setup(&key, frame);
    let sched_a = a52_schedule(base.regs[3], 10_000);
    // Same R4, different key material in R1-R3: the
    // schedule function never reads R1-R3, so agreement
    // is exact by construction -- measured, not assumed.
    let mut other = A52::from_regs([0x12345, 0x234567, 0x345678, base.regs[3]], 0);
    let sched_b: Vec<[bool; 3]> = (0..10_000).map(|_| other.clock(false, false)).collect();
    let same = sched_a
        .iter()
        .zip(sched_b.iter())
        .filter(|(x, y)| x == y)
        .count();
    let sched_c = a52_schedule(base.regs[3] ^ 0x5a5a, 10_000);
    let diff = sched_a
        .iter()
        .zip(sched_c.iter())
        .filter(|(x, y)| x == y)
        .count();
    A52Stats {
        nbits,
        clock_rates: [
            clocked[0] as f64 / nbits as f64,
            clocked[1] as f64 / nbits as f64,
            clocked[2] as f64 / nbits as f64,
        ],
        all_three_rate: all3 as f64 / nbits as f64,
        weight: weight as f64 / nbits as f64,
        delta_agree: delta as f64 / (nbits - 1) as f64,
        lc,
        wrong_key_match_pct: 100.0 * matches as f64 / true_bits.len() as f64,
        schedule_same_r4: same as f64 / 10_000.0,
        schedule_diff_r4: diff as f64 / 10_000.0,
    }
}

// ------------------------------------------ A5/2 attacks (scoped)

pub struct A52Component {
    pub candidates: usize,
    pub survivors: Vec<u32>,
    pub true_state: u32,
    pub exact: bool,
    pub bits_checked: usize,
}

/// The hinge, scope stated: R1/R2/R3 post-warm-up
/// states and the delay bit GIVEN, recover the clock
/// controller R4 from keystream by exhaustive search
/// over candidates in [lo, hi). Full range 2^17 =
/// 131,072 -- the whole clocking schedule of a frame
/// is one 17-bit guess, where A5/1's schedule is a
/// function of all 64 state bits and cannot be guessed
/// separately at any size.
pub fn a52_guess_r4_chunk(seed: u64, lo: u32, hi: u32, bits_checked: usize) -> A52Component {
    let (key, frame) = a52_generate(seed);
    let base = A52::setup(&key, frame);
    let true_state = base.regs[3];
    let mut truth = base;
    let z = truth.bits(bits_checked);
    let mut survivors = Vec::new();
    for cand in lo..hi {
        let mut a = A52::from_regs([base.regs[0], base.regs[1], base.regs[2], cand], base.delay);
        let mut ok = true;
        for &zb in &z {
            if a.next_bit() != zb {
                ok = false;
                break;
            }
        }
        if ok {
            survivors.push(cand);
        }
    }
    A52Component {
        candidates: (hi - lo) as usize,
        exact: survivors == vec![true_state],
        survivors,
        true_state,
        bits_checked,
    }
}

/// Component, scope stated: R2/R3/R4 + delay GIVEN
/// (schedule known), recover R1 over [lo, hi); full
/// range 2^19. With the schedule known each register
/// can be attacked separately -- the separability
/// A5/1's state-dependent clocking denies.
pub fn a52_guess_r1_chunk(seed: u64, lo: u32, hi: u32, bits_checked: usize) -> A52Component {
    let (key, frame) = a52_generate(seed);
    let base = A52::setup(&key, frame);
    let true_state = base.regs[0];
    let mut truth = base;
    let z = truth.bits(bits_checked);
    let mut survivors = Vec::new();
    for cand in lo..hi {
        let mut a = A52::from_regs([cand, base.regs[1], base.regs[2], base.regs[3]], base.delay);
        let mut ok = true;
        for &zb in &z {
            if a.next_bit() != zb {
                ok = false;
                break;
            }
        }
        if ok {
            survivors.push(cand);
        }
    }
    A52Component {
        candidates: (hi - lo) as usize,
        exact: survivors == vec![true_state],
        survivors,
        true_state,
        bits_checked,
    }
}

pub struct A52Quadratic {
    pub equations: usize,
    pub monomials: usize,
    pub linear_vars: usize,
    pub quadratic_terms: usize,
    pub unknown_bits: usize,
    /// Every equation, evaluated at the true R1/R2/R3
    /// bits, gives the observed keystream bit.
    pub verified: bool,
}

/// With R4 guessed (schedule known), count the exact
/// quadratic system one frame gives over the 64 unknown
/// R1/R2/R3 post-warm-up bits: 228 equations, one per
/// keystream bit (bit 0 is the delay bit, the output
/// function of the post-warm-up state itself), distinct
/// monomials counted symbolically, every equation
/// checked against the true state. Naive linearization (one variable per
/// monomial) is underdetermined -- measured -- which
/// is why the BBK break needed its refinement (more
/// frames, structure of the majority terms); cited.
pub fn a52_quadratic_system(seed: u64) -> A52Quadratic {
    use std::collections::HashSet;
    // Affine form over 64 vars: (mask, const).
    type Aff = (u64, bool);
    let offsets = [0usize, 19, 41];
    let mut state: [Vec<Aff>; 3] = [
        (0..19).map(|b| (1u64 << (offsets[0] + b), false)).collect(),
        (0..22).map(|b| (1u64 << (offsets[1] + b), false)).collect(),
        (0..23).map(|b| (1u64 << (offsets[2] + b), false)).collect(),
    ];
    let (key, frame) = a52_generate(seed);
    let base = A52::setup(&key, frame);
    let mut r4 = base.regs[3];
    let mul = |a: Aff, b: Aff, terms: &mut HashSet<(i32, i32)>| {
        let va: Vec<i32> = (0..64).filter(|v| (a.0 >> v) & 1 == 1).collect();
        let vb: Vec<i32> = (0..64).filter(|v| (b.0 >> v) & 1 == 1).collect();
        let tog = |t: (i32, i32), terms: &mut HashSet<(i32, i32)>| {
            if !terms.remove(&t) {
                terms.insert(t);
            }
        };
        for &i in &va {
            for &j in &vb {
                tog((i.min(j), i.max(j)), terms);
            }
        }
        if b.1 {
            for &i in &va {
                tog((i, i), terms);
            }
        }
        if a.1 {
            for &j in &vb {
                tog((j, j), terms);
            }
        }
        if a.1 && b.1 {
            tog((-1, -1), terms);
        }
    };
    let mut monomials: HashSet<(i32, i32)> = HashSet::new();
    let mut equations = 0usize;
    // Truth check: each equation evaluated at the true
    // post-warm-up R1/R2/R3 bits must give the observed
    // keystream bit.
    let truth_bit = |v: i32| -> bool {
        let v = v as usize;
        let (reg, b) = if v < 19 {
            (0, v)
        } else if v < 41 {
            (1, v - 19)
        } else {
            (2, v - 41)
        };
        (base.regs[reg] >> b) & 1 == 1
    };
    let observed = A52::setup(&key, frame).bits(228);
    let mut verified = true;
    for t in 0..228 {
        // Keystream bit t is the output function of the
        // state after t clocks: bit 0 is the delay bit
        // preloaded from the post-warm-up state itself.
        if t > 0 {
            // Clock symbolically under the true R4 schedule.
            let vote = [
                ((r4 >> A52_R4_VOTE[0]) & 1) as u8,
                ((r4 >> A52_R4_VOTE[1]) & 1) as u8,
                ((r4 >> A52_R4_VOTE[2]) & 1) as u8,
            ];
            let m = maj3(vote[0], vote[1], vote[2]);
            for i in 0..3 {
                if vote[i] == m {
                    let mut fb: Aff = (0, false);
                    for b in 0..A52_N[i] {
                        if (A52_TAPMASK[i] >> b) & 1 == 1 {
                            fb.0 ^= state[i][b].0;
                            fb.1 ^= state[i][b].1;
                        }
                    }
                    state[i].pop();
                    state[i].insert(0, fb);
                }
            }
            let fb4 = parity(r4 & A52_TAPMASK[3]);
            r4 = ((r4 << 1) | fb4 as u32) & ((1u32 << 17) - 1);
        }
        // Computed output bit as quadratic polynomial.
        let mut terms: HashSet<(i32, i32)> = HashSet::new();
        for (i, top) in [18usize, 21, 22].iter().enumerate() {
            let (mask, c) = state[i][*top];
            for v in 0..64 {
                if (mask >> v) & 1 == 1 {
                    if !terms.remove(&(v, v)) {
                        terms.insert((v, v));
                    }
                }
            }
            if c && !terms.remove(&(-1, -1)) {
                terms.insert((-1, -1));
            }
        }
        let aff = |state: &[Vec<Aff>; 3], i: usize, b: usize, inv: bool| -> Aff {
            (state[i][b].0, state[i][b].1 ^ inv)
        };
        let maj_terms = |a: Aff, b: Aff, c: Aff, terms: &mut HashSet<(i32, i32)>| {
            // maj = ab ^ ac ^ bc, accumulated by toggling:
            // build each product in a scratch set, then XOR.
            for (x, y) in [(a, b), (a, c), (b, c)] {
                let mut scratch = HashSet::new();
                mul(x, y, &mut scratch);
                for t in scratch {
                    if !terms.remove(&t) {
                        terms.insert(t);
                    }
                }
            }
        };
        maj_terms(aff(&state, 0, 15, false), aff(&state, 0, 14, true), aff(&state, 0, 12, false), &mut terms);
        maj_terms(aff(&state, 1, 16, true), aff(&state, 1, 13, false), aff(&state, 1, 9, false), &mut terms);
        maj_terms(aff(&state, 2, 18, false), aff(&state, 2, 16, false), aff(&state, 2, 13, true), &mut terms);
        let value = terms.iter().fold(false, |acc, &(i, j)| {
            acc ^ (i < 0 || (truth_bit(i) && truth_bit(j)))
        });
        if value != (observed[t] == 1) {
            verified = false;
        }
        equations += 1;
        // The constant term is not an unknown.
        monomials.extend(terms.into_iter().filter(|m| m.0 >= 0));
    }
    let linear_vars = monomials.iter().filter(|t| t.0 == t.1).count();
    let quadratic_terms = monomials.iter().filter(|t| t.0 < t.1).count();
    A52Quadratic {
        equations,
        monomials: monomials.len(),
        linear_vars,
        quadratic_terms,
        unknown_bits: 64,
        verified,
    }
}

// ============================================================ COMP128-1

/// Compression tables of COMP128-1 (leaked GSM security
/// study, Racal 1988; reverse-engineered/verified
/// against a working SIM by Briceno-Goldberg-Wagner
/// 1998). Constants of the algorithm, transcribed and
/// verified against two independent published vectors
/// (anchor). T0: 512 entries, 8-bit values; each next
/// table halves in size and value width, to T4: 32
/// entries, 4-bit values -- the narrow pipe.
pub const COMP128_T0: [u8; 512] = [
    102,177,186,162,2,156,112,75,55,25,8,12,251,193,246,188,
    109,213,151,53,42,79,191,115,233,242,164,223,209,148,108,161,
    252,37,244,47,64,211,6,237,185,160,139,113,76,138,59,70,
    67,26,13,157,63,179,221,30,214,36,166,69,152,124,207,116,
    247,194,41,84,71,1,49,14,95,35,169,21,96,78,215,225,
    182,243,28,92,201,118,4,74,248,128,17,11,146,132,245,48,
    149,90,120,39,87,230,106,232,175,19,126,190,202,141,137,176,
    250,27,101,40,219,227,58,20,51,178,98,216,140,22,32,121,
    61,103,203,72,29,110,85,212,180,204,150,183,15,66,172,196,
    56,197,158,0,100,45,153,7,144,222,163,167,60,135,210,231,
    174,165,38,249,224,34,220,229,217,208,241,68,206,189,125,255,
    239,54,168,89,123,122,73,145,117,234,143,99,129,200,192,82,
    104,170,136,235,93,81,205,173,236,94,105,52,46,228,198,5,
    57,254,97,155,142,133,199,171,187,50,65,181,127,107,147,226,
    184,218,131,33,77,86,31,44,88,62,238,18,24,43,154,23,
    80,159,134,111,9,114,3,91,16,130,83,10,195,240,253,119,
    177,102,162,186,156,2,75,112,25,55,12,8,193,251,188,246,
    213,109,53,151,79,42,115,191,242,233,223,164,148,209,161,108,
    37,252,47,244,211,64,237,6,160,185,113,139,138,76,70,59,
    26,67,157,13,179,63,30,221,36,214,69,166,124,152,116,207,
    194,247,84,41,1,71,14,49,35,95,21,169,78,96,225,215,
    243,182,92,28,118,201,74,4,128,248,11,17,132,146,48,245,
    90,149,39,120,230,87,232,106,19,175,190,126,141,202,176,137,
    27,250,40,101,227,219,20,58,178,51,216,98,22,140,121,32,
    103,61,72,203,110,29,212,85,204,180,183,150,66,15,196,172,
    197,56,0,158,45,100,7,153,222,144,167,163,135,60,231,210,
    165,174,249,38,34,224,229,220,208,217,68,241,189,206,255,125,
    54,239,89,168,122,123,145,73,234,117,99,143,200,129,82,192,
    170,104,235,136,81,93,173,205,94,236,52,105,228,46,5,198,
    254,57,155,97,133,142,171,199,50,187,181,65,107,127,226,147,
    218,184,33,131,86,77,44,31,62,88,18,238,43,24,23,154,
    159,80,111,134,114,9,91,3,130,16,10,83,240,195,119,253,
];
pub const COMP128_T1: [u8; 256] = [
    19,11,80,114,43,1,69,94,39,18,127,117,97,3,85,43,
    27,124,70,83,47,71,63,10,47,89,79,4,14,59,11,5,
    35,107,103,68,21,86,36,91,85,126,32,50,109,94,120,6,
    53,79,28,45,99,95,41,34,88,68,93,55,110,125,105,20,
    90,80,76,96,23,60,89,64,121,56,14,74,101,8,19,78,
    76,66,104,46,111,50,32,3,39,0,58,25,92,22,18,51,
    57,65,119,116,22,109,7,86,59,93,62,110,78,99,77,67,
    12,113,87,98,102,5,88,33,38,56,23,8,75,45,13,75,
    95,63,28,49,123,120,20,112,44,30,15,98,106,2,103,29,
    82,107,42,124,24,30,41,16,108,100,117,40,73,40,7,114,
    82,115,36,112,12,102,100,84,92,48,72,97,9,54,55,74,
    113,123,17,26,53,58,4,9,69,122,21,118,42,60,27,73,
    118,125,34,15,65,115,84,64,62,81,70,1,24,111,121,83,
    104,81,49,127,48,105,31,10,6,91,87,37,16,54,116,126,
    31,38,13,0,72,106,77,61,26,67,46,29,96,37,61,52,
    101,17,44,108,71,52,66,57,33,51,25,90,2,119,122,35,
];
pub const COMP128_T2: [u8; 128] = [
    52,50,44,6,21,49,41,59,39,51,25,32,51,47,52,43,
    37,4,40,34,61,12,28,4,58,23,8,15,12,22,9,18,
    55,10,33,35,50,1,43,3,57,13,62,14,7,42,44,59,
    62,57,27,6,8,31,26,54,41,22,45,20,39,3,16,56,
    48,2,21,28,36,42,60,33,34,18,0,11,24,10,17,61,
    29,14,45,26,55,46,11,17,54,46,9,24,30,60,32,0,
    20,38,2,30,58,35,1,16,56,40,23,48,13,19,19,27,
    31,53,47,38,63,15,49,5,37,53,25,36,63,29,5,7,
];
pub const COMP128_T3: [u8; 64] = [
    1,5,29,6,25,1,18,23,17,19,0,9,24,25,6,31,
    28,20,24,30,4,27,3,13,15,16,14,18,4,3,8,9,
    20,0,12,26,21,8,28,2,29,2,15,7,11,22,14,10,
    17,21,12,30,26,27,16,31,11,7,13,23,10,5,22,19,
];
pub const COMP128_T4: [u8; 32] = [
    15,12,10,4,1,14,11,7,5,0,14,7,1,2,13,8,
    10,3,4,9,6,0,3,2,5,6,8,9,11,13,15,12,
];

fn comp128_compression(x: &mut [u8; 32]) {
    let tables: [&[u8]; 5] = [
        &COMP128_T0,
        &COMP128_T1,
        &COMP128_T2,
        &COMP128_T3,
        &COMP128_T4,
    ];
    for n in 0..5 {
        let m = 4 - n;
        let tbl = tables[n];
        for i in 0..(1usize << n) {
            for j in 0..(1usize << m) {
                let a = j + i * (2 << m);
                let b = a + (1 << m);
                let y = ((x[a] as usize) + ((x[b] as usize) << 1)) & ((32 << m) - 1);
                let z = (((x[a] as usize) << 1) + (x[b] as usize)) & ((32 << m) - 1);
                x[a] = tbl[y];
                x[b] = tbl[z];
            }
        }
    }
}

/// COMP128-1 A3/A8: Ki + RAND -> (SRES 4 bytes, Kc 8
/// bytes with low 10 bits zero, final 32 nibbles).
pub fn comp128(ki: &[u8; 16], rand: &[u8; 16]) -> ([u8; 4], [u8; 8], [u8; 32]) {
    let mut x = [0u8; 32];
    x[16..].copy_from_slice(rand);
    for _ in 0..7 {
        x[..16].copy_from_slice(ki);
        comp128_compression(&mut x);
        let mut bits = [0u8; 128];
        for i in 0..128 {
            if x[i >> 2] & (1 << (3 - (i & 3))) != 0 {
                bits[i] = 1;
            }
        }
        for b in x[16..].iter_mut() {
            *b = 0;
        }
        for i in 0..128 {
            x[(i >> 3) + 16] |= bits[(i * 17) & 127] << (7 - (i & 7));
        }
    }
    x[..16].copy_from_slice(ki);
    comp128_compression(&mut x);
    let mut sres = [0u8; 4];
    for i in (0..8).step_by(2) {
        sres[i >> 1] = (x[i] << 4) | x[i + 1];
    }
    let mut kc = [0u8; 8];
    for i in (0..12).step_by(2) {
        kc[i >> 1] = (x[i + 18] << 6) | (x[i + 19] << 2) | (x[i + 20] >> 2);
    }
    kc[6] = (x[30] << 6) | (x[31] << 2);
    kc[7] = 0;
    (sres, kc, x)
}

/// Two independent published vectors, reproduced
/// exactly: (SRES, Kc) for Ki=RAND=00112233...eeff,
/// and SRES for the second Ki/RAND pair.
pub fn comp128_test_vectors() -> (([u8; 4], [u8; 8]), [u8; 4]) {
    let ki: [u8; 16] = [
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee,
        0xff,
    ];
    let (sres, kc, _) = comp128(&ki, &ki);
    let ki2: [u8; 16] = [
        0x82, 0x99, 0xe4, 0x5d, 0x6e, 0x01, 0xc7, 0xd1, 0xc9, 0xae, 0xc2, 0xec, 0x91, 0x32, 0xe7,
        0x05,
    ];
    let rand2: [u8; 16] = [
        0x0c, 0xcc, 0xf0, 0x10, 0x86, 0x33, 0xb6, 0xdc, 0x9b, 0xd3, 0x09, 0x76, 0xc4, 0xd6, 0xa4,
        0x8c,
    ];
    let (sres2, _, _) = comp128(&ki2, &rand2);
    ((sres, kc), sres2)
}

pub fn comp128_generate(seed: u64) -> ([u8; 16], [u8; 16]) {
    let mut rng = Rng::new(seed ^ 0x434F_4D50_3132_384B);
    let mut ki = [0u8; 16];
    let mut rand = [0u8; 16];
    for b in ki.iter_mut() {
        *b = rng.next() as u8;
    }
    for b in rand.iter_mut() {
        *b = rng.next() as u8;
    }
    (ki, rand)
}

pub struct Comp128Demo {
    pub ki: [u8; 16],
    pub rand: [u8; 16],
    pub sres: [u8; 4],
    pub kc: [u8; 8],
    pub final_nibbles: [u8; 32],
}

pub fn comp128_demo(seed: u64) -> Comp128Demo {
    let (ki, rand) = comp128_generate(seed);
    let (sres, kc, final_nibbles) = comp128(&ki, &rand);
    Comp128Demo {
        ki,
        rand,
        sres,
        kc,
        final_nibbles,
    }
}

pub struct Comp128Stats {
    pub trials: usize,
    pub kc_low10_always_zero: bool,
    /// Mean output bits flipped (of 86 used bits:
    /// SRES 32 + Kc 54) per single RAND bit flip.
    pub diffusion_bits: f64,
    /// Mean SRES bit agreement under wrong Ki (chance
    /// 16 of 32).
    pub wrong_ki_sres_agree: f64,
    /// After one compression every byte is a nibble
    /// (<16): the narrow pipe, asserted.
    pub narrow_pipe_max: u8,
}

pub fn comp128_stats(seed: u64, trials: usize) -> Comp128Stats {
    let mut rng = Rng::new(seed ^ 0x5354_4154_434F_4D50);
    let mut zero_ok = true;
    let mut diff_total = 0usize;
    let mut agree_total = 0usize;
    for _ in 0..trials {
        let mut ki = [0u8; 16];
        let mut rand = [0u8; 16];
        for b in ki.iter_mut() {
            *b = rng.next() as u8;
        }
        for b in rand.iter_mut() {
            *b = rng.next() as u8;
        }
        let (sres, kc, _) = comp128(&ki, &rand);
        if kc[7] != 0 || kc[6] & 0x03 != 0 {
            zero_ok = false;
        }
        let mut rand2 = rand;
        let byte = (rng.next() % 16) as usize;
        let bit = (rng.next() % 8) as u32;
        rand2[byte] ^= 1 << bit;
        let (sres2, kc2, _) = comp128(&ki, &rand2);
        let mut d = 0usize;
        for i in 0..4 {
            d += (sres[i] ^ sres2[i]).count_ones() as usize;
        }
        for i in 0..8 {
            d += (kc[i] ^ kc2[i]).count_ones() as usize;
        }
        diff_total += d;
        let mut ki_wrong = ki;
        ki_wrong[0] ^= 0xff;
        let (sres_w, _, _) = comp128(&ki_wrong, &rand);
        let mut agree = 0usize;
        for i in 0..4 {
            agree += 8 - (sres[i] ^ sres_w[i]).count_ones() as usize;
        }
        agree_total += agree;
    }
    let (ki, rand) = comp128_generate(seed);
    let mut x = [0u8; 32];
    x[..16].copy_from_slice(&ki);
    x[16..].copy_from_slice(&rand);
    comp128_compression(&mut x);
    Comp128Stats {
        trials,
        kc_low10_always_zero: zero_ok,
        diffusion_bits: diff_total as f64 / trials as f64,
        wrong_ki_sres_agree: agree_total as f64 / trials as f64,
        narrow_pipe_max: *x.iter().max().unwrap(),
    }
}

// ------------------------------------------ COMP128 attacks (scoped)

pub struct Comp128Birthday {
    pub queries: usize,
    pub first_query: usize,
    pub collision_sres: [u8; 4],
    pub found: bool,
}

/// Chosen-RAND SRES birthday collision, scope stated:
/// Ki fixed (seeded, unknown to the "attacker" -- only
/// SRES answers are used), RAND = query counter. A
/// 32-bit response collides after about 2^16 queries;
/// this oracle access is what the Wagner-Goldberg
/// cloning attack abuses with structured RANDs to leak
/// Ki bytes (cited, not claimed). Chunked by query
/// range: returns SRES values for queries [lo, hi) so
/// the caller can aggregate; the full run below is
/// used by CLI/anchors.
pub fn comp128_sres_range(seed: u64, lo: usize, hi: usize) -> Vec<[u8; 4]> {
    let (ki, _) = comp128_generate(seed);
    (lo..hi)
        .map(|q| {
            let mut rand = [0u8; 16];
            rand[..8].copy_from_slice(&(q as u64).to_le_bytes());
            comp128(&ki, &rand).0
        })
        .collect()
}

pub fn comp128_birthday(seed: u64, max_queries: usize) -> Comp128Birthday {
    let (ki, _) = comp128_generate(seed);
    let mut seen: HashMap<[u8; 4], usize> = HashMap::new();
    for q in 1..=max_queries {
        let mut rand = [0u8; 16];
        rand[..8].copy_from_slice(&(q as u64).to_le_bytes());
        let sres = comp128(&ki, &rand).0;
        if let Some(&first) = seen.get(&sres) {
            return Comp128Birthday {
                queries: q,
                first_query: first,
                collision_sres: sres,
                found: true,
            };
        }
        seen.insert(sres, q);
    }
    Comp128Birthday {
        queries: max_queries,
        first_query: 0,
        collision_sres: [0; 4],
        found: false,
    }
}

pub struct Comp128KcEnum {
    pub candidates: usize,
    pub survivors: Vec<u64>,
    pub true_low: u64,
    pub exact: bool,
    pub unknown_bits: usize,
}

/// Kc enumeration component, scope stated: frame
/// number and 64 keystream bits known, top
/// (54-unknown_bits) bits of the 54-bit Kc given,
/// enumerate the remaining unknown_bits. At full
/// unknown_bits=54 this is the production search the
/// truncation enables -- 2^54, a factor 1,024 below
/// the nominal 2^64 (arithmetic, stated); the lab
/// runs it at reduced unknown_bits and measures the
/// mechanism exactly.
pub fn comp128_kc_enum_chunk(
    seed: u64,
    unknown_bits: usize,
    lo: u64,
    hi: u64,
) -> Comp128KcEnum {
    let (ki, rand) = comp128_generate(seed);
    let (_, kc, _) = comp128(&ki, &rand);
    let frame = 0x2a3u32;
    let (_, _, z) = a51_frame_keystream(&kc, frame);
    let kc_int = u64::from_be_bytes(kc);
    let true_low = (kc_int >> 10) & ((1u64 << unknown_bits) - 1);
    let base = kc_int & !(((1u64 << unknown_bits) - 1) << 10);
    let mut survivors = Vec::new();
    for cand in lo..hi {
        let cand_kc = (base | (cand << 10)).to_be_bytes();
        let mut a = A51::setup(&cand_kc, frame);
        let mut ok = true;
        for &zb in &z[..64] {
            if a.next_bit() != zb {
                ok = false;
                break;
            }
        }
        if ok {
            survivors.push(cand);
        }
    }
    Comp128KcEnum {
        candidates: (hi - lo) as usize,
        exact: survivors == vec![true_low],
        survivors,
        true_low,
        unknown_bits,
    }
}

// ------------------------------------------------- GSM weakening contrast

pub fn gsm_weakening_keyspace_rows() -> Vec<KeyspaceRow> {
    vec![
        KeyspaceRow {
            name: "A5/1 Kc nominal (64 bits)",
            total: fmt_int(1u128 << 64),
            log10: 64.0 * std::f64::consts::LOG10_2,
            note: "state 64 bits; fell to time-memory tradeoff, not brute force",
        },
        KeyspaceRow {
            name: "Kc as generated by COMP128-1/-2 (54 bits)",
            total: fmt_int(1u128 << 54),
            log10: 54.0 * std::f64::consts::LOG10_2,
            note: "10 low bits zero by construction; factor 1,024 weakening",
        },
        KeyspaceRow {
            name: "A5/2 clock controller R4 (17 bits, the hinge)",
            total: fmt_int(1u128 << 17),
            log10: 17.0 * std::f64::consts::LOG10_2,
            note: "schedule separable from keystream registers; BBK real-time break",
        },
        KeyspaceRow {
            name: "A5/2 total state (19+22+23+17 = 81 bits)",
            total: "2^81".into(),
            log10: 81.0 * std::f64::consts::LOG10_2,
            note: "more state than A5/1, far less security: structure, not size",
        },
        KeyspaceRow {
            name: "COMP128 Ki (128 bits) vs SRES oracle (32 bits)",
            total: "2^128 / 2^32".into(),
            log10: 128.0 * std::f64::consts::LOG10_2,
            note: "chosen-RAND collisions leak Ki (Wagner-Goldberg 1998)",
        },
    ]
}

pub struct GsmContrastRow {
    pub name: &'static str,
    pub nominal: &'static str,
    pub effective: &'static str,
    pub weakening: &'static str,
    pub attack: &'static str,
}

pub fn gsm_weakening_contrast_rows() -> Vec<GsmContrastRow> {
    vec![
        GsmContrastRow {
            name: "A5/1 (stronger GSM cipher)",
            nominal: "64-bit Kc",
            effective: "54 bits via COMP128 Kc",
            weakening: "key generation truncation (below)",
            attack: "time-memory tradeoff (BSW 2000, Nohl 2009); component here",
        },
        GsmContrastRow {
            name: "A5/2 (export variant)",
            nominal: "64-bit Kc, 81-bit state",
            effective: "2^17 clock hinge + quadratic system",
            weakening: "clocking moved to separable R4; forced bits; majority output",
            attack: "real-time ciphertext-only (BBK 2003); R4/R1 components exact here",
        },
        GsmContrastRow {
            name: "COMP128-1 (A3/A8 in SIM)",
            nominal: "128-bit Ki, 64-bit Kc",
            effective: "54-bit Kc; 32-bit SRES oracle",
            weakening: "10 Kc bits zero; narrow-pipe butterfly, poor diffusion",
            attack: "SIM cloning via chosen-RAND collisions (1998); birthday measured here",
        },
        GsmContrastRow {
            name: "COMP128-2 / -3 (successors, noted)",
            nominal: "128-bit Ki, 64-bit Kc",
            effective: "-2: still 54-bit Kc; -3: full 64",
            weakening: "-2 keeps the truncation, -3 removes it",
            attack: "stronger compression; not modelled here",
        },
    ]
}
