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
//! Documented weakenings around it, stated as history
//! not modelled as separate machines: the COMP128 key
//! generation in many SIMs effectively reduced Kc to
//! 54 bits (10 bits zero; BGW), and A5/2, the export
//! variant with a fourth register controlling the
//! clocking of the other three, was deliberately weaker
//! and fell to real-time ciphertext-only attack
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
