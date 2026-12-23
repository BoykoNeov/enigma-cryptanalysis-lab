//! The electronic transition: KL-51 / RACE and the
//! shift-register generation (v0.22.0).
//!
//! WHAT IS DOCUMENTED about the KL-51 itself: RACE
//! (Rapid Automatic Cryptographic Equipment) was an
//! off-line, fully electronic teleprinter cipher machine
//! developed by Standard Telefon og Kabelfabrik (STK) in
//! Norway; development started 1973, first deliveries
//! 1978, more than 5,000 sold. NATO's 1974 CEROFF tender
//! sought a KL-7 replacement; both RACE and Philips'
//! Aroflex were approved and made interoperable, the
//! Aroflex algorithm implemented in RACE as program 1
//! (EPSOM). The US bought it via NSA in the early 1980s
//! as TSEC/KL-51 to replace the KL-7; phased out from
//! 2006, still in some service in 2010. It used a
//! microprocessor (Norwegian MIPROC prototypes, Intel
//! 8080 in production) and may have been the first
//! machine with a software-based cipher algorithm. Keys
//! were loaded from keyboard or 8-level punched tape;
//! the key format and length are not public, and the
//! algorithm internals remain classified / proprietary.
//! (Crypto Museum RACE/KL-51 and Aroflex pages; Weierud
//! history via jproc.ca; Wikipedia KL-51, accessed
//! 2026-12-21.)
//!
//! WHAT IS MODELLED HERE, stated plainly: NOT the KL-51
//! algorithm. This module is a REPRESENTATIVE electronic
//! keystream generator of that generation -- three LFSRs
//! with a nonlinear combiner, in two clocking variants --
//! of the kind analysed in the open literature of the
//! era (Geffe generator 1973; alternating-step /
//! stop-and-go clocking, Beth-Piper 1984 / Guenther
//! 1987). It exists so the lab can measure what changed
//! when rotors became shift registers: astronomical
//! periods, key = initial register states, ITA2 XOR
//! encipherment exactly as Lorenz did it, and a wholly
//! new attack mathematics (Berlekamp-Massey linear
//! complexity, correlation attacks) replacing crib
//! menus and stepping statistics. No KL-51 internal is
//! claimed anywhere in this module.
//!
//! Generator (lab model, conventions stated):
//!   R1 selector, n=23, poly x^23+x^5+1
//!   R2 data,     n=17, poly x^17+x^3+1
//!   R3 data,     n=29, poly x^29+x^2+1
//! All three polynomials primitive (verified in core by
//! computing the order of x modulo the polynomial), so
//! each register alone cycles through all 2^n-1 states.
//! Output bit of a register = bit 0 of its state window;
//! feedback = XOR of tapped bits; state shifts right.
//! Key = the three initial states, 69 bits, none zero.
//!   Geffe mode: all registers clock every bit;
//!     z = x2 if x1=1 else x3.
//!   Alternating-step mode: R1 clocks every bit; if
//!     x1=1 clock R2, else clock R3; z = x2 XOR x3
//!     (outputs read before clocking).
//! Encipherment: keystream bits grouped 5 per ITA2
//! character, MSB first, XOR with plaintext code --
//! the Lorenz/Tunny convention, reused from lorenz.rs.
//!
//! Measured headlines (seed 1978, asserted in anchors):
//! Geffe period lcm(2^23-1, 2^17-1, 2^29-1) =
//! 590,291,235,291,367,866,367 (~5.9e20) yet linear
//! complexity only 1087 = 23*17 + 23*29 + 29, so
//! Berlekamp-Massey on 2,174 known keystream bits
//! (435 ITA2 characters of known plaintext) builds an
//! equivalent generator that predicts every future bit.
//! Geffe output agrees with x2 and with x3 each 75% of
//! the time (theory), so a divide-and-conquer
//! correlation search recovers R2's 17-bit state from a
//! few hundred keystream bits. Alternating-step
//! clocking destroys both: agreement ~50%, linear
//! complexity profile ~N/2 (no plateau), BM prediction
//! at chance. That pair of measurements is the
//! electronic generation's lesson, and why irregular
//! clocking and high linear complexity became design
//! requirements.

use crate::lorenz::{decode_ita2, encode_ita2, plain_score};
use crate::machine::{fmt_int, Rng};
use crate::origins::KeyspaceRow;

/// Register lengths and feedback tap exponents (excluding
/// the degree term; includes 0). Polynomials:
/// x^23+x^5+1, x^17+x^3+1, x^29+x^2+1 -- all primitive,
/// verified by `primitive_verified` in anchors/tests.
pub const REG_N: [usize; 3] = [23, 17, 29];
pub const REG_TAPS: [&[usize]; 3] = [&[5, 0], &[3, 0], &[2, 0]];
pub const KEY_BITS: usize = 69;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Mode {
    Geffe,
    AltStep,
}

impl Mode {
    pub fn parse(s: &str) -> Mode {
        match s {
            "altstep" | "alt" | "alternating" => Mode::AltStep,
            _ => Mode::Geffe,
        }
    }
    pub fn name(&self) -> &'static str {
        match self {
            Mode::Geffe => "geffe",
            Mode::AltStep => "altstep",
        }
    }
    pub fn label(&self) -> &'static str {
        match self {
            Mode::Geffe => "Geffe combiner, regular clocking",
            Mode::AltStep => "alternating-step clocking, XOR output",
        }
    }
}

// ------------------------------------------------------------ LFSR core

#[derive(Clone, Copy, Debug)]
pub struct Lfsr {
    pub n: usize,
    pub cmask: u32,
    pub state: u32,
}

impl Lfsr {
    pub fn new(reg: usize, state: u32) -> Lfsr {
        let cmask = REG_TAPS[reg].iter().fold(0u32, |m, &t| m | (1 << t));
        Lfsr {
            n: REG_N[reg],
            cmask,
            state: state & ((1u32 << REG_N[reg]) - 1),
        }
    }
    pub fn out(&self) -> u8 {
        (self.state & 1) as u8
    }
    /// Output current bit, then advance.
    pub fn step(&mut self) -> u8 {
        let o = self.out();
        let fb = (self.state & self.cmask).count_ones() & 1;
        self.state = (self.state >> 1) | (fb << (self.n - 1));
        o
    }
}

/// Order of x modulo the register polynomial over GF(2),
/// by factoring 2^n-1 (trial division; n <= 29 here).
/// Primitive iff the order equals 2^n-1.
pub fn poly_order(reg: usize) -> u64 {
    poly_order_deg(REG_N[reg], REG_TAPS[reg])
}

/// Order of x modulo x^n + sum of x^e for e in `exps`
/// (exponents below n, including 0), over GF(2).
/// Primitive iff the order equals 2^n-1. Used by the
/// mass-market module (A5/1, E0) as well as here.
pub fn poly_order_deg(n: usize, exps: &[usize]) -> u64 {
    let poly: u64 = (1u64 << n)
        | exps.iter().fold(0u64, |m, &t| m | (1u64 << t));
    fn mulmod(a: u64, b: u64, poly: u64, n: usize) -> u64 {
        let mut r: u128 = 0;
        let mut bb = b;
        let mut aa = a as u128;
        while bb > 0 {
            if bb & 1 == 1 {
                r ^= aa;
            }
            aa <<= 1;
            bb >>= 1;
        }
        let p = poly as u128;
        while r >> n > 0 {
            let shift = (127 - r.leading_zeros() as usize) - n;
            r ^= p << shift;
        }
        r as u64
    }
    let powmod = |mut e: u64| -> u64 {
        let mut r = 1u64;
        let mut base = 2u64;
        while e > 0 {
            if e & 1 == 1 {
                r = mulmod(r, base, poly, n);
            }
            base = mulmod(base, base, poly, n);
            e >>= 1;
        }
        r
    };
    let big_n: u64 = (1u64 << n) - 1;
    let mut m = big_n;
    let mut factors: Vec<u64> = Vec::new();
    let mut d = 2u64;
    while d * d <= m {
        if m % d == 0 {
            factors.push(d);
            while m % d == 0 {
                m /= d;
            }
        }
        d += if d == 2 { 1 } else { 2 };
    }
    if m > 1 {
        factors.push(m);
    }
    let mut ord = big_n;
    for q in factors {
        while ord % q == 0 && powmod(ord / q) == 1 {
            ord /= q;
        }
    }
    ord
}

pub fn primitive_verified(reg: usize) -> bool {
    poly_order(reg) == (1u64 << REG_N[reg]) - 1
}

/// Exact Geffe-mode period: lcm of the three register
/// periods (pairwise coprime here, computed not assumed).
pub fn geffe_period() -> u128 {
    fn gcd(a: u128, b: u128) -> u128 {
        if b == 0 {
            a
        } else {
            gcd(b, a % b)
        }
    }
    let mut l: u128 = 1;
    for &n in &REG_N {
        let p = (1u128 << n) - 1;
        l = l / gcd(l, p) * p;
    }
    l
}

// ------------------------------------------------------------ key + demo

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Key {
    pub states: [u32; 3],
}

pub fn generate_key(seed: u64) -> Key {
    let mut rng = Rng::new(seed ^ 0x4B4C_3531_5241_4345);
    let mut states = [0u32; 3];
    for i in 0..3 {
        let mask = (1u32 << REG_N[i]) - 1;
        let mut s = (rng.next() as u32) & mask;
        if s == 0 {
            s = 1;
        }
        states[i] = s;
    }
    Key { states }
}

pub struct Generator {
    pub mode: Mode,
    pub regs: [Lfsr; 3],
}

impl Generator {
    pub fn new(mode: Mode, key: &Key) -> Generator {
        Generator {
            mode,
            regs: [
                Lfsr::new(0, key.states[0]),
                Lfsr::new(1, key.states[1]),
                Lfsr::new(2, key.states[2]),
            ],
        }
    }
    /// One keystream bit; also returns register outputs.
    pub fn next_bit(&mut self) -> (u8, [u8; 3]) {
        let x = [self.regs[0].out(), self.regs[1].out(), self.regs[2].out()];
        let z = match self.mode {
            Mode::Geffe => {
                if x[0] == 1 {
                    x[1]
                } else {
                    x[2]
                }
            }
            Mode::AltStep => x[1] ^ x[2],
        };
        match self.mode {
            Mode::Geffe => {
                for r in &mut self.regs {
                    r.step();
                }
            }
            Mode::AltStep => {
                self.regs[0].step();
                if x[0] == 1 {
                    self.regs[1].step();
                } else {
                    self.regs[2].step();
                }
            }
        }
        (z, x)
    }
    pub fn bits(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| self.next_bit().0).collect()
    }
}

pub fn keystream(mode: Mode, key: &Key, nbits: usize) -> Vec<u8> {
    Generator::new(mode, key).bits(nbits)
}

/// Lab-composed English teleprinter corpus (disclosed;
/// no historical message claimed).
pub const CORPUS: &str = "THE ELECTRONIC MACHINE REPLACES ROTORS WITH SHIFT REGISTERS AND LOGIC GATES \
THE KEY IS LOADED FROM PAPER TAPE AND THE MESSAGE IS ENCIPHERED OFF LINE BEFORE TRANSMISSION \
OPERATORS MUST PROTECT THE KEY TAPE AND DESTROY IT AFTER USE ACCORDING TO THE CURRENT INSTRUCTIONS \
THE EXERCISE WILL BEGIN AT FIRST LIGHT AND ALL STATIONS WILL REPORT READINESS BY TELEPRINTER \
SUPPLY COLUMNS MOVE NORTH DURING THE NIGHT AND ARRIVE BEFORE THE BRIDGE IS CLOSED TO TRAFFIC \
WEATHER REPORTS INDICATE LOW CLOUD AND RAIN OVER THE COASTAL AREA FOR THE NEXT TWO DAYS \
THE COMMITTEE AGREED THAT THE NEW EQUIPMENT SHOULD BE ISSUED TO ALL HEADQUARTERS THIS YEAR \
TRAINING COURSES FOR OPERATORS AND TECHNICIANS WILL BE HELD AT THE SIGNAL SCHOOL IN SPRING \
PLEASE CONFIRM RECEIPT OF THIS MESSAGE AND REPORT ANY FAULTS IN THE EQUIPMENT WITHOUT DELAY \
THE HARBOUR MASTER REPORTS THAT THE CHANNEL IS CLEAR AND THE CONVOY MAY SAIL AT DUSK ";

pub struct Demo {
    pub mode: Mode,
    pub key: Key,
    pub plain: Vec<u8>,  // ITA2 codes
    pub cipher: Vec<u8>, // ITA2 codes
    pub keystream: Vec<u8>,
    pub trace: Vec<([u8; 3], u8, [u32; 3])>, // first steps: x, z, states before
}

fn plain_codes(seed: u64, len: usize) -> Vec<u8> {
    let all = encode_ita2(CORPUS);
    let off = crate::machine::seed_offset(seed, 37, 0, all.len());
    (0..len).map(|i| all[(off + i) % all.len()]).collect()
}

fn run_codes(mode: Mode, key: &Key, codes: &[u8]) -> (Vec<u8>, Vec<u8>, Vec<([u8; 3], u8, [u32; 3])>) {
    let mut g = Generator::new(mode, key);
    let mut out = Vec::with_capacity(codes.len());
    let mut ks = Vec::with_capacity(codes.len() * 5);
    let mut trace = Vec::new();
    for &c in codes {
        let mut k = 0u8;
        for j in 0..5 {
            let before = [g.regs[0].state, g.regs[1].state, g.regs[2].state];
            let (z, x) = g.next_bit();
            if trace.len() < 64 {
                trace.push((x, z, before));
            }
            ks.push(z);
            k |= z << (4 - j);
        }
        out.push(c ^ k);
    }
    (out, ks, trace)
}

pub fn demo(seed: u64, mode: Mode, len: usize) -> Demo {
    let key = generate_key(seed);
    let plain = plain_codes(seed, len);
    let (cipher, keystream, trace) = run_codes(mode, &key, &plain);
    Demo {
        mode,
        key,
        plain,
        cipher,
        keystream,
        trace,
    }
}

pub fn encipher_text(seed: u64, mode: Mode, text: &str) -> Demo {
    let key = generate_key(seed);
    let plain = encode_ita2(text);
    let (cipher, keystream, trace) = run_codes(mode, &key, &plain);
    Demo {
        mode,
        key,
        plain,
        cipher,
        keystream,
        trace,
    }
}

pub fn decipher(mode: Mode, key: &Key, cipher: &[u8]) -> Vec<u8> {
    run_codes(mode, key, cipher).0
}

pub fn codes_text(codes: &[u8]) -> String {
    decode_ita2(codes)
}

pub fn bits_string(bits: &[u8]) -> String {
    bits.iter().map(|b| if *b == 1 { '1' } else { '0' }).collect()
}

pub fn match_pct(a: &[u8], b: &[u8]) -> f64 {
    if a.is_empty() {
        return 0.0;
    }
    100.0 * a.iter().zip(b.iter()).filter(|(x, y)| x == y).count() as f64 / a.len() as f64
}

// ------------------------------------------------------------ statistics

pub struct BiasStats {
    pub nbits: usize,
    pub agree: [f64; 3], // P(z == xi)
    pub weight: f64,
    pub delta_agree: f64, // P(z_t == z_{t+1})
}

pub fn bias_stats(seed: u64, mode: Mode, nbits: usize) -> BiasStats {
    let key = generate_key(seed);
    let mut g = Generator::new(mode, &key);
    let mut agree = [0usize; 3];
    let mut weight = 0usize;
    let mut delta = 0usize;
    let mut prev: Option<u8> = None;
    for _ in 0..nbits {
        let (z, x) = g.next_bit();
        for i in 0..3 {
            if z == x[i] {
                agree[i] += 1;
            }
        }
        weight += z as usize;
        if let Some(p) = prev {
            if p == z {
                delta += 1;
            }
        }
        prev = Some(z);
    }
    BiasStats {
        nbits,
        agree: [
            agree[0] as f64 / nbits as f64,
            agree[1] as f64 / nbits as f64,
            agree[2] as f64 / nbits as f64,
        ],
        weight: weight as f64 / nbits as f64,
        delta_agree: delta as f64 / (nbits - 1) as f64,
    }
}

// ------------------------------------------------- Berlekamp-Massey

/// Berlekamp-Massey over GF(2). Returns (linear complexity
/// L, connection polynomial coefficients c[0..=L] with
/// c[0]=1 and s[n] = XOR_{i=1..=L} c[i] * s[n-i]).
pub fn berlekamp_massey(s: &[u8]) -> (usize, Vec<u8>) {
    let mut c = vec![0u8; s.len() + 1];
    let mut b = vec![0u8; s.len() + 1];
    c[0] = 1;
    b[0] = 1;
    let mut l = 0usize;
    let mut m = 1usize;
    for n in 0..s.len() {
        let mut d = s[n];
        for i in 1..=l {
            d ^= c[i] & s[n - i];
        }
        if d == 1 {
            let t = c.clone();
            for i in 0..=(s.len() - m) {
                if b[i] == 1 {
                    c[i + m] ^= 1;
                }
            }
            if 2 * l <= n {
                l = n + 1 - l;
                b = t;
                m = 1;
            } else {
                m += 1;
            }
        } else {
            m += 1;
        }
    }
    c.truncate(l + 1);
    (l, c)
}

/// Linear-complexity profile: L after each checkpoint
/// number of bits (single BM pass, checkpoints ascending).
pub fn lc_profile(s: &[u8], checkpoints: &[usize]) -> Vec<(usize, usize)> {
    let mut c = vec![0u8; s.len() + 1];
    let mut b = vec![0u8; s.len() + 1];
    c[0] = 1;
    b[0] = 1;
    let mut l = 0usize;
    let mut m = 1usize;
    let mut out = Vec::new();
    let mut next_cp = 0usize;
    for n in 0..s.len() {
        let mut d = s[n];
        for i in 1..=l {
            d ^= c[i] & s[n - i];
        }
        if d == 1 {
            let t = c.clone();
            for i in 0..=(s.len() - m) {
                if b[i] == 1 {
                    c[i + m] ^= 1;
                }
            }
            if 2 * l <= n {
                l = n + 1 - l;
                b = t;
                m = 1;
            } else {
                m += 1;
            }
        } else {
            m += 1;
        }
        while next_cp < checkpoints.len() && checkpoints[next_cp] == n + 1 {
            out.push((n + 1, l));
            next_cp += 1;
        }
    }
    out
}

/// Predict the next `count` bits from a BM polynomial and
/// the last L observed bits.
pub fn bm_predict(poly: &[u8], history: &[u8], count: usize) -> Vec<u8> {
    let l = poly.len() - 1;
    let mut s: Vec<u8> = history[history.len() - l..].to_vec();
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        let n = s.len();
        let mut bit = 0u8;
        for i in 1..=l {
            bit ^= poly[i] & s[n - i];
        }
        s.push(bit);
        out.push(bit);
    }
    out
}

pub struct BmAttack {
    pub train_bits: usize,
    pub lc: usize,
    pub predict_bits: usize,
    pub predict_match_pct: f64,
}

/// Known-plaintext BM attack: train on `train_bits` of
/// keystream, predict the next `predict_bits`.
pub fn bm_attack(seed: u64, mode: Mode, train_bits: usize, predict_bits: usize) -> BmAttack {
    let key = generate_key(seed);
    let ks = keystream(mode, &key, train_bits + predict_bits);
    let (lc, poly) = berlekamp_massey(&ks[..train_bits]);
    let pred = bm_predict(&poly, &ks[..train_bits], predict_bits);
    BmAttack {
        train_bits,
        lc,
        predict_bits,
        predict_match_pct: match_pct(&pred, &ks[train_bits..]),
    }
}

// ------------------------------------------------- correlation attack

/// Bit-sliced exhaustive correlation search over R2
/// initial states in [lo, hi): score = agreements between
/// the candidate R2 sequence and the observed keystream
/// (first z.len() bits). 64 candidates per u64 lane word.
/// Returns (best_state, best_matches, candidates).
pub fn correlation_chunk(z: &[u8], lo: u32, hi: u32) -> (u32, usize, usize) {
    let n = REG_N[1];
    let tap_planes: Vec<usize> = REG_TAPS[1].to_vec();
    let mut best_state = lo;
    let mut best_matches = 0usize;
    let mut group = lo;
    while group < hi {
        let lanes = ((hi - group) as usize).min(64);
        // planes[i] bit l = bit i of candidate (group + l) state
        let mut planes = [0u64; 17];
        for l in 0..lanes {
            let st = group + l as u32;
            for i in 0..n {
                if (st >> i) & 1 == 1 {
                    planes[i] |= 1u64 << l;
                }
            }
        }
        let lane_mask: u64 = if lanes == 64 { u64::MAX } else { (1u64 << lanes) - 1 };
        // binary counters per lane, 13 planes (<= 4096 bits)
        let mut counters = [0u64; 13];
        for &zb in z {
            let out = planes[0];
            let match_plane = !(out ^ if zb == 1 { u64::MAX } else { 0 }) & lane_mask;
            let mut carry = match_plane;
            for c in counters.iter_mut() {
                let next_carry = *c & carry;
                *c ^= carry;
                carry = next_carry;
                if carry == 0 {
                    break;
                }
            }
            let mut fb = 0u64;
            for &t in &tap_planes {
                fb ^= planes[t];
            }
            for i in 0..n - 1 {
                planes[i] = planes[i + 1];
            }
            planes[n - 1] = fb;
        }
        for l in 0..lanes {
            let mut count = 0usize;
            for (i, c) in counters.iter().enumerate() {
                if (c >> l) & 1 == 1 {
                    count |= 1 << i;
                }
            }
            if count > best_matches {
                best_matches = count;
                best_state = group + l as u32;
            }
        }
        group += lanes as u32;
    }
    (best_state, best_matches, (hi - lo) as usize)
}

pub struct CorrelationAttack {
    pub nbits: usize,
    pub candidates: usize,
    pub found_state: u32,
    pub true_state: u32,
    pub exact: bool,
    pub agreement: f64,
    pub wrong_agreement: f64,
}

pub fn correlation_attack(seed: u64, nbits: usize) -> CorrelationAttack {
    let key = generate_key(seed);
    let z = keystream(Mode::Geffe, &key, nbits);
    let total = (1u32 << REG_N[1]) - 1;
    let (found, matches, candidates) = correlation_chunk(&z, 1, total + 1);
    // Wrong-key control: agreement of a fixed wrong state.
    let mut wrong = Lfsr::new(1, key.states[1] ^ 0x15555);
    if wrong.state == 0 {
        wrong.state = 1;
    }
    let wrong_matches = (0..nbits).filter(|&i| wrong.step() == z[i]).count();
    CorrelationAttack {
        nbits,
        candidates,
        found_state: found,
        true_state: key.states[1],
        exact: found == key.states[1],
        agreement: matches as f64 / nbits as f64,
        wrong_agreement: wrong_matches as f64 / nbits as f64,
    }
}

/// One (length, trial) cell of the success curve, for
/// chunked UI use. Returns exact recovery.
pub fn correlation_trial(seed: u64, trial: u64, nbits: usize) -> bool {
    correlation_attack(seed.wrapping_add(trial.wrapping_mul(0x9E3779B9)), nbits).exact
}

pub fn correlation_curve(seed: u64, trials: usize) -> Vec<(usize, usize, usize)> {
    [70usize, 100, 140, 200, 300]
        .iter()
        .map(|&nbits| {
            let ok = (0..trials)
                .filter(|&t| correlation_trial(seed, t as u64, nbits))
                .count();
            (nbits, ok, trials)
        })
        .collect()
}

// ------------------------------------------------- depth / wrong key

pub struct DepthStats {
    pub zero_frac: f64, // P(c1 == c2) same key, different plaintexts
    pub wrong_key_score: f64,
    pub true_score: f64,
}

pub fn depth_stats(seed: u64, mode: Mode) -> DepthStats {
    let d = demo(seed, mode, 2000);
    let key = d.key;
    let plain2 = plain_codes(seed.wrapping_add(777), 2000);
    let (cipher2, _, _) = run_codes(mode, &key, &plain2);
    let zero = d
        .cipher
        .iter()
        .zip(cipher2.iter())
        .filter(|(a, b)| a == b)
        .count();
    let wrong_key = generate_key(seed.wrapping_add(9));
    let wrong_plain = decipher(mode, &wrong_key, &d.cipher);
    DepthStats {
        zero_frac: zero as f64 / d.cipher.len() as f64,
        wrong_key_score: plain_score(&wrong_plain),
        true_score: plain_score(&d.plain),
    }
}

// ------------------------------------------------- keyspace / contrast

pub fn keyspace_rows() -> Vec<KeyspaceRow> {
    let states: u128 = (0..3).map(|i| (1u128 << REG_N[i]) - 1).product();
    vec![
        KeyspaceRow {
            name: "initial states (23+17+29 bits, none zero)",
            total: fmt_int(states),
            log10: (states as f64).log10(),
            note: "the whole key in this representative model; polynomials fixed and public",
        },
        KeyspaceRow {
            name: "Geffe period (lcm of register periods)",
            total: fmt_int(geffe_period()),
            log10: (geffe_period() as f64).log10(),
            note: "period is not security: linear complexity is only 1087",
        },
        KeyspaceRow {
            name: "KL-7 nominal keyspace (v0.17, for scale)",
            total: "orders 19,958,400 x rings/starts".into(),
            log10: 18.19,
            note: "rotor machine the KL-51 generation replaced",
        },
    ]
}

pub struct ContrastRow {
    pub name: &'static str,
    pub period: String,
    pub keyspace_log10: f64,
    pub attack: &'static str,
}

pub fn contrast_rows() -> Vec<ContrastRow> {
    vec![
        ContrastRow {
            name: "Lorenz SZ40/42 (1941, teleprinter XOR)",
            period: "1.603e19 keystream".into(),
            keyspace_log10: 0.0,
            attack: "Tutte delta bias 0.537; wheel-breaking from keystream",
        },
        ContrastRow {
            name: "KL-7 ADONIS (1952, last US rotor generation)",
            period: "survey min 5,832, no 338 collapse".into(),
            keyspace_log10: 18.19,
            attack: "component crib exact; annealing 3.8% at 600 chars",
        },
        ContrastRow {
            name: "Electronic representative, Geffe mode (lab model)",
            period: format!("{} (lcm, exact)", fmt_int(geffe_period())),
            keyspace_log10: (KEY_BITS as f64) * std::f64::consts::LOG10_2,
            attack: "BM: 2,174 known bits predict all future; correlation recovers R2 from ~200 bits",
        },
        ContrastRow {
            name: "Electronic representative, alternating-step (lab model)",
            period: "irregular clocking, no short cycle measured".into(),
            keyspace_log10: (KEY_BITS as f64) * std::f64::consts::LOG10_2,
            attack: "bias ~50%, LC profile ~N/2; BM prediction at chance",
        },
    ]
}
