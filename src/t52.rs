//! Siemens & Halske Geheimschreiber T52 + the Swedish break.
//!
//! Variant scope (stated precisely; relay details vary by variant and
//! source, so this module models only what can be stated cleanly):
//!
//! * **T52a/b (modelled faithfully as documented):** ten cam wheels
//!   A,B,C,D,E,F,G,H,J,K of sizes 73,71,69,67,65,64,61,59,53,47, all
//!   stepping one position per character. A plugboard assigns the ten
//!   wheel outputs to ten relay signals: five XOR ("subtractor")
//!   signals I..V, one per ITA2 impulse, and five swap-control signals
//!   1,3,5,7,9. Encipherment: `Y = P xor X`, then five conditional
//!   impulse swaps in relay order -- signal 1 swaps impulses 1<->5,
//!   3 swaps 4<->5, 5 swaps 3<->4, 7 swaps 2<->3, 9 swaps 1<->2
//!   (impulse 1 = most significant bit, as in `lorenz.rs`). Decipherment
//!   runs the swaps in reverse order, then XORs X again (the machine's
//!   encipher/decipher switch); the cipher is *not* self-reciprocal in
//!   one direction, unlike Lorenz. Cam patterns were fixed at
//!   manufacture (not resettable); here they are seeded reconstructions,
//!   exactly floor(size/2) active pins, shuffled. No historical cam
//!   pattern is reproduced. Wheel labelling A=73..K=47 follows one
//!   published convention; sources differ on the letter assignment.
//! * **T52c (labelled approximation):** each of the ten signals is the
//!   XOR of four wheel outputs (the "XOR matrix"), regular stepping,
//!   same swap/XOR relay stage. The historical switch arrangement and
//!   the "pentagon" parity structure are *not* modelled.
//! * **T52d/e: omitted.** Their irregular (stop-and-go) stepping logic
//!   is documented only in simplified/conflicting forms in the sources
//!   available here; modelling it would mean inventing relay wiring.
//!   See docs/MODEL.md.
//!
//! Procedure (T52a/b): five wheels were set from a daily key (QEK),
//! five were chosen by the operator per message (QEP) and communicated
//! to the other end; operators frequently reused the same QEP, putting
//! messages in depth -- the error Arne Beurling exploited in spring
//! 1940 on the Norway-Germany cables through Sweden. His exact method
//! was never published ("a magician does not reveal his secrets"); the
//! attack here is a labelled modern reconstruction: known-plaintext
//! pattern recovery by periodicity-constrained optimisation, then
//! QEP-offset search on a fresh message by plaintext scoring.

use crate::lorenz::{
    decode_ita2, demo_settings, encode_ita2, german_plain, lorenz_keystream, plain_score,
    LorenzModel,
};
use crate::machine::Rng;

pub const WHEEL_SIZES: [usize; 10] = [73, 71, 69, 67, 65, 64, 61, 59, 53, 47];
pub const WHEEL_NAMES: [&str; 10] = ["A", "B", "C", "D", "E", "F", "G", "H", "J", "K"];
/// Conditional swaps in relay order, as impulse pairs (1-based impulses):
/// signals 1,3,5,7,9 swap (1,5), (4,5), (3,4), (2,3), (1,2).
pub const SWAP_IMPULSES: [(usize, usize); 5] = [(1, 5), (4, 5), (3, 4), (2, 3), (1, 2)];
/// Same swaps as bit positions (impulse 1 = bit 4).
const SWAP_BITS: [(usize, usize); 5] = [(4, 0), (1, 0), (2, 1), (3, 2), (4, 3)];

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum T52Variant {
    /// T52a/b: plugboard assignment, regular stepping.
    Ab,
    /// T52c approximation: XOR-of-four matrix, regular stepping.
    C,
}

impl T52Variant {
    pub fn parse(s: &str) -> T52Variant {
        match s.to_ascii_lowercase().as_str() {
            "c" | "t52c" => T52Variant::C,
            _ => T52Variant::Ab,
        }
    }
    pub fn name(&self) -> &'static str {
        match self {
            T52Variant::Ab => "T52a/b",
            T52Variant::C => "T52c (approx)",
        }
    }
}

#[derive(Clone, Debug)]
pub struct T52Machine {
    pub variant: T52Variant,
    /// Cam patterns per wheel (fixed at manufacture historically).
    pub pins: Vec<Vec<u8>>,
    /// T52a/b plugboard: signal role -> wheel. Roles 0..4 = XOR signals
    /// I..V (impulses 1..5), roles 5..9 = swap signals 1,3,5,7,9.
    pub assign: [usize; 10],
    /// T52c approximation matrix: signal role -> wheels XORed together.
    pub matrix: Vec<Vec<usize>>,
    /// Wheels set from the daily key (QEK); the rest are operator QEP.
    pub qek: [bool; 10],
}

fn half_active_wheel(rng: &mut Rng, size: usize) -> Vec<u8> {
    let mut w = vec![0u8; size];
    for v in w.iter_mut().take(size / 2) {
        *v = 1;
    }
    rng.shuffle(&mut w);
    w
}

/// Seeded machine: cam patterns, plugboard assignment, QEK subset and
/// (for T52c) XOR matrix all derived from the seed. Stated model, not a
/// historical machine.
pub fn generate_machine(seed: u64, variant: T52Variant) -> T52Machine {
    let mut rng = Rng::new(seed ^ 0x5435_3200_0000_0001);
    let pins: Vec<Vec<u8>> = WHEEL_SIZES
        .iter()
        .map(|&s| half_active_wheel(&mut rng, s))
        .collect();
    let mut assign: [usize; 10] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9];
    rng.shuffle(&mut assign);
    let mut matrix: Vec<Vec<usize>> = Vec::new();
    for _ in 0..10 {
        let mut wheels: Vec<usize> = (0..10).collect();
        rng.shuffle(&mut wheels);
        let mut four: Vec<usize> = wheels[..4].to_vec();
        four.sort_unstable();
        matrix.push(four);
    }
    let mut order: Vec<usize> = (0..10).collect();
    rng.shuffle(&mut order);
    let mut qek = [false; 10];
    for &w in &order[..5] {
        qek[w] = true;
    }
    T52Machine {
        variant,
        pins,
        assign,
        matrix,
        qek,
    }
}

pub fn demo_starts(seed: u64) -> [usize; 10] {
    let mut rng = Rng::new(seed ^ 0x5435_3200_0000_0002);
    let mut starts = [0usize; 10];
    for w in 0..10 {
        starts[w] = rng.below(WHEEL_SIZES[w]);
    }
    starts
}

/// Wheel-cycle period: sizes are pairwise coprime, so the LCM is the
/// product (regular stepping, T52a/b/c as modelled).
pub fn period() -> u128 {
    WHEEL_SIZES.iter().map(|&s| s as u128).product()
}

impl T52Machine {
    /// The ten relay signals at character t (roles 0..4 XOR, 5..9 swap).
    pub fn signals_at(&self, starts: &[usize; 10], t: usize) -> [u8; 10] {
        let mut wheel_bit = [0u8; 10];
        for w in 0..10 {
            wheel_bit[w] = self.pins[w][(starts[w] + t) % WHEEL_SIZES[w]];
        }
        let mut sig = [0u8; 10];
        match self.variant {
            T52Variant::Ab => {
                for r in 0..10 {
                    sig[r] = wheel_bit[self.assign[r]];
                }
            }
            T52Variant::C => {
                for r in 0..10 {
                    sig[r] = self.matrix[r].iter().fold(0u8, |a, &w| a ^ wheel_bit[w]);
                }
            }
        }
        sig
    }

    pub fn encipher(&self, starts: &[usize; 10], plain: &[u8]) -> Vec<u8> {
        plain
            .iter()
            .enumerate()
            .map(|(t, &p)| encipher_char(p, &self.signals_at(starts, t)))
            .collect()
    }

    pub fn decipher(&self, starts: &[usize; 10], cipher: &[u8]) -> Vec<u8> {
        cipher
            .iter()
            .enumerate()
            .map(|(t, &c)| decipher_char(c, &self.signals_at(starts, t)))
            .collect()
    }
}

/// XOR mask X from signals 0..4 (impulse 1 = bit 4).
pub fn xor_mask(sig: &[u8; 10]) -> u8 {
    (0..5).fold(0u8, |a, i| a | (sig[i] << (4 - i)))
}

/// Swap-control word S from signals 5..9 (bit k = signal k).
pub fn swap_word(sig: &[u8; 10]) -> u8 {
    (0..5).fold(0u8, |a, k| a | (sig[5 + k] << k))
}

fn apply_swaps(mut v: u8, s: u8, reverse: bool) -> u8 {
    let order: [usize; 5] = if reverse {
        [4, 3, 2, 1, 0]
    } else {
        [0, 1, 2, 3, 4]
    };
    for k in order {
        if (s >> k) & 1 == 1 {
            let (i, j) = SWAP_BITS[k];
            let bi = (v >> i) & 1;
            let bj = (v >> j) & 1;
            v = (v & !(1 << i) & !(1 << j)) | (bj << i) | (bi << j);
        }
    }
    v
}

/// The relay permutation pi_S for a swap word (32 words, 30 distinct
/// permutations -- two collisions, asserted in tests).
pub fn permute(v: u8, s: u8) -> u8 {
    apply_swaps(v & 31, s, false)
}
pub fn permute_inv(v: u8, s: u8) -> u8 {
    apply_swaps(v & 31, s, true)
}

pub fn distinct_permutations() -> usize {
    let mut seen: Vec<[u8; 32]> = Vec::new();
    for s in 0..32u8 {
        let table: [u8; 32] = std::array::from_fn(|v| permute(v as u8, s));
        if !seen.contains(&table) {
            seen.push(table);
        }
    }
    seen.len()
}

pub fn encipher_char(p: u8, sig: &[u8; 10]) -> u8 {
    permute((p & 31) ^ xor_mask(sig), swap_word(sig))
}
pub fn decipher_char(c: u8, sig: &[u8; 10]) -> u8 {
    permute_inv(c, swap_word(sig)) ^ xor_mask(sig)
}

/// Per-character relay trace for the UI: wheel positions, signals, the
/// intermediate Y = P xor X, and where each input impulse ends up.
#[derive(Clone, Debug)]
pub struct T52Trace {
    pub positions: [usize; 10],
    pub sig: [u8; 10],
    pub plain: u8,
    pub xored: u8,
    pub cipher: u8,
    /// impulse_map[i] = output impulse (1..5) that input impulse i+1
    /// of Y is routed to by the swap relays.
    pub impulse_map: [usize; 5],
}

pub fn trace_char(m: &T52Machine, starts: &[usize; 10], t: usize, p: u8) -> T52Trace {
    let sig = m.signals_at(starts, t);
    let s = swap_word(&sig);
    let xored = (p & 31) ^ xor_mask(&sig);
    let mut impulse_map = [0usize; 5];
    for i in 0..5 {
        // Track a single set bit at impulse i+1 (bit 4-i) through pi_S.
        let out = permute(1 << (4 - i), s);
        let bit = (0..5).find(|&b| (out >> b) & 1 == 1).unwrap();
        impulse_map[i] = 5 - bit;
    }
    T52Trace {
        positions: std::array::from_fn(|w| (starts[w] + t) % WHEEL_SIZES[w]),
        sig,
        plain: p & 31,
        xored,
        cipher: permute(xored, s),
        impulse_map,
    }
}

// ------------------------------------------------------------------ demos

#[derive(Clone, Debug)]
pub struct T52Demo {
    pub machine: T52Machine,
    pub starts: [usize; 10],
    pub plain: Vec<u8>,
    pub cipher: Vec<u8>,
}

pub fn t52_demo(seed: u64, variant: T52Variant, len: usize) -> T52Demo {
    let machine = generate_machine(seed, variant);
    let starts = demo_starts(seed);
    let plain = german_plain(len, crate::machine::seed_offset(seed, 211, 0, 5000));
    let cipher = machine.encipher(&starts, &plain);
    T52Demo {
        machine,
        starts,
        plain,
        cipher,
    }
}

pub fn t52_encipher_text(seed: u64, variant: T52Variant, text: &str) -> (T52Demo, Vec<u8>) {
    let machine = generate_machine(seed, variant);
    let starts = demo_starts(seed);
    let plain = encode_ita2(text);
    let cipher = machine.encipher(&starts, &plain);
    (
        T52Demo {
            machine,
            starts,
            plain: plain.clone(),
            cipher: cipher.clone(),
        },
        plain,
    )
}

pub fn decode(codes: &[u8]) -> String {
    decode_ita2(codes)
}

// ------------------------------------------------------- depth + contrast

#[derive(Clone, Debug)]
pub struct T52Depth {
    pub plain1: Vec<u8>,
    pub plain2: Vec<u8>,
    pub cipher1: Vec<u8>,
    pub cipher2: Vec<u8>,
    /// Fraction of positions where C1 xor C2 != P1 xor P2 (Lorenz: 0).
    pub xor_mismatch_frac: f64,
    /// Fraction where wt(C1 xor C2) == wt(P1 xor P2) (exactly 1: the
    /// same permutation acts on both, XOR mask cancels inside it).
    pub weight_equal_frac: f64,
    /// Positions with C1 == C2, and of those P1 == P2 (must be all).
    pub equal_cipher: usize,
    pub equal_both: usize,
}

pub fn depth_demo(seed: u64, variant: T52Variant, len: usize) -> T52Depth {
    let machine = generate_machine(seed, variant);
    let starts = demo_starts(seed);
    let plain1 = german_plain(len, crate::machine::seed_offset(seed, 211, 0, 5000));
    let plain2 = german_plain(len, crate::machine::seed_offset(seed, 211, 1733, 5000));
    let cipher1 = machine.encipher(&starts, &plain1);
    let cipher2 = machine.encipher(&starts, &plain2);
    let mut mismatch = 0usize;
    let mut weight_eq = 0usize;
    let mut equal_cipher = 0usize;
    let mut equal_both = 0usize;
    for t in 0..len {
        let cx = cipher1[t] ^ cipher2[t];
        let px = plain1[t] ^ plain2[t];
        if cx != px {
            mismatch += 1;
        }
        if cx.count_ones() == px.count_ones() {
            weight_eq += 1;
        }
        if cipher1[t] == cipher2[t] {
            equal_cipher += 1;
            if plain1[t] == plain2[t] {
                equal_both += 1;
            }
        }
    }
    T52Depth {
        plain1,
        plain2,
        cipher1,
        cipher2,
        xor_mismatch_frac: mismatch as f64 / len.max(1) as f64,
        weight_equal_frac: weight_eq as f64 / len.max(1) as f64,
        equal_cipher,
        equal_both,
    }
}

#[derive(Clone, Debug)]
pub struct ContrastStats {
    pub n: usize,
    /// Per-impulse fraction of ones: plaintext, T52 cipher, Lorenz cipher
    /// (same plaintext through both machines).
    pub plain_ones: [f64; 5],
    pub t52_ones: [f64; 5],
    pub lorenz_ones: [f64; 5],
    /// Mean Hamming weight per character.
    pub plain_weight: f64,
    pub t52_weight: f64,
    pub lorenz_weight: f64,
    /// Fraction of chars with wt(C) == wt(P xor X) for T52 (exactly 1:
    /// permutation preserves weight of the XORed character).
    pub t52_weight_preserved_frac: f64,
    /// Depth XOR mismatch fractions: T52 vs Lorenz (Lorenz exactly 0).
    pub t52_depth_mismatch: f64,
    pub lorenz_depth_mismatch: f64,
}

fn impulse_ones(codes: &[u8]) -> [f64; 5] {
    let mut out = [0f64; 5];
    for i in 0..5 {
        out[i] = codes.iter().filter(|&&c| (c >> (4 - i)) & 1 == 1).count() as f64
            / codes.len().max(1) as f64;
    }
    out
}

fn mean_weight(codes: &[u8]) -> f64 {
    codes.iter().map(|c| c.count_ones() as f64).sum::<f64>() / codes.len().max(1) as f64
}

pub fn contrast_stats(seed: u64, variant: T52Variant, n: usize) -> ContrastStats {
    let d = t52_demo(seed, variant, n);
    // Same plaintext through Lorenz SZ40.
    let lpins = crate::lorenz::generate_pins(seed);
    let lsettings = demo_settings(seed, LorenzModel::Sz40, false);
    let ks = lorenz_keystream(&lpins, &lsettings, n, None);
    let lorenz_cipher: Vec<u8> = d
        .plain
        .iter()
        .zip(ks.key.iter())
        .map(|(p, k)| p ^ k)
        .collect();
    let mut preserved = 0usize;
    for t in 0..n {
        let sig = d.machine.signals_at(&d.starts, t);
        let y = d.plain[t] ^ xor_mask(&sig);
        if d.cipher[t].count_ones() == y.count_ones() {
            preserved += 1;
        }
    }
    let depth = depth_demo(seed, variant, n);
    // Lorenz depth mismatch is identically zero; measure it anyway.
    let plain2 = german_plain(n, crate::machine::seed_offset(seed, 211, 1733, 5000));
    let lc2: Vec<u8> = plain2
        .iter()
        .zip(ks.key.iter())
        .map(|(p, k)| p ^ k)
        .collect();
    let lmis = (0..n)
        .filter(|&t| (lorenz_cipher[t] ^ lc2[t]) != (d.plain[t] ^ plain2[t]))
        .count();
    ContrastStats {
        n,
        plain_ones: impulse_ones(&d.plain),
        t52_ones: impulse_ones(&d.cipher),
        lorenz_ones: impulse_ones(&lorenz_cipher),
        plain_weight: mean_weight(&d.plain),
        t52_weight: mean_weight(&d.cipher),
        lorenz_weight: mean_weight(&lorenz_cipher),
        t52_weight_preserved_frac: preserved as f64 / n.max(1) as f64,
        t52_depth_mismatch: depth.xor_mismatch_frac,
        lorenz_depth_mismatch: lmis as f64 / n.max(1) as f64,
    }
}

// ------------------------------------------------------------------ attack
//
// Modern reconstruction (labelled): known plaintext + ciphertext, plugboard
// assignment assumed known (Beurling deduced the machine structure itself;
// assignment recovery is out of scope here). For each character and each of
// the 32 swap words, the XOR mask is forced: X = pi_S^-1(C) xor P. Choosing
// a swap word per character determines all ten signal bits; the true choice
// makes every signal sequence periodic with its wheel size. We optimise a
// quadratic periodicity score by coordinate ascent (several seeded
// restarts), take majority votes per residue class as candidate patterns,
// then refine by single-pin flips maximising exact re-encipherment matches.

#[derive(Clone, Debug)]
pub struct PatternRecovery {
    /// Recovered patterns per signal role, in message coordinates
    /// (rec[r][res] = signal bit at t = res mod period).
    pub rec: Vec<Vec<u8>>,
    pub periods: [usize; 10],
    /// Characters re-enciphered exactly by the recovered patterns.
    pub matches: usize,
    pub n: usize,
    pub restarts: usize,
}

pub fn recover_patterns(
    plain: &[u8],
    cipher: &[u8],
    assign: &[usize; 10],
    seed: u64,
) -> PatternRecovery {
    let n = plain.len().min(cipher.len());
    let periods: [usize; 10] = std::array::from_fn(|r| WHEEL_SIZES[assign[r]]);
    // cand[t][s] = 10 signal bits implied by swap word s at position t.
    let cand: Vec<[[u8; 10]; 32]> = (0..n)
        .map(|t| {
            std::array::from_fn(|s| {
                let x = permute_inv(cipher[t], s as u8) ^ plain[t];
                let mut bits = [0u8; 10];
                for i in 0..5 {
                    bits[i] = (x >> (4 - i)) & 1;
                    bits[5 + i] = ((s >> i) & 1) as u8;
                }
                bits
            })
        })
        .collect();

    let restarts = 6usize;
    let mut rng = Rng::new(seed ^ 0x5435_3200_0000_0003);
    let mut best: Option<(usize, Vec<Vec<u8>>)> = None; // (matches, rec)

    for _restart in 0..restarts {
        let mut choice: Vec<usize> = (0..n).map(|_| rng.below(32)).collect();
        // counts[r][res] = (ones, total)
        let mut counts: Vec<Vec<(i64, i64)>> = periods
            .iter()
            .map(|&p| vec![(0i64, 0i64); p])
            .collect();
        for t in 0..n {
            let bits = cand[t][choice[t]];
            for r in 0..10 {
                let c = &mut counts[r][t % periods[r]];
                c.0 += bits[r] as i64;
                c.1 += 1;
            }
        }
        for _sweep in 0..60 {
            let mut improved = false;
            let mut order: Vec<usize> = (0..n).collect();
            rng.shuffle(&mut order);
            for &t in &order {
                let old = choice[t];
                let oldbits = cand[t][old];
                for r in 0..10 {
                    let c = &mut counts[r][t % periods[r]];
                    c.0 -= oldbits[r] as i64;
                    c.1 -= 1;
                }
                let mut best_s = old;
                let mut best_v = i64::MIN;
                for s in 0..32 {
                    let bits = cand[t][s];
                    let mut v = 0i64;
                    for r in 0..10 {
                        let c = counts[r][t % periods[r]];
                        let d = 2 * (c.0 + bits[r] as i64) - (c.1 + 1);
                        v += d * d;
                    }
                    if v > best_v {
                        best_v = v;
                        best_s = s;
                    }
                }
                choice[t] = best_s;
                let bits = cand[t][best_s];
                for r in 0..10 {
                    let c = &mut counts[r][t % periods[r]];
                    c.0 += bits[r] as i64;
                    c.1 += 1;
                }
                if best_s != old {
                    improved = true;
                }
            }
            if !improved {
                break;
            }
        }
        // Majority vote per residue class.
        let mut rec: Vec<Vec<u8>> = periods.iter().map(|&p| vec![0u8; p]).collect();
        for r in 0..10 {
            for res in 0..periods[r] {
                let c = counts[r][res];
                rec[r][res] = if 2 * c.0 > c.1 { 1 } else { 0 };
            }
        }
        // Pin-flip refinement on exact re-encipherment matches.
        let match_at = |rec: &[Vec<u8>], t: usize| -> bool {
            let sig: [u8; 10] = std::array::from_fn(|r| rec[r][t % periods[r]]);
            encipher_char(plain[t], &sig) == cipher[t]
        };
        let mut matches: Vec<bool> = (0..n).map(|t| match_at(&rec, t)).collect();
        let mut total: usize = matches.iter().filter(|&&m| m).count();
        for _sweep in 0..30 {
            if total == n {
                break;
            }
            let mut improved = false;
            for r in 0..10 {
                for res in 0..periods[r] {
                    let idx: Vec<usize> = (res..n).step_by(periods[r]).collect();
                    let before: usize = idx.iter().filter(|&&t| matches[t]).count();
                    rec[r][res] ^= 1;
                    let new: Vec<bool> = idx.iter().map(|&t| match_at(&rec, t)).collect();
                    let after: usize = new.iter().filter(|&&m| m).count();
                    if after > before {
                        for (k, &t) in idx.iter().enumerate() {
                            matches[t] = new[k];
                        }
                        total = total - before + after;
                        improved = true;
                    } else {
                        rec[r][res] ^= 1;
                    }
                }
            }
            if !improved {
                break;
            }
        }
        if best.as_ref().map(|(m, _)| total > *m).unwrap_or(true) {
            best = Some((total, rec));
        }
        if total == n {
            break;
        }
    }
    let (matches, rec) = best.unwrap();
    PatternRecovery {
        rec,
        periods,
        matches,
        n,
        restarts,
    }
}

/// Pins correct vs the true machine, per role, in message coordinates.
pub fn score_patterns(m: &T52Machine, starts: &[usize; 10], rec: &PatternRecovery) -> (usize, usize) {
    let mut correct = 0usize;
    let mut total = 0usize;
    for r in 0..10 {
        let w = m.assign[r];
        for res in 0..rec.periods[r] {
            let truth = m.pins[w][(starts[w] + res) % WHEEL_SIZES[w]];
            if rec.rec[r][res] == truth {
                correct += 1;
            }
            total += 1;
        }
    }
    (correct, total)
}

/// Decrypt with recovered patterns and per-role offsets (offset = start
/// position in recovered-pattern coordinates).
pub fn decrypt_with_rec(rec: &PatternRecovery, offsets: &[usize; 10], cipher: &[u8]) -> Vec<u8> {
    cipher
        .iter()
        .enumerate()
        .map(|(t, &c)| {
            let sig: [u8; 10] =
                std::array::from_fn(|r| rec.rec[r][(offsets[r] + t) % rec.periods[r]]);
            decipher_char(c, &sig)
        })
        .collect()
}

/// Search unknown role offsets by coordinate ascent on plaintext bigram
/// score. `known` roles are held at offset 0 (QEK wheels aligned with the
/// known-plaintext message); unknown roles (QEP) are searched.
pub fn search_offsets(
    rec: &PatternRecovery,
    cipher: &[u8],
    known: &[bool; 10],
    seed: u64,
    restarts: usize,
) -> ([usize; 10], Vec<u8>, f64) {
    let mut rng = Rng::new(seed ^ 0x5435_3200_0000_0004);
    let mut best: Option<([usize; 10], Vec<u8>, f64)> = None;
    for _ in 0..restarts {
        let mut offsets = [0usize; 10];
        for r in 0..10 {
            if !known[r] {
                offsets[r] = rng.below(rec.periods[r]);
            }
        }
        let mut plain = decrypt_with_rec(rec, &offsets, cipher);
        let mut score = plain_score(&plain);
        for _sweep in 0..40 {
            let mut improved = false;
            for r in 0..10 {
                if known[r] {
                    continue;
                }
                let cur = offsets[r];
                let mut best_off = cur;
                let mut best_score = score;
                let mut best_plain = plain.clone();
                for off in 0..rec.periods[r] {
                    if off == cur {
                        continue;
                    }
                    offsets[r] = off;
                    let p = decrypt_with_rec(rec, &offsets, cipher);
                    let sc = plain_score(&p);
                    if sc > best_score {
                        best_score = sc;
                        best_off = off;
                        best_plain = p;
                    }
                }
                offsets[r] = best_off;
                if best_off != cur {
                    improved = true;
                    score = best_score;
                    plain = best_plain;
                }
            }
            if !improved {
                break;
            }
        }
        if best.as_ref().map(|(_, _, s)| score > *s).unwrap_or(true) {
            best = Some((offsets, plain, score));
        }
    }
    best.unwrap()
}

#[derive(Clone, Debug)]
pub struct T52AttackDemo {
    pub n_known: usize,
    pub pins_correct: usize,
    pub pins_total: usize,
    pub matches: usize,
    pub rec: PatternRecovery,
    /// Fresh message: same day (QEK wheels aligned), new QEP starts.
    pub fresh_plain: Vec<u8>,
    pub fresh_cipher: Vec<u8>,
    pub fresh_decrypted: Vec<u8>,
    pub fresh_match_pct: f64,
    pub fresh_offsets_found: [usize; 10],
    pub fresh_offsets_true: [usize; 10],
    /// Negative control: fresh message from a different machine (different
    /// cams), attacked with the recovered patterns.
    pub stale_match_pct: f64,
    pub qek_roles: [bool; 10],
}

pub fn attack_demo(seed: u64, n_known: usize, msg_len: usize) -> T52AttackDemo {
    let machine = generate_machine(seed, T52Variant::Ab);
    let starts = demo_starts(seed);
    let plain = german_plain(n_known, crate::machine::seed_offset(seed, 211, 0, 5000));
    let cipher = machine.encipher(&starts, &plain);
    let rec = recover_patterns(&plain, &cipher, &machine.assign, seed);
    let (pins_correct, pins_total) = score_patterns(&machine, &starts, &rec);

    // Fresh message same day: QEK wheels at the same starts, QEP wheels
    // at new operator-chosen starts.
    let mut rng = Rng::new(seed ^ 0x5435_3200_0000_0005);
    let mut fresh_starts = starts;
    for w in 0..10 {
        if !machine.qek[w] {
            fresh_starts[w] = rng.below(WHEEL_SIZES[w]);
        }
    }
    let fresh_plain = german_plain(msg_len, crate::machine::seed_offset(seed, 211, 2909, 5000));
    let fresh_cipher = machine.encipher(&fresh_starts, &fresh_plain);
    // Role offsets in recovered coordinates: QEK roles 0, QEP roles shift.
    let mut qek_roles = [false; 10];
    let mut true_offsets = [0usize; 10];
    for r in 0..10 {
        let w = machine.assign[r];
        qek_roles[r] = machine.qek[w];
        true_offsets[r] = (fresh_starts[w] + WHEEL_SIZES[w] - starts[w]) % WHEEL_SIZES[w];
    }
    let (found, decrypted, _score) = search_offsets(&rec, &fresh_cipher, &qek_roles, seed, 8);
    let fresh_match_pct = 100.0
        * decrypted
            .iter()
            .zip(fresh_plain.iter())
            .filter(|(a, b)| a == b)
            .count() as f64
        / msg_len.max(1) as f64;

    // Stale control: different cams (different seed), same procedure.
    let other = generate_machine(seed ^ 0x5EED, T52Variant::Ab);
    let stale_cipher = other.encipher(&fresh_starts, &fresh_plain);
    let (_o, stale_plain, _s) = search_offsets(&rec, &stale_cipher, &qek_roles, seed, 8);
    let stale_match_pct = 100.0
        * stale_plain
            .iter()
            .zip(fresh_plain.iter())
            .filter(|(a, b)| a == b)
            .count() as f64
        / msg_len.max(1) as f64;

    T52AttackDemo {
        n_known,
        pins_correct,
        pins_total,
        matches: rec.matches,
        rec,
        fresh_plain,
        fresh_cipher,
        fresh_decrypted: decrypted,
        fresh_match_pct,
        fresh_offsets_found: found,
        fresh_offsets_true: true_offsets,
        stale_match_pct,
        qek_roles,
    }
}

#[derive(Clone, Debug)]
pub struct T52TrialRow {
    pub len: usize,
    pub trials: usize,
    pub exact: usize,
    pub pins_correct: usize,
    pub pins_total: usize,
}

pub fn attack_trials(seed: u64, lengths: &[usize], trials: usize) -> Vec<T52TrialRow> {
    lengths
        .iter()
        .map(|&len| {
            let mut exact = 0usize;
            let mut pc = 0usize;
            let mut pt = 0usize;
            for trial in 0..trials {
                let s = seed.wrapping_add(7919 * trial as u64 + len as u64);
                let machine = generate_machine(s, T52Variant::Ab);
                let starts = demo_starts(s);
                let plain = german_plain(len, crate::machine::seed_offset(s, 211, 0, 5000));
                let cipher = machine.encipher(&starts, &plain);
                let rec = recover_patterns(&plain, &cipher, &machine.assign, s);
                let (c, t) = score_patterns(&machine, &starts, &rec);
                pc += c;
                pt += t;
                if c == t {
                    exact += 1;
                }
            }
            T52TrialRow {
                len,
                trials,
                exact,
                pins_correct: pc,
                pins_total: pt,
            }
        })
        .collect()
}

pub fn pins_string(wheel: &[u8]) -> String {
    wheel
        .iter()
        .map(|&p| if p == 1 { 'x' } else { '.' })
        .collect()
}

pub fn assign_string(m: &T52Machine) -> String {
    let roles = ["I", "II", "III", "IV", "V", "1", "3", "5", "7", "9"];
    (0..10)
        .map(|r| format!("{}={}", roles[r], WHEEL_NAMES[m.assign[r]]))
        .collect::<Vec<_>>()
        .join(" ")
}
