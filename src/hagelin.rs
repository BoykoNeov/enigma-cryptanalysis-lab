//! Hagelin C-38 / M-209 pin-and-lug machine + attacks.
//!
//! Mechanics modelled (M-209 form of Boris Hagelin's C-38):
//!
//! * Six key wheels of 26, 25, 23, 21, 19, 17 pins, lettered
//!   A-Z, A-Y, A-W, A-U, A-S, A-Q. All six step one position per
//!   character. Each pin is set active or inactive from the daily
//!   key list.
//! * A drum of 27 lug bars. Each bar carries two lugs, each lug
//!   positionable opposite one of the six wheels or neutral (0),
//!   set from the daily key list. When an active pin passes the
//!   reading position it pushes every bar with a lug opposite its
//!   wheel to the left; each displaced bar shifts the reciprocal
//!   alphabet slide by one step.
//! * Encipherment: with total displacement `d` (0..=27) and the
//!   reversed (Atbash) slide alphabet, `C = (25 + d - P) mod 26`.
//!   The same settings decipher (the map is an involution for
//!   fixed `d`), as on the real machine. Z is the word separator.
//! * Period LCM(26,25,23,21,19,17) = 101,405,850 characters.
//!
//! Key generation here is a stated lab model, not a historical key
//! list: exactly floor(size/2) active pins per wheel, shuffled;
//! each bar's two lugs in two distinct slots chosen uniformly from
//! {neutral, wheel 1..6}. Historical key lists imposed extra
//! balance rules; the displacement statistics below are measured
//! on this model and labelled as such.
//!
//! Procedure modelled (simplified, labelled): daily pin + lug
//! settings; per message the operator chooses six indicator
//! letters (one per wheel alphabet) as wheel starts. Historical
//! US M-209 procedure hid the starts behind an enciphered
//! indicator with check letters; the starts attack below assumes
//! starts unknown, pins+lugs known. Reusing an indicator puts
//! messages in depth (identical displacement sequence) -- the
//! error class that, with known/stereotyped plaintext, breaks
//! the daily key entirely (known-plaintext attack below).
//!
//! Attack scope, honestly: full ciphertext-only recovery of
//! pins+lugs from one message by hill-climbing was measured and
//! fails (flat landscape; see docs/MODEL.md). What works and is
//! demonstrated: (1) known-plaintext/depth recovery of all pins
//! and lug settings by annealing on the displacement sequence;
//! (2) ciphertext-only wheel-start recovery given the daily
//! pins+lugs, by coordinate ascent with restarts; (3) residue
//! statistics that detect pin states at ~60% from ciphertext
//! alone -- real signal, far from a break. Historically the
//! M-209 was read in some theatres/periods mainly through depth,
//! procedure errors and captured material, not single-message
//! ciphertext-only cryptanalysis; the demos match that shape.

use crate::analysis::CORPUS;
use crate::machine::Rng;
use std::collections::HashMap;
use std::sync::OnceLock;

pub const SIZES: [usize; 6] = [26, 25, 23, 21, 19, 17];
pub const BARS: usize = 27;
pub const TOTAL_PINS: usize = 131;

pub fn period() -> u64 {
    // The sizes are pairwise coprime (26=2*13, 25=5^2, 21=3*7 share
    // no factor with the rest), so the LCM equals the product.
    let mut l: u64 = 1;
    for &s in &SIZES {
        let s = s as u64;
        let mut a = l;
        let mut b = s;
        while b != 0 {
            let t = a % b;
            a = b;
            b = t;
        }
        l = l / a * s;
    }
    l
}

#[derive(Clone, Debug)]
pub struct HagelinMachine {
    /// pins[w][i] = 1 if pin i of wheel w is active.
    pub pins: Vec<Vec<u8>>,
    /// lugs[bar] = two slots, 0 = neutral, 1..=6 = wheel index+1.
    pub lugs: [[u8; 2]; BARS],
}

/// Seeded daily key under the stated lab model (see module docs).
pub fn generate_machine(seed: u64) -> HagelinMachine {
    let mut rng = Rng::new(seed ^ 0x4841_4745_4c49_4e01);
    let mut pins = Vec::new();
    for &s in &SIZES {
        let mut w = vec![0u8; s];
        for v in w.iter_mut().take(s / 2) {
            *v = 1;
        }
        rng.shuffle(&mut w);
        pins.push(w);
    }
    let mut lugs = [[0u8; 2]; BARS];
    for bar in lugs.iter_mut() {
        let a = rng.below(7) as u8;
        let mut b = rng.below(6) as u8;
        if b >= a {
            b += 1;
        }
        *bar = [a, b];
    }
    HagelinMachine { pins, lugs }
}

pub fn demo_starts(seed: u64) -> [usize; 6] {
    let mut rng = Rng::new(seed ^ 0x4841_4745_4c49_4e02);
    let mut st = [0usize; 6];
    for w in 0..6 {
        st[w] = rng.below(SIZES[w]);
    }
    st
}

/// Displacement for each of the 64 pin-state masks (bit w = wheel
/// w's pin active at the reading position). The displacement
/// depends only on this mask, so it takes at most 64 distinct
/// values -- the machine's statistical signature.
pub fn displacement_table(lugs: &[[u8; 2]; BARS]) -> [u8; 64] {
    let mut f = [0u8; 64];
    for (mask, v) in f.iter_mut().enumerate() {
        let mut d = 0u8;
        for bar in lugs {
            let hit = bar.iter().any(|&slot| slot > 0 && (mask >> (slot - 1)) & 1 == 1);
            if hit {
                d += 1;
            }
        }
        *v = d;
    }
    f
}

/// Which bars are displaced under a pin-state mask.
pub fn displaced_bars(lugs: &[[u8; 2]; BARS], mask: u8) -> [bool; BARS] {
    let mut out = [false; BARS];
    for (i, bar) in lugs.iter().enumerate() {
        out[i] = bar.iter().any(|&slot| slot > 0 && (mask >> (slot - 1)) & 1 == 1);
    }
    out
}

pub struct HagelinStream {
    pub mask: Vec<u8>,
    pub d: Vec<u8>,
    pub positions: Vec<[usize; 6]>,
}

pub fn stream(machine: &HagelinMachine, starts: &[usize; 6], n: usize) -> HagelinStream {
    let f = displacement_table(&machine.lugs);
    let mut mask = Vec::with_capacity(n);
    let mut d = Vec::with_capacity(n);
    let mut positions = Vec::with_capacity(n);
    for t in 0..n {
        let mut pos = [0usize; 6];
        let mut m = 0u8;
        for w in 0..6 {
            pos[w] = (starts[w] + t) % SIZES[w];
            if machine.pins[w][pos[w]] == 1 {
                m |= 1 << w;
            }
        }
        positions.push(pos);
        mask.push(m);
        d.push(f[m as usize]);
    }
    HagelinStream { mask, d, positions }
}

/// Reciprocal encipherment: C = (25 + d - P) mod 26.
pub fn apply(plain: &[u8], d: &[u8]) -> Vec<u8> {
    plain
        .iter()
        .zip(d.iter())
        .map(|(&p, &dd)| ((25 + dd as i32 - p as i32).rem_euclid(26)) as u8)
        .collect()
}

// ------------------------------------------------------------ plaintext

fn corpus_letters() -> &'static Vec<u8> {
    static LETTERS: OnceLock<Vec<u8>> = OnceLock::new();
    LETTERS.get_or_init(|| {
        let mut out = Vec::new();
        for ch in CORPUS.chars() {
            if ch.is_ascii_alphabetic() {
                out.push(ch.to_ascii_uppercase() as u8 - b'A');
            } else if ch.is_whitespace() && out.last() != Some(&25) && !out.is_empty() {
                out.push(25); // Z word separator
            }
        }
        out
    })
}

/// German plaintext letters (Z = word separator) from the lab
/// corpus, cycling from an offset. Corpus provenance: see
/// analysis.rs (period-style German composed for this lab).
pub fn plain_letters(n: usize, offset: usize) -> Vec<u8> {
    let all = corpus_letters();
    (0..n).map(|i| all[(offset + i) % all.len()]).collect()
}

pub fn display(letters: &[u8]) -> String {
    letters
        .iter()
        .map(|&c| if c == 25 { ' ' } else { (b'A' + c) as char })
        .collect()
}

pub fn raw_letters(letters: &[u8]) -> String {
    letters.iter().map(|&c| (b'A' + c % 26) as char).collect()
}

/// Interpolated trigram scorer over letters+Z, trained on the lab
/// corpus. Smoother than the quadgram table for text with word
/// separators; used by the starts attack and crib dragging.
fn trigram_table() -> &'static Vec<f32> {
    static TABLE: OnceLock<Vec<f32>> = OnceLock::new();
    TABLE.get_or_init(|| {
        let letters = corpus_letters();
        let mut uni = [0f64; 26];
        let mut bi = [[0f64; 26]; 26];
        let mut tri = vec![0f64; 26 * 26 * 26];
        for i in 0..letters.len() {
            let c = letters[i] as usize;
            uni[c] += 1.0;
            if i >= 1 {
                bi[letters[i - 1] as usize][c] += 1.0;
            }
            if i >= 2 {
                tri[(letters[i - 2] as usize * 26 + letters[i - 1] as usize) * 26 + c] += 1.0;
            }
        }
        let uni_tot: f64 = uni.iter().sum();
        let mut table = vec![0f32; 26 * 26 * 26];
        for a in 0..26 {
            let bi_tot: f64 = bi[a].iter().sum();
            for b in 0..26 {
                let tri_tot: f64 = (0..26).map(|c| tri[(a * 26 + b) * 26 + c]).sum();
                for c in 0..26 {
                    let p1 = (uni[c] + 0.5) / (uni_tot + 13.0);
                    let p2 = (bi[a][c] + 0.5) / (bi_tot + 13.0);
                    let p3 = (tri[(a * 26 + b) * 26 + c] + 0.1) / (tri_tot + 2.6);
                    table[(a * 26 + b) * 26 + c] =
                        (0.55 * p3 + 0.30 * p2 + 0.15 * p1).ln() as f32;
                }
            }
        }
        table
    })
}

pub fn score_sum(text: &[u8]) -> f64 {
    if text.len() < 3 {
        return -10.0 * text.len() as f64;
    }
    let t = trigram_table();
    text.windows(3)
        .map(|w| t[(w[0] as usize * 26 + w[1] as usize) * 26 + w[2] as usize] as f64)
        .sum()
}

/// Average trigram log-probability per trigram. German lab
/// plaintext scores about -1.8; wrong settings about -3.6.
pub fn text_score(text: &[u8]) -> f64 {
    if text.len() < 3 {
        return -10.0;
    }
    score_sum(text) / (text.len() - 2) as f64
}

// ------------------------------------------------------------ demo / stats

pub struct HagelinDemo {
    pub machine: HagelinMachine,
    pub starts: [usize; 6],
    pub plain: Vec<u8>,
    pub cipher: Vec<u8>,
    pub d: Vec<u8>,
    pub mask: Vec<u8>,
    pub positions: Vec<[usize; 6]>,
}

pub fn demo(seed: u64, len: usize) -> HagelinDemo {
    let machine = generate_machine(seed);
    let starts = demo_starts(seed);
    let plain = plain_letters(len, crate::machine::seed_offset(seed, 37, 0, 4000));
    let s = stream(&machine, &starts, len);
    let cipher = apply(&plain, &s.d);
    HagelinDemo {
        machine,
        starts,
        plain,
        cipher,
        d: s.d,
        mask: s.mask,
        positions: s.positions,
    }
}

pub fn encipher_text(seed: u64, text: &str) -> HagelinDemo {
    let machine = generate_machine(seed);
    let starts = demo_starts(seed);
    let mut plain = Vec::new();
    for ch in text.chars() {
        if ch.is_ascii_alphabetic() {
            plain.push(ch.to_ascii_uppercase() as u8 - b'A');
        } else if ch.is_whitespace() && plain.last() != Some(&25) && !plain.is_empty() {
            plain.push(25);
        }
    }
    if plain.is_empty() {
        plain = plain_letters(200, 0);
    }
    let s = stream(&machine, &starts, plain.len());
    let cipher = apply(&plain, &s.d);
    HagelinDemo {
        machine,
        starts,
        plain,
        cipher,
        d: s.d,
        mask: s.mask,
        positions: s.positions,
    }
}

pub struct ShiftStats {
    pub n: usize,
    pub hist: [u32; 28],
    pub mean: f64,
    pub sd: f64,
    pub distinct: usize,
    pub entropy_bits: f64,
    /// Exact mean/sd of the displacement table over uniform masks.
    pub table_mean: f64,
    pub table_sd: f64,
    pub table_distinct: usize,
    pub lug_counts: [usize; 7],
    pub active_pins: [usize; 6],
}

pub fn shift_stats(seed: u64, n: usize) -> ShiftStats {
    let machine = generate_machine(seed);
    let starts = demo_starts(seed);
    let s = stream(&machine, &starts, n);
    let mut hist = [0u32; 28];
    for &d in &s.d {
        hist[d as usize] += 1;
    }
    let mean = s.d.iter().map(|&d| d as f64).sum::<f64>() / n as f64;
    let var = s.d.iter().map(|&d| (d as f64 - mean).powi(2)).sum::<f64>() / n as f64;
    let distinct = hist.iter().filter(|&&c| c > 0).count();
    let entropy = hist
        .iter()
        .filter(|&&c| c > 0)
        .map(|&c| {
            let p = c as f64 / n as f64;
            -p * p.log2()
        })
        .sum();
    let f = displacement_table(&machine.lugs);
    // Exact asymptotic moments: over a long stream the pin-state
    // mask has probability prod_w p_w^bit (1-p_w)^(1-bit) with
    // p_w = active fraction of wheel w (periods are coprime
    // enough that wheel phases equidistribute jointly).
    let p: Vec<f64> = (0..6)
        .map(|w| machine.pins[w].iter().filter(|&&x| x == 1).count() as f64 / SIZES[w] as f64)
        .collect();
    let mask_prob = |mask: usize| -> f64 {
        (0..6)
            .map(|w| if (mask >> w) & 1 == 1 { p[w] } else { 1.0 - p[w] })
            .product()
    };
    let table_mean: f64 = f
        .iter()
        .enumerate()
        .map(|(m, &v)| mask_prob(m) * v as f64)
        .sum();
    let table_var: f64 = f
        .iter()
        .enumerate()
        .map(|(m, &v)| mask_prob(m) * (v as f64 - table_mean).powi(2))
        .sum();
    let mut seen = [false; 28];
    for &v in &f {
        seen[v as usize] = true;
    }
    let mut lug_counts = [0usize; 7];
    for bar in &machine.lugs {
        for &slot in bar {
            lug_counts[slot as usize] += 1;
        }
    }
    let mut active_pins = [0usize; 6];
    for w in 0..6 {
        active_pins[w] = machine.pins[w].iter().filter(|&&p| p == 1).count();
    }
    ShiftStats {
        n,
        hist,
        mean,
        sd: var.sqrt(),
        distinct,
        entropy_bits: entropy,
        table_mean,
        table_sd: table_var.sqrt(),
        table_distinct: seen.iter().filter(|&&x| x).count(),
        lug_counts,
        active_pins,
    }
}

pub struct Keyspace {
    pub starts: u64,
    pub pins_nominal_log10: f64,
    pub pins_half_log10: f64,
    pub lugs_nominal_log10: f64,
    pub lug_categories_log10: f64,
    pub total_nominal_log10: f64,
    pub total_effective_log10: f64,
}

fn log10_binom(n: usize, k: usize) -> f64 {
    let k = k.min(n - k);
    (0..k)
        .map(|i| ((n - i) as f64).log10() - ((i + 1) as f64).log10())
        .sum()
}

pub fn keyspace() -> Keyspace {
    let starts = period();
    let pins_nominal = TOTAL_PINS as f64 * 2f64.log10();
    let pins_half: f64 = SIZES.iter().map(|&s| log10_binom(s, s / 2)).sum();
    // 21 distinct slot pairs per bar, 27 bars.
    let lugs_nominal = 27.0 * 21f64.log10();
    // Only the lug-count matrix (21 categories, counts sum to 27)
    // affects the displacement table: C(47,20) possibilities.
    let lug_categories = log10_binom(47, 20);
    // Effective: the starts are not a separate factor. Rotating a
    // wheel's pin pattern by k and moving its start back by k
    // enciphers identically, and the half-active patterns already
    // include every rotation, so (pins, starts) together give
    // about C(size, size/2) keystreams per wheel (D166).
    Keyspace {
        starts,
        pins_nominal_log10: pins_nominal,
        pins_half_log10: pins_half,
        lugs_nominal_log10: lugs_nominal,
        lug_categories_log10: lug_categories,
        total_nominal_log10: (starts as f64).log10() + pins_nominal + lugs_nominal,
        total_effective_log10: pins_half + lug_categories,
    }
}

// ------------------------------------------------------------ residue stats

/// Generic displacement model for residue detection, derived from
/// the lab key-generation model (see docs/MODEL.md): mean
/// displacement ~16.7, an active pin on one wheel adds ~4.5
/// displaced bars on average, within-class sd ~5.
const MU0: f64 = 14.4;
const MU1: f64 = 18.9;
const MU_SD: f64 = 5.0;

fn residue_ll() -> [[f64; 26]; 2] {
    // Plaintext letter model: German frequencies with Z boosted
    // as word separator.
    let mut freq = [
        6.51, 1.89, 3.06, 5.08, 17.40, 1.66, 3.01, 4.76, 7.55, 0.27, 1.21, 3.44, 2.53, 9.78,
        2.51, 0.79, 0.02, 7.00, 7.27, 6.15, 4.35, 0.67, 1.89, 0.03, 0.04, 16.0,
    ];
    let tot: f64 = freq.iter().sum();
    for v in freq.iter_mut() {
        *v /= tot;
    }
    let mut ll = [[0f64; 26]; 2];
    for (a, mu) in [MU0, MU1].iter().enumerate() {
        let mut w = [0f64; 28];
        let mut wtot = 0.0;
        for d in 0..28 {
            w[d] = (-0.5 * ((d as f64 - mu) / MU_SD).powi(2)).exp();
            wtot += w[d];
        }
        for c in 0..26 {
            let mut lik = 0.0;
            for d in 0..28 {
                let p = (25 + d as i32 - c as i32).rem_euclid(26) as usize;
                lik += w[d] / wtot * freq[p];
            }
            ll[a][c] = lik.ln();
        }
    }
    ll
}

/// Detect pin states (message coordinates: pat[w][r] is the pin
/// state at times t = r mod size_w) from ciphertext alone, by
/// per-residue likelihood under the generic displacement model.
pub fn residue_detect(cipher: &[u8]) -> Vec<Vec<u8>> {
    let ll = residue_ll();
    let mut pat = Vec::new();
    for &s in &SIZES {
        let mut row = Vec::with_capacity(s);
        for r in 0..s {
            let (mut s0, mut s1) = (0f64, 0f64);
            let mut t = r;
            while t < cipher.len() {
                s0 += ll[0][cipher[t] as usize];
                s1 += ll[1][cipher[t] as usize];
                t += s;
            }
            row.push(if s1 > s0 { 1 } else { 0 });
        }
        pat.push(row);
    }
    pat
}

pub fn true_pattern(machine: &HagelinMachine, starts: &[usize; 6]) -> Vec<Vec<u8>> {
    (0..6)
        .map(|w| {
            (0..SIZES[w])
                .map(|r| machine.pins[w][(starts[w] + r) % SIZES[w]])
                .collect()
        })
        .collect()
}

pub fn pins_correct(pat: &[Vec<u8>], truth: &[Vec<u8>]) -> usize {
    pat.iter()
        .zip(truth.iter())
        .flat_map(|(a, b)| a.iter().zip(b.iter()))
        .filter(|(a, b)| a == b)
        .count()
}

// ------------------------------------------------------------ known-plaintext attack

fn obs_dist(d: u8, obs: u8) -> i64 {
    let d = d as i64;
    let o = obs as i64;
    (d - o).abs().min((d - o - 26).abs())
}

pub struct KpResult {
    pub pat: Vec<Vec<u8>>,
    pub lugs: [[u8; 2]; BARS],
    pub cost: i64,
}

/// Recover pin patterns (message coordinates) and lug settings
/// from the observed shift sequence obs[t] = (C+P+1) mod 26
/// (known plaintext, or depth with one plaintext recovered).
/// Annealing on displacement mismatch + coordinate polish.
/// Modern reconstruction; historical breaks used depth and
/// procedure errors, not this optimiser.
pub fn kp_attack(obs: &[u8], seed: u64, iters: usize) -> KpResult {
    let n = obs.len();
    let mut rng = Rng::new(seed ^ 0x4841_4745_4c49_4e03);
    let mut pat: Vec<Vec<u8>> = Vec::new();
    for &s in &SIZES {
        let mut w = vec![0u8; s];
        for v in w.iter_mut().take(s / 2) {
            *v = 1;
        }
        rng.shuffle(&mut w);
        pat.push(w);
    }
    let mut lugs = [[0u8; 2]; BARS];
    for bar in lugs.iter_mut() {
        let a = rng.below(7) as u8;
        let mut b = rng.below(6) as u8;
        if b >= a {
            b += 1;
        }
        *bar = [a, b];
    }
    let mut mask = vec![0u8; n];
    for w in 0..6 {
        for t in 0..n {
            if pat[w][t % SIZES[w]] == 1 {
                mask[t] |= 1 << w;
            }
        }
    }
    let mut f = displacement_table(&lugs);
    let mut cost: i64 = (0..n).map(|t| obs_dist(f[mask[t] as usize], obs[t])).sum();
    let mut best = (cost, pat.clone(), lugs);
    for it in 0..iters {
        if cost == 0 {
            break;
        }
        let frac = it as f64 / iters.max(1) as f64;
        let temp = 25.0 * (0.05f64 / 25.0).powf(frac);
        if rng.below(100) < 75 {
            let w = rng.below(6);
            let pos = rng.below(SIZES[w]);
            let mut delta = 0i64;
            let mut t = pos;
            while t < n {
                let old = f[mask[t] as usize];
                let new = f[(mask[t] ^ (1 << w)) as usize];
                delta += obs_dist(new, obs[t]) - obs_dist(old, obs[t]);
                t += SIZES[w];
            }
            if delta <= 0 || (rng.next() as f64 / u64::MAX as f64) < (-(delta as f64) / temp).exp()
            {
                pat[w][pos] ^= 1;
                let mut t = pos;
                while t < n {
                    mask[t] ^= 1 << w;
                    t += SIZES[w];
                }
                cost += delta;
            }
        } else {
            let bar = rng.below(BARS);
            let slot = rng.below(2);
            let old = lugs[bar][slot];
            let new = rng.below(7) as u8;
            if new == old || new == lugs[bar][1 - slot] {
                continue;
            }
            lugs[bar][slot] = new;
            let f2 = displacement_table(&lugs);
            let cost2: i64 = (0..n).map(|t| obs_dist(f2[mask[t] as usize], obs[t])).sum();
            let delta = cost2 - cost;
            if delta <= 0 || (rng.next() as f64 / u64::MAX as f64) < (-(delta as f64) / temp).exp()
            {
                f = f2;
                cost = cost2;
            } else {
                lugs[bar][slot] = old;
            }
        }
        if cost < best.0 {
            best = (cost, pat.clone(), lugs);
        }
    }
    // Coordinate polish from the best annealing state.
    let (mut cost, mut pat, mut lugs) = best;
    let mut mask = vec![0u8; n];
    for w in 0..6 {
        for t in 0..n {
            if pat[w][t % SIZES[w]] == 1 {
                mask[t] |= 1 << w;
            }
        }
    }
    let mut f = displacement_table(&lugs);
    for _ in 0..40 {
        if cost == 0 {
            break;
        }
        let mut improved = false;
        for w in 0..6 {
            for pos in 0..SIZES[w] {
                let mut delta = 0i64;
                let mut t = pos;
                while t < n {
                    delta += obs_dist(f[(mask[t] ^ (1 << w)) as usize], obs[t])
                        - obs_dist(f[mask[t] as usize], obs[t]);
                    t += SIZES[w];
                }
                if delta < 0 {
                    pat[w][pos] ^= 1;
                    let mut t = pos;
                    while t < n {
                        mask[t] ^= 1 << w;
                        t += SIZES[w];
                    }
                    cost += delta;
                    improved = true;
                }
            }
        }
        for bar in 0..BARS {
            for slot in 0..2 {
                let old = lugs[bar][slot];
                let (mut best_new, mut best_cost, mut best_f) = (old, cost, f);
                for new in 0..7u8 {
                    if new == old || new == lugs[bar][1 - slot] {
                        continue;
                    }
                    lugs[bar][slot] = new;
                    let f2 = displacement_table(&lugs);
                    let c2: i64 = (0..n).map(|t| obs_dist(f2[mask[t] as usize], obs[t])).sum();
                    if c2 < best_cost {
                        best_new = new;
                        best_cost = c2;
                        best_f = f2;
                    }
                }
                lugs[bar][slot] = best_new;
                if best_new != old {
                    cost = best_cost;
                    f = best_f;
                    improved = true;
                }
            }
        }
        if !improved {
            break;
        }
    }
    KpResult { pat, lugs, cost }
}

fn lug_category_match(a: &[[u8; 2]; BARS], b: &[[u8; 2]; BARS]) -> usize {
    let mut ca: HashMap<(u8, u8), usize> = HashMap::new();
    let mut cb: HashMap<(u8, u8), usize> = HashMap::new();
    for bar in a {
        *ca.entry((bar[0].min(bar[1]), bar[0].max(bar[1]))).or_default() += 1;
    }
    for bar in b {
        *cb.entry((bar[0].min(bar[1]), bar[0].max(bar[1]))).or_default() += 1;
    }
    ca.iter()
        .map(|(k, &v)| v.min(*cb.get(k).unwrap_or(&0)))
        .sum()
}

// ------------------------------------------------------------ starts attack

pub struct StartsResult {
    pub starts: [usize; 6],
    pub plain: Vec<u8>,
    pub score: f64,
    pub restart_starts: Vec<[usize; 6]>,
}

/// Ciphertext-only wheel-start recovery given pins + lugs (daily
/// key known, indicator hidden): coordinate ascent over the six
/// starts with trigram scoring, many seeded restarts.
pub fn starts_attack(
    cipher: &[u8],
    pins: &[Vec<u8>],
    lugs: &[[u8; 2]; BARS],
    seed: u64,
    restarts: usize,
) -> StartsResult {
    let n = cipher.len();
    let f = displacement_table(lugs);
    // pinbit[w][cand][t]: bit contribution of wheel w at start cand.
    let mut pinbit: Vec<Vec<Vec<u8>>> = Vec::new();
    for w in 0..6 {
        let mut per_cand = Vec::new();
        for cand in 0..SIZES[w] {
            per_cand.push(
                (0..n)
                    .map(|t| if pins[w][(cand + t) % SIZES[w]] == 1 { 1u8 << w } else { 0 })
                    .collect::<Vec<u8>>(),
            );
        }
        pinbit.push(per_cand);
    }
    let eval = |starts: &[usize; 6]| -> f64 {
        let mut plain = vec![0u8; n];
        for t in 0..n {
            let mut mask = 0u8;
            for w in 0..6 {
                mask |= pinbit[w][starts[w]][t];
            }
            plain[t] = ((25 + f[mask as usize] as i32 - cipher[t] as i32).rem_euclid(26)) as u8;
        }
        score_sum(&plain)
    };
    let mut rng = Rng::new(seed ^ 0x4841_4745_4c49_4e04);
    let mut best: Option<([usize; 6], f64)> = None;
    let mut restart_starts = Vec::new();
    for _ in 0..restarts {
        let mut starts = [0usize; 6];
        for w in 0..6 {
            starts[w] = rng.below(SIZES[w]);
        }
        let mut cur = eval(&starts);
        for _ in 0..20 {
            let mut improved = false;
            for w in 0..6 {
                let (mut best_cand, mut best_sc) = (starts[w], cur);
                for cand in 0..SIZES[w] {
                    if cand == starts[w] {
                        continue;
                    }
                    let old = starts[w];
                    starts[w] = cand;
                    let sc = eval(&starts);
                    starts[w] = old;
                    if sc > best_sc {
                        best_sc = sc;
                        best_cand = cand;
                    }
                }
                if best_cand != starts[w] {
                    starts[w] = best_cand;
                    cur = best_sc;
                    improved = true;
                }
            }
            if !improved {
                break;
            }
        }
        restart_starts.push(starts);
        if best.as_ref().map_or(true, |&(_, bs)| cur > bs) {
            best = Some((starts, cur));
        }
    }
    let (starts, sc) = best.unwrap_or(([0; 6], f64::NEG_INFINITY));
    let mut plain = vec![0u8; n];
    for t in 0..n {
        let mut mask = 0u8;
        for w in 0..6 {
            mask |= pinbit[w][starts[w]][t];
        }
        plain[t] = ((25 + f[mask as usize] as i32 - cipher[t] as i32).rem_euclid(26)) as u8;
    }
    StartsResult {
        starts,
        plain,
        score: if n > 2 { sc / (n - 2) as f64 } else { sc },
        restart_starts,
    }
}

pub struct StartsDemo {
    pub true_starts: [usize; 6],
    pub found_starts: [usize; 6],
    pub exact: bool,
    pub exact_restarts: usize,
    pub restarts: usize,
    pub match_pct: f64,
    pub score: f64,
    pub plain: Vec<u8>,
    pub decrypted: Vec<u8>,
    pub cipher: Vec<u8>,
}

pub fn starts_demo(seed: u64, len: usize, restarts: usize) -> StartsDemo {
    let d = demo(seed, len);
    let r = starts_attack(&d.cipher, &d.machine.pins, &d.machine.lugs, seed, restarts);
    let matches = r
        .plain
        .iter()
        .zip(d.plain.iter())
        .filter(|(a, b)| a == b)
        .count();
    StartsDemo {
        true_starts: d.starts,
        found_starts: r.starts,
        exact: r.starts == d.starts,
        exact_restarts: r.restart_starts.iter().filter(|&&s| s == d.starts).count(),
        restarts,
        match_pct: 100.0 * matches as f64 / len.max(1) as f64,
        score: r.score,
        plain: d.plain,
        decrypted: r.plain,
        cipher: d.cipher,
    }
}

// ------------------------------------------------------------ attack demo

pub struct AttackDemo {
    pub known_len: usize,
    pub pins_correct: usize,
    pub pins_total: usize,
    pub lug_match: usize,
    pub cost: i64,
    pub rec_pat: Vec<Vec<u8>>,
    pub true_pat: Vec<Vec<u8>>,
    pub rec_lugs: [[u8; 2]; BARS],
    pub true_lugs: [[u8; 2]; BARS],
    pub fresh_match_pct: f64,
    pub stale_match_pct: f64,
    pub fresh_plain: Vec<u8>,
    pub fresh_decrypted: Vec<u8>,
    pub fresh_cipher: Vec<u8>,
}

/// Known plaintext -> pins+lugs -> fresh message (new starts,
/// same daily key) read by starts attack on recovered material
/// only. Stale control: fresh message under a different daily
/// key attacked with the recovered material.
pub fn attack_demo(seed: u64, known_len: usize, msg_len: usize) -> AttackDemo {
    let machine = generate_machine(seed);
    let starts = demo_starts(seed);
    let plain = plain_letters(known_len, crate::machine::seed_offset(seed, 37, 0, 4000));
    let s = stream(&machine, &starts, known_len);
    let cipher = apply(&plain, &s.d);
    let obs: Vec<u8> = cipher
        .iter()
        .zip(plain.iter())
        .map(|(&c, &p)| ((c as usize + p as usize + 1) % 26) as u8)
        .collect();
    // A few annealing restarts, keep the best cost.
    let mut best: Option<KpResult> = None;
    for r in 0..3 {
        let res = kp_attack(&obs, seed.wrapping_add(r * 7919), 150_000);
        if best.as_ref().map_or(true, |b| res.cost < b.cost) {
            best = Some(res);
        }
        if best.as_ref().map_or(false, |b| b.cost == 0) {
            break;
        }
    }
    let rec = best.unwrap();
    let truth = true_pattern(&machine, &starts);
    // Fresh message: same daily key, new starts.
    let mut rng = Rng::new(seed ^ 0x4841_4745_4c49_4e05);
    let mut fresh_starts = [0usize; 6];
    for w in 0..6 {
        fresh_starts[w] = rng.below(SIZES[w]);
    }
    let fresh_plain = plain_letters(msg_len, crate::machine::seed_offset(seed, 91, 2000, 4000));
    let fs = stream(&machine, &fresh_starts, msg_len);
    let fresh_cipher = apply(&fresh_plain, &fs.d);
    // Recovered pattern is in known-message coordinates; a fresh
    // start is a rotation of it, searched by the starts attack.
    let r = starts_attack(&fresh_cipher, &rec.pat, &rec.lugs, seed, 40);
    let fresh_matches = r
        .plain
        .iter()
        .zip(fresh_plain.iter())
        .filter(|(a, b)| a == b)
        .count();
    // Stale control: different daily key.
    let stale_machine = generate_machine(seed.wrapping_add(1));
    let ss = stream(&stale_machine, &fresh_starts, msg_len);
    let stale_cipher = apply(&fresh_plain, &ss.d);
    let r2 = starts_attack(&stale_cipher, &rec.pat, &rec.lugs, seed, 40);
    let stale_matches = r2
        .plain
        .iter()
        .zip(fresh_plain.iter())
        .filter(|(a, b)| a == b)
        .count();
    AttackDemo {
        known_len,
        pins_correct: pins_correct(&rec.pat, &truth),
        pins_total: TOTAL_PINS,
        lug_match: lug_category_match(&rec.lugs, &machine.lugs),
        cost: rec.cost,
        rec_pat: rec.pat,
        true_pat: truth,
        rec_lugs: rec.lugs,
        true_lugs: machine.lugs,
        fresh_match_pct: 100.0 * fresh_matches as f64 / msg_len.max(1) as f64,
        stale_match_pct: 100.0 * stale_matches as f64 / msg_len.max(1) as f64,
        fresh_plain,
        fresh_decrypted: r.plain,
        fresh_cipher,
    }
}

pub struct TrialRow {
    pub len: usize,
    pub exact: usize,
    pub trials: usize,
    pub pins_correct: usize,
    pub pins_total: usize,
}

pub fn kp_trials(seed: u64, lengths: &[usize], trials: usize) -> Vec<TrialRow> {
    lengths
        .iter()
        .map(|&len| {
            let (mut exact, mut pc) = (0usize, 0usize);
            for i in 0..trials {
                let s = seed
                    .wrapping_add((i as u64).wrapping_mul(104729))
                    .wrapping_add(len as u64);
                let machine = generate_machine(s);
                let starts = demo_starts(s);
                let plain = plain_letters(len, crate::machine::seed_offset(s, 37, 0, 4000));
                let st = stream(&machine, &starts, len);
                let cipher = apply(&plain, &st.d);
                let obs: Vec<u8> = cipher
                    .iter()
                    .zip(plain.iter())
                    .map(|(&c, &p)| ((c as usize + p as usize + 1) % 26) as u8)
                    .collect();
                let mut best: Option<KpResult> = None;
                for r in 0..3 {
                    let res = kp_attack(&obs, s.wrapping_add(r * 7919), 150_000);
                    if best.as_ref().map_or(true, |b| res.cost < b.cost) {
                        best = Some(res);
                    }
                    if best.as_ref().map_or(false, |b| b.cost == 0) {
                        break;
                    }
                }
                let rec = best.unwrap();
                let truth = true_pattern(&machine, &starts);
                let c = pins_correct(&rec.pat, &truth);
                pc += c;
                if c == TOTAL_PINS && rec.cost == 0 {
                    exact += 1;
                }
            }
            TrialRow {
                len,
                exact,
                trials,
                pins_correct: pc,
                pins_total: TOTAL_PINS * trials,
            }
        })
        .collect()
}

// ------------------------------------------------------------ depth

pub struct DepthDemo {
    pub plain1: Vec<u8>,
    pub plain2: Vec<u8>,
    pub cipher1: Vec<u8>,
    pub cipher2: Vec<u8>,
    pub identity_frac: f64,
    pub hits: Vec<(String, usize, String, f64, bool)>,
}

/// Two messages, same indicator (depth): identical displacement
/// sequence, so P2 = P1 + C1 - C2 (mod 26) exactly. Crib-drag
/// common German fragments over message 1, score the implied
/// message-2 fragment.
pub fn depth_demo(seed: u64, len: usize) -> DepthDemo {
    let machine = generate_machine(seed);
    let starts = demo_starts(seed);
    let plain1 = plain_letters(len, crate::machine::seed_offset(seed, 37, 0, 4000));
    let plain2 = plain_letters(len, crate::machine::seed_offset(seed, 53, 1500, 4000));
    let s = stream(&machine, &starts, len);
    let cipher1 = apply(&plain1, &s.d);
    let cipher2 = apply(&plain2, &s.d);
    let identity = (0..len)
        .filter(|&t| {
            (cipher1[t] as usize + plain1[t] as usize) % 26
                == (cipher2[t] as usize + plain2[t] as usize) % 26
        })
        .count();
    let cribs = [
        "DER", "DIE", "UND", "EIN", "SCH", "ICH", "NICHT", "WETTER", "MELDUNG", "ANGRIFF",
        "ZDERZ", "ZDIEZ", "ZUNDZ",
    ];
    let mut hits: Vec<(String, usize, String, f64, bool)> = Vec::new();
    for crib in cribs {
        let cb: Vec<u8> = crib.bytes().map(|b| b - b'A').collect();
        if cb.len() > len {
            continue;
        }
        for off in 0..=len - cb.len() {
            let frag2: Vec<u8> = (0..cb.len())
                .map(|i| {
                    ((cb[i] as i32 + cipher1[off + i] as i32 - cipher2[off + i] as i32)
                        .rem_euclid(26)) as u8
                })
                .collect();
            let sc = text_score(&frag2);
            let is_true = plain1[off..off + cb.len()] == cb[..];
            hits.push((crib.to_string(), off, display(&frag2), sc, is_true));
        }
    }
    hits.sort_by(|a, b| b.3.partial_cmp(&a.3).unwrap_or(std::cmp::Ordering::Equal));
    hits.truncate(8);
    DepthDemo {
        plain1,
        plain2,
        cipher1,
        cipher2,
        identity_frac: identity as f64 / len.max(1) as f64,
        hits,
    }
}

pub fn pins_string(pins: &[u8]) -> String {
    pins.iter().map(|&p| if p == 1 { '1' } else { '0' }).collect()
}

pub fn lugs_string(lugs: &[[u8; 2]; BARS]) -> String {
    lugs.iter()
        .map(|b| format!("{}-{}", b[0], b[1]))
        .collect::<Vec<_>>()
        .join(" ")
}

pub fn indicator_letters(starts: &[usize; 6]) -> String {
    starts
        .iter()
        .map(|&s| (b'A' + s as u8) as char)
        .collect()
}
