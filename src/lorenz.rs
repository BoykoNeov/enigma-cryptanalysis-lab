//! Lorenz SZ40/42 ("Tunny") + Colossus statistical attack.
//!
//! Machine: twelve pin wheels. Five chi wheels (41,31,29,26,23) step every
//! character; five psi wheels (43,47,51,53,59) step together irregularly
//! under two motor wheels (mu61 steps every character, mu37 steps only when
//! the mu61 pin is active, psi wheels step only when the mu37 pin is
//! active). SZ42A adds the chi2-one-back limitation, SZ42B adds psi1-one-back
//! as well, and the optional P5 (Klartextfunktion) limitation adds impulse 5
//! of the plaintext two characters back. Cipher: Z = P xor chi xor psi'
//! in 5-bit ITA2, impulse 1 = most significant bit as written at Bletchley.
//!
//! Honesty: pin patterns are seeded reconstructions (exactly half the pins
//! active, rounded down, shuffled) -- no historical wheel pattern is
//! reproduced. Plaintext is the lab's in-house German corpus encoded as
//! teleprinter text with doubled spaces and doubled shifts, the operator
//! habit that creates Tutte's delta bias. The 1+2 break-in and chi setting
//! follow historical practice; psi/mu setting here is a modern
//! exhaustive-plus-coordinate-ascent shortcut, labelled as such.

use crate::analysis::CORPUS;
use crate::machine::Rng;
use std::sync::OnceLock;

pub const CHI_SIZES: [usize; 5] = [41, 31, 29, 26, 23];
pub const PSI_SIZES: [usize; 5] = [43, 47, 51, 53, 59];
pub const MU_SIZES: [usize; 2] = [61, 37];
pub const CHI_NAMES: [&str; 5] = ["chi1", "chi2", "chi3", "chi4", "chi5"];
pub const PSI_NAMES: [&str; 5] = ["psi1", "psi2", "psi3", "psi4", "psi5"];

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum LorenzModel {
    Sz40,
    Sz42a,
    Sz42b,
}

impl LorenzModel {
    pub fn parse(s: &str) -> LorenzModel {
        match s.to_ascii_lowercase().as_str() {
            "sz42a" | "42a" => LorenzModel::Sz42a,
            "sz42b" | "42b" => LorenzModel::Sz42b,
            _ => LorenzModel::Sz40,
        }
    }
    pub fn name(&self) -> &'static str {
        match self {
            LorenzModel::Sz40 => "SZ40",
            LorenzModel::Sz42a => "SZ42A",
            LorenzModel::Sz42b => "SZ42B",
        }
    }
}

#[derive(Clone, Debug)]
pub struct LorenzPins {
    pub chi: Vec<Vec<u8>>,
    pub psi: Vec<Vec<u8>>,
    pub mu: Vec<Vec<u8>>,
}

fn half_active_wheel(rng: &mut Rng, size: usize) -> Vec<u8> {
    let mut w = vec![0u8; size];
    for v in w.iter_mut().take(size / 2) {
        *v = 1;
    }
    rng.shuffle(&mut w);
    w
}

/// Seeded pin patterns: exactly floor(size/2) active pins per wheel,
/// shuffled. Stated model, not a historical pattern.
pub fn generate_pins(seed: u64) -> LorenzPins {
    let mut rng = Rng::new(seed ^ 0x4C4F_5245_4E5A_0001);
    LorenzPins {
        chi: CHI_SIZES.iter().map(|&s| half_active_wheel(&mut rng, s)).collect(),
        psi: PSI_SIZES.iter().map(|&s| half_active_wheel(&mut rng, s)).collect(),
        mu: MU_SIZES.iter().map(|&s| half_active_wheel(&mut rng, s)).collect(),
    }
}

#[derive(Clone, Debug)]
pub struct LorenzSettings {
    pub model: LorenzModel,
    pub p5: bool,
    pub chi_start: [usize; 5],
    pub psi_start: [usize; 5],
    pub mu_start: [usize; 2],
}

pub fn demo_settings(seed: u64, model: LorenzModel, p5: bool) -> LorenzSettings {
    let mut rng = Rng::new(seed ^ 0x4C4F_5245_4E5A_0002);
    let mut chi_start = [0usize; 5];
    let mut psi_start = [0usize; 5];
    for j in 0..5 {
        chi_start[j] = rng.below(CHI_SIZES[j]);
        psi_start[j] = rng.below(PSI_SIZES[j]);
    }
    LorenzSettings {
        model,
        p5,
        chi_start,
        psi_start,
        mu_start: [rng.below(61), rng.below(37)],
    }
}

pub fn chi_period() -> u128 {
    CHI_SIZES.iter().map(|&s| s as u128).product()
}
pub fn psi_period() -> u128 {
    PSI_SIZES.iter().map(|&s| s as u128).product()
}
pub fn total_period() -> u128 {
    chi_period() * psi_period() * 61 * 37
}

// ------------------------------------------------------------------- ITA2
// Impulse 1 is the most significant bit (bit 4), as written at Bletchley:
// E = 10000, space = 00100, T = 00001, A = 11000, LTRS = 11111.
pub const ITA2_LETTERS: [char; 32] = [
    '/', 'T', '\r', 'O', ' ', 'H', 'N', 'M', '\n', 'L', 'R', 'G', 'I', 'P', 'C', 'V', 'E', 'Z',
    'D', 'B', 'S', 'Y', 'F', 'X', 'A', 'W', 'J', '+', 'U', 'Q', 'K', '-',
];
// '+' = FIGS shift, '-' = LTRS shift in the shiftless reading above.
pub const ITA2_FIGURES: [&str; 32] = [
    "", "5", "\r", "9", " ", "#", ",", ".", "\n", ")", "4", "&", "8", "0", ":", ";", "3", "+",
    "$", "?", "'", "6", "!", "/", "-", "2", "bell", "FIGS", "7", "1", "(", "LTRS",
];
pub const CODE_SPACE: u8 = 4;
pub const CODE_FIGS: u8 = 27;
pub const CODE_LTRS: u8 = 31;
pub const CODE_CR: u8 = 2;
pub const CODE_LF: u8 = 8;

pub fn ita2_code(ch: char) -> Option<u8> {
    ITA2_LETTERS.iter().position(|&c| c == ch).map(|i| i as u8)
}

/// Encode text as teleprinter ITA2. Conventions (stated): spaces doubled,
/// shift characters doubled around figures, umlauts as AE/OE/UE, sharp s
/// as SS. X is an ordinary letter here; word separation is the doubled
/// space, as in Tunny traffic.
pub fn encode_ita2(text: &str) -> Vec<u8> {
    let mut out = Vec::new();
    let mut figures = false;
    let upper: String = text
        .to_uppercase()
        .replace('Ä', "AE")
        .replace('Ö', "OE")
        .replace('Ü', "UE")
        .replace('ß', "SS");
    for ch in upper.chars() {
        match ch {
            ' ' | '\t' => {
                if figures {
                    out.extend([CODE_LTRS, CODE_LTRS]);
                    figures = false;
                }
                out.extend([CODE_SPACE, CODE_SPACE]);
            }
            '\n' => {
                if figures {
                    out.extend([CODE_LTRS, CODE_LTRS]);
                    figures = false;
                }
                out.extend([CODE_CR, CODE_LF]);
            }
            '0'..='9' | '.' | ',' | '/' | '-' | '(' | ')' | ':' | ';' | '?' | '!' | '\'' | '+'
            | '&' | '#' | '$' => {
                if !figures {
                    out.extend([CODE_FIGS, CODE_FIGS]);
                    figures = true;
                }
                if let Some(pos) = ITA2_FIGURES.iter().position(|&f| f == ch.to_string().as_str())
                {
                    out.push(pos as u8);
                }
            }
            _ => {
                if figures {
                    out.extend([CODE_LTRS, CODE_LTRS]);
                    figures = false;
                }
                if let Some(c) = ita2_code(ch) {
                    if c != 0 && c != CODE_FIGS && c != CODE_LTRS {
                        out.push(c);
                    }
                }
            }
        }
    }
    if figures {
        out.extend([CODE_LTRS, CODE_LTRS]);
    }
    out
}

/// Decode ITA2 with shift state. Doubled spaces collapse to one space in
/// the reading text (the doubling stays in the code stream, where the
/// statistics live).
pub fn decode_ita2(codes: &[u8]) -> String {
    let mut out = String::new();
    let mut figures = false;
    let mut prev_space = false;
    for &c in codes {
        let c = c & 31;
        match c {
            0 => {}
            CODE_FIGS => figures = true,
            CODE_LTRS => figures = false,
            CODE_CR => {}
            CODE_LF => {
                out.push('\n');
                prev_space = false;
            }
            CODE_SPACE => {
                if !prev_space {
                    out.push(' ');
                }
                prev_space = true;
            }
            _ => {
                prev_space = false;
                if figures {
                    out.push_str(ITA2_FIGURES[c as usize]);
                } else {
                    out.push(ITA2_LETTERS[c as usize]);
                }
            }
        }
    }
    out
}

/// Bletchley shiftless reading: every code as its letters-shift symbol,
/// with the Bletchley digits for the non-printing codes (space '9',
/// carriage return '3', line feed '4'), null '/', and the shifts as '+'
/// (figures) and '-' (letters), so the stream structure is visible.
pub fn shiftless(codes: &[u8]) -> String {
    codes
        .iter()
        .map(|&c| match c & 31 {
            CODE_CR => '3',
            CODE_LF => '4',
            CODE_SPACE => '9',
            c => ITA2_LETTERS[c as usize],
        })
        .collect()
}

/// Dot/cross rendering of a code stream, one 5-impulse group per character.
pub fn dot_cross(codes: &[u8]) -> String {
    codes
        .iter()
        .map(|&c| {
            (0..5)
                .map(|j| if (c >> (4 - j)) & 1 == 1 { 'x' } else { '.' })
                .collect::<String>()
        })
        .collect::<Vec<_>>()
        .join(" ")
}

fn corpus_plain() -> &'static Vec<u8> {
    static PLAIN: OnceLock<Vec<u8>> = OnceLock::new();
    PLAIN.get_or_init(|| encode_ita2(CORPUS))
}

/// German teleprinter plaintext from the lab corpus, cycling, starting at
/// a character offset into the encoded stream.
pub fn german_plain(n: usize, offset: usize) -> Vec<u8> {
    let all = corpus_plain();
    (0..n).map(|i| all[(offset + i) % all.len()]).collect()
}

pub fn corpus_plain_len() -> usize {
    corpus_plain().len()
}

/// Fraction of deltas where impulse1 xor impulse2 is a dot, measured on
/// the lab's German teleprinter plaintext model.
pub fn delta12_dot_fraction_plain() -> f64 {
    let p = corpus_plain();
    let mut dots = 0usize;
    for w in p.windows(2) {
        let d = w[0] ^ w[1];
        if ((d >> 4) & 1) ^ ((d >> 3) & 1) == 0 {
            dots += 1;
        }
    }
    dots as f64 / (p.len() - 1) as f64
}

// ----------------------------------------------------------------- machine
#[derive(Clone, Debug)]
pub struct LorenzStream {
    pub chi: Vec<u8>,
    pub psi: Vec<u8>,
    pub key: Vec<u8>,
    pub psi_stepped: Vec<bool>,
    /// Wheel positions before each character: [chi x5, mu61, mu37, psi x5].
    pub positions: Vec<[usize; 12]>,
}

/// Generate n keystream characters. `plain` is needed only for the P5
/// limitation (plaintext impulse 5 two characters back); pass the plaintext
/// when enciphering and the recovered plaintext-so-far when deciphering --
/// `encipher`/`decipher` below handle that. For keystream-only use with
/// P5 off, pass None.
pub fn lorenz_keystream(
    pins: &LorenzPins,
    settings: &LorenzSettings,
    n: usize,
    plain: Option<&[u8]>,
) -> LorenzStream {
    let mut cp = settings.chi_start;
    let mut pp = settings.psi_start;
    let mut mp = settings.mu_start;
    let mut out = LorenzStream {
        chi: Vec::with_capacity(n),
        psi: Vec::with_capacity(n),
        key: Vec::with_capacity(n),
        psi_stepped: Vec::with_capacity(n),
        positions: Vec::with_capacity(n),
    };
    for t in 0..n {
        out.positions.push([
            cp[0], cp[1], cp[2], cp[3], cp[4], mp[0], mp[1], pp[0], pp[1], pp[2], pp[3], pp[4],
        ]);
        let mut chi = 0u8;
        let mut psi = 0u8;
        for j in 0..5 {
            chi |= pins.chi[j][cp[j]] << (4 - j);
            psi |= pins.psi[j][pp[j]] << (4 - j);
        }
        out.chi.push(chi);
        out.psi.push(psi);
        out.key.push(chi ^ psi);
        // Stepping after this character.
        let mu61 = pins.mu[0][mp[0]];
        let mu37 = pins.mu[1][mp[1]];
        let step_psi = match settings.model {
            LorenzModel::Sz40 => mu37 == 1,
            LorenzModel::Sz42a | LorenzModel::Sz42b => {
                let mut lim = pins.chi[1][(cp[1] + CHI_SIZES[1] - 1) % CHI_SIZES[1]];
                if settings.model == LorenzModel::Sz42b {
                    lim ^= pins.psi[0][(pp[0] + PSI_SIZES[0] - 1) % PSI_SIZES[0]];
                }
                if settings.p5 {
                    let p5 = if t >= 2 {
                        plain.map(|p| p[t - 2] & 1).unwrap_or(0)
                    } else {
                        0
                    };
                    lim ^= p5;
                }
                !(mu37 == 0 && lim == 1)
            }
        };
        out.psi_stepped.push(step_psi);
        if step_psi {
            for j in 0..5 {
                pp[j] = (pp[j] + 1) % PSI_SIZES[j];
            }
        }
        if mu61 == 1 {
            mp[1] = (mp[1] + 1) % MU_SIZES[1];
        }
        mp[0] = (mp[0] + 1) % MU_SIZES[0];
        for j in 0..5 {
            cp[j] = (cp[j] + 1) % CHI_SIZES[j];
        }
    }
    out
}

pub fn lorenz_encipher(pins: &LorenzPins, settings: &LorenzSettings, plain: &[u8]) -> Vec<u8> {
    let ks = lorenz_keystream(pins, settings, plain.len(), Some(plain));
    plain.iter().zip(ks.key.iter()).map(|(p, k)| p ^ k).collect()
}

/// Deciphering is the same XOR; with P5 the plaintext is recovered
/// sequentially so the limitation can be evaluated.
pub fn lorenz_decipher(pins: &LorenzPins, settings: &LorenzSettings, cipher: &[u8]) -> Vec<u8> {
    if !settings.p5 {
        return lorenz_encipher(pins, settings, cipher);
    }
    // Sequential: regenerate with plaintext known so far, one char at a
    // time is O(n^2); messages here are short, and correctness beats speed.
    let mut plain = vec![0u8; cipher.len()];
    for t in 0..cipher.len() {
        let ks = lorenz_keystream(pins, settings, t + 1, Some(&plain));
        plain[t] = cipher[t] ^ ks.key[t];
    }
    plain
}

// ------------------------------------------------------------- delta counts
fn delta_bits(z: &[u8], impulse: usize) -> Vec<u8> {
    let bit = 4 - impulse;
    z.windows(2).map(|w| ((w[0] ^ w[1]) >> bit) & 1).collect()
}

fn bitset(bits: &[u8]) -> Vec<u64> {
    let mut out = vec![0u64; bits.len().div_ceil(64)];
    for (i, &b) in bits.iter().enumerate() {
        if b == 1 {
            out[i / 64] |= 1u64 << (i % 64);
        }
    }
    out
}

/// Delta stream of chi wheel j (impulse j+1) for a given start position,
/// as bits: pin[start+t] xor pin[start+t+1].
fn chi_delta_bits(pins: &LorenzPins, j: usize, start: usize, n: usize) -> Vec<u8> {
    let w = &pins.chi[j];
    let s = CHI_SIZES[j];
    (0..n).map(|t| w[(start + t) % s] ^ w[(start + t + 1) % s]).collect()
}

#[derive(Clone, Debug)]
pub struct Count12 {
    /// counts[chi1_start][chi2_start] = dots in dZ1^dZ2^dchi1^dchi2.
    pub counts: Vec<Vec<u32>>,
    pub n_deltas: usize,
    pub top: (u32, usize, usize),
    pub runner_up: u32,
    pub mean: f64,
    pub sd: f64,
}

/// Tutte's 1+2 count over all 41x31 chi1/chi2 start pairs, bitset-fast:
/// dots = n - popcount(dz12 xor dchi1 xor dchi2).
pub fn count12(pins: &LorenzPins, z: &[u8]) -> Count12 {
    count12_range(pins, z, 0, CHI_SIZES[0])
}

pub fn count12_model(pins: &LorenzPins, model: LorenzModel, z: &[u8]) -> Count12 {
    count12_range_model(pins, model, z, 0, CHI_SIZES[0])
}

/// Deltas where the SZ42A limitation pin is active for a candidate chi2
/// start (chi2 pin one position back is a cross): on those deltas psi
/// stepping is governed by mu37 exactly as in SZ40, so Tutte's bias
/// survives at half the sample size. This is the limitation-aware
/// counting Colossus programs had to do; without it the SZ42A count
/// peaks nowhere (verified in the lab).
fn limitation_mask(pins: &LorenzPins, chi2_start: usize, n: usize) -> Vec<u64> {
    let bits: Vec<u8> = (0..n)
        .map(|t| pins.chi[1][(chi2_start + t + CHI_SIZES[1] - 1) % CHI_SIZES[1]])
        .collect();
    bitset(&bits)
}

pub fn count12_range(pins: &LorenzPins, z: &[u8], a0: usize, a1: usize) -> Count12 {
    count12_range_model(pins, LorenzModel::Sz40, z, a0, a1)
}

pub fn count12_range_model(
    pins: &LorenzPins,
    model: LorenzModel,
    z: &[u8],
    a0: usize,
    a1: usize,
) -> Count12 {
    let n = z.len().saturating_sub(1);
    let dz: Vec<u8> = delta_bits(z, 0)
        .iter()
        .zip(delta_bits(z, 1).iter())
        .map(|(a, b)| a ^ b)
        .collect();
    let dzb = bitset(&dz);
    let dc2: Vec<Vec<u64>> = (0..CHI_SIZES[1])
        .map(|s| bitset(&chi_delta_bits(pins, 1, s, n)))
        .collect();
    // SZ42A: per-candidate limitation mask; SZ40: all deltas.
    let masks: Vec<Option<Vec<u64>>> = (0..CHI_SIZES[1])
        .map(|b| match model {
            LorenzModel::Sz42a => Some(limitation_mask(pins, b, n)),
            _ => None,
        })
        .collect();
    let mask_n: Vec<usize> = masks
        .iter()
        .map(|m| match m {
            Some(m) => m.iter().map(|w| w.count_ones() as usize).sum(),
            None => n,
        })
        .collect();
    let mut counts = Vec::new();
    let mut top = (0u32, 0usize, 0usize);
    let mut top_excess = f64::MIN;
    let mut all: Vec<u32> = Vec::new();
    let mut excesses: Vec<(f64, u32)> = Vec::new();
    for a in a0..a1.min(CHI_SIZES[0]) {
        let dc1 = bitset(&chi_delta_bits(pins, 0, a, n));
        let mut row = Vec::with_capacity(CHI_SIZES[1]);
        for (b, dc2b) in dc2.iter().enumerate() {
            let dots = match &masks[b] {
                None => {
                    let mut crosses = 0u32;
                    for w in 0..dzb.len() {
                        crosses += (dzb[w] ^ dc1[w] ^ dc2b[w]).count_ones();
                    }
                    n as u32 - crosses
                }
                Some(mask) => {
                    let mut d = 0u32;
                    for w in 0..dzb.len() {
                        d += (!(dzb[w] ^ dc1[w] ^ dc2b[w]) & mask[w]).count_ones();
                    }
                    d
                }
            };
            row.push(dots);
            all.push(dots);
            // Rank by excess over the candidate's own background
            // (mask sizes differ slightly between chi2 candidates).
            let excess = dots as f64 - mask_n[b] as f64 / 2.0;
            excesses.push((excess, dots));
            if excess > top_excess {
                top_excess = excess;
                top = (dots, a, b);
            }
        }
        counts.push(row);
    }
    let mean = all.iter().map(|&c| c as f64).sum::<f64>() / all.len().max(1) as f64;
    let var = all.iter().map(|&c| (c as f64 - mean).powi(2)).sum::<f64>() / all.len().max(1) as f64;
    excesses.sort_by(|a, b| b.0.total_cmp(&a.0));
    let mean_mask = mask_n.iter().sum::<usize>() / mask_n.len().max(1);
    Count12 {
        counts,
        n_deltas: mean_mask,
        top,
        runner_up: excesses.get(1).map(|e| e.1).unwrap_or(0),
        mean,
        sd: var.sqrt(),
    }
}

/// Single-impulse delta count for chi wheel j over all its starts:
/// dots in dZj xor dchij. Used to set chi3/4/5 after the 1+2 break-in
/// (Colossus ran analogous counts; labelled in docs).
pub fn count_single_chi(pins: &LorenzPins, z: &[u8], j: usize) -> Vec<u32> {
    count_single_chi_model(pins, LorenzModel::Sz40, 0, z, j)
}

pub fn count_single_chi_model(
    pins: &LorenzPins,
    model: LorenzModel,
    chi2_start: usize,
    z: &[u8],
    j: usize,
) -> Vec<u32> {
    let n = z.len().saturating_sub(1);
    let dzb = bitset(&delta_bits(z, j));
    let mask = match model {
        LorenzModel::Sz42a => Some(limitation_mask(pins, chi2_start, n)),
        _ => None,
    };
    (0..CHI_SIZES[j])
        .map(|s| {
            let dc = bitset(&chi_delta_bits(pins, j, s, n));
            match &mask {
                None => {
                    let crosses: u32 = dzb
                        .iter()
                        .zip(dc.iter())
                        .map(|(a, b)| (a ^ b).count_ones())
                        .sum();
                    n as u32 - crosses
                }
                Some(mask) => dzb
                    .iter()
                    .zip(dc.iter())
                    .zip(mask.iter())
                    .map(|((a, b), m)| (!(a ^ b) & m).count_ones())
                    .sum(),
            }
        })
        .collect()
}

pub fn chi_stream(pins: &LorenzPins, chi_start: [usize; 5], n: usize) -> Vec<u8> {
    (0..n)
        .map(|t| {
            let mut c = 0u8;
            for j in 0..5 {
                c |= pins.chi[j][(chi_start[j] + t) % CHI_SIZES[j]] << (4 - j);
            }
            c
        })
        .collect()
}

// ---------------------------------------------------------- language models
fn bigram_lp() -> &'static Vec<Vec<f64>> {
    static LP: OnceLock<Vec<Vec<f64>>> = OnceLock::new();
    LP.get_or_init(|| {
        let p = corpus_plain();
        let mut cnt = vec![vec![0.1f64; 32]; 32];
        for w in p.windows(2) {
            cnt[w[0] as usize][w[1] as usize] += 1.0;
        }
        cnt.iter()
            .map(|row| {
                let total: f64 = row.iter().sum();
                row.iter().map(|c| (c / total).ln()).collect()
            })
            .collect()
    })
}

pub fn plain_score(codes: &[u8]) -> f64 {
    let lp = bigram_lp();
    codes
        .windows(2)
        .map(|w| lp[w[0] as usize][w[1] as usize])
        .sum()
}

/// Total trigram log-likelihood of a teleprinter fragment under the lab
/// corpus model. Used for depth crib-dragging: trigram structure
/// (doubled spaces, common German triples) separates true fragments
/// from the thousands of accidental ones far better than bigrams.
pub fn plain_trigram_score(codes: &[u8]) -> f64 {
    static TRI: OnceLock<Vec<f64>> = OnceLock::new();
    let tri = TRI.get_or_init(|| {
        let p = corpus_plain();
        let mut cnt = vec![0.01f64; 32 * 32 * 32];
        let mut ctx = vec![0.32f64; 32 * 32];
        for w in p.windows(3) {
            cnt[(w[0] as usize) * 1024 + (w[1] as usize) * 32 + w[2] as usize] += 1.0;
            ctx[(w[0] as usize) * 32 + w[1] as usize] += 1.0;
        }
        (0..32 * 32 * 32)
            .map(|i| (cnt[i] / ctx[i / 32]).ln())
            .collect()
    });
    codes
        .windows(3)
        .map(|w| tri[(w[0] as usize) * 1024 + (w[1] as usize) * 32 + w[2] as usize])
        .sum()
}

fn bit_loglik() -> &'static [[f64; 2]; 5] {
    static LL: OnceLock<[[f64; 2]; 5]> = OnceLock::new();
    LL.get_or_init(|| {
        let p = corpus_plain();
        let mut out = [[0.0; 2]; 5];
        for j in 0..5 {
            let ones = p.iter().filter(|&&c| (c >> (4 - j)) & 1 == 1).count() as f64;
            let q = (ones + 1.0) / (p.len() as f64 + 2.0);
            out[j] = [(1.0 - q).ln(), q.ln()];
        }
        out
    })
}

// ------------------------------------------------------------- psi setting
/// Psi steps taken before each character, for a mu start pair. SZ42A
/// limitation needs the chi2 pin stream (known once chi is set); SZ42B/P5
/// are not supported in the attack (stated).
fn steps_before(
    pins: &LorenzPins,
    model: LorenzModel,
    chi2_start: usize,
    mu_start: [usize; 2],
    n: usize,
) -> Vec<usize> {
    let mut mp = mu_start;
    let mut steps = 0usize;
    let mut out = Vec::with_capacity(n);
    for t in 0..n {
        out.push(steps);
        let mu61 = pins.mu[0][mp[0]];
        let mu37 = pins.mu[1][mp[1]];
        let step_psi = match model {
            LorenzModel::Sz40 => mu37 == 1,
            _ => {
                let lim = pins.chi[1][(chi2_start + t + CHI_SIZES[1] - 1) % CHI_SIZES[1]];
                !(mu37 == 0 && lim == 1)
            }
        };
        if step_psi {
            steps += 1;
        }
        if mu61 == 1 {
            mp[1] = (mp[1] + 1) % MU_SIZES[1];
        }
        mp[0] = (mp[0] + 1) % MU_SIZES[0];
    }
    out
}

fn psi_stream(pins: &LorenzPins, psi_start: [usize; 5], sb: &[usize]) -> Vec<u8> {
    sb.iter()
        .map(|&s| {
            let mut v = 0u8;
            for j in 0..5 {
                v |= pins.psi[j][(psi_start[j] + s) % PSI_SIZES[j]] << (4 - j);
            }
            v
        })
        .collect()
}

#[derive(Clone, Debug)]
pub struct PsiCandidate {
    pub mu_start: [usize; 2],
    pub psi_start: [usize; 5],
    pub bit_score: f64,
}

/// Exhaustive mu search over a mu61 range: for each mu pair, each psi
/// wheel start is scored independently by plaintext bit log-likelihood
/// via residue contingency tables. Modern shortcut, labelled.
pub fn psi_search_range(
    pins: &LorenzPins,
    model: LorenzModel,
    chi2_start: usize,
    dechi: &[u8],
    mu61_a: usize,
    mu61_b: usize,
) -> Vec<PsiCandidate> {
    let ll = bit_loglik();
    let n = dechi.len();
    let mut out = Vec::new();
    for mu61 in mu61_a..mu61_b.min(MU_SIZES[0]) {
        for mu37 in 0..MU_SIZES[1] {
            let sb = steps_before(pins, model, chi2_start, [mu61, mu37], n);
            let mut psi_start = [0usize; 5];
            let mut total = 0.0f64;
            for j in 0..5 {
                let size = PSI_SIZES[j];
                // contingency[residue][dechi bit]
                let mut cont = vec![[0u32; 2]; size];
                for t in 0..n {
                    let bit = ((dechi[t] >> (4 - j)) & 1) as usize;
                    cont[sb[t] % size][bit] += 1;
                }
                let mut best = (f64::NEG_INFINITY, 0usize);
                for s in 0..size {
                    let mut score = 0.0f64;
                    for r in 0..size {
                        let pin = pins.psi[j][(s + r) % size] as usize;
                        // plain bit = dechi bit xor pin
                        score += cont[r][0] as f64 * ll[j][pin]
                            + cont[r][1] as f64 * ll[j][1 - pin];
                    }
                    if score > best.0 {
                        best = (score, s);
                    }
                }
                psi_start[j] = best.1;
                total += best.0;
            }
            out.push(PsiCandidate {
                mu_start: [mu61, mu37],
                psi_start,
                bit_score: total,
            });
        }
    }
    out.sort_by(|a, b| b.bit_score.total_cmp(&a.bit_score));
    out
}

/// Coordinate-ascent refinement on the full plaintext bigram score over
/// (mu61, mu37, psi1..5 starts). Modern shortcut, labelled.
pub fn refine_psi(
    pins: &LorenzPins,
    model: LorenzModel,
    chi2_start: usize,
    dechi: &[u8],
    cand: &PsiCandidate,
) -> (PsiCandidate, Vec<u8>, f64) {
    let n = dechi.len();
    let mut mu = cand.mu_start;
    let mut psi = cand.psi_start;
    let eval = |mu: [usize; 2], psi: [usize; 5]| -> (f64, Vec<u8>) {
        let sb = steps_before(pins, model, chi2_start, mu, n);
        let ps = psi_stream(pins, psi, &sb);
        let plain: Vec<u8> = dechi.iter().zip(ps.iter()).map(|(d, p)| d ^ p).collect();
        (plain_score(&plain), plain)
    };
    let (mut cur, mut plain) = eval(mu, psi);
    for _ in 0..10 {
        let mut improved = false;
        for k in 0..2 {
            for v in 0..MU_SIZES[k] {
                if v == mu[k] {
                    continue;
                }
                let mut mu2 = mu;
                mu2[k] = v;
                let (sc, pl) = eval(mu2, psi);
                if sc > cur + 1e-9 {
                    mu = mu2;
                    cur = sc;
                    plain = pl;
                    improved = true;
                }
            }
        }
        for j in 0..5 {
            for v in 0..PSI_SIZES[j] {
                if v == psi[j] {
                    continue;
                }
                let mut psi2 = psi;
                psi2[j] = v;
                let (sc, pl) = eval(mu, psi2);
                if sc > cur + 1e-9 {
                    psi = psi2;
                    cur = sc;
                    plain = pl;
                    improved = true;
                }
            }
        }
        if !improved {
            break;
        }
    }
    (
        PsiCandidate {
            mu_start: mu,
            psi_start: psi,
            bit_score: cand.bit_score,
        },
        plain,
        cur,
    )
}

#[derive(Clone, Debug)]
pub struct LorenzAttack {
    pub count12: Count12,
    pub chi_start: [usize; 5],
    pub single_tops: Vec<(u32, usize, u32)>, // (top count, start, runner-up) per wheel
    pub dechi: Vec<u8>,
    pub mu_start: [usize; 2],
    pub psi_start: [usize; 5],
    pub plain: Vec<u8>,
    pub plain_score: f64,
}

/// Full statistical attack: 1+2 break-in, single-impulse chi setting,
/// de-chi, psi/mu setting. Assumes wheel pin patterns known (the
/// wheel-breaking stage in src/turingery.rs) and SZ40/SZ42A stepping.
pub fn lorenz_attack(pins: &LorenzPins, model: LorenzModel, z: &[u8]) -> LorenzAttack {
    let c12 = count12_model(pins, model, z);
    let single = single_chi_settings(pins, model, z, [c12.top.1, c12.top.2]);
    let mut best: Option<([usize; 5], PsiStage)> = None;
    for cs in single.combinations() {
        let st = psi_stage(pins, model, z, cs);
        if best.as_ref().map(|b| st.score > b.1.score).unwrap_or(true) {
            best = Some((cs, st));
        }
    }
    let (chi_start, st) = best.unwrap();
    let mut single_tops = single.tops;
    for j in 2..5 {
        single_tops[j].1 = chi_start[j];
    }
    LorenzAttack {
        count12: c12,
        chi_start,
        single_tops,
        dechi: st.dechi,
        mu_start: st.cand.mu_start,
        psi_start: st.cand.psi_start,
        plain: st.plain,
        plain_score: st.score,
    }
}

/// Most tied top starts kept per wheel (chi3-chi5).
pub const MAX_TIED_STARTS: usize = 3;

/// Single-impulse chi3-chi5 setting given chi1/chi2. `tops` is (top count,
/// first top start, runner-up count) per wheel, as in `LorenzAttack`.
/// `tied[j-2]` lists every start sharing wheel j's top count (at most
/// `MAX_TIED_STARTS`), lowest index first.
pub struct SingleChi {
    pub chi12: [usize; 2],
    pub tops: Vec<(u32, usize, u32)>,
    pub counts: Vec<Vec<u32>>,
    pub tied: Vec<Vec<usize>>,
}

impl SingleChi {
    /// Every chi start the tied tops allow; the old single choice
    /// (lowest tied index on each wheel) comes first.
    pub fn combinations(&self) -> Vec<[usize; 5]> {
        let mut out = Vec::new();
        for &a in &self.tied[0] {
            for &b in &self.tied[1] {
                for &c in &self.tied[2] {
                    out.push([self.chi12[0], self.chi12[1], a, b, c]);
                }
            }
        }
        out
    }
}

pub fn single_chi_settings(pins: &LorenzPins, model: LorenzModel, z: &[u8], chi12: [usize; 2]) -> SingleChi {
    let mut tops = Vec::new();
    let mut all = Vec::new();
    let mut tied = Vec::new();
    for j in 0..5 {
        let counts = count_single_chi_model(pins, model, chi12[1], z, j);
        let mut idx: Vec<usize> = (0..counts.len()).collect();
        idx.sort_by_key(|&i| std::cmp::Reverse(counts[i]));
        tops.push((counts[idx[0]], idx[0], counts[idx[1]]));
        if j >= 2 {
            tied.push(
                idx.iter()
                    .copied()
                    .take_while(|&i| counts[i] == counts[idx[0]])
                    .take(MAX_TIED_STARTS)
                    .collect(),
            );
        }
        all.push(counts);
    }
    SingleChi { chi12, tops, counts: all, tied }
}

/// De-chi with `chi_start`, then the psi/mu search and refinement of the
/// six best candidates.
pub struct PsiStage {
    pub dechi: Vec<u8>,
    pub cand: PsiCandidate,
    pub plain: Vec<u8>,
    pub score: f64,
}

pub fn psi_stage(pins: &LorenzPins, model: LorenzModel, z: &[u8], chi_start: [usize; 5]) -> PsiStage {
    let chi = chi_stream(pins, chi_start, z.len());
    let dechi: Vec<u8> = z.iter().zip(chi.iter()).map(|(a, b)| a ^ b).collect();
    let cands = psi_search_range(pins, model, chi_start[1], &dechi, 0, MU_SIZES[0]);
    let mut best: Option<(PsiCandidate, Vec<u8>, f64)> = None;
    for cand in cands.iter().take(6) {
        let refined = refine_psi(pins, model, chi_start[1], &dechi, cand);
        if best.as_ref().map(|b| refined.2 > b.2).unwrap_or(true) {
            best = Some(refined);
        }
    }
    let (cand, plain, score) = best.unwrap();
    PsiStage { dechi, cand, plain, score }
}

/// The chi start `lorenz_attack` settles on: with a tied single-wheel top
/// (D171: the lowest index depended on the pattern's rotation), each
/// tied combination goes through the psi stage and the best plaintext
/// score wins (v0.38.16). Without a tie this is the top on every wheel.
pub fn resolve_chi(pins: &LorenzPins, model: LorenzModel, z: &[u8], single: &SingleChi) -> [usize; 5] {
    let combos = single.combinations();
    if combos.len() == 1 {
        return combos[0];
    }
    let mut best = (combos[0], f64::NEG_INFINITY);
    for cs in combos {
        let sc = psi_stage(pins, model, z, cs).score;
        if sc > best.1 {
            best = (cs, sc);
        }
    }
    best.0
}

/// Seeded demo message: pins + settings + plaintext + ciphertext.
pub struct LorenzDemo {
    pub pins: LorenzPins,
    pub settings: LorenzSettings,
    pub plain: Vec<u8>,
    pub cipher: Vec<u8>,
}

pub fn lorenz_demo(seed: u64, model: LorenzModel, p5: bool, len: usize) -> LorenzDemo {
    let pins = generate_pins(seed);
    let settings = demo_settings(seed, model, p5);
    let plain = german_plain(len, crate::machine::seed_offset(seed, 137, 0, corpus_plain_len()));
    let cipher = lorenz_encipher(&pins, &settings, &plain);
    LorenzDemo {
        pins,
        settings,
        plain,
        cipher,
    }
}

/// Break-in reliability: seeded trials at each length; success = 1+2 top
/// pair equals true chi1/chi2 starts.
pub fn lorenz_reliability(seed: u64, lengths: &[usize], trials: usize) -> Vec<(usize, usize, usize)> {
    lengths
        .iter()
        .map(|&len| {
            let mut ok = 0usize;
            for t in 0..trials {
                let s = seed.wrapping_add(1000 * len as u64 + t as u64);
                let d = lorenz_demo(s, LorenzModel::Sz40, false, len);
                let c = count12(&d.pins, &d.cipher);
                if c.top.1 == d.settings.chi_start[0] && c.top.2 == d.settings.chi_start[1] {
                    ok += 1;
                }
            }
            (len, ok, trials)
        })
        .collect()
}

/// Negative control: plaintext XOR random keystream (one-time pad). The
/// 1+2 count should show no peak beyond noise.
pub fn lorenz_otp_control(seed: u64, len: usize) -> Count12 {
    let pins = generate_pins(seed);
    let plain = german_plain(len, 0);
    let mut rng = Rng::new(seed ^ 0x4F54_5000_0000_0001);
    let z: Vec<u8> = plain
        .iter()
        .map(|p| p ^ (rng.below(32) as u8))
        .collect();
    count12(&pins, &z)
}

// ------------------------------------------------------------------- depth
pub struct DepthDemo {
    pub pins: LorenzPins,
    pub settings: LorenzSettings,
    pub plain1: Vec<u8>,
    pub plain2: Vec<u8>,
    pub cipher1: Vec<u8>,
    pub cipher2: Vec<u8>,
    pub xor: Vec<u8>,
    pub key: Vec<u8>,
}

fn abbreviate(text: &str) -> String {
    // Retransmission abbreviation: drop vowels inside longer words and
    // shorten common words -- the class of change in the Aug 1941 depth.
    text.split_whitespace()
        .map(|w| {
            let up = w.to_uppercase();
            match up.as_str() {
                "UND" => "U".to_string(),
                "DER" | "DIE" | "DAS" => "D".to_string(),
                "IST" => "I".to_string(),
                _ if up.len() > 5 => {
                    let mut out = String::new();
                    for (i, c) in up.chars().enumerate() {
                        if i == 0 || !"AEIOU".contains(c) {
                            out.push(c);
                        }
                    }
                    out
                }
                _ => up,
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

pub fn depth_demo(seed: u64, len: usize) -> DepthDemo {
    let pins = generate_pins(seed);
    let settings = demo_settings(seed, LorenzModel::Sz40, false);
    let plain1 = german_plain(len, crate::machine::seed_offset(seed, 71, 0, corpus_plain_len()));
    // Second message: abbreviated retransmission of (mostly) the same
    // text, same wheel starts -- the operator error.
    let text1 = decode_ita2(&plain1);
    let plain2_full = encode_ita2(&abbreviate(&text1));
    let plain2: Vec<u8> = plain2_full.iter().take(len).copied().collect();
    let n = plain1.len().min(plain2.len());
    let plain1 = plain1[..n].to_vec();
    let plain2 = plain2[..n].to_vec();
    let ks = lorenz_keystream(&pins, &settings, n, None);
    let cipher1: Vec<u8> = plain1.iter().zip(ks.key.iter()).map(|(p, k)| p ^ k).collect();
    let cipher2: Vec<u8> = plain2.iter().zip(ks.key.iter()).map(|(p, k)| p ^ k).collect();
    let xor: Vec<u8> = cipher1.iter().zip(cipher2.iter()).map(|(a, b)| a ^ b).collect();
    DepthDemo {
        pins,
        settings,
        plain1,
        plain2,
        cipher1,
        cipher2,
        xor,
        key: ks.key,
    }
}

pub const DEPTH_CRIBS: &[&str] = &[
    "WETTER", "TRUPPEN", "BEFEHL", "MELDUNG", "LAGE", "NORDEN", "MORGEN", "ABEND", "SCHIFF",
    "HAFEN", "WIND", "REGEN", "SICHT", "FEIND", "STRASSE", "WASSER", "EINHEITEN", "KOMMANDANT",
    "VERSORGUNG", "BEOBACHTUNG", "ARTILLERIE", "FLUGZEUG", "NACHRICHT", "STELLUNG",
];

#[derive(Clone, Debug)]
pub struct CribHit {
    pub crib: String,
    pub offset: usize,
    pub derived: Vec<u8>,
    pub score: f64,
    pub matches_truth: bool,
}

/// Crib-dragging on a depth: XOR ^ crib = other plaintext fragment.
/// Scored by the plaintext bigram model; fragments with many non-letter
/// codes are penalised by the model itself (they are rare in plaintext).
pub fn depth_crib_drag(d: &DepthDemo) -> Vec<CribHit> {
    let mut hits = Vec::new();
    for crib_word in DEPTH_CRIBS {
        // Crib as it appears in teleprinter text: doubled space, word,
        // doubled space.
        let crib = encode_ita2(&format!(" {crib_word} "));
        if crib.len() > d.xor.len() {
            continue;
        }
        for offset in 0..=(d.xor.len() - crib.len()) {
            let derived: Vec<u8> = (0..crib.len())
                .map(|i| d.xor[offset + i] ^ crib[i])
                .collect();
            // Plausibility: mostly letters/spaces/shifts.
            let bad = derived
                .iter()
                .filter(|&&c| matches!(c, 0 | 2 | 8))
                .count();
            if bad > 0 {
                continue;
            }
            let score = plain_trigram_score(&derived);
            let matches_truth = derived[..] == d.plain2[offset..offset + crib.len()]
                || derived[..] == d.plain1[offset..offset + crib.len()];
            hits.push(CribHit {
                crib: crib_word.to_string(),
                offset,
                derived,
                score,
                matches_truth,
            });
        }
    }
    hits.sort_by(|a, b| b.score.total_cmp(&a.score));
    hits.truncate(12);
    hits
}

/// Tutte's structure hunt: write the delta of keystream impulse 1 in
/// rows of a candidate period and measure how uneven the per-column dot
/// rates are (chi-square-like score). At period 41 the columns split by
/// the fixed delta-chi1 pattern: columns where delta-chi1 = 0 inherit
/// the psi-stands-still bias (~75% dots), columns where it is 1 invert
/// it (~25%). Wrong periods wash out to ~50% everywhere.
pub fn key_period_scan(key: &[u8], impulse: usize, max_period: usize) -> Vec<(usize, f64)> {
    let bit = 4 - impulse;
    let delta: Vec<u8> = key
        .windows(2)
        .map(|w| ((w[0] ^ w[1]) >> bit) & 1)
        .collect();
    (2..=max_period)
        .map(|period| {
            let mut dots = vec![0usize; period];
            let mut total = vec![0usize; period];
            for (t, &d) in delta.iter().enumerate() {
                total[t % period] += 1;
                if d == 0 {
                    dots[t % period] += 1;
                }
            }
            let mean = dots.iter().sum::<usize>() as f64 / delta.len().max(1) as f64;
            let score: f64 = (0..period)
                .map(|c| {
                    let rate = dots[c] as f64 / total[c].max(1) as f64;
                    total[c] as f64 * (rate - mean).powi(2)
                })
                .sum::<f64>()
                / (mean * (1.0 - mean)).max(1e-9);
            (period, score)
        })
        .collect()
}

pub fn starts_string(s: &LorenzSettings) -> String {
    format!(
        "chi {:?} psi {:?} mu {:?}",
        s.chi_start, s.psi_start, s.mu_start
    )
}

pub fn pins_string(wheel: &[u8]) -> String {
    wheel
        .iter()
        .map(|&p| if p == 1 { 'x' } else { '.' })
        .collect()
}
