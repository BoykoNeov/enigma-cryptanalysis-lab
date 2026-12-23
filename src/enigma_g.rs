//! Enigma G31 / G312 -- the Abwehr "counter machine"
//! (Zaehlwerksmaschine), Bletchley's "11-15-17 machine".
//!
//! Historical model (wirings and turnover letters as published by
//! Crypto Museum's Enigma G31 / G312 / wiring pages):
//!
//! * Three cipher rotors I, II, III carrying 17, 15 and 11 turnover
//!   notches respectively -- hence "11-15-17" -- plus a settable,
//!   *driven* reflector (UKW): four windows in all. There is NO
//!   plugboard. A counter and a hand crank (for winding the rotors
//!   back) complete the machine; neither affects encipherment.
//! * Stepping is by cogwheels/pinions, not by the Wehrmacht pawl
//!   mechanism, so there is no double-stepping anomaly. A common
//!   description says the rotors "counter-rotate": that is wrong as
//!   stated -- the pinions between rotors counter-rotate, but all
//!   four window letters advance in the same direction (+1).
//! * Entry wheel (ETW) wiring QWERTZUIOASDFGHJKPYXCVBNML (keyboard
//!   order), unlike the Wehrmacht machine's straight-through ETW.
//! * Two wiring sets are modelled: set 0, the G31 standard wiring
//!   (A28 / G31 default), and set 1, the G312 wiring of the Abwehr
//!   machine whose traffic Bletchley read. In both sets the UKW
//!   wiring is an involution with no fixed points, so encipherment
//!   is reciprocal and no letter enciphers to itself.
//! * Ring settings (Ringstellung) exist per cipher rotor; the UKW
//!   has a settable window position but no ring.
//! * Turnover is specified by *window letter*: the letters listed in
//!   [`TURNOVER`] are the window letters at which that rotor carries
//!   its left neighbour, whichever slot the rotor sits in. (The
//!   physical notch positions on the rotor body differ; the window
//!   letters are what stepping uses.)
//!
//! Abwehr procedure modelled in [`demo`]: the daily key is rotor
//! order + ring settings + Grundstellung (four window letters,
//! UKW included). The operator picks a random four-letter message
//! key, enciphers it TWICE at the Grundstellung to form the
//! eight-letter indicator, then sets the rotors to the message key
//! and enciphers the body. The receiver reverses this. The doubled
//! indicator was the weakness Knox exploited by "rodding"; that
//! attack is narrative only here -- the attack implemented below is
//! the modern exhaustive one (see below).
//!
//! Stepping model (stated as modelled; the cogwheel coupling is
//! represented as motion propagating only through a moving rotor):
//! before the signal passes, the right rotor always advances; the
//! middle advances iff the right rotor's *pre-step* window letter
//! is a turnover letter of the rotor in the right slot; the left
//! advances iff the middle advances AND the middle's pre-step
//! window letter is a turnover letter of the middle-slot rotor;
//! the UKW advances iff the left advances AND the left's pre-step
//! window letter is a turnover letter of the left-slot rotor. All
//! advancing window letters increase by 1 mod 26. Because the
//! notches are so numerous, the middle rotor advances on roughly
//! 42-65% of keypresses (vs 1/26 for Wehrmacht Enigma), the left
//! on roughly 24-38%, and even the reflector moves often -- the
//! whole machine churns, which is exactly what the cogwheel drive
//! was for.
//!
//! Signal path: key -> ETW -> right, middle, left rotors
//! (offset = window - ring) -> UKW (offset = UKW window) -> left,
//! middle, right rotors inversely -> ETW inversely -> lamp.
//!
//! Attack scope, honestly: [`attack`] is exhaustive search over
//! rotor order (6) and starting position (26^4) with wiring set
//! and ring settings assumed known (e.g. from a captured daily
//! key), scored by quadgrams. That is 2.7M candidates -- trivial
//! for a computer, and the reason the missing plugboard matters so
//! much: with no plugboard there is nothing else to search.
//! [`wehrmacht_contrast`] measures the same-length comparison
//! against Wehrmacht Enigma I (known order+rings, 10 plug pairs
//! unknown) both with position-only search and with the lab's
//! hill-climbing attack; whatever it measures is what it reports.

use crate::analysis::{quadgram_score, CORPUS};
use crate::attacks::hill_attack;
use crate::machine::{
    clean_text, core_letter, encipher, plug_from_pairs, Rng, Settings, Tables,
};
use std::sync::OnceLock;

pub const WIRING_SET_NAMES: [&str; 2] = [
    "G31 standard (A28/G31 default)",
    "G312 (Abwehr machine at Bletchley)",
];
pub const ROTOR_NAMES_G: [&str; 3] = ["I", "II", "III"];
/// Turnover window letters per rotor I, II, III.
pub const TURNOVER: [&str; 3] = [
    "SUVWZABCEFGIKLOPQ", // I: 17
    "STVYZACDFGHKMNQ",   // II: 15
    "UWXAEFHKMNR",       // III: 11
];
pub const NOTCH_COUNTS: [usize; 3] = [17, 15, 11];
pub const ETW: &str = "QWERTZUIOASDFGHJKPYXCVBNML";

/// Rotor wirings [wiring set][rotor I/II/III].
const ROTOR_WIRING_G: [[&str; 3]; 2] = [
    [
        "LPGSZMHAEOQKVXRFYBUTNICJDW",
        "SLVGBTFXJQOHEWIRZYAMKPCNDU",
        "CJGDPSHKTURAWZXFMYNQOBVLIE",
    ],
    [
        "DMTWSILRUYQNKFEJCAZBPGXOHV",
        "HQZGPJTMOBLNCIFDYAWVEUSRKX",
        "UQNTLSZFMREHDPXKIBVYGJCWOA",
    ],
];
/// Reflector (UKW) wiring per wiring set. Both are involutions
/// with no fixed points (asserted in the tests).
const UKW_WIRING: [&str; 2] = [
    "IMETCGFRAYSQBZXWLHKDVUPOJN",
    "RULQMZJSYGOCETKWDAHNBXPVIF",
];

const fn turnover_table() -> [[bool; 26]; 3] {
    let mut t = [[false; 26]; 3];
    let mut r = 0;
    while r < 3 {
        let bytes = TURNOVER[r].as_bytes();
        let mut i = 0;
        while i < bytes.len() {
            t[r][(bytes[i] - b'A') as usize] = true;
            i += 1;
        }
        r += 1;
    }
    t
}
const TURNOVER_SET: [[bool; 26]; 3] = turnover_table();

/// Shifted permutation tables. `fwd[set][rotor][offset][x]` is the
/// letter leaving a rotor whose (window - ring) = offset; the UKW
/// table is shifted by its window position the same way.
struct GTables {
    fwd: [[[[u8; 26]; 26]; 3]; 2],
    inv: [[[[u8; 26]; 26]; 3]; 2],
    ukw: [[[u8; 26]; 26]; 2],
    etw: [u8; 26],
    etw_inv: [u8; 26],
}

fn shifted(wiring: &str) -> ([[u8; 26]; 26], [[u8; 26]; 26]) {
    let mut w = [0u8; 26];
    let mut wi = [0u8; 26];
    for (i, c) in wiring.bytes().enumerate() {
        w[i] = c - b'A';
        wi[(c - b'A') as usize] = i as u8;
    }
    let mut fwd = [[0u8; 26]; 26];
    let mut inv = [[0u8; 26]; 26];
    for off in 0..26i32 {
        for x in 0..26i32 {
            fwd[off as usize][x as usize] =
                (w[(x + off).rem_euclid(26) as usize] as i32 - off).rem_euclid(26) as u8;
            inv[off as usize][x as usize] =
                (wi[(x + off).rem_euclid(26) as usize] as i32 - off).rem_euclid(26) as u8;
        }
    }
    (fwd, inv)
}

fn tables() -> &'static GTables {
    static TABLES: OnceLock<GTables> = OnceLock::new();
    TABLES.get_or_init(|| {
        let mut fwd = [[[[0u8; 26]; 26]; 3]; 2];
        let mut inv = [[[[0u8; 26]; 26]; 3]; 2];
        let mut ukw = [[[0u8; 26]; 26]; 2];
        for set in 0..2 {
            for r in 0..3 {
                let (f, i) = shifted(ROTOR_WIRING_G[set][r]);
                fwd[set][r] = f;
                inv[set][r] = i;
            }
            ukw[set] = shifted(UKW_WIRING[set]).0;
        }
        let mut etw = [0u8; 26];
        let mut etw_inv = [0u8; 26];
        // ETW lists the keys in contact order: key Q is wired to contact
        // A, W to B, and so on. So a key enters at its index in ETW
        // (etw_inv) and a contact lights the key it lists (etw).
        for (i, c) in ETW.bytes().enumerate() {
            etw[i] = c - b'A';
            etw_inv[(c - b'A') as usize] = i as u8;
        }
        GTables {
            fwd,
            inv,
            ukw,
            etw,
            etw_inv,
        }
    })
}

#[derive(Clone, Debug, PartialEq)]
pub struct GSettings {
    /// Wiring set: 0 = G31 standard, 1 = G312.
    pub wiring: usize,
    /// Rotor ids (0=I, 1=II, 2=III) left, middle, right.
    pub order: [usize; 3],
    /// Ring settings left, middle, right, 0..25.
    pub rings: [u8; 3],
    /// Window positions UKW, left, middle, right, 0..25.
    pub pos: [u8; 4],
}

#[derive(Clone, Debug)]
pub struct GTrace {
    pub input: u8,
    pub output: u8,
    pub pos_before: [u8; 4],
    pub pos_after: [u8; 4],
    /// Which windows advanced, in UKW, left, middle, right order.
    pub moved: [bool; 4],
    /// (stage label, letter) in signal order: key, ETW, right
    /// rotor, middle rotor, left rotor, reflector UKW, left rotor
    /// back, middle rotor back, right rotor back, ETW back / lamp.
    pub stages: Vec<(&'static str, u8)>,
}

/// One cogwheel stepping event, applied BEFORE the signal passes.
/// `pos` is UKW, left, middle, right; `order` is left, middle,
/// right rotor ids. Returns which windows advanced (UKW, left,
/// middle, right order). Motion propagates only through a moving
/// rotor: the left can advance only on a keypress where the middle
/// advances, and the UKW only where the left advances. There is no
/// double-stepping anomaly.
pub fn step(pos: &mut [u8; 4], order: [usize; 3]) -> [bool; 4] {
    let mut moved = [false, false, false, true]; // right always
    moved[2] = TURNOVER_SET[order[2]][pos[3] as usize];
    moved[1] = moved[2] && TURNOVER_SET[order[1]][pos[2] as usize];
    moved[0] = moved[1] && TURNOVER_SET[order[0]][pos[1] as usize];
    for i in 0..4 {
        if moved[i] {
            pos[i] = (pos[i] + 1) % 26;
        }
    }
    moved
}

/// Encipher one letter from `s.pos`, returning the full signal-path
/// trace. Does not mutate `s`; caller adopts `trace.pos_after`.
pub fn press(s: &GSettings, input: u8) -> GTrace {
    let t = tables();
    let set = s.wiring % 2;
    let pos_before = s.pos;
    let mut pos = s.pos;
    let moved = step(&mut pos, s.order);
    // Offsets per slot left/middle/right, and the UKW offset.
    let off = [
        (pos[1] + 26 - s.rings[0]) % 26,
        (pos[2] + 26 - s.rings[1]) % 26,
        (pos[3] + 26 - s.rings[2]) % 26,
    ];
    let mut stages: Vec<(&'static str, u8)> = Vec::with_capacity(10);
    let mut x = input % 26;
    stages.push(("key", x));
    x = t.etw_inv[x as usize];
    stages.push(("ETW", x));
    let labels_fwd = ["right rotor", "middle rotor", "left rotor"];
    for (k, slot) in [2usize, 1, 0].iter().enumerate() {
        x = t.fwd[set][s.order[*slot]][off[*slot] as usize][x as usize];
        stages.push((labels_fwd[k], x));
    }
    x = t.ukw[set][pos[0] as usize][x as usize];
    stages.push(("reflector UKW", x));
    let labels_back = ["left rotor back", "middle rotor back", "right rotor back"];
    for (k, slot) in [0usize, 1, 2].iter().enumerate() {
        x = t.inv[set][s.order[*slot]][off[*slot] as usize][x as usize];
        stages.push((labels_back[k], x));
    }
    x = t.etw[x as usize];
    stages.push(("ETW back / lamp", x));
    GTrace {
        input: input % 26,
        output: x,
        pos_before,
        pos_after: pos,
        moved,
        stages,
    }
}

/// Encipher (== decipher) a whole text starting at `s.pos`.
/// Returns the output and the final window positions.
pub fn encipher_g(s: &GSettings, text: &[u8]) -> (Vec<u8>, [u8; 4]) {
    let mut cur = s.clone();
    let mut out = Vec::with_capacity(text.len());
    for &ch in text {
        let tr = press(&cur, ch);
        cur.pos = tr.pos_after;
        out.push(tr.output);
    }
    (out, cur.pos)
}

/// The six rotor orders (left, middle, right).
pub fn orders() -> Vec<[usize; 3]> {
    vec![
        [0, 1, 2],
        [0, 2, 1],
        [1, 0, 2],
        [1, 2, 0],
        [2, 0, 1],
        [2, 1, 0],
    ]
}

// ------------------------------------------------------------ demo

fn corpus_plain(len: usize, seed: u64) -> Vec<u8> {
    let pool = clean_text(CORPUS);
    let offset = (seed % pool.len() as u64) as usize;
    (0..len).map(|i| pool[(offset + i) % pool.len()]).collect()
}

#[derive(Clone, Debug)]
pub struct GDemo {
    /// Daily key; `daily.pos` is the Grundstellung.
    pub daily: GSettings,
    /// The operator's random four-letter message key (UKW, L, M, R).
    pub msgkey: [u8; 4],
    /// Message key enciphered twice at the Grundstellung (8 letters).
    pub indicator: Vec<u8>,
    pub plain: Vec<u8>,
    /// Body enciphered with the rotors set to the message key.
    pub cipher: Vec<u8>,
}

fn build_demo(daily: GSettings, msgkey: [u8; 4], plain: Vec<u8>) -> GDemo {
    let doubled: Vec<u8> = msgkey.iter().chain(msgkey.iter()).copied().collect();
    let indicator = encipher_g(&daily, &doubled).0;
    let body = GSettings {
        pos: msgkey,
        ..daily.clone()
    };
    let cipher = encipher_g(&body, &plain).0;
    GDemo {
        daily,
        msgkey,
        indicator,
        plain,
        cipher,
    }
}

/// Seeded Abwehr demo: rotor order, rings, Grundstellung and
/// message key from `seed`; plaintext from the lab corpus (clean
/// letters, offset by seed, cycling). Corpus provenance: see
/// analysis.rs (period-style German composed for this lab).
pub fn demo(seed: u64, len: usize, wiring: usize) -> GDemo {
    let mut rng = Rng::new(seed ^ 0x454E_4947_4D41_4731); // "ENIGMAG1"
    let order = orders()[rng.below(6)];
    let rings = [
        rng.below(26) as u8,
        rng.below(26) as u8,
        rng.below(26) as u8,
    ];
    let grund = [
        rng.below(26) as u8,
        rng.below(26) as u8,
        rng.below(26) as u8,
        rng.below(26) as u8,
    ];
    let msgkey = [
        rng.below(26) as u8,
        rng.below(26) as u8,
        rng.below(26) as u8,
        rng.below(26) as u8,
    ];
    let daily = GSettings {
        wiring: wiring % 2,
        order,
        rings,
        pos: grund,
    };
    build_demo(daily, msgkey, corpus_plain(len, seed))
}

/// Same seeded daily key / message key / indicator as [`demo`],
/// but enciphering the given text (cleaned to letters; if it
/// cleans to nothing, the demo plaintext of length `len` is used).
pub fn encipher_text(seed: u64, len: usize, wiring: usize, text: &str) -> GDemo {
    let d = demo(seed, len, wiring);
    let plain = clean_text(text);
    if plain.is_empty() {
        return d;
    }
    build_demo(d.daily, d.msgkey, plain)
}

// ------------------------------------------------------------ stepping stats

#[derive(Clone, Debug)]
pub struct StepStats {
    pub n: usize,
    /// Advance counts over `n` steps, UKW, left, middle, right.
    pub advance: [u64; 4],
    /// Counts of the 16 moved-patterns; index bits read as the
    /// binary number UKW L M R (e.g. 0b0001 = right only,
    /// 0b1111 = all four). Only 1, 3, 7 and 15 can occur, since
    /// motion propagates only through a moving rotor.
    pub patterns: [u64; 16],
    /// Steps to return to the start position (the stepping map is
    /// a permutation of the 26^4 positions, so this is at most
    /// 456,976); 0 if not found within that cap.
    pub cycle: u64,
    /// Approximate long-run advance probabilities, UKW, left,
    /// middle, right: right = 1, middle = notches_R/26,
    /// left = middle * notches_M/26, UKW = left * notches_L/26.
    /// Labelled approximate: it treats successive turnover events
    /// as independent, though the long-run frequencies in fact
    /// converge to these values.
    pub theory: [f64; 4],
}

pub fn stepping_stats(order: [usize; 3], start: [u8; 4], n: usize) -> StepStats {
    let mut pos = start;
    let mut advance = [0u64; 4];
    let mut patterns = [0u64; 16];
    for _ in 0..n {
        let moved = step(&mut pos, order);
        let mut idx = 0usize;
        for i in 0..4 {
            if moved[i] {
                advance[i] += 1;
            }
            idx = idx * 2 + moved[i] as usize;
        }
        patterns[idx] += 1;
    }
    // Cycle length from the start position, independent of n.
    let mut pos = start;
    let mut cycle = 0u64;
    for i in 1..=456_976u64 {
        step(&mut pos, order);
        if pos == start {
            cycle = i;
            break;
        }
    }
    let t_mid = NOTCH_COUNTS[order[2]] as f64 / 26.0;
    let t_left = t_mid * NOTCH_COUNTS[order[1]] as f64 / 26.0;
    let t_ukw = t_left * NOTCH_COUNTS[order[0]] as f64 / 26.0;
    StepStats {
        n,
        advance,
        patterns,
        cycle,
        theory: [t_ukw, t_left, t_mid, 1.0],
    }
}

// ------------------------------------------------------------ keyspace

#[derive(Clone, Debug)]
pub struct GKeyspace {
    pub orders: u128,    // 6
    pub rings: u128,     // 26^3
    pub positions: u128, // 26^4 (UKW included)
    /// Nominal total 6 * 26^3 * 26^4. Nominal: a ring+position
    /// shift together preserves a rotor's electrical offset but
    /// changes its turnover timing, so the factors are not fully
    /// independent over a long message.
    pub total: u128,
    /// Wehrmacht Enigma I 10-pair plugboard combinations.
    pub wehrmacht_plug10: u128,
    /// Wehrmacht total from machine::keyspace() (60 orders,
    /// effective rings 26^2, positions 26^3, 10 plug pairs) --
    /// the plugboard alone dwarfs the whole G keyspace.
    pub wehrmacht_total: u128,
}

pub fn keyspace() -> GKeyspace {
    let w = crate::machine::keyspace();
    let orders = 6u128;
    let rings = 26u128.pow(3);
    let positions = 26u128.pow(4);
    GKeyspace {
        orders,
        rings,
        positions,
        total: orders * rings * positions,
        wehrmacht_plug10: w.plugboard_10,
        wehrmacht_total: w.total_approx,
    }
}

// ------------------------------------------------------------ attack

#[derive(Clone, Debug)]
pub struct GAttack {
    pub order: [usize; 3],
    /// Recovered starting window positions, UKW, left, middle, right.
    pub pos: [u8; 4],
    /// Quadgram score of the best candidate's decrypted prefix.
    pub score: f64,
    /// Full decryption at the best candidate.
    pub plain: Vec<u8>,
    /// Candidates examined (456,976 per order searched).
    pub candidates: u64,
}

/// Exhaustive start-position search for one rotor order: all 26^4
/// starting positions, decrypting the first `score_len` ciphertext
/// letters (clamped to the ciphertext length) and keeping the best
/// quadgram score. Wiring set and rings are assumed known. The
/// scoring loop reuses one buffer and allocates nothing per
/// candidate.
pub fn attack_chunk(
    cipher: &[u8],
    wiring: usize,
    rings: [u8; 3],
    order: [usize; 3],
    score_len: usize,
) -> GAttack {
    let t = tables();
    let set = wiring % 2;
    let sl = score_len.min(cipher.len());
    // Slot tables (left/middle/right) and turnover sets per slot.
    let fwd_r = &t.fwd[set][order[2]];
    let fwd_m = &t.fwd[set][order[1]];
    let fwd_l = &t.fwd[set][order[0]];
    let inv_r = &t.inv[set][order[2]];
    let inv_m = &t.inv[set][order[1]];
    let inv_l = &t.inv[set][order[0]];
    let ukw = &t.ukw[set];
    let turn_r = &TURNOVER_SET[order[2]];
    let turn_m = &TURNOVER_SET[order[1]];
    let turn_l = &TURNOVER_SET[order[0]];
    let ct = &cipher[..sl];
    let mut buf = vec![0u8; sl];
    let mut best_score = f64::NEG_INFINITY;
    let mut best_pos = [0u8; 4];
    let mut candidates = 0u64;
    for start_ukw in 0..26u8 {
        for start_l in 0..26u8 {
            for start_m in 0..26u8 {
                for start_r in 0..26u8 {
                    candidates += 1;
                    let (mut p_ukw, mut p_l, mut p_m, mut p_r) =
                        (start_ukw, start_l, start_m, start_r);
                    // Electrical offsets, advanced in step with the
                    // windows to avoid a subtraction per letter.
                    let mut o_l = (p_l + 26 - rings[0]) % 26;
                    let mut o_m = (p_m + 26 - rings[1]) % 26;
                    let mut o_r = (p_r + 26 - rings[2]) % 26;
                    for (i, &c) in ct.iter().enumerate() {
                        // Stepping (pre-step windows decide carries).
                        let move_m = turn_r[p_r as usize];
                        let move_l = move_m && turn_m[p_m as usize];
                        let move_ukw = move_l && turn_l[p_l as usize];
                        p_r = if p_r == 25 { 0 } else { p_r + 1 };
                        o_r = if o_r == 25 { 0 } else { o_r + 1 };
                        if move_m {
                            p_m = if p_m == 25 { 0 } else { p_m + 1 };
                            o_m = if o_m == 25 { 0 } else { o_m + 1 };
                        }
                        if move_l {
                            p_l = if p_l == 25 { 0 } else { p_l + 1 };
                            o_l = if o_l == 25 { 0 } else { o_l + 1 };
                        }
                        if move_ukw {
                            p_ukw = if p_ukw == 25 { 0 } else { p_ukw + 1 };
                        }
                        let mut x = t.etw_inv[c as usize];
                        x = fwd_r[o_r as usize][x as usize];
                        x = fwd_m[o_m as usize][x as usize];
                        x = fwd_l[o_l as usize][x as usize];
                        x = ukw[p_ukw as usize][x as usize];
                        x = inv_l[o_l as usize][x as usize];
                        x = inv_m[o_m as usize][x as usize];
                        x = inv_r[o_r as usize][x as usize];
                        buf[i] = t.etw[x as usize];
                    }
                    let score = quadgram_score(&buf);
                    if score > best_score {
                        best_score = score;
                        best_pos = [start_ukw, start_l, start_m, start_r];
                    }
                }
            }
        }
    }
    let settings = GSettings {
        wiring: set,
        order,
        rings,
        pos: best_pos,
    };
    GAttack {
        order,
        pos: best_pos,
        score: best_score,
        plain: encipher_g(&settings, cipher).0,
        candidates,
    }
}

/// Exhaustive attack over one known order, or all six orders when
/// `known_order` is `None`. Wiring set and rings assumed known.
pub fn attack(
    cipher: &[u8],
    wiring: usize,
    rings: [u8; 3],
    known_order: Option<[usize; 3]>,
    score_len: usize,
) -> GAttack {
    let search: Vec<[usize; 3]> = match known_order {
        Some(o) => vec![o],
        None => orders(),
    };
    let mut best: Option<GAttack> = None;
    let mut candidates = 0u64;
    for order in search {
        let chunk = attack_chunk(cipher, wiring, rings, order, score_len);
        candidates += chunk.candidates;
        if best.as_ref().map_or(true, |b| chunk.score > b.score) {
            best = Some(chunk);
        }
    }
    let mut best = best.expect("at least one order searched");
    best.candidates = candidates;
    best
}

#[derive(Clone, Debug)]
pub struct TrialRow {
    pub len: usize,
    /// Trials where order and starting position were both exact.
    pub exact: usize,
    pub trials: usize,
}

/// Repeated seeded trials of the unknown-order+start attack with
/// rings known. Cost: `trials` x 6 chunks per length, scoring on
/// at most 160 letters -- keep trial counts modest in a browser.
pub fn attack_trials(seed: u64, lens: &[usize], trials: usize, wiring: usize) -> Vec<TrialRow> {
    lens.iter()
        .map(|&len| {
            let mut exact = 0usize;
            for trial in 0..trials {
                let trial_seed = seed
                    ^ (len as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15)
                    ^ (trial as u64).wrapping_mul(0xBF58_476D_1CE4_E5B9);
                let d = demo(trial_seed, len, wiring);
                let atk = attack(
                    &d.cipher,
                    wiring,
                    d.daily.rings,
                    None,
                    len.min(160),
                );
                if atk.order == d.daily.order && atk.pos == d.msgkey {
                    exact += 1;
                }
            }
            TrialRow {
                len,
                exact,
                trials,
            }
        })
        .collect()
}

// ------------------------------------------------------------ Wehrmacht contrast

#[derive(Clone, Debug)]
pub struct Contrast {
    pub len: usize,
    /// Enigma G (G312, unknown order+start, rings known):
    /// plaintext match % over the full message.
    pub g_match_pct: f64,
    /// Quadgram score of the best G candidate's scored prefix
    /// (first min(len,160) letters).
    pub g_score: f64,
    pub g_candidates: u64,
    /// Wehrmacht Enigma I, exhaustive position search with NO
    /// plugboard recovery (identity plug): match % / quadgram
    /// score over the full message.
    pub w_posonly_match_pct: f64,
    pub w_posonly_score: f64,
    /// Wehrmacht with the lab's hill-climbing attack (known order
    /// I,II,III and rings; plugboard climbed) at `len` letters.
    pub w_hill_match_pct: f64,
    pub w_hill_score: f64,
    /// Same hill-climbing attack at 600 letters (same settings,
    /// longer text from the same corpus offset).
    pub w_hill600_match_pct: f64,
}

fn match_pct(a: &[u8], b: &[u8]) -> f64 {
    if b.is_empty() {
        return 0.0;
    }
    let n = a.len().min(b.len());
    let hits = (0..n).filter(|&i| a[i] == b[i]).count();
    100.0 * hits as f64 / b.len() as f64
}

/// Same-length German plaintext through both machines, attacked
/// with comparable knowledge. G side: G312 wiring, unknown order
/// and start, rings known (daily key). Wehrmacht side: Enigma I
/// rotors I,II,III, reflector B, rings known, 10 seeded plug pairs
/// and start position unknown. Results are measured as they come
/// out -- if the hill-climb recovers the Wehrmacht message at
/// `len` already, that is the reported result.
pub fn wehrmacht_contrast(t: &Tables, seed: u64, len: usize) -> Contrast {
    // G side.
    let g = demo(seed, len, 1);
    let ga = attack(&g.cipher, 1, g.daily.rings, None, len.min(160));

    // Wehrmacht side: seeded rings/position/plugboard, same plain.
    let mut rng = Rng::new(seed ^ 0x5745_4852_4D41_4348); // "WEHRMACH"
    let rings = [
        rng.below(26) as u8,
        rng.below(26) as u8,
        rng.below(26) as u8,
    ];
    let pos = [
        rng.below(26) as u8,
        rng.below(26) as u8,
        rng.below(26) as u8,
    ];
    let mut letters_pool: Vec<u8> = (0..26u8).collect();
    rng.shuffle(&mut letters_pool);
    let pairs: Vec<(u8, u8)> = (0..10)
        .map(|i| (letters_pool[2 * i], letters_pool[2 * i + 1]))
        .collect();
    let ws = Settings {
        rotors: [0, 1, 2],
        reflector: 0,
        rings,
        pos,
        plug: plug_from_pairs(&pairs),
        ..Default::default()
    };
    let w_cipher = encipher(t, &ws, &g.plain).0;

    // Position-only search, identity plugboard.
    let mut w_posonly_score = f64::NEG_INFINITY;
    let mut w_posonly_plain: Vec<u8> = Vec::new();
    let mut trial = Settings {
        rotors: [0, 1, 2],
        reflector: 0,
        rings,
        ..Default::default()
    };
    let mut buf = vec![0u8; w_cipher.len()];
    for l in 0..26u8 {
        for m in 0..26u8 {
            for r in 0..26u8 {
                trial.pos = [l, m, r];
                let mut p = trial.pos;
                for (i, &c) in w_cipher.iter().enumerate() {
                    crate::machine::step(trial.rotors, &mut p);
                    buf[i] = core_letter(t, &trial, p, c);
                }
                let score = quadgram_score(&buf);
                if score > w_posonly_score {
                    w_posonly_score = score;
                    w_posonly_plain = buf.clone();
                }
            }
        }
    }

    // Hill-climbing attack at len, and again at 600 letters.
    let hill = hill_attack(t, &w_cipher, &[[0, 1, 2]], 0, rings, 40, 8);
    let (w_hill_match_pct, w_hill_score) = match hill.first() {
        Some(h) => (match_pct(&h.plain, &g.plain), h.score),
        None => (0.0, f64::NEG_INFINITY),
    };
    let plain600 = if len >= 600 {
        g.plain[..600].to_vec()
    } else {
        corpus_plain(600, seed)
    };
    let cipher600 = encipher(t, &ws, &plain600).0;
    let hill600 = hill_attack(t, &cipher600, &[[0, 1, 2]], 0, rings, 40, 8);
    let w_hill600_match_pct = match hill600.first() {
        Some(h) => match_pct(&h.plain, &plain600),
        None => 0.0,
    };

    Contrast {
        len,
        g_match_pct: match_pct(&ga.plain, &g.plain),
        g_score: ga.score,
        g_candidates: ga.candidates,
        w_posonly_match_pct: match_pct(&w_posonly_plain, &g.plain),
        w_posonly_score,
        w_hill_match_pct,
        w_hill_score,
        w_hill600_match_pct,
    }
}

/// Control: attack a G312 demo ciphertext with the wrong (G31
/// standard) wiring, unknown order+start, rings known. Returns
/// (best quadgram score, plaintext match %) -- both should be at
/// chance level, showing the exhaustive search finds nothing when
/// the wiring itself is wrong.
pub fn wrong_wiring_control(seed: u64, len: usize) -> (f64, f64) {
    let d = demo(seed, len, 1);
    let atk = attack(&d.cipher, 0, d.daily.rings, None, len.min(160));
    (atk.score, match_pct(&atk.plain, &d.plain))
}
