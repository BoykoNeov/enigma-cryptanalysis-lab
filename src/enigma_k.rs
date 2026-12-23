//! Commercial Enigma K (A27, 1927) and Swiss K -- the plugboard-less
//! commercial family, completing the lab's Enigma line-up
//! (I/M3/M4, Abwehr G, now K).
//!
//! Historical model (wirings, turnover letters and ETW/UKW as
//! published by Crypto Museum's Enigma K / Swiss-K / wiring pages,
//! measured from surviving machines; the Swiss set is the known
//! Swiss Air Force rewiring -- Army and Foreign Ministry wirings
//! are not publicly known and are not invented here):
//!
//! * Three cipher rotors I, II, III (any order, each used once),
//!   ring settings, and a SETTABLE reflector (UKW): its window
//!   position is part of the key (26 settings) but in standard
//!   stepping it does NOT move during encipherment -- the
//!   signature difference from Wehrmacht fixed UKW-B/C and from
//!   the Abwehr G's driven UKW. The UKW also carries a ring
//!   setting; electrically only (window - ring) matters, so the
//!   676 nominal (window, ring) pairs collapse to 26 offsets
//!   (asserted in the anchors).
//! * NO plugboard. Entry wheel (ETW) wiring
//!   QWERTZUIOASDFGHJKPYXCVBNML (keyboard order), as on the G.
//! * Turnover window letters Y (I), E (II), N (III) -- one notch
//!   per rotor, same for commercial and Swiss sets. Standard
//!   stepping is the Wehrmacht pawl mechanism, double-stepping
//!   anomaly included; rotor period 26*25*26 = 16,900.
//! * Swiss Army modified stepping (1941, after the Swiss learned
//!   France had read some traffic; Army machines only): the
//!   right rotor is stationary, the middle steps every keypress,
//!   the left steps when the middle stands at its turnover
//!   letter, and the UKW steps when the left steps from its
//!   turnover letter. Modelled in that stated form (an odometer
//!   over UKW/L/M, period 26^3 = 17,576, right rotor fixed);
//!   sources describe the modification in these terms but the
//!   exact pawl geometry is not documented in the sources used,
//!   so this is labelled a modelled interpretation. The attack
//!   below covers standard stepping; Army stepping is
//!   encipher/visualise only, stated in the UI.
//! * Commercial K and Swiss K differ ONLY in rotor wiring: ETW,
//!   UKW, turnover letters and mechanics are shared. The Swiss
//!   rewired all three cipher rotors on delivery because the
//!   seller knew the commercial wiring.
//!
//! Procedure modelled in [`demo`] (labelled): daily key = rotor
//! order + ring settings + UKW ring/window + Grundstellung
//! (L, M, R windows). The operator picks a three-letter message
//! key, enciphers it twice at the Grundstellung to form a
//! six-letter indicator, then sets L/M/R to the message key
//! (UKW unchanged) and enciphers the body. This follows
//! contemporary Enigma practice; a precisely documented
//! commercial-K indicator procedure was not available in the
//! sources used, so it is presented as a modelled procedure,
//! not a historical claim. Swiss wartime traffic was read by
//! several belligerents (German, French, British and American
//! reading is reported in the literature); narrative only.
//!
//! Attack scope, honestly: [`attack`] is exhaustive search over
//! rotor order (6) x UKW offset (26) x start position (26^3)
//! with wiring variant, stepping mode (standard) and ring
//! settings assumed known (e.g. from a captured daily key),
//! scored by quadgrams: 2,741,856 candidates. Unknown UKW
//! setting therefore costs exactly x26 over known UKW -- the
//! settable reflector is nearly free to the attacker. With
//! rings also unknown the effective trajectory space is
//! 6 * 26^6 = 1,853,494,656 (see [`effective_trajectories`]): exact
//! equivalences (UKW window/ring, left window/ring) reduce the
//! nominal 6 * 26^8, but the remaining ~1.85e9 trajectories are
//! not exhaustively searched here; that limit is stated, not
//! hidden. [`wehrmacht_contrast`] measures the same-length
//! comparison against Wehrmacht Enigma I with the same seeded
//! Wehrmacht setup as the G contrast (v0.9), so the numbers
//! reconcile across tabs.

use crate::analysis::{quadgram_score, CORPUS};
use crate::attacks::hill_attack;
use crate::machine::{
    clean_text, core_letter, encipher, plug_from_pairs, Rng, Settings, Tables,
};
use std::sync::OnceLock;

pub const VARIANT_NAMES: [&str; 2] = [
    "Commercial Enigma K (standard wiring)",
    "Swiss K (Air Force rewiring)",
];
pub const ROTOR_NAMES_K: [&str; 3] = ["I", "II", "III"];
/// Turnover window letters per rotor I, II, III (both variants).
pub const TURNOVER: [u8; 3] = [24, 4, 13]; // Y, E, N
pub const ETW: &str = "QWERTZUIOASDFGHJKPYXCVBNML";
/// Reflector wiring, shared by commercial and Swiss K. An
/// involution with no fixed points (asserted in tests).
pub const UKW_WIRING: &str = "IMETCGFRAYSQBZXWLHKDVUPOJN";

/// Rotor wirings [variant][rotor I/II/III], published values.
const ROTOR_WIRING_K: [[&str; 3]; 2] = [
    // Commercial K standard wiring (also Enigma D; G31 default
    // set in enigma_g.rs is the same three wirings).
    [
        "LPGSZMHAEOQKVXRFYBUTNICJDW",
        "SLVGBTFXJQOHEWIRZYAMKPCNDU",
        "CJGDPSHKTURAWZXFMYNQOBVLIE",
    ],
    // Swiss K, Swiss Air Force rewiring (only publicly known
    // Swiss set).
    [
        "PEZUOHXSCVFMTBGLRINQJWAYDK",
        "ZOUESYDKFWPCIQXHMVBLGNJRAT",
        "EHRVXGAOBQUSIMZFLYNWKTPDJC",
    ],
];

pub const STEP_STANDARD: usize = 0;
pub const STEP_SWISS_ARMY: usize = 1;
pub const STEPPING_NAMES: [&str; 2] = [
    "standard pawl stepping (double-stepping)",
    "Swiss Army modified stepping (1941, modelled)",
];

struct KTables {
    fwd: [[[[u8; 26]; 26]; 3]; 2],
    inv: [[[[u8; 26]; 26]; 3]; 2],
    ukw: [[u8; 26]; 26],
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

fn tables() -> &'static KTables {
    static TABLES: OnceLock<KTables> = OnceLock::new();
    TABLES.get_or_init(|| {
        let mut fwd = [[[[0u8; 26]; 26]; 3]; 2];
        let mut inv = [[[[0u8; 26]; 26]; 3]; 2];
        for v in 0..2 {
            for r in 0..3 {
                let (f, i) = shifted(ROTOR_WIRING_K[v][r]);
                fwd[v][r] = f;
                inv[v][r] = i;
            }
        }
        let ukw = shifted(UKW_WIRING).0;
        let mut etw = [0u8; 26];
        let mut etw_inv = [0u8; 26];
        // ETW lists the keys in contact order: key Q is wired to contact
        // A, W to B, and so on. So a key enters at its index in ETW
        // (etw_inv) and a contact lights the key it lists (etw).
        for (i, c) in ETW.bytes().enumerate() {
            etw[i] = c - b'A';
            etw_inv[(c - b'A') as usize] = i as u8;
        }
        KTables {
            fwd,
            inv,
            ukw,
            etw,
            etw_inv,
        }
    })
}

#[derive(Clone, Debug, PartialEq)]
pub struct KSettings {
    /// Variant: 0 = commercial K, 1 = Swiss K (Air Force wiring).
    pub variant: usize,
    /// Stepping: STEP_STANDARD or STEP_SWISS_ARMY.
    pub stepping: usize,
    /// Rotor ids (0=I, 1=II, 2=III) left, middle, right.
    pub order: [usize; 3],
    /// Ring settings left, middle, right, 0..25.
    pub rings: [u8; 3],
    /// UKW ring setting, 0..25.
    pub ukw_ring: u8,
    /// Window positions UKW, left, middle, right, 0..25.
    pub pos: [u8; 4],
}

impl KSettings {
    /// Electrical UKW offset: only (window - ring) matters.
    pub fn ukw_offset(&self) -> u8 {
        (self.pos[0] + 26 - self.ukw_ring) % 26
    }
}

#[derive(Clone, Debug)]
pub struct KTrace {
    pub input: u8,
    pub output: u8,
    pub pos_before: [u8; 4],
    pub pos_after: [u8; 4],
    /// Which windows advanced, UKW, left, middle, right order.
    pub moved: [bool; 4],
    /// (stage label, letter): key, ETW, right, middle, left,
    /// reflector UKW, left back, middle back, right back,
    /// ETW back / lamp. No plugboard stage -- there is none.
    pub stages: Vec<(&'static str, u8)>,
}

/// One stepping event, applied BEFORE the signal passes.
/// `pos` is UKW, left, middle, right; `order` is left, middle,
/// right rotor ids. Returns which windows advanced (UKW, L, M, R).
///
/// Standard: Wehrmacht pawl logic with turnover letters Y/E/N.
/// If the middle rotor stands at its turnover letter, middle and
/// left step (the double-step); if the right stands at its
/// turnover letter, the middle steps; the right always steps.
/// The UKW never moves.
///
/// Swiss Army (modelled): right stationary; middle always steps;
/// left steps iff the middle's pre-step window is its turnover
/// letter; UKW steps iff the left steps and the left's pre-step
/// window is its turnover letter.
pub fn step(pos: &mut [u8; 4], order: [usize; 3], stepping: usize) -> [bool; 4] {
    let mut moved = [false; 4];
    if stepping == STEP_SWISS_ARMY {
        moved[2] = true; // middle always
        moved[1] = pos[2] == TURNOVER[order[1]];
        moved[0] = moved[1] && pos[1] == TURNOVER[order[0]];
    } else {
        let mid_turn = pos[2] == TURNOVER[order[1]];
        let right_turn = pos[3] == TURNOVER[order[2]];
        if mid_turn {
            moved[2] = true;
            moved[1] = true;
        }
        if right_turn {
            moved[2] = true;
        }
        moved[3] = true;
    }
    for i in 0..4 {
        if moved[i] {
            pos[i] = (pos[i] + 1) % 26;
        }
    }
    moved
}

/// Stepping period from a start position (steps to return to it),
/// capped at 26^4. Standard: 16,900 (UKW fixed). Swiss Army
/// modelled: 17,576 (right fixed).
pub fn period(order: [usize; 3], stepping: usize, start: [u8; 4]) -> u64 {
    let mut pos = start;
    for i in 1..=456_976u64 {
        step(&mut pos, order, stepping);
        if pos == start {
            return i;
        }
    }
    0
}

/// Two message keys (L, M, R windows) are equivalent when one
/// keypress takes them to the same windows. Stepping happens before
/// the signal, so the ciphertext is identical from the first letter
/// on and no ciphertext-only search can tell them apart. Standard
/// stepping double-steps the middle rotor, so a key one behind on
/// the left two rotors with the middle at its turnover letter has a
/// twin: 1,300 of the 17,576 keys per rotor order (7.4%). Swiss
/// Army stepping is an odometer and has none.
pub fn equivalent_start(order: [usize; 3], stepping: usize, a: [u8; 3], b: [u8; 3]) -> bool {
    let mut pa = [0, a[0], a[1], a[2]];
    let mut pb = [0, b[0], b[1], b[2]];
    step(&mut pa, order, stepping);
    step(&mut pb, order, stepping);
    pa == pb
}

/// Encipher one letter from `s.pos`, full signal-path trace.
/// Does not mutate `s`; caller adopts `trace.pos_after`.
pub fn press(s: &KSettings, input: u8) -> KTrace {
    let t = tables();
    let v = s.variant % 2;
    let pos_before = s.pos;
    let mut pos = s.pos;
    let moved = step(&mut pos, s.order, s.stepping);
    let off = [
        (pos[1] + 26 - s.rings[0]) % 26,
        (pos[2] + 26 - s.rings[1]) % 26,
        (pos[3] + 26 - s.rings[2]) % 26,
    ];
    let ukw_off = (pos[0] + 26 - s.ukw_ring) % 26;
    let mut stages: Vec<(&'static str, u8)> = Vec::with_capacity(10);
    let mut x = input % 26;
    stages.push(("key", x));
    x = t.etw_inv[x as usize];
    stages.push(("ETW", x));
    let labels_fwd = ["right rotor", "middle rotor", "left rotor"];
    for (k, slot) in [2usize, 1, 0].iter().enumerate() {
        x = t.fwd[v][s.order[*slot]][off[*slot] as usize][x as usize];
        stages.push((labels_fwd[k], x));
    }
    x = t.ukw[ukw_off as usize][x as usize];
    stages.push(("reflector UKW", x));
    let labels_back = ["left rotor back", "middle rotor back", "right rotor back"];
    for (k, slot) in [0usize, 1, 2].iter().enumerate() {
        x = t.inv[v][s.order[*slot]][off[*slot] as usize][x as usize];
        stages.push((labels_back[k], x));
    }
    x = t.etw[x as usize];
    stages.push(("ETW back / lamp", x));
    KTrace {
        input: input % 26,
        output: x,
        pos_before,
        pos_after: pos,
        moved,
        stages,
    }
}

/// Encipher (== decipher) a whole text starting at `s.pos`.
pub fn encipher_k(s: &KSettings, text: &[u8]) -> (Vec<u8>, [u8; 4]) {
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
pub struct KDemo {
    /// Daily key; `daily.pos` is [UKW window, Grundstellung L/M/R].
    pub daily: KSettings,
    /// Operator's random three-letter message key (L, M, R).
    pub msgkey: [u8; 3],
    /// Message key enciphered twice at the Grundstellung.
    pub indicator: Vec<u8>,
    pub plain: Vec<u8>,
    /// Body enciphered at the message key, UKW unchanged.
    pub cipher: Vec<u8>,
}

fn build_demo(daily: KSettings, msgkey: [u8; 3], plain: Vec<u8>) -> KDemo {
    let doubled: Vec<u8> = msgkey.iter().chain(msgkey.iter()).copied().collect();
    let indicator = encipher_k(&daily, &doubled).0;
    let body = KSettings {
        pos: [daily.pos[0], msgkey[0], msgkey[1], msgkey[2]],
        ..daily.clone()
    };
    let cipher = encipher_k(&body, &plain).0;
    KDemo {
        daily,
        msgkey,
        indicator,
        plain,
        cipher,
    }
}

/// Seeded demo: order, rings, UKW ring/window, Grundstellung and
/// message key from `seed`; plaintext from the lab corpus
/// (period-style German composed for this lab; see analysis.rs).
pub fn demo(seed: u64, len: usize, variant: usize, stepping: usize) -> KDemo {
    let mut rng = Rng::new(seed ^ 0x454E_4947_4D41_4B31); // "ENIGMAK1"
    let order = orders()[rng.below(6)];
    let rings = [
        rng.below(26) as u8,
        rng.below(26) as u8,
        rng.below(26) as u8,
    ];
    let ukw_ring = rng.below(26) as u8;
    let pos = [
        rng.below(26) as u8,
        rng.below(26) as u8,
        rng.below(26) as u8,
        rng.below(26) as u8,
    ];
    let msgkey = [
        rng.below(26) as u8,
        rng.below(26) as u8,
        rng.below(26) as u8,
    ];
    let daily = KSettings {
        variant: variant % 2,
        stepping: stepping % 2,
        order,
        rings,
        ukw_ring,
        pos,
    };
    build_demo(daily, msgkey, corpus_plain(len, seed))
}

/// Same seeded daily key / message key / indicator as [`demo`],
/// enciphering the given text instead.
pub fn encipher_text(
    seed: u64,
    len: usize,
    variant: usize,
    stepping: usize,
    text: &str,
) -> KDemo {
    let d = demo(seed, len, variant, stepping);
    let plain = clean_text(text);
    if plain.is_empty() {
        return d;
    }
    build_demo(d.daily, d.msgkey, plain)
}

// ------------------------------------------------------------ keyspace

#[derive(Clone, Debug)]
pub struct KeyspaceRow {
    pub name: &'static str,
    pub orders: u128,
    /// Ring factor as counted in `total` (see `note`).
    pub rings: u128,
    /// Start-position factor as counted in `total`.
    pub positions: u128,
    /// Reflector/Greek factor as counted in `total`.
    pub reflector: u128,
    /// Plugboard factor (10 pairs where fitted, else 1).
    pub plugboard: u128,
    pub total: u128,
    pub log10: f64,
    pub note: &'static str,
}

/// Keyspace comparison across the lab's Enigma variants. Every
/// factor is stated; conventions differ per machine and the note
/// says how. K/Swiss nominal total counts UKW window (in
/// positions) and UKW ring (reflector factor) separately --
/// electrically they collapse (see module docs), and with the
/// left window/ring equivalence the effective K trajectory
/// space is 6 * 26^6.
pub fn keyspace_rows() -> Vec<KeyspaceRow> {
    let plug10 = crate::machine::plugboard_combinations(10);
    let mk = |name, orders, rings, positions, reflector, plugboard, note| {
        let total = orders * rings * positions * reflector * plugboard;
        KeyspaceRow {
            name,
            orders,
            rings,
            positions,
            reflector,
            plugboard,
            total,
            log10: (total as f64).log10(),
            note,
        }
    };
    vec![
        mk(
            "Commercial Enigma K",
            6,
            26u128.pow(3),
            26u128.pow(4),
            26,
            1,
            "nominal: orders x rings x (UKW+L+M+R windows) x UKW ring; no plugboard",
        ),
        mk(
            "Swiss K",
            6,
            26u128.pow(3),
            26u128.pow(4),
            26,
            1,
            "same mechanics, Swiss rewiring; Army stepping changes motion, not count",
        ),
        mk(
            "Enigma I (Wehrmacht)",
            60,
            26u128.pow(2),
            26u128.pow(3),
            2,
            plug10,
            "effective rings 26^2 (left ring absorbed exactly); reflector B/C x2; 10 plug pairs",
        ),
        mk(
            "Enigma M4 (naval)",
            336,
            26u128.pow(2),
            26u128.pow(3),
            104,
            plug10,
            "336 orders from I-VIII; reflector factor = 2 thin x 2 Greek x 26 Greek positions",
        ),
        mk(
            "Abwehr Enigma G",
            6,
            26u128.pow(3),
            26u128.pow(4),
            1,
            1,
            "driven UKW window counted in positions; no plugboard (v0.9 accounting)",
        ),
    ]
}

/// Effective K trajectory space after exact equivalences:
/// order (6) x UKW offset (26) x rotor electrical offsets
/// (26^3) x middle/right window phases (26^2); the left window
/// is redundant given its offset (nothing left of it steps in
/// standard mode, UKW fixed). = 6 * 26^6. An upper bound: the 650
/// twin pairs per order (see [`equivalent_start`]) are not merged.
pub fn effective_trajectories() -> u128 {
    6 * 26u128.pow(6)
}

// ------------------------------------------------------------ attack

#[derive(Clone, Debug)]
pub struct KAttack {
    pub order: [usize; 3],
    /// Recovered UKW electrical offset (window - ring).
    pub ukw_offset: u8,
    /// Recovered start windows L, M, R.
    pub pos: [u8; 3],
    pub score: f64,
    pub plain: Vec<u8>,
    pub candidates: u64,
}

/// Exhaustive chunk: one rotor order, all UKW offsets in
/// `ukw_offsets` (all 26 for unknown UKW, one for known), all
/// 26^3 start positions. Variant and rings assumed known;
/// standard stepping. Scores the first `score_len` letters.
pub fn attack_chunk(
    cipher: &[u8],
    variant: usize,
    rings: [u8; 3],
    order: [usize; 3],
    ukw_offsets: &[u8],
    score_len: usize,
) -> KAttack {
    let t = tables();
    let v = variant % 2;
    let sl = score_len.min(cipher.len());
    let fwd_r = &t.fwd[v][order[2]];
    let fwd_m = &t.fwd[v][order[1]];
    let fwd_l = &t.fwd[v][order[0]];
    let inv_r = &t.inv[v][order[2]];
    let inv_m = &t.inv[v][order[1]];
    let inv_l = &t.inv[v][order[0]];
    let turn_m = TURNOVER[order[1]];
    let turn_r = TURNOVER[order[2]];
    let ct = &cipher[..sl];
    let mut buf = vec![0u8; sl];
    let mut best_score = f64::NEG_INFINITY;
    let mut best = (0u8, [0u8; 3]);
    let mut candidates = 0u64;
    for &ukw_off in ukw_offsets {
        let ukw = &t.ukw[ukw_off as usize];
        for start_l in 0..26u8 {
            for start_m in 0..26u8 {
                for start_r in 0..26u8 {
                    candidates += 1;
                    let (mut p_l, mut p_m, mut p_r) = (start_l, start_m, start_r);
                    let mut o_l = (p_l + 26 - rings[0]) % 26;
                    let mut o_m = (p_m + 26 - rings[1]) % 26;
                    let mut o_r = (p_r + 26 - rings[2]) % 26;
                    for (i, &c) in ct.iter().enumerate() {
                        // Standard pawl stepping, pre-step windows.
                        let mid_turn = p_m == turn_m;
                        let right_turn = p_r == turn_r;
                        if mid_turn {
                            p_m = if p_m == 25 { 0 } else { p_m + 1 };
                            o_m = if o_m == 25 { 0 } else { o_m + 1 };
                            p_l = if p_l == 25 { 0 } else { p_l + 1 };
                            o_l = if o_l == 25 { 0 } else { o_l + 1 };
                        }
                        if right_turn {
                            p_m = if p_m == 25 { 0 } else { p_m + 1 };
                            o_m = if o_m == 25 { 0 } else { o_m + 1 };
                        }
                        p_r = if p_r == 25 { 0 } else { p_r + 1 };
                        o_r = if o_r == 25 { 0 } else { o_r + 1 };
                        let mut x = t.etw_inv[c as usize];
                        x = fwd_r[o_r as usize][x as usize];
                        x = fwd_m[o_m as usize][x as usize];
                        x = fwd_l[o_l as usize][x as usize];
                        x = ukw[x as usize];
                        x = inv_l[o_l as usize][x as usize];
                        x = inv_m[o_m as usize][x as usize];
                        x = inv_r[o_r as usize][x as usize];
                        buf[i] = t.etw[x as usize];
                    }
                    let score = quadgram_score(&buf);
                    if score > best_score {
                        best_score = score;
                        best = (ukw_off, [start_l, start_m, start_r]);
                    }
                }
            }
        }
    }
    // Full decryption at the best candidate. UKW window/ring are
    // reported as the offset representative (ring A).
    let settings = KSettings {
        variant: v,
        stepping: STEP_STANDARD,
        order,
        rings,
        ukw_ring: 0,
        pos: [best.0, best.1[0], best.1[1], best.1[2]],
    };
    KAttack {
        order,
        ukw_offset: best.0,
        pos: best.1,
        score: best_score,
        plain: encipher_k(&settings, cipher).0,
        candidates,
    }
}

/// Exhaustive attack: one known order or all six; UKW offset
/// unknown (all 26) or known. Variant + rings assumed known,
/// standard stepping.
pub fn attack(
    cipher: &[u8],
    variant: usize,
    rings: [u8; 3],
    known_order: Option<[usize; 3]>,
    known_ukw_offset: Option<u8>,
    score_len: usize,
) -> KAttack {
    let search: Vec<[usize; 3]> = match known_order {
        Some(o) => vec![o],
        None => orders(),
    };
    let ukw_offsets: Vec<u8> = match known_ukw_offset {
        Some(u) => vec![u % 26],
        None => (0..26).collect(),
    };
    let mut best: Option<KAttack> = None;
    let mut candidates = 0u64;
    for order in search {
        let chunk = attack_chunk(cipher, variant, rings, order, &ukw_offsets, score_len);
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
    pub exact: usize,
    pub trials: usize,
}

/// Seeded trials of the unknown order+UKW+start attack, rings
/// known, alternating variants. Cost: trials x 6 chunks.
pub fn attack_trials(seed: u64, lens: &[usize], trials: usize) -> Vec<TrialRow> {
    lens.iter()
        .map(|&len| {
            let mut exact = 0usize;
            for trial in 0..trials {
                let trial_seed = seed
                    ^ (len as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15)
                    ^ (trial as u64).wrapping_mul(0xBF58_476D_1CE4_E5B9);
                let variant = trial % 2;
                let d = demo(trial_seed, len, variant, STEP_STANDARD);
                let atk = attack(
                    &d.cipher,
                    variant,
                    d.daily.rings,
                    None,
                    None,
                    len.min(120),
                );
                if atk.order == d.daily.order
                    && equivalent_start(d.daily.order, STEP_STANDARD, atk.pos, d.msgkey)
                    && atk.ukw_offset == d.daily.ukw_offset()
                {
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

/// Negative control: Swiss K ciphertext attacked as commercial K
/// (or vice versa), unknown order+UKW+start, rings known.
/// Returns (best score, plaintext match %).
pub fn wrong_variant_control(seed: u64, len: usize, variant: usize) -> (f64, f64) {
    let d = demo(seed, len, variant, STEP_STANDARD);
    let atk = attack(
        &d.cipher,
        1 - (variant % 2),
        d.daily.rings,
        None,
        None,
        len.min(120),
    );
    (atk.score, match_pct(&atk.plain, &d.plain))
}

fn match_pct(a: &[u8], b: &[u8]) -> f64 {
    if b.is_empty() {
        return 0.0;
    }
    let n = a.len().min(b.len());
    let hits = (0..n).filter(|&i| a[i] == b[i]).count();
    100.0 * hits as f64 / b.len() as f64
}

// ------------------------------------------------------------ Wehrmacht contrast

#[derive(Clone, Debug)]
pub struct Contrast {
    pub len: usize,
    /// Enigma K (variant as given, unknown order+UKW+start,
    /// rings known): plaintext match %.
    pub k_match_pct: f64,
    pub k_score: f64,
    pub k_candidates: u64,
    /// Same K attack with UKW offset known: candidates (x26
    /// fewer) and match %.
    pub k_known_ukw_match_pct: f64,
    pub k_known_ukw_candidates: u64,
    /// Wehrmacht Enigma I, position-only exhaustive, plugboard
    /// unknown and not recovered.
    pub w_posonly_match_pct: f64,
    pub w_posonly_score: f64,
    /// Wehrmacht hill-climbing plugboard attack at `len`, and at
    /// 600 chars. Same seeded Wehrmacht setup as the G contrast
    /// (enigma_g::wehrmacht_contrast) at the same seed/length,
    /// so these rows reconcile with the Abwehr tab.
    pub w_hill_match_pct: f64,
    pub w_hill_score: f64,
    pub w_hill600_match_pct: f64,
}

pub fn wehrmacht_contrast(t: &Tables, seed: u64, len: usize, variant: usize) -> Contrast {
    let d = demo(seed, len, variant, STEP_STANDARD);
    let ka = attack(&d.cipher, variant, d.daily.rings, None, None, len.min(120));
    let ka_known = attack(
        &d.cipher,
        variant,
        d.daily.rings,
        None,
        Some(d.daily.ukw_offset()),
        len.min(120),
    );

    // Wehrmacht side: identical construction to enigma_g's
    // contrast (same RNG stream, same plaintext), so at equal
    // seed/length the Wehrmacht rows match the Abwehr tab.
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
    let w_cipher = encipher(t, &ws, &d.plain).0;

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

    let hill = hill_attack(t, &w_cipher, &[[0, 1, 2]], 0, rings, 40, 8);
    let (w_hill_match_pct, w_hill_score) = match hill.first() {
        Some(h) => (match_pct(&h.plain, &d.plain), h.score),
        None => (0.0, f64::NEG_INFINITY),
    };
    let plain600 = if len >= 600 {
        d.plain[..600].to_vec()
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
        k_match_pct: match_pct(&ka.plain, &d.plain),
        k_score: ka.score,
        k_candidates: ka.candidates,
        k_known_ukw_match_pct: match_pct(&ka_known.plain, &d.plain),
        k_known_ukw_candidates: ka_known.candidates,
        w_posonly_match_pct: match_pct(&w_posonly_plain, &d.plain),
        w_posonly_score,
        w_hill_match_pct,
        w_hill_score,
        w_hill600_match_pct,
    }
}
