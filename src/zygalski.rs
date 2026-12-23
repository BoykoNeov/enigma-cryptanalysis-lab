//! Zygalski sheets simulator: the Polish method end-to-end.
//!
//! Historical frame (see docs/MODEL.md for sources and caveats):
//! - Era 0, before 15 Sep 1938: one daily Grundstellung for the whole net,
//!   message key enciphered twice. Rejewski's characteristic (cycle
//!   structure of the AD/BE/CF indicator maps) is plugboard-independent;
//!   a card catalogue of characteristics identified order + effective
//!   Grundstellung.
//! - Era 1, 15 Sep 1938 - 30 Apr 1940: each operator chose his own
//!   Grundstellung per message and sent it in the clear, followed by the
//!   doubled message key. The characteristic method died (every message
//!   has a different Grundstellung); Zygalski's perforated sheets used
//!   "females" (samice: indicator letters 1=4, 2=5 or 3=6) to recover
//!   the ring settings: each female constrains the core position
//!   (Grundstellung - rings) to the ~40% of positions where a female is
//!   possible, and stacking sheets shifted by each message's
//!   Grundstellung left a single aperture at the true rings.
//! - Era 2, from 1 May 1940: message key enciphered once only. No
//!   females, no characteristic: the method is dead. Implemented as a
//!   negative control.
//!
//! The stack here is computed exactly in the core (candidate ring
//! settings tested against every female with exact stepping), which is
//! what the paper sheets approximated physically. Catalogue hole counts
//! use the historical sheet convention: holes where a type 1-4 female is
//! possible on the 26x26 (middle x right) grid for a fixed left
//! position, stepping computed from that window (rings AAA convention);
//! the physical sheets duplicated the grid to 51x51 so they could be
//! slid, giving ~1000 holes per sheet.

use crate::analysis::quadgram_score;
use crate::attacks::{cycle_lengths, swap_partners};
use crate::machine::*;
use crate::pool_text;
use std::collections::HashMap;

pub const ERA_CHARACTERISTIC: u32 = 0; // pre-15-Sep-1938 daily Grundstellung
pub const ERA_SHEETS: u32 = 1; // Sep 1938 - Apr 1940, Grundstellung in clear
pub const ERA_POST1940: u32 = 2; // key enciphered once: method dead

/// Rotor orders for a pool: 0 = I-III only (6 orders, pre-Dec-1938),
/// 1 = I-V (60 orders, after rotors IV/V were issued).
pub fn era_orders(pool: u32) -> Vec<[usize; 3]> {
    let n = if pool == 0 { 3 } else { 5 };
    let mut v = Vec::new();
    for a in 0..n {
        for b in 0..n {
            for c in 0..n {
                if a != b && b != c && a != c {
                    v.push([a, b, c]);
                }
            }
        }
    }
    v
}

#[derive(Clone, Debug)]
pub struct DayMessage {
    /// Grundstellung used for the indicator. Sent in clear in eras 1/2;
    /// the shared daily Grundstellung in era 0 (not sent).
    pub grund: [u8; 3],
    pub key: [u8; 3],
    /// Era 0/1: 6-letter double-enciphered key. Era 2: 3-letter key
    /// enciphered once.
    pub indicator: Vec<u8>,
    pub plain: Vec<u8>,
    pub cipher: Vec<u8>,
}

#[derive(Clone, Debug)]
pub struct Day {
    pub era: u32,
    pub seed: u64,
    pub order: [usize; 3],
    pub rings: [u8; 3],
    pub plug: [u8; 26],
    /// Daily Grundstellung (era 0 only; eras 1/2 choose per message).
    pub daily_grund: [u8; 3],
    pub messages: Vec<DayMessage>,
}

/// What the attacker sees: era, indicators (with clear Grundstellungen
/// in eras 1/2) and message bodies. No settings, no plaintext.
#[derive(Clone, Debug)]
pub struct PublicDay {
    pub era: u32,
    pub grund: Vec<Option<[u8; 3]>>,
    pub indicator: Vec<Vec<u8>>,
    pub cipher: Vec<Vec<u8>>,
}

impl Day {
    pub fn public(&self) -> PublicDay {
        PublicDay {
            era: self.era,
            grund: self
                .messages
                .iter()
                .map(|m| {
                    if self.era == ERA_CHARACTERISTIC {
                        None
                    } else {
                        Some(m.grund)
                    }
                })
                .collect(),
            indicator: self.messages.iter().map(|m| m.indicator.clone()).collect(),
            cipher: self.messages.iter().map(|m| m.cipher.clone()).collect(),
        }
    }
    pub fn day_settings(&self, pos: [u8; 3]) -> Settings {
        Settings {
            rotors: self.order,
            rings: self.rings,
            pos,
            plug: self.plug,
            ..Default::default()
        }
    }
}

const LAZY_POOL: [&str; 16] = [
    "AAA", "QWE", "ABC", "XYZ", "ASD", "WER", "RTZ", "HIT", "MAX", "OTTO", "LIS", "EVA", "ICH",
    "DUX", "AAA", "QWE",
];

fn random_key(rng: &mut Rng, lazy: bool) -> [u8; 3] {
    if lazy && rng.below(100) < 35 {
        let c = clean_text(LAZY_POOL[rng.below(LAZY_POOL.len())]);
        [c[0], c[1], c[2]]
    } else {
        [
            rng.below(26) as u8,
            rng.below(26) as u8,
            rng.below(26) as u8,
        ]
    }
}

/// Seeded day-traffic generator. Daily key: rotor order from the era
/// pool, ring settings, plugboard (7 pairs: era-typical, the count rose
/// from about five toward ten across 1938-39), reflector B assumed.
/// Messages are generated sequentially, so a day with fewer messages is
/// a prefix of a longer day with the same seed.
pub fn generate_day(
    t: &Tables,
    seed: u64,
    era: u32,
    n_messages: usize,
    lazy: bool,
    pool: u32,
) -> Day {
    let mut rng = Rng::new(
        seed.wrapping_mul(2_654_435_761)
            .wrapping_add(era as u64 * 97 + pool as u64),
    );
    let orders = era_orders(pool);
    let order = orders[rng.below(orders.len())];
    let rings = [
        rng.below(26) as u8,
        rng.below(26) as u8,
        rng.below(26) as u8,
    ];
    let daily_grund = [
        rng.below(26) as u8,
        rng.below(26) as u8,
        rng.below(26) as u8,
    ];
    let mut letters26: Vec<u8> = (0..26).collect();
    rng.shuffle(&mut letters26);
    let pairs: Vec<(u8, u8)> = (0..7)
        .map(|i| (letters26[2 * i], letters26[2 * i + 1]))
        .collect();
    let plug = plug_from_pairs(&pairs);
    let mut day = Day {
        era,
        seed,
        order,
        rings,
        plug,
        daily_grund,
        messages: Vec::new(),
    };
    for _ in 0..n_messages {
        let grund = if era == ERA_CHARACTERISTIC {
            daily_grund
        } else {
            [
                rng.below(26) as u8,
                rng.below(26) as u8,
                rng.below(26) as u8,
            ]
        };
        let key = random_key(&mut rng, lazy);
        let ind_plain: Vec<u8> = if era == ERA_POST1940 {
            key.to_vec()
        } else {
            vec![key[0], key[1], key[2], key[0], key[1], key[2]]
        };
        let (indicator, _) = encipher(t, &day.day_settings(grund), &ind_plain);
        let body_len = 48 + rng.below(49);
        let plain = pool_text(body_len, rng.below(crate::SENTENCES.len()));
        let (cipher, _) = encipher(t, &day.day_settings(key), &plain);
        day.messages.push(DayMessage {
            grund,
            key,
            indicator,
            plain,
            cipher,
        });
    }
    day
}

// ---------------------------------------------------------------- females

#[derive(Clone, Debug)]
pub struct Female {
    pub msg: usize,
    /// 0 = letters 1=4, 1 = letters 2=5, 2 = letters 3=6.
    pub typ: usize,
    pub letter: u8,
    /// Clear Grundstellung of the message (eras 1/2).
    pub grund: [u8; 3],
}

/// Females in the public traffic. Era 2 has no doubled key, so the
/// "females" extracted there are pseudo-females: clear Grundstellung
/// letters compared with the single enciphered key, as a desperate
/// attacker might try. They carry no constraint on the truth.
pub fn extract_females(public: &PublicDay) -> Vec<Female> {
    let mut out = Vec::new();
    for (i, ind) in public.indicator.iter().enumerate() {
        let grund = public.grund[i].unwrap_or([0, 0, 0]);
        if public.era == ERA_POST1940 {
            for k in 0..3 {
                if grund[k] == ind[k] {
                    out.push(Female {
                        msg: i,
                        typ: k,
                        letter: ind[k],
                        grund,
                    });
                }
            }
        } else if ind.len() == 6 {
            for k in 0..3 {
                if ind[k] == ind[k + 3] {
                    out.push(Female {
                        msg: i,
                        typ: k,
                        letter: ind[k],
                        grund,
                    });
                }
            }
        }
    }
    out
}

// ------------------------------------------------------- core perm tables

/// Core (rotor+reflector, no plugboard) permutation for every offset
/// triple (window - rings), indexed ((L*26)+M)*26+R. Reflector B.
pub struct PermTable {
    pub order: [usize; 3],
    pub perms: Vec<[u8; 26]>,
}

impl PermTable {
    pub fn new(t: &Tables, order: [usize; 3]) -> Self {
        let base = Settings {
            rotors: order,
            ..Default::default()
        };
        let mut perms = Vec::with_capacity(17576);
        for l in 0..26u8 {
            for m in 0..26u8 {
                for r in 0..26u8 {
                    let mut perm = [0u8; 26];
                    for x in 0..26u8 {
                        perm[x as usize] = core_letter(t, &base, [l, m, r], x);
                    }
                    perms.push(perm);
                }
            }
        }
        PermTable { order, perms }
    }
    pub fn at(&self, offset: [u8; 3]) -> &[u8; 26] {
        &self.perms[((offset[0] as usize * 26) + offset[1] as usize) * 26 + offset[2] as usize]
    }
}

/// Window increments during the 6 indicator keypresses starting from
/// Grundstellung `grund`: inc[j] is added to the effective position
/// (grund - rings) to get the core offset at keypress j+1. Stepping
/// depends only on window positions, which are known in era 1 (sent in
/// clear) -- this is what makes the exact stack possible.
pub fn indicator_increments(order: [usize; 3], grund: [u8; 3]) -> [[u8; 3]; 6] {
    let mut pos = grund;
    let mut inc = [[0u8; 3]; 6];
    let (mut dl, mut dm) = (0u8, 0u8);
    for j in 0..6 {
        let before = pos;
        step(order, &mut pos);
        if pos[0] != before[0] {
            dl += 1;
        }
        // The middle moves at most one position per keypress (the
        // double step moves it on two consecutive presses, D159);
        // read the change rather than assume it.
        let dm_step = (pos[1] + 26 - before[1]) % 26;
        dm += dm_step;
        inc[j] = [dl, dm, (j + 1) as u8];
    }
    inc
}

fn add_offset(eff: [u8; 3], inc: [u8; 3]) -> [u8; 3] {
    [
        (eff[0] + inc[0]) % 26,
        (eff[1] + inc[1]) % 26,
        (eff[2] + inc[2]) % 26,
    ]
}

/// Fixed points of A = E_{typ+4} after E_{typ+1} for an indicator
/// starting at effective position `eff` with stepping increments `inc`.
/// A female of this type is possible iff this set is non-empty; the
/// observed female letter X then satisfies plug[X] in this set.
pub fn female_fixed_points(
    table: &PermTable,
    eff: [u8; 3],
    inc: &[[u8; 3]; 6],
    typ: usize,
) -> Vec<u8> {
    let e1 = table.at(add_offset(eff, inc[typ]));
    let e4 = table.at(add_offset(eff, inc[typ + 3]));
    (0..26u8).filter(|&x| e4[e1[x as usize] as usize] == x).collect()
}

fn female_possible(table: &PermTable, eff: [u8; 3], inc: &[[u8; 3]; 6], typ: usize) -> bool {
    let e1 = table.at(add_offset(eff, inc[typ]));
    let e4 = table.at(add_offset(eff, inc[typ + 3]));
    (0..26u8).any(|x| e4[e1[x as usize] as usize] == x)
}

// ------------------------------------------------------------- catalogue

/// Holes on one catalogue sheet: left effective position fixed, grid
/// over (middle, right) effective positions, hole where a type 1-4
/// female is possible with stepping computed from that window
/// (rings-AAA convention, as punched). Row-major [middle][right].
pub fn sheet_holes(table: &PermTable, left: u8) -> [bool; 676] {
    let mut holes = [false; 676];
    for m in 0..26u8 {
        for r in 0..26u8 {
            let eff = [left, m, r];
            let inc = indicator_increments(table.order, eff);
            holes[m as usize * 26 + r as usize] = female_possible(table, eff, &inc, 0);
        }
    }
    holes
}

pub struct CatalogueStats {
    pub orders: usize,
    pub sheets: usize,
    pub positions: usize,
    /// Holes in the 26x26 grids, all sheets of these orders.
    pub holes_26: usize,
    /// Holes in the physical 51x51 sheets (grid duplicated so sheets
    /// could be slid), all sheets of these orders.
    pub holes_51: usize,
}

pub fn catalogue_stats(t: &Tables, orders: &[[usize; 3]]) -> CatalogueStats {
    let mut holes_26 = 0usize;
    let mut holes_51 = 0usize;
    for &order in orders {
        let table = PermTable::new(t, order);
        for left in 0..26u8 {
            let holes = sheet_holes(&table, left);
            holes_26 += holes.iter().filter(|&&h| h).count();
            for i in 0..51 {
                for j in 0..51 {
                    if holes[(i % 26) * 26 + (j % 26)] {
                        holes_51 += 1;
                    }
                }
            }
        }
    }
    CatalogueStats {
        orders: orders.len(),
        sheets: orders.len() * 26,
        positions: orders.len() * 17576,
        holes_26,
        holes_51,
    }
}

// ----------------------------------------------------------------- stack

pub struct StackResult {
    /// Survivors after 0, 1, 2, ... females (prefix counts).
    pub prefix_counts: Vec<usize>,
    /// Surviving ring settings after all females given.
    pub survivors: Vec<[u8; 3]>,
}

/// Exact sheet stack for one rotor order: candidate ring settings
/// surviving every female. Each female constrains the effective
/// position (grund - rings) to female-possible positions, with exact
/// stepping from the clear Grundstellung.
pub fn stack_order(table: &PermTable, females: &[Female]) -> StackResult {
    let mut alive = vec![true; 17576];
    let mut prefix_counts = vec![17576];
    for f in females {
        let inc = indicator_increments(table.order, f.grund);
        for l in 0..26u8 {
            for m in 0..26u8 {
                for r in 0..26u8 {
                    let idx = ((l as usize * 26) + m as usize) * 26 + r as usize;
                    if !alive[idx] {
                        continue;
                    }
                    let eff = [
                        (f.grund[0] + 26 - l) % 26,
                        (f.grund[1] + 26 - m) % 26,
                        (f.grund[2] + 26 - r) % 26,
                    ];
                    if !female_possible(table, eff, &inc, f.typ) {
                        alive[idx] = false;
                    }
                }
            }
        }
        prefix_counts.push(alive.iter().filter(|&&a| a).count());
    }
    let mut survivors = Vec::new();
    for l in 0..26u8 {
        for m in 0..26u8 {
            for r in 0..26u8 {
                if alive[((l as usize * 26) + m as usize) * 26 + r as usize] {
                    survivors.push([l, m, r]);
                }
            }
        }
    }
    StackResult {
        prefix_counts,
        survivors,
    }
}

// ------------------------------------------------- characteristic (era 0)

pub struct ObservedCharacteristic {
    /// AD/BE/CF maps as observed (-1 = not seen).
    pub maps: [[i8; 26]; 3],
    pub seen: [usize; 3],
    /// Observations contradicting an earlier one (same input letter,
    /// different output): impossible under the doubled-key procedure,
    /// expected under post-1940 traffic misread as doubled.
    pub conflicts: usize,
    /// Cycle structures, present only when all three maps are complete.
    pub structures: Option<[Vec<usize>; 3]>,
}

pub fn observed_characteristic(indicators: &[Vec<u8>]) -> ObservedCharacteristic {
    let mut maps = [[-1i8; 26]; 3];
    let mut conflicts = 0;
    for ind in indicators {
        if ind.len() != 6 {
            continue;
        }
        for k in 0..3 {
            let (a, b) = (ind[k] as usize, ind[k + 3] as i8);
            if maps[k][a] == -1 {
                maps[k][a] = b;
            } else if maps[k][a] != b {
                conflicts += 1;
            }
        }
    }
    // A map with 25 of 26 pairs seen is completed by elimination: the
    // AD/BE/CF maps are permutations, so the last pair is forced.
    if conflicts == 0 {
        for k in 0..3 {
            let missing_in: Vec<usize> = (0..26).filter(|&i| maps[k][i] < 0).collect();
            if missing_in.len() == 1 {
                let used: Vec<i8> = maps[k].iter().copied().filter(|&v| v >= 0).collect();
                if let Some(missing_out) = (0..26i8).find(|v| !used.contains(v)) {
                    maps[k][missing_in[0]] = missing_out;
                }
            }
        }
    }
    let seen = [
        maps[0].iter().filter(|&&v| v >= 0).count(),
        maps[1].iter().filter(|&&v| v >= 0).count(),
        maps[2].iter().filter(|&&v| v >= 0).count(),
    ];
    let structures = if seen == [26, 26, 26] && conflicts == 0 {
        let mut out = [Vec::new(), Vec::new(), Vec::new()];
        for k in 0..3 {
            let mut perm = [0u8; 26];
            for i in 0..26 {
                perm[i] = maps[k][i] as u8;
            }
            out[k] = cycle_lengths(&perm);
        }
        Some(out)
    } else {
        None
    };
    ObservedCharacteristic {
        maps,
        seen,
        conflicts,
        structures,
    }
}

#[derive(Clone, Debug)]
pub struct CharCandidate {
    pub order: [usize; 3],
    /// Effective Grundstellung (grund - rings).
    pub eff_grund: [u8; 3],
    /// Middle/right window Grundstellung (determines stepping pattern
    /// and hence middle/right rings).
    pub grund_mr: [u8; 2],
}

impl CharCandidate {
    pub fn rings_mr(&self) -> [u8; 2] {
        [
            (self.grund_mr[0] + 26 - self.eff_grund[1]) % 26,
            (self.grund_mr[1] + 26 - self.eff_grund[2]) % 26,
        ]
    }
}

/// Rejewski catalogue search for one order: all (effective
/// Grundstellung, middle/right Grundstellung) whose AD/BE/CF cycle
/// structures match the observed characteristic. The characteristic
/// depends on the effective position and on the stepping pattern during
/// the indicator (set by the middle/right window positions), so the
/// search runs over both; patterns are deduplicated.
pub fn characteristic_search(
    table: &PermTable,
    obs_perms: &[[u8; 26]; 3],
    cap: usize,
) -> (Vec<CharCandidate>, usize) {
    // Cycle structures of the three maps, plus joint invariants: under
    // the same plugboard conjugacy, products A_i * A_j^-1 and
    // A_0 * A_1 * A_2 must have the same cycle structures as the
    // observed products. Structures alone leave ~1,000 candidates per
    // order; the joint invariants slash that (measured in the demo).
    let structures: [Vec<usize>; 3] = [
        cycle_lengths(&obs_perms[0]),
        cycle_lengths(&obs_perms[1]),
        cycle_lengths(&obs_perms[2]),
    ];
    let compose = |a: &[u8; 26], b: &[u8; 26]| -> [u8; 26] {
        // a after b
        let mut out = [0u8; 26];
        for x in 0..26 {
            out[x] = a[b[x] as usize];
        }
        out
    };
    let inverse = |a: &[u8; 26]| -> [u8; 26] {
        let mut out = [0u8; 26];
        for x in 0..26 {
            out[a[x] as usize] = x as u8;
        }
        out
    };
    let obs_inv = [inverse(&obs_perms[0]), inverse(&obs_perms[1]), inverse(&obs_perms[2])];
    let obs_products: [Vec<usize>; 4] = [
        cycle_lengths(&compose(&obs_perms[0], &obs_inv[1])),
        cycle_lengths(&compose(&obs_perms[0], &obs_inv[2])),
        cycle_lengths(&compose(&obs_perms[1], &obs_inv[2])),
        cycle_lengths(&compose(&compose(&obs_perms[0], &obs_perms[1]), &obs_perms[2])),
    ];
    // Distinct stepping patterns and the (G_M, G_R) producing each.
    let mut patterns: Vec<([[u8; 3]; 6], Vec<[u8; 2]>)> = Vec::new();
    let mut pattern_index: HashMap<[[u8; 3]; 6], usize> = HashMap::new();
    for gm in 0..26u8 {
        for gr in 0..26u8 {
            let inc = indicator_increments(table.order, [0, gm, gr]);
            match pattern_index.get(&inc) {
                Some(&i) => patterns[i].1.push([gm, gr]),
                None => {
                    pattern_index.insert(inc, patterns.len());
                    patterns.push((inc, vec![[gm, gr]]));
                }
            }
        }
    }
    let mut out = Vec::new();
    let mut total = 0usize;
    for l in 0..26u8 {
        for m in 0..26u8 {
            for r in 0..26u8 {
                let eff = [l, m, r];
                for (inc, grund_mrs) in &patterns {
                    let mut a_perms = [[0u8; 26]; 3];
                    let mut ok = true;
                    for k in 0..3 {
                        let e1 = table.at(add_offset(eff, inc[k]));
                        let e4 = table.at(add_offset(eff, inc[k + 3]));
                        for x in 0..26 {
                            a_perms[k][x] = e4[e1[x] as usize];
                        }
                        if cycle_lengths(&a_perms[k]) != structures[k] {
                            ok = false;
                            break;
                        }
                    }
                    if ok {
                        let a_inv = [
                            inverse(&a_perms[0]),
                            inverse(&a_perms[1]),
                            inverse(&a_perms[2]),
                        ];
                        let products: [Vec<usize>; 4] = [
                            cycle_lengths(&compose(&a_perms[0], &a_inv[1])),
                            cycle_lengths(&compose(&a_perms[0], &a_inv[2])),
                            cycle_lengths(&compose(&a_perms[1], &a_inv[2])),
                            cycle_lengths(&compose(
                                &compose(&a_perms[0], &a_perms[1]),
                                &a_perms[2],
                            )),
                        ];
                        ok = products == obs_products;
                    }
                    if ok {
                        for &gmr in grund_mrs {
                            total += 1;
                            if out.len() < cap {
                                out.push(CharCandidate {
                                    order: table.order,
                                    eff_grund: eff,
                                    grund_mr: gmr,
                                });
                            }
                        }
                    }
                }
            }
        }
    }
    (out, total)
}

// ------------------------------------------------------- plugboard finish

/// Decrypt bodies under candidate day settings; returns concatenated
/// plaintext of the first `max_msgs` messages and its quadgram score.
/// Indicator decryption recovers each message key first.
pub fn decrypt_bodies(
    t: &Tables,
    public: &PublicDay,
    order: [usize; 3],
    rings: [u8; 3],
    plug: &[u8; 26],
    daily_grund: Option<[u8; 3]>,
    max_msgs: usize,
) -> (Vec<u8>, f64) {
    // Fast encipher loop (no signal-path trace allocation): this runs
    // inside the plugboard climb's fitness function.
    let enc_fast = |pos0: [u8; 3], text: &[u8]| -> Vec<u8> {
        let s = Settings {
            rotors: order,
            rings,
            pos: pos0,
            plug: *plug,
            ..Default::default()
        };
        let mut pos = pos0;
        text.iter()
            .map(|&ch| {
                step(order, &mut pos);
                plug[core_letter(t, &s, pos, plug[ch as usize]) as usize]
            })
            .collect()
    };
    let mut plain = Vec::new();
    for i in 0..public.cipher.len().min(max_msgs) {
        let grund = public.grund[i].or(daily_grund).unwrap_or([0, 0, 0]);
        let key_plain = enc_fast(grund, &public.indicator[i]);
        let key = [key_plain[0], key_plain[1], key_plain[2]];
        plain.extend(enc_fast(key, &public.cipher[i]));
    }
    let score = quadgram_score(&plain);
    (plain, score)
}

fn climb_plugboard<F: Fn(&[u8; 26]) -> f64>(mut plug: [u8; 26], fitness: F) -> ([u8; 26], f64) {
    let mut best = fitness(&plug);
    for _round in 0..30 {
        let mut improved = false;
        for a in 0..26 {
            for b in (a + 1)..26 {
                let mut trial = plug;
                swap_partners(&mut trial, a, b);
                if trial == plug {
                    continue;
                }
                let sc = fitness(&trial);
                if sc > best + 1e-9 {
                    plug = trial;
                    best = sc;
                    improved = true;
                }
            }
        }
        if !improved {
            break;
        }
    }
    (plug, best)
}

/// Era-1 plugboard constraints from females (historical finishing step):
/// for a female with letter X, plug[X] must be a fixed point of
/// A = E_{typ+4} E_{typ+1} at that message's effective position.
/// Returns candidate partner sets per letter (None = unconstrained).
pub fn female_plug_constraints(
    table: &PermTable,
    rings: [u8; 3],
    females: &[Female],
) -> [Option<Vec<u8>>; 26] {
    let mut sets: [Option<Vec<u8>>; 26] = Default::default();
    for f in females {
        let eff = [
            (f.grund[0] + 26 - rings[0]) % 26,
            (f.grund[1] + 26 - rings[1]) % 26,
            (f.grund[2] + 26 - rings[2]) % 26,
        ];
        let inc = indicator_increments(table.order, f.grund);
        let fixed = female_fixed_points(table, eff, &inc, f.typ);
        match &mut sets[f.letter as usize] {
            None => sets[f.letter as usize] = Some(fixed),
            Some(s) => s.retain(|x| fixed.contains(x)),
        }
    }
    sets
}

/// Enumerate plugboard assignments consistent with female constraints
/// (constrained letters only; the rest start unplugged and are finished
/// by the quadgram climb, a labelled modern shortcut).
pub fn constraint_plugboards(
    sets: &[Option<Vec<u8>>; 26],
    max_pairs: usize,
    cap: usize,
) -> Vec<[u8; 26]> {
    fn rec(
        sets: &[Option<Vec<u8>>; 26],
        plug: &mut [i8; 26],
        pairs: usize,
        max_pairs: usize,
        cap: usize,
        out: &mut Vec<[u8; 26]>,
    ) {
        if out.len() >= cap {
            return;
        }
        // Pick the unassigned constrained letter with fewest options.
        let mut choice: Option<(usize, Vec<u8>)> = None;
        for x in 0..26 {
            if plug[x] >= 0 {
                continue;
            }
            if let Some(s) = &sets[x] {
                let options: Vec<u8> = s
                    .iter()
                    .copied()
                    .filter(|&y| {
                        plug[y as usize] < 0
                            && (y as usize == x || pairs < max_pairs)
                            && sets[y as usize]
                                .as_ref()
                                .map(|sy| sy.contains(&(x as u8)))
                                .unwrap_or(true)
                    })
                    .collect();
                if options.is_empty() {
                    return;
                }
                if choice.as_ref().map(|(_, o)| options.len() < o.len()).unwrap_or(true) {
                    choice = Some((x, options));
                }
            }
        }
        let Some((x, options)) = choice else {
            let mut p = identity_plug();
            for i in 0..26 {
                if plug[i] >= 0 {
                    p[i] = plug[i] as u8;
                }
            }
            out.push(p);
            return;
        };
        for y in options {
            plug[x] = y as i8;
            plug[y as usize] = x as i8;
            rec(
                sets,
                plug,
                pairs + if y as usize == x { 0 } else { 1 },
                max_pairs,
                cap,
                out,
            );
            plug[x] = -1;
            plug[y as usize] = -1;
            if out.len() >= cap {
                return;
            }
        }
    }
    let mut out = Vec::new();
    rec(sets, &mut [-1i8; 26], 0, max_pairs, cap, &mut out);
    out
}

/// Era-0 plugboard from characteristic conjugacy: solve
/// plug * A_k = Obs_k * plug for k = 0,1,2 with plug an involution.
/// A_k are the core products at the candidate effective Grundstellung;
/// Obs_k the observed AD/BE/CF permutations.
pub fn conjugacy_plugboards(
    a_perms: &[[u8; 26]; 3],
    obs_perms: &[[u8; 26]; 3],
    max_pairs: usize,
    cap: usize,
) -> Vec<[u8; 26]> {
    let mut a_inv = [[0u8; 26]; 3];
    let mut obs_inv = [[0u8; 26]; 3];
    for k in 0..3 {
        for x in 0..26 {
            a_inv[k][a_perms[k][x] as usize] = x as u8;
            obs_inv[k][obs_perms[k][x] as usize] = x as u8;
        }
    }
    fn assign(
        plug: &mut [i8; 26],
        x: usize,
        y: usize,
        a_perms: &[[u8; 26]; 3],
        obs_perms: &[[u8; 26]; 3],
        a_inv: &[[u8; 26]; 3],
        obs_inv: &[[u8; 26]; 3],
    ) -> bool {
        // Set plug[x]=y, plug[y]=x and propagate conjugacy equations.
        let mut queue = vec![(x, y)];
        while let Some((a, b)) = queue.pop() {
            if plug[a] >= 0 {
                if plug[a] != b as i8 {
                    return false;
                }
                continue;
            }
            if plug[b] >= 0 && plug[b] != a as i8 {
                return false;
            }
            plug[a] = b as i8;
            plug[b] = a as i8;
            for k in 0..3 {
                queue.push((
                    a_perms[k][a] as usize,
                    obs_perms[k][b] as usize,
                ));
                queue.push((
                    a_inv[k][a] as usize,
                    obs_inv[k][b] as usize,
                ));
                if a != b {
                    queue.push((
                        a_perms[k][b] as usize,
                        obs_perms[k][a] as usize,
                    ));
                    queue.push((
                        a_inv[k][b] as usize,
                        obs_inv[k][a] as usize,
                    ));
                }
            }
        }
        true
    }
    fn rec(
        plug: [i8; 26],
        a_perms: &[[u8; 26]; 3],
        obs_perms: &[[u8; 26]; 3],
        a_inv: &[[u8; 26]; 3],
        obs_inv: &[[u8; 26]; 3],
        max_pairs: usize,
        cap: usize,
        out: &mut Vec<[u8; 26]>,
        nodes: &mut usize,
    ) {
        *nodes += 1;
        if out.len() >= cap || *nodes > 60_000 {
            return;
        }
        let pairs = (0..26).filter(|&i| plug[i] > i as i8).count();
        if pairs > max_pairs {
            return;
        }
        let Some(x) = (0..26).find(|&i| plug[i] < 0) else {
            let mut p = [0u8; 26];
            for i in 0..26 {
                p[i] = plug[i] as u8;
            }
            out.push(p);
            return;
        };
        for y in 0..26usize {
            if plug[y] >= 0 && plug[y] != x as i8 {
                continue;
            }
            if y != x && pairs >= max_pairs {
                continue;
            }
            let mut trial = plug;
            if assign(&mut trial, x, y, a_perms, obs_perms, a_inv, obs_inv) {
                rec(trial, a_perms, obs_perms, a_inv, obs_inv, max_pairs, cap, out, nodes);
            }
            if out.len() >= cap {
                return;
            }
        }
    }
    let mut out = Vec::new();
    let mut nodes = 0usize;
    rec(
        [-1i8; 26],
        a_perms,
        obs_perms,
        &a_inv,
        &obs_inv,
        max_pairs,
        cap,
        &mut out,
        &mut nodes,
    );
    out
}

// ------------------------------------------------------------------ solve

#[derive(Clone, Debug)]
pub struct Recovered {
    pub order: [usize; 3],
    pub rings: [u8; 3],
    pub plug: [u8; 26],
    /// Daily Grundstellung (era 0 only).
    pub daily_grund: Option<[u8; 3]>,
    pub score: f64,
    pub plain_sample: Vec<u8>,
}

pub struct OrderSolve {
    pub order: [usize; 3],
    /// Era 1/2: stack survivors. Era 0: characteristic candidates.
    pub candidates: usize,
    pub prefix_counts: Vec<usize>,
    pub best: Option<Recovered>,
    pub note: String,
}

pub const SCORE_THRESHOLD: f64 = -4.3; // German ~-3.4, garbage ~-5.7

/// Finish candidate ring settings (from the sheet stack, or from Bomba
/// stops): female fixed-point plugboard constraints (historical), then
/// quadgram climb for the remaining letters (labelled modern shortcut).
/// Returns the best recovery by quadgram score, if any candidate
/// produced a consistent plugboard.
/// Constraint-consistent plugboards enumerated per candidate, and how
/// many of the best (by quick score) are climbed.
pub const FINISH_ENUMERATE: usize = 256;
pub const FINISH_CLIMB: usize = 4;

pub fn finish_candidates(
    t: &Tables,
    public: &PublicDay,
    table: &PermTable,
    candidates: &[[u8; 3]],
) -> Option<Recovered> {
    let females = extract_females(public);
    let mut best: Option<Recovered> = None;
    // Quick-rank candidates by constraint-plugboard decrypt score,
    // then quadgram-climb only the best few (browser budget).
    let mut ranked: Vec<(f64, [u8; 3], Vec<[u8; 26]>)> = Vec::new();
    for &rings in candidates {
        let sets = female_plug_constraints(table, rings, &females);
        // A wrong plugboard also garbles the indicators, hence every
        // message key, so the body score has almost no slope away from
        // the truth: the climb only works from a start that already has
        // the indicator-relevant pairs. Enumerate many constraint-
        // consistent starts, keep the best few by quick score.
        let all = constraint_plugboards(&sets, 10, FINISH_ENUMERATE);
        if all.is_empty() {
            continue;
        }
        let mut scored: Vec<(f64, [u8; 26])> = all
            .into_iter()
            .map(|p| (decrypt_bodies(t, public, table.order, rings, &p, None, 8).1, p))
            .collect();
        scored.sort_by(|a, b| b.0.total_cmp(&a.0));
        scored.truncate(FINISH_CLIMB);
        let quick = scored[0].0;
        let starts: Vec<[u8; 26]> = scored.into_iter().map(|(_, p)| p).collect();
        ranked.push((quick, rings, starts));
    }
    ranked.sort_by(|a, b| b.0.total_cmp(&a.0));
    ranked.truncate(6);
    for (_quick, rings, starts) in ranked {
        for start in starts {
            let fitness = |plug: &[u8; 26]| {
                decrypt_bodies(t, public, table.order, rings, plug, None, 16).1
            };
            let (plug, score) = climb_plugboard(start, fitness);
            if best.as_ref().map(|b| score > b.score).unwrap_or(true) {
                let (plain, _) = decrypt_bodies(t, public, table.order, rings, &plug, None, 6);
                best = Some(Recovered {
                    order: table.order,
                    rings,
                    plug,
                    daily_grund: None,
                    score,
                    plain_sample: plain,
                });
            }
        }
    }
    best
}

pub fn solve_order(t: &Tables, public: &PublicDay, order: [usize; 3]) -> OrderSolve {
    let table = PermTable::new(t, order);
    match public.era {
        ERA_CHARACTERISTIC => solve_order_characteristic(t, public, &table),
        _ => solve_order_sheets(t, public, &table),
    }
}

fn solve_order_sheets(t: &Tables, public: &PublicDay, table: &PermTable) -> OrderSolve {
    let females = extract_females(public);
    let stack = stack_order(table, &females);
    let mut best: Option<Recovered> = None;
    let mut note = String::new();
    if stack.survivors.len() > 256 {
        note = format!(
            "{} survivors: too many to finish (need more females)",
            stack.survivors.len()
        );
    } else {
        best = finish_candidates(t, public, table, &stack.survivors);
        if best.is_none() {
            note = "no survivor produced a consistent plugboard".into();
        }
    }
    OrderSolve {
        order: table.order,
        candidates: stack.survivors.len(),
        prefix_counts: stack.prefix_counts,
        best,
        note,
    }
}

fn solve_order_characteristic(t: &Tables, public: &PublicDay, table: &PermTable) -> OrderSolve {
    let obs = observed_characteristic(&public.indicator);
    let Some(_structures) = &obs.structures else {
        return OrderSolve {
            order: table.order,
            candidates: 0,
            prefix_counts: Vec::new(),
            best: None,
            note: format!(
                "characteristic incomplete: AD/BE/CF letters seen {}/{}/{} of 26, {} conflicts (need more traffic)",
                obs.seen[0], obs.seen[1], obs.seen[2], obs.conflicts
            ),
        };
    };
    let mut obs_perms = [[0u8; 26]; 3];
    for k in 0..3 {
        for i in 0..26 {
            obs_perms[k][i] = obs.maps[k][i] as u8;
        }
    }
    let (candidates, total) = characteristic_search(table, &obs_perms, 2000);
    let mut best: Option<Recovered> = None;
    let mut note = String::new();
    if total > 2000 {
        note = format!("{total} characteristic candidates: finishing first 2000");
    }
    for cand in &candidates {
        let inc = indicator_increments(table.order, [0, cand.grund_mr[0], cand.grund_mr[1]]);
        let mut a_perms = [[0u8; 26]; 3];
        for k in 0..3 {
            let e1 = table.at(add_offset(cand.eff_grund, inc[k]));
            let e4 = table.at(add_offset(cand.eff_grund, inc[k + 3]));
            for x in 0..26 {
                a_perms[k][x] = e4[e1[x] as usize];
            }
        }
        let plugs = conjugacy_plugboards(&a_perms, &obs_perms, 10, 16);
        let rings_mr = cand.rings_mr();
        for plug in plugs {
            // Left ring / left Grundstellung split is not fixed by the
            // characteristic; try all 26 (bodies decide).
            for rl in 0..26u8 {
                let rings = [rl, rings_mr[0], rings_mr[1]];
                let grund = [
                    (cand.eff_grund[0] + rl) % 26,
                    cand.grund_mr[0],
                    cand.grund_mr[1],
                ];
                let (_, score) =
                    decrypt_bodies(t, public, table.order, rings, &plug, Some(grund), 16);
                if best.as_ref().map(|b| score > b.score).unwrap_or(true) {
                    let (plain, _) =
                        decrypt_bodies(t, public, table.order, rings, &plug, Some(grund), 6);
                    best = Some(Recovered {
                        order: table.order,
                        rings,
                        plug,
                        daily_grund: Some(grund),
                        score,
                        plain_sample: plain,
                    });
                }
            }
        }
    }
    if best.is_none() && note.is_empty() {
        note = "no candidate produced a consistent plugboard".into();
    }
    OrderSolve {
        order: table.order,
        candidates: total,
        prefix_counts: Vec::new(),
        best,
        note,
    }
}

pub struct SolveReport {
    pub per_order: Vec<OrderSolve>,
    pub best: Option<Recovered>,
    pub solved: bool,
}

pub fn solve_day(t: &Tables, public: &PublicDay, pool: u32) -> SolveReport {
    let per_order: Vec<OrderSolve> = era_orders(pool)
        .iter()
        .map(|&order| solve_order(t, public, order))
        .collect();
    let best = per_order
        .iter()
        .filter_map(|o| o.best.clone())
        .max_by(|a, b| a.score.total_cmp(&b.score));
    let solved = best
        .as_ref()
        .map(|b| b.score > SCORE_THRESHOLD)
        .unwrap_or(false);
    SolveReport {
        per_order,
        best,
        solved,
    }
}

/// Plaintext match of a recovery against the true day (demo checking
/// only; an attacker would judge by readability / quadgram score).
pub fn match_percent(t: &Tables, day: &Day, rec: &Recovered) -> f64 {
    let public = day.public();
    let (plain, _) = decrypt_bodies(
        t,
        &public,
        rec.order,
        rec.rings,
        &rec.plug,
        rec.daily_grund,
        usize::MAX,
    );
    let truth: Vec<u8> = day.messages.iter().flat_map(|m| m.plain.clone()).collect();
    if truth.is_empty() {
        return 0.0;
    }
    let matches = plain
        .iter()
        .zip(truth.iter())
        .filter(|(a, b)| a == b)
        .count();
    100.0 * matches as f64 / truth.len() as f64
}
