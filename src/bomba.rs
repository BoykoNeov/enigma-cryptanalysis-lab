//! Bomba kryptologiczna simulator: Rejewski's 1938 Polish machine.
//!
//! Historical frame (see docs/MODEL.md for sources and caveats): six
//! bomby were built by AVA in late 1938, one per rotor order (I-III).
//! Each bomba held six Enigma rotor sets in three pairs, driven by a
//! motor through all 17,576 positions in about two hours. It exploited
//! three females (samice) with the *same* recurrent letter k -- in the
//! usual setup one of each type (1-4, 2-5, 3-6). Each pair of replicas
//! was offset to reproduce one message's indicator: the two members sit
//! at the core positions of keypresses typ+1 and typ+4 (relative offsets
//! between pairs set from the clear Grundstellungen), the letter k is
//! keyed continuously, and the machine stops when all three pairs show
//! a simultaneity at once: E_{typ+1}(k) == E_{typ+4}(k) in every pair.
//!
//! Why it works, and its hidden condition: for a female with letter k,
//! k = plug(E1(plug(m))) = plug(E4(plug(m))) where m is the message-key
//! letter. If k is *unplugged* (plug[k] = k), then E1(plug(m)) = k and
//! E4(plug(m)) = k, and since each E is an involution,
//! E1(k) = plug(m) = E4(k): a simultaneity at the true ring settings.
//! If k is plugged, the true settings produce no simultaneity and the
//! run fails -- the operator had to try another letter/triple. This is
//! the reconstruction of David Link (Cryptologia 33, 2009) and the
//! Copeland/Turing account; no bomba survives and the exact historical
//! stop circuitry is not documented, so the stop *condition* is
//! implemented exactly and the circuitry is not claimed.
//!
//! A stop gives candidate ring settings only. Plugboard and plaintext
//! still had to be finished by hand (female fixed-point constraints,
//! then trial decryption); the lab finishes with the same labelled
//! steps as the sheets solve. Expected false stops: each simultaneity
//! holds at ~1/26 of positions, so three give ~17,576 / 26^3 = 1 false
//! stop per run, plus the true one when k is unplugged -- matching the
//! reported "usually stopped a few times (0, 1, 2 or 3)".
//!
//! Contrast with the British Bombe (attacks.rs): different machine,
//! different attack. The Bomba needs the doubled indicator and females;
//! the Bombe needs a crib and tests plugboard hypotheses for
//! contradiction. The May 1940 procedure change killed the Bomba; the
//! Bombe was designed to survive it.

use crate::machine::*;
use crate::zygalski::*;

/// Three females with the same recurrent letter. `distinct_types` is
/// the historical setup (one female of each type 1-4, 2-5, 3-6); the
/// simultaneity condition itself works for any three same-letter
/// females, so those are listed too, ranked below distinct-type triples.
#[derive(Clone, Debug)]
pub struct BombaTriple {
    pub letter: u8,
    pub females: [Female; 3],
    pub distinct_types: bool,
}

/// All same-letter female triples in the traffic, best first:
/// distinct-type triples before repeated-type ones, then by letter.
/// Capped so a huge day cannot explode the list (the cap is reported
/// by callers via the uncapped count from `count_triples`).
pub fn find_triples(females: &[Female], cap: usize) -> Vec<BombaTriple> {
    let mut out: Vec<BombaTriple> = Vec::new();
    for letter in 0..26u8 {
        let same: Vec<&Female> = females.iter().filter(|f| f.letter == letter).collect();
        // Distinct-type triples first: one female of each type.
        let by_type: [Vec<&Female>; 3] = [
            same.iter().filter(|f| f.typ == 0).copied().collect(),
            same.iter().filter(|f| f.typ == 1).copied().collect(),
            same.iter().filter(|f| f.typ == 2).copied().collect(),
        ];
        for a in &by_type[0] {
            for b in &by_type[1] {
                for c in &by_type[2] {
                    out.push(BombaTriple {
                        letter,
                        females: [(*a).clone(), (*b).clone(), (*c).clone()],
                        distinct_types: true,
                    });
                }
            }
        }
    }
    // Then any three same-letter females (types may repeat), skipping
    // the distinct-type combinations already listed.
    let mut repeated: Vec<BombaTriple> = Vec::new();
    for letter in 0..26u8 {
        let same: Vec<&Female> = females.iter().filter(|f| f.letter == letter).collect();
        for i in 0..same.len() {
            for j in (i + 1)..same.len() {
                for k in (j + 1)..same.len() {
                    let types = [same[i].typ, same[j].typ, same[k].typ];
                    let distinct = types[0] != types[1] && types[1] != types[2] && types[0] != types[2];
                    if !distinct {
                        repeated.push(BombaTriple {
                            letter,
                            females: [same[i].clone(), same[j].clone(), same[k].clone()],
                            distinct_types: false,
                        });
                    }
                }
            }
        }
    }
    out.extend(repeated);
    out.truncate(cap);
    out
}

pub fn count_triples(females: &[Female]) -> (usize, usize) {
    // (distinct-type triples, all same-letter triples)
    let mut distinct = 0usize;
    let mut all = 0usize;
    for letter in 0..26u8 {
        let same: Vec<&Female> = females.iter().filter(|f| f.letter == letter).collect();
        let counts = [0, 1, 2].map(|t| same.iter().filter(|f| f.typ == t).count());
        distinct += counts[0] * counts[1] * counts[2];
        let n = same.len();
        if n >= 3 {
            all += n * (n - 1) * (n - 2) / 6;
        }
    }
    (distinct, all)
}

/// Simultaneity mask for candidate ring settings: bit i set iff pair i
/// (female i) shows E_{typ+1}(k) == E_{typ+4}(k) at those rings, with
/// exact stepping from the clear Grundstellung. Also returns the lamp
/// letter each pair shows for input k at keypress typ+1.
pub fn simultaneity(
    table: &PermTable,
    triple: &BombaTriple,
    rings: [u8; 3],
) -> (u8, [u8; 3]) {
    let mut mask = 0u8;
    let mut lamps = [0u8; 3];
    for (i, f) in triple.females.iter().enumerate() {
        let eff = [
            (f.grund[0] + 26 - rings[0]) % 26,
            (f.grund[1] + 26 - rings[1]) % 26,
            (f.grund[2] + 26 - rings[2]) % 26,
        ];
        let inc = indicator_increments(table.order, f.grund);
        let e1 = table.at(add3(eff, inc[f.typ]));
        let e4 = table.at(add3(eff, inc[f.typ + 3]));
        lamps[i] = e1[triple.letter as usize];
        if e1[triple.letter as usize] == e4[triple.letter as usize] {
            mask |= 1 << i;
        }
    }
    (mask, lamps)
}

fn add3(a: [u8; 3], b: [u8; 3]) -> [u8; 3] {
    [
        (a[0] + b[0]) % 26,
        (a[1] + b[1]) % 26,
        (a[2] + b[2]) % 26,
    ]
}

pub struct BombaSweep {
    pub order: [usize; 3],
    pub letter: u8,
    /// Candidate ring settings where all three simultaneities hold.
    pub stops: Vec<[u8; 3]>,
    /// Simultaneity mask per candidate rings, indexed
    /// ((L*26)+M)*26+R over ring settings. Drives the animation.
    pub masks: Vec<u8>,
    /// Positions where each pair alone shows a simultaneity.
    pub pair_counts: [usize; 3],
    /// Positions where at least two pairs agree (near stops).
    pub two_or_more: usize,
}

/// Sweep all 17,576 candidate ring settings for one rotor order: the
/// two-hour motor run, in milliseconds. The plugboard never enters:
/// stops depend only on the triple and the order.
pub fn bomba_sweep(table: &PermTable, triple: &BombaTriple) -> BombaSweep {
    let mut stops = Vec::new();
    let mut masks = vec![0u8; 17576];
    let mut pair_counts = [0usize; 3];
    let mut two_or_more = 0usize;
    for l in 0..26u8 {
        for m in 0..26u8 {
            for r in 0..26u8 {
                let rings = [l, m, r];
                let (mask, _) = simultaneity(table, triple, rings);
                masks[((l as usize * 26) + m as usize) * 26 + r as usize] = mask;
                for i in 0..3 {
                    if mask & (1 << i) != 0 {
                        pair_counts[i] += 1;
                    }
                }
                if mask.count_ones() >= 2 {
                    two_or_more += 1;
                }
                if mask == 0b111 {
                    stops.push(rings);
                }
            }
        }
    }
    BombaSweep {
        order: table.order,
        letter: triple.letter,
        stops,
        masks,
        pair_counts,
        two_or_more,
    }
}

/// Expected number of usable bomba setups in a day's traffic, by the
/// Poisson approximation: females of a given type and letter arrive at
/// rate lambda = n/676 per day (female of that type ~1/26 of messages,
/// letter roughly uniform), so the expected number of distinct-type
/// triples for one letter is lambda^3 (product of the three type
/// counts), times 26 letters, times P(letter unplugged) =
/// (26 - 2*pairs)/26. This is an approximation (females are not
/// perfectly independent, and the female rate per type depends on the
/// rotor order: 0.037-0.043 over the six I-III orders, about 1/26 on
/// average); the lab also measures it by seeded simulation and
/// reports both.
pub fn expected_usable_triples(n_messages: usize, plug_pairs: usize) -> f64 {
    let lambda = n_messages as f64 / 676.0;
    26.0 * lambda.powi(3) * (26.0 - 2.0 * plug_pairs as f64) / 26.0
}

/// Approximate probability that a day contains at least one usable
/// triple: per letter, P(all three types present) =
/// (1 - exp(-lambda))^3, times P(unplugged), over 26 letters treated
/// as independent.
pub fn expected_usable_frac(n_messages: usize, plug_pairs: usize) -> f64 {
    let lambda = n_messages as f64 / 676.0;
    let p_letter = (1.0 - (-lambda).exp()).powi(3) * (26.0 - 2.0 * plug_pairs as f64) / 26.0;
    1.0 - (1.0 - p_letter).powi(26)
}

/// Measured fraction of seeded days containing at least one usable
/// triple (distinct types, same letter, letter unplugged), and the
/// mean number of usable distinct-type triples per day.
pub fn usable_triple_stats(
    t: &Tables,
    seed0: u64,
    days: usize,
    n_messages: usize,
) -> (f64, f64) {
    let mut days_with = 0usize;
    let mut total_usable = 0usize;
    for d in 0..days {
        let day = generate_day(t, seed0.wrapping_add(d as u64), ERA_SHEETS, n_messages, false, 0);
        let females = extract_females(&day.public());
        let triples = find_triples(&females, usize::MAX);
        let usable = triples
            .iter()
            .filter(|tr| tr.distinct_types && day.plug[tr.letter as usize] == tr.letter)
            .count();
        if usable > 0 {
            days_with += 1;
        }
        total_usable += usable;
    }
    (
        days_with as f64 / days.max(1) as f64,
        total_usable as f64 / days.max(1) as f64,
    )
}

/// The seeded demo day for CLI/UI/anchors: enough traffic that a usable
/// triple exists. Returns (day, triple) with the triple's letter
/// unplugged and the true rings among the sweep stops for the true
/// order. Seed/messages are chosen by measurement (see MODEL.md);
/// if the parameters ever stop working this returns None and the
/// anchor fails loudly rather than silently changing the demo.
pub fn bomba_demo(t: &Tables) -> Option<(Day, BombaTriple, BombaSweep)> {
    let day = generate_day(t, BOMBA_DEMO_SEED, ERA_SHEETS, BOMBA_DEMO_MESSAGES, false, 0);
    let females = extract_females(&day.public());
    let table = PermTable::new(t, day.order);
    for triple in find_triples(&females, 200) {
        if !triple.distinct_types || day.plug[triple.letter as usize] != triple.letter {
            continue;
        }
        let sweep = bomba_sweep(&table, &triple);
        if sweep.stops.contains(&day.rings) && sweep.stops.len() <= 8 {
            return Some((day, triple, sweep));
        }
    }
    None
}

pub const BOMBA_DEMO_SEED: u64 = 1938;
pub const BOMBA_DEMO_MESSAGES: usize = 600;
