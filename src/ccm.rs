//! CCM -- Combined Cipher Machine (Allied Typex/SIGABA
//! interop, in service from November 1943; "never broken"
//! is labelled narrative, measured resistance under stated
//! attacks/budgets is the deliverable).
//!
//! Historical model (structure as documented in the GCCS
//! "Tentative List of Enigma and Other Machine Usages"
//! (30 March 1945), the OP-20-G CCM period study
//! (17 April 1944) and GCCS/SSA correspondence of March
//! 1945, via Crypto Cellar / iconic-machines; Crypto
//! Museum CCM page; Triantafyllopoulos, "The Combined
//! Cipher Machine 1942-1962"):
//!
//! * Neither parent machine was shared: the US would not
//!   divulge SIGABA, Typex could not be built in numbers.
//!   Instead both hosts received an adaptor basket with
//!   the SAME five CCM rotors (Seiler, US Navy): SIGABA
//!   host = CCM Mark I (CSP-1600/ASAM 5, drop-in basket,
//!   reversible to SIGABA) and Mark II (CSP-1700, fixed);
//!   Typex host = CCM Mark III (Typex Mk 23 / BID/08/3,
//!   external basket actuated by the Typex main shaft,
//!   native Typex wheels bypassed). Once converted the
//!   two hosts are electrically the same machine -- that
//!   identity IS the interop, and the cross-host round
//!   trip is asserted as an anchor.
//! * Encipherment one-way through five wheels, normal
//!   alphabet in and out, NO reflector: non-reciprocal,
//!   encipher/decipher switch positions (signal direction
//!   convention stated below). Five wheels chosen from a
//!   set of ten, inserted straight or reversed:
//!   20 x 18 x 16 x 14 x 12 = 967,680 wheel orders.
//! * Stepping (GCCS list, verbatim in substance): each
//!   side of each wheel carries an EVEN number of notches,
//!   8 to 16. Wheel 3 (centre) steps every letter. Wheel 4
//!   moves under the notches on the right side of wheel 3,
//!   wheel 5 under the right notches of wheel 4; wheel 2
//!   under the left notches of wheel 3, wheel 1 under the
//!   left notches of wheel 2. A wheel steps iff a notch of
//!   its governing wheel is in the active position. This
//!   is the compromise: SIGABA's separate control/index
//!   banks are gone; stepping is governed by the cipher
//!   wheels' own cams, so it is a deterministic function
//!   of the wheel positions themselves.
//! * Period: intended minimum 4,394 letters, but certain
//!   rotor combinations ("lobsters", all wheels turning
//!   together) collapse the period to 338 -- found in
//!   service, message length restricted (200 groups, then
//!   70 on some circuits), combinations banned. In this
//!   model the period is exactly 338 or 4,394 for EVERY
//!   key and cam pattern with the documented notch counts,
//!   and the survey anchor checks it (D175). Why: the
//!   centre wheel has period 26; wheels 2 and 4 advance k
//!   per centre revolution, k even and 8..16, so
//!   gcd(k, 26) = 2 and the centre group (3, 2, 4) has
//!   period 26 x 13 = 338 from any start. An end wheel
//!   governs nothing, so it only adds a factor. Over 338
//!   letters it advances m = 13 n + (n_e - n_o)(C_e - 13)
//!   times: n = n_e + n_o is the number of notches on its
//!   governing cam (n_e at even positions, n_o at odd
//!   ones), and C_e is the number of letters per centre
//!   revolution during which the governor sits at an even
//!   position (the same in every revolution, because the
//!   governor moves an even k per revolution; C_e is never
//!   0 or 26, since it moves). m is always even, so the
//!   factor is 1 when 13 divides m and 13 otherwise. That
//!   gives 2 x 13^2 = 338 or 2 x 13^3 = 4,394, the two
//!   documented values. 13 divides m exactly when
//!   n_e = n_o or C_e = 13, and that is also exactly when
//!   the end wheel steps at its cam density. So the
//!   period is 338 when both end wheels step at their cam
//!   density, and 4,394 otherwise. [`period_from_cams`]
//!   computes it this way. In the seeded survey about 23%
//!   of keys have period 338, so the flaw is structural,
//!   not a rare accident of one wiring.
//! * HERMES (1952 NATO modification) crossed the end
//!   drives (wheel 2 governs wheel 5, wheel 4 governs
//!   wheel 1), issued 20 rotors (59,535,360 wheel orders)
//!   with rotatable cams, and added procedure. Modelled
//!   as a stepping variant. Crossing only swaps which end
//!   wheel each of the two end drives moves. By the
//!   argument above, the period depends only on the two
//!   end-drive advances, so in this model crossing leaves
//!   every key's period unchanged, whatever the cams (the
//!   anchor checks this key by key). The historical fix
//!   was cams, procedure and more rotors together, stated
//!   as such.
//! * WIRING PROVENANCE: no CCM rotor wiring or cam pattern
//!   specimen is preserved in the sources used, so wiring
//!   and notch patterns are SEEDED RECONSTRUCTIONS,
//!   labelled. Structure, notch-count range/parity,
//!   stepping rule, wheel-order count and period values
//!   are documented. Conventions stated: stepping is
//!   applied before the signal passes (mask from pre-step
//!   positions, all governed wheels move simultaneously);
//!   encipher signal runs slot 1 -> 5, decipher 5 -> 1
//!   through inverse wiring; a reversed wheel uses the
//!   inverse wiring and its left/right cam sides swap.
//!   Indicator procedure modelled in simplified labelled
//!   form (daily alignment + enciphered message alignment
//!   indicator); the full 1944 two-indicator procedure is
//!   described in docs, not claimed reproduced.
//!
//! Attack scope, honestly: wiring known (captured basket)
//! unless stated. (1) Crib search over all 26^5 starts
//! with wheel order known -- unlike SIGABA it needs NO
//! stepping sequence handed to it, because stepping is a
//! function of the positions being searched; stops vs
//! crib length measured, wrong-order control included.
//! (2) Ciphertext-only annealing over the five starts at
//! 600 chars, the length where SIGABA annealing measured
//! 3.3%/5.7% -- does CCM fall where SIGABA did not?
//! Measured either way. (3) Short-period depth: a
//! 338-period key repeats its alphabets every 338
//! letters, so columns at that spacing are monoalphabetic
//! -- column IoC and a per-column frequency recovery are
//! measured at stated length. Wheel order unknown
//! (967,680 orders) joint search is out of scope, stated;
//! GCCS in 1945 likewise knew no operational attack for
//! unknown wheel orders (labelled narrative).

use crate::analysis::ENGLISH_FREQ;
use crate::machine::{clean_text, Rng};
use crate::purple::{english_score, plain_letters};

pub const ROTORS: usize = 10;
/// Documented notch counts per cam side: even, 8..=16.
pub const NOTCH_COUNTS: [usize; 5] = [8, 10, 12, 14, 16];
pub const PERIOD_SHORT: u64 = 338;
pub const PERIOD_INTENDED: u64 = 4_394;

/// One CCM rotor: wiring + cam notch sets per side.
/// Seeded reconstruction (see module docs).
#[derive(Clone, Debug)]
pub struct CcmRotor {
    pub wiring: [u8; 26],
    pub notch_left: [bool; 26],
    pub notch_right: [bool; 26],
}

#[derive(Clone, Debug)]
pub struct CcmWiring {
    pub rotors: [CcmRotor; ROTORS],
}

fn shuffled_perm(rng: &mut Rng) -> [u8; 26] {
    let mut p = [0u8; 26];
    for i in 0..26 {
        p[i] = i as u8;
    }
    rng.shuffle(&mut p);
    p
}

fn notch_set(rng: &mut Rng) -> [bool; 26] {
    let k = NOTCH_COUNTS[rng.below(NOTCH_COUNTS.len())];
    let mut cells: Vec<usize> = (0..26).collect();
    rng.shuffle(&mut cells);
    let mut set = [false; 26];
    for &c in cells.iter().take(k) {
        set[c] = true;
    }
    set
}

pub fn generate_wiring(seed: u64) -> CcmWiring {
    let mut rng = Rng::new(seed ^ 0x4343_4D00_0000_0001); // "CCM"
    let rotors: [CcmRotor; ROTORS] = std::array::from_fn(|_| CcmRotor {
        wiring: shuffled_perm(&mut rng),
        notch_left: notch_set(&mut rng),
        notch_right: notch_set(&mut rng),
    });
    CcmWiring { rotors }
}

/// Daily/message key. Slots left to right = wheels 1..5.
#[derive(Clone, Debug, PartialEq)]
pub struct CcmKey {
    pub order: [usize; 5],
    /// Wheel inserted reversed (inverse wiring, cam sides swap).
    pub flipped: [bool; 5],
    pub start: [u8; 5],
    /// HERMES crossed end drives (2 governs 5, 4 governs 1).
    pub hermes: bool,
}

/// Which host the basket sits in. Electrically identical by
/// design -- that identity is the interop mechanism.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Host {
    /// CCM Mark I/II: SIGABA/ECM Mark II with adaptor basket.
    Sigaba,
    /// CCM Mark III: Typex Mk 23 with external basket.
    Typex,
}

impl Host {
    pub fn label(&self) -> &'static str {
        match self {
            Host::Sigaba => "CCM Mark I/II (SIGABA host, CSP-1600/1700)",
            Host::Typex => "CCM Mark III (Typex Mk 23 host, BID/08/3)",
        }
    }
}

/// Effective cam sets per slot after order/flip: (left, right).
fn slot_cams(wiring: &CcmWiring, key: &CcmKey) -> [([bool; 26], [bool; 26]); 5] {
    std::array::from_fn(|slot| {
        let r = &wiring.rotors[key.order[slot] % ROTORS];
        if key.flipped[slot] {
            (r.notch_right, r.notch_left)
        } else {
            (r.notch_left, r.notch_right)
        }
    })
}

/// Stepping mask from pre-step positions (documented rule;
/// HERMES crosses the end drives).
pub fn stepping_mask(wiring: &CcmWiring, key: &CcmKey, pos: [u8; 5]) -> [bool; 5] {
    let cams = slot_cams(wiring, key);
    mask_from_cams(&cams, key.hermes, pos)
}

fn mask_from_cams(
    cams: &[([bool; 26], [bool; 26]); 5],
    hermes: bool,
    pos: [u8; 5],
) -> [bool; 5] {
    let mut mv = [false; 5];
    mv[2] = true; // centre wheel steps every letter
    if cams[2].0[pos[2] as usize] {
        mv[1] = true; // left notches of 3 govern 2
    }
    if cams[2].1[pos[2] as usize] {
        mv[3] = true; // right notches of 3 govern 4
    }
    // End wheels: standard 2->1, 4->5; HERMES crossed 2->5, 4->1.
    let (end_from_2, end_from_4) = if hermes { (4, 0) } else { (0, 4) };
    if cams[1].0[pos[1] as usize] {
        mv[end_from_2] = true;
    }
    if cams[3].1[pos[3] as usize] {
        mv[end_from_4] = true;
    }
    mv
}

pub fn step(wiring: &CcmWiring, key: &CcmKey, pos: &mut [u8; 5]) -> [bool; 5] {
    let mv = stepping_mask(wiring, key, *pos);
    for s in 0..5 {
        if mv[s] {
            pos[s] = (pos[s] + 1) % 26;
        }
    }
    mv
}

/// Shifted tables per slot: [slot][offset][x].
struct Tables5 {
    fwd: [[[u8; 26]; 26]; 5],
    inv: [[[u8; 26]; 26]; 5],
}

fn tables5(wiring: &CcmWiring, key: &CcmKey) -> Tables5 {
    let mut fwd = [[[0u8; 26]; 26]; 5];
    let mut inv = [[[0u8; 26]; 26]; 5];
    for slot in 0..5 {
        let base = wiring.rotors[key.order[slot] % ROTORS].wiring;
        let w = if key.flipped[slot] {
            let mut inv_w = [0u8; 26];
            for (i, &c) in base.iter().enumerate() {
                inv_w[c as usize] = i as u8;
            }
            inv_w
        } else {
            base
        };
        let mut wi = [0u8; 26];
        for (i, &c) in w.iter().enumerate() {
            wi[c as usize] = i as u8;
        }
        for off in 0..26i32 {
            for x in 0..26i32 {
                fwd[slot][off as usize][x as usize] =
                    (w[(x + off).rem_euclid(26) as usize] as i32 - off).rem_euclid(26) as u8;
                inv[slot][off as usize][x as usize] =
                    (wi[(x + off).rem_euclid(26) as usize] as i32 - off).rem_euclid(26) as u8;
            }
        }
    }
    Tables5 { fwd, inv }
}

#[derive(Clone, Debug)]
pub struct CcmTrace {
    pub input: u8,
    pub output: u8,
    pub pos_before: [u8; 5],
    pub pos_after: [u8; 5],
    pub moved: [bool; 5],
    /// Letter after each slot in signal order.
    pub stages: [u8; 5],
}

fn press_tables(
    t: &Tables5,
    cams: &[([bool; 26], [bool; 26]); 5],
    hermes: bool,
    pos: &mut [u8; 5],
    input: u8,
    decipher: bool,
) -> (u8, [bool; 5], [u8; 5]) {
    let moved = mask_from_cams(cams, hermes, *pos);
    for s in 0..5 {
        if moved[s] {
            pos[s] = (pos[s] + 1) % 26;
        }
    }
    let mut x = input;
    let mut stages = [0u8; 5];
    if !decipher {
        for slot in 0..5 {
            x = t.fwd[slot][pos[slot] as usize][x as usize];
            stages[slot] = x;
        }
    } else {
        for (k, slot) in [4usize, 3, 2, 1, 0].iter().enumerate() {
            x = t.inv[*slot][pos[*slot] as usize][x as usize];
            stages[k] = x;
        }
    }
    (x, moved, stages)
}

pub fn press(
    wiring: &CcmWiring,
    key: &CcmKey,
    pos: [u8; 5],
    input: u8,
    decipher: bool,
) -> CcmTrace {
    let t = tables5(wiring, key);
    let cams = slot_cams(wiring, key);
    let mut p = pos;
    let (output, moved, stages) = press_tables(&t, &cams, key.hermes, &mut p, input, decipher);
    CcmTrace {
        input,
        output,
        pos_before: pos,
        pos_after: p,
        moved,
        stages,
    }
}

/// Run the basket from key.start. The host parameter is the
/// interop statement: both hosts drive the identical basket
/// logic, so enciphering on one and deciphering on the other
/// is exact -- asserted in anchors/tests, not assumed.
pub fn run_host(
    _host: Host,
    wiring: &CcmWiring,
    key: &CcmKey,
    text: &[u8],
    decipher: bool,
) -> (Vec<u8>, [u8; 5]) {
    run_at(wiring, key, key.start, text, decipher)
}

pub fn run_at(
    wiring: &CcmWiring,
    key: &CcmKey,
    start: [u8; 5],
    text: &[u8],
    decipher: bool,
) -> (Vec<u8>, [u8; 5]) {
    let t = tables5(wiring, key);
    let cams = slot_cams(wiring, key);
    let mut pos = start;
    let mut out = Vec::with_capacity(text.len());
    for &ch in text {
        out.push(press_tables(&t, &cams, key.hermes, &mut pos, ch, decipher).0);
    }
    (out, pos)
}

// ------------------------------------------------------------ demo

#[derive(Clone, Debug)]
pub struct CcmDemo {
    pub wiring: CcmWiring,
    pub key: CcmKey,
    /// Simplified labelled indicator: message alignment
    /// enciphered at the daily alignment (see module docs).
    pub daily_alignment: [u8; 5],
    pub indicator: [u8; 5],
    pub plain: Vec<u8>,
    pub cipher: Vec<u8>,
    pub period: u64,
}

pub fn generate_key(seed: u64, hermes: bool) -> CcmKey {
    let mut rng = Rng::new(seed ^ 0x4343_4D00_0000_0002);
    let mut pool: Vec<usize> = (0..ROTORS).collect();
    rng.shuffle(&mut pool);
    let order = [pool[0], pool[1], pool[2], pool[3], pool[4]];
    let mut flipped = [false; 5];
    let mut start = [0u8; 5];
    for i in 0..5 {
        flipped[i] = rng.below(2) == 1;
        start[i] = rng.below(26) as u8;
    }
    CcmKey {
        order,
        flipped,
        start,
        hermes,
    }
}

pub fn demo(seed: u64, len: usize, hermes: bool) -> CcmDemo {
    let wiring = generate_wiring(seed);
    let key = generate_key(seed, hermes);
    demo_with(wiring, key, seed, len)
}

fn demo_with(wiring: CcmWiring, key: CcmKey, seed: u64, len: usize) -> CcmDemo {
    let mut rng = Rng::new(seed ^ 0x4343_4D00_0000_0003);
    let mut daily_alignment = [0u8; 5];
    for p in daily_alignment.iter_mut() {
        *p = rng.below(26) as u8;
    }
    // Indicator (simplified labelled form): the message
    // alignment enciphered on the daily alignment, same
    // wheel order. Receiver deciphers it at the daily
    // alignment to recover the message start.
    let indicator_vec = run_at(&wiring, &key, daily_alignment, &key.start, false).0;
    let mut indicator = [0u8; 5];
    indicator.copy_from_slice(&indicator_vec);
    let plain = plain_letters(len, crate::machine::seed_offset(seed, 47, 0, 997));
    let cipher = run_host(Host::Sigaba, &wiring, &key, &plain, false).0;
    let period = period(&wiring, &key);
    CcmDemo {
        wiring,
        key,
        daily_alignment,
        indicator,
        plain,
        cipher,
        period,
    }
}

pub fn encipher_text(seed: u64, hermes: bool, text: &str) -> CcmDemo {
    let mut d = demo(seed, 8, hermes);
    let plain = clean_text(text);
    if !plain.is_empty() {
        d.cipher = run_host(Host::Typex, &d.wiring, &d.key, &plain, false).0;
        d.plain = plain;
    }
    d
}

/// A demo whose key has the short 338 period, found by a
/// deterministic seeded search over keys on the demo wiring
/// (the historical "lobster" combination). Returns the demo
/// and how many candidate keys were tried.
pub fn demo_short_period(seed: u64, len: usize, hermes: bool) -> (CcmDemo, u64) {
    demo_with_period(seed, len, hermes, PERIOD_SHORT)
}

/// First seeded key (same schedule as [`demo_short_period`]) whose
/// period is `target` (338 or 4,394; both are common in this model).
/// Returns the demo and the number of keys tried. Any other target
/// panics: no key has another period (module docs), so the search
/// would never end.
pub fn demo_with_period(seed: u64, len: usize, hermes: bool, target: u64) -> (CcmDemo, u64) {
    assert!(
        target == PERIOD_SHORT || target == PERIOD_INTENDED,
        "CCM period is always 338 or 4,394; no key has period {target}"
    );
    let wiring = generate_wiring(seed);
    let mut tried = 0u64;
    loop {
        tried += 1;
        let key = generate_key(seed.wrapping_add(tried.wrapping_mul(104_729)), hermes);
        if period(&wiring, &key) == target {
            return (demo_with(wiring, key, seed, len), tried);
        }
    }
}

// ------------------------------------------------------------ stats

/// Exact stepping period from key.start (state repeat).
/// Capped search; in this model the answer is 338 or 4,394
/// (proved in the module docs; see [`period_from_cams`]).
pub fn period(wiring: &CcmWiring, key: &CcmKey) -> u64 {
    let cams = slot_cams(wiring, key);
    let mut seen = std::collections::HashMap::new();
    let mut pos = key.start;
    let mut step_no = 0u64;
    loop {
        if let Some(&first) = seen.get(&pos) {
            return step_no - first;
        }
        seen.insert(pos, step_no);
        let mv = mask_from_cams(&cams, key.hermes, pos);
        for s in 0..5 {
            if mv[s] {
                pos[s] = (pos[s] + 1) % 26;
            }
        }
        step_no += 1;
        if step_no > 26u64.pow(5) + 1 {
            return step_no;
        }
    }
}

/// End-wheel advances (wheels 1 and 5) over one 338-letter cycle
/// of the centre group, from key.start.
pub fn end_advances_338(wiring: &CcmWiring, key: &CcmKey) -> [u64; 2] {
    let cams = slot_cams(wiring, key);
    let mut pos = key.start;
    let mut m = [0u64; 2];
    for _ in 0..PERIOD_SHORT {
        let mv = mask_from_cams(&cams, key.hermes, pos);
        m[0] += mv[0] as u64;
        m[1] += mv[4] as u64;
        for s in 0..5 {
            if mv[s] {
                pos[s] = (pos[s] + 1) % 26;
            }
        }
    }
    m
}

/// Period from the structure (module docs): the centre group
/// (3, 2, 4) has period 338, and each end wheel multiplies it by 1
/// if its advance per 338 letters is a multiple of 13, else by 13.
/// Needs 338 steps instead of up to 4,394 plus a state table; the
/// survey anchor checks it equals [`period`] key by key.
pub fn period_from_cams(wiring: &CcmWiring, key: &CcmKey) -> u64 {
    let factor = |m: u64| if m % 13 == 0 { 1 } else { 13 };
    let [m1, m5] = end_advances_338(wiring, key);
    PERIOD_SHORT * factor(m1).max(factor(m5))
}

#[derive(Clone, Debug)]
pub struct PeriodSurvey {
    pub trials: usize,
    pub short_338: usize,
    pub intended_4394: usize,
    pub other: usize,
    pub min_period: u64,
    pub max_period: u64,
    /// Keys where [`period_from_cams`] equals the measured period.
    pub formula_agrees: usize,
    /// Keys whose period is the same with the end drives crossed
    /// the other way (standard vs HERMES).
    pub same_when_crossed: usize,
}

/// Period distribution over seeded keys on one seeded wiring
/// set (wheel order/orientation/start vary per trial, as a
/// daily key would).
pub fn period_survey(seed: u64, trials: usize, hermes: bool) -> PeriodSurvey {
    let wiring = generate_wiring(seed);
    let mut survey = PeriodSurvey {
        trials,
        short_338: 0,
        intended_4394: 0,
        other: 0,
        min_period: u64::MAX,
        max_period: 0,
        formula_agrees: 0,
        same_when_crossed: 0,
    };
    for tr in 0..trials {
        let key = generate_key(seed.wrapping_add((tr as u64 + 1).wrapping_mul(104_729)), hermes);
        let p = period(&wiring, &key);
        if period_from_cams(&wiring, &key) == p {
            survey.formula_agrees += 1;
        }
        let crossed = CcmKey {
            hermes: !hermes,
            ..key.clone()
        };
        if period(&wiring, &crossed) == p {
            survey.same_when_crossed += 1;
        }
        match p {
            PERIOD_SHORT => survey.short_338 += 1,
            PERIOD_INTENDED => survey.intended_4394 += 1,
            _ => survey.other += 1,
        }
        survey.min_period = survey.min_period.min(p);
        survey.max_period = survey.max_period.max(p);
    }
    survey
}

#[derive(Clone, Debug)]
pub struct SteppingStats {
    pub n: u64,
    /// Advance frequency per slot (wheels 1..5).
    pub freq: [f64; 5],
    /// Naive theory: density of the governing cam (centre = 1).
    /// Exact for wheels 2 and 4, whose governor (the centre) visits
    /// every position equally often. Only approximate for the end
    /// wheels: their governors (2 and 4) dwell unevenly, so the cam
    /// is sampled with uneven weights. The long-run rate is exactly
    /// density + (n_e - n_o)(C_e - 13)/338 (module docs); the gap
    /// measured up to 0.089 over 400 seeded keys.
    pub theory: [f64; 5],
    /// P(k wheels step), k = 0..5 (k=0 impossible).
    pub dist: [f64; 6],
    pub mean_stepping: f64,
    /// Fraction of letters where all five wheels turn
    /// together (the "lobster" event).
    pub lobster_rate: f64,
    pub period: u64,
}

pub fn stepping_stats(wiring: &CcmWiring, key: &CcmKey, n: u64) -> SteppingStats {
    let cams = slot_cams(wiring, key);
    let density = |set: &[bool; 26]| set.iter().filter(|&&b| b).count() as f64 / 26.0;
    // End wheels follow mask_from_cams: standard 2->1 and 4->5,
    // HERMES crossed 2->5 and 4->1.
    let (end1, end5) = if key.hermes {
        (density(&cams[3].1), density(&cams[1].0))
    } else {
        (density(&cams[1].0), density(&cams[3].1))
    };
    let theory = [end1, density(&cams[2].0), 1.0, density(&cams[2].1), end5];
    let mut pos = key.start;
    let mut counts = [0u64; 5];
    let mut dist_counts = [0u64; 6];
    for _ in 0..n {
        let mv = mask_from_cams(&cams, key.hermes, pos);
        let k = mv.iter().filter(|&&m| m).count();
        dist_counts[k] += 1;
        for s in 0..5 {
            if mv[s] {
                counts[s] += 1;
                pos[s] = (pos[s] + 1) % 26;
            }
        }
    }
    let mut freq = [0f64; 5];
    let mut dist = [0f64; 6];
    for i in 0..5 {
        freq[i] = counts[i] as f64 / n.max(1) as f64;
    }
    for i in 0..6 {
        dist[i] = dist_counts[i] as f64 / n.max(1) as f64;
    }
    SteppingStats {
        n,
        freq,
        theory,
        dist,
        mean_stepping: freq.iter().sum(),
        lobster_rate: dist[5],
        period: period(wiring, key),
    }
}

// ------------------------------------------------------------ keyspace

#[derive(Clone, Debug)]
pub struct KeyspaceRow {
    pub name: &'static str,
    pub total: u128,
    pub log10: f64,
    pub note: &'static str,
}

/// Keyspace accounting, conventions stated per row and
/// consistent with the Typex/SIGABA tables (v0.14).
pub fn keyspace_rows() -> Vec<KeyspaceRow> {
    let mk = |name, total: u128, note| KeyspaceRow {
        name,
        total,
        log10: (total as f64).log10(),
        note,
    };
    let wheel_orders: u128 = 20 * 18 * 16 * 14 * 12; // 967,680
    vec![
        mk(
            "CCM wheel orders",
            wheel_orders,
            "5 wheels from 10, straight or reversed: 20x18x16x14x12 (documented count)",
        ),
        mk(
            "CCM starts (alignment)",
            26u128.pow(5),
            "five window positions; the crib/annealing search space, order known",
        ),
        mk(
            "CCM nominal (orders x starts)",
            wheel_orders * 26u128.pow(5),
            "whole CCM key; compare parents below -- interop is bought with keyspace",
        ),
        mk(
            "HERMES wheel orders (1952)",
            20 * 19 * 18 * 17 * 16 * 32,
            "20 rotors issued: P(20,5) x 2^5 orientation (documented count)",
        ),
        mk(
            "Typex nominal (parent)",
            30_240 * 32 * 26u128.pow(10),
            "P(10,5) slugs x 2^5 x positions 26^5 x rings 26^5 (v0.14 table)",
        ),
        mk(
            "SIGABA nominal (parent)",
            3_628_800 * 1024 * 120 * 100_000 * 26u128.pow(10),
            "10! assignment x 2^10 x index order/positions x cipher+control starts (v0.14)",
        ),
        mk(
            "SIGABA daily key (parent)",
            3_628_800 * 1024 * 120 * 100_000,
            "rotor assignment + index setting, before message indicator (v0.14)",
        ),
    ]
}

// ------------------------------------------------------------ attack

#[derive(Clone, Debug)]
pub struct CribResult {
    pub stops: Vec<[u8; 5]>,
    pub candidates: u64,
}

/// Exhaustive crib search over all 26^5 starts, wheel
/// order/orientation known. No stepping sequence is handed
/// to the search: stepping follows from the candidate
/// positions themselves (the SIGABA contrast). Chunkable
/// by first start position for the browser.
pub fn crib_search(
    wiring: &CcmWiring,
    key: &CcmKey,
    cipher: &[u8],
    crib: &[u8],
    chunk: Option<u8>,
) -> CribResult {
    let t = tables5(wiring, key);
    let cams = slot_cams(wiring, key);
    let cl = crib.len().min(cipher.len());
    let mut stops = Vec::new();
    let mut candidates = 0u64;
    let first_range: Vec<u8> = match chunk {
        Some(c) => vec![c % 26],
        None => (0..26).collect(),
    };
    for &p0 in &first_range {
        for p1 in 0..26u8 {
            for p2 in 0..26u8 {
                for p3 in 0..26u8 {
                    for p4 in 0..26u8 {
                        candidates += 1;
                        let mut pos = [p0, p1, p2, p3, p4];
                        let mut ok = true;
                        for i in 0..cl {
                            let (out, _, _) =
                                press_tables(&t, &cams, key.hermes, &mut pos, crib[i], false);
                            if out != cipher[i] {
                                ok = false;
                                break;
                            }
                        }
                        if ok {
                            stops.push([p0, p1, p2, p3, p4]);
                        }
                    }
                }
            }
        }
    }
    CribResult { stops, candidates }
}

#[derive(Clone, Debug)]
pub struct AnnealResult {
    pub start: [u8; 5],
    pub score: f64,
    pub plain: Vec<u8>,
    pub evals: u64,
}

/// One ciphertext-only annealing restart over the five
/// starts (order/orientation/wiring known), English trigram
/// scoring on a prefix. Measured against SIGABA's 600-char
/// annealing limit in the anchors.
pub fn attack_anneal_restart(
    wiring: &CcmWiring,
    key: &CcmKey,
    cipher: &[u8],
    seed: u64,
    iters: usize,
) -> AnnealResult {
    let t = tables5(wiring, key);
    let cams = slot_cams(wiring, key);
    let score_len = cipher.len().min(400);
    let ct = &cipher[..score_len];
    let eval = |start: [u8; 5]| -> f64 {
        let mut pos = start;
        let mut buf = vec![0u8; score_len];
        for i in 0..score_len {
            buf[i] = press_tables(&t, &cams, key.hermes, &mut pos, ct[i], true).0;
        }
        english_score(&buf)
    };
    let mut rng = Rng::new(seed ^ 0x4343_4D41_5454_0001); // "CCMATT"
    let mut start = [0u8; 5];
    for p in start.iter_mut() {
        *p = rng.below(26) as u8;
    }
    let mut cur = eval(start);
    let mut best = cur;
    let mut best_start = start;
    let mut evals = 1u64;
    for i in 0..iters {
        let frac = i as f64 / iters.max(1) as f64;
        let temp = 0.25 * (0.002f64 / 0.25).powf(frac);
        let slot = rng.below(5);
        let mut cand = start;
        cand[slot] = rng.below(26) as u8;
        if cand[slot] == start[slot] {
            continue;
        }
        let s = eval(cand);
        evals += 1;
        let delta = s - cur;
        if delta >= 0.0 || (rng.next() as f64 / u64::MAX as f64) < (delta / temp).exp() {
            start = cand;
            cur = s;
            if s > best {
                best = s;
                best_start = start;
            }
        }
    }
    // Coordinate polish from the best point found.
    let mut improved = true;
    let mut guard = 0;
    while improved && guard < 6 {
        improved = false;
        guard += 1;
        for slot in 0..5 {
            for v in 0..26u8 {
                if v == best_start[slot] {
                    continue;
                }
                let mut cand = best_start;
                cand[slot] = v;
                let s = eval(cand);
                evals += 1;
                if s > best {
                    best = s;
                    best_start = cand;
                    improved = true;
                }
            }
        }
    }
    let plain = run_at(wiring, key, best_start, cipher, true).0;
    AnnealResult {
        start: best_start,
        score: best,
        plain,
        evals,
    }
}

pub fn attack_anneal(
    wiring: &CcmWiring,
    key: &CcmKey,
    cipher: &[u8],
    seed: u64,
    restarts: usize,
    iters: usize,
) -> AnnealResult {
    let mut best: Option<AnnealResult> = None;
    let mut evals = 0u64;
    for r in 0..restarts.max(1) {
        let res = attack_anneal_restart(
            wiring,
            key,
            cipher,
            seed.wrapping_add((r as u64).wrapping_mul(7919)),
            iters,
        );
        evals += res.evals;
        if best.as_ref().map_or(true, |b| res.score > b.score) {
            best = Some(res);
        }
    }
    let mut best = best.unwrap();
    best.evals = evals;
    best
}

#[derive(Clone, Debug)]
pub struct DepthResult {
    pub period: usize,
    /// Mean index of coincidence of the period columns
    /// (English ~0.066, random ~0.038).
    pub column_ioc: f64,
    /// Plaintext recovered by per-column frequency rank matching
    /// and bigram refinement (no wiring/order knowledge used).
    pub plain: Vec<u8>,
}

/// English bigram log-probabilities from the lab corpus
/// (purple::ENGLISH_CORPUS, composed for the lab, disclosed).
fn bigram_logp() -> [[f64; 26]; 26] {
    let letters = clean_text(crate::purple::ENGLISH_CORPUS);
    let mut counts = [[1.0f64; 26]; 26]; // add-one smoothing
    for w in letters.windows(2) {
        counts[w[0] as usize][w[1] as usize] += 1.0;
    }
    let mut out = [[0f64; 26]; 26];
    for a in 0..26 {
        let total: f64 = counts[a].iter().sum();
        for b in 0..26 {
            out[a][b] = (counts[a][b] / total).ln();
        }
    }
    out
}

/// Short-period depth attack: with period P the alphabet
/// sequence repeats every P letters, so each residue class
/// mod P is a single substitution alphabet. Stage 1 assigns
/// each column by frequency rank (most common cipher letter
/// to E, and so on); stage 2 refines column assignments by swapping plain
/// letters where the English bigram score of the whole
/// recovered text improves. Uses no key knowledge beyond
/// the period itself.
pub fn depth_attack(cipher: &[u8], period: usize) -> DepthResult {
    let p = period.max(1);
    let mut plain = vec![0u8; cipher.len()];
    let mut maps: Vec<[u8; 26]> = Vec::with_capacity(p);
    let mut ioc_sum = 0.0;
    let mut ioc_cols = 0usize;
    let log_freq: [f64; 26] = ENGLISH_FREQ.map(|f| (f / 100.0).ln());
    for col in 0..p {
        let mut counts = [0u64; 26];
        let mut n = 0u64;
        let mut i = col;
        while i < cipher.len() {
            counts[cipher[i] as usize] += 1;
            n += 1;
            i += p;
        }
        if n > 1 {
            let num: u64 = counts.iter().map(|&c| c * c.saturating_sub(1)).sum();
            ioc_sum += num as f64 / (n * (n - 1)) as f64;
            ioc_cols += 1;
        }
        // Rank matching: cipher letters by count descending
        // onto English letters by frequency descending.
        let mut eng: Vec<usize> = (0..26).collect();
        eng.sort_by(|&a, &b| ENGLISH_FREQ[b].total_cmp(&ENGLISH_FREQ[a]));
        let mut ciph: Vec<usize> = (0..26).collect();
        ciph.sort_by(|&a, &b| counts[b].cmp(&counts[a]).then(a.cmp(&b)));
        let mut map = [0u8; 26];
        for (rank, &c) in ciph.iter().enumerate() {
            map[c] = eng[rank] as u8;
        }
        maps.push(map);
        let mut i = col;
        while i < cipher.len() {
            plain[i] = map[cipher[i] as usize];
            i += p;
        }
    }
    // Stage 2: bigram refinement, column by column.
    let bigram = bigram_logp();
    let local_score = |plain: &[u8], positions: &[usize]| -> f64 {
        let mut s = 0.0;
        for &i in positions {
            // Unigram term included: without it the bigram
            // score collapses columns onto common letters.
            s += log_freq[plain[i] as usize];
            if i > 0 {
                s += bigram[plain[i - 1] as usize][plain[i] as usize];
            }
            if i + 1 < plain.len() {
                s += bigram[plain[i] as usize][plain[i + 1] as usize];
            }
        }
        s
    };
    for _pass in 0..4 {
        let mut any_improved = false;
        for col in 0..p {
            let positions: Vec<usize> = (col..cipher.len()).step_by(p).collect();
            if positions.len() < 4 {
                continue;
            }
            // Cipher letters present in this column.
            let mut present = [false; 26];
            for &i in &positions {
                present[cipher[i] as usize] = true;
            }
            let present: Vec<usize> = (0..26).filter(|&c| present[c]).collect();
            let base = local_score(&plain, &positions);
            let mut best_delta = 0.0;
            let mut best_swap: Option<(usize, usize)> = None;
            for (ai, &ca) in present.iter().enumerate() {
                for &cb in present.iter().skip(ai + 1) {
                    let (pa, pb) = (maps[col][ca], maps[col][cb]);
                    for &i in &positions {
                        if cipher[i] as usize == ca {
                            plain[i] = pb;
                        } else if cipher[i] as usize == cb {
                            plain[i] = pa;
                        }
                    }
                    let delta = local_score(&plain, &positions) - base;
                    if delta > best_delta {
                        best_delta = delta;
                        best_swap = Some((ca, cb));
                    }
                    for &i in &positions {
                        plain[i] = maps[col][cipher[i] as usize];
                    }
                }
            }
            if let Some((ca, cb)) = best_swap {
                maps[col].swap(ca, cb);
                for &i in &positions {
                    plain[i] = maps[col][cipher[i] as usize];
                }
                any_improved = true;
            }
        }
        if !any_improved {
            break;
        }
    }
    DepthResult {
        period: p,
        column_ioc: if ioc_cols > 0 {
            ioc_sum / ioc_cols as f64
        } else {
            0.0
        },
        plain,
    }
}

pub fn match_pct(a: &[u8], b: &[u8]) -> f64 {
    if a.is_empty() {
        return 0.0;
    }
    let m = a.iter().zip(b.iter()).filter(|(x, y)| x == y).count();
    100.0 * m as f64 / a.len() as f64
}

/// Notch counts per slot (left, right) after order/flip,
/// for display.
pub fn slot_notch_counts(wiring: &CcmWiring, key: &CcmKey) -> [(usize, usize); 5] {
    let cams = slot_cams(wiring, key);
    std::array::from_fn(|slot| {
        (
            cams[slot].0.iter().filter(|&&b| b).count(),
            cams[slot].1.iter().filter(|&&b| b).count(),
        )
    })
}

/// Notch position letters per slot (left, right) for display.
pub fn slot_notch_sets(wiring: &CcmWiring, key: &CcmKey) -> [(String, String); 5] {
    let cams = slot_cams(wiring, key);
    let fmt = |set: &[bool; 26]| {
        set.iter()
            .enumerate()
            .filter(|(_, &on)| on)
            .map(|(i, _)| (b'A' + i as u8) as char)
            .collect::<String>()
    };
    std::array::from_fn(|slot| (fmt(&cams[slot].0), fmt(&cams[slot].1)))
}
