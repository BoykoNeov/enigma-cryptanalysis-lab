//! Typex (British) -- the Allied Enigma descendant that was never
//! broken in service (labelled narrative; the lab measures attack
//! resistance under stated scopes, it does not prove security).
//!
//! Historical model (structure as documented by Crypto Museum's
//! Typex page and the Virtual Typex project; variant modelled is
//! the Mk 22 class machine, RAF Mk III / Army Mk 22 being the
//! common wartime forms):
//!
//! * Five rotors between entry disc and reflector. The LEFTMOST
//!   three step, pawl-driven much like Enigma (double-stepping
//!   included in this model); the RIGHTMOST two are stationary
//!   during encipherment -- settable, but they do not move. The
//!   stationary pair plays the plugboard's role (extra fixed
//!   scrambling at the entry side) without being an involution.
//! * Rotor wiring lived in a removable slug/insert that could be
//!   fitted reversed; five slugs were chosen from a set of ten.
//!   Casings carried multiple turnover notches -- 5, 7 or 9 were
//!   common -- and in use all casings in a machine had the same
//!   notch count. Ring settings existed (slug turned relative to
//!   contacts).
//! * No plugboard in the base machine. The Mk 22 added a
//!   plugboard to rewire the reflector in the field (like the
//!   Enigma UKW-D) and Mk 22/23 could take a single-ended
//!   plugboard at the entry; neither is modelled here -- stated
//!   scope, the reflector is a fixed seeded involution.
//! * WIRING PROVENANCE: the official Typex rotor wiring was
//!   still classified as of Jan 2020 (Virtual Typex), so slug
//!   wirings, reflector and notch positions here are SEEDED
//!   RECONSTRUCTIONS, labelled. Structure, notch counts and
//!   slug/casing practice are documented; no historical wiring
//!   is claimed.
//! * Enigma compatibility: Typex machines at Bletchley Park were
//!   modified with Enigma inner wirings to decipher Enigma
//!   traffic. [`enigma_compat`] builds that configuration in
//!   principle (Enigma I/II/III slugs in the stepping slots,
//!   straight-through stationary slugs, reflector B, single
//!   Enigma turnovers) and reproduces AAAAA -> BDZGO exactly --
//!   an anchor, not a claim about a specific historical machine.
//!
//! Attack scope, honestly: wiring, slug order/orientation, rings
//! and notch positions assumed known (captured machine + daily
//! slug order); the five rotor positions unknown. Two component
//! searches are exhaustive and exact (stationary pair unknown
//! with stepping start known: 676 candidates; stepping start
//! unknown with stationary pair known: 17,576). With all five
//! positions unknown the space is 26^5 = 11,881,376 -- small
//! enough to brute-force with prefix scoring in principle, and
//! the candidate count is stated -- but hill-climbing/annealing
//! over the five positions is measured to fail at lab lengths:
//! unlike the Enigma plugboard, a partly-correct Typex position
//! gives no partial plaintext credit (the stationary pair
//! conjugates the whole core permutation), so the score surface
//! has no slope to climb. That contrast -- Enigma plugboard
//! hill-climb succeeding at the same length -- is the measured
//! deliverable, alongside the exhaustive component searches.

use crate::machine::{clean_text, plugboard_combinations, Rng, REFLECTOR_WIRING, ROTOR_WIRING};
use crate::purple::{english_score, plain_letters};

pub const SLUGS: usize = 10;
pub const NOTCH_COUNTS: [usize; 3] = [5, 7, 9];

/// Slug wirings (10) + reflector. Seeded reconstruction (see
/// module docs): official wiring still classified.
#[derive(Clone, Debug)]
pub struct TypexWiring {
    pub slugs: [[u8; 26]; SLUGS],
    pub reflector: [u8; 26],
}

fn shuffled_perm(rng: &mut Rng) -> [u8; 26] {
    let mut p = [0u8; 26];
    for i in 0..26 {
        p[i] = i as u8;
    }
    rng.shuffle(&mut p);
    p
}

pub fn generate_wiring(seed: u64) -> TypexWiring {
    let mut rng = Rng::new(seed ^ 0x5459_5045_5800_0001); // "TYPEX"
    let mut slugs = [[0u8; 26]; SLUGS];
    for s in slugs.iter_mut() {
        *s = shuffled_perm(&mut rng);
    }
    // Reflector: fixed-point-free involution (13 pairs).
    let order = shuffled_perm(&mut rng);
    let mut reflector = [0u8; 26];
    for i in (0..26).step_by(2) {
        reflector[order[i] as usize] = order[i + 1];
        reflector[order[i + 1] as usize] = order[i];
    }
    TypexWiring { slugs, reflector }
}

/// Daily key. Slots are left to right: 0,1,2 stepping;
/// 3,4 stationary (entry side).
#[derive(Clone, Debug, PartialEq)]
pub struct TypexKey {
    pub order: [usize; 5],
    /// Slug fitted reversed (modelled as inverse wiring).
    pub flipped: [bool; 5],
    pub rings: [u8; 5],
    pub pos: [u8; 5],
    pub notch_count: usize,
    /// Notch window positions per stepping slot (0,1,2).
    /// Seeded: casing notch positions are not published.
    pub notches: [[bool; 26]; 3],
}

fn slug_perm(wiring: &TypexWiring, key: &TypexKey, slot: usize) -> [u8; 26] {
    let base = wiring.slugs[key.order[slot] % SLUGS];
    if key.flipped[slot] {
        let mut inv = [0u8; 26];
        for (i, &c) in base.iter().enumerate() {
            inv[c as usize] = i as u8;
        }
        inv
    } else {
        base
    }
}

/// Shifted forward/inverse tables per slot: [slot][offset][x],
/// offset = (window - ring) mod 26.
struct Tables5 {
    fwd: [[[u8; 26]; 26]; 5],
    inv: [[[u8; 26]; 26]; 5],
}

fn tables5(wiring: &TypexWiring, key: &TypexKey) -> Tables5 {
    let mut fwd = [[[0u8; 26]; 26]; 5];
    let mut inv = [[[0u8; 26]; 26]; 5];
    for slot in 0..5 {
        let w = slug_perm(wiring, key, slot);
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

/// One stepping event, BEFORE the signal passes. Rightmost
/// stepping rotor (slot 2) always steps; slot 1 steps if slot 2
/// stands at a notch or slot 1 stands at a notch (double-step);
/// slot 0 steps if slot 1 stands at a notch. Stationary slots
/// 3,4 never move. Returns which slots advanced.
pub fn step(key: &TypexKey, pos: &mut [u8; 5]) -> [bool; 5] {
    let mid_notch = key.notches[1][pos[1] as usize];
    let right_notch = key.notches[2][pos[2] as usize];
    let mut moved = [false; 5];
    // One pawl stroke moves the middle rotor at most once, even when
    // both notches are engaged.
    if mid_notch {
        pos[0] = (pos[0] + 1) % 26;
        moved[0] = true;
    }
    if mid_notch || right_notch {
        pos[1] = (pos[1] + 1) % 26;
        moved[1] = true;
    }
    pos[2] = (pos[2] + 1) % 26;
    moved[2] = true;
    moved
}

#[derive(Clone, Debug)]
pub struct TypexTrace {
    pub input: u8,
    pub output: u8,
    pub pos_before: [u8; 5],
    pub pos_after: [u8; 5],
    pub moved: [bool; 5],
    /// (stage label, letter) in signal order.
    pub stages: Vec<(&'static str, u8)>,
}

fn press_tables(
    wiring: &TypexWiring,
    key: &TypexKey,
    t: &Tables5,
    pos: &mut [u8; 5],
    input: u8,
    mut stages: Option<&mut Vec<(&'static str, u8)>>,
) -> (u8, [bool; 5]) {
    let moved = step(key, pos);
    let off = |slot: usize| ((pos[slot] + 26 - key.rings[slot]) % 26) as usize;
    let mut x = input;
    if let Some(s) = stages.as_deref_mut() {
        s.push(("key", x));
    }
    // Entry side: stationary pair first (rightmost slot 4, then 3),
    // then stepping slots 2,1,0 to the reflector, and back.
    let labels = [
        "static R",
        "static L",
        "step R",
        "step M",
        "step L",
    ];
    for (k, slot) in [4usize, 3, 2, 1, 0].iter().enumerate() {
        x = t.fwd[*slot][off(*slot)][x as usize];
        if let Some(s) = stages.as_deref_mut() {
            s.push((labels[k], x));
        }
    }
    x = wiring.reflector[x as usize];
    if let Some(s) = stages.as_deref_mut() {
        s.push(("reflector", x));
    }
    let labels_back = [
        "step L back",
        "step M back",
        "step R back",
        "static L back",
        "static R back",
    ];
    for (k, slot) in [0usize, 1, 2, 3, 4].iter().enumerate() {
        x = t.inv[*slot][off(*slot)][x as usize];
        if let Some(s) = stages.as_deref_mut() {
            s.push((labels_back[k], x));
        }
    }
    if let Some(s) = stages {
        s.push(("lamp", x));
    }
    (x, moved)
}

pub fn press(wiring: &TypexWiring, key: &TypexKey, pos: [u8; 5], input: u8) -> TypexTrace {
    let t = tables5(wiring, key);
    let mut p = pos;
    let mut stages = Vec::new();
    let (output, moved) = press_tables(wiring, key, &t, &mut p, input, Some(&mut stages));
    TypexTrace {
        input,
        output,
        pos_before: pos,
        pos_after: p,
        moved,
        stages,
    }
}

/// Encipher == decipher (reflector machine), starting at key.pos.
pub fn encipher(wiring: &TypexWiring, key: &TypexKey, text: &[u8]) -> (Vec<u8>, [u8; 5]) {
    encipher_at(wiring, key, key.pos, text)
}

pub fn encipher_at(
    wiring: &TypexWiring,
    key: &TypexKey,
    start: [u8; 5],
    text: &[u8],
) -> (Vec<u8>, [u8; 5]) {
    let t = tables5(wiring, key);
    let mut pos = start;
    let mut out = Vec::with_capacity(text.len());
    for &ch in text {
        out.push(press_tables(wiring, key, &t, &mut pos, ch, None).0);
    }
    (out, pos)
}

/// Bletchley-style Enigma-compatibility configuration, in
/// principle: Enigma I/II/III wirings in the stepping slots,
/// straight-through stationary slugs, reflector B, single
/// Enigma turnovers (II at E, III at V). Reproduces the
/// published Enigma vector AAAAA -> BDZGO at AAA/AAA.
pub fn enigma_compat() -> (TypexWiring, TypexKey) {
    let mut slugs = [[0u8; 26]; SLUGS];
    for s in slugs.iter_mut() {
        for i in 0..26 {
            s[i] = i as u8;
        }
    }
    for (slot, rotor) in [0usize, 1, 2].iter().enumerate() {
        for (i, c) in ROTOR_WIRING[*rotor].bytes().enumerate() {
            slugs[slot][i] = c - b'A';
        }
    }
    let mut reflector = [0u8; 26];
    for (i, c) in REFLECTOR_WIRING[0].bytes().enumerate() {
        reflector[i] = c - b'A';
    }
    let mut notches = [[false; 26]; 3];
    notches[1][4] = true; // rotor II turnover E
    notches[2][21] = true; // rotor III turnover V
    let key = TypexKey {
        order: [0, 1, 2, 3, 4],
        flipped: [false; 5],
        rings: [0; 5],
        pos: [0; 5],
        notch_count: 1,
        notches,
    };
    (TypexWiring { slugs, reflector }, key)
}

// ------------------------------------------------------------ demo

#[derive(Clone, Debug)]
pub struct TypexDemo {
    pub wiring: TypexWiring,
    pub key: TypexKey,
    pub plain: Vec<u8>,
    pub cipher: Vec<u8>,
}

pub fn generate_key(seed: u64, notch_count: usize) -> TypexKey {
    let mut rng = Rng::new(seed ^ 0x5459_5045_5800_0002);
    let mut pool: Vec<usize> = (0..SLUGS).collect();
    rng.shuffle(&mut pool);
    let order = [pool[0], pool[1], pool[2], pool[3], pool[4]];
    let flipped = [
        rng.below(2) == 1,
        rng.below(2) == 1,
        rng.below(2) == 1,
        rng.below(2) == 1,
        rng.below(2) == 1,
    ];
    let mut rings = [0u8; 5];
    let mut pos = [0u8; 5];
    for i in 0..5 {
        rings[i] = rng.below(26) as u8;
        pos[i] = rng.below(26) as u8;
    }
    let k = notch_count.clamp(1, 25);
    let mut notches = [[false; 26]; 3];
    for slot in 0..3 {
        let mut cells: Vec<usize> = (0..26).collect();
        rng.shuffle(&mut cells);
        for &c in cells.iter().take(k) {
            notches[slot][c] = true;
        }
    }
    TypexKey {
        order,
        flipped,
        rings,
        pos,
        notch_count: k,
        notches,
    }
}

pub fn demo(seed: u64, len: usize, notch_count: usize) -> TypexDemo {
    let wiring = generate_wiring(seed);
    let key = generate_key(seed, notch_count);
    let plain = plain_letters(len, crate::machine::seed_offset(seed, 41, 0, 997));
    let cipher = encipher(&wiring, &key, &plain).0;
    TypexDemo {
        wiring,
        key,
        plain,
        cipher,
    }
}

pub fn encipher_text(seed: u64, notch_count: usize, text: &str) -> TypexDemo {
    let wiring = generate_wiring(seed);
    let key = generate_key(seed, notch_count);
    let plain = clean_text(text);
    let plain = if plain.is_empty() {
        plain_letters(80, 0)
    } else {
        plain
    };
    let cipher = encipher(&wiring, &key, &plain).0;
    TypexDemo {
        wiring,
        key,
        plain,
        cipher,
    }
}

// ------------------------------------------------------------ stats

#[derive(Clone, Debug)]
pub struct SteppingStats {
    pub notch_count: usize,
    /// Advance counts per stepping slot (L,M,R) over `n` presses.
    pub counts: [u64; 3],
    pub n: u64,
    /// Exact cycle length of the stepping state from key.pos.
    pub period: u64,
    /// Advance frequencies over one full cycle (exact).
    pub cycle_freq: [f64; 3],
}

pub fn stepping_stats(key: &TypexKey, n: u64) -> SteppingStats {
    let mut pos = key.pos;
    let mut counts = [0u64; 3];
    for _ in 0..n {
        let moved = step(key, &mut pos);
        for i in 0..3 {
            if moved[i] {
                counts[i] += 1;
            }
        }
    }
    // Exact cycle: stepping state is (pos0,pos1,pos2); walk from
    // key.pos until it repeats (the map is a permutation? not
    // necessarily with multiple notches -- detect cycle via map).
    let mut seen = std::collections::HashMap::new();
    let mut p = key.pos;
    let mut cycle_counts = [0u64; 3];
    let mut period = 0u64;
    loop {
        let state = (p[0], p[1], p[2]);
        if let Some(&first) = seen.get(&state) {
            period = seen.len() as u64 - first;
            // Re-walk the cycle proper for exact frequencies.
            let mut q = p;
            cycle_counts = [0; 3];
            for _ in 0..period {
                let moved = step(key, &mut q);
                for i in 0..3 {
                    if moved[i] {
                        cycle_counts[i] += 1;
                    }
                }
            }
            break;
        }
        seen.insert(state, seen.len() as u64);
        step(key, &mut p);
        if seen.len() > 26 * 26 * 26 + 1 {
            break;
        }
    }
    let cycle_freq = if period > 0 {
        [
            cycle_counts[0] as f64 / period as f64,
            cycle_counts[1] as f64 / period as f64,
            cycle_counts[2] as f64 / period as f64,
        ]
    } else {
        [0.0; 3]
    };
    SteppingStats {
        notch_count: key.notch_count,
        counts,
        n,
        period,
        cycle_freq,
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

/// Keyspace accounting, conventions stated per row. Typex
/// nominal counts slug choice/order P(10,5), slug orientation
/// 2^5, positions 26^5 and rings 26^5 (notch casing 5/7/9 is
/// equipment, x3, listed in the note not the total). Effective
/// trajectories collapse exact equivalences: stationary slots
/// contribute only their electrical offset (26 each, not
/// window x ring), the left stepping slot likewise (nothing
/// left of it is carried), leaving offsets 26^5 x middle/right
/// window phases 26^2. Start twins (two stepping starts that one
/// keypress takes to the same positions) are not merged, so this
/// is an upper bound (D167). Enigma I row reconciles with the
/// Enigma-family table (enigma_k::keyspace_rows).
pub fn keyspace_rows() -> Vec<KeyspaceRow> {
    let plug10 = plugboard_combinations(10);
    let mk = |name, total: u128, note| KeyspaceRow {
        name,
        total,
        log10: (total as f64).log10(),
        note,
    };
    let slug_choice: u128 = 10 * 9 * 8 * 7 * 6; // P(10,5)
    vec![
        mk(
            "Typex nominal",
            slug_choice * 32 * 26u128.pow(10),
            "P(10,5) slugs x 2^5 orientation x positions 26^5 x rings 26^5; notch casing 5/7/9 = equipment x3 not counted",
        ),
        mk(
            "Typex effective trajectories",
            slug_choice * 32 * 26u128.pow(7),
            "stationary + left slots collapse to offsets: P(10,5) x 2^5 x offsets 26^5 x M/R phases 26^2",
        ),
        mk(
            "Typex daily positions only",
            26u128.pow(5),
            "slug order/orientation/rings/notches known; five window positions unknown (attack scope)",
        ),
        mk(
            "Enigma I (Wehrmacht)",
            60 * 26u128.pow(2) * 26u128.pow(3) * 2 * plug10,
            "effective rings 26^2, reflector B/C x2, 10 plug pairs (reconciles with family table)",
        ),
        mk(
            "Enigma plugboard-10 factor alone",
            plug10,
            "one factor of the Enigma I total; compare Typex rows",
        ),
    ]
}

// ------------------------------------------------------------ attack

#[derive(Clone, Debug)]
pub struct AttackResult {
    pub pos: [u8; 5],
    pub score: f64,
    pub plain: Vec<u8>,
    pub candidates: u64,
    pub evals: u64,
}

fn score_at(
    wiring: &TypexWiring,
    key: &TypexKey,
    t: &Tables5,
    cipher: &[u8],
    pos: [u8; 5],
    score_len: usize,
) -> f64 {
    let sl = score_len.min(cipher.len());
    let mut p = pos;
    let mut buf = vec![0u8; sl];
    for i in 0..sl {
        buf[i] = press_tables(wiring, key, t, &mut p, cipher[i], None).0;
    }
    english_score(&buf)
}

/// Exhaustive component search: stationary pair unknown (676),
/// stepping start known. Exact at lab lengths.
pub fn attack_static(wiring: &TypexWiring, key: &TypexKey, cipher: &[u8]) -> AttackResult {
    let t = tables5(wiring, key);
    let mut best = AttackResult {
        pos: key.pos,
        score: f64::NEG_INFINITY,
        plain: Vec::new(),
        candidates: 0,
        evals: 0,
    };
    for a in 0..26u8 {
        for b in 0..26u8 {
            let mut pos = key.pos;
            pos[3] = a;
            pos[4] = b;
            let s = score_at(wiring, key, &t, cipher, pos, 300);
            best.candidates += 1;
            best.evals += 1;
            if s > best.score {
                best.score = s;
                best.pos = pos;
            }
        }
    }
    best.plain = encipher_at(wiring, key, best.pos, cipher).0;
    best
}

/// Two start positions are equivalent when one keypress takes them
/// to the same positions. Stepping happens before the signal, so the
/// first letter is already enciphered at the common post-step
/// position and the ciphertext is identical from then on. With
/// several notches this happens often (a start one behind on the
/// left two rotors, with a notch engaged), and ciphertext cannot
/// tell such starts apart: searches report equivalence.
pub fn equivalent_start(key: &TypexKey, a: [u8; 5], b: [u8; 5]) -> bool {
    let (mut pa, mut pb) = (a, b);
    step(key, &mut pa);
    step(key, &mut pb);
    pa == pb
}

/// Exhaustive component search: stepping start unknown
/// (17,576), stationary pair known. Exact at lab lengths.
pub fn attack_stepping(wiring: &TypexWiring, key: &TypexKey, cipher: &[u8]) -> AttackResult {
    let t = tables5(wiring, key);
    let mut best = AttackResult {
        pos: key.pos,
        score: f64::NEG_INFINITY,
        plain: Vec::new(),
        candidates: 0,
        evals: 0,
    };
    for a in 0..26u8 {
        for b in 0..26u8 {
            for c in 0..26u8 {
                let mut pos = key.pos;
                pos[0] = a;
                pos[1] = b;
                pos[2] = c;
                let s = score_at(wiring, key, &t, cipher, pos, 200);
                best.candidates += 1;
                best.evals += 1;
                if s > best.score {
                    best.score = s;
                    best.pos = pos;
                }
            }
        }
    }
    best.plain = encipher_at(wiring, key, best.pos, cipher).0;
    best
}

/// One annealing restart over all five positions (chunkable).
/// Measured to fail at lab lengths -- see module docs. The
/// budget is stated in evals; each eval deciphers a prefix and
/// trigram-scores it.
pub fn attack_anneal_restart(
    wiring: &TypexWiring,
    key: &TypexKey,
    cipher: &[u8],
    seed: u64,
    iters: usize,
) -> AttackResult {
    let t = tables5(wiring, key);
    let mut rng = Rng::new(seed ^ 0x5459_5045_5841_5454); // "TYPEXATT"
    let mut pos = [0u8; 5];
    for p in pos.iter_mut() {
        *p = rng.below(26) as u8;
    }
    let score_len = cipher.len().min(400);
    let mut cur = score_at(wiring, key, &t, cipher, pos, score_len);
    let mut best_pos = pos;
    let mut best = cur;
    let mut evals = 1u64;
    for i in 0..iters {
        // Geometric cooling; score units are trigram log-prob.
        let frac = i as f64 / iters.max(1) as f64;
        let temp = 0.25 * (0.002f64 / 0.25).powf(frac);
        let slot = rng.below(5);
        let old = pos[slot];
        let mut cand = pos;
        cand[slot] = rng.below(26) as u8;
        if cand[slot] == old {
            continue;
        }
        let s = score_at(wiring, key, &t, cipher, cand, score_len);
        evals += 1;
        let delta = s - cur;
        if delta >= 0.0 || (rng.next() as f64 / u64::MAX as f64) < (delta / temp).exp() {
            pos = cand;
            cur = s;
            if s > best {
                best = s;
                best_pos = pos;
            }
        }
    }
    // Final coordinate polish from the best point found.
    let mut improved = true;
    let mut guard = 0;
    while improved && guard < 6 {
        improved = false;
        guard += 1;
        for slot in 0..5 {
            for v in 0..26u8 {
                if v == best_pos[slot] {
                    continue;
                }
                let mut cand = best_pos;
                cand[slot] = v;
                let s = score_at(wiring, key, &t, cipher, cand, score_len);
                evals += 1;
                if s > best {
                    best = s;
                    best_pos = cand;
                    improved = true;
                }
            }
        }
    }
    AttackResult {
        pos: best_pos,
        score: best,
        plain: encipher_at(wiring, key, best_pos, cipher).0,
        candidates: 26u64.pow(5),
        evals,
    }
}

pub fn attack_anneal(
    wiring: &TypexWiring,
    key: &TypexKey,
    cipher: &[u8],
    seed: u64,
    restarts: usize,
    iters: usize,
) -> AttackResult {
    let mut best: Option<AttackResult> = None;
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
pub struct TrialRow {
    pub len: usize,
    pub exact: usize,
    pub trials: usize,
    pub mean_match_pct: f64,
}

/// Annealing trials vs length (seeded schedule). Exact means all
/// five positions recovered, up to start equivalence (a start one
/// keypress takes to the true positions enciphers identically).
pub fn attack_trials(
    seed: u64,
    lens: &[usize],
    trials: usize,
    restarts: usize,
    iters: usize,
) -> Vec<TrialRow> {
    lens.iter()
        .map(|&len| {
            let mut exact = 0;
            let mut match_sum = 0.0;
            for tr in 0..trials {
                let s = seed
                    .wrapping_add((tr as u64).wrapping_mul(104729))
                    .wrapping_add(len as u64);
                let d = demo(s, len, 7);
                let atk = attack_anneal(&d.wiring, &d.key, &d.cipher, s, restarts, iters);
                if equivalent_start(&d.key, atk.pos, d.key.pos) {
                    exact += 1;
                }
                let m = atk
                    .plain
                    .iter()
                    .zip(d.plain.iter())
                    .filter(|(a, b)| a == b)
                    .count();
                match_sum += 100.0 * m as f64 / len.max(1) as f64;
            }
            TrialRow {
                len,
                exact,
                trials,
                mean_match_pct: match_sum / trials.max(1) as f64,
            }
        })
        .collect()
}

pub fn match_pct(a: &[u8], b: &[u8]) -> f64 {
    if a.is_empty() {
        return 0.0;
    }
    let m = a.iter().zip(b.iter()).filter(|(x, y)| x == y).count();
    100.0 * m as f64 / a.len() as f64
}
