//! Cryptanalysis: hill-climbing ciphertext-only attack, Bombe-style crib
//! attack, crib dragging, and indicator statistics.
//!
//! Hill-climbing design (see docs/MODEL.md for the full reasoning):
//! a naive "decrypt without plugboard and take the index of coincidence"
//! scan does NOT find the rotor position through a 10-pair plugboard --
//! we measured it (true position ranks ~700th of 17,576 on 300 chars).
//! What does work as a screen is a plugboard-conditional IoC: for the correct
//! core settings, ciphertext letters that are NOT plugged satisfy
//! y = E(c) = P(plaintext), so the distribution of y conditioned on a
//! given ciphertext letter is German-shaped for the ~6 unplugged letters
//! and flat for the rest. Combining the weighted conditional IoC with
//! the six largest per-letter values ranked the true position 2nd-5th of
//! 17,576 in our 600-character trials (known order and rings). We screen
//! with it, then hill-climb plugboard swaps (unigram fitness, then
//! quadgram polish) and ring/position timing moves on top candidates.

use crate::analysis::quadgram_score;
use crate::machine::*;

/// All 60 rotor orders from rotors I-V (left, middle, right).
pub fn all_orders() -> Vec<[usize; 3]> {
    let mut v = Vec::new();
    for a in 0..5 {
        for b in 0..5 {
            for c in 0..5 {
                if a != b && b != c && a != c {
                    v.push([a, b, c]);
                }
            }
        }
    }
    v
}

#[derive(Clone, Debug)]
pub struct Candidate {
    pub rotors: [usize; 3],
    pub pos: [u8; 3],
    pub rings: [u8; 3],
    pub cond_ioc: f64,
    pub ioc: f64,
}

/// Screen all 17,576 start positions for one rotor order (rings AAA --
/// ring/position timing is repaired in the refine stage) using the
/// plugboard-conditional IoC described above. Returns top `keep`.
pub fn screen_order(
    t: &Tables,
    ct: &[u8],
    rotors: [usize; 3],
    reflector: usize,
    rings: [u8; 3],
    keep: usize,
) -> Vec<Candidate> {
    let base = Settings {
        rotors,
        reflector,
        rings,
        ..Default::default()
    };
    let mut best: Vec<Candidate> = Vec::new();
    if ct.len() < 2 || keep == 0 {
        // IoC is undefined below two letters (0/0); nothing to rank.
        return best;
    }
    let n = ct.len() as f64;
    for p0 in 0..26u8 {
        for p1 in 0..26u8 {
            for p2 in 0..26u8 {
                let mut pos = [p0, p1, p2];
                let mut m = [[0u32; 26]; 26]; // m[cipher][y]
                let mut ycnt = [0u32; 26];
                for &c in ct {
                    step(rotors, &mut pos);
                    let y = core_letter(t, &base, pos, c);
                    m[c as usize][y as usize] += 1;
                    ycnt[y as usize] += 1;
                }
                // Only the ~6 unplugged ciphertext letters carry the
                // German-shaped conditional distribution; summing the six
                // largest conditional IoCs focuses on them and drops the
                // noise from the ~20 plugged letters.
                let mut conds = [0.0f64; 26];
                for a in 0..26 {
                    let na: u32 = m[a].iter().sum();
                    if na > 1 {
                        let s: f64 = m[a]
                            .iter()
                            .map(|&v| (v as f64) * (v as f64 - 1.0))
                            .sum();
                        conds[a] = s / ((na as f64) * (na as f64 - 1.0));
                    }
                }
                let weighted: f64 = (0..26)
                    .map(|a| {
                        let na: u32 = m[a].iter().sum();
                        (na as f64 / n) * conds[a]
                    })
                    .sum();
                conds.sort_by(|a, b| b.total_cmp(a));
                let cond: f64 = weighted + conds[..6].iter().sum::<f64>() / 26.0;
                let ioc: f64 = ycnt
                    .iter()
                    .map(|&v| (v as f64) * (v as f64 - 1.0))
                    .sum::<f64>()
                    / (n * (n - 1.0));
                let cand = Candidate {
                    rotors,
                    pos: [p0, p1, p2],
                    rings,
                    cond_ioc: cond,
                    ioc,
                };
                if best.len() < keep {
                    best.push(cand);
                } else if let Some(min) = best
                    .iter_mut()
                    .min_by(|a, b| a.cond_ioc.total_cmp(&b.cond_ioc))
                {
                    if cand.cond_ioc > min.cond_ioc {
                        *min = cand;
                    }
                }
            }
        }
    }
    best.sort_by(|a, b| b.cond_ioc.total_cmp(&a.cond_ioc));
    best
}

/// Core permutations for every position of the message under `s`
/// (core[i][x] = rotor+reflector image of x at keypress i).
pub fn core_perms(t: &Tables, s: &Settings, len: usize) -> Vec<[u8; 26]> {
    let mut pos = s.pos;
    let mut out = Vec::with_capacity(len);
    for _ in 0..len {
        step(s.rotors, &mut pos);
        let mut perm = [0u8; 26];
        for x in 0..26u8 {
            perm[x as usize] = core_letter(t, s, pos, x);
        }
        out.push(perm);
    }
    out
}

pub fn decrypt_with_plug(core: &[[u8; 26]], ct: &[u8], plug: &[u8; 26]) -> Vec<u8> {
    let mut out = Vec::with_capacity(ct.len());
    decrypt_into(core, ct, plug, &mut out);
    out
}

/// `decrypt_with_plug` into a reused buffer (climbs call it per swap).
fn decrypt_into(core: &[[u8; 26]], ct: &[u8], plug: &[u8; 26], out: &mut Vec<u8>) {
    out.clear();
    out.extend(
        ct.iter()
            .zip(core)
            .map(|(&c, perm)| plug[perm[plug[c as usize] as usize] as usize]),
    );
}

pub(crate) fn swap_partners(plug: &mut [u8; 26], a: usize, b: usize) {
    // Exchange the plugboard partners of a and b, handling the unplugged
    // cases explicitly: both unplugged -> pair them; a-b paired -> unpair;
    // one unplugged -> it takes the other's partner, the other unplugs.
    let pa = plug[a] as usize;
    let pb = plug[b] as usize;
    if pa == b {
        plug[a] = a as u8;
        plug[b] = b as u8;
    } else if pa == a && pb == b {
        plug[a] = b as u8;
        plug[b] = a as u8;
    } else if pa == a {
        plug[a] = pb as u8;
        plug[pb] = a as u8;
        plug[b] = b as u8;
    } else if pb == b {
        plug[b] = pa as u8;
        plug[pa] = b as u8;
        plug[a] = a as u8;
    } else {
        plug[a] = pb as u8;
        plug[b] = pa as u8;
        plug[pa] = b as u8;
        plug[pb] = a as u8;
    }
}

fn unigram_score(plain: &[u8]) -> f64 {
    // Log-likelihood under German letter frequencies: a smooth fitness
    // that guides plugboard swaps from identity, where quadgram score is
    // almost flat until several correct pairs are present at once.
    static LOGF: std::sync::OnceLock<[f64; 26]> = std::sync::OnceLock::new();
    let logf = LOGF.get_or_init(|| {
        let mut a = [0.0; 26];
        for i in 0..26 {
            a[i] = (crate::analysis::GERMAN_FREQ[i] / 100.0).ln();
        }
        a
    });
    plain.iter().map(|&c| logf[c as usize]).sum::<f64>() / plain.len().max(1) as f64
}

fn climb_with(
    core: &[[u8; 26]],
    ct: &[u8],
    mut plug: [u8; 26],
    fitness: fn(&[u8]) -> f64,
) -> [u8; 26] {
    let mut buf = Vec::with_capacity(ct.len());
    decrypt_into(core, ct, &plug, &mut buf);
    let mut best = fitness(&buf);
    for _round in 0..40 {
        let mut improved = false;
        for a in 0..26 {
            for b in (a + 1)..26 {
                let mut trial = plug;
                swap_partners(&mut trial, a, b);
                if trial == plug {
                    continue;
                }
                decrypt_into(core, ct, &trial, &mut buf);
                let sc = fitness(&buf);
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
    plug
}

/// Hill-climb plugboard swaps, rotor settings fixed. Two phases:
/// German unigram log-likelihood first (smooth), then quadgram polish.
/// Returns (plug, quadgram score, plain).
pub fn plugboard_climb(
    t: &Tables,
    ct: &[u8],
    s: &Settings,
) -> ([u8; 26], f64, Vec<u8>) {
    let core = core_perms(t, s, ct.len());
    let plug = climb_with(&core, ct, s.plug, unigram_score);
    let plug = climb_with(&core, ct, plug, quadgram_score);
    let plain = decrypt_with_plug(&core, ct, &plug);
    let score = quadgram_score(&plain);
    (plug, score, plain)
}

#[derive(Clone, Debug)]
pub struct HillResult {
    pub settings: Settings,
    pub plain: Vec<u8>,
    pub score: f64,
    pub cond_ioc: f64,
}

/// Refine one screened candidate: plugboard climb, then local moves.
/// The key move is (ring+1, position+1) on one rotor: it preserves the
/// electrical offsets while shifting that rotor's notch timing, which is
/// exactly the degree of freedom the AAA-ring screen cannot see.
pub fn refine_candidate(t: &Tables, ct: &[u8], cand: &Candidate, reflector: usize) -> HillResult {
    let mut s = Settings {
        rotors: cand.rotors,
        reflector,
        pos: cand.pos,
        rings: cand.rings,
        ..Default::default()
    };
    let (plug, mut score, mut plain) = plugboard_climb(t, ct, &s);
    s.plug = plug;
    for _ in 0..10 {
        // Try timing moves and plain position moves with current plugboard.
        let mut best_move: Option<Settings> = None;
        let mut best_move_score = score;
        for i in 0..3 {
            for d in [1i32, 25] {
                // ring and position together (notch timing)
                let mut trial = s.clone();
                trial.rings[i] = ((trial.rings[i] as i32 + d) % 26) as u8;
                trial.pos[i] = ((trial.pos[i] as i32 + d) % 26) as u8;
                let (p, _) = encipher(t, &trial, ct);
                let sc = quadgram_score(&p);
                if sc > best_move_score + 1e-9 {
                    best_move_score = sc;
                    best_move = Some(trial);
                }
                // position alone (offset change)
                let mut trial = s.clone();
                trial.pos[i] = ((trial.pos[i] as i32 + d) % 26) as u8;
                let (p, _) = encipher(t, &trial, ct);
                let sc = quadgram_score(&p);
                if sc > best_move_score + 1e-9 {
                    best_move_score = sc;
                    best_move = Some(trial);
                }
            }
        }
        match best_move {
            None => break,
            Some(trial) => {
                s = trial;
                let (plug, sc, p) = plugboard_climb(t, ct, &s);
                if sc > best_move_score {
                    s.plug = plug;
                    score = sc;
                    plain = p;
                } else {
                    // The climb restarts on unigrams and can end below the
                    // move it started from: keep the move with the old
                    // plugboard, which already beat the incumbent.
                    plain = encipher(t, &s, ct).0;
                    score = best_move_score;
                }
            }
        }
    }
    HillResult {
        settings: s,
        plain,
        score,
        cond_ioc: cand.cond_ioc,
    }
}

/// Full hill-climbing attack over the given rotor orders.
/// `keep` candidates survive the screen per order; the best `refine`
/// across all orders get the full plugboard+timing climb.
pub fn hill_attack(
    t: &Tables,
    ct: &[u8],
    orders: &[[usize; 3]],
    reflector: usize,
    rings: [u8; 3],
    keep: usize,
    refine: usize,
) -> Vec<HillResult> {
    // Ring settings are given (e.g. from a captured daily key sheet);
    // order may be searched. Unknown rings were measured failing
    // (AAA screen + timing walk: 5.3% on the demo) and are not offered
    // here -- the Bombe full search below covers unknown order+rings
    // with a crib. See docs/MODEL.md.
    let mut cands: Vec<Candidate> = Vec::new();
    for &order in orders {
        cands.extend(screen_order(t, ct, order, reflector, rings, keep));
    }
    cands.sort_by(|a, b| b.cond_ioc.total_cmp(&a.cond_ioc));
    cands.truncate(refine);
    let mut results: Vec<HillResult> = cands
        .iter()
        .map(|c| refine_candidate(t, ct, c, reflector))
        .collect();
    results.sort_by(|a, b| b.score.total_cmp(&a.score));
    results
}

// ---------------------------------------------------------------- Bombe

#[derive(Clone, Debug)]
pub struct MenuEdge {
    pub plain: u8,
    pub cipher: u8,
    pub index: usize, // position within crib
}

pub fn build_menu(crib: &[u8], ct_segment: &[u8]) -> Vec<MenuEdge> {
    crib.iter()
        .enumerate()
        .map(|(i, &p)| MenuEdge {
            plain: p,
            cipher: ct_segment[i],
            index: i,
        })
        .collect()
}

/// Find simple cycles in the menu graph (letters as nodes, crib pairs as
/// edges). Loops are what made the Bombe powerful: a loop lets a hypothesis
/// be checked against itself. Returns up to `max` cycles as letter strings.
pub fn menu_loops(edges: &[MenuEdge], max: usize) -> Vec<String> {
    let mut adj: Vec<Vec<u8>> = vec![Vec::new(); 26];
    for e in edges {
        adj[e.plain as usize].push(e.cipher);
        adj[e.cipher as usize].push(e.plain);
    }
    let mut loops: Vec<Vec<u8>> = Vec::new();
    fn dfs(
        start: u8,
        cur: u8,
        path: &mut Vec<u8>,
        adj: &[Vec<u8>],
        loops: &mut Vec<Vec<u8>>,
        max: usize,
    ) {
        if loops.len() >= max {
            return;
        }
        for &nb in &adj[cur as usize] {
            if nb == start && path.len() >= 3 {
                let mut cyc = path.clone();
                cyc.push(start);
                // Every cycle starts at its smallest letter, so only the
                // reversed walk (same loop, other direction) can repeat.
                let rev: Vec<u8> = cyc.iter().rev().copied().collect();
                if !loops.contains(&cyc) && !loops.contains(&rev) {
                    loops.push(cyc);
                }
            } else if nb > start && !path.contains(&nb) && path.len() < 10 {
                path.push(nb);
                dfs(start, nb, path, adj, loops, max);
                path.pop();
            }
            if loops.len() >= max {
                return;
            }
        }
    }
    for start in 0..26u8 {
        if adj[start as usize].len() >= 2 {
            let mut path = vec![start];
            dfs(start, start, &mut path, &adj, &mut loops, max);
        }
        if loops.len() >= max {
            break;
        }
    }
    loops
        .iter()
        .map(|c| c.iter().map(|&x| (b'A' + x) as char).collect())
        .collect()
}

/// Crib dragging: offsets where the crib could sit, using the exact rule
/// that no letter ever enciphers to itself.
pub fn crib_drag(ct: &[u8], crib: &[u8]) -> Vec<usize> {
    let mut out = Vec::new();
    if crib.is_empty() || crib.len() > ct.len() {
        return out;
    }
    for off in 0..=(ct.len() - crib.len()) {
        if (0..crib.len()).all(|i| ct[off + i] != crib[i]) {
            out.push(off);
        }
    }
    out
}

#[derive(Clone, Debug)]
pub struct BombeStop {
    pub pos: [u8; 3],
    pub test_letter: u8,
    pub assumed_partner: u8,
    pub consistent_hypotheses: usize,
    /// Deduced plugboard partners (-1 = unknown) from the best hypothesis.
    pub deduced: [i8; 26],
    pub deduced_count: usize,
}

/// Diagonal-board contradiction test for one start position.
/// Returns (consistent hypothesis count, best deduced plugboard, partner).
fn bombe_test_position(
    t: &Tables,
    base: &Settings,
    start_pos: [u8; 3],
    offset: usize,
    edges: &[MenuEdge],
    test_letter: u8,
) -> (usize, [i8; 26], u8, usize) {
    // Rotor states at each crib keypress.
    let mut pos = start_pos;
    for _ in 0..offset {
        step(base.rotors, &mut pos);
    }
    let mut states: Vec<[u8; 3]> = Vec::with_capacity(edges.len());
    for _ in 0..edges.len() {
        step(base.rotors, &mut pos);
        states.push(pos);
    }
    // Adjacency: letter -> (other letter, edge index, this side is plain)
    let mut adj: Vec<Vec<(u8, usize, bool)>> = vec![Vec::new(); 26];
    for e in edges {
        adj[e.plain as usize].push((e.cipher, e.index, true));
        adj[e.cipher as usize].push((e.plain, e.index, false));
    }
    let mut consistent = 0usize;
    let mut best: ([i8; 26], u8, usize) = ([-1; 26], 0, 0);
    for hyp in 0..26u8 {
        let mut partner: [i8; 26] = [-1; 26];
        let mut queue: Vec<u8> = Vec::new();
        let mut ok = true;
        // Set partner[a]=b and partner[b]=a (diagonal board), queue both.
        macro_rules! set_pair {
            ($a:expr, $b:expr) => {{
                let (a, b) = ($a as usize, $b as usize);
                if partner[a] != -1 && partner[a] != b as i8 {
                    ok = false;
                } else if partner[b] != -1 && partner[b] != a as i8 {
                    ok = false;
                } else if partner[a] == -1 {
                    partner[a] = b as i8;
                    partner[b] = a as i8;
                    queue.push(a as u8);
                    if b != a {
                        queue.push(b as u8);
                    }
                }
            }};
        }
        set_pair!(test_letter, hyp);
        while ok {
            let Some(letter) = queue.pop() else { break };
            let known = partner[letter as usize];
            if known < 0 {
                continue;
            }
            for &(other, idx, _is_plain) in &adj[letter as usize] {
                // Edge connects plain p and cipher c at crib index idx with
                // P(c) = E_idx(P(p)). Whichever side `letter` is, the same
                // relation holds because E is an involution:
                // P(other) = E_idx(P(letter)).
                let deduced = core_letter(t, base, states[idx], known as u8);
                set_pair!(other, deduced);
                if !ok {
                    break;
                }
            }
        }
        if ok {
            consistent += 1;
            let count = partner.iter().filter(|&&v| v >= 0).count();
            if count > best.2 {
                best = (partner, hyp, count);
            }
        }
    }
    (consistent, best.0, best.1, best.2)
}

/// Bombe-style run over start positions with left-rotor window in
/// `left_range` (chunking for the browser). This is the historical
/// single-order, assumed-rings run; `bombe_full_search` below removes
/// the order+rings assumption (see docs/MODEL.md).
pub fn bombe_run(
    t: &Tables,
    ct: &[u8],
    crib: &[u8],
    offset: usize,
    rotors: [usize; 3],
    rings: [u8; 3],
    reflector: usize,
    left_range: std::ops::Range<u8>,
) -> (Vec<BombeStop>, u8, Vec<MenuEdge>) {
    bombe_run_ex(t, ct, crib, offset, rotors, rings, reflector, None, left_range)
}

/// Bombe run with an M4 Greek rotor fitted (id, window position, ring
/// setting). The Greek rotor never steps, so it acts as a selector
/// among 26 reflectors: covering an unknown Greek position costs 26
/// runs, which is exactly the Shark problem (see naval.rs).
#[allow(clippy::too_many_arguments)]
pub fn bombe_run_ex(
    t: &Tables,
    ct: &[u8],
    crib: &[u8],
    offset: usize,
    rotors: [usize; 3],
    rings: [u8; 3],
    reflector: usize,
    greek: Option<(usize, u8, u8)>,
    left_range: std::ops::Range<u8>,
) -> (Vec<BombeStop>, u8, Vec<MenuEdge>) {
    let segment = &ct[offset..offset + crib.len()];
    let edges = build_menu(crib, segment);
    // Test letter = most connected menu letter (Bombe practice).
    let mut degree = [0usize; 26];
    for e in &edges {
        degree[e.plain as usize] += 1;
        degree[e.cipher as usize] += 1;
    }
    let test_letter = (0..26).max_by_key(|&i| degree[i]).unwrap() as u8;
    let base = Settings {
        rotors,
        greek,
        reflector,
        rings,
        ..Default::default()
    };
    let mut stops = Vec::new();
    for p0 in left_range {
        for p1 in 0..26u8 {
            for p2 in 0..26u8 {
                let (consistent, deduced, partner, count) =
                    bombe_test_position(t, &base, [p0, p1, p2], offset, &edges, test_letter);
                if consistent > 0 {
                    stops.push(BombeStop {
                        pos: [p0, p1, p2],
                        test_letter,
                        assumed_partner: partner,
                        consistent_hypotheses: consistent,
                        deduced,
                        deduced_count: count,
                    });
                }
            }
        }
    }
    (stops, test_letter, edges)
}


// ------------------------------------------------- full Bombe search
//
// Unknown order + rings + start, given a crib at a known offset and a
// known reflector (B or C). Naive space: 60 orders x 676 effective ring
// pairs x 17,576 starts = 712,882,560 candidates. The implementation
// never pays that: it parameterises a candidate by
//
//   (rotor order, electrical offsets o = window - ring at crib start,
//    stepping-pattern class)
//
// because during a short crib the core permutations depend only on the
// offsets, and the stepping increments depend only on the middle/right
// window positions at crib start (pos = o + ring). The 676 (posM, posR)
// pairs collapse into a few dozen distinct increment sequences
// ("classes"; 48 for a 16-letter crib, any order from I-V). So the
// search tests 60 x 48 x 17,576 = 50,618,880 trajectory candidates for
// a 16-letter crib, each representing on average 676/48 = 14.1 ring
// pairs, which triage expands and distinguishes by decrypting the
// whole message (ring pairs in one class differ in notch timing
// outside the crib). The left ring is exactly unidentifiable: shifting
// left ring and left window together leaves every electrical offset
// unchanged forever (nothing is driven by the left rotor's notch), so
// triage reports the left-ring equivalence class with ring L = A as
// representative. Middle/right rings are recovered exactly.
//
// Per candidate the diagonal-board test is the same propagation as
// bombe_test_position, but core letters are evaluated through a
// precomputed conjugation table G (middle+left+reflector) so each
// evaluation is three table lookups, partner assignments use
// generation stamps (no clearing), and contradictions exit early.

/// One stepping-pattern equivalence class for a crib of a given length.
#[derive(Clone, Debug)]
pub struct StepClass {
    /// Cumulative (left, middle) window increments at each crib keypress,
    /// relative to crib start (right rotor increments by i+1 always).
    pub cum: Vec<(u8, u8)>,
    /// (posM, posR) window pairs at crib start producing this pattern.
    pub members: Vec<(u8, u8)>,
}

/// All stepping-pattern classes for `rotors` and a crib of `len` letters.
/// Deterministic order (sorted by increment sequence).
pub fn step_classes(rotors: [usize; 3], len: usize) -> Vec<StepClass> {
    use std::collections::BTreeMap;
    let mut map: BTreeMap<Vec<(u8, u8)>, Vec<(u8, u8)>> = BTreeMap::new();
    for pm in 0..26u8 {
        for pr in 0..26u8 {
            let mut pos = [0u8, pm, pr];
            let mut cum = Vec::with_capacity(len);
            let (mut cl, mut cm) = (0u8, 0u8);
            for _ in 0..len {
                let old = pos;
                step(rotors, &mut pos);
                cl += (pos[0] + 26 - old[0]) % 26;
                cm += (pos[1] + 26 - old[1]) % 26;
                cum.push((cl, cm));
            }
            map.entry(cum).or_default().push((pm, pr));
        }
    }
    map.into_iter()
        .map(|(cum, members)| StepClass { cum, members })
        .collect()
}

#[derive(Clone, Debug)]
pub struct FullStop {
    pub rotors: [usize; 3],
    /// Electrical offsets (window - ring) at crib start, left/mid/right.
    pub offsets: [u8; 3],
    pub class_id: usize,
    /// Ring pairs (middle, right) this trajectory represents.
    pub ring_pairs: usize,
    pub test_letter: u8,
    pub assumed_partner: u8,
    /// Deduced plugboard partners (-1 = unknown) for this hypothesis.
    pub deduced: [i8; 26],
    pub deduced_count: usize,
    /// Restrict triage expansion to this (middle, right) ring pair
    /// (all-orders/known-rings mode); None = expand the whole class.
    pub only_ring_pair: Option<(u8, u8)>,
    /// Left-ring representative reported by triage (0 for full search:
    /// the left ring is an exact equivalence class, see above).
    pub left_ring_rep: u8,
}

pub struct FullSearchResult {
    /// One entry per consistent hypothesis (a candidate position with
    /// k consistent hypotheses contributes k entries).
    pub stops: Vec<FullStop>,
    /// Distinct trajectory candidates with at least one consistent hyp.
    pub stop_positions: usize,
    pub candidates: u64,
    pub classes_per_order: usize,
    pub test_letter: u8,
    pub edges: Vec<MenuEdge>,
}

/// Menu adjacency in fixed arrays for the fast test.
struct MenuAdj {
    other: [[u8; 12]; 26],
    edge: [[u8; 12]; 26],
    deg: [usize; 26],
    test_letter: u8,
}

fn menu_adj(edges: &[MenuEdge]) -> MenuAdj {
    let mut adj = MenuAdj {
        other: [[0; 12]; 26],
        edge: [[0; 12]; 26],
        deg: [0; 26],
        test_letter: 0,
    };
    for e in edges {
        for (a, b) in [(e.plain, e.cipher), (e.cipher, e.plain)] {
            let d = adj.deg[a as usize];
            if d < 12 {
                adj.other[a as usize][d] = b;
                adj.edge[a as usize][d] = e.index as u8;
                adj.deg[a as usize] += 1;
            }
        }
    }
    adj.test_letter = (0..26).max_by_key(|&i| adj.deg[i]).unwrap() as u8;
    adj
}

/// Full Bombe search over the given orders (chunking unit for the
/// browser: call once per order or per few orders). Reflector known,
/// crib at known `offset`. See module comment for the parameterisation.
pub fn bombe_full_search(
    t: &Tables,
    ct: &[u8],
    crib: &[u8],
    offset: usize,
    reflector: usize,
    orders: &[[usize; 3]],
) -> FullSearchResult {
    // Native: split orders across threads (results merged in order, so
    // output is deterministic). WASM: single-threaded; the UI chunks
    // by order for progress/cancel instead.
    #[cfg(not(target_arch = "wasm32"))]
    {
        let threads = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(1)
            .min(orders.len().max(1));
        if threads > 1 && orders.len() > 1 {
            let chunk = orders.len().div_ceil(threads);
            let parts: Vec<FullSearchResult> = std::thread::scope(|scope| {
                let handles: Vec<_> = orders
                    .chunks(chunk)
                    .map(|ords| {
                        scope.spawn(move || {
                            bombe_full_search_inner(t, ct, crib, offset, reflector, ords)
                        })
                    })
                    .collect();
                handles.into_iter().map(|h| h.join().unwrap()).collect()
            });
            let mut merged = FullSearchResult {
                stops: Vec::new(),
                stop_positions: 0,
                candidates: 0,
                classes_per_order: 0,
                test_letter: 0,
                edges: Vec::new(),
            };
            for part in parts {
                merged.stops.extend(part.stops);
                merged.stop_positions += part.stop_positions;
                merged.candidates += part.candidates;
                merged.classes_per_order = part.classes_per_order;
                merged.test_letter = part.test_letter;
                merged.edges = part.edges;
            }
            return merged;
        }
    }
    bombe_full_search_inner(t, ct, crib, offset, reflector, orders)
}

fn bombe_full_search_inner(
    t: &Tables,
    ct: &[u8],
    crib: &[u8],
    offset: usize,
    reflector: usize,
    orders: &[[usize; 3]],
) -> FullSearchResult {
    let segment = &ct[offset..offset + crib.len()];
    let edges = build_menu(crib, segment);
    let adj = menu_adj(&edges);
    let len = crib.len();
    let mut stops: Vec<FullStop> = Vec::new();
    let mut stop_positions = 0usize;
    let mut candidates: u64 = 0;
    let mut classes_per_order = 0usize;

    // Partner-assignment state with generation stamps.
    let mut par = [0i8; 26];
    let mut gen = [0u32; 26];
    let mut cur_gen: u32 = 0;

    for &rotors in orders {
        let classes = step_classes(rotors, len);
        classes_per_order = classes.len();
        // Distinct (cumL, cumM) variants across classes; G tables are
        // cached per (oL, oM, variant) for this order.
        let mut variants: Vec<(u8, u8)> = Vec::new();
        for c in &classes {
            for &v in &c.cum {
                if !variants.contains(&v) {
                    variants.push(v);
                }
            }
        }
        let nv = variants.len();
        // gcache[(oL*26+oM)*nv + v][y]
        let mut gcache = vec![[0u8; 26]; 26 * 26 * nv];
        for ol in 0..26usize {
            for om in 0..26usize {
                for (vi, &(a, b)) in variants.iter().enumerate() {
                    let lo = (ol + a as usize) % 26;
                    let mo = (om + b as usize) % 26;
                    let g = &mut gcache[(ol * 26 + om) * nv + vi];
                    for y in 0..26usize {
                        let x = t.fwd[rotors[1]][mo][y];
                        let x = t.fwd[rotors[0]][lo][x as usize];
                        let x = t.refl[reflector][x as usize];
                        let x = t.inv[rotors[0]][lo][x as usize];
                        g[y] = t.inv[rotors[1]][mo][x as usize];
                    }
                }
            }
        }
        // Edge -> variant index per class.
        let class_edge_variant: Vec<Vec<usize>> = classes
            .iter()
            .map(|c| {
                (0..len)
                    .map(|i| variants.iter().position(|&v| v == c.cum[i]).unwrap())
                    .collect()
            })
            .collect();

        let rfwd = &t.fwd[rotors[2]];
        let rinv = &t.inv[rotors[2]];
        for (class_id, class) in classes.iter().enumerate() {
            let ev = &class_edge_variant[class_id];
            for ol in 0..26usize {
                for om in 0..26usize {
                    let gbase = (ol * 26 + om) * nv;
                    for orr in 0..26usize {
                        candidates += 1;
                        let mut any = false;
                        for hyp in 0..26u8 {
                            cur_gen += 1;
                            if cur_gen == u32::MAX {
                                gen = [0; 26];
                                cur_gen = 1;
                            }
                            let mut queue = [0u8; 26];
                            let (mut qh, mut qt) = (0usize, 0usize);
                            let mut ok = true;
                            // set_pair(test_letter, hyp)
                            macro_rules! set_pair {
                                ($a:expr, $b:expr) => {{
                                    let (a, b) = ($a as usize, $b as usize);
                                    if gen[a] == cur_gen && par[a] != b as i8 {
                                        ok = false;
                                    } else if gen[b] == cur_gen && par[b] != a as i8 {
                                        ok = false;
                                    } else if gen[a] != cur_gen {
                                        gen[a] = cur_gen;
                                        par[a] = b as i8;
                                        gen[b] = cur_gen;
                                        par[b] = a as i8;
                                        queue[qt] = a as u8;
                                        qt += 1;
                                        if b != a {
                                            queue[qt] = b as u8;
                                            qt += 1;
                                        }
                                    }
                                }};
                            }
                            set_pair!(adj.test_letter, hyp);
                            while ok && qh < qt {
                                let letter = queue[qh] as usize;
                                qh += 1;
                                let known = par[letter] as u8;
                                for d in 0..adj.deg[letter] {
                                    let other = adj.other[letter][d];
                                    let ei = adj.edge[letter][d] as usize;
                                    let roff = (orr + ei + 1) % 26;
                                    let x = rfwd[roff][known as usize];
                                    let x = gcache[gbase + ev[ei]][x as usize];
                                    let deduced = rinv[roff][x as usize];
                                    set_pair!(other, deduced);
                                    if !ok {
                                        break;
                                    }
                                }
                            }
                            if ok {
                                any = true;
                                let mut deduced = [-1i8; 26];
                                let mut count = 0usize;
                                for i in 0..26 {
                                    if gen[i] == cur_gen {
                                        deduced[i] = par[i];
                                        count += 1;
                                    }
                                }
                                stops.push(FullStop {
                                    rotors,
                                    offsets: [ol as u8, om as u8, orr as u8],
                                    class_id,
                                    ring_pairs: class.members.len(),
                                    test_letter: adj.test_letter,
                                    assumed_partner: hyp,
                                    deduced,
                                    deduced_count: count,
                                    only_ring_pair: None,
                                    left_ring_rep: 0,
                                });
                            }
                        }
                        if any {
                            stop_positions += 1;
                        }
                    }
                }
            }
        }
    }
    FullSearchResult {
        stops,
        stop_positions,
        candidates,
        classes_per_order,
        test_letter: adj.test_letter,
        edges,
    }
}

/// Predecessor window positions under one stepping event.
fn step_predecessors(rotors: [usize; 3], pos: [u8; 3]) -> Vec<[u8; 3]> {
    let mut out = Vec::new();
    for dl in 0..2u8 {
        for dm in 0..2u8 {
            let cand = [
                (pos[0] + 26 - dl) % 26,
                (pos[1] + 26 - dm) % 26,
                (pos[2] + 25) % 26,
            ];
            let mut p = cand;
            step(rotors, &mut p);
            if p == pos && !out.contains(&cand) {
                out.push(cand);
            }
        }
    }
    out
}

/// All message-start window positions that step to `pos_crib` after
/// exactly `offset` keypresses.
pub fn back_step(rotors: [usize; 3], pos_crib: [u8; 3], offset: usize) -> Vec<[u8; 3]> {
    let mut cur = vec![pos_crib];
    for _ in 0..offset {
        let mut next: Vec<[u8; 3]> = Vec::new();
        for p in cur {
            for q in step_predecessors(rotors, p) {
                if !next.contains(&q) {
                    next.push(q);
                }
            }
        }
        cur = next;
    }
    cur
}

#[derive(Clone, Debug)]
pub struct TriageResult {
    pub settings: Settings,
    pub score: f64,
    pub partial_score: f64,
    pub plain: Vec<u8>,
}

/// Checking-machine stage: expand each trajectory stop over its ring
/// pairs (left ring = A representative of its equivalence class),
/// complete the plugboard from the deduced pairs, decrypt the whole
/// message and score; then plugboard-climb the best `climb_top`
/// candidates and rank by final quadgram score. Returns the ranked
/// list and the number of expanded (ring-pair) candidates scored.
pub fn bombe_triage(
    t: &Tables,
    ct: &[u8],
    crib_len: usize,
    offset: usize,
    reflector: usize,
    stops: &[FullStop],
    climb_top: usize,
) -> (Vec<TriageResult>, usize) {
    use std::collections::HashMap;
    let mut class_cache: HashMap<[usize; 3], Vec<StepClass>> = HashMap::new();
    let mut scored: Vec<(f64, Settings)> = Vec::new();
    let mut expanded = 0usize;
    for st in stops {
        let classes = class_cache
            .entry(st.rotors)
            .or_insert_with(|| step_classes(st.rotors, crib_len));
        let Some(class) = classes.get(st.class_id) else {
            continue;
        };
        let mut plug = identity_plug();
        for i in 0..26 {
            if st.deduced[i] >= 0 {
                plug[i] = st.deduced[i] as u8;
            }
        }
        for &(pm, pr) in &class.members {
            let ring_pair = (
                (pm + 26 - st.offsets[1]) % 26,
                (pr + 26 - st.offsets[2]) % 26,
            );
            if let Some(only) = st.only_ring_pair {
                if only != ring_pair {
                    continue;
                }
            }
            let rings = [st.left_ring_rep, ring_pair.0, ring_pair.1];
            let pos_crib = [(st.offsets[0] + st.left_ring_rep) % 26, pm, pr];
            for pos_start in back_step(st.rotors, pos_crib, offset) {
                expanded += 1;
                let s = Settings {
                    rotors: st.rotors,
                    reflector,
                    rings,
                    pos: pos_start,
                    plug,
                    ..Default::default()
                };
                let (plain, _) = encipher(t, &s, ct);
                let score = quadgram_score(&plain);
                scored.push((score, s));
            }
        }
    }
    scored.sort_by(|a, b| b.0.total_cmp(&a.0));
    scored.truncate(climb_top.max(1));
    let mut results: Vec<TriageResult> = scored
        .into_iter()
        .map(|(partial_score, s)| {
            let (plug, score, plain) = plugboard_climb(t, ct, &s);
            let mut settings = s;
            settings.plug = plug;
            TriageResult {
                settings,
                score,
                partial_score,
                plain,
            }
        })
        .collect();
    results.sort_by(|a, b| b.score.total_cmp(&a.score));
    (results, expanded)
}

// ------------------------------------------------------- indicator stats

/// Cycle lengths of a permutation of 26 letters, sorted descending.
pub fn cycle_lengths(perm: &[u8; 26]) -> Vec<usize> {
    let mut seen = [false; 26];
    let mut out = Vec::new();
    for i in 0..26 {
        if seen[i] {
            continue;
        }
        let mut len = 0;
        let mut j = i;
        while !seen[j] {
            seen[j] = true;
            j = perm[j] as usize;
            len += 1;
        }
        out.push(len);
    }
    out.sort_by(|a, b| b.cmp(a));
    out
}

/// Pre-May-1940 double-enciphered indicator analysis.
/// With day settings fixed, the map from indicator letter 1 to letter 4 is
/// P * E4 * E1 * P (P = plugboard, E_k = core at keypress k): a conjugate
/// of E4*E1, so its cycle structure -- Rejewski's "characteristic" -- is
/// independent of the plugboard. Returns cycle lengths for the three
/// letter pairs (1,4), (2,5), (3,6).
pub fn indicator_characteristic(t: &Tables, s: &Settings) -> [Vec<usize>; 3] {
    let mut pos = s.pos;
    let mut cores: Vec<[u8; 26]> = Vec::new();
    for _ in 0..6 {
        step(s.rotors, &mut pos);
        let mut perm = [0u8; 26];
        for x in 0..26u8 {
            perm[x as usize] = core_letter(t, s, pos, x);
        }
        cores.push(perm);
    }
    let mut out = [Vec::new(), Vec::new(), Vec::new()];
    for k in 0..3 {
        // perm = E_{k+4} after E_{k+1}  (indices 0-based: k+3 after k)
        let mut perm = [0u8; 26];
        for x in 0..26 {
            perm[x] = cores[k + 3][cores[k][x] as usize];
        }
        out[k] = cycle_lengths(&perm);
    }
    out
}

/// Simulate double-enciphered indicators for `n` random message keys under
/// fixed day settings; returns the 6-letter indicators.
pub fn simulate_indicators(t: &Tables, day: &Settings, n: usize, seed: u64) -> Vec<[u8; 6]> {
    let mut rng = Rng::new(seed);
    let mut out = Vec::new();
    for _ in 0..n {
        let key = [
            rng.below(26) as u8,
            rng.below(26) as u8,
            rng.below(26) as u8,
        ];
        let text = [key[0], key[1], key[2], key[0], key[1], key[2]];
        let (ct, _) = encipher(t, day, &text);
        let mut ind = [0u8; 6];
        ind.copy_from_slice(&ct);
        out.push(ind);
    }
    out
}
