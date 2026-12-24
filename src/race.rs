//! Multiplayer attack races (v0.38.0): local hot-seat / pass-and-play
//! plus asynchronous challenge codes. There is NO server and no online
//! play: a challenge code (seed + difficulty + checksum) regenerates the
//! identical ciphertext and givens on any surface, so players race the
//! same intercept at different times and compare result codes (honour
//! system -- the checksum catches typos, it is not anti-cheat).
//!
//! Bot opponents run the lab's real attacks on the same ciphertext and
//! givens: hill-climbing (known order+rings scope, as in attacks.rs),
//! Bombe crib search (known order+rings at difficulties 1-2, full
//! unknown order+rings search at difficulty 3), and a seeded
//! simulated-annealing bot over plugboard (and start, and at
//! difficulty 3 order+rings too -- expected to fail there, measured).
//! Match percentages are referee numbers computed against the true
//! plaintext after the bot finishes; bots never see the truth.

use crate::analysis::quadgram_score;
use crate::attacks::{swap_partners, *};
use crate::machine::*;
use crate::{puzzle_generate, settings_to_fields};

pub struct Challenge {
    pub seed: u64,
    pub diff: u32,
    pub settings: Settings,
    pub plain: Vec<u8>,
    pub cipher: Vec<u8>,
    pub crib: Vec<u8>,
    pub givens: String,
    pub code: String,
}

fn fnv(parts: &[u64]) -> u32 {
    let mut h: u32 = 0x811c9dc5;
    for &p in parts {
        for i in 0..8 {
            h ^= ((p >> (8 * i)) & 0xff) as u32;
            h = h.wrapping_mul(0x01000193);
        }
    }
    h
}

/// Challenge code: RACE1-<seed hex>-<diff>-<checksum hex>.
/// Regenerates the identical race anywhere; checksum catches typos.
pub fn challenge_code(seed: u64, diff: u32) -> String {
    format!("RACE1-{:X}-{}-{:04X}", seed, diff, fnv(&[seed, diff as u64]) & 0xffff)
}

pub fn parse_challenge_code(code: &str) -> Option<(u64, u32)> {
    let upper = code.trim().to_ascii_uppercase();
    let parts: Vec<&str> = upper.split('-').collect();
    if parts.len() != 4 || parts[0] != "RACE1" {
        return None;
    }
    let seed = u64::from_str_radix(parts[1], 16).ok()?;
    let diff: u32 = parts[2].parse().ok()?;
    if !(1..=3).contains(&diff) {
        return None;
    }
    if challenge_code(seed, diff) != upper {
        return None;
    }
    Some((seed, diff))
}

/// Result code for async comparison: RACER1-<seed>-<diff>-<points>-
/// <secs>-<hints>-<checksum>. Honour system, labelled as such.
pub fn result_code(seed: u64, diff: u32, points: i64, secs: u64, hints: u32) -> String {
    format!(
        "RACER1-{:X}-{}-{}-{}-{}-{:04X}",
        seed,
        diff,
        points,
        secs,
        hints,
        fnv(&[seed, diff as u64, points as u64, secs, hints as u64]) & 0xffff
    )
}

pub fn parse_result_code(code: &str) -> Option<(u64, u32, i64, u64, u32)> {
    let upper = code.trim().to_ascii_uppercase();
    let parts: Vec<&str> = upper.split('-').collect();
    if parts.len() != 7 || parts[0] != "RACER1" {
        return None;
    }
    let seed = u64::from_str_radix(parts[1], 16).ok()?;
    let diff: u32 = parts[2].parse().ok()?;
    let points: i64 = parts[3].parse().ok()?;
    let secs: u64 = parts[4].parse().ok()?;
    let hints: u32 = parts[5].parse().ok()?;
    if result_code(seed, diff, points, secs, hints) != upper {
        return None;
    }
    Some((seed, diff, points, secs, hints))
}

/// Deterministic race scoring: 10 points per plaintext-match percent,
/// minus 2 points/second, minus 100 per hint, floored at 0. Match is
/// clamped to 0..=100 and time to >= 0 (a negative or non-finite time
/// from a caller earns no bonus; NaN counts as 0).
pub fn score_points(match_pct: f64, secs: f64, hints: u32) -> i64 {
    let pct = if match_pct.is_nan() { 0.0 } else { match_pct.clamp(0.0, 100.0) };
    let secs = clamp_secs(secs);
    let raw = 10.0 * pct - 2.0 * secs - 100.0 * hints as f64;
    if raw <= 0.0 {
        0
    } else {
        raw.round() as i64
    }
}

/// Elapsed seconds as scored: negative or NaN -> 0 (infinity stays and
/// floors the score at 0).
pub fn clamp_secs(secs: f64) -> f64 {
    if secs.is_nan() || secs < 0.0 {
        0.0
    } else {
        secs
    }
}

pub fn generate(t: &Tables, seed: u64, diff: u32) -> Challenge {
    let diff = diff.clamp(1, 3);
    let p = puzzle_generate(t, seed, diff);
    let crib = p.plain[..16].to_vec();
    let f = settings_to_fields(&p.settings);
    let givens = match diff {
        1 => format!(
            "Known: rotors {}, reflector B, rings {}, start {}. Crib (first 16 letters): {}. Unknown: plugboard pairs.",
            f[0].1,
            letters(&p.settings.rings),
            letters(&p.settings.pos),
            letters(&crib)
        ),
        2 => format!(
            "Known: rotors {}, reflector B, rings {} (captured key sheet). Crib (first 16 letters): {}. Unknown: start position, plugboard pairs.",
            f[0].1,
            letters(&p.settings.rings),
            letters(&crib)
        ),
        _ => format!(
            "Known: reflector B, rotors drawn from I-V, plus crib (first 16 letters): {}. Unknown: rotor order, rings, start, plugboard pairs.",
            letters(&crib)
        ),
    };
    Challenge {
        seed,
        diff,
        settings: p.settings,
        plain: p.plain,
        cipher: p.cipher,
        crib,
        givens,
        code: challenge_code(seed, diff),
    }
}

/// What a bot (or a player) is given: the known fields for the
/// difficulty, everything else at defaults (identity plugboard, rotors
/// I-II-III, rings and start AAA). Bots start from this, never from the
/// challenge's true settings.
pub fn givens_settings(ch: &Challenge) -> Settings {
    let mut known = Settings::default();
    if ch.diff <= 2 {
        known.rotors = ch.settings.rotors;
        known.rings = ch.settings.rings;
    }
    if ch.diff == 1 {
        known.pos = ch.settings.pos;
    }
    known
}

/// Race hints, in order: each reveals one item that is NOT already in
/// the givens (difficulty 3: rotor order, then rings, then start;
/// difficulty 2: start; then one plugboard pair per hint). When the
/// list is exhausted there are no more hints (and no charge).
pub fn hints(ch: &Challenge) -> Vec<String> {
    let f = settings_to_fields(&ch.settings);
    let mut v = Vec::new();
    if ch.diff >= 3 {
        v.push(format!("Rotor order is {}.", f[0].1));
        v.push(format!("Rings are {}.", letters(&ch.settings.rings)));
    }
    if ch.diff >= 2 {
        v.push(format!("Start position is {}.", letters(&ch.settings.pos)));
    }
    let pairs = plug_pairs(&ch.settings.plug);
    for (i, &(a, b)) in pairs.iter().enumerate() {
        v.push(format!(
            "Plugboard pair {} of {}: {}{}.",
            i + 1,
            pairs.len(),
            (b'A' + a) as char,
            (b'A' + b) as char
        ));
    }
    v
}

pub fn match_pct(plain: &[u8], truth: &[u8]) -> f64 {
    if truth.is_empty() {
        return 0.0;
    }
    let m = plain.iter().zip(truth.iter()).filter(|(a, b)| a == b).count();
    100.0 * m as f64 / truth.len() as f64
}

// ------------------------------------------------------------ anneal bot

pub struct AnnealResult {
    pub settings: Settings,
    pub plain: Vec<u8>,
    pub quad: f64,
    pub evals: usize,
}

/// One seeded simulated-annealing restart. Scope by difficulty:
/// 1 = plugboard only (core known), 2 = start + plugboard (order+rings
/// known), 3 = order + rings + start + plugboard (expected to fail).
/// `known` carries the givens; unknown fields of the initial guess are
/// randomised from the restart seed. Deterministic in (seed, diff,
/// restart).
pub fn anneal_restart(
    t: &Tables,
    ct: &[u8],
    known: &Settings,
    diff: u32,
    seed: u64,
    restart: usize,
    iters: usize,
) -> AnnealResult {
    let mut rng = Rng::new(
        seed.wrapping_mul(0x9E3779B97F4A7C15)
            ^ ((diff as u64) << 40)
            ^ (restart as u64).wrapping_mul(7919),
    );
    let mut guess = known.clone();
    if diff >= 3 {
        let orders = all_orders();
        guess.rotors = orders[rng.below(orders.len())];
        guess.rings = [rng.below(26) as u8, rng.below(26) as u8, rng.below(26) as u8];
    }
    if diff >= 2 {
        guess.pos = [rng.below(26) as u8, rng.below(26) as u8, rng.below(26) as u8];
    }
    let mut letters26: Vec<u8> = (0..26).collect();
    rng.shuffle(&mut letters26);
    let pairs: Vec<(u8, u8)> = (0..10)
        .map(|i| (letters26[2 * i], letters26[2 * i + 1]))
        .collect();
    guess.plug = plug_from_pairs(&pairs);
    let score_of = |s: &Settings| -> f64 {
        let (plain, _) = encipher(t, s, ct);
        quadgram_score(&plain)
    };
    let mut cur = score_of(&guess);
    let mut best = guess.clone();
    let mut best_score = cur;
    let mut evals = 1usize;
    for i in 0..iters {
        // Geometric cooling in quadgram-score units.
        let frac = i as f64 / iters.max(1) as f64;
        let temp = 0.25 * (0.002f64 / 0.25).powf(frac);
        let mut trial = guess.clone();
        let mv = rng.below(100);
        if mv < 70 {
            // Swap plugboard partners of two letters.
            let a = rng.below(26);
            let b = rng.below(26);
            if a == b || trial.plug[a] as usize == b {
                continue;
            }
            // Handles unplugged letters too; plain four-way assignment
            // would leave a plugboard that is no longer reciprocal.
            swap_partners(&mut trial.plug, a, b);
        } else if mv < 85 && diff >= 2 {
            let r = rng.below(3);
            trial.pos[r] = rng.below(26) as u8;
        } else if diff >= 3 {
            if mv < 93 {
                let r = rng.below(3);
                trial.rings[r] = rng.below(26) as u8;
            } else {
                let orders = all_orders();
                trial.rotors = orders[rng.below(orders.len())];
            }
        } else {
            continue;
        }
        let sc = score_of(&trial);
        evals += 1;
        let accept = sc >= cur || {
            let u = (rng.next() % 1_000_000) as f64 / 1_000_000.0;
            u < ((sc - cur) / temp).exp()
        };
        if accept {
            guess = trial;
            cur = sc;
            if sc > best_score {
                best_score = sc;
                best = guess.clone();
            }
        }
    }
    // Final plugboard climb polish on the best state (same finisher the
    // hill-climb bot uses; labelled in docs).
    debug_assert!((0..26).all(|i| best.plug[best.plug[i] as usize] as usize == i));
    let (plug, quad, plain) = plugboard_climb(t, ct, &best);
    best.plug = plug;
    AnnealResult {
        settings: best,
        plain,
        quad,
        evals,
    }
}

// ------------------------------------------------------------ bombe bot
// Stop transport strings let the browser chunk the search and hand the
// stops back to the core for the checking-machine finish. JS only
// transports; all scoring stays in Rust.

fn deduced_str(deduced: &[i8; 26]) -> String {
    deduced
        .iter()
        .map(|&v| if v < 0 { '-' } else { (b'A' + v as u8) as char })
        .collect()
}

fn parse_deduced(s: &str) -> [i8; 26] {
    let mut d = [-1i8; 26];
    for (i, c) in s.chars().take(26).enumerate() {
        if c.is_ascii_uppercase() {
            d[i] = (c as u8 - b'A') as i8;
        }
    }
    d
}

/// Known order+rings stop: POS:DEDUCED26
pub fn encode_known_stop(stop: &BombeStop) -> String {
    format!("{}:{}", letters(&stop.pos), deduced_str(&stop.deduced))
}

pub fn decode_known_stop(s: &str) -> Option<([u8; 3], [i8; 26])> {
    let (pos, ded) = s.split_once(':')?;
    let p = clean_text(pos);
    if p.len() != 3 {
        return None;
    }
    Some(([p[0], p[1], p[2]], parse_deduced(ded)))
}

/// Full-search stop: r0,r1,r2:OFFSETS:class:DEDUCED26
pub fn encode_full_stop(stop: &FullStop) -> String {
    format!(
        "{},{},{}:{}:{}:{}",
        stop.rotors[0],
        stop.rotors[1],
        stop.rotors[2],
        letters(&stop.offsets),
        stop.class_id,
        deduced_str(&stop.deduced)
    )
}

pub fn decode_full_stop(s: &str) -> Option<FullStop> {
    let parts: Vec<&str> = s.split(':').collect();
    if parts.len() != 4 {
        return None;
    }
    let r: Vec<usize> = parts[0].split(',').filter_map(|v| v.parse().ok()).collect();
    let off = clean_text(parts[1]);
    if r.len() != 3 || off.len() != 3 || r.iter().any(|&v| v >= 8) {
        return None;
    }
    let deduced = parse_deduced(parts[3]);
    Some(FullStop {
        rotors: [r[0], r[1], r[2]],
        offsets: [off[0], off[1], off[2]],
        class_id: parts[2].parse().ok()?,
        ring_pairs: 0,
        test_letter: 0,
        assumed_partner: 0,
        deduced_count: deduced.iter().filter(|&&v| v >= 0).count(),
        deduced,
        only_ring_pair: None,
        left_ring_rep: 0,
    })
}

pub struct BotFinish {
    pub settings: Settings,
    pub plain: Vec<u8>,
    pub quad: f64,
    pub expanded: usize,
}

/// Checking-machine finish for known order+rings Bombe stops:
/// complete plugboard from deduced pairs, climb, best quadgram wins.
pub fn bombe_finish_known(
    t: &Tables,
    ct: &[u8],
    known: &Settings,
    stops: &[([u8; 3], [i8; 26])],
) -> Option<BotFinish> {
    let mut best: Option<BotFinish> = None;
    for (pos, deduced) in stops {
        let mut plug = identity_plug();
        for i in 0..26 {
            if deduced[i] >= 0 {
                plug[i] = deduced[i] as u8;
            }
        }
        let s = Settings {
            rotors: known.rotors,
            reflector: known.reflector,
            rings: known.rings,
            pos: *pos,
            plug,
            ..Default::default()
        };
        let (plug, quad, plain) = plugboard_climb(t, ct, &s);
        let mut settings = s;
        settings.plug = plug;
        if best.as_ref().map(|b| quad > b.quad).unwrap_or(true) {
            best = Some(BotFinish {
                settings,
                plain,
                quad,
                expanded: stops.len(),
            });
        }
    }
    best
}

/// Checking-machine finish for full-search stops (existing triage).
pub fn bombe_finish_full(
    t: &Tables,
    ct: &[u8],
    crib_len: usize,
    stops: &[FullStop],
) -> Option<BotFinish> {
    if stops.is_empty() {
        return None;
    }
    let (results, expanded) = bombe_triage(t, ct, crib_len, 0, 0, stops, 12);
    results.into_iter().next().map(|r| BotFinish {
        settings: r.settings,
        plain: r.plain,
        quad: r.score,
        expanded,
    })
}
