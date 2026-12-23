//! Red (91-shiki Type A), Coral (JNA-20) and Jade (JN-157): the
//! rest of the Japanese colour family around Purple.
//!
//! What is documented (source class: the 1945 OP-20-G "Tentative
//! List of Enigma and Other Machine Usages", Alexander's JNA-20
//! paper, NSA/Cryptologic Quarterly histories, standard secondary
//! summaries):
//!
//! * RED (91-shiki oubun injiki, Angooki Taipu A, 1931, Foreign
//!   Ministry diplomatic) is NOT a stepping-switch machine. It is
//!   a single half-rotor with 60 output contacts (lcm of 6 and
//!   20): the six vowels AEIOUY encipher only among themselves,
//!   the twenty consonants only among themselves -- the fixed
//!   sixes Purple later made movable. A daily plugboard (kept
//!   within the two groups) connects keyboard to slip rings.
//!   Stepping is irregular: a 47-position break wheel, 11 of
//!   whose teeth could be disabled (4-6 removed in practice),
//!   makes the rotor advance one step per letter plus one extra
//!   step for each disabled tooth passed. Per 47-tooth cycle the
//!   rotor advances exactly 47 steps in 47-k letters (k disabled).
//! * CORAL (naval attaches, traffic JNA-20) does NOT split the
//!   alphabet: three banks of 26-circuit, 25-position telephone
//!   selectors in series, strictly metric (odometer) stepping,
//!   only three of the six motion orders used, plugboard sequence
//!   the same at both ends. OP-20-G: "stronger than the Purple
//!   cryptanalytically because there is no six-bank, but
//!   fortunately the usage is weak" (small setting list, long
//!   plug-sequence life).
//! * JADE (fleet operational, traffic JN-157, late 1942-44) also
//!   does not split: five banks of 25-circuit selectors, first
//!   three stepping with strictly metric motion (three of six
//!   orders), 4th/5th hand-set only. Circuits used doubly: 50
//!   kana, upper and lower case per circuit, case preserved.
//!   Plugboard on the cipher side only, sequences in effect for
//!   10-day periods. The historical "Rattler" aid determined a
//!   message setting from known sequence + six-letter crib.
//!
//! Modelled / reconstructed (labelled, never claimed historical):
//! all wirings are seeded random permutations (as with Purple);
//! which three motion orders Coral/Jade used is not stated in the
//! sources used, so the three cyclic orders are modelled; Red's
//! 11 removable break-wheel positions are seeded (their true
//! positions are not reproduced); Red plugboard output is the
//! input permutation reversed (Purple convention); Jade kana are
//! abstract symbols (25 circuits x upper/lower, displayed A-Y /
//! a-y) and Jade plaintext is a seeded synthetic Markov symbol
//! stream, NOT Japanese text -- it demonstrates case closure and
//! the crib setting search, nothing about real kana statistics.
//!
//! Attack scopes (stated): wiring known throughout (the analogue
//! position, as with Purple). Red/Coral: indicator (starts,
//! motion, Red pin pattern) known, plugboard unknown, recovered
//! ciphertext-only. Jade: plugboard sequence known, six-symbol
//! crib given, setting (starts+motion+hand-set banks) searched
//! exhaustively -- the Rattler scope.

use crate::analysis::ENGLISH_FREQ;
use crate::machine::Rng;
use crate::purple as pu;

pub const VARIANT_RED: usize = 0;
pub const VARIANT_CORAL: usize = 1;
pub const VARIANT_JADE: usize = 2;
pub const VARIANT_NAMES: [&str; 3] = ["Red (91-shiki Type A)", "Coral (JNA-20)", "Jade (JN-157)"];

/// The three cyclic motion orders [fast, middle, slow] as stage
/// indices -- modelled choice (see module docs).
pub const MOTIONS: [[usize; 3]; 3] = [[0, 1, 2], [1, 2, 0], [2, 0, 1]];

fn log10_fact(n: usize) -> f64 {
    (1..=n).map(|i| (i as f64).log10()).sum()
}
fn choose(n: usize, k: usize) -> u64 {
    let mut r: u128 = 1;
    for i in 0..k {
        r = r * (n - i) as u128 / (i + 1) as u128;
    }
    r as u64
}

// ================================================================ RED

pub const RED_SIXES: [u8; 6] = [0, 4, 8, 14, 20, 24]; // AEIOUY
pub const RED_TWENTIES: [u8; 20] = [
    1, 2, 3, 5, 6, 7, 9, 10, 11, 12, 13, 15, 16, 17, 18, 19, 21, 22, 23, 25,
]; // consonants
pub const BREAK_POSITIONS: usize = 47;
pub const REMOVABLE_TEETH: usize = 11;

#[derive(Clone, Debug)]
pub struct RedWiring {
    /// Half-rotor scrambles: wheel[position] = group index.
    pub six_wheel: [u8; 6],
    pub twenty_wheel: [u8; 20],
    /// The 11 break-wheel positions whose teeth can be disabled
    /// (seeded reconstruction of their placement).
    pub removable: [u8; REMOVABLE_TEETH],
}

#[derive(Clone, Debug)]
pub struct RedKey {
    /// Plugboard order within each group (letters wired to group
    /// inputs 0..6 / 0..20; output reverses, Purple convention).
    pub six_plug: [u8; 6],
    pub twenty_plug: [u8; 20],
    /// Disabled break-wheel teeth (subset of removable, 4..=6).
    pub disabled: Vec<u8>,
    pub rotor_start: u8, // 0..60
    pub break_start: u8, // 0..47
}

pub fn red_generate_wiring(seed: u64) -> RedWiring {
    let mut rng = Rng::new(seed ^ 0x5245_4400_0000_0001);
    let mut six_wheel = [0u8; 6];
    let mut v: Vec<u8> = (0..6).collect();
    rng.shuffle(&mut v);
    six_wheel.copy_from_slice(&v);
    let mut twenty_wheel = [0u8; 20];
    let mut v: Vec<u8> = (0..20).collect();
    rng.shuffle(&mut v);
    twenty_wheel.copy_from_slice(&v);
    let mut teeth: Vec<u8> = (0..BREAK_POSITIONS as u8).collect();
    rng.shuffle(&mut teeth);
    let mut removable = [0u8; REMOVABLE_TEETH];
    removable.copy_from_slice(&teeth[..REMOVABLE_TEETH]);
    removable.sort_unstable();
    RedWiring {
        six_wheel,
        twenty_wheel,
        removable,
    }
}

pub fn red_generate_key(seed: u64, wiring: &RedWiring) -> RedKey {
    let mut rng = Rng::new(seed ^ 0x5245_4400_0000_0002);
    let mut six_plug = RED_SIXES;
    rng.shuffle(&mut six_plug);
    let mut twenty_plug = RED_TWENTIES;
    rng.shuffle(&mut twenty_plug);
    let k = 4 + rng.below(3); // 4..=6 disabled, as in practice
    let mut rem = wiring.removable.to_vec();
    rng.shuffle(&mut rem);
    let mut disabled: Vec<u8> = rem[..k].to_vec();
    disabled.sort_unstable();
    RedKey {
        six_plug,
        twenty_plug,
        disabled,
        rotor_start: rng.below(60) as u8,
        break_start: rng.below(BREAK_POSITIONS) as u8,
    }
}

/// Rotor positions (0..60) before each of `n` characters, and the
/// step taken after each. Each letter consumes break-wheel teeth
/// until an enabled tooth: rotor advances once per tooth consumed.
pub fn red_rotor_sequence(key: &RedKey, n: usize) -> (Vec<u8>, Vec<u8>) {
    let mut rotor = key.rotor_start as usize;
    let mut brk = key.break_start as usize;
    let mut positions = Vec::with_capacity(n);
    let mut steps = Vec::with_capacity(n);
    for _ in 0..n {
        positions.push(rotor as u8);
        let mut step = 0usize;
        loop {
            step += 1;
            rotor = (rotor + 1) % 60;
            let tooth = brk;
            brk = (brk + 1) % BREAK_POSITIONS;
            if !key.disabled.contains(&(tooth as u8)) {
                break;
            }
        }
        steps.push(step as u8);
    }
    (positions, steps)
}

/// Letters per break-wheel cycle and full state period. The rotor
/// advances 47 steps per cycle; 47 is coprime to 60, so the state
/// repeats after 60 cycles = 60*(47-k) letters.
pub fn red_period(disabled: usize) -> usize {
    60 * (BREAK_POSITIONS - disabled)
}

fn wheel_pos(wheel: &[u8], idx: u8) -> usize {
    wheel.iter().position(|&w| w == idx).unwrap()
}

pub struct RedTrace {
    pub rotor: Vec<u8>,
    pub step: Vec<u8>,
    pub is_six: Vec<bool>,
}

pub fn red_encipher(wiring: &RedWiring, key: &RedKey, plain: &[u8]) -> (Vec<u8>, RedTrace) {
    let (positions, steps) = red_rotor_sequence(key, plain.len());
    let mut out = Vec::with_capacity(plain.len());
    let mut is_six = Vec::with_capacity(plain.len());
    for (i, &p) in plain.iter().enumerate() {
        let rotor = positions[i] as usize;
        if let Some(x) = key.six_plug.iter().position(|&l| l == p) {
            is_six.push(true);
            let y = wiring.six_wheel[(wheel_pos(&wiring.six_wheel, x as u8) + rotor) % 6];
            out.push(key.six_plug[y as usize]);
        } else {
            is_six.push(false);
            let x = key.twenty_plug.iter().position(|&l| l == p).unwrap();
            let y = wiring.twenty_wheel
                [(wheel_pos(&wiring.twenty_wheel, x as u8) + rotor) % 20];
            out.push(key.twenty_plug[y as usize]);
        }
    }
    (
        out,
        RedTrace {
            rotor: positions,
            step: steps,
            is_six,
        },
    )
}

pub fn red_decipher(wiring: &RedWiring, key: &RedKey, cipher: &[u8]) -> Vec<u8> {
    let (positions, _) = red_rotor_sequence(key, cipher.len());
    cipher
        .iter()
        .enumerate()
        .map(|(i, &c)| {
            let rotor = positions[i] as usize;
            if let Some(y) = key.six_plug.iter().position(|&l| l == c) {
                let x = wiring.six_wheel
                    [(wheel_pos(&wiring.six_wheel, y as u8) + 6 - rotor % 6) % 6];
                key.six_plug[x as usize]
            } else {
                let y = key.twenty_plug.iter().position(|&l| l == c).unwrap();
                let x = wiring.twenty_wheel
                    [(wheel_pos(&wiring.twenty_wheel, y as u8) + 20 - rotor % 20) % 20];
                key.twenty_plug[x as usize]
            }
        })
        .collect()
}

pub struct RedDemo {
    pub wiring: RedWiring,
    pub key: RedKey,
    pub plain: Vec<u8>,
    pub cipher: Vec<u8>,
    pub trace: RedTrace,
}

pub fn red_demo(seed: u64, len: usize) -> RedDemo {
    let wiring = red_generate_wiring(seed);
    let key = red_generate_key(seed, &wiring);
    let plain = pu::plain_letters(len, crate::machine::seed_offset(seed, 37, 0, 997));
    let (cipher, trace) = red_encipher(&wiring, &key, &plain);
    RedDemo {
        wiring,
        key,
        plain,
        cipher,
        trace,
    }
}

/// Sixes order by exhaustive 720 with unigram scoring, given the
/// rotor sequence (indicator known). No identification stage:
/// the set is AEIOUY, known a priori.
fn red_solve_sixes(cipher: &[u8], rotor: &[u8], wiring: &RedWiring) -> ([u8; 6], Vec<u8>) {
    let log_freq: [f64; 26] = ENGLISH_FREQ.map(|f| (f / 100.0).ln());
    // counts[rotor mod 6][cipher letter]
    let mut cnt = [[0u32; 26]; 6];
    for (i, &c) in cipher.iter().enumerate() {
        if RED_SIXES.contains(&c) {
            cnt[rotor[i] as usize % 6][c as usize] += 1;
        }
    }
    let mut orders: Vec<[u8; 6]> = Vec::with_capacity(720);
    fn permute(v: &mut [u8; 6], k: usize, out: &mut Vec<[u8; 6]>) {
        if k == 6 {
            out.push(*v);
            return;
        }
        for i in k..6 {
            v.swap(k, i);
            permute(v, k + 1, out);
            v.swap(k, i);
        }
    }
    let mut base = RED_SIXES;
    permute(&mut base, 0, &mut orders);
    let mut best: Option<(f64, [u8; 6])> = None;
    for order in &orders {
        let mut pos_in = [0u8; 26];
        for (i, &l) in order.iter().enumerate() {
            pos_in[l as usize] = i as u8;
        }
        let mut score = 0f64;
        for r in 0..6 {
            for &c in RED_SIXES.iter() {
                let n = cnt[r][c as usize];
                if n == 0 {
                    continue;
                }
                let y = pos_in[c as usize];
                let x = wiring.six_wheel[(wheel_pos(&wiring.six_wheel, y) + 6 - r) % 6];
                score += n as f64 * log_freq[order[x as usize] as usize];
            }
        }
        if best.map(|(bs, _)| score > bs).unwrap_or(true) {
            best = Some((score, *order));
        }
    }
    let order = best.unwrap().1;
    let mut pos_in = [0u8; 26];
    for (i, &l) in order.iter().enumerate() {
        pos_in[l as usize] = i as u8;
    }
    let plain_sixes: Vec<u8> = cipher
        .iter()
        .enumerate()
        .map(|(i, &c)| {
            if RED_SIXES.contains(&c) {
                let y = pos_in[c as usize];
                let x = wiring.six_wheel
                    [(wheel_pos(&wiring.six_wheel, y) + 6 - rotor[i] as usize % 6) % 6];
                order[x as usize]
            } else {
                255
            }
        })
        .collect();
    (order, plain_sixes)
}

pub struct RedAttack {
    pub six_plug: [u8; 6],
    pub twenty_plug: [u8; 20],
    pub plain: Vec<u8>,
    pub score: f64,
}

/// Ciphertext-only plugboard recovery, wiring + indicator (starts
/// and pin pattern) known. Sixes exhaustive, twenties annealed --
/// the Purple pipeline with stage 1 deleted, because the sixes
/// set was never secret.
pub fn red_attack(
    cipher: &[u8],
    wiring: &RedWiring,
    key: &RedKey,
    seed: u64,
    restart: usize,
    iters: usize,
) -> RedAttack {
    let (rotor, _) = red_rotor_sequence(key, cipher.len());
    let (six_plug, plain_sixes) = red_solve_sixes(cipher, &rotor, wiring);
    let decrypt = |q: &[u8; 20]| -> Vec<u8> {
        let mut pos_in = [0u8; 26];
        for (i, &l) in q.iter().enumerate() {
            pos_in[l as usize] = i as u8;
        }
        cipher
            .iter()
            .enumerate()
            .map(|(i, &c)| {
                if plain_sixes[i] != 255 {
                    plain_sixes[i]
                } else {
                    let y = pos_in[c as usize];
                    let x = wiring.twenty_wheel[(wheel_pos(&wiring.twenty_wheel, y) + 20
                        - rotor[i] as usize % 20)
                        % 20];
                    q[x as usize]
                }
            })
            .collect()
    };
    let mut rng = Rng::new(seed ^ 0x5245_4400_0010 ^ (restart as u64).wrapping_mul(0x9E37_79B9));
    let mut q = RED_TWENTIES;
    rng.shuffle(&mut q);
    let mut cur_plain = decrypt(&q);
    let mut cur = pu::english_score(&cur_plain);
    let mut best = (cur, q, cur_plain.clone());
    for it in 0..iters {
        let temp = 0.012 * (1.0 - it as f64 / iters.max(1) as f64) + 0.0002;
        let a = rng.below(20);
        let mut b = rng.below(19);
        if b >= a {
            b += 1;
        }
        q.swap(a, b);
        let plain = decrypt(&q);
        let sc = pu::english_score(&plain);
        if sc >= cur || (rng.next() as f64 / u64::MAX as f64) < ((sc - cur) / temp).exp() {
            cur = sc;
            cur_plain = plain;
            if sc > best.0 {
                best = (sc, q, cur_plain.clone());
            }
        } else {
            q.swap(a, b);
        }
    }
    RedAttack {
        six_plug,
        twenty_plug: best.1,
        plain: best.2,
        score: best.0,
    }
}

pub struct RedAttackDemo {
    pub demo: RedDemo,
    pub result: RedAttack,
    pub match_pct: f64,
    /// Found plugboard literally equal to the true one.
    pub plug_exact: bool,
    /// Found plugboard equivalent to the true one (see
    /// [`red_plug_shift`]): the strongest claim ciphertext supports.
    pub plug_equivalent: bool,
}

/// A Red half-rotor moves a plug index along the cycle given by its
/// wheel order, by the rotor position. Relabelling a plugboard group
/// by any shift S_k of that cycle (plug'[i] = plug[S_k(i)]) commutes
/// with every rotor position, so the two plugboards encipher
/// identically: ciphertext fixes each group only up to such a shift
/// (6 sixes orders, 20 twenties orders per class). Returns the shift
/// k with found = truth after S_k, if there is one.
pub fn red_plug_shift(wheel: &[u8], found: &[u8], truth: &[u8]) -> Option<usize> {
    let n = wheel.len();
    (0..n).find(|&k| {
        (0..n).all(|i| found[i] == truth[wheel[(wheel_pos(wheel, i as u8) + k) % n] as usize])
    })
}

pub fn red_plug_equivalent(wiring: &RedWiring, found: &RedAttack, truth: &RedKey) -> bool {
    red_plug_shift(&wiring.six_wheel, &found.six_plug, &truth.six_plug).is_some()
        && red_plug_shift(&wiring.twenty_wheel, &found.twenty_plug, &truth.twenty_plug).is_some()
}

pub fn red_attack_demo(seed: u64, len: usize, restarts: usize, iters: usize) -> RedAttackDemo {
    let d = red_demo(seed, len);
    let mut best: Option<RedAttack> = None;
    for r in 0..restarts.max(1) {
        let res = red_attack(&d.cipher, &d.wiring, &d.key, seed, r, iters);
        if best.as_ref().map(|b| res.score > b.score).unwrap_or(true) {
            best = Some(res);
        }
    }
    let result = best.unwrap();
    let matches = result
        .plain
        .iter()
        .zip(d.plain.iter())
        .filter(|(a, b)| a == b)
        .count();
    RedAttackDemo {
        plug_exact: result.six_plug == d.key.six_plug
            && result.twenty_plug == d.key.twenty_plug,
        plug_equivalent: red_plug_equivalent(&d.wiring, &result, &d.key),
        match_pct: 100.0 * matches as f64 / len.max(1) as f64,
        demo: d,
        result,
    }
}

pub struct RedTrialRow {
    pub len: usize,
    pub trials: usize,
    pub attack_exact: usize,
    pub mean_match_pct: f64,
}

/// Seeded trials on the SAME seed schedule as purple::trials
/// (s = seed + 7919*t + len), one 12,000-iteration anneal each --
/// Purple's attack additionally screens six stage-1 candidates,
/// so Red is also cheaper per trial.
pub fn red_trials(seed: u64, lens: &[usize], trials: usize) -> Vec<RedTrialRow> {
    lens.iter()
        .map(|&len| {
            let mut exact = 0;
            let mut sum = 0f64;
            for t in 0..trials {
                let s = seed.wrapping_add(7919 * t as u64 + len as u64);
                let a = red_attack_demo(s, len, 1, 12_000);
                if a.match_pct > 99.0 {
                    exact += 1;
                }
                sum += a.match_pct;
            }
            RedTrialRow {
                len,
                trials,
                attack_exact: exact,
                mean_match_pct: sum / trials.max(1) as f64,
            }
        })
        .collect()
}

/// Controlled isolation of the fixed-sixes effect: the Purple
/// machine itself, but with the sixes set fixed to AEIOUY (plug
/// restricted to within-group orders, as in Red) and the attacker
/// told the set. Same seed schedule and one 12,000-iteration
/// anneal as `red_trials`. Comparing this row with normal Purple
/// trials isolates what moving the sixes set bought, without the
/// confound that Red's half-rotor is also a far weaker cipher
/// element than Purple's three twenties switches.
pub fn purple_fixed_sixes_trials(seed: u64, lens: &[usize], trials: usize) -> Vec<RedTrialRow> {
    lens.iter()
        .map(|&len| {
            let mut exact = 0;
            let mut sum = 0f64;
            for t in 0..trials {
                let s = seed.wrapping_add(7919 * t as u64 + len as u64);
                let wiring = pu::generate_wiring(s);
                let mut key = pu::generate_key(s);
                let mut rng = Rng::new(s ^ 0x4649_5845_4400_0001);
                let mut six = RED_SIXES;
                rng.shuffle(&mut six);
                let mut twenty = RED_TWENTIES;
                rng.shuffle(&mut twenty);
                key.plug[..6].copy_from_slice(&six);
                key.plug[6..].copy_from_slice(&twenty);
                let plain = pu::plain_letters(len, crate::machine::seed_offset(s, 37, 0, 997));
                let (cipher, _) = pu::encipher(&wiring, &key, &plain);
                let res = pu::attack_restart_set(
                    &cipher,
                    &wiring,
                    s,
                    0,
                    12_000,
                    Some((key.starts, key.motion)),
                    Some((RED_SIXES.to_vec(), 0.0)),
                );
                let matches = res
                    .plain
                    .iter()
                    .zip(plain.iter())
                    .filter(|(a, b)| a == b)
                    .count();
                let pct = 100.0 * matches as f64 / len.max(1) as f64;
                if pct > 99.0 {
                    exact += 1;
                }
                sum += pct;
            }
            RedTrialRow {
                len,
                trials,
                attack_exact: exact,
                mean_match_pct: sum / trials.max(1) as f64,
            }
        })
        .collect()
}

/// Negative control: run the Red pipeline (sixes assumed AEIOUY,
/// Red stepping from the same seed) on Purple ciphertext. The
/// wrong sixes assumption must strand it.
pub fn red_pipeline_on_purple(seed: u64, len: usize) -> f64 {
    let p = pu::demo(seed, len);
    let wiring = red_generate_wiring(seed);
    let key = red_generate_key(seed, &wiring);
    let res = red_attack(&p.cipher, &wiring, &key, seed, 0, 12_000);
    let matches = res
        .plain
        .iter()
        .zip(p.plain.iter())
        .filter(|(a, b)| a == b)
        .count();
    100.0 * matches as f64 / len.max(1) as f64
}

// ==================================================== metric bank engine
// Coral (3 banks x 26 circuits) and Jade (5 banks x 25 circuits,
// first three stepping). One engine, parameterised.

pub struct BankWiring {
    /// banks[bank][position][input circuit] = output circuit
    pub banks: Vec<Vec<Vec<u8>>>,
    pub circuits: usize,
}

pub fn bank_generate_wiring(seed: u64, banks: usize, circuits: usize, tag: u64) -> BankWiring {
    let mut rng = Rng::new(seed ^ tag);
    let banks = (0..banks)
        .map(|_| {
            (0..25)
                .map(|_| {
                    let mut v: Vec<u8> = (0..circuits as u8).collect();
                    rng.shuffle(&mut v);
                    v
                })
                .collect()
        })
        .collect();
    BankWiring { banks, circuits }
}

/// Bank positions before character `i` under strictly metric
/// (odometer) stepping: fast advances every character, middle on
/// fast wrap, slow on middle wrap. `starts` are per stage
/// (bank order); banks beyond the first three are hand-set and
/// keep their start position.
pub fn metric_positions(starts: &[u8], motion: [usize; 3], i: usize) -> Vec<u8> {
    let (f, m, s) = (motion[0], motion[1], motion[2]);
    let fast_total = starts[f] as usize + i;
    let mid_total = starts[m] as usize + fast_total / 25;
    let slow_total = starts[s] as usize + mid_total / 25;
    let mut pos: Vec<u8> = starts.to_vec();
    pos[f] = (fast_total % 25) as u8;
    pos[m] = (mid_total % 25) as u8;
    pos[s] = (slow_total % 25) as u8;
    pos
}

/// Advance counts by role [fast, middle, slow] over one period.
pub fn metric_counts() -> [usize; 3] {
    [15_625, 625, 25]
}

fn bank_forward(wiring: &BankWiring, pos: &[u8], mut x: u8) -> u8 {
    for (i, bank) in wiring.banks.iter().enumerate() {
        x = bank[pos[i] as usize][x as usize];
    }
    x
}

fn bank_inverse(wiring: &BankWiring, pos: &[u8], mut x: u8) -> u8 {
    for bank in (0..wiring.banks.len()).rev() {
        let row = &wiring.banks[bank][pos[bank] as usize];
        x = row.iter().position(|&y| y == x).unwrap() as u8;
    }
    x
}

// ================================================================ CORAL

#[derive(Clone, Debug)]
pub struct CoralKey {
    /// Plugboard sequence, same at both ends (output reverses).
    pub plug: [u8; 26],
    pub starts: [u8; 3],
    pub motion: [usize; 3],
}

pub fn coral_generate_key(seed: u64) -> CoralKey {
    let mut rng = Rng::new(seed ^ 0x434F_5241_4C00_0002);
    let mut plug = [0u8; 26];
    let mut v: Vec<u8> = (0..26).collect();
    rng.shuffle(&mut v);
    plug.copy_from_slice(&v);
    CoralKey {
        plug,
        starts: [
            rng.below(25) as u8,
            rng.below(25) as u8,
            rng.below(25) as u8,
        ],
        motion: MOTIONS[rng.below(3)],
    }
}

pub struct CoralDemo {
    pub wiring: BankWiring,
    pub key: CoralKey,
    pub plain: Vec<u8>,
    pub cipher: Vec<u8>,
    pub positions: Vec<[u8; 3]>,
}

pub fn coral_encipher(wiring: &BankWiring, key: &CoralKey, plain: &[u8]) -> Vec<u8> {
    let mut pos_in = [0u8; 26];
    for (i, &l) in key.plug.iter().enumerate() {
        pos_in[l as usize] = i as u8;
    }
    plain
        .iter()
        .enumerate()
        .map(|(i, &p)| {
            let pos = metric_positions(&key.starts, key.motion, i);
            key.plug[bank_forward(wiring, &pos, pos_in[p as usize]) as usize]
        })
        .collect()
}

pub fn coral_decipher(wiring: &BankWiring, key: &CoralKey, cipher: &[u8]) -> Vec<u8> {
    let mut pos_in = [0u8; 26];
    for (i, &l) in key.plug.iter().enumerate() {
        pos_in[l as usize] = i as u8;
    }
    cipher
        .iter()
        .enumerate()
        .map(|(i, &c)| {
            let pos = metric_positions(&key.starts, key.motion, i);
            key.plug[bank_inverse(wiring, &pos, pos_in[c as usize]) as usize]
        })
        .collect()
}

pub fn coral_demo(seed: u64, len: usize) -> CoralDemo {
    let wiring = bank_generate_wiring(seed, 3, 26, 0x434F_5241_4C00_0001);
    let key = coral_generate_key(seed);
    let plain = pu::plain_letters(len, crate::machine::seed_offset(seed, 37, 0, 997));
    let cipher = coral_encipher(&wiring, &key, &plain);
    let positions = (0..len.min(160))
        .map(|i| {
            let p = metric_positions(&key.starts, key.motion, i);
            [p[0], p[1], p[2]]
        })
        .collect();
    CoralDemo {
        wiring,
        key,
        plain,
        cipher,
        positions,
    }
}

pub struct CoralAttack {
    pub plug: [u8; 26],
    pub plain: Vec<u8>,
    pub score: f64,
}

/// Ciphertext-only plugboard annealing, wiring + setting (starts,
/// motion) known. No sixes stage exists to give a foothold: the
/// whole 26-letter sequence is annealed at once, which is the
/// OP-20-G point -- Coral is stronger than Purple for exactly
/// this reason, and needs more text.
pub fn coral_attack(
    cipher: &[u8],
    wiring: &BankWiring,
    key: &CoralKey,
    seed: u64,
    restart: usize,
    iters: usize,
) -> CoralAttack {
    // Precompute inverse combined permutation per character.
    let inv_combined: Vec<[u8; 26]> = (0..cipher.len())
        .map(|i| {
            let pos = metric_positions(&key.starts, key.motion, i);
            let mut row = [0u8; 26];
            for x in 0..26u8 {
                row[x as usize] = bank_inverse(wiring, &pos, x);
            }
            row
        })
        .collect();
    let decrypt = |q: &[u8; 26]| -> Vec<u8> {
        let mut pos_in = [0u8; 26];
        for (i, &l) in q.iter().enumerate() {
            pos_in[l as usize] = i as u8;
        }
        cipher
            .iter()
            .enumerate()
            .map(|(i, &c)| q[inv_combined[i][pos_in[c as usize] as usize] as usize])
            .collect()
    };
    let mut rng = Rng::new(seed ^ 0x434F_5241_4C00_0010 ^ (restart as u64).wrapping_mul(0x9E37_79B9));
    let mut q = [0u8; 26];
    let mut v: Vec<u8> = (0..26).collect();
    rng.shuffle(&mut v);
    q.copy_from_slice(&v);
    let mut cur_plain = decrypt(&q);
    let mut cur = pu::english_score(&cur_plain);
    let mut best = (cur, q, cur_plain.clone());
    for it in 0..iters {
        let temp = 0.012 * (1.0 - it as f64 / iters.max(1) as f64) + 0.0002;
        let a = rng.below(26);
        let mut b = rng.below(25);
        if b >= a {
            b += 1;
        }
        q.swap(a, b);
        let plain = decrypt(&q);
        let sc = pu::english_score(&plain);
        if sc >= cur || (rng.next() as f64 / u64::MAX as f64) < ((sc - cur) / temp).exp() {
            cur = sc;
            cur_plain = plain;
            if sc > best.0 {
                best = (sc, q, cur_plain.clone());
            }
        } else {
            q.swap(a, b);
        }
    }
    CoralAttack {
        plug: best.1,
        plain: best.2,
        score: best.0,
    }
}

pub struct CoralAttackDemo {
    pub demo: CoralDemo,
    pub result: CoralAttack,
    pub match_pct: f64,
    pub plug_exact: bool,
}

pub fn coral_attack_demo(
    seed: u64,
    len: usize,
    restarts: usize,
    iters: usize,
) -> CoralAttackDemo {
    let d = coral_demo(seed, len);
    let mut best: Option<CoralAttack> = None;
    for r in 0..restarts.max(1) {
        let res = coral_attack(&d.cipher, &d.wiring, &d.key, seed, r, iters);
        if best.as_ref().map(|b| res.score > b.score).unwrap_or(true) {
            best = Some(res);
        }
    }
    let result = best.unwrap();
    let matches = result
        .plain
        .iter()
        .zip(d.plain.iter())
        .filter(|(a, b)| a == b)
        .count();
    CoralAttackDemo {
        plug_exact: result.plug == d.key.plug,
        match_pct: 100.0 * matches as f64 / len.max(1) as f64,
        demo: d,
        result,
    }
}

/// Setting search with plugboard sequence known: exhaustive
/// starts x motion (25^3 x 3 = 46,875), trigram-scored prefix.
/// The historical counterpart is the I.C. machinery OP-20-G
/// mentions for finding settings when the sequence is known.
pub fn coral_setting_search(d: &CoralDemo, prefix: usize) -> ([u8; 3], [usize; 3], f64, usize) {
    let n = prefix.min(d.cipher.len());
    let mut best: Option<(f64, [u8; 3], [usize; 3])> = None;
    let mut tried = 0usize;
    for motion in MOTIONS {
        for s0 in 0..25u8 {
            for s1 in 0..25u8 {
                for s2 in 0..25u8 {
                    let key = CoralKey {
                        plug: d.key.plug,
                        starts: [s0, s1, s2],
                        motion,
                    };
                    let plain = coral_decipher(&d.wiring, &key, &d.cipher[..n]);
                    let sc = pu::english_score(&plain);
                    tried += 1;
                    if best.map(|(bs, _, _)| sc > bs).unwrap_or(true) {
                        best = Some((sc, [s0, s1, s2], motion));
                    }
                }
            }
        }
    }
    let (sc, starts, motion) = best.unwrap();
    (starts, motion, sc, tried)
}

// ================================================================ JADE
// Symbols 0..50: symbol = case*25 + circuit, case 0 = lower,
// 1 = upper. Displayed a-y / A-Y (abstract kana stand-ins).

#[derive(Clone, Debug)]
pub struct JadeKey {
    /// Plugboard sequence on the cipher side only (25 circuits).
    pub plug: [u8; 25],
    /// Starts for banks 1-3 (stepping) and hand-set banks 4-5.
    pub starts: [u8; 5],
    pub motion: [usize; 3],
}

pub fn jade_generate_key(seed: u64) -> JadeKey {
    let mut rng = Rng::new(seed ^ 0x4A41_4445_0000_0002);
    let mut plug = [0u8; 25];
    let mut v: Vec<u8> = (0..25).collect();
    rng.shuffle(&mut v);
    plug.copy_from_slice(&v);
    JadeKey {
        plug,
        starts: [
            rng.below(25) as u8,
            rng.below(25) as u8,
            rng.below(25) as u8,
            rng.below(25) as u8,
            rng.below(25) as u8,
        ],
        motion: MOTIONS[rng.below(3)],
    }
}

/// Seeded synthetic kana-like symbol stream (lab model, NOT
/// Japanese): Zipf-ish symbol frequencies with preferred
/// successors, so the stream has frequency and bigram structure
/// of the kind a real syllabary produces, without claiming any
/// actual kana statistics.
pub fn jade_plain_symbols(seed: u64, n: usize) -> Vec<u8> {
    let mut rng = Rng::new(seed ^ 0x4A41_4445_0000_0003);
    // Preferred successors: 3 per symbol, seeded.
    let mut succ = [[0u8; 3]; 50];
    for row in succ.iter_mut() {
        for s in row.iter_mut() {
            *s = rng.below(50) as u8;
        }
    }
    // Zipf weights over a seeded symbol ranking.
    let mut rank: Vec<u8> = (0..50).collect();
    rng.shuffle(&mut rank);
    let mut weight = [0f64; 50];
    for (r, &sym) in rank.iter().enumerate() {
        weight[sym as usize] = 1.0 / (r as f64 + 2.0);
    }
    let total: f64 = weight.iter().sum();
    let draw = |rng: &mut Rng| -> u8 {
        let mut x = (rng.next() as f64 / u64::MAX as f64) * total;
        for (sym, &w) in weight.iter().enumerate() {
            x -= w;
            if x <= 0.0 {
                return sym as u8;
            }
        }
        49
    };
    let mut out = Vec::with_capacity(n);
    let mut cur = draw(&mut rng);
    for _ in 0..n {
        out.push(cur);
        cur = if rng.below(100) < 55 {
            succ[cur as usize][rng.below(3)]
        } else {
            draw(&mut rng)
        };
    }
    out
}

pub fn jade_symbol_char(sym: u8) -> char {
    if sym < 25 {
        (b'a' + sym) as char
    } else {
        (b'A' + sym - 25) as char
    }
}

pub fn jade_display(symbols: &[u8]) -> String {
    symbols.iter().map(|&s| jade_symbol_char(s)).collect()
}

pub fn jade_encipher(wiring: &BankWiring, key: &JadeKey, plain: &[u8]) -> Vec<u8> {
    plain
        .iter()
        .enumerate()
        .map(|(i, &p)| {
            let pos = metric_positions(&key.starts, key.motion, i);
            let circuit = bank_forward(wiring, &pos, p % 25);
            (p / 25) * 25 + key.plug[circuit as usize]
        })
        .collect()
}

pub fn jade_decipher(wiring: &BankWiring, key: &JadeKey, cipher: &[u8]) -> Vec<u8> {
    let mut inv_plug = [0u8; 25];
    for (i, &l) in key.plug.iter().enumerate() {
        inv_plug[l as usize] = i as u8;
    }
    cipher
        .iter()
        .enumerate()
        .map(|(i, &c)| {
            let pos = metric_positions(&key.starts, key.motion, i);
            let circuit = bank_inverse(wiring, &pos, inv_plug[(c % 25) as usize]);
            (c / 25) * 25 + circuit
        })
        .collect()
}

pub struct JadeDemo {
    pub wiring: BankWiring,
    pub key: JadeKey,
    pub plain: Vec<u8>,
    pub cipher: Vec<u8>,
    pub positions: Vec<[u8; 5]>,
}

pub fn jade_demo(seed: u64, len: usize) -> JadeDemo {
    let wiring = bank_generate_wiring(seed, 5, 25, 0x4A41_4445_0000_0001);
    let key = jade_generate_key(seed);
    let plain = jade_plain_symbols(seed, len);
    let cipher = jade_encipher(&wiring, &key, &plain);
    let positions = (0..len.min(160))
        .map(|i| {
            let p = metric_positions(&key.starts, key.motion, i);
            [p[0], p[1], p[2], p[3], p[4]]
        })
        .collect();
    JadeDemo {
        wiring,
        key,
        plain,
        cipher,
        positions,
    }
}

pub struct JadeCribResult {
    pub starts: [u8; 5],
    pub motion: [usize; 3],
    pub stops: usize,
    pub candidates: usize,
    pub exact: bool,
}

/// Rattler scope: plugboard sequence known, six-symbol crib at
/// the message head, exhaustive setting search over motion (3) x
/// stepping starts (25^3) x hand-set banks (25^2) = 29,296,875
/// candidates, early-exit on first crib mismatch.
pub fn jade_crib_search(d: &JadeDemo, crib_len: usize) -> JadeCribResult {
    jade_crib_search_motions(d, crib_len, &MOTIONS)
}

/// Crib search restricted to the given motion orders (browser
/// chunking: one motion per chunk).
pub fn jade_crib_search_motions(
    d: &JadeDemo,
    crib_len: usize,
    motions: &[[usize; 3]],
) -> JadeCribResult {
    let crib = &d.plain[..crib_len.min(d.plain.len())];
    let target = &d.cipher[..crib.len()];
    let mut stops = 0usize;
    let mut found: Option<([u8; 5], [usize; 3])> = None;
    let mut candidates = 0usize;
    for &motion in motions {
        for h3 in 0..25u8 {
            for h4 in 0..25u8 {
                for s0 in 0..25u8 {
                    for s1 in 0..25u8 {
                        for s2 in 0..25u8 {
                            candidates += 1;
                            let starts = [s0, s1, s2, h3, h4];
                            let mut ok = true;
                            for (i, &p) in crib.iter().enumerate() {
                                let pos = metric_positions(&starts, motion, i);
                                let circuit = bank_forward(&d.wiring, &pos, p % 25);
                                let c = (p / 25) * 25 + d.key.plug[circuit as usize];
                                if c != target[i] {
                                    ok = false;
                                    break;
                                }
                            }
                            if ok {
                                stops += 1;
                                if found.is_none() {
                                    found = Some((starts, motion));
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    let (starts, motion) = found.unwrap_or(([0; 5], MOTIONS[0]));
    JadeCribResult {
        exact: starts == d.key.starts && motion == d.key.motion,
        starts,
        motion,
        stops,
        candidates,
    }
}

// ============================================================ comparison

pub struct FamilyRow {
    pub name: &'static str,
    pub split: &'static str,
    pub banks: &'static str,
    pub period: String,
    pub plug_log10: f64,
    pub setting_log10: f64,
    pub total_log10: f64,
    pub note: &'static str,
}

/// Keyspace comparison across the colour family, nominal
/// conventions stated per row (equivalences not folded in).
pub fn family_rows() -> Vec<FamilyRow> {
    let red_plug = log10_fact(6) + log10_fact(20);
    let red_pins: u64 = (4..=6).map(|k| choose(REMOVABLE_TEETH, k)).sum();
    let red_setting = (red_pins as f64).log10() + (60.0 * 47.0f64).log10();
    let coral_plug = log10_fact(26);
    let coral_setting = (15_625f64).log10() + 3f64.log10();
    let jade_plug = log10_fact(25);
    let jade_setting = (25f64.powi(5)).log10() + 3f64.log10();
    let purple = pu::keyspace();
    vec![
        FamilyRow {
            name: "Red (91-shiki, 1931)",
            split: "6/20 fixed AEIOUY",
            banks: "1 half-rotor, 60 contacts + 47-pin break wheel",
            period: format!("{}-{} letters (60x(47-k))", red_period(6), red_period(4)),
            plug_log10: red_plug,
            setting_log10: red_setting,
            total_log10: red_plug + red_setting,
            note: "plugboard within groups only (6! x 20!, each group fixed only up to a wheel shift: /120); pins 4-6 of 11 removable; starts 60x47",
        },
        FamilyRow {
            name: "Purple (97-shiki, 1937)",
            split: "6/20 plugboard-moved",
            banks: "1 sixes + 3 twenties stepping switches",
            period: "15,625 chars".into(),
            plug_log10: purple.plugboard_log10,
            setting_log10: purple.total_log10 - purple.plugboard_log10,
            total_log10: purple.total_log10,
            note: "plugboard 26!; starts 25^4; motion 6",
        },
        FamilyRow {
            name: "Coral (JNA-20, naval attaches)",
            split: "none (26 circuits)",
            banks: "3 banks x 26 circuits, metric stepping",
            period: "15,625 chars".into(),
            plug_log10: coral_plug,
            setting_log10: coral_setting,
            total_log10: coral_plug + coral_setting,
            note: "plugboard 26! same both ends; starts 25^3; motion 3 of 6",
        },
        FamilyRow {
            name: "Jade (JN-157, fleet)",
            split: "none (25 circuits x upper/lower kana)",
            banks: "5 banks x 25 circuits, 3 stepping + 2 hand-set",
            period: "15,625 chars (stepping banks)".into(),
            plug_log10: jade_plug,
            setting_log10: jade_setting,
            total_log10: jade_plug + jade_setting,
            note: "plugboard 25! cipher side only; starts 25^5 incl. hand-set; motion 3 of 6",
        },
    ]
}
