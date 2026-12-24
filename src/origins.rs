//! The 1920s origins: Kryha (Alexander von Kryha, Berlin,
//! introduced 1924) and Hebern (Edward H. Hebern, US patent
//! filed 1923, granted 1928). The two designs that bracket
//! the rotor era's beginning -- Kryha has no wiring at all
//! (two sliding mixed alphabets), Hebern is the first
//! wired-rotor machine. Both fell to analysis in their own
//! time, and the measured attacks here show why.
//!
//! KRYHA (standard machine, brief corrected from sources):
//! not a wired rotor. Two concentric rings carry
//! rearrangeable mixed alphabets (letter tabs the operator
//! could re-order); the plaintext letter is found on one
//! ring and the aligned letter read off the other. After
//! each letter a lever steps the inner ring by an
//! irregular number of places governed by a toothed
//! control wheel. On the standard machine the wheel has
//! 17 segments whose teeth total 111 places per revolution
//! (Callimahos; Marks, Cryptologia 35(2) 2011): 111 = 7
//! (mod 26), coprime to 26, so selector and alphabets
//! return together only after 17 x 26 = 442 letters --
//! the documented period. The cipher is therefore a
//! polyalphabetic substitution with ONE pair of mixed
//! alphabets and 442 related alphabets, however large the
//! nominal alphabet keyspace looks. The later adjustable
//! model (52-hole control wheel over 179 teeth, holes
//! opened or closed, period 26*s for s stopping points)
//! lengthened the period but not the structure; it is
//! modelled below (v0.20.0), as is its pocket version,
//! the Liliput (v0.24.0). Alphabet orders and the individual
//! segment kicks here are SEEDED reconstructions (the
//! 17-segment / 111-total / 442-period structure is
//! documented; no historical alphabet or kick table is
//! claimed). Friedman, Kullback, Rowlett and Sinkov solved
//! a 1,135-character Kryha test message in 2 h 41 min in
//! 1933 (Callimahos) -- labelled narrative; the attacks
//! below are measured modern reconstructions.
//!
//! HEBERN (five-rotor "Super Code" machine, 1923 model):
//! five 26-contact random-wired rotors in a basket, signal
//! through all five in ONE direction (no reflector),
//! encipher/decipher switch reversing the path, rotors
//! reversible (upside down) for more keys, keyboard +
//! lampboard. Stepping is odometric, governed by two
//! control wheels with a single notch each (NSA equipment
//! description, REF ID A273620): rotor 5 (rightmost) steps
//! every letter, rotor 1 steps once per 26 letters on the
//! first control wheel's notch, a slow rotor steps once
//! per 650 (= 25 x 26, not 676) letters on the second
//! control wheel -- the 650 offset deliberately avoids
//! all rotors moving together; the remaining rotors are
//! hand-set (static during a message). Slot assignment
//! modelled left-to-right [medium, static, slow, static,
//! fast] following that description; control-wheel start
//! offsets are part of the daily key here. Because 650 =
//! 25 x 26, whether a slow step falls on a medium step is
//! fixed by the two offsets: on every slow step when they
//! agree mod 26, never otherwise. Offset pairs that agree
//! mod 26 would defeat the documented design, so they are
//! not generated (26 x 625 offset pairs, not 26 x 650). Period is
//! exactly 16,900 letters (lcm of 26, 676, 16,900) --
//! the same number Enigma's double-stepping later gave,
//! by a different route. Rotor wirings are SEEDED
//! reconstructions (Hebern specified random wiring; no
//! historical wiring table is claimed). Friedman's 1924
//! solution of Navy Hebern test messages -- treating the
//! slow part as constant and analysing one rotor at a
//! time -- is the labelled narrative behind SIGABA's
//! irregular stepping; measured attacks below.
//!
//! KRYHA LILIPUT (v0.24.0): the pocket-sized mechanical
//! version of the LATER (1934) adjustable Kryha,
//! interoperable with that later desktop model (Marks,
//! Cryptologia 35(2) 2011) -- not, as some secondary
//! sources loosely say, with the early standard machine.
//! Stepping is controlled by small pins moved with a
//! steel stylus instead of grub screws; same 52-segment
//! adjustable control wheel over a 179-tooth drive
//! wheel, same sliding mixed alphabets on spring clips
//! (rings removable/interchangeable). Operational use
//! is documented: the SD "Red" network, Buenos
//! Aires-Berlin, Jan-Dec 1943; the 28 Feb 1943 key
//! (all even numbers closed, start position 1, A
//! opposite A, outer scale as in "Bolivar") and the
//! recovered plain/cipher components are published by
//! Marks and used as the historical preset below. The
//! segment tooth counts of the 52-wheel are NOT
//! published checkably, so they remain a seeded
//! reconstruction and demo ciphertext is not claimed
//! to be historical traffic. See the Liliput section
//! below for provenance in full.
//!
//! KRYHA DIPLOMAT (Typ Diplomat, v0.21.0): the
//! diplomatic model in 1926 Kryha marketing literature
//! (Marks, Cryptologia 35(2) 2011): two clockwork motors,
//! two independent control wheels, BOTH alphabet rings
//! move, and by a change of procedure the stepping is
//! made to depend on the plaintext, "increasing the
//! period to infinity". German patent 519925 (filed
//! 12 Feb 1931), believed to correspond though it never
//! says "Diplomat", gives the mechanism: two buttons,
//! one rotating only the inner disk, the other both
//! disks; a window three letters wide over both disks;
//! after enciphering a letter, if the plaintext letter
//! is within the window the both-disks button is
//! pressed, otherwise the inner-only button. Marks
//! found NO evidence of operational use and no surviving
//! example; it may never have been manufactured. This
//! is therefore a MODELLED INTERPRETATION of a paper
//! design, labelled as such in UI and docs: window
//! width 3 and the button rule are documented; disk
//! directions (opposite, inner anticlockwise) are
//! Marks's stated reasonable assumption; wheel segment
//! counts, kick patterns and alphabets are seeded.
//!
//! Attack scope, honestly: wiring/alphabets known unless
//! stated. Kryha: exhaustive message start (442) given
//! alphabets+kicks; period-depth IoC at shift 442;
//! annealing over both mixed alphabets given kicks+start
//! (the Friedman-era problem in modern form). Hebern:
//! exhaustive moving-rotor starts (26^3) and crib search
//! given order/flip/static/control; annealing over all
//! five starts given order/flip/control. Adjustable
//! Kryha: period survey, coincidence scan, exhaustive
//! start, alphabet annealing. Hebern single-rotor:
//! exhaustive start, known-plaintext pair recovery,
//! ciphertext-only wiring annealing. Diplomat:
//! exhaustive start given alphabets+kicks, alphabet
//! annealing given kicks+starts (sequential scoring --
//! the stepping depends on the deciphered plaintext),
//! known-plaintext hit-sequence recovery. Liliput:
//! interop with the adjustable desktop model, depth
//! recovery of the components given pin pattern+start
//! (secondary-alphabet labelling, Coast Guard style),
//! exhaustive start, single-message annealing, and a
//! modelled slip/wear measurement. Wrong-key negative
//! controls throughout.

use crate::machine::{clean_text, Rng};
use crate::purple::{english_score, plain_letters};

pub use crate::ccm::match_pct;

fn perm26(rng: &mut Rng) -> [u8; 26] {
    let mut p: [u8; 26] = std::array::from_fn(|i| i as u8);
    rng.shuffle(&mut p);
    p
}

fn inv26(p: &[u8; 26]) -> [u8; 26] {
    let mut q = [0u8; 26];
    for (i, &c) in p.iter().enumerate() {
        q[c as usize] = i as u8;
    }
    q
}

fn letters_of(v: &[u8]) -> String {
    v.iter().map(|&c| (b'A' + c) as char).collect()
}

/// Keyspace row with a string total (Kryha alphabet counts
/// overflow u128; log10 is the honest headline anyway).
pub struct KeyspaceRow {
    pub name: &'static str,
    pub total: String,
    pub log10: f64,
    pub note: &'static str,
}

fn ks_row(name: &'static str, total: u128, note: &'static str) -> KeyspaceRow {
    KeyspaceRow {
        name,
        total: crate::machine::fmt_int(total),
        log10: (total as f64).log10(),
        note,
    }
}

fn ks_row_log(name: &'static str, total: &str, log10: f64, note: &'static str) -> KeyspaceRow {
    KeyspaceRow {
        name,
        total: total.to_string(),
        log10,
        note,
    }
}

fn log10_fact26() -> f64 {
    (1..=26).map(|i| (i as f64).log10()).sum()
}

// ============================================================ KRYHA

pub const KRYHA_SEGMENTS: usize = 17;
pub const KRYHA_TOTAL_KICK: u32 = 111;
pub const KRYHA_PERIOD: u64 = 442; // 17 * 26

/// Kryha key: two mixed alphabets (ring orders), the
/// 17 segment kicks (sum 111 on the standard wheel), and
/// the message start (segment + ring offset).
#[derive(Clone, Debug, PartialEq)]
pub struct KryhaKey {
    pub plain_alpha: [u8; 26],
    pub cipher_alpha: [u8; 26],
    pub kicks: [u8; KRYHA_SEGMENTS],
    pub seg: usize,
    pub offset: u8,
}

pub fn kryha_generate_key(seed: u64) -> KryhaKey {
    let mut rng = Rng::new(seed ^ 0x4B52_5948_4100_0001);
    let plain_alpha = perm26(&mut rng);
    let cipher_alpha = perm26(&mut rng);
    // Seeded kicks: 17 segments, each 3..=10, sum exactly
    // the documented 111. Individual values are a labelled
    // reconstruction; the total is documented.
    let mut kicks = [6u8; KRYHA_SEGMENTS]; // sum 102
    let mut remaining = KRYHA_TOTAL_KICK as i32 - 102;
    while remaining > 0 {
        let i = rng.below(KRYHA_SEGMENTS);
        if kicks[i] < 10 {
            kicks[i] += 1;
            remaining -= 1;
        }
    }
    // Shuffle a little mass around so segments differ more.
    for _ in 0..24 {
        let a = rng.below(KRYHA_SEGMENTS);
        let b = rng.below(KRYHA_SEGMENTS);
        if a != b && kicks[a] > 3 && kicks[b] < 10 {
            kicks[a] -= 1;
            kicks[b] += 1;
        }
    }
    debug_assert_eq!(kicks.iter().map(|&k| k as u32).sum::<u32>(), KRYHA_TOTAL_KICK);
    KryhaKey {
        plain_alpha,
        cipher_alpha,
        kicks,
        seg: rng.below(KRYHA_SEGMENTS),
        offset: rng.below(26) as u8,
    }
}

/// Ring offsets for the first `n` letters from the key's
/// message start (encipher at current offset, then lever).
pub fn kryha_shifts(key: &KryhaKey, n: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(n);
    let (mut seg, mut off) = (key.seg, key.offset as u32);
    for _ in 0..n {
        out.push((off % 26) as u8);
        off += key.kicks[seg] as u32;
        seg = (seg + 1) % KRYHA_SEGMENTS;
    }
    out
}

pub fn kryha_run(key: &KryhaKey, text: &[u8], decipher: bool) -> Vec<u8> {
    let pinv = inv26(&key.plain_alpha);
    let cinv = inv26(&key.cipher_alpha);
    kryha_shifts(key, text.len())
        .iter()
        .zip(text.iter())
        .map(|(&s, &x)| {
            if decipher {
                key.plain_alpha[((cinv[x as usize] as i32 - s as i32).rem_euclid(26)) as usize]
            } else {
                key.cipher_alpha[((pinv[x as usize] + s) % 26) as usize]
            }
        })
        .collect()
}

/// Exact period from the kick total: smallest n > 0 with
/// n a multiple of 17 and (n/17)*total = 0 (mod 26).
pub fn kryha_period(kicks: &[u8; KRYHA_SEGMENTS]) -> u64 {
    let total: u64 = kicks.iter().map(|&k| k as u64).sum();
    let g = gcd(total % 26, 26);
    KRYHA_SEGMENTS as u64 * (26 / g)
}

fn gcd(a: u64, b: u64) -> u64 {
    if b == 0 {
        a
    } else {
        gcd(b, a % b)
    }
}

pub struct KryhaDemo {
    pub key: KryhaKey,
    pub plain: Vec<u8>,
    pub cipher: Vec<u8>,
    pub period: u64,
}

pub fn kryha_demo(seed: u64, len: usize) -> KryhaDemo {
    let key = kryha_generate_key(seed);
    let plain = plain_letters(len, crate::machine::seed_offset(seed, 37, 0, 997));
    let cipher = kryha_run(&key, &plain, false);
    let period = kryha_period(&key.kicks);
    KryhaDemo {
        key,
        plain,
        cipher,
        period,
    }
}

pub fn kryha_encipher_text(seed: u64, text: &str) -> KryhaDemo {
    let key = kryha_generate_key(seed);
    let plain = clean_text(text);
    let cipher = kryha_run(&key, &plain, false);
    let period = kryha_period(&key.kicks);
    KryhaDemo {
        key,
        plain,
        cipher,
        period,
    }
}

pub struct KryhaStats {
    pub period: u64,
    pub mean_kick: f64,
    /// Kick-size distribution over the 17 segments (size 0..=12).
    pub kick_dist: [f64; 13],
    /// Ring-offset distribution over one full period.
    pub offset_dist: [f64; 26],
    pub total_kick: u32,
}

pub fn kryha_stats(key: &KryhaKey) -> KryhaStats {
    let period = kryha_period(&key.kicks);
    let mut kick_dist = [0f64; 13];
    for &k in key.kicks.iter() {
        kick_dist[(k as usize).min(12)] += 1.0 / KRYHA_SEGMENTS as f64;
    }
    let mut offset_dist = [0f64; 26];
    for s in kryha_shifts(key, period as usize) {
        offset_dist[s as usize] += 1.0 / period as f64;
    }
    KryhaStats {
        period,
        mean_kick: KRYHA_TOTAL_KICK as f64 / KRYHA_SEGMENTS as f64,
        kick_dist,
        offset_dist,
        total_kick: key.kicks.iter().map(|&k| k as u32).sum(),
    }
}

pub fn kryha_keyspace_rows() -> Vec<KeyspaceRow> {
    let f = log10_fact26();
    vec![
        ks_row_log(
            "Kryha mixed alphabets (nominal)",
            "(26!)^2",
            2.0 * f,
            "two rearrangeable alphabet rings; the number that sold the machine",
        ),
        ks_row_log(
            "Kryha alphabets (effective)",
            "(26!)^2 / 26",
            2.0 * f - 26f64.log10(),
            "shift equivalence between the rings removes a factor 26",
        ),
        ks_row(
            "Kryha message starts",
            KRYHA_PERIOD as u128,
            "segment x ring offset: the whole per-message key, exhaustive in ms",
        ),
        ks_row(
            "Kryha period (standard wheel)",
            KRYHA_PERIOD as u128,
            "17 segments, total kick 111 = 7 mod 26, coprime to 26: 17x26",
        ),
        ks_row(
            "Enigma I nominal (successor)",
            2 * 60 * 676 * 17576 * crate::machine::plugboard_combinations(10),
            "order x rings x start x plugboard-10 (v0.12 table, log10 23.33)",
        ),
    ]
}

/// Coincidence rate at a shift: fraction of positions i
/// with cipher[i] == cipher[i+shift]. Random ~0.0385;
/// same substitution (Kryha shift 442) ~ English IoC 0.066.
pub fn shift_coincidence(cipher: &[u8], shift: usize) -> f64 {
    if cipher.len() <= shift || shift == 0 {
        return 0.0;
    }
    let n = cipher.len() - shift;
    let hits = (0..n).filter(|&i| cipher[i] == cipher[i + shift]).count();
    hits as f64 / n as f64
}

pub struct KryhaStartResult {
    pub seg: usize,
    pub offset: u8,
    pub plain: Vec<u8>,
    pub score: f64,
    pub candidates: u64,
    pub exact: bool,
}

/// Exhaustive message-start recovery: alphabets and kicks
/// known, all 442 (segment, offset) starts scored.
pub fn kryha_attack_start(key: &KryhaKey, cipher: &[u8]) -> KryhaStartResult {
    let mut best: Option<KryhaStartResult> = None;
    for seg in 0..KRYHA_SEGMENTS {
        for offset in 0..26u8 {
            let mut k = key.clone();
            k.seg = seg;
            k.offset = offset;
            let plain = kryha_run(&k, cipher, true);
            let score = english_score(&plain);
            if best.as_ref().map_or(true, |b| score > b.score) {
                best = Some(KryhaStartResult {
                    seg,
                    offset,
                    plain,
                    score,
                    candidates: KRYHA_PERIOD,
                    exact: seg == key.seg && offset == key.offset,
                });
            }
        }
    }
    best.unwrap()
}

pub struct KryhaAnnealResult {
    pub plain_alpha: [u8; 26],
    pub cipher_alpha: [u8; 26],
    pub plain: Vec<u8>,
    pub score: f64,
    pub evals: u64,
}

/// One annealing restart over BOTH mixed alphabets (kicks
/// and message start known -- the shift sequence is given,
/// the alphabets are the secret). Modern reconstruction
/// of the Friedman-era problem.
pub fn kryha_attack_anneal_restart(
    key: &KryhaKey,
    cipher: &[u8],
    seed: u64,
    iters: usize,
) -> KryhaAnnealResult {
    kryha_anneal_shifts(&kryha_shifts(key, cipher.len()), cipher, seed, iters)
}

/// Alphabet annealing given the shift sequence (shared by
/// the standard and adjustable Kryha: same alphabets
/// problem, different stepping).
pub fn kryha_anneal_shifts(
    shifts: &[u8],
    cipher: &[u8],
    seed: u64,
    iters: usize,
) -> KryhaAnnealResult {
    let shifts = shifts.to_vec();
    let decrypt = |pa: &[u8; 26], ca: &[u8; 26]| -> Vec<u8> {
        let cinv = inv26(ca);
        cipher
            .iter()
            .zip(shifts.iter())
            .map(|(&c, &s)| pa[((cinv[c as usize] as i32 - s as i32).rem_euclid(26)) as usize])
            .collect()
    };
    let mut rng = Rng::new(seed ^ 0x4B52_5948_4100_0002);
    let mut pa = perm26(&mut rng);
    let mut ca = perm26(&mut rng);
    let mut plain = decrypt(&pa, &ca);
    let mut score = english_score(&plain);
    let (mut best_pa, mut best_ca, mut best_plain, mut best_score) = (pa, ca, plain.clone(), score);
    let mut evals = 1u64;
    for it in 0..iters {
        let temp = 0.06 * (1.0 - it as f64 / iters as f64) + 0.002;
        let (a, b) = (rng.below(26), rng.below(26));
        if a == b {
            continue;
        }
        let in_plain = rng.below(2) == 0;
        if in_plain {
            pa.swap(a, b);
        } else {
            ca.swap(a, b);
        }
        let cand = decrypt(&pa, &ca);
        let cand_score = english_score(&cand);
        evals += 1;
        let accept = cand_score >= score
            || (rng.next() as f64 / u64::MAX as f64) < ((cand_score - score) / temp).exp();
        if accept {
            plain = cand;
            score = cand_score;
            if score > best_score {
                best_pa = pa;
                best_ca = ca;
                best_plain = plain.clone();
                best_score = score;
            }
        } else if in_plain {
            pa.swap(a, b);
        } else {
            ca.swap(a, b);
        }
    }
    KryhaAnnealResult {
        plain_alpha: best_pa,
        cipher_alpha: best_ca,
        plain: best_plain,
        score: best_score,
        evals,
    }
}

pub fn kryha_attack_anneal(
    key: &KryhaKey,
    cipher: &[u8],
    seed: u64,
    restarts: usize,
    iters: usize,
) -> KryhaAnnealResult {
    let mut best: Option<KryhaAnnealResult> = None;
    for r in 0..restarts {
        let res = kryha_attack_anneal_restart(key, cipher, seed.wrapping_add((r as u64).wrapping_mul(7919)), iters);
        if best.as_ref().map_or(true, |b| res.score > b.score) {
            best = Some(res);
        }
    }
    best.unwrap()
}

pub fn kryha_alpha_string(alpha: &[u8; 26]) -> String {
    letters_of(alpha)
}

// ============================================================ HEBERN

pub const HEBERN_SLOTS: usize = 5;
/// Slot roles left-to-right as modelled: medium (26),
/// static, slow (650), static, fast (every letter).
pub const HEBERN_ROLES: [&str; HEBERN_SLOTS] = ["medium", "static", "slow", "static", "fast"];
pub const HEBERN_PERIOD: u64 = 16_900;

#[derive(Clone, Debug, PartialEq)]
pub struct HebernWiring {
    pub rotors: [[u8; 26]; HEBERN_SLOTS],
}

pub fn hebern_generate_wiring(seed: u64) -> HebernWiring {
    let mut rng = Rng::new(seed ^ 0x4845_4245_524E_0001);
    HebernWiring {
        rotors: std::array::from_fn(|_| perm26(&mut rng)),
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct HebernKey {
    /// Rotor order left-to-right (indices into wiring).
    pub order: [usize; HEBERN_SLOTS],
    /// Rotor fitted upside down (mirrored-inverse wiring).
    pub flipped: [bool; HEBERN_SLOTS],
    pub start: [u8; HEBERN_SLOTS],
    /// Control-wheel start offsets: [medium wheel, slow wheel].
    pub ctrl: [u16; 2],
}

pub fn hebern_generate_key(seed: u64) -> HebernKey {
    let mut rng = Rng::new(seed ^ 0x4845_4245_524E_0002);
    let mut order: [usize; HEBERN_SLOTS] = [0, 1, 2, 3, 4];
    rng.shuffle(&mut order);
    let flipped = std::array::from_fn(|_| rng.below(2) == 0);
    let start = std::array::from_fn(|_| rng.below(26) as u8);
    let medium = rng.below(26) as u16;
    let mut slow = rng.below(650) as u16;
    // Slow and medium steps coincide (on every slow step)
    // exactly when the offsets agree mod 26; move the
    // slow offset by one so they never do.
    if hebern_slow_meets_medium([medium, slow]) {
        slow = (slow + 1) % 650;
    }
    HebernKey {
        order,
        flipped,
        start,
        ctrl: [medium, slow],
    }
}

/// True when the slow rotor's step lands on a medium step
/// (then it does on every slow step): offsets equal mod 26.
pub fn hebern_slow_meets_medium(ctrl: [u16; 2]) -> bool {
    ctrl[0] % 26 == ctrl[1] % 26
}

/// Effective wiring of a slot, flip applied as the
/// mirrored inverse (rotor turned upside down).
fn hebern_slot_wiring(wiring: &HebernWiring, key: &HebernKey, slot: usize) -> [u8; 26] {
    let w = wiring.rotors[key.order[slot]];
    if key.flipped[slot] {
        let inv = inv26(&w);
        std::array::from_fn(|x| 25 - inv[25 - x])
    } else {
        w
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct HebernState {
    pub pos: [u8; HEBERN_SLOTS],
    pub count: u64,
}

/// Which slots step AFTER letter number `count` (0-based),
/// given control-wheel offsets. Fast every letter; medium
/// when the first control wheel's notch arrives (every
/// 26); slow every 650 (the documented 650-not-676 trick),
/// never on a medium step for generated keys (see
/// `hebern_slow_meets_medium`).
pub fn hebern_moved(key: &HebernKey, count: u64) -> [bool; HEBERN_SLOTS] {
    let medium = (count + key.ctrl[0] as u64) % 26 == 25;
    let slow = (count + key.ctrl[1] as u64) % 650 == 649;
    [medium, false, slow, false, true]
}

pub fn hebern_press(
    wiring: &HebernWiring,
    key: &HebernKey,
    state: HebernState,
    input: u8,
    decipher: bool,
) -> (u8, HebernState, [bool; HEBERN_SLOTS]) {
    let tables: [[u8; 26]; HEBERN_SLOTS] =
        std::array::from_fn(|s| hebern_slot_wiring(wiring, key, s));
    let mut x = input;
    if decipher {
        for slot in (0..HEBERN_SLOTS).rev() {
            let inv = inv26(&tables[slot]);
            let p = state.pos[slot] as usize;
            x = ((inv[(x as usize + p) % 26] as i32 - p as i32).rem_euclid(26)) as u8;
        }
    } else {
        for slot in 0..HEBERN_SLOTS {
            let p = state.pos[slot] as usize;
            x = ((tables[slot][(x as usize + p) % 26] as i32 - p as i32).rem_euclid(26)) as u8;
        }
    }
    let moved = hebern_moved(key, state.count);
    let mut pos = state.pos;
    for s in 0..HEBERN_SLOTS {
        if moved[s] {
            pos[s] = (pos[s] + 1) % 26;
        }
    }
    (
        x,
        HebernState {
            pos,
            count: state.count + 1,
        },
        moved,
    )
}

pub fn hebern_run(
    wiring: &HebernWiring,
    key: &HebernKey,
    start: [u8; HEBERN_SLOTS],
    text: &[u8],
    decipher: bool,
) -> Vec<u8> {
    let mut state = HebernState { pos: start, count: 0 };
    text.iter()
        .map(|&x| {
            let (y, next, _) = hebern_press(wiring, key, state, x, decipher);
            state = next;
            y
        })
        .collect()
}

pub fn hebern_windows(pos: &[u8; HEBERN_SLOTS]) -> String {
    letters_of(pos)
}

/// Exact period by state simulation from the key start:
/// first return of (positions, count mod 16900 phase).
pub fn hebern_period(key: &HebernKey) -> u64 {
    // Analytic: fast 26, medium 26 steps x 26 letters =
    // 676, slow 26 steps x 650 letters = 16,900; lcm is
    // 16,900 since 16,900 = 25 x 676. Verified by
    // simulation in tests/anchors.
    let _ = key;
    HEBERN_PERIOD
}

pub struct HebernDemo {
    pub wiring: HebernWiring,
    pub key: HebernKey,
    pub plain: Vec<u8>,
    pub cipher: Vec<u8>,
    pub period: u64,
}

pub fn hebern_demo(seed: u64, len: usize) -> HebernDemo {
    let wiring = hebern_generate_wiring(seed);
    let key = hebern_generate_key(seed);
    let plain = plain_letters(len, crate::machine::seed_offset(seed, 53, 0, 997));
    let cipher = hebern_run(&wiring, &key, key.start, &plain, false);
    HebernDemo {
        wiring,
        key,
        plain,
        cipher,
        period: HEBERN_PERIOD,
    }
}

pub fn hebern_encipher_text(seed: u64, text: &str) -> HebernDemo {
    let wiring = hebern_generate_wiring(seed);
    let key = hebern_generate_key(seed);
    let plain = clean_text(text);
    let cipher = hebern_run(&wiring, &key, key.start, &plain, false);
    HebernDemo {
        wiring,
        key,
        plain,
        cipher,
        period: HEBERN_PERIOD,
    }
}

pub struct HebernStats {
    pub freq: [f64; HEBERN_SLOTS],
    pub theory: [f64; HEBERN_SLOTS],
    pub mean_stepping: f64,
    pub period: u64,
}

pub fn hebern_stepping_stats(key: &HebernKey, n: u64) -> HebernStats {
    let mut counts = [0u64; HEBERN_SLOTS];
    for c in 0..n {
        let moved = hebern_moved(key, c);
        for s in 0..HEBERN_SLOTS {
            if moved[s] {
                counts[s] += 1;
            }
        }
    }
    let freq: [f64; HEBERN_SLOTS] = std::array::from_fn(|s| counts[s] as f64 / n as f64);
    HebernStats {
        freq,
        theory: [1.0 / 26.0, 0.0, 1.0 / 650.0, 0.0, 1.0],
        mean_stepping: freq.iter().sum(),
        period: HEBERN_PERIOD,
    }
}

pub fn hebern_keyspace_rows() -> Vec<KeyspaceRow> {
    vec![
        ks_row(
            "Hebern rotor orders x flips",
            120 * 32,
            "5 rotors ordered, each reversible (upside down): documented keying",
        ),
        ks_row(
            "Hebern starts (all five)",
            26u128.pow(5),
            "window positions; annealing search space, order/flip/control known",
        ),
        ks_row(
            "Hebern moving starts (exhaustive)",
            26u128.pow(3),
            "medium+slow+fast starts; static pair + control known: falls at once",
        ),
        ks_row(
            "Hebern nominal (orders x flips x starts)",
            120 * 32 * 26u128.pow(5),
            "whole key before control-wheel offsets (x26x625 more; pairs that put the slow step on a medium step excluded)",
        ),
        ks_row(
            "Hebern period",
            HEBERN_PERIOD as u128,
            "lcm(26, 676, 16900); slow carry every 650, not 676, by design",
        ),
        ks_row(
            "Enigma I nominal (successor)",
            2 * 60 * 676 * 17576 * crate::machine::plugboard_combinations(10),
            "order x rings x start x plugboard-10 (v0.12 table, log10 23.33)",
        ),
    ]
}

pub struct HebernExhaustiveResult {
    pub start: [u8; HEBERN_SLOTS],
    pub plain: Vec<u8>,
    pub score: f64,
    pub candidates: u64,
    pub exact: bool,
}

/// Exhaustive moving-rotor starts (26^3): order, flips,
/// static starts and control offsets known. Chunked by
/// medium start (0..26) for the UI; `chunk = None` = all.
pub fn hebern_attack_exhaustive_chunk(
    wiring: &HebernWiring,
    key: &HebernKey,
    cipher: &[u8],
    chunk: Option<u8>,
) -> HebernExhaustiveResult {
    let score_len = cipher.len().min(300);
    let mut best: Option<HebernExhaustiveResult> = None;
    let mediums: Vec<u8> = match chunk {
        Some(c) => vec![c % 26],
        None => (0..26).collect(),
    };
    for m in mediums {
        for slow in 0..26u8 {
            for fast in 0..26u8 {
                let mut start = key.start;
                start[0] = m;
                start[2] = slow;
                start[4] = fast;
                let plain = hebern_run(wiring, key, start, &cipher[..score_len], true);
                let score = english_score(&plain);
                if best.as_ref().map_or(true, |b| score > b.score) {
                    best = Some(HebernExhaustiveResult {
                        start,
                        plain,
                        score,
                        candidates: 26 * 26 * 26,
                        exact: start == key.start,
                    });
                }
            }
        }
    }
    let mut best = best.unwrap();
    best.plain = hebern_run(wiring, key, best.start, cipher, true);
    best
}

pub struct HebernCribResult {
    pub stops: Vec<[u8; HEBERN_SLOTS]>,
    pub candidates: u64,
}

/// Crib search over moving starts (26^3), chunked by
/// medium start. Stops = starts whose decipherment of
/// the crib-length prefix equals the crib.
pub fn hebern_crib_search(
    wiring: &HebernWiring,
    key: &HebernKey,
    cipher: &[u8],
    crib: &[u8],
    chunk: Option<u8>,
) -> HebernCribResult {
    let mut stops = Vec::new();
    let mediums: Vec<u8> = match chunk {
        Some(c) => vec![c % 26],
        None => (0..26).collect(),
    };
    for m in mediums {
        for slow in 0..26u8 {
            for fast in 0..26u8 {
                let mut start = key.start;
                start[0] = m;
                start[2] = slow;
                start[4] = fast;
                let plain = hebern_run(wiring, key, start, &cipher[..crib.len()], true);
                if plain == crib {
                    stops.push(start);
                }
            }
        }
    }
    HebernCribResult {
        stops,
        candidates: 26 * 26 * 26,
    }
}

pub struct HebernAnnealResult {
    pub start: [u8; HEBERN_SLOTS],
    pub plain: Vec<u8>,
    pub score: f64,
    pub evals: u64,
}

/// One annealing restart over all five starts (order,
/// flips and control known -- the static pair included,
/// so this is the harder, Friedman-style problem).
pub fn hebern_attack_anneal_restart(
    wiring: &HebernWiring,
    key: &HebernKey,
    cipher: &[u8],
    seed: u64,
    iters: usize,
) -> HebernAnnealResult {
    let mut rng = Rng::new(seed ^ 0x4845_4245_524E_0003);
    let mut start: [u8; HEBERN_SLOTS] = std::array::from_fn(|_| rng.below(26) as u8);
    let mut plain = hebern_run(wiring, key, start, cipher, true);
    let mut score = english_score(&plain);
    let (mut best_start, mut best_plain, mut best_score) = (start, plain.clone(), score);
    let mut evals = 1u64;
    for it in 0..iters {
        let temp = 0.05 * (1.0 - it as f64 / iters as f64) + 0.002;
        let slot = rng.below(HEBERN_SLOTS);
        let old = start[slot];
        start[slot] = rng.below(26) as u8;
        if start[slot] == old {
            continue;
        }
        let cand = hebern_run(wiring, key, start, cipher, true);
        let cand_score = english_score(&cand);
        evals += 1;
        let accept = cand_score >= score
            || (rng.next() as f64 / u64::MAX as f64) < ((cand_score - score) / temp).exp();
        if accept {
            plain = cand;
            score = cand_score;
            if score > best_score {
                best_start = start;
                best_plain = plain.clone();
                best_score = score;
            }
        } else {
            start[slot] = old;
        }
    }
    HebernAnnealResult {
        start: best_start,
        plain: best_plain,
        score: best_score,
        evals,
    }
}

pub fn hebern_attack_anneal(
    wiring: &HebernWiring,
    key: &HebernKey,
    cipher: &[u8],
    seed: u64,
    restarts: usize,
    iters: usize,
) -> HebernAnnealResult {
    let mut best: Option<HebernAnnealResult> = None;
    for r in 0..restarts {
        let res = hebern_attack_anneal_restart(wiring, key, cipher, seed.wrapping_add((r as u64).wrapping_mul(7919)), iters);
        if best.as_ref().map_or(true, |b| res.score > b.score) {
            best = Some(res);
        }
    }
    best.unwrap()
}

// ============================================================
// KRYHA ADJUSTABLE (later model, v0.20.0 origins depth)
//
// Documented structure (Marks, Cryptologia 35(2) 2011,
// later/1934 model; NSA history summary): the adjustable
// control wheel carries a fixed basic pattern of 52
// segments over a drive wheel of 179 teeth. Grub screws
// (Liliput: pins) open or close 52 holes; open holes are
// the plunger stopping points, closed holes combine the
// kicks of adjacent segments. With s stopping points the
// kicks sum to all 179 teeth (179 = 23 mod 26, coprime),
// so the period is exactly 26*s -- from 26 (s=1) to
// 1,352 (s=52), typically s = 20..30 in use. NOTE: this
// corrects the v0.19 doc line "period 26 x total kick"
// (an NSA-summary phrasing); Marks's mechanism gives
// 26*s with total kick fixed at 179. The basic segment
// tooth counts, open pattern and alphabets here are
// SEEDED reconstructions; 52/179/26s and the typical
// 20-30 stopping points are documented.

pub const KRYHA_ADJ_HOLES: usize = 52;
pub const KRYHA_ADJ_TEETH: u32 = 179;

#[derive(Clone, Debug, PartialEq)]
pub struct KryhaAdjKey {
    pub plain_alpha: [u8; 26],
    pub cipher_alpha: [u8; 26],
    /// Fixed basic pattern: teeth per each of 52 segments.
    pub teeth: [u8; KRYHA_ADJ_HOLES],
    /// Open holes = stopping points (the adjustable key).
    pub open: [bool; KRYHA_ADJ_HOLES],
    /// Message start: index among open stopping points.
    pub seg: usize,
    pub offset: u8,
}

impl KryhaAdjKey {
    pub fn stopping_points(&self) -> usize {
        self.open.iter().filter(|&&o| o).count()
    }
    /// Effective kicks: teeth summed between successive
    /// open holes (closed holes combine adjacent segments).
    pub fn kicks(&self) -> Vec<u32> {
        let opens: Vec<usize> = (0..KRYHA_ADJ_HOLES).filter(|&i| self.open[i]).collect();
        if opens.is_empty() {
            return vec![KRYHA_ADJ_TEETH];
        }
        opens
            .iter()
            .enumerate()
            .map(|(j, &start)| {
                let end = opens[(j + 1) % opens.len()];
                let mut sum = 0u32;
                let mut i = start;
                loop {
                    sum += self.teeth[i] as u32;
                    i = (i + 1) % KRYHA_ADJ_HOLES;
                    if i == end {
                        break;
                    }
                }
                sum
            })
            .collect()
    }
    pub fn period(&self) -> u64 {
        26 * self.stopping_points().max(1) as u64
    }
}

/// Seeded basic pattern: 52 segments, each >= 2 teeth,
/// sum exactly the documented 179. Shared by the
/// adjustable desktop model and the Liliput (same
/// wheel); individual tooth counts are a labelled
/// reconstruction, the 52/179 structure documented.
fn adj_teeth(rng: &mut Rng) -> [u8; KRYHA_ADJ_HOLES] {
    let mut teeth = [3u8; KRYHA_ADJ_HOLES]; // sum 156
    let mut remaining = KRYHA_ADJ_TEETH as i32 - 156;
    while remaining > 0 {
        let i = rng.below(KRYHA_ADJ_HOLES);
        if teeth[i] < 8 {
            teeth[i] += 1;
            remaining -= 1;
        }
    }
    for _ in 0..40 {
        let a = rng.below(KRYHA_ADJ_HOLES);
        let b = rng.below(KRYHA_ADJ_HOLES);
        if a != b && teeth[a] > 2 && teeth[b] < 8 {
            teeth[a] -= 1;
            teeth[b] += 1;
        }
    }
    debug_assert_eq!(teeth.iter().map(|&t| t as u32).sum::<u32>(), KRYHA_ADJ_TEETH);
    teeth
}

pub fn kryha_adj_generate_key(seed: u64) -> KryhaAdjKey {
    let mut rng = Rng::new(seed ^ 0x4B52_5948_4100_0011);
    let plain_alpha = perm26(&mut rng);
    let cipher_alpha = perm26(&mut rng);
    let teeth = adj_teeth(&mut rng);
    // Seeded open pattern with a typical stopping-point
    // count (documented typical use: about 20 to 30).
    let s = 20 + rng.below(11);
    let mut holes: Vec<usize> = (0..KRYHA_ADJ_HOLES).collect();
    rng.shuffle(&mut holes);
    let mut open = [false; KRYHA_ADJ_HOLES];
    for &h in holes.iter().take(s) {
        open[h] = true;
    }
    KryhaAdjKey {
        plain_alpha,
        cipher_alpha,
        teeth,
        open,
        seg: rng.below(s),
        offset: rng.below(26) as u8,
    }
}

pub fn kryha_adj_shifts(key: &KryhaAdjKey, n: usize) -> Vec<u8> {
    let kicks = key.kicks();
    let s = kicks.len();
    let mut out = Vec::with_capacity(n);
    let (mut seg, mut off) = (key.seg % s, key.offset as u32);
    for _ in 0..n {
        out.push((off % 26) as u8);
        off += kicks[seg];
        seg = (seg + 1) % s;
    }
    out
}

pub fn kryha_adj_run(key: &KryhaAdjKey, text: &[u8], decipher: bool) -> Vec<u8> {
    let pinv = inv26(&key.plain_alpha);
    let cinv = inv26(&key.cipher_alpha);
    kryha_adj_shifts(key, text.len())
        .iter()
        .zip(text.iter())
        .map(|(&s, &x)| {
            if decipher {
                key.plain_alpha[((cinv[x as usize] as i32 - s as i32).rem_euclid(26)) as usize]
            } else {
                key.cipher_alpha[((pinv[x as usize] + s) % 26) as usize]
            }
        })
        .collect()
}

pub struct KryhaAdjDemo {
    pub key: KryhaAdjKey,
    pub plain: Vec<u8>,
    pub cipher: Vec<u8>,
    pub period: u64,
}

pub fn kryha_adj_demo(seed: u64, len: usize) -> KryhaAdjDemo {
    let key = kryha_adj_generate_key(seed);
    let plain = plain_letters(len, crate::machine::seed_offset(seed, 41, 0, 997));
    let cipher = kryha_adj_run(&key, &plain, false);
    let period = key.period();
    KryhaAdjDemo { key, plain, cipher, period }
}

pub fn kryha_adj_encipher_text(seed: u64, text: &str) -> KryhaAdjDemo {
    let key = kryha_adj_generate_key(seed);
    let plain = clean_text(text);
    let cipher = kryha_adj_run(&key, &plain, false);
    let period = key.period();
    KryhaAdjDemo { key, plain, cipher, period }
}

pub struct KryhaAdjSurvey {
    pub trials: usize,
    pub mean_period: f64,
    pub min_period: u64,
    pub max_period: u64,
    /// Fraction with period <= 442 (no better than standard).
    pub frac_le_standard: f64,
    /// Fraction in the documented typical band s=20..30.
    pub frac_typical: f64,
    /// Exact binomial P(s <= 17), each hole open w.p. 1/2.
    pub theory_le_standard: f64,
    /// Histogram of s in bins of 4 (0-3, 4-7, ..., 48-52).
    pub hist: [f64; 14],
}

/// Period survey over seeded open patterns, each of the
/// 52 holes independently open with probability 1/2
/// (s >= 1 enforced; period = 26*s exactly, so this is a
/// survey of s). Compare CCM's structural 338: here the
/// short cycle is a choice, not a trap -- but a lazy
/// pattern (few stopping points) recreates it.
pub fn kryha_adj_period_survey(seed: u64, trials: usize) -> KryhaAdjSurvey {
    let mut rng = Rng::new(seed ^ 0x4B52_5948_4100_0012);
    let (mut sum, mut min_p, mut max_p) = (0u64, u64::MAX, 0u64);
    let (mut le, mut typical) = (0usize, 0usize);
    let mut hist = [0f64; 14];
    for _ in 0..trials {
        let mut s = (0..KRYHA_ADJ_HOLES).filter(|_| rng.below(2) == 0).count();
        if s == 0 {
            s = 1;
        }
        let period = 26 * s as u64;
        sum += period;
        min_p = min_p.min(period);
        max_p = max_p.max(period);
        if period <= KRYHA_PERIOD {
            le += 1;
        }
        if (20..=30).contains(&s) {
            typical += 1;
        }
        hist[(s / 4).min(13)] += 1.0 / trials as f64;
    }
    // Exact binomial tail P(s <= 17) for Bin(52, 1/2).
    let mut coeff = 1f64; // C(52,0)
    let mut tail = coeff;
    for k in 1..=17usize {
        coeff *= (52 - k + 1) as f64 / k as f64;
        tail += coeff;
    }
    KryhaAdjSurvey {
        trials,
        mean_period: sum as f64 / trials as f64,
        min_period: min_p,
        max_period: max_p,
        frac_le_standard: le as f64 / trials as f64,
        frac_typical: typical as f64 / trials as f64,
        theory_le_standard: tail / 2f64.powi(52),
        hist,
    }
}

pub fn kryha_adj_keyspace_rows() -> Vec<KeyspaceRow> {
    let f = log10_fact26();
    // Sum_{s=20}^{30} C(52,s) for the typical band.
    let mut coeff = 1f64;
    let mut band = 0f64;
    for k in 0..=30usize {
        if k > 0 {
            coeff *= (52 - k + 1) as f64 / k as f64;
        }
        if k >= 20 {
            band += coeff;
        }
    }
    vec![
        ks_row_log(
            "Kryha adj. hole patterns (all)",
            "2^52",
            52.0 * 2f64.log10(),
            "each of 52 holes open/closed; the adjustable key proper",
        ),
        ks_row_log(
            "Kryha adj. patterns, typical s=20..30",
            "sum C(52,s)",
            band.log10(),
            "documented typical stopping-point counts",
        ),
        ks_row_log(
            "Kryha adj. alphabets (nominal)",
            "(26!)^2",
            2.0 * f,
            "same two mixed alphabets as the standard machine",
        ),
        ks_row(
            "Kryha adj. message starts (typical s=26)",
            676,
            "stopping point x ring offset = period; exhaustive",
        ),
        ks_row(
            "Kryha adj. period (max, s=52)",
            1352,
            "26*s, s = open holes; total kick fixed 179 = 23 mod 26",
        ),
        ks_row(
            "Kryha standard period (contrast)",
            KRYHA_PERIOD as u128,
            "17 segments, total kick 111: adjustability at most x3.06 period",
        ),
    ]
}

/// Coincidence scan over candidate periods 26*s (s=1..52):
/// returns (s, coincidence) rows. The leak moves with s;
/// it does not disappear.
pub fn kryha_adj_period_scan(cipher: &[u8]) -> Vec<(usize, f64)> {
    (1..=KRYHA_ADJ_HOLES)
        .map(|s| (s, shift_coincidence(cipher, 26 * s)))
        .collect()
}

/// Read the period off a scan. Any multiple of the true period is
/// also a period and often scores as high or higher, so the top row
/// alone can be 2s (measured on 2 of 4 seeds). Take the smallest s
/// whose coincidence is within 80% of the scan maximum.
pub fn kryha_adj_period_estimate(scan: &[(usize, f64)]) -> usize {
    let max = scan.iter().map(|r| r.1).fold(0.0f64, f64::max);
    scan.iter()
        .filter(|r| r.1 >= 0.8 * max)
        .map(|r| r.0)
        .min()
        .unwrap_or(0)
}

/// Exhaustive message start given alphabets + hole
/// pattern: period candidates (<= 1,352).
pub fn kryha_adj_attack_start(key: &KryhaAdjKey, cipher: &[u8]) -> KryhaStartResult {
    let s = key.stopping_points().max(1);
    let mut best: Option<KryhaStartResult> = None;
    for seg in 0..s {
        for offset in 0..26u8 {
            let mut k = key.clone();
            k.seg = seg;
            k.offset = offset;
            let plain = kryha_adj_run(&k, cipher, true);
            let score = english_score(&plain);
            if best.as_ref().map_or(true, |b| score > b.score) {
                best = Some(KryhaStartResult {
                    seg,
                    offset,
                    plain,
                    score,
                    candidates: key.period(),
                    exact: seg == key.seg && offset == key.offset,
                });
            }
        }
    }
    best.unwrap()
}

pub fn kryha_adj_attack_anneal_restart(
    key: &KryhaAdjKey,
    cipher: &[u8],
    seed: u64,
    iters: usize,
) -> KryhaAnnealResult {
    kryha_anneal_shifts(&kryha_adj_shifts(key, cipher.len()), cipher, seed, iters)
}

pub fn kryha_adj_attack_anneal(
    key: &KryhaAdjKey,
    cipher: &[u8],
    seed: u64,
    restarts: usize,
    iters: usize,
) -> KryhaAnnealResult {
    let mut best: Option<KryhaAnnealResult> = None;
    for r in 0..restarts {
        let res = kryha_adj_attack_anneal_restart(key, cipher, seed.wrapping_add((r as u64).wrapping_mul(7919)), iters);
        if best.as_ref().map_or(true, |b| res.score > b.score) {
            best = Some(res);
        }
    }
    best.unwrap()
}

// ============================================================
// HEBERN SINGLE-ROTOR (Electric Code machine, v0.20.0)
//
// Documented structure (NSA equipment description REF
// ID A27361B; US patent 1,510,441 filed 31 Mar 1921,
// granted 1924; drawings 1917, model 1918): ONE
// 26-contact circuit rotor between keyboard and
// solenoid typewriter/lampboard, contacts wired in
// complementary pairs (reciprocal wiring: deciphering
// is the identical process, no encipher/decipher
// switch), rotor stepped regularly one position between
// successive encipherments. Period 26. Key: the rotor
// wiring (which rotor) + start position. Wiring here is
// a SEEDED reciprocal pairing; no historical wiring
// claimed. Because the wiring is a fixed-point-free
// involution, no letter ever enciphers to itself.

pub const HEBERN1_PERIOD: u64 = 26;

#[derive(Clone, Debug, PartialEq)]
pub struct Hebern1Key {
    /// Reciprocal wiring: 13 complementary pairs.
    pub wiring: [u8; 26],
    pub start: u8,
}

pub fn hebern1_generate_key(seed: u64) -> Hebern1Key {
    let mut rng = Rng::new(seed ^ 0x4845_4245_524E_0011);
    let mut order: Vec<u8> = (0..26).collect();
    rng.shuffle(&mut order);
    let mut wiring = [0u8; 26];
    for pair in order.chunks(2) {
        wiring[pair[0] as usize] = pair[1];
        wiring[pair[1] as usize] = pair[0];
    }
    Hebern1Key {
        wiring,
        start: rng.below(26) as u8,
    }
}

/// Encipher = decipher (reciprocal wiring): same run
/// from the same start inverts itself.
pub fn hebern1_run(key: &Hebern1Key, start: u8, text: &[u8]) -> Vec<u8> {
    text.iter()
        .enumerate()
        .map(|(i, &x)| {
            let p = (start as usize + i) % 26;
            ((key.wiring[(x as usize + p) % 26] as i32 - p as i32).rem_euclid(26)) as u8
        })
        .collect()
}

pub fn hebern1_wiring_string(wiring: &[u8; 26]) -> String {
    letters_of(wiring)
}

pub struct Hebern1Demo {
    pub key: Hebern1Key,
    pub plain: Vec<u8>,
    pub cipher: Vec<u8>,
    pub period: u64,
}

pub fn hebern1_demo(seed: u64, len: usize) -> Hebern1Demo {
    let key = hebern1_generate_key(seed);
    let plain = plain_letters(len, crate::machine::seed_offset(seed, 59, 0, 997));
    let cipher = hebern1_run(&key, key.start, &plain);
    Hebern1Demo { key, plain, cipher, period: HEBERN1_PERIOD }
}

pub fn hebern1_encipher_text(seed: u64, text: &str) -> Hebern1Demo {
    let key = hebern1_generate_key(seed);
    let plain = clean_text(text);
    let cipher = hebern1_run(&key, key.start, &plain);
    Hebern1Demo { key, plain, cipher, period: HEBERN1_PERIOD }
}

/// Mean index of coincidence of the 26 columns (letters
/// at the same rotor position share one substitution).
pub fn column_ioc(cipher: &[u8], period: usize) -> f64 {
    let mut total = 0f64;
    let mut cols = 0usize;
    for c in 0..period {
        let col: Vec<u8> = cipher.iter().skip(c).step_by(period).copied().collect();
        if col.len() < 2 {
            continue;
        }
        let mut counts = [0usize; 26];
        for &x in &col {
            counts[x as usize] += 1;
        }
        let num: usize = counts.iter().map(|&n| n * n.saturating_sub(1)).sum();
        total += num as f64 / (col.len() * (col.len() - 1)) as f64;
        cols += 1;
    }
    if cols == 0 {
        0.0
    } else {
        total / cols as f64
    }
}

pub fn hebern1_keyspace_rows() -> Vec<KeyspaceRow> {
    let wirings = log10_fact26()
        - (1..=13).map(|i| (i as f64).log10()).sum::<f64>()
        - 13.0 * 2f64.log10();
    vec![
        ks_row_log(
            "Hebern-1 reciprocal wirings",
            "26!/(13! 2^13)",
            wirings,
            "13 complementary contact pairs; the whole long-term key",
        ),
        ks_row(
            "Hebern-1 starts",
            26,
            "rotor start position; exhaustive given the wiring",
        ),
        ks_row_log(
            "Hebern-1 nominal (wirings x starts)",
            "26!/(13! 2^13) x 26",
            wirings + 26f64.log10(),
            "before annealing over the pairing itself (measured below)",
        ),
        ks_row(
            "Hebern-1 period",
            HEBERN1_PERIOD as u128,
            "one rotor, regular stepping: 26 related alphabets",
        ),
        ks_row(
            "Hebern 5-rotor nominal (successor)",
            120 * 32 * 26u128.pow(5),
            "orders x flips x starts (v0.19 table, log10 10.66)",
        ),
    ]
}

pub struct Hebern1StartResult {
    pub start: u8,
    pub plain: Vec<u8>,
    pub score: f64,
    pub candidates: u64,
    pub exact: bool,
}

/// Exhaustive start (26) given the wiring.
pub fn hebern1_attack_start(key: &Hebern1Key, cipher: &[u8]) -> Hebern1StartResult {
    let mut best: Option<Hebern1StartResult> = None;
    for start in 0..26u8 {
        let plain = hebern1_run(key, start, cipher);
        let score = english_score(&plain);
        if best.as_ref().map_or(true, |b| score > b.score) {
            best = Some(Hebern1StartResult {
                start,
                plain,
                score,
                candidates: 26,
                exact: start == key.start,
            });
        }
    }
    best.unwrap()
}

/// Known-plaintext wiring recovery: each letter pair at
/// known position determines one contact pair. Returns
/// (contacts determined, pairs determined of 13).
pub fn hebern1_known_plaintext(key: &Hebern1Key, plain: &[u8], cipher: &[u8]) -> (usize, usize) {
    let mut known = [false; 26];
    for (i, (&p, &c)) in plain.iter().zip(cipher.iter()).enumerate() {
        let pos = (key.start as usize + i) % 26;
        known[(p as usize + pos) % 26] = true;
        known[(c as usize + pos) % 26] = true;
    }
    let contacts = known.iter().filter(|&&k| k).count();
    (contacts, contacts / 2)
}

pub struct Hebern1AnnealResult {
    pub wiring: [u8; 26],
    pub start: u8,
    pub plain: Vec<u8>,
    pub score: f64,
    pub evals: u64,
}

/// One ciphertext-only annealing restart over the
/// reciprocal pairing itself (start included): moves
/// swap partners between two pairs, preserving the
/// involution. The wiring is the secret here.
pub fn hebern1_attack_anneal_restart(
    cipher: &[u8],
    seed: u64,
    iters: usize,
) -> Hebern1AnnealResult {
    let mut rng = Rng::new(seed ^ 0x4845_4245_524E_0012);
    let mut key = hebern1_generate_key(seed ^ 0x5EED);
    let mut plain = hebern1_run(&key, key.start, cipher);
    let mut score = english_score(&plain);
    let (mut best_key, mut best_plain, mut best_score) = (key.clone(), plain.clone(), score);
    let mut evals = 1u64;
    for it in 0..iters {
        let temp = 0.05 * (1.0 - it as f64 / iters as f64) + 0.002;
        // Swap partners of a and b: a<->wa, b<->wb becomes
        // a<->wb, b<->wa (involution preserved).
        let (a, b) = (rng.below(26), rng.below(26));
        if a == b || key.wiring[a] as usize == b {
            continue;
        }
        let (wa, wb) = (key.wiring[a] as usize, key.wiring[b] as usize);
        let old_start = key.start;
        key.wiring[a] = wb as u8;
        key.wiring[wb] = a as u8;
        key.wiring[b] = wa as u8;
        key.wiring[wa] = b as u8;
        if rng.below(8) == 0 {
            key.start = rng.below(26) as u8;
        }
        let cand = hebern1_run(&key, key.start, cipher);
        let cand_score = english_score(&cand);
        evals += 1;
        let accept = cand_score >= score
            || (rng.next() as f64 / u64::MAX as f64) < ((cand_score - score) / temp).exp();
        if accept {
            plain = cand;
            score = cand_score;
            if score > best_score {
                best_key = key.clone();
                best_plain = plain.clone();
                best_score = score;
            }
        } else {
            key.wiring[a] = wa as u8;
            key.wiring[wa] = a as u8;
            key.wiring[b] = wb as u8;
            key.wiring[wb] = b as u8;
            key.start = old_start;
        }
    }
    Hebern1AnnealResult {
        wiring: best_key.wiring,
        start: best_key.start,
        plain: best_plain,
        score: best_score,
        evals,
    }
}

pub fn hebern1_attack_anneal(
    cipher: &[u8],
    seed: u64,
    restarts: usize,
    iters: usize,
) -> Hebern1AnnealResult {
    let mut best: Option<Hebern1AnnealResult> = None;
    for r in 0..restarts {
        let res = hebern1_attack_anneal_restart(cipher, seed.wrapping_add((r as u64).wrapping_mul(7919)), iters);
        if best.as_ref().map_or(true, |b| res.score > b.score) {
            best = Some(res);
        }
    }
    best.unwrap()
}

// ============================================================
// KRYHA DIPLOMAT (Typ Diplomat, v0.21.0) -- MODELLED
// INTERPRETATION of a paper design. Documented (Marks,
// Cryptologia 35(2) 2011, pp. 116, 119 n.11, 125-127,
// 129-130 n.22): 1926 marketing literature describes a
// diplomatic model with two clockwork motors driving
// two independent control wheels, both alphabet rings
// moving, and a procedure change making the stepping
// depend on the plaintext ("period to infinity").
// German patent 519925 (filed 12 Feb 1931), believed to
// correspond though it never says "Diplomat": two
// buttons, one rotating only the inner disk, the other
// both disks; a window three letters wide over both
// disks; after enciphering each letter, if the
// plaintext letter is within the window the both-disks
// button is pressed, otherwise the inner-only button.
// The button must be pressed AFTER the letter, or the
// receiver cannot tell which button to press (Marks).
// Decipherment works because the ciphertext letter is
// in the window exactly when its plaintext equivalent
// is (same aligned column). NO evidence of operational
// use was found by Marks, no surviving example located;
// it may never have been manufactured. There are no
// historical attacks to reproduce; the attacks below
// are measured modern reconstructions under stated
// knowns, like the rest of this module.
//
// Modelled rule (stated exactly; conventions ours):
// state = (inner segment, outer segment, outer phase a,
// relative ring offset s). Plaintext letter p sits in
// column (pinv[p] + a) mod 26 of the fixed frame; the
// window is columns 0,1,2 (width 3, documented).
// Encipher at current s: c = C[(pinv[p] + s) mod 26].
// Then step: inner disk always advances by its control
// wheel's kick (s += kick_in, inner segment +1). If p
// was in the window ("hit"), the outer disk also
// advances by its wheel's kick in the OPPOSITE
// direction (Marks's stated assumption: inner
// anticlockwise as in the commercial model), modelled
// as a -= kick_out and s += kick_out, outer segment
// +1. The outer control wheel advances only on hits,
// so it is the slow wheel: hit rate averages 3/26 but
// depends on which three letters currently sit in the
// window, so low-frequency window letters leave the
// outer wheel stationary for long stretches (Marks
// n.22 observed exactly this in simulation, and
// residual periodicity at multiples of the faster
// wheel's segment count -- measured below, not assumed
// away). Segment counts (17+17, identical-size wheels
// per the patent geometry), kick patterns (inner total
// 111 as the standard wheel, outer total 127, both
// coprime to 26) and alphabets are SEEDED
// reconstructions; window width 3, the button rule and
// the two-wheel/two-motor structure are documented.
// This is PLAINTEXT autokey in the stepping only: the
// substitution itself is the usual sliding alphabets.
// A ciphertext error that flips the hit decision
// desynchronises the outer wheel; one that does not,
// garbles exactly one letter. Measured below.

pub const DIPLOMAT_SEGMENTS: usize = 17;
pub const DIPLOMAT_WINDOW: usize = 3;
pub const DIPLOMAT_INNER_TOTAL: u32 = 111;
pub const DIPLOMAT_OUTER_TOTAL: u32 = 127;

#[derive(Clone, Debug, PartialEq)]
pub struct DiplomatKey {
    pub plain_alpha: [u8; 26],
    pub cipher_alpha: [u8; 26],
    pub kicks_in: [u8; DIPLOMAT_SEGMENTS],
    pub kicks_out: [u8; DIPLOMAT_SEGMENTS],
    pub seg_in: usize,
    pub seg_out: usize,
    /// Outer-ring phase: plaintext letter p is in column
    /// (pinv[p] + outer_phase) mod 26; window = columns
    /// 0..DIPLOMAT_WINDOW.
    pub outer_phase: u8,
    /// Relative ring offset at message start.
    pub offset: u8,
}

fn diplomat_kicks(rng: &mut Rng, total: u32) -> [u8; DIPLOMAT_SEGMENTS] {
    // Seeded kicks: 17 segments, each 3..=10, exact total.
    let mut kicks = [6u8; DIPLOMAT_SEGMENTS]; // sum 102
    let mut remaining = total as i32 - 102;
    while remaining > 0 {
        let i = rng.below(DIPLOMAT_SEGMENTS);
        if kicks[i] < 10 {
            kicks[i] += 1;
            remaining -= 1;
        }
    }
    for _ in 0..24 {
        let a = rng.below(DIPLOMAT_SEGMENTS);
        let b = rng.below(DIPLOMAT_SEGMENTS);
        if a != b && kicks[a] > 3 && kicks[b] < 10 {
            kicks[a] -= 1;
            kicks[b] += 1;
        }
    }
    debug_assert_eq!(kicks.iter().map(|&k| k as u32).sum::<u32>(), total);
    kicks
}

pub fn diplomat_generate_key(seed: u64) -> DiplomatKey {
    let mut rng = Rng::new(seed ^ 0x4B52_5948_4100_0021);
    let plain_alpha = perm26(&mut rng);
    let cipher_alpha = perm26(&mut rng);
    let kicks_in = diplomat_kicks(&mut rng, DIPLOMAT_INNER_TOTAL);
    let kicks_out = diplomat_kicks(&mut rng, DIPLOMAT_OUTER_TOTAL);
    DiplomatKey {
        plain_alpha,
        cipher_alpha,
        kicks_in,
        kicks_out,
        seg_in: rng.below(DIPLOMAT_SEGMENTS),
        seg_out: rng.below(DIPLOMAT_SEGMENTS),
        outer_phase: rng.below(26) as u8,
        offset: rng.below(26) as u8,
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct DiplomatTrace {
    pub seg_in: usize,
    pub seg_out: usize,
    pub outer_phase: u8,
    pub offset: u8,
    pub plain: u8,
    pub cipher: u8,
    /// Plaintext letter was in the window: both disks step.
    pub hit: bool,
    pub kick_in: u8,
    /// Outer kick applied after this letter (0 if no hit).
    pub kick_out: u8,
}

/// Sequential run with a chosen start state. Deciphering
/// recovers each plaintext letter first, then applies
/// the same hit rule -- the patent's whole point is
/// that the receiver can tell which button to press.
fn diplomat_run_start(
    plain_alpha: &[u8; 26],
    cipher_alpha: &[u8; 26],
    kicks_in: &[u8; DIPLOMAT_SEGMENTS],
    kicks_out: &[u8; DIPLOMAT_SEGMENTS],
    start: (usize, usize, u8, u8),
    text: &[u8],
    decipher: bool,
    trace: Option<&mut Vec<DiplomatTrace>>,
) -> Vec<u8> {
    let pinv = inv26(plain_alpha);
    let cinv = inv26(cipher_alpha);
    let (mut seg_in, mut seg_out, mut a, mut s) = (
        start.0 % DIPLOMAT_SEGMENTS,
        start.1 % DIPLOMAT_SEGMENTS,
        start.2 as i32,
        start.3 as i32,
    );
    let mut out = Vec::with_capacity(text.len());
    let mut trace = trace;
    for &x in text {
        let (p, c) = if decipher {
            let p = plain_alpha[((cinv[x as usize] as i32 - s).rem_euclid(26)) as usize];
            (p, x)
        } else {
            let c = cipher_alpha[((pinv[x as usize] as i32 + s).rem_euclid(26)) as usize];
            (x, c)
        };
        let col = (pinv[p as usize] as i32 + a).rem_euclid(26) as usize;
        let hit = col < DIPLOMAT_WINDOW;
        let kick_in = kicks_in[seg_in];
        let kick_out = if hit { kicks_out[seg_out] } else { 0 };
        if let Some(t) = trace.as_deref_mut() {
            t.push(DiplomatTrace {
                seg_in,
                seg_out,
                outer_phase: a.rem_euclid(26) as u8,
                offset: s.rem_euclid(26) as u8,
                plain: p,
                cipher: c,
                hit,
                kick_in,
                kick_out,
            });
        }
        out.push(if decipher { p } else { c });
        // Button pressed AFTER the letter (Marks).
        s += kick_in as i32;
        seg_in = (seg_in + 1) % DIPLOMAT_SEGMENTS;
        if hit {
            a -= kick_out as i32;
            s += kick_out as i32;
            seg_out = (seg_out + 1) % DIPLOMAT_SEGMENTS;
        }
    }
    out
}

pub fn diplomat_run(key: &DiplomatKey, text: &[u8], decipher: bool) -> Vec<u8> {
    diplomat_run_start(
        &key.plain_alpha,
        &key.cipher_alpha,
        &key.kicks_in,
        &key.kicks_out,
        (key.seg_in, key.seg_out, key.outer_phase, key.offset),
        text,
        decipher,
        None,
    )
}

pub fn diplomat_trace(key: &DiplomatKey, text: &[u8], decipher: bool) -> Vec<DiplomatTrace> {
    let mut trace = Vec::with_capacity(text.len());
    diplomat_run_start(
        &key.plain_alpha,
        &key.cipher_alpha,
        &key.kicks_in,
        &key.kicks_out,
        (key.seg_in, key.seg_out, key.outer_phase, key.offset),
        text,
        decipher,
        Some(&mut trace),
    );
    trace
}

pub struct DiplomatDemo {
    pub key: DiplomatKey,
    pub plain: Vec<u8>,
    pub cipher: Vec<u8>,
    pub trace: Vec<DiplomatTrace>,
}

pub fn diplomat_demo(seed: u64, len: usize) -> DiplomatDemo {
    let key = diplomat_generate_key(seed);
    let plain = plain_letters(len, crate::machine::seed_offset(seed, 43, 0, 997));
    let trace = diplomat_trace(&key, &plain, false);
    let cipher = trace.iter().map(|t| t.cipher).collect();
    DiplomatDemo { key, plain, cipher, trace }
}

pub fn diplomat_encipher_text(seed: u64, text: &str) -> DiplomatDemo {
    let key = diplomat_generate_key(seed);
    let plain = clean_text(text);
    let trace = diplomat_trace(&key, &plain, false);
    let cipher = trace.iter().map(|t| t.cipher).collect();
    DiplomatDemo { key, plain, cipher, trace }
}

pub fn diplomat_keyspace_rows() -> Vec<KeyspaceRow> {
    let f = log10_fact26();
    vec![
        ks_row_log(
            "Diplomat mixed alphabets (nominal)",
            "(26!)^2",
            2.0 * f,
            "same two rearrangeable rings as the standard machine",
        ),
        ks_row(
            "Diplomat message starts",
            (DIPLOMAT_SEGMENTS * DIPLOMAT_SEGMENTS * 26 * 26) as u128,
            "inner seg x outer seg x outer phase x ring offset; exhaustive component",
        ),
        ks_row_log(
            "Diplomat alphabets + starts (nominal)",
            "(26!)^2 x 195,364",
            2.0 * f + (195_364f64).log10(),
            "kick patterns not counted (seeded here; factory wheels in the patent design)",
        ),
        ks_row(
            "Diplomat window width",
            DIPLOMAT_WINDOW as u128,
            "letters wide, documented patent diagram; hit rate averages 3/26",
        ),
        ks_row(
            "Kryha standard period (contrast)",
            KRYHA_PERIOD as u128,
            "fixed stepping: coincidence 0.0807 at shift 442 (v0.19)",
        ),
        ks_row(
            "Kryha adjustable max period (contrast)",
            1352,
            "26*s max; coincidence 0.0719 at its period (v0.20)",
        ),
    ]
}

pub struct DiplomatStats {
    pub hit_rate: f64,
    pub mean_inner_kick: f64,
    pub mean_outer_kick: f64,
    /// Mean relative ring advance per letter (inner +
    /// hit-weighted outer).
    pub mean_advance: f64,
    /// Longest run of letters with no hit (outer wheel
    /// stationary) in the measured trace.
    pub longest_outer_gap: usize,
    pub coinc17: f64,
    pub coinc442: f64,
    pub coinc676: f64,
    /// Max coincidence over shifts 1..=1500 and its shift.
    pub scan_max: f64,
    pub scan_max_shift: usize,
    /// Max coincidence over multiples of 17 up to 1500
    /// (Marks n.22 residual periodicity check).
    pub scan_max_mult17: f64,
    pub scan_max_mult17_shift: usize,
}

/// Measured on an 8,000-letter seeded demo (lab corpus,
/// disclosed; it wraps at 3,653 letters, so shifts are
/// scanned only to 1,500).
pub fn diplomat_stats(seed: u64) -> DiplomatStats {
    let d = diplomat_demo(seed, 8000);
    let hits = d.trace.iter().filter(|t| t.hit).count();
    let mut longest = 0usize;
    let mut run = 0usize;
    for t in &d.trace {
        if t.hit {
            longest = longest.max(run);
            run = 0;
        } else {
            run += 1;
        }
    }
    longest = longest.max(run);
    let (mut scan_max, mut scan_max_shift) = (0f64, 0usize);
    let (mut scan17, mut scan17_shift) = (0f64, 0usize);
    for shift in 1..=1500usize {
        let c = shift_coincidence(&d.cipher, shift);
        if c > scan_max {
            scan_max = c;
            scan_max_shift = shift;
        }
        if shift % DIPLOMAT_SEGMENTS == 0 && c > scan17 {
            scan17 = c;
            scan17_shift = shift;
        }
    }
    DiplomatStats {
        hit_rate: hits as f64 / d.trace.len() as f64,
        mean_inner_kick: DIPLOMAT_INNER_TOTAL as f64 / DIPLOMAT_SEGMENTS as f64,
        mean_outer_kick: DIPLOMAT_OUTER_TOTAL as f64 / DIPLOMAT_SEGMENTS as f64,
        mean_advance: d.trace.iter().map(|t| (t.kick_in + t.kick_out) as f64).sum::<f64>()
            / d.trace.len() as f64,
        longest_outer_gap: longest,
        coinc17: shift_coincidence(&d.cipher, 17),
        coinc442: shift_coincidence(&d.cipher, 442),
        coinc676: shift_coincidence(&d.cipher, 676),
        scan_max,
        scan_max_shift,
        scan_max_mult17: scan17,
        scan_max_mult17_shift: scan17_shift,
    }
}

pub struct DiplomatErrorStats {
    pub trials: usize,
    /// Fraction of single-letter ciphertext errors whose
    /// garble is exactly one letter (hit decision
    /// unchanged, state stays synchronised).
    pub frac_single: f64,
    /// Mean garble length in letters, capped at the
    /// measurement window (state realignment or window
    /// end, whichever first).
    pub mean_garble: f64,
    /// Fraction realigned (state identical again) within
    /// the window after the error.
    pub frac_resync: f64,
    /// Mean plaintext match % after the error position
    /// over the window.
    pub mean_match_after: f64,
    /// Dropped ciphertext letter: mean match % of the
    /// decipherment against the shifted plaintext over
    /// the window (inner segment phase is then wrong
    /// forever; exact state realignment is impossible).
    pub dropped_match_after: f64,
    pub window: usize,
}

/// Error propagation, measured: corrupt one ciphertext
/// letter (advance it by one) at seeded positions in a
/// 2,000-letter demo, decipher, and track when the
/// decipherer's state (outer segment, outer phase,
/// offset -- inner segment is count-driven and always
/// in phase) realigns with the encipherer's. Also the
/// dropped-letter case. Plaintext-autokey stepping is
/// what makes this interesting: a ciphertext-autokey
/// machine would resync by construction; this one
/// resyncs only if the outer-step count difference
/// happens to compensate.
pub fn diplomat_error_stats(seed: u64) -> DiplomatErrorStats {
    let d = diplomat_demo(seed, 2000);
    let window = 500usize;
    let positions: Vec<usize> = (100..1500).step_by(37).collect();
    let (mut single, mut resync, mut garble_sum, mut match_sum, mut drop_sum) =
        (0usize, 0usize, 0f64, 0f64, 0f64);
    for &pos in &positions {
        let mut bad = d.cipher.clone();
        bad[pos] = (bad[pos] + 1) % 26;
        let back = diplomat_run(&d.key, &bad, true);
        let bt = diplomat_trace(&d.key, &bad, true);
        // Garble length: letters from pos until the state
        // at the START of a letter matches the encipher
        // state again (that letter then deciphers right).
        let mut garble = window;
        let mut aligned = false;
        for i in pos..(pos + window).min(d.plain.len()) {
            if i > pos
                && bt[i].seg_out == d.trace[i].seg_out
                && bt[i].outer_phase == d.trace[i].outer_phase
                && bt[i].offset == d.trace[i].offset
            {
                garble = i - pos;
                aligned = true;
                break;
            }
        }
        if garble == 1 {
            single += 1;
        }
        if aligned {
            resync += 1;
        }
        garble_sum += garble as f64;
        match_sum += match_pct(&back[pos..pos + window], &d.plain[pos..pos + window]);
        // Dropped letter: decipher cipher without pos,
        // compare against plain shifted by one.
        let mut dropped = d.cipher.clone();
        dropped.remove(pos);
        let dback = diplomat_run(&d.key, &dropped, true);
        drop_sum += match_pct(&dback[pos..pos + window], &d.plain[pos + 1..pos + 1 + window]);
    }
    let n = positions.len() as f64;
    DiplomatErrorStats {
        trials: positions.len(),
        frac_single: single as f64 / n,
        mean_garble: garble_sum / n,
        frac_resync: resync as f64 / n,
        mean_match_after: match_sum / n,
        dropped_match_after: drop_sum / n,
        window,
    }
}

/// One interactive error demo: corrupt cipher[pos],
/// return (deciphered, garble length capped at window,
/// resynchronised within window).
pub fn diplomat_error_demo(
    key: &DiplomatKey,
    plain: &[u8],
    cipher: &[u8],
    pos: usize,
) -> (Vec<u8>, usize, bool) {
    if cipher.is_empty() || plain.len() < cipher.len() {
        return (Vec::new(), 0, false);
    }
    let pos = pos.min(cipher.len() - 1);
    let mut bad = cipher.to_vec();
    bad[pos] = (bad[pos] + 1) % 26;
    let back = diplomat_run(key, &bad, true);
    let bt = diplomat_trace(key, &bad, true);
    let et = diplomat_trace(key, plain, false);
    let window = 500.min(plain.len() - pos);
    for i in pos + 1..pos + window {
        if bt[i].seg_out == et[i].seg_out
            && bt[i].outer_phase == et[i].outer_phase
            && bt[i].offset == et[i].offset
        {
            return (back, i - pos, true);
        }
    }
    (back, window, false)
}

pub struct DiplomatDepthStats {
    /// Fraction of positions where two same-key messages
    /// (different plaintexts) share the same relative
    /// offset (same substitution).
    pub offset_agreement: f64,
    pub hit_agreement: f64,
    /// First position where the offsets differ.
    pub first_divergence: usize,
    /// Same key, plaintexts sharing a 100-letter prefix
    /// then differing: offset agreement after position
    /// 100 (state identical until the plaintexts part).
    pub prefix_offset_agreement_after: f64,
    pub prefix_first_divergence: usize,
}

/// Depth behaviour: same key, two plaintexts. Unlike
/// the standard machine (identical keystream, full
/// depth), Diplomat keystreams part as soon as the hit
/// patterns differ.
pub fn diplomat_depth_stats(seed: u64) -> DiplomatDepthStats {
    let key = diplomat_generate_key(seed);
    let n = 2000usize;
    let plain1 = plain_letters(n, crate::machine::seed_offset(seed, 43, 0, 997));
    let plain2 = plain_letters(n, crate::machine::seed_offset(seed, 43, 1800, 3653));
    let t1 = diplomat_trace(&key, &plain1, false);
    let t2 = diplomat_trace(&key, &plain2, false);
    let offset_agreement = t1
        .iter()
        .zip(t2.iter())
        .filter(|(a, b)| a.offset == b.offset)
        .count() as f64
        / n as f64;
    let hit_agreement = t1.iter().zip(t2.iter()).filter(|(a, b)| a.hit == b.hit).count() as f64
        / n as f64;
    let first_divergence = t1
        .iter()
        .zip(t2.iter())
        .position(|(a, b)| a.offset != b.offset)
        .unwrap_or(n);
    // Shared 100-letter prefix, then plain2's tail.
    let mut plain3 = plain1[..100].to_vec();
    plain3.extend_from_slice(&plain2[100..]);
    let t3 = diplomat_trace(&key, &plain3, false);
    let prefix_offset_agreement_after = t1[100..]
        .iter()
        .zip(t3[100..].iter())
        .filter(|(a, b)| a.offset == b.offset)
        .count() as f64
        / (n - 100) as f64;
    let prefix_first_divergence = t1
        .iter()
        .zip(t3.iter())
        .position(|(a, b)| a.offset != b.offset)
        .unwrap_or(n);
    DiplomatDepthStats {
        offset_agreement,
        hit_agreement,
        first_divergence,
        prefix_offset_agreement_after,
        prefix_first_divergence,
    }
}

pub struct DiplomatStartResult {
    pub seg_in: usize,
    pub seg_out: usize,
    pub outer_phase: u8,
    pub offset: u8,
    pub plain: Vec<u8>,
    pub score: f64,
    pub candidates: u64,
    pub exact: bool,
}

/// Exhaustive message start (17 x 17 x 26 x 26 =
/// 195,364): alphabets and both kick patterns known.
/// Chunked by inner segment for the UI; chunk None =
/// all. Scored on the first 200 letters.
pub fn diplomat_attack_start_chunk(
    key: &DiplomatKey,
    cipher: &[u8],
    chunk: Option<usize>,
) -> DiplomatStartResult {
    let score_len = cipher.len().min(200);
    let mut best: Option<DiplomatStartResult> = None;
    let seg_ins: Vec<usize> = match chunk {
        Some(c) => vec![c % DIPLOMAT_SEGMENTS],
        None => (0..DIPLOMAT_SEGMENTS).collect(),
    };
    for seg_in in seg_ins {
        for seg_out in 0..DIPLOMAT_SEGMENTS {
            for a in 0..26u8 {
                for s in 0..26u8 {
                    let plain = diplomat_run_start(
                        &key.plain_alpha,
                        &key.cipher_alpha,
                        &key.kicks_in,
                        &key.kicks_out,
                        (seg_in, seg_out, a, s),
                        &cipher[..score_len],
                        true,
                        None,
                    );
                    let score = english_score(&plain);
                    if best.as_ref().map_or(true, |b| score > b.score) {
                        best = Some(DiplomatStartResult {
                            seg_in,
                            seg_out,
                            outer_phase: a,
                            offset: s,
                            plain,
                            score,
                            candidates: (DIPLOMAT_SEGMENTS * DIPLOMAT_SEGMENTS * 26 * 26) as u64,
                            exact: seg_in == key.seg_in
                                && seg_out == key.seg_out
                                && a == key.outer_phase
                                && s == key.offset,
                        });
                    }
                }
            }
        }
    }
    let mut best = best.unwrap();
    best.plain = diplomat_run_start(
        &key.plain_alpha,
        &key.cipher_alpha,
        &key.kicks_in,
        &key.kicks_out,
        (best.seg_in, best.seg_out, best.outer_phase, best.offset),
        cipher,
        true,
        None,
    );
    best
}

/// Known-plaintext hit-sequence recovery: alphabets and
/// inner kicks/start known, plain+cipher given. The
/// relative offset sequence follows from the alphabets;
/// each offset increment minus the inner kick is the
/// outer kick (hit) or zero (no hit). Returns
/// (true hits, recovered hits, exact increments,
/// increments examined).
pub fn diplomat_known_plaintext(
    key: &DiplomatKey,
    plain: &[u8],
    cipher: &[u8],
) -> (usize, usize, usize, usize) {
    let pinv = inv26(&key.plain_alpha);
    let cinv = inv26(&key.cipher_alpha);
    let offsets: Vec<i32> = plain
        .iter()
        .zip(cipher.iter())
        .map(|(&p, &c)| (cinv[c as usize] as i32 - pinv[p as usize] as i32).rem_euclid(26))
        .collect();
    let trace = diplomat_trace(key, plain, false);
    let (mut true_hits, mut recovered_hits, mut exact) = (0usize, 0usize, 0usize);
    for i in 0..plain.len().saturating_sub(1) {
        let increment = (offsets[i + 1] - offsets[i]).rem_euclid(26);
        let inner = key.kicks_in[(key.seg_in + i) % DIPLOMAT_SEGMENTS] as i32 % 26;
        let outer = (increment - inner).rem_euclid(26);
        let recovered_hit = outer != 0;
        if trace[i].hit {
            true_hits += 1;
        }
        if recovered_hit {
            recovered_hits += 1;
        }
        if recovered_hit == trace[i].hit
            && outer == (trace[i].kick_out as i32 % 26)
        {
            exact += 1;
        }
    }
    (true_hits, recovered_hits, exact, plain.len().saturating_sub(1))
}

/// One alphabet-annealing restart: both mixed alphabets
/// unknown, both kick patterns and all starts known.
/// Scoring is honestly sequential -- every candidate
/// alphabet pair is deciphered letter by letter, the
/// hit rule applied to the candidate plaintext, because
/// the stepping depends on it. There is no fixed shift
/// sequence to precompute, unlike standard/adjustable.
pub fn diplomat_attack_anneal_restart(
    key: &DiplomatKey,
    cipher: &[u8],
    seed: u64,
    iters: usize,
) -> KryhaAnnealResult {
    let decrypt = |pa: &[u8; 26], ca: &[u8; 26]| -> Vec<u8> {
        diplomat_run_start(
            pa,
            ca,
            &key.kicks_in,
            &key.kicks_out,
            (key.seg_in, key.seg_out, key.outer_phase, key.offset),
            cipher,
            true,
            None,
        )
    };
    let mut rng = Rng::new(seed ^ 0x4B52_5948_4100_0022);
    let mut pa = perm26(&mut rng);
    let mut ca = perm26(&mut rng);
    let mut plain = decrypt(&pa, &ca);
    let mut score = english_score(&plain);
    let (mut best_pa, mut best_ca, mut best_plain, mut best_score) =
        (pa, ca, plain.clone(), score);
    let mut evals = 1u64;
    for it in 0..iters {
        let temp = 0.06 * (1.0 - it as f64 / iters as f64) + 0.002;
        let (a, b) = (rng.below(26), rng.below(26));
        if a == b {
            continue;
        }
        let in_plain = rng.below(2) == 0;
        if in_plain {
            pa.swap(a, b);
        } else {
            ca.swap(a, b);
        }
        let cand = decrypt(&pa, &ca);
        let cand_score = english_score(&cand);
        evals += 1;
        let accept = cand_score >= score
            || (rng.next() as f64 / u64::MAX as f64) < ((cand_score - score) / temp).exp();
        if accept {
            plain = cand;
            score = cand_score;
            if score > best_score {
                best_pa = pa;
                best_ca = ca;
                best_plain = plain.clone();
                best_score = score;
            }
        } else if in_plain {
            pa.swap(a, b);
        } else {
            ca.swap(a, b);
        }
    }
    KryhaAnnealResult {
        plain_alpha: best_pa,
        cipher_alpha: best_ca,
        plain: best_plain,
        score: best_score,
        evals,
    }
}

pub fn diplomat_attack_anneal(
    key: &DiplomatKey,
    cipher: &[u8],
    seed: u64,
    restarts: usize,
    iters: usize,
) -> KryhaAnnealResult {
    let mut best: Option<KryhaAnnealResult> = None;
    for r in 0..restarts {
        let res = diplomat_attack_anneal_restart(key, cipher, seed.wrapping_add((r as u64).wrapping_mul(7919)), iters);
        if best.as_ref().map_or(true, |b| res.score > b.score) {
            best = Some(res);
        }
    }
    best.unwrap()
}

// ============================================================
// KRYHA LILIPUT (v0.24.0) -- the pocket model that
// actually sold, and the one with documented wartime
// operational use.
//
// Documented (Marks, Cryptologia 35(2) 2011, verified
// from the paper; Schmeh 2010; Bonhams/museum pages as
// secondary): the Liliput is a pocket-sized mechanical
// version of the LATER (1934) Kryha, interoperable with
// the later desktop (adjustable) model. Some secondary
// sources loosely say "compatible with the Standard";
// Marks is precise, and this lab follows Marks: interop
// is claimed with the adjustable desktop model only,
// never with the early standard machine. Stepping is
// controlled by small pins moved with a steel stylus
// instead of grub screws; same 52-segment adjustable
// control wheel over a 179-tooth drive wheel, same
// sliding mixed alphabets (letters on spring clips,
// rings removable/interchangeable; a Bonhams example
// has four interchangeable number/letter rings, 7 cm
// diameter, pocket-watch form, velvet-lined leather
// case). Wound by a large knob, stepped by a button
// protruding from the bottom. Speed about 90
// letters/min, the slowest model (Bonhams, secondary).
// Survivors about 16 Liliput of about 40 Kryha total
// (Schmeh/Simpson); price 1,600 DM vs Standard 2,000 DM
// (Schmeh); not a commercial success, never mass
// production.
//
// Operational use documented (Marks): SD "Red" network,
// Buenos Aires-Berlin, Jan-Dec 1943. The 28 Feb 1943
// message key: all even numbers closed (26 of 52 holes
// closed, so s=26 stopping points, period exactly
// 676), starting position 1, A opposite A, outer scale
// as in "Bolivar" -- a complete key except the
// components (the two alphabet rings), transmitted via
// another system. Eight messages 28 Feb-12 Mar, about
// 2,300 letters, same key. The US Coast Guard recovered
// the components by punched-card frequency counts per
// secondary alphabet (the pattern was known); the
// Germans stepped BEFORE enciphering the first letter
// (inferred from a flat first attempt). Recovered
// components published by Marks, used verbatim as the
// historical preset below. Later wear caused slipping;
// users closed additional stopping holes at short
// notice. Replaced by Enigma Nov 1943; the Liliput
// solution helped recover Enigma wiring. British
// reading from May 1943.
//
// Provenance boundary, stated plainly: components +
// pin pattern + start + step-before-first-letter are
// documented (Marks). The segment tooth counts of the
// 52-wheel remain a SEEDED reconstruction (the basic
// wheel pattern is not published checkably), so demo
// ciphertext under the historical preset is NOT claimed
// to be historical traffic. The seeded variant (random
// alphabets/pins/teeth) is labelled as such.
//
// Model: the Liliput key wraps the adjustable core
// (KryhaAdjKey) unchanged -- same alphabets, same
// 52/179 wheel, period 26*s. Pins vs screws and pocket
// vs desktop are presentation; the mechanism, and
// therefore interoperability, is identity of the core.
// The historical preset stores the documented setting
// (start hole 1, A opposite A, i.e. offset 0) and the
// step-before-first-letter procedure: the effective
// first-letter state is the documented setting advanced
// by the first kick, exactly what a desktop operator
// with the same key setting and procedure produces.
// Interop is asserted exact in both directions with
// the same effective key.

pub const LILIPUT_HIST_PLAIN: &str = "ESPFITVONALDCHRBGJKMQUWXYZ";
pub const LILIPUT_HIST_CIPHER: &str = "SVGDWMQCJAHTEXRPNFIKUBZLYO";
/// Seed for the historical preset's tooth counts only
/// (seeded reconstruction; see provenance above).
pub const LILIPUT_HIST_TEETH_SEED: u64 = 1943;

fn parse_alpha(s: &str) -> [u8; 26] {
    let mut a = [0u8; 26];
    for (i, b) in s.bytes().enumerate().take(26) {
        a[i] = b - b'A';
    }
    a
}

#[derive(Clone, Debug, PartialEq)]
pub struct LiliputKey {
    /// Effective key in adjustable-core form: alphabets,
    /// teeth, pin pattern (open = stopping point),
    /// effective message start (segment among open pins
    /// + ring offset at the first letter).
    pub inner: KryhaAdjKey,
    /// True for the documented 1943 preset.
    pub historical: bool,
    /// Documented procedure: step before the first
    /// letter (historical preset). The effective start
    /// in `inner` already includes that step.
    pub step_before_first: bool,
    /// Documented start hole, 1-based (historical: 1;
    /// seeded: the effective start hole).
    pub start_hole: usize,
}

impl LiliputKey {
    pub fn stopping_points(&self) -> usize {
        self.inner.stopping_points()
    }
    pub fn period(&self) -> u64 {
        self.inner.period()
    }
    pub fn kicks(&self) -> Vec<u32> {
        self.inner.kicks()
    }
    /// Pin pattern as 52 chars: '1' = open pin (stopping
    /// point), '0' = closed.
    pub fn pins_string(&self) -> String {
        self.inner
            .open
            .iter()
            .map(|&o| if o { '1' } else { '0' })
            .collect()
    }
    /// Effective start hole, 1-based (hole number of the
    /// stopping point the first letter enciphers at).
    pub fn effective_start_hole(&self) -> usize {
        let opens: Vec<usize> = (0..KRYHA_ADJ_HOLES)
            .filter(|&i| self.inner.open[i])
            .collect();
        if opens.is_empty() {
            1
        } else {
            opens[self.inner.seg % opens.len()] + 1
        }
    }
}

/// Seeded Liliput key: random alphabets, teeth and pin
/// pattern with a typical stopping-point count
/// (documented typical use s = 20..30). Labelled
/// reconstruction; the historical preset is the default
/// demo.
pub fn liliput_generate_key(seed: u64) -> LiliputKey {
    let mut rng = Rng::new(seed ^ 0x4B52_5948_4100_0031);
    let plain_alpha = perm26(&mut rng);
    let cipher_alpha = perm26(&mut rng);
    let teeth = adj_teeth(&mut rng);
    let s = 20 + rng.below(11);
    let mut holes: Vec<usize> = (0..KRYHA_ADJ_HOLES).collect();
    rng.shuffle(&mut holes);
    let mut open = [false; KRYHA_ADJ_HOLES];
    for &h in holes.iter().take(s) {
        open[h] = true;
    }
    let seg = rng.below(s);
    let offset = rng.below(26) as u8;
    let inner = KryhaAdjKey {
        plain_alpha,
        cipher_alpha,
        teeth,
        open,
        seg,
        offset,
    };
    let start_hole = {
        let opens: Vec<usize> = (0..KRYHA_ADJ_HOLES).filter(|&i| open[i]).collect();
        opens[seg % opens.len()] + 1
    };
    LiliputKey {
        inner,
        historical: false,
        step_before_first: false,
        start_hole,
    }
}

/// The documented 1943 preset (Marks): published plain/
/// cipher components, all even numbers closed (odd
/// holes open, s=26, period 676), starting position 1,
/// A opposite A (offset 0 at the documented setting --
/// both published components have A at index 9), and
/// the step-before-first-letter procedure, so the
/// effective first-letter state is segment index 1
/// (hole 3) at offset = first kick mod 26. Tooth counts
/// are a seeded reconstruction (seed 1943); demo
/// ciphertext is not claimed as historical traffic.
pub fn liliput_historical_key() -> LiliputKey {
    let mut rng = Rng::new(LILIPUT_HIST_TEETH_SEED ^ 0x4B52_5948_4100_0032);
    let teeth = adj_teeth(&mut rng);
    let mut open = [false; KRYHA_ADJ_HOLES];
    for (i, o) in open.iter_mut().enumerate() {
        // Holes are numbered 1..52; even numbers closed.
        *o = i % 2 == 0;
    }
    let mut inner = KryhaAdjKey {
        plain_alpha: parse_alpha(LILIPUT_HIST_PLAIN),
        cipher_alpha: parse_alpha(LILIPUT_HIST_CIPHER),
        teeth,
        open,
        seg: 0,
        offset: 0,
    };
    // Step before enciphering the first letter: advance
    // past the first stopping point by its kick.
    let first_kick = inner.kicks()[0];
    inner.seg = 1 % inner.stopping_points().max(1);
    inner.offset = (first_kick % 26) as u8;
    LiliputKey {
        inner,
        historical: true,
        step_before_first: true,
        start_hole: 1,
    }
}

pub fn liliput_key(seed: u64, historical: bool) -> LiliputKey {
    if historical {
        liliput_historical_key()
    } else {
        liliput_generate_key(seed)
    }
}

pub fn liliput_shifts(key: &LiliputKey, n: usize) -> Vec<u8> {
    kryha_adj_shifts(&key.inner, n)
}

pub fn liliput_run(key: &LiliputKey, text: &[u8], decipher: bool) -> Vec<u8> {
    kryha_adj_run(&key.inner, text, decipher)
}

/// Interoperability (the documented claim): the same
/// effective key on the adjustable desktop model.
/// Pins vs grub screws change how the pattern is set,
/// not what the machine does.
pub fn liliput_to_adjustable(key: &LiliputKey) -> KryhaAdjKey {
    key.inner.clone()
}

pub fn adjustable_to_liliput(adj: &KryhaAdjKey) -> LiliputKey {
    let opens: Vec<usize> = (0..KRYHA_ADJ_HOLES).filter(|&i| adj.open[i]).collect();
    let start_hole = if opens.is_empty() {
        1
    } else {
        opens[adj.seg % opens.len()] + 1
    };
    LiliputKey {
        inner: adj.clone(),
        historical: false,
        step_before_first: false,
        start_hole,
    }
}

pub struct LiliputDemo {
    pub key: LiliputKey,
    pub plain: Vec<u8>,
    pub cipher: Vec<u8>,
    pub period: u64,
}

pub fn liliput_demo(seed: u64, len: usize, historical: bool) -> LiliputDemo {
    let key = liliput_key(seed, historical);
    let plain = plain_letters(len, crate::machine::seed_offset(seed, 47, 0, 997));
    let cipher = liliput_run(&key, &plain, false);
    let period = key.period();
    LiliputDemo { key, plain, cipher, period }
}

pub fn liliput_encipher_text(seed: u64, text: &str, historical: bool) -> LiliputDemo {
    let key = liliput_key(seed, historical);
    let plain = clean_text(text);
    let cipher = liliput_run(&key, &plain, false);
    let period = key.period();
    LiliputDemo { key, plain, cipher, period }
}

pub fn liliput_keyspace_rows() -> Vec<KeyspaceRow> {
    let f = log10_fact26();
    // C(52,26): patterns with the historical s=26.
    let mut coeff = 1f64;
    for k in 1..=26usize {
        coeff *= (52 - k + 1) as f64 / k as f64;
    }
    vec![
        ks_row_log(
            "Liliput pin patterns (all)",
            "2^52",
            52.0 * 2f64.log10(),
            "each of 52 pins open/closed with the stylus; same count as desktop screws",
        ),
        ks_row_log(
            "Liliput patterns with s=26 (1943 key shape)",
            "C(52,26)",
            coeff.log10(),
            "half the holes closed, as in the 28 Feb 1943 key (even numbers closed)",
        ),
        ks_row_log(
            "Liliput alphabets / components (nominal)",
            "(26!)^2",
            2.0 * f,
            "two interchangeable mixed-alphabet rings; the part the Coast Guard recovered",
        ),
        ks_row_log(
            "Liliput nominal (alphabets x pins)",
            "(26!)^2 x 2^52",
            2.0 * f + 52.0 * 2f64.log10(),
            "identical nominal count to the adjustable desktop model (interop cuts both ways)",
        ),
        ks_row(
            "Liliput message starts (historical s=26)",
            676,
            "stopping point x ring offset = period; exhaustive given components+pattern",
        ),
        ks_row(
            "Liliput period (max, s=52)",
            1352,
            "26*s, s = open pins; total kick fixed 179 = 23 mod 26",
        ),
    ]
}

/// Eight same-key messages totalling exactly 2,300
/// letters, the documented 28 Feb-12 Mar 1943 depth
/// shape (8 messages, about 2,300 letters, same key;
/// each message starts at the key's start, as the
/// transmitted key specified starting position 1).
/// Plaintexts are lab corpus at spaced offsets,
/// disclosed; lengths are ours summing to 2,300.
pub const LILIPUT_DEPTH_LENGTHS: [usize; 8] = [312, 287, 301, 264, 298, 276, 290, 272];

pub struct LiliputDepth {
    pub plains: Vec<Vec<u8>>,
    pub ciphers: Vec<Vec<u8>>,
    pub total: usize,
}

pub fn liliput_depth_messages(key: &LiliputKey) -> LiliputDepth {
    let mut plains = Vec::new();
    let mut ciphers = Vec::new();
    let mut total = 0usize;
    for (i, &len) in LILIPUT_DEPTH_LENGTHS.iter().enumerate() {
        let plain = plain_letters(len, (i * 431 + 97) % 3653);
        let cipher = liliput_run(key, &plain, false);
        total += len;
        plains.push(plain);
        ciphers.push(cipher);
    }
    LiliputDepth { plains, ciphers, total }
}

pub struct LiliputSecondaryStats {
    /// Secondary alphabets present (distinct ring
    /// offsets reached; at most 26).
    pub groups: usize,
    pub min_group: usize,
    pub max_group: usize,
    /// Mean index of coincidence within secondary
    /// alphabets (letters sharing one ring offset share
    /// one substitution; English ~0.066, random 0.0385).
    pub mean_ioc: f64,
    /// Frequency counts per secondary alphabet:
    /// counts[offset][cipher letter]. This is the
    /// punched-card table the Coast Guard worked from.
    pub counts: [[u32; 26]; 26],
}

/// Secondary-alphabet labelling given pin pattern +
/// start (both documented as known to the Coast Guard):
/// every ciphertext letter is sorted by the ring offset
/// it was enciphered at. Letters in one group share one
/// substitution, so each group's frequency profile is a
/// shifted copy of the plaintext profile -- the counts
/// from which the components were recovered in 1943.
pub fn liliput_secondary_stats(key: &LiliputKey, ciphers: &[Vec<u8>]) -> LiliputSecondaryStats {
    let mut counts = [[0u32; 26]; 26];
    for cipher in ciphers {
        let shifts = liliput_shifts(key, cipher.len());
        for (&c, &s) in cipher.iter().zip(shifts.iter()) {
            counts[s as usize][c as usize] += 1;
        }
    }
    let (mut groups, mut min_group, mut max_group) = (0usize, usize::MAX, 0usize);
    let mut ioc_sum = 0f64;
    for row in counts.iter() {
        let n: u32 = row.iter().sum();
        if n < 2 {
            continue;
        }
        groups += 1;
        min_group = min_group.min(n as usize);
        max_group = max_group.max(n as usize);
        let num: u32 = row.iter().map(|&c| c * c.saturating_sub(1)).sum();
        ioc_sum += num as f64 / (n * (n - 1)) as f64;
    }
    LiliputSecondaryStats {
        groups,
        min_group: if groups == 0 { 0 } else { min_group },
        max_group,
        mean_ioc: if groups == 0 { 0.0 } else { ioc_sum / groups as f64 },
        counts,
    }
}

/// Component exactness up to the ring-rotation
/// equivalence (rotating both components by the same
/// amount changes nothing enciphered): returns
/// (plain matches /26, cipher matches /26, rotation)
/// at the best rotation.
pub fn liliput_component_match(
    rec_plain: &[u8; 26],
    rec_cipher: &[u8; 26],
    key: &LiliputKey,
) -> (usize, usize, usize) {
    let mut best = (0usize, 0usize, 0usize);
    for t in 0..26usize {
        let pm = (0..26)
            .filter(|&i| rec_plain[i] == key.inner.plain_alpha[(i + t) % 26])
            .count();
        let cm = (0..26)
            .filter(|&i| rec_cipher[i] == key.inner.cipher_alpha[(i + t) % 26])
            .count();
        if pm + cm > best.0 + best.1 {
            best = (pm, cm, t);
        }
    }
    best
}

pub struct LiliputDepthResult {
    pub plain_alpha: [u8; 26],
    pub cipher_alpha: [u8; 26],
    /// Recovered plaintext, messages concatenated.
    pub plain: Vec<u8>,
    pub score: f64,
    pub evals: u64,
    pub match_pct: f64,
    pub component_plain: usize,
    pub component_cipher: usize,
    pub component_rotation: usize,
}

/// One depth-attack restart, Coast Guard scope: pin
/// pattern + start known (so every letter's secondary
/// alphabet is labelled), components unknown. The 1943
/// recovery used punched-card frequency counts per
/// secondary alphabet; the lab keeps that labelling and
/// refines the components by annealing over both rings
/// scored on the depth -- a modern reconstruction under
/// the documented knowns, stated as such.
pub fn liliput_depth_attack_restart(
    key: &LiliputKey,
    depth: &LiliputDepth,
    seed: u64,
    iters: usize,
) -> LiliputDepthResult {
    let mut shifts = Vec::with_capacity(depth.total);
    let mut cipher = Vec::with_capacity(depth.total);
    let mut plain = Vec::with_capacity(depth.total);
    for (p, c) in depth.plains.iter().zip(depth.ciphers.iter()) {
        shifts.extend(liliput_shifts(key, c.len()));
        cipher.extend_from_slice(c);
        plain.extend_from_slice(p);
    }
    let atk = kryha_anneal_shifts(&shifts, &cipher, seed, iters);
    let (cp, cc, rot) =
        liliput_component_match(&atk.plain_alpha, &atk.cipher_alpha, key);
    LiliputDepthResult {
        plain_alpha: atk.plain_alpha,
        cipher_alpha: atk.cipher_alpha,
        match_pct: match_pct(&atk.plain, &plain),
        plain: atk.plain,
        score: atk.score,
        evals: atk.evals,
        component_plain: cp,
        component_cipher: cc,
        component_rotation: rot,
    }
}

pub fn liliput_depth_attack(
    key: &LiliputKey,
    depth: &LiliputDepth,
    seed: u64,
    restarts: usize,
    iters: usize,
) -> LiliputDepthResult {
    let mut best: Option<LiliputDepthResult> = None;
    for r in 0..restarts {
        let res = liliput_depth_attack_restart(key, depth, seed.wrapping_add((r as u64).wrapping_mul(7919)), iters);
        if best.as_ref().map_or(true, |b| res.score > b.score) {
            best = Some(res);
        }
    }
    best.unwrap()
}

/// Exhaustive message start given components + pin
/// pattern (period candidates; historical 676).
pub fn liliput_attack_start(key: &LiliputKey, cipher: &[u8]) -> KryhaStartResult {
    kryha_adj_attack_start(&key.inner, cipher)
}

/// Single-message alphabet annealing given pin pattern
/// + start (the adjustable-Kryha problem on the pocket
/// machine; compare adjustable and standard, both 100%
/// at 1,135 on seeds 1924-1931, and at 600 >=97% on 7 of
/// 8 and 4 of 8 seeds respectively).
pub fn liliput_attack_anneal_restart(
    key: &LiliputKey,
    cipher: &[u8],
    seed: u64,
    iters: usize,
) -> KryhaAnnealResult {
    kryha_anneal_shifts(&liliput_shifts(key, cipher.len()), cipher, seed, iters)
}

pub fn liliput_attack_anneal(
    key: &LiliputKey,
    cipher: &[u8],
    seed: u64,
    restarts: usize,
    iters: usize,
) -> KryhaAnnealResult {
    let mut best: Option<KryhaAnnealResult> = None;
    for r in 0..restarts {
        let res = liliput_attack_anneal_restart(key, cipher, seed.wrapping_add((r as u64).wrapping_mul(7919)), iters);
        if best.as_ref().map_or(true, |b| res.score > b.score) {
            best = Some(res);
        }
    }
    best.unwrap()
}

/// Slip model (MODELLED, based on the documented wear:
/// "later wear caused slipping"): the encipherer's
/// wheel slips past one stopping point just before
/// letter `slip_pos`, so that letter and every later
/// letter encipher one segment ahead of where the
/// decipherer expects. Returns (slipped ciphertext,
/// decipherment by an unaware receiver, match % from
/// the slip onward). Segment phase is then wrong for
/// good; whether the ring offset happens to realign is
/// measured, not assumed.
pub fn liliput_slip_demo(
    key: &LiliputKey,
    plain: &[u8],
    slip_pos: usize,
) -> (Vec<u8>, Vec<u8>, f64) {
    let kicks = key.kicks();
    let s = kicks.len();
    let mut shifts = Vec::with_capacity(plain.len());
    let (mut seg, mut off) = (key.inner.seg % s, key.inner.offset as u32);
    for i in 0..plain.len() {
        if i == slip_pos {
            // Slip past one stopping point unlettered.
            off += kicks[seg];
            seg = (seg + 1) % s;
        }
        shifts.push((off % 26) as u8);
        off += kicks[seg];
        seg = (seg + 1) % s;
    }
    let pinv = inv26(&key.inner.plain_alpha);
    let cipher: Vec<u8> = plain
        .iter()
        .zip(shifts.iter())
        .map(|(&p, &sh)| key.inner.cipher_alpha[((pinv[p as usize] + sh) % 26) as usize])
        .collect();
    let back = liliput_run(key, &cipher, true);
    let pos = slip_pos.min(plain.len());
    let m = if pos < plain.len() {
        match_pct(&back[pos..], &plain[pos..])
    } else {
        100.0
    };
    (cipher, back, m)
}

pub struct LiliputSlipStats {
    pub trials: usize,
    /// Mean decipherment match % from the slip onward
    /// (500-letter window), unaware receiver.
    pub mean_match_after: f64,
    pub min_match_after: f64,
    pub max_match_after: f64,
    pub window: usize,
}

pub fn liliput_slip_stats(key: &LiliputKey) -> LiliputSlipStats {
    let plain = plain_letters(2000, 1943 % 997);
    let window = 500usize;
    let positions: Vec<usize> = (100..1400).step_by(37).collect();
    let (mut sum, mut min_m, mut max_m) = (0f64, f64::MAX, 0f64);
    for &pos in &positions {
        let (_, back, _) = liliput_slip_demo(key, &plain, pos);
        let m = match_pct(&back[pos..pos + window], &plain[pos..pos + window]);
        sum += m;
        min_m = min_m.min(m);
        max_m = max_m.max(m);
    }
    LiliputSlipStats {
        trials: positions.len(),
        mean_match_after: sum / positions.len() as f64,
        min_match_after: min_m,
        max_match_after: max_m,
        window,
    }
}

/// Close `extra` additional stopping holes (the
/// documented short-notice wear response), evenly
/// spaced among open pins and never the effective start
/// hole. Period falls by 26 per hole closed; kicks of
/// neighbouring segments merge.
pub fn liliput_close_extra(key: &LiliputKey, extra: usize) -> LiliputKey {
    let start_hole0 = key.effective_start_hole() - 1;
    let opens: Vec<usize> = (0..KRYHA_ADJ_HOLES)
        .filter(|&i| key.inner.open[i] && i != start_hole0)
        .collect();
    let mut inner = key.inner.clone();
    if extra > 0 && !opens.is_empty() {
        for j in 0..extra.min(opens.len()) {
            let hole = opens[(j * opens.len()) / extra.min(opens.len())];
            inner.open[hole] = false;
        }
    }
    // Re-index the start segment among remaining opens.
    let remaining: Vec<usize> = (0..KRYHA_ADJ_HOLES).filter(|&i| inner.open[i]).collect();
    inner.seg = remaining.iter().position(|&h| h == start_hole0).unwrap_or(0);
    LiliputKey {
        inner,
        historical: key.historical,
        step_before_first: key.step_before_first,
        start_hole: key.start_hole,
    }
}

pub struct LiliputCloseRow {
    pub extra_closed: usize,
    pub stopping_points: usize,
    pub period: u64,
    /// Round trip exact when BOTH ends close the holes.
    pub updated_round_trip: bool,
    /// Match % when the receiver still uses the old
    /// pattern (encipher new, decipher old), 2,000
    /// letters.
    pub stale_match_pct: f64,
}

pub fn liliput_close_extra_rows(key: &LiliputKey) -> Vec<LiliputCloseRow> {
    let plain = plain_letters(2000, 1943 % 997);
    [2usize, 4, 6]
        .iter()
        .map(|&extra| {
            let closed = liliput_close_extra(key, extra);
            let cipher = liliput_run(&closed, &plain, false);
            let updated = liliput_run(&closed, &cipher, true) == plain;
            let stale = liliput_run(key, &cipher, true);
            LiliputCloseRow {
                extra_closed: extra,
                stopping_points: closed.stopping_points(),
                period: closed.period(),
                updated_round_trip: updated,
                stale_match_pct: match_pct(&stale, &plain),
            }
        })
        .collect()
}

pub struct KryhaFamilyRow {
    pub name: &'static str,
    pub status: &'static str,
    pub period: String,
    pub keyspace_log10: f64,
    /// Coincidence leak at the period (Diplomat: scan
    /// maximum, no fixed period), measured in core on
    /// the seeded/historical demos stated in `leak_note`.
    pub leak: f64,
    pub leak_note: &'static str,
    pub attack: &'static str,
}

/// The Kryha family as produced, plus the Diplomat
/// labelled unbuilt. Leaks are measured here from the
/// same demos the anchors use (standard 4,420 chars at
/// shift 442; adjustable/Liliput 8,000 chars at their
/// period; Diplomat scan maximum over shifts 1..1,500
/// on 8,000 chars) -- numbers from the core, not copied
/// into the table by hand.
pub fn kryha_family_rows() -> Vec<KryhaFamilyRow> {
    let ks = kryha_keyspace_rows();
    let ka = kryha_adj_keyspace_rows();
    let kl = liliput_keyspace_rows();
    let kd = diplomat_keyspace_rows();
    let std_demo = kryha_demo(1924, 4420);
    let adj_demo = kryha_adj_demo(1924, 8000);
    let lil_demo = liliput_demo(1943, 8000, true);
    let dip = diplomat_stats(1924);
    vec![
        KryhaFamilyRow {
            name: "Kryha Standard (early, produced)",
            status: "produced",
            period: "442".into(),
            keyspace_log10: ks[0].log10,
            leak: shift_coincidence(&std_demo.cipher, 442),
            leak_note: "shift 442, 4,420 chars",
            attack: "alphabet annealing 100% at 1,135 chars (kicks+start known)",
        },
        KryhaFamilyRow {
            name: "Kryha Adjustable desktop (1934, produced)",
            status: "produced",
            period: "26*s, max 1,352".into(),
            keyspace_log10: ka[2].log10 + ka[0].log10,
            leak: shift_coincidence(&adj_demo.cipher, adj_demo.period as usize),
            leak_note: "at period (demo s=23, 598), 8,000 chars",
            attack: "alphabet annealing 100% at 1,135 chars (pattern+start known); at 600, 7 of 8 seeds >=97%",
        },
        KryhaFamilyRow {
            name: "Kryha Liliput (pocket, produced, interoperable with adjustable)",
            status: "produced, pocket",
            period: "26*s, 1943 key 676".into(),
            keyspace_log10: kl[3].log10,
            leak: shift_coincidence(&lil_demo.cipher, lil_demo.period as usize),
            leak_note: "shift 676, historical preset, 8,000 chars",
            attack: "depth: 100% plaintext, components 26/26+26/26 from 8 messages / 2,300 letters (pattern+start known); single-message annealing 100% at 600 chars",
        },
        KryhaFamilyRow {
            name: "Kryha Diplomat (unbuilt, no operational evidence)",
            status: "unbuilt, modelled",
            period: "none (plaintext-dependent)".into(),
            keyspace_log10: kd[2].log10,
            leak: dip.scan_max,
            leak_note: "scan max shifts 1..1,500, 8,000 chars (no fixed period)",
            attack: "alphabet annealing 3.8% at 600 (kicks+starts known); exhaustive start exact given alphabets",
        },
    ]
}

// ============================================================
// ORIGINS CONTRAST (all numbers from core rows above;
// attack lengths are the measured demo lengths at the
// stated scope -- scopes differ, stated per row).

pub struct ContrastRow {
    pub name: &'static str,
    pub period: String,
    pub keyspace_log10: f64,
    pub attack: &'static str,
}

pub fn origins_contrast_rows() -> Vec<ContrastRow> {
    let h1 = hebern1_keyspace_rows();
    let h5 = hebern_keyspace_rows();
    let ks = kryha_keyspace_rows();
    let ka = kryha_adj_keyspace_rows();
    let kd = diplomat_keyspace_rows();
    vec![
        ContrastRow {
            name: "Hebern single-rotor (1921 patent)",
            period: "26".into(),
            keyspace_log10: h1[2].log10,
            attack: "wiring annealing 100% at 200 chars, ciphertext-only",
        },
        ContrastRow {
            name: "Kryha standard (1924)",
            period: "442".into(),
            keyspace_log10: ks[0].log10,
            attack: "alphabet annealing 100% at 1,135 chars (kicks+start known)",
        },
        ContrastRow {
            name: "Kryha adjustable (1934 model)",
            period: "26*s, max 1,352".into(),
            keyspace_log10: ka[2].log10 + ka[0].log10,
            attack: "alphabet annealing 100% at 1,135 chars demo (600: 7 of 8 seeds); leak moves, not removed",
        },
        ContrastRow {
            name: "Kryha Liliput pocket (1943 preset)",
            period: "26*s, hist. 676".into(),
            keyspace_log10: liliput_keyspace_rows()[3].log10,
            attack: "depth 100%, components exact, 8 messages / 2,300 letters (pattern+start known); interoperable with adjustable desktop",
        },
        ContrastRow {
            name: "Kryha Diplomat autokey (1931 patent, modelled)",
            period: "none (plaintext-dependent)".into(),
            keyspace_log10: kd[2].log10,
            attack: "alphabet annealing 3.8% at 600 (kicks+starts known); exhaustive start exact given alphabets",
        },
        ContrastRow {
            name: "Hebern five-rotor (1923)",
            period: "16,900".into(),
            keyspace_log10: h5[3].log10,
            attack: "exhaustive moving starts exact at 200 chars (static/control known)",
        },
        ContrastRow {
            name: "Enigma I (successor)",
            period: "16,900".into(),
            keyspace_log10: ks[4].log10,
            attack: "hill-climb 100% at 600 chars (order+rings known, v0.1)",
        },
    ]
}
