//! Post-war rotor machines: NEMA (Swiss, in service 1947)
//! and KL-7 / ADONIS (US NSA, 1952). The two designs that
//! learned Enigma's lessons in opposite directions -- NEMA
//! separates wiring from stepping (drive wheels), KL-7
//! descends from CCM/HERMES with re-entry wiring and
//! irregular cam stepping. "Never broken in service" is
//! labelled narrative for both; measured resistance under
//! stated attacks/budgets is the deliverable.
//!
//! NEMA (brief corrected from sources): not 5 cipher +
//! 5 drive wheels. Ten wheels = FOUR contact (cipher)
//! wheels A-F (4 fitted), ONE moving reflector (UKW) and
//! FIVE drive wheels, interleaved on one axle, no
//! plugboard, no wheel flipping. Model follows Sullivan &
//! Weierud, "The Swiss NEMA Cipher Machine", Cryptologia
//! 23(4) 1999, and the Crypto Museum NEMA page:
//! * Positions numbered 1..10 from the right: 1 = red
//!   drive wheel (two notch rings, 22 left / 1 right on
//!   the war machine), 2/4/6/8 contact wheels, 3/5/7/9
//!   drive wheels, 10 = UKW. A drive wheel's notch ring
//!   (left face) governs the contact wheel immediately to
//!   its left; the red wheel's right ring (5 active
//!   notches) gates the slow group via blocking arms at
//!   combined positions C2/C4 (military configuration).
//! * Drive wheels 1, 5, 9 step every letter. Contact
//!   wheels 2, 6 and the UKW step iff the notch ring of
//!   the drive wheel to their right is active at the
//!   lever (offset 10 from the indicating position).
//!   When the red right ring is active at its probing
//!   lever (offset 9), drive wheels 3 and 7 advance and
//!   contact wheels 4 and 8 step iff their drive wheels'
//!   rings are active; otherwise the whole slow group is
//!   blocked. All wheels step backwards (A -> Z -> Y).
//!   This reproduces Sullivan & Weierud's published
//!   26-step sequence (Fig. 7, configuration
//!   12A-13B-14C-15D-22/1 from AAAAAAAAAA) exactly --
//!   asserted in tests, a real published anchor.
//! * Wiring is PUBLISHED and used as published (Crypto
//!   Museum table, measured from wheels; ETW, A-F, UKW),
//!   with the documented 12-position offset between the
//!   window letter and the contact pin. Notch ring
//!   patterns are likewise published (war rings
//!   12,13,14,15,17,18 + red 22/1; training rings
//!   16,19,20,21 + red 23/2, contact wheels A-D only).
//!   Notch counts are coprime to 26 (21/19/17/15/11/23),
//!   the design intent. Foreign Office machine unknown,
//!   not modelled.
//! * Period: the fast group (UKW + contact 6) cycles in
//!   676, the slow group in 17,576, so the machine period
//!   is 17,576 -- far below the 26^5 a naive count
//!   suggests, exactly as Sullivan & Weierud analyse.
//!   Measured over seeded keys in anchors. Reciprocal
//!   (reflector), so no letter enciphers to itself --
//!   Enigma's tell survives.
//! * Key: internal = contact wheel order (4 of 6 = 360)
//!   + notch ring order (4 of 6 = 360); external = ten
//!   window positions (26^10). Nominal log10 19.26.
//!
//! KL-7 / TSEC/KL-7, codenames POLLUX (low) / ADONIS
//! (high), developed by ASA/AFSA, introduced by NSA in
//! 1953 (design 1952), successor to SIGABA via the
//! CCM/HERMES line:
//! * Eight rotors of 36 contacts in a removable cage
//!   (KLK-7), seven movable, the fourth from the left
//!   static. Rotors selected 8 from a set of 12; each
//!   rotor carries an alphabet ring at a key-list offset
//!   and a plastic notch (cam) ring, also offset. Daily
//!   key from printed key list, changed at midnight GMT.
//! * Only 26 lines are letters; the remaining 10 lines
//!   are looped back (re-entry / re-injection): a signal
//!   leaving the cage on a re-entry line re-enters and
//!   passes through the rotor pack again, possibly
//!   several times. Modelled exactly as that iteration
//!   on the 36-line stack permutation; pass-count
//!   distribution measured. Non-reciprocal: encipher /
//!   decipher switch reverses signal direction.
//! * Stepping: cams on the notch rings operate switch
//!   pile-ups controlling solenoids; a rotor is
//!   controlled by several switches, "most complex and
//!   irregular stepping". The exact switch-to-solenoid
//!   wiring is STILL CLASSIFIED and surviving machines
//!   are sanitised, so rotor wiring, cam patterns and
//!   the stepping rule here are SEEDED / MODELLED
//!   RECONSTRUCTIONS, labelled: a CCM-descendant cam
//!   chain (slot 5 from the left steps every letter,
//!   neighbours governed by the cam of the wheel toward
//!   the centre, crossing the static rotor), stated as
//!   convention, not history. Structure (8x36, static
//!   fourth, re-entry, 8-from-12, ring offsets) is
//!   documented (Crypto Museum KL-7; Rijmenants,
//!   History of the TSEC/KL-7; Wikipedia KL-7).
//! * Letters/figures shift, printer, indicator
//!   encipherment and POLLUX/ADONIS procedure detail are
//!   not modelled; letters only, stated.
//!
//! Attack scope, honestly: wiring known unless stated.
//! NEMA: crib search over contact+UKW starts (26^5,
//! drive starts known), annealing over all ten external
//! positions at 600/2,000 chars (German quadgrams).
//! KL-7: component crib search over four starts (36^4,
//! rest known), annealing over the seven movable starts
//! at 600/2,000 (English trigram), period survey with a
//! stated cap (does it fix CCM's 338 short cycle?
//! measured), 338-spacing depth IoC control. Wrong-key
//! negative controls throughout. Joint order-unknown
//! searches out of scope, stated.

use crate::analysis::{quadgram_score, CORPUS};
use crate::machine::{clean_text, Rng};
use crate::purple::{english_score, plain_letters};

// ============================================================ NEMA

/// Published wiring (Crypto Museum table, right side input
/// A-Z): ETW, contact wheels A-F, UKW.
pub const NEMA_ETW: &str = "OBDMWLKJRIHGZAQPYVNUSCXEFT";
pub const NEMA_WIRING: [&str; 6] = [
    "NSKITCOYMVWAUJDRLZXHFQEGPB", // A
    "KJYNTMEHLOZQBWPSXIRFAGUDVC", // B
    "PNFUTEDIZYAHVRWOJSGBQMKCXL", // C
    "WJBEYFUCMDTAZKXPIQHSVLGONR", // D
    "HRQTYVXMNACFUJESWLZIGDPOKB", // E (war only)
    "ZVGEQMUTWLNSHPOAFYIXKBDRJC", // F (war only)
];
pub const NEMA_UKW: &str = "KWPNGHEFVTAZUDYCXSRJMIBQOL";
/// Documented offset: window letter to contact pin.
pub const NEMA_OFFSET: i32 = 12;

/// Published notch ring patterns (1 = active gap).
pub fn nema_notch_ring(id: u8) -> Option<&'static str> {
    Some(match id {
        1 => "01000000010000000010000011",
        2 => "01011001000000001000000000",
        12 => "01111111111100011110111111",
        13 => "11011110011011011101111110",
        14 => "00101111011111111010010101",
        15 => "10011010000010111111010111",
        16 => "11111101111111101111111110",
        17 => "01000001111000001010110110",
        18 => "11111111111110101111111011",
        19 => "11101111000111111111110111",
        20 => "11111101110101010101101111",
        21 => "10111011110111101110100100",
        22 => "11001011001011011110011100",
        23 => "10111111111101111111111110",
        _ => return None,
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NemaVariant {
    /// Operational/war machine: contact A-F, rings
    /// 12,13,14,15,17,18, red 22/1.
    War,
    /// Training machine: contact A-D, rings 16,19,20,21,
    /// red 23/2.
    Training,
}

impl NemaVariant {
    pub fn label(&self) -> &'static str {
        match self {
            NemaVariant::War => "war/operational machine",
            NemaVariant::Training => "training machine",
        }
    }
    fn contact_pool(&self) -> &'static [usize] {
        match self {
            NemaVariant::War => &[0, 1, 2, 3, 4, 5],
            NemaVariant::Training => &[0, 1, 2, 3],
        }
    }
    fn ring_pool(&self) -> &'static [u8] {
        match self {
            NemaVariant::War => &[12, 13, 14, 15, 17, 18],
            NemaVariant::Training => &[16, 19, 20, 21],
        }
    }
    fn red_rings(&self) -> (u8, u8) {
        match self {
            NemaVariant::War => (22, 1),
            NemaVariant::Training => (23, 2),
        }
    }
}

/// NEMA key. `contact`/`rings` are left-to-right as the
/// internal key is written (e.g. 12A-13B-14C-15D: rings
/// [12,13,14,15], contact [A,B,C,D]); `pos` is the ten
/// window positions indexed by machine position 1..10
/// from the right (pos[0] = red drive, pos[9] = UKW).
#[derive(Clone, Debug, PartialEq)]
pub struct NemaKey {
    pub variant: NemaVariant,
    pub contact: [usize; 4],
    pub rings: [u8; 4],
    pub pos: [u8; 10],
}

fn perm26(s: &str) -> [u8; 26] {
    let mut p = [0u8; 26];
    for (i, b) in s.bytes().enumerate() {
        p[i] = b - b'A';
    }
    p
}

fn inv26(p: &[u8; 26]) -> [u8; 26] {
    let mut q = [0u8; 26];
    for (i, &c) in p.iter().enumerate() {
        q[c as usize] = i as u8;
    }
    q
}

/// Shifted table for a wheel at window position `pos`:
/// effective offset pos + 12 (documented).
fn wheel_table(wiring: &[u8; 26]) -> [[[u8; 26]; 26]; 2] {
    let inv = inv26(wiring);
    let mut t = [[[0u8; 26]; 26]; 2];
    for pos in 0..26i32 {
        let off = pos + NEMA_OFFSET;
        for x in 0..26i32 {
            t[0][pos as usize][x as usize] =
                (wiring[(x + off).rem_euclid(26) as usize] as i32 - off).rem_euclid(26) as u8;
            t[1][pos as usize][x as usize] =
                (inv[(x + off).rem_euclid(26) as usize] as i32 - off).rem_euclid(26) as u8;
        }
    }
    t
}

struct NemaTables {
    etw: [u8; 26],
    etw_inv: [u8; 26],
    /// Contact wheels in signal order right-to-left
    /// (machine positions 2,4,6,8).
    contact: [[[[u8; 26]; 26]; 2]; 4],
    ukw: [[[u8; 26]; 26]; 2],
    /// Notch patterns by drive position index (0=red left
    /// ring, 2,4,6,8 = rings left-to-right reversed).
    notch: [[bool; 26]; 10],
    red_right: [bool; 26],
}

fn nema_tables(key: &NemaKey) -> NemaTables {
    // Left-to-right contact[0] sits at machine position 8,
    // contact[3] at position 2. Signal order is position
    // 2,4,6,8 = contact[3],contact[2],contact[1],contact[0].
    let contact = std::array::from_fn(|i| wheel_table(&perm26(NEMA_WIRING[key.contact[3 - i]])));
    let mut notch = [[false; 26]; 10];
    let (red_left, red_right_id) = key.variant.red_rings();
    let set = |notch: &mut [[bool; 26]; 10], idx: usize, id: u8| {
        let pat = nema_notch_ring(id).expect("published ring");
        for (i, b) in pat.bytes().enumerate() {
            notch[idx][i] = b == b'1';
        }
    };
    set(&mut notch, 0, red_left);
    // rings[0] leftmost = drive position 9 (idx 8), etc.
    for i in 0..4 {
        set(&mut notch, 8 - 2 * i, key.rings[i]);
    }
    let mut red_right = [false; 26];
    for (i, b) in nema_notch_ring(red_right_id).unwrap().bytes().enumerate() {
        red_right[i] = b == b'1';
    }
    NemaTables {
        etw: perm26(NEMA_ETW),
        etw_inv: inv26(&perm26(NEMA_ETW)),
        contact,
        ukw: wheel_table(&perm26(NEMA_UKW)),
        notch,
        red_right,
    }
}

/// Stepping mask by machine position index 0..9
/// (positions 1..10 from the right), decided from the
/// pre-step window positions (Sullivan & Weierud rule;
/// lever offset 10, probing lever offset 9).
fn nema_mask(t: &NemaTables, pos: [u8; 10]) -> [bool; 10] {
    let active = |drive_idx: usize| {
        t.notch[drive_idx][(pos[drive_idx] as i32 - 10).rem_euclid(26) as usize]
    };
    let slow = t.red_right[(pos[0] as i32 - 9).rem_euclid(26) as usize];
    let mut mv = [false; 10];
    mv[0] = true; // red drive, every letter
    mv[4] = true; // drive 5
    mv[8] = true; // drive 9
    mv[1] = active(0); // contact 2 <- red left ring
    mv[5] = active(4); // contact 6 <- drive 5
    mv[9] = active(8); // UKW <- drive 9
    if slow {
        mv[2] = true; // drive 3
        mv[6] = true; // drive 7
        mv[3] = active(2); // contact 4 <- drive 3
        mv[7] = active(6); // contact 8 <- drive 7
    }
    mv
}

pub fn nema_step(key: &NemaKey, pos: &mut [u8; 10]) -> [bool; 10] {
    let t = nema_tables(key);
    let mv = nema_mask(&t, *pos);
    for i in 0..10 {
        if mv[i] {
            pos[i] = (pos[i] + 25) % 26; // backwards A->Z
        }
    }
    mv
}

#[derive(Clone, Debug)]
pub struct NemaTrace {
    pub input: u8,
    pub output: u8,
    pub pos_before: [u8; 10],
    pub pos_after: [u8; 10],
    pub moved: [bool; 10],
    /// Letter after ETW, each contact wheel (signal
    /// order), UKW, back through contact wheels, ETW out.
    pub stages: [u8; 11],
}

fn nema_press_tables(
    t: &NemaTables,
    pos: &mut [u8; 10],
    input: u8,
) -> (u8, [bool; 10], [u8; 11]) {
    let moved = nema_mask(t, *pos);
    for i in 0..10 {
        if moved[i] {
            pos[i] = (pos[i] + 25) % 26;
        }
    }
    // Contact wheel window positions in signal order:
    // machine positions 2,4,6,8 = idx 1,3,5,7.
    let cpos = [pos[1], pos[3], pos[5], pos[7]];
    let mut stages = [0u8; 11];
    let mut x = t.etw[input as usize];
    stages[0] = x;
    for i in 0..4 {
        x = t.contact[i][0][cpos[i] as usize][x as usize];
        stages[1 + i] = x;
    }
    x = t.ukw[0][pos[9] as usize][x as usize];
    stages[5] = x;
    for i in (0..4).rev() {
        x = t.contact[i][1][cpos[i] as usize][x as usize];
        stages[9 - i] = x;
    }
    x = t.etw_inv[x as usize];
    stages[10] = x;
    (x, moved, stages)
}

pub fn nema_press(key: &NemaKey, pos: [u8; 10], input: u8) -> NemaTrace {
    let t = nema_tables(key);
    let mut p = pos;
    let (output, moved, stages) = nema_press_tables(&t, &mut p, input);
    NemaTrace {
        input,
        output,
        pos_before: pos,
        pos_after: p,
        moved,
        stages,
    }
}

/// Reciprocal: same operation enciphers and deciphers.
pub fn nema_run(key: &NemaKey, start: [u8; 10], text: &[u8]) -> (Vec<u8>, [u8; 10]) {
    let t = nema_tables(key);
    let mut pos = start;
    let mut out = Vec::with_capacity(text.len());
    for &ch in text {
        out.push(nema_press_tables(&t, &mut pos, ch).0);
    }
    (out, pos)
}

/// Window letters left-to-right as read on the machine.
pub fn nema_windows(pos: &[u8; 10]) -> String {
    (0..10).rev().map(|i| (b'A' + pos[i]) as char).collect()
}

#[derive(Clone, Debug)]
pub struct NemaDemo {
    pub key: NemaKey,
    pub plain: Vec<u8>,
    pub cipher: Vec<u8>,
    pub period: u64,
}

fn german_plain(len: usize, seed: u64) -> Vec<u8> {
    let pool = clean_text(CORPUS);
    let off = crate::machine::seed_offset(seed, 131, 0, pool.len().max(1));
    (0..len).map(|i| pool[(off + i) % pool.len()]).collect()
}

pub fn nema_generate_key(seed: u64, variant: NemaVariant) -> NemaKey {
    let mut rng = Rng::new(seed ^ 0x4E45_4D41_0000_0001); // "NEMA"
    let mut cp: Vec<usize> = variant.contact_pool().to_vec();
    rng.shuffle(&mut cp);
    let mut rp: Vec<u8> = variant.ring_pool().to_vec();
    rng.shuffle(&mut rp);
    let mut pos = [0u8; 10];
    for p in pos.iter_mut() {
        *p = rng.below(26) as u8;
    }
    NemaKey {
        variant,
        contact: [cp[0], cp[1], cp[2], cp[3]],
        rings: [rp[0], rp[1], rp[2], rp[3]],
        pos,
    }
}

pub fn nema_demo(seed: u64, len: usize, variant: NemaVariant) -> NemaDemo {
    let key = nema_generate_key(seed, variant);
    let plain = german_plain(len, seed);
    let cipher = nema_run(&key, key.pos, &plain).0;
    let period = nema_period(&key);
    NemaDemo {
        key,
        plain,
        cipher,
        period,
    }
}

pub fn nema_encipher_text(seed: u64, variant: NemaVariant, text: &str) -> NemaDemo {
    let mut d = nema_demo(seed, 8, variant);
    let plain = clean_text(text);
    if !plain.is_empty() {
        d.cipher = nema_run(&d.key, d.key.pos, &plain).0;
        d.plain = plain;
    }
    d
}

/// Exact stepping period from key.pos (state repeat).
pub fn nema_period(key: &NemaKey) -> u64 {
    let t = nema_tables(key);
    let mut seen = std::collections::HashMap::new();
    let mut pos = key.pos;
    let mut step_no = 0u64;
    loop {
        if let Some(&first) = seen.get(&pos) {
            return step_no - first;
        }
        seen.insert(pos, step_no);
        let mv = nema_mask(&t, pos);
        for i in 0..10 {
            if mv[i] {
                pos[i] = (pos[i] + 25) % 26;
            }
        }
        step_no += 1;
        if step_no > 26u64.pow(5) + 1 {
            return step_no;
        }
    }
}

#[derive(Clone, Debug)]
pub struct NemaSurvey {
    pub trials: usize,
    pub full_17576: usize,
    pub other: usize,
    pub min_period: u64,
    pub max_period: u64,
}

pub fn nema_period_survey(seed: u64, trials: usize, variant: NemaVariant) -> NemaSurvey {
    let mut s = NemaSurvey {
        trials,
        full_17576: 0,
        other: 0,
        min_period: u64::MAX,
        max_period: 0,
    };
    for tr in 0..trials {
        let key = nema_generate_key(seed.wrapping_add((tr as u64 + 1) * 104_729), variant);
        let p = nema_period(&key);
        if p == 17_576 {
            s.full_17576 += 1;
        } else {
            s.other += 1;
        }
        s.min_period = s.min_period.min(p);
        s.max_period = s.max_period.max(p);
    }
    s
}

#[derive(Clone, Debug)]
pub struct NemaStats {
    pub n: u64,
    /// Advance frequency by machine position idx 0..9.
    pub freq: [f64; 10],
    /// Notch-count/26 theory where it applies directly
    /// (fast group); slow group theory is the measured
    /// gate rate, stated in docs.
    pub theory: [f64; 10],
    /// P(k of the 5 wired wheels step), k = 0..5.
    pub dist: [f64; 6],
    pub mean_wired_stepping: f64,
    pub period: u64,
}

pub fn nema_stepping_stats(key: &NemaKey, n: u64) -> NemaStats {
    let t = nema_tables(key);
    let count = |idx: usize| t.notch[idx].iter().filter(|&&b| b).count() as f64 / 26.0;
    let theory = [
        1.0,
        count(0),
        5.0 / 26.0,
        f64::NAN,
        1.0,
        count(4),
        5.0 / 26.0,
        f64::NAN,
        1.0,
        count(8),
    ];
    let mut pos = key.pos;
    let mut counts = [0u64; 10];
    let mut dist_counts = [0u64; 6];
    for _ in 0..n {
        let mv = nema_mask(&t, pos);
        let k = [1usize, 3, 5, 7, 9].iter().filter(|&&i| mv[i]).count();
        dist_counts[k] += 1;
        for i in 0..10 {
            if mv[i] {
                counts[i] += 1;
                pos[i] = (pos[i] + 25) % 26;
            }
        }
    }
    let mut freq = [0f64; 10];
    let mut dist = [0f64; 6];
    for i in 0..10 {
        freq[i] = counts[i] as f64 / n.max(1) as f64;
    }
    for i in 0..6 {
        dist[i] = dist_counts[i] as f64 / n.max(1) as f64;
    }
    NemaStats {
        n,
        freq,
        theory,
        dist,
        mean_wired_stepping: [1usize, 3, 5, 7, 9].iter().map(|&i| freq[i]).sum(),
        period: nema_period(key),
    }
}

// ============================================================ KL-7

pub const KL7_ROTORS: usize = 12;
pub const KL7_SLOTS: usize = 8;
/// Fourth from the left (0-based slot 3) is static.
pub const KL7_STATIC: usize = 3;

#[derive(Clone, Debug)]
pub struct Kl7Rotor {
    /// 36-contact wiring. SEEDED reconstruction: real
    /// wiring is classified / sanitised (see module docs).
    pub wiring: [u8; 36],
    /// Cam (notch ring) pattern. SEEDED reconstruction.
    pub cam: [bool; 36],
}

#[derive(Clone, Debug)]
pub struct Kl7Wiring {
    pub rotors: [Kl7Rotor; KL7_ROTORS],
}

pub fn kl7_generate_wiring(seed: u64) -> Kl7Wiring {
    let mut rng = Rng::new(seed ^ 0x4B4C_3700_0000_0001); // "KL7"
    let rotors: [Kl7Rotor; KL7_ROTORS] = std::array::from_fn(|_| {
        let mut wiring = [0u8; 36];
        for i in 0..36 {
            wiring[i] = i as u8;
        }
        rng.shuffle(&mut wiring);
        // Cam density near 1/2, count stated as modelled.
        let k = 14 + rng.below(9); // 14..=22 active of 36
        let mut cells: Vec<usize> = (0..36).collect();
        rng.shuffle(&mut cells);
        let mut cam = [false; 36];
        for &c in cells.iter().take(k) {
            cam[c] = true;
        }
        Kl7Rotor { wiring, cam }
    });
    Kl7Wiring { rotors }
}

/// Daily/message key, slots left to right.
#[derive(Clone, Debug, PartialEq)]
pub struct Kl7Key {
    pub order: [usize; KL7_SLOTS],
    /// Alphabet ring offset per slot (key list).
    pub ring_off: [u8; KL7_SLOTS],
    /// Notch ring offset per slot (key list).
    pub cam_off: [u8; KL7_SLOTS],
    /// Window/start positions 0..36 (static slot fixed).
    pub start: [u8; KL7_SLOTS],
}

/// Stepping mask (MODELLED reconstruction -- exact KL-7
/// switch wiring is classified): slot 4 (right of the
/// static rotor) steps every letter; each other movable
/// slot is governed by two cam switches (documented:
/// "controlled by several switches"), one toward the
/// centre and one crossed from the far side, combined
/// AND/XOR as stated here. A plain CCM-style chain was
/// measured to collapse to short periods (2,592..279,936
/// over seeded keys) and rejected. The crossed switches do
/// not remove short periods either: over 8 seeded wirings x
/// 12 keys, 21/96 repeat within 200,000 steps, shortest
/// 1,296 (v0.38.2 survey). None comes near CCM's 338.
pub fn kl7_mask(wiring: &Kl7Wiring, key: &Kl7Key, pos: [u8; KL7_SLOTS]) -> [bool; KL7_SLOTS] {
    let cam_active = |slot: usize| {
        let r = &wiring.rotors[key.order[slot] % KL7_ROTORS];
        r.cam[((pos[slot] as usize + key.cam_off[slot] as usize) % 36) as usize]
    };
    let mut mv = [false; KL7_SLOTS];
    mv[4] = true;
    mv[5] = cam_active(4);
    mv[6] = cam_active(5) ^ cam_active(2);
    mv[7] = cam_active(6) & cam_active(1);
    mv[2] = cam_active(4) ^ cam_active(7);
    mv[1] = cam_active(2) & cam_active(5);
    mv[0] = cam_active(1) ^ cam_active(6);
    mv
}

/// True when starts `a` and `b` step to the same windows before
/// the first letter, so they encipher identically from letter one
/// (KL-7 steps before the signal, as modelled). The crossed cam
/// mask is not one-to-one: slots 1, 2, 6, 7 govern each other in a
/// loop, so a position can have two predecessors. Measured: 2,787
/// of 40,000 sampled states (7.0%) and 38 of 400 demo starts have
/// such a twin, always differing in slot 5, 6 or 7 (so the
/// four-slot crib search, which holds those fixed, never meets
/// one); the seven-slot annealing can return one (v0.38.4, D164).
pub fn kl7_equivalent_start(
    wiring: &Kl7Wiring,
    key: &Kl7Key,
    a: [u8; KL7_SLOTS],
    b: [u8; KL7_SLOTS],
) -> bool {
    let step = |mut p: [u8; KL7_SLOTS]| {
        let mv = kl7_mask(wiring, key, p);
        for s in 0..KL7_SLOTS {
            if mv[s] {
                p[s] = (p[s] + 1) % 36;
            }
        }
        p
    };
    step(a) == step(b)
}

struct Kl7Tables {
    fwd: [[[u8; 36]; 36]; KL7_SLOTS],
    inv: [[[u8; 36]; 36]; KL7_SLOTS],
}

fn kl7_tables(wiring: &Kl7Wiring, key: &Kl7Key) -> Kl7Tables {
    let mut fwd = [[[0u8; 36]; 36]; KL7_SLOTS];
    let mut inv = [[[0u8; 36]; 36]; KL7_SLOTS];
    for slot in 0..KL7_SLOTS {
        let w = wiring.rotors[key.order[slot] % KL7_ROTORS].wiring;
        let mut wi = [0u8; 36];
        for (i, &c) in w.iter().enumerate() {
            wi[c as usize] = i as u8;
        }
        for pos in 0..36i32 {
            let off = pos + key.ring_off[slot] as i32;
            for x in 0..36i32 {
                fwd[slot][pos as usize][x as usize] =
                    (w[(x + off).rem_euclid(36) as usize] as i32 - off).rem_euclid(36) as u8;
                inv[slot][pos as usize][x as usize] =
                    (wi[(x + off).rem_euclid(36) as usize] as i32 - off).rem_euclid(36) as u8;
            }
        }
    }
    Kl7Tables { fwd, inv }
}

/// One pass through the cage (36-line permutation at the
/// current positions). Encipher left-to-right, decipher
/// right-to-left through inverse wiring.
fn kl7_pass(t: &Kl7Tables, pos: &[u8; KL7_SLOTS], mut x: u8, decipher: bool) -> u8 {
    if !decipher {
        for slot in 0..KL7_SLOTS {
            x = t.fwd[slot][pos[slot] as usize][x as usize];
        }
    } else {
        for slot in (0..KL7_SLOTS).rev() {
            x = t.inv[slot][pos[slot] as usize][x as usize];
        }
    }
    x
}

#[derive(Clone, Debug)]
pub struct Kl7Trace {
    pub input: u8,
    pub output: u8,
    pub pos_before: [u8; KL7_SLOTS],
    pub pos_after: [u8; KL7_SLOTS],
    pub moved: [bool; KL7_SLOTS],
    /// Re-entry passes through the cage for this letter
    /// (1 = straight through, >1 = looped back).
    pub passes: u32,
    /// Line after each pass (last is the output letter).
    pub pass_lines: Vec<u8>,
}

fn kl7_press_tables(
    wiring: &Kl7Wiring,
    key: &Kl7Key,
    t: &Kl7Tables,
    pos: &mut [u8; KL7_SLOTS],
    input: u8,
    decipher: bool,
) -> (u8, [bool; KL7_SLOTS], Vec<u8>) {
    let moved = kl7_mask(wiring, key, *pos);
    for s in 0..KL7_SLOTS {
        if moved[s] {
            pos[s] = (pos[s] + 1) % 36;
        }
    }
    // Re-entry: lines 26..36 loop back to the cage input;
    // iterate the stack permutation until a letter line
    // (0..26) emerges. Always terminates: following a
    // permutation cycle from a letter line reaches a
    // letter line again.
    let mut lines = Vec::new();
    let mut x = input;
    loop {
        x = kl7_pass(t, pos, x, decipher);
        lines.push(x);
        if x < 26 {
            break;
        }
    }
    (x, moved, lines)
}

pub fn kl7_press(
    wiring: &Kl7Wiring,
    key: &Kl7Key,
    pos: [u8; KL7_SLOTS],
    input: u8,
    decipher: bool,
) -> Kl7Trace {
    let t = kl7_tables(wiring, key);
    let mut p = pos;
    let (output, moved, lines) = kl7_press_tables(wiring, key, &t, &mut p, input, decipher);
    Kl7Trace {
        input,
        output,
        pos_before: pos,
        pos_after: p,
        moved,
        passes: lines.len() as u32,
        pass_lines: lines,
    }
}

pub fn kl7_run(
    wiring: &Kl7Wiring,
    key: &Kl7Key,
    start: [u8; KL7_SLOTS],
    text: &[u8],
    decipher: bool,
) -> (Vec<u8>, [u8; KL7_SLOTS]) {
    let t = kl7_tables(wiring, key);
    let mut pos = start;
    let mut out = Vec::with_capacity(text.len());
    for &ch in text {
        out.push(kl7_press_tables(wiring, key, &t, &mut pos, ch, decipher).0);
    }
    (out, pos)
}

/// Window display: positions 0..36 as A-Z then 0-9
/// (display convention only, stated).
pub fn kl7_windows(pos: &[u8; KL7_SLOTS]) -> String {
    pos.iter()
        .map(|&p| {
            if p < 26 {
                (b'A' + p) as char
            } else {
                (b'0' + p - 26) as char
            }
        })
        .collect()
}

#[derive(Clone, Debug)]
pub struct Kl7Demo {
    pub wiring: Kl7Wiring,
    pub key: Kl7Key,
    pub plain: Vec<u8>,
    pub cipher: Vec<u8>,
    /// Mean re-entry passes per letter on the demo text.
    pub mean_passes: f64,
    pub max_passes: u32,
}

pub fn kl7_generate_key(seed: u64) -> Kl7Key {
    let mut rng = Rng::new(seed ^ 0x4B4C_3700_0000_0002);
    let mut pool: Vec<usize> = (0..KL7_ROTORS).collect();
    rng.shuffle(&mut pool);
    let mut order = [0usize; KL7_SLOTS];
    order.copy_from_slice(&pool[..KL7_SLOTS]);
    let mut ring_off = [0u8; KL7_SLOTS];
    let mut cam_off = [0u8; KL7_SLOTS];
    let mut start = [0u8; KL7_SLOTS];
    for i in 0..KL7_SLOTS {
        ring_off[i] = rng.below(36) as u8;
        cam_off[i] = rng.below(36) as u8;
        start[i] = rng.below(36) as u8;
    }
    Kl7Key {
        order,
        ring_off,
        cam_off,
        start,
    }
}

pub fn kl7_demo(seed: u64, len: usize) -> Kl7Demo {
    let wiring = kl7_generate_wiring(seed);
    let key = kl7_generate_key(seed);
    kl7_demo_with(wiring, key, seed, len)
}

fn kl7_demo_with(wiring: Kl7Wiring, key: Kl7Key, seed: u64, len: usize) -> Kl7Demo {
    let plain = plain_letters(len, crate::machine::seed_offset(seed, 53, 0, 997));
    let t = kl7_tables(&wiring, &key);
    let mut pos = key.start;
    let mut cipher = Vec::with_capacity(len);
    let mut passes = 0u64;
    let mut max_passes = 0u32;
    for &ch in &plain {
        let (out, _, lines) = kl7_press_tables(&wiring, &key, &t, &mut pos, ch, false);
        passes += lines.len() as u64;
        max_passes = max_passes.max(lines.len() as u32);
        cipher.push(out);
    }
    Kl7Demo {
        wiring,
        key,
        plain,
        cipher,
        mean_passes: passes as f64 / len.max(1) as f64,
        max_passes,
    }
}

pub fn kl7_encipher_text(seed: u64, text: &str) -> Kl7Demo {
    let mut d = kl7_demo(seed, 8);
    let plain = clean_text(text);
    if !plain.is_empty() {
        let t = kl7_tables(&d.wiring, &d.key);
        let mut pos = d.key.start;
        let mut cipher = Vec::with_capacity(plain.len());
        let mut passes = 0u64;
        let mut max_passes = 0u32;
        for &ch in &plain {
            let (out, _, lines) = kl7_press_tables(&d.wiring, &d.key, &t, &mut pos, ch, false);
            passes += lines.len() as u64;
            max_passes = max_passes.max(lines.len() as u32);
            cipher.push(out);
        }
        d.mean_passes = passes as f64 / plain.len() as f64;
        d.max_passes = max_passes;
        d.cipher = cipher;
        d.plain = plain;
    }
    d
}

/// Stepping period from key.start, searched to `cap`
/// steps; None = no repeat within cap (lower bound).
pub fn kl7_period_capped(
    wiring: &Kl7Wiring,
    key: &Kl7Key,
    cap: u64,
) -> Option<u64> {
    let mut seen = std::collections::HashMap::new();
    let mut pos = key.start;
    let mut step_no = 0u64;
    loop {
        if let Some(&first) = seen.get(&pos) {
            return Some(step_no - first);
        }
        if step_no >= cap {
            return None;
        }
        seen.insert(pos, step_no);
        let mv = kl7_mask(wiring, key, pos);
        for s in 0..KL7_SLOTS {
            if mv[s] {
                pos[s] = (pos[s] + 1) % 36;
            }
        }
        step_no += 1;
    }
}

#[derive(Clone, Debug)]
pub struct Kl7Survey {
    pub trials: usize,
    pub cap: u64,
    /// Keys whose period repeated within the cap.
    pub repeated: usize,
    pub min_period: Option<u64>,
}

pub fn kl7_period_survey(seed: u64, trials: usize, cap: u64) -> Kl7Survey {
    let wiring = kl7_generate_wiring(seed);
    let mut s = Kl7Survey {
        trials,
        cap,
        repeated: 0,
        min_period: None,
    };
    for tr in 0..trials {
        let key = kl7_generate_key(seed.wrapping_add((tr as u64 + 1) * 104_729));
        if let Some(p) = kl7_period_capped(&wiring, &key, cap) {
            s.repeated += 1;
            s.min_period = Some(s.min_period.map_or(p, |m: u64| m.min(p)));
        }
    }
    s
}

#[derive(Clone, Debug)]
pub struct Kl7Stats {
    pub n: u64,
    pub freq: [f64; KL7_SLOTS],
    /// Cam-density chain theory (centre = 1, each link
    /// multiplies by the governing cam density).
    pub theory: [f64; KL7_SLOTS],
    pub dist: [f64; 9],
    pub mean_stepping: f64,
    pub mean_passes: f64,
    pub pass_dist: [f64; 6],
}

pub fn kl7_stepping_stats(wiring: &Kl7Wiring, key: &Kl7Key, n: u64) -> Kl7Stats {
    let density = |slot: usize| {
        wiring.rotors[key.order[slot] % KL7_ROTORS]
            .cam
            .iter()
            .filter(|&&b| b)
            .count() as f64
            / 36.0
    };
    let mut theory = [0f64; KL7_SLOTS];
    // Naive independence theory for the crossed mask:
    // AND = product, XOR = a+b-2ab of cam densities.
    let xor = |a: f64, b: f64| a + b - 2.0 * a * b;
    theory[4] = 1.0;
    theory[5] = density(4);
    theory[6] = xor(density(5), density(2));
    theory[7] = density(6) * density(1);
    theory[2] = xor(density(4), density(7));
    theory[1] = density(2) * density(5);
    theory[0] = xor(density(1), density(6));
    let t = kl7_tables(wiring, key);
    let plain = plain_letters(n as usize, 7);
    let mut pos = key.start;
    let mut counts = [0u64; KL7_SLOTS];
    let mut dist_counts = [0u64; 9];
    let mut pass_counts = [0u64; 6];
    let mut passes = 0u64;
    for &ch in &plain {
        let (_, moved, lines) = kl7_press_tables(wiring, key, &t, &mut pos, ch, false);
        let k = moved.iter().filter(|&&m| m).count();
        dist_counts[k] += 1;
        passes += lines.len() as u64;
        pass_counts[lines.len().min(5)] += 1;
        for s in 0..KL7_SLOTS {
            if moved[s] {
                counts[s] += 1;
            }
        }
    }
    let mut freq = [0f64; KL7_SLOTS];
    let mut dist = [0f64; 9];
    let mut pass_dist = [0f64; 6];
    for i in 0..KL7_SLOTS {
        freq[i] = counts[i] as f64 / n.max(1) as f64;
    }
    for i in 0..9 {
        dist[i] = dist_counts[i] as f64 / n.max(1) as f64;
    }
    for i in 0..6 {
        pass_dist[i] = pass_counts[i] as f64 / n.max(1) as f64;
    }
    Kl7Stats {
        n,
        freq,
        theory,
        dist,
        mean_stepping: freq.iter().sum(),
        mean_passes: passes as f64 / n.max(1) as f64,
        pass_dist,
    }
}

// ============================================================ keyspace

#[derive(Clone, Debug)]
pub struct KeyspaceRow {
    pub name: &'static str,
    pub total: u128,
    pub log10: f64,
    pub note: &'static str,
}

fn ks_row(name: &'static str, total: u128, note: &'static str) -> KeyspaceRow {
    KeyspaceRow {
        name,
        total,
        log10: (total as f64).log10(),
        note,
    }
}

pub fn nema_keyspace_rows() -> Vec<KeyspaceRow> {
    vec![
        ks_row(
            "NEMA contact wheel orders",
            360,
            "4 contact wheels from 6 (war machine): 6x5x4x3, published count",
        ),
        ks_row(
            "NEMA notch ring orders",
            360,
            "4 notch rings from 6 war rings, red 22/1 fixed, published count",
        ),
        ks_row(
            "NEMA external positions",
            26u128.pow(10),
            "ten window positions; the annealing search space, internal key known",
        ),
        ks_row(
            "NEMA nominal (orders x positions)",
            360 * 360 * 26u128.pow(10),
            "whole war-machine key; period is still only 17,576 (see stats)",
        ),
        ks_row(
            "Enigma K nominal (predecessor)",
            6 * 26u128.pow(7),
            "order x rings x UKW offset x start (v0.12 table, log10 12.10)",
        ),
    ]
}

pub fn kl7_keyspace_rows() -> Vec<KeyspaceRow> {
    let orders: u128 = 12 * 11 * 10 * 9 * 8 * 7 * 6 * 5; // P(12,8)
    vec![
        ks_row(
            "KL-7 rotor orders",
            orders,
            "8 rotors from 12, ordered: P(12,8) (documented set size)",
        ),
        ks_row(
            "KL-7 starts (7 movable)",
            36u128.pow(7),
            "window positions; the annealing search space, daily key known",
        ),
        ks_row(
            "KL-7 nominal (orders x starts)",
            orders * 36u128.pow(7),
            "before alphabet/notch ring offsets (36^16 more, key-list daily key)",
        ),
        ks_row(
            "CCM nominal (ancestor)",
            967_680 * 26u128.pow(5),
            "wheel orders x starts (v0.16 table, log10 13.06)",
        ),
        ks_row(
            "HERMES nominal (ancestor)",
            59_535_360 * 26u128.pow(5),
            "20-rotor orders x starts (v0.16; rotatable cams not counted)",
        ),
        ks_row(
            "SIGABA nominal (ancestor)",
            3_628_800 * 1024 * 120 * 100_000 * 26u128.pow(10),
            "v0.14 table, log10 30.80; KL-7 traded banks for re-entry + cams",
        ),
    ]
}

/// Lineage table CCM -> HERMES -> KL-7 (+ NEMA contrast),
/// numbers from core, conventions stated per row.
pub fn lineage_rows() -> Vec<KeyspaceRow> {
    let mut rows = kl7_keyspace_rows();
    rows.push(ks_row(
        "NEMA nominal (contrast)",
        360 * 360 * 26u128.pow(10),
        "published wiring; period 17,576 despite log10 19.26 keyspace",
    ));
    rows
}

// ============================================================ attacks

pub use crate::ccm::match_pct;

#[derive(Clone, Debug)]
pub struct NemaCribResult {
    pub stops: Vec<[u8; 10]>,
    pub candidates: u64,
}

/// Crib search over contact+UKW window starts (26^5),
/// internal key and drive-wheel starts known. Chunkable
/// by UKW start position for the browser.
pub fn nema_crib_search(
    key: &NemaKey,
    cipher: &[u8],
    crib: &[u8],
    chunk: Option<u8>,
) -> NemaCribResult {
    let t = nema_tables(key);
    let cl = crib.len().min(cipher.len());
    let mut stops = Vec::new();
    let mut candidates = 0u64;
    let ukw_range: Vec<u8> = match chunk {
        Some(c) => vec![c % 26],
        None => (0..26).collect(),
    };
    for &u in &ukw_range {
        for a in 0..26u8 {
            for b in 0..26u8 {
                for c in 0..26u8 {
                    for d in 0..26u8 {
                        candidates += 1;
                        let mut pos = key.pos;
                        pos[9] = u;
                        pos[7] = a;
                        pos[5] = b;
                        pos[3] = c;
                        pos[1] = d;
                        let start = pos;
                        let mut ok = true;
                        for i in 0..cl {
                            if nema_press_tables(&t, &mut pos, crib[i]).0 != cipher[i] {
                                ok = false;
                                break;
                            }
                        }
                        if ok {
                            stops.push(start);
                        }
                    }
                }
            }
        }
    }
    NemaCribResult { stops, candidates }
}

#[derive(Clone, Debug)]
pub struct NemaAnnealResult {
    pub pos: [u8; 10],
    pub score: f64,
    pub plain: Vec<u8>,
    pub evals: u64,
}

/// One ciphertext-only annealing restart over the ten
/// external positions (internal key known), German
/// quadgram scoring on a prefix.
pub fn nema_attack_anneal_restart(
    key: &NemaKey,
    cipher: &[u8],
    seed: u64,
    iters: usize,
) -> NemaAnnealResult {
    let t = nema_tables(key);
    let score_len = cipher.len().min(400);
    let ct = &cipher[..score_len];
    let eval = |start: [u8; 10]| -> f64 {
        let mut pos = start;
        let mut buf = vec![0u8; score_len];
        for i in 0..score_len {
            buf[i] = nema_press_tables(&t, &mut pos, ct[i]).0;
        }
        quadgram_score(&buf)
    };
    let mut rng = Rng::new(seed ^ 0x4E45_4D41_4154_0001);
    let mut pos = [0u8; 10];
    for p in pos.iter_mut() {
        *p = rng.below(26) as u8;
    }
    let mut cur = eval(pos);
    let mut best = cur;
    let mut best_pos = pos;
    let mut evals = 1u64;
    for i in 0..iters {
        let frac = i as f64 / iters.max(1) as f64;
        let temp = 0.25 * (0.002f64 / 0.25).powf(frac);
        let slot = rng.below(10);
        let mut cand = pos;
        cand[slot] = rng.below(26) as u8;
        if cand[slot] == pos[slot] {
            continue;
        }
        let s = eval(cand);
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
    let mut improved = true;
    let mut guard = 0;
    while improved && guard < 6 {
        improved = false;
        guard += 1;
        for slot in 0..10 {
            for v in 0..26u8 {
                if v == best_pos[slot] {
                    continue;
                }
                let mut cand = best_pos;
                cand[slot] = v;
                let s = eval(cand);
                evals += 1;
                if s > best {
                    best = s;
                    best_pos = cand;
                    improved = true;
                }
            }
        }
    }
    let plain = nema_run(key, best_pos, cipher).0;
    NemaAnnealResult {
        pos: best_pos,
        score: best,
        plain,
        evals,
    }
}

pub fn nema_attack_anneal(
    key: &NemaKey,
    cipher: &[u8],
    seed: u64,
    restarts: usize,
    iters: usize,
) -> NemaAnnealResult {
    let mut best: Option<NemaAnnealResult> = None;
    let mut evals = 0u64;
    for r in 0..restarts.max(1) {
        let res = nema_attack_anneal_restart(key, cipher, seed.wrapping_add((r as u64).wrapping_mul(7919)), iters);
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
pub struct Kl7CribResult {
    pub stops: Vec<[u8; KL7_SLOTS]>,
    pub candidates: u64,
}

/// Component crib search over four movable starts
/// (slots 0,1,2,4: 36^4 candidates), daily key and the
/// remaining starts known. Chunkable by slot-0 start.
pub fn kl7_crib_search(
    wiring: &Kl7Wiring,
    key: &Kl7Key,
    cipher: &[u8],
    crib: &[u8],
    chunk: Option<u8>,
) -> Kl7CribResult {
    let t = kl7_tables(wiring, key);
    let cl = crib.len().min(cipher.len());
    let mut stops = Vec::new();
    let mut candidates = 0u64;
    let first_range: Vec<u8> = match chunk {
        Some(c) => vec![c % 36],
        None => (0..36).collect(),
    };
    for &a in &first_range {
        for b in 0..36u8 {
            for c in 0..36u8 {
                for d in 0..36u8 {
                    candidates += 1;
                    let mut pos = key.start;
                    pos[0] = a;
                    pos[1] = b;
                    pos[2] = c;
                    pos[4] = d;
                    let start = pos;
                    let mut ok = true;
                    for i in 0..cl {
                        if kl7_press_tables(wiring, key, &t, &mut pos, crib[i], false).0
                            != cipher[i]
                        {
                            ok = false;
                            break;
                        }
                    }
                    if ok {
                        stops.push(start);
                    }
                }
            }
        }
    }
    Kl7CribResult { stops, candidates }
}

#[derive(Clone, Debug)]
pub struct Kl7AnnealResult {
    pub start: [u8; KL7_SLOTS],
    pub score: f64,
    pub plain: Vec<u8>,
    pub evals: u64,
}

/// One ciphertext-only annealing restart over the seven
/// movable starts (daily key known), English trigram
/// scoring on a prefix.
pub fn kl7_attack_anneal_restart(
    wiring: &Kl7Wiring,
    key: &Kl7Key,
    cipher: &[u8],
    seed: u64,
    iters: usize,
) -> Kl7AnnealResult {
    let t = kl7_tables(wiring, key);
    let score_len = cipher.len().min(400);
    let ct = &cipher[..score_len];
    let movable = [0usize, 1, 2, 4, 5, 6, 7];
    let eval = |start: [u8; KL7_SLOTS]| -> f64 {
        let mut pos = start;
        let mut buf = vec![0u8; score_len];
        for i in 0..score_len {
            buf[i] = kl7_press_tables(wiring, key, &t, &mut pos, ct[i], true).0;
        }
        english_score(&buf)
    };
    let mut rng = Rng::new(seed ^ 0x4B4C_3741_5454_0001);
    let mut start = key.start;
    for &s in &movable {
        start[s] = rng.below(36) as u8;
    }
    let mut cur = eval(start);
    let mut best = cur;
    let mut best_start = start;
    let mut evals = 1u64;
    for i in 0..iters {
        let frac = i as f64 / iters.max(1) as f64;
        let temp = 0.25 * (0.002f64 / 0.25).powf(frac);
        let slot = movable[rng.below(7)];
        let mut cand = start;
        cand[slot] = rng.below(36) as u8;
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
    let mut improved = true;
    let mut guard = 0;
    while improved && guard < 6 {
        improved = false;
        guard += 1;
        for &slot in &movable {
            for v in 0..36u8 {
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
    let plain = kl7_run(wiring, key, best_start, cipher, true).0;
    Kl7AnnealResult {
        start: best_start,
        score: best,
        plain,
        evals,
    }
}

pub fn kl7_attack_anneal(
    wiring: &Kl7Wiring,
    key: &Kl7Key,
    cipher: &[u8],
    seed: u64,
    restarts: usize,
    iters: usize,
) -> Kl7AnnealResult {
    let mut best: Option<Kl7AnnealResult> = None;
    let mut evals = 0u64;
    for r in 0..restarts.max(1) {
        let res = kl7_attack_anneal_restart(wiring, key, cipher, seed.wrapping_add((r as u64).wrapping_mul(7919)), iters);
        evals += res.evals;
        if best.as_ref().map_or(true, |b| res.score > b.score) {
            best = Some(res);
        }
    }
    let mut best = best.unwrap();
    best.evals = evals;
    best
}
