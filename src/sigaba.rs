//! SIGABA / ECM Mark II (US Army Converter M-134-C, Navy
//! CSP-889) -- the other Allied machine never broken in service
//! (labelled narrative; measured resistance under stated
//! attacks/budgets is the deliverable, never "unbreakable").
//!
//! Historical model (structure and fixed wiring as documented
//! in the declassified descriptions: Pekelney's emulation from
//! the USS Pampanito machine, the CSP 1100(C) manual stepping
//! rule as reported in secondary sources, Stamp/Chan SIGABA
//! cryptanalysis papers, and standard histories):
//!
//! * Fifteen rotors in three banks of five. CIPHER bank: five
//!   26-contact rotors, NO reflector and no plugboard --
//!   encipher and decipher are different switch positions
//!   (signal left-to-right enciphers, right-to-left deciphers
//!   in this model's stated convention). Self-encipherment is
//!   therefore possible, at about 1/26 (measured).
//! * CONTROL bank: five 26-contact rotors; the two end rotors
//!   are stationary, the centre rotor steps every letter, its
//!   right neighbour once per 26, its left neighbour once per
//!   676 -- an odometer with the fast wheel in the middle.
//!   Carry when a wheel steps O->N (forward orientation, which
//!   moves through the alphabet in reverse) or O->P (reversed
//!   orientation). Four inputs, F G H I, are live on every
//!   letter; the four output contacts are gathered into nine
//!   bunches feeding nine of the ten index inputs (input 0
//!   dead): 1:B 2:C 3:DE 4:FGH 5:IJK 6:LMNO 7:PQRST
//!   8:UVWXYZ 9:A.
//! * INDEX bank: five small 10-contact rotors, stationary
//!   during a message, set by hand (daily settings; order
//!   later fixed). Their ten outputs are paired to the five
//!   cipher-rotor stepping magnets by the fixed wiring
//!   INDEX_MAG = [1,5,5,4,4,3,3,2,2,1] (Pekelney emulation).
//!   Exactly four live signals enter the maze and none is
//!   discarded, so 1-4 cipher rotors step after each letter --
//!   irregular stepping driven by rotors, Rowlett's idea.
//! * Cipher and control rotors are interchangeable, chosen
//!   from a set of ten, and can be inserted reversed (modelled
//!   as inverse wiring + reversed stepping direction).
//! * WIRING PROVENANCE: the index-rotor wiring below is the
//!   published table ("a wiring used at one time", interval
//!   method); no 26-contact SIGABA rotor wiring specimen is
//!   preserved in the sources used, so cipher/control wirings
//!   are SEEDED RECONSTRUCTIONS, labelled. Bunching, magnet
//!   pairing, stepping rule and indicator procedure are
//!   documented; magnet numbering left-to-right is this
//!   model's stated convention.
//! * Procedure modelled (labelled): daily key = rotor
//!   selection/order/orientation in cipher+control banks and
//!   index order/positions. Message: operator picks a random
//!   five-letter indicator; from the zeroized OOOOO/OOOOO
//!   state the control rotors are advanced individually (setup
//!   keys) to spell the indicator, and during setup the cipher
//!   rotors step electrically exactly as in encipherment -- so
//!   the indicator specifies the control start in the clear
//!   while the cipher start is, in effect, enciphered. Exact
//!   setup press order is this model's stated form.
//!
//! Attack scope, honestly: wiring/order/orientation and index
//! setting assumed known (captured machine + daily key) unless
//! stated. (1) Crib search with the stepping sequence known
//! (control start from the indicator, index known): exhaustive
//! over the 26^5 cipher starts with early-exit crib matching --
//! stops vs crib length measured, truth included. (2) Same
//! crib search with a wrong stepping sequence (control start
//! off by one): measured zero stops -- the menu-loop argument
//! in numbers: with stepping unknown, a crib of length L is
//! consistent with any of 30^L stepping-mask sequences (30 =
//! nonempty subsets of 5 rotors of size <=4), so Bombe-style
//! contradiction has nothing fixed to contradict. (3)
//! Ciphertext-only annealing over cipher starts (control
//! known) and over cipher+control starts: measured failure at
//! lab lengths. Known-plaintext depth attacks on the wiring
//! itself are out of scope, stated.

use crate::machine::{clean_text, Rng};
use crate::purple::{english_score, plain_letters};

/// Published index-rotor wiring (input 0..9 -> output), the
/// table recorded from the Pampanito-era sources; interval
/// method, duplicated interval -3. Rotor ids 1..5 -> rows 0..4.
pub const INDEX_WIRING: [[u8; 10]; 5] = [
    [7, 5, 9, 1, 4, 8, 2, 6, 3, 0],
    [3, 8, 1, 0, 5, 9, 2, 7, 6, 4],
    [4, 0, 8, 6, 1, 5, 3, 2, 9, 7],
    [3, 9, 8, 0, 5, 2, 6, 1, 7, 4],
    [6, 4, 9, 7, 1, 3, 5, 2, 8, 0],
];

/// Fixed wiring: index output contact 0..9 -> stepping magnet
/// 1..5 (Pekelney emulation of the Pampanito machine).
pub const INDEX_MAG: [usize; 10] = [1, 5, 5, 4, 4, 3, 3, 2, 2, 1];

/// Fixed bunching: control output letter A..Z -> index input
/// 1..9 (input 0 is never connected).
pub const BUNCH: [usize; 26] = [
    9, // A
    1, // B
    2, // C
    3, 3, // D E
    4, 4, 4, // F G H
    5, 5, 5, // I J K
    6, 6, 6, 6, // L M N O
    7, 7, 7, 7, 7, // P Q R S T
    8, 8, 8, 8, 8, 8, // U V W X Y Z
];

/// Live control inputs on every letter: F, G, H, I.
pub const CONTROL_INPUTS: [u8; 4] = [5, 6, 7, 8];

/// 26-contact rotor wirings (set of ten). Seeded reconstruction:
/// no specimen wiring preserved in the sources used.
#[derive(Clone, Debug)]
pub struct SigabaWiring {
    pub rotors: [[u8; 26]; 10],
}

pub fn generate_wiring(seed: u64) -> SigabaWiring {
    let mut rng = Rng::new(seed ^ 0x5349_4741_4241_0001); // "SIGABA"
    let mut rotors = [[0u8; 26]; 10];
    for r in rotors.iter_mut() {
        for i in 0..26 {
            r[i] = i as u8;
        }
        rng.shuffle(r);
    }
    SigabaWiring { rotors }
}

/// Daily key. Bank slots left to right.
#[derive(Clone, Debug, PartialEq)]
pub struct SigabaKey {
    pub cipher_order: [usize; 5],
    pub cipher_flip: [bool; 5],
    pub control_order: [usize; 5],
    pub control_flip: [bool; 5],
    /// Index rotor ids 0..4 (published rows) left to right.
    pub index_order: [usize; 5],
    pub index_pos: [u8; 5],
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct SigabaState {
    pub cipher_pos: [u8; 5],
    pub control_pos: [u8; 5],
}

pub fn zeroized() -> SigabaState {
    SigabaState {
        cipher_pos: [14; 5],  // OOOOO
        control_pos: [14; 5], // OOOOO
    }
}

fn rotor_perm(wiring: &SigabaWiring, id: usize, flip: bool) -> [u8; 26] {
    let base = wiring.rotors[id % 10];
    if flip {
        let mut inv = [0u8; 26];
        for (i, &c) in base.iter().enumerate() {
            inv[c as usize] = i as u8;
        }
        inv
    } else {
        base
    }
}

/// Shifted tables for one bank: [slot][offset][x] forward, and
/// inverse. Offset = window position (no ring settings on
/// SIGABA rotors in this model).
struct BankTables {
    fwd: [[[u8; 26]; 26]; 5],
    inv: [[[u8; 26]; 26]; 5],
}

fn bank_tables(wiring: &SigabaWiring, order: [usize; 5], flip: [bool; 5]) -> BankTables {
    let mut fwd = [[[0u8; 26]; 26]; 5];
    let mut inv = [[[0u8; 26]; 26]; 5];
    for slot in 0..5 {
        let w = rotor_perm(wiring, order[slot], flip[slot]);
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
    BankTables { fwd, inv }
}

/// Stepping direction for a rotor slot: forward orientation
/// moves in reverse alphabet order (-1), reversed moves +1.
fn direction(flip: bool) -> i32 {
    if flip {
        1
    } else {
        -1
    }
}

fn add_dir(pos: u8, dir: i32) -> u8 {
    (pos as i32 + dir).rem_euclid(26) as u8
}

/// Advance the control odometer one letter: centre (slot 2,
/// fast) every letter; slot 3 (medium) when fast steps from O;
/// slot 1 (slow) when medium steps from O. Slots 0 and 4 are
/// stationary. Carry is tested on the pre-step window (O).
pub fn step_control(key: &SigabaKey, pos: &mut [u8; 5]) -> [bool; 5] {
    let mut moved = [false; 5];
    let fast_carry = pos[2] == 14; // O
    let med_carry = fast_carry && pos[3] == 14;
    pos[2] = add_dir(pos[2], direction(key.control_flip[2]));
    moved[2] = true;
    if fast_carry {
        pos[3] = add_dir(pos[3], direction(key.control_flip[3]));
        moved[3] = true;
    }
    if med_carry {
        pos[1] = add_dir(pos[1], direction(key.control_flip[1]));
        moved[1] = true;
    }
    moved
}

#[derive(Clone, Debug)]
pub struct MaskInfo {
    /// Which cipher slots step after this letter.
    pub mask: [bool; 5],
    /// Control bank output letters (4 live signals).
    pub control_out: [u8; 4],
    /// Active index inputs (subset of 1..9; 0 always dead).
    pub index_in: [bool; 10],
    /// Active index outputs 0..9.
    pub index_out: [bool; 10],
}

/// The stepping maze: F,G,H,I through the control bank
/// (right to left), bunched to index inputs, through the index
/// bank (left to right), paired to stepping magnets.
pub fn stepping_mask(
    wiring: &SigabaWiring,
    key: &SigabaKey,
    control_pos: [u8; 5],
) -> MaskInfo {
    let ct = bank_tables(wiring, key.control_order, key.control_flip);
    stepping_mask_tables(&ct, key, control_pos)
}

fn stepping_mask_tables(ct: &BankTables, key: &SigabaKey, control_pos: [u8; 5]) -> MaskInfo {
    let mut control_out = [0u8; 4];
    let mut index_in = [false; 10];
    for (k, &input) in CONTROL_INPUTS.iter().enumerate() {
        let mut x = input;
        for slot in [4usize, 3, 2, 1, 0] {
            x = ct.fwd[slot][control_pos[slot] as usize][x as usize];
        }
        control_out[k] = x;
        index_in[BUNCH[x as usize]] = true;
    }
    // Index bank: signal enters leftmost rotor, exits rightmost.
    let mut active = index_in;
    for slot in 0..5 {
        let w = INDEX_WIRING[key.index_order[slot] % 5];
        let off = key.index_pos[slot] % 10;
        let mut next = [false; 10];
        for i in 0..10usize {
            if active[i] {
                // Contact i meets rotor input (i+off), wiring
                // sends it to w[i+off], leaving at output
                // contact (w[i+off]-off) mod 10.
                let out = (w[(i + off as usize) % 10] as i32 - off as i32).rem_euclid(10);
                next[out as usize] = true;
            }
        }
        active = next;
    }
    let mut mask = [false; 5];
    for o in 0..10 {
        if active[o] {
            mask[INDEX_MAG[o] - 1] = true;
        }
    }
    MaskInfo {
        mask,
        control_out,
        index_in,
        index_out: active,
    }
}

#[derive(Clone, Debug)]
pub struct SigabaTrace {
    pub input: u8,
    pub output: u8,
    pub state_before: SigabaState,
    pub state_after: SigabaState,
    pub mask: MaskInfo,
    pub control_moved: [bool; 5],
}

/// Encipher (decipher=false, signal left-to-right through the
/// cipher bank) or decipher (right-to-left, inverse wiring) one
/// letter at the current state, then step: cipher rotors by the
/// mask, control bank by its odometer. Stepping is identical in
/// both modes, so deciphering from the same start inverts
/// encipherment.
pub fn press(
    wiring: &SigabaWiring,
    key: &SigabaKey,
    state: SigabaState,
    input: u8,
    decipher: bool,
) -> SigabaTrace {
    let cipher_t = bank_tables(wiring, key.cipher_order, key.cipher_flip);
    let control_t = bank_tables(wiring, key.control_order, key.control_flip);
    press_tables(&cipher_t, &control_t, key, state, input, decipher)
}

fn press_tables(
    cipher_t: &BankTables,
    control_t: &BankTables,
    key: &SigabaKey,
    state: SigabaState,
    input: u8,
    decipher: bool,
) -> SigabaTrace {
    let mask = stepping_mask_tables(control_t, key, state.control_pos);
    let mut x = input;
    if !decipher {
        for slot in 0..5 {
            x = cipher_t.fwd[slot][state.cipher_pos[slot] as usize][x as usize];
        }
    } else {
        for slot in [4usize, 3, 2, 1, 0] {
            x = cipher_t.inv[slot][state.cipher_pos[slot] as usize][x as usize];
        }
    }
    let mut after = state;
    for slot in 0..5 {
        if mask.mask[slot] {
            after.cipher_pos[slot] =
                add_dir(after.cipher_pos[slot], direction(key.cipher_flip[slot]));
        }
    }
    let control_moved = step_control(key, &mut after.control_pos);
    SigabaTrace {
        input,
        output: x,
        state_before: state,
        state_after: after,
        mask,
        control_moved,
    }
}

pub fn run(
    wiring: &SigabaWiring,
    key: &SigabaKey,
    start: SigabaState,
    text: &[u8],
    decipher: bool,
) -> (Vec<u8>, SigabaState) {
    let cipher_t = bank_tables(wiring, key.cipher_order, key.cipher_flip);
    let control_t = bank_tables(wiring, key.control_order, key.control_flip);
    let mut state = start;
    let mut out = Vec::with_capacity(text.len());
    for &ch in text {
        let tr = press_tables(&cipher_t, &control_t, key, state, ch, decipher);
        state = tr.state_after;
        out.push(tr.output);
    }
    (out, state)
}

/// Indicator setup (modelled form, see module docs): from the
/// zeroized state, advance each control rotor individually to
/// its indicator letter; every setup press steps the cipher
/// rotors electrically via the maze at the current control
/// positions. Returns the message start state (control =
/// indicator, cipher = enciphered-by-setup position).
pub fn setup_from_indicator(
    wiring: &SigabaWiring,
    key: &SigabaKey,
    indicator: [u8; 5],
) -> SigabaState {
    let control_t = bank_tables(wiring, key.control_order, key.control_flip);
    let mut state = zeroized();
    for slot in 0..5 {
        let dir = direction(key.control_flip[slot]);
        while state.control_pos[slot] != indicator[slot] {
            let info = stepping_mask_tables(&control_t, key, state.control_pos);
            for s in 0..5 {
                if info.mask[s] {
                    state.cipher_pos[s] =
                        add_dir(state.cipher_pos[s], direction(key.cipher_flip[s]));
                }
            }
            state.control_pos[slot] = add_dir(state.control_pos[slot], dir);
        }
    }
    state
}

// ------------------------------------------------------------ demo

#[derive(Clone, Debug)]
pub struct SigabaDemo {
    pub wiring: SigabaWiring,
    pub key: SigabaKey,
    pub indicator: [u8; 5],
    pub start: SigabaState,
    pub plain: Vec<u8>,
    pub cipher: Vec<u8>,
}

pub fn generate_key(seed: u64) -> SigabaKey {
    let mut rng = Rng::new(seed ^ 0x5349_4741_4241_0002);
    let mut pool: Vec<usize> = (0..10).collect();
    rng.shuffle(&mut pool);
    let mut cipher_order = [0usize; 5];
    let mut control_order = [0usize; 5];
    cipher_order.copy_from_slice(&pool[0..5]);
    control_order.copy_from_slice(&pool[5..10]);
    let mut cipher_flip = [false; 5];
    let mut control_flip = [false; 5];
    for i in 0..5 {
        cipher_flip[i] = rng.below(2) == 1;
        control_flip[i] = rng.below(2) == 1;
    }
    let mut idx: Vec<usize> = (0..5).collect();
    rng.shuffle(&mut idx);
    let mut index_order = [0usize; 5];
    index_order.copy_from_slice(&idx);
    let mut index_pos = [0u8; 5];
    for p in index_pos.iter_mut() {
        *p = rng.below(10) as u8;
    }
    SigabaKey {
        cipher_order,
        cipher_flip,
        control_order,
        control_flip,
        index_order,
        index_pos,
    }
}

pub fn demo(seed: u64, len: usize) -> SigabaDemo {
    let wiring = generate_wiring(seed);
    let key = generate_key(seed);
    let mut rng = Rng::new(seed ^ 0x5349_4741_4241_0003);
    let mut indicator = [0u8; 5];
    for p in indicator.iter_mut() {
        *p = rng.below(26) as u8;
    }
    let start = setup_from_indicator(&wiring, &key, indicator);
    let plain = plain_letters(len, crate::machine::seed_offset(seed, 43, 0, 997));
    let cipher = run(&wiring, &key, start, &plain, false).0;
    SigabaDemo {
        wiring,
        key,
        indicator,
        start,
        plain,
        cipher,
    }
}

pub fn encipher_text(seed: u64, text: &str) -> SigabaDemo {
    let mut d = demo(seed, 8);
    let plain = clean_text(text);
    if !plain.is_empty() {
        d.cipher = run(&d.wiring, &d.key, d.start, &plain, false).0;
        d.plain = plain;
    }
    d
}

// ------------------------------------------------------------ stats

#[derive(Clone, Debug)]
pub struct SteppingTheory {
    /// P(k cipher rotors step), k=1..4 (index 0 unused, =0),
    /// exact enumeration over all C(26,4) control-output sets
    /// under the random-output model, for this index setting.
    pub dist: [f64; 5],
    /// P(magnet/slot steps) per cipher slot, same enumeration.
    pub per_slot: [f64; 5],
    pub mean_stepping: f64,
}

/// Exact stepping distribution under the model "control bank
/// outputs are a uniform random 4-subset of 26 letters" --
/// enumerated over all 14,950 subsets through the bunching,
/// this key's index bank, and the magnet pairing.
pub fn stepping_theory(key: &SigabaKey) -> SteppingTheory {
    let mut dist_counts = [0u64; 5];
    let mut slot_counts = [0u64; 5];
    let mut total = 0u64;
    for a in 0..26usize {
        for b in (a + 1)..26 {
            for c in (b + 1)..26 {
                for d in (c + 1)..26 {
                    let mut index_in = [false; 10];
                    for letter in [a, b, c, d] {
                        index_in[BUNCH[letter]] = true;
                    }
                    let mut active = index_in;
                    for slot in 0..5 {
                        let w = INDEX_WIRING[key.index_order[slot] % 5];
                        let off = key.index_pos[slot] % 10;
                        let mut next = [false; 10];
                        for i in 0..10usize {
                            if active[i] {
                                let out = (w[(i + off as usize) % 10] as i32 - off as i32)
                                    .rem_euclid(10);
                                next[out as usize] = true;
                            }
                        }
                        active = next;
                    }
                    let mut mask = [false; 5];
                    for o in 0..10 {
                        if active[o] {
                            mask[INDEX_MAG[o] - 1] = true;
                        }
                    }
                    let k = mask.iter().filter(|&&m| m).count();
                    dist_counts[k] += 1;
                    for s in 0..5 {
                        if mask[s] {
                            slot_counts[s] += 1;
                        }
                    }
                    total += 1;
                }
            }
        }
    }
    let mut dist = [0f64; 5];
    let mut per_slot = [0f64; 5];
    for i in 0..5 {
        dist[i] = dist_counts[i] as f64 / total as f64;
        per_slot[i] = slot_counts[i] as f64 / total as f64;
    }
    SteppingTheory {
        dist,
        per_slot,
        mean_stepping: per_slot.iter().sum(),
    }
}

#[derive(Clone, Debug)]
pub struct MeasuredStats {
    pub n: u64,
    /// Measured P(k stepping), k=0..4 (k=0 and k=5 impossible).
    pub dist: [f64; 5],
    pub per_slot_freq: [f64; 5],
    /// Steps taken by each cipher slot over one control period
    /// (17,576 letters from the start state).
    pub steps_per_control_period: [u64; 5],
    /// Full state period: 17,576 x lcm over slots of
    /// 26/gcd(steps_i,26), for this key/start.
    pub full_period: u64,
    /// Self-encipherment rate over the measured run.
    pub self_rate: f64,
}

fn gcd(a: u64, b: u64) -> u64 {
    if b == 0 {
        a
    } else {
        gcd(b, a % b)
    }
}

pub fn measured_stats(
    wiring: &SigabaWiring,
    key: &SigabaKey,
    start: SigabaState,
    n: u64,
) -> MeasuredStats {
    let cipher_t = bank_tables(wiring, key.cipher_order, key.cipher_flip);
    let control_t = bank_tables(wiring, key.control_order, key.control_flip);
    let mut state = start;
    let mut dist_counts = [0u64; 5];
    let mut slot_counts = [0u64; 5];
    let mut self_count = 0u64;
    // Deterministic pseudo-plaintext for the self-rate measure.
    let mut rng = Rng::new(0x5349_4741_4241_5354);
    for _ in 0..n {
        let x = rng.below(26) as u8;
        let tr = press_tables(&cipher_t, &control_t, key, state, x, false);
        if tr.output == x {
            self_count += 1;
        }
        let k = tr.mask.mask.iter().filter(|&&m| m).count();
        dist_counts[k] += 1;
        for s in 0..5 {
            if tr.mask.mask[s] {
                slot_counts[s] += 1;
            }
        }
        state = tr.state_after;
    }
    // Steps per control period from the start state.
    let mut state2 = start;
    let mut steps = [0u64; 5];
    for _ in 0..17_576u64 {
        let info = stepping_mask_tables(&control_t, key, state2.control_pos);
        for s in 0..5 {
            if info.mask[s] {
                steps[s] += 1;
                state2.cipher_pos[s] =
                    add_dir(state2.cipher_pos[s], direction(key.cipher_flip[s]));
            }
        }
        step_control(key, &mut state2.control_pos);
    }
    let mut mult = 1u64;
    for s in 0..5 {
        let need = 26 / gcd(steps[s] % 26, 26);
        mult = mult / gcd(mult, need) * need;
    }
    let mut dist = [0f64; 5];
    let mut per_slot_freq = [0f64; 5];
    for i in 0..5 {
        dist[i] = dist_counts[i] as f64 / n.max(1) as f64;
        per_slot_freq[i] = slot_counts[i] as f64 / n.max(1) as f64;
    }
    MeasuredStats {
        n,
        dist,
        per_slot_freq,
        steps_per_control_period: steps,
        full_period: 17_576 * mult,
        self_rate: self_count as f64 / n.max(1) as f64,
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

pub fn keyspace_rows() -> Vec<KeyspaceRow> {
    let mk = |name, total: u128, note| KeyspaceRow {
        name,
        total,
        log10: (total as f64).log10(),
        note,
    };
    let assign10: u128 = (1..=10u128).product(); // 10!
    vec![
        mk(
            "SIGABA nominal (all key elements)",
            assign10 * 1024 * 120 * 100_000 * 26u128.pow(10),
            "10! rotor assignment x 2^10 orientation x index order 5! x index positions 10^5 x cipher starts 26^5 x control starts 26^5",
        ),
        mk(
            "SIGABA daily key (index + rotor assignment)",
            assign10 * 1024 * 120 * 100_000,
            "as above without message starts; index order later fixed (divide by 120)",
        ),
        mk(
            "SIGABA message key (indicator)",
            26u128.pow(5),
            "five-letter indicator in the clear; cipher start derived by setup stepping",
        ),
        mk(
            "Cipher starts alone (crib-search space)",
            26u128.pow(5),
            "stepping sequence known: exhaustive crib search space measured in the attack",
        ),
        mk(
            "Stepping-mask sequences, 16-char crib",
            30u128.pow(16),
            "30 masks/char (nonempty, <=4 of 5) ^ 16: what unknown stepping does to a Bombe menu",
        ),
    ]
}

/// log10 of the number of stepping-mask sequences for a crib
/// of length L: 30^L.
pub fn mask_sequences_log10(crib_len: usize) -> f64 {
    crib_len as f64 * 30f64.log10()
}

// ------------------------------------------------------------ attack

/// Stepping masks for `n` letters from a control start
/// (control odometer only; cipher positions not needed).
pub fn mask_sequence(
    wiring: &SigabaWiring,
    key: &SigabaKey,
    control_start: [u8; 5],
    n: usize,
) -> Vec<[bool; 5]> {
    let control_t = bank_tables(wiring, key.control_order, key.control_flip);
    let mut pos = control_start;
    let mut out = Vec::with_capacity(n);
    for _ in 0..n {
        out.push(stepping_mask_tables(&control_t, key, pos).mask);
        step_control(key, &mut pos);
    }
    out
}

#[derive(Clone, Debug)]
pub struct CribResult {
    /// Cipher positions at the crib offset consistent with the
    /// crib (stops), in search order.
    pub stops: Vec<[u8; 5]>,
    pub candidates: u64,
}

/// Exhaustive crib search over cipher positions at the crib
/// offset, stepping sequence known (masks supplied). Chunkable
/// by first cipher position (`chunk` = Some(0..25)) for the
/// browser. Early exit: most candidates die on the first crib
/// letter.
pub fn crib_search(
    wiring: &SigabaWiring,
    key: &SigabaKey,
    cipher: &[u8],
    crib: &[u8],
    offset: usize,
    masks: &[[bool; 5]],
    chunk: Option<u8>,
) -> CribResult {
    let cipher_t = bank_tables(wiring, key.cipher_order, key.cipher_flip);
    let dirs: [i32; 5] = [
        direction(key.cipher_flip[0]),
        direction(key.cipher_flip[1]),
        direction(key.cipher_flip[2]),
        direction(key.cipher_flip[3]),
        direction(key.cipher_flip[4]),
    ];
    let cl = crib.len().min(cipher.len().saturating_sub(offset));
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
                            let mut x = crib[i];
                            for slot in 0..5 {
                                x = cipher_t.fwd[slot][pos[slot] as usize][x as usize];
                            }
                            if x != cipher[offset + i] {
                                ok = false;
                                break;
                            }
                            if offset + i < masks.len() {
                                let m = masks[offset + i];
                                for s in 0..5 {
                                    if m[s] {
                                        pos[s] = add_dir(pos[s], dirs[s]);
                                    }
                                }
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
    pub cipher_pos: [u8; 5],
    pub control_pos: [u8; 5],
    pub score: f64,
    pub plain: Vec<u8>,
    pub evals: u64,
}

/// One ciphertext-only annealing restart. Scope: wiring, order,
/// orientation and index setting known. If `unknown_control`,
/// the three moving control positions are annealed too
/// (stationary control slots taken from `known_state`);
/// otherwise the whole control start is known and only the
/// five cipher positions are searched. Measured to fail at lab
/// lengths -- see module docs.
pub fn attack_anneal_restart(
    wiring: &SigabaWiring,
    key: &SigabaKey,
    known_state: SigabaState,
    cipher: &[u8],
    unknown_control: bool,
    seed: u64,
    iters: usize,
) -> AnnealResult {
    let cipher_t = bank_tables(wiring, key.cipher_order, key.cipher_flip);
    let control_t = bank_tables(wiring, key.control_order, key.control_flip);
    let score_len = cipher.len().min(300);
    let ct = &cipher[..score_len];
    let dirs: [i32; 5] = [
        direction(key.cipher_flip[0]),
        direction(key.cipher_flip[1]),
        direction(key.cipher_flip[2]),
        direction(key.cipher_flip[3]),
        direction(key.cipher_flip[4]),
    ];
    // Precompute masks when control is known.
    let known_masks: Vec<[bool; 5]> = if unknown_control {
        Vec::new()
    } else {
        mask_sequence(wiring, key, known_state.control_pos, score_len)
    };
    let eval = |cipher_pos: [u8; 5], control_pos: [u8; 5]| -> f64 {
        let mut pos = cipher_pos;
        let mut cpos = control_pos;
        let mut buf = vec![0u8; score_len];
        for i in 0..score_len {
            let mask = if unknown_control {
                let m = stepping_mask_tables(&control_t, key, cpos).mask;
                step_control(key, &mut cpos);
                m
            } else {
                known_masks[i]
            };
            let mut x = ct[i];
            for slot in [4usize, 3, 2, 1, 0] {
                x = cipher_t.inv[slot][pos[slot] as usize][x as usize];
            }
            buf[i] = x;
            for s in 0..5 {
                if mask[s] {
                    pos[s] = add_dir(pos[s], dirs[s]);
                }
            }
        }
        english_score(&buf)
    };
    let mut rng = Rng::new(seed ^ 0x5349_4741_4241_4154); // "SIGABAAT"
    let mut cipher_pos = [0u8; 5];
    for p in cipher_pos.iter_mut() {
        *p = rng.below(26) as u8;
    }
    let mut control_pos = known_state.control_pos;
    if unknown_control {
        for s in [1usize, 2, 3] {
            control_pos[s] = rng.below(26) as u8;
        }
    }
    let mut cur = eval(cipher_pos, control_pos);
    let mut best = cur;
    let mut best_cipher = cipher_pos;
    let mut best_control = control_pos;
    let mut evals = 1u64;
    let nvars = if unknown_control { 8 } else { 5 };
    for i in 0..iters {
        let frac = i as f64 / iters.max(1) as f64;
        let temp = 0.25 * (0.002f64 / 0.25).powf(frac);
        let var = rng.below(nvars);
        let mut cand_cipher = cipher_pos;
        let mut cand_control = control_pos;
        if var < 5 {
            cand_cipher[var] = rng.below(26) as u8;
            if cand_cipher[var] == cipher_pos[var] {
                continue;
            }
        } else {
            let slot = var - 5 + 1; // control slots 1,2,3
            cand_control[slot] = rng.below(26) as u8;
            if cand_control[slot] == control_pos[slot] {
                continue;
            }
        }
        let s = eval(cand_cipher, cand_control);
        evals += 1;
        let delta = s - cur;
        if delta >= 0.0 || (rng.next() as f64 / u64::MAX as f64) < (delta / temp).exp() {
            cipher_pos = cand_cipher;
            control_pos = cand_control;
            cur = s;
            if s > best {
                best = s;
                best_cipher = cipher_pos;
                best_control = control_pos;
            }
        }
    }
    let plain = run(
        wiring,
        key,
        SigabaState {
            cipher_pos: best_cipher,
            control_pos: best_control,
        },
        cipher,
        true,
    )
    .0;
    AnnealResult {
        cipher_pos: best_cipher,
        control_pos: best_control,
        score: best,
        plain,
        evals,
    }
}

pub fn attack_anneal(
    wiring: &SigabaWiring,
    key: &SigabaKey,
    known_state: SigabaState,
    cipher: &[u8],
    unknown_control: bool,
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
            known_state,
            cipher,
            unknown_control,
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

pub fn match_pct(a: &[u8], b: &[u8]) -> f64 {
    if a.is_empty() {
        return 0.0;
    }
    let m = a.iter().zip(b.iter()).filter(|(x, y)| x == y).count();
    100.0 * m as f64 / a.len() as f64
}
