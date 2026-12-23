//! Historically exact Enigma I / M3 / M4 machine.
//!
//! Rotor wirings, notch positions and reflectors are the published
//! historical values (see docs/MODEL.md for sources and caveats).
//! Stepping includes the double-stepping anomaly; the M4 Greek rotor
//! (Beta/Gamma) never steps.

pub const ROTOR_NAMES: [&str; 10] = [
    "I", "II", "III", "IV", "V", "VI", "VII", "VIII", "Beta", "Gamma",
];
/// Forward wiring, contact 0..25 (A..Z) -> letter.
pub const ROTOR_WIRING: [&str; 10] = [
    "EKMFLGDQVZNTOWYHXUSPAIBRCJ", // I
    "AJDKSIRUXBLHWTMCQGZNPYFVOE", // II
    "BDFHJLCPRTXVZNYEIWGAKMUSQO", // III
    "ESOVPZJAYQUIRHXLNFTGKDCMWB", // IV
    "VZBRGITYUPSDNHLXAWMJQOFECK", // V
    "JPGVOUMFYQBENHZRDKASXLICTW", // VI
    "NZJHGRCXMYSWBOUFAIVLPEKQDT", // VII
    "FKQHTLXOCBJSPDZRAMEWNIUYGV", // VIII
    "LEYJVCNIXWPBQMDRTAKZGFUHOS", // Beta (Greek, M4)
    "FSOKANUERHMBTIYCWLQPZXVGJD", // Gamma (Greek, M4)
];
/// Notch positions (window letter at which the rotor to its left is
/// carried on the next keypress). VI-VIII have two notches (Z and M).
pub const ROTOR_NOTCHES: [&[u8]; 10] = [
    &[16],     // I: Q
    &[4],      // II: E
    &[21],     // III: V
    &[9],      // IV: J
    &[25],     // V: Z
    &[25, 12], // VI: Z, M
    &[25, 12], // VII: Z, M
    &[25, 12], // VIII: Z, M
    &[],       // Beta: never steps, no notch
    &[],       // Gamma
];
pub const REFLECTOR_NAMES: [&str; 4] = ["B", "C", "B-thin", "C-thin"];
pub const REFLECTOR_WIRING: [&str; 4] = [
    "YRUHQSLDPXNGOKMIEBFZCWVJAT", // B (wide)
    "FVPJIAOYEDRZXWGCTKUQSBNMHL", // C (wide)
    "ENKQAUYWJICOPBLMDXZVFTHRGS", // B-thin (M4, with Greek rotor)
    "RDOBJNTKVEHMLFCWZAXGYIPSUQ", // C-thin (M4)
];

pub fn wiring_table() -> ([[u8; 26]; 10], [[u8; 26]; 10], [[u8; 26]; 4]) {
    let mut fwd = [[0u8; 26]; 10];
    let mut inv = [[0u8; 26]; 10];
    for r in 0..10 {
        for (i, c) in ROTOR_WIRING[r].bytes().enumerate() {
            fwd[r][i] = c - b'A';
            inv[r][(c - b'A') as usize] = i as u8;
        }
    }
    let mut refl = [[0u8; 26]; 4];
    for r in 0..4 {
        for (i, c) in REFLECTOR_WIRING[r].bytes().enumerate() {
            refl[r][i] = c - b'A';
        }
    }
    (fwd, inv, refl)
}

/// Shifted forward/inverse permutations: table[rotor][offset][x] is the
/// letter leaving a rotor whose (window position - ring setting) = offset.
/// This is the fast path used by the attacks.
pub struct Tables {
    pub fwd: [[[u8; 26]; 26]; 10],
    pub inv: [[[u8; 26]; 26]; 10],
    pub refl: [[u8; 26]; 4],
}
impl Tables {
    pub fn new() -> Self {
        let (w, wi, refl) = wiring_table();
        let mut fwd = [[[0u8; 26]; 26]; 10];
        let mut inv = [[[0u8; 26]; 26]; 10];
        for r in 0..10 {
            for off in 0..26i32 {
                for x in 0..26i32 {
                    fwd[r][off as usize][x as usize] =
                        (w[r][(x + off).rem_euclid(26) as usize] as i32 - off).rem_euclid(26) as u8;
                    inv[r][off as usize][x as usize] =
                        (wi[r][(x + off).rem_euclid(26) as usize] as i32 - off).rem_euclid(26)
                            as u8;
                }
            }
        }
        Tables { fwd, inv, refl }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Settings {
    /// Rotor ids left, middle, right (0..=7 for I..VIII).
    pub rotors: [usize; 3],
    /// M4 Greek rotor: (id 8=Beta/9=Gamma, window position, ring setting).
    pub greek: Option<(usize, u8, u8)>,
    pub reflector: usize, // 0=B 1=C 2=B-thin 3=C-thin
    pub rings: [u8; 3],   // left, middle, right, 0..25
    pub pos: [u8; 3],     // window positions left, middle, right
    pub plug: [u8; 26],   // plugboard involution
}

impl Default for Settings {
    fn default() -> Self {
        Settings {
            rotors: [0, 1, 2],
            greek: None,
            reflector: 0,
            rings: [0, 0, 0],
            pos: [0, 0, 0],
            plug: identity_plug(),
        }
    }
}

pub fn identity_plug() -> [u8; 26] {
    let mut p = [0u8; 26];
    for i in 0..26 {
        p[i] = i as u8;
    }
    p
}

pub fn plug_from_pairs(pairs: &[(u8, u8)]) -> [u8; 26] {
    let mut p = identity_plug();
    for &(a, b) in pairs {
        p[a as usize] = b;
        p[b as usize] = a;
    }
    p
}

pub fn plug_pairs(plug: &[u8; 26]) -> Vec<(u8, u8)> {
    let mut v = Vec::new();
    for a in 0..26u8 {
        let b = plug[a as usize];
        if b > a {
            v.push((a, b));
        }
    }
    v
}

pub fn letters(s: &[u8]) -> String {
    s.iter().map(|&c| (b'A' + c % 26) as char).collect()
}
pub fn clean_text(text: &str) -> Vec<u8> {
    text.bytes()
        .filter(|b| b.is_ascii_alphabetic())
        .map(|b| b.to_ascii_uppercase() - b'A')
        .collect()
}
pub fn group5(s: &str) -> String {
    let mut out = String::new();
    for (i, c) in s.chars().enumerate() {
        if i > 0 && i % 5 == 0 {
            out.push(' ');
        }
        out.push(c);
    }
    out
}

/// One stepping event, applied BEFORE the signal passes (as on the real
/// machine: the keypress first advances the rotors, then lights the lamp).
/// Double-stepping: if the middle rotor is at its notch, middle and left
/// step; if the right rotor is at its notch, the middle steps; the right
/// rotor always steps. Both conditions are tested on the pre-step window.
/// Each pawl stroke moves a rotor at most one position, so with both
/// notches engaged the middle rotor still advances exactly once.
pub fn step(rotors: [usize; 3], pos: &mut [u8; 3]) {
    let mid_notch = ROTOR_NOTCHES[rotors[1]].contains(&pos[1]);
    let right_notch = ROTOR_NOTCHES[rotors[2]].contains(&pos[2]);
    if mid_notch {
        pos[0] = (pos[0] + 1) % 26;
    }
    if mid_notch || right_notch {
        pos[1] = (pos[1] + 1) % 26;
    }
    pos[2] = (pos[2] + 1) % 26;
}

/// Core (rotor+reflector) permutation applied to one letter, no plugboard.
/// `pos` is the window position AFTER stepping for this keypress.
pub fn core_letter(t: &Tables, s: &Settings, pos: [u8; 3], mut x: u8) -> u8 {
    for i in [2usize, 1, 0] {
        let off = (pos[i] + 26 - s.rings[i]) % 26;
        x = t.fwd[s.rotors[i]][off as usize][x as usize];
    }
    if let Some((g, gpos, gring)) = s.greek {
        let off = (gpos + 26 - gring) % 26;
        x = t.fwd[g][off as usize][x as usize];
    }
    x = t.refl[s.reflector][x as usize];
    if let Some((g, gpos, gring)) = s.greek {
        let off = (gpos + 26 - gring) % 26;
        x = t.inv[g][off as usize][x as usize];
    }
    for i in [0usize, 1, 2] {
        let off = (pos[i] + 26 - s.rings[i]) % 26;
        x = t.inv[s.rotors[i]][off as usize][x as usize];
    }
    x
}

pub struct Trace {
    pub input: u8,
    pub output: u8,
    pub pos_before: [u8; 3],
    pub pos_after: [u8; 3],
    /// (stage label, letter) in signal order.
    pub stages: Vec<(&'static str, u8)>,
}

/// Encipher one letter from `s.pos`, returning the full signal-path trace.
/// Does not mutate `s`; caller adopts `trace.pos_after`.
pub fn press(t: &Tables, s: &Settings, input: u8) -> Trace {
    let pos_before = s.pos;
    let mut pos = s.pos;
    step(s.rotors, &mut pos);
    let mut stages: Vec<(&'static str, u8)> = Vec::new();
    let mut x = input;
    stages.push(("key", x));
    x = s.plug[x as usize];
    stages.push(("plugboard in", x));
    let labels_r = ["right rotor", "middle rotor", "left rotor"];
    for (k, i) in [2usize, 1, 0].iter().enumerate() {
        let off = (pos[*i] + 26 - s.rings[*i]) % 26;
        x = t.fwd[s.rotors[*i]][off as usize][x as usize];
        stages.push((labels_r[k], x));
    }
    if let Some((g, gpos, gring)) = s.greek {
        let off = (gpos + 26 - gring) % 26;
        x = t.fwd[g][off as usize][x as usize];
        stages.push(("Greek rotor", x));
    }
    x = t.refl[s.reflector][x as usize];
    stages.push(("reflector", x));
    if let Some((g, gpos, gring)) = s.greek {
        let off = (gpos + 26 - gring) % 26;
        x = t.inv[g][off as usize][x as usize];
        stages.push(("Greek rotor back", x));
    }
    let labels_l = ["left rotor back", "middle rotor back", "right rotor back"];
    for (k, i) in [0usize, 1, 2].iter().enumerate() {
        let off = (pos[*i] + 26 - s.rings[*i]) % 26;
        x = t.inv[s.rotors[*i]][off as usize][x as usize];
        stages.push((labels_l[k], x));
    }
    x = s.plug[x as usize];
    stages.push(("plugboard out / lamp", x));
    Trace {
        input,
        output: x,
        pos_before,
        pos_after: pos,
        stages,
    }
}

/// Encipher (== decipher) a whole text starting at s.pos.
pub fn encipher(t: &Tables, s: &Settings, text: &[u8]) -> (Vec<u8>, [u8; 3]) {
    // Hot path of every search: same signal path as `press`, no trace.
    let mut pos = s.pos;
    let out = text
        .iter()
        .map(|&ch| {
            step(s.rotors, &mut pos);
            s.plug[core_letter(t, s, pos, s.plug[ch as usize]) as usize]
        })
        .collect();
    (out, pos)
}

/// Number of ways to choose `k` disjoint plugboard pairs from 26 letters:
/// 26! / ((26-2k)! k! 2^k).
pub fn plugboard_combinations(k: u32) -> u128 {
    if k > 13 {
        return 0;
    }
    let mut num: u128 = 1;
    for i in 0..(2 * k) {
        num *= (26 - i) as u128;
    }
    let mut den: u128 = 1;
    for i in 1..=k {
        den *= i as u128;
        den *= 2;
    }
    num / den
}

pub struct Keyspace {
    pub rotor_orders: u128, // choose 3 of 5, ordered = 60 (I-V pool)
    pub positions: u128,    // 26^3
    pub rings_effective: u128, // 26^2: the left ring is absorbed exactly (nothing reads the left notch)
    pub plugboard_10: u128,
    pub total_approx: u128,
}
pub fn keyspace() -> Keyspace {
    let plug = plugboard_combinations(10);
    Keyspace {
        rotor_orders: 60,
        positions: 26 * 26 * 26,
        rings_effective: 26 * 26,
        plugboard_10: plug,
        total_approx: 60 * 17576 * 676 * plug,
    }
}

pub fn fmt_int(mut n: u128) -> String {
    if n == 0 {
        return "0".to_string();
    }
    let mut parts = Vec::new();
    while n > 0 {
        parts.push(format!("{:03}", n % 1000));
        n /= 1000;
    }
    let mut s = parts.pop().unwrap().trim_start_matches('0').to_string();
    if s.is_empty() {
        s = "0".to_string();
    }
    while let Some(p) = parts.pop() {
        s.push(',');
        s.push_str(&p);
    }
    s
}

/// Corpus offset derived from a seed: (seed*mul + add) mod m,
/// computed in wrapping u64 so desktop (64-bit usize) and the
/// browser (wasm32, 32-bit usize) agree for every u64 seed.
/// Identical to the former `(seed as usize * mul + add) % m`
/// on 64-bit release builds, so desktop outputs are unchanged.
pub fn seed_offset(seed: u64, mul: u64, add: u64, m: usize) -> usize {
    (seed.wrapping_mul(mul).wrapping_add(add) % m.max(1) as u64) as usize
}

/// Small deterministic RNG (xorshift64*) so every demo is reproducible.
pub struct Rng(pub u64);
impl Rng {
    pub fn new(seed: u64) -> Self {
        // xorshift only needs a nonzero state. Forcing it odd would make seeds
        // 2k and 2k+1 share one stream.
        let state = seed ^ 0x9E3779B97F4A7C15;
        Rng(if state == 0 { 0x9E3779B97F4A7C15 } else { state })
    }
    pub fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545F4914F6CDD1D)
    }
    pub fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
    pub fn shuffle<T>(&mut self, v: &mut [T]) {
        for i in (1..v.len()).rev() {
            let j = self.below(i + 1);
            v.swap(i, j);
        }
    }
}
