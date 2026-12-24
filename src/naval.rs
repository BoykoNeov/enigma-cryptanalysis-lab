//! M4 U-boat key sheets and Kenngruppen procedure (Kriegsmarine,
//! Schlüssel M), plus the short-signal weather format and the Bombe
//! attack angle that re-opened Shark in December 1942.
//!
//! Historical frame (see docs/MODEL.md for sources and caveats):
//! - Monthly key sheet in two parts: Innere Einstellung (inner
//!   settings: Greek rotor Beta/Gamma + thin reflector, rotor order
//!   from I-VIII, ring settings; changed every two days) and Aussere
//!   Einstellung (outer settings: plugboard + Grundstellung, daily).
//! - Kenngruppenbuch: tables of indicator groups. The operator took a
//!   Schlüsselkenngruppe (identifies the key) and a
//!   Verfahrenkenngruppe (from which the message key is derived) from
//!   the book columns allotted to his net and day, typed the
//!   Verfahrenkenngruppe at the day's Grundstellung, and used the lamp
//!   letters as the message key (Spruchschlüssel, 4 letters on M4).
//!   The two groups, disguised by a reciprocal bigram substitution
//!   table (Doppelbuchstabentauschtafel, nine tables A-J), formed the
//!   8-letter indicator sent as the first two 4-letter groups and
//!   repeated at the end. The message key itself was never sent.
//! - Short signals (Kurzsignalheft / Wetterkurzschlüssel) compressed
//!   reports into a short stereotyped letter format before encipherment
//!   -- and were enciphered with the Greek rotor at A, i.e. M4 in
//!   M3-compatible mode. That, plus captured short-signal books
//!   (U-559, 30 Oct 1942), gave Bletchley cribs runnable on
//!   three-rotor Bombes; Shark was re-entered 13 Dec 1942 after a
//!   ten-month blackout.
//!
//! Simplifications, stated plainly: the key sheet, Kenngruppenbuch and
//! bigram tables here are seeded reconstructions, not historical
//! documents. Book layout (allotment list, table-pointer plan, columns)
//! is modelled in miniature; M4 groups are modelled as 4 letters
//! stacked for bigram substitution (the M3 procedure used trigrams
//! plus dummy letters). The short-signal code table is an in-lab
//! format in the Wetterkurzschlüssel spirit, not the historical table.
//! Sheets pair the Greek wheel with its thin reflector (Beta + B-thin,
//! Gamma + C-thin), the pairs that reduce to M3 with the Greek wheel at
//! A; no historical sheet's pairing is reproduced.
//! The procedure mechanics -- indicator construction, message-key
//! derivation, receiver recovery, M3-mode short signals -- are exact.

use crate::attacks::{bombe_run_ex, BombeStop};
use crate::machine::*;

/// Cipher nets (Bletchley codenames in brackets, for orientation).
pub const NETS: [&str; 4] = [
    "TRITON (Shark)",
    "HYDRA (Dolphin)",
    "MEDUSA (Turtle)",
    "NIOBE (Narwhale)",
];

#[derive(Clone, Debug)]
pub struct InnerSettings {
    pub greek: usize,     // 8 = Beta, 9 = Gamma
    pub reflector: usize, // 2 = B-thin, 3 = C-thin
    pub rotors: [usize; 3],
    /// Ring settings: [Greek, left, middle, right].
    pub rings: [u8; 4],
}

#[derive(Clone, Debug)]
pub struct OuterSettings {
    pub plug: [u8; 26],
    /// Grundstellung: [Greek, left, middle, right] window letters.
    pub grund: [u8; 4],
    /// Bigram table in force that day, 0..9 (labelled A-J, skipping I).
    pub bigram_table: usize,
}

#[derive(Clone, Debug)]
pub struct KeySheet {
    pub seed: u64,
    pub net: usize,
    /// Inner settings per 2-day period: index (day-1)/2, 16 entries.
    pub inner: Vec<InnerSettings>,
    /// Outer settings per day, 31 entries.
    pub outer: Vec<OuterSettings>,
    /// Schlüsselkenngruppe identifying each day's key (from the book).
    pub schluessel: Vec<[u8; 4]>,
}

impl KeySheet {
    pub fn inner_for_day(&self, day: usize) -> &InnerSettings {
        &self.inner[(day - 1) / 2]
    }
    /// Machine settings template for a day; caller sets Greek position
    /// and rotor positions (Grundstellung or message key).
    pub fn day_settings(&self, day: usize) -> Settings {
        let inner = self.inner_for_day(day);
        let outer = &self.outer[day - 1];
        Settings {
            rotors: inner.rotors,
            greek: Some((inner.greek, outer.grund[0], inner.rings[0])),
            reflector: inner.reflector,
            rings: [inner.rings[1], inner.rings[2], inner.rings[3]],
            pos: [outer.grund[1], outer.grund[2], outer.grund[3]],
            plug: outer.plug,
        }
    }
}

fn shuffled_letters(rng: &mut Rng) -> Vec<u8> {
    let mut v: Vec<u8> = (0..26).collect();
    rng.shuffle(&mut v);
    v
}

/// Seeded monthly key sheet reconstruction. Inner settings change every
/// two days (historically listed for odd days), outer settings daily,
/// 10 plugboard pairs, bigram table rotating by calendar.
pub fn generate_key_sheet(seed: u64, net: usize) -> KeySheet {
    let mut rng = Rng::new(seed.wrapping_mul(1_000_003).wrapping_add(net as u64 * 131));
    let book = generate_book(seed);
    let mut inner = Vec::new();
    for _ in 0..16 {
        let mut ids: Vec<usize> = (0..8).collect();
        rng.shuffle(&mut ids);
        // Greek wheel and thin reflector are paired (Beta + B-thin,
        // Gamma + C-thin): only those pairs reduce to M3 reflector B / C
        // with the Greek wheel at A, which the short-signal procedure
        // depends on. Mixed pairs are physically possible and counted
        // in the keyspace; the sheets do not issue them (modelling
        // choice, D170). The second draw is kept so the rest of the
        // seeded stream (rings, plugboards, Grundstellungen) is unchanged.
        let greek_pick = rng.below(2);
        let _former_reflector_draw = rng.below(2);
        inner.push(InnerSettings {
            greek: 8 + greek_pick,
            reflector: 2 + greek_pick,
            rotors: [ids[0], ids[1], ids[2]],
            rings: [
                rng.below(26) as u8,
                rng.below(26) as u8,
                rng.below(26) as u8,
                rng.below(26) as u8,
            ],
        });
    }
    let mut outer = Vec::new();
    for day in 1..=31usize {
        let letters26 = shuffled_letters(&mut rng);
        let pairs: Vec<(u8, u8)> = (0..10)
            .map(|i| (letters26[2 * i], letters26[2 * i + 1]))
            .collect();
        outer.push(OuterSettings {
            plug: plug_from_pairs(&pairs),
            grund: [
                rng.below(26) as u8,
                rng.below(26) as u8,
                rng.below(26) as u8,
                rng.below(26) as u8,
            ],
            bigram_table: (day + rng.below(9)) % 9,
        });
    }
    // The 26-column pointer plan repeats a column after 26 days, so
    // advance the row then: a Schlüsselkenngruppe must identify one
    // day's key unambiguously within the month.
    let schluessel: Vec<[u8; 4]> = (1..=31usize)
        .map(|day| book_group(&book, net, day, 0, (day - 1) / 26))
        .collect();
    KeySheet {
        seed,
        net,
        inner,
        outer,
        schluessel,
    }
}

// ---------------------------------------------------------- Kenngruppenbuch

/// Miniature Kenngruppenbuch: 4 tables (one allotted per net here),
/// 26 columns each, 40 groups of 4 letters per column, unique within
/// a table. Historical books were larger, with allotment lists and a
/// table-pointer plan selecting columns by net and date; the miniature
/// keeps the mechanics: allotment (net -> table), pointer (day ->
/// column), lookup.
pub struct KennBook {
    /// tables[table][column] = groups
    pub tables: Vec<Vec<Vec<[u8; 4]>>>,
}

pub fn generate_book(seed: u64) -> KennBook {
    let mut rng = Rng::new(seed.wrapping_mul(77_777).wrapping_add(1942));
    let mut tables = Vec::new();
    for _ in 0..4 {
        // Unique groups within a table: sample without replacement
        // from all 26^4 by rejection (26*40 = 1040 of 456,976).
        let mut seen = std::collections::HashSet::new();
        let mut columns = Vec::new();
        for _ in 0..26 {
            let mut col = Vec::new();
            while col.len() < 40 {
                let g = [
                    rng.below(26) as u8,
                    rng.below(26) as u8,
                    rng.below(26) as u8,
                    rng.below(26) as u8,
                ];
                if seen.insert(g) {
                    col.push(g);
                }
            }
            columns.push(col);
        }
        tables.push(columns);
    }
    KennBook { tables }
}

/// Table-pointer plan (miniature): column for a net on a day.
/// `which` 0 = Schlüsselkenngruppe column, 1 = Verfahrenkenngruppe.
pub fn book_column(net: usize, day: usize, which: usize) -> usize {
    (day * 7 + net * 3 + which * 11) % 26
}

pub fn book_group(book: &KennBook, net: usize, day: usize, which: usize, pick: usize) -> [u8; 4] {
    let col = book_column(net, day, which);
    book.tables[net][col][pick % 40]
}

/// Identify which day a Schlüsselkenngruppe belongs to, by lookup in
/// the sheet (receiver side). None if not in this month/net.
pub fn identify_day(sheet: &KeySheet, schluessel: [u8; 4]) -> Option<usize> {
    sheet
        .schluessel
        .iter()
        .position(|&g| g == schluessel)
        .map(|i| i + 1)
}

// ------------------------------------------------------------- bigram table

pub const BIGRAM_LABELS: [&str; 9] = ["A", "B", "C", "D", "E", "F", "G", "H", "J"];

/// Reciprocal bigram substitution table (Doppelbuchstabentauschtafel):
/// a fixed-point-free involution on the 676 bigrams, seeded per table.
/// Historical tables were printed books; these are reconstructions.
pub fn bigram_table(seed: u64, table: usize) -> [u16; 676] {
    let mut rng = Rng::new(
        seed.wrapping_mul(31_337)
            .wrapping_add(table as u64 * 1009 + 7),
    );
    let mut order: Vec<u16> = (0..676).collect();
    rng.shuffle(&mut order);
    let mut map = [0u16; 676];
    for pair in order.chunks_exact(2) {
        map[pair[0] as usize] = pair[1];
        map[pair[1] as usize] = pair[0];
    }
    map
}

fn bigram_apply(map: &[u16; 676], a: u8, b: u8) -> (u8, u8) {
    let v = map[a as usize * 26 + b as usize];
    ((v / 26) as u8, (v % 26) as u8)
}

/// Indicator construction: Schlüsselkenngruppe stacked over
/// Verfahrenkenngruppe, vertical bigrams substituted through the
/// bigram table, read out as two 4-letter groups (8 letters).
/// Reciprocal: applying it again with the same table recovers both
/// groups. (M3 used trigrams plus dummy letters; M4 groups are
/// modelled as 4 letters -- see module docs.)
pub fn indicator_encode(
    map: &[u16; 676],
    schluessel: [u8; 4],
    verfahren: [u8; 4],
) -> [u8; 8] {
    let mut out = [0u8; 8];
    for i in 0..4 {
        let (x, y) = bigram_apply(map, schluessel[i], verfahren[i]);
        out[i] = x;
        out[i + 4] = y;
    }
    out
}

pub fn indicator_decode(map: &[u16; 676], indicator: [u8; 8]) -> ([u8; 4], [u8; 4]) {
    let mut schluessel = [0u8; 4];
    let mut verfahren = [0u8; 4];
    for i in 0..4 {
        let (x, y) = bigram_apply(map, indicator[i], indicator[i + 4]);
        schluessel[i] = x;
        verfahren[i] = y;
    }
    (schluessel, verfahren)
}

// --------------------------------------------------------- message procedure

pub struct NavalMessage {
    pub day: usize,
    pub schluessel: [u8; 4],
    pub verfahren: [u8; 4],
    /// 8-letter indicator (two 4-groups), sent first and repeated last.
    pub indicator: [u8; 8],
    /// Message key (Spruchschlüssel): [Greek, L, M, R] window letters.
    pub message_key: [u8; 4],
    pub plain: Vec<u8>,
    pub cipher: Vec<u8>,
}

/// Derive the message key: type the Verfahrenkenngruppe with the
/// machine at the day's Grundstellung; the lamp letters are the key.
pub fn derive_message_key(
    t: &Tables,
    sheet: &KeySheet,
    day: usize,
    verfahren: [u8; 4],
) -> [u8; 4] {
    let s = sheet.day_settings(day);
    let (lamps, _) = encipher(t, &s, &verfahren);
    [lamps[0], lamps[1], lamps[2], lamps[3]]
}

fn settings_at_key(sheet: &KeySheet, day: usize, key: [u8; 4]) -> Settings {
    let mut s = sheet.day_settings(day);
    if let Some((g, _, gring)) = s.greek {
        s.greek = Some((g, key[0], gring));
    }
    s.pos = [key[1], key[2], key[3]];
    s
}

/// Send a message by the naval procedure. `pick` selects the
/// Verfahrenkenngruppe from the book column (operator's choice).
pub fn send_message(
    t: &Tables,
    sheet: &KeySheet,
    book: &KennBook,
    day: usize,
    pick: usize,
    plain: &[u8],
) -> NavalMessage {
    let schluessel = sheet.schluessel[day - 1];
    let verfahren = book_group(book, sheet.net, day, 1, pick);
    let map = bigram_table(sheet.seed, sheet.outer[day - 1].bigram_table);
    let indicator = indicator_encode(&map, schluessel, verfahren);
    let message_key = derive_message_key(t, sheet, day, verfahren);
    let s = settings_at_key(sheet, day, message_key);
    let (cipher, _) = encipher(t, &s, plain);
    NavalMessage {
        day,
        schluessel,
        verfahren,
        indicator,
        message_key,
        plain: plain.to_vec(),
        cipher,
    }
}

/// Receive: decode the indicator with the day's bigram table, identify
/// the key day from the Schlüsselkenngruppe, derive the message key,
/// decrypt the body. Returns (identified day, message key, plaintext),
/// or None if the Schlüsselkenngruppe is not in this sheet.
pub fn receive_message(
    t: &Tables,
    sheet: &KeySheet,
    indicator: [u8; 8],
    cipher: &[u8],
    assumed_day: usize,
) -> Option<(usize, [u8; 4], Vec<u8>)> {
    // The receiver knows the date and net, hence the bigram table; the
    // Schlüsselkenngruppe then confirms which key was used.
    let map = bigram_table(sheet.seed, sheet.outer[assumed_day - 1].bigram_table);
    let (schluessel, verfahren) = indicator_decode(&map, indicator);
    let day = identify_day(sheet, schluessel)?;
    let message_key = derive_message_key(t, sheet, day, verfahren);
    let s = settings_at_key(sheet, day, message_key);
    let (plain, _) = encipher(t, &s, cipher);
    Some((day, message_key, plain))
}

/// Format ciphertext in naval 4-letter groups, indicator first and
/// repeated at the end, as transmitted.
pub fn format_naval(indicator: [u8; 8], cipher: &[u8]) -> String {
    let mut all: Vec<u8> = indicator.to_vec();
    all.extend_from_slice(cipher);
    all.extend_from_slice(&indicator);
    all.chunks(4)
        .map(|c| letters(c))
        .collect::<Vec<_>>()
        .join(" ")
}

// ------------------------------------------------------------- short signal

#[derive(Clone, Debug, PartialEq)]
pub struct Weather {
    pub station: [u8; 2],
    pub wind_dir: u8,   // 0..15 (16 compass points)
    pub wind_force: u8, // 0..12 Beaufort
    pub pressure: u16,  // hPa, 900..1075
    pub temp: i8,       // Celsius, -30..30
    pub visibility: u8, // 0..9
    pub cloud: u8,      // 0..8 oktas
    pub sea: u8,        // 0..9
    pub hour: u8,       // 0..23
}

/// Wetterkurzschlüssel-style short weather signal, in-lab format
/// (24 letters, like the historical 23/24): a 14-letter field block
/// with stereotyped marker letters at fixed positions, followed by a
/// repeat of the first 10 letters. Fixed format + repeated fields are
/// exactly what made short signals crib material once the book was
/// captured and the weather could be guessed.
pub fn weather_encode(w: &Weather) -> [u8; 24] {
    let press = (w.pressure - 900) as u8; // 0..175 fits two base-26 letters with room
    let temp = (w.temp + 30) as u8; // 0..60
    let block: [u8; 14] = [
        w.station[0],
        w.station[1],
        w.wind_dir,
        w.wind_force,
        press / 26,
        press % 26,
        temp / 26,
        temp % 26,
        w.visibility,
        w.cloud,
        w.sea,
        w.hour,
        b'W' - b'A', // stereotyped marker
        b'X' - b'A',
    ];
    let mut out = [0u8; 24];
    out[..14].copy_from_slice(&block);
    out[14..].copy_from_slice(&block[..10]);
    out
}

pub fn weather_decode(s: &[u8; 24]) -> Weather {
    Weather {
        station: [s[0], s[1]],
        wind_dir: s[2],
        wind_force: s[3],
        pressure: 900 + s[4] as u16 * 26 + s[5] as u16,
        temp: (s[6] * 26 + s[7]) as i8 - 30,
        visibility: s[8],
        cloud: s[9],
        sea: s[10],
        hour: s[11],
    }
}

/// Encipher a short signal the historical way: Greek rotor at A
/// (M3-compatible mode), message key from the normal procedure for
/// the three moving rotors. Returns (cipher, message key).
pub fn send_short_signal(
    t: &Tables,
    sheet: &KeySheet,
    book: &KennBook,
    day: usize,
    pick: usize,
    w: &Weather,
) -> (Vec<u8>, [u8; 4], [u8; 24]) {
    let plain = weather_encode(w);
    let verfahren = book_group(book, sheet.net, day, 1, pick);
    let mut key = derive_message_key(t, sheet, day, verfahren);
    key[0] = 0; // Greek rotor to A: M3 mode
    let mut s = settings_at_key(sheet, day, key);
    if let Some((g, _, _)) = s.greek {
        // Position A, ring A: with the paired thin reflector this is
        // exactly M3 reflector B (Beta) or C (Gamma). The Greek ring is
        // set to A here rather than taken from the sheet (modelled).
        s.greek = Some((g, 0, 0));
    }
    let (cipher, _) = encipher(t, &s, &plain);
    (cipher, key, plain)
}

// ---------------------------------------------------------------- keyspace

pub struct NavalKeyspace {
    pub orders: u128,        // 8P3 = 336
    pub greek_choice: u128,  // Beta/Gamma
    pub reflector_choice: u128, // thin B/C
    pub positions: u128,     // 26^4 window positions
    /// 26^2: the Greek ring is absorbed by the Greek window (the Greek
    /// wheel never steps) and the left ring by the left window (nothing
    /// reads the left notch), as for Enigma I (D167, D170).
    pub rings_effective: u128,
    pub plugboard_10: u128,
    pub total_approx: u128,
    /// Bombe runs to cover one day's order+Greek-position space at
    /// assumed rings: orders x Greek positions.
    pub bombe_runs_m4: u128,
    /// Same for a short signal with Greek known at A (M3 mode), and
    /// for the old M3 pool (60 orders).
    pub bombe_runs_short: u128,
    pub bombe_runs_m3: u128,
}

pub fn naval_keyspace() -> NavalKeyspace {
    let plug = plugboard_combinations(10);
    NavalKeyspace {
        orders: 336,
        greek_choice: 2,
        reflector_choice: 2,
        positions: 26u128.pow(4),
        rings_effective: 26u128.pow(2),
        plugboard_10: plug,
        total_approx: 336 * 2 * 2 * 26u128.pow(4) * 26u128.pow(2) * plug,
        bombe_runs_m4: 336 * 26,
        bombe_runs_short: 336,
        bombe_runs_m3: 60,
    }
}

// ------------------------------------------------------------------- attack

pub struct NavalAttack {
    pub day: usize,
    pub order: [usize; 3],
    pub rings: [u8; 3],
    pub greek: usize,
    pub reflector: usize,
    pub true_pos: [u8; 3],
    pub cipher: Vec<u8>,
    pub crib: Vec<u8>,
    /// Stops with Greek known at A (short-signal M3 mode): one run.
    pub stops_m3_mode: Vec<BombeStop>,
    /// Stops summed over all 26 Greek positions (full M4): 26 runs.
    pub stops_greek_unknown: usize,
    pub truth_in_m3_stops: bool,
    pub truth_in_m4_stops: bool,
}

/// The December 1942 demo, seeded: a weather short signal (crib known
/// as if from the captured Wetterkurzschlüssel + guessed weather),
/// Bombe crib attack at known order+rings (stated assumption for this
/// M4 demo; the crib tab's full search covers unknown order+rings for
/// the M3 pool, the 336-order/Greek pool is the stated stretch),
/// comparing Greek-at-A against Greek-position-unknown.
pub fn naval_attack_demo(t: &Tables, seed: u64, day: usize) -> NavalAttack {
    let sheet = generate_key_sheet(seed, 0);
    let book = generate_book(seed);
    let weather = Weather {
        station: [b'U' - b'A', b'K' - b'A'],
        wind_dir: 11,
        wind_force: 6,
        pressure: 1008,
        temp: 4,
        visibility: 7,
        cloud: 5,
        sea: 4,
        hour: 6,
    };
    let (cipher, key, plain) = send_short_signal(t, &sheet, &book, day, 3, &weather);
    let inner = sheet.inner_for_day(day);
    let rings = [inner.rings[1], inner.rings[2], inner.rings[3]];
    let true_pos = [key[1], key[2], key[3]];
    // Crib: the full short-signal plaintext, as Hut 10 weather guesses
    // plus the captured book made possible. Labelled in UI/docs.
    let crib = plain.to_vec();
    let (stops_m3, _, _) = bombe_run_ex(
        t,
        &cipher,
        &crib,
        0,
        inner.rotors,
        rings,
        inner.reflector,
        Some((inner.greek, 0, 0)),
        0..26,
    );
    let truth_in_m3 = stops_m3.iter().any(|s| s.pos == true_pos);
    let mut stops_greek_unknown = 0usize;
    let mut truth_in_m4 = false;
    for gpos in 0..26u8 {
        let (stops, _, _) = bombe_run_ex(
            t,
            &cipher,
            &crib,
            0,
            inner.rotors,
            rings,
            inner.reflector,
            Some((inner.greek, gpos, 0)),
            0..26,
        );
        stops_greek_unknown += stops.len();
        if gpos == 0 && stops.iter().any(|s| s.pos == true_pos) {
            truth_in_m4 = true;
        }
    }
    NavalAttack {
        day,
        order: inner.rotors,
        rings,
        greek: inner.greek,
        reflector: inner.reflector,
        true_pos,
        cipher,
        crib,
        stops_m3_mode: stops_m3,
        stops_greek_unknown,
        truth_in_m3_stops: truth_in_m3,
        truth_in_m4_stops: truth_in_m4,
    }
}
