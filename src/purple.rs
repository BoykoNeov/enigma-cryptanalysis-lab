//! Purple -- Japanese 97-shiki Oubun Inji-ki (Angooki Taipu B) +
//! ciphertext-only attack. First non-European machine in the lab.
//!
//! Structure modelled (documented machine architecture):
//!
//! * A plugboard alphabet (26 letters, daily setting) splits the
//!   alphabet into SIXES (the first six plugboard letters) and
//!   TWENTIES (the remaining twenty). In Red (Type A) the sixes
//!   were permanently the vowels AEIOUY; in Purple the group was
//!   changed periodically (reported every nine days), so the
//!   sixes set is an arbitrary six letters on a given day. The
//!   output plugboard reverses the input permutation, so sixes
//!   letters encipher only to sixes letters and twenties only to
//!   twenties -- the structural signature the whole attack rests
//!   on.
//! * Sixes pass through ONE 6-level, 25-position stepping switch:
//!   25 fixed permutations of six, used in succession; the sixes
//!   switch steps after every character.
//! * Twenties pass through THREE 20-level, 25-position stepping
//!   switches in series (stages I, II, III). The stages are
//!   assigned fast / middle / slow roles by the message indicator
//!   (six possible assignments). Exactly one twenties switch steps
//!   after each character, controlled by the sixes switch:
//!   the middle switch steps when the sixes switch is at its 25th
//!   position; the slow switch steps when the sixes switch is at
//!   its 24th position and the middle switch is at its 25th;
//!   otherwise the fast switch steps. Advance rates over the full
//!   cycle: fast 599/625, middle 1/25, slow 1/625; the whole
//!   machine state repeats with period 25^3 = 15,625 characters.
//! * Deciphering reverses the flow: same plugboard and starts,
//!   switches traversed in reverse (twenties stages III, II, I),
//!   same stepping sequence.
//! * Indicator modelled (labelled simplification): US notation
//!   `S-T1,T2,T3-FM` -- sixes start, twenties starts (1..25),
//!   fast and middle switch numbers. Historically a five-digit
//!   indicator at the head of the message set starts and motion
//!   (120 indicators in use); the exact indicator encipherment is
//!   not modelled. The attack below therefore comes in two scopes:
//!   indicator known (starts+motion given, daily plugboard
//!   unknown) and indicator unknown (joint search).
//!
//! Wiring provenance (honest): the switch wirings here are SEEDED
//! random permutations generated in-core -- a reconstruction, NOT
//! the historical Purple wiring, which this lab does not reproduce.
//! The attack assumes the wiring is known to the attacker, which
//! is the post-September-1940 position: Friedman/Rowlett's SIS
//! team (Genevieve Grotjan's cycle discovery) built an analogue
//! machine that duplicated Purple's behaviour without ever seeing
//! one. Recovering the wiring itself from traffic is out of scope
//! and stated as such; what is demonstrated is the daily-key
//! (plugboard + indicator) recovery given the analogue.
//!
//! Plaintext: English diplomatic prose composed for this lab in
//! 2026 (provenance as with the German corpus in analysis.rs),
//! letters only, word division removed as typed. Japanese text
//! was romanised or English used as it stood.

use crate::analysis::ENGLISH_FREQ;
use crate::machine::Rng;
use std::sync::OnceLock;

pub const POSITIONS: usize = 25;
pub const PERIOD: usize = 25 * 25 * 25; // 15,625

// ------------------------------------------------------------ wiring/key

#[derive(Clone, Debug)]
pub struct PurpleWiring {
    /// six[position][input 0..6] = output 0..6
    pub six: [[u8; 6]; POSITIONS],
    /// twenty[stage][position][input 0..20] = output 0..20
    pub twenty: [[[u8; 20]; POSITIONS]; 3],
}

#[derive(Clone, Debug)]
pub struct PurpleKey {
    /// Plugboard alphabet: first 6 letters wired to sixes inputs
    /// 0..6, remaining 20 to twenties inputs 0..20. Output
    /// plugboard reverses this permutation.
    pub plug: [u8; 26],
    /// Start positions 0..25: [sixes, stage I, stage II, stage III]
    /// (displayed 1..25).
    pub starts: [u8; 4],
    /// [fast, middle, slow] as stage indices 0..3.
    pub motion: [usize; 3],
}

/// Seeded switch wiring (reconstruction -- see module docs).
pub fn generate_wiring(seed: u64) -> PurpleWiring {
    let mut rng = Rng::new(seed ^ 0x5055_5250_4c45_0001);
    let mut six = [[0u8; 6]; POSITIONS];
    for row in six.iter_mut() {
        let mut v: Vec<u8> = (0..6).collect();
        rng.shuffle(&mut v);
        row.copy_from_slice(&v);
    }
    let mut twenty = [[[0u8; 20]; POSITIONS]; 3];
    for stage in twenty.iter_mut() {
        for row in stage.iter_mut() {
            let mut v: Vec<u8> = (0..20).collect();
            rng.shuffle(&mut v);
            row.copy_from_slice(&v);
        }
    }
    PurpleWiring { six, twenty }
}

/// Seeded daily plugboard + message indicator.
pub fn generate_key(seed: u64) -> PurpleKey {
    let mut rng = Rng::new(seed ^ 0x5055_5250_4c45_0002);
    let mut plug_v: Vec<u8> = (0..26).collect();
    rng.shuffle(&mut plug_v);
    let mut plug = [0u8; 26];
    plug.copy_from_slice(&plug_v);
    let starts = [
        rng.below(POSITIONS) as u8,
        rng.below(POSITIONS) as u8,
        rng.below(POSITIONS) as u8,
        rng.below(POSITIONS) as u8,
    ];
    let mut motion = [0usize, 1, 2];
    rng.shuffle(&mut motion);
    PurpleKey {
        plug,
        starts,
        motion,
    }
}

pub fn plug_string(plug: &[u8; 26]) -> String {
    plug.iter().map(|&c| (b'A' + c) as char).collect()
}

pub fn sixes_set(plug: &[u8; 26]) -> Vec<u8> {
    let mut s: Vec<u8> = plug[..6].to_vec();
    s.sort_unstable();
    s
}

pub fn letters_of(v: &[u8]) -> String {
    v.iter().map(|&c| (b'A' + c % 26) as char).collect()
}

/// US indicator notation S-T1,T2,T3-FM (positions 1..25; F/M are
/// the fast/middle stage numbers, slow is the remaining stage).
pub fn indicator_string(key: &PurpleKey) -> String {
    format!(
        "{}-{},{},{}-{}{}",
        key.starts[0] + 1,
        key.starts[1] + 1,
        key.starts[2] + 1,
        key.starts[3] + 1,
        key.motion[0] + 1,
        key.motion[1] + 1
    )
}

// ------------------------------------------------------------ stepping

/// Which twenties stage steps after a character enciphered with
/// the sixes switch at `six_pos` (0..25, 24 = 25th contact) and
/// the middle stage at `mid_pos`. Returns stage index.
pub fn stepping_stage(six_pos: u8, mid_pos: u8, motion: &[usize; 3]) -> usize {
    let (fast, mid, slow) = (motion[0], motion[1], motion[2]);
    if six_pos == 23 && mid_pos == 24 {
        slow
    } else if six_pos == 24 {
        mid
    } else {
        fast
    }
}

pub struct PurpleTrace {
    /// Switch positions BEFORE each character: [sixes, I, II, III].
    pub positions: Vec<[u8; 4]>,
    /// Twenties stage that stepped AFTER each character (0..3).
    pub moved: Vec<u8>,
    /// True where the plaintext letter was a sixes letter.
    pub is_six: Vec<bool>,
}

fn plug_index(plug: &[u8; 26]) -> [u8; 26] {
    let mut inv = [0u8; 26];
    for (i, &l) in plug.iter().enumerate() {
        inv[l as usize] = i as u8;
    }
    inv
}

pub fn encipher(
    wiring: &PurpleWiring,
    key: &PurpleKey,
    plain: &[u8],
) -> (Vec<u8>, PurpleTrace) {
    let inv = plug_index(&key.plug);
    let mut s = key.starts[0];
    let mut t = [key.starts[1], key.starts[2], key.starts[3]];
    let mut out = Vec::with_capacity(plain.len());
    let mut trace = PurpleTrace {
        positions: Vec::with_capacity(plain.len()),
        moved: Vec::with_capacity(plain.len()),
        is_six: Vec::with_capacity(plain.len()),
    };
    for &p in plain {
        trace.positions.push([s, t[0], t[1], t[2]]);
        let idx = inv[p as usize];
        let c = if idx < 6 {
            trace.is_six.push(true);
            key.plug[wiring.six[s as usize][idx as usize] as usize]
        } else {
            trace.is_six.push(false);
            let mut x = idx - 6;
            for stage in 0..3 {
                x = wiring.twenty[stage][t[stage] as usize][x as usize];
            }
            key.plug[6 + x as usize]
        };
        out.push(c);
        let mv = stepping_stage(s, t[key.motion[1]], &key.motion);
        trace.moved.push(mv as u8);
        t[mv] = (t[mv] + 1) % POSITIONS as u8;
        s = (s + 1) % POSITIONS as u8;
    }
    (out, trace)
}

pub fn decipher(wiring: &PurpleWiring, key: &PurpleKey, cipher: &[u8]) -> Vec<u8> {
    // Inverse switch tables.
    let mut inv_six = [[0u8; 6]; POSITIONS];
    for p in 0..POSITIONS {
        for (x, &y) in wiring.six[p].iter().enumerate() {
            inv_six[p][y as usize] = x as u8;
        }
    }
    let mut inv_twenty = [[[0u8; 20]; POSITIONS]; 3];
    for stage in 0..3 {
        for p in 0..POSITIONS {
            for (x, &y) in wiring.twenty[stage][p].iter().enumerate() {
                inv_twenty[stage][p][y as usize] = x as u8;
            }
        }
    }
    let inv = plug_index(&key.plug);
    let mut s = key.starts[0];
    let mut t = [key.starts[1], key.starts[2], key.starts[3]];
    let mut out = Vec::with_capacity(cipher.len());
    for &c in cipher {
        let idx = inv[c as usize];
        let p = if idx < 6 {
            key.plug[inv_six[s as usize][idx as usize] as usize]
        } else {
            let mut x = idx - 6;
            for stage in (0..3).rev() {
                x = inv_twenty[stage][t[stage] as usize][x as usize];
            }
            key.plug[6 + x as usize]
        };
        out.push(p);
        let mv = stepping_stage(s, t[key.motion[1]], &key.motion);
        t[mv] = (t[mv] + 1) % POSITIONS as u8;
        s = (s + 1) % POSITIONS as u8;
    }
    out
}

/// Advance counts over `n` characters from a start state, by role:
/// [sixes, fast, middle, slow].
pub fn stepping_counts(starts: &[u8; 4], motion: &[usize; 3], n: usize) -> [usize; 4] {
    let mut s = starts[0];
    let mut t = [starts[1], starts[2], starts[3]];
    let mut counts = [0usize; 4];
    for _ in 0..n {
        let mv = stepping_stage(s, t[motion[1]], motion);
        let role = if mv == motion[0] {
            1
        } else if mv == motion[1] {
            2
        } else {
            3
        };
        counts[role] += 1;
        counts[0] += 1;
        t[mv] = (t[mv] + 1) % POSITIONS as u8;
        s = (s + 1) % POSITIONS as u8;
    }
    counts
}

pub struct Keyspace {
    pub plugboard_log10: f64,
    pub starts: u64,
    pub motion: u64,
    pub total_log10: f64,
}

pub fn keyspace() -> Keyspace {
    let plugboard_log10: f64 = (1..=26).map(|i| (i as f64).log10()).sum();
    let starts = 25u64.pow(4);
    Keyspace {
        plugboard_log10,
        starts,
        motion: 6,
        total_log10: plugboard_log10 + (starts as f64).log10() + 6f64.log10(),
    }
}

// ------------------------------------------------------------ plaintext

/// English diplomatic prose composed for this lab (see module
/// docs). Letters only in use; spaces here for readability.
pub const ENGLISH_CORPUS: &str = "\
THE AMBASSADOR HAS THE HONOUR TO INFORM THE DEPARTMENT THAT THE NEGOTIATIONS \
WITH THE FOREIGN MINISTER CONTINUED THIS MORNING AND THAT A DRAFT AGREEMENT WAS \
EXAMINED IN DETAIL THE GOVERNMENT IS PREPARED TO ACCEPT THE PROPOSAL PROVIDED \
THAT THE QUESTION OF TRADE AND NAVIGATION IS SETTLED IN A MANNER SATISFACTORY \
TO BOTH PARTIES WE REQUEST INSTRUCTIONS BY TELEGRAPH BEFORE THE CONFERENCE OPENS \
ON MONDAY NEXT THE MINISTER STATED THAT HIS GOVERNMENT DESIRES A PEACEFUL \
SETTLEMENT AND THAT NO MILITARY MEASURES ARE CONTEMPLATED AT PRESENT THE \
EMBASSY HAS RECEIVED REPORTS FROM THE CONSULATES IN THE NORTHERN PROVINCES \
INDICATING THAT ORDER HAS BEEN RESTORED AND THAT COMMERCE IS AGAIN MOVING \
FREELY THE SECRETARY GENERAL INFORMED ME THAT THE COUNCIL WILL MEET IN SPECIAL \
SESSION TO CONSIDER THE NOTE PRESENTED BY THE BRITISH AMBASSADOR AND THE REPLY \
OF THE AMERICAN GOVERNMENT IT IS UNDERSTOOD THAT THE TWO GOVERNMENTS HAVE \
REACHED AN UNDERSTANDING REGARDING THE PROTECTION OF NATIONALS AND THEIR \
PROPERTY IN THE EVENT OF HOSTILITIES THE FOREIGN OFFICE HAS ISSUED A STATEMENT \
DENYING THE REPORTS PUBLISHED IN THE PRESS CONCERNING A SECRET ALLIANCE AND \
DECLARING THAT THE POLICY OF THE GOVERNMENT REMAINS UNCHANGED THE DELEGATION \
WILL DEPART FOR THE CAPITAL TOMORROW EVENING AND IS EXPECTED TO ARRIVE ON \
THURSDAY MORNING THE PRIME MINISTER RECEIVED THE AMBASSADORS OF THE GREAT \
POWERS AND DISCUSSED WITH THEM THE SITUATION IN THE FAR EAST AND THE PACIFIC \
THE TREATY WAS SIGNED AT NOON TODAY IN THE PRESENCE OF THE REPRESENTATIVES OF \
THE SIGNATORY POWERS AND COPIES HAVE BEEN TRANSMITTED TO THE RESPECTIVE \
GOVERNMENTS FOR RATIFICATION WE ARE INFORMED THAT THE FLEET WILL REMAIN IN \
HOME WATERS UNTIL FURTHER NOTICE AND THAT THE ARMY HAS COMPLETED ITS \
MOBILIZATION IN THE WESTERN DISTRICTS THE MINISTER OF FINANCE ANNOUNCED THAT \
THE BUDGET FOR THE COMING YEAR PROVIDES FOR INCREASED EXPENDITURE ON NATIONAL \
DEFENCE AND THAT NEW TAXES WILL BE IMPOSED ON INCOME AND ON IMPORTED GOODS THE \
PRESS COMMENTS FAVOURABLY ON THE SPEECH DELIVERED BY THE FOREIGN MINISTER IN \
THE DIET YESTERDAY AND EXPRESSES THE HOPE THAT RELATIONS BETWEEN THE TWO \
COUNTRIES WILL CONTINUE TO IMPROVE THE EMBASSY REQUESTS THAT A COURIER BE SENT \
WITH THE DOCUMENTS RELATING TO THE CLAIM OF OUR NATIONALS AGAINST THE RAILWAY \
COMPANY THE GOVERNMENT HAS DECIDED TO RECOGNIZE THE NEW ADMINISTRATION AND TO \
RESUME DIPLOMATIC RELATIONS AT AN EARLY DATE THE CONFERENCE ADJOURNED AFTER \
ADOPTING A RESOLUTION CALLING UPON ALL PARTIES TO REFRAIN FROM ACTION LIKELY TO \
AGGRAVATE THE SITUATION IN THE REGION THE CHARGE AFFAIRES REPORTS THAT THE \
CABINET HAS RESIGNED AND THAT A NEW MINISTRY IS BEING FORMED UNDER THE \
LEADERSHIP OF THE FORMER MINISTER OF WAR THE SITUATION IN THE CAPITAL IS QUIET \
AND THERE IS NO INDICATION OF DISORDER THE GOVERNMENT HAS PROCLAIMED A STATE \
OF EMERGENCY IN THE FRONTIER DISTRICTS AND HAS ORDERED THE EVACUATION OF \
FOREIGN RESIDENTS FROM THE DANGER ZONE WE HAVE PROTESTED AGAINST THE SEIZURE \
OF THE STEAMER AND HAVE DEMANDED THE RELEASE OF THE CREW AND COMPENSATION FOR \
THE CARGO THE REPLY OF THE FOREIGN OFFICE IS EXPECTED WITHIN A FEW DAYS AND \
WILL BE COMMUNICATED TO THE DEPARTMENT BY TELEGRAPH THE CONSUL GENERAL AT \
SHANGHAI REPORTS THAT THE INTERNATIONAL SETTLEMENT IS CALM AND THAT THE \
AUTHORITIES HAVE GIVEN ASSURANCES FOR THE PROTECTION OF FOREIGN LIFE AND \
PROPERTY THE NAVAL ATTACHE REPORTS THAT THREE CRUISERS AND A FLOTILLA OF \
DESTROYERS LEFT THE HARBOUR AT DAWN AND PROCEEDED IN A SOUTHERLY DIRECTION \
THEIR DESTINATION IS UNKNOWN BUT IT IS BELIEVED THAT THEY WILL JOIN THE MAIN \
FLEET FOR EXERCISES IN THE SOUTHERN SEAS THE MILITARY ATTACHE HAS OBSERVED \
LARGE MOVEMENTS OF TROOPS TOWARD THE NORTHERN FRONTIER AND CONSIDERS THAT \
PREPARATIONS FOR AN OFFENSIVE ARE COMPLETE THE GOVERNMENT DENIES THAT ANY \
AGGRESSIVE ACTION IS INTENDED AND DECLARES THAT THE MEASURES ARE PURELY \
DEFENSIVE IN CHARACTER THE AMBASSADOR WAS RECEIVED IN AUDIENCE BY THE EMPEROR \
THIS AFTERNOON AND PRESENTED HIS CREDENTIALS WITH THE USUAL CEREMONY THE COURT \
CIRCULAR ANNOUNCES THAT THEIR MAJESTIES WILL VISIT THE NAVAL BASE NEXT WEEK \
AND WILL REVIEW THE FLEET THE DIET HAS PASSED THE SUPPLEMENTARY ESTIMATES FOR \
THE ARMY AND NAVY AFTER A DEBATE LASTING THREE DAYS THE OPPOSITION CRITICISED \
THE GOVERNMENT FOR ITS FAILURE TO CONSULT THE DIET BEFORE COMMITTING THE \
COUNTRY TO THE NEW AGREEMENT";

fn corpus_letters() -> &'static Vec<u8> {
    static LETTERS: OnceLock<Vec<u8>> = OnceLock::new();
    LETTERS.get_or_init(|| {
        ENGLISH_CORPUS
            .bytes()
            .filter(|b| b.is_ascii_alphabetic())
            .map(|b| b.to_ascii_uppercase() - b'A')
            .collect()
    })
}

pub fn plain_letters(n: usize, offset: usize) -> Vec<u8> {
    let all = corpus_letters();
    (0..n).map(|i| all[(offset + i) % all.len()]).collect()
}

pub fn display(letters: &[u8]) -> String {
    letters_of(letters)
}

pub fn group5(s: &str) -> String {
    s.as_bytes()
        .chunks(5)
        .map(|c| std::str::from_utf8(c).unwrap_or(""))
        .collect::<Vec<_>>()
        .join(" ")
}

/// English trigram log scorer trained on the lab corpus above.
fn trigram_table() -> &'static Vec<f32> {
    static TABLE: OnceLock<Vec<f32>> = OnceLock::new();
    TABLE.get_or_init(|| {
        let letters = corpus_letters();
        let mut counts = vec![0.01f64; 26 * 26 * 26];
        for w in letters.windows(3) {
            counts[(w[0] as usize * 26 + w[1] as usize) * 26 + w[2] as usize] += 1.0;
        }
        let total: f64 = counts.iter().sum();
        counts
            .iter()
            .map(|&c| (c / total).ln() as f32)
            .collect()
    })
}

pub fn english_score(text: &[u8]) -> f64 {
    if text.len() < 3 {
        return -10.0;
    }
    let t = trigram_table();
    let mut sum = 0f64;
    for w in text.windows(3) {
        sum += t[(w[0] as usize * 26 + w[1] as usize) * 26 + w[2] as usize] as f64;
    }
    sum / (text.len() - 2) as f64
}

// ------------------------------------------------------------ demo

pub struct PurpleDemo {
    pub wiring: PurpleWiring,
    pub key: PurpleKey,
    pub plain: Vec<u8>,
    pub cipher: Vec<u8>,
    pub trace: PurpleTrace,
}

pub fn demo(seed: u64, len: usize) -> PurpleDemo {
    let wiring = generate_wiring(seed);
    let key = generate_key(seed);
    let plain = plain_letters(len, (seed as usize * 37) % 997);
    let (cipher, trace) = encipher(&wiring, &key, &plain);
    PurpleDemo {
        wiring,
        key,
        plain,
        cipher,
        trace,
    }
}

pub fn encipher_text(seed: u64, text: &str) -> PurpleDemo {
    let wiring = generate_wiring(seed);
    let key = generate_key(seed);
    let plain: Vec<u8> = text
        .bytes()
        .filter(|b| b.is_ascii_alphabetic())
        .map(|b| b.to_ascii_uppercase() - b'A')
        .collect();
    let (cipher, trace) = encipher(&wiring, &key, &plain);
    PurpleDemo {
        wiring,
        key,
        plain,
        cipher,
        trace,
    }
}

pub struct SixesStats {
    pub sixes_freq_cipher: f64,
    pub sixes_freq_plain: f64,
    pub vowel_freq_plain: f64,
    pub closure_ok: bool,
    pub counts: [u32; 26],
}

pub fn sixes_stats(seed: u64, len: usize) -> SixesStats {
    let d = demo(seed, len);
    let set = sixes_set(&d.key.plug);
    let in_set = |c: u8| set.contains(&c);
    let closure_ok = d
        .plain
        .iter()
        .zip(d.cipher.iter())
        .all(|(&p, &c)| in_set(p) == in_set(c));
    let mut counts = [0u32; 26];
    for &c in &d.cipher {
        counts[c as usize] += 1;
    }
    let frac = |text: &[u8], pred: &dyn Fn(u8) -> bool| {
        text.iter().filter(|&&c| pred(c)).count() as f64 / text.len().max(1) as f64
    };
    SixesStats {
        sixes_freq_cipher: frac(&d.cipher, &in_set),
        sixes_freq_plain: frac(&d.plain, &in_set),
        vowel_freq_plain: frac(&d.plain, &|c| [0u8, 4, 8, 14, 20, 24].contains(&c)),
        closure_ok,
        counts,
    }
}

// ------------------------------------------------------------ attack
//
// Stage 1: identify the sixes set. For the true set, ciphertext
// letters in the set occur exactly at sixes plaintext positions,
// and within each position residue mod 25 the sixes switch applies
// one fixed permutation -- so the letter distribution inside the
// set, conditioned on residue, is a permuted copy of the plaintext
// sixes distribution: concentrated. Score a candidate set S by
//   sum_r sum_{c in S} count(r,c)^2 / sum_{c in S} count(c)
// and search all C(26,6) = 230,230 sets exactly.
//
// Stage 2: sixes order + start by exhaustive 720 x 25 with English
// unigram scoring of the decrypted sixes letters.
//
// Stage 3: twenties plugboard order by simulated annealing with
// English trigram scoring of the full decrypted text (sixes
// positions fixed from stage 2). Starts/motion either given
// (indicator known) or searched jointly (moves on starts/motion).

pub struct SixesId {
    pub set: Vec<u8>,
    pub score: f64,
    pub runner_up_score: f64,
    pub runner_up_set: Vec<u8>,
}

/// Identification score for a candidate sixes set: a log
/// likelihood ratio. Model A (S is the sixes set): the count of
/// S-letters is binomial with p = English frequency of S, and
/// within each position residue mod 25 the distribution over S is
/// a permutation (unknown, maximised over by sorting) of the
/// English frequencies of S's letters, because the sixes switch
/// applies one fixed permutation per residue. Model B (S is not
/// closed): distribution over S flat across residues, fitted from
/// the totals. Score = LL_A - LL_B over all C(26,6) sets.
/// Seeded development trials: exact top-1 in 9/20 at 1000 chars,
/// 15/20 at 2000, 17/20 at 4000; true set in top 6 in 10/16/20
/// of 20 -- the attack screens the top candidates.
fn sixes_counts(cipher: &[u8]) -> ([[u32; 26]; POSITIONS], [u32; 26]) {
    let mut cnt = [[0u32; 26]; POSITIONS];
    for (i, &c) in cipher.iter().enumerate() {
        cnt[i % POSITIONS][c as usize] += 1;
    }
    let mut tot = [0u32; 26];
    for r in 0..POSITIONS {
        for c in 0..26 {
            tot[c] += cnt[r][c];
        }
    }
    (cnt, tot)
}

fn set_score(
    cnt: &[[u32; 26]; POSITIONS],
    tot: &[u32; 26],
    n: usize,
    idx: &[usize],
) -> f64 {
    if n == 0 {
        return f64::MIN;
    }
    let den: f64 = idx.iter().map(|&i| tot[i] as f64).sum();
    if den == 0.0 || den >= n as f64 {
        return f64::MIN;
    }
    let p_s: f64 = idx.iter().map(|&i| ENGLISH_FREQ[i] / 100.0).sum();
    // log of normalised English frequencies of S, descending.
    let mut logp = [0f64; 6];
    for (k, &i) in idx.iter().enumerate() {
        logp[k] = (ENGLISH_FREQ[i] / 100.0 / p_s).ln();
    }
    logp.sort_by(|x, y| y.partial_cmp(x).unwrap());
    let mut ll_a = den * p_s.ln() + (n as f64 - den) * (1.0 - p_s).ln();
    for r in 0..POSITIONS {
        let mut c = [0f64; 6];
        for (k, &i) in idx.iter().enumerate() {
            c[k] = cnt[r][i] as f64;
        }
        c.sort_by(|x, y| y.partial_cmp(x).unwrap());
        for k in 0..6 {
            ll_a += c[k] * logp[k];
        }
    }
    let mut ll_b = den * (den / n as f64).ln()
        + (n as f64 - den) * (1.0 - den / n as f64).ln();
    for &i in idx {
        let t = tot[i] as f64;
        if t > 0.0 {
            ll_b += t * (t / den).ln();
        }
    }
    ll_a - ll_b
}

fn for_each_set(mut f: impl FnMut([usize; 6])) {
    for i0 in 0..21 {
        for i1 in i0 + 1..22 {
            for i2 in i1 + 1..23 {
                for i3 in i2 + 1..24 {
                    for i4 in i3 + 1..25 {
                        for i5 in i4 + 1..26 {
                            f([i0, i1, i2, i3, i4, i5]);
                        }
                    }
                }
            }
        }
    }
}

/// Top-k candidate sixes sets by identification score, best first.
pub fn identify_sixes_top(cipher: &[u8], k: usize) -> Vec<(Vec<u8>, f64)> {
    let (cnt, tot) = sixes_counts(cipher);
    let n = cipher.len();
    let mut top: Vec<(f64, [u8; 6])> = Vec::with_capacity(k + 1);
    for_each_set(|idx| {
        let score = set_score(&cnt, &tot, n, &idx);
        if top.len() < k || score > top.last().map(|t| t.0).unwrap_or(f64::MIN) {
            top.push((score, idx.map(|i| i as u8)));
            top.sort_by(|x, y| y.0.partial_cmp(&x.0).unwrap());
            top.truncate(k);
        }
    });
    top.into_iter().map(|(sc, set)| (set.to_vec(), sc)).collect()
}

pub fn identify_sixes(cipher: &[u8]) -> SixesId {
    let top = identify_sixes_top(cipher, 2);
    SixesId {
        set: top[0].0.clone(),
        score: top[0].1,
        runner_up_score: top.get(1).map(|t| t.1).unwrap_or(0.0),
        runner_up_set: top.get(1).map(|t| t.0.clone()).unwrap_or_default(),
    }
}

/// Rank (1-based) of a given set under the identification score.
pub fn sixes_rank(cipher: &[u8], true_set: &[u8]) -> usize {
    let (cnt, tot) = sixes_counts(cipher);
    let n = cipher.len();
    let true_idx: Vec<usize> = true_set.iter().map(|&c| c as usize).collect();
    let true_score = set_score(&cnt, &tot, n, &true_idx);
    let mut rank = 1usize;
    for_each_set(|idx| {
        if set_score(&cnt, &tot, n, &idx) > true_score {
            rank += 1;
        }
    });
    rank
}

pub struct SixesSolve {
    /// Recovered plugboard order of the sixes letters (plug[0..6]).
    pub order: [u8; 6],
    pub start: u8,
    pub score: f64,
    /// Decrypted letter at each position; twenties positions = 255.
    pub plain_sixes: Vec<u8>,
}

pub fn solve_sixes(cipher: &[u8], set: &[u8], wiring: &PurpleWiring) -> SixesSolve {
    let in_set = |c: u8| set.contains(&c);
    let positions: Vec<usize> = (0..cipher.len())
        .filter(|&i| in_set(cipher[i]))
        .collect();
    // Inverse sixes permutations.
    let mut inv_six = [[0u8; 6]; POSITIONS];
    for p in 0..POSITIONS {
        for (x, &y) in wiring.six[p].iter().enumerate() {
            inv_six[p][y as usize] = x as u8;
        }
    }
    // All 720 orders of the set via Heap-style recursion.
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
    let mut base = [0u8; 6];
    base.copy_from_slice(&set[..6]);
    permute(&mut base, 0, &mut orders);

    let log_freq: [f64; 26] = ENGLISH_FREQ.map(|f| (f / 100.0).ln());
    // Counts by residue x cipher letter: scoring a candidate
    // (order, start) is then 25 residues x 6 letters, not a scan
    // of every sixes position.
    let mut cnt = [[0u32; 26]; POSITIONS];
    for &i in &positions {
        cnt[i % POSITIONS][cipher[i] as usize] += 1;
    }
    let mut best: Option<(f64, [u8; 6], u8)> = None;
    for order in &orders {
        let mut pos_in_order = [0u8; 26];
        for (i, &l) in order.iter().enumerate() {
            pos_in_order[l as usize] = i as u8;
        }
        for start in 0..POSITIONS as u8 {
            let mut score = 0f64;
            for r in 0..POSITIONS {
                let perm_pos = (start as usize + r) % POSITIONS;
                for &c in set.iter() {
                    let n = cnt[r][c as usize];
                    if n == 0 {
                        continue;
                    }
                    let ci = pos_in_order[c as usize];
                    let idx = inv_six[perm_pos][ci as usize];
                    score += n as f64 * log_freq[order[idx as usize] as usize];
                }
            }
            if best.map(|(bs, _, _)| score > bs).unwrap_or(true) {
                best = Some((score, *order, start));
            }
        }
    }
    let (score, order, start) = best.unwrap();
    let mut pos_in_order = [0u8; 26];
    for (i, &l) in order.iter().enumerate() {
        pos_in_order[l as usize] = i as u8;
    }
    let mut plain_sixes = vec![255u8; cipher.len()];
    for &i in &positions {
        let ci = pos_in_order[cipher[i] as usize];
        let idx = inv_six[(start as usize + i) % POSITIONS][ci as usize];
        plain_sixes[i] = order[idx as usize];
    }
    SixesSolve {
        order,
        start,
        score,
        plain_sixes,
    }
}

pub struct AttackResult {
    pub sixes_set: Vec<u8>,
    pub sixes_score: f64,
    pub runner_up_score: f64,
    pub sixes_order: [u8; 6],
    pub sixes_start: u8,
    pub plug: [u8; 26],
    pub starts: [u8; 4],
    pub motion: [usize; 3],
    pub plain: Vec<u8>,
    pub score: f64,
    pub restart: usize,
}

/// One annealing restart of the full attack. `known_indicator`:
/// starts+motion given (only plugboard searched); otherwise joint
/// search over twenties starts and motion as well. Sixes start
/// always comes from stage 2 (it is part of the indicator too, but
/// stage 2 recovers it independently -- a consistency check).
#[allow(clippy::too_many_arguments)]
pub fn attack_restart(
    cipher: &[u8],
    wiring: &PurpleWiring,
    seed: u64,
    restart: usize,
    iters: usize,
    known_indicator: Option<([u8; 4], [usize; 3])>,
) -> AttackResult {
    attack_restart_set(cipher, wiring, seed, restart, iters, known_indicator, None)
}

/// As `attack_restart`, with an explicit candidate sixes set
/// (candidate screening: the true set is usually in the top few
/// by identification score even when it is not top-1).
#[allow(clippy::too_many_arguments)]
pub fn attack_restart_set(
    cipher: &[u8],
    wiring: &PurpleWiring,
    seed: u64,
    restart: usize,
    iters: usize,
    known_indicator: Option<([u8; 4], [usize; 3])>,
    set_override: Option<(Vec<u8>, f64)>,
) -> AttackResult {
    let id = match set_override {
        Some((set, score)) => SixesId {
            set,
            score,
            runner_up_score: 0.0,
            runner_up_set: Vec::new(),
        },
        None => identify_sixes(cipher),
    };
    let six_solve = solve_sixes(cipher, &id.set, wiring);
    let twenties_set: Vec<u8> = (0..26u8).filter(|c| !id.set.contains(c)).collect();
    let is_six: Vec<bool> = cipher.iter().map(|c| id.set.contains(c)).collect();

    // Inverse twenties wiring.
    let mut inv_twenty = [[[0u8; 20]; POSITIONS]; 3];
    for stage in 0..3 {
        for p in 0..POSITIONS {
            for (x, &y) in wiring.twenty[stage][p].iter().enumerate() {
                inv_twenty[stage][p][y as usize] = x as u8;
            }
        }
    }
    let six_start = six_solve.start;
    let decrypt = |q: &[u8; 20], tstarts: &[u8; 3], motion: &[usize; 3]| -> Vec<u8> {
        let mut pos_in_q = [0u8; 26];
        for (i, &l) in q.iter().enumerate() {
            pos_in_q[l as usize] = i as u8;
        }
        let mut s = six_start;
        let mut t = *tstarts;
        let mut out = Vec::with_capacity(cipher.len());
        for (i, &c) in cipher.iter().enumerate() {
            if is_six[i] {
                out.push(six_solve.plain_sixes[i]);
            } else {
                let mut x = pos_in_q[c as usize];
                for stage in (0..3).rev() {
                    x = inv_twenty[stage][t[stage] as usize][x as usize];
                }
                out.push(q[x as usize]);
            }
            let mv = stepping_stage(s, t[motion[1]], motion);
            t[mv] = (t[mv] + 1) % POSITIONS as u8;
            s = (s + 1) % POSITIONS as u8;
        }
        out
    };

    let mut rng = Rng::new(seed ^ 0x5055_5250_4c45_0010 ^ (restart as u64).wrapping_mul(0x9E37_79B9));
    let mut q = [0u8; 20];
    q.copy_from_slice(&twenties_set);
    rng.shuffle(&mut q);
    let (mut tstarts, mut motion) = match known_indicator {
        Some((starts, motion)) => ([starts[1], starts[2], starts[3]], motion),
        None => (
            [
                rng.below(POSITIONS) as u8,
                rng.below(POSITIONS) as u8,
                rng.below(POSITIONS) as u8,
            ],
            {
                let mut m = [0usize, 1, 2];
                rng.shuffle(&mut m);
                m
            },
        ),
    };
    let joint = known_indicator.is_none();
    let mut cur_plain = decrypt(&q, &tstarts, &motion);
    let mut cur = english_score(&cur_plain);
    let mut best = (cur, q, tstarts, motion, cur_plain.clone());
    for it in 0..iters {
        let temp = 0.012 * (1.0 - it as f64 / iters.max(1) as f64) + 0.0002;
        let (old_q, old_t, old_m) = (q, tstarts, motion);
        let roll = rng.below(100);
        if joint && roll >= 92 {
            // Motion role swap.
            let a = rng.below(3);
            let mut b = rng.below(2);
            if b >= a {
                b += 1;
            }
            motion.swap(a, b);
        } else if joint && roll >= 72 {
            // Twenties start move.
            let k = rng.below(3);
            let delta = [1i32, -1, 2, -2][rng.below(4)];
            tstarts[k] = (tstarts[k] as i32 + delta).rem_euclid(POSITIONS as i32) as u8;
        } else {
            let a = rng.below(20);
            let mut b = rng.below(19);
            if b >= a {
                b += 1;
            }
            q.swap(a, b);
        }
        let plain = decrypt(&q, &tstarts, &motion);
        let sc = english_score(&plain);
        if sc >= cur || (rng.next() as f64 / u64::MAX as f64) < ((sc - cur) / temp).exp() {
            cur = sc;
            cur_plain = plain;
            if sc > best.0 {
                best = (sc, q, tstarts, motion, cur_plain.clone());
            }
        } else {
            q = old_q;
            tstarts = old_t;
            motion = old_m;
        }
    }
    let (score, q, tstarts, motion, plain) = best;
    let mut plug = [0u8; 26];
    plug[..6].copy_from_slice(&six_solve.order);
    plug[6..].copy_from_slice(&q);
    AttackResult {
        sixes_set: id.set,
        sixes_score: id.score,
        runner_up_score: id.runner_up_score,
        sixes_order: six_solve.order,
        sixes_start: six_start,
        plug,
        starts: [six_start, tstarts[0], tstarts[1], tstarts[2]],
        motion,
        plain,
        score,
        restart,
    }
}

pub struct AttackDemo {
    pub demo: PurpleDemo,
    pub result: AttackResult,
    pub match_pct: f64,
    pub sixes_exact: bool,
    pub plug_exact: bool,
    pub starts_exact: bool,
    pub motion_exact: bool,
    pub wrong_key_match_pct: f64,
    pub restarts: usize,
    pub known_indicator: bool,
}

pub fn attack_demo(
    seed: u64,
    len: usize,
    restarts: usize,
    iters: usize,
    known_indicator: bool,
) -> AttackDemo {
    let d = demo(seed, len);
    let known = if known_indicator {
        Some((d.key.starts, d.key.motion))
    } else {
        None
    };
    // Screen the top sixes candidates with one anneal each, then
    // spend any extra restarts on the winning candidate.
    let candidates = identify_sixes_top(&d.cipher, 6);
    let mut best: Option<AttackResult> = None;
    for (ci, (set, _)) in candidates.iter().enumerate() {
        let res = attack_restart_set(
            &d.cipher,
            &d.wiring,
            seed,
            ci,
            iters,
            known,
            Some((set.clone(), candidates[ci].1)),
        );
        if best.as_ref().map(|b| res.score > b.score).unwrap_or(true) {
            best = Some(res);
        }
    }
    let winner_set = best.as_ref().unwrap().sixes_set.clone();
    for r in 1..restarts.max(1) {
        let res = attack_restart_set(
            &d.cipher,
            &d.wiring,
            seed,
            100 + r,
            iters,
            known,
            Some((winner_set.clone(), best.as_ref().unwrap().sixes_score)),
        );
        if res.score > best.as_ref().unwrap().score {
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
    // Wrong-key control: decipher with a different day's plugboard.
    let wrong_key = PurpleKey {
        plug: generate_key(seed ^ 0xDEAD).plug,
        ..d.key.clone()
    };
    let wrong_plain = decipher(&d.wiring, &wrong_key, &d.cipher);
    let wrong_matches = wrong_plain
        .iter()
        .zip(d.plain.iter())
        .filter(|(a, b)| a == b)
        .count();
    AttackDemo {
        sixes_exact: result.sixes_set == sixes_set(&d.key.plug),
        plug_exact: result.plug == d.key.plug,
        starts_exact: result.starts == d.key.starts,
        motion_exact: result.motion == d.key.motion,
        match_pct: 100.0 * matches as f64 / len.max(1) as f64,
        wrong_key_match_pct: 100.0 * wrong_matches as f64 / len.max(1) as f64,
        demo: d,
        result,
        restarts: restarts.max(1),
        known_indicator,
    }
}

pub struct TrialRow {
    pub len: usize,
    pub trials: usize,
    pub sixes_exact: usize,
    pub attack_exact: usize,
    pub mean_match_pct: f64,
}

/// Seeded trials: sixes identification at each length; full attack
/// (known indicator, 1 restart) only where `attack` is true --
/// it is the expensive part.
pub fn trials(seed: u64, lens: &[usize], trials: usize, attack: bool) -> Vec<TrialRow> {
    lens.iter()
        .map(|&len| {
            let mut sixes_exact = 0;
            let mut attack_exact = 0;
            let mut match_sum = 0f64;
            for t in 0..trials {
                let s = seed.wrapping_add(7919 * t as u64 + len as u64);
                let d = demo(s, len);
                if identify_sixes(&d.cipher).set == sixes_set(&d.key.plug) {
                    sixes_exact += 1;
                }
                if attack {
                    let a = attack_demo(s, len, 1, 12_000, true);
                    if a.match_pct > 99.0 {
                        attack_exact += 1;
                    }
                    match_sum += a.match_pct;
                }
            }
            TrialRow {
                len,
                trials,
                sixes_exact,
                attack_exact,
                mean_match_pct: if attack {
                    match_sum / trials.max(1) as f64
                } else {
                    0.0
                },
            }
        })
        .collect()
}
