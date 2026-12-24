//! Fialka M-125 (Soviet) -- ten 30-contact rotors, punched-card
//! commutator, blocking-pin irregular stepping, magic-circuit
//! reflector. The Enigma descendant that fixed the known flaws.
//!
//! Historical model (structure as documented by Crypto Museum's
//! Fialka pages / Reuvers & Simons Reference Manual, and Antal &
//! Zajac, "Key Space and Period of Fialka M-125", Cryptologia
//! 39(2) 2015). Variant modelled: M-125-3 class with the
//! PROTON-2 adjustable rotors (1978), with a fixed-rotor mode
//! for the pre-1978 machine. Brief corrections, recorded as
//! decisions: the punched card does NOT key the rotor cores --
//! it is a 30x30 commutator (Kc 30x30) between keyboard and
//! entry disc, one hole per row/column, i.e. a full permutation
//! of the 30 lines, changed daily (Enigma's plugboard replaced
//! by something far stronger: 30! against pairwise swaps).
//! Core orientation/flip/assignment comes from the daily key
//! table, not the card.
//!
//! * Ten rotors, 30 contacts each. Index ring order (Cyrillic):
//!   А Б В Г Д Е Ж З И К Л М Н О П Р С Т У Ф Х Ц Ч Ш Щ Ы Ь Ю Я Й
//!   (no Ё/Ъ/Э; Й last). Rotors identified by А..К, placed on
//!   the spindle in daily-key order. Signal enters at the right
//!   (slot 10) and leaves the drum at the left (slot 1) into
//!   the reflector. For the published series the fixed
//!   keyboard and entry-disc wiring is modelled explicitly;
//!   for the seeded lab series it is folded into the card
//!   permutation, as before (stated: a fixed permutation
//!   conjugating the card changes nothing an attacker or
//!   operator can observe).
//! * Adjustable (PROTON-2) rotors: wiring core removable --
//!   can sit in any rotor, rotated to 30 orientations, flipped
//!   side 1/side 2; letter ring shiftable (ring setting); the
//!   blocking-pin ring rotatable relative to the letter ring.
//!   All are daily-key items. Fixed rotors (1956-1978): none
//!   of that, order + start positions + card only.
//! * Stepping: advance blocking pins on each rotor rim. Two
//!   chains, neighbours stepping in opposite directions. Even
//!   slots (2,4,6,8,10 from the left) step backward; slot 2
//!   steps every keypress, then slot 4 steps unless a blocking
//!   pin on slot 2's rotor is at the sensing position, then 6,
//!   8, 10 likewise. Odd chain: slot 9 steps forward every
//!   keypress, then 7, 5, 3, 1 unless blocked by pins on 9, 7,
//!   5, 3. (Antal & Zajac's RotorClocking; consistent with
//!   Crypto Museum's published 20-step tables for the Polish
//!   and Czech machines, where slots 2 and 9 move on every step
//!   and the chains reach slots 1/10 only occasionally.) Pin
//!   counts on surviving rotors: 7, 11, 13, 17, 19 or 23 of
//!   30 (Antal & Zajac; the published 3K/6K counts below match
//!   exactly). For the published series the pin is sensed
//!   pre-step at the documented drive-cog contact; for the
//!   seeded lab series it is sensed at the post-step window
//!   position, the original convention, absorbed into the
//!   seeded pin set.
//! * Reflector: fixed, non-removable, identical on all known
//!   machines. 13 contact pairs, one isolated contact (number
//!   13) whose signal overrides the output with the input
//!   letter -- a letter CAN encipher to itself, probability
//!   1/30 -- and three contacts in the "magic circuit" forming
//!   a 3-cycle. The 3-cycle breaks reciprocity: coding and
//!   decoding are different switch positions, the 3-cycle
//!   running in reverse for decoding. Modelled exactly so.
//! * WIRING PROVENANCE (v0.18.0 Polish 3K / Czechoslovak 6K;
//!   v0.37.0 Soviet 68 / Hungarian 5K, Boyko chose both):
//!   rotor wiring and pin positions were country-specific
//!   series (68 USSR, 3K Poland, 4K DDR, 5K Hungary, 6K
//!   Czechoslovakia). All four recovered series are now
//!   PUBLISHED data in this lab. 3K/6K were cross-checked
//!   two independent ways: flipped cores reproduce the
//!   published reversed-maze tables (600/600 contacts) and
//!   pins reproduce Crypto Museum's published 20-step
//!   tables exactly. 68/5K come from Crypto Museum's XML
//!   files for simulator authors (fialka_xml.zip v0.10,
//!   25 Dec 2017; Wheels/68.xml, 5K.xml, Reuvers & Simons),
//!   accepted only after the XML interpretation was
//!   validated by exact agreement of its 3K/6K wiring/pins
//!   (and keyboard/entry/reflector) with the lab's existing
//!   published data, and the 68/5K pins then reproduced
//!   Crypto Museum's published 20-step tables for the
//!   Russian (rus.htm) and Hungarian (hu.htm) machines
//!   exactly, pin counts in the documented set. No
//!   reversed-maze table is published for 68/5K, so no
//!   flipped-core cross-check is claimed for them; the
//!   flipped transform is the same documented mirrored
//!   inverse. The fixed keyboard/card-reader mapping,
//!   entry disc and reflector pairs/3-cycle are likewise
//!   published and shared by all published series, with
//!   the documented conventions: encipher first, step
//!   after; displacement window + ring - core; flipped
//!   core = mirrored inverse -W^-1(-x); blocking pin
//!   sensed pre-step at the drive cog (contact 18 even
//!   chain / 21 odd chain at window A, ring A). 4K has no
//!   surviving rotors and 7K is unknown, so no wiring is
//!   claimed for them; the old seeded reconstruction
//!   stays available as the labelled "lab" series,
//!   unchanged, so earlier numbers remain reproducible.
//!   The punched card is a daily-key item and is seeded in
//!   every series. NumLock/numbers mode, print head, tape
//!   punch and indicator procedure are not modelled
//!   (stated scope).
//!
//! Attack scope, honestly: wiring assumed known (captured
//! machine / published series). Component searches are exact
//! where the unknown is small (one or two start positions;
//! crib search over the four chain-head start positions with
//! the rest known). Annealing over all ten start positions --
//! card known or card unknown too -- is measured to fail at
//! lab lengths: ten rotors deep, a partly-correct setting
//! gives no partial plaintext and the score surface has no
//! slope, the Typex lesson with the volume turned up. The
//! card's 30! is accounted separately: stealing the card
//! removes log10 32.42 of keyspace and still leaves the
//! 30^10 start space. Measured limits under stated budgets;
//! never "unbreakable".

use crate::machine::Rng;
use std::sync::OnceLock;

pub const N: usize = 30;
pub const ROTORS: usize = 10;
/// Index-ring order, indices 0..29.
pub const ALPHABET: [char; N] = [
    'А', 'Б', 'В', 'Г', 'Д', 'Е', 'Ж', 'З', 'И', 'К', 'Л', 'М', 'Н', 'О', 'П', 'Р', 'С', 'Т',
    'У', 'Ф', 'Х', 'Ц', 'Ч', 'Ш', 'Щ', 'Ы', 'Ь', 'Ю', 'Я', 'Й',
];
/// Rotor identification letters А..К (indices 0..9 of ALPHABET).
pub const ROTOR_IDS: [char; ROTORS] = ['А', 'Б', 'В', 'Г', 'Д', 'Е', 'Ж', 'З', 'И', 'К'];
/// Documented blocking-pin counts on surviving rotors.
pub const PIN_COUNTS: [usize; 6] = [7, 11, 13, 17, 19, 23];
/// Isolated reflector contact: number 13 (1-based), index 12.
pub const MAGIC_FIXED: u8 = 12;

pub fn display(symbols: &[u8]) -> String {
    symbols
        .iter()
        .map(|&s| ALPHABET[(s as usize) % N])
        .collect()
}

pub fn group5(s: &str) -> String {
    let chars: Vec<char> = s.chars().collect();
    chars
        .chunks(5)
        .map(|c| c.iter().collect::<String>())
        .collect::<Vec<_>>()
        .join(" ")
}

/// Parse Cyrillic text over the 30-letter ring alphabet
/// (case-insensitive; Ё folds to Е; other characters dropped).
pub fn parse_text(text: &str) -> Vec<u8> {
    text.chars()
        .filter_map(|c| {
            let up: Vec<char> = c.to_uppercase().collect();
            let c = if up[0] == 'Ё' { 'Е' } else { up[0] };
            ALPHABET.iter().position(|&a| a == c).map(|i| i as u8)
        })
        .collect()
}

// ------------------------------------------------------------ corpus
// Lab-composed period-style Russian diplomatic/military text,
// disclosed. Letters restricted to the 30-letter ring alphabet
// (no Ё/Ъ/Э). Plaintext source and trigram scorer both use it,
// as with the Purple English corpus.

const RUSSIAN_CORPUS: &str = "\
ПОСОЛ СООБЩАЕТ ЧТО ПРАВИТЕЛЬСТВО СОГЛАСНО НАЧАТЬ ПЕРЕГОВОРЫ О ТОРГОВОМ \
СОГЛАШЕНИИ В БЛИЖАЙШИЕ ДНИ И ПРОСИТ УКАЗАНИЙ О СОСТАВЕ ДЕЛЕГАЦИИ МИНИСТР \
ИНОСТРАННЫХ ДЕЛ ЗАЯВИЛ ЧТО НАША СТРАНА НЕ ИМЕЕТ ТЕРРИТОРИАЛЬНЫХ ПРЕТЕНЗИЙ \
К СОСЕДЯМ И СТРЕМИТСЯ К МИРНОМУ УРЕГУЛИРОВАНИЮ ВСЕХ СПОРНЫХ ВОПРОСОВ \
КОМАНДОВАНИЕ ФЛОТА ДОКЛАДЫВАЕТ ЧТО КОРАБЛИ ВЫШЛИ В МОРЕ ДЛЯ УЧЕНИЙ И \
ВЕРНУТСЯ В БАЗУ К КОНЦУ НЕДЕЛИ РАЗВЕДКА ОТМЕЧАЕТ ПЕРЕДВИЖЕНИЕ ВОЙСК К \
СЕВЕРНОЙ ГРАНИЦЕ И УСИЛЕНИЕ ГАРНИЗОНОВ В ПРИГРАНИЧНЫХ РАЙОНАХ ШТАБ \
СЧИТАЕТ ЧТО ПОДГОТОВКА К НАСТУПЛЕНИЮ ЗАВЕРШЕНА И ПРОСИТ РАЗРЕШЕНИЯ НА \
ПЕРЕБРОСКУ РЕЗЕРВОВ ТОРГОВЫЙ ПРЕДСТАВИТЕЛЬ СООБЩАЕТ ЧТО ПОСТАВКИ \
ОБОРУДОВАНИЯ ЗАДЕРЖИВАЮТСЯ ИЗ ЗА НЕХВАТКИ ТРАНСПОРТА И ПРОСИТ СРОЧНО \
ВЫДЕЛИТЬ ДОПОЛНИТЕЛЬНЫЕ ВАГОНЫ СОВЕТ МИНИСТРОВ РАССМОТРЕЛ ВОПРОС О \
СНАБЖЕНИИ АРМИИ ЗИМНИМ ОБМУНДИРОВАНИЕМ И ПРИНЯЛ РЕШЕНИЕ УВЕЛИЧИТЬ \
ПРОИЗВОДСТВО НА ЗАВОДАХ ВОСТОЧНЫХ ОБЛАСТЕЙ ГЕНЕРАЛЬНЫЙ ШТАБ ТРЕБУЕТ \
ЕЖЕДНЕВНЫХ СВОДОК О СОСТОЯНИИ СВЯЗИ И О НАЛИЧИИ ГОРЮЧЕГО НА СКЛАДАХ \
ПОСОЛЬСТВО ПРОСИТ ВИЗЫ ДЛЯ ЧЛЕНОВ ДЕЛЕГАЦИИ И СООБЩАЕТ ЧТО ПЕРЕГОВОРЫ \
НАЧНУТСЯ В ПОНЕДЕЛЬНИК УТРОМ В ЗДАНИИ МИНИСТЕРСТВА КОМАНДИР ДИВИЗИИ \
ДОКЛАДЫВАЕТ ЧТО ПОЛКИ ЗАНЯЛИ ИСХОДНЫЕ РУБЕЖИ И ГОТОВЫ К ВЫПОЛНЕНИЮ \
ЗАДАЧИ ПО ПЕРВОМУ ПРИКАЗУ АВИАЦИЯ ПРОВЕЛА РАЗВЕДКУ НАД МОРЕМ И НЕ \
ОБНАРУЖИЛА КОРАБЛЕЙ ПРОТИВНИКА В ЗАДАННОМ РАЙОНЕ НАЧАЛЬНИК СВЯЗИ \
ПРЕДУПРЕЖДАЕТ ЧТО РАДИООБМЕН СЛЕДУЕТ СОКРАТИТЬ И ВСЕ ВАЖНЫЕ ПРИКАЗЫ \
ПЕРЕДАВАТЬ ТОЛЬКО ПО ПРОВОДАМ ИЛИ ЧЕРЕЗ СВЯЗНЫХ ТОРГОВАЯ ДЕЛЕГАЦИЯ \
ПОДПИСАЛА ПРОТОКОЛ О ПОСТАВКАХ ЗЕРНА И УГЛЯ НА СЛЕДУЮЩИЙ ГОД \
ПРАВИТЕЛЬСТВО ОПРОВЕРГАЕТ СЛУХИ О МОБИЛИЗАЦИИ И ЗАЯВЛЯЕТ ЧТО МЕРЫ \
НОСЯТ ЧИСТО ОБОРОНИТЕЛЬНЫЙ ХАРАКТЕР ВОЕННЫЙ АТТАШЕ НАБЛЮДАЛ КРУПНЫЕ \
МАНЕВРЫ У ГРАНИЦЫ И СЧИТАЕТ ЧТО УЧЕНИЯ НОСЯТ ДЕМОНСТРАТИВНЫЙ ХАРАКТЕР \
МИНИСТЕРСТВО ФИНАНСОВ СООБЩАЕТ ЧТО БЮДЖЕТ УТВЕРЖДЕН И СРЕДСТВА НА \
ОБОРОНУ УВЕЛИЧЕНЫ ПО СРАВНЕНИЮ С ПРОШЛЫМ ГОДОМ КОМАНДОВАНИЕ ОКРУГА \
ПРОСИТ ПРИСЛАТЬ ИНСТРУКТОРОВ ДЛЯ ОБУЧЕНИЯ НОВЫХ ЧАСТЕЙ РАДИОСВЯЗИ \
ПОСОЛ БЫЛ ПРИНЯТ ГЛАВОЙ ПРАВИТЕЛЬСТВА И ВРУЧИЛ ВЕРИТЕЛЬНЫЕ ГРАМОТЫ В \
ТОРЖЕСТВЕННОЙ ОБСТАНОВКЕ ГАЗЕТЫ ПИШУТ ЧТО ПЕРЕГОВОРЫ ПРОХОДЯТ В \
ДРУЖЕСТВЕННОЙ АТМОСФЕРЕ И СТОРОНЫ НАДЕЮТСЯ НА СКОРОЕ СОГЛАШЕНИЕ \
ШТАБ ФЛОТА ПЛАНИРУЕТ ВЫХОД КОРАБЛЕЙ В ОТКРЫТОЕ МОРЕ ДЛЯ ПРОВЕРКИ \
БОЕГОТОВНОСТИ КОРАБЛЕЙ И КОМАНД НАЧАЛЬНИК ТЫЛА ДОКЛАДЫВАЕТ ЧТО \
ЗАПАСЫ ПРОДОВОЛЬСТВИЯ НА СКЛАДАХ ДОСТАТОЧНЫ НА ТРИ МЕСЯЦА ДЕЛЕГАЦИЯ \
ВЫЕХАЛА В СТОЛИЦУ СОСЕДНЕЙ СТРАНЫ ДЛЯ ПОДПИСАНИЯ ДОГОВОРА О ДРУЖБЕ И \
ВЗАИМНОЙ ПОМОЩИ КОМАНДИР КОРПУСА ТРЕБУЕТ УСИЛИТЬ ОХРАНУ МОСТОВ И \
ЖЕЛЕЗНЫХ ДОРОГ В ТЫЛУ АРМИИ РАЗВЕДКА ПРЕДУПРЕЖДАЕТ О ВОЗМОЖНОМ \
НАЛЕТЕ АВИАЦИИ НА ПОРТЫ И ВОЕННЫЕ ПОЛЯ В БЛИЖАЙШИЕ НОЧИ МИНИСТР \
ОБОРОНЫ ЗАЯВИЛ ЧТО АРМИЯ ГОТОВА ОТРАЗИТЬ ЛЮБОЕ НАПАДЕНИЕ И ЧТО \
ГРАНИЦЫ СТРАНЫ НАХОДЯТСЯ ПОД НАДЕЖНОЙ ОХРАНОЙ";

fn corpus_letters() -> &'static Vec<u8> {
    static LETTERS: OnceLock<Vec<u8>> = OnceLock::new();
    LETTERS.get_or_init(|| parse_text(RUSSIAN_CORPUS))
}

pub fn plain_letters(n: usize, offset: usize) -> Vec<u8> {
    let all = corpus_letters();
    (0..n).map(|i| all[(offset + i) % all.len()]).collect()
}

fn trigram_table() -> &'static Vec<f32> {
    static TABLE: OnceLock<Vec<f32>> = OnceLock::new();
    TABLE.get_or_init(|| {
        let letters = corpus_letters();
        let mut counts = vec![0.01f64; N * N * N];
        for w in letters.windows(3) {
            counts[(w[0] as usize * N + w[1] as usize) * N + w[2] as usize] += 1.0;
        }
        let total: f64 = counts.iter().sum();
        counts
            .iter()
            .map(|&c| (c / total).ln() as f32)
            .collect()
    })
}

/// Russian trigram log scorer over the 30-letter alphabet,
/// trained on the lab corpus above.
pub fn russian_score(text: &[u8]) -> f64 {
    if text.len() < 3 {
        return -10.0;
    }
    let t = trigram_table();
    let mut sum = 0f64;
    for w in text.windows(3) {
        sum += t[(w[0] as usize * N + w[1] as usize) * N + w[2] as usize] as f64;
    }
    sum / (text.len() - 2) as f64
}

// ------------------------------------------------------------ wiring

/// Which rotor series the machine carries. `Polish3K` and
/// `Czech6K` are published wiring/pin data (v0.18.0);
/// `Soviet68` and `Hungarian5K` are published wiring/pin
/// data from Crypto Museum's simulator XML (v0.37.0,
/// validated as described in the module header);
/// `LabSeeded` is the original seeded reconstruction, kept
/// unchanged and labelled. Default everywhere is Polish3K.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Series {
    LabSeeded,
    Polish3K,
    Czech6K,
    Soviet68,
    Hungarian5K,
}

impl Series {
    pub fn parse(text: &str) -> Series {
        match text.to_ascii_lowercase().as_str() {
            "lab" | "seeded" => Series::LabSeeded,
            "6k" | "czech" | "cz" => Series::Czech6K,
            "68" | "ussr" | "soviet" | "ru" | "russian" => Series::Soviet68,
            "5k" | "hungarian" | "hu" | "hungary" => Series::Hungarian5K,
            _ => Series::Polish3K,
        }
    }
    pub fn id(self) -> &'static str {
        match self {
            Series::LabSeeded => "lab",
            Series::Polish3K => "3k",
            Series::Czech6K => "6k",
            Series::Soviet68 => "68",
            Series::Hungarian5K => "5k",
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            Series::LabSeeded => "lab series (seeded reconstruction)",
            Series::Polish3K => "Polish 3K series (published wiring + pins)",
            Series::Czech6K => "Czechoslovak 6K series (published wiring + pins)",
            Series::Soviet68 => "Soviet 68 series (published wiring + pins)",
            Series::Hungarian5K => "Hungarian 5K series (published wiring + pins)",
        }
    }
    pub fn published(self) -> bool {
        self != Series::LabSeeded
    }
}

/// Rotor core wirings + blocking pins + reflector (+ fixed
/// keyboard/entry wiring for the published series).
#[derive(Clone, Debug)]
pub struct FialkaWiring {
    pub series: Series,
    /// Core wiring per core id (input contact -> output contact
    /// at zero offset, side 1 up).
    pub cores: [[u8; N]; ROTORS],
    /// Blocking pins per rotor id, by ring position.
    pub pins: [[bool; N]; ROTORS],
    pub pin_counts: [usize; ROTORS],
    /// Reflector permutation for coding (13 pairs, one 3-cycle,
    /// fixed point at MAGIC_FIXED). Decoding uses its inverse.
    pub reflector: [u8; N],
    /// Fixed keyboard -> card-reader mapping (published series;
    /// identity, unused, for the lab series).
    pub keyboard: [u8; N],
    /// Fixed entry disc, card side -> drum side (published
    /// series; identity, unused, for the lab series).
    pub entry: [u8; N],
}

// Published data, transcribed as factual values with
// attribution (accessed 2026-12-21). Normal wiring tables:
// rows = input contact 1..30 (right/spring side), columns =
// rotor A..K, values = output contact (left/flat side), basic
// setting (ring A, matching core side 1, core mark at A).
// 3K: Hamer & Perera 2003 measurements (Enigma Museum,
// enigmamuseum.com/mfr.htm). 6K: Reuvers measurements
// (Crypto Museum / Fialka Reference Manual). Blocking-pin
// positions (1-based physical wheel coordinates): Perera,
// Hamer & Reuvers tables, same sources. Cross-checks run in
// the validation anchors: (a) flipping each core by the
// documented mirrored-inverse transform reproduces the
// independently published reversed-maze tables of Guerrero
// Romero & Perera 2005 (enigmamuseum.com/mfrevw.htm) on all
// 600 contacts; (b) the pin positions reproduce Crypto
// Museum's published 20-step tables for the Polish and Czech
// machines exactly; (c) pin counts match the published
// per-rotor counts. The 68 (USSR) and 5K (Hungary) tables
// below (v0.37.0) are transcribed from Crypto Museum's XML
// files for simulator authors (fialka_xml.zip v0.10,
// 25 Dec 2017; Wheels/68.xml auth Reuvers & Simons dated
// 2017-07-05, Wheels/5K.xml dated 2014-07-05; factual
// values with attribution). XML interpretation (wheel
// id 1..10 = rotor A..K, w id = input contact, s = output
// contact, p="true" = blocking pin at that contact) was
// validated before use: the XML 3K/6K wiring and pins
// match the lab's existing published tables exactly
// (300/300 contacts and every pin, both series), and the
// XML machine file's keyboard/entry/reflector match the
// lab's published fixed wiring exactly. The 68/5K pins
// then reproduce Crypto Museum's published 20-step tables
// (m125_3/rus.htm, m125_3/hu.htm, accessed 2026-12-22)
// exactly -- the anchors re-run that check -- and every
// pin count lies in the documented set {7,11,13,17,19,23}.
// No reversed-maze table is published for 68/5K, so the
// flipped-core transform is not independently
// cross-checked for those two series (stated, not claimed).
const WIRING_3K: [[u8; ROTORS]; N] = [
    [23, 3, 20, 16, 18, 9, 7, 29, 5, 20],
    [22, 24, 5, 21, 15, 14, 9, 27, 19, 24],
    [3, 20, 7, 28, 1, 13, 5, 15, 2, 8],
    [7, 2, 15, 11, 22, 20, 26, 13, 27, 25],
    [4, 6, 21, 27, 19, 24, 6, 8, 20, 19],
    [8, 21, 27, 3, 16, 8, 4, 2, 26, 1],
    [16, 26, 4, 15, 29, 2, 19, 25, 7, 17],
    [6, 7, 1, 12, 8, 6, 3, 12, 11, 5],
    [10, 18, 22, 24, 17, 5, 8, 6, 16, 15],
    [20, 4, 17, 30, 4, 19, 28, 23, 18, 27],
    [15, 17, 23, 9, 3, 11, 22, 9, 3, 9],
    [17, 23, 13, 17, 14, 28, 12, 18, 13, 12],
    [24, 15, 30, 4, 6, 30, 21, 24, 4, 22],
    [9, 19, 6, 20, 30, 3, 24, 1, 23, 10],
    [30, 10, 26, 25, 23, 18, 23, 14, 28, 18],
    [12, 30, 10, 8, 5, 15, 10, 21, 21, 3],
    [25, 13, 16, 1, 26, 7, 13, 17, 6, 16],
    [11, 28, 14, 29, 13, 25, 1, 10, 24, 30],
    [1, 29, 19, 19, 25, 16, 16, 3, 29, 4],
    [28, 11, 18, 18, 10, 1, 29, 11, 30, 14],
    [27, 9, 29, 14, 12, 12, 2, 22, 15, 7],
    [5, 25, 24, 10, 21, 23, 25, 7, 17, 23],
    [29, 1, 3, 5, 27, 27, 27, 16, 9, 11],
    [26, 14, 12, 23, 20, 29, 15, 4, 12, 2],
    [2, 22, 9, 26, 7, 17, 18, 19, 8, 29],
    [18, 8, 11, 7, 11, 10, 11, 26, 22, 26],
    [21, 27, 2, 6, 24, 21, 14, 5, 25, 28],
    [14, 5, 28, 22, 9, 4, 17, 30, 10, 21],
    [13, 12, 8, 2, 2, 22, 30, 28, 1, 6],
    [19, 16, 25, 13, 28, 26, 20, 20, 14, 13],
];

const REVERSED_3K: [[u8; ROTORS]; N] = [
    [13, 9, 24, 15, 29, 12, 14, 18, 3, 26],
    [17, 16, 19, 22, 18, 19, 3, 4, 12, 14],
    [9, 13, 11, 14, 25, 8, 12, 1, 13, 7],
    [12, 14, 4, 29, 2, 20, 22, 3, 17, 5],
    [11, 5, 26, 27, 9, 9, 9, 30, 28, 22],
    [8, 25, 17, 7, 15, 2, 28, 6, 26, 6],
    [15, 10, 2, 17, 13, 14, 10, 25, 5, 28],
    [19, 30, 10, 23, 5, 27, 18, 19, 14, 30],
    [1, 20, 21, 8, 17, 10, 17, 22, 18, 10],
    [30, 7, 23, 4, 28, 3, 21, 11, 6, 19],
    [5, 26, 27, 30, 10, 5, 19, 16, 16, 4],
    [22, 29, 1, 18, 8, 28, 2, 2, 27, 1],
    [2, 18, 13, 13, 27, 22, 25, 7, 30, 27],
    [6, 23, 12, 12, 1, 17, 7, 20, 22, 17],
    [20, 21, 22, 20, 23, 7, 4, 15, 10, 25],
    [25, 2, 15, 1, 26, 13, 13, 9, 23, 15],
    [21, 19, 28, 25, 30, 16, 8, 29, 11, 23],
    [4, 8, 14, 11, 20, 30, 5, 17, 2, 12],
    [3, 15, 20, 2, 14, 29, 15, 28, 20, 2],
    [16, 3, 8, 24, 11, 11, 20, 24, 8, 20],
    [14, 12, 6, 28, 6, 21, 6, 12, 24, 9],
    [23, 17, 16, 10, 12, 6, 16, 14, 4, 18],
    [18, 11, 7, 21, 4, 1, 30, 21, 9, 21],
    [26, 6, 3, 16, 24, 26, 23, 27, 7, 29],
    [28, 24, 29, 6, 7, 15, 1, 10, 25, 11],
    [24, 27, 18, 5, 19, 24, 27, 23, 15, 3],
    [10, 4, 30, 9, 16, 23, 29, 5, 1, 24],
    [27, 22, 25, 19, 22, 4, 26, 8, 19, 13],
    [29, 1, 9, 26, 21, 18, 24, 13, 21, 16],
    [7, 28, 5, 3, 3, 25, 11, 26, 29, 8],
];

const PINS_3K: [&[u8]; ROTORS] = [
    &[2, 5, 10, 11, 13, 15, 17, 18, 21, 22, 25, 27, 29],
    &[3, 5, 7, 11, 13, 15, 16, 17, 18, 19, 20, 22, 23, 25, 28, 29, 30],
    &[1, 9, 16, 18, 22, 25, 29],
    &[1, 3, 4, 5, 6, 7, 9, 10, 12, 14, 15, 16, 17, 19, 20, 21, 22, 23, 24, 26, 27, 28, 30],
    &[3, 5, 7, 8, 14, 17, 23],
    &[4, 9, 12, 17, 18, 19, 20, 23, 25, 26, 27, 28, 30],
    &[1, 3, 4, 5, 6, 7, 8, 10, 11, 12, 13, 14, 15, 18, 20, 21, 22, 23, 25, 26, 27, 28, 30],
    &[4, 11, 12, 13, 22, 25, 30],
    &[1, 2, 3, 4, 6, 8, 11, 12, 14, 16, 21, 22, 23, 24, 25, 26, 29],
    &[5, 8, 11, 13, 14, 15, 20, 21, 24, 25, 27, 28, 29],
];

const WIRING_6K: [[u8; ROTORS]; N] = [
    [13, 20, 29, 4, 18, 16, 26, 16, 12, 9],
    [22, 8, 11, 12, 2, 4, 23, 22, 1, 21],
    [8, 5, 4, 19, 15, 14, 7, 14, 17, 8],
    [18, 15, 22, 29, 7, 24, 5, 30, 29, 16],
    [20, 4, 24, 24, 20, 23, 13, 24, 6, 25],
    [12, 28, 16, 23, 28, 19, 8, 15, 4, 5],
    [28, 21, 18, 7, 8, 30, 24, 17, 7, 20],
    [4, 1, 2, 30, 13, 3, 30, 20, 11, 22],
    [15, 24, 23, 15, 23, 1, 29, 4, 15, 4],
    [27, 13, 3, 1, 12, 8, 20, 7, 3, 27],
    [3, 29, 17, 20, 19, 27, 22, 27, 21, 14],
    [5, 12, 8, 14, 27, 13, 9, 12, 25, 19],
    [16, 14, 20, 18, 4, 9, 12, 6, 9, 1],
    [14, 23, 5, 2, 24, 5, 10, 13, 26, 15],
    [23, 25, 28, 16, 10, 29, 25, 25, 30, 30],
    [26, 7, 12, 27, 14, 10, 16, 21, 13, 2],
    [1, 9, 15, 10, 11, 15, 3, 1, 22, 10],
    [25, 30, 26, 25, 6, 26, 21, 5, 20, 17],
    [17, 27, 30, 17, 30, 22, 19, 26, 10, 7],
    [11, 3, 7, 28, 3, 7, 18, 8, 24, 24],
    [30, 11, 21, 6, 17, 25, 4, 11, 27, 12],
    [10, 18, 19, 21, 26, 17, 1, 23, 14, 18],
    [24, 17, 13, 11, 22, 20, 28, 29, 28, 29],
    [7, 19, 10, 8, 1, 11, 27, 28, 23, 3],
    [6, 22, 27, 22, 29, 2, 6, 3, 2, 23],
    [21, 10, 25, 5, 25, 6, 2, 18, 5, 6],
    [29, 2, 9, 9, 16, 21, 15, 10, 19, 13],
    [2, 26, 1, 3, 21, 28, 17, 19, 18, 28],
    [9, 6, 14, 26, 5, 18, 11, 2, 16, 26],
    [19, 16, 6, 13, 9, 12, 14, 9, 8, 11],
];

const REVERSED_6K: [[u8; ROTORS]; N] = [
    [15, 24, 4, 22, 8, 23, 10, 15, 30, 19],
    [11, 14, 13, 24, 13, 25, 24, 28, 17, 17],
    [5, 21, 1, 28, 7, 17, 23, 9, 28, 9],
    [25, 26, 17, 12, 26, 4, 9, 8, 9, 4],
    [22, 13, 7, 16, 20, 21, 8, 21, 11, 22],
    [16, 4, 14, 3, 10, 14, 1, 13, 18, 3],
    [14, 17, 6, 14, 6, 11, 17, 17, 20, 27],
    [9, 23, 27, 27, 18, 28, 25, 27, 12, 12],
    [17, 18, 23, 26, 23, 27, 30, 10, 8, 7],
    [30, 7, 28, 7, 9, 13, 21, 30, 15, 24],
    [6, 25, 11, 10, 4, 5, 14, 16, 21, 30],
    [27, 1, 19, 21, 27, 9, 22, 24, 14, 25],
    [2, 8, 10, 29, 21, 26, 13, 4, 5, 20],
    [28, 10, 25, 19, 1, 3, 12, 6, 4, 10],
    [13, 9, 21, 13, 11, 10, 4, 25, 29, 14],
    [19, 2, 26, 17, 5, 1, 16, 1, 3, 28],
    [23, 28, 15, 23, 29, 15, 5, 26, 23, 18],
    [18, 19, 3, 20, 16, 29, 2, 29, 10, 21],
    [1, 22, 9, 2, 24, 20, 27, 18, 16, 5],
    [26, 20, 16, 30, 22, 2, 19, 20, 1, 11],
    [12, 11, 30, 9, 15, 8, 3, 11, 24, 2],
    [10, 6, 8, 15, 17, 16, 18, 5, 13, 15],
    [3, 15, 5, 5, 2, 19, 20, 2, 19, 1],
    [29, 30, 20, 8, 25, 22, 26, 12, 2, 29],
    [8, 16, 12, 25, 28, 12, 29, 22, 25, 13],
    [7, 3, 2, 11, 14, 6, 7, 19, 27, 6],
    [20, 29, 18, 6, 3, 18, 28, 14, 6, 26],
    [24, 27, 29, 1, 19, 30, 11, 23, 26, 23],
    [21, 12, 22, 4, 12, 24, 15, 7, 22, 8],
    [4, 5, 24, 18, 30, 7, 6, 3, 7, 16],
];

const PINS_6K: [&[u8]; ROTORS] = [
    &[1, 2, 3, 5, 7, 11, 13, 14, 16, 17, 19, 20, 22, 23, 24, 25, 27, 29, 30],
    &[6, 8, 13, 16, 18, 20, 22, 24, 25, 27, 29],
    &[4, 8, 12, 18, 21, 27, 29],
    &[1, 3, 6, 7, 8, 10, 11, 12, 13, 14, 18, 19, 20, 21, 23, 25, 26, 27, 29],
    &[10, 13, 18, 22, 24, 29, 30],
    &[3, 6, 7, 8, 12, 13, 14, 18, 19, 20, 21, 22, 24, 25, 26, 28, 30],
    &[1, 2, 3, 7, 8, 9, 15, 16, 17, 19, 21, 22, 23, 24, 25, 26, 29],
    &[2, 3, 7, 8, 20, 24, 26, 27, 28, 29, 30],
    &[2, 5, 6, 11, 18, 22, 25],
    &[1, 2, 3, 5, 6, 8, 9, 10, 12, 13, 14, 15, 16, 18, 19, 20, 22, 23, 24, 26, 27, 29, 30],
];

const WIRING_68: [[u8; ROTORS]; N] = [
    [4, 15, 5, 20, 5, 27, 26, 8, 18, 10],
    [9, 23, 25, 23, 20, 18, 30, 26, 17, 8],
    [7, 29, 14, 18, 8, 2, 29, 16, 5, 24],
    [27, 5, 4, 21, 10, 5, 3, 12, 12, 27],
    [19, 8, 29, 13, 4, 16, 16, 24, 2, 2],
    [22, 18, 1, 15, 14, 10, 6, 7, 28, 5],
    [24, 30, 27, 12, 23, 19, 14, 22, 26, 7],
    [30, 10, 13, 1, 27, 29, 11, 10, 19, 11],
    [3, 28, 22, 19, 30, 28, 10, 21, 16, 4],
    [5, 14, 16, 26, 24, 12, 24, 27, 23, 6],
    [2, 26, 7, 17, 9, 9, 2, 15, 20, 12],
    [18, 11, 11, 30, 13, 4, 5, 9, 3, 30],
    [11, 21, 20, 7, 6, 26, 22, 4, 29, 23],
    [1, 4, 15, 25, 26, 21, 19, 14, 24, 18],
    [20, 20, 30, 14, 12, 25, 12, 18, 15, 26],
    [23, 13, 2, 10, 1, 1, 25, 25, 10, 15],
    [26, 25, 19, 29, 11, 11, 21, 5, 22, 29],
    [14, 12, 26, 8, 25, 6, 20, 13, 21, 13],
    [29, 24, 17, 9, 2, 7, 27, 29, 7, 3],
    [28, 3, 23, 4, 7, 20, 8, 6, 9, 25],
    [10, 2, 3, 22, 17, 17, 13, 2, 8, 28],
    [15, 17, 10, 5, 3, 15, 4, 20, 4, 16],
    [6, 9, 24, 27, 16, 13, 9, 11, 27, 1],
    [21, 22, 8, 16, 18, 30, 28, 17, 14, 22],
    [25, 1, 12, 2, 28, 22, 1, 1, 1, 14],
    [16, 19, 18, 6, 21, 24, 15, 23, 25, 9],
    [8, 7, 6, 11, 29, 14, 7, 19, 11, 21],
    [13, 16, 9, 28, 15, 23, 18, 3, 13, 20],
    [17, 6, 28, 24, 19, 8, 23, 28, 30, 19],
    [12, 27, 21, 3, 22, 3, 17, 30, 6, 17],
];

const PINS_68: [&[u8]; ROTORS] = [
    &[2, 3, 5, 8, 10, 11, 13, 14, 15, 18, 19, 22, 23, 24, 27, 28, 29],
    &[1, 3, 4, 5, 6, 8, 9, 12, 13, 14, 15, 16, 18, 19, 20, 21, 23, 24, 25, 26, 27, 29, 30],
    &[5, 8, 10, 14, 17, 19, 22, 23, 24, 26, 27],
    &[2, 4, 5, 6, 7, 9, 10, 12, 13, 14, 15, 16, 18, 21, 22, 23, 27, 29, 30],
    &[3, 4, 6, 7, 11, 13, 22],
    &[1, 7, 9, 10, 11, 12, 15, 17, 18, 19, 20, 21, 24, 25, 28, 29, 30],
    &[1, 2, 3, 4, 9, 13, 15, 16, 22, 23, 25, 26, 28],
    &[6, 10, 18, 20, 25, 26, 29],
    &[2, 7, 8, 9, 10, 12, 20, 24, 25, 28, 29],
    &[2, 3, 5, 6, 7, 12, 14, 15, 17, 23, 26],
];

const WIRING_5K: [[u8; ROTORS]; N] = [
    [13, 6, 25, 23, 16, 10, 21, 24, 17, 2],
    [11, 19, 15, 3, 22, 6, 30, 17, 9, 12],
    [10, 22, 28, 24, 9, 8, 26, 11, 2, 5],
    [15, 1, 7, 13, 2, 20, 3, 20, 4, 8],
    [1, 21, 19, 4, 6, 23, 16, 30, 20, 13],
    [20, 13, 18, 26, 5, 27, 28, 29, 27, 29],
    [24, 28, 14, 18, 1, 26, 20, 19, 16, 10],
    [2, 26, 10, 15, 12, 4, 9, 10, 10, 19],
    [4, 30, 24, 11, 4, 29, 25, 7, 21, 25],
    [9, 10, 6, 6, 17, 18, 1, 21, 7, 24],
    [27, 9, 16, 29, 14, 17, 7, 6, 15, 16],
    [17, 7, 9, 22, 21, 21, 17, 18, 29, 7],
    [26, 12, 4, 25, 18, 24, 10, 2, 26, 22],
    [3, 23, 20, 7, 15, 11, 6, 1, 25, 27],
    [12, 17, 3, 9, 28, 14, 27, 5, 18, 26],
    [8, 24, 27, 21, 27, 28, 23, 13, 14, 28],
    [5, 25, 22, 20, 8, 1, 12, 27, 11, 30],
    [16, 8, 5, 2, 11, 5, 2, 12, 30, 6],
    [19, 20, 8, 14, 29, 13, 22, 15, 22, 4],
    [22, 16, 29, 17, 3, 12, 24, 25, 12, 9],
    [23, 4, 1, 19, 25, 22, 14, 4, 28, 11],
    [28, 2, 12, 30, 10, 3, 11, 23, 23, 18],
    [14, 15, 21, 8, 19, 16, 8, 14, 13, 17],
    [25, 5, 23, 10, 26, 19, 4, 28, 8, 23],
    [18, 18, 17, 12, 23, 7, 19, 9, 1, 1],
    [6, 29, 26, 1, 13, 9, 5, 3, 6, 3],
    [30, 3, 13, 16, 24, 25, 13, 26, 5, 14],
    [29, 27, 2, 28, 20, 30, 15, 16, 3, 20],
    [7, 11, 30, 5, 7, 2, 29, 8, 24, 15],
    [21, 14, 11, 27, 30, 15, 18, 22, 19, 21],
];

const PINS_5K: [&[u8]; ROTORS] = [
    &[1, 2, 3, 4, 6, 10, 11, 14, 15, 19, 26],
    &[4, 6, 8, 11, 14, 16, 23],
    &[1, 5, 11, 16, 23, 28, 29],
    &[2, 4, 11, 16, 18, 21, 28],
    &[2, 4, 6, 8, 12, 13, 14, 18, 21, 23, 28],
    &[4, 5, 6, 7, 10, 14, 17, 22, 25, 28, 29],
    &[1, 6, 7, 10, 11, 12, 14, 18, 21, 22, 25, 29, 30],
    &[1, 2, 4, 6, 8, 9, 10, 11, 13, 14, 16, 17, 19, 22, 23, 24, 25, 28, 29],
    &[2, 3, 6, 7, 10, 11, 12, 13, 15, 18, 22, 23, 24, 25, 28, 29, 30],
    &[3, 4, 7, 10, 11, 12, 13, 14, 15, 17, 18, 19, 21, 22, 23, 26, 27, 29, 30],
];

/// Published fixed keyboard -> card-reader mapping, 0-based
/// (Crypto Museum Fialka wiring page; Hafting simulator
/// configuration agrees). Keyboard order is the ring alphabet.
const KEYBOARD_TO_CARD: [u8; N] = [
    16, 24, 29, 13, 25, 20, 5, 18, 0, 14, 28, 19, 3, 27, 23, 1, 21, 22, 17, 11, 6, 4, 26, 7,
    9, 8, 15, 12, 10, 2,
];

/// Published entry-disc wiring, card side -> drum side,
/// 1-based contact numbers (Fialka Reference Manual).
const ENTRY_DISC_ONE_BASED: [u8; N] = [
    28, 14, 20, 24, 2, 16, 1, 10, 21, 11, 17, 13, 19, 30, 5, 6, 8, 15, 23, 25, 27, 18, 3, 29,
    26, 12, 22, 7, 9, 4,
];

/// Published reflector (identical on all known machines):
/// 13 reciprocal pairs, isolated contact 13, magic 3-cycle
/// 16 -> 18 -> 24 -> 16 in coding mode (1-based contacts).
fn published_reflector() -> [u8; N] {
    let mut r = [0u8; N];
    r[MAGIC_FIXED as usize] = MAGIC_FIXED;
    for (a, b) in [
        (1u8, 23u8), (2, 6), (3, 20), (4, 28), (5, 14), (7, 12), (8, 17), (9, 22),
        (10, 11), (15, 29), (19, 27), (21, 25), (26, 30),
    ] {
        r[(a - 1) as usize] = b - 1;
        r[(b - 1) as usize] = a - 1;
    }
    // Magic circuit, coding direction.
    r[15] = 17; // 16 -> 18
    r[17] = 23; // 18 -> 24
    r[23] = 15; // 24 -> 16
    r
}

fn identity30() -> [u8; N] {
    let mut p = [0u8; N];
    for (i, v) in p.iter_mut().enumerate() {
        *v = i as u8;
    }
    p
}

/// Wiring for a series. Published series ignore the seed
/// (the card, a daily-key item, is seeded in the key);
/// the lab series is the original seeded reconstruction.
pub fn wiring_for(series: Series, seed: u64) -> FialkaWiring {
    match series {
        Series::LabSeeded => generate_wiring(seed),
        Series::Polish3K => published_wiring(series, &WIRING_3K, &PINS_3K),
        Series::Czech6K => published_wiring(series, &WIRING_6K, &PINS_6K),
        Series::Soviet68 => published_wiring(series, &WIRING_68, &PINS_68),
        Series::Hungarian5K => published_wiring(series, &WIRING_5K, &PINS_5K),
    }
}

fn published_wiring(
    series: Series,
    table: &[[u8; ROTORS]; N],
    pin_lists: &[&[u8]; ROTORS],
) -> FialkaWiring {
    let mut cores = [[0u8; N]; ROTORS];
    for rotor in 0..ROTORS {
        for input in 0..N {
            cores[rotor][input] = table[input][rotor] - 1;
        }
    }
    let mut pins = [[false; N]; ROTORS];
    let mut pin_counts = [0usize; ROTORS];
    for rotor in 0..ROTORS {
        pin_counts[rotor] = pin_lists[rotor].len();
        for &pos in pin_lists[rotor] {
            pins[rotor][(pos - 1) as usize] = true;
        }
    }
    FialkaWiring {
        series,
        cores,
        pins,
        pin_counts,
        reflector: published_reflector(),
        keyboard: KEYBOARD_TO_CARD,
        entry: ENTRY_DISC_ONE_BASED.map(|v| v - 1),
    }
}

/// Published reversed-maze table for a series (side 2 out,
/// index mark at A), 1-based, rows = input, columns = rotor.
/// Used by the validation anchor: the flipped-core transform
/// of the normal wiring must reproduce it exactly.
pub fn reversed_table(series: Series) -> Option<&'static [[u8; ROTORS]; N]> {
    match series {
        Series::Polish3K => Some(&REVERSED_3K),
        Series::Czech6K => Some(&REVERSED_6K),
        // No reversed-maze table is published for 68/5K.
        Series::Soviet68 | Series::Hungarian5K | Series::LabSeeded => None,
    }
}

/// Crypto Museum's published 20-step tables: default order
/// A..K, basic setting, start AAAAAAAAAA, window positions
/// after each of 20 steps (row 0 = start). Factual values
/// transcribed from cryptomuseum.com/crypto/fialka/m125_3/
/// pol.htm and cz.htm (accessed 2026-12-21) and rus.htm /
/// hu.htm (accessed 2026-12-22; step-20 windows 68
/// БЛДЫЕЙМАХА, 5K ВЛГСЕФИЧХЮ).
pub fn published_step_table(series: Series) -> Option<&'static [&'static str; 21]> {
    match series {
        Series::Polish3K => Some(&STEP_TABLE_3K),
        Series::Czech6K => Some(&STEP_TABLE_6K),
        Series::Soviet68 => Some(&STEP_TABLE_68),
        Series::Hungarian5K => Some(&STEP_TABLE_5K),
        Series::LabSeeded => None,
    }
}

const STEP_TABLE_3K: [&str; 21] = [
    "АААААААААА", "АЙААААААБА", "АЯААААААВА", "АЮААААААГА", "АЬААААААДА",
    "АЫАЙАЙААЕА", "АЩАЙАЙААЖА", "АШАЯАЙБАЗА", "АЧАЯАЙВАИА", "АЦАЮАЙВАКА",
    "АХАЬАЙГАЛА", "АФАЫАЙГАМА", "АУАЫАЙГАНА", "АТАЩАЯГАОА", "АСАЩАЯГАПА",
    "БРБШБЯДАРА", "БПБШБЯДАСА", "БОБЧБЮЕЙТЙ", "БНБЦБЮЕЙУЙ", "БМБЦБЮЖЙФЙ",
    "БЛБЦБЮЗЙХЙ",
];

const STEP_TABLE_6K: [&str; 21] = [
    "АААААААААА", "АЙААААБАБА", "АЯАЙААБАВА", "АЮАЙААВАГА", "АЬАЯАЙГАДА",
    "АЫАЮАЯГЙЕЙ", "АЩАЮАЯДЙЖЙ", "АШАЬАЮЕЯЗЯ", "АЧАЫАЮЖЯИЯ", "АЦБЩБЮЗЯКЯ",
    "АХБШВЮИЯЛЯ", "АФБШВЮКЯМЯ", "АУБЧВЮКЯНЯ", "БТВЧГЮЛЯОЯ", "БСВЦГЮМЯПЯ",
    "БРВХГЬМЮРЮ", "БПВФГЬМЮСЮ", "БОВУГЬНЮТЮ", "БНВТГЬОЮУЮ", "БМВСДЫПЮФЮ",
    "ВЛГСЕЫРЮХЮ",
];

const STEP_TABLE_68: [&str; 21] = [
    "АААААААААА", "БЙБАБАБАБА", "БЯБЙБАВАВА", "БЮБЙБАГАГА", "БЬБЙБАГАДА",
    "БЫБЙБАГАЕА", "БЩБЙВАДАЖА", "БШБЙВАЕАЗА", "БЧБЯВЙЕАИА", "БЦБЮВЙЕАКА",
    "БХБЮВЙЖАЛА", "БФВЮГЙЗАМА", "БУВЬГЙЗАНА", "БТВЬГЙИАОА", "БСГЬДЙКАПА",
    "БРДЬЕЙЛАРА", "БПДЬЕЙМАСА", "БОДЫЕЙМАТА", "БНДЫЕЙМАУА", "БМДЫЕЙМАФА",
    "БЛДЫЕЙМАХА",
];

const STEP_TABLE_5K: [&str; 21] = [
    "АААААААААА", "АЙАЙААБАБА", "АЯАЯАЙБЙВЙ", "АЮАЯАЙБЙГЙ", "АЬАЮАЙБЙДЙ",
    "АЫАЮАЙБЙЕЙ", "АЩАЬАЯВЙЖЙ", "АШАЫБЮГЯЗЙ", "АЧАЫБЮГЯИЙ", "АЦАЩБЬГЮКЙ",
    "АХАШБЫГЮЛЙ", "БФБШВЫДЮМЙ", "БУБЧВЫДЮНЙ", "БТБЧВЫДЮОЙ", "БСБЦВЩЕЬПЯ",
    "БРБЦГЩЖЬРЯ", "БПБХГШЖЫСЯ", "БОБФГЧЖЩТЯ", "ВНВУДЦЗЩУЯ", "ВМГТЕХИШФЮ",
    "ВЛГСЕФИЧХЮ",
];

/// Simulate the published step-table setup for a series:
/// default order, basic setting, start AAAAAAAAAA; returns
/// the 21 window rows (start + after each of 20 steps).
pub fn step_table(series: Series) -> Vec<String> {
    let wiring = wiring_for(series, 0);
    let mut key = generate_key(0, false);
    key.order = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9];
    key.core = key.order;
    key.flipped = [false; ROTORS];
    key.core_off = [0; ROTORS];
    key.rings = [0; ROTORS];
    key.pin_off = [0; ROTORS];
    let mut pos = [0u8; ROTORS];
    let mut rows = vec![display(&pos)];
    for _ in 0..20 {
        step(&wiring, &key, &mut pos);
        rows.push(display(&pos));
    }
    rows
}

fn shuffled_perm30(rng: &mut Rng) -> [u8; N] {
    let mut p = [0u8; N];
    for i in 0..N {
        p[i] = i as u8;
    }
    rng.shuffle(&mut p);
    p
}

pub fn generate_wiring(seed: u64) -> FialkaWiring {
    let mut rng = Rng::new(seed ^ 0x4649_414c_4b41_0001); // "FIALKA"
    let mut cores = [[0u8; N]; ROTORS];
    for c in cores.iter_mut() {
        *c = shuffled_perm30(&mut rng);
    }
    let mut pins = [[false; N]; ROTORS];
    let mut pin_counts = [0usize; ROTORS];
    for r in 0..ROTORS {
        let k = PIN_COUNTS[rng.below(PIN_COUNTS.len())];
        pin_counts[r] = k;
        let mut cells: Vec<usize> = (0..N).collect();
        rng.shuffle(&mut cells);
        for &c in cells.iter().take(k) {
            pins[r][c] = true;
        }
    }
    // Reflector: fixed point at contact 13, one 3-cycle, 13 pairs.
    let mut rest: Vec<u8> = (0..N as u8).filter(|&x| x != MAGIC_FIXED).collect();
    rng.shuffle(&mut rest);
    let mut reflector = [0u8; N];
    reflector[MAGIC_FIXED as usize] = MAGIC_FIXED;
    let (a, b, c) = (rest[0], rest[1], rest[2]);
    reflector[a as usize] = b;
    reflector[b as usize] = c;
    reflector[c as usize] = a;
    for i in (3..rest.len()).step_by(2) {
        reflector[rest[i] as usize] = rest[i + 1];
        reflector[rest[i + 1] as usize] = rest[i];
    }
    FialkaWiring {
        series: Series::LabSeeded,
        cores,
        pins,
        pin_counts,
        reflector,
        keyboard: identity30(),
        entry: identity30(),
    }
}

// ------------------------------------------------------------ key

/// Daily key. Slots 0..9 left to right (slot 1 = leftmost, by
/// the reflector; slot 10 = entry side). `adjustable` selects
/// PROTON-2 core/ring/pin keying; fixed mode zeroes it.
#[derive(Clone, Debug, PartialEq)]
pub struct FialkaKey {
    pub adjustable: bool,
    /// Rotor id per slot.
    pub order: [usize; ROTORS],
    /// Core id per slot (adjustable; = order when fixed).
    pub core: [usize; ROTORS],
    /// Core flipped side 2 up (published series: mirrored
    /// inverse -W^-1(-x); lab series: plain inverse, as before).
    pub flipped: [bool; ROTORS],
    /// Core rotation offset per slot.
    pub core_off: [u8; ROTORS],
    /// Letter-ring setting per slot.
    pub rings: [u8; ROTORS],
    /// Pin-ring offset per slot (lab: pins sensed at
    /// pos - pin_off; published: added to the drive-cog phase).
    pub pin_off: [u8; ROTORS],
    /// Start window positions.
    pub pos: [u8; ROTORS],
    /// Punched-card permutation (keyboard line -> entry line).
    pub card: [u8; N],
}

pub fn generate_key(seed: u64, adjustable: bool) -> FialkaKey {
    let mut rng = Rng::new(seed ^ 0x4649_414c_4b41_0002);
    let mut order: Vec<usize> = (0..ROTORS).collect();
    rng.shuffle(&mut order);
    let mut core: Vec<usize> = (0..ROTORS).collect();
    rng.shuffle(&mut core);
    let mut key = FialkaKey {
        adjustable,
        order: order.try_into().unwrap(),
        core: [0; ROTORS],
        flipped: [false; ROTORS],
        core_off: [0; ROTORS],
        rings: [0; ROTORS],
        pin_off: [0; ROTORS],
        pos: [0; ROTORS],
        card: shuffled_perm30(&mut rng),
    };
    for s in 0..ROTORS {
        key.pos[s] = rng.below(N) as u8;
        if adjustable {
            key.core[s] = core[s];
            key.flipped[s] = rng.below(2) == 1;
            key.core_off[s] = rng.below(N) as u8;
            key.rings[s] = rng.below(N) as u8;
            key.pin_off[s] = rng.below(N) as u8;
        } else {
            key.core[s] = key.order[s];
        }
    }
    key
}

// ------------------------------------------------------------ machine

/// Stepping chains, slot indices 0-based left to right.
/// Even slots (2,4,6,8,10) step backward, chain head slot 2
/// (index 1); odd chain head slot 9 (index 8) steps forward,
/// then 7,5,3,1. A blocking pin on the rotor that just stepped
/// stops the next rotor in its chain.
pub const CHAIN_EVEN: [usize; 5] = [1, 3, 5, 7, 9];
pub const CHAIN_ODD: [usize; 5] = [8, 6, 4, 2, 0];

pub fn step(wiring: &FialkaWiring, key: &FialkaKey, pos: &mut [u8; ROTORS]) -> [bool; ROTORS] {
    let mut moved = [false; ROTORS];
    if wiring.series.published() {
        // Documented mechanics: propagation decided on the
        // pre-step state. A slot steps iff every earlier slot
        // in its chain stepped and none presented a blocking
        // pin to its drive cog. At window A / ring A the even
        // chain engages pin position 18 (index 17), the odd
        // chain position 21 (index 20); window, ring and
        // pin-ring offsets advance the sensed position.
        // Reproduces both published 20-step tables exactly.
        for (chain, dir, base) in [(CHAIN_EVEN, -1i32, 17i32), (CHAIN_ODD, 1i32, 20i32)] {
            let mut open = true;
            for &slot in chain.iter() {
                if open {
                    moved[slot] = true;
                }
                let sensed = (base + pos[slot] as i32 + key.rings[slot] as i32
                    + key.pin_off[slot] as i32)
                    .rem_euclid(N as i32);
                if wiring.pins[key.order[slot]][sensed as usize] {
                    open = false;
                }
            }
            for &slot in chain.iter() {
                if moved[slot] {
                    pos[slot] = (pos[slot] as i32 + dir).rem_euclid(N as i32) as u8;
                }
            }
        }
        return moved;
    }
    // Lab series: original convention, unchanged.
    for (chain, dir) in [(CHAIN_EVEN, -1i32), (CHAIN_ODD, 1i32)] {
        for &slot in chain.iter() {
            pos[slot] = (pos[slot] as i32 + dir).rem_euclid(N as i32) as u8;
            moved[slot] = true;
            let sensed = (pos[slot] as i32 - key.pin_off[slot] as i32).rem_euclid(N as i32);
            if wiring.pins[key.order[slot]][sensed as usize] {
                break;
            }
        }
    }
    moved
}

/// Shifted forward/inverse tables per slot: [slot][offset][x],
/// offset = (window - ring + core_off) mod 30.
struct Tables {
    fwd: [[[u8; N]; N]; ROTORS],
    inv: [[[u8; N]; N]; ROTORS],
    reflector_dec: [u8; N],
}

fn tables(wiring: &FialkaWiring, key: &FialkaKey) -> Tables {
    let mut fwd = [[[0u8; N]; N]; ROTORS];
    let mut inv = [[[0u8; N]; N]; ROTORS];
    for slot in 0..ROTORS {
        let base = wiring.cores[key.core[slot] % ROTORS];
        let w = if key.flipped[slot] {
            let mut invp = [0u8; N];
            for (i, &c) in base.iter().enumerate() {
                invp[c as usize] = i as u8;
            }
            if wiring.series.published() {
                // Side 2 out: mirrored inverse, x -> -W^-1(-x)
                // (0-based mod 30). Reproduces the published
                // reversed-maze tables exactly (anchor).
                let mut flipped = [0u8; N];
                for x in 0..N as i32 {
                    flipped[x as usize] =
                        (-(invp[(-x).rem_euclid(N as i32) as usize] as i32))
                            .rem_euclid(N as i32) as u8;
                }
                flipped
            } else {
                invp
            }
        } else {
            base
        };
        let mut wi = [0u8; N];
        for (i, &c) in w.iter().enumerate() {
            wi[c as usize] = i as u8;
        }
        for off in 0..N as i32 {
            for x in 0..N as i32 {
                fwd[slot][off as usize][x as usize] =
                    (w[(x + off).rem_euclid(N as i32) as usize] as i32 - off)
                        .rem_euclid(N as i32) as u8;
                inv[slot][off as usize][x as usize] =
                    (wi[(x + off).rem_euclid(N as i32) as usize] as i32 - off)
                        .rem_euclid(N as i32) as u8;
            }
        }
    }
    let mut reflector_dec = [0u8; N];
    for (i, &c) in wiring.reflector.iter().enumerate() {
        reflector_dec[c as usize] = i as u8;
    }
    Tables {
        fwd,
        inv,
        reflector_dec,
    }
}

#[derive(Clone, Debug)]
pub struct FialkaTrace {
    pub input: u8,
    pub output: u8,
    pub pos_before: [u8; ROTORS],
    pub pos_after: [u8; ROTORS],
    pub moved: [bool; ROTORS],
    /// True when the signal hit the isolated reflector contact
    /// and the output was overridden with the input letter.
    pub self_enciphered: bool,
    /// (stage label, symbol) in signal order.
    pub stages: Vec<(&'static str, u8)>,
}

/// Wrong-card control key: the card with two holes swapped, chosen
/// so the first plaintext letter's card contact is one of them. A
/// fixed swap (say holes 0 and 1) can miss every contact a short
/// crib uses, and then the "wrong" card enciphers the crib exactly
/// like the right one and the control proves nothing.
pub fn wrong_card_key(wiring: &FialkaWiring, key: &FialkaKey, plain: &[u8]) -> FialkaKey {
    let first = plain.first().copied().unwrap_or(0) as usize % N;
    let x = if wiring.series.published() {
        wiring.keyboard[first] as usize
    } else {
        first
    };
    let mut k = key.clone();
    k.card.swap(x, (x + 1) % N);
    k
}

fn card_inverse(card: &[u8; N]) -> [u8; N] {
    let mut inv = [0u8; N];
    for (i, &c) in card.iter().enumerate() {
        inv[c as usize] = i as u8;
    }
    inv
}

fn press_tables(
    wiring: &FialkaWiring,
    key: &FialkaKey,
    t: &Tables,
    card_inv: &[u8; N],
    pos: &mut [u8; ROTORS],
    input: u8,
    decipher: bool,
    mut stages: Option<&mut Vec<(&'static str, u8)>>,
) -> (u8, [bool; ROTORS], bool) {
    let published = wiring.series.published();
    // Published machine enciphers first and steps after
    // printing; the lab series keeps its original
    // step-then-encipher convention.
    let moved = if published {
        [false; ROTORS]
    } else {
        step(wiring, key, pos)
    };
    let off = |slot: usize| {
        if published {
            // Reference Manual displacement:
            // window + ring - core setting.
            (pos[slot] as i32 + key.rings[slot] as i32 - key.core_off[slot] as i32)
                .rem_euclid(N as i32) as usize
        } else {
            (pos[slot] as i32 - key.rings[slot] as i32 + key.core_off[slot] as i32)
                .rem_euclid(N as i32) as usize
        }
    };
    let mut x = input;
    if let Some(s) = stages.as_deref_mut() {
        s.push(("key", x));
    }
    if published {
        x = wiring.keyboard[x as usize];
        if let Some(s) = stages.as_deref_mut() {
            s.push(("keyboard", x));
        }
    }
    x = key.card[x as usize];
    if let Some(s) = stages.as_deref_mut() {
        s.push(("card", x));
    }
    if published {
        x = wiring.entry[x as usize];
        if let Some(s) = stages.as_deref_mut() {
            s.push(("entry disc", x));
        }
    }
    // Entry side first: slot 10 down to slot 1 (indices 9..0).
    const LABELS: [&str; ROTORS] = [
        "slot 10", "slot 9", "slot 8", "slot 7", "slot 6", "slot 5", "slot 4", "slot 3",
        "slot 2", "slot 1",
    ];
    for (k, slot) in (0..ROTORS).rev().enumerate() {
        x = t.fwd[slot][off(slot)][x as usize];
        if let Some(s) = stages.as_deref_mut() {
            s.push((LABELS[k], x));
        }
    }
    if x == MAGIC_FIXED {
        // Isolated contact: output overridden with input letter.
        if let Some(s) = stages.as_deref_mut() {
            s.push(("magic: self", input));
        }
        let moved = if published {
            step(wiring, key, pos)
        } else {
            moved
        };
        return (input, moved, true);
    }
    x = if decipher {
        t.reflector_dec[x as usize]
    } else {
        wiring.reflector[x as usize]
    };
    if let Some(s) = stages.as_deref_mut() {
        s.push(("reflector", x));
    }
    const LABELS_BACK: [&str; ROTORS] = [
        "slot 1 back", "slot 2 back", "slot 3 back", "slot 4 back", "slot 5 back",
        "slot 6 back", "slot 7 back", "slot 8 back", "slot 9 back", "slot 10 back",
    ];
    for slot in 0..ROTORS {
        x = t.inv[slot][off(slot)][x as usize];
        if let Some(s) = stages.as_deref_mut() {
            s.push((LABELS_BACK[slot], x));
        }
    }
    if published {
        // Entry disc back: inverse of the fixed wiring.
        let mut inv_entry = [0u8; N];
        for (i, &c) in wiring.entry.iter().enumerate() {
            inv_entry[c as usize] = i as u8;
        }
        x = inv_entry[x as usize];
        if let Some(s) = stages.as_deref_mut() {
            s.push(("entry back", x));
        }
    }
    x = card_inv[x as usize];
    if let Some(s) = stages.as_deref_mut() {
        s.push(("card back", x));
    }
    if published {
        let mut inv_kbd = [0u8; N];
        for (i, &c) in wiring.keyboard.iter().enumerate() {
            inv_kbd[c as usize] = i as u8;
        }
        x = inv_kbd[x as usize];
        if let Some(s) = stages.as_deref_mut() {
            s.push(("keyboard back", x));
        }
    }
    if let Some(s) = stages.as_deref_mut() {
        s.push(("printer", x));
    }
    let moved = if published {
        step(wiring, key, pos)
    } else {
        moved
    };
    (x, moved, false)
}

pub fn press(
    wiring: &FialkaWiring,
    key: &FialkaKey,
    pos: [u8; ROTORS],
    input: u8,
    decipher: bool,
) -> FialkaTrace {
    let t = tables(wiring, key);
    let mut p = pos;
    let mut stages = Vec::new();
    let card_inv = card_inverse(&key.card);
    let (output, moved, self_enciphered) = press_tables(
        wiring,
        key,
        &t,
        &card_inv,
        &mut p,
        input,
        decipher,
        Some(&mut stages),
    );
    FialkaTrace {
        input,
        output,
        pos_before: pos,
        pos_after: p,
        moved,
        self_enciphered,
        stages,
    }
}

/// Run from key.pos. Encipher and decipher are distinct modes
/// (magic-circuit 3-cycle reverses); decipher(encipher(x)) = x.
pub fn run(
    wiring: &FialkaWiring,
    key: &FialkaKey,
    text: &[u8],
    decipher: bool,
) -> (Vec<u8>, [u8; ROTORS]) {
    run_at(wiring, key, key.pos, text, decipher)
}

pub fn run_at(
    wiring: &FialkaWiring,
    key: &FialkaKey,
    start: [u8; ROTORS],
    text: &[u8],
    decipher: bool,
) -> (Vec<u8>, [u8; ROTORS]) {
    let t = tables(wiring, key);
    let card_inv = card_inverse(&key.card);
    let mut pos = start;
    let mut out = Vec::with_capacity(text.len());
    for &ch in text {
        out.push(press_tables(wiring, key, &t, &card_inv, &mut pos, ch, decipher, None).0);
    }
    (out, pos)
}

// ------------------------------------------------------------ demo

#[derive(Clone, Debug)]
pub struct FialkaDemo {
    pub wiring: FialkaWiring,
    pub key: FialkaKey,
    pub plain: Vec<u8>,
    pub cipher: Vec<u8>,
}

pub fn demo(seed: u64, len: usize, adjustable: bool) -> FialkaDemo {
    demo_series(seed, len, adjustable, Series::LabSeeded)
}

pub fn demo_series(seed: u64, len: usize, adjustable: bool, series: Series) -> FialkaDemo {
    let wiring = wiring_for(series, seed);
    let key = generate_key(seed, adjustable);
    let plain = plain_letters(len, crate::machine::seed_offset(seed, 37, 0, 997));
    let cipher = run(&wiring, &key, &plain, false).0;
    FialkaDemo {
        wiring,
        key,
        plain,
        cipher,
    }
}

pub fn encipher_text(seed: u64, adjustable: bool, text: &str) -> FialkaDemo {
    encipher_text_series(seed, adjustable, text, Series::LabSeeded)
}

pub fn encipher_text_series(
    seed: u64,
    adjustable: bool,
    text: &str,
    series: Series,
) -> FialkaDemo {
    let wiring = wiring_for(series, seed);
    let key = generate_key(seed, adjustable);
    let plain = parse_text(text);
    let plain = if plain.is_empty() {
        plain_letters(80, 0)
    } else {
        plain
    };
    let cipher = run(&wiring, &key, &plain, false).0;
    FialkaDemo {
        wiring,
        key,
        plain,
        cipher,
    }
}

// ------------------------------------------------------------ stats

#[derive(Clone, Debug)]
pub struct SteppingStats {
    pub n: u64,
    /// Measured advance frequency per slot (0 = leftmost).
    pub freq: [f64; ROTORS],
    /// Naive chain-product theory: P(slot steps) = product over
    /// earlier chain rotors of (1 - pin_count/30). Approximation
    /// (chain states correlate); measured is the anchor.
    pub theory: [f64; ROTORS],
    pub mean_stepping: f64,
    /// First repeated stepping state within the search limit,
    /// as (preperiod, period); None = no repeat within limit.
    pub cycle: Option<(u64, u64)>,
    pub cycle_limit: u64,
}

fn encode_pos(pos: &[u8; ROTORS]) -> u64 {
    let mut v = 0u64;
    for &p in pos.iter() {
        v = v * N as u64 + p as u64;
    }
    v
}

pub fn stepping_stats(
    wiring: &FialkaWiring,
    key: &FialkaKey,
    n: u64,
    cycle_limit: u64,
) -> SteppingStats {
    let mut pos = key.pos;
    let mut counts = [0u64; ROTORS];
    for _ in 0..n {
        let moved = step(wiring, key, &mut pos);
        for s in 0..ROTORS {
            if moved[s] {
                counts[s] += 1;
            }
        }
    }
    let freq: [f64; ROTORS] = counts.map(|c| c as f64 / n.max(1) as f64);
    let mut theory = [0f64; ROTORS];
    for chain in [CHAIN_EVEN, CHAIN_ODD] {
        let mut p = 1.0f64;
        for &slot in chain.iter() {
            theory[slot] = p;
            p *= 1.0 - wiring.pin_counts[key.order[slot]] as f64 / N as f64;
        }
    }
    // Cycle search on the stepping state (30^10 states max):
    // collect codes, sort, look for a duplicate; only then
    // re-walk with a map to find preperiod/period.
    let mut codes = Vec::with_capacity(cycle_limit as usize);
    let mut p = key.pos;
    for _ in 0..cycle_limit {
        codes.push(encode_pos(&p));
        step(wiring, key, &mut p);
    }
    let mut sorted = codes.clone();
    sorted.sort_unstable();
    let has_repeat = sorted.windows(2).any(|w| w[0] == w[1]);
    let cycle = if has_repeat {
        let mut seen = std::collections::HashMap::new();
        let mut found = None;
        for (i, &code) in codes.iter().enumerate() {
            if let Some(&first) = seen.get(&code) {
                found = Some((first, i as u64 - first));
                break;
            }
            seen.insert(code, i as u64);
        }
        found
    } else {
        None
    };
    SteppingStats {
        n,
        freq,
        theory,
        mean_stepping: freq.iter().sum(),
        cycle,
        cycle_limit,
    }
}

/// Self-encipherment rate over seeded traffic (theory 1/30).
pub fn self_rate(seed: u64, len: usize, adjustable: bool) -> f64 {
    self_rate_series(seed, len, adjustable, Series::LabSeeded)
}

pub fn self_rate_series(seed: u64, len: usize, adjustable: bool, series: Series) -> f64 {
    let d = demo_series(seed, len, adjustable, series);
    let m = d
        .cipher
        .iter()
        .zip(d.plain.iter())
        .filter(|(a, b)| a == b)
        .count();
    m as f64 / len.max(1) as f64
}

// ------------------------------------------------------------ keyspace

#[derive(Clone, Debug)]
pub struct KeyspaceRow {
    pub name: &'static str,
    pub log10: f64,
    pub note: &'static str,
}

fn log10_fact(n: usize) -> f64 {
    (2..=n).map(|i| (i as f64).log10()).sum()
}

/// Keyspace accounting, conventions stated per row. Totals are
/// far beyond u128, so rows carry log10 only.
pub fn keyspace_rows() -> Vec<KeyspaceRow> {
    let card = log10_fact(30);
    let order = log10_fact(10);
    let start = 10.0 * (30f64).log10();
    let mk = |name, log10, note| KeyspaceRow { name, log10, note };
    vec![
        mk(
            "Punched card alone (30!)",
            card,
            "full permutation, not pairwise swaps; compare Enigma plugboard-10 log10 14.18",
        ),
        mk(
            "Fixed-rotor daily key (pre-1978)",
            order + start + card,
            "rotor order 10! x start positions 30^10 x card 30!",
        ),
        mk(
            "PROTON-2 nominal daily key",
            order + order + 10.0 * 2f64.log10() + 4.0 * start + card,
            "order 10! x core assignment 10! x flips 2^10 x core offsets/rings/pin rings/starts 30^40 x card 30!",
        ),
        mk(
            "PROTON-2 effective (stated collapse)",
            order + order + 10.0 * 2f64.log10() + 2.0 * start + card,
            "per slot window/ring/core offset/pin ring act only through electrical offset and pin phase (30^2 each slot): 30^20; further equivalences may exist",
        ),
        mk(
            "Attack scope: starts unknown, rest known",
            start,
            "wiring/order/cores/card known; ten start positions 30^10 -- stealing the card still leaves this",
        ),
        mk(
            "SIGABA nominal (for scale)",
            30.80,
            "from the Typex/SIGABA tab accounting",
        ),
        mk(
            "Enigma I (Wehrmacht, for scale)",
            23.33,
            "effective rings, reflector B/C, 10 plug pairs",
        ),
        mk(
            "Typex nominal (for scale)",
            20.14,
            "slug choice/orientation, positions, rings",
        ),
    ]
}

// ------------------------------------------------------------ attack

#[derive(Clone, Debug)]
pub struct AttackResult {
    pub pos: [u8; ROTORS],
    pub card: [u8; N],
    pub score: f64,
    pub plain: Vec<u8>,
    pub candidates_log10: f64,
    pub evals: u64,
}

fn score_decipher(
    wiring: &FialkaWiring,
    key: &FialkaKey,
    t: &Tables,
    cipher: &[u8],
    score_len: usize,
) -> f64 {
    let sl = score_len.min(cipher.len());
    let card_inv = card_inverse(&key.card);
    let mut pos = key.pos;
    let mut plain = vec![0u8; sl];
    for i in 0..sl {
        plain[i] = press_tables(wiring, key, t, &card_inv, &mut pos, cipher[i], true, None).0;
    }
    russian_score(&plain)
}

/// Exhaustive component search: start positions of `slots`
/// unknown (30^k candidates), everything else known. Exact at
/// lab lengths for k = 1, 2.
pub fn attack_component(
    wiring: &FialkaWiring,
    key: &FialkaKey,
    cipher: &[u8],
    slots: &[usize],
) -> AttackResult {
    let k = slots.len();
    let total = (N as u64).pow(k as u32);
    let t = tables(wiring, key);
    let mut best_pos = key.pos;
    let mut best = f64::NEG_INFINITY;
    let mut trial = key.clone();
    for cand in 0..total {
        let mut v = cand;
        for &slot in slots {
            trial.pos[slot] = (v % N as u64) as u8;
            v /= N as u64;
        }
        let s = score_decipher(wiring, &trial, &t, cipher, 300);
        if s > best {
            best = s;
            best_pos = trial.pos;
        }
    }
    let mut found = key.clone();
    found.pos = best_pos;
    AttackResult {
        pos: best_pos,
        card: key.card,
        score: best,
        plain: run_at(wiring, &found, best_pos, cipher, true).0,
        candidates_log10: (total as f64).log10(),
        evals: total,
    }
}

/// One annealing restart. Scope flags: `unknown_card` anneals
/// card swaps as well as start positions; otherwise the card
/// is known and only the ten start positions move. Measured to
/// fail at lab lengths in both scopes -- see module docs.
pub fn attack_anneal_restart(
    wiring: &FialkaWiring,
    key: &FialkaKey,
    cipher: &[u8],
    unknown_card: bool,
    seed: u64,
    iters: usize,
) -> AttackResult {
    let t = tables(wiring, key);
    let mut rng = Rng::new(seed ^ 0x4649_414c_4b41_4154); // "FIALKAAT"
    let mut trial = key.clone();
    for p in trial.pos.iter_mut() {
        *p = rng.below(N) as u8;
    }
    if unknown_card {
        trial.card = shuffled_perm30(&mut rng);
    }
    let score_len = cipher.len().min(300);
    let mut cur = score_decipher(wiring, &trial, &t, cipher, score_len);
    let mut best_key = trial.clone();
    let mut best = cur;
    let mut evals = 1u64;
    for i in 0..iters {
        let frac = i as f64 / iters.max(1) as f64;
        let temp = 0.25 * (0.002f64 / 0.25).powf(frac);
        let mut cand = trial.clone();
        if unknown_card && rng.below(2) == 0 {
            let a = rng.below(N);
            let b = rng.below(N);
            cand.card.swap(a, b);
        } else {
            let slot = rng.below(ROTORS);
            cand.pos[slot] = rng.below(N) as u8;
        }
        let s = score_decipher(wiring, &cand, &t, cipher, score_len);
        evals += 1;
        let delta = s - cur;
        if delta >= 0.0 || (rng.next() as f64 / u64::MAX as f64) < (delta / temp).exp() {
            trial = cand;
            cur = s;
            if s > best {
                best = s;
                best_key = trial.clone();
            }
        }
    }
    AttackResult {
        pos: best_key.pos,
        card: best_key.card,
        score: best,
        plain: run_at(wiring, &best_key, best_key.pos, cipher, true).0,
        candidates_log10: if unknown_card {
            10.0 * (30f64).log10() + log10_fact(30)
        } else {
            10.0 * (30f64).log10()
        },
        evals,
    }
}

pub fn attack_anneal(
    wiring: &FialkaWiring,
    key: &FialkaKey,
    cipher: &[u8],
    unknown_card: bool,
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
            unknown_card,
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

/// Crib search: start positions of the four chain-head/next
/// slots (2, 4, 9, 7 in 1-based numbering; indices 1, 3, 8, 6)
/// unknown -- 30^4 = 810,000 candidates -- everything else
/// known, crib at offset 0, early-exit matching. `chunk`
/// restricts the first searched slot to one value (30 chunks).
pub const CRIB_SLOTS: [usize; 4] = [1, 3, 8, 6];

#[derive(Clone, Debug)]
pub struct CribResult {
    pub stops: Vec<[u8; ROTORS]>,
    pub candidates: u64,
}

pub fn crib_search(
    wiring: &FialkaWiring,
    key: &FialkaKey,
    cipher: &[u8],
    crib: &[u8],
    chunk: Option<u8>,
) -> CribResult {
    let t = tables(wiring, key);
    let card_inv = card_inverse(&key.card);
    let mut stops = Vec::new();
    let mut candidates = 0u64;
    let first_values: Vec<u8> = match chunk {
        Some(v) => vec![v % N as u8],
        None => (0..N as u8).collect(),
    };
    for a in first_values {
        for b in 0..N as u8 {
            for c in 0..N as u8 {
                for d in 0..N as u8 {
                    candidates += 1;
                    let mut pos = key.pos;
                    pos[CRIB_SLOTS[0]] = a;
                    pos[CRIB_SLOTS[1]] = b;
                    pos[CRIB_SLOTS[2]] = c;
                    pos[CRIB_SLOTS[3]] = d;
                    let start = pos;
                    let mut ok = true;
                    for i in 0..crib.len().min(cipher.len()) {
                        let out = press_tables(
                            wiring,
                            key,
                            &t,
                            &card_inv,
                            &mut pos,
                            cipher[i],
                            true,
                            None,
                        )
                        .0;
                        if out != crib[i] {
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
    CribResult { stops, candidates }
}

#[derive(Clone, Debug)]
pub struct TrialRow {
    pub len: usize,
    pub exact: usize,
    pub trials: usize,
    pub mean_match_pct: f64,
}

/// Annealing trials vs length (seeded schedule, card known).
/// Exact means all ten start positions recovered.
pub fn attack_trials(
    seed: u64,
    lens: &[usize],
    trials: usize,
    restarts: usize,
    iters: usize,
) -> Vec<TrialRow> {
    attack_trials_series(seed, lens, trials, restarts, iters, Series::LabSeeded)
}

pub fn attack_trials_series(
    seed: u64,
    lens: &[usize],
    trials: usize,
    restarts: usize,
    iters: usize,
    series: Series,
) -> Vec<TrialRow> {
    lens.iter()
        .map(|&len| {
            let mut exact = 0;
            let mut match_sum = 0.0;
            for tr in 0..trials {
                let s = seed.wrapping_add((tr as u64).wrapping_mul(104729)).wrapping_add(len as u64);
                let d = demo_series(s, len, true, series);
                let atk = attack_anneal(&d.wiring, &d.key, &d.cipher, false, s, restarts, iters);
                if atk.pos == d.key.pos {
                    exact += 1;
                }
                match_sum += match_pct(&atk.plain, &d.plain);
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
