//! Enigma lab CLI. Same Rust core as the GUI and the browser build.

use enigma::analysis::*;
use enigma::attacks::*;
use enigma::bomba::*;
use enigma::lorenz::*;
use enigma::machine::*;
use enigma::naval::*;
use enigma::turingery::*;
use enigma::zygalski::*;
use enigma::*;
use std::collections::HashMap;
use std::time::Instant;

fn usage() {
    println!(
        "enigma -- Enigma + cryptanalysis lab v{}\n\n\
         USAGE:\n  enigma validate [--hill]          validation anchors\n  \
         enigma enc [settings] TEXT        encipher (= decipher)\n  \
         enigma trace [settings] LETTER    signal-path trace for one keypress\n  \
         enigma freq TEXT                  frequency analysis / IoC\n  \
         enigma keyspace [pairs]           keyspace accounting\n  \
         enigma hill [--all-orders] [--ct TEXT] [--rotors I,II,III]\n  \
         enigma bombe [--ct TEXT --crib TEXT --offset N] [settings]\n  \
         enigma bombe --full [--wrong-crib]   unknown order+rings+start + triage\n  \
         enigma bombe --all-orders            all 60 orders, rings known\n  \
         enigma bombe --trials                stop counts vs crib length (slow)\n  \
         enigma drag --ct TEXT --crib TEXT crib dragging\n  \
         enigma scenarios                  list scenarios\n  \
         enigma scenario ID                show a scenario\n  \
         enigma puzzle SEED DIFF           seeded puzzle challenge\n  \
         enigma race demo|new|bots|stats [--seed N --diff 1|2|3 --code CODE]\n  \
                                    multiplayer attack races: hot-seat +\n  \
                                    async challenge codes (no server),\n  \
                                    hill/Bombe/annealing bots\n  \
         enigma zygalski demo|solve|sheets|catalogue\n  \
           [--seed N --messages N --era characteristic|sheets|post1940\n  \
            --lazy --orders60]      Zygalski sheets / Polish method\n  \
         enigma bomba demo|run|stats\n  \
           [--seed N --messages N --era sheets|post1940 --orders60\n  \
            --rotors I,II,III --triple N --all-orders]\n  \
                                    Bomba kryptologiczna (Polish, 1938)\n  \
         enigma naval sheet|demo|attack [--seed N --day N --net N]\n  \
                                    M4 U-boat key sheets / Kenngruppen\n  \
         enigma lorenz demo|encipher|attack|depth|turingery\n  \
           [--seed N --len N --model sz40|sz42a|sz42b --p5 --text TEXT\n  \
            --msg-len N --trials N]\n  \
                                    Lorenz SZ40/42 (Tunny) + Colossus;\n  \
                                    turingery = wheel-breaking from\n  \
                                    keystream, then fresh-message payoff\n  \
         enigma t52 demo|encipher|attack|depth|contrast\n  \
           [--seed N --len N --variant ab|c --text TEXT\n  \
            --msg-len N --trials N]\n  \
                                    Geheimschreiber T52a/b (+T52c approx)\n  \
                                    + Swedish break reconstruction\n  \
         enigma hagelin demo|encipher|attack|starts|depth|stats\n  \
           [--seed N --len N --text TEXT --msg-len N\n  \
            --trials N --restarts N]  Hagelin C-38 / M-209 pin-and-lug\n  \
                                    machine + known-plaintext and\n  \
                                    starts attacks\n\n\
         enigma typex demo|encipher|attack|stats\n  \
           [--seed N --len N --notches 5|7|9 --text TEXT\n  \
            --restarts N --iters N --trials N]\n  \
                                    Typex (British): five rotors,\n  \
                                    two stationary, multiple\n  \
                                    notches; component exhaustive\n  \
                                    + annealing measured limit\n  \
         enigma sigaba demo|encipher|attack|stats\n  \
           [--seed N --len N --text TEXT\n  \
            --restarts N --iters N]\n  \
                                    SIGABA / ECM Mark II: 15\n  \
                                    rotors, irregular stepping;\n  \
                                    crib search + annealing limits\n\n  \
         enigma ccm demo|encipher|attack|stats\n  \
           [--seed N --len N --text TEXT --hermes\n  \
            --restarts N --iters N]\n  \
                                    CCM Combined Cipher Machine:\n  \
                                    Typex/SIGABA interop basket,\n  \
                                    cam stepping, 338 short cycle;\n  \
                                    cross-host demo + attacks\n  \
         enigma nema demo|encipher|attack|stats\n  \
           [--seed N --len N --variant war|training\n  \
            --text TEXT --restarts N --iters N]\n  \
                                    NEMA (Swiss): 4 contact +\n  \
                                    moving reflector + 5 drive\n  \
                                    wheels, published wiring,\n  \
                                    period 17,576; crib/anneal\n  \
         enigma kl7 demo|encipher|attack|stats\n  \
           [--seed N --len N --text TEXT\n  \
            --restarts N --iters N]\n  \
                                    KL-7 ADONIS (US): 8x36\n  \
                                    rotors, static 4th, re-entry,\n  \
                                    cam stepping (modelled);\n  \
                                    crib/anneal/period survey\n  \
         enigma kryha demo|encipher|attack|stats [--adjustable|--liliput|--diplomat]\n  \
           [--seed N --len N --text TEXT\n  \
            --restarts N --iters N]\n  \
                                    Kryha (1924): sliding mixed\n  \
                                    alphabets, 17-segment lever\n  \
                                    stepping, period 442; --adjustable\n  \
                                    52-hole, period 26*s to 1,352;\n  \
                                    --diplomat autokey model (1931\n  \
                                    patent, no operational evidence)\n  \
         enigma hebern demo|encipher|attack|stats [--single]\n  \
           [--seed N --len N --text TEXT\n  \
            --restarts N --iters N]\n  \
                                    Hebern (1923): first wired-\n  \
                                    rotor machine, 5 rotors,\n  \
                                    odometric stepping, period\n  \
                                    16,900; --single period 26\n\n  \
         enigma electronic demo|encipher|attack|stats\n  \
           [--seed N --len N --mode geffe|altstep\n  \
            --text TEXT --trials N]  (alias kl51)\n  \
                                    Electronic transition:\n  \
                                    KL-51/RACE generation,\n  \
                                    representative 3-LFSR\n  \
                                    generator (NOT classified\n  \
                                    KL-51 algorithm); BM +\n  \
                                    correlation attacks\n  \
         enigma a51 demo|encipher|attack|stats\n  \
           [--seed N --text TEXT --table-bits N]\n  \
                                    A5/1 GSM: majority-clocked\n  \
                                    19/22/23 LFSRs, BGW vector;\n  \
                                    R3 component + TMTO demo\n  \
         enigma e0 demo|encipher|attack|stats\n  \
           [--seed N --text TEXT --eff-len N]\n  \
                                    E0 Bluetooth: summation\n  \
                                    combiner, spec sample data;\n  \
                                    KNOB enumeration + component\n  \
         enigma a52 demo|encipher|attack|stats\n  \
           [--seed N --text TEXT]\n  \
                                    A5/2 GSM export variant:\n  \
                                    separable R4 clock control,\n  \
                                    BGW vector; hinge + quadratic\n  \
                                    system measured\n  \
         enigma comp128 demo|encipher|attack|stats\n  \
           [--seed N]\n  \
                                    COMP128-1 A3/A8: Ki+RAND ->\n  \
                                    SRES+Kc, Kc truncated to\n  \
                                    54 bits; birthday + enum.\n\n  \
         enigma chacha demo|encipher|attack|stats|compare|reduced\n  \
           [--seed N --text TEXT --rounds N]\n  \
                                    ChaCha20 ATTACK ANGLE only:\n  \
                                    avalanche, reduced-round\n  \
                                    bias, BM/correlation failure,\n  \
                                    nonce-reuse two-time pad.\n  \
                                    Construction trace: Boyko's\n  \
                                    Cryptographer repo (not here)\n  \
         enigma poly1305 demo|encipher|attack|multi|stats\n  \
           [--seed N --text TEXT]   (alias aead)\n  \
                                    Poly1305 FORGERY angle +\n  \
                                    ChaCha20-Poly1305 AEAD:\n  \
                                    one-time-key reuse root\n  \
                                    recovery (general length,\n  \
                                    Cantor-Zassenhaus), nonce-\n  \
                                    reuse compound break, forgery\n  \
                                    bound + guessing measured.\n  \
                                    Construction trace: Boyko's\n  \
                                    Cryptographer repo (not here)\n\n  \
         enigma salsa demo|encipher|attack|stats|compare|reduced\n  \
           [--seed N --text TEXT --rounds N]\n  \
                                    Salsa20 MEASUREMENT angle +\n  \
                                    Salsa-vs-ChaCha comparison:\n  \
                                    same seeds/trials/samples,\n  \
                                    avalanche, bias, BM failure,\n  \
                                    nonce-reuse two-time pad.\n  \
                                    `enigma chacha compare` is\n  \
                                    the same comparison.\n  \
                                    Construction traces: Boyko's\n  \
                                    Cryptographer repo (not here)\n  \
         enigma xsalsa demo|encipher|attack|stats\n  \
           [--seed N --text TEXT]   (alias secretbox)\n  \
                                    XSalsa20-Poly1305 secretbox\n  \
                                    REUSE-FORGERY angle: HSalsa20\n  \
                                    subkey, 192-bit nonce, tag\n  \
                                    over ciphertext; nonce reuse\n  \
                                    = plaintext + (r,s) recovery\n  \
                                    + forged message accepted;\n  \
                                    birthday bound 64/96/192.\n  \
                                    Construction trace: Boyko's\n  \
                                    Cryptographer repo (not here)\n  \
         enigma xchacha demo|encipher|attack|stats|reduced\n  \
           [--seed N --text TEXT]   XChaCha20/HChaCha20\n  \
                                    EXTENDED-NONCE angle vs\n  \
                                    XSalsa20 (draft-arciszewski-\n  \
                                    xchacha-03, expired draft,\n  \
                                    not an RFC; libsodium-\n  \
                                    deployed): reuse forgery\n  \
                                    with AAD, partial-reuse\n  \
                                    controls, birthday pair\n  \
                                    equality, HChaCha20\n  \
                                    avalanche. Construction\n  \
                                    trace: Boyko's Cryptographer\n  \
                                    repo (not here)\n  \
         enigma siv demo|encipher|attack|stats\n  \
           [--seed N --text TEXT]   (alias aes-siv)\n  \
                                    AES-SIV (RFC 5297) NONCE-\n  \
                                    MISUSE-RESISTANT contrast:\n  \
                                    S2V/CMAC synthetic IV + CTR;\n  \
                                    reuse = equality leak only,\n  \
                                    no two-time pad, forgery\n  \
                                    attempts rejected. AES trace:\n  \
                                    Boyko's Cryptographer repo\n  \
         enigma gcmsiv demo|encipher|attack|stats\n  \
           [--seed N --text TEXT]   (aliases aes-gcm-siv, gcm-siv)\n  \
                                    AES-128-GCM-SIV (RFC 8452):\n  \
                                    per-nonce record keys,\n  \
                                    POLYVAL over plaintext,\n  \
                                    synthetic tag; reuse =\n  \
                                    equality leak within\n  \
                                    section 9 bounds (measured)\n  \
         enigma gcm demo|encipher|attack|stats\n  \
           [--seed N --text TEXT --nonce-bits N\n  \
            --tag-bits N]   (alias aes-gcm)\n  \
                                    AES-128-GCM (SP 800-38D,\n  \
                                    any IV length, truncated\n  \
                                    tags) FORBIDDEN\n  \
                                    ATTACK angle (Joux 2006):\n  \
                                    nonce reuse = two-time pad\n  \
                                    + GHASH key H recovered by\n  \
                                    GF(2^128) root finding,\n  \
                                    universal forgery for that\n  \
                                    nonce accepted; key itself\n  \
                                    not recovered. AES/GCM\n  \
                                    trace: Boyko's\n  \
                                    Cryptographer repo\n  \
         enigma fialka demo|encipher|attack|stats|steptable [--series 68|3k|5k|6k|lab] [--fixed]\n  \
           [--seed N --len N --text TEXT --fixed\n  \
            --restarts N --iters N --trials N]\n  \
                                    Fialka M-125 (Soviet): 10\n  \
                                    30-contact rotors, punched-\n  \
                                    card permutation, blocking-\n  \
                                    pin stepping, magic-circuit\n  \
                                    reflector; measured attacks\n\n  \
         enigma red|coral|jade demo|attack|stats\n  \
           [--seed N --len N --restarts N --iters N --trials N]\n  \
                                    Red 91-shiki half-rotor (fixed\n  \
                                    AEIOUY sixes, break wheel),\n  \
                                    Coral JNA-20 / Jade JN-157\n  \
                                    (no alphabet split); attacks +\n  \
                                    family keyspace table\n\n\
         enigma purple demo|encipher|attack|stats\n  \
           [--seed N --len N --text TEXT --restarts N --iters N\n  \
            --unknown-indicator --trials N]\n  \
                                    Purple 97-shiki stepping-switch\n  \
                                    machine: sixes/twenties split,\n  \
                                    ciphertext-only plugboard attack\n\n\
         enigma g demo|encipher|attack|stats|contrast\n  \
           [--seed N --len N --wiring standard|g312 --text TEXT\n  \
            --trials N --known-order]  Abwehr Enigma G (G31):\n  \
                                    11-15-17 cogwheel stepping, driven\n  \
                                    reflector, no plugboard; exhaustive\n  \
                                    start/order attack + Wehrmacht\n  \
                                    contrast\n  \
         enigma k demo|encipher|attack|stats|contrast\n  \
           [--seed N --len N --variant commercial|swiss\n  \
            --stepping standard|army --text TEXT\n  \
            --trials N --known-order --known-ukw]\n  \
                                    Commercial Enigma K / Swiss K:\n  \
                                    settable reflector, no plugboard;\n  \
                                    exhaustive order+UKW+start attack\n\n\
         SETTINGS FLAGS: --rotors I,II,III --refl B|C|B-thin|C-thin --rings AAA\n  \
         --pos AAA --plug AB,CD,EF --greek Beta,A,A\n\
         Defaults: I II III, reflector B, rings AAA, pos AAA, no plugboard.\n\
         With no --ct, hill/bombe run their seeded demos.",
        env!("CARGO_PKG_VERSION")
    );
}

fn parse_args(args: &[String]) -> (HashMap<String, String>, Vec<String>) {
    let mut map = HashMap::new();
    let mut pos = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        if let Some(flag) = a.strip_prefix("--") {
            if i + 1 < args.len() && !args[i + 1].starts_with("--") {
                map.insert(flag.to_string(), args[i + 1].clone());
                i += 2;
            } else {
                map.insert(flag.to_string(), "1".to_string());
                i += 1;
            }
        } else {
            pos.push(a.clone());
            i += 1;
        }
    }
    (map, pos)
}

fn settings_from_flags(map: &HashMap<String, String>) -> Settings {
    let mut fields = HashMap::new();
    for k in ["rotors", "refl", "rings", "pos", "plug", "greek"] {
        if let Some(v) = map.get(k) {
            fields.insert(k.to_string(), v.clone());
        }
    }
    settings_from_fields(&fields)
}


/// Sub-actions each multi-action command accepts (v0.38.15). An unknown
/// action used to fall through to the demo silently, so `enigma ccm atack`
/// printed the CCM demo; now it is an error naming the valid actions.
const ACTIONS: &[(&[&str], &[&str])] = &[
    (&["race"], &["demo", "new", "bots", "stats"]),
    (&["bomba"], &["demo", "run", "stats"]),
    (&["naval"], &["sheet", "demo", "attack"]),
    (&["zygalski"], &["demo", "solve", "sheets", "catalogue"]),
    (&["lorenz"], &["demo", "encipher", "attack", "depth", "turingery"]),
    (&["t52"], &["demo", "encipher", "attack", "depth", "contrast"]),
    (&["hagelin"], &["demo", "encipher", "attack", "starts", "depth", "stats"]),
    (&["g", "k"], &["demo", "encipher", "attack", "stats", "contrast"]),
    (&["fialka"], &["demo", "encipher", "attack", "stats", "steptable"]),
    (&["red", "coral", "jade"], &["demo", "attack", "stats"]),
    (&["chacha", "salsa"], &["demo", "encipher", "attack", "stats", "compare", "reduced"]),
    (&["poly1305", "aead"], &["demo", "encipher", "attack", "stats", "multi"]),
    (&["xchacha"], &["demo", "encipher", "attack", "stats", "reduced"]),
    (
        &[
            "typex", "sigaba", "ccm", "nema", "kl7", "kryha", "hebern", "purple",
            "electronic", "kl51", "a51", "a52", "e0", "comp128", "xsalsa",
            "secretbox", "siv", "aes-siv", "gcmsiv", "aes-gcm-siv", "gcm-siv",
            "gcm", "aes-gcm",
        ],
        &["demo", "encipher", "attack", "stats"],
    ),
];

/// The valid actions of `cmd` if `action` is not one of them.
fn unknown_action(cmd: &str, action: Option<&str>) -> Option<&'static [&'static str]> {
    let action = action?;
    let (_, acts) = ACTIONS.iter().find(|(cmds, _)| cmds.contains(&cmd))?;
    (!acts.contains(&action)).then_some(*acts)
}

/// Salsa20-vs-ChaCha headline comparison (v0.29.0):
/// identical seed/trials/samples for both ciphers,
/// numbers generated by enigma::salsa::comparison.
fn print_salsa_chacha_compare(seed: u64) {
    use enigma::salsa as ss;
    println!("Salsa20 vs ChaCha20 -- diffusion/bias comparison, measurement angle only (Bernstein 2005/2008; construction traces are Boyko's Cryptographer repo -- not duplicated here)");
    println!("protocol: seed {seed}, {} avalanche trials (same keys, same flipped key bit), {} bias samples/round (same keys, nonce bit 0 flipped; Salsa nonce = first 8 bytes of ChaCha's 12), noise floor 3/(2 sqrt(samples))", 512, 16_384);
    let t0 = Instant::now();
    let c = ss::comparison(seed);
    println!("avalanche: mean output bits flipped of 512 (ideal 256)");
    println!("  rounds   Salsa   ChaCha");
    for r in 0..=20usize {
        println!(
            "  {:>6}  {:6.1}  {:6.1}",
            r, c.salsa_avalanche[r].mean_bits, c.chacha_avalanche[r].mean_bits
        );
    }
    println!(
        "  saturation (>=250 bits): Salsa round {:?}, ChaCha round {:?} -- ChaCha's quarter-round buys about one round of diffusion; mean Hamming is coarse, bias next",
        c.salsa_saturation, c.chacha_saturation
    );
    println!("differential bias: max single-bit |P(unchanged)-1/2| over 512 output bits (mean |bias| in brackets)");
    println!("  rounds   Salsa max (bit) [mean]      ChaCha max (bit) [mean]     noise floor");
    for i in 0..8 {
        let a = &c.salsa_bias[i];
        let b = &c.chacha_bias[i];
        println!(
            "  {:>6}   {:.4} ({:>3}) [{:.4}]      {:.4} ({:>3}) [{:.4}]      {:.4}",
            a.rounds, a.max_bias, a.max_bit, a.mean_abs_bias,
            b.max_bias, b.max_bit, b.mean_abs_bias, a.noise_floor
        );
    }
    for (a, b) in c.salsa_bias_spot.iter().zip(c.chacha_bias_spot.iter()) {
        println!(
            "  {:>6}   {:.4} ({:>3}) [{:.4}]      {:.4} ({:>3}) [{:.4}]      {:.4}  (spot check)",
            a.rounds, a.max_bias, a.max_bit, a.mean_abs_bias,
            b.max_bias, b.max_bit, b.mean_abs_bias, a.noise_floor
        );
    }
    println!(
        "  bias death (first round max < 2x noise floor): Salsa round {:?}, ChaCha round {:?}; the difference is at round 3, where Salsa still has a near-deterministic output bit and ChaCha only a residual",
        c.salsa_bias_death, c.chacha_bias_death
    );
    println!("  scope: one input difference, single output bits. Literature (cited, not claimed): Aumasson et al. 2008 key recovery on Salsa20/8; Dey-Garai-Maitra 2023 ChaCha7 differential-linear at infeasible cost. Deployed Salsa20/20 and ChaCha20 untouched -- both keep large margins");
    let (a, b) = (&c.salsa_stats, &c.chacha_stats);
    println!("BM/correlation failure at 20 rounds (same key, Geffe budget):");
    println!(
        "  Salsa : LC {:?}, BM predict {:.1}% from {} known bits, lag bias {:.4}, input-output bias {:.4}, wrong-key match {:.1}%",
        a.lc, a.bm_predict_pct, a.bm_train_bits, a.lag_max_bias, a.io_max_bias, a.wrong_key_match_pct
    );
    println!(
        "  ChaCha: LC {:?}, BM predict {:.1}% from {} known bits, lag bias {:.4}, input-output bias {:.4}, wrong-key match {:.1}%",
        b.lc, b.bm_predict_pct, b.bm_train_bits, b.lag_max_bias, b.io_max_bias, b.wrong_key_match_pct
    );
    for (name, ru) in [("Salsa", &c.salsa_reuse), ("ChaCha", &c.chacha_reuse)] {
        println!(
            "nonce reuse {name}: C1 xor C2 == P1 xor P2 exact {}, crib drag best offset {} (true {}) recovered {:?} score {} vs second {}, known-P1 recovery {:.1}%, wrong-nonce control score {} printable {:.2}",
            ru.identity_exact, ru.drag_best_offset, ru.crib_offset,
            String::from_utf8_lossy(&ru.drag_recovered), ru.drag_score,
            ru.drag_second_score, ru.known_plain_recovery_pct,
            ru.control_best_score, ru.control_printable_frac
        );
    }
    println!("reduced rounds 4/8/12/20 read off the tables above: by round 4 both instruments are at their floors; 8/12/20 differ only in margin the literature prices, not in anything measurable here ({:.2}s)", t0.elapsed().as_secs_f64());
}

/// Reduced-round margin measurement (v0.35.0):
/// ChaCha8/12, XChaCha8/12, Salsa20/8/12 reference,
/// same instruments/budgets as v0.26.0/v0.29.0.
/// Numbers generated by enigma::reduced::measurement.
fn print_reduced(seed: u64) {
    use enigma::reduced as rd;
    println!("Reduced-round margin -- ChaCha8/12, XChaCha8/12, Salsa20/8/12 reference, measurement angle only (construction traces are Boyko's Cryptographer repo -- not duplicated here)");
    println!("scope fact, corrected: libsodium has NO reduced-round ChaCha/XChaCha variant (only Salsa20/8/12); Linux kernel XChaCha12 (Adiantum) and RustCrypto XChaCha8/12 reduce BOTH the HChaCha derivation and the inner ChaCha (hchacha_block(..., nrounds), subctx.nrounds = nrounds). XChaChaR here = HChaChaR + ChaChaR. The HChaCha20+ChaChaR hybrid is a labelled nonstandard contrast only");
    println!("vectors: ChaCha8 zero {}...", &rd::hex(&rd::chacha_zero(8))[..32]);
    println!("         ChaCha12 zero {}... (draft-strombergson-chacha-test-vectors-01 TC1 exact, expired draft; all-zero state identical in original/IETF layouts)", &rd::hex(&rd::chacha_zero(12))[..32]);
    println!("         Salsa20/8 zero {}... Salsa20/12 zero {}... (cross-checked libsodium crypto_stream_salsa208/2012 identical)", &rd::hex(&rd::salsa_zero(8))[..32], &rd::hex(&rd::salsa_zero(12))[..32]);
    println!("         HChaCha8 {} HChaCha12 {} (draft inputs; independent-implementation cross-checked, not published)", rd::hex(&rd::hchacha_draft(8)), rd::hex(&rd::hchacha_draft(12)));
    println!("         XChaCha8-Poly1305 tag {} XChaCha12 tag {} (draft A.1 inputs; cross-checked, no libsodium reduced AEAD exists); hybrid tags {}/{} differ", rd::hex(&rd::xchacha_draft_aead(8).tag), rd::hex(&rd::xchacha_draft_aead(12).tag), rd::hex(&rd::hybrid_draft_aead(8).tag), rd::hex(&rd::hybrid_draft_aead(12).tag));
    let d = rd::demo(seed, "HELLO REDUCED ROUNDS THIS USES A FRESH NONCE", 12);
    println!("demo ChaCha12/XChaCha12/Salsa20/12 (seed {seed}): plain {:?}", String::from_utf8_lossy(&d.plain));
    println!("  ChaCha12 cipher {} round-trip {}", rd::hex(&d.chacha_cipher), d.chacha_round_trip);
    println!("  Salsa20/12 cipher {} round-trip {}", rd::hex(&d.salsa_cipher), d.salsa_round_trip);
    println!("  XChaCha12-Poly1305 cipher {} tag {} opened {} tamper-rejected {} wrong-rounds-rejected {}", rd::hex(&d.xchacha_sealed.ciphertext), rd::hex(&d.xchacha_sealed.tag), d.xchacha_opened_ok, d.xchacha_tamper_rejected, d.wrong_rounds_rejected);
    println!("protocol: seed {seed}, {} avalanche trials (one key bit), {} bias samples/round (nonce bit 0; XChaCha also tail bit 128), BM 2,200 train / 1,000 predict -- identical budgets to v0.26.0/v0.29.0", rd::AVALANCHE_TRIALS, rd::BIAS_SAMPLES);
    let t0 = Instant::now();
    let m = rd::measurement(seed);
    println!("avalanche: mean output bits flipped of 512 (ideal 256)");
    println!("  rounds   ChaCha   Salsa   (XChaCha finals: 8 {:.1}, 12 {:.1}, 20 {:.1})", m.x_avalanche_final[0], m.x_avalanche_final[1], m.x_avalanche_final[2]);
    for r in 0..=20usize {
        println!("  {:>6}  {:6.1}  {:6.1}", r, m.chacha_avalanche[r].mean_bits, m.salsa_avalanche[r].mean_bits);
    }
    println!("  saturation (>=250): ChaCha round {:?}, Salsa round {:?}", m.chacha_saturation, m.salsa_saturation);
    println!("HChaChaR subkey avalanche: mean subkey bits flipped of 256 (ideal 128; seed 2018 material, {} trials)", rd::AVALANCHE_TRIALS);
    for r in 0..=20usize {
        println!("  rounds {:>2}: key bit {:6.1}  input bit {:6.1}", r, m.hchacha_key_means[r], m.hchacha_input_means[r]);
    }
    println!("  saturation (>=125): key bit round {:?}, input bit round {:?} -- derivation diffusion is spent long before 8 rounds", m.hchacha_key_saturation, m.hchacha_input_saturation);
    println!("differential bias: max single-bit |P(unchanged)-1/2| over 512 output bits");
    for (a, b) in m.salsa_bias.iter().zip(m.chacha_bias.iter()) {
        println!("  rounds {:>2}: Salsa {:.4} (bit {})  ChaCha {:.4} (bit {})  noise floor {:.4}", a.rounds, a.max_bias, a.max_bit, b.max_bias, b.max_bit, a.noise_floor);
    }
    for (i, &r) in rd::VARIANTS.iter().enumerate() {
        println!("  XChaCha{} final bias: prefix path (through HChaCha{}) {:.4} (bit {}), tail path (inner only) {:.4} (bit {})", r, r, m.x_bias_prefix[i].max_bias, m.x_bias_prefix[i].max_bit, m.x_bias_tail[i].max_bias, m.x_bias_tail[i].max_bit);
    }
    println!("  bias death (first round max < 2x floor): ChaCha round {:?}, Salsa round {:?}", m.chacha_bias_death, m.salsa_bias_death);
    println!("BM/LC spot checks (LC 8000 bits, BM predict 1,000 from 2,200 known):");
    for spot in &m.bm {
        println!("  {:<8} rounds {:>2}: weight {:.4} lag bias {:.4} LC {:?} BM LC {} predict {:.1}%", spot.family, spot.rounds, spot.weight, spot.lag_max_bias, spot.lc, spot.bm_lc, spot.bm_predict_pct);
    }
    println!("margin table (core-generated; rounds beyond instrument saturation/death):");
    for row in &m.margin {
        println!("  {:<11} avalanche {:.1}/512 bias {:.4} (bit {}, floor {:.4})  +{} beyond saturation r{}, +{} beyond bias death r{}", row.variant, row.avalanche_final, row.bias_final, row.bias_bit, row.noise_floor, row.beyond_saturation, row.saturation_round, row.beyond_bias_death, row.bias_death_round);
        println!("              deployment: {}", row.deployment);
        println!("              literature: {}", row.literature);
    }
    println!("interpretation, narrow: margin against THESE instruments (mean avalanche, one-difference single-bit bias, BM/LC). Published attacks use chosen differences/parities/enormous data -- ChaCha7 differential-linear ~2^207 and Salsa20/8 key recovery cited, not claimed. ChaCha12 is not a TLS/QUIC variant (those run ChaCha20); reduced rounds live in Adiantum (XChaCha12), PRNGs (ChaCha12 Rust, ChaCha8 Go) and libsodium Salsa20/8/12. Deployed 20-round variants untouched ({:.2}s)", t0.elapsed().as_secs_f64());
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() {
        usage();
        return;
    }
    let t = Tables::new();
    let cmd = args[0].as_str();
    let (map, pos) = parse_args(&args[1..]);
    if let Some(acts) = unknown_action(cmd, pos.first().map(|x| x.as_str())) {
        eprintln!(
            "enigma {cmd}: unknown action '{}'; expected one of {}",
            pos[0],
            acts.join("|")
        );
        std::process::exit(2);
    }
    match cmd {
        "validate" => {
            let start = Instant::now();
            let anchors = validate(&t, map.contains_key("hill"));
            let passed = anchors.iter().filter(|a| a.pass).count();
            for a in &anchors {
                println!(
                    "[{}] {}\n       model: {}   expected: {}",
                    if a.pass { "PASS" } else { "FAIL" },
                    a.name,
                    a.model,
                    a.expected
                );
            }
            println!(
                "\n{}/{} anchors pass ({:.2}s)",
                passed,
                anchors.len(),
                start.elapsed().as_secs_f64()
            );
            if passed != anchors.len() {
                std::process::exit(1);
            }
        }
        "enc" | "dec" => {
            let s = settings_from_flags(&map);
            let text = clean_text(&pos.join(" "));
            let (ct, end) = encipher(&t, &s, &text);
            println!("{}", group5(&letters(&ct)));
            println!("settings: {}", settings_summary(&s));
            println!("end position: {}", letters(&end));
        }
        "trace" => {
            let s = settings_from_flags(&map);
            let letter = clean_text(pos.first().map(|x| x.as_str()).unwrap_or("A"))
                .first()
                .copied()
                .unwrap_or(0);
            let tr = press(&t, &s, letter);
            println!(
                "window {} -> {}",
                letters(&tr.pos_before),
                letters(&tr.pos_after)
            );
            for (label, ch) in &tr.stages {
                println!("  {:22} {}", label, (b'A' + ch) as char);
            }
        }
        "freq" => {
            let text = clean_text(&pos.join(" "));
            let c = counts(&text);
            println!("letters: {}", text.len());
            println!("index of coincidence: {:.5}  (German ~0.076, flat 0.0385)", index_of_coincidence(&text));
            println!("chi-squared vs German: {:.1}   vs English: {:.1}", chi_squared(&text, &GERMAN_FREQ), chi_squared(&text, &ENGLISH_FREQ));
            println!("quadgram score: {:.4}", quadgram_score(&text));
            for i in 0..26 {
                let pct = if text.is_empty() { 0.0 } else { 100.0 * c[i] as f64 / text.len() as f64 };
                println!(
                    "  {} {:5.2}%  (German {:5.2}%) {}",
                    (b'A' + i as u8) as char,
                    pct,
                    GERMAN_FREQ[i],
                    "#".repeat((pct * 2.0) as usize)
                );
            }
        }
        "keyspace" => {
            let k: u32 = pos.first().and_then(|v| v.parse().ok()).unwrap_or(10);
            let ks = keyspace();
            println!("rotor orders (3 of I-V):        {}", ks.rotor_orders);
            println!("start positions:                {}", fmt_int(ks.positions));
            println!("ring settings (effective):      {}  (26^2; left ring absorbed exactly)", fmt_int(ks.rings_effective));
            println!("plugboard, {} pairs:            {}", k, fmt_int(plugboard_combinations(k)));
            println!("plugboard, 10 pairs:            {}", fmt_int(ks.plugboard_10));
            println!("total (approx, 10 pairs):       {}  ({:.3e})", fmt_int(ks.total_approx), ks.total_approx as f64);
        }
        "hill" => {
            let start = Instant::now();
            let (ct, true_plain, true_s) = if let Some(ct_text) = map.get("ct") {
                (clean_text(ct_text), Vec::new(), None)
            } else {
                let (s, p, c) = hill_demo(&t);
                println!("Seeded demo: {} chars, rotor order and rings known ({} / {}), position/plugboard unknown.", c.len(), settings_to_fields(&s)[0].1, letters(&s.rings));
                println!("ciphertext: {}", group5(&letters(&c)));
                (c, p, Some(s))
            };
            let orders: Vec<[usize; 3]> = if map.contains_key("all-orders") {
                println!("Searching all 60 rotor orders (screen) -- this takes a while.");
                all_orders()
            } else if let Some(r) = map.get("rotors") {
                let mut fields = HashMap::new();
                fields.insert("rotors".to_string(), r.clone());
                vec![settings_from_fields(&fields).rotors]
            } else if let Some(s) = &true_s {
                vec![s.rotors]
            } else {
                vec![[0, 1, 2]]
            };
            let keep: usize = map.get("keep").and_then(|v| v.parse().ok()).unwrap_or(40);
            let refine: usize = map.get("refine").and_then(|v| v.parse().ok()).unwrap_or(12);
            let rings = if let Some(r) = map.get("rings") {
                let mut fields = HashMap::new();
                fields.insert("rings".to_string(), r.clone());
                settings_from_fields(&fields).rings
            } else if let Some(s) = &true_s {
                s.rings
            } else {
                [0, 0, 0]
            };
            let results = hill_attack(&t, &ct, &orders, 0, rings, keep, refine);
            for (i, r) in results.iter().take(5).enumerate() {
                println!(
                    "\n#{} score {:.4} cond-IoC {:.5}\n  {}\n  {}",
                    i + 1,
                    r.score,
                    r.cond_ioc,
                    settings_summary(&r.settings),
                    letters(&r.plain[..r.plain.len().min(160)])
                );
            }
            if let Some(s) = &true_s {
                let best = &results[0];
                let matches = best.plain.iter().zip(true_plain.iter()).filter(|(a, b)| a == b).count();
                println!(
                    "\ntrue settings: {}\nrecovered plaintext match: {:.1}%  ({:.2}s)",
                    settings_summary(s),
                    100.0 * matches as f64 / true_plain.len() as f64,
                    start.elapsed().as_secs_f64()
                );
            } else {
                println!("\n({:.2}s)", start.elapsed().as_secs_f64());
            }
        }
        "bombe" => {
            let start = Instant::now();
            let (ct, crib, offset, s, true_s) = if let Some(ct_text) = map.get("ct") {
                (
                    clean_text(ct_text),
                    clean_text(map.get("crib").map(|x| x.as_str()).unwrap_or("WETTERVORHERSAGE")),
                    map.get("offset").and_then(|v| v.parse().ok()).unwrap_or(0),
                    settings_from_flags(&map),
                    None,
                )
            } else {
                let (s, _p, c, crib) = bombe_demo(&t);
                println!("Seeded demo: crib {} at offset 0, order/rings known, position+plugboard unknown.", letters(&crib));
                println!("ciphertext: {}", group5(&letters(&c)));
                (c, crib, 0, s.clone(), Some(s))
            };
            if map.contains_key("trials") {
                // Stop-count scaling: full search at several crib lengths
                // on seeded settings (same message, longer crib = more
                // menu edges/loops). Expensive; measured, not estimated.
                let (ds, dplain, dcipher, _dc) = bombe_demo(&t);
                println!("Full-search stop scaling on the seeded demo message ({} chars, true {}):", dcipher.len(), settings_summary(&ds));
                for len in [12usize, 16, 20, 24] {
                    let crib = &dplain[..len];
                    let edges = build_menu(crib, &dcipher[..len]);
                    let loops = menu_loops(&edges, 64).len();
                    let t0 = Instant::now();
                    let r = bombe_full_search(&t, &dcipher, crib, 0, 0, &all_orders());
                    let secs = t0.elapsed().as_secs_f64();
                    println!(
                        "  crib {} chars ({} loops found): {} stop positions, {} hypothesis stops, {} candidates in {:.1}s ({:.2}M candidates/s)",
                        len, loops, r.stop_positions, r.stops.len(), fmt_int(r.candidates as u128), secs,
                        r.candidates as f64 / secs / 1e6
                    );
                }
                return;
            }
            if map.contains_key("full") || map.contains_key("all-orders") {
                let full = map.contains_key("full");
                let orders: Vec<[usize; 3]> = if full || map.contains_key("all-orders") {
                    all_orders()
                } else {
                    vec![s.rotors]
                };
                println!(
                    "Bombe {} search: crib {} at offset {}, reflector {} known; {}",
                    if full { "FULL (unknown order+rings+start)" } else { "all-orders (rings known)" },
                    letters(&crib), offset, REFLECTOR_NAMES[s.reflector],
                    if full { "only the crib is assumed".to_string() } else { format!("rings {} assumed", letters(&s.rings)) }
                );
                let t0 = Instant::now();
                let (stops, stop_positions, candidates, classes) = if full {
                    let r = bombe_full_search(&t, &ct, &crib, offset, s.reflector, &orders);
                    (r.stops, r.stop_positions, r.candidates, r.classes_per_order)
                } else {
                    // All orders, rings known: reuse the classic run per
                    // order and adapt stops to the triage shape.
                    let mut stops = Vec::new();
                    let mut positions = 0usize;
                    for &order in &orders {
                        let (os, _tl, _e) = bombe_run(&t, &ct, &crib, offset, order, s.rings, s.reflector, 0..26);
                        positions += os.len();
                        for st in os {
                            // Offsets at crib start for this stop.
                            let mut pos = st.pos;
                            for _ in 0..offset { step(order, &mut pos); }
                            let offsets = [
                                (pos[0] + 26 - s.rings[0]) % 26,
                                (pos[1] + 26 - s.rings[1]) % 26,
                                (pos[2] + 26 - s.rings[2]) % 26,
                            ];
                            // Class containing (posM, posR) at crib start.
                            let classes = step_classes(order, crib.len());
                            let class_id = classes.iter().position(|c| c.members.contains(&(pos[1], pos[2]))).unwrap_or(0);
                            stops.push(FullStop {
                                rotors: order,
                                offsets,
                                class_id,
                                ring_pairs: 1,
                                test_letter: st.test_letter,
                                assumed_partner: st.assumed_partner,
                                deduced: st.deduced,
                                deduced_count: st.deduced_count,
                                only_ring_pair: Some((s.rings[1], s.rings[2])),
                                left_ring_rep: s.rings[0],
                            });
                        }
                    }
                    (stops, positions, 60 * 17576, 0)
                };
                let search_secs = t0.elapsed().as_secs_f64();
                println!(
                    "{} stop positions ({} hypothesis stops) from {} trajectory candidates{} in {:.2}s ({:.2}M candidates/s)",
                    stop_positions, stops.len(), fmt_int(candidates as u128),
                    if full { format!(" (60 orders x {} stepping classes x 17,576 offsets; naive space 60 x 676 x 17,576 = {})", classes, fmt_int(60 * 676 * 17576)) } else { String::new() },
                    search_secs, candidates as f64 / search_secs / 1e6
                );
                let t1 = Instant::now();
                let (results, expanded) = bombe_triage(&t, &ct, crib.len(), offset, s.reflector, &stops, 24);
                println!("Triage (checking machine): {} expanded ring-pair candidates scored, top 24 plugboard-climbed in {:.2}s", expanded, t1.elapsed().as_secs_f64());
                for (i, r) in results.iter().take(5).enumerate() {
                    println!(
                        "  #{} score {:.3} (partial {:.3}) {}\n     {}",
                        i + 1, r.score, r.partial_score, settings_summary(&r.settings),
                        letters(&r.plain[..r.plain.len().min(100)])
                    );
                }
                if let Some(ts) = &true_s {
                    let best = &results[0];
                    let (_tp, true_plain, _tc, _tcrib) = bombe_demo(&t);
                    let matches = best.plain.iter().zip(true_plain.iter()).filter(|(a, b)| a == b).count();
                    println!(
                        "true settings: {}\nrecovered: order {} rings {} (left ring = equivalence-class representative; true left ring {}) pos {} plaintext match {:.1}%",
                        settings_summary(ts),
                        settings_to_fields(&best.settings)[0].1,
                        letters(&best.settings.rings), (b'A' + ts.rings[0]) as char,
                        letters(&best.settings.pos),
                        100.0 * matches as f64 / true_plain.len() as f64
                    );
                }
                if map.contains_key("wrong-crib") {
                    let wrong = clean_text("KEINEBESONDERENEREIGNISSE");
                    let t0 = Instant::now();
                    let r = bombe_full_search(&t, &ct, &wrong, offset, s.reflector, &orders);
                    let (res, exp) = bombe_triage(&t, &ct, wrong.len(), offset, s.reflector, &r.stops, 24);
                    println!(
                        "Wrong-crib control ({}): {} stop positions, {} expanded, best triage score {} in {:.1}s (German plaintext ~-3.4, garbage ~-5.7)",
                        letters(&wrong), r.stop_positions, exp,
                        res.first().map(|x| format!("{:.3}", x.score)).unwrap_or_else(|| "none".into()),
                        t0.elapsed().as_secs_f64()
                    );
                }
                return;
            }
            let (stops, test_letter, edges) =
                bombe_run(&t, &ct, &crib, offset, s.rotors, s.rings, s.reflector, 0..26);
            println!(
                "menu: {} edges, test letter {}, loops: {}",
                edges.len(),
                (b'A' + test_letter) as char,
                menu_loops(&edges, 6).join("  ")
            );
            println!("{} stops out of 17,576 positions ({:.2}s):", stops.len(), start.elapsed().as_secs_f64());
            for st in &stops {
                let deduced: Vec<String> = (0..26u8)
                    .filter(|&a| st.deduced[a as usize] > a as i8)
                    .map(|a| format!("{}{}", (b'A' + a) as char, (b'A' + st.deduced[a as usize] as u8) as char))
                    .collect();
                println!(
                    "  pos {}  {}={} consistent hypotheses {}  deduced pairs: {}",
                    letters(&st.pos),
                    (b'A' + st.test_letter) as char,
                    (b'A' + st.assumed_partner) as char,
                    st.consistent_hypotheses,
                    deduced.join(" ")
                );
            }
            if let Some(ts) = true_s {
                println!("true settings: {}", settings_summary(&ts));
            }
        }
        "drag" => {
            let ct = clean_text(map.get("ct").map(|x| x.as_str()).unwrap_or(""));
            let crib = clean_text(map.get("crib").map(|x| x.as_str()).unwrap_or(""));
            let offsets = crib_drag(&ct, &crib);
            println!(
                "{} of {} offsets survive the no-self-encipherment rule: {:?}",
                offsets.len(),
                ct.len().saturating_sub(crib.len()) + 1,
                offsets
            );
        }
        "scenarios" => {
            for s in scenarios() {
                println!("{:12} {}  [{}]", s.id, s.title, s.kind);
            }
        }
        "scenario" => {
            let id = pos.first().map(|x| x.as_str()).unwrap_or("");
            match scenarios().into_iter().find(|s| s.id == id) {
                Some(s) => {
                    let plain = clean_text(s.plain);
                    let (cipher, _) = encipher(&t, &s.settings, &plain);
                    println!("{}\n[{}]\nsettings: {}\nplain:  {}\ncipher: {}\n\n{}", s.title, s.kind, settings_summary(&s.settings), letters(&plain), group5(&letters(&cipher)), s.explanation);
                }
                None => println!("unknown scenario; try `enigma scenarios`"),
            }
        }
        "puzzle" => {
            let seed: u64 = pos.first().and_then(|v| v.parse().ok()).unwrap_or(1);
            let diff: u32 = pos.get(1).and_then(|v| v.parse().ok()).unwrap_or(1);
            let p = puzzle_generate(&t, seed, diff);
            println!("Puzzle seed {seed} difficulty {diff}\n{}\n\n{}", p.givens, group5(&letters(&p.cipher)));
        }


        "race" => {
            use enigma::race;
            let sub = pos.first().map(|x| x.as_str()).unwrap_or("demo");
            let (seed, diff) = if let Some(code) = map.get("code") {
                match race::parse_challenge_code(code) {
                    Some(v) => v,
                    None => {
                        println!("invalid challenge code (checksum)");
                        return;
                    }
                }
            } else {
                (
                    map.get("seed").and_then(|v| v.parse().ok()).unwrap_or(7),
                    map.get("diff").and_then(|v| v.parse().ok()).unwrap_or(2),
                )
            };
            let ch = race::generate(&t, seed, diff);
            println!("Attack race {} (seed {seed}, difficulty {}, {} letters)", ch.code, ch.diff, ch.cipher.len());
            println!("scope: local hot-seat/pass-and-play + async challenge codes; NO server, no online play. Result codes are honour-system (checksum catches typos, not cheating).");
            println!("{}", ch.givens);
            println!("cipher: {}", group5(&letters(&ch.cipher)));
            if sub == "new" {
                println!("share the code {} -- it regenerates this identical race anywhere", ch.code);
            } else if sub == "stats" {
                println!("scoring: 10 points per match percent - 2/second - 100/hint, floor 0; exact cases 100%/0s/0h={}, 100%/60s/1h={}, 50%/10s/0h={}",
                    race::score_points(100.0, 0.0, 0), race::score_points(100.0, 60.0, 1), race::score_points(50.0, 10.0, 0));
                println!("bots: hill-climb (known order+rings; out of scope difficulty 3), Bombe crib (known order+rings diff 1-2, full search diff 3), annealing 8 seeded restarts x 12,000 iters + plugboard polish");
            } else {
                // demo|bots: run all three bots, referee table.
                let mut rows: Vec<(String, f64, f64, String)> = Vec::new();
                let t0 = Instant::now();
                if ch.diff <= 2 {
                    let results = if ch.diff == 1 {
                        let given = race::givens_settings(&ch);
                        let (plug, quad, plain) = plugboard_climb(&t, &ch.cipher, &given);
                        let mut s2 = given;
                        s2.plug = plug;
                        vec![(s2, plain, quad)]
                    } else {
                        hill_attack(&t, &ch.cipher, &[ch.settings.rotors], 0, ch.settings.rings, 8, 8)
                            .into_iter()
                            .map(|r| (r.settings, r.plain, r.score))
                            .collect()
                    };
                    let (s2, plain, quad) = &results[0];
                    rows.push(("hill-climb bot".into(), race::match_pct(plain, &ch.plain), t0.elapsed().as_secs_f64(),
                        format!("quad {quad:.4}, recovered {}", settings_summary(s2))));
                } else {
                    rows.push(("hill-climb bot".into(), 0.0, 0.0,
                        "out of scope: needs known order+rings (unknown rings measured failing)".into()));
                }
                let t0 = Instant::now();
                let bombe = if ch.diff <= 2 {
                    let (stops, _tl, _e) = bombe_run(&t, &ch.cipher, &ch.crib, 0,
                        ch.settings.rotors, ch.settings.rings, 0, 0..26);
                    let n = stops.len();
                    let enc: Vec<_> = stops.iter().map(|st| {
                        let (pos, ded) = race::decode_known_stop(&race::encode_known_stop(st)).unwrap();
                        (pos, ded)
                    }).collect();
                    race::bombe_finish_known(&t, &ch.cipher, &race::givens_settings(&ch), &enc)
                        .map(|f| (f, format!("{n} stops / 17,576 positions")))
                } else {
                    let r = bombe_full_search(&t, &ch.cipher, &ch.crib, 0, 0, &all_orders());
                    let note = format!("{} stop positions / {} candidates", r.stop_positions, fmt_int(r.candidates as u128));
                    race::bombe_finish_full(&t, &ch.cipher, ch.crib.len(), &r.stops)
                        .map(|f| (f, note))
                };
                match bombe {
                    Some((f, note)) => rows.push(("Bombe bot".into(), race::match_pct(&f.plain, &ch.plain),
                        t0.elapsed().as_secs_f64(), format!("{note}, expanded {}, quad {:.4}, recovered {}", f.expanded, f.quad, settings_summary(&f.settings)))),
                    None => rows.push(("Bombe bot".into(), 0.0, t0.elapsed().as_secs_f64(), "no stops".into())),
                }
                let t0 = Instant::now();
                let known = race::givens_settings(&ch);
                let mut best: Option<race::AnnealResult> = None;
                let mut evals = 0usize;
                for restart in 0..8 {
                    let r = race::anneal_restart(&t, &ch.cipher, &known, ch.diff, seed, restart, 12000);
                    evals += r.evals;
                    if best.as_ref().map(|b| r.quad > b.quad).unwrap_or(true) {
                        best = Some(r);
                    }
                }
                let b = best.unwrap();
                rows.push(("annealing bot".into(), race::match_pct(&b.plain, &ch.plain), t0.elapsed().as_secs_f64(),
                    format!("8 restarts, {evals} evals, quad {:.4}, recovered {}", b.quad, settings_summary(&b.settings))));
                rows.sort_by(|a, b| b.1.partial_cmp(&a.1).unwrap());
                println!("bot results (referee match %; bots never see truth):");
                for (i, (name, pct, secs, note)) in rows.iter().enumerate() {
                    println!("  {}. {:<15} {:5.1}%  {:6.2}s  {} points  {}", i + 1, name, pct, secs,
                        race::score_points(*pct, *secs, 0), note);
                }
            }
        }

        "bomba" => {
            let sub = pos.first().map(|x| x.as_str()).unwrap_or("demo");
            let seed: u64 = map.get("seed").and_then(|v| v.parse().ok()).unwrap_or(BOMBA_DEMO_SEED);
            let n: usize = map.get("messages").and_then(|v| v.parse().ok()).unwrap_or(BOMBA_DEMO_MESSAGES);
            let era: u32 = match map.get("era").map(|x| x.as_str()) {
                Some("post1940") | Some("2") => ERA_POST1940,
                _ => ERA_SHEETS,
            };
            let lazy = map.contains_key("lazy");
            let pool: u32 = if map.contains_key("orders60") { 1 } else { 0 };
            if sub == "stats" {
                for n_msg in [100usize, 140, 200, 400, 600, 1000] {
                    println!(
                        "{n_msg:5} messages/day: expected usable triples {:.2}, P(day has one) {:.0}% (Poisson approx, 7 plug pairs); sheets would see ~{:.0} females",
                        expected_usable_triples(n_msg, 7),
                        100.0 * expected_usable_frac(n_msg, 7),
                        3.0 * n_msg as f64 / 26.0
                    );
                }
                let start = Instant::now();
                let (frac, mean) = usable_triple_stats(&t, 5000, 60, 400);
                println!(
                    "seeded simulation, 60 days x 400 messages: {:.0}% of days have a usable triple, mean {:.2} usable triples/day ({:.2}s)",
                    100.0 * frac,
                    mean,
                    start.elapsed().as_secs_f64()
                );
                println!("A usable triple = three females, same letter, one of each type, letter unplugged.");
                println!("Sheets need any ~10 females; the Bomba needs this specific pattern, then sweeps in ~2 h (1938) per rotor order.");
            } else {
                let start = Instant::now();
                let day = generate_day(&t, seed, era, n, lazy, pool);
                let public = day.public();
                let females = extract_females(&public);
                let (distinct, all) = count_triples(&females);
                println!(
                    "Seeded day: seed {seed}, {n} messages, era {}, {} females, {distinct} distinct-type same-letter triples ({all} same-letter triples in all)",
                    if era == ERA_POST1940 { "post-May-1940 (negative control)" } else { "sheets/Bomba era (Sep 1938-Apr 1940)" },
                    females.len()
                );
                println!(
                    "true day key: order {} rings {} plug {}",
                    day.order.iter().map(|&r| ROTOR_NAMES[r]).collect::<Vec<_>>().join(","),
                    letters(&day.rings),
                    plug_pairs(&day.plug).iter().map(|&(a, b)| format!("{}{}", (b'A' + a) as char, (b'A' + b) as char)).collect::<Vec<_>>().join(",")
                );
                let triples = find_triples(&females, 400);
                if triples.is_empty() {
                    println!("No same-letter female triple: the Bomba cannot even be set up. More traffic, or use the sheets.");
                    return;
                }
                let triple_idx: usize = map.get("triple").and_then(|v| v.parse().ok()).unwrap_or_else(|| {
                    // Default: first usable triple (distinct types, letter
                    // unplugged) -- demo convenience, stated openly.
                    triples
                        .iter()
                        .position(|tr| tr.distinct_types && day.plug[tr.letter as usize] == tr.letter)
                        .unwrap_or(0)
                });
                let triple = &triples[triple_idx.min(triples.len() - 1)];
                println!(
                    "triple #{}: letter {} ({}), females {}",
                    triple_idx,
                    (b'A' + triple.letter) as char,
                    if day.plug[triple.letter as usize] == triple.letter {
                        "unplugged: the run can stop at the truth"
                    } else {
                        "PLUGGED: the true rings will not stop the machine"
                    },
                    triple
                        .females
                        .iter()
                        .map(|f| format!("msg {} type {}-{} Grundstellung {}", f.msg, f.typ + 1, f.typ + 4, letters(&f.grund)))
                        .collect::<Vec<_>>()
                        .join("; ")
                );
                let orders: Vec<[usize; 3]> = if map.contains_key("all-orders") {
                    era_orders(pool)
                } else if let Some(r) = map.get("rotors") {
                    let mut fields = HashMap::new();
                    fields.insert("rotors".to_string(), r.clone());
                    vec![settings_from_fields(&fields).rotors]
                } else {
                    vec![day.order]
                };
                let n_orders = orders.len();
                for order in orders {
                    let table = PermTable::new(&t, order);
                    let sweep_start = Instant::now();
                    let sweep = bomba_sweep(&table, triple);
                    let sweep_ms = sweep_start.elapsed().as_secs_f64() * 1000.0;
                    println!(
                        "\norder {}: sweep of 17,576 ring settings in {sweep_ms:.1} ms (1938: ~2 h per bomba, {} bomby in parallel)",
                        order.iter().map(|&r| ROTOR_NAMES[r]).collect::<Vec<_>>().join(","),
                        era_orders(pool).len()
                    );
                    println!(
                        "  pair simultaneities: {}/{}/{} of 17,576 (~1/26 each); two-or-more pairs: {}; stops: {} (expected ~1 false + truth if letter unplugged)",
                        sweep.pair_counts[0], sweep.pair_counts[1], sweep.pair_counts[2], sweep.two_or_more, sweep.stops.len()
                    );
                    for rings in &sweep.stops {
                        let (_, lamps) = simultaneity(&table, triple, *rings);
                        println!(
                            "  STOP rings {} lamps {} {}",
                            letters(rings),
                            letters(&lamps),
                            if order == day.order && *rings == day.rings { "<- true rings" } else { "" }
                        );
                    }
                    if sub != "run" || n_orders == 1 {
                        match finish_candidates(&t, &public, &table, &sweep.stops) {
                            Some(rec) => println!(
                                "  finishing (female constraints + quadgram climb, labelled shortcut): rings {} plug {} score {:.3}, plaintext match vs truth {:.1}%",
                                letters(&rec.rings),
                                plug_pairs(&rec.plug).iter().map(|&(a, b)| format!("{}{}", (b'A' + a) as char, (b'A' + b) as char)).collect::<Vec<_>>().join(","),
                                rec.score,
                                match_percent(&t, &day, &rec)
                            ),
                            None => println!("  finishing: no stop produced a consistent plugboard"),
                        }
                    }
                }
                println!("\n({:.2}s total)", start.elapsed().as_secs_f64());
            }
        }

        "naval" => {
            let sub = pos.first().map(|x| x.as_str()).unwrap_or("demo");
            let seed: u64 = map.get("seed").and_then(|v| v.parse().ok()).unwrap_or(1942);
            let net: usize = map.get("net").and_then(|v| v.parse().ok()).unwrap_or(0).min(3);
            let day: usize = map.get("day").and_then(|v| v.parse().ok()).unwrap_or(13).clamp(1, 31);
            let sheet = generate_key_sheet(seed, net);
            let book = generate_book(seed);
            match sub {
                "sheet" => {
                    println!("Schluessel M -- {} (seeded reconstruction, seed {seed})", NETS[net]);
                    println!("Innere Einstellung changes every two days; Aussere Einstellung daily.");
                    println!("{:>3}  {:7} {:14} {:6} {:32} {:6} {:6} {}", "Day", "UKW", "Walzenlage", "Ringe", "Steckerverbindungen", "Grund", "Tafel", "Schluesselgruppe");
                    for d in 1..=31usize {
                        let inner = sheet.inner_for_day(d);
                        let outer = &sheet.outer[d - 1];
                        println!(
                            "{:3}  {:7} {:14} {:6} {:32} {:6} {:6} {}",
                            d,
                            REFLECTOR_NAMES[inner.reflector],
                            format!("{} {}", ROTOR_NAMES[inner.greek], inner.rotors.iter().map(|&r| ROTOR_NAMES[r]).collect::<Vec<_>>().join(" ")),
                            letters(&inner.rings),
                            plug_pairs(&outer.plug).iter().map(|&(a, b)| format!("{}{}", (b'A' + a) as char, (b'A' + b) as char)).collect::<Vec<_>>().join(" "),
                            letters(&outer.grund),
                            BIGRAM_LABELS[outer.bigram_table],
                            letters(&sheet.schluessel[d - 1])
                        );
                    }
                }
                "attack" => {
                    let start = Instant::now();
                    let atk = naval_attack_demo(&t, seed, day);
                    let nk = naval_keyspace();
                    println!("Shark demo (seeded reconstruction): weather short signal, day {day}, crib known from captured Wetterkurzschluessel + guessed weather.");
                    println!("order {} rings {} Greek {} + {} (Greek at A: M3 mode), true start {}", atk.order.iter().map(|&r| ROTOR_NAMES[r]).collect::<Vec<_>>().join(","), letters(&atk.rings), ROTOR_NAMES[atk.greek], REFLECTOR_NAMES[atk.reflector], letters(&atk.true_pos));
                    println!("short-signal plaintext (crib): {}", letters(&atk.crib));
                    println!("ciphertext: {}", atk.cipher.chunks(4).map(|c| letters(c)).collect::<Vec<_>>().join(" "));
                    println!("Bombe, Greek known at A (1 run of 17,576): {} stops, truth present {}", atk.stops_m3_mode.len(), atk.truth_in_m3_stops);
                    for st in &atk.stops_m3_mode {
                        println!("  STOP pos {}{}", letters(&st.pos), if st.pos == atk.true_pos { " <- true" } else { "" });
                    }
                    println!("Bombe, Greek position unknown (26 runs): {} stops in total, truth present {}", atk.stops_greek_unknown, atk.truth_in_m4_stops);
                    println!("Search scale at assumed rings: M3 pool {} Bombe runs/day; M4 short signal (Greek A) {} runs; full M4 {} runs (336 orders x 26 Greek positions).", nk.bombe_runs_m3, nk.bombe_runs_short, fmt_int(nk.bombe_runs_m4));
                    println!("Historically: Shark blackout 1 Feb - 13 Dec 1942; U-559 short-signal books captured 30 Oct 1942; weather cribs in M3 mode re-entered Shark. ({:.2}s)", start.elapsed().as_secs_f64());
                }
                _ => {
                    let plain = pool_text(96, day);
                    let msg = send_message(&t, &sheet, &book, day, 3, &plain);
                    let inner = sheet.inner_for_day(day);
                    let outer = &sheet.outer[day - 1];
                    println!("Naval message procedure, {} day {day} (seeded reconstruction)", NETS[net]);
                    println!("inner: {} + {} {}, rings {}; outer: plug {}, Grundstellung {}, bigram table {}",
                        REFLECTOR_NAMES[inner.reflector], ROTOR_NAMES[inner.greek],
                        inner.rotors.iter().map(|&r| ROTOR_NAMES[r]).collect::<Vec<_>>().join(" "),
                        letters(&inner.rings),
                        plug_pairs(&outer.plug).iter().map(|&(a, b)| format!("{}{}", (b'A' + a) as char, (b'A' + b) as char)).collect::<Vec<_>>().join(" "),
                        letters(&outer.grund), BIGRAM_LABELS[outer.bigram_table]);
                    println!("Schluesselkenngruppe {} (identifies the key) + Verfahrenkenngruppe {} (from Kenngruppenbuch)", letters(&msg.schluessel), letters(&msg.verfahren));
                    println!("stacked + bigram substitution -> indicator {} (sent first, repeated last)", letters(&msg.indicator));
                    println!("Verfahrenkenngruppe typed at Grundstellung {} -> lamps = message key {} (never sent)", letters(&outer.grund), letters(&msg.message_key));
                    println!("plain:  {}", letters(&msg.plain));
                    println!("transmitted: {}", format_naval(msg.indicator, &msg.cipher));
                    match receive_message(&t, &sheet, msg.indicator, &msg.cipher, day) {
                        Some((d, key, back)) => println!("receiver: identified day {d}, message key {}, plaintext match {}", letters(&key), back == msg.plain),
                        None => println!("receiver: Schluesselkenngruppe not in sheet"),
                    }
                    let nk = naval_keyspace();
                    println!("M4 search scale: {} orders x 2 Greek x 2 thin reflectors x {} positions x {} effective rings x plugboard {} = {:.3e} approx.",
                        nk.orders, fmt_int(nk.positions), fmt_int(nk.rings_effective), fmt_int(nk.plugboard_10), nk.total_approx as f64);
                }
            }
        }

        "zygalski" => {
            let sub = pos.first().map(|x| x.as_str()).unwrap_or("demo");
            let seed: u64 = map.get("seed").and_then(|v| v.parse().ok()).unwrap_or(1938);
            let n: usize = map.get("messages").and_then(|v| v.parse().ok()).unwrap_or(140);
            let era: u32 = match map.get("era").map(|x| x.as_str()) {
                Some("characteristic") | Some("0") => ERA_CHARACTERISTIC,
                Some("post1940") | Some("2") => ERA_POST1940,
                _ => ERA_SHEETS,
            };
            let lazy = map.contains_key("lazy");
            let pool: u32 = if map.contains_key("orders60") { 1 } else { 0 };
            match sub {
                "sheets" => {
                    let s = settings_from_flags(&map);
                    let left = clean_text(map.get("left").map(|x| x.as_str()).unwrap_or("A"))
                        .first()
                        .copied()
                        .unwrap_or(0);
                    let table = PermTable::new(&t, s.rotors);
                    let holes = sheet_holes(&table, left);
                    println!(
                        "Catalogue sheet: order {} left effective position {} (rings-AAA convention)",
                        settings_to_fields(&s)[0].1,
                        (b'A' + left) as char
                    );
                    println!("rows = middle, cols = right effective position; # = hole (type 1-4 female possible)");
                    print!("   ");
                    for c in 0..26u8 {
                        print!("{}", (b'A' + c) as char);
                    }
                    println!();
                    for m in 0..26usize {
                        print!("{}  ", (b'A' + m as u8) as char);
                        for r in 0..26usize {
                            print!("{}", if holes[m * 26 + r] { '#' } else { '.' });
                        }
                        println!();
                    }
                    println!(
                        "{} holes of 676 ({:.1}%)",
                        holes.iter().filter(|&&h| h).count(),
                        100.0 * holes.iter().filter(|&&h| h).count() as f64 / 676.0
                    );
                }
                "catalogue" => {
                    for (label, pool) in [("rotors I-III (pre-Dec-1938)", 0u32), ("rotors I-V (from 15 Dec 1938)", 1u32)] {
                        let start = Instant::now();
                        let stats = catalogue_stats(&t, &era_orders(pool));
                        println!(
                            "{label}: {} orders, {} sheets, {} positions, {} holes in 26x26 grids, {} holes in physical 51x51 sheets ({:.2}s)",
                            stats.orders,
                            stats.sheets,
                            fmt_int(stats.positions as u128),
                            fmt_int(stats.holes_26 as u128),
                            fmt_int(stats.holes_51 as u128),
                            start.elapsed().as_secs_f64()
                        );
                        println!(
                            "   hand-punching at an assumed 1 hole/minute: {:.0} hours for the full set",
                            stats.holes_51 as f64 / 60.0
                        );
                    }
                    println!("Historically, in the three months before Dec 1938 only two of the six orders' sheet sets had been produced; rotors IV/V multiplied the catalogue by ten.");
                }
                _ => {
                    // demo / solve
                    let start = Instant::now();
                    let day = generate_day(&t, seed, era, n, lazy, pool);
                    let public = day.public();
                    let females = extract_females(&public);
                    let era_name = ["characteristic (pre-15-Sep-1938, daily Grundstellung)",
                        "Zygalski sheets (Sep 1938-Apr 1940, Grundstellung in clear)",
                        "post-May-1940 (key enciphered once: negative control)"][era as usize];
                    println!("Seeded day: seed {seed}, {n} messages, era: {era_name}{}", if lazy { ", lazy operators" } else { "" });
                    if sub == "demo" {
                        println!(
                            "true day key: order {} rings {} plug {} daily Grundstellung {}",
                            settings_to_fields(&day.day_settings(day.daily_grund))[0].1,
                            letters(&day.rings),
                            plug_pairs(&day.plug).iter().map(|&(a, b)| format!("{}{}", (b'A' + a) as char, (b'A' + b) as char)).collect::<Vec<_>>().join(","),
                            letters(&day.daily_grund)
                        );
                    }
                    if era == ERA_CHARACTERISTIC {
                        let obs = observed_characteristic(&public.indicator);
                        println!(
                            "indicators: {}; AD/BE/CF letters seen {}/{}/{} of 26, conflicts {}",
                            n, obs.seen[0], obs.seen[1], obs.seen[2], obs.conflicts
                        );
                        if let Some(s) = &obs.structures {
                            println!("characteristic cycle structures: {:?} / {:?} / {:?}", s[0], s[1], s[2]);
                        }
                    } else {
                        let types = [0, 1, 2].map(|k| females.iter().filter(|f| f.typ == k).count());
                        println!(
                            "{} females (1-4: {}, 2-5: {}, 3-6: {}); expected ~{:.1} per type at 1/26 of {} messages",
                            females.len(), types[0], types[1], types[2], n as f64 / 26.0, n
                        );
                        for f in females.iter().take(12) {
                            println!(
                                "  msg {:3} Grundstellung {} female {}-{} letter {}",
                                f.msg,
                                letters(&f.grund),
                                f.typ + 1,
                                f.typ + 4,
                                (b'A' + f.letter) as char
                            );
                        }
                        if females.len() > 12 {
                            println!("  ... and {} more", females.len() - 12);
                        }
                    }
                    let report = solve_day(&t, &public, pool);
                    if era != ERA_CHARACTERISTIC {
                        let mut prefix = vec![0usize; females.len() + 1];
                        for o in &report.per_order {
                            for (i, c) in o.prefix_counts.iter().enumerate() {
                                prefix[i] += c;
                            }
                        }
                        let show: Vec<String> = [0usize, 1, 2, 3, 4, 5, 6, 8, 10, 12]
                            .iter()
                            .filter(|&&k| k <= females.len())
                            .map(|&k| format!("after {k}: {}", fmt_int(prefix[k] as u128)))
                            .collect();
                        println!(
                            "sheet-stack survivors across {} orders ({} candidates): {}",
                            era_orders(pool).len(),
                            fmt_int(prefix[0] as u128),
                            show.join(", ")
                        );
                        if females.len() > 12 {
                            println!("  after all {} females: {}", females.len(), fmt_int(*prefix.last().unwrap() as u128));
                        }
                    }
                    for o in &report.per_order {
                        println!(
                            "  order {}: {} candidates{}",
                            o.order.iter().map(|&r| ROTOR_NAMES[r]).collect::<Vec<_>>().join(","),
                            o.candidates,
                            if o.note.is_empty() { String::new() } else { format!(" ({})", o.note) }
                        );
                    }
                    match &report.best {
                        Some(rec) => {
                            println!(
                                "\nbest recovery: order {} rings {} plug {} score {:.3}{}",
                                rec.order.iter().map(|&r| ROTOR_NAMES[r]).collect::<Vec<_>>().join(","),
                                letters(&rec.rings),
                                plug_pairs(&rec.plug).iter().map(|&(a, b)| format!("{}{}", (b'A' + a) as char, (b'A' + b) as char)).collect::<Vec<_>>().join(","),
                                rec.score,
                                rec.daily_grund.map(|g| format!(" daily Grundstellung {}", letters(&g))).unwrap_or_default()
                            );
                            println!("decrypted sample: {}", letters(&rec.plain_sample[..rec.plain_sample.len().min(160)]));
                            println!(
                                "solved: {} (plaintext match vs truth {:.1}%, demo check; {:.2}s)",
                                report.solved,
                                match_percent(&t, &day, rec),
                                start.elapsed().as_secs_f64()
                            );
                        }
                        None => println!("\nno consistent solution found ({:.2}s)", start.elapsed().as_secs_f64()),
                    }
                    if sub != "demo" {
                        println!(
                            "true day key was: order {} rings {} plug {}",
                            settings_to_fields(&day.day_settings(day.daily_grund))[0].1,
                            letters(&day.rings),
                            plug_pairs(&day.plug).iter().map(|&(a, b)| format!("{}{}", (b'A' + a) as char, (b'A' + b) as char)).collect::<Vec<_>>().join(",")
                        );
                    }
                }
            }
        }
        "lorenz" => {
            let sub = pos.first().map(|x| x.as_str()).unwrap_or("demo");
            let seed: u64 = map.get("seed").and_then(|v| v.parse().ok()).unwrap_or(1943);
            let len: usize = map
                .get("len")
                .and_then(|v| v.parse().ok())
                .unwrap_or(4000)
                .clamp(50, 20000);
            let model = LorenzModel::parse(map.get("model").map(|s| s.as_str()).unwrap_or("sz40"));
            let p5 = map.contains_key("p5");
            match sub {
                "encipher" => {
                    let pins = generate_pins(seed);
                    let settings = demo_settings(seed, model, p5);
                    let text = map
                        .get("text")
                        .cloned()
                        .or_else(|| pos.get(1).cloned())
                        .unwrap_or_else(|| {
                        "WETTERVORHERSAGE FUER DIE NACHT 1234 WIND NW 6".to_string()
                    });
                    let plain = encode_ita2(&text);
                    let ks = lorenz_keystream(&pins, &settings, plain.len(), Some(&plain));
                    let cipher: Vec<u8> =
                        plain.iter().zip(ks.key.iter()).map(|(p, k)| p ^ k).collect();
                    println!(
                        "Lorenz {} (seeded pins, seed {seed}{}) starts {}",
                        model.name(),
                        if p5 { ", P5 limitation" } else { "" },
                        starts_string(&settings)
                    );
                    println!("plain:  {}", decode_ita2(&plain).replace('\n', " "));
                    println!("plain (shiftless):  {}", shiftless(&plain));
                    println!("chi:    {}", shiftless(&ks.chi));
                    println!("psi':   {}", shiftless(&ks.psi));
                    println!("cipher (shiftless): {}", shiftless(&cipher));
                    println!("cipher dot/cross: {}", dot_cross(&cipher));
                    let back = lorenz_decipher(&pins, &settings, &cipher);
                    println!("deciphered: {} (exact: {})", decode_ita2(&back).replace('\n', " "), back == plain);
                }
                "depth" => {
                    let start = Instant::now();
                    let d = depth_demo(seed, len.min(4000));
                    println!("Depth (seeded reconstruction of the Aug 1941 error class): same wheel starts, abbreviated retransmission.");
                    println!("starts {}  len {}", starts_string(&d.settings), d.plain1.len());
                    println!("plain1: {}", decode_ita2(&d.plain1[..d.plain1.len().min(300)]).replace('\n', " "));
                    println!("plain2: {}", decode_ita2(&d.plain2[..d.plain2.len().min(300)]).replace('\n', " "));
                    println!("C1: {}", shiftless(&d.cipher1[..d.cipher1.len().min(300)]));
                    println!("C2: {}", shiftless(&d.cipher2[..d.cipher2.len().min(300)]));
                    println!("C1^C2 = P1^P2 (key cancels): {}", shiftless(&d.xor[..d.xor.len().min(300)]));
                    let hits = depth_crib_drag(&d);
                    println!("crib-drag top hits (crib in one message -> fragment of the other):");
                    for h in hits.iter().take(8) {
                        println!(
                            "  {} @{} score {:.3} truth {} -> {}",
                            h.crib,
                            h.offset,
                            h.score,
                            h.matches_truth,
                            decode_ita2(&h.derived).replace('\n', " ")
                        );
                    }
                    let periods = key_period_scan(&d.key, 0, 90);
                    let mut sorted = periods.clone();
                    sorted.sort_by(|a, b| b.1.total_cmp(&a.1));
                    println!(
                        "keystream delta period scan top (chi-square-like): {} (period 41 = chi1: {:.0}) ({:.2}s)",
                        sorted
                            .iter()
                            .take(5)
                            .map(|(l, a)| format!("{l}:{a:.0}"))
                            .collect::<Vec<_>>()
                            .join(", "),
                        periods.iter().find(|(l, _)| *l == 41).map(|(_, a)| *a).unwrap_or(0.0),
                        start.elapsed().as_secs_f64()
                    );
                }
                "attack" => {
                    let start = Instant::now();
                    let d = lorenz_demo(seed, model, false, len);
                    let t0 = Instant::now();
                    let c12 = count12_model(&d.pins, model, &d.cipher);
                    let count_secs = t0.elapsed().as_secs_f64();
                    let ops = 41.0 * 31.0 * c12.n_deltas as f64;
                    let atk = lorenz_attack(&d.pins, model, &d.cipher);
                    let matches = atk.plain.iter().zip(d.plain.iter()).filter(|(a, b)| a == b).count();
                    println!(
                        "Colossus attack on seeded {} message, {} chars (pin patterns assumed known: recover them first with `enigma lorenz turingery`)",
                        model.name(),
                        len
                    );
                    println!(
                        "1+2 count: peak {} dots ({:.1}%) at chi1={} chi2={} (true {} {}), runner-up {}, mean {:.0}, sd {:.1}",
                        c12.top.0,
                        100.0 * c12.top.0 as f64 / c12.n_deltas as f64,
                        c12.top.1,
                        c12.top.2,
                        d.settings.chi_start[0],
                        d.settings.chi_start[1],
                        c12.runner_up,
                        c12.mean,
                        c12.sd
                    );
                    println!(
                        "count at true setting (demo only): {} dots",
                        c12.counts[d.settings.chi_start[0]][d.settings.chi_start[1]]
                    );
                    println!(
                        "counting: {:.0} setting-characters in {:.3}s = {:.2e}/s (Colossus tape: 5,000 chars/s, one setting per pass)",
                        ops,
                        count_secs,
                        ops / count_secs.max(1e-9)
                    );
                    println!(
                        "chi starts recovered {:?} (true {:?}); mu {:?} (true {:?}); psi {:?} (true {:?})",
                        atk.chi_start, d.settings.chi_start, atk.mu_start, d.settings.mu_start,
                        atk.psi_start, d.settings.psi_start
                    );
                    println!("de-chi: {}", shiftless(&atk.dechi[..atk.dechi.len().min(300)]));
                    println!(
                        "plaintext match {:.1}% ({:.2}s total)",
                        100.0 * matches as f64 / d.plain.len() as f64,
                        start.elapsed().as_secs_f64()
                    );
                    println!("recovered: {}", decode_ita2(&atk.plain[..atk.plain.len().min(400)]).replace('\n', " "));
                }
                "turingery" => {
                    if model == LorenzModel::Sz42b {
                        println!("SZ42B wheel-breaking not supported (psi1 pin in the limitation); use --model sz40 or sz42a.");
                    } else {
                        let start = Instant::now();
                        let msg_len: usize = map
                            .get("msg-len")
                            .and_then(|v| v.parse().ok())
                            .unwrap_or(4000)
                            .clamp(500, 20000);
                        let d = turingery_demo(seed, model, len, msg_len);
                        println!(
                            "Turingery / wheel-breaking ({} seeded reconstruction, seed {seed}): {len} chars of raw keystream \
                             (depth + recovered plaintexts, or known plaintext; wheel sizes known, patterns/starts unknown)",
                            model.name()
                        );
                        println!(
                            "keystream starts (demo reveal) {}; key: {}",
                            starts_string(&d.key_settings),
                            shiftless(&d.key[..d.key.len().min(300)])
                        );
                        println!(
                            "chi delta vote + local search: delta-K = delta-chi on {:.1}% of deltas (no-step characters)",
                            100.0 * d.recovery.delta_match_frac
                        );
                        for j in 0..5 {
                            let truth =
                                true_wheel_message_coords(&d.true_pins, &d.key_settings, "chi", j);
                            let correct = (0..CHI_SIZES[j])
                                .filter(|&r| d.recovery.pins.chi[j][r] == truth[r])
                                .count();
                            let correct = correct.max(CHI_SIZES[j] - correct);
                            println!(
                                "  chi{} true {} recovered {} ({}/{})",
                                j + 1,
                                pins_string(&truth),
                                pins_string(&d.recovery.pins.chi[j]),
                                correct,
                                CHI_SIZES[j]
                            );
                        }
                        for (kind, name, rec, correct, total) in [
                            (
                                "mu61",
                                "mu61",
                                &d.recovery.pins.mu[0],
                                d.score.mu61_correct,
                                61usize,
                            ),
                            (
                                "mu37",
                                "mu37",
                                &d.recovery.pins.mu[1],
                                d.score.mu37_correct,
                                37usize,
                            ),
                        ] {
                            let truth =
                                true_wheel_message_coords(&d.true_pins, &d.key_settings, kind, 0);
                            println!(
                                "  {name} true {} recovered {} ({correct}/{total})",
                                pins_string(&truth),
                                pins_string(rec)
                            );
                        }
                        for j in 0..5 {
                            let truth =
                                true_wheel_message_coords(&d.true_pins, &d.key_settings, "psi", j);
                            let correct = (0..PSI_SIZES[j])
                                .filter(|&r| d.recovery.pins.psi[j][r] == truth[r])
                                .count();
                            let correct = correct.max(PSI_SIZES[j] - correct);
                            println!(
                                "  psi{} true {} recovered {} ({}/{})",
                                j + 1,
                                pins_string(&truth),
                                pins_string(&d.recovery.pins.psi[j]),
                                correct,
                                PSI_SIZES[j]
                            );
                        }
                        println!(
                            "patterns exact (up to rotation/complement): {}; regenerated keystream match {:.1}%",
                            d.score.all_exact(),
                            100.0 * d.recovery.key_match_frac
                        );
                        if model == LorenzModel::Sz42a {
                            println!(
                                "SZ42A limitation: deltas where the chi2 limitation pin is inactive force a psi step and carry \
                                 no chi information, so chi2 delta pins after an inactive pin are invisible to the vote -- \
                                 recovery is partial at this length, measured above, not hidden."
                            );
                        }
                        println!(
                            "payoff: fresh {msg_len}-char message, same patterns, new starts {}; Colossus attack with recovered patterns only",
                            starts_string(&d.fresh_settings)
                        );
                        println!(
                            "  1+2 peak {} dots ({:.1}%) vs true-pattern peak {} ({:.1}%); plaintext match {:.1}%",
                            d.attack_recovered.count12.top.0,
                            100.0 * d.attack_recovered.count12.top.0 as f64
                                / d.attack_recovered.count12.n_deltas.max(1) as f64,
                            d.true_peak,
                            100.0 * d.true_peak_frac,
                            d.fresh_match_pct
                        );
                        println!(
                            "  recovered: {}",
                            decode_ita2(
                                &d.attack_recovered.plain
                                    [..d.attack_recovered.plain.len().min(400)]
                            )
                            .replace('\n', " ")
                        );
                        println!(
                            "pattern-change control: stale patterns on a re-pinned machine: max {} dots ({:.3}) vs mean {:.0}, sd {:.1} -- no peak, patterns expire",
                            d.stale_peak, d.stale_peak_frac, d.stale_mean, d.stale_sd
                        );
                        if let Some(trials) =
                            map.get("trials").and_then(|v| v.parse::<usize>().ok())
                        {
                            let trials = trials.clamp(1, 40);
                            let rows = turingery_trials(
                                seed,
                                model,
                                &[500, 1000, 2000, 4000, 8000, 16000],
                                trials,
                            );
                            println!("accuracy vs keystream length ({trials} seeded trials each):");
                            for r in rows {
                                println!(
                                    "  {:>6} chars: exact days {}/{}  chi {}/{}  psi {}/{}  mu {}/{}",
                                    r.len,
                                    r.exact_days,
                                    r.trials,
                                    r.chi_correct,
                                    r.chi_total,
                                    r.psi_correct,
                                    r.psi_total,
                                    r.mu_correct,
                                    r.mu_total
                                );
                            }
                        }
                        println!("({:.2}s total)", start.elapsed().as_secs_f64());
                    }
                }
                _ => {
                    let d = lorenz_demo(seed, model, p5, len.min(4000));
                    let ks = lorenz_keystream(&d.pins, &d.settings, d.plain.len(), Some(&d.plain));
                    println!("Lorenz SZ40/42 Tunny demo (seeded reconstruction, seed {seed})");
                    println!(
                        "wheels chi 41,31,29,26,23 psi 43,47,51,53,59 mu 61,37; chi period {}, total keystream period {} ({:.3e})",
                        fmt_int(chi_period()),
                        fmt_int(total_period()),
                        total_period() as f64
                    );
                    println!(
                        "model {} starts {}; psi stepped {:.1}% of {} chars",
                        model.name(),
                        starts_string(&d.settings),
                        100.0 * ks.psi_stepped.iter().filter(|&&s| s).count() as f64
                            / d.plain.len() as f64,
                        d.plain.len()
                    );
                    println!("plain:  {}", decode_ita2(&d.plain[..d.plain.len().min(300)]).replace('\n', " "));
                    println!("cipher: {}", shiftless(&d.cipher[..d.cipher.len().min(300)]));
                    println!(
                        "Tutte delta bias on lab plaintext: dP1+dP2 dot {:.3} (doubled spaces/shifts)",
                        delta12_dot_fraction_plain()
                    );
                    println!("run `enigma lorenz turingery` for wheel-breaking, `enigma lorenz attack` for the Colossus break-in, `enigma lorenz depth` for the 1941 depth.");
                }
            }
        }
        "t52" => {
            use enigma::t52::*;
            let sub = pos.first().map(|x| x.as_str()).unwrap_or("demo");
            let seed: u64 = map.get("seed").and_then(|v| v.parse().ok()).unwrap_or(1940);
            let len: usize = map
                .get("len")
                .and_then(|v| v.parse().ok())
                .unwrap_or(1000)
                .clamp(50, 20000);
            let variant = T52Variant::parse(map.get("variant").map(|s| s.as_str()).unwrap_or("ab"));
            match sub {
                "encipher" => {
                    let text = map
                        .get("text")
                        .cloned()
                        .or_else(|| pos.get(1).cloned())
                        .unwrap_or_else(|| {
                            "WETTERVORHERSAGE FUER DIE NACHT 1234 WIND NW 6".to_string()
                        });
                    let (d, plain) = t52_encipher_text(seed, variant, &text);
                    println!(
                        "Geheimschreiber {} (seeded cams, seed {seed}) starts {:?}",
                        variant.name(),
                        d.starts
                    );
                    println!("plugboard: {}", assign_string(&d.machine));
                    println!("plain:  {}", decode_ita2(&plain).replace('\n', " "));
                    println!("plain (shiftless):  {}", shiftless(&plain));
                    println!("cipher (shiftless): {}", shiftless(&d.cipher));
                    println!("cipher dot/cross: {}", dot_cross(&d.cipher));
                    let back = d.machine.decipher(&d.starts, &d.cipher);
                    println!(
                        "deciphered (reverse relay order): {} (exact: {})",
                        decode_ita2(&back).replace('\n', " "),
                        back == plain
                    );
                }
                "depth" => {
                    let d = depth_demo(seed, variant, len);
                    println!("Depth (seeded reconstruction): same wheel starts reused (QEP not changed).");
                    println!("plain1: {}", decode_ita2(&d.plain1[..d.plain1.len().min(300)]).replace('\n', " "));
                    println!("plain2: {}", decode_ita2(&d.plain2[..d.plain2.len().min(300)]).replace('\n', " "));
                    println!("C1: {}", shiftless(&d.cipher1[..d.cipher1.len().min(300)]));
                    println!("C2: {}", shiftless(&d.cipher2[..d.cipher2.len().min(300)]));
                    println!(
                        "C1^C2 != P1^P2 on {:.1}% of chars (Lorenz: 0% -- key cancels there, not here)",
                        100.0 * d.xor_mismatch_frac
                    );
                    println!(
                        "but wt(C1^C2) = wt(P1^P2) on {:.1}%; C1=C2 at {} positions, P1=P2 at {} (same positions)",
                        100.0 * d.weight_equal_frac, d.equal_cipher, d.equal_both
                    );
                }
                "contrast" => {
                    let cs = contrast_stats(seed, variant, len.max(1000));
                    println!("Lorenz vs T52, same {} plaintext chars (seed {seed})", cs.n);
                    println!("impulse ones plain:  {:?}", cs.plain_ones);
                    println!("impulse ones T52:    {:?}", cs.t52_ones);
                    println!("impulse ones Lorenz: {:?}", cs.lorenz_ones);
                    println!(
                        "mean weight plain {:.2}  T52 {:.2}  Lorenz {:.2}",
                        cs.plain_weight, cs.t52_weight, cs.lorenz_weight
                    );
                    println!(
                        "wt(C)=wt(P^X) preserved {:.1}%; depth XOR mismatch T52 {:.1}% vs Lorenz {:.1}%",
                        100.0 * cs.t52_weight_preserved_frac,
                        100.0 * cs.t52_depth_mismatch,
                        100.0 * cs.lorenz_depth_mismatch
                    );
                }
                "attack" => {
                    let start = Instant::now();
                    let msg_len: usize = map
                        .get("msg-len")
                        .and_then(|v| v.parse().ok())
                        .unwrap_or(1000)
                        .clamp(50, 20000);
                    let d = attack_demo(seed, len, msg_len);
                    println!("Swedish break (modern reconstruction, labelled): known plaintext -> cam patterns -> fresh message.");
                    println!(
                        "known plaintext {} chars: pins {}/{} exact, re-encipherment {}/{} ({:.2}s)",
                        d.n_known,
                        d.pins_correct,
                        d.pins_total,
                        d.matches,
                        d.n_known,
                        start.elapsed().as_secs_f64()
                    );
                    println!(
                        "fresh message same day (QEK aligned, QEP searched): plaintext {:.1}%",
                        d.fresh_match_pct
                    );
                    println!("  true:      {}", decode_ita2(&d.fresh_plain[..d.fresh_plain.len().min(300)]).replace('\n', " "));
                    println!("  decrypted: {}", decode_ita2(&d.fresh_decrypted[..d.fresh_decrypted.len().min(300)]).replace('\n', " "));
                    println!(
                        "negative control, different cams: plaintext match {:.1}%",
                        d.stale_match_pct
                    );
                    let trials: usize = map
                        .get("trials")
                        .and_then(|v| v.parse().ok())
                        .unwrap_or(0);
                    if trials > 0 {
                        for r in attack_trials(seed, &[300, 500, 1000, 2000], trials) {
                            println!(
                                "  trials len {}: exact {}/{} pins {}/{}",
                                r.len, r.exact, r.trials, r.pins_correct, r.pins_total
                            );
                        }
                    }
                }
                _ => {
                    // demo
                    let d = t52_demo(seed, variant, len);
                    println!(
                        "Geheimschreiber {} (seeded cams, seed {seed}) period {} steps",
                        variant.name(),
                        fmt_int(period())
                    );
                    println!("wheels: {}", (0..10).map(|w| format!("{}={}", WHEEL_NAMES[w], WHEEL_SIZES[w])).collect::<Vec<_>>().join(" "));
                    println!("plugboard: {}", assign_string(&d.machine));
                    println!(
                        "QEK (daily): {}  QEP (operator): {}",
                        (0..10).filter(|&w| d.machine.qek[w]).map(|w| WHEEL_NAMES[w]).collect::<Vec<_>>().join(","),
                        (0..10).filter(|&w| !d.machine.qek[w]).map(|w| WHEEL_NAMES[w]).collect::<Vec<_>>().join(",")
                    );
                    println!("starts: {:?}", d.starts);
                    println!("plain:  {}", decode_ita2(&d.plain[..d.plain.len().min(300)]).replace('\n', " "));
                    println!("cipher: {}", shiftless(&d.cipher[..d.cipher.len().min(300)]));
                    println!("run `enigma t52 attack` for the Swedish-break reconstruction, `enigma t52 depth` for depth invariants, `enigma t52 contrast` for Lorenz-vs-T52 statistics.");
                }
            }
        }
        "hagelin" => {
            use enigma::hagelin::*;
            let sub = pos.first().map(|x| x.as_str()).unwrap_or("demo");
            let seed: u64 = map.get("seed").and_then(|v| v.parse().ok()).unwrap_or(209);
            let len: usize = map
                .get("len")
                .and_then(|v| v.parse().ok())
                .unwrap_or(800)
                .clamp(50, 20000);
            match sub {
                "encipher" => {
                    let text = map
                        .get("text")
                        .cloned()
                        .or_else(|| pos.get(1).cloned())
                        .unwrap_or_else(|| {
                            "WETTERVORHERSAGE FUER DIE NACHT WIND NORDWEST".to_string()
                        });
                    let d = encipher_text(seed, &text);
                    println!(
                        "Hagelin M-209 (seeded daily key, seed {seed}) indicator {} starts {:?}",
                        indicator_letters(&d.starts),
                        d.starts
                    );
                    println!("lugs: {}", lugs_string(&d.machine.lugs));
                    println!("plain:  {}", display(&d.plain));
                    println!("cipher: {}", group5(&raw_letters(&d.cipher)));
                    let back = apply(&d.cipher, &d.d);
                    println!(
                        "deciphered (same settings): {} (exact: {})",
                        display(&back),
                        back == d.plain
                    );
                }
                "stats" => {
                    let n = len.max(2000);
                    let ss = shift_stats(seed, n);
                    let ks = keyspace();
                    println!("Hagelin displacement statistics, {n} chars (seed {seed})");
                    println!("histogram d=0..27: {:?}", ss.hist);
                    println!(
                        "mean {:.2} sd {:.2} distinct {} values, entropy {:.2} bits (uniform shift would be 4.70)",
                        ss.mean, ss.sd, ss.distinct, ss.entropy_bits
                    );
                    println!(
                        "displacement table over 64 masks: mean {:.2} sd {:.2}, {} distinct values",
                        ss.table_mean, ss.table_sd, ss.table_distinct
                    );
                    println!(
                        "lug slot counts (neutral,wheel1..6): {:?}; active pins {:?}",
                        ss.lug_counts, ss.active_pins
                    );
                    println!(
                        "keyspace log10: starts {:.2}, pins nominal {:.1} (half-active {:.1}), lugs nominal {:.1} (count-matrix effective {:.1})",
                        (ks.starts as f64).log10(),
                        ks.pins_nominal_log10,
                        ks.pins_half_log10,
                        ks.lugs_nominal_log10,
                        ks.lug_categories_log10
                    );
                    println!(
                        "total log10 nominal {:.1}, effective {:.1} (starts absorbed by pin rotation) -- period {} did not save it: depth + known plaintext recovers the daily key (see `enigma hagelin attack`)",
                        ks.total_nominal_log10,
                        ks.total_effective_log10,
                        fmt_int(period() as u128)
                    );
                    let d4 = demo(seed, 4000);
                    let pat = residue_detect(&d4.cipher);
                    let truth = true_pattern(&d4.machine, &d4.starts);
                    let acc = pins_correct(&pat, &truth);
                    println!(
                        "residue pin detection, ciphertext only, 4000 chars: {acc}/131 pins ({:.0}%) -- signal, not a break",
                        100.0 * acc as f64 / 131.0
                    );
                }
                "depth" => {
                    let d = depth_demo(seed, len.max(1000));
                    println!("Depth (seeded): same indicator reused, identical displacement sequence.");
                    println!("plain1: {}", display(&d.plain1[..d.plain1.len().min(300)]));
                    println!("plain2: {}", display(&d.plain2[..d.plain2.len().min(300)]));
                    println!("C1: {}", raw_letters(&d.cipher1[..d.cipher1.len().min(300)]));
                    println!("C2: {}", raw_letters(&d.cipher2[..d.cipher2.len().min(300)]));
                    println!(
                        "identity (C1+P1)=(C2+P2) mod 26 on {:.1}% of chars; P2 = P1 + C1 - C2 exactly",
                        100.0 * d.identity_frac
                    );
                    for h in &d.hits {
                        println!(
                            "  crib {} @{} -> implied other fragment {} score {:.3} true={}",
                            h.0, h.1, h.2, h.3, h.4
                        );
                    }
                }
                "starts" => {
                    let restarts: usize = map
                        .get("restarts")
                        .and_then(|v| v.parse().ok())
                        .unwrap_or(60)
                        .clamp(1, 1000);
                    let start = Instant::now();
                    let d = starts_demo(seed, len, restarts);
                    println!(
                        "Ciphertext-only starts recovery (daily pins+lugs known, indicator hidden), {len} chars, {restarts} restarts ({:.2}s)",
                        start.elapsed().as_secs_f64()
                    );
                    println!(
                        "true starts {:?} found {:?} exact={} ({}/{} restarts exact) plaintext {:.1}% score {:.3}",
                        d.true_starts, d.found_starts, d.exact, d.exact_restarts, d.restarts,
                        d.match_pct, d.score
                    );
                    println!("  true:      {}", display(&d.plain[..d.plain.len().min(300)]));
                    println!("  decrypted: {}", display(&d.decrypted[..d.decrypted.len().min(300)]));
                }
                "attack" => {
                    let start = Instant::now();
                    let msg_len: usize = map
                        .get("msg-len")
                        .and_then(|v| v.parse().ok())
                        .unwrap_or(800)
                        .clamp(50, 20000);
                    let d = attack_demo(seed, len.max(500), msg_len);
                    println!("Known-plaintext attack (modern reconstruction, labelled): displacement sequence -> pins+lugs -> fresh message.");
                    println!(
                        "known plaintext {} chars: pins {}/{} lug categories {}/27 cost {} ({:.2}s)",
                        d.known_len,
                        d.pins_correct,
                        d.pins_total,
                        d.lug_match,
                        d.cost,
                        start.elapsed().as_secs_f64()
                    );
                    println!(
                        "fresh message, same daily key, new starts (searched): plaintext {:.1}%",
                        d.fresh_match_pct
                    );
                    println!("  true:      {}", display(&d.fresh_plain[..d.fresh_plain.len().min(300)]));
                    println!("  decrypted: {}", display(&d.fresh_decrypted[..d.fresh_decrypted.len().min(300)]));
                    println!(
                        "negative control, different daily key: plaintext match {:.1}%",
                        d.stale_match_pct
                    );
                    let trials: usize = map
                        .get("trials")
                        .and_then(|v| v.parse().ok())
                        .unwrap_or(0);
                    if trials > 0 {
                        for r in kp_trials(seed, &[300, 500, 1000, 2000], trials) {
                            println!(
                                "  trials len {}: exact {}/{} pins {}/{}",
                                r.len, r.exact, r.trials, r.pins_correct, r.pins_total
                            );
                        }
                    }
                }
                _ => {
                    let d = demo(seed, len);
                    println!(
                        "Hagelin C-38 / M-209 (seeded daily key, seed {seed}) period {} chars",
                        fmt_int(period() as u128)
                    );
                    println!(
                        "wheels: {}",
                        (0..6)
                            .map(|w| format!(
                                "{} pins ({} active)",
                                SIZES[w],
                                d.machine.pins[w].iter().filter(|&&p| p == 1).count()
                            ))
                            .collect::<Vec<_>>()
                            .join(", ")
                    );
                    println!("lugs (27 bars, slots 0=neutral 1-6=wheel): {}", lugs_string(&d.machine.lugs));
                    println!(
                        "indicator {} starts {:?}",
                        indicator_letters(&d.starts),
                        d.starts
                    );
                    println!("plain:  {}", display(&d.plain[..d.plain.len().min(300)]));
                    println!(
                        "cipher: {}",
                        group5(&raw_letters(&d.cipher[..d.cipher.len().min(300)]))
                    );
                    println!("run `enigma hagelin attack` for known-plaintext recovery, `enigma hagelin starts` for ciphertext-only starts recovery, `enigma hagelin stats` for displacement statistics, `enigma hagelin depth` for indicator-reuse depth.");
                }
            }
        }

        "g" => {
            use enigma::enigma_g as g;
            let sub = pos.first().map(|x| x.as_str()).unwrap_or("demo");
            let seed: u64 = map.get("seed").and_then(|v| v.parse().ok()).unwrap_or(1931);
            let len: usize = map
                .get("len")
                .and_then(|v| v.parse().ok())
                .unwrap_or(200)
                .clamp(40, 20000);
            let wiring: usize = match map.get("wiring").map(|v| v.as_str()) {
                Some("standard") | Some("0") => 0,
                _ => 1,
            };
            let order_str = |o: [usize; 3]| {
                o.iter().map(|&r| g::ROTOR_NAMES_G[r]).collect::<Vec<_>>().join(",")
            };
            match sub {
                "encipher" => {
                    let text = map
                        .get("text")
                        .cloned()
                        .or_else(|| pos.get(1).cloned())
                        .unwrap_or_else(|| "WETTERVORHERSAGE FUER DIE NACHT".to_string());
                    let d = g::encipher_text(seed, len, wiring, &text);
                    println!(
                        "Abwehr Enigma G ({}, seeded daily key seed {seed}) order {} rings {} Grundstellung {}",
                        g::WIRING_SET_NAMES[wiring], order_str(d.daily.order),
                        letters(&d.daily.rings), letters(&d.daily.pos)
                    );
                    println!("message key {} enciphered twice -> indicator {}", letters(&d.msgkey), letters(&d.indicator));
                    println!("plain:  {}", letters(&d.plain));
                    println!("cipher: {}", group5(&letters(&d.cipher)));
                    let body = g::GSettings { pos: d.msgkey, ..d.daily.clone() };
                    let (back, _) = g::encipher_g(&body, &d.cipher);
                    println!("deciphered (same settings): {} (exact: {})", letters(&back), back == d.plain);
                }
                "stats" => {
                    let d = g::demo(seed, 8, wiring);
                    let n = len.max(260_000);
                    let ss = g::stepping_stats(d.daily.order, d.msgkey, n);
                    let ks = g::keyspace();
                    println!("Enigma G stepping statistics, order {}, {n} keypresses", order_str(d.daily.order));
                    for (i, name) in ["UKW", "left", "middle", "right"].iter().enumerate() {
                        println!(
                            "  {name}: advances {:.2}% (notch theory {:.2}%)",
                            100.0 * ss.advance[i] as f64 / ss.n as f64,
                            100.0 * ss.theory[i]
                        );
                    }
                    println!("moved patterns (UKW,L,M,R bits): {:?}", ss.patterns);
                    println!("stepping cycle from start: {} keypresses (full 26^4 state space)", fmt_int(ss.cycle as u128));
                    println!(
                        "keyspace: {} orders x {} rings x {} positions = {} (no plugboard; Wehrmacht plugboard-10 alone = {}, total ~{})",
                        fmt_int(ks.orders), fmt_int(ks.rings), fmt_int(ks.positions),
                        fmt_int(ks.total), fmt_int(ks.wehrmacht_plug10), fmt_int(ks.wehrmacht_total)
                    );
                }
                "attack" => {
                    let start = Instant::now();
                    let d = g::demo(seed, len, wiring);
                    let known = if map.contains_key("known-order") { Some(d.daily.order) } else { None };
                    let atk = g::attack(&d.cipher, wiring, d.daily.rings, known, len.min(160));
                    let matches = atk.plain.iter().zip(d.plain.iter()).filter(|(a, b)| a == b).count();
                    println!(
                        "Ciphertext-only exhaustive {} search, rings known (daily key), {len} chars, {} candidates ({:.2}s)",
                        if known.is_some() { "start" } else { "order+start" },
                        fmt_int(atk.candidates as u128),
                        start.elapsed().as_secs_f64()
                    );
                    println!(
                        "found order {} pos {} (true {} {}), score {:.3}, plaintext {:.1}%",
                        order_str(atk.order), letters(&atk.pos),
                        order_str(d.daily.order), letters(&d.msgkey), atk.score,
                        100.0 * matches as f64 / len as f64
                    );
                    println!("  true:      {}", letters(&d.plain[..d.plain.len().min(300)]));
                    println!("  decrypted: {}", letters(&atk.plain[..atk.plain.len().min(300)]));
                    let (wscore, wmatch) = g::wrong_wiring_control(seed, len);
                    println!("negative control, wrong wiring set: best score {wscore:.3}, plaintext match {wmatch:.1}%");
                    let trials: usize = map.get("trials").and_then(|v| v.parse().ok()).unwrap_or(0);
                    if trials > 0 {
                        for r in g::attack_trials(seed, &[100, 200, 400], trials, wiring) {
                            println!("  trials len {}: exact order+start {}/{}", r.len, r.exact, r.trials);
                        }
                    }
                }
                "contrast" => {
                    let start = Instant::now();
                    let c = g::wehrmacht_contrast(&t, seed, len);
                    println!("No-plugboard contrast, {len} chars each ({:.2}s)", start.elapsed().as_secs_f64());
                    println!("  Enigma G exhaustive order+start (rings known): {:.1}% plaintext, score {:.3}, {} candidates",
                        c.g_match_pct, c.g_score, fmt_int(c.g_candidates as u128));
                    println!("  Wehrmacht pos-only exhaustive (plugboard unknown, not recovered): {:.1}%, score {:.3}",
                        c.w_posonly_match_pct, c.w_posonly_score);
                    println!("  Wehrmacht hill-climb plugboard, known order+rings, {len} chars: {:.1}%, score {:.3}",
                        c.w_hill_match_pct, c.w_hill_score);
                    println!("  Wehrmacht hill-climb at 600 chars: {:.1}%", c.w_hill600_match_pct);
                }
                _ => {
                    let d = g::demo(seed, len, wiring);
                    println!(
                        "Abwehr Enigma G31 ({}, seeded daily key seed {seed}) -- 11-15-17 machine, no plugboard",
                        g::WIRING_SET_NAMES[wiring]
                    );
                    println!(
                        "daily key: order {} rings {} Grundstellung {} (UKW,L,M,R)",
                        order_str(d.daily.order), letters(&d.daily.rings), letters(&d.daily.pos)
                    );
                    println!("message key {} enciphered twice -> indicator {}", letters(&d.msgkey), letters(&d.indicator));
                    println!("plain:  {}", letters(&d.plain[..d.plain.len().min(300)]));
                    println!("cipher: {}", group5(&letters(&d.cipher[..d.cipher.len().min(300)])));
                    println!("run `enigma g attack` for ciphertext-only exhaustive search, `enigma g stats` for stepping statistics, `enigma g contrast` for the Wehrmacht comparison.");
                }
            }
        }
        "k" => {
            use enigma::enigma_k as k;
            let sub = pos.first().map(|x| x.as_str()).unwrap_or("demo");
            let seed: u64 = map.get("seed").and_then(|v| v.parse().ok()).unwrap_or(1939);
            let len: usize = map
                .get("len")
                .and_then(|v| v.parse().ok())
                .unwrap_or(200)
                .clamp(40, 20000);
            let variant: usize = match map.get("variant").map(|v| v.as_str()) {
                Some("commercial") | Some("k") | Some("0") => 0,
                _ => 1,
            };
            let stepping: usize = match map.get("stepping").map(|v| v.as_str()) {
                Some("army") | Some("swiss-army") | Some("1") => k::STEP_SWISS_ARMY,
                _ => k::STEP_STANDARD,
            };
            let order_str = |o: [usize; 3]| {
                o.iter().map(|&r| k::ROTOR_NAMES_K[r]).collect::<Vec<_>>().join(",")
            };
            match sub {
                "encipher" => {
                    let text = map
                        .get("text")
                        .cloned()
                        .or_else(|| pos.get(1).cloned())
                        .unwrap_or_else(|| "WETTERVORHERSAGE FUER DIE NACHT".to_string());
                    let d = k::encipher_text(seed, len, variant, stepping, &text);
                    println!(
                        "{} ({}, seeded daily key seed {seed}) order {} rings {} UKW window {} ring {} (offset {}) Grundstellung {}",
                        k::VARIANT_NAMES[variant], k::STEPPING_NAMES[stepping],
                        order_str(d.daily.order), letters(&d.daily.rings),
                        (b'A' + d.daily.pos[0]) as char, (b'A' + d.daily.ukw_ring) as char,
                        (b'A' + d.daily.ukw_offset()) as char, letters(&d.daily.pos[1..])
                    );
                    println!("message key {} enciphered twice -> indicator {}", letters(&d.msgkey), letters(&d.indicator));
                    println!("plain:  {}", letters(&d.plain));
                    println!("cipher: {}", group5(&letters(&d.cipher)));
                    let body = k::KSettings {
                        pos: [d.daily.pos[0], d.msgkey[0], d.msgkey[1], d.msgkey[2]],
                        ..d.daily.clone()
                    };
                    let (back, _) = k::encipher_k(&body, &d.cipher);
                    println!("deciphered (same settings): {} (exact: {})", letters(&back), back == d.plain);
                }
                "stats" => {
                    let d = k::demo(seed, 8, variant, stepping);
                    println!("Enigma family keyspace comparison (all factors from core)");
                    for r in k::keyspace_rows() {
                        println!(
                            "  {:26} orders {:>10} rings {:>18} positions {:>12} reflector {:>4} plugboard {:>18} total {:>24} log10 {:.2}",
                            r.name, fmt_int(r.orders), fmt_int(r.rings), fmt_int(r.positions),
                            fmt_int(r.reflector), fmt_int(r.plugboard), fmt_int(r.total), r.log10
                        );
                        println!("  {:26} {}", "", r.note);
                    }
                    println!(
                        "K effective trajectories after exact equivalences: {} (6 x 26^6); nominal 6 x 26^8",
                        fmt_int(k::effective_trajectories())
                    );
                    println!(
                        "stepping periods (order {}): standard {} (UKW fixed), Swiss Army modelled {} (right fixed); turnovers Y/E/N",
                        order_str(d.daily.order),
                        fmt_int(k::period(d.daily.order, k::STEP_STANDARD, [0, 0, 0, 0]) as u128),
                        fmt_int(k::period(d.daily.order, k::STEP_SWISS_ARMY, [0, 0, 0, 0]) as u128)
                    );
                }
                "attack" => {
                    let start = Instant::now();
                    // Attack scope: standard stepping, rings known.
                    let d = k::demo(seed, len, variant, k::STEP_STANDARD);
                    let known_order = if map.contains_key("known-order") { Some(d.daily.order) } else { None };
                    let known_ukw = if map.contains_key("known-ukw") { Some(d.daily.ukw_offset()) } else { None };
                    let atk = k::attack(&d.cipher, variant, d.daily.rings, known_order, known_ukw, len.min(120));
                    let elapsed = start.elapsed().as_secs_f64();
                    let matches = atk.plain.iter().zip(d.plain.iter()).filter(|(a, b)| a == b).count();
                    println!(
                        "Ciphertext-only exhaustive search ({}; order {}, UKW {}, rings known, standard stepping), {len} chars, {} candidates ({:.2}s, {:.0} candidates/s)",
                        k::VARIANT_NAMES[variant],
                        if known_order.is_some() { "known" } else { "unknown" },
                        if known_ukw.is_some() { "known" } else { "unknown" },
                        fmt_int(atk.candidates as u128), elapsed,
                        atk.candidates as f64 / elapsed.max(1e-9)
                    );
                    println!(
                        "found order {} UKW offset {} pos {} (true {} {} {}), score {:.3}, plaintext {:.1}%",
                        order_str(atk.order), (b'A' + atk.ukw_offset) as char, letters(&atk.pos),
                        order_str(d.daily.order), (b'A' + d.daily.ukw_offset()) as char,
                        letters(&d.msgkey), atk.score, 100.0 * matches as f64 / len as f64
                    );
                    println!("  true:      {}", letters(&d.plain[..d.plain.len().min(300)]));
                    println!("  decrypted: {}", letters(&atk.plain[..atk.plain.len().min(300)]));
                    if known_ukw.is_none() {
                        let start2 = Instant::now();
                        let known = k::attack(&d.cipher, variant, d.daily.rings, known_order, Some(d.daily.ukw_offset()), len.min(120));
                        println!(
                            "reflector cost: known UKW {} candidates ({:.2}s) vs unknown {} -- ratio exactly {}",
                            fmt_int(known.candidates as u128), start2.elapsed().as_secs_f64(),
                            fmt_int(atk.candidates as u128), atk.candidates / known.candidates.max(1)
                        );
                    }
                    let (wscore, wmatch) = k::wrong_variant_control(seed, len, variant);
                    println!("negative control, wrong variant wiring: best score {wscore:.3}, plaintext match {wmatch:.1}%");
                    let trials: usize = map.get("trials").and_then(|v| v.parse().ok()).unwrap_or(0);
                    if trials > 0 {
                        for r in k::attack_trials(seed, &[100, 200, 400], trials) {
                            println!("  trials len {}: exact order+UKW+start {}/{} (variants alternate)", r.len, r.exact, r.trials);
                        }
                    }
                }
                "contrast" => {
                    let start = Instant::now();
                    let c = k::wehrmacht_contrast(&t, seed, len, variant);
                    println!("No-plugboard contrast, {len} chars each ({:.2}s)", start.elapsed().as_secs_f64());
                    println!("  {} exhaustive order+UKW+start (rings known): {:.1}% plaintext, score {:.3}, {} candidates",
                        k::VARIANT_NAMES[variant], c.k_match_pct, c.k_score, fmt_int(c.k_candidates as u128));
                    println!("  same with UKW known: {:.1}%, {} candidates (x26 fewer)",
                        c.k_known_ukw_match_pct, fmt_int(c.k_known_ukw_candidates as u128));
                    println!("  Wehrmacht pos-only exhaustive (plugboard unknown, not recovered): {:.1}%, score {:.3}",
                        c.w_posonly_match_pct, c.w_posonly_score);
                    println!("  Wehrmacht hill-climb plugboard, known order+rings, {len} chars: {:.1}%, score {:.3}",
                        c.w_hill_match_pct, c.w_hill_score);
                    println!("  Wehrmacht hill-climb at 600 chars: {:.1}%", c.w_hill600_match_pct);
                    println!("  (Wehrmacht rows use the same seeded setup as `enigma g contrast` at equal seed/length.)");
                }
                _ => {
                    let d = k::demo(seed, len, variant, stepping);
                    println!(
                        "{} ({}, seeded daily key seed {seed}) -- settable UKW, no plugboard",
                        k::VARIANT_NAMES[variant], k::STEPPING_NAMES[stepping]
                    );
                    println!(
                        "daily key: order {} rings {} UKW window {} ring {} (offset {}) Grundstellung {}",
                        order_str(d.daily.order), letters(&d.daily.rings),
                        (b'A' + d.daily.pos[0]) as char, (b'A' + d.daily.ukw_ring) as char,
                        (b'A' + d.daily.ukw_offset()) as char, letters(&d.daily.pos[1..])
                    );
                    println!("message key {} enciphered twice -> indicator {}", letters(&d.msgkey), letters(&d.indicator));
                    println!("plain:  {}", letters(&d.plain[..d.plain.len().min(300)]));
                    println!("cipher: {}", group5(&letters(&d.cipher[..d.cipher.len().min(300)])));
                    println!("run `enigma k attack` for ciphertext-only exhaustive search, `enigma k stats` for the family keyspace table, `enigma k contrast` for the Wehrmacht comparison.");
                }
            }
        }
        "typex" => {
            use enigma::typex as tx;
            let sub = pos.first().map(|x| x.as_str()).unwrap_or("demo");
            let seed: u64 = map.get("seed").and_then(|v| v.parse().ok()).unwrap_or(1943);
            let len: usize = map.get("len").and_then(|v| v.parse().ok()).unwrap_or(600).clamp(40, 20000);
            let notches: usize = map.get("notches").and_then(|v| v.parse().ok()).unwrap_or(7);
            let key_line = |d: &tx::TypexDemo| {
                format!(
                    "slugs L..R {} ({}), rings {}, windows {}, {} notches/casing (seeded wiring/notch positions; official wiring classified)",
                    d.key.order.iter().map(|r| (r + 1).to_string()).collect::<Vec<_>>().join(","),
                    d.key.flipped.iter().map(|&f| if f { 'R' } else { 'N' }).collect::<String>(),
                    letters(&d.key.rings),
                    letters(&d.key.pos),
                    d.key.notch_count
                )
            };
            match sub {
                "encipher" => {
                    let text = map.get("text").cloned()
                        .or_else(|| pos.get(1).cloned())
                        .unwrap_or_else(|| "THE WEATHER REPORT FOR TONIGHT".to_string());
                    let d = tx::encipher_text(seed, notches, &text);
                    println!("Typex (Mk 22 class, seeded daily key seed {seed}) {}", key_line(&d));
                    println!("plain:  {}", letters(&d.plain));
                    println!("cipher: {}", group5(&letters(&d.cipher)));
                    let (back, _) = tx::encipher(&d.wiring, &d.key, &d.cipher);
                    println!("deciphered (same settings): {} (exact: {})", letters(&back), back == d.plain);
                }
                "stats" => {
                    println!("Typex keyspace (all factors from core)");
                    for r in tx::keyspace_rows() {
                        println!("  {:34} {:>24} log10 {:.2}  {}", r.name, fmt_int(r.total), r.log10, r.note);
                    }
                    println!("stepping advance frequencies (exact cycle, seed {seed} nested notch sets)");
                    for nc in tx::NOTCH_COUNTS {
                        let st = tx::stepping_stats(&tx::demo(seed, 8, nc).key, 100_000);
                        println!(
                            "  {} notches: period {}, left {:.3}, middle {:.3}, right {:.3} (measured/100k: {:.3}/{:.3}/{:.3})",
                            nc, fmt_int(st.period as u128),
                            st.cycle_freq[0], st.cycle_freq[1], st.cycle_freq[2],
                            st.counts[0] as f64 / st.n as f64,
                            st.counts[1] as f64 / st.n as f64,
                            st.counts[2] as f64 / st.n as f64
                        );
                    }
                    let (cw, ck) = tx::enigma_compat();
                    println!(
                        "Enigma-compat configuration (Bletchley-style, in principle): AAAAA -> {}",
                        letters(&tx::encipher(&cw, &ck, &[0, 0, 0, 0, 0]).0)
                    );
                }
                "attack" => {
                    let start = Instant::now();
                    let d = tx::demo(seed, len, notches);
                    println!(
                        "Typex attack scope: wiring/order/orientation/rings/notches known, five positions unknown; {len} chars, {} notches",
                        d.key.notch_count
                    );
                    let a_static = tx::attack_static(&d.wiring, &d.key, &d.cipher);
                    println!(
                        "  stationary pair unknown (stepping start known), exhaustive {} candidates: exact {}, plaintext {:.1}%",
                        a_static.candidates, a_static.pos == d.key.pos,
                        tx::match_pct(&a_static.plain, &d.plain)
                    );
                    let a_step = tx::attack_stepping(&d.wiring, &d.key, &d.cipher);
                    println!(
                        "  stepping start unknown (stationary pair known), exhaustive {} candidates: exact {}, equivalent start {}, plaintext {:.1}%",
                        a_step.candidates, a_step.pos == d.key.pos,
                        tx::equivalent_start(&d.key, a_step.pos, d.key.pos),
                        tx::match_pct(&a_step.plain, &d.plain)
                    );
                    let restarts: usize = map.get("restarts").and_then(|v| v.parse().ok()).unwrap_or(6);
                    let iters: usize = map.get("iters").and_then(|v| v.parse().ok()).unwrap_or(12_000);
                    let a_anneal = tx::attack_anneal(&d.wiring, &d.key, &d.cipher, seed, restarts, iters);
                    println!(
                        "  all five positions unknown, annealing {restarts} restarts x {iters} iters ({} evals, space {}): exact {}, plaintext {:.1}%, score {:.3} -- measured limit, no partial credit",
                        fmt_int(a_anneal.evals as u128),
                        fmt_int(a_anneal.candidates as u128),
                        a_anneal.pos == d.key.pos,
                        tx::match_pct(&a_anneal.plain, &d.plain),
                        a_anneal.score
                    );
                    println!("  true windows {}, anneal found {}", letters(&d.key.pos), letters(&a_anneal.pos));
                    let trials: usize = map.get("trials").and_then(|v| v.parse().ok()).unwrap_or(0);
                    if trials > 0 {
                        for r in tx::attack_trials(seed, &[200, 600, 2000], trials, 4, 8_000) {
                            println!(
                                "  trials len {}: anneal exact {}/{}, mean plaintext {:.1}%",
                                r.len, r.exact, r.trials, r.mean_match_pct
                            );
                        }
                    }
                    println!("({:.2}s)", start.elapsed().as_secs_f64());
                }
                _ => {
                    let d = tx::demo(seed, len, notches);
                    println!("Typex (Mk 22 class, seeded daily key seed {seed}) -- five rotors, two stationary, multiple notches");
                    println!("daily key: {}", key_line(&d));
                    println!("plain:  {}", letters(&d.plain[..d.plain.len().min(300)]));
                    println!("cipher: {}", group5(&letters(&d.cipher[..d.cipher.len().min(300)])));
                    println!("run `enigma typex attack` for component exhaustive + annealing limit, `enigma typex stats` for keyspace/stepping.");
                }
            }
        }
        "sigaba" => {
            use enigma::sigaba as sg;
            let sub = pos.first().map(|x| x.as_str()).unwrap_or("demo");
            let seed: u64 = map.get("seed").and_then(|v| v.parse().ok()).unwrap_or(1942);
            let len: usize = map.get("len").and_then(|v| v.parse().ok()).unwrap_or(600).clamp(40, 20000);
            let bank = |order: [usize; 5], flip: [bool; 5]| {
                order.iter().zip(flip.iter())
                    .map(|(r, f)| format!("{}{}", r + 1, if *f { "R" } else { "N" }))
                    .collect::<Vec<_>>().join(",")
            };
            let key_line = |d: &sg::SigabaDemo| {
                format!(
                    "cipher bank {}, control bank {}, index order {} positions {} (index wiring published; 26-contact wirings seeded)",
                    bank(d.key.cipher_order, d.key.cipher_flip),
                    bank(d.key.control_order, d.key.control_flip),
                    d.key.index_order.iter().map(|r| ((r + 1) * 10).to_string()).collect::<Vec<_>>().join(","),
                    d.key.index_pos.iter().map(|p| p.to_string()).collect::<Vec<_>>().join(",")
                )
            };
            match sub {
                "encipher" => {
                    let text = map.get("text").cloned()
                        .or_else(|| pos.get(1).cloned())
                        .unwrap_or_else(|| "THE WEATHER REPORT FOR TONIGHT".to_string());
                    let d = sg::encipher_text(seed, &text);
                    println!("SIGABA / ECM Mark II (seeded daily key seed {seed}) {}", key_line(&d));
                    println!(
                        "indicator {} (in the clear) -> cipher start {} control start {}",
                        letters(&d.indicator), letters(&d.start.cipher_pos), letters(&d.start.control_pos)
                    );
                    println!("plain:  {}", letters(&d.plain));
                    println!("cipher: {}", group5(&letters(&d.cipher)));
                    let (back, _) = sg::run(&d.wiring, &d.key, d.start, &d.cipher, true);
                    println!("deciphered (decipher switch): {} (exact: {})", letters(&back), back == d.plain);
                }
                "stats" => {
                    let d = sg::demo(seed, 8);
                    println!("SIGABA keyspace (all factors from core)");
                    for r in sg::keyspace_rows() {
                        println!("  {:38} {:>28} log10 {:.2}  {}", r.name, fmt_int(r.total), r.log10, r.note);
                    }
                    let theory = sg::stepping_theory(&d.key);
                    let measured = sg::measured_stats(&d.wiring, &d.key, d.start, 175_760);
                    println!("stepping distribution P(k cipher rotors step), exact enumeration vs measured 175,760 letters");
                    for k in 1..5 {
                        println!("  k={k}: theory {:.4} measured {:.4}", theory.dist[k], measured.dist[k]);
                    }
                    println!(
                        "mean stepping {:.3}/letter; per-slot advance theory {} measured {}",
                        theory.mean_stepping,
                        theory.per_slot.iter().map(|v| format!("{v:.3}")).collect::<Vec<_>>().join("/"),
                        measured.per_slot_freq.iter().map(|v| format!("{v:.3}")).collect::<Vec<_>>().join("/")
                    );
                    println!(
                        "self-encipherment rate {:.4} (1/26 = {:.4}); steps per control period {}; full state period {}",
                        measured.self_rate, 1.0 / 26.0,
                        measured.steps_per_control_period.iter().map(|s| s.to_string()).collect::<Vec<_>>().join("/"),
                        fmt_int(measured.full_period as u128)
                    );
                }
                "attack" => {
                    let start = Instant::now();
                    let d = sg::demo(seed, len);
                    println!(
                        "SIGABA attack scope: wiring/order/orientation/index known; indicator {} known; {len} chars",
                        letters(&d.indicator)
                    );
                    let masks = sg::mask_sequence(&d.wiring, &d.key, d.start.control_pos, d.cipher.len());
                    for cl in [5usize, 6, 8, 10] {
                        if cl > len { continue; }
                        let res = sg::crib_search(&d.wiring, &d.key, &d.cipher, &d.plain[..cl], 0, &masks, None);
                        println!(
                            "  crib search, stepping known, {cl}-char crib: {} stops of {} candidates (truth in stops: {})",
                            res.stops.len(), fmt_int(res.candidates as u128),
                            res.stops.contains(&d.start.cipher_pos)
                        );
                    }
                    let mut wrong_control = d.start.control_pos;
                    wrong_control[2] = (wrong_control[2] + 1) % 26;
                    let wrong_masks = sg::mask_sequence(&d.wiring, &d.key, wrong_control, d.cipher.len());
                    let wrong = sg::crib_search(&d.wiring, &d.key, &d.cipher, &d.plain[..10.min(len)], 0, &wrong_masks, None);
                    println!(
                        "  same 10-char crib, stepping sequence wrong (control start off by one): {} stops -- menu has nothing fixed to contradict (30^16 mask sequences for a 16-char crib, log10 {:.2})",
                        wrong.stops.len(), sg::mask_sequences_log10(16)
                    );
                    let restarts: usize = map.get("restarts").and_then(|v| v.parse().ok()).unwrap_or(4);
                    let iters: usize = map.get("iters").and_then(|v| v.parse().ok()).unwrap_or(6_000);
                    let a_known = sg::attack_anneal(&d.wiring, &d.key, d.start, &d.cipher, false, seed, restarts, iters);
                    println!(
                        "  ciphertext-only annealing, cipher starts only (control known), {restarts} restarts x {iters} iters ({} evals): plaintext {:.1}% -- measured limit",
                        fmt_int(a_known.evals as u128), sg::match_pct(&a_known.plain, &d.plain)
                    );
                    let a_unknown = sg::attack_anneal(&d.wiring, &d.key, d.start, &d.cipher, true, seed, restarts, iters / 2 + 1);
                    println!(
                        "  ciphertext-only annealing, cipher+control starts ({} evals): plaintext {:.1}% -- measured limit",
                        fmt_int(a_unknown.evals as u128), sg::match_pct(&a_unknown.plain, &d.plain)
                    );
                    println!("({:.2}s)", start.elapsed().as_secs_f64());
                }
                _ => {
                    let d = sg::demo(seed, len);
                    println!("SIGABA / ECM Mark II (seeded daily key seed {seed}) -- 15 rotors, irregular stepping, no reflector");
                    println!("daily key: {}", key_line(&d));
                    println!(
                        "indicator {} -> cipher start {} control start {} (cipher start enciphered by setup stepping)",
                        letters(&d.indicator), letters(&d.start.cipher_pos), letters(&d.start.control_pos)
                    );
                    println!("plain:  {}", letters(&d.plain[..d.plain.len().min(300)]));
                    println!("cipher: {}", group5(&letters(&d.cipher[..d.cipher.len().min(300)])));
                    println!("run `enigma sigaba attack` for crib search + annealing limits, `enigma sigaba stats` for stepping distribution/keyspace.");
                }
            }
        }
        "ccm" => {
            use enigma::ccm as cc;
            let sub = pos.first().map(|x| x.as_str()).unwrap_or("demo");
            let seed: u64 = map.get("seed").and_then(|v| v.parse().ok()).unwrap_or(1943);
            let len: usize = map.get("len").and_then(|v| v.parse().ok()).unwrap_or(600).clamp(40, 40000);
            let hermes = map.contains_key("hermes");
            let key_line = |d: &cc::CcmDemo| {
                format!(
                    "wheels {} start {} period {} ({} stepping; wiring/cams seeded)",
                    d.key.order.iter().zip(d.key.flipped.iter())
                        .map(|(r, f)| format!("{}{}", r + 1, if *f { "R" } else { "N" }))
                        .collect::<Vec<_>>().join(","),
                    letters(&d.key.start),
                    fmt_int(d.period as u128),
                    if d.key.hermes { "HERMES crossed" } else { "standard CCM" }
                )
            };
            match sub {
                "encipher" => {
                    let text = map.get("text").cloned()
                        .or_else(|| pos.get(1).cloned())
                        .unwrap_or_else(|| "COMBINED OPERATIONS BEGIN AT DAWN".to_string());
                    let d = cc::encipher_text(seed, hermes, &text);
                    println!("CCM Combined Cipher Machine (seeded key seed {seed}) {}", key_line(&d));
                    println!("plain:  {}", letters(&d.plain));
                    println!("cipher (Typex host, Mark III):   {}", group5(&letters(&d.cipher)));
                    let back = cc::run_host(cc::Host::Sigaba, &d.wiring, &d.key, &d.cipher, true).0;
                    println!("deciphered (SIGABA host, Mark I): {} (exact: {})", letters(&back), back == d.plain);
                }
                "stats" => {
                    let d = cc::demo(seed, 8, hermes);
                    println!("CCM keyspace (all factors from core; parents for the interop cost)");
                    for r in cc::keyspace_rows() {
                        println!("  {:32} {:>28} log10 {:.2}  {}", r.name, fmt_int(r.total), r.log10, r.note);
                    }
                    let st = cc::stepping_stats(&d.wiring, &d.key, 200_000);
                    println!("stepping advance frequency per wheel (200,000 letters; centre always steps)");
                    for s in 0..5 {
                        println!("  wheel {}: measured {:.4} cam-density theory {:.4}", s + 1, st.freq[s], st.theory[s]);
                    }
                    println!(
                        "mean {:.2} wheels step per letter (SIGABA 2.77); all-five lobster rate {:.4}; this key period {}",
                        st.mean_stepping, st.lobster_rate, fmt_int(st.period as u128)
                    );
                    for h in [false, true] {
                        let survey = cc::period_survey(seed, 200, h);
                        println!(
                            "period survey, {} stepping, 200 seeded keys: 338 x{}, 4394 x{}, other {}; structural formula agrees {}/200; same period with drives crossed {}/200",
                            if h { "HERMES crossed" } else { "standard CCM" },
                            survey.short_338, survey.intended_4394, survey.other,
                            survey.formula_agrees, survey.same_when_crossed
                        );
                    }
                }
                "attack" => {
                    let start = Instant::now();
                    let d = cc::demo(seed, len, hermes);
                    println!(
                        "CCM attack scope: wiring/wheel order known; {len} chars; true start {}; period {}",
                        letters(&d.key.start), fmt_int(d.period as u128)
                    );
                    for cl in [5usize, 6, 8, 10] {
                        if cl > len { continue; }
                        let res = cc::crib_search(&d.wiring, &d.key, &d.cipher, &d.plain[..cl], None);
                        println!(
                            "  crib search over all starts, NO stepping sequence known, {cl}-char crib: {} stops of {} candidates (truth in stops: {})",
                            res.stops.len(), fmt_int(res.candidates as u128),
                            res.stops.contains(&d.key.start)
                        );
                    }
                    let mut wk = d.key.clone();
                    wk.order.swap(0, 1);
                    let wrong = cc::crib_search(&d.wiring, &wk, &d.cipher, &d.plain[..10.min(len)], None);
                    println!("  same 10-char crib, wrong wheel order: {} stops", wrong.stops.len());
                    let restarts: usize = map.get("restarts").and_then(|v| v.parse().ok()).unwrap_or(6);
                    let iters: usize = map.get("iters").and_then(|v| v.parse().ok()).unwrap_or(12_000);
                    let atk = cc::attack_anneal(&d.wiring, &d.key, &d.cipher, seed, restarts, iters);
                    println!(
                        "  ciphertext-only annealing over starts ({restarts} restarts x {iters} iters, {} evals): plaintext {:.1}% -- measured limit (SIGABA 3.3/5.7% at 600 chars)",
                        fmt_int(atk.evals as u128), cc::match_pct(&atk.plain, &d.plain)
                    );
                    let depth_len = 13_520usize;
                    let (short, tried) = cc::demo_short_period(seed, depth_len, hermes);
                    let dep = cc::depth_attack(&short.cipher, 338);
                    // Intended-period control: a plain demo key can itself
                    // have period 338 (seed 1944 does) and leak the same way.
                    let (dn, _) = cc::demo_with_period(seed.wrapping_add(1), depth_len, hermes, cc::PERIOD_INTENDED);
                    let depn = cc::depth_attack(&dn.cipher, 338);
                    println!(
                        "  short-period depth: 338 key found after {tried} candidate keys; {depth_len} chars, column IoC {:.3}, frequency+bigram recovery {:.1}% plaintext (no key knowledge beyond period)",
                        dep.column_ioc, cc::match_pct(&dep.plain, &short.plain)
                    );
                    println!(
                        "  control, period-{} key at 338 columns: IoC {:.3}, recovery {:.1}%",
                        fmt_int(dn.period as u128), depn.column_ioc, cc::match_pct(&depn.plain, &dn.plain)
                    );
                    println!("({:.2}s)", start.elapsed().as_secs_f64());
                }
                _ => {
                    let d = cc::demo(seed, len, hermes);
                    println!("CCM Combined Cipher Machine (seeded key seed {seed}) -- one basket, two hosts");
                    println!("key: {}", key_line(&d));
                    println!(
                        "indicator {} (message alignment enciphered at daily alignment {}; simplified labelled procedure)",
                        letters(&d.indicator), letters(&d.daily_alignment)
                    );
                    println!("plain:  {}", letters(&d.plain[..d.plain.len().min(300)]));
                    println!("cipher (SIGABA host Mark I):  {}", group5(&letters(&d.cipher[..d.cipher.len().min(300)])));
                    let cipher_t = cc::run_host(cc::Host::Typex, &d.wiring, &d.key, &d.plain, false).0;
                    let back_s = cc::run_host(cc::Host::Sigaba, &d.wiring, &d.key, &cipher_t, true).0;
                    println!(
                        "interop: Typex-host cipher identical: {}; SIGABA-host decipher exact: {}",
                        cipher_t == d.cipher, back_s == d.plain
                    );
                    println!("run `enigma ccm attack` for crib/annealing/depth, `enigma ccm stats` for stepping/period survey/keyspace.");
                }
            }
        }
        "nema" => {
            use enigma::postwar as pw;
            let sub = pos.first().map(|x| x.as_str()).unwrap_or("demo");
            let seed: u64 = map.get("seed").and_then(|v| v.parse().ok()).unwrap_or(1947);
            let len: usize = map.get("len").and_then(|v| v.parse().ok()).unwrap_or(600).clamp(40, 40000);
            let variant = if map.get("variant").map(|s| s.as_str()) == Some("training") {
                pw::NemaVariant::Training
            } else {
                pw::NemaVariant::War
            };
            let key_line = |d: &pw::NemaDemo| {
                format!(
                    "internal {} windows {} period {} ({}; published wiring/notch rings)",
                    (0..4)
                        .map(|i| format!("{}-{}", d.key.rings[i], (b'A' + d.key.contact[i] as u8) as char))
                        .collect::<Vec<_>>().join("/"),
                    pw::nema_windows(&d.key.pos),
                    fmt_int(d.period as u128),
                    d.key.variant.label()
                )
            };
            match sub {
                "encipher" => {
                    let text = map.get("text").cloned()
                        .or_else(|| pos.get(1).cloned())
                        .unwrap_or_else(|| "DER BEFEHL IST AUSGEFUEHRT".to_string());
                    let d = pw::nema_encipher_text(seed, variant, &text);
                    println!("NEMA (seeded key seed {seed}) {}", key_line(&d));
                    println!("plain:  {}", letters(&d.plain));
                    println!("cipher: {}", group5(&letters(&d.cipher)));
                    let back = pw::nema_run(&d.key, d.key.pos, &d.cipher).0;
                    println!("deciphered (same settings, reciprocal): {} (exact: {})", letters(&back), back == d.plain);
                }
                "stats" => {
                    let d = pw::nema_demo(seed, 8, variant);
                    println!("NEMA keyspace (published wiring; conventions stated)");
                    for r in pw::nema_keyspace_rows() {
                        println!("  {:32} {:>28} log10 {:.2}  {}", r.name, fmt_int(r.total), r.log10, r.note);
                    }
                    let st = pw::nema_stepping_stats(&d.key, 200_000);
                    println!("stepping advance frequency by machine position 1..10 from right (200,000 letters)");
                    for i in 0..10 {
                        println!(
                            "  position {:2}: measured {:.4} theory {}",
                            i + 1, st.freq[i],
                            if st.theory[i].is_nan() { "slow group".to_string() } else { format!("{:.4}", st.theory[i]) }
                        );
                    }
                    println!(
                        "mean {:.2} wired wheels step per letter; P(0 wired step) {:.3}; this key period {}",
                        st.mean_wired_stepping, st.dist[0], fmt_int(st.period as u128)
                    );
                    let survey = pw::nema_period_survey(seed, 60, variant);
                    println!(
                        "period survey, 60 seeded keys: full 17,576 x{}, other {}, min {}",
                        survey.full_17576, survey.other, fmt_int(survey.min_period as u128)
                    );
                }
                "attack" => {
                    let start = Instant::now();
                    let d = pw::nema_demo(seed, len, variant);
                    println!(
                        "NEMA attack scope: internal key known; {len} chars; true windows {}; period {}",
                        pw::nema_windows(&d.key.pos), fmt_int(d.period as u128)
                    );
                    for cl in [6usize, 8, 10] {
                        if cl > len { continue; }
                        let res = pw::nema_crib_search(&d.key, &d.cipher, &d.plain[..cl], None);
                        println!(
                            "  crib search over contact+UKW starts (drive starts known), {cl}-char crib: {} stops of {} candidates (truth in stops: {})",
                            res.stops.len(), fmt_int(res.candidates as u128),
                            res.stops.contains(&d.key.pos)
                        );
                    }
                    let mut wk = d.key.clone();
                    wk.contact.swap(0, 1);
                    let wrong = pw::nema_crib_search(&wk, &d.cipher, &d.plain[..10.min(len)], None);
                    println!("  same 10-char crib, wrong contact order: {} stops", wrong.stops.len());
                    let restarts: usize = map.get("restarts").and_then(|v| v.parse().ok()).unwrap_or(4);
                    let iters: usize = map.get("iters").and_then(|v| v.parse().ok()).unwrap_or(4_000);
                    let atk = pw::nema_attack_anneal(&d.key, &d.cipher, seed, restarts, iters);
                    println!(
                        "  ciphertext-only annealing over ten external positions ({restarts} restarts x {iters} iters, {} evals): plaintext {:.1}% -- measured limit",
                        fmt_int(atk.evals as u128), pw::match_pct(&atk.plain, &d.plain)
                    );
                    println!("({:.2}s)", start.elapsed().as_secs_f64());
                }
                _ => {
                    let d = pw::nema_demo(seed, len, variant);
                    println!("NEMA -- Swiss NEue MAschine (seeded key seed {seed}), Enigma K successor");
                    println!("key: {}", key_line(&d));
                    println!("plain:  {}", letters(&d.plain[..d.plain.len().min(300)]));
                    println!("cipher: {}", group5(&letters(&d.cipher[..d.cipher.len().min(300)])));
                    let back = pw::nema_run(&d.key, d.key.pos, &d.cipher).0;
                    let self_count = d.cipher.iter().zip(d.plain.iter()).filter(|(a, b)| a == b).count();
                    println!(
                        "reciprocal decipher exact: {}; self-enciphered {self_count}/{} (reflector tell)",
                        back == d.plain, d.plain.len()
                    );
                    println!("run `enigma nema attack` for crib/annealing, `enigma nema stats` for stepping/period/keyspace.");
                }
            }
        }
        "kl7" => {
            use enigma::postwar as pw;
            let sub = pos.first().map(|x| x.as_str()).unwrap_or("demo");
            let seed: u64 = map.get("seed").and_then(|v| v.parse().ok()).unwrap_or(1952);
            let len: usize = map.get("len").and_then(|v| v.parse().ok()).unwrap_or(600).clamp(40, 40000);
            let key_line = |d: &pw::Kl7Demo| {
                format!(
                    "rotors {} windows {} mean re-entry passes {:.2} (max {}); wiring/cams seeded, stepping modelled",
                    d.key.order.iter().map(|r| (r + 1).to_string()).collect::<Vec<_>>().join(","),
                    pw::kl7_windows(&d.key.start),
                    d.mean_passes, d.max_passes
                )
            };
            match sub {
                "encipher" => {
                    let text = map.get("text").cloned()
                        .or_else(|| pos.get(1).cloned())
                        .unwrap_or_else(|| "COMBINED OPERATIONS BEGIN AT DAWN".to_string());
                    let d = pw::kl7_encipher_text(seed, &text);
                    println!("KL-7 ADONIS (seeded key seed {seed}) {}", key_line(&d));
                    println!("plain:  {}", letters(&d.plain));
                    println!("cipher: {}", group5(&letters(&d.cipher)));
                    let back = pw::kl7_run(&d.wiring, &d.key, d.key.start, &d.cipher, true).0;
                    println!("deciphered (decipher switch): {} (exact: {})", letters(&back), back == d.plain);
                }
                "stats" => {
                    let d = pw::kl7_demo(seed, 8);
                    println!("KL-7 keyspace + lineage (conventions stated; ancestors for the cost)");
                    for r in pw::lineage_rows() {
                        println!("  {:32} {:>28} log10 {:.2}  {}", r.name, fmt_int(r.total), r.log10, r.note);
                    }
                    let st = pw::kl7_stepping_stats(&d.wiring, &d.key, 100_000);
                    println!("stepping advance frequency by slot 1..8 left-to-right (100,000 letters; slot 4 static)");
                    for s in 0..8 {
                        println!("  slot {}: measured {:.4} cam-density theory {:.4}", s + 1, st.freq[s], st.theory[s]);
                    }
                    println!(
                        "mean {:.2} rotors step per letter; mean re-entry passes {:.2}; P(1 pass) {:.3}",
                        st.mean_stepping, st.mean_passes, st.pass_dist[1]
                    );
                    let survey = pw::kl7_period_survey(seed, 16, 500_000);
                    println!(
                        "period survey, 16 seeded keys, cap 500,000: repeated {}, min period {} (CCM collapsed to 338 on ~23%)",
                        survey.repeated,
                        survey.min_period.map(|p| fmt_int(p as u128)).unwrap_or_else(|| ">500,000".into())
                    );
                }
                "attack" => {
                    let start = Instant::now();
                    let d = pw::kl7_demo(seed, len);
                    println!(
                        "KL-7 attack scope: daily key known; {len} chars; true windows {}",
                        pw::kl7_windows(&d.key.start)
                    );
                    for cl in [6usize, 8, 10] {
                        if cl > len { continue; }
                        let res = pw::kl7_crib_search(&d.wiring, &d.key, &d.cipher, &d.plain[..cl], None);
                        println!(
                            "  component crib search over slots 1/2/3/5 starts (rest known), {cl}-char crib: {} stops of {} candidates (truth in stops: {})",
                            res.stops.len(), fmt_int(res.candidates as u128),
                            res.stops.contains(&d.key.start)
                        );
                    }
                    let mut wk = d.key.clone();
                    wk.order.swap(0, 1);
                    let wrong = pw::kl7_crib_search(&d.wiring, &wk, &d.cipher, &d.plain[..10.min(len)], None);
                    println!("  same 10-char crib, wrong rotor order: {} stops", wrong.stops.len());
                    let restarts: usize = map.get("restarts").and_then(|v| v.parse().ok()).unwrap_or(4);
                    let iters: usize = map.get("iters").and_then(|v| v.parse().ok()).unwrap_or(4_000);
                    let atk = pw::kl7_attack_anneal(&d.wiring, &d.key, &d.cipher, seed, restarts, iters);
                    println!(
                        "  ciphertext-only annealing over seven movable starts ({restarts} restarts x {iters} iters, {} evals): plaintext {:.1}% -- measured limit",
                        fmt_int(atk.evals as u128), pw::match_pct(&atk.plain, &d.plain)
                    );
                    println!("({:.2}s)", start.elapsed().as_secs_f64());
                }
                _ => {
                    let d = pw::kl7_demo(seed, len);
                    println!("KL-7 / ADONIS -- CCM/HERMES successor (seeded key seed {seed})");
                    println!("key: {}", key_line(&d));
                    println!("plain:  {}", letters(&d.plain[..d.plain.len().min(300)]));
                    println!("cipher: {}", group5(&letters(&d.cipher[..d.cipher.len().min(300)])));
                    let back = pw::kl7_run(&d.wiring, &d.key, d.key.start, &d.cipher, true).0;
                    println!("decipher exact: {}; non-reciprocal (encipher/decipher switch)", back == d.plain);
                    println!("run `enigma kl7 attack` for crib/annealing, `enigma kl7 stats` for stepping/period/lineage.");
                }
            }
        }

        "kryha" => {
            use enigma::origins as og;
            let sub = pos.first().map(|x| x.as_str()).unwrap_or("demo");
            let seed: u64 = map.get("seed").and_then(|v| v.parse().ok()).unwrap_or(1924);
            let len: usize = map.get("len").and_then(|v| v.parse().ok()).unwrap_or(1135).clamp(40, 40000);

            if map.contains_key("liliput") {
                // Kryha Liliput: pocket model interoperable
                // with the adjustable desktop model (Marks
                // 2011; not the early standard machine).
                // Default = documented 1943 historical
                // preset; --seeded for a random key.
                let historical = !map.contains_key("seeded");
                let lseed: u64 = map.get("seed").and_then(|v| v.parse().ok()).unwrap_or(1943);
                let key_line = |d: &og::LiliputDemo| {
                    format!(
                        "plain component {} cipher component {} open pins {}/52 kicks {} start hole {} effective hole {} seg {} offset {} period {} ({})",
                        og::kryha_alpha_string(&d.key.inner.plain_alpha),
                        og::kryha_alpha_string(&d.key.inner.cipher_alpha),
                        d.key.stopping_points(),
                        d.key.kicks().iter().map(|k| k.to_string()).collect::<Vec<_>>().join(","),
                        d.key.start_hole,
                        d.key.effective_start_hole(),
                        d.key.inner.seg,
                        d.key.inner.offset,
                        d.period,
                        if d.key.historical {
                            "1943 preset: components/pattern/start documented (Marks), teeth seeded reconstruction, stepped before first letter"
                        } else {
                            "seeded key: alphabets/pins/teeth reconstruction, labelled"
                        }
                    )
                };
                match sub {
                    "encipher" => {
                        let text = map.get("text").cloned()
                            .or_else(|| pos.get(1).cloned())
                            .unwrap_or_else(|| "COMBINED OPERATIONS BEGIN AT DAWN".to_string());
                        let d = og::liliput_encipher_text(lseed, &text, historical);
                        let back = og::liliput_run(&d.key, &d.cipher, true);
                        let adj = og::liliput_to_adjustable(&d.key);
                        let adj_back = og::kryha_adj_run(&adj, &d.cipher, true);
                        println!("Kryha Liliput pocket model ({}) {}", if historical { "1943 historical preset" } else { "seeded key" }, key_line(&d));
                        println!("plain:  {}", letters(&d.plain));
                        println!("cipher: {}", group5(&letters(&d.cipher)));
                        println!("deciphered (Liliput): {} (exact: {})", letters(&back), back == d.plain);
                        println!("deciphered (adjustable desktop, same key -- documented interop): {} (exact: {})", letters(&adj_back), adj_back == d.plain);
                    }
                    "stats" => {
                        let key = og::liliput_key(lseed, historical);
                        let d = og::liliput_demo(lseed, 8000, historical);
                        println!("Kryha Liliput keyspace (conventions stated)");
                        for r in og::liliput_keyspace_rows() {
                            println!("  {:38} {:>24} log10 {:.2}  {}", r.name, r.total, r.log10, r.note);
                        }
                        println!("demo key: {} open pins, period {}, coincidence at period {:.4}, at 442 {:.4}, at 26 {:.4} (8,000 chars; random ~0.0385; standard leak 0.0807, adjustable 0.0719, Diplomat scan max 0.0459)",
                            key.stopping_points(), d.period,
                            og::shift_coincidence(&d.cipher, d.period as usize),
                            og::shift_coincidence(&d.cipher, 442),
                            og::shift_coincidence(&d.cipher, 26));
                        let depth = og::liliput_depth_messages(&key);
                        let sec = og::liliput_secondary_stats(&key, &depth.ciphers);
                        println!("1943 depth shape: {} messages, {} letters, same key; secondary alphabets {} groups ({}..{} letters), mean IoC {:.4} (English ~0.066, random 0.0385) -- the punched-card labelling",
                            depth.ciphers.len(), depth.total, sec.groups, sec.min_group, sec.max_group, sec.mean_ioc);
                        let slip = og::liliput_slip_stats(&key);
                        println!("slip/wear model (modelled, documented wear): one skipped stopping point, {} trials, {}-letter window: unaware decipherment match mean {:.1}% (min {:.1}, max {:.1}) -- desync persists",
                            slip.trials, slip.window, slip.mean_match_after, slip.min_match_after, slip.max_match_after);
                        for r in og::liliput_close_extra_rows(&key) {
                            println!("  close {} extra holes: s={} period {} (both ends updated exact {}; stale receiver {:.1}% match)",
                                r.extra_closed, r.stopping_points, r.period, r.updated_round_trip, r.stale_match_pct);
                        }
                        println!("Kryha family (period / nominal keyspace log10 / coincidence leak / measured attack):");
                        for r in og::kryha_family_rows() {
                            println!("  {:58} period {:>26} log10 {:>6.2} leak {:.4} ({})  {}",
                                r.name, r.period, r.keyspace_log10, r.leak, r.leak_note, r.attack);
                        }
                    }
                    "attack" => {
                        let start = Instant::now();
                        let single_len: usize = map.get("len").and_then(|v| v.parse().ok()).unwrap_or(600).clamp(40, 40000);
                        let restarts: usize = map.get("restarts").and_then(|v| v.parse().ok()).unwrap_or(8).clamp(1, 64);
                        let iters: usize = map.get("iters").and_then(|v| v.parse().ok()).unwrap_or(30_000).clamp(100, 500_000);
                        let key = og::liliput_key(lseed, historical);
                        let d200 = og::liliput_demo(lseed, 200, historical);
                        println!("Kryha Liliput attack ({}): {} open pins, period {}; true effective start seg {} offset {}",
                            if historical { "1943 historical preset" } else { "seeded key" },
                            key.stopping_points(), key.period(), key.inner.seg, key.inner.offset);
                        let res = og::liliput_attack_start(&d200.key, &d200.cipher);
                        let wrong = og::liliput_attack_start(&og::liliput_generate_key(lseed.wrapping_add(9)), &d200.cipher);
                        println!("  exhaustive message start (components+pattern known, 200 chars): {} candidates, exact {}, plaintext {:.1}%; wrong-key best score {:.3} (true {:.3})",
                            res.candidates, res.exact, og::match_pct(&res.plain, &d200.plain), wrong.score, res.score);
                        let depth = og::liliput_depth_messages(&key);
                        let sec = og::liliput_secondary_stats(&key, &depth.ciphers);
                        let datk = og::liliput_depth_attack(&key, &depth, lseed, restarts, iters);
                        println!("  depth attack, Coast Guard scope ({} messages, {} letters, pattern+start known, components unknown; secondary alphabets {} groups, mean IoC {:.4}; {restarts} restarts x {iters} iters, {} evals): plaintext {:.1}%, components {}/26 + {}/26 (rotation {})",
                            depth.ciphers.len(), depth.total, sec.groups, sec.mean_ioc,
                            fmt_int(datk.evals as u128), datk.match_pct,
                            datk.component_plain, datk.component_cipher, datk.component_rotation);
                        let d = og::liliput_demo(lseed, single_len, historical);
                        let atk = og::liliput_attack_anneal(&d.key, &d.cipher, lseed, restarts, iters);
                        let (cp, cc, rot) = og::liliput_component_match(&atk.plain_alpha, &atk.cipher_alpha, &d.key);
                        println!("  single-message alphabet annealing (pattern+start known; {restarts} restarts x {iters} iters, {} evals): plaintext {:.1}% at {single_len} chars, components {cp}/26 + {cc}/26 (rotation {rot}) -- adjustable and standard 100% at 1,135 on seeds 1924-1931; at 600 adjustable >=97% on 7 of 8, standard on 4 of 8",
                            fmt_int(atk.evals as u128), og::match_pct(&atk.plain, &d.plain));
                        println!("({:.2}s)", start.elapsed().as_secs_f64());
                    }
                    _ => {
                        let d = og::liliput_demo(lseed, len.min(400), historical);
                        let back = og::liliput_run(&d.key, &d.cipher, true);
                        let adj = og::liliput_to_adjustable(&d.key);
                        let adj_back = og::kryha_adj_run(&adj, &d.cipher, true);
                        let adj_cipher = og::kryha_adj_run(&adj, &d.plain, false);
                        let lil_back = og::liliput_run(&og::adjustable_to_liliput(&adj), &adj_cipher, true);
                        println!("Kryha Liliput -- pocket model, pins set by stylus, interoperable with the adjustable desktop model (Marks 2011; not the early standard machine)");
                        if historical {
                            println!("1943 historical preset (SD \"Red\" network, Buenos Aires-Berlin): even numbers closed, starting position 1, A opposite A, stepped before the first letter; components published by Marks, tooth counts seeded reconstruction -- demo ciphertext is not historical traffic.");
                        }
                        println!("key: {}", key_line(&d));
                        println!("plain:  {}", letters(&d.plain[..d.plain.len().min(300)]));
                        println!("cipher: {}", group5(&letters(&d.cipher[..d.cipher.len().min(300)])));
                        println!("decipher exact: {}; period {} letters", back == d.plain, d.period);
                        println!("interop: Liliput cipher deciphered on adjustable desktop exact {}; adjustable cipher deciphered on Liliput exact {} (same effective key)", adj_back == d.plain, lil_back == d.plain && adj_cipher == d.cipher);
                        println!("run `enigma kryha attack --liliput` for depth/component attacks, `enigma kryha stats --liliput` for leak/family/slip.");
                    }
                }
                return;
            }
            if map.contains_key("diplomat") {
                // Kryha Diplomat: MODELLED INTERPRETATION
                // (Marks 2011; patent 519925; no evidence
                // of operational use).
                let key_line = |d: &og::DiplomatDemo| {
                    format!(
                        "plain ring {} cipher ring {} inner kicks {} (sum 111) outer kicks {} (sum 127) start inner seg {} outer seg {} outer phase {} offset {} window 3 (window/button rule documented; alphabets/kicks seeded; no operational evidence -- modelled interpretation)",
                        og::kryha_alpha_string(&d.key.plain_alpha),
                        og::kryha_alpha_string(&d.key.cipher_alpha),
                        d.key.kicks_in.iter().map(|k| k.to_string()).collect::<Vec<_>>().join(","),
                        d.key.kicks_out.iter().map(|k| k.to_string()).collect::<Vec<_>>().join(","),
                        d.key.seg_in, d.key.seg_out, d.key.outer_phase, d.key.offset
                    )
                };
                match sub {
                    "encipher" => {
                        let text = map.get("text").cloned()
                            .or_else(|| pos.get(1).cloned())
                            .unwrap_or_else(|| "COMBINED OPERATIONS BEGIN AT DAWN".to_string());
                        let d = og::diplomat_encipher_text(seed, &text);
                        let back = og::diplomat_run(&d.key, &d.cipher, true);
                        println!("Kryha Diplomat autokey model (seeded key seed {seed}) {}", key_line(&d));
                        println!("plain   {}", letters(&d.plain));
                        println!("cipher  {}", letters(&d.cipher));
                        println!("deciphered {} (round trip exact {})", letters(&back), back == d.plain);
                        println!("hits (both disks step) {}/{} letters", d.trace.iter().filter(|t| t.hit).count(), d.plain.len());
                    }
                    "stats" => {
                        let st = og::diplomat_stats(seed);
                        let e = og::diplomat_error_stats(seed);
                        let dep = og::diplomat_depth_stats(seed);
                        println!("Kryha Diplomat autokey model (seeded key seed {seed})");
                        println!("hit rate {:.4} (naive 3/26 = 0.1154; low-frequency window letters trap the outer wheel), mean advance {:.3}/letter, longest outer-stationary gap {} letters (8,000-letter demo)",
                            st.hit_rate, st.mean_advance, st.longest_outer_gap);
                        println!("coincidence: shift 17 {:.4}, 442 {:.4}, 676 {:.4}; scan max {:.4} at shift {} over 1..1500 (standard leak 0.0807 at 442, adjustable 0.0719 at its period); max at multiples of 17 {:.4} at {}",
                            st.coinc17, st.coinc442, st.coinc676, st.scan_max, st.scan_max_shift, st.scan_max_mult17, st.scan_max_mult17_shift);
                        println!("error propagation ({} trials, window {}): single cipher error garbles exactly 1 letter {:.1}%, mean garble {:.1}, resync {:.1}%, match after {:.1}%; dropped letter match {:.1}%",
                            e.trials, e.window, e.frac_single * 100.0, e.mean_garble, e.frac_resync * 100.0, e.mean_match_after, e.dropped_match_after);
                        println!("depth (same key, different plaintexts): offset agreement {:.3} (standard machine 1.000), hit agreement {:.3}, first divergence at {}; shared 100-letter prefix diverges at {}, agreement after {:.3}",
                            dep.offset_agreement, dep.hit_agreement, dep.first_divergence, dep.prefix_first_divergence, dep.prefix_offset_agreement_after);
                        println!("Diplomat keyspace (conventions stated)");
                        for r in og::diplomat_keyspace_rows() {
                            println!("  {:<44} {:>18} log10 {:>6.2}  {}", r.name, r.total, r.log10, r.note);
                        }
                    }
                    "attack" => {
                        let restarts: usize = map.get("restarts").and_then(|v| v.parse().ok()).unwrap_or(8).clamp(1, 64);
                        let iters: usize = map.get("iters").and_then(|v| v.parse().ok()).unwrap_or(30_000).clamp(100, 500_000);
                        let d = og::diplomat_demo(seed, len);
                        println!("Kryha Diplomat attack: {len} chars; true start inner seg {} outer seg {} outer phase {} offset {}",
                            d.key.seg_in, d.key.seg_out, d.key.outer_phase, d.key.offset);
                        let res = og::diplomat_attack_start_chunk(&d.key, &d.cipher, None);
                        let wrong = og::diplomat_attack_start_chunk(&og::diplomat_generate_key(seed.wrapping_add(9)), &d.cipher, None);
                        println!("exhaustive start (alphabets+kicks known): {} candidates, exact {}, score {:.3}, {:.1}% plaintext; wrong-key best score {:.3}",
                            res.candidates, res.exact, res.score, og::match_pct(&res.plain, &d.plain), wrong.score);
                        let (true_hits, rec_hits, exact_inc, examined) =
                            og::diplomat_known_plaintext(&d.key, &d.plain, &d.cipher);
                        println!("known plaintext (alphabets known): hit sequence recovered {rec_hits}/{true_hits}, offset increments exact {exact_inc}/{examined}");
                        let atk = og::diplomat_attack_anneal(&d.key, &d.cipher, seed, restarts, iters);
                        println!("alphabet annealing (kicks+starts known, sequential autokey scoring, {restarts} restarts x {iters} iters): {:.1}% plaintext, score {:.3} (adjustable Kryha >=97% at 600 on 7 of 8 seeds under the same budget -- autokey stepping removes the slope)",
                            og::match_pct(&atk.plain, &d.plain), atk.score);
                    }
                    _ => {
                        let d = og::diplomat_demo(seed, len.min(400));
                        let back = og::diplomat_run(&d.key, &d.cipher, true);
                        println!("Kryha Diplomat -- two control wheels, plaintext-dependent (autokey) stepping (seeded key seed {seed})");
                        println!("MODELLED INTERPRETATION: patent 519925 + 1926 marketing description (Marks 2011); no evidence of operational use, no surviving example.");
                        println!("{}", key_line(&d));
                        println!("plain   {}", letters(&d.plain[..d.plain.len().min(120)]));
                        println!("cipher  {}", letters(&d.cipher[..d.cipher.len().min(120)]));
                        println!("deciphered matches plain: {}; hits {}/{}; no fixed period (run `enigma kryha stats --diplomat`)",
                            back == d.plain, d.trace.iter().filter(|t| t.hit).count(), d.plain.len());
                        println!("run `enigma kryha attack --diplomat` / `enigma kryha stats --diplomat`.");
                    }
                }
                return;
            }
            if map.contains_key("adjustable") {

                let key_line = |d: &og::KryhaAdjDemo| {
                    format!(
                        "plain ring {} cipher ring {} open holes {}/52 kicks {} start seg {} offset {} period {} (alphabets/teeth/pattern seeded; 52 holes/179 teeth/26s documented)",
                        og::kryha_alpha_string(&d.key.plain_alpha),
                        og::kryha_alpha_string(&d.key.cipher_alpha),
                        d.key.stopping_points(),
                        d.key.kicks().iter().map(|k| k.to_string()).collect::<Vec<_>>().join(","),
                        d.key.seg, d.key.offset, d.period
                    )
                };
                match sub {
                    "encipher" => {
                        let text = map.get("text").cloned()
                            .or_else(|| pos.get(1).cloned())
                            .unwrap_or_else(|| "COMBINED OPERATIONS BEGIN AT DAWN".to_string());
                        let d = og::kryha_adj_encipher_text(seed, &text);
                        println!("Kryha adjustable 52-hole model (seeded key seed {seed}) {}", key_line(&d));
                        println!("plain:  {}", letters(&d.plain));
                        println!("cipher: {}", group5(&letters(&d.cipher)));
                        let back = og::kryha_adj_run(&d.key, &d.cipher, true);
                        println!("deciphered: {} (exact: {})", letters(&back), back == d.plain);
                    }
                    "stats" => {
                        let d = og::kryha_adj_demo(seed, 8000);
                        println!("Kryha adjustable keyspace (conventions stated)");
                        for r in og::kryha_adj_keyspace_rows() {
                            println!("  {:38} {:>24} log10 {:.2}  {}", r.name, r.total, r.log10, r.note);
                        }
                        let survey = og::kryha_adj_period_survey(seed, 2000);
                        println!("period survey: {} seeded patterns, each hole open w.p. 1/2: mean {:.0}, min {}, max {}, <=442 {:.3} (binomial theory {:.3}), typical s=20..30 {:.3}",
                            survey.trials, survey.mean_period, survey.min_period, survey.max_period,
                            survey.frac_le_standard, survey.theory_le_standard, survey.frac_typical);
                        println!("demo key: {} stopping points, period {}, coincidence at period {:.4}, at 442 {:.4}, at 26 {:.4} (8,000 chars; random ~0.0385)",
                            d.key.stopping_points(), d.period,
                            og::shift_coincidence(&d.cipher, d.period as usize),
                            og::shift_coincidence(&d.cipher, 442),
                            og::shift_coincidence(&d.cipher, 26));
                        let scan = og::kryha_adj_period_scan(&d.cipher);
                        let mut ranked = scan.clone();
                        ranked.sort_by(|a, b| b.1.total_cmp(&a.1));
                        println!("coincidence scan top candidate periods (26*s): {}",
                            ranked.iter().take(5).map(|(s, c)| format!("s={} p={} {:.4}", s, 26 * s, c)).collect::<Vec<_>>().join(", "));
                        println!("period estimate (smallest s within 80% of the maximum; multiples of s score as high): s={}",
                            og::kryha_adj_period_estimate(&scan));
                        println!("origins contrast (period / nominal keyspace log10 / measured attack):");
                        for r in og::origins_contrast_rows() {
                            println!("  {:34} period {:>14} log10 {:>6.2}  {}", r.name, r.period, r.keyspace_log10, r.attack);
                        }
                    }
                    "attack" => {
                        let start = Instant::now();
                        let d = og::kryha_adj_demo(seed, len);
                        println!("Kryha adjustable attack: {len} chars; {} stopping points, period {}; true start seg {} offset {}",
                            d.key.stopping_points(), d.period, d.key.seg, d.key.offset);
                        let res = og::kryha_adj_attack_start(&d.key, &d.cipher);
                        println!("  exhaustive message start (alphabets+pattern known): {} candidates, exact {}, plaintext {:.1}%",
                            res.candidates, res.exact, og::match_pct(&res.plain, &d.plain));
                        let wrong_key = og::kryha_adj_generate_key(seed.wrapping_add(9));
                        let wrong = og::kryha_adj_attack_start(&wrong_key, &d.cipher);
                        println!("  same search, wrong alphabets/pattern: best score {:.3} (true {:.3})", wrong.score, res.score);
                        let restarts: usize = map.get("restarts").and_then(|v| v.parse().ok()).unwrap_or(8);
                        let iters: usize = map.get("iters").and_then(|v| v.parse().ok()).unwrap_or(30_000);
                        let atk = og::kryha_adj_attack_anneal(&d.key, &d.cipher, seed, restarts, iters);
                        println!("  alphabet annealing (kicks+start known, both alphabets unknown; {restarts} restarts x {iters} iters, {} evals): plaintext {:.1}%",
                            fmt_int(atk.evals as u128), og::match_pct(&atk.plain, &d.plain));
                        println!("({:.2}s)", start.elapsed().as_secs_f64());
                    }
                    _ => {
                        let d = og::kryha_adj_demo(seed, len);
                        println!("Kryha adjustable -- 52-hole control wheel, 179-tooth drive (seeded key seed {seed})");
                        println!("key: {}", key_line(&d));
                        println!("plain:  {}", letters(&d.plain[..d.plain.len().min(300)]));
                        println!("cipher: {}", group5(&letters(&d.cipher[..d.cipher.len().min(300)])));
                        let back = og::kryha_adj_run(&d.key, &d.cipher, true);
                        println!("decipher exact: {}; period {} letters", back == d.plain, d.period);
                        println!("run `enigma kryha attack --adjustable` / `enigma kryha stats --adjustable`.");
                    }
                }
                return;
            }
            let key_line = |d: &og::KryhaDemo| {
                format!(
                    "plain ring {} cipher ring {} kicks {} start seg {} offset {} period {} (alphabets/kicks seeded; 17/111/442 documented)",
                    og::kryha_alpha_string(&d.key.plain_alpha),
                    og::kryha_alpha_string(&d.key.cipher_alpha),
                    d.key.kicks.iter().map(|k| k.to_string()).collect::<Vec<_>>().join(","),
                    d.key.seg, d.key.offset, d.period
                )
            };
            match sub {
                "encipher" => {
                    let text = map.get("text").cloned()
                        .or_else(|| pos.get(1).cloned())
                        .unwrap_or_else(|| "COMBINED OPERATIONS BEGIN AT DAWN".to_string());
                    let d = og::kryha_encipher_text(seed, &text);
                    println!("Kryha standard machine (seeded key seed {seed}) {}", key_line(&d));
                    println!("plain:  {}", letters(&d.plain));
                    println!("cipher: {}", group5(&letters(&d.cipher)));
                    let back = og::kryha_run(&d.key, &d.cipher, true);
                    println!("deciphered: {} (exact: {})", letters(&back), back == d.plain);
                }
                "stats" => {
                    let d = og::kryha_demo(seed, 4420);
                    println!("Kryha keyspace (conventions stated; nominal vs period is the story)");
                    for r in og::kryha_keyspace_rows() {
                        println!("  {:38} {:>24} log10 {:.2}  {}", r.name, r.total, r.log10, r.note);
                    }
                    let st = og::kryha_stats(&d.key);
                    println!("17 segments, total kick {}, mean kick {:.3} places/letter, period {}", st.total_kick, st.mean_kick, st.period);
                    println!("kick-size distribution over segments:");
                    for k in 0..13 {
                        if st.kick_dist[k] > 0.0 {
                            println!("  kick {k}: {:.3}", st.kick_dist[k]);
                        }
                    }
                    println!("coincidence by shift (4,420 chars; random ~0.0385): shift 1 {:.4}, 17 {:.4}, 221 {:.4}, 442 {:.4}",
                        og::shift_coincidence(&d.cipher, 1), og::shift_coincidence(&d.cipher, 17),
                        og::shift_coincidence(&d.cipher, 221), og::shift_coincidence(&d.cipher, 442));
                }
                "attack" => {
                    let start = Instant::now();
                    let d = og::kryha_demo(seed, len);
                    println!("Kryha attack: {len} chars; true start seg {} offset {}", d.key.seg, d.key.offset);
                    let res = og::kryha_attack_start(&d.key, &d.cipher);
                    println!("  exhaustive message start (alphabets+kicks known): {} candidates, exact {}, plaintext {:.1}%",
                        res.candidates, res.exact, og::match_pct(&res.plain, &d.plain));
                    let wrong_key = og::kryha_generate_key(seed.wrapping_add(9));
                    let wrong = og::kryha_attack_start(&wrong_key, &d.cipher);
                    println!("  same search, wrong alphabets: best score {:.3} (true {:.3})", wrong.score, res.score);
                    let restarts: usize = map.get("restarts").and_then(|v| v.parse().ok()).unwrap_or(8);
                    let iters: usize = map.get("iters").and_then(|v| v.parse().ok()).unwrap_or(30_000);
                    let atk = og::kryha_attack_anneal(&d.key, &d.cipher, seed, restarts, iters);
                    println!("  alphabet annealing (kicks+start known, both alphabets unknown; {restarts} restarts x {iters} iters, {} evals): plaintext {:.1}%",
                        fmt_int(atk.evals as u128), og::match_pct(&atk.plain, &d.plain));
                    println!("({:.2}s)", start.elapsed().as_secs_f64());
                }
                _ => {
                    let d = og::kryha_demo(seed, len);
                    println!("Kryha -- sliding mixed alphabets, irregular lever stepping (seeded key seed {seed})");
                    println!("key: {}", key_line(&d));
                    println!("plain:  {}", letters(&d.plain[..d.plain.len().min(300)]));
                    println!("cipher: {}", group5(&letters(&d.cipher[..d.cipher.len().min(300)])));
                    let back = og::kryha_run(&d.key, &d.cipher, true);
                    println!("decipher exact: {}; period {} letters", back == d.plain, d.period);
                    println!("run `enigma kryha attack` for start/52-hole, period 26*s to 1,352, `enigma kryha stats` for period/keyspace.");
                }
            }
        }
        "hebern" => {
            use enigma::origins as og;
            let sub = pos.first().map(|x| x.as_str()).unwrap_or("demo");
            let seed: u64 = map.get("seed").and_then(|v| v.parse().ok()).unwrap_or(1923);
            let len: usize = map.get("len").and_then(|v| v.parse().ok()).unwrap_or(600).clamp(40, 40000);

            if map.contains_key("single") {
                let key_line = |d: &og::Hebern1Demo| {
                    format!(
                        "wiring {} start {} period {} (wiring seeded reciprocal pairing; single rotor, regular stepping documented)",
                        og::hebern1_wiring_string(&d.key.wiring),
                        (b'A' + d.key.start) as char, d.period
                    )
                };
                match sub {
                    "encipher" => {
                        let text = map.get("text").cloned()
                            .or_else(|| pos.get(1).cloned())
                            .unwrap_or_else(|| "COMBINED OPERATIONS BEGIN AT DAWN".to_string());
                        let d = og::hebern1_encipher_text(seed, &text);
                        println!("Hebern Electric Code single-rotor (seeded key seed {seed}) {}", key_line(&d));
                        println!("plain:  {}", letters(&d.plain));
                        println!("cipher: {}", group5(&letters(&d.cipher)));
                        let back = og::hebern1_run(&d.key, d.key.start, &d.cipher);
                        println!("deciphered (identical process, reciprocal wiring): {} (exact: {})", letters(&back), back == d.plain);
                    }
                    "stats" => {
                        let d = og::hebern1_demo(seed, 5200);
                        println!("Hebern single-rotor keyspace (conventions stated)");
                        for r in og::hebern1_keyspace_rows() {
                            println!("  {:42} {:>24} log10 {:.2}  {}", r.name, r.total, r.log10, r.note);
                        }
                        println!("period 26; coincidence shift 26 {:.4}, shift 13 {:.4}, shift 1 {:.4} (5,200 chars; random ~0.0385); column IoC (26 cols) {:.4}; self-enciphered {}/{}",
                            og::shift_coincidence(&d.cipher, 26),
                            og::shift_coincidence(&d.cipher, 13),
                            og::shift_coincidence(&d.cipher, 1),
                            og::column_ioc(&d.cipher, 26),
                            d.cipher.iter().zip(d.plain.iter()).filter(|(a, b)| a == b).count(),
                            d.plain.len());
                        println!("origins contrast (period / nominal keyspace log10 / measured attack):");
                        for r in og::origins_contrast_rows() {
                            println!("  {:34} period {:>14} log10 {:>6.2}  {}", r.name, r.period, r.keyspace_log10, r.attack);
                        }
                    }
                    "attack" => {
                        let start = Instant::now();
                        let d = og::hebern1_demo(seed, len);
                        println!("Hebern single-rotor attack: {len} chars; true start {}", (b'A' + d.key.start) as char);
                        let res = og::hebern1_attack_start(&d.key, &d.cipher);
                        println!("  exhaustive start (wiring known): {} candidates, exact {}, plaintext {:.1}%",
                            res.candidates, res.exact, og::match_pct(&res.plain, &d.plain));
                        let wrong_key = og::hebern1_generate_key(seed.wrapping_add(9));
                        let wrong = og::hebern1_attack_start(&wrong_key, &d.cipher);
                        println!("  same search, wrong wiring: best score {:.3} (true {:.3})", wrong.score, res.score);
                        let (contacts, pairs) = og::hebern1_known_plaintext(&d.key, &d.plain, &d.cipher);
                        println!("  known plaintext {len} chars determines {contacts}/26 contacts ({pairs}/13 pairs)");
                        let restarts: usize = map.get("restarts").and_then(|v| v.parse().ok()).unwrap_or(8);
                        let iters: usize = map.get("iters").and_then(|v| v.parse().ok()).unwrap_or(20_000);
                        let atk = og::hebern1_attack_anneal(&d.cipher, seed, restarts, iters);
                        println!("  wiring annealing ciphertext-only (pairing+start unknown; {restarts} restarts x {iters} iters, {} evals): plaintext {:.1}%, start exact {}",
                            fmt_int(atk.evals as u128), og::match_pct(&atk.plain, &d.plain), atk.start == d.key.start);
                        println!("({:.2}s)", start.elapsed().as_secs_f64());
                    }
                    _ => {
                        let d = og::hebern1_demo(seed, len);
                        println!("Hebern Electric Code -- single reciprocal rotor, regular stepping (seeded key seed {seed})");
                        println!("key: {}", key_line(&d));
                        println!("plain:  {}", letters(&d.plain[..d.plain.len().min(300)]));
                        println!("cipher: {}", group5(&letters(&d.cipher[..d.cipher.len().min(300)])));
                        let back = og::hebern1_run(&d.key, d.key.start, &d.cipher);
                        println!("decipher exact (identical process): {}; period {} letters", back == d.plain, d.period);
                        println!("run `enigma hebern attack --single` / `enigma hebern stats --single`.");
                    }
                }
                return;
            }
            let key_line = |d: &og::HebernDemo| {
                format!(
                    "order {} flipped {} windows {} ctrl {},{} period {} (wiring seeded; odometric stepping documented)",
                    d.key.order.iter().map(|r| (r + 1).to_string()).collect::<Vec<_>>().join(","),
                    d.key.flipped.iter().map(|&f| if f { 'R' } else { 'N' }).collect::<String>(),
                    og::hebern_windows(&d.key.start), d.key.ctrl[0], d.key.ctrl[1], d.period
                )
            };
            match sub {
                "encipher" => {
                    let text = map.get("text").cloned()
                        .or_else(|| pos.get(1).cloned())
                        .unwrap_or_else(|| "COMBINED OPERATIONS BEGIN AT DAWN".to_string());
                    let d = og::hebern_encipher_text(seed, &text);
                    println!("Hebern five-rotor machine (seeded key seed {seed}) {}", key_line(&d));
                    println!("plain:  {}", letters(&d.plain));
                    println!("cipher: {}", group5(&letters(&d.cipher)));
                    let back = og::hebern_run(&d.wiring, &d.key, d.key.start, &d.cipher, true);
                    println!("deciphered (decipher switch): {} (exact: {})", letters(&back), back == d.plain);
                }
                "stats" => {
                    let d = og::hebern_demo(seed, 8);
                    println!("Hebern keyspace (conventions stated)");
                    for r in og::hebern_keyspace_rows() {
                        println!("  {:42} {:>24} log10 {:.2}  {}", r.name, r.total, r.log10, r.note);
                    }
                    let st = og::hebern_stepping_stats(&d.key, 169_000);
                    println!("stepping advance frequency by slot left-to-right (169,000 letters)");
                    for s in 0..og::HEBERN_SLOTS {
                        println!("  slot {} ({}): measured {:.5} theory {:.5}", s + 1, og::HEBERN_ROLES[s], st.freq[s], st.theory[s]);
                    }
                    println!("mean {:.3} rotors step per letter; period {} letters", st.mean_stepping, st.period);
                }
                "attack" => {
                    let start = Instant::now();
                    let d = og::hebern_demo(seed, len);
                    println!("Hebern attack scope: order/flip/static/control known unless stated; {len} chars; true windows {}",
                        og::hebern_windows(&d.key.start));
                    let ex = og::hebern_attack_exhaustive_chunk(&d.wiring, &d.key, &d.cipher, None);
                    println!("  exhaustive moving starts (26^3 = {} candidates): exact {}, plaintext {:.1}%",
                        fmt_int(ex.candidates as u128), ex.exact, og::match_pct(&ex.plain, &d.plain));
                    for cl in [4usize, 6, 8] {
                        if cl > len { continue; }
                        let res = og::hebern_crib_search(&d.wiring, &d.key, &d.cipher, &d.plain[..cl], None);
                        println!("  crib search over moving starts, {cl}-char crib: {} stops of {} (truth in stops: {})",
                            res.stops.len(), fmt_int(res.candidates as u128), res.stops.contains(&d.key.start));
                    }
                    let mut wk = d.key.clone();
                    wk.order.swap(0, 1);
                    let wrong = og::hebern_crib_search(&d.wiring, &wk, &d.cipher, &d.plain[..6.min(len)], None);
                    println!("  same 6-char crib, wrong rotor order: {} stops", wrong.stops.len());
                    let restarts: usize = map.get("restarts").and_then(|v| v.parse().ok()).unwrap_or(4);
                    let iters: usize = map.get("iters").and_then(|v| v.parse().ok()).unwrap_or(4_000);
                    let atk = og::hebern_attack_anneal(&d.wiring, &d.key, &d.cipher, seed, restarts, iters);
                    println!("  all-starts annealing (static pair unknown too; {restarts} restarts x {iters} iters, {} evals): plaintext {:.1}% -- measured limit",
                        fmt_int(atk.evals as u128), og::match_pct(&atk.plain, &d.plain));
                    println!("({:.2}s)", start.elapsed().as_secs_f64());
                }
                _ => {
                    let d = og::hebern_demo(seed, len);
                    println!("Hebern -- first wired-rotor machine, odometric stepping (seeded key seed {seed})");
                    println!("key: {}", key_line(&d));
                    println!("plain:  {}", letters(&d.plain[..d.plain.len().min(300)]));
                    println!("cipher: {}", group5(&letters(&d.cipher[..d.cipher.len().min(300)])));
                    let back = og::hebern_run(&d.wiring, &d.key, d.key.start, &d.cipher, true);
                    println!("decipher exact: {}; period {} letters", back == d.plain, d.period);
                    println!("run `enigma hebern attack` for exhaustive/crib/annealing, `enigma hebern stats` for stepping/keyspace.");
                }
            }
        }
        "fialka" => {
            use enigma::fialka as fk;
            let sub = pos.first().map(|x| x.as_str()).unwrap_or("demo");
            let seed: u64 = map.get("seed").and_then(|v| v.parse().ok()).unwrap_or(1956);
            let len: usize = map.get("len").and_then(|v| v.parse().ok()).unwrap_or(600).clamp(40, 20000);
            let adjustable = !map.contains_key("fixed");
            let series = fk::Series::parse(map.get("series").map(|x| x.as_str()).unwrap_or("3k"));
            let key_line = |d: &fk::FialkaDemo| {
                let ids = |v: &[usize; 10]| v.iter().map(|&r| fk::ROTOR_IDS[r]).collect::<String>();
                format!(
                    "order {} core {} flipped {} start {} ({} rotors; {}; daily card seeded)",
                    ids(&d.key.order),
                    ids(&d.key.core),
                    d.key.flipped.iter().map(|&f| if f { 'R' } else { 'N' }).collect::<String>(),
                    fk::display(&d.key.pos),
                    if d.key.adjustable { "PROTON-2 adjustable" } else { "fixed" },
                    d.wiring.series.label()
                )
            };
            match sub {
                "encipher" => {
                    let text = map.get("text").cloned()
                        .or_else(|| pos.get(1).cloned())
                        .unwrap_or_else(|| "ПОСОЛ СООБЩАЕТ ЧТО ПЕРЕГОВОРЫ НАЧНУТСЯ В ПОНЕДЕЛЬНИК".to_string());
                    let d = fk::encipher_text_series(seed, adjustable, &text, series);
                    println!("Fialka M-125 (daily key seed {seed}) {}", key_line(&d));
                    println!("plain:  {}", fk::display(&d.plain));
                    println!("cipher: {}", fk::group5(&fk::display(&d.cipher)));
                    let back = fk::run(&d.wiring, &d.key, &d.cipher, true).0;
                    println!("deciphered (decoding switch): {} (exact: {})", fk::display(&back), back == d.plain);
                }
                "stats" => {
                    let d = fk::demo_series(seed, 8, adjustable, series);
                    println!("Fialka keyspace (log10, conventions per row)");
                    for r in fk::keyspace_rows() {
                        println!("  {:42} log10 {:6.2}  {}", r.name, r.log10, r.note);
                    }
                    let st = fk::stepping_stats(&d.wiring, &d.key, 300_000, 2_000_000);
                    println!("stepping advance frequency per slot (300,000 presses; slots 2 and 9 always step)");
                    for s in 0..10 {
                        println!(
                            "  slot {:2}: measured {:.4} naive chain theory {:.4} (rotor {} pins {})",
                            s + 1, st.freq[s], st.theory[s],
                            fk::ROTOR_IDS[d.key.order[s]], d.wiring.pin_counts[d.key.order[s]]
                        );
                    }
                    println!(
                        "mean {:.2} rotors step per letter; self-encipherment rate {:.4} (theory 1/30 = {:.4}); cycle: {}",
                        st.mean_stepping,
                        fk::self_rate_series(seed, 6000, adjustable, series),
                        1.0 / 30.0,
                        match st.cycle {
                            Some((pre, per)) => format!("period {per} after preperiod {pre}"),
                            None => format!("no repeat in first {} steps", st.cycle_limit),
                        }
                    );
                }
                "attack" => {
                    let start = Instant::now();
                    let d = fk::demo_series(seed, len, adjustable, series);
                    println!(
                        "Fialka attack scope: {} wiring known; {len} chars; true start {}",
                        series.label(),
                        fk::display(&d.key.pos)
                    );
                    let comp = fk::attack_component(&d.wiring, &d.key, &d.cipher, &[1, 8]);
                    println!(
                        "  component exhaustive, slots 2+9 starts unknown (900 candidates): exact {} plaintext {:.1}%",
                        comp.pos == d.key.pos, fk::match_pct(&comp.plain, &d.plain)
                    );
                    for cl in [4usize, 6, 8, 10] {
                        if cl > len { continue; }
                        let res = fk::crib_search(&d.wiring, &d.key, &d.cipher, &d.plain[..cl], None);
                        println!(
                            "  crib search, slots 2/4/9/7 starts unknown (810,000 candidates), {cl}-char crib: {} stops (truth in stops: {})",
                            res.stops.len(), res.stops.contains(&d.key.pos)
                        );
                    }
                    let wk = fk::wrong_card_key(&d.wiring, &d.key, &d.plain);
                    let wrong = fk::crib_search(&d.wiring, &wk, &d.cipher, &d.plain[..8.min(len)], None);
                    println!(
                        "  same 8-char crib, wrong card (two holes swapped): {} stops -- stealing the card removes log10 32.42 and still leaves 30^10 starts",
                        wrong.stops.len()
                    );
                    let restarts: usize = map.get("restarts").and_then(|v| v.parse().ok()).unwrap_or(4);
                    let iters: usize = map.get("iters").and_then(|v| v.parse().ok()).unwrap_or(4_000);
                    let a_known = fk::attack_anneal(&d.wiring, &d.key, &d.cipher, false, seed, restarts, iters);
                    println!(
                        "  ciphertext-only annealing, ten starts unknown, card known ({restarts} restarts x {iters} iters, {} evals): plaintext {:.1}% -- measured limit",
                        fmt_int(a_known.evals as u128), fk::match_pct(&a_known.plain, &d.plain)
                    );
                    let a_unknown = fk::attack_anneal(&d.wiring, &d.key, &d.cipher, true, seed, restarts, iters);
                    println!(
                        "  ciphertext-only annealing, starts + card unknown ({} evals): plaintext {:.1}% -- measured limit",
                        fmt_int(a_unknown.evals as u128), fk::match_pct(&a_unknown.plain, &d.plain)
                    );
                    if let Some(trials) = map.get("trials").and_then(|v| v.parse::<usize>().ok()) {
                        for row in fk::attack_trials_series(seed, &[200, 600, 2000], trials, restarts, iters, series) {
                            println!(
                                "  trials {} chars: anneal exact {}/{} mean plaintext {:.1}%",
                                row.len, row.exact, row.trials, row.mean_match_pct
                            );
                        }
                    }
                    println!("({:.2}s)", start.elapsed().as_secs_f64());
                }
                "steptable" => {
                    // Published 20-step table check (default order,
                    // basic setting, start AAAAAAAAAA).
                    let rows = fk::step_table(series);
                    println!("Fialka {}: window positions, start + 20 steps", series.label());
                    for (i, row) in rows.iter().enumerate() {
                        println!("  {i:2} {row}");
                    }
                    match fk::published_step_table(series) {
                        Some(expected) => {
                            let exact = rows.iter().zip(expected.iter()).all(|(a, b)| a == b);
                            println!("matches Crypto Museum published 20-step table exactly: {exact}");
                        }
                        None => println!("lab series: no published table (seeded reconstruction)"),
                    }
                }
                _ => {
                    let d = fk::demo_series(seed, len, adjustable, series);
                    println!("Fialka M-125 (daily key seed {seed}) -- 10 rotors x 30 contacts, punched-card permutation, blocking-pin stepping");
                    println!("daily key: {}", key_line(&d));
                    println!("plain:  {}", fk::display(&d.plain[..d.plain.len().min(300)]));
                    println!("cipher: {}", fk::group5(&fk::display(&d.cipher[..d.cipher.len().min(300)])));
                    println!(
                        "self-enciphered letters in demo: {} of {} (magic circuit, theory 1/30)",
                        d.cipher.iter().zip(d.plain.iter()).filter(|(a, b)| a == b).count(),
                        d.plain.len()
                    );
                    println!("run `enigma fialka attack` for component/crib/annealing limits, `enigma fialka stats` for stepping/keyspace.");
                }
            }
        }
        "red" | "coral" | "jade" => {
            use enigma::japanese as jp;
            use enigma::purple as pu;
            let variant = match cmd {
                "red" => jp::VARIANT_RED,
                "coral" => jp::VARIANT_CORAL,
                _ => jp::VARIANT_JADE,
            };
            let sub = pos.first().map(|x| x.as_str()).unwrap_or("demo");
            let seed: u64 = map
                .get("seed")
                .and_then(|v| v.parse().ok())
                .unwrap_or(match variant {
                    jp::VARIANT_RED => 1931,
                    jp::VARIANT_CORAL => 1943,
                    _ => 1942,
                });
            let len: usize = map
                .get("len")
                .and_then(|v| v.parse().ok())
                .unwrap_or(2000)
                .clamp(50, 20000);
            let restarts: usize = map
                .get("restarts")
                .and_then(|v| v.parse().ok())
                .unwrap_or(3)
                .clamp(1, 200);
            let iters: usize = map
                .get("iters")
                .and_then(|v| v.parse().ok())
                .unwrap_or(20_000)
                .clamp(100, 500_000);
            match (variant, sub) {
                (_, "stats") => {
                    println!("Japanese colour family (nominal keyspace, conventions per row)");
                    for r in jp::family_rows() {
                        println!(
                            "{:<32} split {:<34} {} period {} plug log10 {:.2} setting log10 {:.2} total log10 {:.2} ({})",
                            r.name, r.split, r.banks, r.period, r.plug_log10, r.setting_log10,
                            r.total_log10, r.note
                        );
                    }
                }
                (jp::VARIANT_RED, "attack") => {
                    let start = Instant::now();
                    let a = jp::red_attack_demo(seed, len, restarts, iters);
                    println!(
                        "Red ciphertext-only attack (wiring+indicator known, plugboard unknown; NO sixes-identification stage -- set is AEIOUY), {len} chars, {restarts} restarts x {iters} iters ({:.2}s)",
                        start.elapsed().as_secs_f64()
                    );
                    println!(
                        "sixes plug {} (true {}), twenties plug {} (true {}), plug equivalent {} (literal {}; each group is fixed only up to a wheel shift)",
                        pu::letters_of(&a.result.six_plug),
                        pu::letters_of(&a.demo.key.six_plug),
                        pu::letters_of(&a.result.twenty_plug),
                        pu::letters_of(&a.demo.key.twenty_plug),
                        a.plug_equivalent,
                        a.plug_exact
                    );
                    println!("plaintext {:.1}% score {:.3}", a.match_pct, a.result.score);
                    println!("  true:      {}", pu::display(&a.demo.plain[..a.demo.plain.len().min(300)]));
                    println!("  decrypted: {}", pu::display(&a.result.plain[..a.result.plain.len().min(300)]));
                    let trials: usize = map.get("trials").and_then(|v| v.parse().ok()).unwrap_or(0);
                    if trials > 0 {
                        for r in jp::red_trials(seed, &[500, 1000, 2000], trials) {
                            println!(
                                "  red trials len {}: attack exact {}/{} mean match {:.1}%",
                                r.len, r.attack_exact, r.trials, r.mean_match_pct
                            );
                        }
                        for r in jp::purple_fixed_sixes_trials(seed, &[500, 1000, 2000], trials) {
                            println!(
                                "  purple-fixed-sixes trials len {}: attack exact {}/{} mean match {:.1}% (controlled: Purple machine, sixes fixed AEIOUY and known)",
                                r.len, r.attack_exact, r.trials, r.mean_match_pct
                            );
                        }
                        for r in pu::trials(seed, &[500, 1000, 2000], trials, true) {
                            println!(
                                "  purple trials len {}: sixes exact {}/{} attack exact {}/{} mean match {:.1}% (same seeds; purple screens 6 candidates)",
                                r.len, r.sixes_exact, r.trials, r.attack_exact, r.trials, r.mean_match_pct
                            );
                        }
                    }
                }
                (jp::VARIANT_CORAL, "attack") => {
                    let start = Instant::now();
                    let a = jp::coral_attack_demo(seed, len, restarts, iters);
                    println!(
                        "Coral ciphertext-only attack (wiring+setting known, plugboard unknown; no sixes foothold), {len} chars, {restarts} restarts x {iters} iters ({:.2}s)",
                        start.elapsed().as_secs_f64()
                    );
                    println!(
                        "plug {} (true {}, exact {})",
                        pu::letters_of(&a.result.plug),
                        pu::letters_of(&a.demo.key.plug),
                        a.plug_exact
                    );
                    println!("plaintext {:.1}% score {:.3}", a.match_pct, a.result.score);
                    println!("  true:      {}", pu::display(&a.demo.plain[..a.demo.plain.len().min(300)]));
                    println!("  decrypted: {}", pu::display(&a.result.plain[..a.result.plain.len().min(300)]));
                    let (starts, motion, sc, tried) = jp::coral_setting_search(&a.demo, 200);
                    println!(
                        "setting search (plugboard known, 200-char prefix): starts {:?} motion {:?} (true {:?} {:?}) score {:.3}, {} candidates",
                        starts, motion, a.demo.key.starts, a.demo.key.motion, sc, tried
                    );
                }
                (jp::VARIANT_JADE, "attack") => {
                    let d = jp::jade_demo(seed, len.max(100));
                    let start = Instant::now();
                    let r = jp::jade_crib_search(&d, 6);
                    println!(
                        "Jade crib setting search (Rattler scope: plugboard sequence known, 6-symbol crib {}), {} candidates ({:.2}s)",
                        jp::jade_display(&d.plain[..6]),
                        fmt_int(r.candidates as u128),
                        start.elapsed().as_secs_f64()
                    );
                    println!(
                        "stops {}, found starts {:?} motion {:?} (true {:?} {:?}, exact {})",
                        r.stops, r.starts, r.motion, d.key.starts, d.key.motion, r.exact
                    );
                }
                (jp::VARIANT_RED, _) => {
                    let d = jp::red_demo(seed, len);
                    let sixes_freq = d.cipher.iter().filter(|c| jp::RED_SIXES.contains(c)).count() as f64
                        / len as f64 * 100.0;
                    println!(
                        "Red 91-shiki Type A (seeded wiring+key, seed {seed}) -- half-rotor + 47-pin break wheel, sixes fixed AEIOUY"
                    );
                    println!(
                        "plugboard sixes {} | twenties {}; disabled teeth {:?} of removable {:?}; rotor start {} break start {}; period {} letters",
                        pu::letters_of(&d.key.six_plug),
                        pu::letters_of(&d.key.twenty_plug),
                        d.key.disabled,
                        d.wiring.removable,
                        d.key.rotor_start,
                        d.key.break_start,
                        fmt_int(jp::red_period(d.key.disabled.len()) as u128)
                    );
                    println!("sixes share of ciphertext {:.1}% (closure exact: AEIOUY encipher only to AEIOUY)", sixes_freq);
                    println!("plain:  {}", pu::display(&d.plain[..d.plain.len().min(300)]));
                    println!("cipher: {}", group5(&pu::display(&d.cipher[..d.cipher.len().min(300)])));
                    println!("run `enigma red attack --trials 6` for the Red-vs-Purple recovery-length comparison, `enigma red stats` for the family table.");
                }
                (jp::VARIANT_CORAL, _) => {
                    let d = jp::coral_demo(seed, len);
                    println!(
                        "Coral JNA-20 naval attaches (seeded wiring+key, seed {seed}) -- 3 banks x 26 circuits, metric stepping, NO alphabet split"
                    );
                    println!(
                        "plugboard {} starts {:?} motion fast/middle/slow {:?}; period 15,625 chars",
                        pu::letters_of(&d.key.plug), d.key.starts, d.key.motion
                    );
                    println!("plain:  {}", pu::display(&d.plain[..d.plain.len().min(300)]));
                    println!("cipher: {}", group5(&pu::display(&d.cipher[..d.cipher.len().min(300)])));
                    println!("run `enigma coral attack` for plugboard annealing + setting search, `enigma coral stats` for the family table.");
                }
                _ => {
                    let d = jp::jade_demo(seed, len);
                    let upper = d.cipher.iter().filter(|&&c| c >= 25).count() as f64 / len as f64 * 100.0;
                    println!(
                        "Jade JN-157 fleet (seeded wiring+key, seed {seed}) -- 5 banks x 25 circuits, 50 kana upper/lower (abstract symbols a-y/A-Y, synthetic plaintext)"
                    );
                    println!(
                        "plugboard (cipher side, 25 circuits) {} starts {:?} (banks 4-5 hand-set) motion {:?}; period 15,625 chars; upper-case share {:.1}%",
                        pu::letters_of(&d.key.plug), d.key.starts, d.key.motion, upper
                    );
                    println!("plain:  {}", jp::jade_display(&d.plain[..d.plain.len().min(300)]));
                    println!("cipher: {}", jp::jade_display(&d.cipher[..d.cipher.len().min(300)]));
                    println!("run `enigma jade attack` for the Rattler-scope crib setting search, `enigma jade stats` for the family table.");
                }
            }
        }
        "purple" => {
            use enigma::purple as pu;
            let sub = pos.first().map(|x| x.as_str()).unwrap_or("demo");
            let seed: u64 = map.get("seed").and_then(|v| v.parse().ok()).unwrap_or(1940);
            let len: usize = map
                .get("len")
                .and_then(|v| v.parse().ok())
                .unwrap_or(2000)
                .clamp(50, 20000);
            match sub {
                "encipher" => {
                    let text = map
                        .get("text")
                        .cloned()
                        .or_else(|| pos.get(1).cloned())
                        .unwrap_or_else(|| {
                            "THE AMBASSADOR HAS THE HONOUR TO INFORM THE DEPARTMENT".to_string()
                        });
                    let d = pu::encipher_text(seed, &text);
                    println!(
                        "Purple 97-shiki (seeded wiring+key, seed {seed}) indicator {} plugboard {}",
                        pu::indicator_string(&d.key),
                        pu::plug_string(&d.key.plug)
                    );
                    println!(
                        "sixes {} | twenties {}",
                        pu::letters_of(&d.key.plug[..6]),
                        pu::letters_of(&d.key.plug[6..])
                    );
                    println!("plain:  {}", pu::display(&d.plain));
                    println!("cipher: {}", group5(&pu::display(&d.cipher)));
                    let back = pu::decipher(&d.wiring, &d.key, &d.cipher);
                    println!(
                        "deciphered (reverse flow, same settings): {} (exact: {})",
                        pu::display(&back),
                        back == d.plain
                    );
                }
                "stats" => {
                    let n = len.max(2000);
                    let ss = pu::sixes_stats(seed, n);
                    let d = pu::demo(seed, 8);
                    let counts = pu::stepping_counts(&d.key.starts, &d.key.motion, pu::PERIOD);
                    let ks = pu::keyspace();
                    println!("Purple statistics, {n} chars (seed {seed})");
                    println!(
                        "sixes set {} (plugboard order {}): cipher freq {:.1}%, plain freq {:.1}%, AEIOUY plain freq {:.1}%",
                        pu::letters_of(&pu::sixes_set(&d.key.plug)),
                        pu::letters_of(&d.key.plug[..6]),
                        100.0 * ss.sixes_freq_cipher,
                        100.0 * ss.sixes_freq_plain,
                        100.0 * ss.vowel_freq_plain
                    );
                    println!("sixes/twenties closure (sixes encipher only to sixes): {}", ss.closure_ok);
                    println!("cipher letter counts: {:?}", ss.counts);
                    println!(
                        "stepping over one period {}: sixes {} fast {} ({:.2}%) middle {} ({:.2}%) slow {} ({:.3}%)",
                        fmt_int(pu::PERIOD as u128),
                        counts[0],
                        counts[1],
                        100.0 * counts[1] as f64 / pu::PERIOD as f64,
                        counts[2],
                        100.0 * counts[2] as f64 / pu::PERIOD as f64,
                        counts[3],
                        100.0 * counts[3] as f64 / pu::PERIOD as f64
                    );
                    println!(
                        "keyspace: plugboard 26! (log10 {:.1}) x starts {} x motion {} = log10 {:.1}; period {} chars",
                        ks.plugboard_log10,
                        fmt_int(ks.starts as u128),
                        ks.motion,
                        ks.total_log10,
                        fmt_int(pu::PERIOD as u128)
                    );
                }
                "attack" => {
                    let restarts: usize = map
                        .get("restarts")
                        .and_then(|v| v.parse().ok())
                        .unwrap_or(3)
                        .clamp(1, 200);
                    let iters: usize = map
                        .get("iters")
                        .and_then(|v| v.parse().ok())
                        .unwrap_or(20_000)
                        .clamp(100, 500_000);
                    let known = !map.contains_key("unknown-indicator");
                    let start = Instant::now();
                    let a = pu::attack_demo(seed, len, restarts, iters, known);
                    println!(
                        "Ciphertext-only attack (wiring known = SIS analogue; plugboard unknown; indicator {}), {len} chars, {restarts} restarts x {iters} iters ({:.2}s)",
                        if known { "known" } else { "UNKNOWN (joint search)" },
                        start.elapsed().as_secs_f64()
                    );
                    println!(
                        "stage 1 sixes set: found {} (true {}, exact {}), score {:.2} vs runner-up {:.2}",
                        pu::letters_of(&a.result.sixes_set),
                        pu::letters_of(&pu::sixes_set(&a.demo.key.plug)),
                        a.sixes_exact,
                        a.result.sixes_score,
                        a.result.runner_up_score
                    );
                    println!(
                        "stage 2 sixes order/start: {} start {} (true {} start {})",
                        pu::letters_of(&a.result.sixes_order),
                        a.result.sixes_start + 1,
                        pu::letters_of(&a.demo.key.plug[..6]),
                        a.demo.key.starts[0] + 1
                    );
                    println!(
                        "stage 3 plugboard: {} (true {}, exact {})",
                        pu::plug_string(&a.result.plug),
                        pu::plug_string(&a.demo.key.plug),
                        a.plug_exact
                    );
                    println!(
                        "starts {:?} motion {:?} (true {:?} {:?}; starts exact {}, motion exact {})",
                        a.result.starts, a.result.motion, a.demo.key.starts, a.demo.key.motion,
                        a.starts_exact, a.motion_exact
                    );
                    println!(
                        "plaintext {:.1}% score {:.3}; wrong-plugboard control {:.1}%",
                        a.match_pct, a.result.score, a.wrong_key_match_pct
                    );
                    println!("  true:      {}", pu::display(&a.demo.plain[..a.demo.plain.len().min(300)]));
                    println!("  decrypted: {}", pu::display(&a.result.plain[..a.result.plain.len().min(300)]));
                    let trials: usize = map.get("trials").and_then(|v| v.parse().ok()).unwrap_or(0);
                    if trials > 0 {
                        for r in pu::trials(seed, &[250, 500, 1000, 2000], trials, true) {
                            println!(
                                "  trials len {}: sixes exact {}/{} attack exact {}/{} mean match {:.1}%",
                                r.len, r.sixes_exact, r.trials, r.attack_exact, r.trials, r.mean_match_pct
                            );
                        }
                    }
                }
                _ => {
                    let d = pu::demo(seed, len);
                    println!(
                        "Purple 97-shiki Oubun Inji-ki (seeded wiring+key, seed {seed}) period {} chars",
                        fmt_int(pu::PERIOD as u128)
                    );
                    println!(
                        "indicator {} (sixes-twenties starts-motion) plugboard {}",
                        pu::indicator_string(&d.key),
                        pu::plug_string(&d.key.plug)
                    );
                    println!(
                        "sixes {} | twenties {}",
                        pu::letters_of(&d.key.plug[..6]),
                        pu::letters_of(&d.key.plug[6..])
                    );
                    println!("plain:  {}", pu::display(&d.plain[..d.plain.len().min(300)]));
                    println!(
                        "cipher: {}",
                        group5(&pu::display(&d.cipher[..d.cipher.len().min(300)]))
                    );
                    println!("run `enigma purple attack` for the ciphertext-only sixes/plugboard recovery, `enigma purple stats` for the sixes signature and stepping rates.");
                }
            }
        }
        "electronic" | "kl51" => {
            use enigma::electronic as el;
            let sub = pos.first().map(|x| x.as_str()).unwrap_or("demo");
            let seed: u64 = map.get("seed").and_then(|v| v.parse().ok()).unwrap_or(1978);
            let len: usize = map.get("len").and_then(|v| v.parse().ok()).unwrap_or(300).clamp(40, 40000);
            let mode = el::Mode::parse(map.get("mode").map(|s| s.as_str()).unwrap_or("geffe"));
            let head = "Electronic representative (KL-51 generation; NOT the classified KL-51 algorithm -- lab model: 3 LFSRs 23/17/29, primitive polys x^23+x^5+1 / x^17+x^3+1 / x^29+x^2+1)";
            match sub {
                "encipher" => {
                    let text = map.get("text").cloned()
                        .or_else(|| pos.get(1).cloned())
                        .unwrap_or_else(|| "COMBINED OPERATIONS BEGIN AT DAWN".to_string());
                    let d = el::encipher_text(seed, mode, &text);
                    let back = el::decipher(mode, &d.key, &d.cipher);
                    println!("{head}");
                    println!("mode {} ({}) key states {:?} (69 bits, seed {seed})", mode.name(), mode.label(), d.key.states);
                    println!("plain   {}", el::codes_text(&d.plain).replace('\n', " "));
                    println!("cipher  {} (shiftless ITA2)", enigma::lorenz::shiftless(&d.cipher));
                    println!("keystream {}", el::bits_string(&d.keystream[..d.keystream.len().min(120)]));
                    println!("deciphered matches plain: {}", back == d.plain);
                }
                "stats" => {
                    println!("{head}");
                    for m in [el::Mode::Geffe, el::Mode::AltStep] {
                        let b = el::bias_stats(seed, m, 200_000);
                        println!("{}: agree x1 {:.4} x2 {:.4} x3 {:.4} weight {:.4} delta-agree {:.4} (200,000 bits)",
                            m.name(), b.agree[0], b.agree[1], b.agree[2], b.weight, b.delta_agree);
                        let key = el::generate_key(seed);
                        let ks = el::keystream(m, &key, 8000);
                        let prof: Vec<String> = el::lc_profile(&ks, &[500, 1000, 2000, 4000, 8000])
                            .iter().map(|(n, l)| format!("{n}->{l}")).collect();
                        println!("{}: linear complexity profile {}", m.name(), prof.join(" "));
                    }
                    let dep = el::depth_stats(seed, el::Mode::Geffe);
                    println!("depth same key: P(c1=c2) {:.4} (random 0.0312); plain score true {:.3} wrong key {:.3}",
                        dep.zero_frac, dep.true_score, dep.wrong_key_score);
                    println!("keyspace (conventions stated)");
                    for r in el::keyspace_rows() {
                        println!("  {:<44} {:>24} log10 {:>6.2}  {}", r.name, r.total, r.log10, r.note);
                    }
                    println!("rotor -> electronic contrast");
                    for r in el::contrast_rows() {
                        println!("  {:<52} period {:<38} log10 {:>6.2}  {}", r.name, r.period, r.keyspace_log10, r.attack);
                    }
                    let trials: usize = map.get("trials").and_then(|v| v.parse().ok()).unwrap_or(10).clamp(1, 40);
                    println!("correlation success curve (R2 recovery, {trials} seeded trials per length)");
                    for (nbits, ok, t) in el::correlation_curve(seed, trials) {
                        println!("  {nbits:>4} keystream bits: exact {ok}/{t}");
                    }
                }
                "attack" => {
                    println!("{head}");
                    let bm_g = el::bm_attack(seed, el::Mode::Geffe, 2200, 1000);
                    println!("Berlekamp-Massey geffe: train {} known keystream bits ({} ITA2 chars), LC {}, predict {:.1}% of next {} bits",
                        bm_g.train_bits, bm_g.train_bits / 5, bm_g.lc, bm_g.predict_match_pct, bm_g.predict_bits);
                    let bm_a = el::bm_attack(seed, el::Mode::AltStep, 4000, 1000);
                    println!("Berlekamp-Massey altstep: train {} bits, LC {}, predict {:.1}% (chance)",
                        bm_a.train_bits, bm_a.lc, bm_a.predict_match_pct);
                    let corr = el::correlation_attack(seed, len);
                    println!("correlation divide-and-conquer (geffe): {} R2 candidates, {len} keystream bits, found {} true {} exact {}, agreement {:.3}, wrong-state agreement {:.3}",
                        corr.candidates, corr.found_state, corr.true_state, corr.exact, corr.agreement, corr.wrong_agreement);
                    println!("scope: R2 (17-bit) recovered; R3 (29-bit) exhaustive is 2^29 candidates and the selector is not correlation-visible -- stated limit, BM known-plaintext is the devastating attack");
                }
                _ => {
                    let d = el::demo(seed, mode, len);
                    let back = el::decipher(mode, &d.key, &d.cipher);
                    println!("{head}");
                    println!("mode {} ({}) key states {:?} (69 bits, seed {seed}); Geffe period {}",
                        mode.name(), mode.label(), d.key.states, fmt_int(el::geffe_period()));
                    println!("plain   {}", el::codes_text(&d.plain[..d.plain.len().min(300)]).replace('\n', " "));
                    println!("cipher  {} (shiftless ITA2)", enigma::lorenz::shiftless(&d.cipher[..d.cipher.len().min(300)]));
                    println!("keystream {}", el::bits_string(&d.keystream[..120]));
                    println!("round trip exact: {}; run `enigma electronic attack` / `stats`", back == d.plain);
                }
            }
        }
        "a51" => {
            use enigma::massmarket as mm;
            let sub = pos.first().map(|x| x.as_str()).unwrap_or("demo");
            let seed: u64 = map.get("seed").and_then(|v| v.parse().ok()).unwrap_or(1987);
            let head = "A5/1 GSM (1987 design, leaked 1994, Briceno-Goldberg-Wagner 1999; 3 LFSRs 19/22/23 majority clocking, 64-bit Kc + 22-bit frame, 100 warm-up clocks, 228 bits/frame)";
            match sub {
                "encipher" => {
                    let text = map.get("text").cloned()
                        .or_else(|| pos.get(1).cloned())
                        .unwrap_or_else(|| "HELLO GSM THIS CALL IS ENCRYPTED WITH A51".to_string());
                    let d = mm::a51_demo(seed, &text);
                    let (back, _) = mm::a51_crypt(&d.key, d.frame, &d.cipher);
                    println!("{head}");
                    println!("key {} frame {} (seed {seed})", mm::hex_bytes(&d.key), d.frame);
                    println!("plain   {}", String::from_utf8_lossy(&d.plain));
                    println!("cipher  {}", mm::hex_bytes(&d.cipher));
                    println!("A->B burst {}  B->A burst {}", mm::hex_bytes(&d.atob), mm::hex_bytes(&d.btoa));
                    println!("deciphered matches plain: {}", back == d.plain);
                }
                "stats" => {
                    println!("{head}");
                    let st = mm::a51_stats(seed, 200_000);
                    println!("clock rates {:.4}/{:.4}/{:.4} (theory 0.75), all-three {:.4} (theory 0.25), weight {:.4}, delta-agree {:.4} (200,000 bits)",
                        st.clock_rates[0], st.clock_rates[1], st.clock_rates[2],
                        st.all_three_rate, st.weight, st.delta_agree);
                    let prof: Vec<String> = st.lc.iter().map(|(n, l)| format!("{n}->{l}")).collect();
                    println!("linear complexity profile {} (~N/2, no Geffe plateau)", prof.join(" "));
                    println!("wrong-key keystream match {:.1}% (chance 50%)", st.wrong_key_match_pct);
                    println!("keyspace (conventions stated)");
                    for r in mm::massmarket_keyspace_rows() {
                        println!("  {:<52} {:>24} log10 {:>6.2}  {}", r.name, r.total, r.log10, r.note);
                    }
                    println!("mass-market contrast");
                    for r in mm::massmarket_contrast_rows() {
                        println!("  {:<52} key {:<28} period {:<44} LC {:<16} {}", r.name, r.key_bits, r.period, r.lc, r.attack);
                    }
                }
                "attack" => {
                    println!("{head}");
                    println!("guess-and-determine component (scope: R1+R2 post-warm-up states given, recover R3 from 228 keystream bits (both bursts; survivors are equivalent states), full 2^23 search)...");
                    let t0 = Instant::now();
                    let comp = mm::a51_guess_r3_chunk(seed, 0, 1 << 23, 228);
                    println!("  {} candidates, survivors {:?}, true R3 {}, unique {}, all equivalent (identical future keystream) {}, {:.2}s",
                        comp.candidates, comp.survivors, comp.true_r3, comp.exact, comp.equivalent, t0.elapsed().as_secs_f64());
                    let table_bits: usize = map.get("table-bits").and_then(|v| v.parse().ok()).unwrap_or(17).clamp(10, 20);
                    println!("time-memory tradeoff demo (labelled small scale: 2^{table_bits} table, 32-bit fingerprint, frame 0)...");
                    let t0 = Instant::now();
                    let tmto = mm::a51_tmto(seed, table_bits);
                    println!("  {} entries, {} distinct fingerprints, {} collisions, in-table lookup exact {}, outside miss {}, build+lookup {:.2}s",
                        tmto.table_entries, tmto.distinct_fingerprints, tmto.collisions,
                        tmto.hit_exact, tmto.miss_outside, t0.elapsed().as_secs_f64());
                    println!("scope: production A5/1 fell to BSW 2000 time-memory tradeoff (about 2^48 precomputation) and Nohl 2009 rainbow tables (about 2 TB); full 64-bit key recovery is not claimed here. A5/2 export variant and COMP128 54-bit weakening documented in docs/MODEL.md");
                }
                _ => {
                    let d = mm::a51_demo(seed, "HELLO GSM THIS CALL IS ENCRYPTED WITH A51");
                    let (vstages, vab, vba) = mm::a51_test_vector();
                    println!("{head}");
                    println!("key {} frame {} (seed {seed})", mm::hex_bytes(&d.key), d.frame);
                    println!("stages after key {:05x}/{:06x}/{:06x} after frame {:05x}/{:06x}/{:06x} after warm-up {:05x}/{:06x}/{:06x}",
                        d.stages[0][0], d.stages[0][1], d.stages[0][2],
                        d.stages[1][0], d.stages[1][1], d.stages[1][2],
                        d.stages[2][0], d.stages[2][1], d.stages[2][2]);
                    println!("A->B burst {}  B->A burst {}", mm::hex_bytes(&d.atob), mm::hex_bytes(&d.btoa));
                    println!("published BGW vector: key 1223456789abcdef frame 308 stages {:05x}/{:06x}/{:06x} {:05x}/{:06x}/{:06x} {:05x}/{:06x}/{:06x} A->B {} B->A {} (exact, anchor)",
                        vstages[0][0], vstages[0][1], vstages[0][2],
                        vstages[1][0], vstages[1][1], vstages[1][2],
                        vstages[2][0], vstages[2][1], vstages[2][2],
                        mm::hex_bytes(&vab), mm::hex_bytes(&vba));
                    println!("run `enigma a51 attack` / `stats`");
                }
            }
        }
        "e0" => {
            use enigma::massmarket as mm;
            let sub = pos.first().map(|x| x.as_str()).unwrap_or("demo");
            let seed: u64 = map.get("seed").and_then(|v| v.parse().ok()).unwrap_or(1998);
            let eff_len: usize = map.get("eff-len").and_then(|v| v.parse().ok()).unwrap_or(16).clamp(1, 16);
            let head = "E0 Bluetooth BR/EDR (Core Specification Vol 2 Part H; 4 LFSRs 25/31/33/39, summation combiner with blend registers, 128-bit key + 48-bit address + 26-bit clock, 240-clock per-packet setup)";
            match sub {
                "encipher" => {
                    let text = map.get("text").cloned()
                        .or_else(|| pos.get(1).cloned())
                        .unwrap_or_else(|| "Bluetooth E0 demo packet payload".to_string());
                    let d = mm::e0_demo(seed, eff_len, &text);
                    println!("{head}");
                    println!("K_enc {:032x} eff-len {} K_session {:032x} addr {} clk {} (seed {seed})",
                        d.k_enc, d.eff_len, d.k_session, mm::hex_bytes(&d.addr), d.clk);
                    println!("plain   {}", String::from_utf8_lossy(&d.plain));
                    println!("cipher  {}", mm::hex_bytes(&d.cipher));
                    println!("keystream {}", mm::hex_bytes(&d.keystream));
                }
                "stats" => {
                    println!("{head}");
                    let st = mm::e0_stats(seed, 200_000);
                    println!("combiner agree x1..x4 {:.4}/{:.4}/{:.4}/{:.4}, xor agree {:.4}, weight {:.4} (200,000 bits; no Geffe 0.75 correlation)",
                        st.agree[0], st.agree[1], st.agree[2], st.agree[3], st.xor_agree, st.weight);
                    println!("blend c distribution {:.4}/{:.4}/{:.4}/{:.4}", st.c_dist[0], st.c_dist[1], st.c_dist[2], st.c_dist[3]);
                    let prof: Vec<String> = st.lc.iter().map(|(n, l)| format!("{n}->{l}")).collect();
                    println!("linear complexity profile {} (~N/2)", prof.join(" "));
                    println!("register period (lcm, exact) {}", fmt_int(mm::e0_register_period()));
                    println!("wrong-key keystream match {:.1}% (chance 50%)", st.wrong_key_match_pct);
                    println!("keyspace (conventions stated)");
                    for r in mm::massmarket_keyspace_rows() {
                        println!("  {:<52} {:>24} log10 {:>6.2}  {}", r.name, r.total, r.log10, r.note);
                    }
                    println!("mass-market contrast");
                    for r in mm::massmarket_contrast_rows() {
                        println!("  {:<52} key {:<28} period {:<44} LC {:<16} {}", r.name, r.key_bits, r.period, r.lc, r.attack);
                    }
                }
                "attack" => {
                    println!("{head}");
                    println!("KNOB enumeration (scope: address/clock public, 64 known keystream bits, effective length forced down)...");
                    let t0 = Instant::now();
                    let k1 = mm::e0_knob_chunk(seed, 1, 0, 256);
                    println!("  1 byte: {} candidates, survivors {:?}, true remainder {}, exact {}, {:.2}s",
                        k1.candidates, k1.survivors, k1.true_remainder, k1.exact, t0.elapsed().as_secs_f64());
                    let t0 = Instant::now();
                    let k2 = mm::e0_knob_chunk(seed, 2, 0, 65536);
                    println!("  2 bytes: {} candidates, survivors {:?}, true remainder {}, exact {}, {:.2}s",
                        k2.candidates, k2.survivors, k2.true_remainder, k2.exact, t0.elapsed().as_secs_f64());
                    println!("component guess-and-determine (scope: LFSR2-4 + blend registers given, recover LFSR1 from 64 keystream bits, full 2^25 search)...");
                    let t0 = Instant::now();
                    let comp = mm::e0_guess_r1_chunk(seed, 0, 1 << 25, 64);
                    println!("  {} candidates, survivors {:?}, true LFSR1 {}, exact {}, {:.2}s",
                        comp.candidates, comp.survivors, comp.true_r1, comp.exact, t0.elapsed().as_secs_f64());
                    println!("scope: at full 16-byte effective length E0's published attacks are conditional correlation over many frames (Lu-Meier-Vaudenay 2005, about 2^38 work); not claimed here. KNOB (2019) is the protocol failure: unprotected negotiation forced 1-byte keys");
                }
                _ => {
                    let d = mm::e0_demo(seed, eff_len, "Bluetooth E0 demo packet payload");
                    let (vtrace, vks) = mm::e0_test_vector();
                    println!("{head}");
                    println!("K_enc {:032x} eff-len {} K_session {:032x} addr {} clk {} (seed {seed})",
                        d.k_enc, d.eff_len, d.k_session, mm::hex_bytes(&d.addr), d.clk);
                    println!("loaded registers {:x}/{:x}/{:x}/{:x} (parallel-load octets {})",
                        d.trace.loaded[0], d.trace.loaded[1], d.trace.loaded[2], d.trace.loaded[3],
                        mm::hex_bytes(&d.trace.z_octets));
                    println!("keystream {}", mm::hex_bytes(&d.keystream));
                    println!("specification sample set 4: loaded {:x}/{:x}/{:x}/{:x} Z {} keystream {} (exact, anchor)",
                        vtrace.loaded[0], vtrace.loaded[1], vtrace.loaded[2], vtrace.loaded[3],
                        mm::hex_bytes(&vtrace.z_octets), mm::hex_bytes(&vks));
                    println!("run `enigma e0 attack` / `stats`");
                }
            }
        }
        "a52" => {
            use enigma::massmarket as mm;
            let sub = pos.first().map(|x| x.as_str()).unwrap_or("demo");
            let seed: u64 = map.get("seed").and_then(|v| v.parse().ok()).unwrap_or(1999);
            let head = "A5/2 GSM export variant (deliberately weaker; R1/R2/R3 as A5/1, clocking controlled by separable 17-bit R4, majority output delayed one clock, forced bits on last frame load, 100 warm-up clocks, 228 bits/frame; BGW 1999)";
            match sub {
                "encipher" => {
                    let text = map.get("text").cloned()
                        .or_else(|| pos.get(1).cloned())
                        .unwrap_or_else(|| "HELLO GSM THIS CALL USES THE EXPORT CIPHER".to_string());
                    let d = mm::a52_demo(seed, &text);
                    let (back, _) = mm::a52_crypt(&d.key, d.frame, &d.cipher);
                    println!("{head}");
                    println!("key {} frame {} (seed {seed})", mm::hex_bytes(&d.key), d.frame);
                    println!("plain   {}", String::from_utf8_lossy(&d.plain));
                    println!("cipher  {}", mm::hex_bytes(&d.cipher));
                    println!("A->B burst {}  B->A burst {}", mm::hex_bytes(&d.atob), mm::hex_bytes(&d.btoa));
                    println!("deciphered matches plain: {}", back == d.plain);
                }
                "stats" => {
                    println!("{head}");
                    let st = mm::a52_stats(seed, 200_000);
                    println!("clock rates {:.4}/{:.4}/{:.4} (theory 0.75), all-three {:.4}, weight {:.4}, delta-agree {:.4} (200,000 bits)",
                        st.clock_rates[0], st.clock_rates[1], st.clock_rates[2],
                        st.all_three_rate, st.weight, st.delta_agree);
                    println!("schedule agreement same R4 {:.4} (separable: exactly 1), different R4 {:.4} (10,000 clocks)",
                        st.schedule_same_r4, st.schedule_diff_r4);
                    let prof: Vec<String> = st.lc.iter().map(|(n, l)| format!("{n}->{l}")).collect();
                    println!("linear complexity profile {} (~N/2)", prof.join(" "));
                    let q = mm::a52_quadratic_system(seed);
                    println!("quadratic system with R4 guessed: {} equations (one per keystream bit, checked at the true state: {}), {} monomials ({} linear, {} quadratic) over {} unknown bits -- naive linearization underdetermined",
                        q.equations, q.verified, q.monomials, q.linear_vars, q.quadratic_terms, q.unknown_bits);
                    println!("wrong-key keystream match {:.1}% (chance 50%)", st.wrong_key_match_pct);
                    println!("GSM weakening keyspace");
                    for r in mm::gsm_weakening_keyspace_rows() {
                        println!("  {:<52} {:>24} log10 {:>6.2}  {}", r.name, r.total, r.log10, r.note);
                    }
                    println!("GSM weakening contrast");
                    for r in mm::gsm_weakening_contrast_rows() {
                        println!("  {:<34} nominal {:<28} effective {:<38} {}", r.name, r.nominal, r.effective, r.attack);
                    }
                }
                "attack" => {
                    println!("{head}");
                    println!("hinge guess-and-determine (scope: R1/R2/R3 + delay given, recover clock controller R4 from 114 keystream bits, full 2^17 search)...");
                    let t0 = Instant::now();
                    let r4 = mm::a52_guess_r4_chunk(seed, 0, 1 << 17, 114);
                    println!("  {} candidates, survivors {:?}, true R4 {}, exact {}, {:.2}s",
                        r4.candidates, r4.survivors, r4.true_state, r4.exact, t0.elapsed().as_secs_f64());
                    println!("component (scope: R2/R3/R4 + delay given, schedule known, recover R1, full 2^19 search)...");
                    let t0 = Instant::now();
                    let r1 = mm::a52_guess_r1_chunk(seed, 0, 1 << 19, 114);
                    println!("  {} candidates, survivors {:?}, true R1 {}, exact {}, {:.2}s",
                        r1.candidates, r1.survivors, r1.true_state, r1.exact, t0.elapsed().as_secs_f64());
                    let q = mm::a52_quadratic_system(seed);
                    println!("quadratic system (R4 guessed): {} equations / {} monomials over {} unknown bits; naive linearization underdetermined",
                        q.equations, q.monomials, q.unknown_bits);
                    println!("scope: production A5/2 fell to real-time ciphertext-only attack (Barkan-Biham-Keller 2003, about 2^16 work; announced 1999 at 16-bit work factor) by guessing R4 and solving the quadratic system with their refinement. Full key recovery is not claimed here; the hinge and system size are measured");
                }
                _ => {
                    let d = mm::a52_demo(seed, "HELLO GSM THIS CALL USES THE EXPORT CIPHER");
                    let (vstages, vab, vba) = mm::a52_test_vector();
                    println!("{head}");
                    println!("key {} frame {} (seed {seed})", mm::hex_bytes(&d.key), d.frame);
                    println!("stages after key {:05x}/{:06x}/{:06x}/{:05x} after frame {:05x}/{:06x}/{:06x}/{:05x} after warm-up {:05x}/{:06x}/{:06x}/{:05x}",
                        d.stages[0][0], d.stages[0][1], d.stages[0][2], d.stages[0][3],
                        d.stages[1][0], d.stages[1][1], d.stages[1][2], d.stages[1][3],
                        d.stages[2][0], d.stages[2][1], d.stages[2][2], d.stages[2][3]);
                    println!("A->B burst {}  B->A burst {}", mm::hex_bytes(&d.atob), mm::hex_bytes(&d.btoa));
                    println!("published BGW vector: key 00fcffffffffffff frame 33 warm {:05x}/{:06x}/{:06x}/{:05x} A->B {} B->A {} (exact, anchor)",
                        vstages[2][0], vstages[2][1], vstages[2][2], vstages[2][3],
                        mm::hex_bytes(&vab), mm::hex_bytes(&vba));
                    println!("run `enigma a52 attack` / `stats`");
                }
            }
        }
        "comp128" => {
            use enigma::massmarket as mm;
            let sub = pos.first().map(|x| x.as_str()).unwrap_or("demo");
            let seed: u64 = map.get("seed").and_then(|v| v.parse().ok()).unwrap_or(1998);
            let head = "COMP128-1 GSM A3/A8 (Ki 128 bits + RAND 128 bits, 8 butterfly-compression rounds, SRES 32 bits, Kc last 54 bits + ten zero bits; leaked 1988 study, BGW 1998)";
            match sub {
                "encipher" => {
                    // A3/A8 is not a cipher; show the triplet
                    // and the Kc keying an A5/1 frame.
                    let d = mm::comp128_demo(seed);
                    let (ab, ba, _) = mm::a51_frame_keystream(&d.kc, 0x2a3);
                    println!("{head}");
                    println!("Ki {} RAND {} (seed {seed})", mm::hex_bytes(&d.ki), mm::hex_bytes(&d.rand));
                    println!("SRES {} Kc {} (low 10 bits zero: 54-bit entropy)", mm::hex_bytes(&d.sres), mm::hex_bytes(&d.kc));
                    println!("Kc keying A5/1 frame 675: A->B {} B->A {}", mm::hex_bytes(&ab), mm::hex_bytes(&ba));
                }
                "stats" => {
                    println!("{head}");
                    let cs = mm::comp128_stats(seed, 200);
                    println!("{} trials: Kc low 10 bits always zero {}, diffusion {:.1} of 86 output bits per RAND bit flip, wrong-Ki SRES agreement {:.1} of 32, narrow-pipe max byte {}",
                        cs.trials, cs.kc_low10_always_zero, cs.diffusion_bits, cs.wrong_ki_sres_agree, cs.narrow_pipe_max);
                    println!("GSM weakening keyspace");
                    for r in mm::gsm_weakening_keyspace_rows() {
                        println!("  {:<52} {:>24} log10 {:>6.2}  {}", r.name, r.total, r.log10, r.note);
                    }
                    println!("GSM weakening contrast");
                    for r in mm::gsm_weakening_contrast_rows() {
                        println!("  {:<34} nominal {:<28} effective {:<38} {}", r.name, r.nominal, r.effective, r.attack);
                    }
                }
                "attack" => {
                    println!("{head}");
                    println!("chosen-RAND SRES birthday (scope: Ki fixed seeded, only SRES answers used, RAND = counter)...");
                    let t0 = Instant::now();
                    let bd = mm::comp128_birthday(seed, 400_000);
                    println!("  collision at query {} (first {}), SRES {}, found {}, {:.2}s (32-bit response: birthday scale about 2^16)",
                        bd.queries, bd.first_query, mm::hex_bytes(&bd.collision_sres), bd.found, t0.elapsed().as_secs_f64());
                    println!("Kc enumeration component (scope: frame + 64 keystream bits known, top 40 of 54 Kc bits given, enumerate 14)...");
                    let t0 = Instant::now();
                    let en = mm::comp128_kc_enum_chunk(seed, 14, 0, 1 << 14);
                    println!("  {} candidates, survivors {:?}, true low {}, exact {}, {:.2}s",
                        en.candidates, en.survivors, en.true_low, en.exact, t0.elapsed().as_secs_f64());
                    println!("scope: full Kc search is 2^54 (factor 1,024 below nominal 2^64) by truncation arithmetic; SIM cloning via structured chosen-RAND collisions leaking Ki (Wagner-Goldberg 1998, about 2^17.5 challenges) is cited, not claimed. COMP128-2 keeps the 54-bit Kc, COMP128-3 generates all 64 bits (noted, not modelled)");
                }
                _ => {
                    let d = mm::comp128_demo(seed);
                    let ((vsres, vkc), vsres2) = mm::comp128_test_vectors();
                    println!("{head}");
                    println!("Ki {} RAND {} (seed {seed})", mm::hex_bytes(&d.ki), mm::hex_bytes(&d.rand));
                    println!("SRES {} Kc {} (low 10 bits zero)", mm::hex_bytes(&d.sres), mm::hex_bytes(&d.kc));
                    println!("final nibbles {}", d.final_nibbles.iter().map(|n| format!("{n:x}")).collect::<Vec<_>>().join(""));
                    println!("published vectors: Ki=RAND=00112233...eeff SRES {} Kc {}; second pair SRES {} (exact, anchor)",
                        mm::hex_bytes(&vsres), mm::hex_bytes(&vkc), mm::hex_bytes(&vsres2));
                    println!("run `enigma comp128 attack` / `stats`");
                }
            }
        }
        "chacha" => {
            use enigma::chacha as cc;
            let sub = pos.first().map(|x| x.as_str()).unwrap_or("demo");
            let seed: u64 = map
                .get("seed")
                .and_then(|v| v.parse().ok())
                .unwrap_or(cc::DEFAULT_SEED);
            let rounds: usize = map
                .get("rounds")
                .and_then(|v| v.parse().ok())
                .unwrap_or(20)
                .clamp(1, 20);
            let head = "ChaCha20 attack angle only (Bernstein 2008; RFC 8439; construction trace is Boyko's Cryptographer repo -- not duplicated here)";
            match sub {
                "encipher" => {
                    let text = map
                        .get("text")
                        .cloned()
                        .or_else(|| pos.get(1).cloned())
                        .unwrap_or_else(|| {
                            "HELLO CHACHA THIS MESSAGE USES A FRESH NONCE".to_string()
                        });
                    let d = cc::demo(seed, &text, rounds);
                    let back =
                        cc::crypt_rounds(&d.key, &d.nonce, d.counter, &d.cipher, rounds);
                    println!("{head}");
                    println!(
                        "key {} nonce {} counter {} rounds {} (seed {seed})",
                        cc::hex(&d.key),
                        cc::hex(&d.nonce),
                        d.counter,
                        d.rounds
                    );
                    println!("plain   {}", String::from_utf8_lossy(&d.plain));
                    println!("cipher  {}", cc::hex(&d.cipher));
                    println!("keystream {}", cc::hex(&d.keystream));
                    println!("deciphered matches plain: {}", back == d.plain);
                    if rounds < 20 {
                        println!("note: ChaCha{rounds} is a reduced-round variant for measurement; deployed ChaCha20 uses 20 rounds");
                    }
                }
                "compare" => print_salsa_chacha_compare(seed),
                "reduced" => print_reduced(seed),
                "stats" => {
                    println!("{head}");
                    let st = cc::stats(seed, 200_000);
                    println!(
                        "weight {:.4} delta-agree {:.4} lag max bias {:.4} (200,000 bits)",
                        st.weight, st.delta_agree, st.lag_max_bias
                    );
                    let prof: Vec<String> =
                        st.lc.iter().map(|(n, l)| format!("{n}->{l}")).collect();
                    println!(
                        "linear complexity profile {} (~N/2, no Geffe plateau at 1087)",
                        prof.join(" ")
                    );
                    println!(
                        "BM: train {} bits (LC {}) predict {} bits at {:.1}% (chance 50%; Geffe 100%)",
                        st.bm_train_bits, st.bm_lc, st.bm_predict_bits, st.bm_predict_pct
                    );
                    println!(
                        "input-output max correlation bias {:.4} over 256 key bits ({} samples); wrong-key match {:.1}%",
                        st.io_max_bias, st.io_samples, st.wrong_key_match_pct
                    );
                    println!("keyspace (conventions stated)");
                    for r in cc::chacha_keyspace_rows() {
                        println!(
                            "  {:<52} {:>24} log10 {:>6.2}  {}",
                            r.name, r.total, r.log10, r.note
                        );
                    }
                    println!("modern contrast (lab instruments)");
                    for r in cc::modern_contrast_rows() {
                        println!(
                            "  {}\n    LC {} | correlation {} | BM {} | diffusion {}\n    attack: {}",
                            r.name, r.lc, r.correlation, r.bm_prediction, r.diffusion,
                            r.attack
                        );
                    }
                }
                "attack" => {
                    println!("{head}");
                    println!("avalanche: flip one random key bit, mean output bits flipped of 512 (512 trials)...");
                    let t0 = Instant::now();
                    let av = cc::avalanche(seed, 512);
                    for r in &av {
                        println!(
                            "  rounds {:>2}: {:6.1} bits ({:.3} of output)",
                            r.rounds,
                            r.mean_bits,
                            r.mean_bits / 512.0
                        );
                    }
                    println!(
                        "  saturation (>=250 bits) at round {:?}; ideal 256. Mean Hamming is coarse -- bias scan next ({:.2}s)",
                        cc::avalanche_saturation(&av, 250.0),
                        t0.elapsed().as_secs_f64()
                    );
                    println!("reduced-round differential bias: flip nonce bit 0, key random/unknown, scan 512 output bits (16,384 samples/round)...");
                    let t0 = Instant::now();
                    for b in cc::bias_scan(seed, 16_384, 8) {
                        println!(
                            "  rounds {}: max bias {:.4} at output bit {} (word {} bit {}), mean |bias| {:.4}, noise floor {:.4}",
                            b.rounds,
                            b.max_bias,
                            b.max_bit,
                            b.max_bit / 32,
                            b.max_bit % 32,
                            b.mean_abs_bias,
                            b.noise_floor
                        );
                    }
                    println!(
                        "  scope: one input difference, single output bits. Published differential-linear literature reaches about ChaCha7 at infeasible complexity (cited, not claimed) ({:.2}s)",
                        t0.elapsed().as_secs_f64()
                    );
                    let st = cc::stats(seed, 200_000);
                    println!(
                        "BM/correlation failure: LC profile {:?}, BM predict {:.1}% from {} known bits, lag bias {:.4}, input-output bias {:.4}",
                        st.lc, st.bm_predict_pct, st.bm_train_bits, st.lag_max_bias,
                        st.io_max_bias
                    );
                    let ru = cc::reuse_demo(seed);
                    println!("nonce reuse (same key+nonce+counter): the one total break, protocol not cipher");
                    println!("  P1 {}", String::from_utf8_lossy(&ru.plain1));
                    println!("  P2 {}", String::from_utf8_lossy(&ru.plain2));
                    println!(
                        "  C1 xor C2 == P1 xor P2 exact: {}",
                        ru.identity_exact
                    );
                    println!(
                        "  crib {:?} dragged: best offset {} (true {}), recovered {:?} (true {:?}), score {} vs second {}",
                        ru.crib,
                        ru.drag_best_offset,
                        ru.crib_offset,
                        String::from_utf8_lossy(&ru.drag_recovered),
                        String::from_utf8_lossy(&ru.drag_true_fragment),
                        ru.drag_score,
                        ru.drag_second_score
                    );
                    println!(
                        "  known P1 recovers P2 {:.1}%; wrong-nonce control best score {} printable {:.2}",
                        ru.known_plain_recovery_pct, ru.control_best_score,
                        ru.control_printable_frac
                    );
                }
                _ => {
                    let d = cc::demo(
                        seed,
                        "HELLO CHACHA THIS MESSAGE USES A FRESH NONCE",
                        rounds,
                    );
                    println!("{head}");
                    println!(
                        "key {} nonce {} counter {} rounds {} (seed {seed})",
                        cc::hex(&d.key),
                        cc::hex(&d.nonce),
                        d.counter,
                        d.rounds
                    );
                    println!("initial state (constants | key | counter | nonce; trace in Cryptographer, not here)");
                    for row in d.state.chunks(4) {
                        println!(
                            "  {}",
                            row.iter()
                                .map(|w| format!("{w:08x}"))
                                .collect::<Vec<_>>()
                                .join(" ")
                        );
                    }
                    println!("plain   {}", String::from_utf8_lossy(&d.plain));
                    println!("cipher  {}", cc::hex(&d.cipher));
                    println!(
                        "RFC 8439 vectors (exact, anchors): 2.3.2 block {}; A.1#1 {}; 2.4.2 cipher {}... (114 bytes)",
                        cc::hex(&cc::rfc_block_vector()),
                        cc::hex(&cc::rfc_zero_vector()),
                        &cc::hex(&cc::rfc_encryption_vector())[..64]
                    );
                    println!("run `enigma chacha attack` / `stats`");
                }
            }
        }
        "poly1305" | "aead" => {
            use enigma::poly1305 as pp;
            let sub = pos.first().map(|x| x.as_str()).unwrap_or("demo");
            let seed: u64 = map
                .get("seed")
                .and_then(|v| v.parse().ok())
                .unwrap_or(pp::DEFAULT_SEED);
            let head = "Poly1305 forgery angle + ChaCha20-Poly1305 AEAD (Bernstein 2005; RFC 8439 2.5-2.8; construction trace is Boyko's Cryptographer repo -- not duplicated here)";
            match sub {
                "encipher" => {
                    let text = map
                        .get("text")
                        .cloned()
                        .or_else(|| pos.get(1).cloned())
                        .unwrap_or_else(|| {
                            "HELLO AEAD THIS MESSAGE USES A FRESH NONCE".to_string()
                        });
                    let d = pp::demo(seed, &text);
                    let (r, s) = pp::split_key(&d.sealed.one_time_key);
                    println!("{head}");
                    println!(
                        "key {} nonce {} (seed {seed})",
                        pp::hex(&d.key),
                        pp::hex(&d.nonce)
                    );
                    println!("aad     {}", String::from_utf8_lossy(&d.aad));
                    println!(
                        "one-time key (ChaCha counter 0) {}",
                        pp::hex(&d.sealed.one_time_key)
                    );
                    println!("r (clamped) {}  s {}", pp::fe_hex(&r), pp::hex(&s));
                    println!("plain   {}", String::from_utf8_lossy(&d.plain));
                    println!("cipher  {}", pp::hex(&d.sealed.ciphertext));
                    println!(
                        "tag     {}  (MAC input {} bytes: AAD||pad||ct||pad||lengths)",
                        pp::hex(&d.sealed.tag),
                        d.sealed.mac_input.len()
                    );
                    println!(
                        "opened exact: {}; rejected: tamper-ct {} tamper-tag {} tamper-aad {} wrong-key {} wrong-nonce {}",
                        d.opened_ok, d.tamper_ct_rejected, d.tamper_tag_rejected,
                        d.tamper_aad_rejected, d.wrong_key_rejected, d.wrong_nonce_rejected
                    );
                }
                "stats" => {
                    println!("{head}");
                    let st = pp::stats(seed);
                    println!(
                        "clamp clears {} bits: r < 2^124 with {} bits of entropy (2^106 clamped values)",
                        st.clamp_bits_cleared, st.r_entropy_bits
                    );
                    println!("forgery bound, one attempt, messages <= L bytes: 8*ceil(L/16)/2^106 (Bernstein)");
                    for (len, log2bound) in &st.bound_rows {
                        println!("  L={len:>6} bytes: bound 2^{log2bound:.1}");
                    }
                    println!(
                        "truncated-tag guessing measured: {}-bit tag, {} guesses, {} successes (expected {:.1} at 2^-{})",
                        st.guess12.tag_bits, st.guess12.trials, st.guess12.successes,
                        st.guess12.expected, st.guess12.tag_bits
                    );
                    println!(
                        "controls rejected: wrong-key {} wrong-tag {} tamper {}",
                        st.wrong_key_reject, st.wrong_tag_reject, st.tamper_reject
                    );
                    println!("general root finding (v0.28.0): difference polynomial degree = blocks; worst-case candidates 9*degree (nine deltas), Bernstein numerator 8*blocks, expected roots ~1 per delta for random messages at any degree");
                    for len in pp::LONG_LENGTHS {
                        println!(
                            "  L={len:>5} bytes degree {:>2}: worst-case {} candidates, Bernstein bound 2^{:.1}",
                            len / 16,
                            9 * (len / 16),
                            pp::forgery_bound_log2(len)
                        );
                    }
                    let ka = pp::known_answer_roots(seed);
                    println!(
                        "known-answer roots: cubic {} found, repeated {} distinct, x^2-2 {} roots, constructed degree-16 product {} roots (root count = degree only by construction)",
                        ka.cubic_found.len(),
                        ka.repeated_found.len(),
                        ka.no_root_found,
                        ka.degree16_found.len()
                    );
                    println!("multi-message + truncated tags (v0.32.0; run `enigma poly1305 multi` for measured tables)");
                    println!("  N=2..8 full tags under one reused key: clamped survivor is the true r from the first pair (clamp ~2^-24/random root); unclamped reproducing-all collapses at N=3; different-key control 0 survivors");
                    for bits in pp::TRUNC_EXTRAP_BITS {
                        println!(
                            "  truncated t={:>3}: K enumeration 2^{:.1} values; expected spurious clamped log2 N=2 {:.0} N=3 {:.0} N=5 {:.0} N=8 {:.0}; pick forgery log2 (N=2) {:.1} vs blind -{} (extrapolation arithmetic, labelled)",
                            bits, pp::trunc_k_log2(bits),
                            pp::trunc_expected_spurious_log2(bits, 2),
                            pp::trunc_expected_spurious_log2(bits, 3),
                            pp::trunc_expected_spurious_log2(bits, 5),
                            pp::trunc_expected_spurious_log2(bits, 8),
                            pp::trunc_pick_log2(bits, 2), bits
                        );
                    }
                    println!("keyspace (conventions stated)");
                    for r in pp::poly_keyspace_rows() {
                        println!(
                            "  {:<52} {:>24} log10 {:>6.2}  {}",
                            r.name, r.total, r.log10, r.note
                        );
                    }
                    println!("MAC vs stream contrast (lab instruments)");
                    for r in pp::mac_contrast_rows() {
                        println!(
                            "  {}\n    object: {}\n    fresh key: {}\n    reuse: {}\n    guessing: {}",
                            r.name, r.object, r.fresh_key, r.reuse, r.guessing
                        );
                    }
                }
                "attack" => {
                    println!("{head}");
                    let t0 = Instant::now();
                    let ru = pp::reuse_demo(seed);
                    println!("one-time-key reuse: two 32-byte messages, same (r,s)");
                    println!("  M1 {} tag {}", String::from_utf8_lossy(&ru.msg1), pp::hex(&ru.tag1));
                    println!("  M2 {} tag {}", String::from_utf8_lossy(&ru.msg2), pp::hex(&ru.tag2));
                    println!(
                        "  quadratic roots mod 2^130-5 over delta -4..4: {} roots, {} clamped, {} survivor(s) reproducing both tags",
                        ru.recovery.roots_found, ru.recovery.clamped_candidates, ru.survivors
                    );
                    println!(
                        "  recovered r == true r: {} ({})",
                        ru.recovered_r_matches,
                        pp::fe_hex(&ru.true_r)
                    );
                    println!(
                        "  forged M3 {:?} tag {} == true {} : accepted {}",
                        String::from_utf8_lossy(&ru.msg3),
                        ru.forged_tag3.map(|t| pp::hex(&t)).unwrap_or_default(),
                        pp::hex(&ru.true_tag3),
                        ru.forgery_accepted
                    );
                    println!(
                        "  quadratic special case above; general-length solver below. Different-key control: {} survivor(s), accepted {}",
                        ru.control_survivors, ru.control_forgery_accepted
                    );
                    let ae = pp::aead_reuse_demo(seed);
                    println!("AEAD nonce reuse: same key+nonce, empty AAD, 16-byte messages (compound failure)");
                    println!(
                        "  P1 {:?} P2 {:?}; known P1 recovers P2 exact: {} ({:?})",
                        String::from_utf8_lossy(&ae.plain1),
                        String::from_utf8_lossy(&ae.plain2),
                        ae.plain2_recovery_exact,
                        String::from_utf8_lossy(&ae.recovered_plain2)
                    );
                    println!(
                        "  Poly1305 key reuse on known MAC inputs: {} roots, {} clamped, {} survivor(s), r matches {}",
                        ae.recovery.roots_found, ae.recovery.clamped_candidates,
                        ae.survivors, ae.recovered_r_matches
                    );
                    println!(
                        "  forged third message {:?} cipher {} tag {} accepted by real opener: {} (opened {:?})",
                        String::from_utf8_lossy(&ae.plain3_forged),
                        pp::hex(&ae.forged_cipher3),
                        ae.forged_tag3.map(|t| pp::hex(&t)).unwrap_or_default(),
                        ae.forgery_accepted,
                        ae.forged_opened_plain
                            .as_ref()
                            .map(|v| String::from_utf8_lossy(v).into_owned())
                            .unwrap_or_default()
                    );
                    println!(
                        "  fresh-nonce control: {} survivor(s), forgery accepted {} ({:.2}s)",
                        ae.control_survivors,
                        ae.control_forgery_accepted,
                        t0.elapsed().as_secs_f64()
                    );
                    println!("general-length key reuse: gcd(f, x^p - x) + Cantor-Zassenhaus splitting mod 2^130-5, delta -4..4 (m = floor((P+s)/2^128) in 0..4 at any length, since P < 2^130, s < 2^128)");
                    for len in pp::LONG_LENGTHS {
                        let t = Instant::now();
                        let d = pp::long_demo(seed, len, false);
                        println!(
                            "  L={:>5} degree {:>2}: {} roots/9 deltas, {} unique ({} reproducing both), {} clamped, {} survivor(s), r matches {}, s matches {}, forged tag == true {}, accepted {} | {} field muls, {} split attempts, {:.3}s | worst-case {} candidates, Bernstein numerator {}",
                            len,
                            d.recovery.degree,
                            d.recovery.roots_found,
                            d.assessment.unique_roots,
                            d.assessment.reproducing_both,
                            d.assessment.clamped_candidates,
                            d.assessment.survivors,
                            d.assessment.r_matches,
                            d.assessment.s_matches,
                            d.assessment.forged_tag3 == Some(d.case.true_tag3),
                            d.assessment.forgery_accepted,
                            d.recovery.work.fe_muls,
                            d.recovery.work.split_attempts,
                            t.elapsed().as_secs_f64(),
                            d.worst_case_candidates,
                            d.bernstein_numerator
                        );
                    }
                    let t = Instant::now();
                    let ctl = pp::long_demo(seed, 256, true);
                    println!(
                        "  different-key control L=256: {} roots, {} unique ({} reproducing both), {} clamped, {} survivor(s), forgery accepted {} ({:.3}s) -- no clamped survivor, no forgery",
                        ctl.recovery.roots_found,
                        ctl.assessment.unique_roots,
                        ctl.assessment.reproducing_both,
                        ctl.assessment.clamped_candidates,
                        ctl.assessment.survivors,
                        ctl.assessment.forgery_accepted,
                        t.elapsed().as_secs_f64()
                    );
                    println!("  candidate counts: worst case grows linearly with degree (Bernstein), measured count stays ~1 root per delta for random messages; work grows ~degree^2 (field muls above)");
                    let row = pp::guess_row(seed, 65_536, 12);
                    println!(
                        "truncated-tag guessing: {}-bit tag, {} guesses, {} successes (expected {:.1})",
                        row.tag_bits, row.trials, row.successes, row.expected
                    );
                }
                "multi" => {
                    println!("{head}");
                    let t0 = Instant::now();
                    let md = pp::multi_demo(seed);
                    println!("multi-message collapse (v0.32.0): N=2..8 messages, lengths {:?} bytes, ONE reused one-time key (seed {seed}); pairwise difference vs message 1, general root finder", pp::MULTI_LENGTHS);
                    println!("  true r {} (seeded key; recovery below uses tags only)", pp::fe_hex(&md.case.true_r));
                    for r in &md.assessment.rows {
                        println!(
                            "  N={} (+{}B, pair degree {}): pairwise-only {} roots/{} unique ({} reproducing, {} clamped survivor) | root-set intersection {} | reproducing-all {} | clamped survivors {} | cumulative {} field muls",
                            r.n, r.len_added, r.degree_pair, r.pairwise_roots, r.pairwise_unique,
                            r.pairwise_reproducing, r.pairwise_clamped_survivors,
                            r.intersection_unique, r.reproducing_all, r.clamped_survivors,
                            r.cum_fe_muls
                        );
                    }
                    println!(
                        "  after N=8: recovered r matches {}, s matches {}, forged tag for {:?} == true {} accepted {}",
                        md.assessment.r_matches, md.assessment.s_matches,
                        String::from_utf8_lossy(&md.case.forge_msg),
                        md.assessment.forged_tag == Some(md.case.true_forge_tag),
                        md.assessment.forgery_accepted
                    );
                    println!("  reading: the clamp (~2^-24 per random root) already isolates r from one pair; the unclamped reproducing-all curve collapses abruptly at N=3 (a spurious candidate matching a third full 128-bit tag has probability ~2^-128) -- full tags leave no gradual narrowing");
                    for r in &md.control.rows {
                        println!(
                            "  control N={}: pairwise {} unique ({} reproducing, {} clamped survivor) | intersection {} | reproducing-all {} | clamped survivors {}",
                            r.n, r.pairwise_unique, r.pairwise_reproducing,
                            r.pairwise_clamped_survivors, r.intersection_unique,
                            r.reproducing_all, r.clamped_survivors
                        );
                    }
                    println!(
                        "  different-key control (messages 2..8 under another key): clamped survivors at N=8 {}, forgery accepted {} ({:.2}s)",
                        md.control.rows.last().map(|r| r.clamped_survivors).unwrap_or(0),
                        md.control.forgery_accepted,
                        t0.elapsed().as_secs_f64()
                    );
                    println!("truncated tags: only low t bits observed; difference congruence P1-P2 = (u1-u2) + K*2^t (mod p), |K| <= 5*2^(128-t)-1, exactly 10*2^(128-t)-1 values");
                    println!("  exact K enumeration at SCALED t (degree-2 messages; candidate counts degree-independent in expectation, work per K grows with degree under the general solver):");
                    for bits in pp::TRUNC_ENUM_BITS {
                        let t = Instant::now();
                        let r = pp::trunc_enum(seed, bits);
                        println!(
                            "  t={:>3}: {} K values enumerated, {} roots, {} unique, {} reproducing both truncated tags, {} clamped reproducing, true r included {}, survivor is true r {}, {} field muls ({:.3}s)",
                            r.bits, r.k_values, r.roots_found, r.unique_roots,
                            r.reproducing_truncated, r.clamped_reproducing, r.true_included,
                            r.survivor_is_true, r.fe_muls, t.elapsed().as_secs_f64()
                        );
                    }
                    println!("  each bit removed doubles the K range and the candidate set; the clamp still isolates r at these scaled sizes because spurious clamped candidates ~2^(106-t) << 1");
                    println!("  pool filter (constraint-strength measurement, NOT recovery: {} seeded random clamped r, true r inserted by construction and labelled; a real pool would need 2^106 entries):", pp::TRUNC_POOL_SIZE);
                    for r in pp::trunc_pool_rows(seed) {
                        println!(
                            "  t={:>2}: pool survivors {} (expected {:.2} = pool/2^t), incl. inserted true {}, pick-a-survivor forgery {:.4} vs blind guessing 2^-{} = {:.6}",
                            r.bits, r.survivors_pool, r.expected_pool, r.survivors_incl_true,
                            r.pick_prob, r.bits, r.guess_prob
                        );
                    }
                    println!("  extrapolation to real truncations (arithmetic, labelled -- NOT measured; enumeration infeasible for this method, no impossibility claim for smarter lattice/hidden-number methods, not modelled):");
                    for bits in pp::TRUNC_EXTRAP_BITS {
                        println!(
                            "  t={:>3}: K range 2^{:.1} enumerations (~10^{:.1} years at a hypothetical 10^9/s); expected spurious clamped candidates log2: N=2 {:.0}, N=3 {:.0}, N=4 {:.0}, N=5 {:.0}, N=8 {:.0}; pick-a-candidate forgery log2 at N=2 {:.1} vs blind guessing -{}",
                            bits,
                            pp::trunc_k_log2(bits),
                            pp::trunc_enum_years_log10(bits),
                            pp::trunc_expected_spurious_log2(bits, 2),
                            pp::trunc_expected_spurious_log2(bits, 3),
                            pp::trunc_expected_spurious_log2(bits, 4),
                            pp::trunc_expected_spurious_log2(bits, 5),
                            pp::trunc_expected_spurious_log2(bits, 8),
                            pp::trunc_pick_log2(bits, 2),
                            bits
                        );
                    }
                    println!("  reading: information vs computation -- at t=64 three tags already pin r in expectation (2^(106-128) spurious), but finding it by K enumeration needs ~2^67.3 polynomial solves and the N=2 candidate set itself has ~2^42 clamped members; truncation defeats this recovery method long before it defeats the information bound. Fresh one-time keys are untouched by all of the above.");
                }
                _ => {
                    let d = pp::demo(seed, "HELLO AEAD THIS MESSAGE USES A FRESH NONCE");
                    let (_, rfc_tag) = pp::rfc_poly_vector();
                    let rfc_aead = pp::rfc_aead_vector();
                    println!("{head}");
                    println!(
                        "key {} nonce {} (seed {seed})",
                        pp::hex(&d.key),
                        pp::hex(&d.nonce)
                    );
                    println!("plain   {}", String::from_utf8_lossy(&d.plain));
                    println!("cipher  {}", pp::hex(&d.sealed.ciphertext));
                    println!("tag     {}", pp::hex(&d.sealed.tag));
                    println!(
                        "RFC 8439 vectors (exact, anchors): 2.5.2 Poly1305 tag {}; 2.8.2 AEAD cipher {}... (114 bytes) tag {}",
                        pp::hex(&rfc_tag),
                        &pp::hex(&rfc_aead.ciphertext)[..64],
                        pp::hex(&rfc_aead.tag)
                    );
                    println!("run `enigma poly1305 attack` / `multi` / `stats`");
                }
            }
        }
        "salsa" => {
            use enigma::salsa as ss;
            let sub = pos.first().map(|x| x.as_str()).unwrap_or("demo");
            let seed: u64 = map
                .get("seed")
                .and_then(|v| v.parse().ok())
                .unwrap_or(ss::COMPARE_SEED);
            let rounds: usize = map
                .get("rounds")
                .and_then(|v| v.parse().ok())
                .unwrap_or(20)
                .clamp(1, 20);
            let head = "Salsa20 measurement angle + Salsa-vs-ChaCha comparison (Bernstein 2005; eSTREAM; construction traces are Boyko's Cryptographer repo -- not duplicated here)";
            match sub {
                "compare" => print_salsa_chacha_compare(seed),
                "reduced" => print_reduced(seed),
                "encipher" => {
                    let text = map
                        .get("text")
                        .cloned()
                        .or_else(|| pos.get(1).cloned())
                        .unwrap_or_else(|| {
                            "HELLO SALSA THIS MESSAGE USES A FRESH NONCE".to_string()
                        });
                    let d = ss::demo(seed, &text, rounds);
                    let back =
                        ss::crypt_rounds(&d.key, &d.nonce, d.counter, &d.cipher, rounds);
                    println!("{head}");
                    println!(
                        "key {} nonce {} counter {} rounds {} (seed {seed})",
                        ss::hex(&d.key),
                        ss::hex(&d.nonce),
                        d.counter,
                        d.rounds
                    );
                    println!("plain   {}", String::from_utf8_lossy(&d.plain));
                    println!("cipher  {}", ss::hex(&d.cipher));
                    println!("keystream {}", ss::hex(&d.keystream));
                    println!("deciphered matches plain: {}", back == d.plain);
                    if rounds < 20 {
                        println!("note: Salsa{rounds} is a reduced-round variant for measurement; deployed Salsa20 uses 20 rounds (Salsa20/12 was the eSTREAM portfolio choice)");
                    }
                }
                "stats" => {
                    println!("{head}");
                    let st = ss::stats(seed, 200_000);
                    println!(
                        "weight {:.4} delta-agree {:.4} lag max bias {:.4} (200,000 bits)",
                        st.weight, st.delta_agree, st.lag_max_bias
                    );
                    let prof: Vec<String> =
                        st.lc.iter().map(|(n, l)| format!("{n}->{l}")).collect();
                    println!(
                        "linear complexity profile {} (~N/2, no Geffe plateau at 1087)",
                        prof.join(" ")
                    );
                    println!(
                        "BM: train {} bits (LC {}) predict {} bits at {:.1}% (chance 50%; Geffe 100%)",
                        st.bm_train_bits, st.bm_lc, st.bm_predict_bits, st.bm_predict_pct
                    );
                    println!(
                        "input-output max correlation bias {:.4} over 256 key bits ({} samples); wrong-key match {:.1}%",
                        st.io_max_bias, st.io_samples, st.wrong_key_match_pct
                    );
                    println!("keyspace (conventions stated)");
                    for r in ss::salsa_keyspace_rows() {
                        println!(
                            "  {:<52} {:>24} log10 {:>6.2}  {}",
                            r.name, r.total, r.log10, r.note
                        );
                    }
                    println!("run `enigma salsa compare` for the Salsa-vs-ChaCha headline table");
                }
                "attack" => {
                    println!("{head}");
                    println!("avalanche: flip one random key bit, mean output bits flipped of 512 (512 trials, same trials as ChaCha)...");
                    let t0 = Instant::now();
                    let av = ss::avalanche(seed, 512);
                    for r in &av {
                        println!(
                            "  rounds {:>2}: {:6.1} bits ({:.3} of output)",
                            r.rounds,
                            r.mean_bits,
                            r.mean_bits / 512.0
                        );
                    }
                    println!(
                        "  saturation (>=250 bits) at round {:?} (ChaCha: round 3 on identical trials); ideal 256 ({:.2}s)",
                        enigma::chacha::avalanche_saturation(&av, 250.0),
                        t0.elapsed().as_secs_f64()
                    );
                    println!("reduced-round differential bias: flip nonce bit 0, key random/unknown, scan 512 output bits (16,384 samples/round, same samples as ChaCha)...");
                    let t0 = Instant::now();
                    for b in ss::bias_scan(seed, 16_384, 8) {
                        println!(
                            "  rounds {}: max bias {:.4} at output bit {} (word {} bit {}), mean |bias| {:.4}, noise floor {:.4}",
                            b.rounds,
                            b.max_bias,
                            b.max_bit,
                            b.max_bit / 32,
                            b.max_bit % 32,
                            b.mean_abs_bias,
                            b.noise_floor
                        );
                    }
                    println!(
                        "  scope: one input difference, single output bits. Aumasson et al. 2008 Salsa20/8 key recovery cited, not claimed ({:.2}s)",
                        t0.elapsed().as_secs_f64()
                    );
                    let st = ss::stats(seed, 200_000);
                    println!(
                        "BM/correlation failure: LC profile {:?}, BM predict {:.1}% from {} known bits, lag bias {:.4}, input-output bias {:.4}",
                        st.lc, st.bm_predict_pct, st.bm_train_bits, st.lag_max_bias,
                        st.io_max_bias
                    );
                    let ru = ss::reuse_demo(seed);
                    println!("nonce reuse (same key+nonce+counter): the one total break, protocol not cipher");
                    println!("  P1 {}", String::from_utf8_lossy(&ru.plain1));
                    println!("  P2 {}", String::from_utf8_lossy(&ru.plain2));
                    println!("  C1 xor C2 == P1 xor P2 exact: {}", ru.identity_exact);
                    println!(
                        "  crib {:?} dragged: best offset {} (true {}), recovered {:?} (true {:?}), score {} vs second {}",
                        ru.crib,
                        ru.drag_best_offset,
                        ru.crib_offset,
                        String::from_utf8_lossy(&ru.drag_recovered),
                        String::from_utf8_lossy(&ru.drag_true_fragment),
                        ru.drag_score,
                        ru.drag_second_score
                    );
                    println!(
                        "  known P1 recovers P2 {:.1}%; wrong-nonce control best score {} printable {:.2}",
                        ru.known_plain_recovery_pct, ru.control_best_score,
                        ru.control_printable_frac
                    );
                    println!("run `enigma salsa compare` for the side-by-side headline table");
                }
                _ => {
                    let d = ss::demo(
                        seed,
                        "HELLO SALSA THIS MESSAGE USES A FRESH NONCE",
                        rounds,
                    );
                    let ev = ss::estream_vector();
                    println!("{head}");
                    println!(
                        "key {} nonce {} counter {} rounds {} (seed {seed})",
                        ss::hex(&d.key),
                        ss::hex(&d.nonce),
                        d.counter,
                        d.rounds
                    );
                    println!("initial state (constants on diagonal | key | nonce | counter; trace in Cryptographer, not here)");
                    for row in d.state.chunks(4) {
                        println!(
                            "  {}",
                            row.iter()
                                .map(|w| format!("{w:08x}"))
                                .collect::<Vec<_>>()
                                .join(" ")
                        );
                    }
                    println!("plain   {}", String::from_utf8_lossy(&d.plain));
                    println!("cipher  {}", ss::hex(&d.cipher));
                    println!(
                        "test vectors (exact, anchors): eSTREAM set 1 #0 block0 {}; block3 {}; zero {}",
                        ss::hex(&ev[..64]),
                        ss::hex(&ev[192..]),
                        ss::hex(&ss::zero_vector())
                    );
                    println!("run `enigma salsa attack` / `stats` / `compare`");
                }
            }
        }

        "xsalsa" | "secretbox" => {
            use enigma::xsalsa as xs;
            let sub = pos.first().map(|x| x.as_str()).unwrap_or("demo");
            let seed: u64 = map
                .get("seed")
                .and_then(|v| v.parse().ok())
                .unwrap_or(xs::DEFAULT_SEED);
            let head = "XSalsa20-Poly1305 secretbox, reuse-forgery angle (Bernstein XSalsa20 paper 2008; Cryptography in NaCl 2009; construction traces are Boyko's Cryptographer repo -- not duplicated here)";
            match sub {
                "encipher" => {
                    let text = map
                        .get("text")
                        .cloned()
                        .or_else(|| pos.get(1).cloned())
                        .unwrap_or_else(|| {
                            "HELLO SECRETBOX THIS MESSAGE USES A FRESH NONCE".to_string()
                        });
                    let d = xs::demo(seed, &text);
                    println!("{head}");
                    println!("key {} nonce {} (192-bit, seed {seed})", xs::hex(&d.key), xs::hex(&d.nonce));
                    println!("HSalsa20 subkey {}", xs::hex(&d.sealed.subkey));
                    println!("Poly1305 one-time key (keystream bytes 0..32) {}", xs::hex(&d.sealed.poly_key));
                    println!("plain   {}", String::from_utf8_lossy(&d.plain));
                    println!("cipher  {}", xs::hex(&d.sealed.ciphertext));
                    println!("tag     {} (Poly1305 over ciphertext only)", xs::hex(&d.sealed.tag));
                    println!("boxed   {} (tag||ciphertext; padded C API prepends 16 zero bytes)", xs::hex(&d.sealed.boxed));
                    println!("opened exact: {}; tamper-ct rejected {}, tamper-tag {}, wrong-key {}, wrong-nonce {}", d.opened_ok, d.tamper_ct_rejected, d.tamper_tag_rejected, d.wrong_key_rejected, d.wrong_nonce_rejected);
                }
                "stats" => {
                    println!("{head}");
                    let st = xs::stats(seed);
                    println!("HSalsa20 avalanche ({} trials, ideal 128/256): one key bit mean {:.1}, one input bit mean {:.1}", st.avalanche_trials, st.hsalsa_key_mean_bits, st.hsalsa_input_mean_bits);
                    println!("random-nonce collision probability 1-exp(-n(n-1)/2^(b+1)), core-computed:");
                    for row in &st.birthday {
                        println!("  {:<28} {:>3}-bit nonce, 2^{:.0} messages: {:.6e} (log10 {:.2})", row.name, row.nonce_bits, row.messages_log2, row.prob, row.log10_prob);
                    }
                    println!("AEAD contrast in this lab:");
                    for row in xs::aead_contrast_rows() {
                        println!("  {}\n    nonce {}; key {}; tag {}\n    Poly1305 key: {}; MAC input: {}\n    reuse: {}", row.name, row.nonce, row.key, row.tag, row.poly_key_derivation, row.mac_input, row.reuse);
                    }
                    println!("keyspace (conventions stated)");
                    for r in xs::xsalsa_keyspace_rows() {
                        println!("  {:<52} {:>24} log10 {:>6.2}  {}", r.name, r.total, r.log10, r.note);
                    }
                }
                "attack" => {
                    println!("{head}");
                    println!("nonce reuse (same key+24-byte nonce): keystream AND Poly1305 key (keystream bytes 0..32) both reused...");
                    let t0 = Instant::now();
                    let ru = xs::reuse_demo(seed);
                    println!("  P1 {}", String::from_utf8_lossy(&ru.case.plain1));
                    println!("  P2 {}", String::from_utf8_lossy(&ru.case.plain2));
                    println!("  known P1 recovers P2 exact: {} ({:?})", ru.case.plain2_recovery_exact, String::from_utf8_lossy(&ru.case.recovered_plain2));
                    println!("  tag over ciphertext, so general root finder (v0.28.0) runs on C1/C2 directly: degree {}, {} roots over delta -4..4, {} unique, {} reproducing both, {} clamped, {} survivor ({} field muls)", ru.recovery.degree, ru.recovery.roots_found, ru.assessment.unique_roots, ru.assessment.reproducing_both, ru.assessment.clamped_candidates, ru.assessment.survivors, ru.recovery.work.fe_muls);
                    println!("  recovered r {} (true {}, match {}), s match {}", ru.assessment.recovered_r.map(|r| enigma::poly1305::fe_hex(&r)).unwrap_or_default(), enigma::poly1305::fe_hex(&ru.case.true_r), ru.assessment.r_matches, ru.assessment.s_matches);
                    println!("  forged {:?}: cipher {} tag {}", String::from_utf8_lossy(&ru.case.plain3_forged), xs::hex(&ru.assessment.forged_cipher3), ru.assessment.forged_tag3.map(|t| xs::hex(&t)).unwrap_or_default());
                    println!("  real opener accepted: {}, opened {:?}", ru.assessment.forgery_accepted, ru.assessment.forged_opened_plain.as_ref().map(|v| String::from_utf8_lossy(v).into_owned()).unwrap_or_default());
                    println!("  fresh-nonce control: known-P1 exact {}, {} roots, {} survivors, forgery accepted {} ({:.2}s)", ru.control_case.plain2_recovery_exact, ru.control_recovery.roots_found, ru.control_assessment.survivors, ru.control_assessment.forgery_accepted, t0.elapsed().as_secs_f64());
                    let st = xs::stats(seed);
                    println!("HSalsa20 avalanche spot check ({} trials): key bit {:.1}/256, input bit {:.1}/256 (ideal 128)", st.avalanche_trials, st.hsalsa_key_mean_bits, st.hsalsa_input_mean_bits);
                    for row in st.birthday.iter().filter(|r| r.messages_log2 == 32.0) {
                        println!("birthday at 2^32 random nonces: {} ({}-bit) collision {:.6e}", row.name, row.nonce_bits, row.prob);
                    }
                }
                _ => {
                    let d = xs::demo(seed, "HELLO SECRETBOX THIS MESSAGE USES A FRESH NONCE");
                    let nacl = xs::nacl_vector();
                    println!("{head}");
                    println!("key {} nonce {} (192-bit, seed {seed})", xs::hex(&d.key), xs::hex(&d.nonce));
                    println!("HSalsa20 subkey {} (key + nonce[0..16], no feed-forward, words 0,5,10,15,6,7,8,9)", xs::hex(&d.sealed.subkey));
                    println!("plain   {}", String::from_utf8_lossy(&d.plain));
                    println!("boxed   {} (tag||ciphertext)", xs::hex(&d.sealed.boxed));
                    println!("test vector (exact, anchors): NaCl secretbox boxed {}... ({} bytes); subkey {} (cross-checked PyNaCl/libsodium + PyCryptodome)", &xs::hex(&nacl.boxed)[..64], nacl.boxed.len(), xs::hex(&nacl.subkey));
                    println!("run `enigma xsalsa attack` / `stats` (alias secretbox)");
                }
            }
        }
"xchacha" => {
            use enigma::xchacha as xc;
            let sub = pos.first().map(|x| x.as_str()).unwrap_or("demo");
            let seed: u64 = map
                .get("seed")
                .and_then(|v| v.parse().ok())
                .unwrap_or(xc::DEFAULT_SEED);
            let head = "XChaCha20/HChaCha20 extended-nonce angle vs XSalsa20 (draft-arciszewski-xchacha-03, expired draft NOT an RFC, widely deployed in libsodium; measurement/forgery only -- construction traces are Boyko's Cryptographer repo, not duplicated here)";
            match sub {
                "reduced" => print_reduced(map.get("seed").and_then(|v| v.parse().ok()).unwrap_or(enigma::reduced::DEFAULT_SEED)),
                "encipher" => {
                    let text = map
                        .get("text")
                        .cloned()
                        .or_else(|| pos.get(1).cloned())
                        .unwrap_or_else(|| {
                            "HELLO XCHACHA THIS MESSAGE USES A FRESH NONCE".to_string()
                        });
                    let d = xc::demo(seed, &text);
                    println!("{head}");
                    println!("key {} nonce {} (192-bit, seed {seed})", xc::hex(&d.key), xc::hex(&d.nonce));
                    println!("HChaCha20 subkey {} (key + nonce[0..16], no feed-forward, first+last row)", xc::hex(&d.sealed.subkey));
                    println!("derived IETF nonce {} (00000000||nonce[16..24]); AAD {:?}", xc::hex(&d.sealed.derived_nonce), String::from_utf8_lossy(&d.aad));
                    println!("Poly1305 one-time key (counter-0 block) {}", xc::hex(&d.sealed.poly_key));
                    println!("plain   {}", String::from_utf8_lossy(&d.plain));
                    println!("cipher  {}", xc::hex(&d.sealed.ciphertext));
                    println!("tag     {} (Poly1305 over AAD||pad||ct||pad||lengths)", xc::hex(&d.sealed.tag));
                    println!("sealed  {} (ciphertext||tag; contrast secretbox tag||ciphertext)", xc::hex(&d.sealed.sealed));
                    println!("opened exact: {}; tamper-ct rejected {}, tamper-tag {}, tamper-AAD {}, wrong-key {}, wrong-nonce {}", d.opened_ok, d.tamper_ct_rejected, d.tamper_tag_rejected, d.tamper_aad_rejected, d.wrong_key_rejected, d.wrong_nonce_rejected);
                }
                "stats" => {
                    println!("{head}");
                    let st = xc::stats(seed);
                    println!("HChaCha20 avalanche ({} trials, ideal 128/256): one key bit mean {:.1}, one input bit mean {:.1}", st.avalanche_trials, st.hchacha_key_mean_bits, st.hchacha_input_mean_bits);
                    println!("truncated subkey collision (scaled-down measurement): {}-bit prefix collided in {} derivations (birthday expectation {:.0}); full subkeys differ {}; full 256-bit subkey collision ~2^128 derivations", st.collision.prefix_bits, st.collision.trials, st.collision.expected_trials, st.collision.full_subkeys_differ);
                    println!("random-nonce collision probability 1-exp(-n(n-1)/2^(b+1)), core-computed:");
                    for row in &st.birthday {
                        println!("  {:<28} {:>3}-bit nonce, 2^{:.0} messages: {:.6e} (log10 {:.2})", row.name, row.nonce_bits, row.messages_log2, row.prob, row.log10_prob);
                    }
                    println!("XSalsa20 and XChaCha20 rows identical (both 192-bit): the pair differs in core diffusion, not nonce arithmetic -- v0.29.0 measured saturation Salsa r{} vs ChaCha r{}, r3 bias {:.4} vs {:.4}, bias death r{} both (core-referenced)", xc::V029_SALSA_SATURATION_ROUND, xc::V029_CHACHA_SATURATION_ROUND, xc::V029_SALSA_R3_BIAS, xc::V029_CHACHA_R3_BIAS, xc::V029_BIAS_DEATH_ROUND);
                    println!("four variants in this lab:");
                    for row in xc::variant_rows() {
                        println!("  {}\n    nonce {}; key {}; tag {}\n    framing: {}\n    reuse: {}", row.name, row.nonce, row.key, row.tag, row.framing, row.reuse);
                    }
                    println!("keyspace (conventions stated)");
                    for r in xc::xchacha_keyspace_rows() {
                        println!("  {:<52} {:>24} log10 {:>6.2}  {}", r.name, r.total, r.log10, r.note);
                    }
                }
                "attack" => {
                    println!("{head}");
                    println!("nonce reuse (same key+24-byte nonce, same AAD): subkey + derived nonce repeat, so keystream AND Poly1305 key both reused; AAD is public, MAC inputs reconstructable...");
                    let t0 = Instant::now();
                    let ru = xc::reuse_demo(seed);
                    println!("  P1 {}", String::from_utf8_lossy(&ru.case.plain1));
                    println!("  P2 {}", String::from_utf8_lossy(&ru.case.plain2));
                    println!("  known P1 recovers P2 exact: {} ({:?})", ru.case.plain2_recovery_exact, String::from_utf8_lossy(&ru.case.recovered_plain2));
                    println!("  root finder (v0.28.0) on reconstructed MAC inputs ({} bytes): degree {}, {} roots over delta -4..4, {} unique, {} reproducing both, {} clamped, {} survivor ({} field muls)", ru.case.mac1.len(), ru.recovery.degree, ru.recovery.roots_found, ru.assessment.unique_roots, ru.assessment.reproducing_both, ru.assessment.clamped_candidates, ru.assessment.survivors, ru.recovery.work.fe_muls);
                    println!("  recovered r {} (true {}, match {}), s match {}", ru.assessment.recovered_r.map(|r| enigma::poly1305::fe_hex(&r)).unwrap_or_default(), enigma::poly1305::fe_hex(&ru.case.true_r), ru.assessment.r_matches, ru.assessment.s_matches);
                    println!("  forged {:?} under same AAD: cipher {} tag {}", String::from_utf8_lossy(&ru.case.plain3_forged), xc::hex(&ru.assessment.forged_cipher3), ru.assessment.forged_tag3.map(|t| xc::hex(&t)).unwrap_or_default());
                    println!("  real opener accepted: {}, opened {:?}", ru.assessment.forgery_accepted, ru.assessment.forged_opened_plain.as_ref().map(|v| String::from_utf8_lossy(v).into_owned()).unwrap_or_default());
                    println!("  fresh-nonce control: known-P1 exact {}, {} roots, {} survivors, forgery accepted {}", ru.control_case.plain2_recovery_exact, ru.control_recovery.roots_found, ru.control_assessment.survivors, ru.control_assessment.forgery_accepted);
                    println!("  prefix-only reuse (same subkey {}, diff tail): keystream agreement {:.3}, known-P1 exact {}, {} survivors, forgery accepted {}", ru.prefix_case.subkey_same, ru.prefix_case.keystream_agreement, ru.prefix_case.plain2_recovery_exact, ru.prefix_assessment.survivors, ru.prefix_assessment.forgery_accepted);
                    println!("  tail-only reuse (same derived nonce {}, diff subkey): keystream agreement {:.3}, known-P1 exact {}, {} survivors, forgery accepted {} ({:.2}s)", ru.tail_case.derived_nonce_same, ru.tail_case.keystream_agreement, ru.tail_case.plain2_recovery_exact, ru.tail_assessment.survivors, ru.tail_assessment.forgery_accepted, t0.elapsed().as_secs_f64());
                    let st = xc::stats(seed);
                    println!("HChaCha20 avalanche spot check ({} trials): key bit {:.1}/256, input bit {:.1}/256 (ideal 128)", st.avalanche_trials, st.hchacha_key_mean_bits, st.hchacha_input_mean_bits);
                    for row in st.birthday.iter().filter(|r| r.messages_log2 == 32.0) {
                        println!("birthday at 2^32 random nonces: {} ({}-bit) collision {:.6e}", row.name, row.nonce_bits, row.prob);
                    }
                }
                _ => {
                    let d = xc::demo(seed, "HELLO XCHACHA THIS MESSAGE USES A FRESH NONCE");
                    let aead = xc::draft_aead_vector();
                    println!("{head}");
                    println!("key {} nonce {} (192-bit, seed {seed})", xc::hex(&d.key), xc::hex(&d.nonce));
                    println!("HChaCha20 subkey {} (key + nonce[0..16], no feed-forward, first+last row)", xc::hex(&d.sealed.subkey));
                    println!("plain   {}", String::from_utf8_lossy(&d.plain));
                    println!("sealed  {} (ciphertext||tag)", xc::hex(&d.sealed.sealed));
                    println!("draft vectors (exact, anchors): HChaCha20 2.2.1 subkey {}; AEAD Appendix A.1 ct {}... tag {} (cross-checked PyNaCl/libsodium _ietf identical)", xc::hex(&xc::draft_hchacha_vector()), &xc::hex(&aead.ciphertext)[..64], xc::hex(&aead.tag));
                    println!("run `enigma xchacha attack` / `stats`");
                }
            }
        }

        "siv" | "aes-siv" | "gcmsiv" | "aes-gcm-siv" | "gcm-siv" => {
            use enigma::aes_siv as ms;
            let scheme = if cmd.contains("gcm") {
                ms::Scheme::GcmSiv
            } else {
                ms::Scheme::Siv
            };
            let sub = pos.first().map(|x| x.as_str()).unwrap_or("demo");
            let seed: u64 = map
                .get("seed")
                .and_then(|v| v.parse().ok())
                .unwrap_or(ms::DEFAULT_SEED);
            let head = "Nonce-misuse-resistant AEAD contrast (AES-SIV RFC 5297 + AES-128-GCM-SIV RFC 8452; measurement only -- AES construction trace is Boyko's Cryptographer repo, not duplicated here)";
            match sub {
                "encipher" => {
                    println!("{head}");
                    match scheme {
                        ms::Scheme::Siv => {
                            let text = map.get("text").cloned().or_else(|| pos.get(1).cloned())
                                .unwrap_or_else(|| "HELLO SIV THIS MESSAGE USES A FRESH NONCE".to_string());
                            let d = ms::siv_demo(seed, &text);
                            println!("key {} (K1 S2V || K2 CTR, seed {seed}) nonce {} (128-bit, last AD component) AAD {:?}", ms::hex(&d.key), ms::hex(&d.nonce), String::from_utf8_lossy(&d.aad));
                            println!("plain   {}", String::from_utf8_lossy(&d.plain));
                            println!("synthetic IV {} (S2V over AAD, nonce, plaintext)", ms::hex(&d.sealed.iv));
                            println!("cipher  {}", ms::hex(&d.sealed.ciphertext));
                            println!("sealed  {} (V||C)", ms::hex(&d.sealed.sealed));
                            println!("deterministic (no nonce) sealed {}", ms::hex(&d.deterministic.sealed));
                            println!("opened exact: {}; tamper-ct rejected {}, tamper-IV {}, tamper-AAD {}, wrong-nonce {}, wrong-key {}", d.opened_ok, d.tamper_ct_rejected, d.tamper_iv_rejected, d.tamper_aad_rejected, d.wrong_nonce_rejected, d.wrong_key_rejected);
                        }
                        ms::Scheme::GcmSiv => {
                            let text = map.get("text").cloned().or_else(|| pos.get(1).cloned())
                                .unwrap_or_else(|| "HELLO GCM-SIV THIS MESSAGE USES A FRESH NONCE".to_string());
                            let d = ms::gcmsiv_demo(seed, &text);
                            println!("key {} (key-generating, seed {seed}) nonce {} (96-bit) AAD {:?}", ms::hex(&d.key), ms::hex(&d.nonce), String::from_utf8_lossy(&d.aad));
                            println!("record auth key {} record enc key {} (per-nonce derivation, counters 0-3)", ms::hex(&d.sealed.auth_key), ms::hex(&d.sealed.enc_key));
                            println!("POLYVAL result {} (over padded AAD || padded plaintext || length block)", ms::hex(&d.sealed.polyval_result));
                            println!("plain   {}", String::from_utf8_lossy(&d.plain));
                            println!("cipher  {}", ms::hex(&d.sealed.ciphertext));
                            println!("tag     {} (AES over POLYVAL xor nonce, MSB cleared)", ms::hex(&d.sealed.tag));
                            println!("sealed  {} (ciphertext||tag)", ms::hex(&d.sealed.sealed));
                            println!("opened exact: {}; tamper-ct rejected {}, tamper-tag {}, tamper-AAD {}, wrong-nonce {}, wrong-key {}", d.opened_ok, d.tamper_ct_rejected, d.tamper_tag_rejected, d.tamper_aad_rejected, d.wrong_nonce_rejected, d.wrong_key_rejected);
                        }
                    }
                }
                "attack" => {
                    println!("{head}");
                    println!("nonce reuse attack attempt on {} (same key+nonce, seeded): the attacks that broke ChaCha/XChaCha-Poly1305, measured here", scheme.name());
                    let t0 = Instant::now();
                    let m = ms::misuse(seed, scheme);
                    println!("  equality leak (same nonce+plaintext+AAD seals identically): {}", m.equality_leak);
                    if scheme == ms::Scheme::Siv {
                        println!("  deterministic SIV (no nonce) equality: {}", m.deterministic_equality);
                    }
                    println!("  different plaintexts, same nonce ({} trials, 48-byte messages): {} differs {}/{}", m.trials, scheme.tag_name(), m.tag_differs, m.trials);
                    println!("  ciphertext-XOR vs plaintext-XOR bit agreement {:.4} (ideal 0.5; ChaCha/Salsa reuse = 1.0000, known P1 recovers P2 exact -- here known P1 recovers ~half the bits = nothing)", m.xor_agreement);
                    println!("  {} avalanche, 1-bit flip mean of 128 (ideal 64): plaintext {:.1}, AAD {:.1}, nonce {:.1}", scheme.tag_name(), m.aval_plain, m.aval_aad, m.aval_nonce);
                    println!("  forgery attempts rejected {}/{}: {}", m.forgery.rejected, m.forgery.attempts, m.forgery.names.join("; "));
                    println!("  Poly1305 root finder inapplicable: no reused polynomial MAC key and no equation in one unknown -- the {} is an AES output over a plaintext-dependent synthetic IV, so two tags give no solvable system ({:.2}s)", scheme.tag_name(), t0.elapsed().as_secs_f64());
                    if scheme == ms::Scheme::GcmSiv {
                        println!("  honest bounds (RFC 8452 section 9): only equality leaks, but quantitative usage bounds shrink with repeat count; fixed nonce NOT recommended");
                        for row in ms::gcmsiv_bound_rows() {
                            println!("    {}: {}", row.regime, row.limit);
                        }
                    } else {
                        println!("  honest bounds (RFC 5297 sections 1.3.2/7): authenticity retained on reuse; confidentiality reduced only to revealing same (plaintext, AD, nonce, key)");
                    }
                }
                "stats" => {
                    println!("{head}");
                    for v in [ms::aes_vector(), ms::cmac_vectors(), ms::siv_vectors(), ms::polyval_ghash_vectors(), ms::gcmsiv_vectors()] {
                        println!("{}: ok {} -- {}", v.name, v.ok, v.detail);
                    }
                    for sc in [ms::Scheme::Siv, ms::Scheme::GcmSiv] {
                        let m = ms::misuse(seed, sc);
                        println!("{} misuse ({} trials): equality {}, {} differs {}/{}, XOR agreement {:.4}, avalanche plain/AAD/nonce {:.1}/{:.1}/{:.1} of 128, forgery rejected {}/{}", sc.name(), m.trials, m.equality_leak, sc.tag_name(), m.tag_differs, m.trials, m.xor_agreement, m.aval_plain, m.aval_aad, m.aval_nonce, m.forgery.rejected, m.forgery.attempts);
                    }
                    println!("reuse contrast (prior outcomes core-referenced from v0.27.0-v0.32.0):");
                    for row in ms::contrast_rows() {
                        println!("  {} [{}]: {}", row.name, row.nonce, row.reuse);
                    }
                    println!("RFC 8452 section 9 bounds:");
                    for row in ms::gcmsiv_bound_rows() {
                        println!("  {}: {}", row.regime, row.limit);
                    }
                    println!("keyspace (conventions stated)");
                    for r in ms::keyspace_rows() {
                        println!("  {:<52} {:>24} log10 {:>6.2}  {}", r.name, r.total, r.log10, r.note);
                    }
                }
                _ => {
                    println!("{head}");
                    match scheme {
                        ms::Scheme::Siv => {
                            let d = ms::siv_demo(seed, "HELLO SIV THIS MESSAGE USES A FRESH NONCE");
                            println!("key {} nonce {} (seed {seed})", ms::hex(&d.key), ms::hex(&d.nonce));
                            println!("plain   {}", String::from_utf8_lossy(&d.plain));
                            println!("sealed  {} (V||C)", ms::hex(&d.sealed.sealed));
                            println!("vectors (exact, anchors): {}", ms::siv_vectors().detail);
                            println!("run `enigma siv attack` / `stats` (alias aes-siv)");
                        }
                        ms::Scheme::GcmSiv => {
                            let d = ms::gcmsiv_demo(seed, "HELLO GCM-SIV THIS MESSAGE USES A FRESH NONCE");
                            println!("key {} nonce {} (seed {seed})", ms::hex(&d.key), ms::hex(&d.nonce));
                            println!("plain   {}", String::from_utf8_lossy(&d.plain));
                            println!("sealed  {} (ciphertext||tag)", ms::hex(&d.sealed.sealed));
                            println!("vectors (exact, anchors): {}", ms::gcmsiv_vectors().detail);
                            println!("run `enigma gcmsiv attack` / `stats` (aliases aes-gcm-siv, gcm-siv)");
                        }
                    }
                }
            }
        }

        "gcm" | "aes-gcm" => {
            use enigma::gcm as gm;
            use enigma::aes_siv::hex;
            let sub = pos.first().map(|x| x.as_str()).unwrap_or("demo");
            let seed: u64 = map
                .get("seed")
                .and_then(|v| v.parse().ok())
                .unwrap_or(gm::DEFAULT_SEED);
            let head = "AES-128-GCM forbidden attack (SP 800-38D, any IV length + truncated tags v0.36.0; Joux 2006 GHASH key recovery from nonce reuse; attack/measurement only -- AES/GCM construction trace is Boyko's Cryptographer repo, not duplicated here)";
            match sub {
                "encipher" => {
                    println!("{head}");
                    let text = map.get("text").cloned().or_else(|| pos.get(1).cloned())
                        .unwrap_or_else(|| "HELLO GCM THIS MESSAGE USES A FRESH NONCE".to_string());
                    let nonce_bits: usize = map.get("nonce-bits").and_then(|v| v.parse().ok()).unwrap_or(96);
                    let tag_bits: usize = map.get("tag-bits").and_then(|v| v.parse().ok()).unwrap_or(128);
                    let d = gm::demo_iv(seed, &text, nonce_bits, tag_bits);
                    println!("key {} nonce {} ({}-bit IV, {}-bit tag, seed {seed}) AAD {:?}", hex(&d.key), hex(&d.nonce), d.nonce_bits, d.tag_bits, String::from_utf8_lossy(&d.aad));
                    println!("H = E_K(0) {}  J0 {}  mask E_K(J0) {}", hex(&d.sealed.h), hex(&d.sealed.j0), hex(&d.sealed.mask));
                    println!("GHASH {} (padded AAD || padded ciphertext || length block)", hex(&d.sealed.ghash_result));
                    println!("plain   {}", String::from_utf8_lossy(&d.plain));
                    println!("cipher  {}", hex(&d.sealed.ciphertext));
                    println!("tag     {} (MSB_{} of GHASH xor E_K(J0); full {})", hex(&d.sealed.tag_out), d.tag_bits, hex(&d.sealed.tag));
                    println!("sealed  {} (ciphertext||tag)", hex(&d.sealed.sealed));
                    println!("opened exact: {}; tamper-ct rejected {}, tamper-tag {}, tamper-AAD {}, wrong-nonce {}, wrong-key {}", d.opened_ok, d.tamper_ct_rejected, d.tamper_tag_rejected, d.tamper_aad_rejected, d.wrong_nonce_rejected, d.wrong_key_rejected);
                    println!("vectors (exact, anchors): {}", gm::gcm_vectors().detail);
                }
                "attack" => {
                    println!("{head}");
                    let t0 = Instant::now();
                    let a = gm::forbidden_attack(seed);
                    println!("nonce reuse (same key+nonce, seed {seed}): key {} nonce {}", hex(&a.key), hex(&a.nonce));
                    println!("  P1 {:?}", String::from_utf8_lossy(&a.p1));
                    println!("  P2 {:?}", String::from_utf8_lossy(&a.p2));
                    println!("  C1 {} T1 {}", hex(&a.obs1.ct), hex(&a.obs1.tag));
                    println!("  C2 {} T2 {}", hex(&a.obs2.ct), hex(&a.obs2.tag));
                    println!("  two-time pad: known P1 recovers P2 exact {} ({:?}), XOR agreement {:.4}", a.recovered_exact, String::from_utf8_lossy(&a.recovered_p2), a.xor_agreement);
                    println!("  tag equation: polynomial in H over GF(2^128), degree {} (<= GHASH blocks in longer message, leading block cancels when AADs match; degree is the candidate UPPER bound, typical count ~2)", a.degree);
                    println!("  root finding (gcd with x^(2^128)-x via Frobenius squaring + trace-map splitting): {} candidate(s) in {} GF(2^128) muls", a.candidates.len(), a.gf_muls);
                    for c in &a.candidates {
                        println!("    candidate H {} mask {}", hex(&c.h), hex(&c.mask));
                    }
                    println!("  true H {} mask {}; true H in candidates {}", hex(&a.true_h), hex(&a.true_mask), a.true_in_candidates);
                    println!("  candidate collapse N=2..6 (filtering with messages 3-6, varied lengths/AAD): {:?}", a.collapse);
                    println!("  survivor = true (H, mask): {}", a.survivor_is_true);
                    println!("  chosen-plaintext forgery {:?} sealed {} accepted by real opener: {}", String::from_utf8_lossy(&a.forged_plain), hex(&a.forged_sealed), a.forgery_accepted);
                    println!("  universal forgery (arbitrary 80-byte ciphertext, different 20-byte AAD, same nonce) accepted: {}", a.universal_accepted);
                    println!("  same (H, mask) under a FRESH nonce rejected: {} (H recovery = universal forgery for that nonce only; AES key itself NOT recovered)", a.fresh_nonce_forgery_rejected);
                    println!("  tampered forgery rejected: {}", a.tampered_forgery_rejected);
                    println!("  unequal lengths/AAD (64B/20B-AAD vs 37B/5B-AAD): degree {}, {} candidate(s), {} survivor(s) after filter, forgery accepted {}", a.unequal_degree, a.unequal_candidates, a.unequal_survivors, a.unequal_forgery_accepted);
                    println!("  fresh-nonce control: {} candidate(s) (random polynomial, ~1 expected), {} survivor(s) after filter, forgery rejected {}, XOR agreement {:.4} (ideal 0.5)", a.control_candidates, a.control_survivors, a.control_forgery_rejected, a.control_xor_agreement);
                    let dist = gm::dist_partial(seed, 0, gm::DIST_TRIALS);
                    println!("  seeded distribution ({} trials, fresh key+nonce each, lengths/AAD cycled): candidates total {} (all reproduce both tags: {}), max {}, exactly-1 in {}/{}, true H in {}/{}, survivors exactly-1 {}/{}, forgery accepted {}/{}, {} GF muls total", dist.trials, dist.candidates_total, dist.reproduce_both, dist.candidates_max, dist.candidates_eq1, dist.trials, dist.true_in_candidates, dist.trials, dist.survivors_eq1, dist.trials, dist.forgery_accepted, dist.trials, dist.gf_muls_total);
                    println!("  non-96-bit IV reuse (J0 = GHASH_H(IV||pad||[len]_64); equation unchanged, no extra candidates):");
                    for r in gm::non96_rows(seed) {
                        println!("    {}-bit IV: degree {}, {} candidate(s), collapse {:?}, survivor=true {}, forgery {}, universal {}, fresh-IV control {} candidate(s)/{} survivor(s)", r.nonce_bits, r.degree, r.candidates, r.collapse, r.survivor_is_true, r.forgery_accepted, r.universal_accepted, r.fresh_control_candidates, r.fresh_control_survivors);
                    }
                    for t in [124usize, 120] {
                        let e = gm::truncated_exact(seed, t);
                        println!("  truncated exact SCALED t={}: {} completions enumerated, {} candidates (expect ~{}), true {}, survivors after 3rd {}, forgery-accepted candidates {}, {} GF muls", e.t, e.completions, e.candidates, e.completions, e.true_in_candidates, e.survivors_after_third, e.forgery_accepted_count, e.gf_muls);
                    }
                    for t in [116usize, 112] {
                        let (c,n,tr) = gm::truncated_monomial(seed, t);
                        println!("  truncated monomial SCALED t={}: {} completions, {} distinct candidates, true {}", t, c, n, tr);
                    }
                    for t in [8usize, 16] {
                        let pool = gm::truncated_pool_partial(seed, t, 0, 262_144);
                        println!("  truncated pool SCALED t={} (262144 H, true inserted labelled): survivors N=2..6 {:?}", t, pool.survivors);
                    }
                    for t in [8usize, 12, 16] {
                        let b = gm::blind_guessing(seed, t, 65_536);
                        println!("  blind guessing SCALED t={}: {}/{} successes, expected {:.1} (2^-t per guess)", b.t, b.successes, b.guesses, b.expected);
                    }
                    println!("  ({:.2}s; contrast: AES-GCM-SIV reuse XOR agreement 0.5007 / AES-SIV 0.4993, forgery 8/8 rejected both (v0.33.0); Poly1305 reuse (r,s) recovered, forgery accepted (v0.27.0-v0.32.0))", t0.elapsed().as_secs_f64());
                }
                "stats" => {
                    println!("{head}");
                    let v = gm::gcm_vectors();
                    println!("{}: ok {} -- {}", v.name, v.ok, v.detail);
                    let (distinct, roots, cmuls) = gm::constructed_roots();
                    println!("constructed multi-root polynomial (labelled constructed, degree 8, one repeated root): {} distinct roots, recovered exact {}, {} GF(2^128) muls", roots.len(), roots == distinct, cmuls);
                    for row in gm::scaling_rows(seed) {
                        println!("scaling: {}-byte messages (12-byte AAD) degree {}, {} candidate(s), {} GF muls, true H recovered {}", row.msg_len, row.degree, row.candidates, row.gf_muls, row.true_recovered);
                    }
                    let dist = gm::dist_partial(seed, 0, gm::DIST_TRIALS);
                    println!("distribution ({} seeded trials): candidates total {} (all reproduce both tags: {}), max {}, exactly-1 {}/{}, true H in {}/{}, survivors exactly-1 {}/{}, forgery accepted {}/{}, {} GF muls total", dist.trials, dist.candidates_total, dist.reproduce_both, dist.candidates_max, dist.candidates_eq1, dist.trials, dist.true_in_candidates, dist.trials, dist.survivors_eq1, dist.trials, dist.forgery_accepted, dist.trials, dist.gf_muls_total);
                    println!("reuse contrast (v0.33.0/v0.27.0-v0.32.0 numbers core-referenced):");
                    for row in gm::contrast_rows() {
                        println!("  {}: {}", row.name, row.reuse);
                    }
                    println!("non-96 vectors: {}", gm::gcm_vectors_non96().detail);
                    for r in gm::non96_rows(seed) {
                        println!("non96: {}-bit IV degree {}, {} candidate(s), collapse {:?}, forgery {}, universal {}, fresh survivors {}", r.nonce_bits, r.degree, r.candidates, r.collapse, r.forgery_accepted, r.universal_accepted, r.fresh_control_survivors);
                    }
                    println!("truncated-tag analytic rows (spurious log2 N=2..6, enumeration/pick/blind log2):");
                    for r in gm::trunc_rows() {
                        println!("  t={}: spurious {:?}, enumeration 2^{}, candidate-pick 2^{}, blind 2^{}; {}", r.t, r.spurious_log2, r.enumeration_log2, r.pick_log2, r.blind_log2, r.note);
                    }
                    println!("random-nonce birthday collision probability:");
                    for r in gm::birthday_rows36() {
                        println!("  {}-bit nonce, 2^{} messages: p={:.6e} (log2 {:.2})", r.nonce_bits, r.log2_messages, r.prob, r.log2_prob);
                    }
                    for (a,b) in gm::guidance_rows() {
                        println!("guidance {}: {}", a, b);
                    }
                    println!("keyspace (conventions stated)");
                    for r in gm::keyspace_rows() {
                        println!("  {:<52} {:>24} log10 {:>6.2}  {}", r.name, r.total, r.log10, r.note);
                    }
                }
                _ => {
                    println!("{head}");
                    let d = gm::demo(seed, "HELLO GCM THIS MESSAGE USES A FRESH NONCE");
                    println!("key {} nonce {} (seed {seed})", hex(&d.key), hex(&d.nonce));
                    println!("plain   {}", String::from_utf8_lossy(&d.plain));
                    println!("sealed  {} (ciphertext||tag)", hex(&d.sealed.sealed));
                    println!("vectors (exact, anchors): {}", gm::gcm_vectors().detail);
                    println!("non-96/truncated vectors: {}", gm::gcm_vectors_non96().detail);
                    println!("run `enigma gcm attack` / `stats` (alias aes-gcm); options --nonce-bits N --tag-bits N");
                }
            }
        }
        _ => usage(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every `enigma CMD a|b|c` line of the usage text must pass the
    /// unknown-action check, or a documented invocation would exit 2.
    #[test]
    fn usage_actions_are_accepted() {
        let src = include_str!("main.rs");
        let usage = &src[src.find("fn usage()").unwrap()..src.find("fn parse_args").unwrap()];
        let mut checked = 0;
        for line in usage.lines() {
            let Some(i) = line.find("enigma ") else { continue };
            let mut words = line[i + 7..].split_whitespace();
            let (Some(cmds), Some(acts)) = (words.next(), words.next()) else { continue };
            if !acts.contains('|') || acts.starts_with('[') {
                continue;
            }
            for cmd in cmds.split('|') {
                for act in acts.split('|') {
                    let act = act.trim_end_matches("\\n");
                    assert!(unknown_action(cmd, Some(act)).is_none(), "enigma {cmd} {act} rejected");
                    checked += 1;
                }
            }
        }
        assert!(checked > 100, "only {checked} usage actions found");
    }

    #[test]
    fn typos_are_rejected_and_free_arguments_untouched() {
        assert_eq!(unknown_action("ccm", Some("atack")), Some(&["demo", "encipher", "attack", "stats"][..]));
        assert!(unknown_action("aes-gcm-siv", Some("x")).is_some());
        assert!(unknown_action("ccm", None).is_none());
        for cmd in ["enc", "dec", "freq", "trace", "keyspace", "scenario", "puzzle", "hill", "bombe", "drag"] {
            assert!(unknown_action(cmd, Some("ANYTHING")).is_none(), "{cmd}");
        }
    }
}
