# Enigma + Cryptanalysis Lab v0.38.15

Historically exact Enigma I / M3 / M4 machine plus the attacks that broke it:
frequency analysis, hill-climbing ciphertext-only attack, Bombe-style crib
attack, the Polish method end-to-end (Rejewski characteristic catalogue and
Zygalski perforated sheets and Rejewski's Bomba, with the
post-May-1940 negative control),
operator-mistake scenarios, seeded puzzle games, multiplayer attack races (hot-seat + async challenge codes, no server; hill/Bombe/annealing bot opponents), M4 U-boat key sheets /
Kenngruppen, the Lorenz SZ40/42 (Tunny) stream cipher with
Turingery wheel-breaking and the Colossus statistical attack, and the
Siemens Geheimschreiber T52 relay machine with the Swedish break
(Beurling, 1940) as a labelled modern reconstruction, and the
Hagelin C-38 / M-209 pin-and-lug machine with known-plaintext
daily-key recovery and ciphertext-only starts search, and the
Abwehr Enigma G (G31, the 11-15-17 cogwheel machine with driven
reflector and no plugboard) with exhaustive ciphertext-only
start/order search and the Wehrmacht contrast, and Purple
(Japanese 97-shiki Obun Inji-ki, stepping switches, sixes/
twenties split) with ciphertext-only sixes identification and
plugboard recovery -- the first non-European machine in the lab,
commercial Enigma K / Swiss K (settable reflector, no
plugboard; Swiss Air Force rewiring, Swiss Army modified
stepping) with exhaustive order+UKW+start search and the
Enigma-family keyspace table -- completing the Enigma family,
and Red / Coral / Jade, the rest of the Japanese colour family
(Red 91-shiki half-rotor with fixed AEIOUY sixes and 47-pin
break wheel; Coral JNA-20 and Jade JN-157 stepping-switch
machines with NO alphabet split) with recovery-length trials
isolating what Purple's moving sixes bought, and the Allied
machines: Typex (five rotors, two stationary, 5/7/9-notch
casings, slug wiring still classified so seeded and labelled;
Enigma-compat configuration reproducing BDZGO) and SIGABA /
ECM Mark II (15 rotors, irregular stepping driven by control
+ index banks, published index wiring, manual stepping-check
endpoints reproduced), with measured attack limits --
component exhaustive searches exact, joint annealing failing,
SIGABA crib search unique only with stepping known, and
Fialka M-125 (Soviet ten-rotor 30-contact machine, daily
punched-card full permutation, blocking-pin two-chain
stepping, magic-circuit reflector with self-encipherment;
PROTON-2 adjustable + fixed rotor modes; Soviet 68,
Polish 3K, Hungarian 5K and Czechoslovak 6K series
published wiring/pins -- 3K/6K cross-checked against the
reversed-maze and 20-step tables exactly, 68/5K from
Crypto Museum's simulator XML validated against the
3K/6K data and both published 20-step tables exactly --
plus a labelled seeded lab series) with component/crib searches
exact and joint annealing measured failing, and the CCM Combined Cipher
Machine (the Typex/SIGABA interop adaptor basket: same
five cam-stepped rotors in both hosts, cross-host traffic
asserted byte-identical; period exactly 338 or 4,394 for
every key (proved, and checked over seeded keys), the 338
short cycle measured as a depth leak;
wiring/cams seeded and labelled), and the post-war pair
Nema (Swiss: four contact wheels + moving reflector + five
drive wheels, published wiring/notch rings, published
26-step sequence reproduced exactly, period 17,576) and
KL-7 ADONIS (US: eight 36-contact rotors, static fourth,
re-entry loop-back, CCM/HERMES descendant; wiring/cams
seeded and stepping modelled, still classified), with
component/crib searches exact and joint annealing measured
failing on both, and the 1920s origins: Kryha (sliding
mixed alphabets, 17-segment lever stepping, period 442;
alphabet annealing recovers 100% at Friedman's 1,135-char
test length), the later Kryha adjustable model (52 holes
over a 179-tooth drive wheel, period 26*s to 1,352;
period survey, coincidence scan recovering s, same
alphabet annealing), Hebern (first wired-rotor machine,
five rotors, odometric stepping, period 16,900;
exhaustive moving starts exact at 200 chars) and the
Hebern single-rotor Electric Code machine (reciprocal
pairing, regular stepping, period 26; ciphertext-only
wiring annealing 100% at 200 chars), and the Kryha
Diplomat autokey model (Typ Diplomat: two control
wheels, both rings move, 3-letter window button rule
from patent 519925; NO evidence of operational use --
modelled interpretation, labelled; no fixed period,
error/depth behaviour measured, alphabet annealing
measured failing where standard/adjustable fall), and
the Kryha Liliput pocket model (pins set by stylus,
interoperable with the adjustable desktop model --
Marks 2011, not the early Standard; documented 1943
SD "Red" network preset: even holes closed, period
676, published components, stepped before the first
letter, tooth counts seeded and labelled; interop
asserted exact both directions, depth attack
recovering the components from 8 messages / 2,300
letters at Coast Guard scope, slip/wear model) with
a Kryha family table (produced Standard/Adjustable/
Liliput + Diplomat labelled unbuilt) --
with an origins contrast table (period / nominal
keyspace / measured attack), and the electronic
transition: KL-51/RACE generation (documented history;
algorithm classified, so a representative 3-LFSR
keystream generator, Geffe + alternating-step clocking,
labelled as lab model) with Berlekamp-Massey and
correlation attacks measured against linear complexity,
and the mass-market generation: A5/1 (GSM majority-clocked
19/22/23 LFSRs, BGW published test vector reproduced
exactly; clocking/LC measured, R3 component and
time-memory tradeoff demo at labelled scale) and E0
(Bluetooth summation combiner, specification sample
data set 4 reproduced exactly; combiner bias/LC
measured, KNOB key-length enumeration exact at 1-2
bytes, LFSR1 component exact) with a mass-market
contrast table, and the deliberate weakenings: A5/2
(GSM export variant: separable 17-bit clock controller
R4, BGW test vector exact; schedule separability,
hinge/component searches and quadratic-system size
measured) and COMP128-1 (SIM A3/A8: 8 compression
rounds, Kc truncated to 54 bits with ten zero bits,
two published vectors exact; SRES birthday and Kc
enumeration measured) with a GSM weakening contrast
table, and ChaCha20 measured from the attack angle
only (RFC 8439 vectors exact; avalanche saturating by
round 3, reduced-round differential bias dying after
round 3 at stated samples, Berlekamp-Massey and
correlation instruments failing at chance, nonce
reuse as an exact two-time pad), Salsa20 measured
against ChaCha20 on identical seeds/trials/samples
(eSTREAM vectors exact; avalanche saturation round 4
vs ChaCha round 3, round-3 differential bias 0.4966
vs 0.0540, both at noise level from round 4;
BM/correlation and nonce-reuse verdicts identical at
20 rounds), and Poly1305
measured from the forgery angle only, completing the
ChaCha20-Poly1305 AEAD attack story (RFC 8439 vectors
exact; one-time-key reuse recovering r by general
root finding mod 2^130-5 (gcd with x^p - x +
Cantor-Zassenhaus splitting, measured 16B-1KB)
and forging a third tag,
AEAD nonce reuse as a compound keystream+MAC-key
break with a forged message accepted, Bernstein
forgery bound 8*ceil(L/16)/2^106 with truncated-tag
guessing measured; multi-message collapse N=2..8
under one reused key measured abrupt -- clamp
isolates r from the first pair, unclamped
reproducing-all 7 -> 1 at N=3 -- and truncated-tag
recovery by exact K enumeration at scaled
t=124/120/116 with labelled extrapolation to
t=64/32/16: information pins r long before
enumeration can find it), and XSalsa20-Poly1305
secretbox measured from the reuse-forgery angle
only (HSalsa20 subkey derivation, 192-bit nonce;
published NaCl secretbox vector exact, cross-checked
PyNaCl/libsodium; nonce reuse recovering the other
plaintext and (r, s) straight from the ciphertexts
with a forged third message accepted, fresh-nonce
control 0 survivors; random-nonce birthday bound
core-computed: at 2^32 messages collision 0.3935
for Salsa20's 64-bit nonce vs ~2^-129 for XSalsa20's
192-bit -- why HSalsa20 exists), and XChaCha20/
HChaCha20 measured from the extended-nonce angle
only, completing the pair (draft-arciszewski-
xchacha-03 vectors exact -- an expired Internet-
Draft, not an RFC, but widely deployed in
libsodium and cross-checked against it; nonce
reuse recovering the other plaintext and (r, s)
from reconstructed MAC inputs with a forged third
message accepted under the same AAD, fresh-nonce
and partial-reuse controls 0 survivors, XSalsa20
and XChaCha20 birthday rows identical at 192 bits
-- the pair differs in core diffusion, not nonce
arithmetic), and the nonce-misuse-resistant AEAD
contrast (v0.33.0): AES-SIV (RFC 5297, S2V/CMAC
synthetic IV + CTR, deterministic and nonce-based)
and AES-128-GCM-SIV (RFC 8452, per-nonce record
keys, POLYVAL over the plaintext, synthetic tag)
measured under the same nonce reuse that destroyed
the ChaCha/Salsa AEADs above -- equality leak only
(same nonce+plaintext+AAD seals identically),
ciphertext-XOR agreement 0.4993 / 0.5007 (no
two-time pad), IV/tag avalanche ~64/128, forgery
attempts (transplant, XOR-delta) rejected 8/8 both;
RFC 8452 section 9 bounds shrink with repeat count,
stated honestly, and AES-128-GCM measured from the
forbidden-attack angle only (v0.34.0, the
catastrophic counterpart: NIST SP 800-38D, 96-bit
nonce, McGrew-Viega cases 1-4 exact and OpenSSL
cross-checked; nonce reuse = exact two-time pad
plus the GHASH key H recovered by exact root
finding over GF(2^128) -- gcd with x^(2^128)-x by
Frobenius squaring + trace-map splitting -- about
two candidates typically, third-message filter
identifies H + E_K(J0), universal forgery for that
nonce accepted by the real opener, AES key itself
not recovered; unequal lengths/AAD and fresh-nonce
controls measured), AES-GCM scope completion
(v0.36.0: other IV lengths -- J0 = GHASH_H(IV||pad||
[len]_64), McGrew-Viega cases 5-6 published exact,
128/256-bit IV OpenSSL cross-checked; reuse attack
unchanged at 64/128/256/480-bit IVs, candidates
1/2/4/1 collapsing to true (H, mask), forgery
accepted, fresh-IV control 0 survivors -- and
truncated tags 96/64/32: candidates ~2^(128-t) at
two messages, exact enumeration at scaled
t=124/120 (16/279 candidates, 1 survivor, 1
forgery-accepted), monomial exact 4096/65536 at
t=116/112, pool collapse and blind guessing
measured at scaled t, real-t analytic rows and
SP 800-38D Appendix C / 2^32-invocation guidance
cited, birthday table 96-bit vs XChaCha 192-bit),
and reduced-round margin
measurement (v0.35.0: ChaCha8/12, XChaCha8/12 --
HChaChaR + ChaChaR both reduced, the kernel/Adiantum
and RustCrypto definition; libsodium has no reduced
ChaCha variant, scope corrected -- and Salsa20/8/12
reference, same seed/trials/samples as the ChaCha/
Salsa instruments: avalanche finals ideal, HChaChaR
subkey saturation round 3, final-round bias at
noise level on every path incl. XChaCha prefix/tail,
BM chance at 8/12/20, core margin table +4..5 rounds
beyond instrument death at 8 rounds, +8..9 at 12,
+16..17 at 20; ChaCha7/Salsa20/8 literature cited not
claimed, ChaCha12 not a TLS/QUIC variant, deployed
20-round variants untouched). AES-128 implemented from FIPS 197
as a primitive only -- construction traces are
deliberately not duplicated here: that is
[Boyko's Cryptographer repo](https://github.com/BoykoNeov/Cryptographer),
the modern-crypto trace explorer this lab cross-links
instead (division of labour: Cryptographer = how
modern ciphers are built, this lab = measured
cryptanalysis).

One zero-crate Rust core serves every surface (house pattern, same as the
other labs): Windows desktop CLI + GUI, and a single-file browser app running
the same core compiled to WASM. There is no parallel JavaScript Enigma.

## Run

- **Browser:** open `index.html` (single file, WASM embedded, offline).
- **Windows:** double-click `enigma-gui.exe` for the GUI, or use `enigma.exe`
  in a terminal. (Cross-compiled; not run on physical Windows yet.)
- **From source:** `cargo build --release`, then
  `./target/release/enigma-gui` or `./target/release/enigma validate`.

## CLI

```
enigma validate [--hill]     validation anchors (241 with --hill, 238 without)
enigma enc [settings] TEXT   encipher = decipher; defaults I II III/B/AAA/AAA
enigma trace [settings] A    signal-path trace for one keypress
enigma freq TEXT             frequencies, IoC, chi-squared, quadgram score
enigma keyspace [pairs]      keyspace accounting
enigma hill                  seeded demo: 600 chars, known order+rings
enigma hill --ct TEXT --rotors II,IV,I --rings CFJ [--all-orders]
enigma bombe                 seeded demo: WETTERVORHERSAGE crib
enigma bombe --ct TEXT --crib TEXT --offset N --rotors I,II,III --rings BDF
enigma bombe --full [--wrong-crib]  unknown order+rings+start + triage
enigma bombe --all-orders    all 60 orders, rings given, + triage
enigma bombe --trials        full-search stop counts vs crib length
enigma drag --ct TEXT --crib TEXT
enigma scenarios | enigma scenario ID | enigma puzzle SEED DIFF
enigma race demo|new|bots|stats [--seed N --diff 1|2|3 --code CODE]  attack races
enigma zygalski demo|solve|sheets|catalogue
    [--seed N --messages N --era characteristic|sheets|post1940
     --lazy --orders60]        Polish method: seeded day, sheet stack,
                               characteristic catalogue, catalogue cost
enigma bomba demo|run|stats
    [--seed N --messages N --era sheets|post1940 --orders60
     --rotors I,II,III --triple N --all-orders]
                               Bomba kryptologiczna: same-letter female
                               triple, simultaneity sweep, stops, finishing
enigma naval sheet|demo|attack [--seed N --day N --net N]
                               M4 U-boat key sheets / Kenngruppen
enigma lorenz demo|encipher|attack|depth|turingery
    [--seed N --len N --model sz40|sz42a|sz42b --p5 --text TEXT
     --msg-len N --trials N]
                               Lorenz SZ40/42 (Tunny) + Colossus 1+2
                               break-in, depth scenario, reliability;
                               turingery = wheel-breaking from keystream
                               (patterns exact SZ40, partial SZ42A),
                               fresh-message payoff, stale-pattern
                               control, accuracy vs keystream length
enigma t52 demo|encipher|attack|depth|contrast
    [--seed N --len N --variant ab|c --text TEXT
     --msg-len N --trials N]   Geheimschreiber T52a/b (+T52c approx):
                               relay permutation machine, depth
                               invariants vs Lorenz, Swedish-break
                               pattern recovery + fresh-message payoff
enigma hagelin demo|encipher|attack|starts|depth|stats
    [--seed N --len N --text TEXT --msg-len N
     --trials N --restarts N]  Hagelin C-38 / M-209 pin-and-lug
                               machine, displacement statistics,
                               known-plaintext recovery, starts
                               search, indicator-reuse depth
enigma g demo|encipher|attack|stats|contrast
    [--seed N --len N --wiring standard|g312 --text TEXT
     --trials N --known-order]  Abwehr Enigma G (G31): 11-15-17
                               cogwheel stepping, driven reflector,
                               no plugboard; exhaustive start/order
                               attack + Wehrmacht contrast
enigma purple demo|encipher|attack|stats
    [--seed N --len N --text TEXT --restarts N --iters N
     --unknown-indicator --trials N]
                               Purple 97-shiki: sixes/twenties
                               stepping switches, carry stepping,
                               ciphertext-only sixes identification
                               (LLR over 230,230 sets) + plugboard
                               annealing; indicator-known scope,
                               unknown-indicator measured limit
enigma typex demo|encipher|attack|stats
    [--seed N --len N --notches 5|7|9 --text TEXT
     --restarts N --iters N --trials N]
                               Typex (British): five rotors,
                               two stationary, multiple
                               notches; component exhaustive
                               search exact, all-positions
                               annealing measured failing
enigma sigaba demo|encipher|attack|stats
    [--seed N --len N --text TEXT
     --restarts N --iters N]   SIGABA / ECM Mark II: 15
                               rotors, irregular stepping;
                               crib search (stepping known)
                               + wrong-stepping control,
                               annealing measured limits
enigma ccm demo|encipher|attack|stats
    [--seed N --len N --text TEXT --hermes
     --restarts N --iters N]   CCM Combined Cipher Machine:
                               Typex/SIGABA interop basket,
                               cam stepping, 338 short cycle;
                               cross-host demo, crib search
                               (no stepping known), annealing
                               limit, short-period depth attack
enigma kryha demo|encipher|attack|stats [--adjustable|--liliput|--diplomat]
    [--seed N --len N --text TEXT
     --restarts N --iters N]   Kryha (1924): sliding mixed
                               alphabets, 17-segment lever
                               stepping, period 442;
                               --adjustable = 52-hole model,
                               period 26*s to 1,352, survey;
                               --liliput = pocket model, 1943
                               historical preset default
                               (--seeded random key),
                               interoperable with adjustable,
                               depth/component attacks;
                               --diplomat = autokey model
                               (1931 patent, modelled, no
                               operational evidence)
enigma hebern demo|encipher|attack|stats [--single]
    [--seed N --len N --text TEXT
     --restarts N --iters N]   Hebern (1923): first wired-
                               rotor machine, 5 rotors,
                               odometric stepping, period
                               16,900; --single = Electric
                               Code 1-rotor, period 26
enigma electronic demo|encipher|attack|stats
    [--seed N --len N --mode geffe|altstep --text TEXT
     --trials N]  (alias kl51)  KL-51/RACE generation:
     representative 3-LFSR generator (NOT classified
     KL-51 algorithm); BM + correlation attacks
enigma a51 demo|encipher|attack|stats [--seed N --text TEXT]
                               A5/1 GSM majority-clocked
                               LFSRs, BGW vector exact;
                               R3 component + TMTO demo
enigma e0 demo|encipher|attack|stats [--seed N --text TEXT]
                               E0 Bluetooth summation
                               combiner, spec sample data
                               exact; KNOB enumeration
enigma a52 demo|encipher|attack|stats [--seed N --text TEXT]
                               A5/2 GSM export variant:
                               separable R4 clock control,
                               BGW vector exact; hinge +
                               quadratic system measured
enigma comp128 demo|encipher|attack|stats [--seed N]
                               COMP128-1 A3/A8: Ki+RAND ->
                               SRES+Kc, Kc truncated to
                               54 bits; birthday + enum.
enigma chacha demo|encipher|attack|stats|compare|reduced
    [--seed N --text TEXT --rounds N]
                               ChaCha20 ATTACK ANGLE only:
                               avalanche, reduced-round
                               bias, BM/correlation failure,
                               nonce-reuse two-time pad.
                               Construction trace: Boyko's
                               Cryptographer repo (not here)
enigma salsa demo|encipher|attack|stats|compare|reduced
    [--seed N --text TEXT --rounds N]
                               Salsa20 MEASUREMENT angle +
                               Salsa-vs-ChaCha comparison
                               (same seeds/trials/samples;
                               `enigma chacha compare` is
                               the same table). Construction
                               traces: Boyko's Cryptographer
                               repo (not here)
enigma poly1305 demo|encipher|attack|multi|stats
    [--seed N --text TEXT]   (alias aead)
                               Poly1305 FORGERY angle +
                               ChaCha20-Poly1305 AEAD:
                               one-time-key reuse root
                               recovery (general length,
                               Cantor-Zassenhaus), nonce-
                               reuse compound break, forgery
                               bound + guessing measured,
                               multi-message collapse +
                               truncated-tag enumeration
                               (scaled) + extrapolation.
                               Construction trace: Boyko's
                               Cryptographer repo (not here)
enigma xsalsa demo|encipher|attack|stats
    [--seed N --text TEXT]   (alias secretbox)
                               XSalsa20-Poly1305 secretbox
                               REUSE-FORGERY angle: HSalsa20
                               subkey, 192-bit nonce, tag
                               over ciphertext; nonce reuse
                               = plaintext + (r,s) recovery
                               + forged message accepted;
                               birthday bound 64/96/192.
                               Construction trace: Boyko's
                               Cryptographer repo (not here)
enigma xchacha demo|encipher|attack|stats|reduced
    [--seed N --text TEXT]   XChaCha20/HChaCha20
                               EXTENDED-NONCE angle vs
                               XSalsa20 (draft-arciszewski-
                               xchacha-03, expired draft,
                               not an RFC; libsodium-
                               deployed): reuse forgery
                               with AAD, partial-reuse
                               controls, birthday pair
                               equality, HChaCha20
                               avalanche. Construction
                               trace: Boyko's Cryptographer
                               repo (not here)
enigma siv demo|encipher|attack|stats
    [--seed N --text TEXT]   (alias aes-siv)
                               AES-SIV (RFC 5297) NONCE-
                               MISUSE-RESISTANT contrast:
                               S2V/CMAC synthetic IV + CTR;
                               reuse = equality leak only,
                               no two-time pad, forgery
                               attempts rejected. AES
                               trace: Boyko's Cryptographer
                               repo (not here)
enigma gcmsiv demo|encipher|attack|stats
    [--seed N --text TEXT]   (aliases aes-gcm-siv, gcm-siv)
                               AES-128-GCM-SIV (RFC 8452):
                               per-nonce record keys,
                               POLYVAL over plaintext,
                               synthetic tag; reuse =
                               equality leak within
                               section 9 bounds (measured)
enigma gcm demo|encipher|attack|stats
    [--seed N --text TEXT --nonce-bits N
     --tag-bits N]   (alias aes-gcm)
                               AES-128-GCM (SP 800-38D,
                               any IV length, truncated
                               tags) FORBIDDEN
                               ATTACK angle (Joux 2006):
                               nonce reuse = two-time pad
                               + GHASH key H recovered by
                               GF(2^128) root finding,
                               universal forgery for that
                               nonce accepted; key itself
                               not recovered. AES/GCM
                               trace: Boyko's
                               Cryptographer repo
enigma fialka demo|encipher|attack|stats|steptable
    [--seed N --len N --text TEXT --fixed
     --series 68|3k|5k|6k|lab
     --restarts N --iters N --trials N]
                               Fialka M-125: 10 rotors x 30
                               contacts, punched-card
                               permutation, blocking-pin
                               stepping, magic-circuit
                               reflector; component/crib
                               exact, annealing measured
                               failing, keyspace accounting
enigma red|coral|jade demo|attack|stats
    [--seed N --len N --restarts N --iters N --trials N]
                               Red 91-shiki half-rotor (fixed
                               AEIOUY sixes, break wheel), Coral
                               JNA-20 / Jade JN-157 (no split);
                               plugboard attacks, Jade crib
                               setting search, family table;
                               red attack --trials N adds the
                               Red vs Purple-fixed-sixes vs
                               Purple recovery-length comparison
enigma k demo|encipher|attack|stats|contrast
    [--seed N --len N --variant commercial|swiss
     --stepping standard|army --text TEXT
     --trials N --known-order --known-ukw]
                               Commercial Enigma K / Swiss K:
                               settable reflector (x26 attack
                               cost), no plugboard; exhaustive
                               order+UKW+start search, family
                               keyspace table, Wehrmacht contrast
settings flags: --rotors I,II,III --refl B|C|B-thin|C-thin --rings AAA
                --pos AAA --plug AB,CD,EF --greek Beta,A,A
```

A command with actions (`demo|attack|stats`, ...) rejects an unknown
action: it prints the valid ones and exits with status 2 (before
v0.38.15 it ran the demo).

## Build

- WASM + single-file web app: `./build-wasm.sh` (needs the
  `wasm32-unknown-unknown` target).
- Windows from Windows: `build-windows.bat`.
- Windows cross-compile: `cargo build --release --target x86_64-pc-windows-gnu`.

## What's inside

- `src/machine.rs` — rotors I–VIII, Greek Beta/Gamma, reflectors B/C/B-thin/
  C-thin, ring settings, plugboard, double-stepping, signal-path trace,
  keyspace math.
- `src/analysis.rs` — frequencies, index of coincidence, quadgram model
  (corpus provenance stated in the file header and `docs/MODEL.md`).
- `src/attacks.rs` — conditional-IoC screen + plugboard hill-climbing
  (order searchable, rings given; unknown rings measured failing),
  Bombe menu/diagonal-board contradiction test in three scopes
  (known order+rings; all 60 orders; full unknown order+rings+start
  via stepping-pattern equivalence classes + checking-machine triage),
  crib dragging, indicator characteristic.
- `src/zygalski.rs` — Polish method: three-era day-traffic generator
  (characteristic / sheets / post-1940), females, exact perforated-sheet
  stack over ring settings, characteristic catalogue search with joint
  product invariants, plugboard finishing (female fixed-point constraints,
  conjugacy), catalogue hole accounting for 6 vs 60 rotor orders.
- `src/bomba.rs` — Bomba kryptologiczna: same-letter female triples,
  exact simultaneity sweep over 17,576 ring settings (stops, masks for
  the six-replica animation), triple-availability formula + simulation.
- `src/naval.rs` — Schlüssel M monthly key sheets, Kenngruppenbuch,
  indicator procedure, short-signal weather format, M4 Bombe demo.
- `src/lorenz.rs` — Lorenz SZ40/42A/42B twelve pin wheels (chi/psi/mu,
  limitations incl. P5), ITA2 teleprinter layer, Aug-1941-class depth
  with crib-dragging, Tutte 1+2 break-in counting, chi setting, de-chi,
  psi/mu setting (labelled modern shortcut), reliability trials,
  one-time-pad negative control.
- `src/turingery.rs` — wheel-breaking: chi delta-pattern vote +
  integration (Turingery in essence), mu61 step-transition statistic,
  exact mu37/psi derivation (labelled modern reconstruction),
  complement/rotation ambiguity handling, accuracy-vs-length trials,
  fresh-message payoff with recovered patterns only, stale-pattern
  negative control. SZ40 exact at a few thousand keystream chars;
  SZ42A partial (limitation hides chi2 delta pins); SZ42B refused.
- `src/t52.rs` — Geheimschreiber T52a/b (ten cam wheels 73..47,
  plugboard XOR/swap relay logic, QEK/QEP procedure; T52c XOR-matrix
  labelled approximation, T52d/e omitted with reasons), Lorenz-vs-T52
  contrast statistics, depth invariants, known-plaintext cam-pattern
  recovery (periodicity optimisation, labelled modern reconstruction
  of the Swedish break), QEP offset search, stale-machine control.
- `src/hagelin.rs` — Hagelin C-38 / M-209 (six pin wheels
  26/25/23/21/19/17, 27 lug bars, reciprocal slide; displacement
  depends only on the 6-bit active-pin mask), displacement
  statistics and keyspace accounting, residue pin detection,
  known-plaintext pin+lug recovery by annealing, ciphertext-only
  starts recovery by coordinate ascent with restarts, depth
  crib-dragging. Key generation is a stated lab model, not a
  historical key list.
- `src/enigma_g.rs` — Abwehr Enigma G31 (three rotors 17/15/11
  notches + driven reflector, cogwheel stepping, no plugboard;
  documented standard + G312 wiring sets), stepping statistics
  and full-cycle period, Abwehr double-indicator procedure,
  ciphertext-only exhaustive start/order search, Wehrmacht
  no-plugboard contrast, wrong-wiring negative control.
- `src/purple.rs` — Purple 97-shiki (plugboard sixes/twenties
  split, one + three 25-contact stepping switches, documented
  carry stepping, S-T1,T2,T3-FM indicator state; switch wirings
  seeded reconstruction, labelled), sixes traffic signature,
  ciphertext-only attack: LLR sixes identification over all
  230,230 sets + top-six candidate screening, exhaustive sixes
  order/start, twenties plugboard annealing (English trigram
  model, corpus composed for the lab and disclosed),
  unknown-indicator joint search as measured limit.
- `src/japanese.rs` — Red (91-shiki Type A half-rotor, 60
  contacts, fixed AEIOUY sixes, 47-pin break wheel with 11
  removable teeth), Coral (JNA-20, 3 banks x 26 circuits,
  metric stepping, no split) and Jade (JN-157, 5 banks x 25
  circuits, 3 stepping + 2 hand-set, 50 kana upper/lower,
  plugboard cipher-side only) on one parameterised metric
  bank engine + Red half-rotor engine, reusing Purple's
  corpus/scorer. Wirings seeded reconstruction; cyclic motion
  orders modelled (which three Coral/Jade used is unstated in
  sources used); Jade symbols abstract + synthetic plaintext.
  Attacks: Red plugboard recovery with no identification
  stage, controlled Purple-fixed-sixes trials, Coral
  whole-plugboard annealing + exhaustive setting search,
  Jade Rattler-scope crib setting search (29,296,875
  candidates), family keyspace table.
- `src/enigma_k.rs` — commercial Enigma K + Swiss K (published
  wirings; Swiss set = known Air Force rewiring, Army/Foreign
  Ministry wirings unknown and not invented; ETW/UKW shared,
  turnovers Y/E/N, settable UKW with ring, no plugboard;
  standard pawl double-stepping + Swiss Army modified stepping
  as labelled modelled interpretation), family keyspace table
  (K/Swiss/I/M4/G), ciphertext-only exhaustive order+UKW+start
  search (rings known, standard stepping), reflector-cost
  measurement (x26), Wehrmacht contrast reconciled with the
  G contrast, wrong-variant negative control.
- `src/typex.rs` -- Typex Mk 22 class (five rotors, leftmost
  three stepping with double-step, rightmost two stationary,
  slug choice 5-of-10 reversible, 5/7/9-notch casings; slug/
  reflector/notch wiring seeded reconstruction -- official
  wiring still classified, labelled), Enigma-compat
  configuration reproducing AAAAA -> BDZGO, stepping
  frequencies/periods by exact cycle enumeration, keyspace
  vs Enigma I, component exhaustive attacks exact (676 /
  17,576), all-positions annealing measured failing (no
  partial credit through the stationary pair).
- `src/sigaba.rs` -- SIGABA / ECM Mark II (cipher/control/
  index banks of five, no reflector, F/G/H/I live inputs,
  documented bunching + magnet pairing, published index
  wiring, control odometer reproducing CSP 1100(C) stepping
  checks ONNNO/OZYTO; 26-contact wirings seeded, labelled),
  indicator setup stepping, exact stepping distribution by
  enumeration over C(26,4) output sets vs measured run,
  keyspace accounting, crib search over 26^5 cipher starts
  (unique stop with stepping known, zero stops with stepping
  wrong), ciphertext-only annealing measured limits.
- `src/ccm.rs` -- CCM Combined Cipher Machine (Typex/SIGABA
  interop adaptor basket: five cam-stepped rotors from ten,
  straight or reversed, 967,680 wheel orders, no reflector,
  centre wheel steps every letter, neighbours governed by
  even 8-16 notch cams; HERMES crossed-drive variant;
  wiring/cams seeded reconstruction, labelled), cross-host
  interop asserted exact, period survey (338 or 4,394 only),
  stepping statistics vs cam density, keyspace vs parents,
  crib search over 26^5 starts with no stepping sequence
  known, annealing measured limit, 338-period depth attack.
- `src/fialka.rs` -- Fialka M-125-3 class (ten 30-contact
  rotors, Cyrillic ring alphabet, daily punched-card full
  permutation, PROTON-2 adjustable cores + fixed mode,
  blocking-pin two-chain stepping with opposite directions,
  magic-circuit reflector: 13 pairs + 3-cycle + isolated
  contact 13, coding/decoding distinct; 68/3K/5K/6K
  published wiring/pins/fixed wiring, lab series seeded,
  card seeded
  daily key), stepping statistics vs
  chain theory, keyspace accounting (card 30! log10 32.42),
  component/crib searches exact, annealing measured failing.
- `src/postwar.rs` -- Nema (war + training variants,
  published wiring ETW/A-F/UKW + notch rings, two-transmission
  drive-wheel stepping reproducing Sullivan & Weierud Fig. 7
  exactly, period 17,576 survey, keyspace, crib search over
  contact+UKW starts, annealing measured limit) and KL-7
  (8x36 rotors from 12, static fourth, alphabet/notch ring
  offsets, re-entry iteration with pass statistics, crossed
  cam-switch stepping modelled and labelled, period survey
  vs CCM 338 collapse, lineage keyspace table, component
  crib search, annealing measured limit).
- `src/origins.rs` -- Kryha standard machine (two sliding
  mixed alphabets, 17-segment control wheel, total kick
  111, period 442 exact; alphabets/kicks seeded labelled;
  depth coincidence, exhaustive start, alphabet annealing
  100% at 1,135 chars), Kryha adjustable (52 holes/179
  teeth, period 26*s), Kryha Liliput pocket model
  (pins vs screws, interoperable with adjustable;
  documented 1943 preset with published components,
  teeth seeded; interop exact both directions, depth
  components exact from 8 messages/2,300 letters,
  slip/wear + family table), Kryha Diplomat autokey model
  (two 17-segment control wheels, 3-letter window rule,
  patent 519925; modelled interpretation, no
  operational evidence; coincidence scan, error/depth
  measurements, exhaustive start, known-plaintext hit
  recovery, alphabet annealing measured failing),
  Hebern single-rotor (reciprocal pairing, period 26)
  and Hebern five-rotor machine
  (odometric stepping medium/static/slow/static/fast,
  slow carry every 650, period 16,900 exact; wiring
  seeded labelled; exhaustive moving starts + crib exact,
  all-starts annealing measured limit).
- `src/electronic.rs` -- electronic transition representative
  (KL-51/RACE generation; algorithm classified, lab model
  labelled): 3 LFSRs 23/17/29, Geffe + alternating-step
  clocking, ITA2 XOR, bias/LC profiles, Berlekamp-Massey
  and correlation divide-and-conquer attacks.
- `src/massmarket.rs` -- A5/1 GSM (majority-clocked
  19/22/23 LFSRs, BGW test vector exact, clocking/LC
  measured, R3 component + TMTO demo labelled scale)
  and E0 Bluetooth (summation combiner, specification
  sample set 4 exact, bias/LC measured, KNOB
  enumeration + LFSR1 component exact), mass-market
  contrast table; plus deliberate weakenings A5/2
  (separable R4 clock control, BGW vector exact,
  hinge/component/quadratic-system measured) and
  COMP128-1 (A3/A8 butterfly compression, Kc truncated
  to 54 bits, two published vectors exact, SRES
  birthday + Kc enumeration measured), GSM weakening
  contrast table.
- `src/chacha.rs` -- ChaCha20 attack angle only
  (RFC 8439 implemented from the standard, vectors
  exact; avalanche vs rounds, reduced-round
  differential-bias scan, BM/correlation failure,
  nonce-reuse two-time pad with crib drag, modern
  Geffe/A5/1/ChaCha20 contrast table). Construction
  trace deliberately absent: see
  [Cryptographer](https://github.com/BoykoNeov/Cryptographer).
- `src/salsa.rs` -- Salsa20 measurement angle +
  Salsa-vs-ChaCha diffusion/bias comparison
  (Bernstein 2005 specification implemented from
  spec, eSTREAM vectors exact, PyCryptodome
  cross-checked; identical seed/trials/samples to
  ChaCha instruments: avalanche saturation round 4
  vs 3, round-3 bias 0.4966 vs 0.0540, bias death
  round 4 both, BM/correlation failure and nonce
  reuse for both). Construction traces deliberately
  absent: see
  [Cryptographer](https://github.com/BoykoNeov/Cryptographer).
- `src/poly1305.rs` -- Poly1305 + ChaCha20-Poly1305
  AEAD forgery angle only (RFC 8439 implemented from
  the standard, vectors exact and OpenSSL
  cross-checked; clamp accounting 22 bits cleared /
  106-bit r, one-time-key reuse general root
  recovery (gcd(f, x^p - x) + Cantor-Zassenhaus
  splitting, 16B-1KB measured) + third-tag
  forgery, AEAD nonce-reuse
  compound break, forgery bound + truncated-tag
  guessing, multi-message collapse N=2..8 +
  truncated-tag K enumeration at scaled t with
  pool filter and labelled extrapolation,
  MAC-vs-stream contrast table).
  Construction trace deliberately absent: see
  [Cryptographer](https://github.com/BoykoNeov/Cryptographer).
- `src/xsalsa.rs` -- XSalsa20-Poly1305 secretbox
  reuse-forgery angle only (Bernstein XSalsa20 paper
  + Cryptography in NaCl implemented from spec,
  published NaCl secretbox vector exact and PyNaCl/
  libsodium cross-checked, subkey/keystream
  cross-checked by composition and labelled; HSalsa20
  subkey, tag over ciphertext only, tag||ciphertext
  framing with padded-API mapping stated; nonce-reuse
  plaintext + (r, s) recovery via the general root
  finder + forged message accepted, fresh-nonce
  control, birthday bound 64/96/192-bit, HSalsa20
  avalanche, AEAD contrast table). Construction trace
  deliberately absent: see
  [Cryptographer](https://github.com/BoykoNeov/Cryptographer).
- `src/xchacha.rs` -- XChaCha20/HChaCha20
  extended-nonce angle only (draft-arciszewski-
  xchacha-03 implemented from the draft text --
  expired draft, not an RFC, stated plainly;
  draft HChaCha20/AEAD/stream vectors exact and
  PyNaCl/libsodium cross-checked; HChaCha20 subkey
  first+last row, derived nonce 00000000||
  nonce[16..24], RFC 8439 AEAD framing
  ciphertext||tag contrasted with secretbox;
  nonce-reuse plaintext + (r, s) recovery from
  reconstructed MAC inputs + forged message
  accepted under same AAD, fresh-nonce and
  prefix/tail partial-reuse controls, birthday
  pair equality with XSalsa20, HChaCha20
  avalanche, truncated subkey-prefix collision,
  four-variant contrast table). Construction trace
  deliberately absent: see
  [Cryptographer](https://github.com/BoykoNeov/Cryptographer).
- `src/aes_siv.rs` -- nonce-misuse-resistant AEAD
  contrast (v0.33.0): AES-128 primitive from FIPS 197
  (computed S-box, inverse checked; AES-192/256 out
  of scope, stated), AES-CMAC (RFC 4493), AES-SIV
  (RFC 5297 S2V + CTR, deterministic + nonce-based,
  Appendix A vectors exact, cross-checked OpenSSL
  EVP AES-128-SIV identical), POLYVAL + GHASH
  relation (RFC 8452 Appendix A both directions,
  mulX_POLYVAL erratum corrected), AES-128-GCM-SIV
  (RFC 8452 per-nonce record keys, POLYVAL over
  plaintext, Appendix C.1 vectors exact; no local
  GCM-SIV cross-check exists, stated). Seeded misuse
  measurement both schemes: equality leak asserted,
  XOR agreement ~0.5, avalanche ~64/128, counted
  forgery attempts rejected, contrast + section 9
  bounds tables. AES construction trace deliberately
  absent: see
  [Cryptographer](https://github.com/BoykoNeov/Cryptographer).
- `src/gcm.rs` -- AES-128-GCM forbidden attack
  (v0.34.0): SP 800-38D construction as far as the
  attack needs it (AES-192/256 out of scope, stated;
  H = E_K(0), J0 = nonce||0^31||1 at 96-bit IV and
  GHASH_H(IV||pad||[len]_64) otherwise (v0.36.0),
  truncated tags 96/64/32, CTR from
  inc32(J0), GHASH over padded AAD/ciphertext/length
  block reusing `aes_siv` GHASH multiplication),
  McGrew-Viega AES-128 cases 1-4 exact, cross-checked
  OpenSSL EVP AES-128-GCM identical. Joux 2006:
  reused nonce gives exact two-time pad and a tag
  polynomial in H over GF(2^128) (bit-reverse map to
  standard basis x^128+x^7+x^2+x+1 asserted), solved
  by gcd with x^(2^128)-x (Frobenius squaring) +
  trace-map splitting; ~2 candidates typically
  (124/64 seeded trials, max 4), third-message
  filter identifies H + mask, universal forgery for
  that nonce accepted, fresh-nonce/unequal-length
  controls, constructed multi-root polynomial
  labelled, contrast vs GCM-SIV/SIV/Poly1305.
  AES/GCM construction trace deliberately absent:
  see [Cryptographer](https://github.com/BoykoNeov/Cryptographer).
- `src/reduced.rs` -- reduced-round margin measurement
  (v0.35.0): ChaCha8/12, XChaCha8/12 (HChaChaR +
  ChaChaR both reduced -- Linux kernel/Adiantum and
  RustCrypto definition; libsodium has no reduced
  ChaCha variant, brief scope corrected), Salsa20/8/12
  reference. ChaCha8/12 zero blocks exact vs
  draft-strombergson TC1 (expired draft labelled),
  Salsa/8/12 cross-checked libsodium, HChaCha8/12 +
  XChaCha8/12-Poly1305 cross-checked independent
  implementation (no published vector claimed),
  HChaCha20+ChaChaR hybrid labelled contrast. Same
  instruments/budgets as v0.26.0/v0.29.0: avalanche
  finals, HChaChaR subkey saturation round 3,
  final-round bias prefix/tail, BM/LC spots, core
  margin table with deployment/literature cited per
  row. Construction traces deliberately absent: see
  [Cryptographer](https://github.com/BoykoNeov/Cryptographer).
- `src/lib.rs` — scenarios, puzzle generator, validation anchors, and the
  text protocol shared by WASM and the desktop GUI server.
- `src/ui.html` — the whole GUI (machine with animated signal path,
  plugboard editor, attack panels, Zygalski sheet-stack light table, Bomba six-replica
  sweep animation,
  history, puzzle, Polish-desk challenge, Lorenz wheels + Turingery
  pattern recovery + Colossus counter grid, T52 wheels + relay
  routing diagram + Swedish-break panel, Hagelin wheels + sliding
  lug drum + alphabet slide + attack panels, Enigma G wheels +
  counter-rotating pinions + signal path + attack panels, Purple
  stepping switches with carry highlighting + plugboard split +
  attack panels, Red/Coral/Jade variant selector + family
  table + attack/trials panels in the same tab, Enigma K/Swiss K wheels + reflector dial +
  signal path + keyspace/attack panels, Typex/SIGABA/CCM tab with
  variant selector: Typex five wheels + notch strips +
  signal path + attack/contrast panels, SIGABA three banks +
  stepping-maze chips + statistics/crib/annealing panels,
  Fialka series selector (68/3K/5K/6K published, lab seeded) +
  ten wheels + pin strips + 30x30 card diagram +
  signal path + statistics/attack/crib panels, Nema/KL-7 tab
  with variant selector: ten-wheel strip + signal path /
  eight-rotor strip + re-entry pass counts, stepping/period/
  lineage panels, chunked crib + annealing attacks,
  Kryha/Hebern origins tab with six-variant selector:
  alphabet ring strips + alignment, adjustable pin-disc,
  Liliput pin-disc + 1943 preset panel + interop demo +
  family table, Diplomat two-control-wheel + window rings + error
  demo, five-rotor and single-rotor strips, stepping/
  period/keyspace panels, chunked attacks, Electronic /
  KL-51 / A5/1 / E0 / A5/2 / COMP128 / ChaCha20 / Salsa20 / Poly1305 / XSalsa20 secretbox / XChaCha20 / reduced rounds ChaCha8/12 XChaCha8/12 Salsa20/8/12 / AES-SIV / AES-GCM-SIV / AES-GCM forbidden attack tab: register
  diagrams, step-through, bias/LC/contrast panels,
  chunked BM/correlation, component, TMTO, KNOB,
  hinge, birthday and enumeration attacks, ChaCha
  avalanche/bias charts + reuse demo, Salsa-vs-ChaCha
  comparison card (100 chunks, both ciphers), Poly1305/AEAD
  seal + bound/contrast panels, chunked key-reuse /
  compound-break / tag-guessing attacks, 27-chunk
  multi-message collapse + truncated-tag section,
  secretbox
  seal + birthday/AEAD-contrast panels, 30-chunk
  reuse-forgery attack, XChaCha20 seal +
  birthday-pair/four-variant panels, 34-chunk
  reuse-forgery attack with partial-reuse
  controls, AES-SIV + AES-GCM-SIV seal panels,
  19-chunk nonce-reuse measurement (equality +
  forgery attempts + 512 trials per scheme +
  contrast/bounds), AES-GCM seal panel (IV/tag length selectors) +
  26-chunk forbidden attack (H recovery, collapse,
  forgery, unequal/control, constructed roots,
  scaling, 64-trial distribution, contrast,
  non-96-bit IV attack, truncated-tag exact/pool/
  blind measurement, birthday/guidance tables), reduced-round card (encipher/seal at 8/12/20, margin table + BM spots, 105-chunk measurement), cross-link
  to Cryptographer for construction). Every number it shows comes
  from the Rust core.
- `docs/MODEL.md` — wirings, stepping, keyspace, attack algorithms,
  limitations. `docs/DECISIONS.md` — numbered decision log.

Multiplayer attack races (v0.38.0): local hot-seat/pass-and-play
(2-4 players, turn rotation, hints, standings) plus asynchronous
challenge codes (`RACE1-<seed>-<diff>-<checksum>`, `#race=` link on
the public page) regenerating the identical intercept anywhere --
**no server, no online play**, result codes honour-system labelled.
Bot opponents run the real attacks chunked with progress/cancel:
hill-climb, Bombe crib (full search at difficulty 3), seeded
annealing. Seed 7 measured: difficulty 1 all three bots 100%;
difficulty 2 hill/Bombe 100%, annealing 4.3%; difficulty 3 Bombe
100% (59 stop positions / 50,618,880 candidates), annealing 4.3%,
hill-climb declared out of scope. Scoring 10/match-percent -
2/second - 100/hint, exact cases anchored.

## Validation

`enigma validate --hill`: 241/241 anchors (238/238 without), including the published vector
AAAAA → BDZGO (I II III, rings AAA, start AAA, reflector B), reciprocity over
200 seeded random settings incl. M4, no self-encipherment over all 17,576
positions, double-stepping ADV → AEW → BFX, plugboard combinations for
10 pairs = 150,738,274,937,250, hill-climb recovery of the seeded demo
(100% plaintext, exact settings), the Bombe demo stop containing the
true position (1 stop of 17,576), stepping-pattern classes for a
16-char crib (48 classes covering 676 ring pairs), left-ring
equivalence enciphering identically, Bombe stops vs crib length
non-increasing, full Bombe search + triage recovering the demo from
the crib alone (6 stop positions from 50,618,880 candidates, exact
order and middle/right rings, 100% plaintext; left ring is an exact
equivalence class), wrong-crib full-search control finding no
plausible triage score, female frequency per type over 26,000
seeded indicators, Zygalski sheet holes equal to brute-force female
occurrence (plugboard-independent), the seeded sheets-era day solved
exactly (140 messages, 11 females, survivors 105,456 → 6,727 → 400 → 9 → 3,
finished to 100% plaintext; solve rate 8/10 days at 140 messages, 10/10 at 200), characteristic catalogue search containing the truth,
the post-May-1940 negative control finding no consistent solution, and
catalogue arithmetic for 6 vs 60 rotor orders (156 sheets / 161,078 holes
in 51×51 sheets → 1,560 sheets), Bomba stops equal to brute-force
simultaneity positions, the seeded Bomba day (600 messages, letter L
unplugged, 1 stop = true rings QSO, 100% plaintext after finishing),
Bomba negative controls (plugged letter misses the truth, wrong order
and post-1940 traffic unsolved), and usable-triple availability
against the Poisson formula.
Lorenz anchors: wheel periods (chi 22,041,682, total 1.603e19), ITA2
round-trip with figures/doubled shifts, reciprocity across
SZ40/42A/42B/P5, psi stepping fraction vs mu37 active pins, depth
identity + crib recovery, measured delta bias vs theory, seeded
4000-char 1+2 break-in + full attack recovery, break-in reliability
by message length (seeded trials), and the one-time-pad negative
control. Turingery anchors: chi delta pins exact from 4,000-char
keystream (SZ40), all 401 pins exact with keystream regenerated,
chi4+psi4 complement equivalence, accuracy vs keystream length
(exact 4/12 days at 500 chars, 11/12 at 1,000, 12/12 at 2,000+),
fresh-message payoff with recovered patterns only (seed 1940, peak 2,104 dots =
true-pattern peak, 100% plaintext), stale-pattern negative control
(no peak), and SZ42A partial recovery asserted as partial
(108/150 chi pins at 4,000 chars). T52 anchors: wheel period
893,622,318,929,520,960 exact, reciprocity via decipher direction
(T52a/b + T52c approx), 30 distinct relay permutations from 32 swap
words, weight preservation wt(C) = wt(P xor X) at 100% with depth XOR
mismatch 69.4% vs Lorenz 0%, depth invariants (wt(C1^C2) = wt(P1^P2),
C1=C2 iff P1=P2), cam-pattern recovery exact (629/629 pins) from
1,000 known-plaintext chars, fresh same-day message read at 100%
via QEP offset search with recovered patterns only, stale-machine
negative control (3.4% match), and recovery reliability by length
(exact 0/6 at 300 chars, 3/6 at 500, 6/6 at 1,000; 6 seeded trials
each). Hagelin anchors: period 101,405,850 exact, reciprocity,
displacement moments vs exact table moments (21 distinct values,
entropy 4.19 bits), depth identity 100% with true crib top hit,
known-plaintext recovery exact (131/131 pins, 27/27 lug categories,
cost 0) from 1,000 chars, fresh message 100% via recovered
material, stale-key control 5.2%, ciphertext-only starts recovery
exact at 800 chars with 80 restarts, residue pin detection 89/131
(68%) at 4,000 chars asserted as a signal band, and recovery
reliability exact 4/4 trials at 300 and 1,000 chars. Enigma G anchors: reciprocity + no
self-encipherment both wiring sets, stepping advance frequencies
equal to notch theory over a full cycle (UKW 15.96%, L 24.41%,
M 42.31%, R 100% for order I,II,III; cycle 456,976 = full 26^4),
double-indicator round-trip exact, keyspace 48,190,861,056 vs
Wehrmacht plugboard-10 factor 150,738,274,937,250, ciphertext-only
exhaustive start search exact at 200 chars (456,976 candidates;
2,741,856 with unknown order), no-plugboard contrast (G 100% vs
Wehrmacht pos-only 5.0% and hill-climb 4.0% at 200 chars), and
wrong-wiring negative control (best score -5.638, 6.0% match).
Purple anchors: stepping counts over one period exact (sixes
15,625, fast 14,975 = 599/625, middle 625, slow 25), sixes/
twenties closure + decipher round-trip exact over seeded keys,
keyspace log10 33.0 (plugboard 26! x starts 390,625 x motion 6),
sixes identification exact at 2,000 chars (LLR 247.2 vs
runner-up 230.6, rank 1 of 230,230), sixes order/start recovery
exact, ciphertext-only attack with indicator known recovering
exact plugboard and 100% plaintext at 2,000 chars,
wrong-plugboard control 4.2%, and the unknown-indicator joint
search asserted as a measured limit (40.1% plaintext, <70%).
Seeded attack trials (6 keys/length, seed 1940): exact 1/6 at
500 chars (mean 52.3%), 2/6 at 1,000 (89.8%), 6/6 at 2,000
(100.0%) --
sixes identification is the bottleneck. Switch wirings are
seeded reconstructions, labelled; structure, stepping and
indicator notation are documented.

Enigma K / Swiss K anchors: reciprocity + no self-encipherment
both variants, both stepping modes, all 26 UKW offsets;
stepping periods 16,900 (standard) / 17,576 (Swiss Army
modelled) and double-step sequence AADM -> AADN -> AAEO -> ABFP;
UKW window/ring equivalence (676 pairs -> 26 offsets) and left
window/ring equivalence identical over 5,000 chars; family
keyspace table (K nominal log10 12.10, effective trajectories
1,853,494,656 = 6x26^6, G row 48,190,861,056 reconciling with
v0.9, plugboard-10 factor larger than the whole nominal K
keyspace); Swiss K ciphertext-only exhaustive order+UKW exact,
start exact or its double-step twin (identical ciphertext), at 200 chars (2,741,856 candidates, rings known);
reflector cost exactly x26 (105,456 candidates with UKW known,
both exact); no-plugboard contrast at 200 chars (K 100% vs
Wehrmacht pos-only 5.0%, hill-climb 4.0% at 200 and 100% at
600 -- Wehrmacht rows identical to the G contrast at the same
seed/length); wrong-variant control (best score -5.580, 4.5%
match). Seeded trials: exact order+UKW, equivalent start, 4/4 at 100, 200
and 400 chars (variants alternating). Attack scope: variant
wiring + rings known, standard stepping; rings-unknown
effective space stated, not searched. No published K test
vector is claimed; seeded round-trips only.

Typex anchors: Enigma-compat AAAAA -> BDZGO + reciprocity/
no-self seeded; stepping frequencies vs notch count exact
cycle (middle advance 0.235/0.333/0.500 and left
0.045/0.090/0.173 at 5/7/9 notches, periods 5,746/2,028/
1,352 for seed 1943); keyspace nominal log10 20.14, effective
15.89, daily positions 11,881,376, Enigma I 23.33;
component exhaustive exact (676 / 17,576 candidates; the
stepping start up to one-keypress equivalence),
all-positions annealing 5.2% at 600 chars asserted as
measured limit (trials exact 0/4 at 200/600/2,000). SIGABA
anchors: encipher/decipher round-trip exact with distinct
modes; control odometer ONNNO at step 1 / OZYTO at step
10,000 (manual stepping checks); stepping distribution
exact enumeration P(1..4) 0.023/0.310/0.539/0.128 vs
measured 175,760-letter run within 0.01, mean 2.773,
self-encipherment 0.0376, full period 456,976 for the demo
key; keyspace nominal log10 30.80, daily 16.65, mask
sequences 30^16 log10 23.63; crib search stops 2 at 5 chars
/ unique truth at 10 of 11,881,376 candidates, wrong
stepping 0 stops; ciphertext-only annealing <25% both
scopes at 600 chars asserted as measured limits. Wiring
provenance: Typex slug/reflector/notch and SIGABA
26-contact wirings seeded reconstructions, labelled;
SIGABA index wiring published.

Red / Coral / Jade anchors: Red fixed-AEIOUY closure +
round-trip exact, break-wheel cycle exact (47 rotor steps per
47-k letters, period 60x(47-k); demo k=5, period 2,520),
Red ciphertext-only attack exact plaintext at 500 chars with
no identification stage, recovery at 500 chars over 4 seeded
trials Red 4/4 vs Purple-with-sixes-fixed-and-known 1/4 vs
normal Purple 1/4 (same seed schedule), Red pipeline on
Purple ciphertext 3.5% (wrong-assumption control), Coral
vowel/consonant crossings >200/2,000 (no split), metric
stepping counts 15,625/625/25, Coral plugboard annealing
exact at 2,000 chars + exhaustive setting search exact of
46,875, Jade case closure + hand-set banks fixed +
round-trip exact, Jade crib setting search 1 stop of
29,296,875 exact, family keyspace totals log10 Red 27.79 /
Purple 32.98 / Coral 31.28 / Jade 32.66. Seeded trials
(6 keys/length, seed-1931 schedule, one 12,000-iteration
anneal; normal Purple also screens six candidates): Red
exact 6/6 at 500/1,000/2,000 chars; Purple with sixes fixed
AEIOUY and known (controlled) 2/6, 4/6, 4/6; normal Purple
1/6, 4/6, 4/6 (beyond 500 chars the controlled row's misses
are single-anneal stalls, so no difference is resolved). Attack scopes: wiring known throughout;
Red/Coral indicator/setting known, plugboard unknown; Jade
sequence known + six-symbol crib.

Fialka anchors: round-trip exact in both modes (adjustable +
fixed, flipped cores), coding != decoding, self-encipherment
rate near 1/30; card determinism exact, different-card
divergence to noise; stepping chain heads (slots 2 and 9)
advance 1.000, per-slot frequencies within 0.05 of naive
chain theory over 300,000 presses, cycle bound from
`enigma fialka stats`; keyspace card log10 32.42, fixed
daily 53.75, PROTON-2 nominal 107.64, effective 78.10,
starts-only 14.77; component exhaustive (900) exact,
annealing <25% at 600 chars both scopes asserted as
measured limits; crib search over chain-head starts
(810,000) unique truth at 10 chars, wrong-card and
wrong-pin-ring controls 0 stops. Published-series anchors
(v0.18.0): 3K/6K wirings are permutations with published
pin counts, flipped cores reproduce the published
reversed-maze tables 600/600, both published 20-step tables
reproduced exactly, round-trip + attack numbers under
published wiring (anneal 3K 3.2/4.2%, 6K 4.5/5.3% at 600
chars). 68/5K anchors (v0.37.0): wirings are permutations
with pin counts 68 17/23/11/19/7/17/13/7/11/11 and 5K
11/7/7/7/11/11/13/19/17/19 (documented set), fixed
keyboard/entry/reflector identical to 3K, both published
20-step tables reproduced exactly (step-20 68
БЛДЫЕЙМАХА, 5K ВЛГСЕФИЧХЮ), round-trip exact both modes,
mean stepping 68 3.54 / 5K 4.42 per letter (3K 3.49, 6K
3.58), self-rate 0.0360/0.0377, component exact, anneal
68 3.8/3.7% and 5K 4.5/4.5% at 600 chars, crib unique at
6 chars both. Wiring provenance: all four recovered
series published and verified as above -- 68/5K from
Crypto Museum's XML for simulator authors
(fialka_xml.zip v0.10, Reuvers & Simons), its
interpretation validated by exact agreement of the XML
3K/6K wiring/pins and machine fixed wiring with the
lab's existing published data before use; no
reversed-maze table is published for 68/5K, so no
flipped-core cross-check is claimed for them; 4K no
surviving rotors, 7K unknown, seeded lab series labelled
(see docs/MODEL.md provenance table).

CCM anchors: cross-host interop exact both directions
(Typex-host cipher byte-identical to SIGABA-host, each
deciphers the other's traffic; indicator recovers the
message start; modes distinct, non-reciprocal); period
survey over 200 seeded keys, standard and HERMES stepping:
period exactly 338 or 4,394, nothing else, short cycle in
roughly a quarter of keys (46/200); the structural formula
(`period_from_cams`) agrees on 200/200 and crossing the end
drives changes no key's period (200/200); stepping
frequencies: wheels 2/4 within 0.001 of cam density, end
wheels at m/338 within 0.002, centre wheel 1.000; keyspace
wheel orders 967,680, nominal log10 13.06 vs Typex 20.14 /
SIGABA 30.80, HERMES orders 59,535,360; crib search over
all 26^5 starts with NO stepping sequence known, unique
truth at 10 chars (already at 5 for the demo seed), wrong
wheel order 0 stops; annealing at 600 chars <25% asserted
as measured limit (SIGABA 3.3/5.7% there); 338-period
depth columns IoC >0.06 with >15% recovery at 13,520 chars
using no key knowledge beyond the period, intended-period
control IoC <0.05. Wiring/cam provenance: no specimen in
the sources used, so seeded reconstructions, labelled;
structure, notch parity/range, stepping rule, order count
and period values documented (GCCS 1945 list, OP-20-G
period study).

Post-war anchors (v0.17.0): Nema published 26-step stepping
sequence (Sullivan & Weierud Fig. 7, 12A-13B-14C-15D-22/1
from AAAAAAAAAA) reproduced exactly, reciprocal with zero
self-encipherment; period survey 60 seeded war keys all
17,576, stepping frequencies vs notch-count theory (drive
1/5/9 = 1.000, mean wired 2.06/letter); keyspace nominal
log10 19.26, crib search over contact+UKW starts (26^5)
unique truth at 10 chars, wrong contact order 0 stops;
annealing over ten external positions 3.8% at 600 chars /
4.5% at 2,000, asserted measured limits. KL-7 round trip
exact, modes distinct, mean re-entry passes 1.39 (max 6),
self-encipher rate 0.037, static slot never steps, mean
stepping 3.47/letter; period survey 16 keys cap 500,000:
min period 20,736, no CCM-style 338 collapse; keyspace
orders 19,958,400, nominal log10 18.19 (CCM 13.06, HERMES
14.85, SIGABA 30.80); component crib search (36^4) unique
truth at 10 chars, wrong rotor order 0 stops; annealing
over seven movable starts 3.8% at 600 / 3.9% at 2,000.
Origins anchors (v0.19.0): Kryha round trip, kick sum
111, period 442, coincidence shift 442 >> off-period,
exhaustive start exact at 200 chars with wrong-alphabet
control, alphabet annealing >=95% at 1,135 chars; Hebern
round trip, period 16,900 by simulation, stepping
frequencies 1/26, 1/650, 1.000 vs theory, exhaustive
moving starts exact at 200 chars, crib unique truth with
wrong-order 0 stops, all-starts annealing <25% asserted
measured limit. Provenance: Kryha 17/111/442 and Hebern
structure/stepping documented; alphabets, kicks and
wirings seeded reconstructions, labelled.
Origins-depth anchors (v0.20.0): Kryha adjustable teeth/
kicks sum 179, period 26*s (demo s=23, 598), period
survey 2,000 patterns (mean 674, <=442 0.006 vs binomial
0.009, typical s=20..30 0.859), coincidence at period
0.0719 with scan recovering s exactly (smallest near-maximum s;
multiples of s score as high), exhaustive start
exact (598) with wrong-key control, alphabet annealing
100% at 1,135 chars; Hebern single-rotor reciprocal
involution, self-encipherment 0/5,200, coincidence shift
26 = 0.0733, column IoC 0.0745, exhaustive start exact
(26), known plaintext 13/13 pairs, ciphertext-only
wiring annealing 100% at 200 chars. Provenance: 52/179/
26s and reciprocal single-rotor structure documented
(Marks 2011; NSA description, US patent 1,510,441);
teeth, hole pattern, alphabets, wiring seeded, labelled.
Diplomat anchors (v0.21.0): modelled autokey machine
(round trip, determinism, hit-flip divergence with
measured resync rate,
keyspace log10 58.50, starts 195,364), coincidence
scan max 0.0459 over shifts 1..1,500 (no fixed-period
leak vs standard 0.0807 / adjustable 0.0719; hit rate
0.0848 below naive 3/26, longest outer gap 205),
error propagation (81.6% single-letter garble, mean
27.9, 94.7% resync, dropped letter 3.5% match) and
depth (offset agreement 0.204), exhaustive start
exact + known-plaintext hit sequence exact, alphabet
annealing 3.8% at 600 chars asserted measured limit.
Provenance: window/button rule documented (patent
519925, Marks 2011), NO operational evidence --
modelled interpretation; alphabets/kicks seeded,
labelled.
Liliput anchors (v0.24.0): historical preset asserted
(published components, even holes closed s=26 period
676, start hole 1, A opposite A, step-before-first),
interop with the adjustable desktop model exact in
both directions (not the early Standard), seeded
round trip, coincidence leak 0.0769 at 676 with the
core-computed Kryha family table (Diplomat unbuilt
leak lowest), depth attack at Coast Guard scope
(8 messages / 2,300 letters, pattern+start known:
secondary-alphabet IoC 0.0748, 100.0% plaintext,
components 26/26+26/26), exhaustive start exact (676)
with wrong-key control, single-message annealing
100.0% at 600 chars, slip/wear model (skipped stopping
point: 0.0% unaware match over 500 letters; closing
+2/+4/+6 extra holes period 624/572/520, stale
receiver ~4%). Provenance: components/pattern/start/
procedure documented (Marks 2011); tooth counts
seeded reconstruction, labelled; demo ciphertext not
claimed as historical traffic.
Electronic anchors (v0.22.0): primitive polynomials
verified in core, Geffe period exactly
590,291,235,291,367,866,367, round trips both clockings,
Geffe bias x2/x3 0.7499/0.7503 vs theory 0.75 and
alt-step bias ~0.50 (200,000 bits), LC plateau 1087 vs
alt-step ~N/2, BM prediction 100.0% Geffe / 47.5%
alt-step, correlation R2 exact at 300 bits (curve
0/10 at 70 bits to 10/10 at 200), depth coincidence
0.1210 with wrong-key control. Provenance: KL-51/RACE
history documented (Crypto Museum, Weierud); algorithm
classified -- generator is a representative lab model,
labelled, no KL-51 internal claimed.
Mass-market anchors (v0.23.0): A5/1 BGW test vector
exact (stages + both bursts, primitive polys), clock
rates 0.7514/0.7488/0.7506 vs theory 0.75, all-three
0.2508, LC ~N/2 (8000->4001), R3 component unique in
2^21 block, full 2^23 search 2 survivors incl. truth =
equivalent states with identical future keystream, TMTO table 131,072
entries hit exact / miss outside; E0 specification
sample set 4 exact (registers 39/139/239, Z octets,
loaded, keystream), primitive polys, register period
lcm exact, L=1 session-key example exact, KNOB
enumeration exact at 1 byte and in block at 2 bytes
(full 65,536 in CLI/UI), combiner bias all ~0.50, LC
~N/2 (8000->4001), LFSR1 component unique in 2^22
block (full 2^25 in CLI/UI). Provenance: documented/
leaked algorithms, published vectors; literature
attack costs cited with scope, production key recovery
not claimed.
Deliberate-weakening anchors (v0.25.0): A5/2 BGW test
vector exact (key 00fcffffffffffff frame 33, bursts
f4512cac13593764460b722dadd500 /
4800d4328e16a14dcd7b9722265100, primitive polys incl.
R4), clock rates 0.7501/0.7501/0.7501 vs theory 0.75,
all-three 0.2503, weight 0.4998, LC ~N/2 (8000->4001),
schedule agreement same R4 exactly 1.0000 vs different
R4 0.2584 (separable hinge), R4 hinge unique exact over
full 2^17 = 131,072 at 114 bits, R1 component exact
(block in anchor, full 2^19 in CLI/UI), quadratic
system 228 equations (each checked at the true state) / 719 monomials (64 linear, 655
quadratic) over 64 unknown bits -- naive linearization
underdetermined; COMP128-1 two published vectors exact
(Ki=RAND=00112233...eeff: SRES 04a66ba8, Kc
f87eb8222cea3400; second pair SRES ba2d7182), Kc low
10 bits always zero over 200 trials, diffusion 43.0 of
86 output bits, wrong-Ki SRES agreement 15.9 of 32,
narrow-pipe max byte 15, SRES birthday collision at
query 100,303 (first 31,302), Kc enumeration exact at
14 unknown bits (full 2^54 by truncation, factor 1,024
below nominal). Provenance: documented/leaked
algorithms, published vectors; BBK real-time A5/2 break
and Wagner-Goldberg SIM cloning cited with scope, not
claimed. Zero overlap with Boyko's Cryptographer repo
(checked 2026-12-21).
ChaCha anchors (v0.26.0, attack angle only):
RFC 8439 vectors exact (2.3.2 block, A.1 #1, 2.4.2
sunscreen cipher 114 bytes), round-trip at every
round count 1..20, avalanche mean flipped bits
29.4/188.9/256.6 at rounds 1/2/3 and 255.8 at 20
(512 trials, saturation round 3), differential bias
max 0.5000 at rounds 1-2, 0.0540 at round 3, at
noise level rounds 4-8 (below 0.0167, the 99% max of
512 noise bits; per-bit floor 0.0117) (16,384 samples, nonce
bit 0, single output bits; ChaCha7 literature cited
not claimed), LC profile 8000->4000 (~N/2), BM
prediction 50.6% from 2,200 known bits, lag bias
0.0012, input-output bias 0.0155, nonce-reuse xor
identity byte-exact with crib-drag recovery at the
true offset and wrong-nonce control. Provenance:
implemented from RFC 8439 (public standard); no
verbatim code from Boyko's Cryptographer repo (BNCL),
whose ChaCha20 construction trace this lab
deliberately does not duplicate -- cross-linked
instead.
Salsa-vs-ChaCha anchors (v0.29.0, measurement angle
only): eSTREAM/ECRYPT Salsa20/20 256-bit set 1
vector 0 exact (blocks 0 and 3), zero/sequential
blocks cross-checked against PyCryptodome identical,
spec quarter-round example exact, round-trip at
every round count 1..20; identical seed 2008 trials:
avalanche mean flipped bits Salsa 15.4/110.6/233.9
at rounds 1/2/3 (saturation round 4) vs ChaCha
29.4/188.9/256.6 (saturation round 3), both ~256
at 20; differential bias max Salsa 0.5000/0.5000/
0.4966 at rounds 1/2/3 (mean |bias| 0.0415 at r3)
vs ChaCha 0.5000/0.5000/0.0540 (mean 0.0038), both
below 2x the 0.0117 noise floor from round 4
(16,384 samples, nonce bit 0, single output bits;
Aumasson et al. Salsa20/8 and ChaCha7 literature
cited not claimed; deployed 20-round versions of
both untouched); Salsa LC 8000->4001 (~N/2), BM
prediction 48.1% from 2,200 known bits, lag bias
0.0017, input-output bias 0.0178, nonce-reuse xor
identity byte-exact with crib-drag recovery at the
true offset and wrong-nonce control. Provenance:
implemented from Bernstein's Salsa20 specification
(2005); construction traces of both ciphers stay in
Boyko's Cryptographer repo -- cross-linked instead.
Poly1305 anchors (v0.27.0, forgery angle only):
RFC 8439 vectors exact (2.5.2 Poly1305 tag
a8061dc1...0127a9, 2.8.2 AEAD ciphertext
d31a8d34...64b6116 + tag 1ae10b59...600691; both
cross-checked against OpenSSL 3.0.13), AEAD
round-trip exact with tamper/wrong-key/wrong-nonce
controls rejected, clamp accounting 22 bits cleared
/ r < 2^124 with 106-bit entropy, forgery bound
8*ceil(L/16)/2^106 (2^-103 at 16 bytes, 2^-100 at
114), one-time-key reuse over two 32-byte messages:
10 quadratic roots mod 2^130-5, 1 clamped survivor
= true r, third tag forged identical and accepted,
different-key control 0 survivors (quadratic
special case), AEAD nonce
reuse compound break (empty AAD, 16-byte messages:
P2 recovered exact, (r,s) recovered, forged third
message accepted by the real opener, fresh-nonce
control 0 survivors), truncated-tag guessing 16
successes in 65,536 guesses at 12 bits, exactly
expected. General root finding anchors (v0.28.0):
known-answer root sets exact (cubic, repeated root
once, x^2-2 empty, constructed degree-16 product
all 16 roots); key reuse at 16/64/256/1024 bytes
(degree 1/4/16/64) recovers the true r and s with
third-tag forgery accepted at each length
(roots/unique(reproducing) 9/9(6), 10/10(3), 12/12(6), 12/12(6); field muls 18 / 72,612 / 1,038,689 / 15,999,296 (~d^2 work, O(1) candidates)), different-key control
0 survivors; measured candidates O(1) per delta vs
9*degree worst case (Bernstein numerator
8*ceil(L/16)). Provenance: implemented from RFC 8439
(public standard); Boyko chose this to complete the
AEAD attack story, construction trace stays in his
Cryptographer repo -- cross-linked instead.
XSalsa20 secretbox anchors (v0.30.0, reuse-forgery
angle only): published NaCl secretbox vector exact
(131-byte plaintext, boxed tag||ciphertext 147
bytes, tag f3ffc770...05d9; cross-checked PyNaCl/
libsodium identical, seeded demo too), HSalsa20
subkey dc908dda...56ce4 and XSalsa20 keystream
prefix cross-checked by composition (PyCryptodome
Salsa20 under the subkey) and labelled, all-zero
HSalsa20/XSalsa20 cross-checked likewise;
round-trip exact incl. empty plaintext, tamper
ciphertext/tag and wrong key/nonce rejected;
nonce reuse at 48 bytes (degree 3): known P1
recovers P2 exact, general root finder on the
ciphertexts 10 roots/10 unique/4 reproducing both/
1 clamped survivor = true (r, s), forged third
message accepted by the real opener, fresh-nonce
control 12 roots/0 survivors/forgery rejected;
birthday at 2^32 random nonces core-computed:
64-bit 0.3935, 96-bit 1.164e-10 (~2^-33), 192-bit
1.469e-39 (~2^-129); HSalsa20 avalanche 512 trials
key bit 128.4/256, input bit 127.9/256. Provenance:
implemented from Bernstein's XSalsa20 paper +
Cryptography in NaCl; construction trace stays in
Boyko's Cryptographer repo -- cross-linked instead.
XChaCha20 anchors (v0.31.0, extended-nonce angle
only): draft-arciszewski-xchacha-03 vectors exact
(HChaCha20 2.2.1 subkey 82413b42...26d3ecdc;
AEAD Appendix A.1 ciphertext bd6d179d...b52e, tag
c0875924...cf49, Poly1305 key 7b191f80...07d5;
stream Appendix A.2 keystream prefix 29624b4b...;
expired draft, not an RFC -- widely deployed,
AEAD vector and seeded demo cross-checked
byte-identical PyNaCl/libsodium _ietf); round-trip
exact incl. empty, tamper ciphertext/tag/AAD and
wrong key/nonce rejected; nonce reuse at 48 bytes
+ 12-byte AAD (80-byte MAC input, degree 4): known
P1 recovers P2 exact, root finder on reconstructed
MAC inputs 15 roots/15 unique/9 reproducing both/1
clamped survivor = true (r, s), forged third
message accepted under the same AAD, fresh-nonce
control 7 roots/0 survivors/rejected, partial
reuse prefix-only agreement 0.469 / tail-only
0.526, both 0 survivors; birthday XSalsa20 =
XChaCha20 identical at 192 bits (2^32 messages
1.469e-39, ~2^-129), HChaCha20 avalanche 512
trials 128.6/128.1 per 256, truncated 24-bit
subkey-prefix collision 6,318 derivations
(expectation ~5,134, scaled-down check). Provenance:
implemented from the draft text; construction
trace stays in Boyko's Cryptographer repo --
cross-linked instead.
Poly1305 multi-message + truncated-tag anchors
(v0.32.0): N=2..8 seeded messages (32..96 bytes,
unequal) under one reused key -- pairwise clamped
survivor 1 at every N, reproducing-all 7 -> 1 at
N=3, root-set intersection 17 -> 1, clamped
survivors 1 throughout = true r, s exact, forged
tag accepted, cumulative 589,255 field muls;
different-key control 0 survivors at every N
(collapse abrupt with full tags, stated as
measured). Truncated tags: exact K enumeration
(10*2^(128-t)-1 values, derived) at scaled
t=124/120/116 -- unique candidates 150/2,500/
41,184, reproducing both truncated 53/1,032/
16,503, clamped survivor = true r each time
(scaled demo labelled); pool filter 262,144 seeded
clamped r (true inserted, labelled) survivors
1,066/50/4/0 at t=8/12/16/20 vs pool/2^t expected;
extrapolation arithmetic labelled (spurious
clamped 2^(106-(N-1)t): t=64 N=2 +42, N=3 -22,
pick-a-candidate forgery 2^-42 vs blind 2^-64;
K enumeration 2^67.3 at t=64 infeasible for this
method, no impossibility claim for lattice methods
not modelled). Provenance: Boyko chose this angle;
construction trace stays in his Cryptographer
repo -- cross-linked instead.
Nonce-misuse-resistant AEAD anchors (v0.33.0):
FIPS 197 AES-128 vector + inverse + zero vector and
RFC 4493 CMAC subkeys/examples exact (0+16 B
cross-checked OpenSSL CMAC); RFC 5297 Appendix A.1
deterministic (IV 85632d07...0a2ecc93, C
40c02b96...fe5c) and A.2 nonce-based (IV
7bdb6e3b...ff2fbd0f) exact, cross-checked OpenSSL
EVP AES-128-SIV identical; RFC 8452 section 7 field
examples, section 8 worked example (tag
4fbcdeb7...00af1), Appendix A POLYVAL/GHASH
relation both directions (mulX_POLYVAL printed
example is a known erratum: ...a5f2 for ...a572,
asserted corrected), Appendix C.1 eight AES-128
cases exact (no local GCM-SIV cross-check exists --
OpenSSL 3.0.13 has none -- stated); round-trip +
tamper rejection both schemes incl. empty; nonce
reuse measured 512 trials/scheme, 48-byte messages:
equality leak asserted both (deterministic SIV
too), IV/tag differs 512/512 both, ciphertext-XOR
vs plaintext-XOR agreement AES-SIV 0.4993 /
AES-GCM-SIV 0.5007 (ideal 0.5; stream reuse 1.0000),
avalanche 1-bit plain/AAD/nonce 64.0/64.1/64.1 and
64.1/63.7/63.7 of 128 (ideal 64), forgery attempts
rejected 8/8 both (transplant, swap, XOR-delta,
bit flips, wrong AAD/nonce/key). Provenance:
implemented from FIPS 197 + RFC 4493/5297/8452;
AES construction trace stays in Boyko's
Cryptographer repo -- cross-linked instead.
AES-128-GCM forbidden-attack anchors (v0.34.0):
McGrew-Viega AES-128 cases 1-4 exact (case 1 empty
tag 58e2fcce...e7455a; case 2 zero block ct
0388dace...2fe78 tag ab6e47d4...7bddf; case 3
64-byte tag cc15abcc...fbac85; case 4 60-byte +
20-byte AAD tag 5bc94fbc...21a47), cross-checked
OpenSSL 3.0.13 EVP AES-128-GCM identical;
bit-reverse GHASH<->standard-basis GF(2^128)
mapping exact; round-trip + tamper rejection incl.
empty. Forbidden attack seed 2006, two 46-byte
messages one (key, nonce): known P1 recovers P2
exact, XOR agreement 1.0000; tag polynomial degree
4 (5 GHASH blocks, leading AAD block cancels), 2
candidates in 141,505 GF muls incl. true H
c27f05dc...514482 + mask 951b2767...b19e8,
collapse N=2..6 [2,1,1,1,1], chosen-plaintext and
universal (arbitrary 80-byte ct, different AAD)
forgeries accepted by the real opener, same
(H, mask) under a fresh nonce rejected (key itself
not recovered), tampered forgery rejected. Unequal
64B/20B-AAD vs 37B/5B-AAD degree 7, 1 candidate,
1 survivor, forgery accepted; fresh-nonce control
0 candidates (random polynomial), 0 survivors,
forgery rejected, XOR agreement 0.4620;
constructed degree-8 polynomial (labelled
constructed, one repeated root) 7 distinct roots
exact in 554,250 muls. Distribution (CLI/UI/tests,
64 seeded trials): 124 candidates total, all
reproducing both tags, max 4, exactly-1 in 25/64
(~2 typical: true H + ~1 expected spurious;
degree is the upper bound), true H in 64/64,
survivors exactly-1 64/64, forgery accepted 64/64,
6,323,206 GF muls; scaling 16/64/256-byte messages
degree 2/5/17, candidates 1/3/3. Provenance:
implemented from NIST SP 800-38D; AES/GCM
construction trace stays in Boyko's Cryptographer
repo -- cross-linked instead.
Reduced-round margin anchors (v0.35.0): ChaCha8/12
zero blocks exact vs draft-strombergson TC1 (expired
draft; all-zero state identical original/IETF);
Salsa20/8/12 zero+sequential cross-checked libsodium
crypto_stream_salsa208/2012 identical; HChaCha8/12 +
XChaCha8/12-Poly1305 draft-input values cross-checked
independent Python implementation identical (tags
8a998abd.../7e3887c5...; no libsodium reduced AEAD
exists, no published vector claimed), hybrid
HChaCha20+ChaChaR tags differ (nonstandard contrast);
round-trip + tamper/wrong-rounds rejection 8/12/20.
Seed 2008, 512 avalanche trials / 16,384 bias samples
(v0.26.0/v0.29.0 budgets): finals ChaCha8 256.2/512
bias 0.0117, ChaCha12 256.0/0.0142, ChaCha20
255.8/0.0122; Salsa20/8 257.3/0.0140, /12
256.6/0.0128, /20 255.9/0.0101; XChaCha8 256.8,
XChaCha12 255.6, XChaCha20 256.7, bias prefix
0.0139/0.0118/0.0110 tail 0.0132/0.0148/0.0135
(floor 0.0117); saturation ChaCha r3/Salsa r4,
HChaChaR subkey saturation r3 both bits, bias death
r4 both; BM prediction 48.1-53.8% and LC ~4000/8000
at every variant. Margin +4..5 (8 rounds), +8..9
(12), +16..17 (20) beyond instrument saturation/
death; ChaCha7 ~2^207 / Salsa20/8 literature cited
not claimed; deployed 20-round untouched.
AES-GCM other-IV/truncated-tag anchors (v0.36.0):
McGrew-Viega case 5 (64-bit IV, tag 3612d2e7...)
and case 6 (480-bit IV, tag 619cc5ae...) published
exact; 128/256-bit IV and t96/64/32 prefixes
OpenSSL cross-checked labelled. Reuse at
64/128/256/480-bit IVs candidates 2/2/1/4, collapse
to true (H, mask), forgery + universal accepted,
fresh-IV control 0 survivors. Truncated exact
scaled t124 16 candidates/16 completions, t120
279/256, survivors 1, forgery-accepted candidates
1; monomial t116 4096/4096, t112 65536/65536
distinct; pool 262,144 scaled t8 survivors
[1071,5,1,1,1], t16 [2,1,1,1,1]; blind guessing
239/18/1 per 65,536 at t8/12/16 vs expected
256/16/1. Birthday 96-bit 1.164e-10 at 2^32
messages, 0.3935 at 2^48; 192-bit 1.469e-39 at
2^32. SP 800-38D guidance cited; fresh-nonce GCM
not claimed broken.
Provenance: Nema wiring/notch rings published and used as
published; KL-7 wiring/cams seeded, stepping modelled
(classified), labelled.
