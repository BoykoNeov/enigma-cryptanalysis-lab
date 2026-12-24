# Handoff: audit session, 2026-12-23

Request: "Analyze the project, search for bugs and errors and fix them.
Apply optimizations if needed."

## State

- `main` and `claude/nice-ramanujan-in5aym` carry v0.38.16 (audit
  fixes D159, D160, seed fix D161, Enigma K twin starts D162, module
  reviews D163-D175, surfaces review D176, Lorenz tie-break D177). No pull request. Standing instruction: always
  push finished work to `main` (CLAUDE.md).
- Checks on the last commit: full test suite, `enigma validate --hill`,
  `./build-wasm.sh`, every tab clicked in Chromium. Nothing run on Windows.

## What changed

Reasons and superseded figures are in `docs/DECISIONS.md`, D159. In short:

- `machine.rs`, `typex.rs`: with both notches engaged the middle rotor moved
  two positions; now one. Stepping classes 49 -> 48 for a 16-letter crib, so
  one test and one anchor that asserted 49 were corrected.
- `lib.rs`: out-of-range protocol fields are clamped instead of panicking.
- `wasm.rs`, `ui.html`: growable buffers; pasted line breaks no longer cut a
  field short.
- `attacks.rs`: hill refinement no longer keeps a worse plugboard; Bombe loops
  listed once; no NaN panics on very short ciphertext.
- `enigma-gui.rs`: Host check, timeouts, full request bodies (16 MB cap).
- `encipher` is about 5x faster in isolation. The full attack demos are not
  measurably faster.

## Seed fix (done, v0.38.2)

`Rng::new` no longer forces the state odd; see DECISIONS D161 for what
the re-run exposed and how each claim was restated. Odd-seed figures in
the docs were re-measured where the anchors print them.

## Enigma K twin starts (done, v0.38.3)

Every exact-start claim was checked for Typex-style twins; only Enigma K
standard stepping had them. See DECISIONS D162.

## Module review: SIGABA, Fialka, KL-7, Lorenz (done, v0.38.4)

Read line by line: `sigaba.rs`, `fialka.rs`, the NEMA and KL-7 parts of
`postwar.rs`, `lorenz.rs`. Found and fixed:

- Fialka "PROTON-2 effective" keyspace overstated by 30^10: 78.10, not
  92.87 (D163). `crib_search` clamps a crib longer than the ciphertext.
- KL-7 (modelled) has twin starts, 7% of positions; D162's sweep missed it.
  No measured figure changes (D164). NEMA checked clear.
- Corpus offsets from seeds differed between desktop and browser for large
  seeds (`seed as usize` is 32 bits on wasm32); 37 call sites now use
  `machine::seed_offset` (D165).
- `lorenz::shiftless` doc comment contradicted the code.

Checked and found sound: SIGABA maze (bunching, index bank, magnet pairing),
control odometer, setup and full-period arithmetic; Fialka reflector
(13 pairs + fixed + 3-cycle), magic-contact decipher path, published
stepping and flipped-core transform; KL-7 re-entry termination and its
decipher inverse; Lorenz ITA2 tables (letters and figures), SZ42A
limitation and its count mask, psi contingency scoring.

Left as is, noted: `lorenz_decipher` with P5 regenerates the keystream per
character (O(n^2)); fine at lab lengths. Annealing restarts use
`seed + r * 7919`, so restart r of seed s equals restart 0 of seed
s + 7919r; harmless for single runs.

## Module review: T52, Hagelin, Purple (done, v0.38.5)

Read line by line: `t52.rs`, `hagelin.rs`, `purple.rs`. See D166.

- Hagelin "effective" keyspace counted the starts on top of the pin
  patterns; a start shift is a rotated pattern. 47.8, not 55.8.
- `hagelin::attack_demo` / `kp_trials` seed arithmetic now wraps
  (debug-build overflow on large seeds; release values unchanged).
- Stale figures re-measured: T52 contrast weights and depth mismatch,
  Purple identification and attack trial rows. Every other figure for
  the three machines reproduced exactly.

## Module review: Enigma G, Enigma K, Typex (done, v0.38.6)

Read line by line: `enigma_g.rs`, `enigma_k.rs`, `typex.rs`. See D167.

- `typex::attack_trials` now counts exact up to start equivalence.
- Typex seed arithmetic wraps (core and `typex_attack` op).
- Enigma I effective rings: the left ring is the exact equivalence,
  not the right; wording fixed in MODEL, `machine.rs`, CLI, K table.
- K and Typex effective trajectory counts stated as upper bounds
  (start twins not merged).
- Stale figures: Typex periods at 5/7 notches, Wehrmacht contrast
  (hill-climb now 100% at 600 on 5 of 6 seeds), G wrong-wiring text.

## Module review: Japanese machines (done, v0.38.7)

Read line by line: `japanese.rs` (Red, Coral, Jade) and the `jp_*`
ops. See D168.

- Red vs Purple-fixed-sixes vs Purple trials re-measured; the
  "doubling of text" conclusion withdrawn (single-anneal stalls).
- Coral 500-char figure 5.4% (was ~9%).
- Red effective keyspace about 25.71 (plug shift classes); starts
  not absorbed, tested. CLI `red attack` reports equivalence.

## Module review: Bomba, Zygalski (done, v0.38.8)

Read line by line: `bomba.rs`, `zygalski.rs` and the `zy_*` /
`bomba_*` ops. See D169.

- `bomba_stats` fields clamped (days=0 gave NaN); `era` clamped in
  five ops. Test `protocol_bomba_stats_clamped`.
- Female rate per type is 0.037-0.043 by rotor order (comment said
  0.036 as if general). Stale counts: holes 41,887, per-pair 647.

## Module review: naval M4 (done, v0.38.9)

Read line by line: `naval.rs` and the `naval_*` ops. See D170.

- M4 effective rings 26^2 (was 26^3): total 6.258e25, matching the
  MODEL family table. Tests for the Greek and left ring equivalences.
- Key sheets now pair Beta + B-thin, Gamma + C-thin (Boyko's choice);
  the demo day had been Beta + C-thin, which is not M3-compatible.

## Module review: Turingery (done, v0.38.10)

Read line by line: `turingery.rs`, the `lorenz_turingery*` ops and the
CLI. See D171. Method sound, all pin-count figures exact. Fixed: the
payoff reliability (5/10 true, 6/10 recovered patterns, not 7/10; the
gap is a tied chi4 count in `lorenz_attack`, left as is), three stated
statistics re-measured, a score comment, the CLI trials count.

## Module review: origins, electronic, mass-market (done, v0.38.11)

Read line by line: `origins.rs`, `electronic.rs`, `massmarket.rs` and
their ops. See D172.

- Hebern: seeded keys could put the slow step on every medium step
  (offsets equal mod 26; 1 seed in 26, demo seed 1923 included),
  against the documented 650-not-676 design. Generator excludes it.
- A5/2 quadratic system: 228 equations, not 227 (bit 0 was dropped);
  each equation now checked at the true state. `A52_POLY[3]` fixed.
- A5/1 R3 second survivor is the truth's successor (states merge on
  clock 1), tested.
- Adjustable Kryha "100% at 600" was a seed-1924 stall case after the
  seed fix: restated over 8 seeds. Several stale figures (Liliput
  offset/kicks, LC profiles, A5/1 wrong-key 49.1%, curve 0/10).
- Seven annealing drivers now wrap their seed arithmetic.

## Lorenz tied single-wheel tops (done, v0.38.16)

D171's open question, decided: `lorenz_attack` now carries every tied
chi3-chi5 top through the psi stage and keeps the best plaintext
score (`resolve_chi`, also used by the browser's chunked attack). The
Turingery payoff is 6/10 with true and recovered patterns alike (was
5/10 vs 6/10). No anchor output changed. See D177.

## Surfaces review: protocol, CLI, browser page (done, v0.38.15)

`enigma::call` (every op), `main.rs` dispatch, `ui.html`, `wasm.rs`.
See D176. Method: per-process fuzzing of every op (5,467 cases, all
fields bad at once and one at a time), with overflow checks off and on;
every documented CLI action; every tab and button pressed in Chromium.

- No panic as shipped. With overflow checks on, 9: restart labels
  `chunk + 1` and `poly_multi` pool counts passed back from the page.
  Fixed; the annealing seed arithmetic left by D175 (and inside
  Fialka, NEMA, KL-7, SIGABA) now wraps. New `tests/protocol.rs`.
- The CLI ran the demo for a misspelt action; it now names the valid
  actions and exits 2 (`ACTIONS` table, checked against the usage text).
- The modern-cipher tabs put the typed plaintext into `innerHTML`
  unescaped (self-injection only; `a<b` displayed wrongly). Escaped.

## Module review: CCM Combined Cipher Machine (done, v0.38.14)

Read line by line: `ccm.rs`, its anchors, the `ccm_*` ops, CLI
`enigma ccm` and the CCM tab's JavaScript. See D175.

- The period is proved to be 338 or 4,394 for every key. The new
  `period_from_cams` checks it against the state-repeat period in the
  anchor. HERMES crossing changes no key's period in this model.
- The demo key's period is 4,394 (MODEL said 338). The depth-attack
  control in the CLI and UI was itself a 338-period key at the default
  seed. It now uses the first intended-period key.
- SIGABA annealing quote corrected to 3.3%/5.7%. `demo_with_period`
  rejects impossible targets. The seed arithmetic now wraps.

## Module review: modern ciphers (done, v0.38.13)

ChaCha/Salsa cores and Poly1305 field arithmetic + root finder read
closely; every printed figure for chacha, salsa, xsalsa, xchacha,
poly1305, gcm, aes_siv and reduced re-measured. See D174.

- The bias "noise floor" 0.0117 is 3 sigma per bit, not the max over
  512 bits (median 0.0125, 99% 0.0167, `chacha::noise_max_quantile`).
  Anchors now also assert round-4+ maxima below the 99% quantile.
- Stale seeded figures since D161 (Poly1305 controls and mul counts,
  secretbox/XChaCha mul counts, HChaCha avalanche, GCM distribution)
  re-measured. GCM contrast quotes are now tested against live values.

## Module review: multiplayer races (done, v0.38.12)

Read line by line: `race.rs`, the `race_*` ops, CLI `enigma race` and
the race tab's JavaScript. See D173.

- The difficulty-1 hill-climb bot started from the true plugboard.
  All bots now start from `race::givens_settings`; figures unchanged
  (200/200 seeds still solved).
- Race hints now reveal only withheld items (`race_hint`) and stop
  uncharged; before, they could repeat givens at -100.
- The hot-seat clock restarts per turn; score inputs are clamped; the
  difficulty-3 givens name rotors I-V; names in the standings are
  escaped.

## Not covered

- Wiring and algorithms were read closely only for `machine.rs`,
  `analysis.rs`, `attacks.rs`, `sigaba.rs`, `fialka.rs`, `postwar.rs` (NEMA
  and KL-7), `lorenz.rs`, `t52.rs`, `hagelin.rs`, `purple.rs`,
  `enigma_g.rs`, `enigma_k.rs`, `typex.rs`, `japanese.rs`, `bomba.rs`, `zygalski.rs`, `naval.rs`, `turingery.rs`,
  `origins.rs`, `electronic.rs`, `massmarket.rs`, `race.rs`, `chacha.rs`, `salsa.rs`,
  `poly1305.rs` (field arithmetic and root finder) and `ccm.rs`. Other modules were checked by the tests,
  the anchors and edge-case fuzzing, not by line-by-line review.
- The fuzzers of D159 and D176 were temporary and are not in the repo.
  D176's ran each case in its own process through `enigma::call`, every
  field of an op bad at once and one field at a time, with overflow
  checks off and on. Combinations of different bad values per field
  were not tried. `validate` was left out of the overflow-checked round
  (it is covered by `validate --hill` on an overflow-checked build).

## Review queue (not yet read line by line)

Each round so far: read the module, re-measure every figure the docs print
for it (temporary `tests/zz_review_tmp.rs`, deleted afterwards), check
seed arithmetic for wrapping, check exact-start claims for twins, then a
DECISIONS entry, a patch version, and MODEL/README/HANDOFF updates.
Suggested order, by how much the docs claim about each:

1. Optional: `gcm.rs`/`aes_siv.rs` internals (GF(2^128) root finder,
   AES, CMAC, POLYVAL). Their claims were re-measured in D174, and they
   are vector-checked, not read line by line.

## Working notes

- Release builds use LTO and take over a minute. For test runs, use a separate
  target directory without it (whole suite: about 45 s build, 30 s run):

      CARGO_PROFILE_RELEASE_PANIC=unwind CARGO_PROFILE_RELEASE_LTO=off \
      CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16 \
      CARGO_TARGET_DIR=/tmp/enigma-fast cargo test --release

  (`panic=unwind` is needed when building a single test target.)
  Add `CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS=true` (and another target
  directory) to catch integer overflow, which the shipped build wraps
  silently; `tests/protocol.rs` only bites that way.

- After changing `src/` or `src/ui.html`, run `./build-wasm.sh` (needs the
  `wasm32-unknown-unknown` target). It rewrites the committed `index.html`.
  Run it with `CARGO_TARGET_DIR` unset: the script copies the wasm from
  `target/`, so with the fast-test variable exported it embeds a stale
  build without any error (caught in D175 by the browser check).
- `enigma validate --hill` takes about 80-95 s.
