# Handoff: audit session, 2026-12-23

Request: "Analyze the project, search for bugs and errors and fix them.
Apply optimizations if needed."

## State

- Branch `claude/nice-ramanujan-in5aym`, fixes in commit `0b35148`, based on
  `d5e558d` (v0.37.0). Pushed, no pull request opened, not merged to `main`.
- 299 tests pass; `enigma validate --hill` gives 237/237.
- `index.html` was rebuilt from these sources and checked in Chromium.
- Version is still 0.37.0. Nothing was run on Windows.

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

## Not covered

- Wiring and algorithms were read closely only for `machine.rs`,
  `analysis.rs` and `attacks.rs`. Other modules were checked by the tests,
  the anchors and edge-case fuzzing, not by line-by-line review.
- The fuzzer (every op, one field at a time, edge-case values, overflow
  checks on) was temporary and is not in the repo. It did not try combinations
  of bad fields. On the final code it left `g_trials`, `k_trials`, `validate`,
  `t52_attack` and `reduced_stats` unfinished because they are slow;
  `t52_attack` had passed earlier and `reduced_stats` was spot-checked.

## Working notes

- Release builds use LTO and take over a minute. For test runs, use a separate
  target directory without it (whole suite: about 45 s build, 30 s run):

      CARGO_PROFILE_RELEASE_LTO=off CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16 \
      CARGO_TARGET_DIR=/tmp/enigma-fast cargo test --release

- After changing `src/` or `src/ui.html`, run `./build-wasm.sh` (needs the
  `wasm32-unknown-unknown` target). It rewrites the committed `index.html`.
- `enigma validate --hill` takes about 80-95 s.
