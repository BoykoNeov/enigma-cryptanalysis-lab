# Decision log — Enigma + cryptanalysis lab

- **D1. One Rust core for desktop + browser** (Boyko's standing choice for
  his labs). Zero external crates; lib crate-type rlib+cdylib; CLI bin +
  GUI bin serving the embedded `ui.html` locally; WASM via plain
  `extern "C"` exports; single-file `web/index.html` with embedded WASM.
  No parallel JavaScript Enigma.
- **D2. Shared text protocol.** WASM and the desktop GUI server both call
  `enigma::call` (key=value lines). One dispatch, so surfaces cannot drift.
- **D3. Historically exact machine first.** Published wirings/notches,
  double-stepping, M4 Greek rotor included because it is mostly data.
  BDZGO is the primary validation anchor.
- **D4. Differentiation via history and operator mistakes** (Boyko's
  explicit challenge): cillies, double-enciphered indicator characteristic,
  stereotyped cribs, labelled reconstructions. Only verified vectors are
  claimed historical; reconstructions are labelled everywhere.
- **D5. Signal-path trace as the visual differentiator.** Core returns the
  letter at every stage; GUI draws the actual circuit path per keypress.
- **D6. Hill-climbing assumptions stated, not hidden.** Order + rings
  known (key-sheet assumption, same as Bombe); position + plugboard
  recovered. Full order×rings×position ciphertext-only search is not
  browser-feasible and is not claimed. `--all-orders` covers order search
  with given rings.
- **D7. Conditional-IoC screen instead of naive IoC scan.** Measured: naive
  no-plugboard IoC ranks the true position ~700th/17,576 on 300 chars
  through a 10-pair plugboard. The plugboard-conditional statistic ranks
  it 2nd–5th at 600 chars (known order+rings). Derivation in MODEL.md.
- **D8. Two-phase plugboard climb.** German unigram fitness first, then
  quadgram polish; quadgram alone from identity is too flat. Also fixed
  partner-swap handling for unplugged letters (case analysis, not the
  naive four assignments, which corrupt the involution).
- **D9. Quadgram corpus composed in-lab, provenance disclosed.** Not a
  historical corpus, not a copied table. See MODEL.md.
- **D10. Bombe simplifications documented.** One order + known rings per
  run, single crib/offset, no checking-machine stage. Menu loops and
  deduced pairs are shown so the mechanism is visible.
- **D11. Chunked browser attacks.** Hill-climbing: one screen call per
  order, one refine per candidate. Bombe: one chunk per left-rotor
  position. Progress + cancel; core results do not depend on chunking.
- **D12. Puzzle difficulties match the tools.** Each level is solvable
  with the lab's own panels; checking and hints live in the core so the
  answer is not in the page.
- **D13. Zygalski sheets simulator** (Boyko chose this from the v0.1.0
  expansion menu). Polish method end-to-end in the core: day-traffic
  generator, females, exact sheet stack, characteristic catalogue
  search, plugboard finishing, decrypt; CLI `enigma zygalski`, new UI
  tab, anchors and tests.
- **D14. Historical correction to the original brief.** The brief
  modelled a daily Grundstellung with sheets recovering it; in fact
  sheets attacked the post-15-Sep-1938 procedure (Grundstellung chosen
  per message, sent in clear, doubled key after it) and recovered the
  *ring settings* — each female shifts the sheet differently, which is
  what makes stacking collapse to one aperture. The daily-Grundstellung
  procedure is implemented as the earlier characteristic-catalogue era,
  and post-1-May-1940 single encipherment as a negative control. All
  three eras are labelled; no historical setting is fabricated, days
  are seeded reconstructions.
- **D15. Exact stack, catalogue convention stated.** Candidate rings
  are tested against every female with exact stepping from the clear
  Grundstellung. Catalogue hole counts/visual use the historical sheet
  convention (26x26 grid, stepping from the sheet window, rings-AAA),
  asserted against brute-force female occurrence and shown
  plugboard-independent. Physical 51x51 duplication is accounted in
  hole counts.
- **D16. Finishing steps labelled historical vs modern.** Female
  fixed-point plugboard constraints and characteristic conjugacy are
  the historical steps; quadgram climb for remaining plugboard letters
  and left-ring trial against bodies are modern shortcuts, stated in
  UI and MODEL.md.
- **D17. Era parameters stated, not hidden.** Reflector B assumed
  known; 7 plugboard pairs generated (count rose ~5 toward 10 across
  1938-39); rotor pool I-III (6 orders) or I-V (60) selectable;
  hand-punching effort at an assumed 1 hole/minute, labelled an
  assumption. Chunking: stack/solve/catalogue per rotor order in the
  browser with progress; core results do not depend on chunking.
- **D18. Polish-desk challenge reuses the stack UI.** Truth hidden,
  solve op refuses in challenge mode, checking in the core (same
  pattern as the puzzle game, D12).

- **D19. Bomba simulator** (Boyko chose this from the v0.2.0 menu, with
  M4 key sheets to follow as v0.4.0). `src/bomba.rs`: same-letter
  female triples, exact simultaneity sweep over 17,576 ring settings,
  six-replica animation driven by a core-computed mask per candidate,
  finishing via the shared `finish_candidates` (extracted from the
  sheets solve so both Polish methods finish identically).
- **D20. Bomba stop condition is a reconstruction, labelled.** No bomba
  survives and the exact circuitry is undocumented. Implemented: three
  females, same recurrent letter k (distinct types preferred, as in
  the historical setup; repeated types also listed), stop iff
  E_{typ+1}(k) = E_{typ+4}(k) in all three pairs with exact stepping
  from the clear Grundstellungen. This stops at the true rings iff k
  is unplugged (proved in MODEL.md, asserted in tests for every
  distinct-type triple of the demo day). Sources: Link, Cryptologia
  33 (2009); Copeland's Turing account; Crypto Museum. The historical
  machine's within-pair offset was a fixed 3 right-rotor steps, so
  notch crossings during an indicator are handled exactly here where
  the physical machine approximated — stated in MODEL.md.
- **D21. Bomba demo traffic is 600 messages, stated.** A usable triple
  (same letter, three types, letter unplugged) is rare: Poisson
  approximation in the core gives P(day has one) ≈ 8% at 140
  messages, 66% at 400, 92% at 600 (7 plug pairs), checked against
  seeded simulation in the anchors. The demo therefore uses a
  600-message day (seed 1938, same day as the sheets demo extended);
  the UI failure preset drops to 140 messages to show the triple
  usually missing. This hunger for a specific pattern, versus the
  sheets' any-10-females, is presented as the honest comparison.

## D22 — M4 key sheets / Kenngruppen (Boyko's choice)

Boyko selected "Add M4 U-boat key sheets / Kenngruppen" from the
ranked menu. Implemented as `src/naval.rs` plus a new UI tab:
monthly Schlüssel M generator (inner settings every two days, outer
daily), miniature Kenngruppenbuch with pointer plan, indicator
construction (stacked groups + reciprocal bigram substitution,
repeated at message end), receiver-side identification and
decryption, short-signal weather composer (Greek at A, M3 mode; Greek and thin
reflector paired so that holds, D170),
and a Bombe attack demo contrasting Greek-known vs Greek-unknown
machine time. CLI: `enigma naval sheet|demo|attack`.

## D23 — Reconstruction labelling for naval material

No historical key sheet, Kenngruppenbuch page, bigram table or
Wetterkurzschlüssel table is reproduced; the lab does not hold any.
All such material is generated from a seed and labelled a
reconstruction in UI, CLI and docs. Procedure mechanics (inner/outer
split, two-day inner change, message key derived at Grundstellung
and never sent, reciprocal bigram disguise, indicator repeated,
4-letter groups, Greek-at-A short signals) follow published
procedure. Stated simplifications: miniature book (4x26x40), M4
groups modelled as 4 letters (M3 used trigrams + dummies), seeded
bigram involutions, in-lab 24-letter weather format, Schlüsselgruppe
shown on the sheet row. Shark/U-559/U-110 material is labelled
narrative; only the mechanics are demonstrated.

## D24 — Attack demo scope

The M4 Bombe demo assumes known rotor order + rings (same scope as
the crib tab since v0.1) and a full-length short-signal crib
(captured book + guessed weather). It demonstrates the x26 Greek
multiplier on Bombe runs (336 short-signal vs 8,736 full-M4 runs per
day at assumed rings) and that the true stop survives; it does not
demonstrate order/ring search or Hut 8's full daily procedure.

## D25 — Lorenz SZ40/42 + Colossus (Boyko's choice)

Boyko selected "Build Lorenz SZ40/42 + Colossus" from the v0.4.0 menu.
Implemented as `src/lorenz.rs` plus a new UI tab and CLI
`enigma lorenz demo|encipher|attack|depth`: twelve-wheel machine
(SZ40, SZ42A chi2 limitation, SZ42B +psi1 limitation, optional P5),
ITA2 teleprinter layer with doubled spaces/shifts, August-1941-class
depth scenario with crib-dragging and period-41 structure signal, Tutte
1+2 break-in counting (bitset, chunked by chi1 rows in browser),
single-impulse chi setting, de-chi, psi/mu setting, reliability
trials, one-time-pad negative control, Bombe-vs-Colossus contrast.

## D26 — Pin patterns and plaintext are reconstructions

No historical Lorenz pin pattern or message is reproduced. Pins:
exactly half active (rounded down), shuffled by seed — stated in UI,
CLI and MODEL.md. Plaintext: lab German corpus as teleprinter text
with doubled spaces and doubled shifts; that doubling is load-bearing
for the delta bias (measured ΔP1⊕ΔP2 dot fraction ~0.58) and is
labelled as the operator habit it models, not hidden tuning.

## D27 — Attack scope: patterns known, psi setting is a shortcut

The 1+2 break-in and chi setting follow Colossus practice and assume
wheel pin patterns known (wheel-breaking/Turingery out of scope, as
Colossus runs assumed patterns from the wheel-breaking stage).
Psi/mu setting is a modern exhaustive-plus-coordinate-ascent shortcut,
labelled everywhere; historically it used further wheel-setting runs
and hand finishing. Attack supports SZ40/SZ42A stepping; SZ42B/P5 are
machine-only (limitations depend on unknown psi1/plaintext).

## D28 — Reliability measured by seeded trials

Break-in success is reported as seeded-trial rates by message length
(1k/2k/4k/8k) in anchors, CLI and UI, with a one-time-pad negative
control asserting no peak. Demo seed/length are fixed and stated;
shorter messages failing is shown, not hidden.

## D29 — Turingery / wheel-breaking (Boyko's choice)

Boyko selected "Build Turingery / wheel-breaking" from the v0.5.0 menu,
closing that version's main caveat (Colossus attack assumed pin
patterns known). Implemented as `src/turingery.rs`, a Turingery panel
in the Lorenz tab, CLI `enigma lorenz turingery`, and protocol ops
`lorenz_turingery|lorenz_turingery_payoff|lorenz_turingery_trials`.
Input is raw keystream (depth + recovered plaintexts, or known
plaintext in the demo); wheel sizes known, patterns/starts unknown;
recovered patterns in message coordinates with regenerated-keystream
match as the exactness check.

## D30 — Method: historical chi stage, reconstructed mu/psi stage

Chi delta-pattern majority vote per residue + integration is Turingery
in essence. The delta-vector local search, mu61 step-transition
statistic, exact mu37/psi derivation and guarded alternating
refinement are modern reconstructions, labelled in UI, CLI and
MODEL.md; no claim that Bletchley used these exact steps. Complement
ambiguity per impulse is resolved by active-pin counts (psi sizes odd;
chi4 through psi4); rotation ambiguity is stated and harmless because
the attack searches starts.

## D31 — SZ40 exact, SZ42A partial, SZ42B refused

Wheel-breaking is exact for SZ40 at a few thousand keystream chars
(measured: 12/12 seeded days exact at 2,000+, 10/12 at 1,000, 2/12 at
500). SZ42A's limitation hides chi2 delta pins from the vote; recovery
is measured partial (112/150 chi pins at 4,000 chars) and asserted as
partial in anchors rather than tuned until it passes. SZ42B
wheel-breaking is not supported and surfaces say so. Payoff demo and
pattern-change negative control run on SZ40; pattern-reset cadence is
labelled narrative, no historical schedule claimed.

## D32 — Accuracy measured by seeded trials

Pins-correct and exact-day rates are reported by keystream length
(500..16,000) from seeded trials in anchors, CLI (`--trials`) and UI
(chunked by length, cancellable), with the stale-pattern control
asserting no 1+2 peak. Short-keystream partial recovery is shown with
errors highlighted, not hidden.

## D33 — Geheimschreiber T52 chosen; variant scope stated, not invented

Boyko chose Geheimschreiber T52 from the ranked menu after v0.6.0.
Relay-logic details vary by variant and source, so scope is explicit:
T52a/b modelled as documented (ten cam wheels 73..47, plugboard
assignment to five XOR + five swap signals, swaps in relay order
1:1<->5, 3:4<->5, 5:3<->4, 7:2<->3, 9:1<->2, all wheels step every
character, decipher = reverse relay order then XOR). T52c is a
labelled approximation (XOR-of-four matrix, regular stepping;
switch/pentagon structure not modelled). T52d/e omitted: irregular
stepping is documented only in simplified/conflicting forms in the
sources available here, and inventing relay wiring would be
fabrication. Wheel labelling A=73..K=47 follows one published
convention; sources differ.

## D34 — Cam patterns seeded; QEK/QEP procedure modelled

Historical cams were fixed at manufacture, so patterns are machine
identity, not a daily key. Lab patterns are seeded reconstructions
(exactly floor(size/2) active pins, shuffled); no historical pattern
is reproduced. The QEK (daily, five wheels) / QEP (operator, five
wheels) split is a seeded subset, stated as a model. Consequence
shown in the negative control: recovered patterns against different
cams fail (2.9% plaintext match), i.e. patterns fingerprint the
machine — opposite expiry behaviour from Lorenz re-pinning.

## D35 — Swedish break as labelled modern reconstruction

Beurling never published his method; the lab does not claim it. The
attack assumes known plaintext (laboratory form of a depth with one
message recovered) and known plugboard assignment (structure
deduction out of scope), and recovers all 629 cam pins by
periodicity-constrained optimisation: quadratic coordinate ascent
over per-character swap-word choices, majority vote per residue,
pin-flip refinement on exact re-encipherment. Fresh-message payoff
uses the historical QEK/QEP structure (QEK aligned, five QEP offsets
searched by plaintext score). Depth invariants are exact anchors:
wt(C)=wt(P xor X), wt(C1 xor C2)=wt(P1 xor P2), C1=C2 iff P1=P2,
against Lorenz bitwise cancellation measured at 0% mismatch vs
T52 70.0%.

## D36 — Accuracy measured by seeded trials

Pattern-recovery exactness is reported by known-plaintext length
(300/500/1000/2000, 6 seeded trials each) in anchors, CLI
(`--trials`) and UI (chunked by length, cancellable): exact 0/6 at
300 chars, 2/6 at 500, 6/6 at 1,000+. Partial recovery below 1,000
chars is shown with pin errors highlighted, not hidden.

## D37 — Responsive signal path; no sideways scrolling on phones (v0.7.1)

Polish fix, no model change. Since v0.2 every verification noted the
Machine tab's signal-path diagram was a fixed 1080x150 SVG inside an
`overflow-x:auto` box: at phone width it scrolled horizontally inside
its card and the edge label ("plugboard out / lamp") was clipped even
at full width. `drawPath` now lays the diagram out for the container's
actual width: wide containers keep the original single zig-zag row,
narrower ones wrap into a serpentine (boustrophedon) grid — 5+5 on
small tablets, 3 columns x 4 rows at ~360px phone width — with row
turns routed around the outside edge, clear of the labels. Stage
labels are never shortened; long ones wrap onto a second line at 11px,
and edge labels are clamped inside the box. The path redraws on
resize/orientation change (ResizeObserver + window resize, debounced)
when a path is shown, and the empty box reserves the height the
default 10-stage path will occupy at that width so first draw does not
jump the layout. Core, anchors and protocol untouched; WASM unchanged.

## D38 — Hagelin M-209 added (Boyko's choice, v0.8.0)

Boyko chose Hagelin C-38 / M-209 from the expansion menu over
Abwehr Enigma G and the full Bombe order/ring search. Mechanics
modelled as documented: six wheels 26/25/23/21/19/17 (A-Z..A-Q),
27 lug bars with two lugs each (neutral or opposite a wheel),
displacement 0..27 shifting the reciprocal slide,
`C = (25 + d - P) mod 26`, Z word separator, period 101,405,850
exact. Key generation is a stated lab model (half pins active;
lug pairs distinct slots uniform from neutral+6 wheels), not a
historical key list — historical lists imposed balance rules, so
displacement statistics are labelled as measured on this model.
Procedure simplified and labelled: indicator letters as starts;
historical US procedure hid starts behind an enciphered indicator,
which is the assumption the starts attack works under.

## D39 — Displacement-mask formulation

The displacement depends only on the 6-bit active-pin mask, so the
core represents the machine by its 64-entry displacement table.
Consequences shown in the UI and asserted: at most 64 distinct
displacements (21 in the demo, histogram holes), entropy 4.19 bits
vs 4.70 uniform, and only the lug-count matrix (C(47,20), log10
13.0) matters for the table — effective keyspace log10 55.8 vs
nominal 83.1. Exact asymptotic displacement moments (table weighted
by mask probabilities from active-pin fractions) are asserted
against the measured stream.

## D40 — Attack scope measured, not aspirational

Full ciphertext-only pin+lug hill-climbing was prototyped first and
measured failing (flat landscape: single pin flips move the
displacement by a few steps at ~5% of positions; ~6% plaintext at
2,000-4,000 chars). It is not shipped. Shipped attacks match the
historical break shape (depth/procedure errors): known-plaintext
annealing recovers all 131 pins + lug categories exact (4/4 seeded
trials at 300+ chars); ciphertext-only starts recovery given the
daily key by coordinate ascent with 80 restarts (exact at 600+
chars, few restarts land exact — counted and shown); residue pin
detection from ciphertext alone measured at 62% (4,000 chars) and
presented as signal, not a break. Trigram scorer with Z separators
added for Hagelin text (quadgram table's floor kills gradient on
separator text); corpus provenance unchanged.

## D41 — Mechanical-theatre UI, chunked attacks

The drum is rendered as 27 bars with lug slots; displaced bars
slide left per character in step-through, wheels show pins with the
reading position highlighted, alphabet slide shows the current
displacement. Starts search and known-plaintext trials are chunked
(restart batches / lengths) with progress and cancel, like the
T52/Lorenz panels. Signal-path phone layout (D37) untouched.

## D42 — Enigma G scope correction: three rotors + driven reflector

Boyko chose Abwehr Enigma G from the menu. The brief described
four counter-rotating rotors; the documented machine (Crypto
Museum G31/G312/wiring pages) is three cipher rotors I/II/III
with 17/15/11 turnover notches plus a settable driven reflector
(four windows), cogwheel/pinion stepping, no double-step
anomaly, no plugboard. Pinions counter-rotate; window letters
all advance. Modelled as documented, correction stated in UI
and MODEL.md, same as the Zygalski-era correction (D14).

## D43 — Documented wiring sets only

Two published wiring sets selectable: standard A28/G31 default
and G312 (Abwehr machine at Bletchley), with published ETW/UKW
and turnover window letters. No invented wiring presented as
historical; Abwehr net rewiring is represented by the
wrong-wiring negative control (best score -5.62 vs -3.41 true)
rather than by fabricating further sets. Hungarian G111 (five
rotors, IV/V notch counts uncertain) omitted.

## D44 — Stepping propagation model

Motion propagates only through a moving rotor: middle advances
iff right at a turnover letter; left iff middle advances and
middle at turnover; UKW iff left advances and left at turnover.
Consequences asserted: advance frequencies equal notch-count
theory over a full cycle (order I,II,III: R 100%, M 42.31%,
L 24.41%, UKW 15.96%), only four moved-patterns occur, cycle
from AAAA is the full 456,976 for all six orders.

## D45 — Attack scope: exhaustive start/order, rings known

No plugboard means enumeration works: ciphertext-only
exhaustive search over 26^4 starts per order (2,741,856 over
six orders), quadgram prefix scoring, wiring+rings assumed
known (daily key), exact order+start at 200 chars seeded.
Labelled a modern equivalent, not Knox's rodding (which
recovered wiring/rings from double-indicator depth; not
implemented, stated as the remaining gap). Wehrmacht contrast
measured at equal length: pos-only 4.0%, hill-climb 5.0% at
200 chars, 100% at 600 -- reported as measured across seeds
(hill at 600 failed 2 of 6 seeds in development checks).
Browser attack chunked per rotor order with progress/cancel.

## D46 — Full Bombe search via stepping-pattern equivalence classes

Boyko chose full Bombe order/ring search from the v0.9.0 menu,
closing the lab's oldest caveat (known order+rings since v0.1).
Naive space 60 x 676 x 17,576 = 712,882,560 is never paid: candidates
are parameterised by (order, electrical offsets at crib start,
stepping-pattern class). The 676 (posM, posR) pairs collapse to
37/49/61/73 classes for crib lengths 12/16/20/24, so a 16-letter
crib tests 51,673,440 trajectory candidates. Diagonal-board
propagation evaluates core letters through a precomputed
middle+left+reflector conjugation table (3 lookups), generation-stamp
partner assignments, early contradiction exit. Native splits orders
across threads (deterministic merge); browser chunks per order with
progress/measured rate/ETA/cancel. Measured on the throttled VM
(~10x): full demo 41.9 s threaded (1.23M candidates/s), 57.0 s
single-threaded (0.91M/s); trials runs 0.60-0.69M/s under load.

## D47 — Checking-machine triage + left-ring equivalence

Stops are expanded over their ring pairs (back-stepping to message
start for nonzero crib offset), plugboard completed from deduced
pairs, whole message decrypted and quadgram-scored, top 24
plugboard-climbed and ranked. Demo: 7 stop positions, 311 expanded,
#1 exact order, middle/right rings exact, exact plugboard, 100%
plaintext. The left ring is exactly unidentifiable (left ring +
window shifted together encipher identically forever, asserted);
triage reports the class with A as representative rather than
claiming a recovered left ring. Wrong-crib control
(KEINEBESONDERENEREIGNISSE): 0 stop positions in full search.
Stop scaling measured (`enigma bombe --trials`): 12 chars/0 loops
292,097 stop positions (flood), 16/0 -> 7, 20/4 loops -> 2,
24/8 loops -> 2. Menu quality keeps stops manageable.

## D48 — Hill-climb scope re-stated, unknown rings measured failing

Hill-climbing keeps given rings (order searchable over all 60).
Unknown-rings scope (AAA screen + timing-move walk) was implemented
as an experiment and measured at 5.3% plaintext on the seeded demo:
notch-timing mismatch over 600 chars defeats the screen ranking.
It is not shipped as a scope; UI/docs state the measurement and
point to the Bombe full search for unknown order+rings. All stale
known-order/rings caveat text audited (UI, README, MODEL, code
comments); remaining mentions are accurate scopes (hill demo,
Enigma G daily key, M4 naval demo, puzzle difficulties).

## D49 — Remaining Bombe assumptions stated

Reflector assumed known (C = second full search, x2); crib offset
assumed known (dragging lists offsets, each a separate search);
rotor pool I-V. Naval I-VIII pool (336 orders) + Greek position is
the stated stretch (x5.6 orders before Greek/reflector factors);
M4 short-signal demo still assumes known order+rings. Historical
run time (~15-20 min per order) labelled approximate wherever shown.

## D50 — Purple chosen; structure documented, wiring seeded

Boyko chose Purple (97-shiki) from the menu: first non-European
machine in the lab. Structure, plugboard convention (first six
plugboard letters to the sixes switch, twenty to the twenties
stages, output reversed), stepping carry rule (middle on sixes
25th contact; slow on sixes 24th + middle 25th; else fast) and
S-T1,T2,T3-FM indicator notation are modelled as documented
(Freeman, Sullivan & Weierud 2003; standard accounts). Switch
wirings are seeded random permutations labelled reconstruction:
no precisely attributable published wiring table was available,
and invented wiring is never presented as historical. Red's
fixed AEIOUY sixes vs Purple's plugboard-moved sixes (changed
every nine days by the usual account) stated wherever the split
is explained.

## D51 — Indicator state modelled, indicator encipherment not

The five-digit indicator's encipherment is not modelled; the
resulting starts + motion assignment are the modelled daily
state, shown in US notation. The attack's main scope is
indicator-known (starts/motion given), matching SIS practice of
deducing them from the transmitted indicator. Joint
unknown-indicator annealing (plugboard + starts + motion) was
implemented and measured stranding at ~40% plaintext (sixes
letters only) at 2,000-4,000 chars: shipped as a labelled
measured limit with an anchor asserting <70%, not as a recovery
claim.

## D52 — Sixes identification by likelihood ratio + screening

Stage 1 scores all 230,230 candidate sixes sets by a log
likelihood ratio (closed-set model: binomial count at English
frequency + per-residue permuted English distribution, maximised
by sorting; open model: flat across residues). Simpler
statistics were prototyped and rejected on measurement:
residue concentration (exact 13/20 at 2,000, biased to sets
containing frequent letters), frequency-penalised concentration,
and lag-25 coincidence (poor). LLR measured exact top-1 9/20 at
1,000, 15/20 at 2,000, 17/20 at 4,000; true set in top 6
10/16/20 of 20. The attack screens the top six candidates with
one twenties anneal each and keeps the best decryption, which
rescues near-miss identifications (seeded trials: attack exact
3/6 at 1,000 and 4/6 at 2,000 vs top-1 sixes exact 1/6 and
4/6). Identification remains the bottleneck and is reported as
such.

## D53 — English corpus composed for the lab, disclosed

Purple plaintext/scoring uses English diplomatic prose composed
for this lab in 2026, disclosed in MODEL.md like the German
quadgram corpus. Historical traffic was romanised Japanese or
English as it stood; no historical message text is claimed.
Wiring-known attack scope is labelled as the post-analogue SIS
position; recovering historical wiring from traffic is out of
scope.

## D54 — Enigma K / Swiss K chosen; published wirings only

Boyko chose Enigma K / Swiss K from the menu, completing the
Enigma family. Commercial K standard wiring and the Swiss Air
Force rewiring are the published Crypto Museum values (measured
from surviving machines); ETW/UKW shared, turnovers Y/E/N.
Swiss Army and Foreign Ministry wirings are not publicly known
and are not invented; the tab/docs say the Swiss set is the Air
Force set. No published K test vector is claimed (none
attributable in the sources used); validation is seeded
reciprocity/no-self-encipherment over all 26 UKW offsets plus
round-trips, stated as such.

## D55 — Swiss Army stepping as labelled modelled interpretation

Standard stepping is the pawl mechanism with double-stepping
(period 16,900). The 1941 Swiss Army modification (right
stationary, middle every keypress, left/UKW follow) is
implemented in the form the sources describe, as an odometer
over UKW/L/M (period 17,576), labelled a modelled
interpretation because exact pawl geometry is not documented
in the sources used. Encipher/visualise only; the exhaustive
attack covers standard stepping, stated in UI/CLI/docs.
Procedure (daily key + doubled message-key indicator) is
likewise labelled modelled contemporary practice, not a
documented commercial-K claim.

## D56 — Keyspace table conventions + exact equivalences

Family table (K/Swiss/I/M4/G) counts every factor in the core
with per-row conventions stated (K nominal 6x26^8 incl. UKW
window and ring separately; I/M4 effective rings 26^2; M4
reflector factor 104; G v0.9 accounting reconciled,
48,190,861,056). Exact equivalences are proved by anchor:
UKW window/ring 676 -> 26 offsets, left window/ring shift
identical over 5,000 chars, effective K trajectories
6x26^6 = 1,853,494,656. Headline comparison: plugboard-10
factor alone exceeds nominal K total by ~120x.

## D57 — Attack scope: rings known; reflector cost x26 measured

Exhaustive order x UKW x start (2,741,856 candidates, quadgram
prefix 120) with variant wiring + rings known, standard
stepping. Unknown UKW measured at exactly 26x the known-UKW
candidate count (105,456), both exact -- the settable reflector
is nearly free. Rings-unknown effective space (1.85e9) is
stated as not searched, with the measured candidate rate
(~0.72M/s native throttled) for scale. Wehrmacht contrast
reuses the G contrast's seeded Wehrmacht construction verbatim
so rows reconcile across tabs (pos-only 5.5%, hill 3.5%/4.5%
at seed 1943, 200 chars). Wrong-variant control asserts the
rewiring's value (-5.577, 4.0%).

## D58 — Red + Coral/Jade chosen ("2"); brief corrected from sources

Boyko picked menu item 2 (Red + Coral/Jade) for v0.13.0. Two
brief assumptions were wrong and are corrected, following the
1945 OP-20-G list, Alexander's JNA-20 paper and standard
histories: Red (91-shiki Type A, 1931) is a half-rotor machine
with a 47-pin break wheel, NOT stepping switches with fewer
banks; Coral (JNA-20) and Jade (JN-157) do NOT split the
alphabet into sixes/twenties in any variant -- OP-20-G says
Coral is stronger than Purple precisely because there is no
six-bank. Jade is 5 banks x 25 circuits carrying 50 kana
(upper/lower), not a Purple-like split. Designations verified:
91-shiki = imperial year 2591 = 1931, Taipu A; Purple 97-shiki
Taipu B.

## D59 — One bank engine for Coral/Jade, half-rotor engine for Red

src/japanese.rs: parameterised metric (odometer) bank engine
(banks x circuits, first three stepping, cyclic motion orders)
serves Coral (3x26) and Jade (5x25, banks 4-5 hand-set,
cipher-side plugboard, case closure); Red gets its own
half-rotor + break-wheel engine (60 contacts, fixed AEIOUY,
47 teeth, 11 removable, 4-6 disabled, period 60*(47-k)).
Purple's corpus and English trigram scorer are reused, not
duplicated. Seeded wirings labelled reconstruction throughout;
which three motion orders Coral/Jade used is unstated in the
sources used, so cyclic orders are modelled and labelled;
Red removable-tooth placement seeded. Jade kana are abstract
symbols over a synthetic Markov stream -- no Japanese language
model is claimed, so Jade plugboard recovery is out of scope
and the attack is the documented Rattler scope instead.

## D60 — Controlled fixed-sixes experiment

Red-vs-Purple recovery lengths alone would confound two
effects (fixed sixes AND a far weaker cipher element), so the
headline comparison adds a controlled row: the Purple machine
itself with sixes fixed to AEIOUY and known to the attacker.
Seed-1931 schedule, 6 keys/length, one 12,000-iteration anneal
(normal Purple also screens six candidates): Red exact 6/6 at
500/1,000/2,000 chars; Purple-fixed-sixes 2/6, 4/6, 6/6;
Purple 0/6, 2/6, 4/6. Moving the sixes roughly doubles the
text needed; Red's own weakness explains the rest. Anchor
asserts the 500-char 4-trial subset (4/4 vs 1/4 vs 0/4);
full 6-trial numbers are CLI-measured and documented.
Wrong-assumption control: Red pipeline on Purple ciphertext
4.8% at 2,000 chars.

## D61 — Attack scopes per variant, stated

Wiring known throughout (analogue position). Red/Coral:
indicator/setting known, plugboard ciphertext-only (Coral
whole-plugboard anneal, sharp length threshold measured:
exact at 2,000 single anneal, strands at 500; plus exhaustive
46,875 setting search with sequence known). Jade: sequence
known + six-symbol crib, exhaustive 29,296,875 setting search
incl. hand-set banks, unique stop -- chunked by motion order
in the browser. UI: variant selector + family table + attack/
trials cards inside the existing Purple tab (renamed Purple /
Red / Coral / Jade), no new tab. CLI: enigma red|coral|jade
demo|attack|stats (red attack --trials N prints all three
comparison rows).

## D62 — Typex / SIGABA chosen; provenance split stated per machine

Boyko picked Typex / Sigaba for v0.14.0 (the Allied side).
Brief checked against sources: Typex stationary rotors are
the RIGHTMOST two (entry side), stepping three on the left;
notch counts 5/7/9 with one casing count per machine; five
slugs from ten, slug reversible. Official Typex wiring still
classified (Virtual Typex, Jan 2020), so slug/reflector/
notch positions are seeded reconstructions, labelled.
SIGABA: index wiring is the published table; bunching
(1:B ... 9:A), magnet pairing INDEX_MAG and the control
odometer (centre fast, carry on O, ends stationary) are
documented (Pekelney/Pampanito, CSP 1100(C) as reported);
26-contact wirings are seeded (no specimen preserved in
sources used). "Never broken in service" is labelled
narrative everywhere; the lab claims only measured
resistance under stated attacks/budgets.

## D63 — Enigma-compat anchor + manual stepping-check anchor

Two external anchors pin the new machinery: Typex in
Bletchley-style Enigma-compat configuration reproduces
AAAAA -> BDZGO and the ADV/AEW/BFX double-step; SIGABA
control bank reproduces the CSP 1100(C) stepping-check
endpoints ONNNO (step 1) and OZYTO (step 10,000) from
OOOOO. Both asserted in validate + tests. Conventions
stated where sources leave freedom: SIGABA encipher
left-to-right / decipher right-to-left, magnet numbering
left-to-right, indicator setup press order, slug/rotor
reversal = inverse wiring (+ reversed stepping direction
for SIGABA).

## D64 — Attack deliverable is measured failure, components exact

Typex: component exhaustive searches exact (676 / 17,576),
all-five-positions annealing measured failing (~5% at
200-2,000 chars) -- no partial credit through the
stationary pair, contrasted with Enigma plugboard
hill-climbing at the same length. The 26^5 brute-force
possibility is stated, not hidden. SIGABA: crib search
exact/unique only with stepping sequence known; wrong
stepping = 0 stops; 30^L mask-sequence count quantifies
why Bombe menus fail; ciphertext-only annealing measured
failing in both scopes. Known-plaintext depth/wiring
attacks out of scope, stated in MODEL/UI/CLI.

## D65 — One tab, variant selector; chunking by restart/position

UI: single "Typex / SIGABA" tab after Enigma K, variant
selector toggling panels (tab count discipline). Typex
attack chunked as 2 exhaustive + 6 annealing-restart
chunks; SIGABA crib search chunked by first cipher
position (26 chunks, tested equal to full search),
annealing by restart/scope; progress + cancel throughout.
CLI: enigma typex|sigaba demo|encipher|attack|stats.
English corpus/scorer reused from Purple, not duplicated.

## D66 — Fialka chosen; brief corrected on card and reflector

Boyko picked Fialka (Soviet M-125) for v0.15.0. Brief
checked against sources (Crypto Museum Fialka pages /
Reuvers & Simons Reference Manual; Antal & Zajac,
Cryptologia 39(2) 2015): the punched card does NOT key the
rotor cores -- it is a 30x30 commutator (Kc 30x30) between
keyboard and entry disc, one hole per row/column, a full
permutation of the 30 lines changed daily. Core
assignment/orientation/flip, ring and pin-ring settings are
daily-key-table items (PROTON-2 adjustable rotors, 1978;
fixed rotors before). The reflector is not a plain
involution: 13 pairs + isolated contact 13 (output
overridden with the input letter, self-encipherment ~1/30)
+ magic-circuit 3-cycle, so coding/decoding are distinct
modes. Variant modelled: M-125-3 class, adjustable mode
default, fixed mode selectable.

## D67 — Provenance: structure documented, wiring seeded

Rotor wiring was country-specific by series (68/3K/4K/5K/
6K) and several series are published by Crypto Museum --
as table images/XML, not in a text form this lab could
transcribe and check -- so rotor wirings, pin positions,
reflector pairs/3-cycle and the card are seeded
reconstructions, labelled everywhere. Documented and used:
30-contact Cyrillic ring alphabet (Й last), pin counts
7/11/13/17/19/23, two-chain blocking-pin stepping (slots 2
and 9 always step, neighbours opposite directions; Antal &
Zajac RotorClocking, consistent with Crypto Museum's
published 20-step tables), reflector cycle structure,
keying practice. Conventions stated where sources leave
freedom: pin sensed at post-step window position (absorbed
into seeded pins), core flip = inverse wiring, keyboard/
entry fixed wiring folded into the card permutation.
NumLock mode, printer/tape and indicator procedure not
modelled. Russian corpus lab-composed, disclosed.

## D68 — Attack deliverable is measured failure, components exact

Wiring known scope. Component exhaustive (two starts, 900)
exact; crib search over chain-head starts (30^4 = 810,000,
rest known) unique truth at 10-char crib, wrong-card and
wrong-pin-ring controls 0 stops. Annealing over ten starts
measured failing at 600 chars in both scopes (card known /
unknown) -- no partial credit ten rotors deep. Card
accounted separately: 30! = log10 32.42, stealing it still
leaves 30^10 starts (14.77). Keyspace nominal PROTON-2
107.64 stated as accounting, effective 92.87 after the
stated per-slot collapse. Never "unbreakable"; depth/
wiring attacks out of scope.

## D69 — Own tab; chunking by restart/chunk

UI: new "Fialka M-125" tab after Typex/SIGABA (tab count
accepted: the machine is a headline addition, not a
variant). Ten wheel cards in contained horizontal scroll,
30x30 card diagram in contained scroll, signal path
contained; no page overflow at phone width. Attacks chunked
(component + 4+4 annealing restarts; crib 30 chunks by
slot-2 start, tested equal to full search; trials by
length) with progress + cancel. CLI: enigma fialka
demo|encipher|attack|stats [--fixed].

## D70 -- CCM chosen; brief corrected in emphasis, not structure

Boyko picked CCM (Combined Cipher Machine) for v0.16.0 from
the menu. The brief's framing ("common stepping compromise,
regularised vs native SIGABA") is made precise from sources:
the basket is not a simplified SIGABA or Typex but a third
machine both hosts were converted to -- five cam-stepped
rotors, no reflector, no control/index banks. Sources: GCCS
Tentative List of Enigma and Other Machine Usages (30 Mar
1945), OP-20-G "The Period of the CCM" (17 Apr 1944),
GCCS/SSA March 1945 correspondence (Erskine introduction),
Crypto Museum CCM page, Triantafyllopoulos (2025). Mark
I/II/III host designations as documented there.

## D71 -- Stepping rule and period as the validation anchor

Stepping implemented exactly as the GCCS list states it
(centre steps always; 3L->2, 3R->4, 2L->1, 4R->5; even
notch counts 8-16 per side; HERMES crossed 2->5, 4->1 as
variant). Timing convention (step before signal, mask from
pre-step positions) and signal direction (encipher 1->5)
stated in module docs; sources used do not pin these down,
and both hosts share the convention, which is what interop
requires. The period claim is the anchor: over seeded keys
the period is exactly 338 or 4,394 (the documented intended
minimum and short cycle), nothing else, ~27% short. That
the seeded-cam model reproduces the documented period pair
exactly is the strongest available check that the stepping
rule is right. HERMES crossing alone measured NOT to remove
338 under seeded cams; docs say the historical fix was cams
+ rotors + procedure together, no stronger claim.

## D72 -- Interop identity asserted, hosts not faked apart

Both hosts drive the identical basket logic in core
(run_host with Host::Typex / Host::Sigaba); the anchor
asserts byte-identical ciphertext and exact cross-host
decipherment both directions over seeded keys, standard and
HERMES. No artificial host difference is invented: the
historical adaptors existed precisely to erase the
difference. Procedure difference is presentation only
(indicator framing, simplified and labelled; full 1944
two-indicator procedure described in MODEL.md, not claimed
reproduced). Wiring/cams seeded reconstructions, labelled;
no specimen in sources used.

## D73 -- Attack deliverable: crib without stepping, depth leak

Scope wiring + wheel order known. Three measured results:
(1) crib search over 26^5 starts with no stepping sequence
known stops on the truth (unique at 5 chars demo seed) --
the direct SIGABA contrast, since CCM stepping is a
function of the searched positions; wrong-order control
0 stops. (2) Annealing over starts at 600 chars measured
failing (4.2%), comparable to SIGABA's 5.5/3.3% -- CCM does
not fall where SIGABA didn't; the interop cost is not here.
(3) 338-period depth: column IoC 0.074 vs 0.040 control,
23.8% recovery at 13,520 chars with no key knowledge beyond
the period. Keyspace nominal log10 13.06 vs parents
20.14/30.80 on v0.14 conventions. UI: third variant in the
Typex/SIGABA tab (renamed Typex/SIGABA/CCM), two host panels
side by side, attacks chunked (crib 26 chunks tested equal
to full; annealing by restart; depth single chunk). CLI:
enigma ccm demo|encipher|attack|stats [--hermes].

## D74 -- Nema/KL-7 chosen; brief corrected (Nema wheel split)

Boyko chose Nema / KL-7 from the ranked menu (2026-12-21).
Brief said "5 cipher rotors interleaved with 5 drive
wheels"; sources (Sullivan & Weierud, Cryptologia 23(4)
1999; Crypto Museum) say ten wheels = 4 contact + moving
UKW + 5 drive, no plugboard, no flipping. Model follows
sources. Nema wiring and notch rings are published in
checkable text and used as published (contrast Fialka,
D66-D69, where series wiring was table images only), with
documented 12-position window offset, lever offset 10,
probing offset 9, blocking arms C2/C4. Validation anchor:
published Fig. 7 stepping sequence reproduced exactly.
War + training variants; FO machine unknown, omitted.

## D75 -- Nema period/keyspace decoupling stated, not smoothed

Period measured 17,576 on all 60 surveyed war keys while
nominal keyspace is log10 19.26. Both numbers ship side by
side in UI/CLI/docs; the small period is the documented
design consequence (676 fast group x 26), not a model bug,
and the Fig. 7 anchor pins the stepping rule that produces
it. Attack scope: internal key known; crib over
contact+UKW starts exact, annealing over ten positions
measured failing 4.5%/3.6% at 600/2,000.

## D76 -- KL-7 stepping modelled, chain variant measured and rejected

KL-7 structure documented (8x36, static fourth, re-entry,
8-from-12, ring offsets); wiring/cams/stepping classified
or sanitised, so seeded/modelled and labelled everywhere.
First stepping model (plain CCM-descendant cam chain)
measured collapsing to periods 2,592..279,936 over seeded
keys -- a CCM-style flaw with no evidence in the original --
and was rejected. Shipped model: centre steps every letter,
other movable slots governed by two crossed cam switches
(AND/XOR, stated), matching the documented "controlled by
several switches". Period survey then: min 5,832, 6/16
repeat within 500,000 cap; periods remain 36-structured in
the reconstruction and docs say so. Re-entry modelled as
exact iteration on the 36-line stack permutation; pass
statistics measured (mean 1.37).

## D77 -- Post-war attack deliverable + packaging

Same measured-resistance pattern as Typex/SIGABA/CCM:
component/crib searches exact with wrong-order controls at
0 stops, joint annealing measured failing at 600 and 2,000
chars on both machines, never "unbreakable". Lineage table
CCM -> HERMES -> KL-7 (+ Nema contrast) computed in core on
stated conventions, consistent with v0.14/v0.16 rows. UI:
new Nema/KL-7 tab with variant selector, wheel strips,
step-through with moved highlighting, re-entry pass counts,
chunked crib (26/36 chunks) + annealing restarts with
cancel. CLI: enigma nema|kl7 demo|encipher|attack|stats.
Version 0.17.0; checkpoint updated.

## D78 -- Fialka published-series transcription chosen; acquisition outcome per series

Boyko chose "Transcribe Fialka published wiring" from the
ranked menu (2026-12-21). Acquisition, honestly per series:
Polish 3K and Czechoslovak 6K wiring + blocking-pin
positions obtained in checkable form and shipped as
published; 68 (USSR) and 5K (Hungary) remain published only
as Crypto Museum table images / XML simulator data that
could not be obtained as checkable text, so no wiring is
claimed for them and the seeded lab series stands in,
labelled; 4K has no surviving rotors, 7K unknown. Route:
normal tables via a secondary machine-readable
transcription (keltia/old-crypto-rs, MIT, citing Hamer &
Perera 2003 for 3K, Reuvers for 6K, Perera/Hamer/Reuvers
pin tables), accepted only after two independent published
cross-checks passed exactly -- flipped cores reproduce the
Guerrero Romero & Perera 2005 reversed-maze tables on
600/600 contacts, and the pins reproduce Crypto Museum's
20-step tables for both machines row for row. Both checks
are validation anchors, re-run every validate. Factual data
values transcribed with attribution; no prose/images copied.

## D79 -- Published conventions adopted for published series; lab series frozen

Published series use the documented machine conventions,
which differ from the v0.15 lab model: encipher first, step
after; displacement window + ring - core; flipped core =
mirrored inverse -W^-1(-x) (v0.15 plain inverse was wrong
for a real flipped core); pin sensed pre-step at the drive
cog (position 18 even / 21 odd at window A, ring A, plus
window/ring/pin-ring phase); fixed keyboard + entry-disc
wiring and published reflector pairs/magic cycle explicit
instead of folded/seeded. The lab series keeps every v0.15
convention byte-for-byte so earlier numbers remain
reproducible; series is explicit in CLI/UI/protocol and
default is 3K published. Card remains a seeded daily-key
item in all series (it is key material, not series wiring).

## D80 -- Numbers under published wiring (measured, seed 1956)

Mean stepping 3K 3.49 / 6K 3.58 rotors per letter (lab
4.12: published chain-head pin counts are denser);
self-encipherment 0.0382 / 0.0318 (lab 0.0298, theory
1/30); component exhaustive exact, crib unique at 6 chars
(2 stops at 4), wrong-card 0 -- same shape as lab.
Annealing 600 chars: 3K 4.5% card-known / 4.2%
card-unknown, 6K 3.8% / 4.3% (lab 3.5% / 2.7%). Published
wiring changes the numbers slightly, the conclusion not at
all: measured limits under stated budgets, never
"unbreakable". Keyspace accounting unchanged (series
choice is not key material).

## D81 -- Packaging v0.18.0

Series selector in Fialka tab (3K default) with per-series
provenance labels; signal-path stages include
keyboard/entry for published series; CLI --series 3k|6k|lab
plus `fialka steptable` printing the published-table check.
Three new anchors (wiring/permutations/pin counts/
reversed-maze; 20-step tables exact; published round-trip
+ attack numbers), five new tests. Version 0.18.0;
checkpoint updated.

## D82 -- Kryha + Hebern chosen; brief corrected from sources

Boyko chose Kryha / Hebern from the menu (2026-12-21).
Brief corrected: Kryha is not a wired rotor at all -- two
sliding mixed alphabets (rearrangeable letter tabs), lever
stepping from a toothed control wheel; standard wheel
17 segments, total kick 111, period 442 (Callimahos;
Marks, Cryptologia 35(2) 2011). Later adjustable 52-hole
model described in MODEL.md, not modelled. Hebern five-
rotor 1923 model: odometric stepping via two single-notch
control wheels (NSA REF ID A273620): fast every letter,
medium every 26, slow every 650 (not 676, deliberately),
two static; slot assignment [medium, static, slow,
static, fast] modelled from that description. Period
exactly 16,900. Alphabets/kicks/wirings seeded labelled
reconstructions; structure documented.

## D83 -- Kryha attacks measured (seed 1924)

Coincidence at shift 442 is 0.0807 (4,420 chars) vs
0.0288 at 221 and 0.0319 at 1 (random ~0.0385): period
depth leaks with no key knowledge. Exhaustive message
start (442 candidates, alphabets+kicks known) exact at
200 chars; wrong-alphabet control score far below.
Alphabet annealing (kicks+start known, both alphabets
unknown, 8 restarts x 30,000 iters) recovers 100%
plaintext at 1,135 chars -- Friedman's 1933 test-message
length, solved then in 2 h 41 min by four analysts
(labelled narrative). Nominal alphabet keyspace
log10 53.21 is the sales number; period 442 is the
security number.

## D84 -- Hebern attacks measured (seed 1923)

Exhaustive moving starts (26^3 = 17,576; order/flip/
static/control known) exact, 100% plaintext at 200
chars. Crib search over moving starts: unique truth
already at 4-6 chars, wrong rotor order 0 stops.
All-starts annealing (static pair unknown too) measured
failing: ~4% at 200/600/2,000 chars -- component search,
not annealing, is the way in (Friedman's 1924 lesson).
Nominal keyspace log10 10.66 vs Enigma I 23.33: five
rotors without reflector/plugboard bought little once
stepping is predictable.

## D85 -- Packaging v0.19.0

New Kryha / Hebern tab (variant selector, ring strips
with alignment highlight / five-rotor strip, statistics
+ keyspace card, chunked attacks with progress/cancel);
CLI enigma kryha|hebern demo|encipher|attack|stats;
protocol kryha_*/hebern_* ops. Eight new anchors, nine
new tests. Version 0.19.0; checkpoint updated.

## D86 -- Origins depth chosen; Kryha adjustable structure (Boyko)

Boyko chose "Add Kryha adjustable / Hebern single-rotor"
from the v0.19 menu. Adjustable Kryha modelled per
Marks (Cryptologia 35(2) 2011) later/1934 model: fixed
52-segment basic pattern over a 179-tooth drive wheel,
52 holes open/closed by grub screws (Liliput pins),
open = stopping point, closed combines adjacent kicks,
period exactly 26*s (s = open holes), 26..1,352,
typical s 20..30. This CORRECTS the v0.19 doc line
"period 26 x total kick" (NSA-summary phrasing): total
kick is fixed at 179; s is the variable. Segment tooth
counts, hole pattern, alphabets seeded labelled;
52/179/26s documented. Demo seed 1924: s=26, period
676, kicks sum 179 asserted.

## D87 -- Kryha adjustable survey/leak/attacks measured

Period survey 2,000 seeded patterns (hole open w.p.
1/2): mean 674, min 364, max 962, period <=442
fraction 0.006 vs exact binomial P(s<=17)=0.009,
typical s=20..30 fraction 0.859. Contrast CCM: short
period here is a lazy pattern choice, not structural.
Coincidence at demo period 676 = 0.0773 vs shift 442
0.0356 (8,000 chars); scan over 26*s candidates
recovers s=26 exactly. Keyspace patterns 2^52 log10
15.65, typical band 15.59. Exhaustive start exact at
200 chars (676 candidates, wrong-key control far
below); alphabet annealing 100% at 600/1,135 chars
demo (standard 25.3% at 600 single-seed; same order,
no structural saving claimed). Adjustability moves
the leak; it does not remove it.

## D88 -- Hebern single-rotor structure + attacks

Electric Code machine per NSA equipment description
(REF ID A27361B) and US patent 1,510,441 (filed 1921,
granted 1924): one 26-contact rotor, complementary-
pair reciprocal wiring (decipher = identical process,
no switch), regular one-step stepping, period 26.
Wiring seeded reciprocal pairing labelled. Asserted:
involution, no fixed points, self-encipherment
0/5,200, round trip exact. Keyspace pairings
26!/(13! 2^13) log10 12.90, nominal 14.31 -- above
Hebern-5 nominal 10.66, headline example that nominal
keyspace misleads. Depth: coincidence shift 26
0.0733, column IoC 0.0745. Attacks: exhaustive start
exact (26, wrong-wiring control far below), known
plaintext 200 chars = 13/13 pairs, ciphertext-only
pairing annealing (partner swaps, start included)
100% plaintext at 200 chars (start up to wiring-shift
equivalence).

## D89 -- Packaging v0.20.0

Kryha/Hebern tab extended to four variants (standard,
adjustable with 52-cell pin-disc diagram, 5-rotor,
single-rotor with pairing display); stats card adds
period survey histogram, coincidence scan, Hebern-1
depth, origins contrast table, four keyspace tables;
chunked attacks per variant. CLI: kryha --adjustable,
hebern --single. Protocol kryha_adj_*/hebern1_* ops.
Seven new anchors (150 with --hill, 147 without), six
new tests. Version 0.20.0; checkpoint updated.

## D90 -- Kryha Diplomat chosen; evidence status

Boyko chose "Add Kryha Diplomat autokey" from the
v0.20 menu (2026-12-21). Sources: Marks, "Operational
Use and Cryptanalysis of the Kryha Cipher Machine",
Cryptologia 35(2) 2011; CryptoCellar Kryha patents
page. Documented: 1926 marketing Typ Diplomat, two
motors, two independent control wheels, both rings
move, plaintext-dependent stepping ("period to
infinity"); German patent 519925 (filed 12 Feb 1931),
believed to correspond, two buttons (inner only /
both disks), window three letters wide, button pressed
AFTER the letter, hit = plaintext letter in window.
Marks found no evidence of operational use, no
historical attacks, no surviving example; may never
have been manufactured. Labelled MODELLED
INTERPRETATION prominently in UI, CLI and MODEL.md;
no historical traffic or attack claimed.

## D91 -- Diplomat modelled rule

State (inner segment, outer segment, outer phase a,
relative offset s); plaintext column (pinv[p]+a) mod
26, window columns 0..2; c = C[(pinv[p]+s) mod 26];
inner always steps by its kick, outer steps only on a
hit, opposite direction (Marks's stated assumption),
a -= kick_out, s += kick_out. Segment counts 17+17
(identical-size wheels per patent geometry), inner
kick total 111, outer 127, patterns/alphabets seeded.
Plaintext autokey in stepping only. Keyspace nominal
log10 58.50 (alphabets 53.21 + starts 195,364);
kick patterns not counted.

## D92 -- Diplomat measured consequences + attacks

Seed 1924: hit rate 0.0729 (naive 3/26 = 0.1154;
low-frequency window trapping, longest outer gap 173
letters -- Marks n.22 behaviour reproduced);
coincidence scan max 0.0466 over shifts 1..1,500,
0.0447 at multiples of 17, vs standard leak 0.0807 /
adjustable 0.0773. Single cipher error: 73.7% garble
exactly 1 letter, mean garble 37.3, 94.7% resync
within 500, match after 92.9%; dropped letter match
3.9% (sync destroyed). Depth offset agreement 0.068
(standard 1.000); shared-prefix divergence at 102.
Attacks: exhaustive start exact (195,364, alphabets+
kicks known, wrong-key control far below);
known-plaintext hit sequence exact given alphabets;
alphabet annealing (kicks+starts known, sequential
autokey scoring) 5.5% at 600 chars under the budget
that breaks adjustable Kryha at 100%, ~4-5% at
1,135/2,000 with up to 800k evals -- measured failure
is the result; autokey stepping removes the slope.

## D93 -- Packaging v0.21.0

Kryha/Hebern tab extended to five variants (Diplomat
with two-control-wheel diagram, window rings,
interactive error-propagation demo); stats card adds
Diplomat hit/coincidence/error/depth panel + keyspace
table; chunked attacks (17 exhaustive chunks + 8
annealing restarts). CLI: kryha --diplomat. Protocol
kryha_diplomat_* ops. Five new anchors (155 with
--hill, 152 without), six new tests. Version 0.21.0;
checkpoint updated.

## D94 -- Electronic transition chosen; documented vs representative

Boyko chose "Build electronic transition KL-51" from
the v0.21.0 menu. Research (Crypto Museum RACE/KL-51
and Aroflex; Weierud history; Wikipedia KL-51):
KL-51 = Norwegian STK RACE, development from 1973,
deliveries 1978, NATO CEROFF 1974 KL-7 replacement,
Aroflex algorithm as EPSOM program 1, interoperable
with Aroflex, US TSEC/KL-51 from early 1980s, >5,000
sold, phased out from 2006, some service to 2010;
microprocessor-based (MIPROC, then Intel 8080),
possibly first software cipher algorithm; key by
keyboard or 8-level tape. Algorithm internals and key
format/length are NOT public. Decision: model a
REPRESENTATIVE electronic keystream generator of the
generation and label it exactly that in UI, CLI and
MODEL.md; never present invented KL-51 internals as
historical. Brief corrected accordingly: KL-51 is a
1970s microprocessor machine, not a 1950s shift-
register box; the shift-register mathematics is the
open-literature model of its generation.

## D95 -- Representative generator design

Three LFSRs R1 23 / R2 17 / R3 29 bits, polynomials
x^23+x^5+1, x^17+x^3+1, x^29+x^2+1, all primitive
verified in core (order of x mod poly = 2^n-1).
Key = initial states, 69 bits, log10 20.77. Two
clocking variants: Geffe combiner (regular clocking,
z = x2 if x1 else x3) and alternating-step (x1 selects
which data register clocks, z = x2 XOR x3). ITA2 XOR
encipherment reusing Lorenz conventions. Lengths
chosen so R2 correlation search (131,071 candidates)
is chunkable in-browser and Geffe LC (1087) is
BM-recoverable at demo scale; R3 exhaustive stated
out of scope.

## D96 -- Electronic measured results + attacks

Seed 1978: Geffe period exactly
590,291,235,291,367,866,367 (lcm, computed); bias
200,000 bits x1 0.4994 / x2 0.7517 / x3 0.7481
(theory 0.50/0.75/0.75), delta agreement 0.5002;
alt-step bias all ~0.50. LC profile Geffe plateaus
1087 = 23*17+23*29+29 by 4,000 bits; alt-step ~N/2
(8000->4001). BM known-plaintext: Geffe 2,200 train
bits predict 100.0% of next 1,000; alt-step 4,000
train predict 50.1%. Correlation divide-and-conquer
(bit-sliced, 64 candidates/word): R2 exact at 300
bits, agreement 0.730, wrong state 0.503; success
curve 10 trials/length 70:1/10 100:5/10 140:9/10
200:10/10 300:10/10. Depth P(c1=c2) 0.1210 vs random
0.0312; wrong-key score far below true.

## D97 -- Packaging v0.22.0

New "Electronic / KL-51" tab (register diagram with
taps, step-through, bias/LC/contrast stats, attacks
chunked finely per v0.21 lesson: 68 chunks = 2 BM +
16 correlation ranges + 50 curve trials, progress +
cancel, verified complete in-page). CLI: electronic
demo|encipher|attack|stats (alias kl51), --mode
geffe|altstep. Protocol elec_info/enc/stats/attack.
Six new anchors (161 with --hill, 158 without), nine
new tests. Version 0.22.0; checkpoint updated.

## D98 -- Mass-market choice + provenance (Boyko chose A5/1 + E0)

Boyko picked A5/1 GSM + E0 Bluetooth from the v0.22.0
menu (electronic tab extension, not a sibling tab:
same shift-register story, documented algorithms this
time). Provenance rule: both implemented exactly as
documented/leaked and anchored to published vectors
reproduced bit for bit -- BGW A5/1 vector (key
1223456789abcdef, frame 0x134, stages + both bursts;
authors state verified against official vectors) and
Bluetooth specification sample data set 4 (registers
after 39/139/239, Z octets, loaded registers, keystream
94996fe0...), plus the specification L=1 session-key
example. E0 conventions follow the specification as
transcribed in a guide checked against all four sample
sets; octet/bit order stated in MODEL.md. A5/2 and
COMP128 weakening documented as history, not modelled
as machines. Literature attack costs cited with scope;
full production key recovery not claimed.

## D99 -- A5/1 model + measured results

src/massmarket.rs: 19/22/23 LFSRs, majority clocking,
key+frame loading, 100 warm-up, 228 bits/frame;
primitive polys verified in core (poly_order_deg
generalised from electronic.rs). Seed 1987: clock rates
0.7514/0.7488/0.7506 (theory 0.75), all-three 0.2508,
weight 0.4988, LC ~N/2 (8000->4001, no Geffe plateau),
wrong-key match 51.3%. Attacks scoped: R3 component
(R1+R2 given) over full 2^23 at 228 bits leaves exactly
2 survivors incl. truth -- equivalent states merging to
identical future keystream (verified 512 bits), recovery
exact up to equivalence; TMTO demo at labelled
2^17 scale (131,072 entries, 0 collisions, hit exact,
miss outside) vs BSW 2000 / Nohl 2009 production scale.

## D100 -- E0 model + measured results

Four LFSRs 25/31/33/39 + summation combiner (blend
registers, T1 identity/T2 as specified), 208-bit input
arrangement, switch closing, 200-bit run, parallel
load; effective key length via g1/g2 (identity at 16,
x^128 special-cased). Seed 1998: combiner agreement
all ~0.50 (no Geffe 0.75), XOR agreement 0.4996, LC
~N/2 (8000->4003), register period lcm exact
48,611,765,225,863,470,181,778,248,640,138,800,567,
wrong-key 50.9%. Attacks scoped: KNOB enumeration exact
unique at 1 byte (256) and 2 bytes (65,536) given
public address/clock + 64 keystream bits; LFSR1
component (rest given) unique over full 2^25 at 64
bits. Conditional-correlation literature attack cited,
not claimed. Mass-market contrast table in core.

## D101 -- Packaging v0.23.0

Electronic tab extended with A5/1 + E0 cards (register
diagrams, demo/encipher, statistics + contrast,
attacks chunked finely: A5/1 17 chunks = 16 R3 ranges
+ TMTO; E0 65 chunks = KNOB 1-byte + 32 KNOB 2-byte
ranges + 32 LFSR1 ranges; progress + cancel). CLI:
a51|e0 demo|encipher|attack|stats. Protocol
a51_info/enc/stats/attack, e0_info/enc/stats/attack.
Seven new anchors (168 with --hill, 165 without),
twelve new tests. Version 0.23.0; checkpoint updated.

## D102 -- Kryha Liliput chosen; interop clarification (Boyko)

Boyko chose "Kryha Liliput" from the v0.23.0 menu
(2026-12-21), completing the Kryha family as produced.
Sources: Marks, "Operational Use and Cryptanalysis of
the Kryha Cipher Machine", Cryptologia 35(2) 2011
(verified from the paper); Schmeh 2010; Bonhams/museum
pages secondary. Documented: pocket-sized mechanical
version of the LATER (1934) Kryha, interoperable with
the later desktop (adjustable) model; pins moved with
a steel stylus instead of grub screws; same 52-segment
wheel over 179-tooth drive, sliding mixed alphabets
on spring clips, rings removable/interchangeable
(Bonhams: four rings, 7 cm, pocket-watch form);
~90 letters/min slowest model (Bonhams, secondary);
~16 survivors of ~40 Kryha; 1,600 DM vs Standard
2,000 DM; never mass production. Clarification
recorded: some sources loosely say "compatible with
the Standard" -- Marks is precise, interop is with
the adjustable desktop model only; the lab claims
exactly that, in UI, CLI and MODEL.md, never
standard-model interop.

## D103 -- Historical 1943 preset + provenance boundary

Default demo = documented preset (Marks): SD "Red"
network Buenos Aires-Berlin Jan-Dec 1943; 28 Feb 1943
key all even numbers closed (s=26, period 676),
starting position 1, A opposite A, outer scale as in
"Bolivar", complete key except components; published
recovered components plain ESPFITVONALDCHRBGJKMQUWXYZ
/ cipher SVGDWMQCJAHTEXRPNFIKUBZLYO; step before
enciphering the first letter (inferred historically
from a flat first attempt). Model stores the
documented setting and applies the step, so the
effective first-letter state is hole 3 / offset 6
under the seeded teeth. Boundary: segment tooth
counts remain a seeded reconstruction (basic pattern
not published checkably), so demo ciphertext is not
claimed as historical traffic; seeded variant also
available, labelled. Liliput key wraps the adjustable
core unchanged -- interop asserted exact both
directions with the same effective key.

## D104 -- Liliput measured results + attacks

Historical preset: coincidence leak 0.0769 at 676
(8,000 chars; standard 0.0807, adjustable 0.0773,
Diplomat scan max 0.0466). Depth attack Coast Guard
scope (8 messages, exactly 2,300 lab letters, pattern
+start known, components unknown): secondary-alphabet
labelling 26 groups 49..118 letters, mean IoC 0.0745;
annealing refinement (8x30,000, modern reconstruction
under documented knowns) 100.0% plaintext, components
26/26+26/26 up to rotation. Single-message annealing
100.0% at 600 chars (components 23/26+26/26) vs
adjustable 100% at 600 / standard 100% at 1,135.
Exhaustive start exact (676, wrong-key control far
below). Slip/wear modelled from documented wear: one
skipped stopping point -> unaware decipherment 0.0%
match over 500 letters (36 trials; offset difference
always a kick, never 0 mod 26 -- desync persists, no
resync by construction). Closing extra holes: +2/+4/
+6 -> s=24/22/20, period 624/572/520, updated round
trip exact, stale receiver ~4% match. Family table
from core: Standard/Adjustable/Liliput produced all
leak at period; Diplomat unbuilt/modelled is the only
member without a fixed-period leak.

## D105 -- Packaging v0.24.0

Kryha/Hebern tab extended to six variants (Liliput
pin-disc diagram, 1943 preset panel, interop demo,
family table; stats card adds Liliput section +
keyspace; attacks chunked exhaustive + 8 depth + 8
single restarts, progress + cancel). CLI: kryha
--liliput [--seeded] demo|encipher|attack|stats.
Protocol kryha_liliput_info/enc/stats/attack. Five
new anchors (173 with --hill, 170 without), six new
tests (198 total). Version 0.24.0; checkpoint updated.

## D106 -- Boyko's choice + Cryptographer no-overlap check

Boyko chose "Model A5/2 + COMP128 weakenings"
2026-12-21 23:48 CET from the post-publication menu.
Per his standing rule (same night: reuse Cryptographer
resources, do not develop the same topics twice,
variations/different angles ok), overlap checked
against CRYPTOGRAPHER-OVERLAP.md: Cryptographer is a
modern-crypto trace explorer (AES/ChaCha20/SHA/RSA/
ML-KEM etc., essentially no attacks); A5/2 and
COMP128 are absent there -- zero overlap. No verbatim
BNCL code into this MIT lab; only public-standard
vectors/constants and documented algorithm structure,
Rust written for this lab.

## D107 -- A5/2 model + provenance

Implemented exactly as published by Briceno-Goldberg-
Wagner (1999 pedagogical implementation, authors state
verified against official test vectors): R1/R2/R3 as
A5/1, 17-bit R4 clock control (x^17+x^12+1, primitive
verified in core), majority-of-R4-bits-10/3/7 clocking,
majority output functions delayed one clock, forced
bits R1.15/R2.16/R3.18/R4.10 on last frame load, 100
warm-up, 228 bits/frame. Anchored to BGW vector
key 00fcffffffffffff frame 0x21 bursts
f4512cac13593764460b722dadd500 /
4800d4328e16a14dcd7b9722265100 exact. Export-variant
history stated as documented (designed weaker;
withdrawn 2006-07), not embellished.

## D108 -- COMP128-1 model + provenance

Implemented as documented/leaked (1988 GSM security
study; BGW 1998 verified against a real SIM): Ki+RAND,
7 full rounds + final compression, butterfly tables
T0-T4 transcribed from public documentation of the
leaked algorithm, SRES 32 bits, Kc low 10 bits zero
(54-bit entropy, factor 1,024 weakening). Anchored to
two published vectors exact (04a66ba8/f87eb8222cea3400
and ba2d7182). COMP128-2 (still 54-bit Kc) and
COMP128-3 (full 64) noted, not modelled.

## D109 -- Measured attacks, scopes, packaging v0.25.0

A5/2: schedule separability measured (same-R4
agreement exactly 1.0000, different-R4 0.2584); hinge
R4 unique exact over full 2^17 at 114 bits (rest
given), R1 component exact full 2^19 (schedule known);
quadratic system counted 227 equations / 719 monomials
-- naive linearization underdetermined, BBK refinement
and real-time break cited not claimed. COMP128: Kc
truncation exact over 200 trials, diffusion 43.0/86,
narrow-pipe max 15; SRES birthday collision query
89,536 (chosen RANDs, SRES only); Kc enumeration exact
at 14 unknown bits, full 2^54 by truncation arithmetic;
Wagner-Goldberg cloning cited not claimed. Wrong-key
controls at chance both. GSM weakening contrast +
keyspace tables from core. UI: Electronic tab extended
(A5/2 + COMP128 cards + chunked attack cards 32 and
up-to-36 chunks, progress/cancel). CLI: enigma
a52|comp128 demo|encipher|attack|stats. Seven new
anchors (180 with --hill, 177 without), nine new tests
(207 total). Version 0.25.0; publish tree synced locally, push
awaiting approval (approval card timed out
2026-12-22, repo head unchanged 760e50a); checkpoint
updated.

## D110 -- Boyko's choice + Cryptographer overlap rule applied

Boyko chose "ChaCha20 attack-angle only" 2026-12-22
from the post-v0.25.0 menu, under his standing rule
(2026-12-21: reuse Cryptographer resources, do not
develop the same topics twice, variations/different
angles ok; CRYPTOGRAPHER-OVERLAP.md checked first).
Cryptographer already develops ChaCha20 construction
fully (quarter-round trace explorer, RFC 8439 vectors
as defaults). Decision: lab version is attack/
measurement angle ONLY -- diffusion/avalanche,
reduced-round differential bias, BM/correlation
failure vs the LFSR tab, nonce-reuse two-time pad --
with a cross-link to Cryptographer for construction
in UI, CLI and README. No quarter-round trace
explorer, no step display beyond the labelled initial
state. No verbatim BNCL code into this MIT lab;
implemented from RFC 8439 (public standard), vectors
cited as the RFC's.

## D111 -- ChaCha model + provenance

`src/chacha.rs`: RFC 8439 sections 2.1-2.4 exactly
(constants/key/counter/nonce state, column/diagonal
rounds, feed-forward, little-endian serialisation,
counter from 1); reduced-round parameter 1..20 with
odd counts ending on a column round (literature
convention, so ChaCha7 means the same here).
Anchored to RFC 8439 section 2.3.2 block vector,
appendix A.1 #1 and section 2.4.2 sunscreen
encryption (114 bytes), all exact. Poly1305/AEAD not
modelled (Cryptographer's topic; counter-0 framing
noted). Bernstein 2008 cited for the design.

## D112 -- Measured attacks, scopes stated

Avalanche (512 trials, one key bit): mean flipped
bits 28.7/187.7/255.8 at rounds 1/2/3, 255.2 at 20 --
saturation round 3, explicitly taught as a coarse
instrument. Differential bias (nonce bit 0 flipped,
key unknown, 16,384 samples, all 512 output bits):
max bias 0.5000 rounds 1-2, 0.0577 round 3, at/near
the 0.0117 noise floor rounds 4-8; scope one
difference + single bits stated everywhere, ChaCha7
differential-linear literature (Dey-Garai-Maitra
2023; Dey 2023, ~2^207 distinguisher) cited not
claimed. BM/correlation: LC profile ~N/2
(8000->4000), BM 2,200-bit train predicts 50.6%,
lag bias 0.0012, input-output bias 0.0175 -- Geffe
instruments, opposite result, contrast table
Geffe/A5/1/ChaCha20 from core. Nonce reuse: xor
identity byte-exact, crib drag recovers fragment at
true offset uniquely, known-plaintext 100%,
wrong-nonce control unreadable. Plaintexts
lab-composed, disclosed.

## D113 -- Packaging v0.26.0

UI: Electronic tab extended (ChaCha card + attack
card, 50 chunks: 16 avalanche + 32 bias + reuse + BM,
progress/cancel; avalanche and bias charts as tables
with bars, numbers from core, chunk partials compose
exactly and are test-asserted). CLI: enigma chacha
demo|encipher|attack|stats [--rounds N]. Six new
anchors (186 with --hill, 183 without), nine new
tests (216 total). Version 0.26.0; checkpoint
updated.

## D114 -- Boyko's choice + overlap rule applied again

Boyko chose "Poly1305 forgery-angle (completing the
ChaCha20-Poly1305 AEAD attack story)" 2026-12-22,
under his standing overlap rule (2026-12-21:
CRYPTOGRAPHER-OVERLAP.md checked first; do not
develop the same topics twice, variations/angles
ok). Decision: lab version is measurement/forgery
only -- exact Poly1305/AEAD as the anchor object,
one-time-key reuse root recovery, AEAD nonce-reuse
compound break, forgery bound + truncated-tag
guessing -- with a cross-link to Cryptographer for
construction traces in UI, CLI and README. Boyko is
copyright holder of both repos and said the licence
does not matter for his own repos; even so,
implemented here in Rust from RFC 8439 (public
standard), Cryptographer credited, no code copied.

## D115 -- Poly1305/AEAD model + provenance

`src/poly1305.rs`: RFC 8439 sections 2.5-2.8
exactly (clamp, mod 2^130-5 arithmetic in three
u64 limbs with u128 products and the 2^130 = 5
fold, one-time key from ChaCha20 counter 0,
encryption from counter 1, MAC input AAD || pad16
|| ciphertext || pad16 || 64-bit LE lengths,
verify before decrypt). Anchored to RFC section
2.5.2 Poly1305 tag a8061dc1...0127a9 and section
2.8.2 AEAD ciphertext d31a8d34...64b6116 + tag
1ae10b59...600691, both exact; both cross-checked
against OpenSSL 3.0.13 (Poly1305 MAC and
EVP_chacha20_poly1305) with identical output.
Clamp accounting corrected/counted in core: 22 bits
forced zero, r < 2^124 with 106 bits of entropy --
the 2^106 in Bernstein's bound is the clamped-r
count, not a 124-bit entropy. No constant-time
claim for the teaching limb arithmetic.

## D116 -- Measured forgery, scopes stated

Seed 2005. One-time-key reuse, two 32-byte
messages: tag difference gives a quadratic over
GF(2^130-5) for each dropped-top-bits delta in
-4..4; 10 roots, 6 reproducing both tags, 1
clamped = true r; third-message tag forged
identical to true and accepted. Different-key
control 0 survivors. AEAD nonce reuse (empty AAD,
16-byte messages, MAC input two blocks): keystream
reuse recovers P2 exact AND Poly1305 key reuse
recovers (r, s) (10 roots, 1 clamped survivor);
forged third AEAD message accepted by the real
opener. Fresh-nonce control 0 survivors. Scope
stated everywhere: exact solver is the two-block
case; longer messages are higher-degree root
finding (cited, not implemented). Forgery bound
8*ceil(L/16)/2^106 (Bernstein) tabulated log2
-103 (L=16) to -93 (L=16384); truncated-tag
guessing measured 16 successes in 65,536 guesses
at 12 bits, exactly expected. Tamper/wrong-key/
wrong-nonce controls reject. MAC-vs-stream
contrast table from core.

## D117 -- Packaging v0.27.0

UI: Electronic tab extended (Poly1305/AEAD card +
attack card, 18 chunks: key-reuse recovery + AEAD
compound break + 16 truncated-tag guessing ranges,
progress/cancel; numbers from core, chunk partials
compose exactly and are test-asserted). CLI:
enigma poly1305 demo|encipher|attack|stats (alias
aead). Six new anchors (192 with --hill, 189
without), nine new tests (225 total). Version
0.27.0; checkpoint updated.

## D118 -- Boyko's choice: general Poly1305 root finding

Boyko chose "general Poly1305 key-reuse root finding
for longer messages" 2026-12-22, extending the
v0.27.0 two-block exact scope. Overlap rule checked
again (CRYPTOGRAPHER-OVERLAP.md): construction/trace
stays in his Cryptographer repo; this is measurement/
forgery only, implemented from RFC 8439 + standard
finite-field root finding, Cryptographer credited,
no code copied. Decision: proper algorithm, not a
degree cap or a cited-but-absent method --
g = gcd(f, x^p - x) by binary polynomial
exponentiation mod f, then Cantor-Zassenhaus
equal-degree splitting with seeded RNG, zero-crate
on the existing limb arithmetic. Delta -4..4 at any
length, justified in MODEL.md (m in 0..4 because
P < 2^130, s < 2^128). Work counted in field
multiplications in the core so CLI/WASM/GUI scaling
numbers are identical; wall time measured by
callers only (no clock in the WASM core).

## D119 -- Measured general-length recovery + candidate-count correction

Seed 2005, same reused (r, s), seeded random
messages: 16B degree 1: 9 roots/9 deltas, 9 unique (6 reproducing both), 18 field muls; 64B degree 4: 10 roots, 10 unique (3 reproducing), 69,282 muls; 256B degree 16: 12 roots, 12 unique (6 reproducing), 1,035,352 muls; 1024B degree 64: 12 roots, 12 unique (6 reproducing), 16,001,596 muls -- counted work grows x~15 per 4x degree (~d^2) while root counts stay O(1) per delta; native wall time on the throttled VM 0.000/0.014/0.058/0.664 s. Roots are filtered by
reproducing both tags (spurious roots can give
tag2 + 5k) and by the clamp, the discriminator
(~2^-24 for a random root),
leaving exactly the true r, s exact, third tag
forged identical and accepted at each length.
Different-key control 256B: 10 roots, 10 unique (5 reproducing both), 0 clamped, 0 survivors, forgery rejected; fresh-nonce
AEAD control unchanged (0 survivors). Known-answer
root sets exact (cubic, repeated root once, x^2-2
empty, constructed degree-16 product all 16 roots).
Candidate-count intuition corrected in docs/UI/CLI:
worst case 9d candidates (Bernstein numerator 8d,
same linear worst case), but expected ~1 root per
delta for random messages at any degree; measured
counts stay O(1) while counted work grows ~d^2.
Root count ~ degree is the constructed/adversarial
case, demonstrated exactly, not the typical case.
Degenerate identical-message input reported, never
listed as candidates.

## D120 -- Packaging v0.28.0

UI: Poly1305 attack card extended (length selector
all/16/64/256/1024, per-delta chunking 9+assessment
per length incl. different-key control, progress/
cancel, core-counted field muls + browser wall ms;
JS transports root hexes only, survivor counting
and forgery in the core). CLI: enigma poly1305
attack extended (general-length table with timing),
stats extended (degree/worst-case/Bernstein table +
known-answer roots). Two new anchors (194 with
--hill, 191 without), three new tests (228 total).
Version 0.28.0; checkpoint updated.

## D121 -- Boyko's choice: Salsa20-vs-ChaCha comparison

Boyko chose "Salsa20-vs-ChaCha diffusion/bias
comparison (measurement angle only)" 2026-12-22.
Overlap rule checked again (CRYPTOGRAPHER-OVERLAP.md):
Salsa20/20 and ChaCha20 construction traces both live
in his Cryptographer repo; this is measurement only,
implemented from Bernstein's Salsa20 specification
(2005) and RFC 8439, Cryptographer credited and
cross-linked in UI/CLI/README, no code copied, no
trace explorer for either cipher.

## D122 -- Salsa model + provenance

`src/salsa.rs`: spec-exact Salsa20 (constants on the
diagonal, key words 1-4/11-14, 64-bit nonce words
6-7, 64-bit counter words 8-9, column/row double
rounds, feed-forward). Reduced-round SalsaR counts
rounds exactly as ChaChaR (odd ends column), keeping
Salsa20/8 and /12 literature meanings. Anchored to
eSTREAM/ECRYPT verified vectors set 1 vector 0
(blocks 0 and 3 exact); zero/sequential blocks
cross-checked against PyCryptodome (independent
implementation, installed only for the check) and
labelled cross-checked, not published; spec
quarter-round example exact. 128-bit variant and
XSalsa20 not modelled, stated.

## D123 -- Fair comparison + measured headline

Identical seed 2008 trial material for both ciphers
(same keys, flipped bits, samples; Salsa nonce =
first 8 bytes of ChaCha's 12, the one forced
adaptation), 512 avalanche trials, 16,384 bias
samples/round, same saturation (>=250/512) and
bias-death (<2x noise floor) definitions. Measured:
avalanche Salsa 15.6/111.8/234.5 at r1/r2/r3,
saturation round 4, vs ChaCha 28.7/187.7/255.8,
saturation round 3; bias max at r3 Salsa 0.4963
(mean |bias| 0.0416) vs ChaCha 0.0577 (0.0038), both
0.5 at r1-r2 and below 2x floor from r4 (death round
4 both; spot r12/r20 at floor both). Interpretation
stated narrowly: ChaCha's quarter-round diffuses
about one round faster -- margin per round, not a
break; Aumasson et al. 2008 Salsa20/8 and ChaCha7
differential-linear literature cited not claimed;
deployed Salsa20/20 and ChaCha20 untouched. BM/
correlation failure and nonce-reuse two-time pad
measured for Salsa with ChaCha's instruments and
shared crib-drag machinery (BM 48.1%, LC ~N/2, drag
exact at true offset, control fails); 64-bit nonce
birthday caveat stated vs ChaCha's 96-bit.

## D124 -- Packaging v0.29.0

UI: comparison card in Electronic tab next to
ChaCha/Poly1305 cards (Salsa encipher/statistics +
100-chunk side-by-side comparison, progress/cancel,
wide tables scroll inside card, Cryptographer
cross-link). CLI: enigma salsa
demo|encipher|attack|stats|compare, enigma chacha
compare alias. Five new anchors (199 with --hill,
196 without), eight new tests (236 total). Version
0.29.0; checkpoint updated.

## D125 -- Boyko's choice: XSalsa20 secretbox reuse forgery

Boyko chose "XSalsa20-Poly1305 secretbox reuse
forgery angle" 2026-12-22. Overlap rule checked
(CRYPTOGRAPHER-OVERLAP.md): construction traces
stay in his Cryptographer repo; lab measurement/
forgery only, implemented from Bernstein's XSalsa20
paper (2008) + Cryptography in NaCl (2009),
Cryptographer credited and cross-linked in
UI/CLI/README, no code copied. This closes the
64-bit-nonce caveat left open in v0.29.0/D123.

## D126 -- HSalsa20/XSalsa20/secretbox model + provenance

`src/xsalsa.rs`: HSalsa20 exact per spec (constants
diagonal, key 1-4/11-14, input words 6-9, 20 shared
Salsa rounds via salsa::core_rounds, no feed-forward,
output words 0,5,10,15,6,7,8,9); XSalsa20 subkey
from nonce[0..16], Salsa20 nonce[16..24]; secretbox
Poly1305 key = keystream bytes 0..32, encryption
from offset 32, tag over ciphertext only, framing
tag||ciphertext with the ZEROBYTES=32 /
BOXZEROBYTES=16 padded-API mapping stated precisely
in module docs/MODEL/UI. Published NaCl secretbox
vector exact (131-byte plaintext, boxed 147 bytes),
cross-checked PyNaCl 1.6.2/libsodium identical
(seeded demo too); HSalsa20 subkey, XSalsa20
keystream prefix and all-zero values labelled
cross-checked by composition (PyNaCl + PyCryptodome
Salsa20 under the subkey), not published. Verify
before decrypt; empty message, short boxed input
handled.

## D127 -- Reuse forgery + birthday headline

Seed 2008, 48-byte messages (degree 3, general
solver not the quadratic special case): known P1
recovers P2 exact; root finder on C1/C2 directly
(tag over ciphertext): 10 roots/10 unique/4
reproducing both/1 clamped/1 survivor = true (r, s),
57,727 field muls; forged third message accepted by
the real opener. Fresh-nonce control: 12 roots, 0
survivors, forgery rejected, known-P1 fails.
Birthday core-computed 1-exp(-n(n-1)/2^(b+1)): at
2^32 messages 64-bit 0.3935, 96-bit 1.164e-10
(~2^-33), 192-bit 1.469e-39 (~2^-129); at 2^48
64-bit ~1, 192-bit 6.311e-30. HSalsa20 avalanche
512 trials: key bit 128.2/256, input bit 128.4/256.
AEAD contrast table (ChaCha20-Poly1305 vs
XSalsa20-Poly1305 nonce/key/tag/Poly1305-key
derivation/MAC input) from core. Scope stated:
protocol failure under reuse, no break with fresh
nonces.

## D128 -- Packaging v0.30.0

UI: secretbox card in Electronic tab next to
Salsa/ChaCha/Poly1305 cards (seal + birthday/AEAD
contrast + 30-chunk reuse-forgery attack with
progress/cancel, per-delta root finding + control +
avalanche ranges + birthday; JS transports root
hexes only, tables scroll inside card, Cryptographer
cross-link). CLI: enigma xsalsa
demo|encipher|attack|stats, alias secretbox. Six
new anchors (205 with --hill, 202 without), eight
new tests (244 total). Version 0.30.0; checkpoint
updated.

## D129 -- XChaCha20/HChaCha20 chosen; draft status stated

Boyko chose the XChaCha20/HChaCha20 extended-nonce
angle vs XSalsa20 (measurement/forgery only),
completing the pair begun in v0.30.0. Overlap rule
rechecked (CRYPTOGRAPHER-OVERLAP.md): construction
traces stay in his Cryptographer repo; lab =
measurement/forgery, cross-linked, implemented from
draft-arciszewski-xchacha-03 text, no copied code.
Specification status stated everywhere it matters:
expired Internet-Draft (2018, expired 2019-06-21),
NOT an RFC, no authoritative RFC exists; widely
deployed as specified (libsodium, WireGuard, Go,
Monocypher, Tink). Draft vectors are the anchor;
libsodium is the cross-check.

## D130 -- HChaCha20/XChaCha20/AEAD model + provenance

`src/xchacha.rs`: HChaCha20 exact per draft 2.2
(constants 0-3, key 4-11, input 12-15, 20 shared
ChaCha rounds via new chacha::core_rounds, no
feed-forward, output first row || last row);
XChaCha20 subkey from nonce[0..16], IETF ChaCha20
nonce 00000000||nonce[16..24]; AEAD = RFC 8439 2.8
under subkey/derived nonce (poly1305::aead_seal/
open reused, ciphertext||tag framing, AAD in MAC
input -- deliberately contrasted with secretbox
tag||ciphertext, ciphertext-only MAC). Draft
vectors exact: 2.2.1 HChaCha20 subkey
82413b42...26d3ecdc, Appendix A.1 AEAD ct
bd6d179d...b52e tag c0875924...cf49 Poly1305 key
7b191f80...07d5, Appendix A.2 stream keystream
prefix 29624b4b... (64 of 304 bytes asserted).
AEAD vector + seeded demo cross-checked
byte-identical PyNaCl/libsodium
crypto_aead_xchacha20poly1305_ietf_encrypt;
installed only for cross-check. Verify before
decrypt; empty message handled; tamper AAD added
to the control set.

## D131 -- Reuse forgery, partial reuse, birthday pair

Seed 2018, 48-byte messages (same plaintexts as
secretbox case) + 12-byte AAD, 80-byte MAC input,
degree 4: known P1 recovers P2 exact; root finder
on reconstructed MAC inputs 15 roots/15 unique/9
reproducing both/1 clamped/1 survivor = true
(r, s), 91,895 field muls; forged third message
under same AAD accepted by real opener (AAD does
not save reuse). Fresh-nonce control 7 roots/0
survivors/rejected. Partial reuse measured (draft
2.1): prefix-only (same subkey) keystream agreement
0.469, tail-only (same derived nonce) 0.526, both
known-P1 fails, 0 survivors, forgery rejected --
either half alone safe. Birthday extended:
XSalsa20 = XChaCha20 192-bit identical asserted
(2^32 messages 1.469e-39 ~2^-129; 64-bit 0.3935,
96-bit 1.164e-10); pair difference is core
diffusion, v0.29.0 numbers core-referenced
(saturation Salsa r4/ChaCha r3, r3 bias
0.4963/0.0577, death r4 both), not re-measured.
HChaCha20 avalanche 512 trials 128.6/128.6 per
256. Truncated 24-bit subkey-prefix collision
6,318 derivations vs ~5,134 expectation, labelled
scaled-down arithmetic check (full subkey ~2^128),
draft section 3 PRF reduction cited for
related-nonce security. Four-variant contrast
table (Salsa20 stream / ChaCha20-Poly1305 /
XSalsa20-Poly1305 / XChaCha20-Poly1305) from core.

## D132 -- Packaging v0.31.0

UI: XChaCha20 card in Electronic tab next to
XSalsa20 secretbox (seal + birthday-pair/four-
variant contrast + 34-chunk reuse-forgery attack
with progress/cancel: per-delta root finding +
control + avalanche ranges + birthday + partial-
reuse controls + subkey-prefix collision +
contrast; JS transports root hexes only, tables
scroll inside card, Cryptographer cross-link).
CLI: enigma xchacha demo|encipher|attack|stats.
Five new anchors (210 with --hill, 207 without),
ten new tests (254 total). Version 0.31.0;
checkpoint updated.

## D133 -- Multi-message + truncated-tag angle chosen

Boyko chose Poly1305 multi-message candidate
collapse + truncated-tag angle from the v0.31.0
menu. Overlap rechecked (CRYPTOGRAPHER-OVERLAP.md):
measurement/forgery only, extending the lab's own
v0.27.0/v0.28.0 Poly1305 work; construction trace
stays in Cryptographer, cross-linked; implemented
from RFC 8439 + the lab's root finder, no copied
code. Never claim a break with fresh keys.

## D134 -- Multi-message collapse model + measured abruptness

N=2..8 seeded messages (32/48/37/64/53/80/29/96 B,
unequal, pair degrees 2..6) under one reused key;
pairwise difference vs message 1 via general root
finder. Three counts per N (pairwise-only, root-set
intersection, reproducing-all + clamped subset) so
the mechanism is visible. Measured seed 2005:
pairwise clamped survivor 1 at every N (clamp
~2^-24/random root), reproducing-all 4 -> 1 at
N=3, intersection 8 -> 1 at N=3, clamped 1
throughout, cumulative 647,949 field muls, (r, s)
exact, forgery accepted; different-key control 0
clamped survivors at every N. Collapse is abrupt,
not gradual, with full tags -- stated as the
result, not smoothed over. Seeded sequence
asserted in anchors/tests.

## D135 -- Truncated tags: exact K range, scaled enumeration, pool filter

Low t bits observed. Difference congruence
P1-P2 = (u1-u2) + K*2^t (mod p) with |K| <=
5*2^(128-t)-1 exactly (10*2^(128-t)-1 values;
derivation in MODEL.md). Exact enumeration measured
at scaled t=124/120/116 only, labelled scaled
(degree-2 messages, quadratic formula; counts
degree-independent in expectation, work per K grows
with degree): candidates 150/2,500/41,184 unique,
reproducing 53/1,032/16,503, clamped survivor =
true r each time. Pool filter (262,144 seeded
clamped r, true inserted labelled) measures
constraint strength at t=8..20 (survivors
1,030/63/5/1 vs pool/2^t); explicitly not a
recovery method (real pool 2^106).

## D136 -- Extrapolation labelled; packaging v0.32.0

Real truncations t=96/64/32/16 by arithmetic only,
labelled extrapolation wherever shown: spurious
clamped ~2^(106-(N-1)t), K range 10*2^(128-t)-1,
pick-a-candidate forgery ~1/(1+spurious) vs blind
2^-t; hypothetical 10^9/s rate labelled. t=64:
information pins r at N=3, enumeration needs
~2^67.3 solves -- method infeasibility stated, no
impossibility claim for lattice/hidden-number
methods (not modelled). UI: multi/truncated section
in Poly1305 attacks card (27 chunks, progress/
cancel, tables scroll in card, JS transports root
hexes/counts only). CLI: enigma poly1305 multi +
stats extension (demo|encipher|attack unchanged).
Three new anchors (213 with --hill, 210 without),
four new tests (258 total). Version 0.32.0;
checkpoint updated.

## D137 -- Misuse-resistant contrast chosen; AES scope

Boyko chose the nonce-misuse-resistant AEAD
contrast from the v0.32.0 menu (item 1). Overlap
rechecked (CRYPTOGRAPHER-OVERLAP.md): AES
construction trace is Cryptographer's; lab
implements AES-128 from FIPS 197 as a primitive
only (computed S-box, inverse checked) plus
AES-CMAC (RFC 4493), AES-SIV (RFC 5297) and
AES-128-GCM-SIV (RFC 8452), measurement angle only,
cross-linked UI/CLI/README/module header, no copied
code. Both schemes built (feasible as briefed);
AES-192/256 variants out of scope and stated --
both AEADs here run AES-128
(AEAD_AES_SIV_CMAC_256, AEAD_AES_128_GCM_SIV).

## D138 -- Vectors and cross-checks, erratum stated

FIPS 197 + RFC 4493 + RFC 5297 Appendix A.1/A.2 +
RFC 8452 sections 7/8, Appendix A relation both
directions, Appendix C.1 eight cases: all exact in
anchors/tests. Cross-checks labelled by what was
actually run: CMAC 0/16 B vs OpenSSL 3.0.13 mac;
both SIV examples vs OpenSSL EVP AES-128-SIV
(ctypes; enc refuses AEAD); GCM-SIV has no local
implementation to cross-check (OpenSSL 3.0.13 has
none, python cryptography absent) -- RFC vectors
are the anchor, stated wherever claimed.
RFC 8452 Appendix A mulX_POLYVAL example is a known
erratum (prints ...a5f2, correct ...a572, author-
confirmed 2019): asserted as corrected and
documented, not silently matched. The A.2 vector
caught a real bug during development (bit-31 clear
is byte 12, not 11) -- vectors earn their keep.

## D139 -- Misuse protocol and honest bounds

Identical seeded protocol both schemes (seed 2019,
512 trials, 48-byte messages, same key+nonce):
equality leak asserted (deterministic SIV too),
IV/tag differs 512/512 both, XOR agreement
0.4987/0.5007 vs stream-reuse 1.0000, avalanche
63.6-64.2/128, forgery attempts 8/8 rejected both
(transplant + XOR-delta included -- the tricks that
forged accepted messages in v0.27.0-v0.31.0). Root
finder inapplicability explained, not faked as a
failed run. Bounds stated with the headline:
RFC 8452 section 9 equality-only loss but
quantitative bounds shrink with repeats (256:
2^29 1-GiB; 1,024: 2^25; random: 2^32 8-GiB at
advantage <= 2^-32), fixed nonce not recommended;
RFC 5297 authenticity retained, equality of
(plaintext, AD, nonce, key) revealed. No plaintext-
recovery claim beyond the RFCs. Prior reuse
outcomes in the contrast table are core-referenced
from v0.27.0-v0.32.0, not re-measured.

## D140 -- Packaging v0.33.0

UI Electronic tab: misuse-resistant card (SIV +
GCM-SIV seal panels, contrast/bounds/stats, 19-chunk
reuse measurement progress/cancel, tables scroll in
card, JS sums chunk partials only). CLI enigma
siv|gcmsiv demo|encipher|attack|stats (aliases
aes-siv, aes-gcm-siv, gcm-siv). Six new anchors
(219 with --hill, 216 without), nine new tests
(267 total). Version 0.33.0; checkpoint updated.

## D141 -- Forbidden attack chosen; GCM scope

Boyko chose the AES-GCM nonce-reuse contrast from
the v0.33.0 menu (item 3, the catastrophic
counterpart to misuse-resistant SIV/GCM-SIV).
Overlap rechecked (CRYPTOGRAPHER-OVERLAP.md):
AES/GCM construction trace is Cryptographer's;
lab implements AES-128-GCM from NIST SP 800-38D
in `src/gcm.rs` only as far as Joux's forbidden
attack (2006) needs it, attack/measurement only,
cross-linked UI/CLI/README/module header, no
copied code. Scope stated: AES-128, 96-bit nonce,
full 128-bit tag only; AES-192/256, other nonce
lengths (J0 via GHASH) and truncated tags out.
Reuses v0.33.0 AES-128 primitive + GHASH
multiplication from `src/aes_siv.rs`.

## D142 -- Vectors and cross-check

McGrew-Viega AES-128 GCM test cases 1-4 exact in
anchors/tests (empty / zero block / 64-byte /
60-byte + 20-byte AAD; tags 58e2fcce..,
ab6e47d4.., cc15abcc.., 5bc94fbc..), all four
cross-checked identical against OpenSSL 3.0.13
EVP AES-128-GCM via ctypes, labelled
cross-checked (enc refuses AEAD, as in D138).
Bit-reverse map GHASH <-> standard-basis
GF(2^128) (x^128+x^7+x^2+x+1) asserted exact on
seeded pairs -- representation change only, the
tag equation is unchanged.

## D143 -- Root finding and candidate-count honesty

Tag-difference polynomial in H (blocks aligned by
power, so unequal lengths/AAD included; degree
<= GHASH blocks, leading cancellation stated).
Roots exact: gcd(f, x^(2^128)-x mod f) by 128
Frobenius squarings + seeded trace-map splitting
(Cantor-Zassenhaus in characteristic 2, adapting
v0.28.0 Poly1305 ideas); repeated roots once;
identical messages = zero polynomial, reported
degenerate. Candidate-count claim corrected
against the loose literature form: degree is the
upper bound, typical count ~2 (true H + ~1
expected spurious root by conditioning), measured
125 candidates / 64 seeded trials, max 5,
exactly-1 in 23/64, all reproducing both tags,
survivors exactly-1 64/64 after third-message
filter, forgery accepted 64/64. Main seed-2006
pair: degree 4, 1 candidate, collapse
[1,1,1,1,1], chosen + universal forgery accepted,
fresh-nonce forgery with recovered (H, mask)
rejected (key itself not recovered, stated with
the headline). Unequal 64B/20B vs 37B/5B degree
7 forgery accepted; fresh-nonce control
2 candidates / 0 survivors / rejected / XOR
0.4891. Constructed multi-root polynomial
labelled constructed. Contrast table core numbers
vs GCM-SIV 0.5007 / SIV 0.4987 / 8/8 rejected
(v0.33.0) and Poly1305 reuse (v0.27.0-v0.32.0),
core-referenced.

## D144 -- Packaging v0.34.0

UI Electronic tab: AES-GCM card next to the
misuse-resistant card (seal panel, scaling +
contrast, 13-chunk forbidden attack progress/
cancel, JS sums chunk partials only). CLI enigma
gcm demo|encipher|attack|stats (alias aes-gcm).
Four new anchors (223 with --hill, 220 without),
ten new tests (277 total). Version 0.34.0;
checkpoint updated.

## D145 -- Reduced-round scope: definition corrected

Boyko chose XChaCha12/8 + ChaCha12/8 reduced-round
diffusion/bias measurement (Salsa20/8/12 reference if
clean -- it was, same instruments). Brief's scope
assumption (libsodium XChaCha12/8 keeps HChaCha20 at
20) verified WRONG and corrected plainly: libsodium
has no reduced-round ChaCha/XChaCha variant (exports
checked; reduced exports are Salsa20/8/12 only).
Deployed definitions reduce both stages: Linux kernel
XChaCha12/Adiantum crypto/chacha.c
hchacha_block(..., ctx->nrounds) + subctx.nrounds =
ctx->nrounds; RustCrypto XChaCha8/12 hchacha::<R>.
XChaChaR = HChaChaR + ChaChaR implemented that way;
HChaCha20+ChaChaR hybrid measured only as labelled
nonstandard contrast (tags differ, diffusion
indistinguishable). Overlap rechecked: measurement
only, construction traces stay in Cryptographer,
cross-linked UI/CLI/README/header, no copied code.
ChaCha12 deployment claim narrowed: not TLS/QUIC
(those run ChaCha20); Adiantum/PRNG/RustCrypto cited.

## D146 -- Vectors and cross-checks

ChaCha8/12 zero blocks exact vs
draft-strombergson-chacha-test-vectors-01 TC1 (expired
draft labelled; all-zero state identical original/IETF
layouts, non-zero cases not claimed). Salsa20/8/12
zero+sequential cross-checked libsodium
crypto_stream_salsa208/2012 identical. HChaCha8/12 +
XChaCha8/12-Poly1305 draft-input values cross-checked
independent Python implementation identical, labelled
cross-checked not published (no libsodium reduced AEAD
exists). R=20 reproduces RFC/draft values asserted in
earlier versions.

## D147 -- Instruments, margin table, interpretation

Same seed/budgets as v0.26.0/v0.29.0 (seed 2008, 512
avalanche trials, 16,384 bias samples/round, BM
2,200/1,000) for comparability; XChaCha 24-byte trial
material + prefix/tail bias paths stated; HChaChaR
subkey avalanche per round at v0.31.0 material.
Headlines: finals avalanche ideal all variants;
HChaChaR saturation round 3 both bits; bias finals at
noise floor every path; BM chance at 8/12/20. Margin
table core-generated (margin_rows): beyond
saturation/bias-death 8-round +4..5, 12-round +8..9,
20-round +16..17, deployment + literature reach cited
per row. Interpretation narrow in UI/CLI/docs:
instrument margin only, ChaCha7/Salsa20/8 literature
cited not claimed, deployed 20-round untouched.

## D148 -- Packaging v0.35.0

UI Electronic tab: reduced-round card next to XChaCha
card (encipher/seal at 8/12/20, margin+BM stats,
105-chunk measurement progress/cancel, JS aggregates
chunk partials and core generates margin table from
measured finals). CLI enigma chacha|salsa|xchacha
reduced. Six new anchors (229 with --hill, 226
without), eight new tests (285 total). Version
0.35.0; checkpoint updated. Pages note: index.html
push still pending from v0.34.0 (blocked pre-approval
twice, feedback filed); the pending index push now
carries v0.34.0+v0.35.0 -- coordinator handles publish
and space refresh, worker does not push.

## D149 -- Other IV lengths: J0 via GHASH, attack unchanged

Boyko chose AES-GCM scope completion. Arbitrary
byte-length IVs (gcm_seal_iv/gcm_open_iv): 96-bit
direct J0, otherwise GHASH_H(IV||0^(s+64)||
[len]_64) per SP 800-38D 7.1. Vectors McGrew-Viega
cases 5 (64-bit IV) and 6 (480-bit IV) published
exact; 128/256-bit IV values OpenSSL 3.0.13 EVP
cross-checked, labelled not published. Reuse
measured 64/128/256/480-bit: candidates 1/2/4/1,
collapse to 1, forgery + universal accepted,
fresh-IV control 0 survivors. J0 depends on H but
equal (key,IV) gives equal J0/mask/keystream, so
equation unchanged, no extra candidates; attacker
never computes J0. Distinct-IV J0 collisions
priced by 128-bit birthday row, not constructed.
Overlap rechecked, cross-linked, no copied code.

## D150 -- Truncated tags: scaled exact, real-t analytic

Candidate count ~2^(128-t) at N=2, spurious
2^(128-(N-1)t). Exact completion enumeration at
scaled t=124 (17 candidates/16 completions) and
t=120 (242/256), survivors 1 after third message,
exactly 1 forgery-accepted candidate; monomial
exact 4096 (t116) / 65536 (t112) distinct. Pool
262,144 (true H inserted labelled) scaled t8
survivors [1079,5,1,1,1], t16 [5,1,1,1,1]; pool
messages seeded random varied lengths (near-
identical plaintexts correlate constraints via
scalar-multiple GHASH differences -- caught in
development, documented). Blind guessing scaled
t8/t12/t16: 250/14/2 per 65,536 vs expected
256/16/1 (exactly 2^-t fixed ciphertext; Ferguson
~blocks/2^t cited not measured). Real t96/64/32
analytic rows labelled extrapolation; naive
enumeration 2^32/2^64/2^96 infeasible, no smarter-
method impossibility claimed.

## D151 -- Birthday + SP 800-38D guidance cited

Core birthday table 64/96/128/192-bit at
2^16..2^64 messages: 96-bit 1.164e-10 at 2^32,
0.3935 at 2^48; 192-bit XChaCha 1.469e-39 at
2^32 (v0.31.0 consistent); 128-bit row = J0
ceiling for longer IVs. Guidance rows cite
SP 800-38D 5.2.1.1/5.2.1.2/8.2/8.3 + Appendix C
caps and Ferguson 2005; fresh-nonce GCM never
claimed broken.

## D152 -- Packaging v0.36.0

UI GCM card: IV/tag length selectors, attack
13 -> 26 chunks (non-96, truncated exact/pool/
blind, analytic/birthday/guidance), progress/
cancel, JS aggregates pool partials only. CLI
enigma gcm demo|encipher|attack|stats with
--nonce-bits/--tag-bits. Five new anchors (234
with --hill, 231 without), eight new tests (293
total). Version 0.36.0; checkpoint updated.

## D153 -- Fialka 68/5K published wiring chosen; XML validated against 3K/6K first

Boyko chose the Fialka 68/5K search; the data was found
and downloaded: Crypto Museum's XML files for simulator
authors (fialka_xml.zip v0.10, 25 Dec 2017, Wheels/68.xml
+ 5K.xml + 3K.xml + 6K.xml, Machines/M-125-3MR2.xml;
68/5K/6K auth Reuvers & Simons, 3K Hamer & Perera).
Cross-check first, as briefed: XML interpretation (wheel
id 1..10 = rotor A..K, w id = input contact, s = output
contact, p="true" = blocking pin at that contact) was
validated by exact agreement with the lab's existing
published data -- XML 3K and 6K wiring 300/300 contacts
and every pin position, both series, and the machine
file's keyboard/entry-disc/reflector (coding + decoding)
identical to the lab's published fixed wiring. Only then
were 68/5K transcribed (factual values, attribution in
code/docs). Validation: 68/5K pins reproduce Crypto
Museum's published 20-step tables (m125_3/rus.htm,
m125_3/hu.htm, accessed 2026-12-22) exactly, all 21 rows
both series, step-20 windows 68 БЛДЫЕЙМАХА and 5K
ВЛГСЕФИЧХЮ (the checkpoint's earlier step-20 notes had
transposed/misread slots; the pages and the simulation
agree). Pin counts 68 17/23/11/19/7/17/13/7/11/11, 5K
11/7/7/7/11/11/13/19/17/19 -- every count in the
documented set {7,11,13,17,19,23}. No reversed-maze
table is published for 68/5K, so the flipped-core
transform (same documented mirrored inverse) is not
independently cross-checked for those series and is not
claimed as such; 4K/7K remain unclaimed. Series selector
now 68/3K (default, unchanged)/5K/6K/lab; CLI
--series 68|3k|5k|6k|lab incl. steptable.

## D154 -- Numbers under 68/5K wiring (measured, seed 1956)

Same budgets as v0.18.0 (600 chars, anneal 4 x 4,000,
stepping 300,000 presses): mean stepping 68 3.54 / 5K
4.42 rotors per letter (3K 3.49, 6K 3.58, lab 4.12 --
5K's chain-head pin counts in the seed-1956 key are
sparse, so its chains run furthest); self-encipherment
68 0.0360 / 5K 0.0377 (theory 1/30); round-trip exact
both modes/series; component exhaustive exact; crib
unique at 6 chars both (4 chars: 68 3 stops, 5K already
unique), wrong-card 0; annealing 68 3.8% card-known /
4.2% card-unknown, 5K 3.8% / 3.2%. Conclusion unchanged:
measured limits under stated budgets, never
"unbreakable". Keyspace unchanged (series choice is not
key material).

## D155 -- Packaging v0.37.0

UI Fialka card: selector gains Soviet 68 + Hungarian 5K
(3K stays default), provenance paragraph rewritten for
four published series with the XML validation route and
the no-reversed-maze caveat. Three new anchors (237 with
--hill, 234 without), one new test plus extended
published-series test loops (294 total). Version 0.37.0;
checkpoint updated.

## D156 -- Multiplayer races without a server (v0.38.0)

Boyko chose multiplayer attack races. Honest scope decision: no
server exists, so no online play is claimed or faked. Multiplayer
= local hot-seat/pass-and-play (2-4 players, turn rotation, hints,
standings) + asynchronous challenge codes (seed+diff+checksum
regenerating the identical intercept anywhere; `#race=` link on
the public page, code-only copy inside hosted shells) + result
codes for comparison. Checksums catch typos, not cheating --
honour system labelled in UI/CLI/docs. No Cryptographer overlap
(no game/race mode there; attacks are the lab's own).

## D157 -- Race bots and scoring

Bots run real lab attacks on the same givens, chunked core calls
with progress/cancel, JS transporting candidates/stops only:
hill-climb (difficulty 1 plugboard climb, 2 screen+refine top 8,
3 declared out of scope -- unknown rings measured failing),
Bombe crib (26 left-window chunks known order+rings, 6 ten-order
full-search chunks at difficulty 3, core checking-machine
finish), annealing (8 seeded restarts x 12,000 iters, scope by
difficulty, plugboard-climb polish). Scoring deterministic:
10/match-percent - 2/second - 100/hint, floor 0, exact cases
anchored. Match % is referee/oracle feedback, stated.

## D158 -- Packaging v0.38.0

UI Attack races tab (hot-seat turns, code load/copy, bot progress
bars + cancel, standings, result-code compare, `#race=` hash
load). CLI `enigma race demo|new|bots|stats [--seed --diff
--code]`. Four new anchors, seven new tests. Version 0.38.0;
checkpoint updated.

## D159 -- Audit fixes: stepping, protocol robustness, hot paths

Middle rotor double advance (Enigma I/M3/M4 and Typex): with
the middle AND right notch engaged on the same keypress the
code moved the middle rotor two positions; one pawl stroke
moves it once (enigma_k.rs already did this). Reachable on
Enigma I/M3/M4 only from such a start window; on Typex also
mid-message. Supersedes the figures in D46/D47 and the Typex
entry: stepping classes 36/48/60/72 (were 37/49/61/73),
50,618,880 candidates, demo 6 stop positions (was 7, one was
an impossible trajectory), Typex periods 8,788/3,718/1,352.
Recovered demo settings are unchanged.

Menu loops: each loop was listed twice (once per direction);
trials now 0/0/2/4 loops. Hill refinement kept a worse
plugboard when the re-climb lost to the move it started from;
the move is now kept. All protocol ops clamp out-of-range
chunk, wheel, count and GCM size fields instead of panicking
(a panic kills the WASM instance). WASM request/response
buffers grow on demand; the page wrote past the old 64 KB
input buffer. Pasted line breaks no longer cut a text field
short. GUI server: Host check, timeouts, full request bodies.

Rng::new(seed) forced the state odd, so seeds 2k and 2k+1
that reached it unmixed gave the same stream. Fixed in D161.

## D160 -- Entry wheel direction (K/G), race plugboard move, Red equivalence

Entry wheel (Enigma G31/G312, commercial K, Swiss K): the ETW
string QWERTZUIOASDFGHJKPYXCVBNML lists keys in contact order (key
Q on contact A). The lab applied it inverted. A reflector machine
with an inverted ETW is still reciprocal and has no fixed points,
so no internal test could see the difference; only an external
vector could. Fixed, and pinned with seven known answers from Daniel
Palloks' Universal Enigma v2.61 (an independent implementation),
covering K, Swiss K, G31 and G312 with non-zero rings and starts.
Exhaustive attacks are unaffected in kind; controls moved slightly
(G wrong-wiring -5.638 / 6.0%, K wrong-variant -5.580 / 4.5%).

Race annealing bot: the plugboard move assigned four entries
unconditionally. When one of the two letters was unplugged the
writes overlapped and left a non-reciprocal plugboard, a machine
that cannot exist. It now uses attacks::swap_partners, which
handles every case; a debug assertion checks the involution.
Seed 7 annealing re-measured: 100% / 4.1% / 4.3% at difficulties
1 / 2 / 3 (was 100% / 5.2% / 6.9% after the merge). Full-search stop
transport also rejects rotor ids >= 8 instead of panicking later.

Red plugboard: a half-rotor moves a plug index along the cycle of
its wheel order, so relabelling a group by any shift of that cycle
commutes with every rotor position; 6 sixes orders and 20 twenties
orders per class encipher identically. The anchor and test claimed
the sixes order exact, which held only for the tie-break on the
default seed. They now assert equivalence (red_plug_shift), proven
by a test that enciphers with every shifted plugboard.

## D161 -- Seed fix, and the claims it exposed

Rng::new forced the state odd (`| 1`), so seeds 2k and 2k+1 that
reached it unmixed gave the same stream (45 of 71 seed-dependent ops
compared were identical for seeds 6 and 7). The owner approved the
fix: the state is now seed ^ 0x9E3779B97F4A7C15, with only the one
zero state remapped. Even seeds keep their streams; odd seeds change.

Re-running everything on the new streams exposed claims that held
only for the one seed they were measured on. Each was re-examined and
restated as what is actually true, not re-pinned to a lucky seed:

- Typex: the attack can return a different start that reaches the
  true positions after one keypress (stepping precedes the signal),
  so its ciphertext is identical. Anchor and test assert equivalence
  (typex::equivalent_start) plus a 100% decipher.
- CCM stepping theory: under HERMES the end wheels are driven by the
  crossed cams; the theory used the uncrossed ones (real bug, fixed).
  The cam theory is exact for wheels 2/4 and within 0.08 for the end
  wheels, checked on three seeds in both modes. The depth control is
  now chosen by its period, not by a seed that happened to have it.
- ChaCha/Salsa round 3: true residual bias ~0.050 (0.049-0.053 over 12
  seeds), exactly 3x the 8,192-sample noise floor, so the 3x test
  margin was a coin flip. Tests assert 2x; anchors at 16,384 keep 3x.
- Fialka wrong-card control swapped card holes 0/1, which the crib
  never touched, so the "wrong" card kept the true start: the control
  was vacuous. It now swaps the hole the first crib letter uses.
- Lorenz SZ42A limitation-aware attack: all chi exact 6/10 at 8,000
  chars, 9/10 at 12,000 (seeds 1940-1949). Asserted as a rate.
- Turingery payoff: the Colossus stage breaks a 4,000-char SZ40 message
  on 7/10 seeds; seed 1942's fresh message defeats true patterns as
  well. The payoff (recovered patterns do as well as true ones) is
  shown on seed 1940; 1942 is kept as the case where both fail.
- Zygalski finisher climbed only the first four constraint-consistent
  plugboards; with a wrong plugboard the indicators garble too, so the
  body score gives the climb no slope. It now enumerates 256 and climbs
  the best four. Sheets-era days solved: 140 messages 5/10 -> 8/10,
  200 messages 8/10 -> 10/10 (seeds 1936-1945).
- Kryha: off-period coincidences are key-dependent (lag 1 0.034-0.051),
  thresholds widened to a clear gap below lag 442 (~0.080). Adjustable
  period scan: multiples of s score as high as s, so the top row was 2s
  on 2 of 4 seeds; kryha_adj_period_estimate takes the smallest s within
  80% of the maximum (4/4).
- Diplomat: a plaintext hit flip was claimed to keep the cipher diverged.
  Plaintext-autokey stepping resyncs often: 63/120 flips changed <= 20
  later letters. Asserted as a rate band. Depth offset agreement ranges
  0.034-0.283 over 20 seeds (non-autokey 1.000); threshold 0.35.
- Poly1305 seeded collapse sequences are pinned values; re-pinned
  (reproducing-all 7 -> 1 at N=3; truncated pool 1066/50/4/0).
- KL-7 model: the claim that crossed switches keep periods long rested
  on one wiring seed. Over 8 wirings x 12 keys, 21/96 repeat within
  200,000 steps, shortest 1,296. No 338-style collapse; restated.

Figures re-measured, not claims changed: every anchor whose output
moved was compared with the docs (107 of 241 anchors printed different
numbers). Notable: the Wehrmacht hill-climb at 600 chars now succeeds
(100%) on the demo seed where it failed before -- the docs already
called it seed-dependent; ChaCha round-3 bias at seed 2008 is 0.0540
(was 0.0577; the v0.29 constants in xchacha.rs updated to match); CCM
338 short cycle on 46/200 keys (~23%, was ~27%); the adjustable Kryha
demo key is now s=23, period 598; the GCM reuse main pair yields 2
candidates (true H among them) collapsing at N=3. Version 0.38.2.

## D162 -- Enigma K twin starts

After the Typex finding in D161, every attack that asserts an exact
start was checked for the same cause: stepping before the signal plus
a stepping map that is not one-to-one. Only Enigma K standard stepping
has it. The double step means a key one behind on the left two rotors,
with the middle at its turnover letter, reaches the same windows after
one keypress: 1,300 of 17,576 keys per order. The exhaustive attack
keeps the first of two equal scores, so it returned the twin on 22 of
400 seeded keys (5.5%), which the trials counted as failures although
the plaintext was 100%. The test, the anchor, `attack_trials` and the
UI now accept `enigma_k::equivalent_start`; the op reports `exact` and
`equivalent` separately. Seed 1939 has no twin, so no figure changed.

Checked and clear: Swiss Army stepping and Enigma G (odometers, all
456,976 positions map one-to-one), Fialka (every sampled position over
all five series has exactly one predecessor), the Kryha family (no key
of 820 has another start that deciphers identically), Purple (steps
after the letter, so the start enciphers the first letter). Enigma I
and M4 Bombe paths already enumerate predecessors (`back_step`). Version
0.38.3.

## D163 -- Fialka effective keyspace: two quantities per slot, not three

Line-by-line review of `fialka.rs` (v0.38.4). The "PROTON-2 effective"
row counted 30^3 per slot (window, electrical offset, pin phase). The
window acts on nothing by itself: the wiring sees window + ring - core
offset (published series) or window - ring + core offset (lab series),
and the blocking pin is sensed at a phase that is window + ring + pin
ring (published) or window - pin ring (lab). Shifting every window and
compensating with core offset and pin ring (lab: ring and pin ring)
enciphers identically: 12/12 seeded keys in each of the five series
(test `window_shift_absorbed_by_offsets`). Effective is therefore
30^2 per slot, 30^20 in all: log10 **78.10**, not 92.87. Nominal
107.64, fixed daily 53.75 and starts-only 14.77 are unchanged. Anchor,
test, README and MODEL updated. Also: `crib_search` now clamps the crib
to the ciphertext length (it indexed past the end if the crib was
longer; no caller did that, since the op clamps the crib to 24 of 600).

## D164 -- KL-7 twin starts; D162's sweep was incomplete

D162 said every attack asserting an exact start had been checked for
twin starts. It missed KL-7. The modelled KL-7 steps before the signal,
and its crossed cam mask is not one-to-one: slots 1, 2, 6 and 7 govern
each other in a loop, so a position can have two predecessors. Measured:
2,787 of 40,000 sampled states (7.0%), 38 of 400 demo starts. A twin
always differs in slot 5, 6 or 7, so the four-slot crib search (slots
0, 1, 2, 4, the rest held at the truth) never meets one, and its "unique
truth" claims stand. The seven-slot annealing can return one; at lab
lengths it fails anyway (3.8% / 3.9% plaintext), so no measured figure
changes. `postwar::kl7_equivalent_start` added; the `kl7_attack` op
reports `equivalent` next to `exact`, and the UI labels an equivalent
start. Seed 1952 has no twin (test). This is a property of the modelled
stepping, not a claim about the classified original. NEMA checked and
clear: drive wheels 1, 5, 9 step every letter and every other wheel's
move depends only on drive wheels, so each position has one predecessor.
SIGABA's cipher rotors step after the letter: not affected.

## D165 -- Seed-derived corpus offsets agree across desktop and browser

Thirty-seven call sites (every machine's demo text and several trial
loops) chose a corpus offset as `(seed as usize * k + a) % m`. On wasm32
`usize` is 32 bits, so `seed as usize` drops the high half of the seed
and the product wraps at 2^32: for large seeds (a race challenge code can
carry any 64-bit seed) the browser picked a different plaintext than the
CLI from the same seed, and a debug build could panic on overflow. All
now call `machine::seed_offset`, which computes in wrapping u64. On a
64-bit release build that is the same arithmetic, so no desktop output
and no documented figure changes; the browser now matches the desktop
for every seed. Version 0.38.4.

## D166 -- Review of T52, Hagelin, Purple: Hagelin effective keyspace

Line-by-line review of `t52.rs`, `hagelin.rs` and `purple.rs`
(v0.38.5). One counting error, one latent overflow, stale figures.

- Hagelin "effective" keyspace added the starts (log10 8.01) to the
  half-active pin patterns and the lug count-matrix. A start shift is
  a rotated pin pattern: rotating wheel w's pins by k and starting k
  earlier enciphers identically (test
  `start_shift_absorbed_by_pin_rotation`), and the half-active
  patterns include every rotation, so the starts add nothing once the
  pins are free. Effective is **47.8**, not 55.8 (same error class as
  D163). Nominal 83.1 is unchanged. D39's 55.8 is superseded.
- `hagelin::attack_demo` and `kp_trials` derived seeds with plain
  `+`; a 64-bit seed near the top (race codes can carry any) panics
  a debug build. Now wrapping, the same values on release builds.
- Figures re-measured; these predated the seed fix (D161) and were
  not printed by the anchors. T52 contrast (seed 1940, 4,000 chars):
  mean weight T52 2.48 and Lorenz 2.52 (were 2.46/2.50), depth XOR
  mismatch 69.4% (was 70.0%). Purple identification trials (20 keys,
  seed 1940 schedule): top-1 10/15/18 of 20 at 1,000/2,000/4,000
  (were 9/15/17), top-6 11/16/20 (were 10/16/20). Purple attack
  trials (6 keys, seed 1940): exact 0/6, 1/6, 2/6, 6/6 at 250, 500,
  1,000, 2,000 chars, mean 9.0/52.3/89.8/100.0% (were 0/6, 0/6, 3/6,
  4/6 and 7.7/42.8/94.1/97.3%). The conclusion stands: identification
  is the bottleneck below 2,000 chars.

Checked and found sound. T52: swap-bit mapping, 30 distinct relay
permutations, decipher order, depth invariants (the swaps are a bit
permutation, so `C1 xor C2 = pi(P1 xor P2)`), period product, pattern
recovery in message coordinates, QEP offsets. No twin starts: regular
stepping, and no half-active pattern of these sizes is periodic.
Hagelin: period, reciprocity, displacement table and lug-category
count C(47,20) (the table determines the counts by Moebius
inversion), the known-plaintext cost (non-circular on purpose: the
true displacement is obs or obs+26, never obs-26), residue model,
depth identity. Purple: carry rule and its 599/625, 1/25, 1/625
rates, decipher path, sixes LLR, 720x25 order/start scan, twenties
annealing. Every other documented figure for the three machines
reproduced exactly. Version 0.38.5.

## D167 -- Review of Enigma G, Enigma K, Typex

Line-by-line review of `enigma_g.rs`, `enigma_k.rs` and `typex.rs`
(v0.38.6). No cipher bug; one miscounted trial, a wording error in
the Enigma I keyspace, a latent overflow and stale figures.

- `typex::attack_trials` counted exact with `atk.pos == d.key.pos`,
  ignoring the start equivalence D161 introduced for Typex (stepping
  precedes the signal, so a start one keypress behind can encipher
  identically). It now uses `equivalent_start`, like the anchor and
  the K trials. No figure changes: the annealing finds neither.
- Typex annealing restart seeds and trial seeds (core and the
  `typex_attack` op) used plain `+`; now wrapping, as in D166.
- Enigma I keyspace: the 26^2 effective ring count was explained as
  "right ring absorbed" (MODEL, `machine.rs`, CLI, K family table).
  The exact equivalence is the left ring: shifted with the left
  window it keeps every offset, and no rotor reads the left notch.
  The right ring changes when the middle steps, so it is only mostly
  absorbed. The figure 676 stands; the reason is corrected. The Bombe
  and Zygalski code already treated the left ring this way.
- Effective trajectory counts for K (6 x 26^6) and Typex (log10
  15.89) are upper bounds: start twins give identical trajectories
  and are not merged. K: 650 twin pairs per order (16,926 of 17,576
  states reachable after one keypress). Typex, seed-1943 notch sets:
  15,392 / 14,612 / 14,924 reachable at 5/7/9 notches, 0.06-0.08
  lower in log10. Stated, figures kept.
- Stale figures re-measured (they predate D159, which changed the
  Typex double step and the hill-climb refinement, and were printed
  but not asserted by the anchors): Typex stepping periods at 5 and
  7 notches 5,746 and 2,028 (were 8,788 and 3,718; 9 notches 1,352
  and all frequencies unchanged). Wehrmacht contrast, seed 1943, 200
  chars: position-only 5.0% (was 5.5%), hill-climb 100% at 600 chars
  (was 4.5%). Over seeds 1940-1945: position-only 3.0-5.5%,
  hill-climb 4.0-10.0% at 200 and 100% at 600 on 5 of 6 (was "4 of
  6, ~4.5% on others"). The G wrong-wiring sentence still said
  -5.62 / 7.5%; D160 had re-measured -5.638 / 6.0%.

Checked and found sound. G: wirings and turnover tables, cogwheel
stepping (injective: every order cycles through all 26^4 states, so
no twin starts), signal path, exhaustive loop equals `press`, keyspace
6 x 26^7 with no exact collapse (ring and window act separately on
offset and turnover for every rotor, the left included because it
drives the UKW). K: pawl and Swiss Army stepping, periods 16,900 and
17,576, UKW offset collapse, 6 x 26^6 derivation, attack loop, trials
with equivalence. Typex: signal order, stepping after the D159 fix,
`enigma_compat` vector, cycle detection on a non-injective map,
keyspace arithmetic. Reproduced exactly: G trials 4/4 at 120/160/200,
K demo (III,I,II, UKW O, start CBN), K trials 4/4 at 100/200/400, K
wrong-variant -5.580 / 4.5%, Typex anneal 5.2% at 600 and trials 0/4
(means 3.9/4.6/4.4%). Typex "fitted reversed" stays modelled as the
inverse wiring (stated; physically it is x -> -W^-1(-x), immaterial
for seeded wirings). Version 0.38.6.

## D168 -- Review of the Japanese machines (Red, Coral, Jade)

Line-by-line review of `japanese.rs` and its `jp_*` ops (v0.38.7).
No cipher bug; a stale controlled comparison whose conclusion no
longer held, one stale figure, and the Red keyspace equivalences
measured and stated.

- Controlled comparison, seed-1931 schedule, 6 keys/length at
  500/1,000/2,000 chars (stale since D161 changed odd-seed streams,
  printed by `enigma red attack --trials` but not asserted): Purple
  with sixes fixed+known 2/6, 4/6, 4/6 (was 2/6, 4/6, 6/6), normal
  Purple 1/6, 4/6, 4/6 (was 0/6, 2/6, 4/6). Red 6/6 unchanged. The
  "roughly a doubling of the text needed" reading is withdrawn: the
  fixed-sixes misses at 2,000 (seeds 3931, 35607) are single-anneal
  stalls at ~43% with every sixes letter right, recovered exactly by
  restart 1 or 2 or one 60,000-iteration anneal, so one anneal per
  trial does not resolve a difference beyond 500 chars. The UI's
  4-key table: 4/4, 1/4, 1/4 at 500; 4/4, 3/4, 3/4 at 1,000 and
  2,000. The anchor (Red 4/4, fixed >= Purple at 500: 1/4 vs 1/4)
  passes; its code comment still said Purple 0/4.
- Coral at 500 chars, single anneal: 5.4% (MODEL said ~9%). Added:
  1,000 chars single anneal 4.5% (6 x 40,000 exact, as stated).
- Red keyspace, measured: the plugboard shift classes (/120, already
  stated) give about 25.71 effective. The starts are not absorbed:
  a relabelling commutes with every rotor position, so it cannot
  replace a start; the break wheel has no twin starts because the
  extra steps follow the letter (`red_starts_not_absorbed`). Pin
  pattern x break start: 57,857-58,844 of 58,938 give distinct step
  sequences on five wiring seeds (a pattern rotated onto other
  removable teeth repeats a trajectory), under 0.01 in log10. Family
  table note now names the /120.
- CLI `red attack` printed only the literal plug match; it now
  prints equivalence first, as the anchor and the op do.

Checked and found sound: Red half-rotor encipher/decipher inverse,
break-wheel stepping (47 steps per 47-k letters, period 60(47-k),
exact since gcd(47,60)=1), sixes exhaustive scorer, plug-shift
proof; metric odometer positions and counts, bank inverse, Coral
attack precompute, setting search (no twin starts: no pre-step, the
fast stage differs between motions); Jade case closure, hand-set
banks, crib search order and count 3 x 25^5; `jp_*` op clamps; seed
arithmetic (wrapping or bounded). Reproduced exactly: Red demo k=5,
period 2,520, attack 100% at 500 (equivalent, not literal), wrong
sixes control 3.5%, Coral 100% exact plug at 2,000, setting exact of
46,875, Jade 1 stop of 29,296,875, family totals 27.79 / 32.98 /
31.28 / 32.66. Version 0.38.7.

## D169 -- Review of the Polish attacks (Bomba, Zygalski)

Line-by-line review of `bomba.rs`, `zygalski.rs` and the `zy_*` /
`bomba_*` ops (v0.38.8). No bug in either attack; unclamped protocol
fields, two stale counts and one misleading rate.

- `bomba_stats` took `n`, `pairs` and `days` unclamped: `days=0`
  returned NaN fractions, a huge `n` or `days` would stall the tab,
  and `pairs` above 13 gave a negative expectation. Now n 1-2,000,
  pairs 0-13, days 1-200 (the UI sends up to 1,000 and 60).
  `usable_triple_stats` guards zero days and wraps its seed. The
  five ops that read `era` clamp it to 0-2 (an unknown era was
  silently treated as the sheets era). Test
  `protocol_bomba_stats_clamped`.
- Female rate: `bomba.rs` called ~0.036 per type "the measured
  rate". That is order I,II,III, the one the anchor uses; over the
  six I-III orders it is 0.037-0.043 (mean fixed points of
  E4.E1 / 26), about 1/26 on average. Comment, anchor wording and
  MODEL ("about 1 message in 8 or 9", was "~1 in 8") corrected.
- Stale counts (both depend on stepping; D159's double-step fix is
  the only stepping change since they were written): catalogue holes
  in the 26x26 grids for the six I-III orders 41,887 (was 41,889;
  51x51 total 161,078 unchanged), per-pair simultaneities in the
  Bomba demo 647 of 17,576 (was 648). Added: 0.90 false stops per
  run over 50 wrong-order sweeps, against the expected ~1.
- `indicator_increments` comment said the middle may step twice in a
  keypress; since D159 it moves at most one position. The code reads
  the change, so nothing else was affected.

Checked and found sound: the simultaneity derivation (unplugged k
gives E1(k) = plug(m) = E4(k)), ring-independent stepping from the
clear Grundstellung, sweep and brute-force agreement, triple
enumeration and counts, Poisson formulas; female fixed-point
constraint (plug[X] fixes E4.E1), constraint and conjugacy
plugboard backtracking (both directions of the involution), joint
characteristic invariants under plug conjugacy, left ring tried
against bodies in era 0 (indicator keys do not depend on it, body
offsets do), era-1 rings have no equivalence (Grundstellung in
clear), observed-map completion by elimination. Reproduced exactly:
density 0.378-0.432 by order, sheets demo 11 females, survivors
6,727 / 400 / 9 / 3, rings QSO 100%; solve rate 8/10 at 140 and
10/10 at 200 (seeds 1936-1945); characteristic truth present (545
candidates); post-1940 control 4.2%; Bomba demo letter L, 1 stop =
QSO, 100%; formula 8% / 66% / 92% at 140 / 400 / 600; simulation
68%, 2.88 per day. Version 0.38.8.

## D170 -- Review of the naval M4 procedure

Line-by-line review of `naval.rs` and the `naval_*` ops (v0.38.9).
The procedure mechanics are sound; the keyspace overcounted, and the
key sheets issued Greek/reflector pairs the short-signal demo could
not use.

- Effective rings: `naval_keyspace` counted 26^3 and the anchor
  asserted 17,576, so the naval CLI, UI and op gave a total of
  1.627e27. On M4 the Greek ring is absorbed exactly by the Greek
  window (the Greek wheel never steps) and the left ring by the left
  window (nothing reads the left notch), so 26^2 = 676, as
  `machine::keyspace` and the MODEL family table already had: total
  6.258e25 (log10 25.80), now matching that table. Test
  `m4_greek_and_left_rings_absorbed` (naval rotors VI-VIII included).
- Greek/reflector pairing: only Beta + B-thin and Gamma + C-thin
  reduce to M3 reflector B / C with the Greek wheel at A (measured;
  the mixed pairs reduce to neither). The sheet generator drew the
  Greek wheel and the thin reflector independently, so 301 of 640
  sheet entries (seeds 1940-1949, four nets) were mixed -- including
  the demo day (seed 1942, day 13: Beta + C-thin). The demo, the UI
  and D22 called its short signal "M3 mode" that three-rotor Bombes
  could run; in the model it was not. Boyko chose pairing in the
  generator: sheets now issue only matched pairs (modelling choice,
  stated in the module docs; mixed pairs stay in the keyspace as
  physically possible). The former reflector draw is kept so every
  other seeded value is unchanged. Demo day 13 is now Beta + B-thin;
  Bombe 1 stop at the true position in M3 mode and 1 over all 26
  Greek positions, truth present both ways on all 31 days of the
  seed-1942 TRITON month. Test `m4_pairs_m3_compatible_and_sheets_paired`.
- `send_short_signal` sets the Greek ring to A as well as the
  position (the equivalence needs window = ring); stated in a
  comment rather than taken from the sheet.

Checked and found sound: two-day inner / daily outer indexing,
Schlüsselkenngruppe uniqueness across the 26-day pointer cycle (row
advanced for days 27-31), reciprocal fixed-point-free bigram tables,
indicator encode/decode, message key derived at the Grundstellung
(Greek window included) and never sent, receiver identification,
4-letter grouping with the indicator repeated, weather format
bounds (all fields fit base-26 letters; the op clamps every field),
Bombe run count arithmetic (336 x 26 = 8,736 vs 336 vs 60). Version
0.38.9.

## D171 -- Review of Turingery / wheel-breaking

Line-by-line review of `turingery.rs`, the `lorenz_turingery*` ops and
`enigma lorenz turingery` (v0.38.10). The method is sound: its stepping
convention matches `lorenz_keystream` (mu37 advances on the mu61 pin at
t, psi steps on the mu37 pin at t, SZ42A limitation is the chi2 pin one
back), and every pin count, exact-day rate, peak and control in MODEL
re-measured exactly (SZ40 4/12, 11/12, 12/12 exact at 500, 1,000,
2,000+; chi 1638 and 1769/1800; seed-1940 peak 2,104 = true peak;
stale 0.521; SZ42A 108/150, 6.6%). Found and fixed:

- Payoff reliability: MODEL and an anchor comment said the Colossus
  stage breaks these 4,000-char fresh messages on 7/10 seeds
  (1940-1949). Measured: 5/10 with true patterns, 6/10 with recovered
  patterns, with patterns exact on all ten. The counts are the same
  multiset either way; on seed 1948 the chi4 single-wheel top is a tie
  (2,041 and 2,041), the attack takes the lower index, and the index
  depends on the pattern's rotation, so recovered patterns pick the
  true start and true patterns do not. Test
  `recovered_patterns_give_identical_counts`. The tie-break itself is
  in `lorenz_attack` (reviewed in D163) and is left as is: trying both
  tied candidates through the psi stage would change Lorenz anchors
  and is a separate decision.
- Stated statistics re-measured over 100 seeds: mu61 y-transition rate
  0.525 for active pins (docs said ~0.47; theory 2x18x19/(37x36) =
  0.51), 0.027 inactive; delta-K/delta-chi agreement 0.752 (docs 76%);
  identical-vector steps 0.028 (docs ~1/32). Module docs, MODEL and the
  UI text now give the measured values.
- `score_recovery` claimed to allow the joint chi_j+psi_j complement;
  it scores each pattern against truth or complement independently.
  Kept (it cannot change an exact verdict, since recovery derives psi
  from K xor chi), with the comment corrected; test
  `exact_score_implies_regeneration` checks exact <-> keystream
  regenerated on 48 recoveries (480 in the review: no exceptions).
  MODEL now says partial counts have a floor of just over half.
- CLI `--trials` printed the requested count, not the clamped one
  (`--trials 100` ran 40 and said 100).
- The refinement loop computed a final chi re-vote that nothing used;
  skipped (no output changes).
- MODEL gains the SZ42A accuracy table (chi 1,164 / 1,342 / 1,435 of
  1,800 at 500 / 4,000 / 16,000 chars; exact 0, 1, 2 of 12, 3 at
  8,000): more keystream does not close the gap.

Checked and found sound: delta vote and parity repair, delta local
search (gain over informative deltas, update over all), integration
and odd-wheel complement by active count (generator issues exactly
floor(size/2)), SZ42A masks (delta search, mu61 pairs, mu37 votes),
chi2 complement handling, guarded refinement (never keeps a worse
regeneration), message-coordinate scoring and reveal, trial seeds
(len <= 20,000 and trials <= 40, so `1000 * len + t` neither wraps
nor collides), op clamps, SZ42B refused in all three ops and the CLI,
empty and 1-character keystream. D31's figures (10/12, 2/12, 112/150)
are the original measurements and stay as history. Version 0.38.10.

## D172 -- Review of origins, electronic and mass-market

Line-by-line review of `origins.rs` (Kryha standard,
adjustable, Diplomat, Liliput; Hebern five-rotor and
single-rotor), `electronic.rs` (representative KL-51
generation), `massmarket.rs` (A5/1, E0, A5/2,
COMP128-1) and their ops (v0.38.11). Every figure MODEL
prints for them was re-measured. Published test vectors
(A5/1, A5/2, E0 set 4 and session key, COMP128 two
pairs) still reproduce exactly. No twin starts: for each
of Kryha standard, adjustable, Liliput, Hebern-1 and
Hebern-5 (moving starts), exactly one start reproduces
the 200-letter demo plaintext. Found and fixed:

- Hebern stepping: the docs say the slow rotor's 650
  (not 676) is there so that everything does not move
  together, and the old test allowed "<= 26"
  coincidences per 16,900 letters. Since 650 = 25 x 26
  the slow step falls on a medium step on every slow
  step or never, decided by the offsets: on all 26 when
  `ctrl[0] = ctrl[1] (mod 26)`. 107 of 2,600 seeded keys
  had that, the seed-1923 demo key (ctrl 15, 613) among
  them. The generator now moves the slow offset by one
  in that case (other seeds unchanged); keyspace note
  26 x 625 offset pairs; tests assert 0 coincidences
  over 2,600 seeds and that agreeing offsets give 26.
  Seed 1923 figures re-measured: exhaustive and crib
  unchanged (crib unique already at 3 chars, MODEL said
  4-6), annealing 5.5 / 4.8 / 3.5% at 200/600/2,000
  (was "~4-5%").
- A5/2 quadratic system: counted 227 equations,
  dropping keystream bit 0. Bit 0 is the delay bit, the
  output function of the post-warm-up state, so it is an
  equation in the same 64 unknowns: 228. Monomials
  unchanged (719 = 64 + 655; the constant is no longer
  stored). Each equation is now evaluated at the true
  state against the real keystream (`verified`, in the
  anchor, op, CLI and UI); all 228 agree.
- `A52_POLY[3]` was `[16, 11, 0]`, tap-bit numbering in
  an exponent list (x^17+x^16+x^11+1), with a special
  case in `a52_primitive_verified` checking the
  reciprocal instead. Now `[12, 0]` (x^17+x^12+1), no
  special case.
- A5/1 R3 component: the second survivor is the true
  R3's successor. On the first clock the true R3 clocks
  into it while it stands still, so the full states
  coincide and the keystream agrees forever (MODEL said
  "verified 512 bits ahead"). Tested.
- Adjustable Kryha annealing: "100% at 600 and 1,135
  chars demo (standard 25.3% at 600, 100% at 800)".
  Measured over seeds 1924-1931, 8 x 30,000: both 100%
  at 1,135 on all 8; at 600 adjustable >=97% on 7 of 8
  (the seed-1924 demo stalls at 4.7%, 99.8% at 800),
  standard >=98% on 4 of 8. Restated in MODEL, the
  family and contrast tables, two anchor texts, the CLI
  and the UI. The anchors (1,135; Liliput 600) unchanged.
- Family table: the adjustable leak note said "demo
  s=26, 676"; the demo is s=23, period 598.
- Stale figures re-measured: Liliput historical
  first-letter offset 5 (MODEL 6) and its kick list
  (5,7,5,7,10,6,9,12,...; slip differences 5..12, not
  5..9); Liliput single-message components 24/26 +
  26/26 (was 23/26); A5/1 wrong-key match 49.1% (MODEL
  printed E0's 51.3%); LC profiles Geffe 1000->500,
  2000->1001, alternating-step 249/498/999/2000/4000,
  E0 500->252, A5/2 500->249; correlation curve 0/10 at
  70 bits (was 1/10).
- Seven annealing drivers computed `seed + r * 7919`
  (debug-build overflow on large seeds); now wrapping.
- `diplomat_error_demo` returns empty on an empty
  ciphertext instead of panicking (ops clamp len >= 40,
  so not reachable from them).
- `origins.rs` header still said the adjustable Kryha
  was "described in docs, not modelled" with period
  "26 x total kick" (corrected in v0.20 everywhere else).
- New test: Berlekamp-Massey on exactly 2*LC = 2,174
  Geffe bits predicts 100%, on 2,173 bits 50.6%.

Checked and found sound: Kryha kick/period arithmetic
(442; 26*s with 179 = 23 mod 26), adjustable kick
folding including s=1, joint ring-rotation equivalence
(effective alphabets /26 exact), Hebern-5 path, flip
and inverse, period 16,900, Hebern-1 involution moves
and known-plaintext pair recovery, Diplomat
after-the-letter rule, decipher symmetry, known-plaintext
hit recovery (kicks nonzero mod 26), error and depth
measurements (all MODEL figures exact: 81.6%, 27.9,
94.7%, 3.5%, 0.204, 63/120 with median 18, 0.034-0.283),
Liliput published components (permutations, A at index
9 in both), interop, close-extra; Geffe/alternating-step
generator, BM, bit-sliced counter (13 planes, ops clamp
bits to 4,000), all op clamps; A5/1 loading, majority
clocking, TMTO; E0 loading, combiner, blend, KNOB
remainder arithmetic, LFSR1 component; A5/2 clocking,
forced bits, delay; COMP128 compression and Kc packing.
E0 register period: 33 and 39 share 2^3-1, so the lcm
is the product / 7, which the code computes. Version
0.38.11.

## D173 -- Review of the multiplayer races

Line-by-line review of `race.rs`, its ops (`race_*` in `lib.rs`), the
CLI `enigma race` and the race tab's JavaScript (v0.38.12). The seed-7
bot figures in MODEL reproduce exactly at all three difficulties.
Found and fixed:

- The difficulty-1 hill-climb bot started its plugboard climb from
  the challenge's true settings, plugboard included (`race_hill`
  stage `plug` and the CLI `race bots` both passed `ch.settings` to
  `plugboard_climb`, which climbs from `s.plug`). The bot began at the
  answer while UI, CLI and MODEL said "bots never see the truth". New
  `race::givens_settings` (known fields only, identity plugboard) is
  now what every bot starts from: hill climb, annealing (op, CLI and
  anchor, which built the same thing by hand or cloned the truth) and
  the Bombe known-rings finish (which read only rotors/rings/
  reflector, so it was already sound). Measured from an empty
  plugboard: 200 of 200 seeds still 100% at difficulty 1, so no figure
  moves; tested.
- Race hints reused the puzzle tab's hints (rotor order; rings and
  start; one plug pair; first 20 plaintext letters). At difficulty 1
  the first two only repeated givens, at difficulty 2 the first did,
  each still -100; past level 4 the same hint was charged again. New
  `race::hints` / op `race_hint` reveal only withheld items
  (difficulty 3: order, rings, start; difficulty 2: start; then one
  plugboard pair per hint) and report `exhausted` without charging.
- Hot-seat timing ran from race load, so each later player was
  charged 2 points/second for the turns before theirs. The clock now
  restarts at each submission.
- `race_score` accepted negative times: the score gained
  2 points/second while the result code recorded 0 s. `score_points`
  clamps match to 0-100 and time to >= 0 (NaN -> 0); `race_score`
  uses the same clamped time for both.
- Difficulty-3 givens said "reflector B only", but rotors are drawn
  from I-V and every bot searches only those 60 orders. The givens
  now say so.
- UI: player names went into the standings HTML unescaped (escaped
  now); an empty player list gave a player named "undefined"; guess
  fields kept the previous race's values when the new race withheld
  them (reset to defaults). `race_bombe_chunk` multiplied an
  unchecked chunk index by 10 (saturating now).

Measured and found sound: challenge/result code parsing (canonical
form only, case-insensitive, diff 1-3). Checksum: FNV-1a's low
16 bits are a per-byte bijection of the 16-bit state, so any change
within one hashed byte is always caught; 0 misses over 3.39M
single-character substitutions, 169k adjacent transpositions and
2.90M result-code digit substitutions (new test: every single-
character typo of four codes rejected). Bombe stop transport: all
737 known-rings stops and all 59 full-search stops are reciprocal,
and triage reads only fields the wire format carries (full-search
stops have `only_ring_pair = None`, `left_ring_rep = 0`). Finishing
from transported stops equals finishing from the originals (same
plaintext, score and 565 expansions; new test on the true order).
Annealing restart seeding wraps; scoring rounding; `match_pct` on
length mismatch. Seeds 1-20 at difficulties 1-2: hill-climb and Bombe
100% on all, annealing 19/20 at difficulty 1 (seed 15: 10.4%) and
<= 6.5% at difficulty 2, so MODEL's scope conclusion holds beyond
seed 7. Version 0.38.12.

## D174 -- Review of the modern ciphers

Review of `chacha.rs`, `salsa.rs`, `xsalsa.rs`, `xchacha.rs`,
`poly1305.rs`, `gcm.rs`, `aes_siv.rs` and `reduced.rs` (v0.38.13).
Read closely: the ChaCha/Salsa cores and instruments, Poly1305's limb
arithmetic (reduction, inverse, square root, clamp) and its root
finder (gcd with x^p - x, Cantor-Zassenhaus). The rest was checked by
re-measuring every figure MODEL/README print for it against the CLI
and anchor output. Every published vector still matches. The
arithmetic claims hold: forgery-bound logs, the delta range -4..4,
clamp probability ~2^-24, the K range 10*2^(128-t)-1, the
truncated-tag extrapolation table, birthday probabilities, and the
24-bit birthday expectation 5,134. RFC 8452 section 9's usage bounds
and the Appendix A erratum (Errata ID 5854, verified, ...a572) were
re-read at the source.

Found and fixed:

- Noise floor mislabelled. `BiasRow::noise_floor` (0.0117 at 16,384
  samples) is 3 sigma for ONE bit, but code comments, MODEL and the UI
  called it "3 sigma of the max over 512 bits" and read round-4+
  maxima of 0.0126-0.0148 as "at/below the floor". Under pure noise
  the maximum over 512 bits has a median of 0.0125 and a 99% quantile
  of 0.0167 (normal approximation, new `chacha::noise_max_quantile`,
  tested), so those maxima are ordinary noise. The reading was right
  and the yardstick was wrong. The ChaCha bias and reduced-round
  final-bias anchors now print both quantities and also assert every
  round-4+ maximum below the 99% quantile (all pass). The death rule
  (max < 2x floor) is unchanged.
- Seeded figures stale since the v0.38.2 seed fix (D161), missed by
  that re-measure:
  - Poly1305 two-block reuse: 5 candidates reproduce both tags, not 6.
    Its different-key control has 6 roots, not 12.
  - General-length field muls: 72,612 / 1,038,689 / 15,999,296, not
    69,282 / 1,035,352 / 16,001,596. The 256-byte control has 5 roots
    (3 reproducing), not 10 (5).
  - Secretbox reuse: 56,055 muls, not 57,727.
  - XChaCha reuse: 82,524 muls, not 91,895.
  - HChaCha20 input-bit avalanche: 128.1/256, not 128.6.
  - GCM 64-trial distribution: 124 candidates, max 4, exactly-1 in
    25/64, 6,323,206 muls. It was 125, 5, 23/64 and 7,255,941.
  - GCM truncated t=124/120 muls: 859,287 / 16,333,923, not 927,625 /
    15,617,410.
  - Poly1305 pool expectation at t=20 is 0.25; it printed and was
    documented as 0.2 (`{:.1}` rounding; now `{:.2}`).
- GCM's contrast table quoted other modules' results as fixed text,
  and two quotes had drifted: AES-SIV XOR agreement 0.4987 (live
  0.4993) and the Poly1305 collapse "4 -> 1" (live 7 -> 1). Corrected
  in `gcm.rs` and the CLI. A new test re-measures both quotes, so they
  cannot drift silently again.
- Poly1305's square-root chain costs 135 counted field muls
  (127 squarings, 7 products, 1 check), not 35. ChaCha's round-0
  avalanche is 0.955, written 1.0 (not 0.9). The module doc said
  ~186 at round 2; the measured value is 188.9.

Not changed: `ccm.rs` was listed in the modern queue, but it is the
Combined Cipher Machine (a rotor machine), not AES-CCM. It moves to its
own queue item. The keystream counters wrap silently past 2^32 (ChaCha)
or 2^64 (Salsa) blocks, where RFC 8439 says to stop. That needs
256 GiB of keystream under one nonce, beyond any lab input. Version
0.38.13.

## D175 -- Review of the CCM Combined Cipher Machine

Review of `ccm.rs`, its anchors, the `ccm_*` op handlers, CLI
`enigma ccm` and the CCM tab's JavaScript (v0.38.14). Read line by
line. Every figure MODEL/README print for it was re-measured. Checked
and correct: cross-host interop and indicator, the keyspace
arithmetic (967,680 = 10x9x8x7x6x2^5; HERMES 59,535,360; Typex 20.14,
SIGABA 30.80, daily 16.65), stepping frequencies 0.627/0.385/1.000/
0.462/0.538, mean 3.01, lobster rate 0.062, the period survey 46/200
both steppings, crib stops (unique already at 5 characters), wrong
order 0 stops, annealing 2.8% at 69,923 evals, and the depth attack
(IoC 0.074, 23.8%; control IoC 0.040).

Found:

- The period claim is a theorem, not only a measurement. The centre
  wheel has period 26. Wheels 2 and 4 advance k per centre revolution,
  with k even and 8 to 16, so gcd(k, 26) = 2 and the group (3, 2, 4)
  has period 338 from any start. Over 338 letters an end wheel
  advances m = 13n + (n_e - n_o)(C_e - 13) times. Here n_e and n_o
  are the governing cam's notches at even and odd positions, and C_e
  is the number of letters per centre revolution with the governor at
  an even position. m is always even, so each end wheel multiplies
  the period by 1 or 13, which gives 338 = 2x13^2 or 4,394 = 2x13^3,
  the two documented values. New `period_from_cams` and
  `end_advances_338`. The survey anchor and a test check the formula
  against the state-repeat period on every key.
- So HERMES crossing changes no key's period in this model. The
  crossing only swaps which end wheel each end drive moves, and the
  period depends only on the two drive advances. The two surveys did
  not merely agree in count (46/200 each): they are the same keys.
  The docs said "crossing alone does not remove it under seeded cams".
  They now say it cannot change any key's period, whatever the cams.
  Checked key by key in the anchor (`same_when_crossed`, 200/200).
- An end wheel steps at m/338, so it is exact at its cam density
  precisely when its period factor is 1. A key has period 338 exactly
  when both end wheels step at cam density. The anchor's end-wheel
  check was "within 0.08 of density". It now checks m/338 within
  0.002; across 400 seeded keys the gap from density reached 0.089,
  above the old bound. The struct doc said "up to ~0.07".
- MODEL said the demo key (seed 1943) has period 338. It has period
  4,394: its end wheels advance 212 and 182 per 338 letters, and only
  182 is a multiple of 13. CLI, UI and anchors all already printed
  4,394.
- The depth attack's control in the CLI (`enigma ccm attack`) and in
  the UI (`ccm_depth`) was `demo(seed + 1)`, a random key. For the
  default seed that is seed 1944, whose key has period 338, so the
  "control" leaked the same way (IoC 0.074, 20.7% recovered) and
  showed "period-338 key" as the control. Both now take the first
  intended-period key, as the anchor already did. Default output:
  control period 4,394, IoC 0.040, 7.0% (MODEL said 7.2%).
- The module docs, CLI and UI quoted SIGABA's 600-character annealing
  as 5.5%/3.3%. The SIGABA anchor measures 3.3%/5.7% (MODEL and the
  attack-result note already said so).
- `demo_with_period` looped forever for any target other than 338 or
  4,394; it now asserts the target. The seed arithmetic in
  `attack_anneal`, `demo_with_period`, `period_survey` and the
  `ccm_attack`/`ccm_depth` handlers now wraps (a `u64::MAX` seed is
  tested). The depth attack's doc said its stage 1 uses unigram
  log-likelihood; it is frequency-rank matching.

Not changed: a reversed wheel is modelled as inverse wiring with cam
sides swapped and the same stepping direction. That is a stated
convention, as for Typex, not what a physically reversed rotor does.
The wiring is seeded either way. The other machines' annealing op
handlers in `lib.rs` still add `seed + chunk * 7919` unwrapped. That
belongs to the Surfaces review. Version 0.38.14.

## D176 -- Review of the surfaces: protocol, CLI, browser page

Review of the `lib.rs` text protocol (`enigma::call`, 217 op names
including stage names), `main.rs` CLI dispatch, `ui.html` and
`wasm.rs` (v0.38.15). Method: a temporary fuzzer driving every op
through `enigma::call` in its own process (two rounds: every field
of an op set to one bad value at once, which the D159 fuzzer did not
try; then one field at a time over boundary values, Unicode and
empty strings; 5,467 cases), first with overflow checks off as
shipped, then with them on. Every documented `enigma CMD ACTION`
pair was run (135). Every tab of the page was opened and every
visible, enabled button pressed in Chromium (245 buttons, 21 tabs,
0 page or console errors); the escaping change below was then checked
on the rebuilt page.

Checked and correct: with overflow checks off, no op panics on any
case. Every numeric field that sizes work is clamped, so every case
finishes. The slowest were `g_trials`/`k_trials` at defaults (about
14 s) and `validate`. Every op the page calls exists, including names
built at run time (`cipher+"_attack"`). The fields the page sends are
the fields the op reads; the one exception is `cond` on `race_hill`
refine, which the op recomputes. A pasted line break cannot split a
field, and the `#race=` hash is restricted to `[A-Za-z0-9-]` before
use. `wasm.rs` grows both buffers on demand and reserves before every
write.

Found:

- With overflow checks on, 9 cases panicked. The annealing handlers
  for CCM, KL-7, NEMA, SIGABA, Typex, Kryha and Fialka labelled
  restarts `chunk + 1` (or `r + 1`), which overflows at
  `chunk = u64::MAX`; the labels now saturate. `poly_multi` chunk 26
  rebuilds the pool rows from counts the page passes back, and
  `count + 1` overflowed; a count is now clamped to the pool size
  (262,144). In the shipped build, which has overflow checks off,
  these wrapped silently (a label "restart 0"), so no output a user
  could reach with the page's own values changes.
- The seed arithmetic that D175 left for this review now wraps: the
  annealing op handlers (`seed + chunk * 7919`, `seed + 9` for wrong
  keys, in `lib.rs` and `main.rs`) and the restart seeds inside
  `fialka.rs` (`attack_anneal`, `attack_trials_series`),
  `postwar.rs` (NEMA, KL-7) and `sigaba.rs`. Values are identical
  wherever they did not overflow, so no figure changes.
- The CLI ran the demo for any unknown action, so `enigma ccm atack`
  printed the CCM demo without a word. Commands with sub-actions now
  check them against a table (`ACTIONS` in `main.rs`). An unknown
  action prints the valid ones and exits with status 2. The table
  includes the documented aliases (`race bots` and `bomba run` run
  the demo; `zygalski solve` is its own path). A unit test checks
  every `enigma CMD a|b|c` line of the usage text against the table.
  Commands that take free arguments (`enc`, `freq`, `trace`,
  `scenario`, `puzzle`, ...) are not checked.
- The twelve modern-cipher tabs (A5/1, A5/2, E0, ChaCha, Salsa,
  reduced rounds, Poly1305, XSalsa, XChaCha, AES-SIV, GCM-SIV, GCM)
  echo the typed plaintext verbatim and put it into `innerHTML`
  unescaped. Only the user can type into those fields (no URL or
  challenge code feeds them), so this was self-injection, not a
  cross-user hole. Still, a plaintext such as `a<b` or `&amp;`
  displayed wrongly. The page now escapes it (`esc`). Other
  `plain_text` fields come from machines that reduce text to A-Z.
  Core-generated text contains no `<` that parses as a tag (checked
  over every op's default output).

New `tests/protocol.rs`: the seven annealing handlers with
`u64::MAX` seed and chunk, the clamped pool counts, and the
unknown-op answer. The whole suite and `validate --hill` also pass
with `CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS=true`.

Not changed: the CLI's `parse_args` takes a value starting with `--`
as the next flag, so a text argument cannot begin with `--`. Values
are trimmed by `parse_input`, so leading and trailing spaces of a
typed plaintext are dropped. Both are documented behaviour of a
simple key=value protocol. Version 0.38.15.

## D177 -- Lorenz: tied single-wheel tops go through the psi stage

Settles the question D171 left open (v0.38.16). `lorenz_attack` set
chi3-chi5 by the top single-impulse count and, on a tie, took the
lower index. That index depends on the pattern's rotation, so on
seed 1948's fresh Turingery message (chi4 tied at 2,041) recovered
patterns broke the message and true patterns did not (61.5%).

Now every start sharing a wheel's top count (at most 3 per wheel) is
kept. Each combination goes through the de-chi and psi/mu stage, and
the best plaintext score wins. With no tie there is one combination,
in the old order, so nothing else changes. New
`single_chi_settings`, `psi_stage` and `resolve_chi` in `lorenz.rs`.
The browser's chunked attack (`lorenz_chi_rest`) uses `resolve_chi`,
so it reaches the same chi start as the CLI. Its `single=` lines gain
a sixth field listing the tied starts, and the Lorenz tab names a tie
and says the psi stage settled it. Each extra combination costs about
0.26 s at 4,000 characters.

Measured:

- Turingery payoff, seeds 1940-1949, 4,000-char fresh messages: true
  and recovered patterns now both break 6/10 (before: 5/10 and 6/10).
  The D171 test now asserts that seed 1948 breaks (100%) with both.
- Over 100 seeded demos (1900-1999), tied wheels occur 8 times at
  1,000 characters, 4 at 2,000 and 1 at 4,000. The choice changes in 6
  of those 13 cases, all where the 1+2 break-in had already failed
  (plaintext 7-16% either way). In the one case where the true start
  was among the tied ones (seed 1945, 2,000 chars), both rules pick
  it. In two cases the true start was not tied with the top (a count
  miss, which no tie-break can fix).
- D171 expected the change to move Lorenz anchors. It does not: the
  `validate --hill` output is identical line for line, because no
  anchor seed has a tie. CLI `lorenz demo`, `attack` and `turingery`
  at defaults are unchanged too.

Not changed: a tie in the 1+2 (chi1, chi2) top is still settled by
index order. A tie there gives two different break-in settings and
two complete count runs, and no seed measured here has one. Test
`tied_single_wheel_tops_are_all_tried` (seed 1906, 1,000 chars).
Version 0.38.16.
