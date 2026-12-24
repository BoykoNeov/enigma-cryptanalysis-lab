# Model — Enigma + cryptanalysis lab

## Machine

Enigma I / M3 with rotors I–VIII (I–V standard issue; VI–VIII naval, two
notches each), reflectors B and C, ring settings (Ringstellung), plugboard
(Steckerbrett, up to 13 pairs), and naval M4: Greek rotor Beta/Gamma plus
thin reflector B/C. The Greek rotor never steps.

Wirings and notch positions are the published historical values:

| Rotor | Wiring | Notch |
|---|---|---|
| I | EKMFLGDQVZNTOWYHXUSPAIBRCJ | Q |
| II | AJDKSIRUXBLHWTMCQGZNPYFVOE | E |
| III | BDFHJLCPRTXVZNYEIWGAKMUSQO | V |
| IV | ESOVPZJAYQUIRHXLNFTGKDCMWB | J |
| V | VZBRGITYUPSDNHLXAWMJQOFECK | Z |
| VI | JPGVOUMFYQBENHZRDKASXLICTW | Z, M |
| VII | NZJHGRCXMYSWBOUFAIVLPEKQDT | Z, M |
| VIII | FKQHTLXOCBJSPDZRAMEWNIUYGV | Z, M |
| Beta | LEYJVCNIXWPBQMDRTAKZGFUHOS | — |
| Gamma | FSOKANUERHMBTIYCWLQPZXVGJD | — |
| Reflector B | YRUHQSLDPXNGOKMIEBFZCWVJAT | |
| Reflector C | FVPJIAOYEDRZXWGCTKUQSBNMHL | |
| Reflector B-thin | ENKQAUYWJICOPBLMDXZVFTHRGS | |
| Reflector C-thin | RDOBJNTKVEHMLFCWZAXGYIPSUQ | |

Stepping happens before the signal passes. If the middle rotor is at its
notch, middle and left step; if the right rotor is at its notch, the middle
steps; the right rotor always steps. Both conditions are tested on the
pre-step window, and one keypress moves a rotor at most one position (with
both notches engaged the middle rotor still advances once). This produces
the double-stepping anomaly
(ADV → AEW → BFX for I II III; asserted in tests).

Signal path per keypress: key → plugboard → right → middle → left →
(Greek) → reflector → (Greek) → left → middle → right → plugboard → lamp.
The core returns the letter at every stage; the GUI draws that exact path.

Exact validation anchor: I II III, rings AAA, start AAA, reflector B, no
plugboard: AAAAA → BDZGO (published test vector).

## Keyspace

- Rotor orders (3 of I–V, ordered): 60.
- Start positions: 26³ = 17,576.
- Ring settings: 26³ nominally, 26² = 676 effective. The left ring is
  absorbed exactly: shifting it with the left window keeps every
  electrical offset, and no rotor reads the left notch. (v0.38.5 and
  earlier said the right ring; it only shifts when the middle steps, so
  it is mostly, not exactly, absorbed. D167.)
- Plugboard with k pairs: 26! / ((26−2k)! k! 2^k); k=10 gives
  150,738,274,937,250.
- Total (approx.): 60 × 17,576 × 676 × 1.507e14 ≈ 1.07e23.

## Frequency analysis

Letter counts, index of coincidence (IoC), chi-squared against German and
English frequencies, quadgram score. Teaching point, measured on embedded
sample text: German plaintext IoC ≈ 0.077, Enigma ciphertext ≈ 0.038
(flat, 1/26 ≈ 0.0385). Frequency analysis alone cannot break Enigma.

## Quadgram model — provenance

Log₁₀ quadgram probabilities from the corpus embedded in
`src/analysis.rs`. **Honest provenance:** that corpus is period-style German
(plus a little English) composed for this lab in 2026. It is not a
historical corpus and not copied from a published frequency table. It
covers common German quadgrams well enough for hill-climbing; scores on
real 1940s traffic will differ somewhat. Unseen quadgrams get the usual
0.01/total floor. German plaintext scores ≈ −3.4 per quadgram, garbage
≈ −5.7.

## Hill-climbing attack

Scopes (stated in the UI): one order with given rings, or all 60 orders
with given rings (`--all-orders`). Rings unknown was tried and measured
failing: an AAA-ring screen over all 60 orders plus the refine stage's
timing-move walk recovered 5.3% of the seeded demo plaintext (the
notch-timing mismatch over 600 characters defeats the screen ranking),
so that scope is not offered. For unknown order+rings, use the Bombe
full search below with a crib.

1. **Screen** all 17,576 start positions with a plugboard-conditional IoC.
   Derivation: for correct core settings, an unplugged ciphertext letter c
   satisfies E(c) = P(plaintext), so the distribution of E(c) conditioned
   on c is German-shaped for the ~6 unplugged letters and flat for the
   rest. The statistic combines the weighted conditional IoC with the six
   largest per-letter values. In our 600-character trials (known order and
   rings) it ranked the true position 2nd–5th of 17,576.
   Note: the naive "decrypt without plugboard, take plain IoC" scan does
   **not** work through a 10-pair plugboard — we measured the true position
   ranking ~700th of 17,576 on 300 chars. The conditional statistic is the
   fix, and it still needs a few hundred characters.
2. **Refine** the top candidates: hill-climb plugboard partner swaps with
   German unigram log-likelihood fitness first (smooth landscape), then
   quadgram polish (quadgram alone is almost flat from identity). Then
   local moves: (ring+1, position+1) on one rotor preserves electrical
   offsets while shifting notch timing, so nearby ring settings are
   explored; position-only moves too. Re-climb after each accepted move.

Seeded demo: 600 chars, II IV I, rings CFJ, position HMU + 10 plugboard
pairs recovered exactly (100% plaintext) in known-order scope.

Limitations: short ciphertext (<~300 chars), rings far from the given
ones, or non-German plaintext can defeat the screen. The
attack is chunked in the browser (one screen per order, one refine per
candidate) with progress and cancel.

## Bombe-style crib attack

Crib dragging (reject offsets where a letter would encipher to itself —
exact), menu graph construction, loop finding, and a diagonal-board
contradiction test: assume the most connected menu letter's plugboard
partner (26 hypotheses), propagate deductions P(cipher) = Eᵢ(P(plain))
plus the diagonal-board symmetry P(P(x)) = x, reject on contradiction.
Surviving candidates are stops, with deduced plugboard pairs shown.

Three scopes (`enigma bombe`, Bombe tab selector):

1. **Known order + rings** (the historical Bombe run): 17,576 start
   positions. Seeded demo: WETTERVORHERSAGE at offset 0, I II III rings
   BDF → 1 stop, the true position QWE, 8 plugboard pairs deduced.
2. **All 60 orders, rings given** (`--all-orders`): 1,054,560 positions.
   Demo: still exactly 1 stop in total.
3. **Full search** (`--full`): order, rings and start all unknown; only
   the crib (at a stated offset) and reflector B are assumed. This
   closes the lab's oldest caveat (v0.1–v0.9 assumed known order+rings).

### Full-search parameterisation (why it is not 713M tests)

Naive space: 60 orders × 676 effective ring pairs × 17,576 starts =
712,882,560 candidates. The search instead parameterises by
(order, electrical offsets o = window − ring at crib start,
stepping-pattern class). During a short crib the core permutations
depend only on the offsets, and the stepping increments depend only on
the middle/right window positions at crib start (pos = o + ring). The
676 (posM, posR) pairs collapse into a few dozen distinct increment
sequences — 36/48/60/72 classes for crib lengths 12/16/20/24 (any
order from I–V; asserted, members sum to 676). So a 16-letter crib
tests 60 × 48 × 17,576 = 50,618,880 trajectory candidates, each
representing on average 14.1 ring pairs. Per candidate the
diagonal-board propagation evaluates core letters through a
precomputed middle+left+reflector conjugation table (three lookups),
with generation-stamp partner assignments and early contradiction
exit. Native search splits orders across threads (deterministic merge);
the browser chunks by order with progress, measured rate, ETA and
cancel (stops found so far are kept).

**Left ring:** exactly unidentifiable. Shifting the left ring and left
window together leaves every electrical offset unchanged forever
(nothing is driven by the left rotor's notch), so triage reports the
equivalence class with left ring A as representative. Middle/right
rings are recovered exactly, because ring pairs inside one stepping
class differ in notch timing outside the crib and triage decrypts the
whole message.

### Checking-machine triage

Each trajectory stop is expanded over its ring pairs (back-stepping to
message start when the crib offset is nonzero), the plugboard is
completed from the deduced pairs, the whole message is decrypted and
quadgram-scored; the top 24 are plugboard-climbed and ranked. Demo
(full search, WETTERVORHERSAGE): 6 stop positions from 50,618,880
candidates, 311 expanded ring-pair candidates, triage #1 = I II III,
rings ADF (true BDF; left ring is the class representative), pos PWE
(true QWE, same class), exact plugboard, 100% plaintext, score −3.304
vs −3.527 for the nearest ring-timing variants. Wrong-crib control
(KEINEBESONDERENEREIGNISSE at offset 0): 0 stop positions in the full
search. Stop counts vs crib length, full search on the demo message
(`enigma bombe --trials`, measured): 12 chars (0 loops) → 284,328 stop
positions — a stop flood triage cannot rescue at that menu size;
16 chars (0 loops) → 6; 20 chars (2 loops) → 2; 24 chars (4 loops) → 2.
Menu quality, not search scope, is what keeps stops manageable. For
the known-order scope, stop counts vs length are asserted
non-increasing in the anchors.

### Measured runtimes (this VM is CPU-throttled ~10×; state yours)

Full demo search: 41.9 s native threaded on the throttled VM
(1.23M candidates/s aggregate; trials runs measured 0.60–0.69M/s under
varying load); single-threaded 57.0 s (0.91M/s).
WASM rate is measured in-page during the run and shown with an ETA;
the search is chunked per order so progress/cancel stay responsive.
Historical comparison (approximate): a Bombe run over one order at
assumed rings took roughly 15–20 minutes, and ring settings came from
other evidence — covering 60 orders × ring evidence, with menus that
had to be good enough to keep stops manageable, is why Bletchley
needed many Bombes running in parallel.

Remaining simplifications, stated plainly:
- Reflector assumed known (B in the demo; C is a second full search,
  ×2 cost). Crib offset assumed known (dragging lists candidate
  offsets; each is a separate search — cost multiplies by the number
  of surviving offsets).
- Rotor pool I–V (60 orders). The naval I–VIII pool (336 orders, M4
  Greek position on top) is the stated stretch: ×5.6 orders before
  Greek/reflector factors; the M4 short-signal demo still assumes
  known order+rings.
- Menu is built from a single crib at a single offset; no physical
  drum timing.

## Operator mistakes & history

- **Cillies / lazy keys:** simulation with a stated teaching model (35% of
  operators pick from a small lazy pool). It quantifies concentration; it
  is not a measured historical statistic.
- **Double-enciphered indicator:** the characteristic cycle structure is
  computed exactly and is plugboard-independent (asserted in tests).
  The full Polish method built on it is simulated in the Zygalski tab
  (next section).
- **Stereotyped cribs:** WETTERVORHERSAGE, KEINEBESONDERENEREIGNISSE,
  ANX… openings, as scenarios.
- **Historical messages:** only the BDZGO published test vector is claimed
  verified. All other scenarios are labelled reconstructions in period
  style with invented settings, in UI and docs. No historical setting is
  fabricated.

## Zygalski sheets and the Polish method

Three indicator eras are simulated, because the method only makes sense
against the procedure it attacked:

- **Before 15 Sep 1938 (characteristic era):** one daily Grundstellung
  for the net; each operator enciphers his message key twice from it.
  The AD/BE/CF maps (indicator letter 1→4, 2→5, 3→6) are conjugates of
  core products, so their cycle structures — Rejewski's characteristic —
  are plugboard-independent. The lab extracts the observed maps from a
  seeded day's traffic and searches the catalogue: all (rotor order,
  effective Grundstellung = Grundstellung − rings, middle/right
  Grundstellung) whose three cycle structures match. The stepping
  pattern during the indicator depends on the middle/right window
  positions, so the search runs over effective position × stepping
  pattern (patterns deduplicated); this is the exact version of the
  card catalogue. Plugboard then follows by conjugacy
  (plug·A_k = Obs_k·plug, solved by backtracking with propagation),
  and the left ring / left Grundstellung split — not fixed by the
  characteristic — by trying all 26 against the message bodies.
- **15 Sep 1938 – 30 Apr 1940 (sheets era):** each operator chooses his
  own Grundstellung per message and sends it in the clear, followed by
  the doubled message key. The characteristic dies (every message has a
  different Grundstellung), but a *female* (samica: letters 1=4, 2=5 or
  3=6, each type ~1/26 of traffic -- 0.037-0.043 depending on rotor
  order -- so about 1 message in 8 or 9 has one) constrains
  the core position Grundstellung − rings to the positions where a
  female is possible: the fixed-point set of E_{k+4}·E_{k+1} must be
  non-empty. Measured density over all 17,576 positions: 0.378–0.432
  depending on rotor order (~40%, as reported historically). Zygalski
  punched those positions into sheets — 26 per rotor order (one per
  left position), 26×26 grid over middle/right, physically duplicated
  to 51×51 so sheets could be slid, ~1,000 hand-cut holes per sheet.
  Stacking the sheets for a day's females, each shifted by that
  message's Grundstellung, left a single aperture at the true ring
  settings. The lab computes the stack exactly: candidate ring
  settings are tested against every female with exact stepping from
  the clear Grundstellung (the paper catalogue necessarily used a
  fixed convention; hole counts here use stepping from the sheet
  window, rings-AAA convention, and are asserted against brute-force
  female occurrence). About ten females typically suffice; the demo
  reports survivors after 3/6/10/all females.
- **From 1 May 1940 (negative control):** message key enciphered once.
  No females, no characteristic. The lab runs the same machinery on
  pseudo-females (clear letter = enciphered letter) and demonstrates
  that no consistent solution emerges.

Finishing steps, labelled: female fixed-point plugboard constraints
(plug[female letter] must lie in the fixed-point set) are the
historical step; completing the remaining plugboard letters by
quadgram hill-climbing on decrypted bodies is a modern shortcut.
Characteristic-era plugboard by conjugacy is historical in spirit
(Rejewski), implemented as exact backtracking.

Ring settings in the catalogue: sheets recover rings directly because
the Grundstellung is known per message — no ring assumption is needed,
which is precisely why the September 1938 procedure change, intended
to help, created the sheets attack. (With a daily Grundstellung, by
contrast, female constraints alone cannot separate Grundstellung from
rings; that era needs the characteristic.) Reflector B is assumed
known; plugboard is generated with 7 pairs (the count rose from about
five toward ten across 1938–39); rotor pool I–III (6 orders) before
15 Dec 1938, I–V (60 orders) after. Catalogue arithmetic, computed in
the core: 6 orders = 156 sheets, 105,456 positions, 41,887 holes in
26×26 grids (~161k in 51×51 sheets); 60 orders = 1,560 sheets,
1,054,560 positions — the tenfold blow-up that exhausted Polish
resources (historically, only two of the six orders' sheet sets had
been produced in the three months before Dec 1938). Hand-punching
effort is shown at a stated assumed rate of 1 hole/minute, not a
measured historical rate. Lazy-operator contamination (35% cillies,
same teaching model as the history tab) can be toggled: it concentrates
message keys and female letters, thinning plugboard constraints.

Failure modes are first-class: too few messages (females too few,
stack survivors in the thousands; characteristic maps incomplete),
and the post-1940 procedure. The "Polish desk, 1938" challenge reuses
the stack UI with the truth hidden and the solve disabled.

## Bomba kryptologiczna (Polish, 1938)

Six bomby, built by AVA in late 1938, one per rotor order (I-III).
Each held six Enigma rotor sets in three pairs, motor-driven through
all 17,576 positions in about two hours. Input: three females with
the same recurrent letter k, in the usual setup one of each type
(1-4, 2-5, 3-6). Each replica pair reproduces one message's
indicator (relative offsets from the clear Grundstellungen, members
three keypresses apart), k is keyed continuously, and the machine
stops when all three pairs show a simultaneity at once:
E_{typ+1}(k) = E_{typ+4}(k) in every pair, where E_j is the core
permutation at indicator keypress j for the candidate ring settings.

Why it works: a female means k = plug(E1(plug(m))) = plug(E4(plug(m)))
for message-key letter m. If k is unplugged, E1(plug(m)) = k =
E4(plug(m)), and since each E is an involution, E1(k) = plug(m) =
E4(k) — simultaneity at the true rings. If k is plugged, the true
rings give no simultaneity and the run fails; another letter/triple
must be tried. (Asserted in tests for every distinct-type triple of
the demo day, plugged and unplugged alike.) Each simultaneity holds
at ~1/26 of positions (measured 647/17,576 per pair in the demo), so
expected false stops ≈ 17,576/26^3 = 1, plus the truth when k is
unplugged (measured 0.90 per run over 50 wrong-order sweeps of the
demo day's triples) — matching reports that the bomba "usually
stopped a few times (0, 1, 2 or 3)". A stop yields candidate ring settings only;
plugboard finishing is the same female-constraint + climb as the
sheets solve, labelled historical vs modern shortcut as there.

Reconstruction caveat: no bomba survives and the exact stop circuitry
is undocumented (Link, Cryptologia 33, 2009; Copeland's account of
Turing's description; Crypto Museum). The lab implements the stop
condition exactly, with exact stepping from each clear
Grundstellung; the physical machine used a fixed three-step offset
within each pair, so middle-rotor notch crossings during an
indicator are handled exactly here where the hardware approximated.
Repeated-type same-letter triples are also listed (the condition
works for them); the historical setup used one female of each type.

Availability is the honest cost: females of a given type and letter
arrive at rate n/676 per day, so usable triples (same letter, three
types, letter unplugged) have Poisson-approximate expectation
26·(n/676)^3·(26−2·pairs)/26 and P(day has one) ≈ 8% at 140
messages, 66% at 400, 92% at 600 with 7 plug pairs — checked against
seeded simulation in the anchors (60 days × 400 messages: measured
68% of days, mean 2.88 usable triples/day, vs formula 66% / 2.49).
The sheets need any ~10 females (≈140 messages) but a punched
catalogue; the Bomba needs no catalogue and sweeps in ~2 h, but
starves without the specific pattern. December 1938 (rotors IV/V,
60 orders) would have needed 60 bomby; six existed. May 1940 single
encipherment removed females entirely. Seeded demo: 600 messages,
letter L unplugged, 1 stop of 17,576 — the true rings QSO — finished
to 100% plaintext. Sheets solve rate (seeds 1936-1945): 8/10 days at
140 messages, 10/10 at 200; the finisher enumerates 256 constraint-
consistent plugboards and climbs the best four, because a wrong
plugboard garbles the indicators too and leaves the climb no slope.

Bomba ≠ Bombe: the British Bombe (crib tab) tests plugboard
hypotheses against a guessed plaintext and was designed to survive
the May 1940 procedure change; the Bomba depends on the doubled
indicator the change abolished.

## Lorenz SZ40/42 (Tunny) and Colossus

A different machine class: a Vernam stream cipher over 5-bit ITA2
teleprinter code (impulse 1 = most significant bit as written at
Bletchley: E = 10000, space = 00100, T = 00001, LTRS = 11111).
Z = P ⊕ χ ⊕ ψ′, where χ is formed by five chi wheels
(41,31,29,26,23 pins) stepping every character and ψ′ (extended psi,
repeats kept) by five psi wheels (43,47,51,53,59) stepping together
irregularly: μ61 steps every character, μ37 steps only when the μ61 pin
at its current position is active, psi wheels step only when the μ37
pin is active (SZ40). SZ42A adds the limitation: psi does not step when
μ37 is inactive and the χ2 pin one position back is active — any other
combination steps, so psi moves more often. SZ42B XORs the ψ1 pin one
back into the limitation; the optional P5 (Klartextfunktion) limitation
XORs impulse 5 of the plaintext two characters back (autoclave).
Stepping is evaluated after each character on the pins showing for that
character. Periods: chi product 22,041,682; all twelve wheels
1.603×10^19 characters (exact integer computed in core; the twelve
sizes are pairwise coprime, so the product is the period).

Pin patterns are seeded reconstructions: exactly floor(size/2) active
pins per wheel, shuffled. No historical pattern is reproduced; the
historical patterns were reset periodically and recovered by
wheel-breaking (Turingery, next section) — the Colossus attack here
assumes pin patterns known, as Colossus runs did, and the Turingery
stage supplies them. Plaintext is the
lab's German corpus encoded as teleprinter text with doubled spaces and
doubled shift characters around figures, umlauts as AE/OE/UE. That
doubling is the operator habit behind the statistic: measured on the
lab plaintext, ΔP1⊕ΔP2 is a dot 0.58 of the time. Δψ′1⊕Δψ′2 is a dot
whenever psi stands still (~half of characters at half-active μ37) and
about half the time when it moves, ~0.75 overall; combined bias
0.58·0.75 + 0.42·0.25 ≈ 0.54, near Tutte's ~55%.

Attack stages: (1) 1+2 break-in — count dots in
ΔZ1⊕ΔZ2⊕Δχ1⊕Δχ2 over all 41×31 chi1/chi2 start pairs (bitset
counting in core; chunked by chi1 rows in the browser). (2) chi3/4/5 by
single-impulse delta counts ΔZj⊕Δχj (Colossus ran analogous counts;
the exact historical run sequence varied). (3) De-chi: Z⊕χ = P⊕ψ′.
(4) Psi/mu setting: here a modern shortcut — exhaustive search over
61×37 mu start pairs, each psi wheel start scored independently by
plaintext bit log-likelihood via residue contingency tables, top
candidates refined by coordinate ascent on a plaintext bigram score.
Historically this stage used further Colossus wheel-setting runs and
hand finishing; the lab labels its method a shortcut in UI and CLI.
SZ42B/P5 stepping is implemented in the machine but the attack supports
SZ40 and SZ42A stepping (SZ42B's limitation depends on the unknown ψ1
position, P5 on the unknown plaintext). SZ42A needs limitation-aware
counting: the plain 1+2 count peaks nowhere because psi steps too
often, so the count is restricted to deltas where the candidate chi2
pin one position back is a cross — there psi stepping is governed by
mu37 as in SZ40 and Tutte's bias survives at half the sample size, so
SZ42A messages need roughly twice the length for the same reliability.
Measured (v0.38.2, seeds 1940-1949): all five chi starts exact in
6/10 messages at 8,000 characters and 9/10 at 12,000. Before v0.38.2
the docs and test implied 8,000 was enough; that held for the one
seed tested.
Candidates are ranked by excess over their own masked background.

Depth scenario: seeded reconstruction of the August 1941 error class —
same wheel starts, second message an abbreviated retransmission
(vowels dropped in long words, common words shortened). C1⊕C2 = P1⊕P2
exactly; crib-dragging common German words (with doubled-space
framing) against the XOR, scored by a plaintext trigram model,
recovers true fragments. Writing delta-key impulse 1 in rows of the true period 41 splits
columns by the fixed delta-chi1 pattern (~75% vs ~25% dots); the
period scan score peaks there, the structure signal Tutte exploited. No
historical message text or settings are claimed.

Reliability is measured, not asserted: seeded trials of the 1+2
break-in at 1k/2k/4k/8k characters, and a one-time-pad negative control
whose maximum count stays in the noise band. Colossus comparison:
tape loop 5,000 chars/s, one setting per pass with counters in
parallel; the core reports setting-characters counted and the UI/CLI
measure the actual counting rate.

## Turingery / wheel-breaking

Input is a stretch of raw keystream K = chi xor psi: from a depth once
both plaintexts are recovered (K = C xor P), or known plaintext in the
laboratory form the demo uses. Wheel sizes are assumed known (Tutte's
structure deduction); patterns and starts are unknown. Recovered
patterns are in message coordinates (pin[r] = pin showing at keystream
position r for chi/mu61, after r psi steps for psi, after r mu61-active
advances for mu37), so the recovered machine at zero starts regenerates
the keystream — the exactness check. Rotation against the physical
wheel is unknowable from keystream alone and irrelevant, since the
Colossus attack searches starts.

Chi stage (Turingery proper, in essence): delta-K at impulse j equals
delta-chi_j xor delta-psi_j. Delta-psi_j is a dot whenever psi stands
still (about 51% of characters in SZ40 at half-active mu37) and about
half the time when it moves, so delta-K_j agrees with true delta-chi_j
about 75% of the time (measured 0.752 over 100 seeds). Delta-chi_j is periodic with the wheel size, so
a majority vote per residue class recovers the delta pattern (even
parity enforced by flipping the least confident delta pin); a local
search then maximises the number of t where the whole delta-K vector
equals delta-chi — the no-step characters, about 53% of deltas at the
truth — fixing remaining delta pins. Integrating gives pins up to
complement. Complementing chi_j and psi_j jointly leaves the keystream
identical (asserted in anchors, including even chi4), so per-impulse
complement is resolved by the psi active-pin count (all psi sizes odd;
chi4 resolves through psi4), odd chi wheels by their own count.

Mu/psi stage (modern reconstruction, labelled): the step indicator
y_t = [psi changes after t] equals the true step decision except when
psi steps to an identical pin vector (~3% of steps; measured 0.028). If the mu61 pin
at t is inactive, mu37 does not advance and the step decision repeats
(y_t = y_{t+1}); if active, mu37 advances and the decision changes
whenever adjacent mu37 pins differ (2x18x19/(37x36) = 0.51). The
y-transition rate per residue mod 61 therefore separates mu61 pins
(measured 0.525 active vs 0.027 inactive over 100 seeds; threshold
0.20).
Mu37 position is then known up to rotation, and any observed step at a
residue proves that mu37 pin active (a false inactive needs the
identical-vector accident at every visit). Psi steps are then exact and
psi pin votes per residue are unanimous. An alternating refinement
(psi model -> chi pin re-vote -> mu/psi stage), guarded by
regenerated-keystream match, repairs short-keystream errors; it never
accepts a worse regeneration.

Measured accuracy (12 seeded trials per length, SZ40): exact recovery
of all 401 pins in 4/12 days at 500 keystream chars, 11/12 at 1,000,
12/12 at 2,000 and above; chi pins 1638/1800 at 500, 1769/1800 at
1,000. Pin counts score each chi or psi pattern against the truth or
its complement, whichever matches more, so a random pattern already
scores just over half; read partial counts against that floor, not
against zero. So a few thousand characters of keystream — the scale of the
1941 depth — suffice, and the payoff demo attacks a fresh message with
recovered patterns only at the same 1+2 peak as true patterns
(2,104 dots, 52.6%, seed 1940) and 100% plaintext. Whether the
fresh message breaks at all is the Colossus stage's own reliability:
on these 4,000-char fresh messages (seeds 1940-1949, patterns exact
on all ten) true and recovered patterns both break 6/10. The counts
are identical either way. On seed 1948 the chi4 single-wheel count has
a tied top (2,041 twice); since v0.38.16 the attack carries every tied
start through the psi stage and keeps the best plaintext score, so the
choice no longer depends on the pattern's rotation (before, the lower
index won, and true patterns broke only 5/10). On seed 1942 the attack
fails with true and recovered patterns alike. Pattern-change
control: stale patterns against a re-pinned machine peak at 0.521 of
deltas, inside the noise band. The Germans reset pin patterns
periodically (cadence is labelled narrative; no specific historical
schedule is claimed), so recovered patterns expire and wheel-breaking
had to be repeated — historically a continuing Hut 8/Fish-section
workload, not a one-off.

SZ42A limitation: psi fails to step only when mu37 is inactive AND the
chi2 pin one back is active. Deltas where that limitation pin is
inactive force a psi step and carry no chi information; chi2 delta
pins following an inactive pin are invisible to the delta vote. The
pipeline runs with limitation-masked counts (mu61 transitions and the
delta local search restricted to limitation-active deltas) but chi
recovery is only partial at demo lengths — measured 108/150 chi pins
(72%) and 6.6% regenerated-keystream match at 4,000 chars, asserted as
partial in the anchors. Over 12 seeded trials per length, chi pins
1,164/1,800 at 500 chars, 1,342/1,800 at 4,000 and 1,435/1,800 at
16,000; exact days 0/12, 1/12 and 2/12 (3/12 at 8,000), so longer
keystream does not close the gap. That is the limitation doing the job it was
introduced for; historically Turingery was an SZ40-era method and the
limitations were countermeasures against exactly this statistics.
SZ42B (psi1 pin in the limitation) wheel-breaking is not supported and
the CLI/protocol say so. Historical fidelity: the chi delta-vote stage
is Turingery in essence (Turing determined chi patterns from delta
keystream); the mu61 transition statistic, exact mu37/psi derivation,
local search and alternating refinement are modern reconstructions in
the same spirit, not claimed as the historical procedure, which also
used hand methods and later Colossus wheel-breaking runs.


## Geheimschreiber T52 and the Swedish break

Variant scope, stated precisely because relay details vary by variant
and source. **T52a/b is modelled as documented:** ten cam wheels
A,B,C,D,E,F,G,H,J,K of sizes 73,71,69,67,65,64,61,59,53,47 (labelling
A=73..K=47 follows one published convention; sources differ on the
letter assignment), all stepping one position per character. A
plugboard assigns the ten wheel outputs to five XOR signals I..V (one
per ITA2 impulse, impulse 1 = most significant bit as in the Lorenz
section) and five swap-control signals 1,3,5,7,9. Encipherment is
`Y = P xor X`, then conditional impulse swaps in relay order: signal 1
swaps impulses 1<->5, 3 swaps 4<->5, 5 swaps 3<->4, 7 swaps 2<->3,
9 swaps 1<->2. The 32 swap words give 30 distinct permutations (two
collisions, asserted). Decipherment runs the swaps in reverse order
then XORs X — the machine's encipher/decipher switch; unlike Lorenz
the cipher is not self-reciprocal in one direction (asserted in
tests). Sizes are pairwise coprime, so the wheel period is the product
893,622,318,929,520,960 ≈ 8.94e17 steps. Cam patterns were fixed at
manufacture, not resettable; here they are seeded reconstructions
(exactly floor(size/2) active pins, shuffled) and no historical cam
pattern is reproduced. Procedure: five wheels set from a daily key
(QEK), five chosen by the operator per message (QEP) and communicated
to the other end; the QEK/QEP split here is a seeded subset, stated
as a model.

**T52c is a labelled approximation:** each of the ten signals is the
XOR of four wheel outputs (the XOR matrix), regular stepping, same
relay stage. The historical switch arrangement and the "pentagon"
even-parity structure of the subtractor are not modelled.
**T52d/e are omitted:** their irregular stop-and-go stepping (and the
T52e plaintext function) is documented only in simplified or
conflicting forms in the sources available here; modelling it would
mean inventing relay wiring, so the lab says so instead.

Contrast with Lorenz, measured in the core on the same plaintext
(4,000 chars, seeded): impulse one-fractions flatten toward 0.5 under
both machines; mean weight plain 1.69, T52 2.48, Lorenz 2.52. The
structural difference is exact, not statistical: the swap relays only
permute impulses, so `wt(C) = wt(P xor X)` for every character
(100.0% measured). In depth (same starts reused — the QEP-reuse error)
Lorenz cancels bitwise, `C1 xor C2 = P1 xor P2`; T52 does not
(mismatch on 69.4% of characters, seeded demo), but the same
permutation acts on both messages, so `wt(C1 xor C2) = wt(P1 xor P2)`
always and `C1 = C2` exactly where `P1 = P2` (549 positions in the
4,000-char demo, identical counts). Depth leaks through equality and
weight, not XOR.

The Swedish break: after the April 1940 invasion of Norway,
Berlin-Oslo teleprinter traffic was rerouted over cables through
Sweden, which tapped them. Arne Beurling, given intercepted T52a/b
traffic in spring 1940, deduced the machine's structure and was
reading messages within about two weeks, with pencil and paper,
without ever seeing a machine — exploiting QEP reuse (depths) and
stereotyped teleprinter text. He never published his method. The
attack in this lab is therefore a **labelled modern reconstruction**
of the same mathematical opening, not Beurling's procedure: known
plaintext + ciphertext (the laboratory form of a depth with one
message recovered/stereotyped) with the plugboard assignment assumed
known (Beurling deduced the structure itself; assignment recovery is
out of scope). For each character and each of the 32 swap words the
XOR mask is forced, `X = pi_S^-1(C) xor P`; choosing a swap word per
character determines all ten signal bits, and the true choices make
every signal sequence periodic with its wheel size. A quadratic
periodicity score (sum over role/residue classes of
`(2*ones - total)^2`) is maximised by coordinate ascent over per-
character swap-word choices (6 seeded restarts), majority votes per
residue class give candidate cam patterns in message coordinates, and
single-pin flips maximising exact re-encipherment matches refine them.
Measured (seeded): all 629 pins exact from 1,000 known-plaintext
characters in the demo, re-encipherment 1000/1000; reliability over
6 seeded trials per length: exact 0/6 at 300 chars (3720/3774 pins),
3/6 at 500 (3768/3774), 6/6 at 1,000 and 2,000. Payoff: a fresh
message the same day (QEK wheels aligned with the known message, five
QEP starts unknown) is read by coordinate-ascent search of the QEP
offsets against German bigram plaintext score — demo recovers the
exact offsets and 100% plaintext. Negative control: the recovered
patterns against a machine with different cams give 3.4% plaintext
match. Because cams were fixed at manufacture, recovered patterns are
a machine fingerprint rather than a daily key — the opposite expiry
behaviour from Lorenz pin patterns.

## Hagelin C-38 / M-209

Mechanics modelled (M-209 form of Boris Hagelin's C-38): six key
wheels of 26, 25, 23, 21, 19, 17 pins, lettered A-Z, A-Y, A-W, A-U,
A-S, A-Q, all stepping one position per character; period
LCM(26,25,23,21,19,17) = 101,405,850 characters (exact anchor). Pins
are set active/inactive from the daily key list. A drum of 27 lug
bars rotates past the wheels; each bar carries two lugs, each lug
positionable opposite one of the six wheels or neutral (0), also
from the key list. An active pin at the reading position pushes
every bar with a lug opposite its wheel to the left; each displaced
bar shifts the reciprocal alphabet slide by one step. With total
displacement `d` in 0..27 and the reversed slide alphabet,
`C = (25 + d - P) mod 26`; the same settings decipher (involution
for fixed `d`, asserted). Z is the word separator (letter Z in the
lab corpus is conflated with the separator, as operators faced).

Key generation is a **stated lab model, not a historical key list**:
exactly floor(size/2) active pins per wheel, shuffled; each bar's
two lugs in two distinct slots chosen uniformly from {neutral,
wheel 1..6}. Historical key lists imposed extra balance rules, so
displacement statistics are measured on this model. Procedure
modelled (simplified, labelled): daily pin+lug settings, per-message
indicator letters as wheel starts. Historical US M-209 procedure
hid the starts behind an enciphered indicator with check letters;
the starts attack assumes starts unknown, daily key known.

The displacement depends only on the 6-bit mask of which pins at the
reading position are active, so `d` takes at most 64 distinct
values — in the seeded demo 21 distinct values with holes in the
histogram, mean 17.9, sd 6.0, entropy 4.19 bits against 4.70 for a
uniform shift (20,000 chars; exact asymptotic moments from the
displacement table weighted by mask probabilities are asserted
against the measured stream). Keyspace accounting (log10): starts
8.01, pins nominal 39.4 (half-active 34.8), lugs nominal 35.7 but
only the lug-count matrix (21 categories, counts summing to 27,
C(47,20) possibilities, log10 13.0) affects the displacement table;
total nominal 83.1, effective 47.8 (pins half-active + lug
count-matrix). The starts add nothing to the effective figure:
rotating a wheel's pin pattern by k and starting k positions
earlier enciphers identically (asserted), and the half-active
patterns already include every rotation. v0.38.4 and earlier said
55.8, counting the starts on top (D166). Neither figure is the real
security margin: depth or known plaintext collapses it.

Attacks, honestly scoped. **Known-plaintext / depth recovery**
(labelled modern reconstruction): known plaintext reveals the shift
`d = C+P+1 (mod 26)` at every position (two candidate displacements
differing by 26, handled in the cost function). Annealing over the
131 pins (message coordinates) and 27 lug bars against displacement
mismatch, plus coordinate polish, recovers the whole daily key:
demo 131/131 pins and 27/27 lug categories exact from 1,000
known-plaintext characters, cost 0; reliability 4/4 seeded trials
exact at 300, 500, 1,000 and 2,000 chars. A fresh message at new
starts under the same daily key is then read by starts search
(100% plaintext demo); a different daily key gives 5.2% (negative
control). **Ciphertext-only starts recovery** given pins+lugs:
coordinate ascent over the six starts with interpolated-trigram
scoring (trained on the lab corpus with Z separators; German
plaintext scores about -1.9, wrong settings about -3.6), 80 seeded
restarts: exact starts and 100% plaintext at 600-1,000 chars in
seeded demos (only a few restarts in 80 land exact — the rest strand
in local optima, which is why restarts are chunked and counted).
**Ciphertext-only pin detection** by residue statistics (per-residue
likelihood under a generic displacement model, mean shift by pin
state derived from the key-generation model): 89/131 pins (68%) at
4,000 chars — real signal from the lumpy displacement distribution,
far from a break. Full ciphertext-only pin+lug hill-climbing was
prototyped and measured failing (flat landscape, ~6% plaintext at
2,000-4,000 chars); it is not shipped as an attack. Historically the
M-209 was read by German services in some theatres and periods
mainly through depth, procedure errors and captured material, not
single-message ciphertext-only cryptanalysis; the lab demos match
that shape. Depth identity is exact: same indicator gives identical
displacement sequence, so `P2 = P1 + C1 - C2 (mod 26)`; crib-dragging
common German fragments over one message implies fragments of the
other, top hit a true crib in the seeded demo.

## Abwehr Enigma G (G31)

Mechanics modelled: the Zaehlwerksmaschine G31, Bletchley's
"11-15-17 machine" -- **three** cipher rotors I, II, III with 17,
15 and 11 turnover notches respectively, plus a settable, **driven
reflector** (UKW), i.e. four windows; **no plugboard**; cogwheel /
pinion stepping with no double-stepping anomaly; 4-digit counter;
crank to wind back in synchronism. (The brief's "counter-rotating
rotors" is a misconception: the pinions between wheels
counter-rotate, all window letters advance in the same sense --
decision D42.) Two documented wiring sets are selectable: the
standard A28/G31 default wiring and the G312 Abwehr machine's
wiring (Bletchley Park collection), each with its ETW
(QWERTZUIOASDFGHJKPYXCVBNML) and UKW; turnover *window* letters
(I: SUVWZABCEFGIKLOPQ, II: STVYZACDFGHKMNQ, III: UWXAEFHKMNR)
are the published positions, identical across surviving machines
regardless of wiring. Abwehr nets rewired their machines (ordered
as blanks, wired in-house), so unknown wiring was part of the
historical problem; the wrong-wiring negative control quantifies
it. Ring settings exist per rotor; the UKW has a settable
position and no ring.

Entry wheel convention (shared with the K below, corrected in
v0.38.1): an ETW string lists the keys in contact order, so
key Q is wired to contact A, W to B, and so on (Crypto
Museum's stated convention). A key therefore enters at its
index in the string and a contact lights the key it lists.
Up to v0.38.0 the lab applied the string the other way round.
That is still a reciprocal, fixed-point-free machine, so every
self-consistency check passed, but its ciphertext was not the
historical machine's. Since v0.38.1 G31, G312, K and Swiss K
match an independent simulator (Daniel Palloks' Universal
Enigma v2.61) letter for letter on seven settings
(`matches_independent_simulator` in tests/enigma_g.rs and
tests/enigma_k.rs). Measured figures moved slightly: G
wrong-wiring control -5.642/4.0% -> -5.638/6.0%, K
wrong-variant control -5.577/4.0% -> -5.580/4.5%.

Stepping model (stated): before the signal passes, the right
rotor always advances; the middle advances iff the right rotor's
pre-step window letter is a turnover letter of the rotor in the
right slot; the left advances iff the middle advances *and* the
middle's pre-step window is a turnover letter; the UKW advances
iff the left advances *and* the left's pre-step window is a
turnover letter -- motion propagates only through a moving rotor
(cogwheel coupling). Advance frequencies then follow the notch
counts: middle = notches(right)/26, left = middle x
notches(middle)/26, UKW = left x notches(left)/26 (order I,II,III:
100%, 42.31%, 24.41%, 15.96% -- measured over a full cycle equal
to theory to the printed precision, asserted). Only four
moved-patterns occur (R; M+R; L+M+R; UKW+L+M+R). The stepping
cycle from AAAA is the full 26^4 = 456,976 state space for all
six orders (measured). Keyspace: 6 orders x 26^3 rings x 26^4
positions = 48,190,861,056 -- less than the Wehrmacht machine's
plugboard-10 factor alone (150,738,274,937,250); Wehrmacht total
~1.07e23. Irregular stepping and the driven reflector were real
gains; the missing plugboard cost more.

Procedure modelled (Abwehr, as documented): daily rotor order,
ring settings and Grundstellung (four window letters incl. UKW);
operator picks a random 4-letter message key, enciphers it
**twice** at the Grundstellung (8-letter indicator), sets the
rotors to the message key and enciphers the body. The Army had
abandoned double-enciphered indicators at the start of the war;
the Abwehr kept them, and Dilly Knox exploited the repetition
with *rodding* -- ISK read Abwehr Enigma traffic from October
1941 (narrative labelled; rodding itself is not implemented).

Attack shipped (labelled modern equivalent, not rodding):
ciphertext-only **exhaustive search over start positions**
(26^4 = 456,976 per order; 2,741,856 over all six orders),
quadgram-scored on a prefix, assuming wiring set and ring
settings known (daily key) and order/start unknown. Without a
plugboard there is nothing else to hide behind: seeded demo
recovers exact order+start and 100% plaintext at 200 chars
(6.2 s native on the throttled VM; chunked per order in the
browser), exact in seeded trials at 120-200 chars. Wehrmacht
contrast at the same 200 chars (same plaintext family, known
order+rings): position-only exhaustive search without plugboard
recovery 3.0-5.5% plaintext; the lab's hill-climbing plugboard
attack 4.0-10.0% at 200 chars and 100% at 600 on 5 of 6 seeds
(1940-1945; seed 1945 stays at 5.3%). Re-measured in v0.38.6: the
earlier "4 of 6, ~4.5% on others" predates the hill-refinement
fix (D159, D167) -- the plugboard does not make Wehrmacht
Enigma unbreakable, it makes it need several times the traffic
and a smarter attack than enumeration. Wrong
wiring set (G312 ciphertext, standard wiring, seed 1943): best
score -5.638 vs -3.411 true, 6.0% match -- wiring knowledge is load-bearing,
as it was for ISK. Unknown rings are not searched (26^3 more);
that, plus rodding/indicator-depth recovery of wiring and rings,
is the honest remaining gap.

## Purple (97-shiki Obun Inji-ki)

First non-European machine in the lab. Structure modelled as
documented (Freeman, Sullivan & Weierud 2003 and the standard
accounts): a plugboard splits the alphabet into **sixes** (6
letters) and **twenties** (20). Sixes pass through one 25-contact
stepping switch (6x25 substitution per position); twenties
through three stepping switches in series (stages I, II, III,
20x25 each). Plugboard convention: the first six letters of the
plugboard alphabet wire to the sixes switch inputs in order, the
remaining twenty to the twenties inputs in order; the output
plugboard is the input permutation reversed, so **sixes encipher
only to sixes and twenties only to twenties, exactly**. In the
predecessor Red machine the sixes were permanently the vowels
AEIOUY; in Purple the plugboard -- changed every nine days by
the usual account -- moved the sixes set, so it is generally not
vowels. Daily key: plugboard permutation, switch starts
(1-25 each), and motion assignment: one twenties stage fast, one
middle, one slow (6 assignments). Indicator shown in the US
notation S-T1,T2,T3-FM (positions 1-25, F/M = fast/middle stage
numbers); historically a five-digit indicator at the message
head set starts and motion (120 indicators in the usual
account) -- its encipherment is **not modelled**, the resulting
starts/motion are the modelled state.

Stepping logic as modelled (documented carry rule): the sixes
switch advances every character. Exactly one twenties switch
steps per character, after encipherment: the middle stage if the
sixes switch sits at its 25th contact; else the slow stage if
sixes is at the 24th contact and middle at the 25th; else the
fast stage. Advance frequencies over one period of 25^3 =
15,625 characters are exact: fast 14,975 (599/625 = 95.84%),
middle 625 (4%), slow 25 (0.16%); asserted. Decipher: inverse
sixes permutation, twenties stages inverted in reverse order
(III, II, I), same stepping sequence; round-trip exact over
seeded keys (asserted). The machine is not self-reciprocal in
one direction -- plugboard reversal gives closure, not
reciprocity. Keyspace: plugboard 26! (log10 26.6) x starts 25^4
= 390,625 x motion 6, total log10 33.0.

Wiring provenance: **seeded random permutations, a
reconstruction**. No published per-contact wiring table was
available to attribute precisely, so none is claimed; structure,
plugboard convention, stepping and indicator notation are the
documented parts. Plaintext is English diplomatic prose composed
for this lab in 2026 (Purple traffic was romanised Japanese or
English as it stood); the English trigram/unigram scoring is
trained on that corpus, disclosed like the German quadgram
corpus. German quadgrams do not apply here.

Traffic signature, measured: the sixes set carries its plaintext
frequency share into the ciphertext unchanged (closure). Seeded
demo (seed 1940, 4,000 chars): sixes set EHNRYZ at 36.6% of
ciphertext = 36.6% of plaintext; AEIOUY are 39.6% of the same
plaintext for scale. Six letters with a vowel-class combined
frequency enciphering only among themselves is the leak.

Attack shipped (ciphertext-only, three stages):

1. **Sixes identification**: all C(26,6) = 230,230 candidate
   sets scored by a log likelihood ratio. Model A (set is
   closed): count binomial with p = English frequency of the
   set, and within each position residue mod 25 the distribution
   over the set is a permutation (maximised over by sorting) of
   the set's English frequencies, because the sixes switch
   applies one fixed permutation per residue. Model B (not
   closed): distribution flat across residues, fitted from
   totals. Trials (20 seeded keys, seed 1940 schedule): exact
   top-1 in 10/20 at 1,000 chars, 15/20 at 2,000, 18/20 at
   4,000; true set in top 6 in 11/16/20 of 20.
2. **Sixes order + start**: exhaustive 720 orders x 25 starts,
   English unigram score on the decrypted sixes positions
   (counts by residue, so the scan is 25x6 per candidate).
3. **Twenties plugboard**: simulated annealing over the
   twenties plugboard order, English trigram score, sixes
   positions fixed from stage 2. The top six stage-1 candidates
   are screened with one anneal each; the best-scoring
   decryption wins and extra restarts refine it.

Scope, stated plainly: **switch wiring known and indicator
known** (starts + motion given). Wiring-known is the position
SIS reached after Rowlett's analogue machine (Sep 1940, built
without ever seeing a Purple; Grotjan's sixes cycles; first
decrypt 27 Sep 1940, indicator 59173 by the usual account --
narrative labelled, mechanics demonstrated by the attack).
Indicator-known matches SIS practice of deducing starts/motion
from the transmitted indicator. Seeded demo (seed 1940, 2,000
chars): exact sixes set (LLR 247.2 vs runner-up 230.6), exact
order/start, exact full plugboard, 100% plaintext;
wrong-plugboard control 4.2%. Seeded trials (6 keys/length,
screening at 12k iterations, seed 1940): attack exact 0/6 at
250 chars (mean match 9.0%), 1/6 at 500 (52.3%), 2/6 at 1,000
(89.8%), 6/6 at 2,000 (100.0%; stage 1 top-1 on 5/6, screening
rescued the sixth). Re-measured in v0.38.5; the earlier rows
(0/6, 0/6, 3/6, 4/6) predate the seed fix (D161, D166). Identification is the bottleneck: short messages
and sixes sets of rare letters fail stage 1, and screening only
rescues candidates that reach the top six.

Measured limit, not shipped as a claim: joint search with
**unknown indicator** (annealing over plugboard + starts +
motion together) strands at ~40% plaintext -- the sixes letters
read, the twenties do not (asserted <70% in the anchors). The
indicator was load-bearing, which is the historical lesson.
Recovering the historical switch wiring itself from traffic
(the pre-analogue problem) is out of scope.


## Commercial Enigma K / Swiss K

The commercial Enigma K (A27, 1927) and its Swiss variant
complete the lab's Enigma family (I/M3/M4, Abwehr G, K).
Structure: three cipher rotors I, II, III in any order, ring
settings, keyboard-order entry wheel
ETW `QWERTZUIOASDFGHJKPYXCVBNML`, **no plugboard**, and a
**settable reflector (UKW)** -- window position part of the key
(26 settings), with its own ring setting, but not moving during
encipherment in standard stepping. That is the signature
difference from the Wehrmacht fixed UKW-B/C and from the
Abwehr G's driven UKW. Turnover window letters Y (I), E (II),
N (III), one notch per rotor.

Wirings are the published values (Crypto Museum Enigma K /
Swiss-K / wiring tables, measured from surviving machines;
convention: wiring string = output letters for inputs A..Z at
ring A, turnover = window letter at which the left neighbour is
carried on the next keypress):

| component | commercial K | Swiss K (Air Force) | turnover |
|---|---|---|---|
| ETW | QWERTZUIOASDFGHJKPYXCVBNML | same | - |
| I | LPGSZMHAEOQKVXRFYBUTNICJDW | PEZUOHXSCVFMTBGLRINQJWAYDK | Y |
| II | SLVGBTFXJQOHEWIRZYAMKPCNDU | ZOUESYDKFWPCIQXHMVBLGNJRAT | E |
| III | CJGDPSHKTURAWZXFMYNQOBVLIE | EHRVXGAOBQUSIMZFLYNWKTPDJC | N |
| UKW | IMETCGFRAYSQBZXWLHKDVUPOJN | same | settable |

The commercial set is the standard commercial wiring (also
Enigma D; the G31 default set in the Abwehr tab is the same
three rotor wirings). Switzerland rewired all three cipher
rotors on delivery; ETW and UKW were left unchanged. Only the
Swiss Air Force rewiring is publicly known; Army and Foreign
Ministry wirings are unknown and are not invented here. No
published K known-answer test vector is claimed -- validation
is seeded reciprocity / no-self-encipherment (all 26 UKW
offsets, both variants, both stepping modes) and round-trips.

Stepping, standard: Wehrmacht pawl mechanism, double-stepping
included (order I,II,III: AADM -> AADN -> AAEO -> ABFP), rotor
period 26*25*26 = 16,900, UKW fixed. Swiss Army modified
stepping (1941, Army machines only, after France was found to
have read some traffic): right rotor stationary, middle steps
every keypress, left steps when the middle stands at its
turnover letter, UKW steps when the left steps from its
turnover letter. Modelled in that stated form (odometer over
UKW/L/M, period 17,576); sources describe the modification in
these terms, exact pawl geometry is not documented in the
sources used, so it is labelled a modelled interpretation.
Encipher/visualise only; the attack covers standard stepping.

Procedure modelled (labelled): daily order + rings + UKW
ring/window + Grundstellung; three-letter message key
enciphered twice at the Grundstellung (six-letter indicator),
body at the message key, UKW unchanged. Contemporary Enigma
practice; a precisely documented commercial-K indicator
procedure was not available in the sources used. Swiss wartime
traffic was reportedly read by German, French, British and
American cryptanalysts (narrative, hedged); 265 machines in
Swiss service by July 1942 by the usual account, succeeded by
NEMA in 1946.

### Keyspace comparison (core-computed, conventions stated)

| machine | orders | rings | positions | reflector | plugboard | total | log10 |
|---|---|---|---|---|---|---|---|
| Commercial K | 6 | 17,576 | 456,976 | 26 | 1 | 1,252,962,387,456 | 12.10 |
| Swiss K | 6 | 17,576 | 456,976 | 26 | 1 | 1,252,962,387,456 | 12.10 |
| Enigma I | 60 | 676 | 17,576 | 2 | 150,738,274,937,250 | 2.149e23 | 23.33 |
| Enigma M4 | 336 | 676 | 17,576 | 104 | 150,738,274,937,250 | 6.258e25 | 25.80 |
| Abwehr G | 6 | 17,576 | 456,976 | 1 | 1 | 48,190,861,056 | 10.68 |

K nominal = 6 x 26^8 (UKW window in positions, UKW ring as
reflector factor). Enigma I/M4 rings are effective 26^2 (left
ring absorbed exactly); M4 reflector factor = 2 thin x 2 Greek x 26
Greek positions; G UKW window counted in positions (v0.9
accounting, reconciled). Exact equivalences shrink K further:
UKW window/ring pairs collapse 676 -> 26 electrical offsets,
and left window/ring shift together is an exact equivalence
(nothing left of L steps, UKW fixed), giving an effective
trajectory space of 6 x 26^6 = 1,853,494,656 (an upper bound:
the 650 twin pairs per order below give identical trajectories
and are not merged). Even nominally,
the Wehrmacht plugboard-10 factor alone
(150,738,274,937,250) exceeds the whole K keyspace by ~120x.

### Attack

Ciphertext-only exhaustive search over order (6) x UKW offset
(26) x start position (26^3) = 2,741,856 candidates, quadgram
scoring on the first 120 letters. Scope: variant wiring and
ring settings known (captured daily key), standard stepping.
Seeded Swiss K demo (seed 1939, 200 chars): exact order III,I,II,
UKW offset O, start CBN, 100% plaintext, ~3.8 s native on the
throttled VM (~0.72M candidates/s; chunked by order in the UI).
**Reflector cost:** with UKW offset known the same recovery
takes 105,456 candidates -- unknown UKW costs exactly x26, the
settable reflector is nearly free to the attacker. Seeded
trials (variants alternating): exact order+UKW and equivalent
start 4/4 at 100, 200 and 400 chars. **Twin starts:** standard
stepping double-steps the middle rotor, so 1,300 of the 17,576
message keys per order (7.4%) have a twin one keypress takes to
the same windows -- identical ciphertext from the first letter,
indistinguishable to any ciphertext-only search
(`enigma_k::equivalent_start`, as for Typex). Over 400 seeded keys
(200 chars, order+UKW known) the search returned the exact key 376
times and the twin 22 times. Swiss Army stepping is an odometer
and has no twins. Enigma G (no double step), Fialka, the Kryha
family and Purple (steps after the letter) were checked and have
none either. Wrong-variant control (Swiss cipher
attacked as commercial): best score -5.580, 4.5% match -- the
rewiring, not the reflector, was the protection.

Wehrmacht contrast (seed 1943, 200 chars, identical seeded
Wehrmacht setup to the G contrast, so rows reconcile): Swiss K
exhaustive 100% (2,741,856 candidates; 105,456 with UKW known)
vs Wehrmacht position-only 5.0%, hill-climb plugboard 4.0% at
200 chars and 100% at 600 (v0.38.5 and earlier said 5.5% and 4.5%,
measured before D159; D167). Consistent with the v0.9 G numbers
(G 100%, same Wehrmacht rows).

Limit, stated: with rings also unknown the effective space is
the 1,853,494,656 trajectories above -- not exhaustively
searched here (at the measured native rate that is ~43 minutes
of scoring a 120-letter prefix per message on this VM, before
any smarter decomposition; historical readers used cribs,
depth and procedure, not brute force). Swiss Army stepping
attack and Army/Foreign Ministry wiring recovery are out of
scope.

## Red / Coral / Jade (Japanese colour family)

Boyko chose menu item "2" (Red + Coral/Jade) for v0.13.0. The
brief's assumptions needed two corrections from the sources, and
the model follows the sources: **Red is not a stepping-switch
machine**, and **Coral/Jade do not split the alphabet** (no
sixes/twenties variant). Source class: the 1945 OP-20-G
"Tentative List of Enigma and Other Machine Usages" (primary,
contemporary), Alexander's JNA-20 paper, NSA Cryptologic
Quarterly Red/Purple history, standard secondary summaries.
Designations: Red = 91-shiki oubun injiki, Angooki Taipu A
(1931; imperial year 2591), Foreign Ministry diplomatic,
predecessor of Purple (97-shiki, Taipu B). Coral = naval
attaches' machine, traffic JNA-20. Jade = fleet operational
machine, traffic JN-157, in service late 1942-44.

### Red (91-shiki Type A)

Single half-rotor, 60 output contacts (lcm(6,20)): the six
vowels **AEIOUY encipher only among themselves**, the twenty
consonants only among themselves -- the fixed sixes Purple
later made movable, kept for pronounceable (cheaper) telegraph
text. Daily plugboard organised within the two groups (modelled
convention: plugboard order per group, output reverses, as in
Purple). Stepping: a **47-position break wheel**, 11 teeth
removable (4-6 removed in practice); each letter consumes teeth
until an enabled tooth, advancing the rotor once per tooth
consumed, so per break-wheel cycle the rotor advances exactly
47 steps in 47-k letters (k disabled) and the state period is
60*(47-k) letters (47 coprime to 60) -- 2,460-2,580 for
k = 6..4. Modelled/reconstructed, labelled: half-rotor scrambles
and removable-tooth positions are seeded (no historical wiring
or tooth placement reproduced); indicator encipherment not
modelled, starts + pin pattern are the state.

Nominal keyspace log10 **27.79**: plugboard 6! x 20! (21.24) x
pin choices C(11,4)+C(11,5)+C(11,6) = 1,254 x starts 60x47
(setting 6.55). Equivalences not folded in: a half-rotor
moves a plug index along the cycle of its wheel order, so
relabelling a plugboard group by any shift of that cycle
commutes with every rotor position and enciphers identically.
Both groups are therefore recovered only up to a wheel-shift
class (6 sixes orders, 20 twenties orders per class; tested in
`red_shifted_plugboard_enciphers_identically`), and the attack
reports equivalence, not literal equality. Plaintext recovery
is exact regardless. (Up to v0.38 the sixes order was reported
as exact: that held only for the tie-break on the default
seed.) Folding the shift classes in (6 x 20 = 120) gives
about **25.71**. The starts are not absorbed: a plugboard
relabelling commutes with every rotor position, so it cannot
stand in for a different start, and the break wheel has no
twin starts because the extra steps come after the letter.
Pin pattern x break start is 1,254 x 47 = 58,938 nominal, of
which 57,857-58,844 give distinct step sequences on five
wiring seeds (a pattern rotated onto other removable teeth
repeats a trajectory); that changes log10 by under 0.01 (D168).

### Coral (JNA-20) and Jade (JN-157)

One parameterised metric bank engine. **Coral**: three banks of
26-circuit, 25-position stepping switches in series, strictly
metric (odometer) stepping -- fast every character, middle on
fast wrap, slow on middle wrap; advance counts over the
15,625 period exact: 15,625 / 625 / 25 -- only three of six
motion orders used, plugboard sequence the same at both ends
(modelled: output reverses input). **Jade**: five banks of
25 circuits, first three stepping metrically (three of six
orders), 4th/5th hand-set only; circuits used doubly, **50
kana** as upper/lower case per circuit, case preserved exactly;
plugboard on the cipher side only, sequences in effect 10 days.
Modelled/reconstructed, labelled: wirings seeded; which three
motion orders were used is not stated in the sources used, so
the three cyclic orders are modelled; Jade kana are abstract
symbols (25 circuits x 2 cases, displayed a-y/A-Y) and Jade
plaintext is a seeded synthetic Markov symbol stream with
Zipf-ish frequencies -- **not Japanese text and no kana
statistics are claimed**; it demonstrates case closure and the
crib setting search only.

Nominal keyspace log10: Coral **31.28** (plugboard 26! 26.61 +
starts 25^3 x motion 3 = 4.67), Jade **32.66** (plugboard 25!
25.19 + starts 25^5 incl. hand-set banks x motion 3 = 7.47),
against Purple 32.98 and Red 27.79 (family table in core/UI).
The ordering is not the security ordering: Coral's smaller
total has no split to leak.

### Attacks and measured progression

Scopes, stated: wiring known throughout (analogue position).
Red/Coral: indicator/setting known, plugboard unknown,
ciphertext-only. Jade: plugboard sequence known + six-symbol
crib, setting exhaustive (historical Rattler scope).

- **Red**: Purple pipeline with stage 1 deleted (set known a
  priori): sixes order exhaustive (720, unigram), twenties
  plugboard annealed (English trigram). Demo seed 1931 exact
  plaintext at 500 chars, one 12,000-iteration anneal.
- **Controlled comparison** (seed-1931 schedule, 6 keys/length,
  one 12,000-iteration anneal; normal Purple additionally
  screens six stage-1 candidates): exact recovery Red **6/6 at
  500/1,000/2,000** chars; Purple machine with sixes fixed to
  AEIOUY and known **2/6, 4/6, 4/6** (means 62.4 / 80.9 /
  81.2%); normal Purple (sixes moved) **1/6, 4/6, 4/6** (means
  44.4 / 82.7 / 88.0%). The middle row is meant to isolate
  what moving the sixes set bought, without the confound that
  Red's half-rotor is also a far weaker cipher element than
  Purple's three twenties switches (which is why Red itself
  falls at 500). At one anneal per trial it does not resolve
  a difference beyond 500 chars: the fixed-sixes misses at
  2,000 (seeds 3931, 35607) are single-anneal stalls at ~43%
  with every sixes letter right, and a second or third restart,
  or one 60,000-iteration anneal, recovers both exactly. Normal
  Purple's six screened candidates are extra anneals, so the
  rows are not compute-matched. (Up to v0.38.6 this read 2/6,
  4/6, 6/6 vs 0/6, 2/6, 4/6, "roughly a doubling of the text
  needed"; those figures predate the D161 seed fix, D168.)
  Mean-match can favour normal Purple at short lengths
  (screened candidates still read the sixes letters); exact
  counts are the headline.
- **Negative control**: Red pipeline (AEIOUY assumed) on Purple
  ciphertext, 2,000 chars: **3.5%** plaintext -- the wrong
  sixes assumption strands it.
- **Coral**: whole 26-letter plugboard annealed at once, no
  foothold. Demo seed 1943: exact plugboard + 100% plaintext
  at 2,000 chars with a single 12,000-iteration anneal; at
  1,000 chars it needs a much larger budget (6 restarts x
  40,000 measured exact; a single 12,000-iteration anneal gets
  4.5%) and at 500 a single anneal strands (5.4%) -- the sharp threshold OP-20-G's "stronger than
  Purple" predicts. Setting search with sequence known:
  exhaustive starts x motion = 46,875, exact on a 200-char
  prefix (historical counterpart: the I.C. machinery).
  Historical Coral usage weakness (small setting list, long
  sequence life, Alexander's crash/Yoxallismus method) is
  narrative, not implemented.
- **Jade**: crib setting search over motion 3 x stepping
  starts 25^3 x hand-set 25^2 = **29,296,875** candidates,
  early-exit: **1 stop, exact setting** (demo seed 1942,
  six-symbol crib). Plugboard-sequence recovery for Jade is
  out of scope (no kana language model is claimed).

## Typex / SIGABA (the Allied machines)

Boyko chose Typex / Sigaba for v0.14.0. Neither machine was
broken in service as far as the historical record shows
(labelled narrative); the lab measures attack resistance under
stated scopes/budgets and never claims unbreakability. One new
tab with a variant selector; CLI `enigma typex|sigaba
demo|encipher|attack|stats`. English plaintext/scorer reused
from Purple (lab-composed corpus, disclosed there).

### Typex (src/typex.rs)

Mk 22 class modelled (RAF Mk III / Army Mk 22 the common
wartime forms). Five rotors between entry disc and reflector:
**leftmost three step** pawl-fashion (double-stepping
included), **rightmost two stationary** during encipherment --
settable scrambling at the entry side, the plugboard's role
done by rotors, not an involution. Wiring in a removable slug,
fittable reversed (modelled as inverse wiring); five slugs
chosen from ten. Casings with **5, 7 or 9 turnover notches**,
same count throughout a machine; ring settings modelled. No
plugboard in the base machine; the Mk 22 reflector-rewiring
plugboard and Mk 22/23 single-ended entry plugboard are not
modelled (stated scope).

**Provenance**: official Typex rotor wiring was still
classified as of Jan 2020 (Virtual Typex), so slug wirings,
reflector and notch positions are **seeded reconstructions,
labelled**; structure/notch counts/slug practice documented
(Crypto Museum). Bletchley Typex machines were modified with
Enigma inner wirings to decipher Enigma traffic; the core's
`enigma_compat` configuration (Enigma I/II/III slugs in the
stepping slots, straight-through stationary slugs, reflector
B, single Enigma turnovers) reproduces **AAAAA -> BDZGO** and
the ADV -> AEW -> BFX double-step in the stepping windows --
an anchor for the stepping/signal machinery, not a claim
about a specific historical machine.

**Stepping statistics** (seed 1943, nested notch sets, exact
cycle enumeration): advance frequencies left/middle/right =
0.045/0.235/1.000 at 5 notches (period 5,746),
0.090/0.333/1.000 at 7 (2,028), 0.173/0.500/1.000 at 9
(period **1,352**; the 5- and 7-notch periods were 8,788 and
3,718 before the double-step fix, D159, D167 -- multiple notches can collapse the cycle
far below 26^3; period depends on the seeded notch sets).
Measured 100,000-press frequencies match the cycle within
0.01. Enigma single-notch for scale: middle ~0.10, left
0.038.

**Keyspace** (conventions per row in core): nominal
P(10,5) x 2^5 x 26^5 positions x 26^5 rings, log10 **20.14**
(notch casing equipment x3 not counted); effective
trajectories after stationary/left offset collapse log10
**15.89** (an upper bound: start twins are not merged; with the
seed-1943 notch sets only 15,392 / 14,612 / 14,924 of the 17,576
stepping states are reachable after one keypress at 5/7/9
notches, 0.06-0.08 lower in log10); daily positions only **11,881,376** (log10 7.07);
Enigma I log10 23.33 (reconciles with the family table);
plugboard-10 factor alone log10 14.18. Honest surprise
stated in UI: Typex nominal keyspace is *smaller* than
Enigma I's.

**Attack** (wiring/order/orientation/rings/notches known,
five positions unknown): component exhaustive searches exact
at 200 chars -- stationary pair unknown 676 candidates,
stepping start unknown 17,576 -- exact up to start
equivalence: stepping happens before each letter, so a
start that reaches the true positions after one keypress
enciphers identically, and the search may return it
(typex::equivalent_start; seen on the v0.38.2 seed).
Annealing all five positions
(6 restarts x 12,000 iters, ~70k evals) at 600 chars:
**5.2% plaintext**, exact 0/4 trials at 200/600/2,000 (mean
~4-5%). The stationary pair conjugates the core permutation,
so a partly-correct position earns no partial plaintext --
no slope to climb, unlike the Enigma plugboard (hill-climb
demo 100% at 600 chars, known order+rings; contrast card).
The 26^5 space remains brute-forceable with prefix scoring
in principle; that is stated, not hidden.

### SIGABA / ECM Mark II (src/sigaba.rs)

Fifteen rotors, three banks of five. Cipher bank: 26-contact,
**no reflector, no plugboard**; encipher left-to-right,
decipher right-to-left (stated convention), stepping
identical in both modes; self-encipherment possible,
measured rate **0.0376** vs 1/26 = 0.0385. Control bank:
end rotors stationary, centre fast (every letter), right
neighbour medium (carry when fast steps from O), left
neighbour slow (carry when medium steps from O); forward
orientation moves in reverse alphabet order, reversed
orientation forward. Four live inputs **F G H I**; outputs
bunched 1:B 2:C 3:DE 4:FGH 5:IJK 6:LMNO 7:PQRST 8:UVWXYZ
9:A into nine of ten index inputs (0 dead). Index bank: five
10-contact rotors, stationary in a message, set daily;
outputs paired to magnets by fixed wiring
INDEX_MAG = [1,5,5,4,4,3,3,2,2,1]. Cipher/control rotors
interchangeable from a set of ten, reversible (inverse wiring
+ reversed stepping direction modelled).

**Provenance**: bunching, magnet pairing, stepping rule and
indicator procedure documented (Pekelney emulation from the
USS Pampanito machine; CSP 1100(C) as reported in secondary
sources). The core reproduces the manual's stepping-check
endpoints: control bank from OOOOO (all forward) reads
**ONNNO at step 1, OZYTO at step 10,000**, period 17,576.
Index-rotor wiring is the published table (interval method).
No 26-contact wiring specimen is preserved in the sources
used: cipher/control wirings are **seeded reconstructions,
labelled**; magnet numbering left-to-right is the model's
stated convention. Procedure modelled (labelled form): daily
assignment/orientation + index setting; five-letter indicator
in the clear; control rotors advanced individually from
OOOOO during setup while cipher rotors step electrically, so
the cipher start is enciphered by the setup (demo seed 1942:
indicator ACWXP -> cipher start CITBL).

**Stepping statistics**: exact enumeration over all
C(26,4) = 14,950 control-output sets (random-output model)
through bunching + this index setting + magnet pairing:
P(1/2/3/4 stepping) = **0.023/0.310/0.539/0.128**, mean
**2.773**/letter, per-slot advance 0.600/0.154/0.511/0.600/
0.909. Seeded 175,760-letter run: 0.022/0.315/0.539/0.125,
per-slot within 0.01 of exact. Steps per control period
10485/2738/8864/10658/15920; full state period for the demo
key **456,976** (= 17,576 x 26). 1-4 stepping always, by
construction (four live signals, none discarded).

**Keyspace**: nominal all elements log10 **30.80**
(10! assignment x 2^10 orientation x index order 5! x index
positions 10^5 x cipher starts 26^5 x control starts 26^5);
daily key log10 16.65; message indicator 11,881,376;
stepping-mask sequences for a 16-char crib 30^16, log10
23.63.

**Attack** (wiring/order/orientation/index known, indicator
known): crib search over 26^5 cipher starts with stepping
sequence known, early-exit: demo stops **2 at 5-char crib,
1 (truth) at 6/8/10**, 11,881,376 candidates, chunked by
first position in the browser (chunked = full, tested).
Same 10-char crib with stepping sequence wrong (control
start off by one): **0 stops** -- the menu argument in
numbers. Ciphertext-only annealing at 600 chars: cipher
starts only (control known) **3.3%**, cipher+control starts
**5.7%** (anchor budgets), measured
limits. Known-plaintext depth/wiring-recovery attacks out of
scope, stated.

## Fialka M-125 (the Soviet machine)

Boyko chose Fialka for v0.15.0, the published-series
wiring transcription for v0.18.0, and the Soviet 68 /
Hungarian 5K published wiring for v0.37.0. M-125-3 class
modelled with PROTON-2 adjustable rotors, fixed-rotor
mode for the pre-1978 machine; one tab with a rotor-series
selector (Soviet 68, Polish 3K default, Hungarian 5K,
Czechoslovak 6K -- all published; lab series seeded),
CLI `enigma fialka
demo|encipher|attack|stats|steptable [--series 68|3k|5k|6k|lab]`. Russian plaintext/scorer: a
lab-composed period-style corpus restricted to the 30-letter
ring alphabet, disclosed, trigram-scored like Purple's
English.

**Brief corrections** (decisions D66+): the punched card does
not key the rotor cores. It is a 30x30 commutator (Kc 30x30)
between keyboard and entry disc, one hole per row/column --
a full permutation of the 30 lines, changed daily, replacing
Enigma's pairwise plugboard swaps with 30! possibilities.
Core assignment/orientation/flip, ring and pin-ring settings
come from the daily key table. And the reflector is not a
plain involution: 13 pairs, one isolated contact (number 13)
whose signal overrides the output with the input letter, and
three contacts in a magic-circuit 3-cycle -- so a letter can
encipher to itself (~1/30) and coding/decoding are different
switch positions, the 3-cycle reversing for decoding.

**Structure**: ten rotors, 30 contacts, index ring
А Б В Г Д Е Ж З И К Л М Н О П Р С Т У Ф Х Ц Ч Ш Щ Ы Ь Ю Я Й
(no Ё/Ъ/Э, Й last), rotors identified А..К in daily-key
order, signal entering at slot 10 (right) and reaching the
reflector after slot 1. Adjustable (PROTON-2, 1978) cores
are removable into any rotor, rotatable to 30 orientations,
flippable, with shiftable letter ring and rotatable
blocking-pin ring; fixed rotors (1956-1978) have none of
that. For the published series the documented conventions
are modelled exactly: encipher first, step after printing;
electrical displacement window + ring - core setting;
flipped core = mirrored inverse -W^-1(-x); fixed keyboard
and entry-disc wiring explicit; blocking pin sensed
pre-step at the drive cog (pin position 18 even chain / 21
odd chain at window A, ring A). The lab series keeps its
original conventions (step-then-encipher, plain-inverse
flip, fixed wiring folded into the card), unchanged so its
numbers stay reproducible. NumLock/numbers mode, printer,
tape punch and indicator procedure are not modelled.

**Provenance** (v0.18.0, extended v0.37.0; sources
accessed 2026-12-21 and 2026-12-22).
Structure, alphabet, stepping rule and keying practice
documented (Crypto Museum / Reuvers & Simons Reference
Manual; Antal & Zajac, *Cryptologia* 39(2), 2015). Rotor
wiring was country-specific by series. Per-series outcome:

| Series | Wiring + pins | Source | Verification |
|---|---|---|---|
| 3K Poland | **published, in lab** | Hamer & Perera 2003 measurements (Enigma Museum) | flipped cores reproduce Guerrero Romero & Perera 2005 reversed-maze table 300/300; pins reproduce Crypto Museum 20-step table exactly; pin counts 13/17/7/23/7/13/23/7/17/13 |
| 6K Czechoslovakia | **published, in lab** | Reuvers measurements (Crypto Museum / Reference Manual); pins Perera/Hamer/Reuvers | reversed-maze 300/300; 20-step table exact; counts 19/11/7/19/7/17/17/11/7/23 |
| 68 USSR | **published, in lab** (v0.37.0) | Crypto Museum XML for simulator authors (fialka_xml.zip v0.10, 25 Dec 2017; Wheels/68.xml, Reuvers & Simons, dated 2017-07-05) | XML interpretation validated by exact agreement of XML 3K/6K wiring+pins (and keyboard/entry/reflector) with lab published data; pins reproduce Crypto Museum 20-step table (rus.htm) exactly, step-20 БЛДЫЕЙМАХА; pin counts 17/23/11/19/7/17/13/7/11/11, all in documented set; no reversed-maze table published, flipped-core cross-check not claimed |
| 5K Hungary | **published, in lab** (v0.37.0) | Crypto Museum XML as above (Wheels/5K.xml, Reuvers & Simons, dated 2014-07-05) | same XML validation; pins reproduce 20-step table (hu.htm) exactly, step-20 ВЛГСЕФИЧХЮ; pin counts 11/7/7/7/11/11/13/19/17/19; no reversed-maze cross-check claimed |
| 4K DDR | no surviving rotors known | Crypto Museum | -- |
| 7K | unknown | Crypto Museum | -- |

Fixed wiring for the published series is likewise published
and shared by all four series: keyboard -> card-reader
mapping (Crypto Museum wiring page; Hafting simulator
configuration agrees), entry disc (Reference Manual),
reflector 13 pairs + isolated contact 13 + magic cycle
16 -> 18 -> 24 -> 16 coding (identical on all known
machines). Transcription routes, stated plainly: the
3K/6K normal wiring/pin tables were taken from a secondary
machine-readable transcription (keltia/old-crypto-rs,
MIT-licensed, citing the sources above) and verified
against two independent published checks -- 600/600
reversed-maze contacts and both 20-step tables exact --
before being claimed as published. The 68/5K tables were
transcribed from Crypto Museum's own XML for simulator
authors (wheel id 1..10 = rotor A..K, w id = input
contact, s = output contact, p="true" = blocking pin);
that interpretation was accepted only after the XML's
3K/6K wiring and pins matched the lab's existing
published tables exactly (300/300 contacts and every pin,
both series) and its machine file's keyboard/entry/
reflector matched the lab's fixed wiring exactly, and the
68/5K pins then reproduced both published 20-step tables
row for row. The anchors re-run all of these checks that
can be re-run from lab data (permutations, pin counts,
20-step tables); the XML-vs-lab 3K/6K agreement was the
one-time acquisition check, recorded here and in
DECISIONS D153. The punched card is a daily-key item,
seeded in every series. No historical message is claimed.

**Stepping**: advance blocking pins, two chains, neighbours
in opposite directions. Even slots (2,4,6,8,10) step
backward, slot 2 every keypress, then 4 unless a pin on
slot 2's rotor blocks, then 6, 8, 10; odd chain slot 9
forward every keypress, then 7, 5, 3, 1 unless blocked
(Antal & Zajac's RotorClocking). Under the published pins
the model reproduces Crypto Museum's 20-step tables for
all four published machines **exactly** (anchors +
`fialka steptable --series ...`; step-20 windows 68
БЛДЫЕЙМАХА, 3K БЛБЦБЮЗЙХЙ, 5K ВЛГСЕФИЧХЮ, 6K
ВЛГСЕЫРЮХЮ). Measured
advance frequencies (seed 1956 daily key, 300,000 presses)
match naive chain-product theory to four decimals at every
slot in every series. Mean rotors stepping per letter:
**68 3.54, 3K 3.49, 5K 4.42, 6K 3.58**, lab series 3.70
(slots 1..10 lab:
0.059/1.000/0.254/0.233/0.401/0.086/0.633/0.020/1.000/0.011)
-- the mean is set by the pin counts of the rotors the
seed-1956 daily key puts at the chain heads: 5K's are
sparse (its slot-10 rotor still advances 0.122 of
presses), so its chains run furthest, past even the
seeded lab draw. No stepping state repeats in the first
2,000,000 steps for the demo key in any series (period
above that; state space 30^10). Self-encipherment over
6,000 chars: 68 0.0360, 3K 0.0382, 5K 0.0377, 6K 0.0318,
lab 0.0338 (theory 1/30 = 0.0333).

**Keyspace** (log10, conventions per row in core): card
alone 30! = **32.42** -- more than SIGABA's whole nominal
30.80, and Enigma's plugboard-10 factor is 14.18. Fixed-
rotor daily key (order 10! x starts 30^10 x card) **53.75**;
PROTON-2 nominal **107.64**; effective **78.10** after the
per-slot collapse: window, ring, core offset and pin ring
act only through two quantities per slot, the electrical
offset and the pin phase (30^2 per slot, 30^20 in all).
Shifting every window and compensating with core offset
and pin ring (or ring and pin ring, lab series) enciphers
identically, 40/40 seeded keys in each series tested. v0.38.3 and
earlier said 92.87, counting the window as a third
quantity (D163). Further equivalences may exist. Attack scope with everything but
the ten start positions known: 30^10, log10 **14.77** --
stealing the card removes 32.42 and still leaves that.

**Attack** (wiring known; re-run under published wiring
v0.18.0 and v0.37.0, seed 1956, 600 chars): component
exhaustive over two start positions (900 candidates)
exact in every series; crib search over the four
chain-head start positions (slots 2/4/9/7, 30^4 =
810,000, rest known) stops collapse to the unique truth
already at a 6-char crib in every published series and
the lab series alike (at 4 chars: 68 3 stops, 5K already
unique, 3K/6K/lab 2 stops), wrong-card control 0 stops.
Ciphertext-only annealing over all ten start positions at
600 chars: **68 3.8%** plaintext card-known / **3.7%**
card-unknown; **3K 3.2% / 4.2%**; **5K 4.5% / 4.5%**;
**6K 4.5% / 5.3%**; lab 2.5% / 3.7% (3.0% at 2,000 chars)
-- ten rotors
deep, no partial setting pays out, the Typex lesson at
greater depth. Trials vs length via `fialka attack
--trials N` / the tab. Measured limits under stated
budgets; never "unbreakable". Known-plaintext depth attacks
on the wiring itself are out of scope, stated.

## CCM Combined Cipher Machine (v0.16.0)

Boyko chose CCM for v0.16.0. The interop compromise: neither
parent machine was shared (the US would not divulge SIGABA;
Typex could not be manufactured in numbers), so both hosts
received an adaptor basket with the same five rotors (Seiler,
US Navy; naval service November 1943, all five US/UK services
April 1944). SIGABA host: CCM Mark I (CSP-1600/ASAM 5 drop-in
basket, reversible to SIGABA) and Mark II (CSP-1700, fixed).
Typex host: CCM Mark III (Typex Mk 23 / BID/08/3, external
basket actuated by the main shaft, native wheels bypassed).
Once converted the hosts are electrically the same machine;
the core asserts cross-host traffic byte-identical in both
directions (anchor), which is the interop demo.

**Machine as modelled** (GCCS Tentative List, 30 March 1945;
OP-20-G period study, 17 April 1944; GCCS/SSA correspondence,
March 1945; Crypto Museum; Triantafyllopoulos 2025):
encipherment one-way through five wheels, normal alphabet in
and out, no reflector -- non-reciprocal, encipher/decipher
switch positions. Five wheels chosen from ten, straight or
reversed: 20x18x16x14x12 = **967,680 wheel orders**
(documented count). Stepping: each side of each wheel carries
an **even number of notches, 8 to 16**; wheel 3 (centre)
steps every letter; wheel 4 moves under the right notches of
3, wheel 5 under the right notches of 4, wheel 2 under the
left notches of 3, wheel 1 under the left notches of 2; a
wheel steps iff a notch of its governing wheel is in the
active position. SIGABA's control/index banks are gone:
stepping is a deterministic function of the cipher-wheel
positions themselves. HERMES (1952) crossed the end drives
(2 governs 5, 4 governs 1), issued 20 rotors (59,535,360
orders) with rotatable cams; modelled as a stepping variant.
Conventions stated: stepping applied before the signal passes
(mask from pre-step positions, simultaneous move); encipher
signal slot 1 -> 5, decipher 5 -> 1 inverse; reversed wheel
= inverse wiring with cam sides swapped. Indicator procedure
simplified and labelled (message alignment enciphered at the
daily alignment); the historical 1944 procedure used two
5-letter indicators (net indicator + enciphered message
wheel order/alignment at the key-list initial alignment,
alignments (A)/(B) by classification) -- described here, not
claimed reproduced. Wiring and cam patterns: no specimen in
the sources used, **seeded reconstructions, labelled**;
structure, notch parity/range, stepping rule, order count
and period values documented.

**Period -- the structural flaw.** Intended minimum 4,394
letters; certain combinations ("lobsters", all wheels
turning together) collapse to **338**, discovered in service
(message length capped at 200 groups, 70 on some circuits
after Alexander's warning; combinations banned; still being
detected March 1945). In this model the period is
**exactly 338 or 4,394 for every key**, and this is proved,
not only measured (D175). The centre wheel has period 26.
Wheels 2 and 4 advance k per centre revolution, with k
even and 8 to 16, so gcd(k, 26) = 2 and the centre group
(wheels 3, 2, 4) has period 26 x 13 = 338 from any start.
An end wheel governs nothing, so it can only multiply that.
Over 338 letters it advances m = 13n + (n_e - n_o)(C_e - 13)
times. Here n = n_e + n_o is the number of notches on the
governing cam (n_e at even positions), and C_e is the number
of letters per centre revolution during which the governor
sits at an even position. m is always even, so each end
wheel multiplies the period by 1 (13 divides m) or 13. That
gives 2 x 13^2 = 338 or 2 x 13^3 = 4,394, the two
documented values. 13 divides m exactly when n_e = n_o or
C_e = 13. That is also exactly when the end wheel steps at
its cam density. So a key has period 338 exactly when both
end wheels step at their cam density.
`ccm::period_from_cams` computes the period this way; the
survey anchor checks it against the state-repeat period
(200/200, both steppings). Seeded survey (200 keys, seed
1943 schedule): 338 on 46/200 standard and 46/200 HERMES.
These are the same keys: crossing only swaps which end
wheel each of the two end drives moves, so in this model
it changes no key's period, whatever the cams (checked key
by key, 200/200). The historical fix was rotatable cams,
20 rotors and procedure together. Stepping advance by wheel
(demo seed 1943, 200,000 letters) 0.627/0.385/1.000/0.462/
0.538, mean **3.01 wheels/letter** (SIGABA maze 2.77, but
chosen by ten extra rotors), all-five lobster rate 0.062.
Wheels 2 and 4 step at their cam density exactly. An end
wheel steps at m/338, which differs from its cam density by
(n_e - n_o)(C_e - 13)/338; the gap reached 0.089 over 400
seeded keys. The demo key (seed 1943): end wheels 212/338
and 182/338 against cam densities 0.615/0.538. Wheel 5 is
exact (182 = 14 x 13) and wheel 1 is not, so the period is
**4,394**. Earlier text said 338, which was wrong.

**Keyspace** (log10, conventions per row in core, consistent
with v0.14 parent tables): wheel orders **5.99**, starts
26^5 **7.07**, nominal **13.06** -- against Typex nominal
20.14 and SIGABA nominal 30.80 (daily 16.65). HERMES wheel
orders 59,535,360 (7.77). Interop was bought with keyspace
and with the stepping secret: that is the measured bill.

**Attack** (wiring/wheel order known): crib search over all
26^5 starts needs **no stepping sequence handed to it**
(stepping follows from the candidate positions) -- demo seed
unique stop already at a 5-char crib, wrong wheel order
0 stops; compare SIGABA, where the same search needed
stepping known and found nothing with it wrong by one.
Ciphertext-only annealing over the five starts at 600 chars:
**2.8% plaintext** (6 restarts x 12,000, 69,923 evals) --
CCM does not fall to annealing where SIGABA didn't (3.3/5.7%
there). Short-period depth: a 338-period key (found after
1 candidate key on the demo wiring) repeats alphabets every
338 letters; at 13,520 chars the 338 columns are
monoalphabetic (mean IoC **0.074** vs intended-period
control **0.040**), and frequency + bigram refinement using
no key knowledge beyond the period recovers **23.8%**
plaintext (control 7.0%). More depth or a better method
recovers more; the leak is the point, and it is why lengths
were capped. Wheel-order-unknown joint search (967,680
orders) out of scope, stated; GCCS in 1945 likewise knew no
operational attack for unknown wheel orders (labelled
narrative). Never "unbreakable": measured resistance and
measured leaks under stated scopes.

## Nema / KL-7 (post-war machines, v0.17.0)

Boyko chose Nema / KL-7 from the menu. Brief corrected from
sources (D74): Nema is not 5 cipher + 5 drive wheels.

### Nema (Swiss NEue MAschine, in service 1947)

Ten wheels: **four contact wheels** (A-F, four fitted),
one **moving reflector** (UKW), **five drive wheels**, no
plugboard, no flipping. Positions 1..10 from the right:
1 red drive (notch rings 22 left / 1 right, war machine),
2/4/6/8 contact, 3/5/7/9 drive, 10 UKW. Drive wheels
1/5/9 step every letter; contact 2/6 and UKW step iff the
notch ring of the drive wheel to their right is active at
the lever (offset 10 from indicating position); the red
right ring (5 active notches, probing lever offset 9)
gates the slow group (drive 3/7, contact 4/8) via blocking
arms at C2/C4. All wheels step backwards. Wiring (ETW,
A-F, UKW) and notch ring patterns are **published**
(Crypto Museum tables; Sullivan & Weierud, Cryptologia
23(4) 1999) and used as published, with the documented
12-position window-to-contact offset. The model reproduces
Sullivan & Weierud's published 26-step sequence (Fig. 7,
12A-13B-14C-15D-22/1 from AAAAAAAAAA) **exactly** -- the
strongest anchor in this section. Training variant (contact
A-D, rings 16/19/20/21, red 23/2) included; Foreign Office
machine unknown, not modelled.

Measured (seed 1947): period **17,576** on all 60 surveyed
war keys (fast group 676 x slow 26, as analysed by Sullivan
& Weierud); advance frequencies by position 1..10
1.000/0.577/0.192/0.141/1.000/0.808/0.192/0.111/1.000/0.423,
mean wired wheels stepping **2.06/letter**, P(no wired wheel
steps) 0.038 (the cyclic non-stepping phenomenon). Keyspace
nominal log10 **19.26** (360 contact orders x 360 ring
orders x 26^10 positions) -- period and keyspace decouple
completely. Reciprocal, zero self-encipherment in 600 chars:
the reflector tell survives. Attack (internal key known):
crib search over contact+UKW starts (26^5, drive starts
known) unique truth at 6 and 10 chars, wrong contact order
0 stops; annealing over ten external positions **3.8%** at
600 chars, **4.5%** at 2,000 -- measured limits.

### KL-7 / ADONIS (US, 1952/53)

Eight rotors of **36 contacts**, seven movable, **fourth
from the left static**, chosen 8 from 12, alphabet-ring and
notch-ring offsets from the daily key list. Ten of the 36
lines **loop back (re-entry)**: signal iterates through the
cage until a letter line emerges. Non-reciprocal
(encipher/decipher switch). Structure documented (Crypto
Museum; Rijmenants); rotor wiring and switch-to-solenoid
stepping wiring **still classified**, machines sanitised --
so wiring/cams are **seeded** and stepping is a **modelled
reconstruction, labelled**: centre slot steps every letter,
other movable slots governed by two crossed cam switches
(documented "controlled by several switches"). A plain
CCM-style cam chain was measured to collapse to periods
2,592..279,936 and rejected. The crossed switches do not
remove short periods either (v0.38.2 survey, 8 seeded
wirings x 12 keys, cap 200,000): 21/96 keys repeat within
the cap, shortest 1,296, none at or near CCM's 338. Earlier
docs said the crossing keeps periods long; that rested on a
single wiring seed. Letters only; figures shift/printer/indicator not
modelled.

Measured (seed 1952): mean re-entry passes **1.39** (max 6
in 2,000 chars, P(1 pass) 0.722), self-encipher rate 0.037
(~1/26, no reflector), mean stepping **3.47/letter**, static
slot exactly 0. Period survey 16 seeded keys, cap 500,000:
6 repeated within cap, **min period 20,736** -- no CCM-style
338 collapse (CCM: 338 on ~23% of keys, max 4,394), though
periods remain 36-divisor structured in this model; that is
a property of the reconstruction, stated, not a claim about
the classified original. Keyspace: rotor orders
**19,958,400**, nominal log10 **18.19** (orders x 36^7
starts; ring offsets 36^16 more) against CCM 13.06, HERMES
14.85, SIGABA 30.80 -- the lineage table in core/UI/CLI.
Attack (daily key known): component crib search over four
starts (36^4) unique truth at 6 and 10 chars, wrong rotor
order 0 stops; annealing over seven movable starts **3.8%**
at 600 chars, **3.9%** at 2,000. Never "unbreakable":
measured resistance under stated scopes/budgets.

**Twin starts** (v0.38.4, D164): the modelled stepping acts
before the signal and the crossed cam mask is not
one-to-one (slots 1, 2, 6, 7 govern each other in a loop),
so 7.0% of positions (2,787 of 40,000 sampled; 38 of 400
demo starts) have a second predecessor and encipher
identically from the first letter. Twins always differ in
slot 5, 6 or 7, so the four-slot crib search never meets
one; the seven-slot annealing reports `equivalent` next to
`exact`. Seed 1952 has no twin. A property of this
reconstruction, not a claim about the original.



## Kryha / Hebern (the 1920s origins, v0.19.0)

Origins narrative, labelled: the wired rotor was
invented independently several times around 1917-1923
(Hebern in the US, Scherbius in Germany, Damm in Sweden,
Koch in the Netherlands -- priority claims are hedged in
the literature and not adjudicated here). Kryha competed
commercially in the 1920s-30s and failed against Enigma;
both machines were solved by US analysts in their own
time (Hebern 1924, Kryha 1933). Those are the
well-established claims; everything below is measured.

### Kryha (src/origins.rs)

Standard machine: two concentric rings with
rearrangeable mixed alphabets; read the aligned letter,
press the lever, inner ring steps by the control wheel's
segment kick. Model: plain ring P, cipher ring C, offset
s; cipher = C[(P^-1[plain] + s) mod 26], then s +=
kick[segment], segment cycles 17. Kicks sum to the
documented 111 (111 = 7 mod 26, coprime), so period is
exactly 17 x 26 = 442 for any such wheel -- asserted.
Alphabets and individual kicks seeded (3..10 per
segment); 17/111/442 documented. Later adjustable model
modelled in v0.20.0 (below); note the v0.19 line here
("period 26 x total kick", an NSA-summary phrasing) was
wrong against Marks's mechanism and is corrected there.
Keyspace: alphabets nominal (26!)^2 log10 53.21,
effective /26 = 51.80, message starts 442. Attacks
(seed 1924): coincidence shift 442 = 0.0807 vs 221 =
0.0448, 1 = 0.0514 (4,420 chars); exhaustive start exact
at 200 chars, wrong-alphabet control far below;
alphabet annealing (kicks+start known) 100% plaintext
at 1,135 chars, 8 restarts x 30,000 iterations.

### Hebern (src/origins.rs)

Five-rotor Super Code machine (1923): signal through
five random-wired rotors one way, no reflector,
encipher/decipher switch, rotors reversible. Stepping
odometric via two single-notch control wheels: slots
left-to-right [medium (every 26), static, slow (every
650), static, fast (every letter)]; control offsets in
the daily key; slow carry offset from medium carries
(the documented 650-not-676 design). Since 650 =
25 x 26, the slow step falls on a medium step either on
every slow step (offsets equal mod 26) or never; the
generator excludes equal offsets (v0.38.11: about 1
seed in 26 had drawn them, the seed-1923 demo among
them), leaving 26 x 625 offset pairs. Period exactly
16,900 = lcm(26, 676, 16900), verified by simulation.
Wirings seeded; flip = mirrored inverse convention.
Keyspace: orders x flips 3,840, starts 26^5, nominal
log10 10.66 (Enigma I 23.33 for contrast). Attacks
(seed 1923): exhaustive moving starts 26^3 exact 100%
at 200 chars; crib search unique truth at 3-6 chars,
wrong order 0 stops; all-starts annealing 5.5% / 4.8% /
3.5% at 200/600/2,000 chars (4 restarts x 4,000),
measured limit. Predictable motion
is the weakness Friedman exploited in 1924 and SIGABA
was designed to remove.

### Kryha adjustable + Hebern single-rotor (origins depth, v0.20.0)

Kryha later/1934 model (Liliput interoperable): fixed
basic pattern of 52 segments over a 179-tooth drive
wheel; grub screws/pins open or close 52 holes; open
holes are plunger stopping points, closed holes combine
adjacent segment kicks (Marks, Cryptologia 35(2) 2011).
With s stopping points kicks sum to all 179 teeth
(179 = 23 mod 26, coprime), period exactly 26*s:
26 (s=1) to 1,352 (s=52), typical s = 20..30 in use.
This corrects the v0.19 doc phrasing "period 26 x total
kick". Segment tooth counts, hole pattern, alphabets
seeded; 52/179/26s/typical-s documented. Demo seed
1924: s=23, period 598. Period survey (2,000 seeded
patterns, hole open w.p. 1/2): mean 674, min 364, max
962, period <=442 fraction 0.006 (exact binomial
P(s<=17) = 0.009), typical band 0.859 -- unlike CCM's
structural 338, a short Kryha period is a lazy choice,
not a trap. Leak: coincidence at period 598 = 0.0719
vs 442 = 0.0438 (8,000 chars); scan over candidate
periods 26*s: any multiple of the period is also a
period, so the top row can be 2s (s=46 here, and on
2 of 4 seeds); the smallest s within 80% of the
scan maximum recovers s=23 exactly (4/4 seeds). Adjustability moves the leak,
does not remove it. Keyspace: hole patterns 2^52
log10 15.65 (typical band 15.59), alphabets 53.21,
starts = period. Attacks: exhaustive start exact at
200 chars (598 candidates, wrong-key control far
below); alphabet annealing (kicks+start known, 8
restarts x 30,000) 100% at 1,135 chars on seeds
1924-1931, as for the standard machine. At 600 chars
both are at the edge of the budget: adjustable >=97% on
7 of 8 seeds (the seed-1924 demo stalls at 4.7%; 99.8%
at 800), standard >=98% on 4 of 8. Same order, no
structural saving claimed. (v0.38.10 and earlier said
adjustable 100% at 600 and standard 25.3% at 600, 100%
at 800; stale since the seed fix, D161.)

Hebern Electric Code single-rotor (drawings 1917,
patent filed 31 Mar 1921, US 1,510,441 granted 1924;
NSA equipment description REF ID A27361B): one
26-contact rotor, contacts wired in complementary
pairs (reciprocal wiring -- deciphering is the
identical process, no switch), stepped regularly one
position between encipherments. Period 26; key =
pairing + start. Wiring seeded reciprocal pairing.
Fixed-point-free involution => self-encipherment
exactly 0 (0/5,200 demo). Keyspace: pairings
26!/(13! 2^13) log10 12.90, nominal with starts 14.31
-- larger than the 5-rotor nominal 10.66 on paper,
which is why nominal keyspace alone misleads: depth
coincidence shift 26 = 0.0733, column IoC 0.0745
(5,200 chars). Attacks: exhaustive start exact (26,
wrong-wiring control far below); known plaintext 200
chars determines 26/26 contacts (13/13 pairs);
ciphertext-only annealing over the pairing itself
(partner-swap moves preserving the involution, start
included) 100% plaintext at 200 chars, 8 restarts x
20,000 iterations (recovered start may differ by the
wiring-shift equivalence; plaintext exact).

Origins contrast (core table, scopes stated per row):
Hebern-1 period 26, nominal log10 14.31, wiring
annealing 100% at 200 chars ciphertext-only; Kryha
standard 442, 53.21, alphabet annealing 100% at 1,135
(kicks+start known); Kryha adjustable 26*s max 1,352,
68.86 nominal (alphabets+patterns), same annealing
falls; Kryha Liliput (pocket, 1943 preset) 676, 68.86 nominal, depth components exact (below); Kryha Diplomat (modelled) no fixed period,
58.50 nominal, alphabet annealing 3.8% at 600
(kicks+starts known), exhaustive start exact given
alphabets; Hebern-5 16,900, 10.66, exhaustive moving
starts exact at 200 (static/control known); Enigma I
16,900, 23.33, hill-climb 100% at 600 (order+rings
known). Nominal keyspace ranks these almost inversely
to measured resistance -- period and stepping
predictability are the security numbers.

Kryha Diplomat (Typ Diplomat, v0.21.0) -- MODELLED
INTERPRETATION, no operational evidence. 1926 Kryha
marketing literature (Marks, Cryptologia 35(2) 2011,
pp. 116, 125-127) describes a diplomatic model: larger
than the Commerce model (30x30x14 cm, 6 kg vs
25x20x10 cm, 4.5 kg), two clockwork motors, two
independent control wheels, both alphabet rings
moving, and a procedure change making the stepping
depend on the plaintext, "increasing the period to
infinity". German patent 519925 (filed 12 Feb 1931;
CryptoCellar Kryha patents page) is believed to
correspond although it never says "Diplomat": two
buttons, one rotating only the inner disk, the other
both disks; a window three letters wide over both
disks; after enciphering each letter, if the
plaintext letter is within the window the both-disks
button is pressed, otherwise the inner-only button.
Marks: the button must be pressed after, not before,
the letter, and decipherment works because the
ciphertext letter is in the window exactly when its
plaintext equivalent is (same aligned column). Marks
found NO evidence of operational use, no historical
attack descriptions, and no surviving example; the
model may never have been manufactured. Nothing here
is a claim about historical traffic.

Modelled rule, stated exactly (conventions ours where
the patent is silent): state = (inner segment, outer
segment, outer phase a, relative ring offset s).
Plaintext letter p sits in column (pinv[p] + a) mod 26
of the fixed frame; the window is columns 0,1,2
(width 3, documented). Encipher c = C[(pinv[p] + s)
mod 26]; then step: inner disk always advances by its
control wheel's kick (s += kick_in, inner segment +1);
on a window hit the outer disk also advances by its
wheel's kick in the opposite direction (Marks's stated
assumption: inner anticlockwise as in the commercial
model), modelled as a -= kick_out, s += kick_out,
outer segment +1. The outer wheel advances only on
hits, so it is the slow wheel. Segment counts 17+17
(identical-size wheels per the patent geometry),
inner kick total 111 (as the standard wheel), outer
total 127 (both coprime to 26), kick patterns and
alphabets seeded reconstructions. This is plaintext
autokey in the stepping only; the substitution is the
usual sliding mixed alphabets. Key components: two
mixed alphabets (nominal log10 53.21), message starts
17x17x26x26 = 195,364 (log10 5.29), nominal total
58.50 with kick patterns not counted.

Measured consequences (seed 1924 demo; lab corpus,
disclosed, wraps at 3,653 letters so coincidence
shifts are scanned to 1,500). Hit rate 0.0848 on
8,000 letters, well below the naive 3/26 = 0.1154:
the outer phase persists until a hit, so
low-frequency window letters trap the outer wheel --
longest outer-stationary gap 205 letters. This is the
behaviour Marks noted in simulation (n.22), including
residual periodicity at multiples of the faster
wheel's segment count; measured here: coincidence
shift 17 = 0.0376, 442 = 0.0374, 676 = 0.0363, scan
maximum 0.0459 at shift 437 over shifts 1..1,500, and
0.0436 at shift 289 among multiples of 17 -- no
fixed-period leak of the standard (0.0807 at 442) or
adjustable (0.0719 at its period) kind, but not a
claim of perfect flatness either. Error propagation
(38 single-letter ciphertext errors, 500-letter
window): 81.6% garble exactly one letter (hit decision
unchanged), mean garble 27.9 letters, 94.7%
resynchronise within the window, mean match after the
error 94.9%. A dropped ciphertext letter destroys
synchronisation (inner segment phase wrong for good):
match after 3.5%, i.e. chance. Plaintext-autokey
stepping resyncs only when the outer-step count
difference happens to compensate -- which is often:
a plaintext letter changed so its hit decision
flips changed <= 20 later cipher letters in 63/120
trials (seeds 1924-1927; median 18); a ciphertext-autokey
machine would resync by construction -- that
distinction is the Diplomat's operational risk, and
Marks suggests error vulnerability may be why it
never sold. Depth: same key, different plaintexts,
relative-offset agreement 0.204 over 2,000 letters
(0.034-0.283 over seeds 1924-1943; standard machine
1.000), first divergence at letter 4; plaintexts sharing a 100-letter prefix share state
until letter 103, agreement after 0.196. Attacks
(modern reconstructions under stated knowns; no
historical attack exists to reproduce): exhaustive
message start exact at 200 chars (195,364 candidates,
alphabets+kicks known; wrong-key best score -11.702
vs true -6.721); known plaintext with alphabets known
recovers the hit sequence exactly (offset increments
minus the inner kick are the outer kick or zero);
alphabet annealing with kicks+starts known, scored
sequentially because the stepping depends on the
candidate plaintext, reaches only 3.8% at 600 chars
under the 8x30,000 budget that breaks adjustable
Kryha at 100% -- and still ~4-5% at 1,135/2,000 chars
with up to 800,000 evaluations. Autokey stepping
removes the annealing slope; component search is the
way in. That is a measured property of the modelled
rule, not of any historical machine.

Kryha Liliput (v0.24.0) -- the pocket model that
actually sold, with documented wartime operational
use. Documented (Marks, Cryptologia 35(2) 2011,
verified from the paper; Schmeh 2010; Bonhams/museum
pages secondary): pocket-sized mechanical version of
the LATER (1934) Kryha, interoperable with the later
desktop (adjustable) model. Some secondary sources
loosely say "compatible with the Standard"; Marks is
precise and the lab follows Marks -- interop is
claimed with the adjustable desktop model only, never
with the early standard machine. Stepping controlled
by small pins moved with a steel stylus instead of
grub screws; same 52-segment adjustable control wheel
over a 179-tooth drive wheel, same sliding mixed
alphabets (letters on spring clips, rings removable/
interchangeable; Bonhams example: four interchangeable
number/letter rings, 7 cm diameter, pocket-watch
form, velvet-lined leather case). Wound by a large
knob, stepped by a button protruding from the bottom.
Speed about 90 letters/min, the slowest model
(Bonhams, secondary). Survivors about 16 Liliput of
about 40 Kryha total (Schmeh/Simpson); price 1,600 DM
vs Standard 2,000 DM (Schmeh); not a commercial
success, never mass production.

Operational use documented (Marks): SD "Red" network,
Buenos Aires-Berlin, Jan-Dec 1943. The 28 Feb 1943
message key: all even numbers closed (26 of 52 holes
closed, s=26, period exactly 676), starting position
1, A opposite A, outer scale as in "Bolivar" -- a
complete key except the components, transmitted via
another system. Eight messages 28 Feb-12 Mar, about
2,300 letters, same key. The US Coast Guard recovered
the components by punched-card frequency counts per
secondary alphabet (pattern known); the Germans
stepped BEFORE enciphering the first letter (inferred
from a flat first attempt). Recovered components
published by Marks and used verbatim as the historical
preset: plain ESPFITVONALDCHRBGJKMQUWXYZ, cipher
SVGDWMQCJAHTEXRPNFIKUBZLYO (both carry A at index 9,
so A opposite A is offset 0 at the documented
setting; the step-before-first-letter procedure makes
the effective first-letter state segment 1 (hole 3)
at offset = first kick mod 26 = 5 under the seeded
teeth). Later wear caused slipping; users closed
additional stopping holes at short notice. Replaced
by Enigma Nov 1943; the Liliput solution helped
recover Enigma wiring. British reading from May 1943.
Provenance boundary: components + pin pattern + start
+ step-before-first-letter are documented; the segment
tooth counts of the 52-wheel remain a SEEDED
reconstruction (basic wheel pattern not published
checkably; historical preset teeth seed 1943, kicks
5,7,5,7,10,6,9,12,7,7,7,8,5,5,7,7,6,8,6,7,6,8,7,5,6,6
summing to 179), so demo ciphertext under the
historical preset is NOT claimed to be historical
traffic. A seeded variant (random alphabets/pins/
teeth, typical s=20..30) is also available, labelled.

Model: the Liliput key wraps the adjustable core
unchanged (alphabets, teeth, pin pattern, effective
start); period 26*s as adjustable. Pins vs screws and
pocket vs desktop are presentation -- interoperability
is identity of mechanism, asserted exact in both
directions with the same effective key (Liliput cipher
deciphered on the adjustable desktop model, and vice
versa). Keyspace: pin patterns 2^52 log10 15.65
(s=26 patterns C(52,26) log10 14.70), components
(26!)^2 log10 53.21, nominal total 68.86 -- identical
to the adjustable desktop model; starts = period
(historical 676).

Measured (historical preset; lab corpus disclosed).
Coincidence leak at period 676 = 0.0769 (8,000 chars;
shift 442 = 0.0478, shift 26 = 0.0372), against
standard 0.0807 at 442, adjustable 0.0719 at its
period, Diplomat scan maximum 0.0459: the pocket
machine leaks exactly like its desktop sibling.
Depth attack, Coast Guard scope (8 messages totalling
exactly 2,300 letters in the lab's lengths, same key,
each from the key start; pin pattern + start known,
components unknown): secondary-alphabet labelling
sorts every letter by ring offset -- 26 groups of
58..127 letters, mean within-group IoC 0.0748
(English ~0.066, random 0.0385), the punched-card
table of 1943. Keeping that labelling and refining
the components by annealing over both rings (modern
reconstruction under the documented knowns, 8 restarts
x 30,000 iterations): 100.0% plaintext, components
recovered 26/26 + 26/26 up to the ring-rotation
equivalence (rotation 10). Single-message alphabet
annealing (pattern+start known, same budget): 100.0%
at 600 chars, components 24/26 + 26/26 -- adjustable
and standard both 100% at 1,135 (at 600, 7 of 8 and 4 of
8 seeds); pocket size buys nothing. Exhaustive start given components+pattern
exact at 200 chars (676 candidates; wrong-key best
score -12.081 vs true -6.581).

Slip/wear (MODELLED, based on the documented wear):
one skipped stopping point during encipherment leaves
the segment phase wrong for good; the ring-offset
difference thereafter always equals a kick (5..12 under
the historical seeded teeth, never 0 mod 26), so an
unaware receiver's decipherment matches 0.0% of the
next 500 letters (36 trials, min/max 0.0/0.0) --
desync persists with no resync by construction, worse
than chance because no letter can accidentally align.
Closing additional stopping holes at short notice
(the documented response), evenly spaced in the model:
+2 closed s=24 period 624, +4 s=22 period 572, +6
s=20 period 520 (period -26 per hole); round trip
exact when both ends update, while a stale receiver
on the old pattern matches only 4.0%/3.8%/3.8% of
2,000 letters. Shorter period, same structure.

Kryha family table (core-computed leaks; scopes
stated): Standard (early, produced) period 442,
nominal log10 53.21, leak 0.0807, alphabet annealing
100% at 1,135; Adjustable desktop (1934, produced)
period 26*s max 1,352, log10 68.86, leak 0.0719 (demo
s=23, period 598), annealing 100% at 1,135 (at 600, 7
of 8 seeds); Liliput (pocket, produced,
interoperable with adjustable) period 26*s, 1943 key
676, log10 68.86, leak 0.0769, depth components exact
from 8 messages/2,300 letters and single-message
annealing 100% at 600; Diplomat (unbuilt, no
operational evidence, modelled) no fixed period,
log10 58.50, scan-max leak 0.0459, alphabet annealing
3.8% at 600. The family is complete as produced, with
the Diplomat labelled; the only member without a
period leak is the one that was never built.

## Electronic transition: KL-51 / RACE generation (v0.22.0)

Documented (Crypto Museum RACE/KL-51 and Aroflex pages;
Weierud history; Wikipedia KL-51; accessed 2026-12-21):
RACE (Rapid Automatic Cryptographic Equipment) was an
off-line, fully electronic teleprinter cipher machine
developed by Standard Telefon og Kabelfabrik (STK) in
Norway; development started 1973, first deliveries
1978, more than 5,000 sold. NATO's 1974 CEROFF tender
sought a KL-7 replacement; RACE and Philips' Aroflex
were both approved and made interoperable, the Aroflex
algorithm implemented in RACE as program 1 (EPSOM).
The US bought it via NSA in the early 1980s as
TSEC/KL-51 to replace the KL-7; phased out from 2006,
still in some service in 2010, later replaced by
IP-based devices such as KIV-7. Microprocessor-based
(Norwegian MIPROC prototypes, Intel 8080 in
production); possibly the first machine with a
software-based cipher algorithm. Keys loaded from
keyboard or 8-level punched tape; modes P/D/E/F/X;
external teleprinter and tape punch connections. The
key format and length are not public and the algorithm
internals remain classified/proprietary. STK had moved
to electronic key generators in the mid-1960s (TCE 240,
1967), so the transition predates RACE; KW-26/KW-37
had already replaced KL-7 on-line in the 1970s.

Modelled (src/electronic.rs), stated plainly: NOT the
KL-51 algorithm. A representative electronic keystream
generator of that generation, from the open literature:
three LFSRs -- R1 selector n=23, x^23+x^5+1; R2 n=17,
x^17+x^3+1; R3 n=29, x^29+x^2+1 -- all primitive,
verified in core by computing the order of x modulo
each polynomial. Key = three initial states, 69 bits,
none zero, polynomials fixed and public. Register
output is bit 0 of the state window, feedback the XOR
of tapped bits, state shifts right. Two clocking
variants: Geffe combiner (all clock every bit,
z = x2 if x1=1 else x3; Geffe 1973) and
alternating-step (R1 clocks every bit, x1 selects
whether R2 or R3 clocks, z = x2 XOR x3 read before
clocking; Beth-Piper/Guenther stop-and-go family).
Encipherment is ITA2 XOR, 5 keystream bits per
character MSB first, reusing lorenz.rs conventions.
English corpus lab-composed, disclosed.

Measured (seed 1978). Geffe period is exactly
lcm(2^23-1, 2^17-1, 2^29-1) =
590,291,235,291,367,866,367 (~5.9e20, keyspace log10
20.77 vs KL-7 nominal 18.19) -- and linear complexity
only 1087 = 23*17 + 23*29 + 29, plateau asserted in
the BM profile (500->251, 1000->500, 2000->1001,
4000->1087, 8000->1087). Period is not security.
Combiner bias over 200,000 bits: Geffe agreement
x1 0.4985, x2 0.7499, x3 0.7503 (theory 0.50/0.75/
0.75), weight 0.5000, delta agreement 0.4994 (no
Lorenz-style delta bias). Alternating-step agreement
0.5000/0.4997/0.5012, LC profile 500->249, 1000->498,
2000->999, 4000->2000, 8000->4000 (~N/2, no plateau).

Attacks. Berlekamp-Massey known-plaintext: 2,200 known
keystream bits (440 ITA2 characters) recover LC 1087
and predict 100.0% of the next 1,000 Geffe bits -- an
equivalent generator from 2*LC bits (2,174 bits is
exactly enough: 100.0%; 2,173 bits predict 50.6%,
chance -- tested); alternating-step
trained on 4,000 bits (LC 2000) predicts 47.5%, chance.
Correlation divide-and-conquer (Geffe): exhaustive
search over R2's 131,071 states, bit-sliced 64
candidates per word, scored by agreement with the
keystream; exact recovery at 300 bits (agreement
0.747, wrong-state 0.480). Success curve, 10 seeded
trials per length: 70 bits 0/10, 100 bits 5/10, 140
bits 9/10, 200 bits 10/10, 300 bits 10/10. Scope
stated: R3's 29-bit state is not exhaustively searched
(2^29 candidates; proper fast-correlation decoding is
out of scope) and the selector R1 is not
correlation-visible in Geffe mode. Same-key depth:
P(c1=c2) = 0.1210 vs 0.0312 for random codes (ITA2
plaintext coincidence, doubled spaces included);
wrong-key plaintext score far below true. Ciphertext-
only scope: without known/guessed plaintext or depth
there is no crib menu to build -- the attacks need
keystream, which is exactly what changed from the
rotor era; irregular clocking plus high linear
complexity are the design answers the generation
learned, measured here on the representative model,
not claimed for KL-51 itself.

## Mass-market shift registers: A5/1 (GSM) + E0 (Bluetooth) (v0.23.0)

The v0.22 electronic generation was classified and
modelled representatively. This generation shipped in
billions of consumer devices and fell in public. Both
algorithms are implemented exactly as documented/leaked
in `src/massmarket.rs` and anchored to published test
vectors reproduced bit for bit.

A5/1 (GSM, designed 1987 in secret, leaked 1994,
reverse-engineered and published by Briceno, Goldberg
and Wagner 1999): three LFSRs 19/22/23 bits (64 bits of
state), feedback polynomials x^19+x^18+x^17+x^14+1,
x^22+x^21+1, x^23+x^22+x^21+x^8+1 (all primitive,
verified in core), majority clocking from clocking bits
8/10/10 (each register clocks 3/4 of the time), output
XOR of the top bits. Per frame: 64-bit session key Kc
and 22-bit frame number clocked in bit by bit under
regular clocking (XOR into bit 0), 100 majority clocks
discarded, 228 keystream bits produced (114 per
direction). TEST VECTOR (BGW pedagogical implementation,
stated by its authors verified against official vectors):
key 1223456789abcdef, frame 0x134, intermediate stages
4030d/1fa05c/3668e1 -> 64a2/2bc0e5/72df8d ->
1da4b/2cb2f9/8be5f, bursts 534eaa582fe8151ab6e1855a728c00
and 24fd35a35d5fb6526d32f906df1ac0 -- reproduced exactly
(anchor). Documented weakenings around it -- COMP128 key
generation effectively reducing Kc to 54 bits, and
A5/2, the deliberately weaker export variant -- are
modelled as machines in the v0.25.0 section below.
A5/1 fell to time-memory tradeoff
(Biryukov-Shamir-Wagner 2000, precomputation about 2^48;
Nohl 2009 rainbow tables about 2 TB, recovery from
seconds of known keystream as lookup).

E0 (Bluetooth BR/EDR, Core Specification Vol 2 Part H,
sample data Part G): four LFSRs 25/31/33/39 bits (128
bits), specification polynomials t^25+t^20+t^12+t^8+1,
t^31+t^24+t^16+t^12+1, t^33+t^28+t^24+t^4+1,
t^39+t^36+t^28+t^4+1 (all primitive, verified in core),
summation combiner z = x1^x2^x3^x4^c0 with blend
registers c' = floor((x1+x2+x3+x4+c)/2) ^ c ^ T2(c_prev)
(T1 identity, T2 (x1,x0)->(x0,x1^x0)) -- integer addition
is the nonlinearity. Per packet: 128-bit session key,
48-bit master address, 26-bit master clock shifted in
as 208 input bits in the specified arrangement (49/55/
49/55 per register, feedback switches closing as each
register fills), combiner reset at clock 39, 200 output
bits from clock 40, last 128 parallel-loaded into the
registers at clock 240, blend registers kept. Effective
key length 1..16 bytes: K_session = g2*(K_enc mod g1)
(Table 4.4 polynomials; identity at 16). TEST VECTOR:
specification sample data set 4 (K_session
2187f04aba9031d0780d4c53e0153a63, address 2c7f94560f1b,
clock bytes 5f1a0002): registers after clocks 39/139/239,
held blend (3,0), parallel-load octets
3fb167d22fa61fb9e6844307d81ee7c3, loaded registers
e62f3f/6c84a6b1/11e431f67/61e707b9d2, keystream
94996fe0bf0774253339d8a1c0a52994 -- reproduced exactly
(anchor). Conventions follow the specification as
transcribed in a guide checked against all four sample
sets (accessed 2026-12-21): octet 0 first as written,
bits enter lowest-bit first, keystream packs lowest-bit
first. Session-key example also anchored: L=1,
K_enc a2b230a493f281bb61a85b82a9d4a30e, remainder 0x9f,
K_session 7aa16f3959836ba322049a7b87f1d8a5.

Measured (A5/1 seed 1987, E0 seed 1998, 200,000 bits).
A5/1 clock rates 0.7514/0.7488/0.7506 (theory 0.75),
all-three 0.2508 (theory 0.25), weight 0.4988, delta
agreement 0.5005; linear complexity profile 500->250,
1000->501, 2000->1000, 4000->2000, 8000->4001 (~N/2, no
Geffe plateau -- majority clocking does the job
alternating-step did in v0.22, BM no longer applies);
wrong-key keystream match 49.1% (v0.38.10 and earlier
printed E0's 51.3% here). E0 combiner agreement
x1..x4 0.5015/0.5005/0.4997/0.5022, XOR agreement
0.5002, weight 0.4992, blend distribution ~uniform
quarters; LC profile 500->252 ... 8000->4001 (~N/2);
register period lcm(2^25-1,2^31-1,2^33-1,2^39-1) =
48,611,765,225,863,470,181,778,248,640,138,800,567
exact (log10 37.69); wrong-key match 51.3%. No
first-order correlation in either: the Geffe 0.75
divide-and-conquer does not transfer.

Attacks, scopes stated. A5/1 guess-and-determine
component: R1+R2 post-warm-up states given, R3 recovered
by exhaustive search with early exit -- over the full
2^23 = 8,388,608 candidates at 228 keystream bits (both
bursts) exactly 2 survivors including the truth: the
other is the true R3's successor. On the first majority
clock the true R3 clocks into it while it stands still,
so the two full states coincide from then on and every
keystream bit agrees (majority clocking is not
invertible; tested). Recovery is exact up to that
equivalence, stated as such.
Time-memory tradeoff at labelled small scale: table of
131,072 keys by 32-bit frame-0 keystream fingerprint,
131,072 distinct fingerprints, 0 collisions at this
scale, in-table lookup exact, outside target miss --
the mechanism of BSW/Nohl at 2^17 instead of production
scale; full 64-bit key recovery NOT claimed. E0 KNOB
enumeration: address/clock public, 64 known keystream
bits, effective length forced down -- 1 byte: 256
candidates, unique survivor exact; 2 bytes: 65,536
candidates, unique survivor exact (full searches in
CLI/UI, blocks in anchors). This is the 2019 KNOB
failure measured: unprotected negotiation, not algebra.
E0 component: LFSR2-4 + blend registers given, LFSR1
recovered uniquely over the full 2^25 = 33,554,432
candidates at 64 keystream bits. At full 16-byte length
the published E0 attacks are conditional correlation
over many frames (Lu-Meier-Vaudenay 2005, about 2^38
work, first 24 bits of about 2^23.8 frames) -- cited,
not claimed. Mass-market contrast table (Geffe /
alternating-step / A5/1 / E0: key bits, period, LC,
attack) computed in core.

## Deliberate weakenings: A5/2 + COMP128-1 (v0.25.0)

Boyko chose this expansion (2026-12-21). Zero overlap
with his Cryptographer repo (checked 2026-12-21,
CRYPTOGRAPHER-OVERLAP.md; no verbatim BNCL code into
this MIT lab). Both algorithms implemented exactly as
documented/leaked in `src/massmarket.rs`, anchored to
published test vectors reproduced bit for bit.

A5/2 (GSM export variant, designed weaker for use
outside the original GSM countries; Briceno-Goldberg-
Wagner 1999 describe heavy intelligence-agency input
to ensure breakability): R1/R2/R3 as A5/1 (19/22/23,
same polynomials), plus a 17-bit clock-control
register R4 (polynomial x^17+x^12+1, primitive
verified in core) that produces no keystream.
Majority of R4 bits 10/3/7 votes whether R1/R2/R3
clock respectively; R4 clocks always. Output: top-bit
XOR plus majority functions maj(R1.15, ~R1.14, R1.12),
maj(~R2.16, R2.13, R2.9), maj(R3.18, R3.16, ~R3.13),
delayed one clock (delay bit preloaded after
warm-up). Loading: 64-bit key + 22-bit frame clocked
into all four registers under regular clocking; on
the last frame bit, R1 bit 15, R2 bit 16, R3 bit 18,
R4 bit 10 force-set; 100 warm-up clocks; 228 bits
per frame. TEST VECTOR (BGW pedagogical
implementation, stated by its authors verified
against official vectors): key 00fcffffffffffff,
frame 0x21, bursts f4512cac13593764460b722dadd500
and 4800d4328e16a14dcd7b9722265100 -- reproduced
exactly (anchor). The weakening is structural, not
size: total state 81 bits exceeds A5/1's 64, but the
clocking schedule depends ONLY on R4 and is
separable from the keystream registers.

Measured (seed 1999, 200,000 bits): clock rates
0.7501/0.7501/0.7501 (theory 0.75), all-three 0.2503,
weight 0.4998, delta agreement 0.4993; LC profile
500->249 ... 8000->4001 (~N/2); wrong-key match
51.8%. Schedule separability: clocking-pattern
agreement over 10,000 clocks is exactly 1.0000 for
same R4 with different R1-R3, vs 0.2584 for different
R4 -- in A5/1 the schedule is a function of all 64
state bits and cannot be guessed separately at any
size. Attacks, scopes stated: hinge guess-and-
determine (R1/R2/R3 + delay given, 114 keystream
bits) recovers R4 uniquely over the full
2^17 = 131,072 space; component (R2/R3/R4 given,
schedule known) recovers R1 uniquely over full 2^19.
Quadratic system with R4 guessed, one frame, counted
symbolically: 228 equations, one per keystream bit
(bit 0 is the delay bit, the output function of the
post-warm-up state; v0.38.10 and earlier left it out
and said 227), each checked by evaluating it at the
true state; 719 distinct monomials (64 linear, 655
quadratic) over 64 unknown R1/R2/R3 bits -- naive
linearization underdetermined
(measured), which is why Barkan-Biham-Keller (2003)
needed their refinement to reach the real-time
ciphertext-only break at about 2^16 work (announced
1999 at a 16-bit work factor). Full key recovery
cited, not claimed. A5/2 withdrawn from handsets
2006-07.

COMP128-1 (GSM A3/A8 in the SIM; leaked 1988 GSM
security study, reverse-engineered and verified
against a real SIM by BGW 1998): 128-bit Ki + 128-bit
RAND, 8 rounds of butterfly compression -- 7 rounds
{reset x[0..16]=Ki, compress 32 bytes through five
table levels T0[512]/T1[256]/T2[128]/T3[64]/T4[32]
with pair combination y=(x[a]+2x[b]) mod 2^(9-n),
z=(2x[a]+x[b]) mod 2^(9-n), bits-from-bytes, and
permutation bits[(i*17)&127] into x[16..32]}, final
round compression only. SRES = first 8 nibbles; Kc
from nibbles 18..32 shifted so kc[7]=0 and kc[6] low
2 bits zero: the low 10 bits are zero by
construction, 54-bit entropy, a factor 1,024 below
nominal 64-bit Kc. COMP128-2 keeps the 54-bit Kc;
COMP128-3 generates all 64 bits (noted, not
modelled). Tables/structure transcribed from public
documentation of the leaked algorithm; Rust code
written for this lab. TEST VECTORS: Ki=RAND=
00112233445566778899aabbccddeeff -> SRES 04a66ba8,
Kc f87eb8222cea3400 (published example); second pair
Ki 8299e45d6e01c7d1c9aec2ec9132e705, RAND
0cccf0108633b6dc9bd30976c4d6a48c -> SRES ba2d7182
(independent published example) -- both exact
(anchor).

Measured (seed 1998): Kc low 10 bits always zero
over 200 trials; diffusion 43.0 of 86 output bits
flipped per RAND bit flip (~half: the flaw is not
output avalanche); wrong-Ki SRES agreement 15.9 of
32 (chance); narrow pipe: after one compression the
maximum byte is 15 (<16, nibbles -- each round
squeezes 32 bytes through 32 nibbles). Attacks,
scopes stated: chosen-RAND SRES birthday (Ki fixed,
only SRES answers, RAND = counter) collides at query
100,303 (first at 31,302, SRES 261d3416) -- 32-bit
response, birthday scale about 2^16; structured
chosen RANDs turn collisions into Ki leakage
(Wagner-Goldberg 1998 SIM cloning, about 2^17.5
challenges -- cited, not claimed). Kc enumeration
component (frame + 64 keystream bits known, top 40
of 54 Kc bits given) recovers the remaining 14 bits
exactly over 16,384 candidates -- mechanism of the
full 2^54 search the truncation enables, at labelled
reduced scope. GSM weakening contrast + keyspace
tables (A5/1 vs A5/2 vs COMP128-1 vs -2/-3: nominal,
effective, weakening, attack) computed in core.

## ChaCha20, attack angle only (v0.26.0)

Boyko chose this expansion (2026-12-22) under his
overlap rule (2026-12-21): his Cryptographer repo
(github.com/BoykoNeov/Cryptographer) already develops
ChaCha20's construction fully as a step-by-step trace
explorer, so this lab deliberately does NOT duplicate
that -- no quarter-round trace, no editable state, no
round stepping. The division of labour: Cryptographer
= how ChaCha20 is built; this lab = what measured
cryptanalysis does to it. Implemented in
`src/chacha.rs` from the public standard RFC 8439
(Nir & Langley 2018; Bernstein 2008), sections
2.1-2.4; no verbatim BNCL code from Cryptographer
into this MIT lab. State: 4 constant words ("expand
32-byte k"), 8 key words (256-bit key), counter word,
3 nonce words (96-bit nonce), little-endian; rounds
alternate column/diagonal quarter-rounds; feed-forward
addition of the initial state; 64 keystream bytes per
block; encryption is keystream XOR, counter from 1
(counter 0 is reserved for the Poly1305 one-time key
in the AEAD framing; Poly1305 forgery angle added
v0.27.0 below, construction trace still
Cryptographer's). Reduced-round ChaChaR
(R = 1..20) is the identical construction with R
rounds, odd R ending on a column round, the
convention behind the literature's "ChaCha7".

TEST VECTORS (RFC 8439's own, anchors): section 2.3.2
block function (key 00..1f, nonce 00000009 0000004a
00000000, counter 1) =
10f1e7e4...b5129cd1de164eb9cbd083e8a2503c4e;
appendix A.1 #1 (all-zero key/nonce/counter) =
76b8e0ada0f13d90...b669b2ee6586; section 2.4.2
encryption of the 114-byte sunscreen plaintext =
6e2e359a2568f980...0bbf74a35be6b40b8eedf2785e42874d
-- all reproduced exactly. Round-trip asserted at
every round count 1..20; one nonce bit / counter+1
flips ~half the output bits at 20 rounds.

Measured (seed 2008):
- Avalanche (flip one random key bit, 512 trials,
  mean output bits flipped of 512): round 0: 1.0,
  1: 29.4, 2: 188.9, 3: 256.6, 4: 255.7, 7: 256.2,
  12: 256.0, 20: 255.8 (ideal 256). Saturation
  (>=250) at round 3. Lesson stated in UI/docs: mean
  Hamming distance is a coarse instrument -- it looks
  ideal long before the cipher is safe, which is why
  the bias scan is the sharper measurement.
- Reduced-round differential bias (flip nonce bit 0,
  attacker-controlled difference, key random/unknown,
  16,384 samples/round, scan all 512 output bits for
  bias in P(bit unchanged); noise floor = 3 sigma
  per bit = 0.0117, but the max over 512 pure-noise
  bits is larger -- median 0.0125, 99% quantile
  0.0167, normal approximation, core
  noise_max_quantile, D174): max bias round 1:
  0.5000 (mean |bias| 0.4706), 2: 0.5000 (0.2296),
  3: 0.0540 at output bit 107 (mean 0.0038), 4:
  0.0109, 5: 0.0144, 6: 0.0126, 7: 0.0110, 8: 0.0117
  (mean |bias| ~0.0031 from round 4, the pure-noise
  expectation). Reading, stated plainly: at rounds
  1-2 some output bits are untouched or
  deterministically flipped; a real residual bias
  survives at round 3; from round 4 no single output
  bit stands out at this sample size (every max
  0.0109-0.0144, inside what 512 noise bits give;
  anchors assert below the 99% quantile). Scope: ONE
  input difference, SINGLE output bits, no parity
  combinations. The published differential /
  differential-linear literature (Dey-Garai-Maitra,
  IACR ToSC 2023; Dey, Sci. Rep. 2023) uses chosen
  differences, linear approximations over parities and
  enormous data to distinguish about 7 rounds at
  infeasible complexity (~2^207 for the 7-round
  distinguisher, 7.25-round distinguisher also
  reported). Cited, not claimed. Nothing here touches
  ChaCha20 as deployed: 20 rounds is margin, and this
  section measures where the margin starts.
- BM/correlation failure (the electronic tab's
  instruments at the Geffe budget): keystream weight
  0.4995, delta agreement 0.4993, lag max bias 0.0012
  (k=1..8, 200,000 bits); linear-complexity profile
  500->250, 1000->499, 2000->1003, 4000->1999,
  8000->4000 (~N/2, no plateau; Geffe plateaued at
  1087 with period 5.9e20); Berlekamp-Massey trained
  on 2,200 known keystream bits (LC 1099) predicts
  the next 1,000 at 50.6% (Geffe: 100%); input-output
  linear correlation max bias 0.0155 over 256 key
  bits (8,192 samples, consistent with the noise max;
  Geffe agreement bias was 0.25); wrong-key keystream
  match 49.8%.
- Nonce reuse, the one total break (protocol failure,
  not cipher failure): same key+nonce+counter for two
  172-byte lab-composed messages gives C1 xor C2 =
  P1 xor P2 asserted byte-exact; dragging the crib
  "SAIL AT FIRST LIGHT" across the xor recovers the
  other message's fragment " COAST IS DETERIORA" at
  the true offset 16, uniquely best-scoring (38 vs
  second 22); one known plaintext recovers the other
  message 100%; wrong-nonce control drag best score
  -45, printable fraction 0.26 -- nothing readable.
  Lorenz depth mathematics unchanged; only the pad
  generator changed.
- Modern contrast table (Geffe / A5/1 / ChaCha20: LC,
  correlation, BM prediction, diffusion, attack) and
  keyspace rows (key 2^256 log10 77.06, nonce 2^96,
  2^32 blocks per (key,nonce), reduced-round margin)
  computed in core.


## Salsa20 vs ChaCha20, diffusion/bias comparison (v0.29.0)

Boyko chose this expansion (2026-12-22) under his
overlap rule (2026-12-21): his Cryptographer repo
(github.com/BoykoNeov/Cryptographer) already develops
Salsa20/20 and ChaCha20 construction as step-by-step
trace explorers, so this lab deliberately does NOT
duplicate that -- no quarter-round trace for either
cipher. The division of labour: Cryptographer = how
both ciphers are built; this lab = measured
cryptanalysis, here the identical instruments pointed
at both ciphers so Bernstein's ChaCha quarter-round
change is measured rather than asserted. Implemented
in `src/salsa.rs` from Bernstein, "Salsa20
specification" (2005, cr.yp.to/snuffle/spec.pdf), the
eSTREAM submission; no verbatim BNCL code from
Cryptographer into this MIT lab. State: constants
"expand 32-byte k" on the diagonal (words 0/5/10/15),
256-bit key in words 1-4 and 11-14, 64-bit nonce in
words 6-7, 64-bit block counter in words 8-9, all
little-endian. Quarter-round (spec section 3):
z1 = y1 ^ ((y0+y3) <<< 7), z2 = y2 ^ ((z1+y0) <<< 9),
z3 = y3 ^ ((z2+z1) <<< 13), z0 = y0 ^ ((z3+z2) <<< 18).
Double round = columnround then rowround; Salsa20/20
is ten double rounds, feed-forward addition of the
initial state, 64 keystream bytes per block.
Reduced-round SalsaR (R = 1..20) counts rounds
exactly as ChaChaR (odd R ends on a column round), so
Salsa20/8 and Salsa20/12 keep their literature
meanings. The 128-bit-key variant is not modelled;
XSalsa20 is v0.30.0 below.

TEST VECTORS (anchors): eSTREAM/ECRYPT verified test
vectors, Salsa20/20 256-bit set 1 vector 0 (key
80 00..00, IV zero): block 0 =
e3be8fdd8beca2e3...876af4d7ef1a117 and bytes 192..255
(counter 3) = 57be81f47b17d9ae...dc73291faa17, both
exact. All-zero key/nonce block
9a97f65b9b4c721b...b2ac12a39 and sequential key
00..1f / nonce 00..07 block 2ead0f5f185729ce...
136e2fcb7bb7c cross-checked against PyCryptodome's
independent Salsa20 with identical output (installed
only for the cross-check, not a dependency; labelled
cross-checked, not published vectors). Spec
quarter-round example quarterround(0,0,0,1) =
(00048044, 00000080, 00010000, 20100001) exact.
Round-trip asserted at every round count 1..20;
64-bit counter carry into the high word tested.

FAIR-COMPARISON PROTOCOL: same seed 2008 as the
ChaCha anchors, same per-trial RNG streams -- identical
random keys, identical flipped key bit per avalanche
trial (512 trials), identical random key/nonce per
bias sample (16,384 samples/round, nonce bit 0
flipped), same noise floor 3/(2 sqrt(samples)) =
0.0117, same saturation definition (first round mean
flipped bits >= 250 of 512) and bias-death definition
(first round max bias < 2x noise floor). The one
forced adaptation: Salsa20's nonce is 64-bit where
RFC 8439 ChaCha20's is 96-bit, so Salsa takes the
first 8 bytes of the same seeded 12-byte nonce.

Measured (seed 2008, identical trials):
- Avalanche (mean flipped output bits of 512, ideal
  256): Salsa round 0: 1.0, 1: 15.4, 2: 110.6,
  3: 233.9, 4: 256.0, 8: 257.3, 12: 256.6, 20: 255.9;
  ChaCha 0: 1.0, 1: 29.4, 2: 188.9, 3: 256.6,
  4: 255.7, 8: 256.2, 12: 256.0, 20: 255.8.
  Saturation Salsa round 4, ChaCha round 3. ChaCha is
  ahead at every early round (about 1.9x the flipped
  bits at round 1, 1.7x at round 2): its quarter-round
  updates all four words in each of its four steps,
  where Salsa's updates one word per step, and the
  measured price is about one round of diffusion.
  Mean Hamming remains a coarse instrument -- both
  look ideal from round 4-5, long before either is
  safe, which is why the bias scan matters.
- Differential bias (max single-bit bias over 512
  output bits; mean |bias| in brackets; per-bit
  floor 0.0117, max of 512 noise bits median 0.0125,
  99% 0.0167): Salsa r1 0.5000 [0.4758], r2 0.5000
  [0.3085], r3 0.4966 at output bit 112 [0.0415],
  r4 0.0126, r5 0.0115, r6 0.0115, r7 0.0113,
  r8 0.0140, spot r12 0.0128, r20 0.0101; ChaCha
  r1 0.5000 [0.4706], r2 0.5000 [0.2296], r3 0.0540
  at bit 107 [0.0038], r4 0.0109, r5 0.0144,
  r6 0.0126, r7 0.0110, r8 0.0117, spot r12 0.0142,
  r20 0.0122. Bias death round 4 for BOTH by the
  stated definition -- but the round-3 values are
  the story: after 3 rounds Salsa still has a
  near-deterministic output bit (bias 0.4966, mean
  |bias| 11x ChaCha's), where ChaCha is down to a
  residual 0.0540. By round 4 neither stands out at
  this sample size. Scope: ONE input difference,
  SINGLE output bits, no parity combinations. The
  published literature -- Aumasson, Fischer, Khazaei,
  Meier, Rechberger, "New features of Latin dances"
  (2008): key recovery on Salsa20/7 and Salsa20/8
  (and ChaCha6/7) via differential cryptanalysis with
  neutral bits; Dey-Garai-Maitra (2023) ChaCha7
  differential-linear distinguisher ~2^207 -- uses
  chosen differences and enormous data. Cited, not
  claimed. Nothing here touches Salsa20/20 or
  ChaCha20 as deployed: Salsa20/12 was the eSTREAM
  portfolio choice and /20 the margin version; both
  deployed ciphers keep large round margins beyond
  anything measured or published against reduced
  rounds. The honest summary of the comparison is
  narrow: ChaCha's quarter-round diffuses about one
  round faster on these instruments, which is a
  margin-per-round advantage, not a break of Salsa20
  at any deployed round count.
- BM/correlation failure at 20 rounds, same seeded
  key: Salsa weight 0.4987, delta agreement 0.5000,
  lag max bias 0.0017, LC profile 500->252, 1000->501,
  2000->1000, 4000->2000, 8000->4001 (~N/2); BM
  trained on 2,200 bits (LC 1100) predicts next 1,000
  at 48.1%; input-output max bias 0.0178 (8,192
  samples); wrong-key match 50.0%. ChaCha same key:
  BM 50.6%, LC 8000->4000, lag 0.0012, io 0.0155.
  Identical verdicts: chance.
- Nonce reuse, same lab-composed messages and crib
  as ChaCha: Salsa C1 xor C2 = P1 xor P2 byte-exact,
  crib "SAIL AT FIRST LIGHT" drag recovers
  " COAST IS DETERIORA" at true offset 16 (score 38
  vs second 22), known-P1 recovery 100%, wrong-nonce
  control best score -41, printable 0.32. Protocol
  failure, not cipher failure, for both ciphers --
  with the operational difference that Salsa20's
  64-bit nonce reaches birthday collisions at ~2^32
  random nonces per key where ChaCha20's 96-bit nonce
  does not (XSalsa20's 192-bit nonce exists for this
  reason; keyspace rows in core).
- Reduced rounds 4/8/12/20: by round 4 both
  instruments are at their floors for both ciphers;
  8/12/20 differ only in margin the literature
  prices, not in anything measurable here. CLI:
  `enigma salsa demo|encipher|attack|stats|compare`
  and `enigma chacha compare` (same table). UI:
  comparison card in the Electronic tab, 100 chunks
  (avalanche 16+16, bias 32+32, reuse + BM both).

## Poly1305 + ChaCha20-Poly1305 AEAD, forgery angle only (v0.27.0)

Boyko chose this expansion (2026-12-22) to complete
the ChaCha20-Poly1305 AEAD attack story, under his
overlap rule: construction/trace exploration of
modern primitives is his Cryptographer repo
(github.com/BoykoNeov/Cryptographer), this lab does
measurement and forgery only, cross-linked in UI,
CLI and README. Boyko is copyright holder of both
repos and said the licence does not matter for his
own repos; even so the module (`src/poly1305.rs`) is
implemented here in zero-crate Rust from the public
standard RFC 8439 (Nir & Langley 2018) sections
2.5-2.8, and Cryptographer is credited. Poly1305:
Bernstein, "The Poly1305-AES message-authentication
code" (FSE 2005).

Model, exactly as RFC 8439: one-time key (r, s),
32 bytes. r is clamped (top four bits of bytes
3/7/11/15 clear, bottom two bits of bytes 4/8/12
clear): 22 of 128 bits forced zero, so r < 2^124
with exactly 106 bits of entropy (2^106 clamped
values -- counted in core; note the bound's
denominator is this 2^106, not 2^128). Message in
16-byte blocks c_i (block plus a 1 bit above its
top byte, little-endian); acc = (acc + c_i) * r
mod p, p = 2^130 - 5; tag = (acc + s) mod 2^128,
little-endian. Field arithmetic is three u64 limbs
with u128 products and the fold 2^130 = 5 (mod p);
inverses by Fermat, square roots by a^(2^128 - 1)
since p = 3 (mod 4) so (p+1)/4 = 2^128 - 1.
AEAD (section 2.8): one-time key = first 32 bytes
of the ChaCha20 block at counter 0, encryption from
counter 1, tag over AAD || pad16(AAD) || ciphertext
|| pad16(ciphertext) || len(AAD) || len(ciphertext)
(lengths 64-bit little-endian). Open verifies the
tag before decrypting. Teaching implementation: tag
comparison folds all bytes, no constant-time claim
for the limb arithmetic.

TEST VECTORS (RFC 8439's own, anchors): section
2.5.2 Poly1305, key 85d6be78...4149f51b, message
"Cryptographic Forum Research Group" (34 bytes),
tag a8061dc1305136c6c22b8baf0c0127a9, clamped
r = 0806d5400e52447c036d555408bed685 -- exact, and
cross-checked against OpenSSL 3.0.13
(`openssl mac -macopt hexkey:... Poly1305`, same
tag). Section 2.8.2 AEAD, key 808182...9f, nonce
070000004041424344454647, AAD 50515253c0c1c2c3c4c5c6c7,
114-byte sunscreen plaintext: one-time key
7bac2b25...ed553ff, ciphertext d31a8d34...64b6116,
tag 1ae10b594f09e26a7e902ecbd0600691, MAC input
160 bytes -- exact, and cross-checked against
OpenSSL 3.0.13 EVP_chacha20_poly1305 (identical
ciphertext and tag).

Measured (seed 2005):
- Round-trip exact; tampered ciphertext, tampered
  tag, tampered AAD, wrong key and wrong nonce all
  rejected (anchors + tests, incl. empty and
  1,000-byte messages).
- Forgery bound (Bernstein): one forgery attempt
  against messages of at most L bytes succeeds with
  probability at most 8*ceil(L/16)/2^106 -- the
  difference polynomial has at most ceil(L/16)
  roots, tag truncation gives up to 8 target values,
  and there are 2^106 clamped r. In log2: L=16 ->
  -103, L=32 -> -102, L=114 -> -100, L=1024 -> -97,
  L=16384 -> -93. Blind tag guessing is 2^-128;
  the bound is the tighter changed-message
  statement. Truncated-tag guessing measured at
  small scale: 12-bit tag, 65,536 seeded guesses,
  19 successes against the expected 16.0 at
  2^-12 per guess (within Poisson spread, sd 4).
- One-time-key reuse (the total break, protocol
  failure not cipher failure): two 32-byte messages
  ("TRANSFER 100 COINS TO ALICE NOW!" /
  "TRANSFER 900 COINS TO MALLORY!! ") under the same
  (r, s). Subtracting tags cancels s:
  P1(r) - P2(r) = (t1 - t2) + delta*2^128 (mod p),
  delta in -4..4 for the dropped top bits. Two
  blocks make this a quadratic over GF(p), solved
  exactly (roots via a^(2^128-1)): 10 roots over the
  nine delta values, 5 reproducing both tags, only
  1 clamped -- the true r
  06d6ff280e0ea4a406d84f3c0778860f. s follows from
  either tag; forged tag for a third message
  ("TRANSFER 999 COINS TO ATTACKER! ") is
  cc7a913bd75ed0821c1f29fbfec02bf7, identical to the
  true tag, accepted. Different-key control: 6
  roots, 0 clamped, 0 survivors, forgery rejected.
  That was the v0.27.0 two-block scope; the general
  solver below (v0.28.0) removes it.
- AEAD nonce reuse, compound failure: same key +
  same nonce, empty AAD, 16-byte messages
  ("SAIL AT DAWN!!!!" / "WEATHER IS BAD!!") reuse
  BOTH the ChaCha20 keystream and the Poly1305
  one-time key. Known P1 recovers P2 exactly
  (v0.26.0 two-time pad); the known MAC inputs are
  32 bytes (ciphertext block + length block), so the
  quadratic recovery applies: 10 roots, 1 clamped,
  1 survivor, r matches. Forged third message
  "OPEN THE GATE!!!" (chosen plaintext encrypted
  with the recovered keystream, tag forged with
  recovered (r, s)) is accepted by the real opener
  and opens to the chosen plaintext. Fresh-nonce
  control: 12 roots, 0 clamped, 0 survivors,
  forgery rejected. Empty AAD / short messages keep
  the MAC input in the exact two-block scope; the
  compound point -- one nonce repeat breaks
  confidentiality and integrity together -- is the
  general lesson.
- MAC-vs-stream contrast table (ChaCha20 stream /
  Poly1305 MAC / AEAD / LFSR generations: object,
  fresh-key behaviour, reuse failure, guessing
  surface) and keyspace rows (r 2^106, s 2^128,
  tag 2^128, nonce 2^96) computed in core.

### General-length root finding (v0.28.0)

Boyko chose this extension 2026-12-22. Same equation,
arbitrary length: q = ceil(L/16) blocks give a
difference polynomial of degree at most q (constant
term carries the tag difference). Delta stays in
-4..4 at ANY length, and here is why: P(r) is reduced
mod p before the pad is added, so tag = (P(r) + s)
mod 2^128 with P(r) < p < 2^130 and s < 2^128; hence
P(r) + s = tag + m*2^128 with m = floor((P+s)/2^128)
in 0..4, and delta = m1 - m2 in -4..4 regardless of
message length. (Bernstein's bound uses 8 target
values; we simply try all nine deltas.)

Algorithm (zero-crate, same limb field arithmetic):
for each delta, g = gcd(f, x^p - x) over GF(p),
computed by binary polynomial exponentiation mod f
(130 squarings). Since x^p - x splits over GF(p)
with every field element as a simple root, g is
exactly the product of the distinct linear factors
of f -- repeated roots appear once, irreducible
factors of degree > 1 are discarded by the gcd.
Cantor-Zassenhaus equal-degree splitting then
separates g: random a (seeded RNG), gcd(g,
a^((p-1)/2) - 1) collects the factors where a(root)
is a quadratic residue; recurse. Every returned
root is verified by evaluation; the count is
asserted against deg g. Complexity per delta:
O(log p * d^2) field multiplications for x^p mod f
(d = degree, naive multiply/reduce, squaring
symmetry exploited), O(d^2) gcd, splitting governed
by k = number of roots, not d. Work is counted in
field multiplications in the core (identical on
CLI/WASM/GUI); wall time is measured by callers.
UI chunks per delta (9 + assessment per length).

Known-answer root sets (anchors + tests): cubic
{x-2, x-12345, x+7} exact; (x-5)^2(x-9) -> {5, 9}
once each; x^2 - 2 -> no roots (2 is a non-residue
mod p, p = 3 mod 8, independently checked via the
square-root routine); constructed degree-16 product
of 16 known linear factors -> all 16 roots. That
last case is when root count equals degree:
constructed/adversarial polynomials.

Measured (seed 2005, same reused (r, s) at every
length, seeded random messages; 16B degree 1: 9 roots/9 deltas, 9 unique (6 reproducing both), 18 field muls; 64B degree 4: 10 roots, 10 unique (3 reproducing), 72,612 muls; 256B degree 16: 12 roots, 12 unique (6 reproducing), 1,038,689 muls; 1024B degree 64: 12 roots, 12 unique (6 reproducing), 15,999,296 muls -- counted work grows x~15 per 4x degree (~d^2) while root counts stay O(1) per delta; native wall time, one run on the VM, 0.000/0.012/0.066/0.367 s).
Roots satisfy the difference equation mod p;
reproducing both tags is a further filter (s is
derived from tag 1, so tag 1 is automatic, but a
spurious root can give tag2 + 5k, k != 0, since
p = -5 mod 2^128 -- the same effect as v0.27.0's
10 roots / 6 reproducing), and the clamp --
probability ~2^-24 for a random root -- is the
discriminator, leaving exactly the true r;
s is recovered exactly and the third-message tag
is forged identical to the true tag at each length.
Different-key control (256 bytes): 5 roots, 5 unique (3 reproducing both), 0 clamped, 0 survivors, forgery rejected.
Identical messages/tags are degenerate (zero
polynomial) and reported as such, never as
candidates. Unequal lengths also recover (degree
of the longer message; tested 100 vs 37 bytes).

Candidate counts vs Bernstein, stated carefully:
the worst case is degree-many roots per delta, i.e.
at most 9d candidates over the nine deltas -- the
same linear-in-degree worst case as Bernstein's
8*ceil(L/16)/2^106 numerator (8d over 2^106 clamped
r values). But that is a worst case over r for a
fixed forgery attempt, not the typical root count:
for random messages each field element is a root
of a given delta polynomial with probability ~1/p,
so the expected count is ~1 root per delta
(Poisson-like) at ANY degree. Measured counts
above stay O(1) while counted work grows ~d^2 --
length makes the algebra heavier, not the candidate
list longer. Root count ~ degree requires a
constructed polynomial (degree-16 anchor above).
Fresh-key AEAD control unchanged from v0.27.0
(fresh nonce: 0 survivors, forgery rejected).

## XSalsa20-Poly1305 secretbox, reuse-forgery angle (v0.30.0)

Boyko chose the XSalsa20-Poly1305 secretbox reuse
forgery angle. Division of labour as before:
construction traces of modern primitives are his
Cryptographer repo's topic and are not duplicated
here (CRYPTOGRAPHER-OVERLAP.md checked);
Cryptographer is credited and cross-linked in
UI/CLI/README, no code copied. Implemented in
`src/xsalsa.rs` from Bernstein, "Extending the
Salsa20 nonce" (XSalsa20 paper, 2008) and Bernstein
et al., "Cryptography in NaCl" (2009) sections 7-9,
reusing the shared Salsa rounds (`salsa::core_rounds`,
no second round implementation) and the v0.28.0
general Poly1305 root finder.

Construction, exactly. HSalsa20(key, input16):
Salsa20 state, constants on the diagonal (words
0,5,10,15), key in words 1-4/11-14, the 16-byte
input in words 6,7,8,9; 20 rounds; NO feed-forward
addition; subkey = words 0,5,10,15,6,7,8,9
little-endian in that order. XSalsa20(key, nonce24):
subkey = HSalsa20(key, nonce[0..16]), then plain
Salsa20 under the subkey with nonce[16..24] as its
64-bit nonce, 64-bit counter from 0. Secretbox
(crypto_secretbox_xsalsa20poly1305): first 32
keystream bytes are the one-time Poly1305 key,
encryption XORs from keystream offset 32, tag =
Poly1305 over the ciphertext ONLY (no AAD, no length
block). Clean framing here is tag||ciphertext
(libsodium crypto_secretbox_easy layout). Mapping to
the padded C API: it takes a message buffer whose
first ZEROBYTES=32 bytes are zero -- exactly what
sets keystream bytes 0..32 aside as the Poly1305 key
and starts encryption at offset 32 -- and produces
BOXZEROBYTES=16 leading zero bytes followed by the
same tag||ciphertext; stripping those 16 zeros gives
the framing here, bytes otherwise identical. Open
verifies before decrypting.

Vectors: the published NaCl secretbox test vector
(tests/secretbox.c / secretbox.out; 131-byte
plaintext, boxed 147 bytes, tag f3ffc770...05d9) is
exact and was cross-checked against PyNaCl 1.6.2 /
libsodium (crypto_secretbox and SecretBox) with
identical output; the seeded demo boxed output also
matches libsodium byte-for-byte. The HSalsa20
subkey (dc908dda...56ce4) and XSalsa20 keystream
prefix for that key/nonce, and the all-zero
HSalsa20/XSalsa20 values, are labelled CROSS-CHECKED
by composition (PyNaCl secretbox exact +
PyCryptodome Salsa20 under the derived subkey
reproducing the ciphertext body), not claimed as
published vectors. Tools installed only for the
cross-checks, not dependencies.

Measured reuse (seed 2008, two 48-byte messages,
same key+24-byte nonce): known P1 recovers P2
byte-exact (keystream reuse); the tag-over-
ciphertext framing means the general root finder
runs on C1/C2 directly (degree 3): 10 roots over
delta -4..4, 10 unique, 4 reproducing both tags, 1
clamped, 1 survivor = true r (04b48600...9080b),
s exact, 56,055 field muls; chosen third message
"OPEN THE GATE AT ONCE AND LET THE CONVOY THROUGH"
forged (keystream from known P1/C1, tag from
recovered (r, s)) and accepted by the real opener.
Fresh-nonce control (second message under nonce+1):
known-P1 recovery fails, 12 roots, 0 clamped
survivors, forgery rejected. Round-trip exact incl.
empty plaintext (boxed = bare 16-byte tag); tamper
ciphertext/tag, wrong key and wrong nonce all
reject. Scope: reuse is a protocol failure, not a
break of XSalsa20, Salsa20 or Poly1305 with fresh
nonces; clamp/forgery-bound accounting is v0.27.0's.

Why 192 bits, core-computed: random-nonce collision
probability 1-exp(-n(n-1)/2^(b+1)). At 2^32
messages: Salsa20 64-bit 0.3935 (reuse likely, not
freak), ChaCha20 96-bit 1.164e-10 (~2^-33),
XSalsa20 192-bit 1.469e-39 (~2^-129). At 2^48:
64-bit ~1, 96-bit 0.3935, 192-bit 6.311e-30. At
2^20: 2.980e-8 / 6.939e-18 / 8.758e-47. That gap --
nonces safe to pick at random -- is what HSalsa20
buys; it is not a cipher-strength claim. HSalsa20
subkey avalanche spot check (512 seeded trials):
one key bit flips mean 128.4/256 subkey bits, one
input bit 127.9/256 (ideal 128).

AEAD contrast in the lab: ChaCha20-Poly1305 (RFC
8439) 96-bit nonce, Poly1305 key = ChaCha block
counter 0 first 32 bytes, encryption counter 1+,
MAC over AAD||pad||ct||pad||lengths, tag appended;
XSalsa20-Poly1305 secretbox 192-bit nonce, Poly1305
key = keystream bytes 0..32, encryption from offset
32, MAC over ciphertext only, tag prepended. Both
256-bit key, 128-bit tag, compound reuse failure;
secretbox recovery needs nothing beyond the two
ciphertexts (AEAD recovery needs known MAC inputs).
No constant-time claim for the arithmetic.

## XChaCha20 / HChaCha20, extended-nonce angle vs XSalsa20 (v0.31.0)

Boyko chose completing the extended-nonce pair:
XChaCha20/HChaCha20 measured the same way as
XSalsa20 secretbox (v0.30.0). Division of labour as
before: construction traces are his Cryptographer
repo's topic and are not duplicated here
(CRYPTOGRAPHER-OVERLAP.md checked); Cryptographer
credited and cross-linked in UI/CLI/README, no code
copied. Implemented in `src/xchacha.rs` from
draft-arciszewski-xchacha-03 (Arciszewski,
2018-12-18), reusing the shared ChaCha rounds
(`chacha::core_rounds`, extracted this version, no
second round implementation), the RFC 8439 AEAD in
`src/poly1305.rs`, and the v0.28.0 general root
finder.

Specification status, stated plainly: the draft is
an EXPIRED Internet-Draft (expired 2019-06-21), NOT
an RFC; there is no authoritative RFC for XChaCha20.
The construction is nevertheless widely deployed
exactly as specified (libsodium
crypto_aead_xchacha20poly1305_ietf /
crypto_stream_xchacha20, WireGuard, Go
chacha20poly1305.NewX, Monocypher, Tink -- the
draft's own list). The lab implements the draft
text and cross-checks against libsodium; where the
draft and deployments could in principle drift, the
draft vectors below are the anchor.

Construction, exactly. HChaCha20(key, input16)
(draft 2.2): ChaCha state, constants words 0-3, key
words 4-11, the 16-byte input in words 12-15 (the
counter+nonce positions; HChaCha20 has no counter);
20 rounds; NO feed-forward addition; subkey = first
row (words 0-3) || last row (words 12-15)
little-endian. Contrast HSalsa20's output words
0,5,10,15,6,7,8,9 -- whole rows here, diagonal
there, each following its core's layout (the
XSalsa20 paper's proof cares about the choice; the
draft section 3 reduces XChaCha20 to HChaCha20 as a
PRF + ChaCha20 following Bernstein's cascade proof;
cited, not re-proved here). XChaCha20(key, nonce24)
(draft 2.3): subkey = HChaCha20(key, nonce[0..16]),
then IETF ChaCha20 (RFC 8439, 96-bit nonce) under
the subkey with nonce 00000000||nonce[16..24];
draft pseudocode starts the stream at counter 1.
AEAD_XChaCha20_Poly1305 (draft 2): RFC 8439 2.8
AEAD under subkey/derived nonce -- Poly1305 key
from the counter-0 block, encryption from counter
1, MAC over AAD||pad16||ct||pad16||LE lengths,
framing ciphertext||tag (libsodium _ietf layout).
Not secretbox framing: tag covers AAD + ciphertext
+ lengths and is appended, where secretbox tags
the ciphertext only and prepends. Open verifies
before decrypting.

Vectors, all exact in anchors/tests: draft 2.2.1
HChaCha20 (key 00..1f, input 00000009 0000004a
00000000 31415927, subkey 82413b42...26d3ecdc);
draft Appendix A.1/A.3.1 AEAD (key 80..9f, nonce24
404142...5657, AAD 50515253c0c1c2c3c4c5c6c7,
sunscreen plaintext, Poly1305 key 7b191f80...07d5,
ciphertext bd6d179d...b52e, tag c0875924...cf49);
draft Appendix A.2/A.3.2 stream (same key, nonce
last byte 58, counter 1, keystream prefix
29624b4b...; first 64 of the 304 printed bytes
asserted). The AEAD vector and the seeded demo
(seed 2018, AAD "HEADER-2026!") were cross-checked
byte-identical against PyNaCl/libsodium
crypto_aead_xchacha20poly1305_ietf_encrypt
(ciphertext||tag); tool installed only for the
cross-check, not a dependency. All-zero values are
not claimed as published vectors.

Measured reuse (seed 2018, two 48-byte messages --
the same plaintexts as the secretbox case, so the
pair is directly comparable -- same key+24-byte
nonce, same 12-byte AAD): known P1 recovers P2
byte-exact (keystream reuse); the tag covers the
RFC 8439 MAC input, which the attacker
reconstructs (AAD public, lengths visible; 80-byte
MAC input, 5 blocks, degree 4): 15 roots over delta
-4..4, 15 unique, 9 reproducing both tags, 1
clamped, 1 survivor = true r (0936e15c...b37e0),
s exact, 82,524 field muls; chosen third message
"OPEN THE GATE AT ONCE AND LET THE CONVOY THROUGH"
forged under the same AAD and accepted by the real
opener. AAD does not save a reused nonce -- it
authenticates the header, it does not re-key the
MAC. Fresh-nonce control: known-P1 recovery fails,
7 roots, 0 survivors, forgery rejected. Round-trip
exact incl. empty plaintext; tamper ciphertext /
tag / AAD, wrong key and wrong nonce all reject.

Partial reuse (draft 2.1 claim, measured): reusing
only nonce[0..16] (same subkey, tail byte +1) gives
keystream agreement 0.469, known-P1 recovery fails,
0 survivors, forgery rejected; reusing only
nonce[16..24] (prefix byte +1, same derived nonce,
different subkey) gives agreement 0.526, recovery
fails, 0 survivors, forgery rejected. Either half
alone reuses neither keystream nor Poly1305 key;
only the full 192-bit repeat is fatal -- which is
what the birthday bound prices.

Birthday pair, core-computed: XSalsa20 and
XChaCha20 both carry 192-bit nonces, so their
random-nonce collision probabilities are identical
(asserted equal in anchors/tests): at 2^32 messages
both 1.469e-39 (~2^-129), vs Salsa20 64-bit 0.3935
and ChaCha20 96-bit 1.164e-10 (~2^-33); at 2^48
both 6.311e-30. The extended-nonce pair differs
not in nonce arithmetic but in the core cipher:
v0.29.0 measured, same seed/trials/samples, Salsa
avalanche saturation round 4 vs ChaCha round 3 and
round-3 single-bit bias 0.4966 vs 0.0540, bias
death round 4 both (core-referenced constants in
src/xchacha.rs, not re-measured here). HChaCha20
subkey avalanche spot check (512 seeded trials,
same protocol as HSalsa20): one key bit flips mean
128.6/256 subkey bits, one input bit 128.1/256
(ideal 128).

Subkey collision, small scale: a birthday search
over nonce prefixes under one seeded key collides
on a truncated 24-bit HChaCha20 subkey prefix in
6,318 derivations (birthday expectation ~5,134;
full subkeys differ, prefixes agree). Scaled-down
measurement validating the arithmetic: the full
256-bit subkey puts the same event at ~2^128
derivations. Not a subkey attack; related-nonce
security beyond this is the draft section 3 PRF
reduction, cited.

Four variants side by side (core table): Salsa20
stream 64-bit nonce, no tag; ChaCha20-Poly1305
(RFC 8439) 96-bit nonce, tag appended, MAC over
AAD||pad||ct||pad||lengths; XSalsa20-Poly1305
secretbox (NaCl) 192-bit via HSalsa20, tag
prepended, MAC over ciphertext only, Poly1305 key
= keystream 0..32, encryption offset 32;
XChaCha20-Poly1305 (draft) 192-bit via HChaCha20,
tag appended, RFC 8439 MAC input under
subkey/derived nonce. All 256-bit key, 128-bit tag
where present, compound reuse failure where a tag
exists. Scope: reuse is a protocol failure, not a
break of XChaCha20, ChaCha20 or Poly1305 with fresh
nonces; clamp/forgery-bound accounting is
v0.27.0's. No constant-time claim.

## Poly1305 multi-message collapse + truncated tags (v0.32.0)

Boyko chose this angle (menu item after v0.31.0):
what more reused tags buy, and what tag truncation
costs the attacker. Forgery/measurement only, as
before; construction trace stays in Cryptographer,
cross-linked. Implemented in `src/poly1305.rs`
extending the v0.28.0 general root finder; no new
primitive, no copied code.

Multi-message model: N = 2..8 seeded messages
(lengths 32/48/37/64/53/80/29/96 bytes, unequal on
purpose, pair degrees 3/3/4/4/5/2/6 against message
1) under ONE reused one-time key (seed 2005, same
key as the earlier reuse demos). Each added message
i gives the pairwise difference equation against
message 1 over the nine deltas, solved by
gcd(f, x^p - x) + Cantor-Zassenhaus. Three counts
per N: pairwise-only (pair (1,N) alone: roots /
unique / reproducing both / clamped survivors),
root-set intersection over pairs (1,2)..(1,N), and
reproducing-all (pair-(1,2) candidates, s derived
from tag 1, filtered by tags 1..N) with its clamped
subset. Measured (seeded, asserted in anchors):
pairwise unique 17/8/9/8/8/8/8 with exactly 1
clamped survivor at every N; intersection
17 -> 1 at N=3 and 1 thereafter; reproducing-all
7 -> 1 at N=3, then 1; clamped survivors 1 at
every N; cumulative work 589,255 field muls through
N=8. Recovered (r, s) exact, forged tag for a new
message identical to the true tag and accepted.
Different-key control (messages 2..8 under another
key): clamped survivors 0 at every N, reproducing-
all 5 -> 0 at N=3, forgery rejected.
Reading, stated plainly: the collapse is abrupt,
not gradual. The clamp is a ~2^-24 filter on a
random root (2^106 clamped values in a ~2^130
field), so one pair already isolates r in practice;
without the clamp, a spurious candidate reproducing
a third full 128-bit tag it was not solved from has
probability ~2^-128, so N=3 ends the narrowing and
N=4..8 only confirm. Anyone expecting a smooth
candidate-decay curve with full tags is measuring
the wrong regime -- that regime is truncated tags.

Truncated-tag model: only the low t bits of each
tag are observed (u_i). The difference equation
becomes a congruence P1(r) - P2(r) = (u1 - u2) +
K*2^t (mod p), where the unknown integer K absorbs
everything unobserved. Exact range: tag_i =
(P_i + s) mod 2^128 gives P1 - P2 = (tag1 - tag2)
+ delta*2^128, delta in -4..4, and tag1 - tag2 =
(u1 - u2) + h*2^t with |h| <= 2^(128-t) - 1, so
K = h + delta*2^(128-t) satisfies |K| <=
5*2^(128-t) - 1: exactly 10*2^(128-t) - 1 values.
Each K is one polynomial equation; candidates are
the union of roots, filtered by reproducing both
truncated tags (s low bits derived from message 1;
a root can be off by a multiple of p, i.e. 5 mod
2^t -- the same 5k effect as full tags) and by the
clamp. Exact enumeration is measured at SCALED
t = 124/120/116 (labelled scaled; two 32-byte
messages so the quadratic formula applies --
candidate counts are degree-independent in
expectation, work per K grows with degree under the
general solver; square roots via the all-ones
addition chain a^(2^128-1), 135 counted field muls):
t=124: 159 K values, 150 roots/150 unique, 53
reproducing both truncated, 1 clamped reproducing
= true r, 22,250 field muls; t=120: 2,559 K,
2,500/2,500, 1,032 reproducing, 1 clamped = true,
358,200 muls; t=116: 40,959 K, 41,184/41,184,
16,503 reproducing, 1 clamped = true, 5,734,484
muls. Candidate set grows ~x16 per 4 bits removed
(doubling per bit, as the K range dictates); the
clamp still isolates r at scaled sizes because
expected spurious clamped candidates ~2^(106-t)
<< 1 there.
Second instrument, pool filter (constraint-strength
measurement, NOT recovery): 262,144 seeded random
clamped r values, true r inserted by construction
and labelled (a real pool would need 2^106
entries), filtered by the t-bit difference
congruence at scaled t = 8/12/16/20: pool survivors
1,066 / 50 / 4 / 0 against expected pool/2^t =
1,024 / 64 / 4 / 0.25. Pick-a-survivor forgery
probability 1/(survivors incl. inserted true) is
shown against the blind guessing baseline 2^-t;
at pool scale the pick probability is an artefact
of pool size, stated wherever shown.
Extrapolation to real truncations (arithmetic,
labelled -- not measured): expected spurious
clamped candidates consistent with N tags truncated
to t bits ~2^(106-(N-1)t) (each extra message
constrains r by ~t bits against 106 bits of clamped
entropy); K enumeration count 10*2^(128-t)-1;
pick-a-uniform-clamped-candidate forgery
~1/(1 + spurious) against blind guessing 2^-t.
t=96: K range 2^35.3, spurious log2 N=2 +10,
N=3 -86, pick forgery log2 -10.0 vs blind -96.
t=64: K range 2^67.3 (~10^3.8 years at a
hypothetical 10^9 enumerations/s, rate labelled
hypothetical), spurious N=2 +42, N=3 -22, N=8 -342,
pick -42.0 vs blind -64. t=32: K range 2^99.3,
spurious N=2 +74, N=4 +10, N=5 -22, pick -74.0 vs
blind -32 (blind guessing beats candidate-picking
at N=2 -- the candidate set is that large).
t=16: K range 2^115.3, spurious N=2 +90, N=8 -6,
pick -90.0 vs blind -16.
Reading: information vs computation. At t=64 three
tags already pin r in expectation, but this
recovery method needs ~2^67.3 polynomial solves to
find it and the N=2 clamped candidate set itself
has ~2^42 members: truncation defeats enumeration
long before it defeats the information bound, and
recovery by candidate listing is infeasible at
t=64/32/16 for this method. No impossibility claim
is made in general: lattice / hidden-number style
attacks on truncated polynomial MACs are not
modelled here and are not ruled out. Scope: reuse
of a one-time key remains the protocol failure;
with fresh keys nothing here applies, and truncated
tags with fresh keys still guess at 2^-t. No
constant-time claim.

## Nonce-misuse-resistant AEAD contrast (v0.33.0)

Boyko chose the contrast that closes the reuse arc:
every AEAD measured since v0.27.0 (ChaCha20-Poly1305,
XSalsa20 secretbox, XChaCha20-Poly1305) fails
catastrophically on nonce reuse -- known P1 recovers
P2 byte-exact, the Poly1305 one-time key (r, s) is
recovered by root finding, a chosen forgery is
accepted. AES-SIV (RFC 5297) and AES-128-GCM-SIV
(RFC 8452) are built so that reuse degrades
gracefully. Overlap: the AES construction trace is
Boyko's Cryptographer repo; the lab implements
AES-128 from FIPS 197 as a primitive only (computed
S-box from GF(2^8) inverse + affine transform, key
expansion, inverse cipher for the decrypt-direction
check; AES-192/256 variants out of scope, stated --
both AEADs here run AES-128) and measures misuse.
No code copied; Cryptographer cross-linked in
UI/CLI/README/module header.

Constructions, exactly as specified. AES-CMAC
(RFC 4493): subkeys L = AES_K(0), K1 = dbl(L),
K2 = dbl(K1) with Rb = 0x87; K1 for a complete final
block, K2 + 10* padding otherwise. AES-SIV
(AEAD_AES_SIV_CMAC_256): key split K1 || K2;
V = S2V(K1, AD_1..AD_n, plaintext) -- D starts at
CMAC(zero), each AD component dbl/xor-CMAC chained,
final step xorend (plaintext >= 16 B) or
dbl + pad (shorter); CTR under K2 starting at V with
bits 63 and 31 cleared, full 128-bit big-endian
increment; output V || C. Nonce-based use puts the
nonce last in the AD vector (RFC 5297 section 3,
random nonce at least 128 bits); deterministic use
omits it (section 4, key wrapping). Open CTR-
decrypts, recomputes V, releases only on exact
match. POLYVAL (RFC 8452 section 3): GF(2^128),
x^128 + x^127 + x^126 + x^121 + 1, little-endian bit
convention, S_j = dot(S_{j-1} + X_j, H) with
dot(a, b) = a*b*x^-128. The Appendix A GHASH
relation is implemented (GHASH multiplication per
SP 800-38D) and asserted on the RFC worked example
in both directions; its mulX_POLYVAL example prints
...a5f2 where the correct value is ...a572 -- a
known erratum confirmed by the author (CFRG list,
2019), asserted here as corrected, not silently
"fixed" to match. AES-128-GCM-SIV (sections 4-6):
per-nonce record keys AES(key, LE32(counter) ||
nonce)[:8] for counters 0..3 (auth 0,1; encryption
2,3); POLYVAL over padded AAD || padded PLAINTEXT
|| LE64 length block (plaintext, not ciphertext --
the SIV idea: the tag commits to the plaintext
before encryption); tag = AES_enc(POLYVAL xor nonce,
MSB of last byte cleared); CTR initial counter =
tag with that bit set, incrementing the first 32
bits little-endian; output C || tag. Open derives
the unauthenticated plaintext, recomputes the tag,
releases only on exact match (section 9 MUST NOT
release early -- honoured).

Vectors, all exact in anchors/tests: FIPS 197
AES-128 (69c4e0d8..c55a, inverse, zero vector
66e94bd4..2b2e, S-box(0x53) = ed); RFC 4493 CMAC
subkeys + 0/16/40/64-byte examples (0 and 16 bytes
cross-checked identical with OpenSSL 3.0.13
`openssl mac CMAC`); RFC 5297 Appendix A.1
deterministic (CMAC(zero) 0e04dfaf.., V
85632d07c6e8f37f950acd320a2ecc93, C
40c02b9690c4dc04daef7f6afe5c) and A.2 nonce-based
(AD1 + AD2 + nonce, V 7bdb6e3b432667eb06f4d14b
ff2fbd0f, full V||C) -- both cross-checked
identical against OpenSSL 3.0.13 AES-128-SIV via
EVP (ctypes; `openssl enc` refuses AEAD ciphers, so
the EVP route is the one that was run, labelled);
RFC 8452 section 7 field examples, section 8 worked
example (derived keys, POLYVAL ad7fcf0b.., tag
4fbcdeb7e4793f4a1d7e4faa70100af1, sealed
5d349ead..00af1), Appendix A relation, Appendix
C.1 eight AES-128 cases (0/8/12/16/32 B empty AAD,
8/16/32 B with 1-byte AAD; record keys
d9b36027../4004a0dc..). No local GCM-SIV
implementation was available to cross-check
(OpenSSL 3.0.13 has no AES-GCM-SIV cipher, python
cryptography not installed) -- stated plainly; the
RFC vectors are the anchor. Round-trip exact incl.
empty plaintext both schemes; tamper ciphertext /
tag-or-IV / AAD and wrong nonce/key all reject.

Misuse measurement (seed 2019, identical protocol
both schemes, 512 trials, 48-byte messages, same
key + nonce): equality leak asserted -- same
nonce + plaintext + AAD seals byte-identically
under both, and deterministic SIV (no nonce) does
the same by design; that is the leak both RFCs
promise. Different plaintexts under the reused
nonce: synthetic IV/tag differs 512/512 both
schemes; ciphertext-XOR vs plaintext-XOR bit
agreement AES-SIV 0.4993, AES-GCM-SIV 0.5007
(ideal 0.5; ChaCha/Salsa reuse is exactly 1.0000 --
known P1 recovers P2 byte-exact there, ~half the
bits here, i.e. nothing); 1-bit avalanche of the
IV/tag, mean of 128 (ideal 64): AES-SIV plaintext
64.0 / AAD 64.1 / nonce 64.1, AES-GCM-SIV 64.1 /
63.7 / 63.7. Forgery attempts counted against the
real opener, 8 per scheme, 8/8 rejected both:
transplanted tag/IV from the other same-nonce
message, swapped ciphertext, XOR-delta
chosen-message forgery (C3 = C1 xor P1 xor P3 with
tag 1 -- the stream-cipher trick), ciphertext and
tag/IV bit flips, wrong AAD/nonce/key. The Poly1305
root finder is inapplicable by construction, and
the lab says so rather than faking a failed run:
there is no reused polynomial MAC key and no
equation in one unknown; the IV/tag is an AES
output over a plaintext-dependent synthetic IV, so
two tags give no solvable system. Contrast table
(core): ChaCha20-Poly1305 / XSalsa20 secretbox /
XChaCha20-Poly1305 reuse = plaintext + (r, s)
recovery + forgery accepted (v0.27.0-v0.32.0
measured, core-referenced) vs AES-SIV /
AES-GCM-SIV reuse = equality leak only (measured
here).

Honest bounds, same message as the headline.
RFC 8452 section 9: "if a nonce repeats, then the
only security loss is that identical plaintexts
will produce identical ciphertexts" -- but the
quantitative usage bounds at advantage <= 2^-32
(short AAD) shrink with repeat count: random nonces
2^32 messages of 8 GiB (2^48 of 32 MiB, 2^64 of
128 KiB); up to 256 repeats of one nonce 2^29 of
1 GiB; up to 1,024 repeats 2^25 of 1 GiB; and a
fixed nonce as policy is explicitly NOT
recommended, because equality itself is revealed.
So "only equality leaks" is the qualitative
statement; it is not "reuse is free", and this lab
does not claim plaintext recovery bounds beyond
what the RFC states -- there are none in section 9
beyond the advantage bounds above. AES-SIV's
statement (RFC 5297 sections 1.3.2 and 7):
authenticity is retained on reuse and
confidentiality is reduced only to revealing that
the same plaintext and AD were protected under the
same nonce and key; deterministic mode is for
unpredictable plaintexts (key wrapping), where
equality of outputs reveals equality of keys.
Scope: misuse resistance is a safety net for
accidents (bad RNG, VM rollback, multi-encryptor
keys), not a design licence; fresh nonces remain
the requirement both RFCs recommend. No
constant-time claim (S-box table lookups, tag
comparison by equality).

## AES-128-GCM forbidden attack (v0.34.0)

Boyko chose the catastrophic counterpart to the
v0.33.0 misuse-resistant contrast. Overlap
rechecked (CRYPTOGRAPHER-OVERLAP.md): the AES/GCM
construction trace is his Cryptographer repo; the
lab implements AES-128-GCM from NIST SP 800-38D
only as far as Joux's forbidden attack (2006)
needs it, measurement/forgery angle only,
cross-linked UI/CLI/README/module header, no
copied code. Scope stated plainly: AES-128 only
(AES-192/256 out), 96-bit nonce only (other nonce
lengths, where J0 = GHASH_H(nonce || 0^s ||
[len]_64), out), full 128-bit tag (truncated tags
out). Reuses the FIPS 197 AES-128 primitive and
the SP 800-38D GHASH multiplication from
`src/aes_siv.rs` (v0.33.0, anchored against
RFC 8452 Appendix A); new code in `src/gcm.rs`.

Construction (SP 800-38D sections 6.2-6.5):
H = E_K(0^128); J0 = nonce || 0^31 || 1 for a
96-bit nonce; CTR from inc32(J0) (rightmost 32
bits incremented mod 2^32); GHASH_H over padded
AAD || padded ciphertext || [len(AAD)]_64 ||
[len(C)]_64 (bit lengths, big-endian) in
GF(2^128), polynomial x^128 + x^7 + x^2 + x + 1,
SP 800-38D bit-reflected convention (Algorithm 1:
MSB-first strings, R = 11100001 || 0^120);
T = GHASH xor E_K(J0); framing ciphertext || tag;
open verifies before releasing plaintext.

Vectors exact in anchors/tests: McGrew & Viega
GCM specification AES-128 test cases 1-4 --
case 1 empty (tag 58e2fccefa7e3061367f1d57a4e7455a),
case 2 one zero block (ct 0388dace60b6a392f328c2b
971b2fe78, tag ab6e47d42cec13bdf53a67b21257bddf),
case 3 64-byte plaintext (ct 42831ec2...6a0aac97
3d58e091, tag cc15abcc191161501aabab46b8fbac85),
case 4 60-byte plaintext + 20-byte AAD (tag
5bc94fbc3221a5db94fae95ae7121a47). All four
cross-checked identical against OpenSSL 3.0.13
EVP AES-128-GCM (ctypes; `openssl enc` refuses
AEAD), labelled cross-checked. Round-trip exact
incl. empty; tamper ct/tag/AAD and wrong
nonce/key reject: with a fresh nonce GCM is sound
here, the failure is reuse.

The attack. Same key + nonce: CTR keystream
repeats (C1 xor C2 = P1 xor P2, known P1 recovers
P2 byte-exact, XOR agreement exactly 1.0000) and
H and the mask E_K(J0) repeat, so
T1 xor T2 = GHASH_H(msg1) xor GHASH_H(msg2).
Writing each GHASH as a polynomial in H (block i
of k multiplies H^(k-i)), the difference is a
polynomial equation in the single unknown H over
GF(2^128): coefficient of H^p is the xor of the
two messages' blocks at distance p from the end,
constant term T1 xor T2. Blocks align by power,
so unequal lengths/AAD need no special case.
Degree <= GHASH blocks in the longer message
(equal unless leading blocks xor to zero, e.g.
identical first AAD block: the seeded demo has
5 blocks, degree 4). Each root H_c gives a
candidate mask T1 xor GHASH_{H_c}(msg1); a third
message under the same nonce filters candidates
(mask must reproduce its tag); the survivor
forges tags for any ciphertext/AAD under that
nonce (universal forgery for the nonce) and
chosen plaintexts up to the known-keystream
length. The AES key itself is NOT recovered, and
(H, mask) does not forge under a fresh nonce --
measured, not just stated. Identical observations
give the zero polynomial: reported degenerate,
never candidates.

Root finding, adapting the Poly1305 solver's
Cantor-Zassenhaus ideas (v0.28.0) from
GF(2^130-5) to characteristic 2. GHASH blocks map
to the standard polynomial basis by reversing all
128 bits; asserted exact on seeded pairs:
rev(ghash_mul(x, y)) = gf_mul(rev(x), rev(y))
mod x^128+x^7+x^2+x+1, so the equation is
unchanged, only the representation is convenient.
Then g = gcd(f, x^(2^128) - x mod f), computed by
128 Frobenius squarings (product of the distinct
linear factors; repeated roots collapse to one),
split by the trace map: for seeded random a,
gcd(g, sum_i (a x)^(2^i) mod g) keeps exactly the
roots alpha with Tr(a*alpha) = 0. Seeded and
reproducible; work counted in GF(2^128)
multiplications in the core (CLI/WASM/GUI
identical counts).

Measured (seed 2006). Main pair, two 46-byte
messages, 12-byte AAD: degree 4, 2 candidates in
141,505 GF muls, true H among them
c27f05dcc16b540a6e597ca956514482 and mask
951b2767892051d1865f0ce8cf9b19e8; collapse
N=2..6 [2, 1, 1, 1, 1] filtering with messages
3-6 (varied lengths/AAD); chosen-plaintext
forgery "OPEN THE GATE..." accepted by the real
opener, universal forgery (arbitrary 80-byte
ciphertext, different 20-byte AAD, same nonce)
accepted, same (H, mask) under a fresh nonce
rejected, tampered forgery rejected. Unequal
case 64B/20B-AAD vs 37B/5B-AAD: degree 7,
1 candidate, 1 survivor, forgery accepted.
Fresh-nonce control (msg2 under nonce^1):
0 candidates from the random equation, 0
survivors after filtering, forgery rejected,
XOR agreement 0.4620. Constructed degree-8
polynomial (labelled constructed, 8 chosen roots
one repeated): 7 distinct roots recovered exact
in 554,250 muls -- splitting machinery exercised
deterministically.

Candidate counts, honestly: degree is an upper
bound, not the typical count (literature "count
equals number of blocks" is that bound). An
unconditional random polynomial over GF(2^128)
has about one root; conditioning on the true
root H adds about one expected spurious root
(each other alpha is a root with probability
~2^-128, 2^128 choices). Distribution, 64 seeded
trials (fresh key+nonce each, lengths/AAD
cycled incl. empty plaintext and unequal pairs):
124 candidates total (mean 1.94), all 124
reproducing both tags, max 4, exactly-1 in
25/64, true H in candidates 64/64, survivors
exactly-1 after third-message filter 64/64,
forgery accepted 64/64, 6,323,206 GF muls total.
So the third-message filter is the essential
identification step, and multi-message collapse
is abrupt once it is applied (spurious candidate
matches a third tag with probability ~2^-128).
Scaling (equal lengths, 12-byte AAD): 16-byte
messages degree 2, 1 candidate, 33,801 muls;
64-byte degree 5, 3 candidates, 249,921 muls;
256-byte degree 17, 3 candidates, 182,334 muls;
true H recovered each time. Work is dominated by
the 128 Frobenius squarings modulo f (~degree^2
field muls each); candidate count does not grow
with degree beyond the bound.

Contrast, core numbers side by side (prior
outcomes core-referenced, measured in their
versions): AES-128-GCM reuse catastrophic (this
section: XOR agreement 1.0000, H + mask
recovered, universal forgery accepted);
AES-128-GCM-SIV reuse XOR agreement 0.5007,
forgery 8/8 rejected, equality leak only within
RFC 8452 section 9 bounds (v0.33.0); AES-SIV
0.4993, 8/8 rejected (v0.33.0); ChaCha20-Poly1305
reuse plaintext + (r, s) recovered by root
finding over GF(2^130-5) (~9 delta values, clamp
filters, multi-message reproducing-all collapse
7 -> 1 at N=3), forgery accepted
(v0.27.0-v0.32.0); XSalsa20/XChaCha20-Poly1305
same if the 192-bit nonce repeats (v0.30.0/
v0.31.0). The GCM-SIV design lesson is visible in
the machinery: per-nonce record keys + POLYVAL
over plaintext remove the single-unknown equation
entirely. No constant-time claim. Nonce reuse is
a protocol failure, not a break of fresh-nonce
GCM; SP 800-38D section 8 nonce-uniqueness
requirements are the defence.

## AES-GCM other IV lengths + truncated tags (v0.36.0)

Boyko chose scope completion of v0.34.0 (which
stated other nonce lengths and truncated tags out
of scope). Overlap rechecked: measurement/forgery
only, implemented from NIST SP 800-38D, AES/GCM
construction trace stays in Cryptographer,
cross-linked. AES-128 only still.

Other IV lengths (SP 800-38D section 7.1): 96-bit
IV gives J0 = IV || 0^31 || 1; any other length
gives J0 = GHASH_H(IV || 0^(s+64) || [len(IV)]_64),
s padding the IV to a 128-bit multiple. Arbitrary
byte-length IVs supported (gcm_seal_iv/gcm_open_iv);
measured at 64/128/256/480 bits. Vectors:
McGrew-Viega case 5 (64-bit IV cafebabefacedbad,
64-byte plaintext, 20-byte AAD, ct 61353b4c...,
tag 3612d2e7...aaca2fccb) and case 6 (480-bit IV,
ct 8ce24998..., tag 619cc5ae...1699d050) published
exact; 128-bit IV (tag aa76c553...02a95f1) and
256-bit IV (tag fc34ba04...916) values
cross-checked OpenSSL 3.0.13 EVP AES-128-GCM
(EVP_CTRL_GCM_SET_IVLEN) identical, labelled
cross-checked not published. Truncated tags are
MSB_t prefixes: case-4 inputs give t96
5bc94fbc3221a5db94fae95a, t64 5bc94fbc3221a5db,
t32 5bc94fbc, OpenSSL cross-checked.

Reuse at non-96 IVs (seed 2006, same messages as
v0.34.0): J0 derivation depends on H, but equal
(key, IV) still gives equal J0, mask E_K(J0) and
CTR keystream, so T1 xor T2 is the same polynomial
equation in H and NO extra candidates appear; the
attacker recovers (H, mask) without ever computing
J0. Measured: 64-bit IV degree 4, 2 candidates,
collapse [2,1,1,1]; 128-bit 2 candidates [2,1,1,1];
256-bit 1 candidate [1,1,1,1]; 480-bit 4 candidates
[4,1,1,1]; every length survivor = true (H, mask),
known-P1 recovery exact (XOR 1.0000), chosen and
universal forgery accepted by the real opener,
fresh-IV control 0 survivors / forgery rejected.
Distinct IVs colliding in the 128-bit J0 would
give the same mask/keystream and the same attack;
that collision is priced by the 128-bit birthday
row, not constructed here. Longer IVs therefore
do not buy reuse resistance beyond 128 bits, and
shorter IVs repeat sooner (64-bit row).

Truncated tags under reuse. With t-bit tags, two
reused-nonce messages constrain H only through the
first t bits of the tag difference: expected
candidate count ~2^(128-t) (true H plus spurious),
and N messages leave expected spurious
2^(128-(N-1)t). Exact enumeration at SCALED t
(labelled): enumerate all 2^(128-t) completions of
the unknown tag-difference bits, solve each full
equation with the v0.34.0 root finder, keep H
reproducing both truncated tags. t=124: 16
completions, 16 candidates, true H in set,
survivors after third message 1, exactly 1
candidate forges an accepted tag (859,287 GF muls).
t=120: 256 completions, 279 candidates, survivors
1, forgery-accepted candidates 1 (16,333,923 muls).
Monomial construction (labelled; 16-byte messages,
no AAD, GHASH difference (C1 xor C2) H^2, squaring
a bijection): t=116 exactly 4,096/4,096 distinct
candidates, t=112 exactly 65,536/65,536, true H in
both. Pool filter at scaled t=8/16 (262,144 random
H, true H inserted labelled, not recovery; seeded
random varied-length messages -- near-identical
plaintexts make GHASH differences scalar multiples
and constraints correlated, measured in development
and avoided): survivors N=2..6 t8 [1071, 5, 1, 1, 1]
(expected spurious 1024/4/0.016...), t16
[2, 1, 1, 1, 1] (expected 4/0.00006...).
Blind guessing at scaled t (65,536 seeded guesses):
t8 239 successes (expected 256), t12 18 (16),
t16 1 (1) -- exactly 2^-t per guess for a fixed
ciphertext; Ferguson's polynomial-modification
forgery (~blocks/2^t, success leaks H information)
cited, not measured.

Real t, analytic extrapolation labelled (core
trunc_rows): t=128 spurious log2 N=2..6
[0,-128,...] (~1 spurious, unique N=3, v0.34.0
measured); t=96 [32,-64,...] 2^32 candidates at
N=2, candidate-pick forgery 2^-32 vs blind 2^-96,
unique N=3, naive completion enumeration 2^32
infeasible; t=64 [64,0,-64,...] ~2 candidates at
N=3, unique N=4, blind 2^-64; t=32
[96,64,32,0,-32] blind 2^-32 dominates
candidate-pick 2^-96 until N=5 (~2 candidates),
unique N=6. Enumeration infeasibility is about
the naive completion method; no impossibility
claim for smarter list/lattice methods (not
modelled). Information pins H long before naive
enumeration can find it at t=96/64.

Birthday / invocation limits (core-computed
p = 1 - exp(-n(n-1)/2^(b+1))): 64-bit nonce at
2^32 messages p=0.3935; 96-bit at 2^32 1.164e-10
(~2^-33), 2^40 7.629e-6, 2^48 0.3935; 128-bit J0
ceiling at 2^48 1.164e-10; 192-bit (XChaCha20,
v0.31.0) at 2^32 1.469e-39, 2^48 6.311e-30,
2^64 2.711e-20. SP 800-38D guidance cited: tag
lengths 128/120/112/104/96 general, 64/32 only
under Appendix C message-length/invocation caps
(32-bit: 2^22 invocations at 2^5-byte messages
down to 2^11 at 2^10 bytes; 64-bit: 2^32 at
2^15 bytes down to 2^17 at 2^25 bytes); 96-bit IV
recommended, random IVs at least 96 random bits;
at most 2^32 invocations per key for random-IV
and non-96-bit deterministic IV constructions
(collision probability <= 2^-32), cap not applying
to 96-bit deterministic counters, which must
never repeat. Fresh-nonce GCM is not claimed
broken anywhere in this section.

## Reduced-round margin: ChaCha8/12, XChaCha8/12, Salsa20/8/12 (v0.35.0)

Boyko chose reduced-round diffusion/bias measurement
(measurement angle only; construction traces stay in
Cryptographer, cross-linked; implemented from RFC 8439,
Bernstein's Salsa20 spec and draft-arciszewski-xchacha-03
as in v0.26.0/v0.29.0/v0.31.0, no copied code).

Scope fact, verified and corrected: the brief assumed
libsodium's XChaCha12/8 keeps HChaCha20 at 20 rounds.
Checked 2026-12-22, that variant does not exist:
libsodium exports no reduced-round ChaCha/XChaCha at
all (crypto_stream_chacha20[_ietf], crypto_stream_
xchacha20, crypto_aead_xchacha20poly1305_ietf,
crypto_core_hchacha20 -- all 20 rounds; its reduced
exports are crypto_stream_salsa208/2012). The deployed
XChaCha12 definition, Linux kernel/Adiantum (Biggers
2018, crypto/chacha.c), reduces BOTH stages:
`hchacha_block(&state, subctx.key, ctx->nrounds)` then
`subctx.nrounds = ctx->nrounds` with nrounds = 12;
RustCrypto XChaCha8/12 (`hchacha::<R>`) and its
non-standardised XChaCha8/12Poly1305 do the same. So
XChaChaR here = HChaChaR subkey + ChaChaR inner, both
at R rounds (src/xchacha.rs hchacha_rounds/subkey_
rounds/seal_rounds; Poly1305 one-time key from the
ChaChaR counter-0 block, src/poly1305.rs aead_seal_
rounds). The HChaCha20 + ChaChaR hybrid is a labelled
nonstandard contrast only: on draft A.1 inputs its tags
(6aa8ca0e... at 8, 1f817b9f... at 12) differ from the
real XChaCha8/12 tags (8a998abd..., 7e3887c5...), while
its diffusion is indistinguishable by these instruments.

Deployment, cited carefully: ChaCha12 is NOT a TLS/QUIC
variant -- TLS 1.3, QUIC, WireGuard, SSH run
ChaCha20-Poly1305 at 20 rounds. Reduced rounds live in
Adiantum disk/file encryption (XChaCha12, Linux
kernel/Android), PRNGs (ChaCha12 Rust CSPRNG, ChaCha8
Go runtime), libsodium Salsa20/8/12, eSTREAM's
Salsa20/12 portfolio choice, and RustCrypto's
non-standardised reduced-round AEADs. Aumasson, "Too
Much Crypto" (2019), argues 8 rounds suffice; cited as
an argument, not adopted.

Vectors: ChaCha8/12 all-zero blocks exact vs
draft-strombergson-chacha-test-vectors-01 TC1 (expired
draft, labelled; original 64-bit-nonce layout, but the
all-zero state is identical to the IETF layout, so TC1
block 0 pins the lab block function; non-zero draft
cases do not transfer and are not claimed): ChaCha8
3e00ef2f...0cfe42, ChaCha12 9bf49a6a...11326be.
Salsa20/8/12 zero + sequential blocks cross-checked
libsodium crypto_stream_salsa208/2012 identical
(labelled cross-checked). HChaCha8/12 on draft 2.2.1
inputs (753f897b...6badb, 0086ac44...4d5fe) and
XChaCha8/12-Poly1305 on draft A.1 inputs (tags above)
cross-checked against an independent Python
implementation written from the draft/RFC text for this
version, identical; no libsodium reduced AEAD exists to
cross-check against and no published vector is claimed
for them. Round-trip exact at 8/12/20 all families;
AEAD tamper and wrong-round-count opens rejected.

Instruments at v0.26.0/v0.29.0 budgets for
comparability: seed 2008, 512 avalanche trials (one
key bit, mean flipped bits of 512), 16,384 bias samples
per round (nonce bit 0, key unknown, 512 output bits,
per-bit noise floor 0.0117, death = first round below
2x floor; max of 512 noise bits 99% quantile 0.0167), BM 2,200 train / 1,000 predict, LC to 8,000.
XChaCha adaptations stated: 24-byte-nonce trial material
at same seed/budget, bias on both paths -- prefix bit 0
(through HChaChaR) and tail bit 128 (derived nonce,
inner only). HChaChaR subkey avalanche per round 0..20
at v0.31.0 material (seed 2018, 512 trials, ideal
128/256).

Measured (seed 2008): avalanche finals ChaCha8 256.2,
ChaCha12 256.0, ChaCha20 255.8; Salsa20/8 257.3, /12
256.6, /20 255.9; XChaCha8 256.8, XChaCha12 255.6,
XChaCha20 256.7 (ideal 256). Saturation (>=250) ChaCha
r3, Salsa r4 (v0.29.0 reproduced). HChaChaR subkey
avalanche: key bit r1 9.6, r2 80.5, r3 127.6, r8 128.2,
r12 128.1, r20 128.6; input bit r1 5.8, r2 67.5, r3
127.4, r8 127.6, r12 128.5, r20 128.1; saturation
(>=125) round 3 both -- reducing the derivation to
12/8 costs no measurable diffusion. Bias: death
boundary reproduced (ChaCha r3 0.0540, Salsa r3 0.4966;
r4 0.0109/0.0126 below 2x floor 0.0234); finals
ChaCha8 0.0117, ChaCha12 0.0142, ChaCha20 0.0122;
Salsa20/8 0.0140, /12 0.0128, /20 0.0101; XChaCha
prefix 8/12/20 = 0.0139/0.0118/0.0110, tail
0.0132/0.0148/0.0135 -- every final below the 99% max
of 512 noise bits (0.0167) on every path, i.e. what
noise alone gives. BM/LC spots at 8/12/20 all families:
LC 8000 -> 3,999-4,001 (~N/2), BM prediction
48.1-53.8% (chance), weight ~0.500, lag bias <=0.0025.

Margin table (core-generated, src/reduced.rs
margin_rows): rounds beyond saturation / bias death --
ChaCha8 +5/+4, ChaCha12 +9/+8, ChaCha20 +17/+16;
Salsa20/8 +4/+4, /12 +8/+8, /20 +16/+16; XChaCha8
+5/+4, XChaCha12 +9/+8, XChaCha20 +17/+16 (XChaCha
inherits the ChaCha core saturation/death, finals
measured directly on both paths). Interpretation
narrow: margin against THESE instruments (mean
avalanche, one-difference single-bit bias, BM/LC).
Published attacks use chosen differences, parities and
enormous data -- ChaCha7 differential-linear ~2^207
(Dey-Garai-Maitra/Dey 2023, 1 round below the 8-round
variants, 5 below 12, 13 below 20) and Salsa20/8 key
recovery (Aumasson et al. 2008, at the /8 round count,
infeasible data/time) cited, not claimed, not
reproduced. Nothing here touches deployed
ChaCha20/XChaCha20/Salsa20/20, and "instruments see
nothing at 8" is not "8 is as safe as 20".

## Puzzle game

Seeded generator; difficulty 1: known rotors/rings/start, unknown
plugboard (5 pairs, 260 chars). Difficulty 2: known order+rings, unknown
start+plugboard (8 pairs, 460 chars) — hill-climbing territory.
Difficulty 3: full unknown with a 12-letter crib (10 pairs, 700 chars) —
Bombe/hill-climbing. Checking is done by the core (plaintext match %,
component matches); hints reveal order, rings/start, a plug pair, plaintext
opening. Score in the UI from time and hints.

## Multiplayer attack races (v0.38.0)

Honest scope: **no server, no online play.** Two multiplayer forms
that need none: (1) local hot-seat / pass-and-play -- 2-4 named
players on one device take turns submitting guessed settings against
the same intercept, hints cost points, standings table ranks by
points then time; (2) asynchronous challenge codes -- `RACE1-<seed
hex>-<diff>-<checksum>` regenerates the identical ciphertext, crib
and givens on any surface (CLI/GUI/browser/space), so players race
the same intercept at different times and compare `RACER1-...`
result codes (seed/diff/points/secs/hints + checksum). Checksums
catch typos; they are **not anti-cheat** and result codes are an
honour system, labelled as such in UI/CLI/docs. On the public page
the share link is `#race=<code>`; inside a hosted shell whose
address is not shareable the copy button copies the code only and
says so.

Challenges reuse the seeded puzzle generator (difficulty 1: known
rotors/rings/start, 5 plug pairs, 260 chars; 2: known order+rings,
8 pairs, 460 chars; 3: reflector + crib only, 10 pairs, 700 chars)
with a 16-letter crib given at every difficulty so the Bombe bot
has its menu. Scoring is deterministic core arithmetic: 10 points
per plaintext-match percent - 2/second - 100/hint, floored at 0
(exact cases anchored: 100%/0s/0h = 1000, 100%/60s/1h = 780,
50%/10s/0h = 480). Match % is a referee number computed against
the true plaintext after submission; neither humans nor bots see
the truth beforehand, but the score itself is oracle feedback --
stated, since a submitted-settings score necessarily leaks how
close the guess was.

Bot opponents run the lab's real attacks on the same givens, in
chunked core calls with progress/cancel in the UI (JS transports
candidates/stops; all scoring stays in Rust):
- **Hill-climb bot**: plugboard climb from an empty plugboard at
  difficulty 1 (before v0.38.12 it started from the true plugboard,
  D173; 200/200 seeds still 100%); conditional-
  IoC screen of all 17,576 positions + refine of the top 8 at
  difficulty 2; out of scope at difficulty 3 (known order+rings
  required; unknown rings measured failing in v0.10.0) -- it
  declares that instead of faking a run.
- **Bombe bot**: crib menu + diagonal-board test; known order+rings
  sweep chunked by left-rotor window (26 chunks) at difficulties
  1-2, full unknown order+rings search chunked by 10-order slices
  (6 chunks, 50,618,880 trajectory candidates) at difficulty 3;
  stops are transported back to the core checking-machine finish
  (plugboard completion + climb / existing triage).
- **Annealing bot**: 8 seeded simulated-annealing restarts x 12,000
  iterations (plugboard swaps; + start moves at difficulty >= 2;
  + ring/order moves at difficulty 3) with plugboard-climb polish.
  Deterministic in (seed, diff, restart) -- anchored identical
  repeat outcomes.

Every bot starts from `givens_settings` (the known fields for the
difficulty, defaults elsewhere, identity plugboard); difficulty 3's
givens state that the rotors are drawn from I-V, as the bots assume.
Race hints (v0.38.12) reveal only what the givens withhold, one item
each: difficulty 3 rotor order, rings, start; difficulty 2 start;
then one plugboard pair per hint (5 / 9 / 13 hints at difficulty
1 / 2 / 3), and stop uncharged when used up (before, the race reused
the puzzle tab's hints, so at difficulty 1 the first two repeated
givens at -100 each). Hot-seat timing restarts at each submission,
so a player is timed on their own turn. Score inputs are clamped
(match 0-100, time >= 0), and the result code records the same
clamped time.

Checksum: the low 16 bits of FNV-1a are a bijection of the 16-bit
state per input byte, so any change confined to one byte of the
hashed input (one seed hex digit, the difficulty) is always caught;
measured 0 misses over 3,391,005 single-character substitutions and
169,098 adjacent transpositions of challenge codes (12,000 codes),
and 2,898,608 digit substitutions of result codes. A multi-byte
change passes with probability about 2^-16.

Seeded reproducibility anchors: same seed/code gives identical
cipher/settings, code and result-code round-trips with tamper
rejection, scoring exact cases, annealing restart determinism,
Bombe stop transport round-trip. Bot match/time numbers are
measured per run and printed by `enigma race bots`; wall times on
the throttled VM are not comparable to a desktop.

Measured bot race, seed 7 (native release, throttled VM; referee
match %): difficulty 1 -- hill-climb 100.0% (0.01 s), Bombe 100.0%
(1 stop / 17,576, 0.08 s), annealing 100.0% (8 restarts, 61,812
evals, 0.56 s). Difficulty 2 -- hill-climb 100.0% (0.23 s), Bombe
100.0% (1 stop, 0.07 s), annealing 4.3% (76,537 evals, 0.95 s:
start+plugboard annealing at this budget does not find the start).
Difficulty 3 -- Bombe full search 100.0% (59 stop positions /
50,618,880 candidates, 565 expanded, 17.8 s native; WASM chunks
slower, progress/cancel provided), annealing 5.3% (90,749 evals),
hill-climb declared out of scope. (Annealing figures re-measured
in v0.38.1 after a plugboard-move fix, and again in v0.38.2
after the seed fix: the v0.38.0 move broke
reciprocity whenever it touched an unplugged letter; difficulty
1 is unaffected, 2 and 3 moved from 4.3% and 6.9%.) The race is therefore honest
about attack scope: crib + Bombe wins everywhere, hill-climb wins
where its givens hold, annealing only where the core is known.
Seeds 1-20 (v0.38.12): hill-climb and Bombe 100% on all 20 at
difficulties 1 and 2; annealing 100% on 19 of 20 at difficulty 1
(seed 15: 10.4%) and at most 6.5% at difficulty 2.
