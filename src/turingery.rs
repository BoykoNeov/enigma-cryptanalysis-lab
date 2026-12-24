//! Turingery / wheel-breaking: recover the Lorenz pin patterns themselves
//! from a stretch of raw keystream, closing v0.5.0's caveat that the
//! Colossus attack assumed patterns known.
//!
//! Input: keystream K = chi xor psi (5-bit characters), obtained either
//! from a depth once both plaintexts are recovered (K = C xor P) or, in
//! the laboratory form used by the demo, from known plaintext. Wheel
//! sizes are assumed known (Tutte's structure deduction); patterns and
//! starts are unknown. Recovered patterns are in "message coordinates":
//! pin[r] is the pin showing at keystream position t = r (chi), after
//! r psi steps (psi), at t = r (mu61) or after r mu61-active advances
//! (mu37). With all starts zero the recovered machine regenerates the
//! keystream, which is the exactness check. Rotation relative to the
//! physical wheel is unknowable from keystream alone and irrelevant:
//! the Colossus attack searches starts anyway.
//!
//! Method, stage by stage:
//! 1. Chi delta patterns (Turingery proper, in essence): delta-K at
//!    impulse j equals delta-chi_j xor delta-psi_j, and delta-psi_j is
//!    a dot whenever psi stands still (~51% of characters in SZ40) and
//!    about half the time when it moves (adjacent psi pins agree ~49%),
//!    so delta-K_j agrees with the true delta-chi_j about 75% of the
//!    time (measured 0.752 over 100 seeds). Delta-chi_j is periodic with
//!    the wheel size, so a majority vote per residue class recovers it;
//!    a local search then maximises the number of t where the whole
//!    delta-K vector equals delta-chi (the no-step characters), which
//!    fixes the remaining delta pins. Integrating the delta pattern
//!    gives pins up to complement; odd wheels are resolved by the
//!    active-pin count (floor(size/2) active in the lab model).
//! 2. Psi stream = K xor chi. The step indicator y_t = [psi changes
//!    after t] equals the true psi-step decision except when psi steps
//!    to an identical pin vector (~3% of steps, measured 0.028).
//! 3. Mu61 pattern (modern reconstruction, labelled): if the mu61 pin
//!    at t is inactive, mu37 does not advance, so the step decision
//!    repeats: y_t = y_{t+1}. If active, mu37 advances and the decision
//!    changes when adjacent mu37 pins differ (2*18*19/(37*36) = 0.51).
//!    Transition rate of y per residue class mod 61 therefore separates
//!    active from inactive mu61 pins (measured 0.525 vs 0.027 over 100
//!    seeds; threshold 0.20).
//! 4. Mu37 pattern: with mu61 known, mu37 position is known up to
//!    rotation; any observed step at a residue proves that pin active.
//! 5. Psi patterns: steps are then known exactly, and psi pin votes per
//!    residue are unanimous when the earlier stages are exact.
//! Complement ambiguity: complementing chi_j and psi_j jointly leaves
//! the keystream unchanged, so per-impulse complement is resolved by
//! the psi active-pin count (all psi sizes are odd). Chi4 (26 pins,
//! even) is resolved the same way through psi4. An alternating
//! refinement (psi model -> chi pin re-vote -> mu/psi stage), guarded
//! by regenerated-keystream match, repairs short-keystream errors.
//!
//! SZ42A limitation: psi fails to step only when mu37 is inactive AND
//! the chi2 pin one back is active. Deltas where that limitation pin
//! is inactive force a psi step and carry no chi information; chi2
//! delta pins following an inactive pin are therefore invisible to
//! the delta vote. The pipeline still runs (limitation-masked counts)
//! but chi recovery is only partial at demo lengths -- measured and
//! stated, not hidden. That is the limitation doing the job it was
//! introduced for. SZ42B (psi1 in the limitation) is not supported.

use crate::lorenz::*;

#[derive(Clone, Debug)]
pub struct WheelRecovery {
    /// Recovered patterns in message coordinates (starts all zero).
    pub pins: LorenzPins,
    /// Per chi wheel, per delta pin: |votes1 - votes0| / votes.
    pub chi_delta_conf: Vec<Vec<f64>>,
    /// Fraction of deltas where delta-K equals recovered delta-chi.
    pub delta_match_frac: f64,
    /// Mu61 y-transition rate per residue (the separating statistic).
    pub mu61_trans_rate: Vec<f64>,
    pub mu61_samples: Vec<usize>,
    /// Fraction of the input keystream regenerated exactly by the
    /// recovered machine at zero starts. 1.0 = patterns exact up to
    /// the stated ambiguities.
    pub key_match_frac: f64,
    pub refine_iters: usize,
}

fn chi_delta_vote(key: &[u8]) -> (Vec<Vec<u8>>, Vec<Vec<f64>>) {
    let n = key.len();
    let mut deltas = Vec::new();
    let mut confs = Vec::new();
    for j in 0..5 {
        let s = CHI_SIZES[j];
        let bit = 4 - j;
        let mut votes = vec![[0usize; 2]; s];
        for t in 0..n.saturating_sub(1) {
            votes[t % s][(((key[t] ^ key[t + 1]) >> bit) & 1) as usize] += 1;
        }
        let mut delta: Vec<u8> = votes
            .iter()
            .map(|v| if v[1] > v[0] { 1 } else { 0 })
            .collect();
        let conf: Vec<f64> = votes
            .iter()
            .map(|v| {
                let tot = (v[0] + v[1]).max(1) as f64;
                (v[1] as f64 - v[0] as f64).abs() / tot
            })
            .collect();
        // Delta pattern around a wheel has even parity; if the vote
        // breaks it, flip the least confident delta pin.
        if delta.iter().sum::<u8>() % 2 == 1 {
            let r = (0..s)
                .min_by(|&a, &b| conf[a].total_cmp(&conf[b]))
                .unwrap();
            delta[r] ^= 1;
        }
        deltas.push(delta);
        confs.push(conf);
    }
    (deltas, confs)
}

/// Local search over chi delta pins maximising delta-K = delta-chi
/// matches on informative deltas (all deltas in SZ40; limitation-pin
/// active deltas in SZ42A, where psi stepping is mu37-governed).
fn delta_hillclimb(key: &[u8], deltas: &mut [Vec<u8>], informative: &[bool]) -> f64 {
    let n = key.len().saturating_sub(1);
    let dk: Vec<u8> = (0..n).map(|t| key[t] ^ key[t + 1]).collect();
    let mut dchi: Vec<u8> = (0..n)
        .map(|t| {
            let mut v = 0u8;
            for j in 0..5 {
                v |= deltas[j][t % CHI_SIZES[j]] << (4 - j);
            }
            v
        })
        .collect();
    let mut matched: Vec<bool> = (0..n).map(|t| dk[t] == dchi[t]).collect();
    for _ in 0..24 {
        let mut improved = false;
        for j in 0..5 {
            let s = CHI_SIZES[j];
            let bit = 1u8 << (4 - j);
            for r in 0..s {
                let mut gain: i64 = 0;
                let mut t = r;
                while t < n {
                    if informative[t] {
                        gain += (dk[t] == (dchi[t] ^ bit)) as i64 - matched[t] as i64;
                    }
                    t += s;
                }
                if gain > 0 {
                    let mut t = r;
                    while t < n {
                        dchi[t] ^= bit;
                        matched[t] = dk[t] == dchi[t];
                        t += s;
                    }
                    deltas[j][r] ^= 1;
                    improved = true;
                }
            }
        }
        if !improved {
            break;
        }
    }
    let inf: Vec<usize> = (0..n).filter(|&t| informative[t]).collect();
    if inf.is_empty() {
        return 0.0;
    }
    inf.iter().filter(|&&t| matched[t]).count() as f64 / inf.len() as f64
}

fn integrate_chi(deltas: &[Vec<u8>]) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    for j in 0..5 {
        let s = CHI_SIZES[j];
        let mut delta = deltas[j].clone();
        if delta.iter().sum::<u8>() % 2 == 1 {
            // Restore even parity by flipping the last cross; the
            // refinement stage repairs any damage this does.
            if let Some(r) = (0..s).rev().find(|&r| delta[r] == 1) {
                delta[r] = 0;
            }
        }
        let mut pat = vec![0u8; s];
        for r in 0..s - 1 {
            pat[r + 1] = pat[r] ^ delta[r];
        }
        // Complement resolution for odd wheels by active-pin count.
        if s % 2 == 1 && pat.iter().filter(|&&p| p == 1).count() > s / 2 {
            for p in pat.iter_mut() {
                *p ^= 1;
            }
        }
        out.push(pat);
    }
    out
}

struct MuPsiStage {
    pins: LorenzPins,
    steps: Vec<usize>,
    mu61_trans_rate: Vec<f64>,
    mu61_samples: Vec<usize>,
}

/// Given chi patterns (message coordinates), recover mu61, mu37 and psi
/// patterns. See module docs for the statistics.
fn mu_psi_stage(key: &[u8], chi_pat: &[Vec<u8>], model: LorenzModel) -> MuPsiStage {
    let n = key.len();
    let chi_stream: Vec<u8> = (0..n)
        .map(|t| {
            let mut v = 0u8;
            for j in 0..5 {
                v |= chi_pat[j][t % CHI_SIZES[j]] << (4 - j);
            }
            v
        })
        .collect();
    let psi_stream: Vec<u8> = key.iter().zip(chi_stream.iter()).map(|(k, c)| k ^ c).collect();
    let y: Vec<u8> = (0..n.saturating_sub(1))
        .map(|t| (psi_stream[t] != psi_stream[t + 1]) as u8)
        .collect();
    // Limitation pin at t (SZ42A): chi2 pin one position back.
    let lim: Vec<u8> = (0..n)
        .map(|t| match model {
            LorenzModel::Sz42a => chi_pat[1][(t + CHI_SIZES[1] - 1) % CHI_SIZES[1]],
            _ => 0,
        })
        .collect();
    // Mu61 by y-transition rate per residue. In SZ42A only pairs where
    // the limitation pin is active at both t and t+1 are informative
    // (there the step decision is mu37's; otherwise psi steps forced).
    let mut mu61 = vec![0u8; 61];
    let mut mu61_trans_rate = vec![0.0f64; 61];
    let mut mu61_samples = vec![0usize; 61];
    for r in 0..61 {
        let (mut trans, mut tot) = (0usize, 0usize);
        let mut t = r;
        while t + 1 < y.len() {
            if model != LorenzModel::Sz42a || (lim[t] == 1 && lim[t + 1] == 1) {
                tot += 1;
                if y[t] != y[t + 1] {
                    trans += 1;
                }
            }
            t += 61;
        }
        mu61_samples[r] = tot;
        mu61_trans_rate[r] = trans as f64 / tot.max(1) as f64;
        mu61[r] = (mu61_trans_rate[r] > 0.2) as u8;
    }
    // Mu37 position (up to rotation): advances when mu61 pin active.
    let mut a_pos = vec![0usize; n];
    for t in 0..n.saturating_sub(1) {
        a_pos[t + 1] = a_pos[t] + mu61[t % 61] as usize;
    }
    // Mu37 pins: an observed step at a residue (on a mu37-governed
    // character) proves the pin active; no step ever observed means
    // inactive (false negatives need psi to step to an identical
    // vector at every visit, ~ 0.03^visits).
    let mut mu37 = vec![0u8; 37];
    for t in 0..y.len() {
        if y[t] == 1 && (model != LorenzModel::Sz42a || lim[t] == 1) {
            mu37[a_pos[t] % 37] = 1;
        }
    }
    // Exact psi steps under the recovered motor patterns.
    let mut steps = vec![0usize; n];
    for t in 0..n.saturating_sub(1) {
        let step = match model {
            LorenzModel::Sz42a => !(mu37[a_pos[t] % 37] == 0 && lim[t] == 1),
            _ => mu37[a_pos[t] % 37] == 1,
        };
        steps[t + 1] = steps[t] + step as usize;
    }
    // Psi patterns by vote per residue (unanimous when exact).
    let mut psi_pat: Vec<Vec<u8>> = Vec::new();
    for j in 0..5 {
        let s = PSI_SIZES[j];
        let bit = 4 - j;
        let mut votes = vec![[0usize; 2]; s];
        for t in 0..n {
            votes[steps[t] % s][((psi_stream[t] >> bit) & 1) as usize] += 1;
        }
        psi_pat.push(
            votes
                .iter()
                .map(|v| if v[1] > v[0] { 1 } else { 0 })
                .collect(),
        );
    }
    // Complement resolution per impulse via psi active-pin count
    // (joint chi+psi flip leaves the keystream unchanged).
    let mut chi_out: Vec<Vec<u8>> = chi_pat.to_vec();
    for j in 0..5 {
        if psi_pat[j].iter().filter(|&&p| p == 1).count() > PSI_SIZES[j] / 2 {
            for p in psi_pat[j].iter_mut() {
                *p ^= 1;
            }
            for p in chi_out[j].iter_mut() {
                *p ^= 1;
            }
        }
    }
    // SZ42A: the chi2 complement is not free (it flips the limitation
    // pin); enforce the active-pin count on chi2, flipping psi2 with
    // it to preserve the keystream at fixed steps.
    if model == LorenzModel::Sz42a
        && chi_out[1].iter().filter(|&&p| p == 1).count() > CHI_SIZES[1] / 2
    {
        for p in chi_out[1].iter_mut() {
            *p ^= 1;
        }
        for p in psi_pat[1].iter_mut() {
            *p ^= 1;
        }
    }
    MuPsiStage {
        pins: LorenzPins {
            chi: chi_out,
            psi: psi_pat,
            mu: vec![mu61, mu37],
        },
        steps,
        mu61_trans_rate,
        mu61_samples,
    }
}

fn regenerated_match(pins: &LorenzPins, model: LorenzModel, key: &[u8]) -> f64 {
    let settings = LorenzSettings {
        model,
        p5: false,
        chi_start: [0; 5],
        psi_start: [0; 5],
        mu_start: [0; 2],
    };
    let ks = lorenz_keystream(pins, &settings, key.len(), None);
    ks.key
        .iter()
        .zip(key.iter())
        .filter(|(a, b)| a == b)
        .count() as f64
        / key.len().max(1) as f64
}

/// Recover all twelve pin patterns from a keystream stretch.
/// SZ40 exact at a few thousand characters; SZ42A partial (see docs).
/// SZ42B is treated as SZ42A stepping here and will not recover --
/// callers should refuse it (the protocol and CLI do).
pub fn recover_wheels(key: &[u8], model: LorenzModel) -> WheelRecovery {
    let n = key.len();
    let (mut deltas, chi_delta_conf) = chi_delta_vote(key);
    // Delta hill-climb; SZ42A masks to limitation-active deltas and
    // re-derives the mask from the current chi2 pattern a few times.
    let mut delta_match_frac = 0.0;
    let outer = if model == LorenzModel::Sz42a { 3 } else { 1 };
    let mut chi_pat = integrate_chi(&deltas);
    for _ in 0..outer {
        let informative: Vec<bool> = (0..n.saturating_sub(1))
            .map(|t| match model {
                LorenzModel::Sz42a => {
                    chi_pat[1][(t + CHI_SIZES[1] - 1) % CHI_SIZES[1]] == 1
                }
                _ => true,
            })
            .collect();
        delta_match_frac = delta_hillclimb(key, &mut deltas, &informative);
        chi_pat = integrate_chi(&deltas);
    }
    // Mu/psi stage plus guarded alternating refinement.
    let mut best: Option<(MuPsiStage, f64)> = None;
    let mut refine_iters = 0usize;
    for it in 0..5 {
        refine_iters = it;
        let stage = mu_psi_stage(key, &chi_pat, model);
        let m = regenerated_match(&stage.pins, model, key);
        if best.as_ref().map(|(_, bm)| m > *bm).unwrap_or(true) {
            best = Some((stage, m));
        }
        // The last pass has no later stage to feed: skip its re-vote.
        if m >= 0.999 || it == 4 {
            break;
        }
        // Psi model stream -> chi pin re-vote per residue.
        let stage = &best.as_ref().unwrap().0;
        let psi_model: Vec<u8> = (0..n)
            .map(|t| {
                let mut v = 0u8;
                for j in 0..5 {
                    v |= stage.pins.psi[j][stage.steps[t] % PSI_SIZES[j]] << (4 - j);
                }
                v
            })
            .collect();
        let mut new_chi: Vec<Vec<u8>> = Vec::new();
        for j in 0..5 {
            let s = CHI_SIZES[j];
            let bit = 4 - j;
            let mut votes = vec![[0usize; 2]; s];
            for t in 0..n {
                votes[t % s][(((key[t] ^ psi_model[t]) >> bit) & 1) as usize] += 1;
            }
            new_chi.push(
                votes
                    .iter()
                    .map(|v| if v[1] > v[0] { 1 } else { 0 })
                    .collect(),
            );
        }
        if new_chi == chi_pat {
            break;
        }
        chi_pat = new_chi;
    }
    let (stage, key_match_frac) = best.unwrap();
    WheelRecovery {
        pins: stage.pins,
        chi_delta_conf,
        delta_match_frac,
        mu61_trans_rate: stage.mu61_trans_rate,
        mu61_samples: stage.mu61_samples,
        key_match_frac,
        refine_iters,
    }
}

#[derive(Clone, Debug, Default)]
pub struct PinScore {
    pub chi_correct: usize,
    pub chi_total: usize,
    pub chi_delta_correct: usize,
    pub psi_correct: usize,
    pub psi_total: usize,
    pub mu61_correct: usize,
    pub mu37_correct: usize,
}

impl PinScore {
    pub fn all_exact(&self) -> bool {
        self.chi_correct == self.chi_total
            && self.psi_correct == self.psi_total
            && self.mu61_correct == 61
            && self.mu37_correct == 37
    }
    pub fn mu_correct(&self) -> usize {
        self.mu61_correct + self.mu37_correct
    }
}

/// Score recovered patterns against the truth, in message coordinates.
/// Each chi and psi pattern is scored against the truth or its
/// complement, whichever matches more (so a random pattern scores at
/// least half its pins). That is looser than the joint chi_j+psi_j
/// ambiguity, but `all_exact` still implies the keystream regenerates:
/// recovery derives psi from K xor chi, so the two flips always travel
/// together (checked on 480 seeded recoveries, D171). Mu patterns have
/// no complement freedom.
pub fn score_recovery(
    true_pins: &LorenzPins,
    true_starts: &LorenzSettings,
    rec: &LorenzPins,
) -> PinScore {
    let mut sc = PinScore::default();
    for j in 0..5 {
        let s = CHI_SIZES[j];
        let truth: Vec<u8> = (0..s)
            .map(|r| true_pins.chi[j][(true_starts.chi_start[j] + r) % s])
            .collect();
        let plain = (0..s).filter(|&r| rec.chi[j][r] == truth[r]).count();
        sc.chi_correct += plain.max(s - plain);
        sc.chi_total += s;
        let true_delta: Vec<u8> = (0..s).map(|r| truth[r] ^ truth[(r + 1) % s]).collect();
        sc.chi_delta_correct += (0..s)
            .filter(|&r| (rec.chi[j][r] ^ rec.chi[j][(r + 1) % s]) == true_delta[r])
            .count();
    }
    for j in 0..5 {
        let s = PSI_SIZES[j];
        let truth: Vec<u8> = (0..s)
            .map(|r| true_pins.psi[j][(true_starts.psi_start[j] + r) % s])
            .collect();
        let plain = (0..s).filter(|&r| rec.psi[j][r] == truth[r]).count();
        sc.psi_correct += plain.max(s - plain);
        sc.psi_total += s;
    }
    sc.mu61_correct = (0..61)
        .filter(|&r| rec.mu[0][r] == true_pins.mu[0][(true_starts.mu_start[0] + r) % 61])
        .count();
    sc.mu37_correct = (0..37)
        .filter(|&r| rec.mu[1][r] == true_pins.mu[1][(true_starts.mu_start[1] + r) % 37])
        .count();
    sc
}

/// True pattern of one wheel in message coordinates (demo reveal).
pub fn true_wheel_message_coords(
    true_pins: &LorenzPins,
    true_starts: &LorenzSettings,
    kind: &str,
    j: usize,
) -> Vec<u8> {
    match kind {
        "chi" => (0..CHI_SIZES[j])
            .map(|r| true_pins.chi[j][(true_starts.chi_start[j] + r) % CHI_SIZES[j]])
            .collect(),
        "psi" => (0..PSI_SIZES[j])
            .map(|r| true_pins.psi[j][(true_starts.psi_start[j] + r) % PSI_SIZES[j]])
            .collect(),
        "mu61" => (0..61)
            .map(|r| true_pins.mu[0][(true_starts.mu_start[0] + r) % 61])
            .collect(),
        _ => (0..37)
            .map(|r| true_pins.mu[1][(true_starts.mu_start[1] + r) % 37])
            .collect(),
    }
}

#[derive(Clone, Debug)]
pub struct TuringeryTrialRow {
    pub len: usize,
    pub exact_days: usize,
    pub trials: usize,
    pub chi_correct: usize,
    pub chi_total: usize,
    pub psi_correct: usize,
    pub psi_total: usize,
    pub mu_correct: usize,
    pub mu_total: usize,
}

/// Seeded accuracy-vs-keystream-length trials.
pub fn turingery_trials(
    seed: u64,
    model: LorenzModel,
    lengths: &[usize],
    trials: usize,
) -> Vec<TuringeryTrialRow> {
    lengths
        .iter()
        .map(|&len| {
            let mut row = TuringeryTrialRow {
                len,
                exact_days: 0,
                trials,
                chi_correct: 0,
                chi_total: 0,
                psi_correct: 0,
                psi_total: 0,
                mu_correct: 0,
                mu_total: 0,
            };
            for t in 0..trials {
                let s = seed.wrapping_add(1000 * len as u64 + t as u64);
                let pins = generate_pins(s);
                let settings = demo_settings(s, model, false);
                let ks = lorenz_keystream(&pins, &settings, len, None);
                let rec = recover_wheels(&ks.key, model);
                let sc = score_recovery(&pins, &settings, &rec.pins);
                if sc.all_exact() {
                    row.exact_days += 1;
                }
                row.chi_correct += sc.chi_correct;
                row.chi_total += sc.chi_total;
                row.psi_correct += sc.psi_correct;
                row.psi_total += sc.psi_total;
                row.mu_correct += sc.mu_correct();
                row.mu_total += 98;
            }
            row
        })
        .collect()
}

#[derive(Clone, Debug)]
pub struct TuringeryDemo {
    pub true_pins: LorenzPins,
    pub key_settings: LorenzSettings,
    pub key: Vec<u8>,
    pub recovery: WheelRecovery,
    pub score: PinScore,
    /// Fresh message, same patterns, new starts.
    pub fresh_settings: LorenzSettings,
    pub fresh_plain: Vec<u8>,
    pub fresh_cipher: Vec<u8>,
    /// Colossus attack on the fresh message using recovered patterns only.
    pub attack_recovered: LorenzAttack,
    pub fresh_match_pct: f64,
    /// 1+2 peak on the fresh message with true patterns (comparison).
    pub true_peak: u32,
    pub true_peak_frac: f64,
    /// Pattern-change negative control: fresh message under different
    /// patterns, counted with the recovered (stale) patterns.
    pub stale_peak: u32,
    pub stale_peak_frac: f64,
    pub stale_mean: f64,
    pub stale_sd: f64,
}

/// End-to-end: keystream of `key_len` -> recover patterns -> attack a
/// fresh `msg_len` message (same patterns, new starts) with recovered
/// patterns only; stale-pattern control alongside.
pub fn turingery_demo(
    seed: u64,
    model: LorenzModel,
    key_len: usize,
    msg_len: usize,
) -> TuringeryDemo {
    let true_pins = generate_pins(seed);
    let key_settings = demo_settings(seed, model, false);
    let ks = lorenz_keystream(&true_pins, &key_settings, key_len, None);
    let recovery = recover_wheels(&ks.key, model);
    let score = score_recovery(&true_pins, &key_settings, &recovery.pins);
    // Fresh message: same patterns, new starts, different plaintext.
    let fresh_settings = demo_settings(seed ^ 0x4652_4553_4800_0001, model, false);
    let fresh_plain = german_plain(
        msg_len,
        crate::machine::seed_offset(seed, 271, 12345, corpus_plain_len()),
    );
    let fresh_cipher = lorenz_encipher(&true_pins, &fresh_settings, &fresh_plain);
    let attack_recovered = lorenz_attack(&recovery.pins, model, &fresh_cipher);
    let matches = attack_recovered
        .plain
        .iter()
        .zip(fresh_plain.iter())
        .filter(|(a, b)| a == b)
        .count();
    let fresh_match_pct = 100.0 * matches as f64 / fresh_plain.len().max(1) as f64;
    let c_true = count12_model(&true_pins, model, &fresh_cipher);
    // Pattern change: Germans reset pin patterns periodically (cadence
    // is labelled narrative in docs); recovered patterns expire.
    let stale_pins = generate_pins(seed ^ 0x5354_414C_4500_0002);
    let stale_settings = demo_settings(seed ^ 0x5354_414C_4500_0003, model, false);
    let stale_plain = german_plain(
        msg_len,
        crate::machine::seed_offset(seed, 389, 777, corpus_plain_len()),
    );
    let stale_cipher = lorenz_encipher(&stale_pins, &stale_settings, &stale_plain);
    let c_stale = count12_model(&recovery.pins, model, &stale_cipher);
    TuringeryDemo {
        true_pins,
        key_settings,
        key: ks.key,
        recovery,
        score,
        fresh_settings,
        fresh_plain,
        fresh_cipher,
        attack_recovered,
        fresh_match_pct,
        true_peak: c_true.top.0,
        true_peak_frac: c_true.top.0 as f64 / c_true.n_deltas.max(1) as f64,
        stale_peak: c_stale.top.0,
        stale_peak_frac: c_stale.top.0 as f64 / c_stale.n_deltas.max(1) as f64,
        stale_mean: c_stale.mean,
        stale_sd: c_stale.sd,
    }
}
