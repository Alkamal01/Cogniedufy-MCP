// SPDX-License-Identifier: MIT

//! BKT observation with learner-specific slip and guess.

use serde::{Deserialize, Serialize};

use super::{BktState, bkt_observe, clamp};

const INDIVIDUAL_BKT_MAX_SLIP: f64 = 0.5;
const INDIVIDUAL_BKT_MAX_GUESS: f64 = 0.5;

const LEARN_STABLE_COEFF: f64 = 0.06;
const LEARN_STABILITY_COEFF: f64 = 0.04;
const LEARN_ERROR_COEFF: f64 = 0.07;
const LEARN_HINTS_COEFF: f64 = 0.05;
const LEARN_OVERCONF_COEFF: f64 = 0.06;

const SLIP_STABLE_COEFF: f64 = 0.06;
const SLIP_STABILITY_COEFF: f64 = 0.05;
const SLIP_ERROR_COEFF: f64 = 0.06;
const SLIP_HINTS_COEFF: f64 = 0.04;
const SLIP_OVERCONF_COEFF: f64 = 0.05;

const GUESS_STABLE_COEFF: f64 = 0.04;
const GUESS_STABILITY_COEFF: f64 = 0.02;
const GUESS_ERROR_COEFF: f64 = 0.04;
const GUESS_HINTS_COEFF: f64 = 0.06;
const GUESS_OVERCONF_COEFF: f64 = 0.05;

const OVERCONFIDENCE_SCALE: f64 = 4.0;
const CONFIDENCE_THRESHOLD: f64 = 0.75;
const EVIDENCE_RAMP: f64 = 20.0;

/// Learner/concept observation summary used to tune one BKT update.
#[derive(Clone, Copy, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct IndividualBktProfile {
    /// Observations.
    pub observations: i64,
    /// Success rate.
    pub success_rate: f64,
    /// Error rate.
    pub error_rate: f64,
    /// Average confidence.
    pub avg_confidence: f64,
    /// Hint rate.
    pub hints_rate: f64,
    /// Overconfidence rate.
    pub overconfidence_rate: f64,
    /// Stability.
    pub stability: f64,
    /// Average response time (seconds).
    pub avg_response_time_secs: f64,
}

/// Parameters effectively used by one update.
#[derive(Clone, Copy, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct IndividualBktParameters {
    /// P(T).
    pub p_learn: f64,
    /// P(F).
    pub p_forget: f64,
    /// P(S).
    pub p_slip: f64,
    /// P(G).
    pub p_guess: f64,
}

/// Result of an individualized (or fixed-parameter) BKT update.
#[derive(Clone, Copy, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct IndividualBktUpdateResult {
    /// Updated state.
    pub state: BktState,
    /// Parameters applied.
    pub params: IndividualBktParameters,
    /// Posterior before any transition.
    pub posterior_mastery: f64,
    /// Whether the learning transition was applied.
    pub transition_applied: bool,
}

struct Signals {
    success: f64,
    error: f64,
    confidence: f64,
    hints: f64,
    overconfidence: f64,
    stability: f64,
}

/// Observation-only individualized update: the posterior plus the adjusted
/// slip/guess actually used; transition parameters in the result are zero.
pub fn bkt_observe_individualized(
    state: BktState,
    profile: IndividualBktProfile,
    correct: bool,
    error_type: &str,
) -> IndividualBktUpdateResult {
    let mut adjusted = sanitize_bkt_probabilities(state);
    let weight = evidence_weight(&profile);

    if weight > 0.0 {
        let s = sanitize_signals(&profile);
        let strong_stable = s.success * (0.75 + 0.25 * s.confidence);
        let overconfidence = s.overconfidence.max(
            clamp(
                (s.confidence - CONFIDENCE_THRESHOLD) * OVERCONFIDENCE_SCALE,
                0.0,
                1.0,
            ) * s.error,
        );
        let learn_delta = weight
            * (LEARN_STABLE_COEFF * strong_stable + LEARN_STABILITY_COEFF * s.stability
                - LEARN_ERROR_COEFF * s.error
                - LEARN_HINTS_COEFF * s.hints
                - LEARN_OVERCONF_COEFF * overconfidence);
        let slip_delta = weight
            * (-SLIP_STABLE_COEFF * strong_stable - SLIP_STABILITY_COEFF * s.stability
                + SLIP_ERROR_COEFF * s.error
                + SLIP_HINTS_COEFF * s.hints
                + SLIP_OVERCONF_COEFF * overconfidence);
        let guess_delta = weight
            * (-GUESS_STABLE_COEFF * strong_stable - GUESS_STABILITY_COEFF * s.stability
                + GUESS_ERROR_COEFF * s.error
                + GUESS_HINTS_COEFF * s.hints
                + GUESS_OVERCONF_COEFF * overconfidence);
        adjusted.p_learn = finite_clamp(adjusted.p_learn + learn_delta, 0.0, 1.0);
        adjusted.p_slip = finite_clamp(adjusted.p_slip + slip_delta, 0.0, INDIVIDUAL_BKT_MAX_SLIP);
        adjusted.p_guess = finite_clamp(
            adjusted.p_guess + guess_delta,
            0.0,
            INDIVIDUAL_BKT_MAX_GUESS,
        );
    }

    if !correct {
        match error_type {
            "SYNTAX_ERROR" => {
                adjusted.p_slip =
                    finite_clamp(adjusted.p_slip + 0.15, 0.0, INDIVIDUAL_BKT_MAX_SLIP);
            }
            "KNOWLEDGE_GAP" => {
                adjusted.p_guess =
                    finite_clamp(adjusted.p_guess - 0.10, 0.05, INDIVIDUAL_BKT_MAX_GUESS);
                adjusted.p_learn = finite_clamp(adjusted.p_learn - 0.03 * weight, 0.0, 1.0);
            }
            "LOGIC_ERROR" => {
                adjusted.p_slip = finite_clamp(
                    adjusted.p_slip + 0.03 * weight,
                    0.0,
                    INDIVIDUAL_BKT_MAX_SLIP,
                );
            }
            _ => {}
        }
    }

    let next = sanitize_bkt_probabilities(bkt_observe(adjusted, correct));
    IndividualBktUpdateResult {
        state: next,
        posterior_mastery: next.p_mastery,
        params: IndividualBktParameters {
            p_learn: 0.0,
            p_forget: 0.0,
            p_slip: adjusted.p_slip,
            p_guess: adjusted.p_guess,
        },
        transition_applied: false,
    }
}

fn sanitize_signals(profile: &IndividualBktProfile) -> Signals {
    let success = finite_clamp(profile.success_rate, 0.0, 1.0);
    let mut error = finite_clamp(profile.error_rate, 0.0, 1.0);
    if profile.observations > 0 && profile.error_rate == 0.0 {
        error = 1.0 - success;
    }
    let mut confidence = finite_clamp(profile.avg_confidence, 0.0, 1.0);
    if !profile.avg_confidence.is_finite() || profile.avg_confidence == 0.0 {
        confidence = 0.5;
    }
    Signals {
        success,
        error,
        confidence,
        hints: finite_clamp(profile.hints_rate, 0.0, 1.0),
        overconfidence: finite_clamp(profile.overconfidence_rate, 0.0, 1.0),
        stability: finite_clamp(profile.stability, 0.0, 1.0),
    }
}

fn evidence_weight(profile: &IndividualBktProfile) -> f64 {
    if profile.observations > 0 {
        return finite_clamp(profile.observations as f64 / EVIDENCE_RAMP, 0.0, 1.0);
    }
    if profile.success_rate != 0.0
        || profile.error_rate != 0.0
        || profile.avg_confidence != 0.0
        || profile.hints_rate != 0.0
        || profile.overconfidence_rate != 0.0
        || profile.stability != 0.0
        || profile.avg_response_time_secs != 0.0
    {
        return 0.5;
    }
    0.0
}

fn sanitize_bkt_probabilities(state: BktState) -> BktState {
    BktState {
        p_mastery: finite_clamp(state.p_mastery, 0.0, 1.0),
        p_learn: finite_clamp(state.p_learn, 0.0, 1.0),
        p_forget: finite_clamp(state.p_forget, 0.0, 1.0),
        p_slip: finite_clamp(state.p_slip, 0.0, 1.0),
        p_guess: finite_clamp(state.p_guess, 0.0, 1.0),
    }
}

/// Clamp that maps non-finite values to `min`.
pub(crate) fn finite_clamp(v: f64, min: f64, max: f64) -> f64 {
    if !v.is_finite() {
        return min;
    }
    clamp(v, min, max)
}
