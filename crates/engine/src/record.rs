// SPDX-License-Identifier: MIT

//! Pure core of recording one learner attempt: BKT update with fixed
//! parameters, FSRS rating and scheduling, and the interaction row. The host
//! loads the prior state, persists the outputs and, for attempt-linked
//! diagnostics, applies [`crate::phase::placement_estimates_for_domain`].

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use crate::algorithms::{
    BktState, CardState, FsrsCard, IndividualBktParameters, IndividualBktUpdateResult, Rating,
    bkt_observe, bkt_transition, current_elapsed_days, review_card,
};
use crate::go;
use crate::models::{
    ActivityType, BktParams, BktUpdateMode, CalibrationRecord, ConceptState, Interaction,
    LEARNING_EVENT_PROTOCOL, bkt_reference_params,
};
use crate::policy::bkt_update_mode_for_activity;

/// Protocol label of observations graded at recording time.
pub const LEGACY_GRADING_TIME_PROTOCOL: &str = "legacy_grading_time";
/// Score margin (fraction of the maximum) under which a pass rates Hard.
pub const FSRS_NEAR_THRESHOLD_MARGIN: f64 = 0.10;
/// Calibrated confidence for an Easy rating.
pub const FSRS_EASY_CALIBRATED_CONFIDENCE: f64 = 0.9;

/// One observed learner response.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct ObservationInput {
    /// Learner.
    pub learner_id: String,
    /// Domain.
    pub domain_id: String,
    /// Session ("" for legacy callers).
    pub session_id: String,
    /// Concept.
    pub concept: String,
    /// Activity type.
    pub activity_type: ActivityType,
    /// Derived success.
    pub success: bool,
    /// Response time in seconds.
    pub response_time_seconds: f64,
    /// Self-reported confidence (0 when absent).
    pub confidence: f64,
    /// Error type.
    pub error_type: String,
    /// Notes.
    pub notes: String,
    /// Hints requested.
    pub hints_requested: i64,
    /// Self-initiated.
    pub self_initiated: bool,
    /// Calibration prediction id.
    pub calibration_id: String,
    /// Misconception type (kept only on failure).
    pub misconception_type: String,
    /// Misconception detail (kept only on failure).
    pub misconception_detail: String,
    /// Linked assessment attempt.
    pub assessment_attempt_id: String,
    /// Criterion total of the linked attempt.
    pub assessment_score: f64,
    /// Rubric JSON.
    pub rubric_json: String,
    /// Rubric score JSON.
    pub rubric_score_json: String,
}

/// Frozen attempt facts of an attempt-linked observation.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct AttemptContext {
    /// Passing score.
    pub passing_score: f64,
    /// Criteria maximum (see [`crate::assessment::parse_rubric`]).
    pub max_total: f64,
    /// Event protocol of the attempt.
    pub event_protocol: String,
    /// Response commit time.
    pub submitted_at: Option<DateTime<Utc>>,
}

/// Inputs of [`record_attempt`].
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct RecordAttemptInput {
    /// Prior concept state (`ConceptState::new_in_domain` when absent).
    pub state: ConceptState,
    /// BKT parameters to apply; `None` applies the reference parameters
    /// (personal fixed-reference policy).
    pub bkt_params: Option<BktParams>,
    /// Observation.
    pub observation: ObservationInput,
    /// Attempt facts when attempt-linked.
    pub attempt: Option<AttemptContext>,
    /// Calibration record of `observation.calibration_id`, if loaded.
    pub calibration: Option<CalibrationRecord>,
    /// Recording time.
    #[serde(default = "go::default_time")]
    pub now: DateTime<Utc>,
}

impl Default for RecordAttemptInput {
    fn default() -> Self {
        Self {
            state: ConceptState::default(),
            bkt_params: None,
            observation: ObservationInput::default(),
            attempt: None,
            calibration: None,
            now: go::zero_time(),
        }
    }
}

/// Outputs of [`record_attempt`] for the host to persist.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct RecordAttemptOutcome {
    /// Updated concept state.
    pub state: ConceptState,
    /// Interaction row to insert.
    pub interaction: Interaction,
    /// BKT update.
    pub bkt: IndividualBktUpdateResult,
    /// BKT update mode.
    pub bkt_mode: BktUpdateMode,
    /// Whether the response was observed (not a hinted success).
    pub bkt_observation_applied: bool,
    /// FSRS rating.
    pub fsrs_rating: Rating,
    /// Whether the FSRS card was updated.
    pub fsrs_update_applied: bool,
    /// Why the update was skipped ("" when applied or out of order).
    pub fsrs_skip_reason: String,
    /// Time the memory event is dated at.
    pub fsrs_observation_at: DateTime<Utc>,
    /// Event protocol used.
    pub learning_event_protocol: String,
    /// Snapshot of the prior state (pedagogical snapshot `before_json`).
    pub before_json: String,
    /// Snapshot of the new state (`after_json`).
    pub after_json: String,
}

/// Record-attempt errors.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RecordError {
    /// Activity is not learner evidence.
    NotEvidence(String),
    /// Learning-event attempt without a valid commit time.
    InvalidCommittedResponseTime,
}

impl std::fmt::Display for RecordError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RecordError::NotEvidence(t) => write!(
                f,
                "applyInteraction: activity_type {} is not learner evidence and cannot update BKT/FSRS",
                go::quote(t)
            ),
            RecordError::InvalidCommittedResponseTime => {
                f.write_str("invalid committed response time")
            }
        }
    }
}

impl std::error::Error for RecordError {}

/// Activities that are learner evidence.
pub fn is_cognitive_evidence_activity(t: &ActivityType) -> bool {
    matches!(
        t,
        ActivityType::Recall
            | ActivityType::DiagnosticAssessment
            | ActivityType::NewConcept
            | ActivityType::MasteryChallenge
            | ActivityType::DebuggingCase
            | ActivityType::Practice
            | ActivityType::DebugMisconception
            | ActivityType::FeynmanPrompt
            | ActivityType::TransferProbe
    )
}

/// BKT update with fixed parameters: a hinted success is not observed; a
/// learning opportunity adds the transition.
pub fn update_bkt_with_fixed_parameters(
    state: BktState,
    mode: &BktUpdateMode,
    success: bool,
    hints_requested: i64,
) -> IndividualBktUpdateResult {
    let posterior = if !success || hints_requested <= 0 {
        bkt_observe(state, success)
    } else {
        state
    };
    let mut result = IndividualBktUpdateResult {
        state: posterior,
        posterior_mastery: posterior.p_mastery,
        params: IndividualBktParameters {
            p_slip: state.p_slip,
            p_guess: state.p_guess,
            ..Default::default()
        },
        transition_applied: false,
    };
    if *mode == BktUpdateMode::LearningOpportunity {
        result.state = bkt_transition(posterior);
        result.params.p_learn = state.p_learn;
        result.params.p_forget = state.p_forget;
        result.transition_applied = true;
    }
    result
}

/// FSRS rating of an observation.
pub fn fsrs_rating_for_observation(
    obs: &ObservationInput,
    passing_score: f64,
    max_total: f64,
    calibration: Option<&CalibrationRecord>,
) -> Rating {
    if !obs.success {
        return Rating::AGAIN;
    }
    if obs.hints_requested > 0 {
        return Rating::HARD;
    }
    let scored = !obs.assessment_attempt_id.is_empty() && max_total > 0.0;
    if scored
        && passing_score > 0.0
        && obs.assessment_score - passing_score < FSRS_NEAR_THRESHOLD_MARGIN * max_total
    {
        return Rating::HARD;
    }
    if scored
        && obs.assessment_score >= max_total
        && calibration.is_some_and(|c| c.predicted >= FSRS_EASY_CALIBRATED_CONFIDENCE)
    {
        return Rating::EASY;
    }
    Rating::GOOD
}

/// A same-day success on a review card keeps its memory state.
pub fn same_day_success_keeps_memory_state(
    prior_card_state: &CardState,
    prior_last_review: DateTime<Utc>,
    observed_at: DateTime<Utc>,
    success: bool,
) -> bool {
    if !success || go::is_zero(&prior_last_review) || *prior_card_state != CardState::Review {
        return false;
    }
    current_elapsed_days(observed_at, Some(&prior_last_review)) == 0
}

/// A failed cold diagnostic on a new card creates no card.
pub fn failed_cold_diagnostic(prior_card_state: &CardState, obs: &ObservationInput) -> bool {
    !obs.success
        && *prior_card_state == CardState::New
        && obs.activity_type == ActivityType::DiagnosticAssessment
}

fn state_snapshot(cs: &ConceptState) -> String {
    let values = [
        cs.p_mastery,
        cs.p_learn,
        cs.p_forget,
        cs.p_slip,
        cs.p_guess,
        cs.stability,
        cs.difficulty,
        cs.theta,
    ];
    if values.iter().any(|v| !v.is_finite()) {
        return "{}".into();
    }
    let mut out = Map::new();
    out.insert("p_mastery".into(), json!(cs.p_mastery));
    out.insert("p_learn".into(), json!(cs.p_learn));
    out.insert("p_forget".into(), json!(cs.p_forget));
    out.insert("p_slip".into(), json!(cs.p_slip));
    out.insert("p_guess".into(), json!(cs.p_guess));
    out.insert("stability".into(), json!(cs.stability));
    out.insert("difficulty".into(), json!(cs.difficulty));
    out.insert("elapsed_days".into(), json!(cs.elapsed_days));
    out.insert("scheduled_days".into(), json!(cs.scheduled_days));
    out.insert("reps".into(), json!(cs.reps));
    out.insert("lapses".into(), json!(cs.lapses));
    out.insert("card_state".into(), json!(cs.card_state.as_str()));
    out.insert("theta".into(), json!(cs.theta));
    if let Some(t) = cs.last_review.filter(|t| !go::is_zero(t)) {
        out.insert("last_review".into(), json!(t));
    }
    if let Some(t) = cs.next_review {
        out.insert("next_review".into(), json!(t));
    }
    Value::Object(out).to_string()
}

/// Applies one observation to a concept state.
pub fn record_attempt(input: &RecordAttemptInput) -> Result<RecordAttemptOutcome, RecordError> {
    let obs = &input.observation;
    let now = input.now;
    if !is_cognitive_evidence_activity(&obs.activity_type) {
        return Err(RecordError::NotEvidence(
            obs.activity_type.as_str().to_string(),
        ));
    }
    let mut observation_at = now;
    let mut protocol = LEGACY_GRADING_TIME_PROTOCOL.to_string();
    let (mut passing_score, mut max_total) = (0.0, 0.0);
    if let Some(attempt) = input
        .attempt
        .as_ref()
        .filter(|_| !obs.assessment_attempt_id.is_empty())
    {
        passing_score = attempt.passing_score;
        max_total = attempt.max_total;
        if attempt.event_protocol == LEARNING_EVENT_PROTOCOL {
            match attempt.submitted_at {
                Some(s) if s <= now => {
                    observation_at = s;
                    protocol = attempt.event_protocol.clone();
                }
                _ => return Err(RecordError::InvalidCommittedResponseTime),
            }
        }
    }
    let mut cs = input.state.clone();
    let params = input.bkt_params.unwrap_or_else(bkt_reference_params);
    cs.p_learn = params.p_learn;
    cs.p_forget = params.p_forget;
    cs.p_slip = params.p_slip;
    cs.p_guess = params.p_guess;
    let prior = cs.clone();
    let prior_last_review = prior.last_review.unwrap_or_else(go::zero_time);

    let mode = bkt_update_mode_for_activity(&obs.activity_type);
    let bkt = update_bkt_with_fixed_parameters(
        BktState {
            p_mastery: prior.p_mastery,
            p_learn: prior.p_learn,
            p_forget: prior.p_forget,
            p_slip: prior.p_slip,
            p_guess: prior.p_guess,
        },
        &mode,
        obs.success,
        obs.hints_requested,
    );
    let mut interaction = Interaction {
        learner_id: obs.learner_id.clone(),
        session_id: obs.session_id.clone(),
        assessment_attempt_id: obs.assessment_attempt_id.clone(),
        concept: obs.concept.clone(),
        activity_type: obs.activity_type.clone(),
        success: obs.success,
        response_time: go::f64_to_int(obs.response_time_seconds),
        confidence: obs.confidence,
        error_type: obs.error_type.clone(),
        notes: obs.notes.clone(),
        hints_requested: obs.hints_requested,
        self_initiated: obs.self_initiated,
        calibration_id: obs.calibration_id.clone(),
        domain_id: obs.domain_id.clone(),
        bkt_slip: Some(bkt.params.p_slip),
        bkt_guess: Some(bkt.params.p_guess),
        rubric_json: obs.rubric_json.clone(),
        rubric_score_json: obs.rubric_score_json.clone(),
        created_at: now,
        ..Default::default()
    };
    if !obs.success && !obs.misconception_type.is_empty() {
        interaction.misconception_type = obs.misconception_type.clone();
        interaction.misconception_detail = obs.misconception_detail.clone();
    }
    if obs.self_initiated
        && prior.next_review.is_some_and(|n| n > now)
        && prior.card_state.as_str() != "new"
    {
        interaction.is_proactive_review = true;
    }
    let calibration = input
        .calibration
        .as_ref()
        .filter(|c| obs.success && !obs.calibration_id.is_empty() && c.concept_id == obs.concept);
    let rating = fsrs_rating_for_observation(obs, passing_score, max_total, calibration);
    let mut card = FsrsCard {
        stability: prior.stability,
        difficulty: prior.difficulty,
        elapsed_days: prior.elapsed_days,
        scheduled_days: prior.scheduled_days,
        reps: prior.reps,
        lapses: prior.lapses,
        state: prior.card_state.clone(),
        last_review: prior_last_review,
    };
    let mut applied = go::is_zero(&prior_last_review)
        || observation_at > prior_last_review
        || protocol == LEGACY_GRADING_TIME_PROTOCOL;
    let mut skip = String::new();
    if applied && failed_cold_diagnostic(&prior.card_state, obs) {
        applied = false;
        skip = "failed_cold_diagnostic_creates_no_card".into();
    }
    if applied
        && same_day_success_keeps_memory_state(
            &prior.card_state,
            prior_last_review,
            observation_at,
            obs.success,
        )
    {
        applied = false;
        skip = "same_day_success_keeps_memory_state".into();
    }
    if applied {
        card = review_card(&card, rating, observation_at);
    }
    cs.p_mastery = bkt.state.p_mastery;
    cs.stability = card.stability;
    cs.difficulty = card.difficulty;
    cs.elapsed_days = card.elapsed_days;
    cs.scheduled_days = card.scheduled_days;
    cs.reps = card.reps;
    cs.lapses = card.lapses;
    cs.card_state = card.state.clone();
    if applied {
        cs.last_review = Some(observation_at);
        cs.next_review = Some(go::add_nanos(
            &observation_at,
            card.scheduled_days.wrapping_mul(go::DAY_NANOS),
        ));
    }
    Ok(RecordAttemptOutcome {
        before_json: state_snapshot(&prior),
        after_json: state_snapshot(&cs),
        state: cs,
        interaction,
        bkt,
        bkt_mode: mode,
        bkt_observation_applied: !obs.success || obs.hints_requested <= 0,
        fsrs_rating: rating,
        fsrs_update_applied: applied,
        fsrs_skip_reason: skip,
        fsrs_observation_at: observation_at,
        learning_event_protocol: protocol,
    })
}

/// Transfer score to record: the criterion ratio for attempt-linked probes
/// with a known maximum, else the reported score.
pub fn transfer_score_for(
    reported: f64,
    attempt_linked: bool,
    assessment_score: f64,
    max_total: f64,
) -> f64 {
    if attempt_linked && max_total > 0.0 {
        let v = assessment_score / max_total;
        return if v.is_nan() { v } else { v.clamp(0.0, 1.0) };
    }
    reported
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    fn now() -> DateTime<Utc> {
        Utc.with_ymd_and_hms(2026, 6, 1, 10, 0, 0).unwrap()
    }

    fn obs(t: ActivityType, success: bool) -> ObservationInput {
        ObservationInput {
            learner_id: "l".into(),
            domain_id: "d".into(),
            concept: "c".into(),
            activity_type: t,
            success,
            ..Default::default()
        }
    }

    fn input(o: ObservationInput) -> RecordAttemptInput {
        RecordAttemptInput {
            state: ConceptState::new_in_domain("l", "d", "c"),
            observation: o,
            now: now(),
            ..Default::default()
        }
    }

    #[test]
    fn hinted_success_is_not_observed() {
        let s = BktState {
            p_mastery: 0.5,
            p_learn: 0.15,
            p_forget: 0.05,
            p_slip: 0.1,
            p_guess: 0.2,
        };
        let r = update_bkt_with_fixed_parameters(s, &BktUpdateMode::ObservationOnly, true, 2);
        assert_eq!(r.state.p_mastery, 0.5);
        let r = update_bkt_with_fixed_parameters(s, &BktUpdateMode::LearningOpportunity, true, 0);
        assert!(r.transition_applied);
        let expected = r.posterior_mastery * 0.95 + (1.0 - r.posterior_mastery) * 0.15;
        assert!((r.state.p_mastery - expected).abs() < 1e-12);
    }

    #[test]
    fn ratings() {
        let mut o = obs(ActivityType::MasteryChallenge, false);
        assert_eq!(
            fsrs_rating_for_observation(&o, 0.0, 0.0, None),
            Rating::AGAIN
        );
        o.success = true;
        o.hints_requested = 1;
        assert_eq!(
            fsrs_rating_for_observation(&o, 0.0, 0.0, None),
            Rating::HARD
        );
        o.hints_requested = 0;
        o.assessment_attempt_id = "a".into();
        o.assessment_score = 6.5;
        assert_eq!(
            fsrs_rating_for_observation(&o, 6.0, 10.0, None),
            Rating::HARD
        );
        o.assessment_score = 10.0;
        let cal = CalibrationRecord {
            predicted: 0.95,
            ..Default::default()
        };
        assert_eq!(
            fsrs_rating_for_observation(&o, 6.0, 10.0, Some(&cal)),
            Rating::EASY
        );
        assert_eq!(
            fsrs_rating_for_observation(&o, 6.0, 10.0, None),
            Rating::GOOD
        );
    }

    #[test]
    fn failed_cold_diagnostic_creates_no_card() {
        let out = record_attempt(&input(obs(ActivityType::DiagnosticAssessment, false))).unwrap();
        assert!(!out.fsrs_update_applied);
        assert_eq!(
            out.fsrs_skip_reason,
            "failed_cold_diagnostic_creates_no_card"
        );
        assert_eq!(out.state.card_state, CardState::New);
        assert!(out.state.last_review.is_none());
    }

    #[test]
    fn practice_success_schedules_card() {
        let out = record_attempt(&input(obs(ActivityType::Practice, true))).unwrap();
        assert!(out.fsrs_update_applied);
        assert_eq!(out.state.card_state, CardState::Review);
        assert_eq!(out.state.scheduled_days, 3);
        assert_eq!(
            out.state.next_review,
            Some(now() + chrono::TimeDelta::days(3))
        );
        assert!(out.state.p_mastery > 0.1);
        assert!(out.before_json.contains("\"p_mastery\":0.1"));
    }

    #[test]
    fn rest_is_not_evidence() {
        assert!(matches!(
            record_attempt(&input(obs(ActivityType::Rest, true))),
            Err(RecordError::NotEvidence(_))
        ));
    }

    #[test]
    fn misconception_only_on_failure() {
        let mut o = obs(ActivityType::Practice, true);
        o.misconception_type = "m".into();
        assert!(
            record_attempt(&input(o.clone()))
                .unwrap()
                .interaction
                .misconception_type
                .is_empty()
        );
        o.success = false;
        assert_eq!(
            record_attempt(&input(o))
                .unwrap()
                .interaction
                .misconception_type,
            "m"
        );
    }
}
