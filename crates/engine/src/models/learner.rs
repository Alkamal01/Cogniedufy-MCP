// SPDX-License-Identifier: MIT

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use super::ActivityType;
use crate::algorithms::fsrs::CardState;
use crate::go;

/// Fixed BKT parameters.
#[derive(Clone, Copy, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct BktParams {
    /// P(T): learning transition.
    pub p_learn: f64,
    /// P(F): forgetting transition.
    pub p_forget: f64,
    /// P(S): slip.
    pub p_slip: f64,
    /// P(G): guess.
    pub p_guess: f64,
}

/// The immutable reference BKT parameters of personal domains.
pub fn bkt_reference_params() -> BktParams {
    BktParams {
        p_learn: 0.15,
        p_forget: 0.05,
        p_slip: 0.1,
        p_guess: 0.2,
    }
}

/// Learner model of one concept: FSRS memory card plus BKT estimate.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct ConceptState {
    /// Row identifier (0 when unsaved).
    pub id: i64,
    /// Learner.
    pub learner_id: String,
    /// Domain.
    pub domain_id: String,
    /// Concept.
    pub concept: String,
    /// FSRS stability (days).
    #[serde(with = "go::f64_nonfinite")]
    pub stability: f64,
    /// FSRS difficulty.
    #[serde(with = "go::f64_nonfinite")]
    pub difficulty: f64,
    /// Interval that preceded the last review (historical, not the card age).
    pub elapsed_days: i64,
    /// Interval scheduled by the last review.
    pub scheduled_days: i64,
    /// Number of applied reviews.
    pub reps: i64,
    /// Number of lapses.
    pub lapses: i64,
    /// FSRS card state.
    pub card_state: CardState,
    /// Last applied review.
    pub last_review: Option<DateTime<Utc>>,
    /// Next scheduled review.
    pub next_review: Option<DateTime<Utc>>,
    /// BKT estimate P(L).
    #[serde(with = "go::f64_nonfinite")]
    pub p_mastery: f64,
    /// BKT P(T).
    #[serde(with = "go::f64_nonfinite")]
    pub p_learn: f64,
    /// BKT P(F).
    #[serde(with = "go::f64_nonfinite")]
    pub p_forget: f64,
    /// BKT P(S).
    #[serde(with = "go::f64_nonfinite")]
    pub p_slip: f64,
    /// BKT P(G).
    #[serde(with = "go::f64_nonfinite")]
    pub p_guess: f64,
    /// Legacy IRT theta (kept, never updated).
    #[serde(with = "go::f64_nonfinite")]
    pub theta: f64,
    /// Last update time.
    #[serde(default = "go::default_time")]
    pub updated_at: DateTime<Utc>,
}

impl Default for ConceptState {
    fn default() -> Self {
        Self {
            id: 0,
            learner_id: String::new(),
            domain_id: String::new(),
            concept: String::new(),
            stability: 0.0,
            difficulty: 0.0,
            elapsed_days: 0,
            scheduled_days: 0,
            reps: 0,
            lapses: 0,
            card_state: CardState::default(),
            last_review: None,
            next_review: None,
            p_mastery: 0.0,
            p_learn: 0.0,
            p_forget: 0.0,
            p_slip: 0.0,
            p_guess: 0.0,
            theta: 0.0,
            updated_at: go::zero_time(),
        }
    }
}

impl ConceptState {
    /// A fresh concept state in a domain (Go `NewConceptStateInDomain`):
    /// new card, bootstrap P(L)=0.1 and the reference BKT parameters.
    pub fn new_in_domain(learner_id: &str, domain_id: &str, concept: &str) -> Self {
        let reference = bkt_reference_params();
        Self {
            learner_id: learner_id.to_string(),
            domain_id: domain_id.to_string(),
            concept: concept.to_string(),
            stability: 1.0,
            difficulty: 0.3,
            card_state: CardState::New,
            p_mastery: 0.1,
            p_learn: reference.p_learn,
            p_forget: reference.p_forget,
            p_slip: reference.p_slip,
            p_guess: reference.p_guess,
            theta: 0.0,
            ..Self::default()
        }
    }
}

/// One recorded learner response.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Interaction {
    /// Row identifier; breaks ties between equal timestamps (newest = larger).
    pub id: i64,
    /// Learner.
    pub learner_id: String,
    /// Durable session ("" only for legacy rows).
    pub session_id: String,
    /// Linked assessment attempt ("" for unverified observations).
    pub assessment_attempt_id: String,
    /// Concept.
    pub concept: String,
    /// Activity type.
    pub activity_type: ActivityType,
    /// Outcome.
    pub success: bool,
    /// Response time in seconds.
    pub response_time: i64,
    /// Host-declared confidence.
    pub confidence: f64,
    /// SYNTAX_ERROR, LOGIC_ERROR, KNOWLEDGE_GAP or "".
    pub error_type: String,
    /// Free notes.
    pub notes: String,
    /// Hints requested.
    pub hints_requested: i64,
    /// Learner-initiated.
    pub self_initiated: bool,
    /// Calibration prediction identifier.
    pub calibration_id: String,
    /// Review done before the schedule asked for it.
    pub is_proactive_review: bool,
    /// Misconception type ("" when none).
    pub misconception_type: String,
    /// Misconception detail.
    pub misconception_detail: String,
    /// Domain.
    pub domain_id: String,
    /// Slip used by the BKT update.
    pub bkt_slip: Option<f64>,
    /// Guess used by the BKT update.
    pub bkt_guess: Option<f64>,
    /// Frozen rubric.
    pub rubric_json: String,
    /// Criterion scores.
    pub rubric_score_json: String,
    /// Record time.
    #[serde(default = "go::default_time")]
    pub created_at: DateTime<Utc>,
}

impl Default for Interaction {
    fn default() -> Self {
        Self {
            id: 0,
            learner_id: String::new(),
            session_id: String::new(),
            assessment_attempt_id: String::new(),
            concept: String::new(),
            activity_type: ActivityType::default(),
            success: false,
            response_time: 0,
            confidence: 0.0,
            error_type: String::new(),
            notes: String::new(),
            hints_requested: 0,
            self_initiated: false,
            calibration_id: String::new(),
            is_proactive_review: false,
            misconception_type: String::new(),
            misconception_detail: String::new(),
            domain_id: String::new(),
            bkt_slip: None,
            bkt_guess: None,
            rubric_json: String::new(),
            rubric_score_json: String::new(),
            created_at: go::zero_time(),
        }
    }
}

/// A grouped misconception (store read model).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct MisconceptionGroup {
    /// Concept.
    pub concept: String,
    /// Misconception type.
    pub misconception_type: String,
    /// Occurrences.
    pub count: i64,
    /// First occurrence.
    pub first_seen: DateTime<Utc>,
    /// Last occurrence.
    pub last_seen: DateTime<Utc>,
    /// Most recent non-empty detail.
    pub last_error_detail: String,
    /// "active" or "resolved".
    pub status: String,
}

impl Default for MisconceptionGroup {
    fn default() -> Self {
        Self {
            concept: String::new(),
            misconception_type: String::new(),
            count: 0,
            first_seen: go::zero_time(),
            last_seen: go::zero_time(),
            last_error_detail: String::new(),
            status: String::new(),
        }
    }
}

/// A qualified cold diagnostic observation used by the placement replay.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct DiagnosticObservation {
    /// Concept tested.
    pub concept: String,
    /// Outcome.
    pub success: bool,
    /// Observation time.
    pub observed_at: DateTime<Utc>,
}

impl Default for DiagnosticObservation {
    fn default() -> Self {
        Self {
            concept: String::new(),
            success: false,
            observed_at: go::zero_time(),
        }
    }
}
