// SPDX-License-Identifier: MIT

use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::go;

/// End-of-session affect check-in.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct AffectState {
    /// Identifier.
    pub id: i64,
    /// Learner.
    pub learner_id: String,
    /// Session.
    pub session_id: String,
    /// 1-4: fatigued -> on fire.
    pub energy: i64,
    /// 1-4: anxious -> confident.
    pub subject_confidence: i64,
    /// 1-4: frustrating -> flow.
    pub satisfaction: i64,
    /// 1-4: too hard -> too easy.
    pub perceived_difficulty: i64,
    /// 1-4: now -> don't know.
    pub next_session_intent: i64,
    /// Autonomy snapshot.
    pub autonomy_score: f64,
    /// Record time.
    pub created_at: DateTime<Utc>,
}

impl Default for AffectState {
    fn default() -> Self {
        Self {
            id: 0,
            learner_id: String::new(),
            session_id: String::new(),
            energy: 0,
            subject_confidence: 0,
            satisfaction: 0,
            perceived_difficulty: 0,
            next_session_intent: 0,
            autonomy_score: 0.0,
            created_at: go::zero_time(),
        }
    }
}

/// A calibration prediction.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct CalibrationRecord {
    /// Identifier.
    pub prediction_id: String,
    /// Learner.
    pub learner_id: String,
    /// Domain.
    pub domain_id: String,
    /// Concept.
    pub concept_id: String,
    /// Prediction normalised to 0..1.
    pub predicted: f64,
    /// Outcome, once known.
    pub actual: Option<f64>,
    /// predicted - actual, once known.
    pub delta: Option<f64>,
    /// Record time.
    pub created_at: DateTime<Utc>,
}

impl Default for CalibrationRecord {
    fn default() -> Self {
        Self {
            prediction_id: String::new(),
            learner_id: String::new(),
            domain_id: String::new(),
            concept_id: String::new(),
            predicted: 0.0,
            actual: None,
            delta: None,
            created_at: go::zero_time(),
        }
    }
}

/// Descriptive metacognitive mirror observation.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct MirrorMessage {
    /// Pattern identifier.
    pub pattern: String,
    /// Observed facts.
    pub facts: BTreeMap<String, serde_json::Value>,
    /// Observation window.
    pub window: Option<MirrorWindow>,
    /// Always "descriptive_only" for generated observations.
    pub confidence: String,
    /// Dialogue intent for the tutor.
    pub dialogue_intent: String,
    /// Legacy authored message.
    pub message: String,
    /// Legacy open question.
    pub open_question: String,
}

/// Observation window of a mirror message.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct MirrorWindow {
    /// Sessions observed.
    pub session_count: i64,
    /// Interactions observed.
    pub interaction_count: i64,
}

/// Descriptive autonomy rates.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct AutonomyMetrics {
    /// Mean of observed components.
    pub score: f64,
    /// unavailable, partial or descriptive.
    pub score_status: String,
    /// Observed components.
    pub observed_components: i64,
    /// Trend label (set by callers).
    pub trend: String,
    /// Share of self-initiated sessions.
    pub initiative_rate: f64,
    /// Sessions.
    pub session_count: i64,
    /// 1 - mean absolute prediction error.
    pub calibration_accuracy: f64,
    /// Prediction samples.
    pub calibration_samples: i64,
    /// Share of hint-free responses on high-estimate concepts.
    pub hint_independence: f64,
    /// Responses on high-estimate concepts.
    pub hint_observations: i64,
    /// Share of proactive reviews.
    pub proactive_review_rate: f64,
    /// Reviews observed.
    pub review_observations: i64,
    /// Computation time.
    pub computed_at: DateTime<Utc>,
}

impl Default for AutonomyMetrics {
    fn default() -> Self {
        Self {
            score: 0.0,
            score_status: String::new(),
            observed_components: 0,
            trend: String::new(),
            initiative_rate: 0.0,
            session_count: 0,
            calibration_accuracy: 0.0,
            calibration_samples: 0,
            hint_independence: 0.0,
            hint_observations: 0,
            proactive_review_rate: 0.0,
            review_observations: 0,
            computed_at: go::zero_time(),
        }
    }
}

/// A transfer observation.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct TransferRecord {
    /// Identifier.
    pub id: i64,
    /// Learner.
    pub learner_id: String,
    /// Domain.
    pub domain_id: String,
    /// Linked assessment attempt.
    pub assessment_attempt_id: String,
    /// Concept.
    pub concept_id: String,
    /// Transfer dimension label.
    pub context_type: String,
    /// Score in 0..1.
    pub score: f64,
    /// Session.
    pub session_id: String,
    /// Record time.
    pub created_at: DateTime<Utc>,
}

impl Default for TransferRecord {
    fn default() -> Self {
        Self {
            id: 0,
            learner_id: String::new(),
            domain_id: String::new(),
            assessment_attempt_id: String::new(),
            concept_id: String::new(),
            context_type: String::new(),
            score: 0.0,
            session_id: String::new(),
            created_at: go::zero_time(),
        }
    }
}
