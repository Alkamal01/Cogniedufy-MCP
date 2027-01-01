// SPDX-License-Identifier: MIT

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use super::ActivityType;
use crate::go::{self, string_enum};

/// Protocol of attempts whose committed response time is authoritative.
pub const LEARNING_EVENT_PROTOCOL: &str = "response-feedback-v1";

string_enum! {
    /// Lifecycle of an assessment attempt.
    AssessmentAttemptStatus {
        /// Task and rubric frozen.
        Prepared => "prepared",
        /// Learner response committed.
        Submitted => "submitted",
        /// Scored.
        Evaluated => "evaluated",
        /// Cancelled.
        Cancelled => "cancelled",
    }
}

string_enum! {
    /// Who evaluated an attempt.
    EvaluationMethod {
        /// The host LLM.
        HostLlm => "host_llm",
        /// An external service.
        External => "external_service",
        /// A human reviewer.
        HumanReview => "human_review",
        /// A deterministic checker.
        Deterministic => "deterministic",
    }
}

/// A frozen scoring rubric.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct AssessmentRubric {
    /// Criteria in frozen order.
    pub criteria: Vec<AssessmentRubricCriterion>,
    /// Passing total.
    pub passing_score: f64,
    /// Optional answer key.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub answer_key: String,
}

/// One rubric criterion.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct AssessmentRubricCriterion {
    /// Identifier (letters, digits, '_' or '-').
    pub id: String,
    /// Observable performance scored.
    pub description: String,
    /// Maximum score.
    pub max_score: f64,
    /// Optional score anchors.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub anchors: Vec<AssessmentRubricAnchor>,
}

/// One score anchor.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct AssessmentRubricAnchor {
    /// Score of the anchor.
    pub score: f64,
    /// Observable performance at that score.
    pub description: String,
}

/// An assessment attempt envelope.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct AssessmentAttempt {
    /// Identifier.
    pub id: String,
    /// Learner.
    pub learner_id: String,
    /// Domain.
    pub domain_id: String,
    /// Concept.
    pub concept_id: String,
    /// Session.
    pub session_id: String,
    /// Activity identifier.
    pub activity_id: String,
    /// Activity version.
    pub activity_version: i64,
    /// Decision the attempt is bound to.
    pub decision_id: String,
    /// Curriculum version.
    pub curriculum_version: i64,
    /// Non-zero when a curriculum revision invalidated the attempt.
    pub curriculum_invalidated_version: i64,
    /// Frozen curriculum concept.
    pub curriculum_concept_json: String,
    /// Outcome identifiers.
    pub outcome_ids_json: String,
    /// Activity type (string, as stored).
    pub activity_type: ActivityType,
    /// Observable.
    pub observable: String,
    /// Task text.
    pub task_text: String,
    /// Task hash.
    pub task_content_hash: String,
    /// Response text.
    pub response_text: String,
    /// Response hash.
    pub response_content_hash: String,
    /// Frozen rubric.
    pub rubric_json: String,
    /// Passing score.
    pub passing_score: f64,
    /// Status.
    pub status: AssessmentAttemptStatus,
    /// Criterion scores.
    pub rubric_score_json: String,
    /// Total score.
    pub score: f64,
    /// Passed.
    pub passed: bool,
    /// Evaluator identifier.
    pub evaluator_id: String,
    /// Evaluation method.
    pub evaluation_method: EvaluationMethod,
    /// Evaluation provenance.
    pub evaluation_provenance_json: String,
    /// Trust granted by the persistence boundary.
    pub trusted_evaluation: bool,
    /// Event protocol ("" = legacy grading time).
    pub event_protocol: String,
    /// Prior exposure time (learning event protocol).
    pub prior_exposure_at: Option<DateTime<Utc>>,
    /// Creation time.
    #[serde(default = "go::default_time")]
    pub created_at: DateTime<Utc>,
    /// Response commit time.
    pub submitted_at: Option<DateTime<Utc>>,
    /// Evaluation time.
    pub evaluated_at: Option<DateTime<Utc>>,
    /// Cancellation time.
    pub cancelled_at: Option<DateTime<Utc>>,
}

impl Default for AssessmentAttempt {
    fn default() -> Self {
        Self {
            id: String::new(),
            learner_id: String::new(),
            domain_id: String::new(),
            concept_id: String::new(),
            session_id: String::new(),
            activity_id: String::new(),
            activity_version: 0,
            decision_id: String::new(),
            curriculum_version: 0,
            curriculum_invalidated_version: 0,
            curriculum_concept_json: String::new(),
            outcome_ids_json: String::new(),
            activity_type: ActivityType::default(),
            observable: String::new(),
            task_text: String::new(),
            task_content_hash: String::new(),
            response_text: String::new(),
            response_content_hash: String::new(),
            rubric_json: String::new(),
            passing_score: 0.0,
            status: AssessmentAttemptStatus::default(),
            rubric_score_json: String::new(),
            score: 0.0,
            passed: false,
            evaluator_id: String::new(),
            evaluation_method: EvaluationMethod::default(),
            evaluation_provenance_json: String::new(),
            trusted_evaluation: false,
            event_protocol: String::new(),
            prior_exposure_at: None,
            created_at: go::zero_time(),
            submitted_at: None,
            evaluated_at: None,
            cancelled_at: None,
        }
    }
}
