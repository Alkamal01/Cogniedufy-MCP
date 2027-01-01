// SPDX-License-Identifier: MIT

use serde::{Deserialize, Serialize};

/// Milestone brief kind.
pub const MOTIVATION_KIND_MILESTONE: &str = "milestone";
/// Phase transition brief kind.
pub const MOTIVATION_KIND_PHASE_TRANSITION: &str = "phase_transition";
/// Competence value brief kind.
pub const MOTIVATION_KIND_COMPETENCE_VALUE: &str = "competence_value";
/// Growth mindset brief kind.
pub const MOTIVATION_KIND_GROWTH_MINDSET: &str = "growth_mindset";
/// Affect reframe brief kind.
pub const MOTIVATION_KIND_AFFECT_REFRAME: &str = "affect_reframe";
/// Plateau recontext brief kind.
pub const MOTIVATION_KIND_PLATEAU_RECONTEXT: &str = "plateau_recontext";
/// Why-this-exercise brief kind.
pub const MOTIVATION_KIND_WHY_THIS_EXERCISE: &str = "why_this_exercise";

/// Hidi-Renninger triggered phase.
pub const INTEREST_PHASE_TRIGGERED: &str = "triggered";
/// Hidi-Renninger sustained phase.
pub const INTEREST_PHASE_SUSTAINED: &str = "sustained";
/// Hidi-Renninger emerging phase.
pub const INTEREST_PHASE_EMERGING: &str = "emerging";
/// Hidi-Renninger individual phase.
pub const INTEREST_PHASE_INDIVIDUAL: &str = "individual";

/// Value axes in rotation order.
pub const VALUE_AXES: [&str; 4] = ["financial", "employment", "intellectual", "innovation"];

/// Motivation brief attached to an activity.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct MotivationBrief {
    /// Brief kind ("" = silence).
    pub kind: String,
    /// Personal goal link.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub goal_link: String,
    /// Value framing.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub value_framing: Option<ValueFraming>,
    /// Milestone progress.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub progress_delta: Option<ProgressDelta>,
    /// Recent failure context.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub failure_context: Option<FailureMeta>,
    /// Recent affect context.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub affect_context: Option<AffectMeta>,
    /// Interest phase.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub interest_phase: String,
    /// Instruction for the LLM.
    pub instruction: String,
}

/// Value framing of a competence_value brief.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct ValueFraming {
    /// financial | employment | intellectual | innovation.
    pub axis: String,
    /// Authored statement.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub statement: String,
    /// Concept relevance.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub concept_relevance: String,
}

/// Authored value framings of a domain.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct DomainValueFramings {
    /// Financial axis.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub financial: String,
    /// Employment axis.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub employment: String,
    /// Intellectual axis.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub intellectual: String,
    /// Innovation axis.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub innovation: String,
}

impl DomainValueFramings {
    /// Statement of one axis ("" when unknown).
    pub fn statement_for(&self, axis: &str) -> &str {
        match axis {
            "financial" => &self.financial,
            "employment" => &self.employment,
            "intellectual" => &self.intellectual,
            "innovation" => &self.innovation,
            _ => "",
        }
    }
}

/// Milestone progress.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct ProgressDelta {
    /// Concept.
    pub concept: String,
    /// Estimate now.
    pub mastery_now: f64,
    /// Estimate before.
    pub mastery_was: f64,
    /// Milestone crossed.
    pub threshold: f64,
}

/// Recent failure context.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct FailureMeta {
    /// Concept.
    pub concept: String,
    /// Hints requested.
    pub hints_requested: i64,
    /// Error type.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub error_type: String,
    /// Misconception type.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub misconception_type: String,
    /// Whole hours since the failure.
    pub hours_ago: i64,
}

/// Recent affect context.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct AffectMeta {
    /// Session.
    pub session_id: String,
    /// satisfaction | difficulty | energy.
    pub dimension: String,
    /// Value of that dimension.
    pub value: i64,
    /// Whole hours since the check-in.
    pub hours_ago: i64,
}
