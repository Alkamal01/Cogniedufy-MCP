// SPDX-License-Identifier: MIT

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use super::{ActivityType, BktUpdateMode, CurriculumConcept};
use crate::go;

/// Version of the pedagogical policy.
pub const PEDAGOGICAL_POLICY_VERSION: &str = "2026-10-parameters-v6";

/// The decision contract returned with an activity.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct PedagogicalContract {
    /// Learning event protocol.
    pub learning_event_protocol: String,
    /// Decision identifier.
    pub decision_id: String,
    /// Policy version.
    pub policy_version: String,
    /// BKT update mode of the recommended activity.
    pub bkt_update_mode: BktUpdateMode,
    /// Curriculum version.
    pub curriculum_version: i64,
    /// Competency.
    pub competency: Option<CurriculumConcept>,
    /// Intent.
    pub intent: String,
    /// Target concept.
    pub target_concept: String,
    /// Recommended activity type.
    pub recommended_activity_type: ActivityType,
    /// Constraints.
    pub constraints: PedagogicalConstraints,
    /// Allowed variants.
    pub allowed_variants: Vec<String>,
    /// LLM discretion.
    pub llm_discretion: PedagogicalLlmDiscretion,
    /// Fade guidance.
    pub fade_guidance: Option<PedagogicalFadeGuidance>,
    /// Episodic context (free JSON).
    pub episodic_context: Option<serde_json::Value>,
    /// Reasoning request.
    pub reasoning_request: Option<ReasoningRequest>,
    /// Learner explanation.
    pub learner_explanation: String,
    /// Audit rationale.
    pub audit_rationale: String,
    /// LLM instruction.
    pub llm_instruction: String,
}

/// Reasoning request.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct ReasoningRequest {
    /// Task.
    pub task: String,
    /// Constraints.
    pub constraints: Vec<String>,
    /// Output required.
    pub output_required: String,
    /// Enabled because.
    pub enabled_because: Vec<String>,
}

/// Contract constraints.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct PedagogicalConstraints {
    /// Evidence to collect.
    pub must_collect: Vec<String>,
    /// Things to avoid.
    pub avoid: Vec<String>,
}

/// LLM discretion flags.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct PedagogicalLlmDiscretion {
    /// Can change format.
    pub can_change_format: bool,
    /// Can request clarification.
    pub can_request_clarification: bool,
    /// Can propose negotiation.
    pub can_propose_negotiation: bool,
    /// Cannot mark mastery without evidence.
    pub cannot_mark_mastery_without_evidence: bool,
}

/// Fade guidance.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct PedagogicalFadeGuidance {
    /// Hint level.
    pub hint_level: String,
    /// Webhook frequency.
    pub webhook_frequency: String,
    /// ZPD aggressiveness.
    pub zpd_aggressiveness: String,
    /// Proactive review enabled.
    pub proactive_review_enabled: bool,
    /// Instruction.
    pub instruction: String,
}

/// A served pedagogical decision.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct PedagogicalDecision {
    /// Identifier.
    pub id: String,
    /// Learner.
    pub learner_id: String,
    /// Domain.
    pub domain_id: String,
    /// Session.
    pub session_id: String,
    /// Curriculum version.
    pub curriculum_version: i64,
    /// Policy version.
    pub policy_version: String,
    /// Contract.
    pub contract: PedagogicalContract,
    /// Context JSON.
    pub context_json: String,
    /// Creation time.
    pub created_at: DateTime<Utc>,
}

impl Default for PedagogicalDecision {
    fn default() -> Self {
        Self {
            id: String::new(),
            learner_id: String::new(),
            domain_id: String::new(),
            session_id: String::new(),
            curriculum_version: 0,
            policy_version: String::new(),
            contract: PedagogicalContract::default(),
            context_json: String::new(),
            created_at: go::zero_time(),
        }
    }
}
