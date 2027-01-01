// SPDX-License-Identifier: MIT

use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::go::{self, string_enum};

string_enum! {
    /// Pedagogical phase of a domain. Unknown values (including "") are kept.
    Phase {
        /// Teaching new concepts on the prerequisite fringe.
        Instruction => "INSTRUCTION",
        /// Cold adaptive placement.
        Diagnostic => "DIAGNOSTIC",
        /// Spaced maintenance of estimated concepts.
        Maintenance => "MAINTENANCE",
    }
}

string_enum! {
    /// Kind of an alert.
    AlertType {
        /// FSRS retention below the warning band.
        Forgetting => "FORGETTING",
        /// Historical plateau alert (no longer emitted).
        Plateau => "PLATEAU",
        /// Three or more consecutive failures.
        ZpdDrift => "ZPD_DRIFT",
        /// Session longer than 45 minutes.
        Overload => "OVERLOAD",
        /// Ready to attempt a mastery challenge.
        MasteryReady => "MASTERY_READY",
        /// Legacy dependency alert.
        DependencyIncreasing => "DEPENDENCY_INCREASING",
        /// Persistent calibration bias.
        CalibrationDiverging => "CALIBRATION_DIVERGING",
        /// Negative affect across sessions.
        AffectNegative => "AFFECT_NEGATIVE",
        /// High estimate but failing transfer.
        TransferBlocked => "TRANSFER_BLOCKED",
    }
}

string_enum! {
    /// Urgency of an alert.
    AlertUrgency {
        /// Must be handled first.
        Critical => "critical",
        /// Worth surfacing.
        Warning => "warning",
        /// Informational.
        Info => "info",
    }
}

/// A derived learner alert.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Alert {
    /// Domain of the alert, when known.
    pub domain_id: String,
    /// Alert kind.
    #[serde(rename = "type")]
    pub alert_type: AlertType,
    /// Concept concerned ("" for learner-level alerts).
    pub concept: String,
    /// Urgency.
    pub urgency: AlertUrgency,
    /// Current FSRS retention (FORGETTING).
    pub retention: f64,
    /// Hours until retention reaches the critical band (FORGETTING).
    pub hours_until_critical: f64,
    /// Historical PLATEAU field.
    pub sessions_stalled: i64,
    /// Observed failure share (ZPD_DRIFT).
    pub error_rate: f64,
    /// Short recommended action.
    pub recommended_action: String,
}

string_enum! {
    /// Activity kinds the engine can recommend or record.
    ActivityType {
        /// Spaced retrieval.
        Recall => "RECALL_EXERCISE",
        /// Introduction of a concept.
        NewConcept => "NEW_CONCEPT",
        /// Integrated summative challenge.
        MasteryChallenge => "MASTERY_CHALLENGE",
        /// Debugging case.
        DebuggingCase => "DEBUGGING_CASE",
        /// Rest / nothing to do.
        Rest => "REST",
        /// Domain setup.
        SetupDomain => "SETUP_DOMAIN",
        /// Guided practice.
        Practice => "PRACTICE",
        /// Misconception confrontation.
        DebugMisconception => "DEBUG_MISCONCEPTION",
        /// Feynman explanation.
        FeynmanPrompt => "FEYNMAN_PROMPT",
        /// Transfer probe.
        TransferProbe => "TRANSFER_PROBE",
        /// Cold diagnostic item.
        DiagnosticAssessment => "DIAGNOSTIC_ASSESSMENT",
        /// Close the session (overload escape).
        CloseSession => "CLOSE_SESSION",
    }
}

/// The activity the orchestrator serves.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Activity {
    /// Activity kind.
    #[serde(rename = "type")]
    pub activity_type: ActivityType,
    /// Target concept ("" for REST / CLOSE_SESSION).
    pub concept: String,
    /// Generation difficulty target on the 0..1 scale.
    pub difficulty_target: f64,
    /// Format label.
    pub format: String,
    /// Estimated minutes.
    pub estimated_minutes: i64,
    /// Audit rationale.
    pub rationale: String,
    /// Instruction for the LLM.
    pub prompt_for_llm: String,
}

string_enum! {
    /// How a response updates BKT.
    BktUpdateMode {
        /// Posterior only (measurement).
        ObservationOnly => "observation_only",
        /// Posterior plus the learning transition.
        LearningOpportunity => "learning_opportunity",
    }
}

/// A prerequisite graph.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct KnowledgeSpace {
    /// Concepts in declaration order.
    #[serde(deserialize_with = "go::null_default")]
    pub concepts: Vec<String>,
    /// Concept -> its direct prerequisites.
    #[serde(deserialize_with = "go::null_default")]
    pub prerequisites: BTreeMap<String, Vec<String>>,
}

/// Goal relevance vector persisted on a domain.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct GoalRelevance {
    /// Graph version the vector was computed for.
    pub for_graph_version: i64,
    /// Concept -> relevance weight.
    #[serde(deserialize_with = "go::null_default")]
    pub relevance: BTreeMap<String, f64>,
    /// When the vector was set.
    #[serde(default = "go::default_time")]
    pub set_at: DateTime<Utc>,
}

impl Default for GoalRelevance {
    fn default() -> Self {
        Self {
            for_graph_version: 0,
            relevance: BTreeMap::new(),
            set_at: go::zero_time(),
        }
    }
}

/// A learning domain (a course) of one learner.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Domain {
    /// Identifier.
    pub id: String,
    /// Owner.
    pub learner_id: String,
    /// Display name.
    pub name: String,
    /// Learner's goal.
    pub personal_goal: String,
    /// Prerequisite graph.
    pub graph: KnowledgeSpace,
    /// Authored value framings as JSON (see [`DomainValueFramings`]).
    pub value_framings_json: String,
    /// Last value axis used by competence_value briefs.
    pub last_value_axis: String,
    /// Archived flag.
    pub archived: bool,
    /// High-stakes flag.
    pub high_stakes: bool,
    /// Optional priority rank.
    pub priority_rank: Option<i64>,
    /// Graph version, bumped on each graph change.
    pub graph_version: i64,
    /// Goal relevance as JSON (see [`GoalRelevance`]).
    pub goal_relevance_json: String,
    /// Goal relevance version.
    pub goal_relevance_version: i64,
    /// Current phase ("" means legacy NULL, treated as INSTRUCTION).
    pub phase: Phase,
    /// When the phase last changed.
    #[serde(default = "go::default_time")]
    pub phase_changed_at: DateTime<Utc>,
    /// Mean entropy snapshot taken on entering DIAGNOSTIC.
    pub phase_entry_entropy: f64,
    /// Creation time.
    #[serde(default = "go::default_time")]
    pub created_at: DateTime<Utc>,
    /// Soft-deletion time.
    pub deleted_at: Option<DateTime<Utc>>,
}

impl Default for Domain {
    fn default() -> Self {
        Self {
            id: String::new(),
            learner_id: String::new(),
            name: String::new(),
            personal_goal: String::new(),
            graph: KnowledgeSpace::default(),
            value_framings_json: String::new(),
            last_value_axis: String::new(),
            archived: false,
            high_stakes: false,
            priority_rank: None,
            graph_version: 0,
            goal_relevance_json: String::new(),
            goal_relevance_version: 0,
            phase: Phase::default(),
            phase_changed_at: go::zero_time(),
            phase_entry_entropy: 0.0,
            created_at: go::zero_time(),
            deleted_at: None,
        }
    }
}

const DEFAULT_UNCOVERED_RELEVANCE_FLOOR: f64 = 0.1;

impl Domain {
    /// Parses `goal_relevance_json`; `None` when empty or corrupt.
    pub fn parse_goal_relevance(&self) -> Option<GoalRelevance> {
        if self.goal_relevance_json.is_empty() {
            return None;
        }
        if self.goal_relevance_json.trim() == "null" {
            return Some(GoalRelevance::default());
        }
        serde_json::from_str(&self.goal_relevance_json).ok()
    }

    /// True when the vector is missing (for a versioned graph) or older than
    /// the graph.
    pub fn is_goal_relevance_stale(&self) -> bool {
        match self.parse_goal_relevance() {
            None => self.graph_version > 0,
            Some(gr) => gr.for_graph_version < self.graph_version,
        }
    }

    /// The relevance vector used for routing. `None` means no vector (uniform
    /// 1.0). A stale vector grants [`default_uncovered_relevance`] to concepts
    /// it does not cover.
    pub fn effective_goal_relevance(&self) -> Option<BTreeMap<String, f64>> {
        let gr = self.parse_goal_relevance()?;
        let mut effective = gr.relevance.clone();
        if !self.is_goal_relevance_stale() {
            return Some(effective);
        }
        let fallback = default_uncovered_relevance(&gr.relevance);
        for concept in &self.graph.concepts {
            effective.entry(concept.clone()).or_insert(fallback);
        }
        Some(effective)
    }

    /// Concepts of the graph absent from the relevance vector, in graph order.
    pub fn uncovered_concepts(&self) -> Vec<String> {
        let gr = self.parse_goal_relevance();
        self.graph
            .concepts
            .iter()
            .filter(|c| gr.as_ref().is_none_or(|gr| !gr.relevance.contains_key(*c)))
            .cloned()
            .collect()
    }
}

/// Weight granted to concepts a stale relevance vector does not cover: the
/// mean of the vector clamped to [0.1, 1], or 1 for an empty vector.
pub fn default_uncovered_relevance(relevance: &BTreeMap<String, f64>) -> f64 {
    if relevance.is_empty() {
        return 1.0;
    }
    let sum: f64 = go_map_sum(relevance);
    let mean = sum / relevance.len() as f64;
    mean.clamp(DEFAULT_UNCOVERED_RELEVANCE_FLOOR, 1.0)
}

// Go iterates the map in random order; summation order can change the last
// bit of the mean. Sorted order is used here.
fn go_map_sum(m: &BTreeMap<String, f64>) -> f64 {
    m.values().fold(0.0, |acc, v| acc + v)
}
