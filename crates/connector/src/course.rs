// SPDX-License-Identifier: MIT
//! One course per file, `courses/<id>.json`, in the learner's storage.
//!
//! The file holds what the Go server kept in Postgres for one domain: the
//! course map, the concept states, the interaction log with the "before"
//! snapshots the action history needs, assessment and transfer evidence, and
//! the open session. Every engine call is a pure function over this file.

use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, Utc};
use cogniedufy_engine::{
    alerts::{EvidenceSnapshot, MasteryAlertEvidence, compute_alerts_with_evidence},
    history::{self, HistoryRow},
    models::{
        AssessmentAttempt, ConceptState, Domain, Interaction, KnowledgeSpace, Phase, TransferRecord,
    },
    olm::{OlmInput, OlmSnapshot, build_olm_snapshot},
    orchestrator::{OrchestratorSnapshot, PhaseWrite},
};
use cogniedufy_store::AppliedOps;
use serde::{Deserialize, Serialize};

/// Schema name of a course document.
pub const COURSE_SCHEMA: &str = "cogniedufy.course";
/// Current schema version of a course document.
pub const COURSE_VERSION: u32 = 1;
/// Folder of course documents.
pub const COURSES_DIR: &str = "courses/";
/// Interactions kept per course; the oldest are dropped first. The engine
/// reads at most the last 50 per concept and 100 per domain.
pub const MAX_INTERACTIONS: usize = 5000;
/// Concepts allowed in one course.
pub const MAX_CONCEPTS: usize = 500;
/// Interactions the open learner model reads (Go `DefaultRecentInteractionsWindow`).
const OLM_RECENT_INTERACTIONS: usize = 20;

/// Path of a course document.
pub fn course_path(id: &str) -> String {
    format!("{COURSES_DIR}{id}.json")
}

/// One interaction with the snapshot taken before it was applied.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct StoredInteraction {
    /// The interaction.
    pub interaction: Interaction,
    /// Concept state before the interaction, as JSON.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub before_json: Option<String>,
}

/// A session in progress.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OpenSession {
    /// Session id.
    pub id: String,
    /// Start time.
    pub started_at: DateTime<Utc>,
}

/// The `courses/<id>.json` document.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct CourseFile {
    /// Course map, goal and phase.
    pub domain: Domain,
    /// Concept states by concept.
    #[serde(default)]
    pub states: BTreeMap<String, ConceptState>,
    /// Interaction log, oldest first.
    #[serde(default)]
    pub interactions: Vec<StoredInteraction>,
    /// Evaluated assessment attempts.
    #[serde(default)]
    pub assessments: Vec<AssessmentAttempt>,
    /// Transfer records.
    #[serde(default)]
    pub transfers: Vec<TransferRecord>,
    /// Confidence predictions and their results.
    #[serde(default)]
    pub calibrations: Vec<cogniedufy_engine::models::CalibrationRecord>,
    /// Mood check-ins, oldest first.
    #[serde(default)]
    pub affects: Vec<cogniedufy_engine::models::AffectState>,
    /// Session in progress, if any.
    #[serde(default)]
    pub open_session: Option<OpenSession>,
    /// Number of sessions started.
    #[serde(default)]
    pub sessions_started: u64,
    /// Next interaction id.
    #[serde(default)]
    pub next_interaction_id: i64,
    /// Operation ids already applied.
    #[serde(default)]
    pub applied: AppliedOps,
}

/// Why a course map was refused.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum GraphError {
    /// No concepts.
    #[error("a course needs at least one concept")]
    Empty,
    /// Too many concepts.
    #[error("a course can have at most {MAX_CONCEPTS} concepts")]
    TooLarge,
    /// Blank concept name.
    #[error("concept names cannot be blank")]
    Blank,
    /// A prerequisite names an unknown concept.
    #[error("{0} is listed as a prerequisite but is not a concept of the course")]
    Unknown(String),
    /// The prerequisites form a cycle.
    #[error("the prerequisites form a cycle through {0}")]
    Cycle(String),
}

/// Adds concepts and prerequisites to a graph and checks the result.
pub fn extend_graph(
    graph: &KnowledgeSpace,
    concepts: &[String],
    prerequisites: &BTreeMap<String, Vec<String>>,
) -> Result<KnowledgeSpace, GraphError> {
    let mut next = graph.clone();
    for c in concepts {
        let c = c.trim();
        if c.is_empty() {
            return Err(GraphError::Blank);
        }
        if !next.concepts.iter().any(|x| x == c) {
            next.concepts.push(c.to_string());
        }
    }
    let known: BTreeSet<&str> = next.concepts.iter().map(String::as_str).collect();
    let mut merged = next.prerequisites.clone();
    for (concept, prereqs) in prerequisites {
        let concept = concept.trim();
        if !known.contains(concept) {
            return Err(GraphError::Unknown(concept.to_string()));
        }
        let entry = merged.entry(concept.to_string()).or_default();
        for p in prereqs {
            let p = p.trim();
            if !known.contains(p) {
                return Err(GraphError::Unknown(p.to_string()));
            }
            if !entry.iter().any(|x| x == p) {
                entry.push(p.to_string());
            }
        }
    }
    next.prerequisites = merged;
    if next.concepts.is_empty() {
        return Err(GraphError::Empty);
    }
    if next.concepts.len() > MAX_CONCEPTS {
        return Err(GraphError::TooLarge);
    }
    check_acyclic(&next)?;
    Ok(next)
}

fn check_acyclic(graph: &KnowledgeSpace) -> Result<(), GraphError> {
    #[derive(Clone, Copy, PartialEq)]
    enum Mark {
        New,
        Open,
        Done,
    }
    let mut marks: BTreeMap<&str, Mark> = graph
        .concepts
        .iter()
        .map(|c| (c.as_str(), Mark::New))
        .collect();
    fn visit<'a>(
        c: &'a str,
        graph: &'a KnowledgeSpace,
        marks: &mut BTreeMap<&'a str, Mark>,
    ) -> Result<(), GraphError> {
        match marks.get(c).copied().unwrap_or(Mark::Done) {
            Mark::Done => return Ok(()),
            Mark::Open => return Err(GraphError::Cycle(c.to_string())),
            Mark::New => {}
        }
        marks.insert(c, Mark::Open);
        for p in graph.prerequisites.get(c).into_iter().flatten() {
            visit(p, graph, marks)?;
        }
        marks.insert(c, Mark::Done);
        Ok(())
    }
    for c in &graph.concepts {
        visit(c, graph, &mut marks)?;
    }
    Ok(())
}

/// A URL-safe course id from its name plus a random suffix.
pub fn new_course_id(name: &str) -> String {
    let mut slug: String = name
        .to_lowercase()
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .collect();
    while slug.contains("--") {
        slug = slug.replace("--", "-");
    }
    let slug: String = slug.trim_matches('-').chars().take(40).collect();
    let slug = slug.trim_end_matches('-');
    let mut bytes = [0u8; 4];
    let _ = getrandom::fill(&mut bytes);
    let suffix = hex::encode(bytes);
    if slug.is_empty() {
        format!("course-{suffix}")
    } else {
        format!("{slug}-{suffix}")
    }
}

impl CourseFile {
    /// A new course.
    pub fn new(
        id: &str,
        learner_id: &str,
        name: &str,
        goal: &str,
        graph: KnowledgeSpace,
        now: DateTime<Utc>,
    ) -> Self {
        let domain = Domain {
            id: id.to_string(),
            learner_id: learner_id.to_string(),
            name: name.to_string(),
            personal_goal: goal.to_string(),
            graph,
            graph_version: 1,
            phase: Phase::Instruction,
            phase_changed_at: now,
            created_at: now,
            ..Default::default()
        };
        Self {
            domain,
            next_interaction_id: 1,
            ..Default::default()
        }
    }

    /// Interactions only, oldest first.
    pub fn interaction_list(&self) -> Vec<Interaction> {
        self.interactions
            .iter()
            .map(|s| s.interaction.clone())
            .collect()
    }

    /// Concept states in graph order.
    pub fn state_list(&self) -> Vec<ConceptState> {
        self.states.values().cloned().collect()
    }

    /// Trusted evidence grouped by concept.
    pub fn evidence(&self) -> EvidenceSnapshot {
        let mut snap = EvidenceSnapshot {
            learner_id: self.domain.learner_id.clone(),
            domain_id: self.domain.id.clone(),
            ..Default::default()
        };
        for t in &self.transfers {
            snap.transfers_by_concept
                .entry(t.concept_id.clone())
                .or_default()
                .push(t.clone());
        }
        for a in &self.assessments {
            snap.assessments_by_concept
                .entry(a.concept_id.clone())
                .or_default()
                .push(a.clone());
        }
        snap
    }

    /// Session start as the engine expects it.
    pub fn session_start(&self, now: DateTime<Utc>) -> DateTime<Utc> {
        history::session_start(
            self.open_session.as_ref().map(|s| s.started_at),
            &self.interaction_list(),
            now,
        )
    }

    /// Opens a session if none is open and returns its id.
    pub fn ensure_session(&mut self, now: DateTime<Utc>) -> String {
        if let Some(s) = &self.open_session {
            return s.id.clone();
        }
        self.sessions_started += 1;
        let id = format!("{}-s{}", self.domain.id, self.sessions_started);
        self.open_session = Some(OpenSession {
            id: id.clone(),
            started_at: now,
        });
        id
    }

    /// Orchestrator snapshot of this course.
    pub fn orchestrator_snapshot(&self) -> OrchestratorSnapshot {
        let interactions = self.interaction_list();
        let concepts = self.domain.graph.concepts.clone();
        let rows: Vec<HistoryRow> = self
            .interactions
            .iter()
            .map(|s| HistoryRow {
                interaction: s.interaction.clone(),
                before_json: s.before_json.clone(),
            })
            .collect();
        let mut first_active = BTreeMap::new();
        let mut action_histories = BTreeMap::new();
        for c in &concepts {
            if let Some(g) = history::first_active_misconception(&interactions, c) {
                first_active.insert(c.clone(), g);
            }
            action_histories.insert(
                c.clone(),
                history::action_history(&rows, c, history::ACTION_HISTORY_LIMIT),
            );
        }
        OrchestratorSnapshot {
            domain: self.domain.clone(),
            concept_states: self.state_list(),
            active_misconceptions: history::active_misconceptions(&interactions, &concepts),
            first_active_misconceptions: first_active,
            action_histories,
            recent_concepts: history::recent_concepts(
                &interactions,
                cogniedufy_engine::orchestrator::RECENT_CONCEPTS_LIMIT,
            ),
            diagnostic_observations: history::qualified_diagnostic_observations(
                &interactions,
                &self.assessments,
                self.domain.phase_changed_at,
            ),
            recent_interactions: history::recent_interactions(
                &interactions,
                cogniedufy_engine::orchestrator::RECENT_INTERACTION_WINDOW,
            ),
            recent_decisions: None,
            evidence: self.evidence(),
        }
    }

    /// Applies a phase change asked for by the orchestrator.
    pub fn apply_phase_write(&mut self, write: &PhaseWrite) {
        if self.domain.phase != write.from && !(write.from == Phase::default()) {
            return;
        }
        self.domain.phase = write.to.clone();
        self.domain.phase_changed_at = write.at;
        if write.to == Phase::Diagnostic {
            self.domain.phase_entry_entropy = write.entry_entropy;
        }
    }

    /// Alerts at `now`.
    pub fn alerts(&self, now: DateTime<Utc>) -> Vec<cogniedufy_engine::models::Alert> {
        let interactions = history::recent_interactions(
            &self.interaction_list(),
            cogniedufy_engine::orchestrator::RECENT_INTERACTION_WINDOW,
        );
        let evidence = self.evidence();
        let by_concept: BTreeMap<String, MasteryAlertEvidence> = self
            .domain
            .graph
            .concepts
            .iter()
            .map(|c| (c.clone(), evidence.for_concept(c)))
            .collect();
        compute_alerts_with_evidence(
            &self.state_list(),
            &interactions,
            &by_concept,
            self.session_start(now),
            now,
        )
    }

    /// Open learner model at `now`.
    pub fn olm(&self, now: DateTime<Utc>) -> OlmSnapshot {
        let calibration_history = self
            .calibrations
            .iter()
            .rev()
            .filter_map(|c| c.delta)
            .take(20)
            .collect();
        let recent_affects = self.affects.iter().rev().take(3).cloned().collect();
        build_olm_snapshot(
            &OlmInput {
                domain: self.domain.clone(),
                concept_states: self.state_list(),
                recent_interactions: history::recent_interactions(
                    &self.interaction_list(),
                    OLM_RECENT_INTERACTIONS,
                ),
                evidence: self.evidence(),
                recent_affects,
                calibration_history,
            },
            now,
        )
    }

    /// Narrow model view and alerts used by narrative memory.
    pub fn memory_views(
        &self,
        now: DateTime<Utc>,
    ) -> (crate::memory::OlmView, Vec<crate::memory::AlertView>) {
        use cogniedufy_engine::models::{AlertType, AlertUrgency};
        let olm = self.olm(now);
        let concept_bucket = olm
            .mastery_stages
            .iter()
            .map(|(c, status)| {
                let bucket = cogniedufy_engine::olm::olm_bucket(self.states.get(c), status);
                (c.clone(), bucket.to_string())
            })
            .collect();
        let view = crate::memory::OlmView {
            focus_concept: olm.focus_concept.clone(),
            concept_bucket,
        };
        let alerts = self
            .alerts(now)
            .into_iter()
            .map(|a| crate::memory::AlertView {
                forgetting: a.alert_type == AlertType::Forgetting,
                critical: a.urgency == AlertUrgency::Critical,
                concept: a.concept,
                retention: a.retention,
            })
            .collect();
        (view, alerts)
    }

    /// Trims evidence lists so the file stays small.
    pub fn trim_evidence(&mut self) {
        fn keep_last<T>(v: &mut Vec<T>, n: usize) {
            if v.len() > n {
                let drop = v.len() - n;
                v.drain(..drop);
            }
        }
        keep_last(&mut self.calibrations, 500);
        keep_last(&mut self.affects, 500);
        keep_last(&mut self.transfers, 1000);
        keep_last(&mut self.assessments, 1000);
    }

    /// Appends an interaction, keeping the log bounded.
    pub fn push_interaction(&mut self, mut interaction: Interaction, before_json: Option<String>) {
        if self.next_interaction_id <= 0 {
            self.next_interaction_id = self.interactions.len() as i64 + 1;
        }
        interaction.id = self.next_interaction_id;
        self.next_interaction_id += 1;
        self.interactions.push(StoredInteraction {
            interaction,
            before_json,
        });
        if self.interactions.len() > MAX_INTERACTIONS {
            let drop = self.interactions.len() - MAX_INTERACTIONS;
            self.interactions.drain(..drop);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn graph(concepts: &[&str], prereqs: &[(&str, &[&str])]) -> Result<KnowledgeSpace, GraphError> {
        let concepts: Vec<String> = concepts.iter().map(|s| s.to_string()).collect();
        let prereqs = prereqs
            .iter()
            .map(|(c, ps)| (c.to_string(), ps.iter().map(|p| p.to_string()).collect()))
            .collect();
        extend_graph(&KnowledgeSpace::default(), &concepts, &prereqs)
    }

    #[test]
    fn graph_checks() {
        assert!(graph(&["a", "b"], &[("b", &["a"])]).is_ok());
        assert_eq!(graph(&[], &[]), Err(GraphError::Empty));
        assert_eq!(
            graph(&["a"], &[("a", &["x"])]),
            Err(GraphError::Unknown("x".into()))
        );
        assert!(matches!(
            graph(&["a", "b"], &[("a", &["b"]), ("b", &["a"])]),
            Err(GraphError::Cycle(_))
        ));
        assert_eq!(graph(&[" "], &[]), Err(GraphError::Blank));
    }

    #[test]
    fn course_ids_are_path_safe() {
        let id = new_course_id("Go: concurrency & channels!");
        assert!(id.starts_with("go-concurrency-channels-"), "{id}");
        assert!(id.chars().all(|c| c.is_ascii_alphanumeric() || c == '-'));
        assert!(new_course_id("???").starts_with("course-"));
    }
}
