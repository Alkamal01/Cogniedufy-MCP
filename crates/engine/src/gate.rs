// SPDX-License-Identifier: MIT

//! Gate: filters the candidate concepts (prerequisites, anti-repetition,
//! misconception restrictions, OVERLOAD escape) before selection.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::algorithms::{CardState, mastery_kst};
use crate::go;
use crate::models::{
    ActivityType, Alert, AlertType, AlertUrgency, ConceptState, KnowledgeSpace, Phase,
};

/// Default anti-repeat window.
pub const DEFAULT_ANTI_REPEAT_WINDOW: i64 = 3;
/// Routing cap of a prerequisite without spaced verification.
pub const UNVERIFIED_PREREQUISITE_MASTERY_CAP: f64 = 0.84;
/// Lower edge of the consolidation band.
pub const CONSOLIDATION_MASTERY_LOW: f64 = 0.10;
/// Upper edge of the consolidation band.
pub const CONSOLIDATION_MASTERY_HIGH: f64 = 0.85;

/// `map[string]bool` lookup with Go semantics (absent = false).
pub(crate) fn flag(m: &BTreeMap<String, bool>, key: &str) -> bool {
    m.get(key).copied().unwrap_or(false)
}

/// Gate input.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct GateInput {
    /// Current phase.
    pub phase: Phase,
    /// Domain concepts.
    #[serde(deserialize_with = "go::null_default")]
    pub concepts: Vec<String>,
    /// Concept states.
    #[serde(deserialize_with = "go::null_default")]
    pub states: BTreeMap<String, ConceptState>,
    /// Domain graph.
    pub graph: KnowledgeSpace,
    /// Concept -> has an active misconception.
    #[serde(deserialize_with = "go::null_default")]
    pub active_misconceptions: BTreeMap<String, bool>,
    /// Recent concepts, most recent first.
    #[serde(deserialize_with = "go::null_default")]
    pub recent_concepts: Vec<String>,
    /// Current alerts.
    #[serde(deserialize_with = "go::null_default")]
    pub alerts: Vec<Alert>,
    /// Anti-repeat window (0 disables).
    pub anti_repeat_window: i64,
    /// Spaced-verified concepts; `None` disables the prerequisite cap.
    pub verified_concepts: Option<BTreeMap<String, bool>>,
}

/// Routing mastery of a prerequisite: capped below the KST threshold when
/// verification is tracked and the prerequisite is unverified. NaN when the
/// state is absent or NaN.
pub fn prerequisite_routing_mastery(
    concept: &str,
    cs: Option<&ConceptState>,
    verified: Option<&BTreeMap<String, bool>>,
) -> f64 {
    let Some(cs) = cs.filter(|cs| !cs.p_mastery.is_nan()) else {
        return f64::NAN;
    };
    if let Some(v) = verified {
        if !flag(v, concept) {
            return cs.p_mastery.min(UNVERIFIED_PREREQUISITE_MASTERY_CAP);
        }
    }
    cs.p_mastery
}

/// A review-state card whose last review was at least a day after the
/// previous one.
pub fn spaced_success_verified(cs: Option<&ConceptState>) -> bool {
    cs.is_some_and(|cs| {
        cs.last_review.is_some_and(|t| !go::is_zero(&t))
            && cs.card_state == CardState::Review
            && cs.elapsed_days >= 1
    })
}

fn started_concept(cs: Option<&ConceptState>) -> bool {
    cs.is_some_and(|cs| {
        !cs.p_mastery.is_nan()
            && cs.p_mastery > CONSOLIDATION_MASTERY_LOW
            && cs.p_mastery < CONSOLIDATION_MASTERY_HIGH
    })
}

/// Forced non-concept action.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct EscapeAction {
    /// Activity type.
    #[serde(rename = "type")]
    pub activity_type: ActivityType,
    /// Format.
    pub format: String,
    /// Rationale.
    pub rationale: String,
}

/// Gate result; exactly one of escape, no-candidate or allowed concepts.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct GateResult {
    /// Escape action.
    pub escape_action: Option<EscapeAction>,
    /// No concept passed.
    pub no_candidate: bool,
    /// Candidates.
    #[serde(deserialize_with = "go::null_default")]
    pub allowed_concepts: Vec<String>,
    /// Per-concept activity restrictions.
    #[serde(deserialize_with = "go::null_default")]
    pub action_restriction: BTreeMap<String, Vec<ActivityType>>,
    /// Rationale.
    pub rationale: String,
}

/// Gate errors.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GateError {
    /// Phase not recognised.
    UnknownPhase(String),
    /// Result invariant violation (number of modes set).
    InvalidResult(usize),
}

impl std::fmt::Display for GateError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            GateError::UnknownPhase(p) => write!(f, "gate: unknown phase: {}", go::quote(p)),
            GateError::InvalidResult(n) => {
                write!(
                    f,
                    "gate result invariant violation: {n} modes set, expected exactly 1"
                )
            }
        }
    }
}

impl std::error::Error for GateError {}

impl GateResult {
    /// Checks the exactly-one-mode invariant.
    pub fn validate(&self) -> Result<(), GateError> {
        let modes = usize::from(self.escape_action.is_some())
            + usize::from(self.no_candidate)
            + usize::from(!self.allowed_concepts.is_empty());
        if modes != 1 {
            return Err(GateError::InvalidResult(modes));
        }
        Ok(())
    }
}

/// Applies the gate.
pub fn apply_gate(input: &GateInput) -> Result<GateResult, GateError> {
    match input.phase {
        Phase::Instruction | Phase::Diagnostic | Phase::Maintenance => {}
        _ => return Err(GateError::UnknownPhase(input.phase.as_str().to_string())),
    }
    if input
        .alerts
        .iter()
        .any(|a| a.alert_type == AlertType::Overload)
    {
        return Ok(GateResult {
            escape_action: Some(EscapeAction {
                activity_type: ActivityType::CloseSession,
                format: "session_overload".into(),
                rationale: "session >= 45 min (OVERLOAD)".into(),
            }),
            rationale: "OVERLOAD escape : close session".into(),
            ..Default::default()
        });
    }
    let kst = mastery_kst();
    let diagnostic = input.phase == Phase::Diagnostic;
    let verified = input.verified_concepts.as_ref();
    let prereq_ok = |c: &str| {
        diagnostic || prereqs_satisfied_for(c, &input.graph, &input.states, kst, verified)
    };
    let after_prereq: Vec<&String> = input.concepts.iter().filter(|c| prereq_ok(c)).collect();

    let mut n = input.anti_repeat_window.max(0);
    let max_exclusion = (input.concepts.len() as i64 - 1).max(0);
    n = n.min(max_exclusion);
    let mut recent_set: BTreeSet<&String> = BTreeSet::new();
    if n > 0 {
        let end = (n as usize).min(input.recent_concepts.len());
        recent_set.extend(input.recent_concepts[..end].iter());
    }
    let forgetting_set = alert_concept_set(&input.alerts, &AlertType::Forgetting);

    let mut final_candidates: Vec<String> = Vec::new();
    for c in &after_prereq {
        let in_recent = recent_set.contains(*c);
        let has_forgetting = forgetting_set.contains(c.as_str());
        let has_misconception = flag(&input.active_misconceptions, c);
        let consolidating = !diagnostic
            && started_concept(input.states.get(*c))
            && !last_two_are(&input.recent_concepts, c);
        if !in_recent || has_forgetting || has_misconception || consolidating {
            final_candidates.push((*c).clone());
        }
    }
    let anti_repeat_relaxed = final_candidates.is_empty() && !after_prereq.is_empty();
    if anti_repeat_relaxed {
        final_candidates = after_prereq.iter().map(|c| (*c).clone()).collect();
    }
    if final_candidates.is_empty() {
        return Ok(GateResult {
            no_candidate: true,
            rationale: "no candidate satisfies prerequisites".into(),
            ..Default::default()
        });
    }
    let critical: BTreeSet<&str> = input
        .alerts
        .iter()
        .filter(|a| a.alert_type == AlertType::Forgetting && a.urgency == AlertUrgency::Critical)
        .map(|a| a.concept.as_str())
        .collect();
    let mut forgetting_restriction_fired = false;
    if !critical.is_empty() {
        let restricted: Vec<String> = final_candidates
            .iter()
            .filter(|c| critical.contains(c.as_str()))
            .cloned()
            .collect();
        if !restricted.is_empty() {
            final_candidates = restricted;
            forgetting_restriction_fired = true;
        }
    }
    let mut restrictions = BTreeMap::new();
    for c in &final_candidates {
        if flag(&input.active_misconceptions, c) {
            restrictions.insert(c.clone(), vec![ActivityType::DebugMisconception]);
        }
    }
    let mut rationale = format!(
        "{} candidats apres prereq+anti-rep (window effective={}) ; {} sous restriction misconception",
        final_candidates.len(),
        n,
        restrictions.len()
    );
    if forgetting_restriction_fired {
        rationale += " ; pool restreint aux concepts FORGETTING-Critical (issue #16)";
    }
    if anti_repeat_relaxed {
        rationale += " ; anti-repetition relaxed: every prerequisite-eligible concept was recent";
    }
    Ok(GateResult {
        allowed_concepts: final_candidates,
        action_restriction: restrictions,
        rationale,
        ..Default::default()
    })
}

fn last_two_are(recent: &[String], concept: &str) -> bool {
    recent.len() >= 2 && recent[0] == concept && recent[1] == concept
}

pub(crate) fn prereqs_satisfied_for(
    concept: &str,
    graph: &KnowledgeSpace,
    states: &BTreeMap<String, ConceptState>,
    kst_threshold: f64,
    verified: Option<&BTreeMap<String, bool>>,
) -> bool {
    let Some(prereqs) = graph.prerequisites.get(concept) else {
        return true;
    };
    for prereq in prereqs {
        let Some(cs) = states.get(prereq) else {
            return false;
        };
        let pm = prerequisite_routing_mastery(prereq, Some(cs), verified);
        if pm.is_nan() || pm < kst_threshold {
            return false;
        }
    }
    true
}

pub(crate) fn alert_concept_set<'a>(alerts: &'a [Alert], t: &AlertType) -> BTreeSet<&'a str> {
    alerts
        .iter()
        .filter(|a| a.alert_type == *t)
        .map(|a| a.concept.as_str())
        .collect()
}
