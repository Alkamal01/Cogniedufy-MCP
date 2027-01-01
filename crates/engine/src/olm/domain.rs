// SPDX-License-Identifier: MIT

use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::alerts::{EvidenceSnapshot, compute_alerts_with_evidence};
use crate::algorithms::{
    KstGraph, RETENTION_RECALL_ROUTING_THRESHOLD, compute_frontier, current_retrievability,
    mastery_kst,
};
use crate::evidence::{MasteryStatus, assess_mastery_status};
use crate::go::{self, fmt_fixed};
use crate::models::{
    AffectState, Alert, AlertType, AlertUrgency, ConceptState, Domain, Interaction,
};
use crate::policy::calibration_bias_is_actionable;

const NODE_FRAGILE_MASTERY_THRESHOLD: f64 = 0.30;

#[derive(PartialEq)]
enum NodeClass {
    NotStarted,
    Fragile,
    Solid,
    InProgress,
}

fn classify_olm_node(cs: Option<&ConceptState>, status: &MasteryStatus) -> NodeClass {
    match cs {
        None => NodeClass::NotStarted,
        Some(cs) if cs.card_state.as_str() == "new" => NodeClass::NotStarted,
        Some(cs)
            if cs.p_mastery < NODE_FRAGILE_MASTERY_THRESHOLD
                || status.retention_estimate < RETENTION_RECALL_ROUTING_THRESHOLD =>
        {
            NodeClass::Fragile
        }
        _ if status.demonstrated => NodeClass::Solid,
        _ => NodeClass::InProgress,
    }
}

/// OLM bucket of a concept (`not_started`, `fragile`, `solid` or
/// `in_progress`), as counted in [`OlmSnapshot`].
pub fn olm_bucket(cs: Option<&ConceptState>, status: &MasteryStatus) -> &'static str {
    match classify_olm_node(cs, status) {
        NodeClass::NotStarted => "not_started",
        NodeClass::Fragile => "fragile",
        NodeClass::Solid => "solid",
        NodeClass::InProgress => "in_progress",
    }
}

go::string_enum! {
    /// Coarse node state of a concept.
    NodeState {
        /// Not started.
        NotStarted => "not_started",
        /// Fragile.
        Fragile => "fragile",
        /// In progress.
        InProgress => "in_progress",
        /// Estimated above the KST threshold.
        Estimated => "estimated",
    }
}

/// Classifies a concept node at `now`.
pub fn node_classify(cs: Option<&ConceptState>, now: DateTime<Utc>) -> NodeState {
    let Some(cs) = cs.filter(|cs| cs.card_state.as_str() != "new") else {
        return NodeState::NotStarted;
    };
    if current_retrievability(now, cs.last_review.as_ref(), cs.stability) < 0.50 {
        return NodeState::Fragile;
    }
    if cs.p_mastery >= mastery_kst() {
        return NodeState::Estimated;
    }
    if cs.p_mastery < NODE_FRAGILE_MASTERY_THRESHOLD {
        return NodeState::Fragile;
    }
    NodeState::InProgress
}

/// Per-domain open learner model snapshot.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct OlmSnapshot {
    /// Domain.
    pub domain_id: String,
    /// Domain name.
    pub domain_name: String,
    /// Personal goal.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub personal_goal: String,
    /// Concepts estimated above threshold.
    pub estimated: i64,
    /// Concepts retained.
    pub retained: i64,
    /// Concepts demonstrated.
    pub demonstrated: i64,
    /// Concepts transferred.
    pub transferred: i64,
    /// Demonstrated, non-fragile nodes.
    pub solid: i64,
    /// Mastery status per concept.
    #[serde(deserialize_with = "go::null_default")]
    pub mastery_stages: BTreeMap<String, MasteryStatus>,
    /// In-progress nodes.
    pub in_progress: i64,
    /// Fragile nodes.
    pub fragile: i64,
    /// Not-started nodes.
    pub not_started: i64,
    /// Focus concept.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub focus_concept: String,
    /// Focus reason.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub focus_reason: String,
    /// Focus urgency.
    #[serde(skip_serializing_if = "AlertUrgency::is_empty")]
    pub focus_urgency: AlertUrgency,
    /// improving / stable / declining.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub autonomy_trend: String,
    /// Mean calibration delta.
    pub calibration_bias: f64,
    /// Calibration samples.
    pub calibration_samples: i64,
    /// improving / stable / declining.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub affect_trend: String,
    /// Demonstrated / concepts.
    pub evidence_progress: f64,
    /// Deprecated alias of evidence_progress.
    pub kst_progress: f64,
    /// Next step concept.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub next_step_concept: String,
    /// Anything worth acting on.
    pub has_actionable: bool,
}

/// Inputs of [`build_olm_snapshot`], loaded by the host.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct OlmInput {
    /// The active domain.
    pub domain: Domain,
    /// Concept states of the domain.
    #[serde(deserialize_with = "go::null_default")]
    pub concept_states: Vec<ConceptState>,
    /// Most recent interactions of the domain, newest first
    /// (`DEFAULT_RECENT_INTERACTIONS_WINDOW`).
    #[serde(deserialize_with = "go::null_default")]
    pub recent_interactions: Vec<Interaction>,
    /// Trusted evidence of the domain.
    pub evidence: EvidenceSnapshot,
    /// Three most recent affect check-ins, newest first.
    #[serde(deserialize_with = "go::null_default")]
    pub recent_affects: Vec<AffectState>,
    /// Up to 20 most recent calibration deltas of the domain.
    #[serde(deserialize_with = "go::null_default")]
    pub calibration_history: Vec<f64>,
}

/// Builds the open learner model snapshot of one domain at `now`.
pub fn build_olm_snapshot(input: &OlmInput, now: DateTime<Utc>) -> OlmSnapshot {
    let domain = &input.domain;
    let mut snap = OlmSnapshot {
        domain_id: domain.id.clone(),
        domain_name: domain.name.clone(),
        personal_goal: domain.personal_goal.clone(),
        ..Default::default()
    };
    let mut by_concept: BTreeMap<&str, &ConceptState> = BTreeMap::new();
    for cs in &input.concept_states {
        by_concept.insert(&cs.concept, cs);
    }
    let concept_set: BTreeSet<&String> = domain.graph.concepts.iter().collect();
    let domain_states: Vec<ConceptState> = input
        .concept_states
        .iter()
        .filter(|cs| concept_set.contains(&cs.concept))
        .cloned()
        .collect();
    let domain_interactions: Vec<Interaction> = input
        .recent_interactions
        .iter()
        .filter(|i| concept_set.contains(&i.concept))
        .cloned()
        .collect();
    for concept in &domain.graph.concepts {
        let evidence = input.evidence.for_concept(concept);
        let cs = by_concept.get(concept.as_str()).copied();
        let status = assess_mastery_status(
            &domain.learner_id,
            concept,
            cs,
            &domain_interactions,
            &evidence.transfers,
            &evidence.assessments,
            now,
        );
        snap.estimated += i64::from(status.estimated);
        snap.retained += i64::from(status.retained);
        snap.demonstrated += i64::from(status.demonstrated);
        snap.transferred += i64::from(status.transferred);
        match classify_olm_node(cs, &status) {
            NodeClass::NotStarted => snap.not_started += 1,
            NodeClass::Fragile => snap.fragile += 1,
            NodeClass::Solid => snap.solid += 1,
            NodeClass::InProgress => snap.in_progress += 1,
        }
        snap.mastery_stages.insert(concept.clone(), status);
    }
    let alert_evidence = input.evidence.for_mastery_alerts(&domain_states);
    let alerts = compute_alerts_with_evidence(
        &domain_states,
        &domain_interactions,
        &alert_evidence,
        go::zero_time(),
        now,
    );
    if let Some(focus) = pick_focus(&alerts) {
        snap.focus_concept = focus.concept.clone();
        snap.focus_reason = format_focus_reason(focus);
        snap.focus_urgency = focus.urgency.clone();
    } else {
        let mastery: BTreeMap<String, f64> = domain_states
            .iter()
            .map(|cs| (cs.concept.clone(), cs.p_mastery))
            .collect();
        let graph = KstGraph {
            concepts: domain.graph.concepts.clone(),
            prerequisites: domain.graph.prerequisites.clone(),
        };
        if let Some(first) = compute_frontier(&graph, &mastery).into_iter().next() {
            snap.focus_concept = first;
            snap.focus_reason = "next frontier".into();
            snap.focus_urgency = AlertUrgency::Info;
        }
    }
    let affects = &input.recent_affects;
    if affects.len() >= 3 {
        snap.autonomy_trend =
            trend_direction(affects[0].autonomy_score - affects[2].autonomy_score, 0.10).into();
        snap.affect_trend = trend_direction(
            (affects[0].satisfaction - affects[2].satisfaction) as f64,
            1.5,
        )
        .into();
    }
    for delta in &input.calibration_history {
        snap.calibration_bias += delta;
    }
    if !input.calibration_history.is_empty() {
        snap.calibration_bias /= input.calibration_history.len() as f64;
    }
    snap.calibration_samples = input.calibration_history.len() as i64;
    let total = snap.solid + snap.in_progress + snap.fragile + snap.not_started;
    if total > 0 {
        snap.evidence_progress = snap.demonstrated as f64 / total as f64;
        snap.kst_progress = snap.evidence_progress;
    }
    snap.has_actionable = !snap.focus_concept.is_empty()
        || calibration_bias_is_actionable(snap.calibration_bias, snap.calibration_samples)
        || snap.autonomy_trend == "declining"
        || snap.affect_trend == "declining";
    snap
}

/// "improving", "declining" or "stable".
pub fn trend_direction(diff: f64, threshold: f64) -> &'static str {
    if diff > threshold {
        "improving"
    } else if diff < -threshold {
        "declining"
    } else {
        "stable"
    }
}

/// Focus alert: critical FORGETTING, then FORGETTING, ZPD_DRIFT, PLATEAU.
pub fn pick_focus(alerts: &[Alert]) -> Option<&Alert> {
    let (mut critical, mut warning, mut plateau, mut zpd) = (None, None, None, None);
    for a in alerts {
        match a.alert_type {
            AlertType::Forgetting => {
                if a.urgency == AlertUrgency::Critical && critical.is_none() {
                    critical = Some(a);
                } else if warning.is_none() {
                    warning = Some(a);
                }
            }
            AlertType::ZpdDrift => {
                if zpd.is_none() {
                    zpd = Some(a);
                }
            }
            AlertType::Plateau if plateau.is_none() => plateau = Some(a),
            _ => {}
        }
    }
    critical.or(warning).or(zpd).or(plateau)
}

/// Short learner-facing reason of a focus alert.
pub fn format_focus_reason(a: &Alert) -> String {
    match a.alert_type {
        AlertType::Forgetting => format!("retention {}%", fmt_fixed(a.retention * 100.0, 0)),
        AlertType::ZpdDrift => format!("{}% recent errors", fmt_fixed(a.error_rate * 100.0, 0)),
        AlertType::Plateau => format!("plateau {} sessions", a.sessions_stalled),
        _ => a.recommended_action.clone(),
    }
}

/// "N demonstrated · N in progress · ..." summary of the node buckets.
pub fn compact_buckets(snap: &OlmSnapshot) -> String {
    let mut parts = Vec::new();
    if snap.solid > 0 {
        parts.push(format!("{} demonstrated", snap.solid));
    }
    if snap.in_progress > 0 {
        parts.push(format!("{} in progress", snap.in_progress));
    }
    if snap.fragile > 0 {
        parts.push(format!("{} fragile", snap.fragile));
    }
    if snap.not_started > 0 {
        parts.push(format!("{} not started", snap.not_started));
    }
    parts.join(" · ")
}

/// One metacognitive sentence for the learner, or "".
pub fn metacog_line(snap: &OlmSnapshot) -> &'static str {
    let actionable =
        calibration_bias_is_actionable(snap.calibration_bias, snap.calibration_samples);
    if actionable && snap.calibration_bias > 0.0 {
        return "You have been slightly over-estimating your knowledge for 3 sessions — a few cold exercises will help you recalibrate.";
    }
    if actionable && snap.calibration_bias < 0.0 {
        return "You are slightly under-estimating yourself — you know more than you think.";
    }
    if snap.autonomy_trend == "declining" {
        return "You have been leaning on hints a bit more lately — try a few exercises without help to see how you do.";
    }
    if snap.affect_trend == "declining" {
        return "The last 3 sessions have been tough — feel free to lighten the load or take a break.";
    }
    ""
}

/// Coarse progress phrase.
pub fn progress_phrase(p: f64) -> &'static str {
    if p < 0.30 {
        "just getting started"
    } else if p < mastery_kst() {
        "halfway there"
    } else {
        "almost there"
    }
}
