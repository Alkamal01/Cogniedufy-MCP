// SPDX-License-Identifier: MIT

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use super::{Action, clamp_action_difficulty};
use crate::algorithms::{
    RETENTION_RECALL_ROUTING_THRESHOLD, current_retrievability, mastery_bkt, mastery_kst,
};
use crate::gate::{
    CONSOLIDATION_MASTERY_HIGH, CONSOLIDATION_MASTERY_LOW, flag, prerequisite_routing_mastery,
};
use crate::go::{self, fmt_fixed, quote};
use crate::models::{ActivityType, ConceptState, Interaction, KnowledgeSpace, Phase};
use crate::phase::Placement;

/// Score bonus multiplier of a concept inside the consolidation band.
pub const CONSOLIDATION_BONUS: f64 = 1.5;

/// Concept selection result.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Selection {
    /// Chosen concept ("" when none).
    pub concept: String,
    /// Score.
    #[serde(with = "go::f64_nonfinite")]
    pub score: f64,
    /// No concept is selectable in this phase.
    pub no_fringe: bool,
    /// Phase the selection was made for.
    pub phase: Phase,
    /// Rationale.
    pub rationale: String,
}

/// Optional selection context.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct SelectionContext {
    /// MAINTENANCE pool floor (<= 0: routing threshold).
    pub maintenance_mastery_floor: f64,
    /// Replayed placement for DIAGNOSTIC (`None`: fresh placement).
    pub placement: Option<Placement>,
    /// Spaced-verified concepts (`None`: no prerequisite cap).
    pub verified_concepts: Option<BTreeMap<String, bool>>,
    /// Full domain graph when `graph` is a filtered pool.
    pub domain_graph: Option<KnowledgeSpace>,
}

impl SelectionContext {
    fn maintenance_floor(&self) -> f64 {
        if self.maintenance_mastery_floor > 0.0 {
            return self.maintenance_mastery_floor;
        }
        mastery_bkt()
    }
}

/// Unknown phase error of the concept selector.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnknownPhaseError(pub String);

impl std::fmt::Display for UnknownPhaseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "concept_selector: unknown phase: {}", quote(&self.0))
    }
}

impl std::error::Error for UnknownPhaseError {}

/// Selects the concept to work on in `phase`.
pub fn select_concept(
    phase: &Phase,
    states: &[ConceptState],
    graph: &KnowledgeSpace,
    goal_relevance: Option<&BTreeMap<String, f64>>,
    now: DateTime<Utc>,
    sctx: &SelectionContext,
) -> Result<Selection, UnknownPhaseError> {
    match phase {
        Phase::Instruction => {
            let relevance_graph = sctx.domain_graph.as_ref().unwrap_or(graph);
            Ok(select_instruction(
                states,
                graph,
                relevance_graph,
                goal_relevance,
                sctx.verified_concepts.as_ref(),
            ))
        }
        Phase::Maintenance => Ok(select_maintenance(
            states,
            graph,
            goal_relevance,
            now,
            sctx.maintenance_floor(),
        )),
        Phase::Diagnostic => {
            let placement_graph = sctx.domain_graph.as_ref().unwrap_or(graph);
            Ok(select_diagnostic(
                states,
                graph,
                placement_graph,
                sctx.placement.as_ref(),
            ))
        }
        Phase::Other(p) => Err(UnknownPhaseError(p.clone())),
    }
}

fn state_map(states: &[ConceptState]) -> BTreeMap<String, ConceptState> {
    let mut m = BTreeMap::new();
    for cs in states {
        m.insert(cs.concept.clone(), cs.clone());
    }
    m
}

fn external_fringe(
    states: &[ConceptState],
    graph: &KnowledgeSpace,
    verified: Option<&BTreeMap<String, bool>>,
) -> Vec<(String, f64)> {
    let by_concept = state_map(states);
    let bkt = mastery_bkt();
    let kst = mastery_kst();
    let mut fringe = Vec::new();
    'concepts: for concept in &graph.concepts {
        let mut mastery = 0.0;
        if let Some(cs) = by_concept.get(concept) {
            if cs.p_mastery.is_nan() {
                continue;
            }
            mastery = cs.p_mastery;
        }
        if mastery >= bkt {
            continue;
        }
        if let Some(prereqs) = graph.prerequisites.get(concept) {
            for prereq in prereqs {
                let mut pm = 0.0;
                if let Some(cs) = by_concept.get(prereq) {
                    if cs.p_mastery.is_nan() {
                        continue 'concepts;
                    }
                    pm = prerequisite_routing_mastery(prereq, Some(cs), verified);
                }
                if pm < kst {
                    continue 'concepts;
                }
            }
        }
        fringe.push((concept.clone(), mastery));
    }
    fringe.sort_by(|a, b| a.0.cmp(&b.0));
    fringe
}

fn resolve_relevance(gr: Option<&BTreeMap<String, f64>>, concept: &str) -> Option<f64> {
    match gr {
        None => Some(1.0),
        Some(m) => m.get(concept).copied(),
    }
}

fn select_instruction(
    states: &[ConceptState],
    graph: &KnowledgeSpace,
    relevance_graph: &KnowledgeSpace,
    goal_relevance: Option<&BTreeMap<String, f64>>,
    verified: Option<&BTreeMap<String, bool>>,
) -> Selection {
    let fringe = external_fringe(states, graph, verified);
    if fringe.is_empty() {
        return Selection {
            no_fringe: true,
            phase: Phase::Instruction,
            rationale:
                "outer fringe empty: every estimate is above threshold or prerequisites are missing"
                    .into(),
            ..Default::default()
        };
    }
    let mut best_concept = String::new();
    let mut best_score = f64::NEG_INFINITY;
    let (mut best_rel, mut best_mastery, mut best_started) = (0.0, 0.0, false);
    let mut eligible = 0;
    for (concept, mastery) in &fringe {
        if resolve_relevance(goal_relevance, concept).is_none() {
            continue;
        }
        eligible += 1;
        let rel = effective_relevance(concept, relevance_graph, goal_relevance);
        let started = *mastery > CONSOLIDATION_MASTERY_LOW && *mastery < CONSOLIDATION_MASTERY_HIGH;
        let bonus = if started {
            1.0 + CONSOLIDATION_BONUS
        } else {
            1.0
        };
        let score = rel * (1.0 - mastery) * bonus;
        if score > best_score {
            best_score = score;
            best_concept = concept.clone();
            best_rel = rel;
            best_mastery = *mastery;
            best_started = started;
        }
    }
    if eligible == 0 {
        return Selection {
            no_fringe: true,
            phase: Phase::Instruction,
            rationale: "fringe non-empty but no concept covered by goal_relevance - call set_goal_relevance".into(),
            ..Default::default()
        };
    }
    let consolidation = if best_started {
        ", consolidation bonus"
    } else {
        ""
    };
    Selection {
        concept: best_concept,
        score: best_score,
        phase: Phase::Instruction,
        rationale: format!(
            "argmax(effective rel={} x (1-model estimate)={}{}) across {} eligible candidates",
            fmt_fixed(best_rel, 2),
            fmt_fixed(1.0 - best_mastery, 2),
            consolidation,
            eligible
        ),
        ..Default::default()
    }
}

/// Own relevance, raised to the highest relevance of any transitive
/// dependent.
pub fn effective_relevance(
    concept: &str,
    graph: &KnowledgeSpace,
    goal_relevance: Option<&BTreeMap<String, f64>>,
) -> f64 {
    let mut best = resolve_relevance(goal_relevance, concept).unwrap_or(0.0);
    let Some(gr) = goal_relevance else {
        return best;
    };
    let mut children: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for (successor, prereqs) in &graph.prerequisites {
        for prereq in prereqs {
            children.entry(prereq).or_default().push(successor);
        }
    }
    let mut seen: BTreeSet<&str> = BTreeSet::from([concept]);
    let mut queue: VecDeque<&str> = children.get(concept).cloned().unwrap_or_default().into();
    while let Some(next) = queue.pop_front() {
        if !seen.insert(next) {
            continue;
        }
        if let Some(rel) = gr.get(next) {
            if *rel > best {
                best = *rel;
            }
        }
        queue.extend(children.get(next).cloned().unwrap_or_default());
    }
    best
}

fn select_maintenance(
    states: &[ConceptState],
    graph: &KnowledgeSpace,
    goal_relevance: Option<&BTreeMap<String, f64>>,
    now: DateTime<Utc>,
    floor: f64,
) -> Selection {
    let domain_set: Option<BTreeSet<&String>> =
        (!graph.concepts.is_empty()).then(|| graph.concepts.iter().collect());
    let mut high: Vec<&ConceptState> = states
        .iter()
        .filter(|cs| !cs.p_mastery.is_nan() && !(cs.p_mastery < floor))
        .filter(|cs| domain_set.as_ref().is_none_or(|d| d.contains(&cs.concept)))
        .collect();
    if high.is_empty() {
        return Selection {
            no_fringe: true,
            phase: Phase::Maintenance,
            rationale: "no concept estimate above routing threshold: MAINTENANCE not applicable"
                .into(),
            ..Default::default()
        };
    }
    high.sort_by(|a, b| a.concept.cmp(&b.concept));
    let mut best_concept = String::new();
    let mut best_score = f64::NEG_INFINITY;
    let (mut best_urgency, mut best_rel) = (0.0, 0.0);
    let mut eligible = 0;
    for cs in high {
        let Some(rel) = resolve_relevance(goal_relevance, &cs.concept) else {
            continue;
        };
        eligible += 1;
        let urgency = if cs.card_state.as_str() == "new" {
            0.0
        } else {
            1.0 - current_retrievability(now, cs.last_review.as_ref(), cs.stability)
        };
        let score = urgency * rel;
        if score > best_score {
            best_score = score;
            best_concept = cs.concept.clone();
            best_urgency = urgency;
            best_rel = rel;
        }
    }
    if eligible == 0 {
        return Selection {
            no_fringe: true,
            phase: Phase::Maintenance,
            rationale: "high-estimate concepts exist but none are covered by goal_relevance - call set_goal_relevance"
                .into(),
            ..Default::default()
        };
    }
    Selection {
        concept: best_concept,
        score: best_score,
        phase: Phase::Maintenance,
        rationale: format!(
            "argmax((1-retention)={} x rel={}) sur {} candidats",
            fmt_fixed(best_urgency, 2),
            fmt_fixed(best_rel, 2),
            eligible
        ),
        ..Default::default()
    }
}

fn select_diagnostic(
    states: &[ConceptState],
    graph: &KnowledgeSpace,
    placement_graph: &KnowledgeSpace,
    placement: Option<&Placement>,
) -> Selection {
    let fresh;
    let placement = match placement {
        Some(p) => p,
        None => {
            fresh = Placement::replay(placement_graph, &state_map(states), &[], 0);
            &fresh
        }
    };
    let mut allowed: BTreeSet<String> = graph.concepts.iter().cloned().collect();
    for cs in states {
        if !cs.p_mastery.is_finite() {
            allowed.remove(&cs.concept);
        }
    }
    let Some((concept, rationale)) = placement.next_concept(Some(&allowed)) else {
        return Selection {
            no_fringe: true,
            phase: Phase::Diagnostic,
            rationale: "adaptive placement: no unclassified concept in the eligible pool".into(),
            ..Default::default()
        };
    };
    let estimate = placement.concepts[&concept].estimate;
    Selection {
        concept,
        score: 1.0 - (estimate - 0.5).abs() * 2.0,
        phase: Phase::Diagnostic,
        rationale,
        ..Default::default()
    }
}

/// Selects a previously seen concept for an explicit review intent.
pub fn select_review_concept(
    allowed: &[String],
    states: &BTreeMap<String, ConceptState>,
    interactions: &[Interaction],
    active_misc: &BTreeMap<String, bool>,
    now: DateTime<Utc>,
) -> Selection {
    let mut counts: BTreeMap<&str, i64> = BTreeMap::new();
    for i in interactions {
        *counts.entry(i.concept.as_str()).or_default() += 1;
    }
    let mut best = Selection {
        no_fringe: true,
        phase: Phase::Maintenance,
        ..Default::default()
    };
    let mut best_score = -1.0;
    for concept in allowed {
        let cs = states.get(concept);
        let count = counts.get(concept.as_str()).copied().unwrap_or(0);
        if !reviewable_concept(cs, count) {
            continue;
        }
        let retention = review_retention_at(cs, now);
        let mut score = 1.0 - retention;
        if flag(active_misc, concept) {
            score += 2.0;
        }
        if cs.is_some_and(|cs| cs.p_mastery < mastery_bkt()) {
            score += 0.15;
        }
        if count > 0 {
            score += 0.05;
        }
        if score > best_score {
            best_score = score;
            best = Selection {
                concept: concept.clone(),
                score,
                no_fringe: false,
                phase: Phase::Maintenance,
                rationale: format!(
                    "[intent=review] selected prior concept {} with retention {}",
                    quote(concept),
                    fmt_fixed(retention, 2)
                ),
            };
        }
    }
    best
}

fn reviewable_concept(cs: Option<&ConceptState>, count: i64) -> bool {
    if count > 0 {
        return true;
    }
    cs.is_some_and(|cs| cs.reps > 0 || cs.card_state.as_str() != "new")
}

pub(crate) fn review_retention_at(cs: Option<&ConceptState>, now: DateTime<Utc>) -> f64 {
    match cs {
        Some(cs) if cs.card_state.as_str() != "new" => {
            current_retrievability(now, cs.last_review.as_ref(), cs.stability)
        }
        _ => 0.70,
    }
}

/// Constrains an action to review-compatible activities.
pub fn constrain_review_action(
    mut action: Action,
    cs: Option<&ConceptState>,
    now: DateTime<Utc>,
) -> Action {
    match action.activity_type {
        ActivityType::Recall | ActivityType::Practice | ActivityType::DebugMisconception => {
            action.rationale = format!("review intent constraint : {}", action.rationale);
            return action;
        }
        _ => {}
    }
    if review_retention_at(cs, now) < RETENTION_RECALL_ROUTING_THRESHOLD {
        return Action {
            activity_type: ActivityType::Recall,
            difficulty_target: 0.60,
            format: "review_retrieval".into(),
            estimated_minutes: 8,
            rationale: "review intent constraint : retrieval before new or mastery activity".into(),
        };
    }
    Action {
        activity_type: ActivityType::Practice,
        difficulty_target: clamp_action_difficulty(action.difficulty_target),
        format: "review_practice".into(),
        estimated_minutes: 10,
        rationale: "review intent constraint : practice on prior material".into(),
    }
}
