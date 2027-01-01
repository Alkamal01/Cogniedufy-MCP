// SPDX-License-Identifier: MIT

//! Decision core of the orchestrator: phase FSM, gate, recall and mastery
//! routing, concept and action selection, over a snapshot the host loads.
//! The host persists the phase write the decision asks for.

use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::alerts::{EvidenceSnapshot, compute_alerts_with_evidence};
use crate::algorithms::{FSRS_DESIRED_RETENTION, current_retrievability, mastery_bkt};
use crate::evidence::{
    MasteryStatus, TransferDimension, TransferProfile, assess_mastery_status,
    build_activity_prompt, build_trusted_transfer_profile_from_evidence,
    latest_trusted_demonstration_at,
};
use crate::gate::{EscapeAction, GateError, GateInput, apply_gate, flag, spaced_success_verified};
use crate::go::{self, fmt_fixed};
use crate::models::{
    Activity, ActivityType, Alert, AlertType, AlertUrgency, AssessmentAttemptStatus, ConceptState,
    Domain, Interaction, KnowledgeSpace, MisconceptionGroup, PedagogicalDecision, Phase,
};
use crate::phase::{
    PhaseConfig, PhaseObservables, Placement, evaluate_phase, mean_binary_entropy_over_graph,
};
use crate::policy::recall_eligible;
use crate::selection::{
    Action, ActionHistory, Selection, SelectionContext, UnknownPhaseError, constrain_review_action,
    ease_difficulty_after_failure_streak, select_action_for_phase, select_concept,
    select_review_concept,
};

/// NoFringe retries after the first pipeline run.
pub const ORCHESTRATOR_MAX_RETRIES: usize = 1;
/// Non-recall activities served between two recalls in INSTRUCTION.
pub const RECALL_INTERLEAVE_INSTRUCTION_ACTIVITIES: usize = 2;
/// Window (in activities) within which a mastery challenge or transfer
/// probe is not served again.
pub const MASTERY_CHALLENGE_CADENCE: usize = 5;
/// Minimum spacing between two reviews of a card (10 minutes).
pub const RECALL_MINIMUM_SPACING_NANOS: i64 = 10 * go::MINUTE_NANOS;
/// Age after which a demonstration is refreshed (60 days).
pub const MAINTENANCE_CHALLENGE_REFRESH_AGE_NANOS: i64 = 60 * go::DAY_NANOS;
/// Recent interactions the host loads for the orchestrator.
pub const RECENT_INTERACTION_WINDOW: usize = 50;
/// Recent pedagogical decisions the host loads for the orchestrator.
pub const RECENT_SERVED_WINDOW: usize = 50;
/// Recent concepts the host loads for the anti-repeat window.
pub const RECENT_CONCEPTS_LIMIT: usize = 20;

/// Everything the orchestrator reads, loaded by the host.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct OrchestratorSnapshot {
    /// The learner's domain.
    pub domain: Domain,
    /// Concept states of the domain (any order; non-graph states ignored).
    #[serde(deserialize_with = "go::null_default")]
    pub concept_states: Vec<ConceptState>,
    /// Concepts with an active misconception (see `history::active_misconceptions`).
    #[serde(deserialize_with = "go::null_default")]
    pub active_misconceptions: BTreeMap<String, bool>,
    /// First active misconception group per concept.
    #[serde(deserialize_with = "go::null_default")]
    pub first_active_misconceptions: BTreeMap<String, MisconceptionGroup>,
    /// Action history per concept (see `history::action_history`).
    #[serde(deserialize_with = "go::null_default")]
    pub action_histories: BTreeMap<String, ActionHistory>,
    /// Up to [`RECENT_CONCEPTS_LIMIT`] recent distinct concepts, newest first.
    #[serde(deserialize_with = "go::null_default")]
    pub recent_concepts: Vec<String>,
    /// Qualified diagnostic observations since the phase start, oldest first.
    #[serde(deserialize_with = "go::null_default")]
    pub diagnostic_observations: Vec<crate::models::DiagnosticObservation>,
    /// Up to [`RECENT_INTERACTION_WINDOW`] interactions of the domain, newest first.
    #[serde(deserialize_with = "go::null_default")]
    pub recent_interactions: Vec<Interaction>,
    /// Recent decisions, newest first (`None` without a decision scope).
    pub recent_decisions: Option<Vec<PedagogicalDecision>>,
    /// Trusted evidence of the domain.
    pub evidence: EvidenceSnapshot,
}

/// Request options.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct OrchestratorInput {
    /// Learner.
    pub learner_id: String,
    /// Domain.
    pub domain_id: String,
    /// Decision time.
    #[serde(default = "go::default_time")]
    pub now: DateTime<Utc>,
    /// Session start (zero: unknown, OVERLOAD disabled).
    #[serde(default = "go::default_time")]
    pub session_start: DateTime<Utc>,
    /// Explicit review intent.
    pub review_only: bool,
    /// Do not ask for a phase write.
    pub preview_only: bool,
    /// Phase configuration.
    pub config: PhaseConfig,
}

impl Default for OrchestratorInput {
    fn default() -> Self {
        Self {
            learner_id: String::new(),
            domain_id: String::new(),
            now: go::zero_time(),
            session_start: go::zero_time(),
            review_only: false,
            preview_only: false,
            config: PhaseConfig::new_default(),
        }
    }
}

/// A compare-and-swap phase write the host must apply before serving.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct PhaseWrite {
    /// Stored phase expected.
    pub from: Phase,
    /// New phase.
    pub to: Phase,
    /// Entropy snapshot (DIAGNOSTIC entry only).
    pub entry_entropy: f64,
    /// Change time.
    pub at: DateTime<Utc>,
}

/// Result of [`orchestrate`].
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct OrchestratorDecision {
    /// Activity to serve.
    pub activity: Activity,
    /// Phase the activity was selected in.
    pub phase: Phase,
    /// Pending phase write, if any.
    pub phase_write: Option<PhaseWrite>,
}

/// Orchestrator errors.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OrchestratorError {
    /// Gate error.
    Gate(GateError),
    /// Concept selector error.
    ConceptSelector(UnknownPhaseError),
}

impl std::fmt::Display for OrchestratorError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            OrchestratorError::Gate(e) => write!(f, "gate: {e}"),
            OrchestratorError::ConceptSelector(e) => write!(f, "concept_selector: {e}"),
        }
    }
}

impl std::error::Error for OrchestratorError {}

struct Fixtures<'a> {
    snapshot: &'a OrchestratorSnapshot,
    states_list: Vec<ConceptState>,
    states: BTreeMap<String, ConceptState>,
    goal_relevance: Option<BTreeMap<String, f64>>,
    recent_interactions: Vec<Interaction>,
    alerts: Vec<Alert>,
    placement: Placement,
    verified: BTreeMap<String, bool>,
    no_decisions: Vec<PedagogicalDecision>,
}

impl Fixtures<'_> {
    fn decisions(&self) -> &[PedagogicalDecision] {
        self.snapshot
            .recent_decisions
            .as_deref()
            .unwrap_or(&self.no_decisions)
    }
}

fn fixtures<'a>(snapshot: &'a OrchestratorSnapshot, input: &OrchestratorInput) -> Fixtures<'a> {
    let domain = &snapshot.domain;
    let concepts: BTreeSet<&String> = domain.graph.concepts.iter().collect();
    let mut states_list = Vec::new();
    let mut states = BTreeMap::new();
    for cs in &snapshot.concept_states {
        if !concepts.contains(&cs.concept) {
            continue;
        }
        states_list.push(cs.clone());
        states.insert(cs.concept.clone(), cs.clone());
    }
    let observations: &[crate::models::DiagnosticObservation] =
        if go::is_zero(&domain.phase_changed_at) {
            &[]
        } else {
            &snapshot.diagnostic_observations
        };
    let placement = Placement::replay(
        &domain.graph,
        &states,
        observations,
        input.config.n_diagnostic_max,
    );
    let recent_interactions: Vec<Interaction> = snapshot
        .recent_interactions
        .iter()
        .filter(|i| concepts.contains(&i.concept))
        .cloned()
        .collect();
    let alert_evidence = snapshot.evidence.for_mastery_alerts(&states_list);
    let alerts = compute_alerts_with_evidence(
        &states_list,
        &recent_interactions,
        &alert_evidence,
        input.session_start,
        input.now,
    );
    let verified = verified_concepts(
        &input.learner_id,
        &domain.graph.concepts,
        &states,
        &snapshot.evidence,
        input.now,
    );
    Fixtures {
        snapshot,
        states_list,
        states,
        goal_relevance: domain.effective_goal_relevance(),
        recent_interactions,
        alerts,
        placement,
        verified,
        no_decisions: Vec::new(),
    }
}

fn verified_concepts(
    learner_id: &str,
    concepts: &[String],
    states: &BTreeMap<String, ConceptState>,
    evidence: &EvidenceSnapshot,
    now: DateTime<Utc>,
) -> BTreeMap<String, bool> {
    let mut verified = BTreeMap::new();
    for concept in concepts {
        if spaced_success_verified(states.get(concept)) {
            verified.insert(concept.clone(), true);
            continue;
        }
        let passed = evidence.for_concept(concept).assessments.iter().any(|a| {
            let (Some(submitted), Some(evaluated)) = (a.submitted_at, a.evaluated_at) else {
                return false;
            };
            a.learner_id == learner_id
                && a.concept_id == *concept
                && a.status == AssessmentAttemptStatus::Evaluated
                && a.curriculum_invalidated_version == 0
                && !go::is_zero(&submitted)
                && !go::is_zero(&evaluated)
                && submitted <= evaluated
                && (go::is_zero(&now) || evaluated <= now)
                && a.passed
        });
        if passed {
            verified.insert(concept.clone(), true);
        }
    }
    verified
}

fn resolve_relevance(gr: Option<&BTreeMap<String, f64>>, concept: &str) -> Option<f64> {
    match gr {
        None => Some(1.0),
        Some(m) => m.get(concept).copied(),
    }
}

fn build_observables(domain: &Domain, pf: &Fixtures, cfg: &PhaseConfig) -> PhaseObservables {
    let mean = mean_binary_entropy_over_graph(&domain.graph, &pf.states);
    let bkt = mastery_bkt();
    let exit = cfg.effective_mastery_exit_threshold();
    let (mut estimated, mut below_exit, mut total) = (0, 0, 0);
    for c in &domain.graph.concepts {
        let Some(rel) = resolve_relevance(pf.goal_relevance.as_ref(), c) else {
            continue;
        };
        if rel <= cfg.goal_relevant_cutoff {
            continue;
        }
        total += 1;
        let Some(cs) = pf.states.get(c) else {
            below_exit += 1;
            continue;
        };
        if cs.p_mastery >= bkt {
            estimated += 1;
        }
        if cs.p_mastery < exit {
            below_exit += 1;
        }
    }
    PhaseObservables {
        mean_entropy: mean,
        phase_entry_entropy: domain.phase_entry_entropy,
        diagnostic_items_count: pf.placement.items,
        placement_unclassified: pf.placement.unclassified().len() as i64,
        estimated_goal_relevant: estimated,
        total_goal_relevant: total,
        below_exit_goal_relevant: below_exit,
    }
}

fn no_fringe_fallback_phase(current: &Phase) -> Phase {
    match current {
        Phase::Instruction => Phase::Maintenance,
        Phase::Maintenance => Phase::Instruction,
        other => other.clone(),
    }
}

/// Selects the next activity. Time and all inputs are explicit; the
/// returned `phase_write` must be applied (compare-and-swap on the stored
/// phase) before the activity is served.
pub fn orchestrate(
    snapshot: &OrchestratorSnapshot,
    input: &OrchestratorInput,
) -> Result<OrchestratorDecision, OrchestratorError> {
    let domain = &snapshot.domain;
    let stored_phase = domain.phase.clone();
    let mut current = if stored_phase.is_empty() {
        Phase::Instruction
    } else {
        stored_phase.clone()
    };
    let mut write_pending = false;
    let mut entry_entropy = 0.0;
    let pf = fixtures(snapshot, input);
    let mut fsm_transitioned = false;
    if input.review_only {
        current = Phase::Maintenance;
    } else {
        let obs = build_observables(domain, &pf, &input.config);
        let eval = evaluate_phase(&current, &obs, &input.config);
        fsm_transitioned = eval.transitioned;
        if fsm_transitioned {
            entry_entropy = if eval.to == Phase::Diagnostic {
                obs.mean_entropy
            } else {
                0.0
            };
            current = eval.to;
            write_pending = true;
        }
    }
    let settle = |current: &Phase, pending: bool, entropy: f64| -> Option<PhaseWrite> {
        (!input.preview_only && pending).then(|| PhaseWrite {
            from: stored_phase.clone(),
            to: current.clone(),
            entry_entropy: entropy,
            at: input.now,
        })
    };
    for retry in 0..=ORCHESTRATOR_MAX_RETRIES {
        let (activity, no_fringe) =
            run_pipeline(&pf, &current, input, input.config.anti_repeat_window)?;
        if !no_fringe {
            return Ok(OrchestratorDecision {
                activity,
                phase_write: settle(&current, write_pending, entry_entropy),
                phase: current,
            });
        }
        if input.review_only || fsm_transitioned || retry >= ORCHESTRATOR_MAX_RETRIES {
            break;
        }
        let next = no_fringe_fallback_phase(&current);
        if next == current {
            break;
        }
        current = next;
        entry_entropy = 0.0;
        write_pending = true;
    }
    let phase_write = settle(&current, write_pending, entry_entropy);
    let activity = if input.review_only {
        Activity {
            activity_type: ActivityType::Rest,
            rationale: "[intent=review] no_reviewable_concept: no previously studied concept is available in this domain".into(),
            prompt_for_llm: "No reviewed concept is available in this domain. Tell the learner there is nothing to revise yet in this domain and ask whether they want to start a new concept.".into(),
            ..Default::default()
        }
    } else {
        Activity {
            activity_type: ActivityType::Rest,
            rationale: "pipeline_exhausted: NoFringe persists after retry".into(),
            prompt_for_llm: "No eligible activity remains after retry. Ask the learner what they want to work on next.".into(),
            ..Default::default()
        }
    };
    Ok(OrchestratorDecision {
        activity,
        phase: current,
        phase_write,
    })
}

fn run_pipeline(
    pf: &Fixtures,
    phase: &Phase,
    input: &OrchestratorInput,
    anti_rep: i64,
) -> Result<(Activity, bool), OrchestratorError> {
    let domain = &pf.snapshot.domain;
    let active_misc = &pf.snapshot.active_misconceptions;
    let gate = apply_gate(&GateInput {
        phase: phase.clone(),
        concepts: domain.graph.concepts.clone(),
        states: pf.states.clone(),
        graph: domain.graph.clone(),
        active_misconceptions: active_misc.clone(),
        recent_concepts: pf.snapshot.recent_concepts.clone(),
        alerts: pf.alerts.clone(),
        anti_repeat_window: anti_rep,
        verified_concepts: Some(pf.verified.clone()),
    })
    .map_err(OrchestratorError::Gate)?;
    if let Some(esc) = &gate.escape_action {
        return Ok((compose_escape_activity(esc), false));
    }
    let compose = |action: Action, selection: &Selection| {
        compose_activity(
            ease_difficulty_after_failure_streak(action, &pf.alerts, &selection.concept),
            selection,
            phase,
        )
    };
    let routing = !input.review_only && *phase != Phase::Diagnostic;
    if routing {
        if let Some(selection) = critical_forgetting_bypass_selection(&pf.alerts, phase) {
            let action = select_action_for_selection(pf, &selection, phase, input);
            return Ok((compose(action, &selection), false));
        }
    }
    let recall = if routing {
        recall_need_selection(domain, pf, phase, input)
    } else {
        None
    };
    let route_recall = |selection: &Selection| {
        let action = select_action_for_selection(pf, selection, phase, input);
        (compose(recall_action_for(action), selection), false)
    };
    if let Some(sel) = &recall {
        if recall_quota_allows(&pf.recent_interactions, phase) {
            return Ok(route_recall(sel));
        }
    }
    if routing {
        if let Some(selection) = mastery_challenge_selection(domain, pf, phase, input) {
            return Ok((compose(mastery_challenge_action(), &selection), false));
        }
    }
    if !input.review_only && *phase == Phase::Maintenance && recall.is_none() {
        if let Some((action, selection)) =
            demonstrated_maintenance_selection(domain, pf, phase, input)
        {
            return Ok((compose(action, &selection), false));
        }
    }
    if gate.no_candidate {
        if let Some(sel) = &recall {
            return Ok(route_recall(sel));
        }
        return Ok((Activity::default(), true));
    }
    let allowed: BTreeSet<&String> = gate.allowed_concepts.iter().collect();
    let filtered = KnowledgeSpace {
        concepts: gate.allowed_concepts.clone(),
        prerequisites: domain
            .graph
            .prerequisites
            .iter()
            .filter(|(c, _)| allowed.contains(c))
            .map(|(c, p)| (c.clone(), p.clone()))
            .collect(),
    };
    let selection = if input.review_only {
        select_review_concept(
            &gate.allowed_concepts,
            &pf.states,
            &pf.recent_interactions,
            active_misc,
            input.now,
        )
    } else {
        select_concept(
            phase,
            &pf.states_list,
            &filtered,
            pf.goal_relevance.as_ref(),
            input.now,
            &SelectionContext {
                maintenance_mastery_floor: input.config.effective_mastery_exit_threshold(),
                placement: Some(pf.placement.clone()),
                verified_concepts: Some(pf.verified.clone()),
                domain_graph: Some(domain.graph.clone()),
            },
        )
        .map_err(OrchestratorError::ConceptSelector)?
    };
    if selection.no_fringe {
        if anti_rep > 0 {
            let (mut activity, no_fringe) = run_pipeline(pf, phase, input, 0)?;
            if !no_fringe {
                activity.rationale +=
                    " - anti-repetition relaxed: no phase-eligible activity remained";
            }
            return Ok((activity, no_fringe));
        }
        if let Some(sel) = &recall {
            return Ok(route_recall(sel));
        }
        return Ok((Activity::default(), true));
    }
    let mut action = select_action_for_selection(pf, &selection, phase, input);
    if input.review_only {
        action = constrain_review_action(action, pf.states.get(&selection.concept), input.now);
    }
    if *phase != Phase::Diagnostic {
        if let Some(restrictions) = gate
            .action_restriction
            .get(&selection.concept)
            .filter(|r| !r.is_empty())
        {
            if !restrictions.contains(&action.activity_type) {
                action.activity_type = restrictions[0].clone();
                action.rationale =
                    format!("gate ActionRestriction override : {}", action.rationale);
            }
        }
    }
    Ok((compose(action, &selection), false))
}

fn recall_need_selection(
    domain: &Domain,
    pf: &Fixtures,
    phase: &Phase,
    input: &OrchestratorInput,
) -> Option<Selection> {
    let mut best = Selection {
        phase: phase.clone(),
        ..Default::default()
    };
    let (mut best_overdue, mut best_retention) = (0.0, 0.0);
    for concept in &domain.graph.concepts {
        match resolve_relevance(pf.goal_relevance.as_ref(), concept) {
            Some(rel) if rel > input.config.goal_relevant_cutoff => {}
            _ => continue,
        }
        let cs = pf.states.get(concept);
        if reviewed_within(cs, input.now, RECALL_MINIMUM_SPACING_NANOS) {
            continue;
        }
        let (overdue, retention, due) = recall_due(cs, input.now);
        if !due {
            continue;
        }
        if best.concept.is_empty()
            || overdue > best_overdue
            || (overdue == best_overdue
                && (retention < best_retention
                    || (retention == best_retention && *concept < best.concept)))
        {
            best.concept = concept.clone();
            best.score = overdue;
            best.rationale = format!(
                "recall due: relative lateness {}, current retention {}",
                fmt_fixed(overdue, 2),
                fmt_fixed(retention, 2)
            );
            best_overdue = overdue;
            best_retention = retention;
        }
    }
    (!best.concept.is_empty()).then_some(best)
}

fn reviewed_within(cs: Option<&ConceptState>, now: DateTime<Utc>, window: i64) -> bool {
    let Some(last) = cs.and_then(|cs| cs.last_review).filter(|t| !go::is_zero(t)) else {
        return false;
    };
    let elapsed = go::sub_nanos(&now, &last);
    elapsed >= 0 && elapsed < window
}

/// Whether a card is due for recall at `now`: `(relative lateness,
/// retention, due)`.
pub fn recall_due(cs: Option<&ConceptState>, now: DateTime<Utc>) -> (f64, f64, bool) {
    let Some(cs) = cs.filter(|cs| recall_eligible(Some(cs))) else {
        return (0.0, 1.0, false);
    };
    let last = cs.last_review.expect("eligible card has last_review");
    let retention = current_retrievability(now, Some(&last), cs.stability);
    let next = match cs.next_review.filter(|t| !go::is_zero(t)) {
        None => {
            if !(retention < FSRS_DESIRED_RETENTION) {
                return (0.0, retention, false);
            }
            go::add_nanos(&last, cs.scheduled_days.wrapping_mul(go::DAY_NANOS))
        }
        Some(next) if next > now => return (0.0, retention, false),
        Some(next) => next,
    };
    let interval = cs.scheduled_days.max(1).wrapping_mul(go::DAY_NANOS);
    let overdue = go::sub_nanos(&now, &next) as f64 / interval as f64;
    (overdue.max(0.0), retention, true)
}

fn recall_quota_allows(recent: &[Interaction], phase: &Phase) -> bool {
    if *phase == Phase::Maintenance {
        return true;
    }
    !recent
        .iter()
        .take(RECALL_INTERLEAVE_INSTRUCTION_ACTIVITIES)
        .any(|i| i.activity_type == ActivityType::Recall)
}

fn recall_action_for(action: Action) -> Action {
    if action.activity_type == ActivityType::DebugMisconception {
        return action;
    }
    Action {
        activity_type: ActivityType::Recall,
        difficulty_target: 0.65,
        format: "spaced_retrieval".into(),
        estimated_minutes: 8,
        rationale: "spaced retrieval of a due card".into(),
    }
}

fn served_within_cadence(pf: &Fixtures, t: &ActivityType) -> bool {
    pf.recent_interactions
        .iter()
        .take(MASTERY_CHALLENGE_CADENCE)
        .any(|i| i.activity_type == *t)
        || pf
            .decisions()
            .iter()
            .take(MASTERY_CHALLENGE_CADENCE)
            .any(|d| d.contract.recommended_activity_type == *t)
}

fn last_served_at(pf: &Fixtures, t: &ActivityType) -> BTreeMap<String, DateTime<Utc>> {
    let mut last: BTreeMap<String, DateTime<Utc>> = BTreeMap::new();
    let mut note = |concept: &str, at: DateTime<Utc>| {
        if concept.is_empty() {
            return;
        }
        let entry = last
            .entry(concept.to_string())
            .or_insert_with(go::zero_time);
        if at > *entry {
            *entry = at;
        }
    };
    for i in &pf.recent_interactions {
        if i.activity_type == *t {
            note(&i.concept, i.created_at);
        }
    }
    for d in pf.decisions() {
        if d.contract.recommended_activity_type == *t {
            note(&d.contract.target_concept, d.created_at);
        }
    }
    last
}

fn least_recently_served(candidates: &[String], pf: &Fixtures, t: &ActivityType) -> String {
    let last = last_served_at(pf, t);
    let at = |c: &str| last.get(c).copied().unwrap_or_else(go::zero_time);
    let mut best = String::new();
    for c in candidates {
        if best.is_empty() || at(c) < at(&best) {
            best = c.clone();
        }
    }
    best
}

fn status_for(pf: &Fixtures, input: &OrchestratorInput, concept: &str) -> MasteryStatus {
    let evidence = pf.snapshot.evidence.for_concept(concept);
    assess_mastery_status(
        &input.learner_id,
        concept,
        pf.states.get(concept),
        &pf.recent_interactions,
        &evidence.transfers,
        &evidence.assessments,
        input.now,
    )
}

fn mastery_challenge_selection(
    domain: &Domain,
    pf: &Fixtures,
    phase: &Phase,
    input: &OrchestratorInput,
) -> Option<Selection> {
    if served_within_cadence(pf, &ActivityType::MasteryChallenge) {
        return None;
    }
    let in_domain: BTreeSet<&String> = domain.graph.concepts.iter().collect();
    let mut candidates = Vec::new();
    for alert in &pf.alerts {
        if alert.alert_type != AlertType::MasteryReady
            || !in_domain.contains(&alert.concept)
            || flag(&pf.snapshot.active_misconceptions, &alert.concept)
        {
            continue;
        }
        if resolve_relevance(pf.goal_relevance.as_ref(), &alert.concept).is_none() {
            continue;
        }
        if status_for(pf, input, &alert.concept).demonstrated {
            continue;
        }
        candidates.push(alert.concept.clone());
    }
    if candidates.is_empty() {
        return None;
    }
    candidates.sort();
    Some(Selection {
        concept: least_recently_served(&candidates, pf, &ActivityType::MasteryChallenge),
        score: 1.0,
        phase: phase.clone(),
        rationale: "MASTERY_READY without demonstration: mastery challenge".into(),
        no_fringe: false,
    })
}

fn demonstrated_maintenance_selection(
    domain: &Domain,
    pf: &Fixtures,
    phase: &Phase,
    input: &OrchestratorInput,
) -> Option<(Action, Selection)> {
    struct Candidate {
        concept: String,
        status: MasteryStatus,
        transfer: TransferProfile,
        last_shown: Option<DateTime<Utc>>,
    }
    let mut concepts: Vec<Candidate> = Vec::new();
    for concept in &domain.graph.concepts {
        match resolve_relevance(pf.goal_relevance.as_ref(), concept) {
            Some(rel) if rel > input.config.goal_relevant_cutoff => {}
            _ => continue,
        }
        let evidence = pf.snapshot.evidence.for_concept(concept);
        let status = status_for(pf, input, concept);
        if !status.demonstrated || flag(&pf.snapshot.active_misconceptions, concept) {
            return None;
        }
        let attempts: Vec<_> = evidence
            .assessments
            .iter()
            .filter(|a| {
                let (Some(submitted), Some(evaluated)) = (a.submitted_at, a.evaluated_at) else {
                    return false;
                };
                a.learner_id == input.learner_id
                    && a.concept_id == *concept
                    && a.status == AssessmentAttemptStatus::Evaluated
                    && a.curriculum_invalidated_version == 0
                    && !go::is_zero(&submitted)
                    && !go::is_zero(&evaluated)
                    && submitted <= evaluated
                    && (go::is_zero(&input.now) || evaluated <= input.now)
            })
            .cloned()
            .collect();
        concepts.push(Candidate {
            concept: concept.clone(),
            status,
            transfer: build_trusted_transfer_profile_from_evidence(
                concept,
                &evidence.transfers,
                &attempts,
                input.now,
            ),
            last_shown: latest_trusted_demonstration_at(concept, &attempts),
        });
    }
    if concepts.is_empty() {
        return None;
    }
    let mut by_concept: BTreeMap<&str, &Candidate> = BTreeMap::new();
    let (mut untransferred, mut stale) = (Vec::new(), Vec::new());
    for c in &concepts {
        by_concept.insert(&c.concept, c);
        if !c.status.transferred {
            untransferred.push(c.concept.clone());
        }
        let is_stale = match c.last_shown {
            None => true,
            Some(t) => {
                go::is_zero(&t)
                    || go::sub_nanos(&input.now, &t) >= MAINTENANCE_CHALLENGE_REFRESH_AGE_NANOS
            }
        };
        if is_stale {
            stale.push(c.concept.clone());
        }
    }
    let selection = |concept: String| Selection {
        concept,
        score: 1.0,
        phase: phase.clone(),
        rationale: "every goal-relevant concept demonstrated, nothing due".into(),
        no_fringe: false,
    };
    let mut held = false;
    if !untransferred.is_empty() {
        if !served_within_cadence(pf, &ActivityType::TransferProbe) {
            let chosen = least_recently_served(&untransferred, pf, &ActivityType::TransferProbe);
            let c = by_concept[chosen.as_str()];
            let dimension = transfer_probe_dimension(&c.transfer);
            return Some((
                Action {
                    activity_type: ActivityType::TransferProbe,
                    difficulty_target: 0.65,
                    format: format!("transfer_{dimension}"),
                    estimated_minutes: 20,
                    rationale: format!(
                        "demonstrated but not transferred: probe the {dimension} transfer dimension"
                    ),
                },
                selection(c.concept.clone()),
            ));
        }
        held = true;
    }
    if !stale.is_empty() {
        if !served_within_cadence(pf, &ActivityType::MasteryChallenge) {
            let mut action = mastery_challenge_action();
            action.rationale = "latest demonstration is old: refresh the mastery challenge".into();
            return Some((
                action,
                selection(least_recently_served(
                    &stale,
                    pf,
                    &ActivityType::MasteryChallenge,
                )),
            ));
        }
        held = true;
    }
    if held {
        return None;
    }
    Some((
        Action {
            activity_type: ActivityType::Rest,
            format: "maintenance_complete".into(),
            rationale: "nothing is due for recall and every goal-relevant concept is demonstrated and transferred".into(),
            ..Default::default()
        },
        Selection {
            phase: phase.clone(),
            rationale: "maintenance complete until the next scheduled review".into(),
            ..Default::default()
        },
    ))
}

fn transfer_probe_dimension(profile: &TransferProfile) -> TransferDimension {
    if let Some(d) = profile.missing_dimensions.first() {
        return d.clone();
    }
    if let Some(s) = profile
        .dimension_summaries
        .iter()
        .find(|s| s.covered && !s.passing)
    {
        return s.dimension.clone();
    }
    profile
        .weakest_dimensions
        .first()
        .cloned()
        .unwrap_or(TransferDimension::Near)
}

fn mastery_challenge_action() -> Action {
    Action {
        activity_type: ActivityType::MasteryChallenge,
        difficulty_target: 0.75,
        format: "integrated_performance_task".into(),
        estimated_minutes: 45,
        rationale:
            "ready for a mastery challenge: prepare it as a decision-bound assessment attempt"
                .into(),
    }
}

fn critical_forgetting_bypass_selection(alerts: &[Alert], phase: &Phase) -> Option<Selection> {
    let mut best: Option<(&str, f64)> = None;
    for a in alerts {
        if a.alert_type != AlertType::Forgetting || a.urgency != AlertUrgency::Critical {
            continue;
        }
        let replace = match best {
            None => true,
            Some((concept, r)) => concept.is_empty() || a.retention < r,
        };
        if replace {
            best = Some((&a.concept, a.retention));
        }
    }
    let (concept, retention) = best.filter(|(c, _)| !c.is_empty())?;
    Some(Selection {
        concept: concept.to_string(),
        score: 1.0 - retention,
        phase: Phase::parse(&format!("{phase}+bypass_forgetting")),
        rationale: format!(
            "FORGETTING-Critical bypass retention={}",
            fmt_fixed(retention, 2)
        ),
        no_fringe: false,
    })
}

fn select_action_for_selection(
    pf: &Fixtures,
    selection: &Selection,
    phase: &Phase,
    input: &OrchestratorInput,
) -> Action {
    let fresh;
    let cs = match pf.states.get(&selection.concept) {
        Some(cs) => cs,
        None => {
            fresh = ConceptState::new_in_domain(
                &input.learner_id,
                &input.domain_id,
                &selection.concept,
            );
            &fresh
        }
    };
    let mc = if flag(&pf.snapshot.active_misconceptions, &selection.concept) {
        pf.snapshot
            .first_active_misconceptions
            .get(&selection.concept)
    } else {
        None
    };
    let history = pf
        .snapshot
        .action_histories
        .get(&selection.concept)
        .copied()
        .unwrap_or_default();
    select_action_for_phase(phase, &selection.concept, Some(cs), mc, history, input.now)
}

fn compose_activity(a: Action, sel: &Selection, phase: &Phase) -> Activity {
    let label = if sel.phase.is_empty() {
        phase
    } else {
        &sel.phase
    };
    Activity {
        prompt_for_llm: build_activity_prompt(&a.activity_type, &sel.concept, &a.format),
        activity_type: a.activity_type,
        concept: sel.concept.clone(),
        difficulty_target: a.difficulty_target,
        format: a.format,
        estimated_minutes: a.estimated_minutes,
        rationale: format!("[phase={label}] {} - {}", sel.rationale, a.rationale),
    }
}

fn compose_escape_activity(esc: &EscapeAction) -> Activity {
    Activity {
        activity_type: esc.activity_type.clone(),
        format: esc.format.clone(),
        rationale: esc.rationale.clone(),
        prompt_for_llm: "Session terminee. Emets le recap_brief et appelle record_session_close."
            .into(),
        ..Default::default()
    }
}
