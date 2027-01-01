// SPDX-License-Identifier: MIT

//! Phase FSM, placement, gate and selection checked against Go goldens.

mod common;

use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, Utc};
use cogniedufy_engine::gate::{
    GateInput, apply_gate, prerequisite_routing_mastery, spaced_success_verified,
};
use cogniedufy_engine::models::{
    ConceptState, DiagnosticObservation, KnowledgeSpace, MisconceptionGroup, Phase,
};
use cogniedufy_engine::orchestrator::recall_due;
use cogniedufy_engine::phase::{
    PhaseConfig, PhaseObservables, Placement, evaluate_phase, mean_binary_entropy_over_graph,
};
use cogniedufy_engine::policy::recall_eligible;
use cogniedufy_engine::selection::{
    ActionHistory, SelectionContext, select_action_for_phase, select_concept, select_review_concept,
};
use common::{Options, check_all, field, json};
use serde_json::{Value, json};

fn err<T, E: std::fmt::Display>(r: &Result<T, E>) -> Value {
    match r {
        Ok(_) => Value::Null,
        Err(e) => Value::String(e.to_string()),
    }
}

#[test]
fn golden_decision() {
    let n = check_all("decision.json", &Options::default(), |c| {
        let i = &c.input;
        Some(match i["fn"].as_str().unwrap() {
            "evaluate_phase" => {
                let phase: Phase = field(i, "phase");
                let obs: PhaseObservables = field(i, "obs");
                let cfg: PhaseConfig = field(i, "cfg");
                json!({"eval": json(&evaluate_phase(&phase, &obs, &cfg)), "effective_exit": cfg.effective_mastery_exit_threshold()})
            }
            "placement" => {
                let g: KnowledgeSpace = field(i, "graph");
                let states: BTreeMap<String, ConceptState> = field(i, "states");
                let obs: Vec<DiagnosticObservation> = field(i, "observations");
                let p = Placement::replay(&g, &states, &obs, field(i, "budget"));
                let allowed: Option<BTreeMap<String, bool>> = field(i, "allowed");
                let allowed: Option<BTreeSet<String>> =
                    allowed.map(|m| m.into_iter().filter(|(_, v)| *v).map(|(k, _)| k).collect());
                let next = p.next_concept(allowed.as_ref());
                let foreign: BTreeMap<String, bool> = field(i, "foreign");
                let foreign: BTreeSet<String> = foreign
                    .into_iter()
                    .filter(|(_, v)| *v)
                    .map(|(k, _)| k)
                    .collect();
                json!({
                    "placement": json(&p), "unclassified": p.unclassified(), "budget_reached": p.budget_reached(),
                    "complete": p.complete(),
                    "next": {"concept": next.as_ref().map(|n| n.0.clone()).unwrap_or_default(),
                             "rationale": next.as_ref().map(|n| n.1.clone()).unwrap_or_default(), "ok": next.is_some()},
                    "persistable": p.persistable_estimates(&foreign),
                    "entropy": mean_binary_entropy_over_graph(&g, &states),
                })
            }
            "gate" => {
                let input: GateInput = field(i, "input");
                let res = apply_gate(&input);
                let mut routing = BTreeMap::new();
                for cpt in &input.graph.concepts {
                    let cs = input.states.get(cpt);
                    routing.insert(cpt.clone(), json!({
                        "routing": prerequisite_routing_mastery(cpt, cs, input.verified_concepts.as_ref()),
                        "spaced": spaced_success_verified(cs), "recall_eligible": recall_eligible(cs),
                    }));
                }
                json!({"result": res.as_ref().map(json).unwrap_or(Value::Null), "error": err(&res), "routing": routing})
            }
            "select_concept" => {
                let phase: Phase = field(i, "phase");
                let states: Vec<ConceptState> = field(i, "states");
                let graph: KnowledgeSpace = field(i, "graph");
                let relevance: Option<BTreeMap<String, f64>> = field(i, "goal_relevance");
                let now: DateTime<Utc> = field(i, "now");
                let placement = if field::<bool>(i, "with_placement") {
                    let pg: KnowledgeSpace = field(i, "placement_graph");
                    let sm: BTreeMap<String, ConceptState> = states
                        .iter()
                        .map(|s| (s.concept.clone(), s.clone()))
                        .collect();
                    let obs: Vec<DiagnosticObservation> = field(i, "observations");
                    Some(Placement::replay(&pg, &sm, &obs, field(i, "budget")))
                } else {
                    None
                };
                let sctx = SelectionContext {
                    maintenance_mastery_floor: field(i, "maintenance_mastery_floor"),
                    placement,
                    verified_concepts: field(i, "verified_concepts"),
                    domain_graph: field(i, "domain_graph"),
                };
                let res = select_concept(&phase, &states, &graph, relevance.as_ref(), now, &sctx);
                json!({"selection": res.as_ref().map(json).unwrap_or(Value::Null), "error": err(&res)})
            }
            "select_review" => {
                let allowed: Vec<String> = field(i, "allowed");
                let states: BTreeMap<String, ConceptState> = field(i, "states");
                let interactions: Vec<cogniedufy_engine::models::Interaction> =
                    field(i, "interactions");
                let misc: BTreeMap<String, bool> = field(i, "misc");
                json(&select_review_concept(
                    &allowed,
                    &states,
                    &interactions,
                    &misc,
                    field(i, "now"),
                ))
            }
            "select_action" => {
                let phase: Phase = field(i, "phase");
                let cs: Option<ConceptState> = field(i, "cs");
                let mc: Option<MisconceptionGroup> = field(i, "mc");
                let h: ActionHistory = field(i, "history");
                let now: DateTime<Utc> = field(i, "now");
                let act = select_action_for_phase(&phase, "c", cs.as_ref(), mc.as_ref(), h, now);
                let (overdue, retention, due) = recall_due(cs.as_ref(), now);
                json!({"action": json(&act), "recall_due": {"overdue": overdue, "retention": retention, "due": due}})
            }
            other => panic!("unknown fn {other}"),
        })
    });
    eprintln!("decision.json: {n} cases");
}
