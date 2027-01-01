// SPDX-License-Identifier: MIT

//! Graph quality, metacognition, motivation, OLM, nudges and the
//! orchestrator checked against Go goldens.

mod common;

use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use cogniedufy_engine::graph_quality::evaluate_graph_quality;
use cogniedufy_engine::metacognition::{
    AutonomyInput, MirrorInput, compute_autonomy_metrics, compute_autonomy_trend,
    detect_mirror_pattern, group_into_sessions,
};
use cogniedufy_engine::models::{Alert, Domain, KnowledgeSpace};
use cogniedufy_engine::motivation::{BriefInput, infer_interest_phase, select_brief};
use cogniedufy_engine::nudge::{build_metacognitive_nudge_candidates, build_olm_nudge_brief};
use cogniedufy_engine::olm::{OlmInput, build_olm_snapshot, metacog_line, node_classify};
use cogniedufy_engine::orchestrator::{OrchestratorInput, OrchestratorSnapshot, orchestrate};
use common::{Options, check_all, field, json};
use serde_json::{Value, json};

#[test]
fn golden_analytics() {
    let opts = Options {
        unordered: vec!["$.issues".into()],
    };
    let n = check_all("analytics.json", &opts, |c| {
        let i = &c.input;
        Some(match i["fn"].as_str().unwrap() {
            "graph_quality" => {
                let g: KnowledgeSpace = field(i, "graph");
                json(&evaluate_graph_quality(&g))
            }
            "metacognition" => {
                let autonomy: AutonomyInput = field(i, "autonomy");
                let mirror: MirrorInput = field(i, "mirror");
                let scores: Vec<f64> = field(i, "scores");
                let mut metrics = json(&compute_autonomy_metrics(
                    &autonomy,
                    DateTime::<Utc>::MIN_UTC,
                ));
                metrics.as_object_mut().unwrap().remove("computed_at");
                let sessions: Vec<Vec<i64>> =
                    group_into_sessions(&autonomy.interactions, autonomy.session_gap)
                        .iter()
                        .map(|s| s.iter().map(|i| i.id).collect())
                        .collect();
                json!({
                    "metrics": metrics, "mirror": json(&detect_mirror_pattern(&mirror)),
                    "trend": compute_autonomy_trend(&scores), "sessions": sessions,
                })
            }
            "motivation" => {
                let input: BriefInput = field(i, "input");
                let mastery = input
                    .concept_state
                    .as_ref()
                    .map(|c| c.p_mastery)
                    .unwrap_or(0.0);
                json!({
                    "brief": select_brief(&input),
                    "interest": infer_interest_phase(input.sessions_on_concept, mastery, input.self_initiated_ratio),
                })
            }
            "olm" => {
                let input: OlmInput = serde_json::from_value(i.clone()).unwrap();
                let now: DateTime<Utc> = field(i, "now");
                let snap = build_olm_snapshot(&input, now);
                let mut classes = BTreeMap::new();
                for cs in &input.concept_states {
                    classes.insert(cs.concept.clone(), json(&node_classify(Some(cs), now)));
                }
                let domains: Vec<Domain> = field(i, "domains");
                let alerts: Vec<Alert> = field(i, "alerts");
                json!({
                    "snapshot": json(&snap), "classes": classes, "metacog_line": metacog_line(&snap),
                    "nudge": json(&build_olm_nudge_brief(Some(&snap))),
                    "candidates": json(&build_metacognitive_nudge_candidates(&domains, &alerts)),
                })
            }
            other => panic!("unknown fn {other}"),
        })
    });
    eprintln!("analytics.json: {n} cases");
}

#[test]
fn golden_orchestrator() {
    let n = check_all("orchestrator.json", &Options::default(), |c| {
        let snapshot: OrchestratorSnapshot = field(&c.input, "snapshot");
        let input: OrchestratorInput = field(&c.input, "input");
        Some(match orchestrate(&snapshot, &input) {
            Ok(d) => {
                json!({"activity": json(&d.activity), "phase": d.phase, "error": null, "phase_write": json(&d.phase_write)})
            }
            Err(e) => {
                json!({"activity": null, "phase": "", "error": e.to_string(), "phase_write": Value::Null})
            }
        })
    });
    eprintln!("orchestrator.json: {n} cases");
}
