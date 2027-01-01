// SPDX-License-Identifier: MIT

//! Evidence, mastery status and alerts checked against Go goldens.

mod common;

use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use cogniedufy_engine::alerts::{
    MasteryAlertEvidence, MetacognitiveAlertOptions, compute_alerts_with_evidence,
    compute_metacognitive_alerts,
};
use cogniedufy_engine::evidence::*;
use cogniedufy_engine::metacognition::compute_tutor_mode;
use cogniedufy_engine::models::{
    Activity, ActivityType, AffectState, AssessmentAttempt, ConceptState, Interaction,
    TransferRecord,
};
use common::{Options, check_all, field, json};
use serde_json::json;

#[test]
fn golden_evidence() {
    let opts = Options {
        unordered: vec!["$.metacognitive".into()],
    };
    let n = check_all("evidence.json", &opts, |c| {
        let i = &c.input;
        Some(match i["fn"].as_str().unwrap() {
            "evidence" => {
                let cs: Option<ConceptState> = field(i, "cs");
                let interactions: Vec<Interaction> = field(i, "interactions");
                let transfers: Vec<TransferRecord> = field(i, "transfers");
                let attempts: Vec<AssessmentAttempt> = field(i, "attempts");
                let now: DateTime<Utc> = field(i, "now");
                let window: i64 = field(i, "window");
                let up: MasteryEvidenceProfile = field(i, "uncertainty_profile");
                let activity: Activity = field(i, "activity");
                let profile = build_evidence_profile("l", "c0", &interactions, now);
                let quality = mastery_evidence_quality(&profile);
                let uncertainty = compute_mastery_uncertainty(cs.as_ref(), &interactions, &[up]);
                let status = assess_mastery_status(
                    "l",
                    "c0",
                    cs.as_ref(),
                    &interactions,
                    &transfers,
                    &attempts,
                    now,
                );
                let trusted =
                    build_trusted_transfer_profile_from_evidence("c0", &transfers, &attempts, now);
                let controller = apply_evidence_controller(&EvidenceControllerInput {
                    activity,
                    concept_state: cs.clone(),
                    evidence_quality: quality.clone(),
                    mastery_uncertainty: uncertainty.clone(),
                    transfer_profile: trusted.clone(),
                });
                json!({
                    "profile": json(&profile),
                    "profile_window": json(&build_evidence_profile_with_window("l", "c0", &interactions, now, window)),
                    "quality": json(&quality),
                    "transfer": json(&build_transfer_profile("c0", &transfers)),
                    "trusted_transfer": json(&build_trusted_transfer_profile("c0", &transfers, now)),
                    "trusted_evidence": json(&trusted),
                    "uncertainty": json(&uncertainty),
                    "ready": ready_for_mastery_challenge(&status, &quality, &uncertainty, &trusted),
                    "status": json(&status),
                    "controller": json(&controller),
                })
            }
            "prompt" => {
                let t: ActivityType = field(i, "type");
                let format: String = field(i, "format");
                json(&build_activity_prompt(&t, "la récursivité", &format))
            }
            "dimension" => {
                let v: String = field(i, "value");
                let d = normalize_transfer_dimension(&v);
                json!({"dimension": d.as_ref().map(|d| d.as_str().to_string()).unwrap_or_default(), "ok": d.is_some()})
            }
            "alerts" => {
                let states: Vec<ConceptState> = field(i, "states");
                let interactions: Vec<Interaction> = field(i, "interactions");
                let evidence: BTreeMap<String, MasteryAlertEvidence> = field(i, "evidence");
                let alerts = compute_alerts_with_evidence(
                    &states,
                    &interactions,
                    &evidence,
                    field(i, "session_start"),
                    field(i, "now"),
                );
                let scores: Vec<f64> = field(i, "scores");
                let affects: Vec<AffectState> = field(i, "affects");
                let with_transfers: bool = field(i, "with_transfers");
                let options = MetacognitiveAlertOptions {
                    concept_states: with_transfers.then(|| states.clone()),
                    transfer_records: if with_transfers {
                        Some(field(i, "transfers"))
                    } else {
                        None
                    },
                    calibration_samples: field(i, "samples"),
                };
                let meta = compute_metacognitive_alerts(
                    &scores,
                    field(i, "bias"),
                    &affects,
                    &interactions,
                    &options,
                );
                let all: Vec<_> = alerts.iter().chain(meta.iter()).cloned().collect();
                json!({"alerts": json(&alerts), "metacognitive": json(&meta), "tutor_mode": compute_tutor_mode(affects.first(), &all)})
            }
            other => panic!("unknown fn {other}"),
        })
    });
    eprintln!("evidence.json: {n} cases");
}
