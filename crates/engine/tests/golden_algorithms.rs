// SPDX-License-Identifier: MIT

//! Algorithms and assessment checked against Go golden fixtures.

mod common;

use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use cogniedufy_engine::algorithms::*;
use cogniedufy_engine::assessment;
use cogniedufy_engine::models::{ActivityType, AssessmentRubric};
use common::{Options, check_all, field, json};
use serde_json::{Value, json};

fn err_value<E: std::fmt::Display>(r: &Result<(), E>) -> Value {
    match r {
        Ok(()) => Value::Null,
        Err(e) => Value::String(e.to_string()),
    }
}

#[test]
fn golden_algorithms() {
    let n = check_all("algorithms.json", &Options::default(), |c| {
        let i = &c.input;
        let out = match i["fn"].as_str().unwrap() {
            "binary_entropy" => {
                let p: f64 = match &i["p"] {
                    Value::String(_) => f64::NAN,
                    v => v.as_f64().unwrap(),
                };
                json(&binary_entropy(p))
            }
            "bkt" => {
                let s: BktState = field(i, "state");
                let obs = bkt_observe(s, field(i, "correct"));
                json!({"observe": obs, "transition": bkt_transition(obs), "mastered": bkt_is_mastered(obs)})
            }
            "individual_bkt" => {
                let profile: IndividualBktProfile = field(i, "profile");
                let et: String = field(i, "error_type");
                json(&bkt_observe_individualized(
                    field(i, "state"),
                    profile,
                    field(i, "correct"),
                    &et,
                ))
            }
            "retrievability" => json(&retrievability(
                field(i, "elapsed_days"),
                field(i, "stability"),
            )),
            "next_interval" => json(&next_interval(field(i, "stability"), field(i, "retention"))),
            "days_until_retrievability" => json(&days_until_retrievability(
                field(i, "stability"),
                field(i, "current"),
                field(i, "target"),
            )),
            "initial" => {
                let r = Rating(field(i, "rating"));
                json!({"stability": initial_stability(r), "difficulty": initial_difficulty(r)})
            }
            "review_sequence" => {
                let mut card: FsrsCard = field(i, "initial");
                let steps = c.output.as_array().unwrap();
                let mut out = Vec::new();
                for step in steps {
                    let now: DateTime<Utc> = field(step, "now");
                    let rating = Rating(field(step, "rating"));
                    let before = card.clone();
                    card = review_card(&card, rating, now);
                    let last = before.last_review;
                    out.push(json!({
                        "rating": rating.0, "now": now, "card": json(&card), "last_review": last,
                        "current_elapsed_days": current_elapsed_days(now, Some(&last)),
                        "current_retrievability": current_retrievability(now, Some(&last), before.stability),
                    }));
                }
                Value::Array(out)
            }
            "kst" => {
                let g: KstGraph = field(i, "graph");
                let m: BTreeMap<String, f64> = field(i, "mastery");
                let mut statuses = BTreeMap::new();
                for cpt in g.concepts.iter().map(String::as_str).chain(["unknown"]) {
                    statuses.insert(cpt.to_string(), concept_status(&g, &m, cpt));
                }
                json!({"frontier": compute_frontier(&g, &m), "statuses": statuses})
            }
            other => panic!("unknown fn {other}"),
        };
        Some(out)
    });
    eprintln!("algorithms.json: {n} cases");
}

#[test]
fn golden_assessment() {
    let n = check_all("assessment.json", &Options::default(), |c| {
        let i = &c.input;
        Some(match i["fn"].as_str().unwrap() {
            "parse_rubric" => {
                let raw: String = field(i, "raw");
                match assessment::parse_rubric(&raw) {
                    Err(e) => json!({"error": e.to_string()}),
                    Ok(r) => {
                        let mut out = json!({"error": null, "rubric": json(&r), "rubric_map": assessment::rubric_map(&r)});
                        for at in [
                            ActivityType::MasteryChallenge,
                            ActivityType::Practice,
                            ActivityType::TransferProbe,
                        ] {
                            out[format!("decision_{at}")] =
                                err_value(&assessment::validate_decision_rubric(&at, &r));
                        }
                        out
                    }
                }
            }
            "evaluate_json" => {
                let rubric: AssessmentRubric = field(i, "rubric");
                let raw: String = field(i, "raw");
                match assessment::evaluate_json(&rubric, &raw) {
                    Err(e) => json!({"error": e.to_string()}),
                    Ok(r) => {
                        json!({"error": null, "result": {"score": r.score, "total": r.total, "passed": r.passed}})
                    }
                }
            }
            other => panic!("unknown fn {other}"),
        })
    });
    eprintln!("assessment.json: {n} cases");
}
