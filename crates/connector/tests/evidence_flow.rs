mod common;

use serde_json::{Value, json};

fn failed(v: &Value) -> bool {
    v.get("error").is_some() || v["result"]["isError"] == json!(true)
}

async fn course(client: &common::Client) -> String {
    let out = client
        .call("create_course", json!({ "name": "Maths", "concepts": ["fractions", "ratios"], "prerequisites": { "ratios": ["fractions"] } }))
        .await;
    out["course_id"].as_str().unwrap().to_string()
}

fn rubric() -> Value {
    json!({
        "criteria": [
            { "id": "correctness", "description": "Gets the right value.", "max_score": 2 },
            { "id": "reasoning", "description": "Explains the steps.", "max_score": 1 }
        ],
        "passing_score": 2,
        "answer_key": "3/4"
    })
}

#[tokio::test]
async fn assessment_prepare_submit_record() {
    let client = common::Client::new();
    let id = course(&client).await;
    let prepared = client
        .call("prepare_assessment_attempt", json!({
            "course_id": id, "concept": "fractions", "activity_type": "PRACTICE",
            "observable": "Adds two fractions", "task_text": "What is 1/2 + 1/4?", "rubric": rubric()
        }))
        .await;
    let attempt = prepared["attempt_id"].as_str().unwrap().to_string();
    assert_eq!(prepared["max_score"], 3.0);

    // Recording before submit is refused.
    let early = client
        .call_raw("record_interaction", json!({ "course_id": id, "concept": "fractions", "activity_type": "PRACTICE", "success": true,
            "assessment_attempt_id": attempt, "rubric_score": { "criteria_scores": [{ "id": "correctness", "score": 2, "evidence": "3/4 because 2/4 + 1/4" }, { "id": "reasoning", "score": 1, "evidence": "3/4 because 2/4 + 1/4" }] } }))
        .await;
    assert!(failed(&early), "{early}");

    let submitted = client
        .call("submit_assessment_attempt", json!({ "course_id": id, "attempt_id": attempt, "learner_response": "3/4 because 2/4 + 1/4" }))
        .await;
    assert_eq!(submitted["status"], "submitted");

    // The host says success=false but the rubric scores pass: the rubric wins.
    let recorded = client
        .call("record_interaction", json!({ "course_id": id, "concept": "fractions", "activity_type": "PRACTICE", "success": false,
            "assessment_attempt_id": attempt,
            "rubric_score": { "criteria_scores": [{ "id": "correctness", "score": 2, "evidence": "3/4 because 2/4 + 1/4" }, { "id": "reasoning", "score": 0, "evidence": "3/4 because 2/4 + 1/4" }] } }))
        .await;
    assert_eq!(recorded["success"], true, "{recorded}");
    assert_eq!(recorded["assessment"]["passed"], true);
    assert_eq!(recorded["assessment"]["score"], 2.0);

    // An evaluated attempt cannot be recorded or cancelled again.
    let twice = client
        .call_raw("record_interaction", json!({ "course_id": id, "concept": "fractions", "activity_type": "PRACTICE", "success": true,
            "assessment_attempt_id": attempt, "rubric_score": { "criteria_scores": [{ "id": "correctness", "score": 2, "evidence": "3/4 because 2/4 + 1/4" }, { "id": "reasoning", "score": 1, "evidence": "3/4 because 2/4 + 1/4" }] } }))
        .await;
    assert!(failed(&twice), "{twice}");
    let cancel = client
        .call_raw(
            "cancel_assessment_attempt",
            json!({ "course_id": id, "attempt_id": attempt }),
        )
        .await;
    assert!(failed(&cancel), "{cancel}");

    // Scores outside the rubric are refused.
    let p2 = client
        .call(
            "prepare_assessment_attempt",
            json!({ "course_id": id, "concept": "fractions", "activity_type": "PRACTICE",
            "observable": "o", "task_text": "t2", "rubric": rubric() }),
        )
        .await;
    let a2 = p2["attempt_id"].as_str().unwrap();
    client
        .call(
            "submit_assessment_attempt",
            json!({ "course_id": id, "attempt_id": a2, "learner_response": "r" }),
        )
        .await;
    let bad = client
        .call_raw("record_interaction", json!({ "course_id": id, "concept": "fractions", "activity_type": "PRACTICE", "success": true,
            "assessment_attempt_id": a2, "rubric_score": { "criteria_scores": [{ "id": "correctness", "score": 9, "evidence": "3/4 because 2/4 + 1/4" }, { "id": "reasoning", "score": 1, "evidence": "3/4 because 2/4 + 1/4" }] } }))
        .await;
    assert!(failed(&bad), "{bad}");
    let cancelled = client
        .call(
            "cancel_assessment_attempt",
            json!({ "course_id": id, "attempt_id": a2 }),
        )
        .await;
    assert_eq!(cancelled["status"], "cancelled");
}

#[tokio::test]
async fn bad_rubric_is_refused() {
    let client = common::Client::new();
    let id = course(&client).await;
    let out = client
        .call_raw("prepare_assessment_attempt", json!({ "course_id": id, "concept": "fractions", "activity_type": "PRACTICE",
            "observable": "o", "task_text": "t",
            "rubric": { "criteria": [{ "id": "c", "description": "d", "max_score": 1 }], "passing_score": 5 } }))
        .await;
    assert!(failed(&out), "{out}");
}

#[tokio::test]
async fn transfer_calibration_affect_profile() {
    let client = common::Client::new();
    let id = course(&client).await;

    let early = client
        .call(
            "transfer_challenge",
            json!({ "course_id": id, "concept": "fractions" }),
        )
        .await;
    assert_eq!(early["eligible"], false);

    let rec = client
        .call(
            "record_interaction",
            json!({ "course_id": id, "concept": "fractions", "activity_type": "TRANSFER_PROBE",
            "success": true, "transfer_dimension": "real_world", "transfer_score": 0.8 }),
        )
        .await;
    assert_eq!(rec["transfer"]["dimension"], "real_world", "{rec}");
    let bad_dim = client
        .call_raw(
            "record_interaction",
            json!({ "course_id": id, "concept": "fractions", "activity_type": "TRANSFER_PROBE",
            "success": true, "transfer_dimension": "sideways", "transfer_score": 0.5 }),
        )
        .await;
    assert!(failed(&bad_dim), "{bad_dim}");

    let pred = client
        .call(
            "calibration_check",
            json!({ "course_id": id, "concept": "ratios", "predicted_mastery": 5 }),
        )
        .await;
    let pid = pred["prediction_id"].as_str().unwrap();
    client
        .call("record_interaction", json!({ "course_id": id, "concept": "ratios", "activity_type": "PRACTICE", "success": false, "calibration_id": pid }))
        .await;
    let result = client
        .call(
            "record_calibration_result",
            json!({ "course_id": id, "prediction_id": pid, "actual_score": 0.25 }),
        )
        .await;
    assert_eq!(result["delta"], 0.75);
    let out_of_range = client
        .call_raw(
            "calibration_check",
            json!({ "course_id": id, "concept": "ratios", "predicted_mastery": 9 }),
        )
        .await;
    assert!(failed(&out_of_range));

    let affect = client
        .call(
            "record_affect",
            json!({ "course_id": id, "energy": 3, "confidence": 2 }),
        )
        .await;
    assert_eq!(affect["status"], "saved");
    let bad_affect = client
        .call_raw("record_affect", json!({ "course_id": id, "energy": 7 }))
        .await;
    assert!(failed(&bad_affect));

    client
        .call(
            "update_learner_profile",
            json!({ "device": "phone", "language": "en" }),
        )
        .await;
    client
        .call(
            "update_learner_profile",
            json!({ "objective": "Pass the exam" }),
        )
        .await;
    let profile = client.call("get_learner_profile", json!({})).await;
    assert_eq!(
        profile["profile"],
        json!({ "device": "phone", "objective": "Pass the exam", "language": "en", "affect_baseline": "" })
    );
}
