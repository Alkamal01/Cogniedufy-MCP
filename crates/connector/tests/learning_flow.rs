mod common;

use serde_json::{Value, json};

async fn create(client: &common::Client) -> String {
    let out = client
        .call(
            "create_course",
            json!({
                "name": "Go concurrency",
                "personal_goal": "Write a worker pool",
                "concepts": ["goroutines", "channels", "select"],
                "prerequisites": { "channels": ["goroutines"], "select": ["channels"] }
            }),
        )
        .await;
    out["course_id"].as_str().unwrap().to_string()
}

#[tokio::test]
async fn full_learning_loop() {
    let client = common::Client::new();
    let id = create(&client).await;
    assert!(id.starts_with("go-concurrency-"), "{id}");

    let next = client
        .call("get_next_activity", json!({ "course_id": id }))
        .await;
    let activity = &next["activity"];
    let concept = activity["concept"].as_str().unwrap().to_string();
    let kind = activity["type"].as_str().unwrap().to_string();
    assert!(
        !activity["prompt_for_llm"].as_str().unwrap().is_empty(),
        "{next}"
    );
    assert!(next["session_id"].as_str().unwrap().ends_with("-s1"));

    // The first activity on a fresh course targets a concept with no prerequisites
    // or sets up a diagnostic; either way it must be a course concept or empty.
    assert!(
        ["goroutines", "channels", "select", ""].contains(&concept.as_str()),
        "{next}"
    );

    let target = if concept.is_empty() {
        "goroutines".to_string()
    } else {
        concept
    };
    let kind = if ["REST", "CLOSE_SESSION", "SETUP_DOMAIN", ""].contains(&kind.as_str()) {
        "PRACTICE".to_string()
    } else {
        kind
    };
    let mut last_mastery = 0.0;
    for (i, success) in [true, true, false, true].into_iter().enumerate() {
        let out = client
            .call(
                "record_interaction",
                json!({
                    "course_id": id, "concept": target, "activity_type": kind,
                    "success": success, "response_time_seconds": 20, "confidence": 0.7,
                    "misconception_type": if success { "" } else { "blocking_forever" },
                    "misconception_detail": "thinks unbuffered sends never block",
                    "mutation_id": format!("a{i}"),
                }),
            )
            .await;
        assert_eq!(out["status"], "recorded", "{out}");
        last_mastery = out["p_mastery"].as_f64().unwrap();
    }
    assert!(last_mastery > 0.0 && last_mastery <= 1.0);

    // Retrying an answer with the same mutation id does not count it twice.
    let retry = client
        .call(
            "record_interaction",
            json!({ "course_id": id, "concept": target, "activity_type": kind, "success": true, "mutation_id": "a0" }),
        )
        .await;
    assert_eq!(retry["status"], "already_recorded");

    let state = client
        .call("get_learner_state", json!({ "course_id": id }))
        .await;
    assert_eq!(state["progress"]["domain_name"], "Go concurrency");
    assert!(state["concept_states"][&target].is_object(), "{state}");

    let mastery = client
        .call(
            "check_mastery",
            json!({ "course_id": id, "concept": target }),
        )
        .await;
    assert!(mastery["mastery"]["stage"].is_string(), "{mastery}");

    let mis = client
        .call("get_misconceptions", json!({ "course_id": id }))
        .await;
    assert_eq!(
        mis["misconceptions"][0]["misconception_type"], "blocking_forever",
        "{mis}"
    );

    let listed = client.call("list_courses", json!({})).await;
    assert_eq!(listed["courses"][0]["course_id"], Value::String(id.clone()));

    // Memory for this course picks up the course's progress.
    let memory = client
        .call("get_memory_state", json!({ "domain_id": id }))
        .await;
    assert!(memory["loaded_at"].is_string());

    let closed = client
        .call("close_session", json!({ "course_id": id }))
        .await;
    assert_eq!(closed["closed"]["answers_recorded"], 4, "{closed}");
    let again = client
        .call("close_session", json!({ "course_id": id }))
        .await;
    assert!(again["closed"].is_null());
    let next = client
        .call("get_next_activity", json!({ "course_id": id }))
        .await;
    assert!(next["session_id"].as_str().unwrap().ends_with("-s2"));
}

#[tokio::test]
async fn bad_requests_are_rejected() {
    let client = common::Client::new();
    let failed = |v: &Value| v.get("error").is_some() || v["result"]["isError"] == json!(true);
    let cycle = client
        .call_raw("create_course", json!({ "name": "x", "concepts": ["a", "b"], "prerequisites": { "a": ["b"], "b": ["a"] } }))
        .await;
    assert!(failed(&cycle), "{cycle}");
    let missing = client
        .call_raw("get_next_activity", json!({ "course_id": "nope" }))
        .await;
    assert!(failed(&missing), "{missing}");
    let traversal = client
        .call_raw("get_learner_state", json!({ "course_id": "../memory" }))
        .await;
    assert!(failed(&traversal), "{traversal}");
    let id = create(&client).await;
    let unknown = client
        .call_raw("record_interaction", json!({ "course_id": id, "concept": "mutexes", "activity_type": "PRACTICE", "success": true }))
        .await;
    assert!(failed(&unknown), "{unknown}");
    let added = client.call("add_concepts", json!({ "course_id": id, "concepts": ["mutexes"], "prerequisites": { "mutexes": ["goroutines"] } })).await;
    assert_eq!(added["graph_version"], 2);
}
