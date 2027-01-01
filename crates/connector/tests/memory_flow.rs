mod common;

use serde_json::json;

#[tokio::test]
async fn lists_tools() {
    let client = common::Client::new();
    let out = client.rpc("tools/list", json!({})).await;
    let names: Vec<String> = out["result"]["tools"]
        .as_array()
        .unwrap_or_else(|| panic!("{out}"))
        .iter()
        .map(|t| t["name"].as_str().unwrap().to_string())
        .collect();
    for expected in [
        "connection_status",
        "update_learner_memory",
        "get_memory_state",
    ] {
        assert!(
            names.contains(&expected.to_string()),
            "missing {expected} in {names:?}"
        );
    }
}

#[tokio::test]
async fn memory_round_trip_and_idempotency() {
    let client = common::Client::new();
    let args = json!({ "scope": "memory_pending", "operation": "append", "content": "- prefers examples", "mutation_id": "m1" });
    client.call("update_learner_memory", args.clone()).await;
    client.call("update_learner_memory", args).await;
    client
        .call(
            "update_learner_memory",
            json!({ "scope": "session", "operation": "replace_file", "domain_id": "go",
                    "content": "---\ntimestamp: 2027-01-01T09:00:00Z\nnovelty_flag: true\n---\n## Summary\nStarted goroutines." }),
        )
        .await;
    let state = client
        .call("get_memory_state", json!({ "domain_id": "go" }))
        .await;
    assert_eq!(state["pending_memory"], "- prefers examples\n");
    assert_eq!(
        state["recent_sessions"][0]["body"],
        "## Summary\nStarted goroutines."
    );
    assert_eq!(state["recent_narrative_signal"], true);

    let status = client.call("connection_status", json!({})).await;
    assert_eq!(status["files"], json!(["memory.json"]));
}

#[tokio::test]
async fn invalid_memory_write_is_rejected() {
    let client = common::Client::new();
    let out = client
        .call_raw(
            "update_learner_memory",
            json!({ "scope": "concept", "operation": "append", "content": "x" }),
        )
        .await;
    let failed = out.get("error").is_some() || out["result"]["isError"] == json!(true);
    assert!(failed, "{out}");
}
