mod common;

use std::sync::Arc;

use chrono::Utc;
use cogniedufy_connector::institution::InstitutionSettings;
use cogniedufy_hub::{
    Hub, HubConfig, HubState, Identity, MemoryHubStore, SigningKey, StaticAuthenticator,
    auth::sign_request, hub_router,
};
use serde_json::{Value, json};

fn failed(v: &Value) -> bool {
    v.get("error").is_some() || v["result"]["isError"] == json!(true)
}

fn ada() -> Identity {
    Identity::Storage {
        provider: "google".into(),
        account_id: "ada-1".into(),
    }
}

struct TestHub {
    url: String,
    hub: Arc<Hub>,
    owner: SigningKey,
    http: reqwest::Client,
}

impl TestHub {
    async fn start(connector_key: &SigningKey) -> Self {
        let owner = SigningKey::generate();
        let hub = Arc::new(Hub::new(
            Arc::new(MemoryHubStore::new()),
            SigningKey::generate(),
            HubConfig::new("inst", "Test Institute"),
        ));
        hub.bootstrap(Some(Identity::Ed25519 {
            key: owner.key_id(),
        }))
        .await
        .unwrap();
        let router = hub_router(HubState::new(
            hub.clone(),
            Arc::new(StaticAuthenticator::new()),
        ));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
        let t = Self {
            url: format!("http://{addr}"),
            hub,
            owner,
            http: reqwest::Client::new(),
        };
        t.admin("POST", "/v1/admin/formations/math/versions", json!({
            "name": "Fractions",
            "description": "Fractions for year 7",
            "enrollment_policy": "open",
            "concepts": [{"stable_key": "adding", "label": "Adding"}, {"stable_key": "ratios", "label": "Ratios", "prerequisites": ["adding"]}]
        })).await;
        t.admin("POST", "/v1/admin/cohorts", json!({"cohort_id": "c1", "formation_id": "math", "formation_version": 1, "name": "Spring", "capacity": 5})).await;
        t.admin(
            "PUT",
            "/v1/admin/trusted-keys",
            json!({"add": [{"key_id": connector_key.key_id(), "label": "connector"}]}),
        )
        .await;
        t.admin("POST", "/v1/admin/members", json!({"identities": [{"type": "email", "email": "ada@example.org"}], "roles": ["learner"], "display_name": "Ada"})).await;
        t
    }

    async fn admin(&self, method: &str, path: &str, body: Value) -> Value {
        let bytes = serde_json::to_vec(&body).unwrap();
        let token = sign_request(&self.owner, method, path, &bytes, None, None, Utc::now());
        let resp = self
            .http
            .request(method.parse().unwrap(), format!("{}{path}", self.url))
            .bearer_auth(token)
            .header("content-type", "application/json")
            .body(bytes)
            .send()
            .await
            .unwrap();
        let status = resp.status();
        let v: Value = resp.json().await.unwrap_or(Value::Null);
        assert!(status.is_success(), "{method} {path}: {status} {v}");
        v
    }
}

async fn master_concept(client: &common::Client, course: &str, concept: &str) {
    for i in 0..30 {
        let out = client
            .call("record_interaction", json!({ "course_id": course, "concept": concept, "activity_type": "PRACTICE", "success": true, "mutation_id": format!("{concept}-{i}") }))
            .await;
        if out["p_mastery"].as_f64().unwrap() >= 0.85 {
            break;
        }
    }
    let rubric = json!({ "criteria": [{ "id": "correct", "description": "Correct result", "max_score": 2 }], "passing_score": 2 });
    let prepared = client
        .call("prepare_assessment_attempt", json!({ "course_id": course, "concept": concept, "activity_type": "MASTERY_CHALLENGE",
            "observable": "Solves a new problem", "task_text": format!("Challenge on {concept}"), "rubric": rubric }))
        .await;
    let attempt = prepared["attempt_id"].as_str().unwrap();
    client
        .call(
            "submit_assessment_attempt",
            json!({ "course_id": course, "attempt_id": attempt, "learner_response": "answer 7/8" }),
        )
        .await;
    let out = client
        .call("record_interaction", json!({ "course_id": course, "concept": concept, "activity_type": "MASTERY_CHALLENGE", "success": true,
            "assessment_attempt_id": attempt, "rubric_score": { "criteria_scores": [{ "id": "correct", "score": 2, "evidence": "answer 7/8" }] } }))
        .await;
    assert_eq!(out["assessment"]["passed"], true, "{out}");
}

#[tokio::test]
async fn join_share_consent_badge_leave() {
    let key = SigningKey::generate();
    let hub = TestHub::start(&key).await;
    let settings = InstitutionSettings {
        key: Some(Arc::new(key.clone())),
        allow_private: true,
    };
    let client = common::Client::for_institution(ada(), Some("ada@example.org".into()), settings);

    let joined = client
        .call(
            "join_institution",
            json!({ "hub_url": hub.url, "cohort_id": "c1", "share_progress": true }),
        )
        .await;
    assert_eq!(joined["status"], "joined", "{joined}");
    let course = joined["enrollment"]["course_id"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(joined["enrollment"]["institution_name"], "Test Institute");
    assert_eq!(joined["enrollment"]["sharing"], true);
    let state = client
        .call("get_learner_state", json!({ "course_id": course }))
        .await;
    assert_eq!(state["progress"]["domain_name"], "Fractions");

    let again = client
        .call(
            "join_institution",
            json!({ "hub_url": hub.url, "cohort_id": "c1" }),
        )
        .await;
    assert_eq!(again["status"], "already_joined");

    // Not demonstrated yet: no badge.
    let early = client
        .call_raw(
            "claim_badge",
            json!({ "cohort_id": "c1", "kind": "mastery", "concept": "adding" }),
        )
        .await;
    assert!(failed(&early), "{early}");

    master_concept(&client, &course, "adding").await;
    let badge = client
        .call(
            "claim_badge",
            json!({ "cohort_id": "c1", "kind": "mastery", "concept": "adding" }),
        )
        .await;
    assert_eq!(badge["status"], "issued", "{badge}");
    assert!(
        badge["credential"]["proof"].is_object() || badge["credential"]["proof"].is_array(),
        "{badge}"
    );
    let twice = client
        .call(
            "claim_badge",
            json!({ "cohort_id": "c1", "kind": "mastery", "concept": "adding" }),
        )
        .await;
    assert_eq!(twice["status"], "already_held");
    let not_done = client
        .call_raw(
            "claim_badge",
            json!({ "cohort_id": "c1", "kind": "formation_completed" }),
        )
        .await;
    assert!(failed(&not_done));

    // The badge verifies against the institution's trusted keys.
    let verified = hub
        .hub
        .verify_badge(&cogniedufy_hub::BadgeCredential(
            badge["credential"].clone(),
        ))
        .await;
    assert!(verified.is_ok(), "{verified:?}");

    let shared = client
        .call("share_progress", json!({ "cohort_id": "c1" }))
        .await;
    assert_eq!(shared["status"], "shared", "{shared}");
    let list = client.call("list_institutions", json!({})).await;
    assert!(
        list["enrollments"][0]["last_report_at"].is_string(),
        "{list}"
    );
    assert_eq!(list["badges"].as_array().unwrap().len(), 1);

    let off = client
        .call(
            "set_progress_sharing",
            json!({ "cohort_id": "c1", "share": false }),
        )
        .await;
    assert_eq!(off["sharing"], false);
    let refused = client
        .call_raw("share_progress", json!({ "cohort_id": "c1" }))
        .await;
    assert!(failed(&refused), "{refused}");

    let left = client
        .call("leave_cohort", json!({ "cohort_id": "c1" }))
        .await;
    assert_eq!(left["status"], "left");
    let list = client.call("list_institutions", json!({})).await;
    assert!(list["enrollments"].as_array().unwrap().is_empty());
    // The course stays with the learner.
    client
        .call("get_learner_state", json!({ "course_id": course }))
        .await;
}

#[tokio::test]
async fn refusals_without_key_identity_or_invitation() {
    let key = SigningKey::generate();
    let hub = TestHub::start(&key).await;

    // No connector key.
    let off = common::Client::for_institution(
        ada(),
        None,
        InstitutionSettings {
            key: None,
            allow_private: true,
        },
    );
    let out = off
        .call_raw(
            "join_institution",
            json!({ "hub_url": hub.url, "cohort_id": "c1" }),
        )
        .await;
    assert!(failed(&out), "{out}");

    // No identity (desktop stdio).
    let local = common::Client::new();
    let out = local
        .call_raw(
            "join_institution",
            json!({ "hub_url": hub.url, "cohort_id": "c1" }),
        )
        .await;
    assert!(failed(&out), "{out}");

    // Private hub addresses are refused on a hosted connector.
    let hosted = common::Client::for_institution(
        ada(),
        Some("ada@example.org".into()),
        InstitutionSettings {
            key: Some(Arc::new(key.clone())),
            allow_private: false,
        },
    );
    let out = hosted
        .call_raw(
            "join_institution",
            json!({ "hub_url": hub.url, "cohort_id": "c1" }),
        )
        .await;
    assert!(failed(&out), "{out}");

    // A learner the institution did not list cannot join.
    let stranger = Identity::Storage {
        provider: "google".into(),
        account_id: "bob-9".into(),
    };
    let settings = InstitutionSettings {
        key: Some(Arc::new(key.clone())),
        allow_private: true,
    };
    let bob =
        common::Client::for_institution(stranger, Some("bob@example.org".into()), settings.clone());
    let out = bob
        .call_raw(
            "join_institution",
            json!({ "hub_url": hub.url, "cohort_id": "c1" }),
        )
        .await;
    assert!(failed(&out), "{out}");

    // An untrusted connector key cannot act for Ada.
    let rogue = InstitutionSettings {
        key: Some(Arc::new(SigningKey::generate())),
        allow_private: true,
    };
    let client = common::Client::for_institution(ada(), Some("ada@example.org".into()), rogue);
    let out = client
        .call_raw(
            "join_institution",
            json!({ "hub_url": hub.url, "cohort_id": "c1" }),
        )
        .await;
    assert!(failed(&out), "{out}");
}
