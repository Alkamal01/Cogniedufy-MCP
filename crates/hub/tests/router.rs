//! Router integration tests with `tower::ServiceExt::oneshot`.

use std::sync::Arc;

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use chrono::Utc;
use cogniedufy_hub::auth::{StaticAuthenticator, VerifiedIdentity, sign_request};
use cogniedufy_hub::badge::{BadgeClaim, issue_badge};
use cogniedufy_hub::verify::{MemberListTracker, sign_report};
use cogniedufy_hub::*;
use http_body_util::BodyExt;
use serde_json::{Value, json};
use tower::ServiceExt;

struct App {
    router: Router,
    hub: Arc<Hub>,
    owner: SigningKey,
    connector: SigningKey,
}

const TRAINER_TOKEN: &str = "oidc-trainer";
const ADA_TOKEN: &str = "oidc-ada";

fn ada() -> Identity {
    Identity::Storage {
        provider: "google".into(),
        account_id: "ada-1".into(),
    }
}

fn trainer() -> Identity {
    Identity::External {
        issuer: "https://accounts.google.com".into(),
        subject: "trainer-1".into(),
    }
}

fn nostr(n: u64) -> Identity {
    Identity::Nostr {
        pubkey: format!("{n:064x}"),
    }
}

async fn app() -> App {
    let owner = SigningKey::generate();
    let connector = SigningKey::generate();
    let hub = Arc::new(Hub::new(
        Arc::new(MemoryHubStore::new()),
        SigningKey::generate(),
        HubConfig::new("inst", "Institute"),
    ));
    hub.bootstrap(Some(Identity::Ed25519 {
        key: owner.key_id(),
    }))
    .await
    .unwrap();
    let auth = StaticAuthenticator::new()
        .with(
            TRAINER_TOKEN,
            VerifiedIdentity {
                identity: trainer(),
                verified_email: None,
            },
        )
        .with(
            ADA_TOKEN,
            VerifiedIdentity {
                identity: ada(),
                verified_email: Some("ada@example.org".into()),
            },
        );
    let router = hub_router(HubState::new(hub.clone(), Arc::new(auth)));
    App {
        router,
        hub,
        owner,
        connector,
    }
}

enum As<'a> {
    Nobody,
    Key(&'a SigningKey),
    For(&'a SigningKey, Identity),
    Token(&'a str),
}

impl App {
    async fn call(
        &self,
        method: &str,
        path: &str,
        who: As<'_>,
        body: Option<Value>,
    ) -> (StatusCode, Value, axum::http::HeaderMap) {
        self.raw(method, path, who, body, None).await
    }

    async fn raw(
        &self,
        method: &str,
        path: &str,
        who: As<'_>,
        body: Option<Value>,
        if_none_match: Option<&str>,
    ) -> (StatusCode, Value, axum::http::HeaderMap) {
        let bytes = body
            .map(|b| serde_json::to_vec(&b).unwrap())
            .unwrap_or_default();
        let mut req = Request::builder().method(method).uri(path);
        let now = Utc::now();
        match who {
            As::Nobody => {}
            As::Key(k) => {
                req = req.header(
                    header::AUTHORIZATION,
                    format!(
                        "Bearer {}",
                        sign_request(k, method, path, &bytes, None, None, now)
                    ),
                )
            }
            As::For(k, subject) => {
                req = req.header(
                    header::AUTHORIZATION,
                    format!(
                        "Bearer {}",
                        sign_request(k, method, path, &bytes, Some(subject), None, now)
                    ),
                )
            }
            As::Token(t) => req = req.header(header::AUTHORIZATION, format!("Bearer {t}")),
        }
        if let Some(tag) = if_none_match {
            req = req.header(header::IF_NONE_MATCH, tag);
        }
        if !bytes.is_empty() {
            req = req.header(header::CONTENT_TYPE, "application/json");
        }
        let resp = self
            .router
            .clone()
            .oneshot(req.body(Body::from(bytes)).unwrap())
            .await
            .unwrap();
        let status = resp.status();
        let headers = resp.headers().clone();
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        let value = if body.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(&body).unwrap_or(Value::Null)
        };
        (status, value, headers)
    }

    /// Owner publishes `math` v1 with `policy`, creates cohort `c1`, trusts the connector.
    async fn setup(&self, policy: &str) {
        let (s, _, _) = self
            .call(
                "POST",
                "/v1/admin/formations/math/versions",
                As::Key(&self.owner),
                Some(json!({
                    "name": "Math",
                    "enrollment_policy": policy,
                    "concepts": [{"stable_key": "a", "label": "A"}, {"stable_key": "b", "label": "B", "prerequisites": ["a"]}]
                })),
            )
            .await;
        assert_eq!(s, StatusCode::CREATED);
        let (s, _, _) = self
            .call(
                "POST",
                "/v1/admin/cohorts",
                As::Key(&self.owner),
                Some(json!({"cohort_id": "c1", "formation_id": "math", "formation_version": 1, "name": "Spring", "capacity": 3})),
            )
            .await;
        assert_eq!(s, StatusCode::CREATED);
        let (s, _, _) = self
            .call(
                "PUT",
                "/v1/admin/trusted-keys",
                As::Key(&self.owner),
                Some(json!({"add": [{"key_id": self.connector.key_id(), "label": "connector"}]})),
            )
            .await;
        assert_eq!(s, StatusCode::OK);
    }

    async fn invite(&self, identity: Identity, roles: &[&str], cohorts: &[&str]) -> String {
        let (s, v, _) = self
            .call(
                "POST",
                "/v1/admin/members",
                As::Key(&self.owner),
                Some(
                    json!({"identities": [identity], "roles": roles, "assigned_cohorts": cohorts}),
                ),
            )
            .await;
        assert_eq!(s, StatusCode::CREATED, "{v}");
        v["id"].as_str().unwrap().to_owned()
    }

    fn report(&self, learner: Identity, concepts: Value) -> Value {
        let report: ProgressReport = serde_json::from_value(json!({
            "report_id": uuid::Uuid::new_v4().to_string(),
            "institution_id": "inst",
            "learner": learner,
            "cohort_id": "c1",
            "formation_id": "math",
            "formation_version": 1,
            "generated_at": Utc::now(),
            "sessions": 4,
            "enrolled_at": Utc::now(),
            "concepts": concepts,
        }))
        .unwrap();
        serde_json::to_value(sign_report(&self.connector, report).unwrap()).unwrap()
    }
}

#[tokio::test]
async fn static_files_carry_etags() {
    let app = app().await;
    let (s, v, h) = app.call("GET", "/v1/catalogue", As::Nobody, None).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(v["kind"], "catalogue");
    let doc: SignedDocument<Catalogue> = serde_json::from_value(v).unwrap();
    doc.verify_with(&app.hub.verifying_key()).unwrap();
    let etag = h.get(header::ETAG).unwrap().to_str().unwrap().to_owned();
    let (s, _, _) = app
        .raw("GET", "/v1/catalogue", As::Nobody, None, Some(&etag))
        .await;
    assert_eq!(s, StatusCode::NOT_MODIFIED);
    let (s, _, _) = app.call("GET", "/v1/trusted-keys", As::Nobody, None).await;
    assert_eq!(s, StatusCode::OK);
    let (s, v, _) = app.call("GET", "/v1/hub-key", As::Nobody, None).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(v["key_id"], json!(app.hub.key_id()));
    // After a change the old ETag no longer matches.
    app.setup("open").await;
    let (s, _, _) = app
        .raw("GET", "/v1/catalogue", As::Nobody, None, Some(&etag))
        .await;
    assert_eq!(s, StatusCode::OK);
    let (s, v, h) = app
        .call(
            "GET",
            "/v1/catalogue/formations/math/versions/1",
            As::Nobody,
            None,
        )
        .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(v["payload"]["version"], 1);
    assert!(
        h.get(header::CACHE_CONTROL)
            .unwrap()
            .to_str()
            .unwrap()
            .contains("immutable")
    );
    let (s, _, _) = app
        .call(
            "GET",
            "/v1/catalogue/formations/math/versions/9",
            As::Nobody,
            None,
        )
        .await;
    assert_eq!(s, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn member_list_requires_authentication_and_is_monotonic() {
    let app = app().await;
    let (s, _, h) = app.call("GET", "/v1/member-list", As::Nobody, None).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    assert!(h.get(header::WWW_AUTHENTICATE).is_some());
    let (s, _, _) = app
        .call(
            "GET",
            "/v1/member-list",
            As::Key(&SigningKey::generate()),
            None,
        )
        .await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    let (s, v1, _) = app
        .call("GET", "/v1/member-list", As::Key(&app.owner), None)
        .await;
    assert_eq!(s, StatusCode::OK);
    app.invite(nostr(1), &["learner"], &[]).await;
    let (_, v2, _) = app
        .call("GET", "/v1/member-list", As::Key(&app.owner), None)
        .await;
    let d1: SignedDocument<MemberList> = serde_json::from_value(v1).unwrap();
    let d2: SignedDocument<MemberList> = serde_json::from_value(v2).unwrap();
    let mut tracker = MemberListTracker::default();
    tracker
        .accept(&d2, &app.hub.verifying_key(), Utc::now())
        .unwrap();
    assert!(
        tracker
            .accept(&d1, &app.hub.verifying_key(), Utc::now())
            .is_err()
    );
    assert_eq!(d2.payload.version, d1.payload.version + 1);
}

#[tokio::test]
async fn signed_requests_cannot_be_replayed() {
    let app = app().await;
    let path = "/v1/me";
    let token = sign_request(&app.owner, "GET", path, b"", None, None, Utc::now());
    let req = || {
        Request::builder()
            .uri(path)
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .body(Body::empty())
            .unwrap()
    };
    assert_eq!(
        app.router.clone().oneshot(req()).await.unwrap().status(),
        StatusCode::OK
    );
    assert_eq!(
        app.router.clone().oneshot(req()).await.unwrap().status(),
        StatusCode::UNAUTHORIZED
    );
    // A token for another path is refused.
    let token = sign_request(&app.owner, "GET", "/v1/other", b"", None, None, Utc::now());
    let req = Request::builder()
        .uri(path)
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .body(Body::empty())
        .unwrap();
    assert_eq!(
        app.router.clone().oneshot(req).await.unwrap().status(),
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn role_permissions_are_enforced_over_http() {
    let app = app().await;
    app.setup("open").await;
    let learner_key = SigningKey::generate();
    app.invite(
        Identity::Ed25519 {
            key: learner_key.key_id(),
        },
        &["learner"],
        &[],
    )
    .await;
    app.invite(trainer(), &["trainer"], &["c1"]).await;
    for (method, path, body) in [
        ("GET", "/v1/admin/members", None),
        (
            "POST",
            "/v1/admin/members",
            Some(json!({"identities": [nostr(5)], "roles": ["learner"]})),
        ),
        ("PUT", "/v1/admin/trusted-keys", Some(json!({}))),
        ("GET", "/v1/admin/audit", None),
        (
            "POST",
            "/v1/admin/cohorts",
            Some(
                json!({"formation_id": "math", "formation_version": 1, "name": "x", "capacity": 1}),
            ),
        ),
        ("GET", "/v1/staff/cohorts", None),
    ] {
        let (s, _, _) = app
            .call(method, path, As::Key(&learner_key), body.clone())
            .await;
        assert_eq!(s, StatusCode::FORBIDDEN, "learner {method} {path}");
    }
    // Trainer: staff reads yes, admin no.
    let (s, v, _) = app
        .call("GET", "/v1/staff/cohorts", As::Token(TRAINER_TOKEN), None)
        .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(v.as_array().unwrap().len(), 1);
    let (s, _, _) = app
        .call("GET", "/v1/admin/members", As::Token(TRAINER_TOKEN), None)
        .await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    // Authenticated but not a member.
    let (s, _, _) = app.call("GET", "/v1/me", As::Token(ADA_TOKEN), None).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let (s, _, _) = app.call("GET", "/v1/me", As::Token("unknown"), None).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn enrollment_reports_progress_and_erasure_flow() {
    let app = app().await;
    app.setup("open").await;
    // Ada is entered by email and binds at first sign-in.
    let (s, v, _) = app
        .call("POST", "/v1/admin/members", As::Key(&app.owner), Some(json!({"identities": [{"type": "email", "email": "ada@example.org"}], "roles": ["learner"], "display_name": "Ada"})))
        .await;
    assert_eq!(s, StatusCode::CREATED);
    let ada_id = v["id"].as_str().unwrap().to_owned();
    let (s, v, _) = app.call("GET", "/v1/me", As::Token(ADA_TOKEN), None).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(v["member"]["id"], json!(ada_id));
    app.invite(trainer(), &["trainer"], &["c1"]).await;

    // The connector enrolls Ada on her behalf, with consent to share.
    let (s, v, _) = app
        .call(
            "POST",
            "/v1/learner/enroll",
            As::For(&app.connector, ada()),
            Some(json!({"cohort_id": "c1", "share_progress": true})),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["seat"]["occupied"], 1);
    let version: SignedDocument<FormationVersion> =
        serde_json::from_value(v["formation_version"].clone()).unwrap();
    version.verify_with(&app.hub.verifying_key()).unwrap();

    // An untrusted connector cannot act for learners.
    let rogue = SigningKey::generate();
    let (s, _, _) = app
        .call(
            "POST",
            "/v1/learner/enroll",
            As::For(&rogue, ada()),
            Some(json!({"cohort_id": "c1"})),
        )
        .await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);

    // Reports: signed by the trusted connector, no bearer needed.
    let report = app.report(ada(), json!([{"concept_id": "a", "mastery": 0.92, "observations": 7}, {"concept_id": "b", "mastery": 0.2, "observations": 0}]));
    let (s, _, _) = app
        .call("POST", "/v1/reports", As::Nobody, Some(report.clone()))
        .await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    let (s, v, _) = app
        .call("POST", "/v1/reports", As::Nobody, Some(report))
        .await;
    assert_eq!(s, StatusCode::CONFLICT);
    assert_eq!(v["error"], "stale_report");
    let mut forged = app.report(ada(), json!([]));
    forged["payload"]["sessions"] = json!(99);
    let (s, _, _) = app
        .call("POST", "/v1/reports", As::Nobody, Some(forged))
        .await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY);

    // Staff reads.
    let path = format!("/v1/staff/cohorts/c1/learners/{ada_id}/progress");
    let (s, v, _) = app.call("GET", &path, As::Token(TRAINER_TOKEN), None).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(v["mastered_concepts"], 1);
    assert_eq!(v["display_name"], "Ada");
    let (s, v, _) = app
        .call(
            "GET",
            "/v1/staff/cohorts/c1/statistics",
            As::Token(TRAINER_TOKEN),
            None,
        )
        .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(v["status"], "insufficient_data");
    assert_eq!(v["mean_mastery"]["value"], Value::Null);
    let (s, v, _) = app
        .call(
            "GET",
            "/v1/staff/cohorts/c1/insights",
            As::Token(TRAINER_TOKEN),
            None,
        )
        .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(v["learners"].as_array().unwrap().len(), 1);

    // Withdraw consent: the report disappears for staff.
    let (s, _, _) = app
        .call(
            "PUT",
            "/v1/learner/cohorts/c1/consent",
            As::Token(ADA_TOKEN),
            Some(json!({"share": false})),
        )
        .await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    let (s, _, _) = app.call("GET", &path, As::Token(TRAINER_TOKEN), None).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let (s, v, _) = app
        .call(
            "POST",
            "/v1/reports",
            As::Nobody,
            Some(app.report(ada(), json!([]))),
        )
        .await;
    assert_eq!(
        (s, v["error"].as_str()),
        (StatusCode::CONFLICT, Some("consent_required"))
    );

    // Erasure by the owner keeps the audit trail.
    let (s, _, _) = app
        .call(
            "DELETE",
            &format!("/v1/admin/members/{ada_id}"),
            As::Key(&app.owner),
            None,
        )
        .await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    let (s, v, _) = app
        .call(
            "GET",
            "/v1/admin/audit?limit=1000",
            As::Key(&app.owner),
            None,
        )
        .await;
    assert_eq!(s, StatusCode::OK);
    let actions: Vec<&str> = v
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["action"].as_str().unwrap())
        .collect();
    assert!(
        actions.contains(&"cohort.join")
            && actions.contains(&"consent.withdraw")
            && actions.contains(&"member.erase")
    );
    let (s, _, _) = app.call("GET", "/v1/me", As::Token(ADA_TOKEN), None).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn seats_are_capped_over_http() {
    let app = app().await;
    app.setup("open").await;
    let mut codes = Vec::new();
    for i in 0..5 {
        let id = nostr(50 + i);
        app.invite(id.clone(), &["learner"], &[]).await;
        let (s, _, _) = app
            .call(
                "POST",
                "/v1/learner/enroll",
                As::For(&app.connector, id),
                Some(json!({"cohort_id": "c1"})),
            )
            .await;
        codes.push(s);
    }
    assert_eq!(codes.iter().filter(|s| **s == StatusCode::OK).count(), 3);
    assert_eq!(
        codes.iter().filter(|s| **s == StatusCode::CONFLICT).count(),
        2
    );
    let (s, v, _) = app
        .call(
            "GET",
            "/v1/admin/cohorts/c1/seats",
            As::Key(&app.owner),
            None,
        )
        .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(v, json!({"cohort_id": "c1", "capacity": 3, "occupied": 3}));
}

#[tokio::test]
async fn invitation_and_approval_over_http() {
    let app = app().await;
    app.setup("invitation").await;
    let learner_key = SigningKey::generate();
    let learner_id = app
        .invite(
            Identity::Ed25519 {
                key: learner_key.key_id(),
            },
            &["learner"],
            &[],
        )
        .await;
    let (s, v, _) = app
        .call(
            "POST",
            "/v1/learner/enroll",
            As::Key(&learner_key),
            Some(json!({"cohort_id": "c1"})),
        )
        .await;
    assert_eq!(
        (s, v["error"].as_str()),
        (StatusCode::CONFLICT, Some("invite_required"))
    );
    let (s, invite, _) = app
        .call(
            "POST",
            "/v1/admin/cohorts/c1/invites",
            As::Key(&app.owner),
            Some(json!({"member_id": learner_id, "ttl_hours": 24})),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED);
    let (s, _, _) = app
        .call(
            "POST",
            "/v1/learner/enroll",
            As::Key(&learner_key),
            Some(json!({"cohort_id": "c1", "invite": invite})),
        )
        .await;
    assert_eq!(s, StatusCode::OK);

    // Approval formation version 2.
    let (s, _, _) = app
        .call(
            "POST",
            "/v1/admin/formations/math/versions",
            As::Key(&app.owner),
            Some(json!({"name": "Math", "enrollment_policy": "approval", "concepts": [{"stable_key": "a", "label": "A"}]})),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED);
    let (s, _, _) = app
        .call("POST", "/v1/admin/cohorts", As::Key(&app.owner), Some(json!({"cohort_id": "c2", "formation_id": "math", "formation_version": 2, "name": "Approval", "capacity": 3})))
        .await;
    assert_eq!(s, StatusCode::CREATED);
    let (s, item, _) = app
        .call(
            "POST",
            "/v1/learner/cohorts/c2/admission-requests",
            As::Key(&learner_key),
            Some(json!({"note": "hi"})),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED);
    let (s, inbox, _) = app
        .call("GET", "/v1/admin/inbox", As::Key(&app.owner), None)
        .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(inbox.as_array().unwrap().len(), 1);
    let id = item["id"].as_str().unwrap();
    let (s, out, _) = app
        .call(
            "POST",
            &format!("/v1/admin/inbox/{id}/decision"),
            As::Key(&app.owner),
            Some(json!({"approve": true})),
        )
        .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(out["admission"]["kind"], "admission");
    let (s, _, _) = app
        .call(
            "GET",
            "/v1/learner/cohorts/c2/admission",
            As::Key(&learner_key),
            None,
        )
        .await;
    assert_eq!(s, StatusCode::OK);
    let (s, _, _) = app
        .call(
            "POST",
            "/v1/learner/enroll",
            As::Key(&learner_key),
            Some(json!({"cohort_id": "c2"})),
        )
        .await;
    assert_eq!(s, StatusCode::OK);
}

#[tokio::test]
async fn contribution_review_publishes_a_new_version() {
    let app = app().await;
    app.setup("open").await;
    let author = SigningKey::generate();
    app.invite(
        Identity::Ed25519 {
            key: author.key_id(),
        },
        &["author"],
        &[],
    )
    .await;
    let (s, item, _) = app
        .call(
            "POST",
            "/v1/contributions",
            As::Key(&author),
            Some(json!({"formation_id": "math", "base_version": 1, "proposal": {"name": "Math 2", "enrollment_policy": "open", "concepts": [{"stable_key": "a", "label": "A"}]}})),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED);
    let id = item["id"].as_str().unwrap();
    let (s, _, _) = app
        .call(
            "POST",
            &format!("/v1/admin/inbox/{id}/decision"),
            As::Key(&author),
            Some(json!({"approve": true})),
        )
        .await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let (s, out, _) = app
        .call(
            "POST",
            &format!("/v1/admin/inbox/{id}/decision"),
            As::Key(&app.owner),
            Some(json!({"approve": true})),
        )
        .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(out["published"]["payload"]["version"], 2);
    let (_, cat, _) = app.call("GET", "/v1/catalogue", As::Nobody, None).await;
    assert_eq!(cat["payload"]["formations"][0]["current_version"], 2);
}

#[tokio::test]
async fn badges_verify_only_from_trusted_connectors() {
    let app = app().await;
    app.setup("open").await;
    let claim = BadgeClaim {
        institution_id: "inst".into(),
        institution_name: "Institute".into(),
        member_id: "m_1".into(),
        kind: BadgeKind::FormationCompleted,
        retention_days: 0,
        concept_id: None,
        label: "Math".into(),
        formation_id: "math".into(),
        formation_version: 1,
        achieved_at: Utc::now() - chrono::Duration::minutes(1),
        evidence: vec![],
    };
    let good = issue_badge(&app.connector, &claim, Utc::now()).unwrap();
    let (s, v, _) = app
        .call(
            "POST",
            "/v1/badges/verify",
            As::Nobody,
            Some(good.0.clone()),
        )
        .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(v["valid"], true);
    let bad = issue_badge(&SigningKey::generate(), &claim, Utc::now()).unwrap();
    let (s, _, _) = app
        .call("POST", "/v1/badges/verify", As::Nobody, Some(bad.0))
        .await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY);
}
