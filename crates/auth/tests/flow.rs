//! End-to-end tests of the OAuth proxy against an in-process mock of the
//! Google, Dropbox and Microsoft OAuth endpoints. No real network.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, Request, StatusCode, header};
use axum::response::{IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use chrono::{TimeDelta, Utc};
use cogniedufy_auth::{
    AuthConfig, AuthError, AuthService, Grant, KeyId, ProviderConfig, ProviderEndpoints,
    ProviderError, ProviderKind, SealingKeys, require_grant,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tower::ServiceExt;
use url::Url;

const BASE: &str = "https://connector.example";
const CLIENT_REDIRECT: &str = "https://client.example/cb";
const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

// ---------------------------------------------------------------------------
// Mock providers

#[derive(Default)]
struct MockState {
    /// code -> (code_challenge, redirect_uri)
    codes: HashMap<String, (String, String)>,
    revoked: HashSet<String>,
    refresh_calls: usize,
    token_seq: usize,
    /// Drop the id_token so the client falls back to userinfo.
    google_without_id_token: bool,
}

type Mock = Arc<Mutex<MockState>>;

fn client_id_for(kind: &str) -> String {
    format!("{kind}-client")
}

fn fake_jwt(claims: Value) -> String {
    format!(
        "eyJhbGciOiJSUzI1NiJ9.{}.c2ln",
        URL_SAFE_NO_PAD.encode(claims.to_string())
    )
}

async fn mock_authorize(
    State(mock): State<Mock>,
    Path(kind): Path<String>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    assert_eq!(q["client_id"], client_id_for(&kind));
    assert_eq!(q["response_type"], "code");
    assert_eq!(q["code_challenge_method"], "S256");
    assert_eq!(q["redirect_uri"], format!("{BASE}/callback/{kind}"));
    if q.get("login_hint").map(String::as_str) == Some("deny") {
        return StatusCode::BAD_REQUEST.into_response();
    }
    let mut m = mock.lock().unwrap();
    m.token_seq += 1;
    let code = format!("{kind}-code-{}", m.token_seq);
    m.codes.insert(
        code.clone(),
        (q["code_challenge"].clone(), q["redirect_uri"].clone()),
    );
    let mut url = Url::parse(&q["redirect_uri"]).unwrap();
    url.query_pairs_mut()
        .append_pair("code", &code)
        .append_pair("state", &q["state"]);
    Redirect::to(url.as_str()).into_response()
}

async fn mock_token(
    State(mock): State<Mock>,
    Path(kind): Path<String>,
    axum::Form(f): axum::Form<HashMap<String, String>>,
) -> Response {
    assert_eq!(f["client_id"], client_id_for(&kind));
    assert_eq!(f["client_secret"], format!("{kind}-secret"));
    let mut m = mock.lock().unwrap();
    m.token_seq += 1;
    let seq = m.token_seq;
    let access = format!("{kind}-access-{seq}");
    match f["grant_type"].as_str() {
        "authorization_code" => {
            let Some((challenge, redirect)) = m.codes.remove(&f["code"]) else {
                return (
                    StatusCode::BAD_REQUEST,
                    axum::Json(json!({"error": "invalid_grant"})),
                )
                    .into_response();
            };
            assert_eq!(redirect, f["redirect_uri"]);
            let computed = URL_SAFE_NO_PAD.encode(Sha256::digest(f["code_verifier"].as_bytes()));
            if computed != challenge {
                return (
                    StatusCode::BAD_REQUEST,
                    axum::Json(json!({"error": "invalid_grant"})),
                )
                    .into_response();
            }
            let mut body = json!({
                "access_token": access,
                "token_type": "Bearer",
                "expires_in": 3600,
                "refresh_token": format!("{kind}-refresh-1"),
            });
            match kind.as_str() {
                "google" if !m.google_without_id_token => {
                    body["id_token"] = json!(fake_jwt(
                        json!({"sub": "google-sub-1", "aud": "google-client"})
                    ));
                }
                "microsoft" => {
                    body["id_token"] = json!(fake_jwt(
                        json!({"sub": "ms-pairwise", "oid": "ms-oid-1", "aud": "microsoft-client"})
                    ));
                }
                "dropbox" => {
                    body["account_id"] = json!("dbid:dropbox-1");
                    body["expires_in"] = json!(14400);
                }
                _ => {}
            }
            axum::Json(body).into_response()
        }
        "refresh_token" => {
            m.refresh_calls += 1;
            let rt = f["refresh_token"].clone();
            if m.revoked.contains(&rt) {
                return (
                    StatusCode::BAD_REQUEST,
                    axum::Json(json!({"error": "invalid_grant", "error_description": "revoked"})),
                )
                    .into_response();
            }
            let mut body = json!({"access_token": access, "expires_in": "3599"});
            if kind == "microsoft" {
                assert!(f["scope"].contains("Files.ReadWrite.AppFolder"));
                body["refresh_token"] = json!(format!("microsoft-refresh-{seq}"));
            }
            axum::Json(body).into_response()
        }
        other => panic!("unexpected grant {other}"),
    }
}

async fn mock_userinfo(Path(kind): Path<String>, headers: HeaderMap) -> Response {
    let auth = headers[header::AUTHORIZATION].to_str().unwrap();
    assert!(auth.starts_with(&format!("Bearer {kind}-access-")));
    axum::Json(json!({"sub": format!("{kind}-userinfo-sub")})).into_response()
}

async fn start_mock() -> (String, Mock) {
    let mock: Mock = Arc::default();
    let app = Router::new()
        .route("/{kind}/authorize", get(mock_authorize))
        .route("/{kind}/token", post(mock_token))
        .route("/{kind}/userinfo", get(mock_userinfo))
        .with_state(mock.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    (format!("http://{addr}"), mock)
}

// ---------------------------------------------------------------------------
// Harness

struct Harness {
    service: AuthService,
    app: Router,
    mock: Mock,
    mock_url: String,
    http: reqwest::Client,
}

fn keys() -> SealingKeys {
    SealingKeys::new((KeyId::new("k1").unwrap(), [7u8; 32]), None).unwrap()
}

fn config(mock_url: &str, keys: SealingKeys) -> AuthConfig {
    let providers = ProviderKind::ALL
        .into_iter()
        .map(|kind| ProviderConfig {
            kind,
            client_id: client_id_for(kind.as_str()),
            client_secret: format!("{}-secret", kind.as_str()),
            endpoints: ProviderEndpoints::under_base(kind, mock_url),
        })
        .collect();
    AuthConfig::new(BASE, keys, providers).unwrap()
}

impl Harness {
    async fn new() -> Self {
        Self::with(|_| {}).await
    }

    async fn with(tweak: impl FnOnce(&mut AuthConfig)) -> Self {
        let (mock_url, mock) = start_mock().await;
        let mut cfg = config(&mock_url, keys());
        tweak(&mut cfg);
        Self::from_config(cfg, mock_url, mock)
    }

    fn from_config(cfg: AuthConfig, mock_url: String, mock: Mock) -> Self {
        let service = AuthService::new(cfg);
        let protected = Router::new()
            .route(
                "/mcp",
                post(|grant: Grant| async move {
                    axum::Json(json!({
                        "provider": grant.provider.as_str(),
                        "account": grant.account_id,
                        "scope": grant.scope,
                    }))
                }),
            )
            .route_layer(axum::middleware::from_fn_with_state(
                service.clone(),
                require_grant,
            ));
        let app = service.router().merge(protected);
        Harness {
            service,
            app,
            mock,
            mock_url,
            http: reqwest::Client::builder()
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .unwrap(),
        }
    }

    async fn call(&self, request: Request<Body>) -> Response {
        self.app.clone().oneshot(request).await.unwrap()
    }

    async fn get(&self, uri: &str, cookie: Option<&str>) -> Response {
        let mut req = Request::get(uri);
        if let Some(c) = cookie {
            req = req.header(header::COOKIE, c);
        }
        self.call(req.body(Body::empty()).unwrap()).await
    }

    async fn post_json(&self, uri: &str, body: Value) -> Response {
        self.call(
            Request::post(uri)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
    }

    async fn post_form(&self, uri: &str, form: &[(&str, &str)], basic: Option<&str>) -> Response {
        let body = url::form_urlencoded::Serializer::new(String::new())
            .extend_pairs(form)
            .finish();
        let mut req =
            Request::post(uri).header(header::CONTENT_TYPE, "application/x-www-form-urlencoded");
        if let Some(b) = basic {
            req = req.header(header::AUTHORIZATION, format!("Basic {b}"));
        }
        self.call(req.body(Body::from(body)).unwrap()).await
    }

    async fn register(&self, auth_method: &str) -> Value {
        let resp = self
            .post_json(
                "/register",
                json!({
                    "redirect_uris": [CLIENT_REDIRECT],
                    "client_name": "Test client",
                    "token_endpoint_auth_method": auth_method,
                }),
            )
            .await;
        assert_eq!(resp.status(), StatusCode::CREATED);
        body_json(resp).await
    }

    fn authorize_uri(&self, client_id: &str, extra: &[(&str, &str)]) -> String {
        let mut pairs = vec![
            ("response_type", "code"),
            ("client_id", client_id),
            ("redirect_uri", CLIENT_REDIRECT),
            ("code_challenge", CHALLENGE),
            ("code_challenge_method", "S256"),
            ("state", "client-state-1"),
            ("resource", "https://connector.example/mcp"),
        ];
        for (k, v) in extra {
            pairs.retain(|(pk, _)| pk != k);
            if !v.is_empty() {
                pairs.push((k, v));
            }
        }
        let q = url::form_urlencoded::Serializer::new(String::new())
            .extend_pairs(&pairs)
            .finish();
        format!("/authorize?{q}")
    }

    /// Loads the sign-in page; returns (provider link, cookie pair).
    async fn sign_in_page(&self, client_id: &str, kind: ProviderKind) -> (String, String) {
        let resp = self.get(&self.authorize_uri(client_id, &[]), None).await;
        assert_eq!(resp.status(), StatusCode::OK);
        let csp = resp.headers()[header::CONTENT_SECURITY_POLICY]
            .to_str()
            .unwrap()
            .to_string();
        assert!(csp.contains("default-src 'none'"));
        let cookie = resp.headers()[header::SET_COOKIE]
            .to_str()
            .unwrap()
            .to_string();
        assert!(cookie.contains("HttpOnly") && cookie.contains("Secure"));
        let cookie_pair = cookie.split(';').next().unwrap().to_string();
        let html = body_text(resp).await;
        assert!(html.contains("Test client"));
        assert!(html.contains("client.example"));
        let link = provider_link(
            &html,
            &format!("{}/{}/authorize", self.mock_url, kind.as_str()),
        );
        (link, cookie_pair)
    }

    /// Follows the provider consent (mock) and returns the callback path.
    async fn provider_consent(&self, link: &str) -> String {
        let resp = self.http.get(link).send().await.unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::SEE_OTHER);
        let location = resp.headers()["location"].to_str().unwrap();
        let url = Url::parse(location).unwrap();
        assert_eq!(url.origin().ascii_serialization(), BASE);
        format!("{}?{}", url.path(), url.query().unwrap())
    }

    /// Register, sign in with `kind`, and return (client_id, code).
    async fn authorize(&self, kind: ProviderKind) -> (String, String) {
        let reg = self.register("none").await;
        let client_id = reg["client_id"].as_str().unwrap().to_string();
        let (link, cookie) = self.sign_in_page(&client_id, kind).await;
        let callback = self.provider_consent(&link).await;
        let resp = self.get(&callback, Some(&cookie)).await;
        assert_eq!(
            resp.status(),
            StatusCode::FOUND,
            "{}",
            body_text(resp).await
        );
        let back = location(&resp);
        assert!(back.as_str().starts_with(CLIENT_REDIRECT));
        let q = query_map(&back);
        assert_eq!(q["state"], "client-state-1");
        assert_eq!(q["iss"], BASE);
        (client_id, q["code"].clone())
    }

    async fn exchange(&self, client_id: &str, code: &str, verifier: &str) -> Response {
        self.post_form(
            "/token",
            &[
                ("grant_type", "authorization_code"),
                ("code", code),
                ("code_verifier", verifier),
                ("client_id", client_id),
                ("redirect_uri", CLIENT_REDIRECT),
            ],
            None,
        )
        .await
    }

    /// Full flow up to MCP tokens.
    async fn connect(&self, kind: ProviderKind) -> (String, Value) {
        let (client_id, code) = self.authorize(kind).await;
        let resp = self.exchange(&client_id, &code, VERIFIER).await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(resp.headers()[header::CACHE_CONTROL], "no-store");
        let tokens = body_json(resp).await;
        assert_eq!(tokens["token_type"], "Bearer");
        assert_eq!(
            tokens["expires_in"],
            self.service.config().ttls.access.as_secs()
        );
        assert_eq!(tokens["scope"], "learner");
        (client_id, tokens)
    }

    async fn refresh(&self, client_id: &str, refresh_token: &str) -> Response {
        self.post_form(
            "/token",
            &[
                ("grant_type", "refresh_token"),
                ("refresh_token", refresh_token),
                ("client_id", client_id),
            ],
            None,
        )
        .await
    }

    async fn call_mcp(&self, bearer: Option<&str>) -> Response {
        let mut req = Request::post("/mcp");
        if let Some(b) = bearer {
            req = req.header(header::AUTHORIZATION, format!("Bearer {b}"));
        }
        self.call(req.body(Body::empty()).unwrap()).await
    }
}

fn provider_link(html: &str, prefix: &str) -> String {
    html.split("href=\"")
        .skip(1)
        .map(|rest| rest.split('"').next().unwrap().replace("&amp;", "&"))
        .find(|href| href.starts_with(prefix))
        .unwrap_or_else(|| panic!("no link starting with {prefix}"))
}

fn location(resp: &Response) -> Url {
    Url::parse(resp.headers()[header::LOCATION].to_str().unwrap()).unwrap()
}

fn query_map(url: &Url) -> HashMap<String, String> {
    url.query_pairs().into_owned().collect()
}

async fn body_text(resp: Response) -> String {
    String::from_utf8(to_bytes(resp.into_body(), 1 << 20).await.unwrap().to_vec()).unwrap()
}

async fn body_json(resp: Response) -> Value {
    serde_json::from_str(&body_text(resp).await).unwrap()
}

// ---------------------------------------------------------------------------
// Metadata

#[tokio::test]
async fn protected_resource_metadata_shape() {
    let h = Harness::new().await;
    for path in [
        "/.well-known/oauth-protected-resource",
        "/.well-known/oauth-protected-resource/mcp",
    ] {
        let resp = h.get(path, None).await;
        assert_eq!(resp.status(), StatusCode::OK, "{path}");
        let meta = body_json(resp).await;
        assert_eq!(meta["resource"], "https://connector.example/mcp");
        assert_eq!(meta["authorization_servers"], json!([BASE]));
        assert_eq!(meta["scopes_supported"], json!(["learner"]));
        assert_eq!(meta["bearer_methods_supported"], json!(["header"]));
    }
}

#[tokio::test]
async fn authorization_server_metadata_shape() {
    let h = Harness::new().await;
    let resp = h.get("/.well-known/oauth-authorization-server", None).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let meta = body_json(resp).await;
    assert_eq!(meta["issuer"], BASE);
    assert_eq!(meta["authorization_endpoint"], format!("{BASE}/authorize"));
    assert_eq!(meta["token_endpoint"], format!("{BASE}/token"));
    assert_eq!(meta["registration_endpoint"], format!("{BASE}/register"));
    assert_eq!(meta["response_types_supported"], json!(["code"]));
    assert_eq!(
        meta["grant_types_supported"],
        json!(["authorization_code", "refresh_token"])
    );
    assert_eq!(meta["code_challenge_methods_supported"], json!(["S256"]));
    assert_eq!(
        meta["token_endpoint_auth_methods_supported"],
        json!(["none", "client_secret_post", "client_secret_basic"])
    );
    assert_eq!(meta["authorization_response_iss_parameter_supported"], true);
}

#[tokio::test]
async fn metadata_allows_cross_origin_reads() {
    let h = Harness::new().await;
    let resp = h
        .call(
            Request::get("/.well-known/oauth-authorization-server")
                .header(header::ORIGIN, "https://inspector.example")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
    assert_eq!(resp.headers()[header::ACCESS_CONTROL_ALLOW_ORIGIN], "*");
}

// ---------------------------------------------------------------------------
// Registration

#[tokio::test]
async fn registration_validates_metadata() {
    let h = Harness::new().await;
    let reg = h.register("none").await;
    assert!(reg["client_id"].as_str().unwrap().starts_with("v1.k1."));
    assert_eq!(reg["token_endpoint_auth_method"], "none");
    assert!(reg.get("client_secret").is_none());
    assert_eq!(reg["redirect_uris"], json!([CLIENT_REDIRECT]));

    for (body, code) in [
        (
            json!({"redirect_uris": ["http://evil.example/cb"]}),
            "invalid_redirect_uri",
        ),
        (json!({"redirect_uris": []}), "invalid_redirect_uri"),
        (json!({}), "invalid_redirect_uri"),
        (
            json!({"redirect_uris": [CLIENT_REDIRECT], "grant_types": ["client_credentials"]}),
            "invalid_client_metadata",
        ),
        (
            json!({"redirect_uris": [CLIENT_REDIRECT], "token_endpoint_auth_method": "private_key_jwt"}),
            "invalid_client_metadata",
        ),
    ] {
        let resp = h.post_json("/register", body.clone()).await;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST, "{body}");
        assert_eq!(body_json(resp).await["error"], code, "{body}");
    }
    let resp = h
        .call(
            Request::post("/register")
                .body(Body::from("not json"))
                .unwrap(),
        )
        .await;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn confidential_client_secret_post_and_basic() {
    let h = Harness::new().await;
    for method in ["client_secret_post", "client_secret_basic"] {
        let reg = h.register(method).await;
        let client_id = reg["client_id"].as_str().unwrap().to_string();
        let secret = reg["client_secret"].as_str().unwrap().to_string();
        assert!(reg["client_secret_expires_at"].as_i64().unwrap() > Utc::now().timestamp());

        let (link, cookie) = h.sign_in_page(&client_id, ProviderKind::Google).await;
        let callback = h.provider_consent(&link).await;
        let code = query_map(&location(&h.get(&callback, Some(&cookie)).await))["code"].clone();

        // Without a secret.
        let resp = h.exchange(&client_id, &code, VERIFIER).await;
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(body_json(resp).await["error"], "invalid_client");

        // With a wrong secret over Basic.
        let bad = STANDARD.encode(format!("{client_id}:nope"));
        let form = [
            ("grant_type", "authorization_code"),
            ("code", code.as_str()),
            ("code_verifier", VERIFIER),
        ];
        let resp = h.post_form("/token", &form, Some(&bad)).await;
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        assert!(resp.headers().contains_key(header::WWW_AUTHENTICATE));

        // With the right secret, post or basic.
        let resp = if method == "client_secret_post" {
            h.post_form(
                "/token",
                &[
                    ("grant_type", "authorization_code"),
                    ("code", &code),
                    ("code_verifier", VERIFIER),
                    ("client_id", &client_id),
                    ("client_secret", &secret),
                ],
                None,
            )
            .await
        } else {
            let good = STANDARD.encode(format!("{client_id}:{secret}"));
            h.post_form("/token", &form, Some(&good)).await
        };
        assert_eq!(resp.status(), StatusCode::OK, "{method}");
    }
}

// ---------------------------------------------------------------------------
// Full flows

#[tokio::test]
async fn google_full_flow_refresh_and_revocation() {
    let h = Harness::new().await;
    let (client_id, tokens) = h.connect(ProviderKind::Google).await;
    let access = tokens["access_token"].as_str().unwrap();
    let refresh = tokens["refresh_token"].as_str().unwrap();

    // Authenticate at the MCP endpoint.
    let resp = h.call_mcp(Some(access)).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let seen = body_json(resp).await;
    assert_eq!(seen["provider"], "google");
    assert_eq!(seen["account"], "google-sub-1");

    let grant = h.service.authenticate(access).unwrap();
    assert_eq!(grant.provider, ProviderKind::Google);
    assert_eq!(grant.refresh_token, "google-refresh-1");
    assert_eq!(grant.resource, "https://connector.example/mcp");
    assert!(grant.has_scope("learner"));
    assert!(grant.expires_at > Utc::now() + TimeDelta::minutes(59));
    assert!(!format!("{grant:?}").contains("google-refresh-1"));

    // The provider access token from sign-in is cached in the MCP token.
    let token = h.service.access_token(&grant).await.unwrap();
    assert!(token.as_str().starts_with("google-access-"));
    assert_eq!(h.mock.lock().unwrap().refresh_calls, 0);

    // Past the cache, the provider is asked.
    let later = Utc::now() + TimeDelta::minutes(59);
    let token = h
        .service
        .provider_client()
        .access_token_at(&grant, later)
        .await
        .unwrap();
    assert!(token.rotated_refresh_token.is_none());
    assert_eq!(h.mock.lock().unwrap().refresh_calls, 1);

    // MCP refresh rotates the pair and refreshes at the provider.
    let resp = h.refresh(&client_id, refresh).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let rotated = body_json(resp).await;
    assert_ne!(rotated["refresh_token"], tokens["refresh_token"]);
    assert_ne!(rotated["access_token"], tokens["access_token"]);
    assert_eq!(h.mock.lock().unwrap().refresh_calls, 2);
    let new_grant = h
        .service
        .authenticate(rotated["access_token"].as_str().unwrap())
        .unwrap();
    assert_eq!(new_grant.account_id, "google-sub-1");
    assert_eq!(new_grant.refresh_token, "google-refresh-1");

    // The learner revokes access at Google.
    h.mock
        .lock()
        .unwrap()
        .revoked
        .insert("google-refresh-1".into());
    let err = h
        .service
        .provider_client()
        .access_token_at(&new_grant, later)
        .await
        .unwrap_err();
    assert_eq!(err, ProviderError::Revoked);
    let resp = h.service.unauthorized(&AuthError::Revoked);
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    let challenge = resp.headers()[header::WWW_AUTHENTICATE].to_str().unwrap();
    assert!(challenge.contains("error=\"invalid_token\""));

    let resp = h
        .refresh(&client_id, rotated["refresh_token"].as_str().unwrap())
        .await;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    assert_eq!(body_json(resp).await["error"], "invalid_grant");
}

#[tokio::test]
async fn microsoft_rotated_refresh_token_reaches_new_mcp_tokens() {
    let h = Harness::new().await;
    let (client_id, tokens) = h.connect(ProviderKind::Microsoft).await;
    let grant = h
        .service
        .authenticate(tokens["access_token"].as_str().unwrap())
        .unwrap();
    assert_eq!(grant.account_id, "ms-oid-1");
    assert_eq!(grant.refresh_token, "microsoft-refresh-1");

    // A tool call that has to refresh sees the rotation.
    let later = Utc::now() + TimeDelta::minutes(59);
    let token = h
        .service
        .provider_client()
        .access_token_at(&grant, later)
        .await
        .unwrap();
    let rotated_at_call = token.rotated_refresh_token.clone().unwrap();
    assert!(rotated_at_call.starts_with("microsoft-refresh-"));
    assert!(!format!("{token:?}").contains(&rotated_at_call));

    // The MCP refresh carries the newest provider refresh token.
    let resp = h
        .refresh(&client_id, tokens["refresh_token"].as_str().unwrap())
        .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let pair = body_json(resp).await;
    let newer = h
        .service
        .authenticate(pair["access_token"].as_str().unwrap())
        .unwrap();
    assert!(newer.refresh_token.starts_with("microsoft-refresh-"));
    assert_ne!(newer.refresh_token, "microsoft-refresh-1");

    // Old provider refresh token revoked: the rotated one keeps working.
    h.mock
        .lock()
        .unwrap()
        .revoked
        .insert("microsoft-refresh-1".into());
    let resp = h
        .refresh(&client_id, pair["refresh_token"].as_str().unwrap())
        .await;
    assert_eq!(resp.status(), StatusCode::OK);
}

#[tokio::test]
async fn dropbox_flow_uses_account_id_from_token_response() {
    let h = Harness::new().await;
    let (_, tokens) = h.connect(ProviderKind::Dropbox).await;
    let grant = h
        .service
        .authenticate(tokens["access_token"].as_str().unwrap())
        .unwrap();
    assert_eq!(grant.provider, ProviderKind::Dropbox);
    assert_eq!(grant.account_id, "dbid:dropbox-1");
    let cached = grant.provider_access_token.as_ref().unwrap();
    assert!(cached.expires_at > Utc::now() + TimeDelta::hours(3));
}

#[tokio::test]
async fn google_without_id_token_falls_back_to_userinfo() {
    let h = Harness::new().await;
    h.mock.lock().unwrap().google_without_id_token = true;
    let (_, tokens) = h.connect(ProviderKind::Google).await;
    let grant = h
        .service
        .authenticate(tokens["access_token"].as_str().unwrap())
        .unwrap();
    assert_eq!(grant.account_id, "google-userinfo-sub");
}

#[tokio::test]
async fn large_provider_access_tokens_are_not_embedded() {
    let h = Harness::with(|c| c.max_embedded_access_token_len = 0).await;
    let (_, tokens) = h.connect(ProviderKind::Google).await;
    let grant = h
        .service
        .authenticate(tokens["access_token"].as_str().unwrap())
        .unwrap();
    assert!(grant.provider_access_token.is_none());
    h.service.access_token(&grant).await.unwrap();
    assert_eq!(h.mock.lock().unwrap().refresh_calls, 1);
}

// ---------------------------------------------------------------------------
// MCP endpoint authentication

#[tokio::test]
async fn mcp_endpoint_challenges_without_valid_token() {
    let h = Harness::new().await;
    let resp = h.call_mcp(None).await;
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    let challenge = resp.headers()[header::WWW_AUTHENTICATE].to_str().unwrap();
    assert_eq!(
        challenge,
        "Bearer resource_metadata=\"https://connector.example/.well-known/oauth-protected-resource/mcp\", scope=\"learner\""
    );

    let resp = h.call_mcp(Some("v1.k1.garbage")).await;
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    let challenge = resp.headers()[header::WWW_AUTHENTICATE].to_str().unwrap();
    assert!(challenge.starts_with("Bearer resource_metadata="));
    assert!(challenge.contains("error=\"invalid_token\""));
}

#[tokio::test]
async fn tokens_cannot_stand_in_for_each_other() {
    let h = Harness::new().await;
    let (client_id, code) = h.authorize(ProviderKind::Google).await;
    // A code is not an access token.
    assert_eq!(
        h.service.authenticate(&code).unwrap_err(),
        AuthError::InvalidToken
    );
    let tokens = body_json(h.exchange(&client_id, &code, VERIFIER).await).await;
    let access = tokens["access_token"].as_str().unwrap();
    let refresh = tokens["refresh_token"].as_str().unwrap();
    // A refresh token is not an access token, and vice versa.
    assert_eq!(
        h.service.authenticate(refresh).unwrap_err(),
        AuthError::InvalidToken
    );
    let resp = h.refresh(&client_id, access).await;
    assert_eq!(body_json(resp).await["error"], "invalid_grant");
    // The client id is not an access token either.
    assert_eq!(
        h.service.authenticate(&client_id).unwrap_err(),
        AuthError::InvalidToken
    );
}

#[tokio::test]
async fn access_token_for_another_resource_is_rejected() {
    let (mock_url, mock) = start_mock().await;
    let first = Harness::from_config(config(&mock_url, keys()), mock_url.clone(), mock.clone());
    let (_, tokens) = first.connect(ProviderKind::Google).await;
    let mut other = config(&mock_url, keys());
    other.mcp_path = "/other".into();
    let second = Harness::from_config(other, mock_url, mock);
    assert_eq!(
        second
            .service
            .authenticate(tokens["access_token"].as_str().unwrap())
            .unwrap_err(),
        AuthError::InvalidToken
    );
}

#[tokio::test]
async fn key_rotation_keeps_issued_tokens_working() {
    let (mock_url, mock) = start_mock().await;
    let old = Harness::from_config(config(&mock_url, keys()), mock_url.clone(), mock.clone());
    let (client_id, tokens) = old.connect(ProviderKind::Google).await;

    let rotated_keys = keys()
        .rotate((KeyId::new("k2").unwrap(), [9u8; 32]))
        .unwrap();
    let new = Harness::from_config(config(&mock_url, rotated_keys), mock_url, mock);
    assert!(
        new.service
            .authenticate(tokens["access_token"].as_str().unwrap())
            .is_ok()
    );
    let resp = new
        .refresh(&client_id, tokens["refresh_token"].as_str().unwrap())
        .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let pair = body_json(resp).await;
    assert!(pair["access_token"].as_str().unwrap().starts_with("v1.k2."));
}

// ---------------------------------------------------------------------------
// Failure paths

#[tokio::test]
async fn pkce_failure_is_invalid_grant() {
    let h = Harness::new().await;
    let (client_id, code) = h.authorize(ProviderKind::Google).await;
    let wrong = "x".repeat(43);
    let resp = h.exchange(&client_id, &code, &wrong).await;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    let err = body_json(resp).await;
    assert_eq!(err["error"], "invalid_grant");
    assert_eq!(err["error_description"], "PKCE verification failed");
    let resp = h
        .post_form(
            "/token",
            &[
                ("grant_type", "authorization_code"),
                ("code", &code),
                ("client_id", &client_id),
            ],
            None,
        )
        .await;
    assert_eq!(body_json(resp).await["error"], "invalid_request");
}

#[tokio::test]
async fn authorize_requires_pkce_s256() {
    let h = Harness::new().await;
    let reg = h.register("none").await;
    let client_id = reg["client_id"].as_str().unwrap();
    for (extra, desc) in [
        (
            vec![("code_challenge", "")],
            "PKCE code_challenge is required",
        ),
        (
            vec![("code_challenge_method", "plain")],
            "code_challenge_method must be S256",
        ),
        (
            vec![("code_challenge_method", "")],
            "code_challenge_method must be S256",
        ),
    ] {
        let resp = h.get(&h.authorize_uri(client_id, &extra), None).await;
        assert_eq!(resp.status(), StatusCode::FOUND);
        let q = query_map(&location(&resp));
        assert_eq!(q["error"], "invalid_request");
        assert_eq!(q["error_description"], desc);
        assert_eq!(q["state"], "client-state-1");
    }
    let resp = h
        .get(
            &h.authorize_uri(client_id, &[("response_type", "token")]),
            None,
        )
        .await;
    assert_eq!(
        query_map(&location(&resp))["error"],
        "unsupported_response_type"
    );
    let resp = h
        .get(&h.authorize_uri(client_id, &[("scope", "admin")]), None)
        .await;
    assert_eq!(query_map(&location(&resp))["error"], "invalid_scope");
    let resp = h
        .get(
            &h.authorize_uri(client_id, &[("resource", "https://other.example/mcp")]),
            None,
        )
        .await;
    assert_eq!(query_map(&location(&resp))["error"], "invalid_target");
}

#[tokio::test]
async fn redirect_mismatch_is_not_redirected() {
    let h = Harness::new().await;
    let reg = h.register("none").await;
    let client_id = reg["client_id"].as_str().unwrap();
    let resp = h
        .get(
            &h.authorize_uri(client_id, &[("redirect_uri", "https://evil.example/cb")]),
            None,
        )
        .await;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    assert!(!resp.headers().contains_key(header::LOCATION));
    assert!(body_text(resp).await.contains("does not match"));

    let resp = h.get(&h.authorize_uri("v1.k1.forged", &[]), None).await;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    assert!(!resp.headers().contains_key(header::LOCATION));

    // At the token endpoint.
    let (client_id, code) = h.authorize(ProviderKind::Google).await;
    let resp = h
        .post_form(
            "/token",
            &[
                ("grant_type", "authorization_code"),
                ("code", &code),
                ("code_verifier", VERIFIER),
                ("client_id", &client_id),
                ("redirect_uri", "https://client.example/other"),
            ],
            None,
        )
        .await;
    assert_eq!(body_json(resp).await["error"], "invalid_grant");
}

#[tokio::test]
async fn code_is_bound_to_its_client() {
    let h = Harness::new().await;
    let (_, code) = h.authorize(ProviderKind::Google).await;
    let other = h.register("none").await;
    let resp = h
        .exchange(other["client_id"].as_str().unwrap(), &code, VERIFIER)
        .await;
    let err = body_json(resp).await;
    assert_eq!(err["error"], "invalid_grant");
}

#[tokio::test]
async fn expired_code_is_rejected() {
    let h = Harness::with(|c| c.ttls.code = Duration::ZERO).await;
    let (client_id, code) = h.authorize(ProviderKind::Google).await;
    let resp = h.exchange(&client_id, &code, VERIFIER).await;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    let err = body_json(resp).await;
    assert_eq!(err["error"], "invalid_grant");
    assert_eq!(err["error_description"], "The code expired");
}

#[tokio::test]
async fn expired_access_token_is_reported_as_expired() {
    let h = Harness::with(|c| c.ttls.access = Duration::ZERO).await;
    let (_, tokens) = h.connect(ProviderKind::Google).await;
    assert_eq!(
        h.service
            .authenticate(tokens["access_token"].as_str().unwrap())
            .unwrap_err(),
        AuthError::ExpiredToken
    );
}

#[tokio::test]
async fn callback_requires_the_same_browser() {
    let h = Harness::new().await;
    let reg = h.register("none").await;
    let client_id = reg["client_id"].as_str().unwrap();
    let (link, _cookie) = h.sign_in_page(client_id, ProviderKind::Google).await;
    let callback = h.provider_consent(&link).await;
    let resp = h.get(&callback, None).await;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    assert!(!resp.headers().contains_key(header::LOCATION));
    let resp = h
        .get(&callback, Some("cogniedufy_authz=someone-else"))
        .await;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn callback_state_is_bound_to_provider() {
    let h = Harness::new().await;
    let reg = h.register("none").await;
    let client_id = reg["client_id"].as_str().unwrap();
    let (link, cookie) = h.sign_in_page(client_id, ProviderKind::Google).await;
    let callback = h.provider_consent(&link).await;
    let swapped = callback.replacen("/callback/google", "/callback/dropbox", 1);
    let resp = h.get(&swapped, Some(&cookie)).await;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn provider_denial_is_returned_to_client() {
    let h = Harness::new().await;
    let reg = h.register("none").await;
    let client_id = reg["client_id"].as_str().unwrap();
    let (link, cookie) = h.sign_in_page(client_id, ProviderKind::Dropbox).await;
    let state = query_map(&Url::parse(&link).unwrap())["state"].clone();
    let q = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("error", "access_denied")
        .append_pair("state", &state)
        .finish();
    let resp = h
        .get(&format!("/callback/dropbox?{q}"), Some(&cookie))
        .await;
    assert_eq!(resp.status(), StatusCode::FOUND);
    let back = query_map(&location(&resp));
    assert_eq!(back["error"], "access_denied");
    assert_eq!(back["state"], "client-state-1");
    assert!(!back.contains_key("code"));
}

#[tokio::test]
async fn unsupported_grant_type() {
    let h = Harness::new().await;
    let reg = h.register("none").await;
    let resp = h
        .post_form(
            "/token",
            &[
                ("grant_type", "client_credentials"),
                ("client_id", reg["client_id"].as_str().unwrap()),
            ],
            None,
        )
        .await;
    assert_eq!(body_json(resp).await["error"], "unsupported_grant_type");
    let resp = h
        .post_form("/token", &[("grant_type", "refresh_token")], None)
        .await;
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(body_json(resp).await["error"], "invalid_client");
}

#[tokio::test]
async fn refresh_can_narrow_but_not_widen_scope() {
    let h = Harness::new().await;
    let (client_id, tokens) = h.connect(ProviderKind::Google).await;
    let resp = h
        .post_form(
            "/token",
            &[
                ("grant_type", "refresh_token"),
                ("refresh_token", tokens["refresh_token"].as_str().unwrap()),
                ("client_id", &client_id),
                ("scope", "learner admin"),
            ],
            None,
        )
        .await;
    assert_eq!(body_json(resp).await["error"], "invalid_scope");
}
