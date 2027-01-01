use axum::body::Body;
use cogniedufy_auth::{
    AuthConfig, AuthService, ProviderConfig, ProviderEndpoints, ProviderKind, SealingKeys,
};
use cogniedufy_connector::server;
use http::{Request, StatusCode};
use http_body_util::BodyExt;
use tower::ServiceExt;

fn app() -> axum::Router {
    let provider = ProviderConfig {
        kind: ProviderKind::Google,
        client_id: "cid".into(),
        client_secret: "secret".into(),
        endpoints: ProviderEndpoints::under_base(ProviderKind::Google, "http://127.0.0.1:9"),
    };
    let config = AuthConfig::new(
        "https://connector.example",
        SealingKeys::generate("k1").unwrap(),
        vec![provider],
    )
    .unwrap();
    server::app(AuthService::new(config))
}

#[tokio::test]
async fn mcp_requires_a_token() {
    let response = app()
        .oneshot(
            Request::post("/mcp")
                .header("Host", "connector.example")
                .header("content-type", "application/json")
                .body(Body::from(
                    r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    let challenge = response.headers()["www-authenticate"].to_str().unwrap();
    assert!(challenge.contains("resource_metadata=\"https://connector.example/.well-known/oauth-protected-resource/mcp\""), "{challenge}");
}

#[tokio::test]
async fn forged_token_is_rejected() {
    let response = app()
        .oneshot(
            Request::post("/mcp")
                .header("Host", "connector.example")
                .header("authorization", "Bearer v1.k1.AAAA")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn health_and_metadata() {
    let health = app()
        .oneshot(Request::get("/healthz").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(health.status(), StatusCode::OK);
    let meta = app()
        .oneshot(
            Request::get("/.well-known/oauth-protected-resource/mcp")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(meta.status(), StatusCode::OK);
    let body: serde_json::Value =
        serde_json::from_slice(&meta.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(body["resource"], "https://connector.example/mcp");
}
