//! Helpers that drive the connector over MCP JSON-RPC on HTTP.
#![allow(dead_code, clippy::new_without_default)]

use std::sync::Arc;

use axum::body::Body;
use cogniedufy_connector::{Connector, LearnerStorage};
use cogniedufy_store::MemoryStorage;
use http::{Request, header::CONTENT_TYPE};
use http_body_util::BodyExt;
use rmcp::transport::streamable_http_server::{
    StreamableHttpServerConfig, StreamableHttpService, session::local::LocalSessionManager,
};
use serde_json::{Value, json};

pub struct Client {
    pub service: StreamableHttpService<Connector, LocalSessionManager>,
    pub storage: MemoryStorage,
    next_id: std::sync::atomic::AtomicU64,
}

impl Client {
    pub fn new() -> Self {
        Self::build(None, Default::default())
    }

    /// A client whose learner has a hub identity and whose connector has
    /// institution settings.
    pub fn for_institution(
        identity: cogniedufy_hub::Identity,
        email: Option<String>,
        settings: cogniedufy_connector::institution::InstitutionSettings,
    ) -> Self {
        Self::build(Some((identity, email)), settings)
    }

    fn build(
        identity: Option<(cogniedufy_hub::Identity, Option<String>)>,
        settings: cogniedufy_connector::institution::InstitutionSettings,
    ) -> Self {
        let storage = MemoryStorage::new();
        let mut fixed = LearnerStorage::fixed(Arc::new(storage.clone()), "test storage");
        if let Some((id, email)) = identity {
            fixed = fixed.with_identity(id, email);
        }
        let mut config = StreamableHttpServerConfig::default();
        config.legacy_session_mode = false;
        config.json_response = true;
        let service = StreamableHttpService::new(
            move || Ok(Connector::with_storage(fixed.clone()).with_institutions(settings.clone())),
            Arc::new(LocalSessionManager::default()),
            config,
        );
        Self {
            service,
            storage,
            next_id: 1.into(),
        }
    }

    pub async fn rpc(&self, method: &str, params: Value) -> Value {
        let id = self
            .next_id
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let body = json!({ "jsonrpc": "2.0", "id": id, "method": method, "params": params });
        let request = Request::builder()
            .method("POST")
            .uri("/")
            .header("Host", "localhost")
            .header("Accept", "application/json, text/event-stream")
            .header(CONTENT_TYPE, "application/json")
            .header("MCP-Protocol-Version", "2025-06-18")
            .body(Body::from(body.to_string()))
            .unwrap();
        let response = self.service.handle(request).await;
        let status = response.status();
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        let text = String::from_utf8_lossy(&bytes).to_string();
        assert!(status.is_success(), "HTTP {status}: {text}");
        parse_body(&text)
    }

    /// Calls a tool and returns its JSON payload; panics on a JSON-RPC error
    /// or a tool error.
    pub async fn call(&self, tool: &str, args: Value) -> Value {
        let out = self.call_raw(tool, args).await;
        assert!(out.get("error").is_none(), "tool {tool} failed: {out}");
        let result = &out["result"];
        assert_ne!(
            result["isError"],
            json!(true),
            "tool {tool} error: {result}"
        );
        let text = result["content"][0]["text"].as_str().expect("text content");
        serde_json::from_str(text).unwrap_or(Value::String(text.to_string()))
    }

    pub async fn call_raw(&self, tool: &str, args: Value) -> Value {
        self.rpc("tools/call", json!({ "name": tool, "arguments": args }))
            .await
    }
}

fn parse_body(text: &str) -> Value {
    if let Ok(v) = serde_json::from_str(text) {
        return v;
    }
    // text/event-stream: take the last data line.
    let data = text
        .lines()
        .filter_map(|l| l.strip_prefix("data:"))
        .map(str::trim)
        .rfind(|l| !l.is_empty())
        .unwrap_or_else(|| panic!("no JSON in response: {text}"));
    serde_json::from_str(data).unwrap()
}
