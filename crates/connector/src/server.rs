//! HTTP server: OAuth routes plus the MCP endpoint.

use std::{sync::Arc, time::Duration};

use axum::{Router, middleware, routing::get};
use cogniedufy_auth::{AuthService, require_grant};
use rmcp::transport::streamable_http_server::{
    StreamableHttpServerConfig, StreamableHttpService, session::local::LocalSessionManager,
};

use crate::{access::attach_storage, service::Connector};

/// Builds the full HTTP application.
pub fn app(auth: AuthService) -> Router {
    app_with(auth, Default::default())
}

/// The connector with institution features configured.
pub fn app_with(
    auth: AuthService,
    institutions: crate::institution::InstitutionSettings,
) -> Router {
    let config = auth.config();
    let mcp_path = config.mcp_path.clone();
    let host = url_host(&config.public_base_url);

    let mut mcp_config = StreamableHttpServerConfig::default();
    mcp_config.legacy_session_mode = false;
    mcp_config.json_response = true;
    mcp_config.sse_keep_alive = Some(Duration::from_secs(15));
    mcp_config.allowed_hosts = vec![host.clone(), "localhost".into(), "127.0.0.1".into()];

    let mcp = StreamableHttpService::new(
        move || Ok(Connector::per_request().with_institutions(institutions.clone())),
        Arc::new(LocalSessionManager::default()),
        mcp_config,
    );

    let protected = Router::new()
        .nest_service(&mcp_path, mcp)
        .layer(middleware::from_fn_with_state(auth.clone(), attach_storage))
        .layer(middleware::from_fn_with_state(auth.clone(), require_grant));

    auth.router()
        .merge(protected)
        .route("/healthz", get(|| async { "ok" }))
}

fn url_host(base: &str) -> String {
    base.split("://")
        .nth(1)
        .unwrap_or(base)
        .trim_end_matches('/')
        .to_string()
}
