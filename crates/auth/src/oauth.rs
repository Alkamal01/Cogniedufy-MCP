//! MCP authorization endpoints: metadata, dynamic client registration,
//! authorize, provider callback and token. All state lives in sealed values.

use std::collections::HashMap;

use axum::Json;
use axum::Router;
use axum::body::Bytes;
use axum::extract::{Path, RawQuery, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use chrono::Utc;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tower_http::cors::{Any, CorsLayer};
use url::Url;

use crate::grant::GrantClaims;
use crate::page::{self, Choice};
use crate::provider::{CachedAccessToken, ProviderError, ProviderKind, ProviderTokens};
use crate::seal::{Purpose, SealError, ct_eq};
use crate::service::AuthService;

/// Name of the cookie binding a pending authorization to the browser that
/// saw the sign-in page.
pub(crate) const BROWSER_COOKIE: &str = "cogniedufy_authz";
const MAX_REDIRECT_URIS: usize = 10;
const MAX_REDIRECT_URI_LEN: usize = 512;
const MAX_CLIENT_NAME_LEN: usize = 120;
const MAX_STATE_LEN: usize = 1024;
const CLIENT_SECRET_LABEL: &str = "client-secret";

// ---------------------------------------------------------------------------
// Sealed payloads

/// How a registered client authenticates at the token endpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum TokenAuthMethod {
    None,
    ClientSecretPost,
    ClientSecretBasic,
}

impl TokenAuthMethod {
    fn as_str(self) -> &'static str {
        match self {
            TokenAuthMethod::None => "none",
            TokenAuthMethod::ClientSecretPost => "client_secret_post",
            TokenAuthMethod::ClientSecretBasic => "client_secret_basic",
        }
    }
}

/// Sealed into the `client_id`.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct ClientRegistration {
    #[serde(rename = "u")]
    redirect_uris: Vec<String>,
    #[serde(rename = "n", default, skip_serializing_if = "Option::is_none")]
    client_name: Option<String>,
    #[serde(rename = "m")]
    auth_method: TokenAuthMethod,
}

/// Sealed into the provider `state`.
#[derive(Serialize, Deserialize)]
struct PendingAuthorization {
    #[serde(rename = "p")]
    provider: ProviderKind,
    /// Client fingerprint.
    #[serde(rename = "c")]
    client: String,
    #[serde(rename = "u")]
    redirect_uri: String,
    #[serde(rename = "st", default, skip_serializing_if = "Option::is_none")]
    state: Option<String>,
    #[serde(rename = "cc")]
    code_challenge: String,
    #[serde(rename = "s")]
    scope: String,
    #[serde(rename = "r")]
    resource: String,
    /// PKCE verifier for the provider leg.
    #[serde(rename = "pv")]
    provider_verifier: String,
    /// SHA-256 of the browser-binding cookie value.
    #[serde(rename = "b")]
    browser: String,
}

/// Sealed into the MCP authorization code.
#[derive(Serialize, Deserialize)]
struct CodeClaims {
    #[serde(rename = "g")]
    grant: GrantClaims,
    #[serde(rename = "cc")]
    code_challenge: String,
    #[serde(rename = "u")]
    redirect_uri: String,
}

// ---------------------------------------------------------------------------
// Router

pub(crate) fn router(service: AuthService) -> Router {
    let mcp_path = service.config().mcp_path.trim_end_matches('/').to_string();
    let cors = CorsLayer::new()
        .allow_origin(Any)
        .allow_methods(Any)
        .allow_headers(Any);
    let mut public = Router::new()
        .route(
            "/.well-known/oauth-protected-resource",
            get(protected_resource_metadata),
        )
        .route(
            "/.well-known/oauth-authorization-server",
            get(authorization_server_metadata),
        )
        .route("/register", post(register))
        .route("/token", post(token));
    if !mcp_path.is_empty() {
        public = public.route(
            &format!("/.well-known/oauth-protected-resource{mcp_path}"),
            get(protected_resource_metadata),
        );
    }
    let browser = Router::new()
        .route("/authorize", get(authorize))
        .route("/callback/{provider}", get(callback));
    public.layer(cors).merge(browser).with_state(service)
}

// ---------------------------------------------------------------------------
// Metadata

async fn protected_resource_metadata(State(svc): State<AuthService>) -> Response {
    let c = svc.config();
    no_store_json(
        StatusCode::OK,
        json!({
            "resource": c.resource(),
            "authorization_servers": [c.public_base_url],
            "scopes_supported": c.scopes_supported,
            "bearer_methods_supported": ["header"],
            "resource_name": c.service_name,
        }),
    )
}

async fn authorization_server_metadata(State(svc): State<AuthService>) -> Response {
    let c = svc.config();
    let base = &c.public_base_url;
    no_store_json(
        StatusCode::OK,
        json!({
            "issuer": base,
            "authorization_endpoint": format!("{base}/authorize"),
            "token_endpoint": format!("{base}/token"),
            "registration_endpoint": format!("{base}/register"),
            "response_types_supported": ["code"],
            "response_modes_supported": ["query"],
            "grant_types_supported": ["authorization_code", "refresh_token"],
            "code_challenge_methods_supported": ["S256"],
            "token_endpoint_auth_methods_supported": ["none", "client_secret_post", "client_secret_basic"],
            "scopes_supported": c.scopes_supported,
            "authorization_response_iss_parameter_supported": true,
            "client_id_metadata_document_supported": false,
        }),
    )
}

// ---------------------------------------------------------------------------
// Dynamic client registration (RFC 7591)

#[derive(Deserialize)]
struct RegistrationRequest {
    #[serde(default)]
    redirect_uris: Vec<String>,
    #[serde(default)]
    client_name: Option<String>,
    #[serde(default)]
    token_endpoint_auth_method: Option<String>,
    #[serde(default)]
    grant_types: Option<Vec<String>>,
    #[serde(default)]
    response_types: Option<Vec<String>>,
}

async fn register(State(svc): State<AuthService>, body: Bytes) -> Response {
    let request: RegistrationRequest = match serde_json::from_slice(&body) {
        Ok(r) => r,
        Err(_) => {
            return registration_error("invalid_client_metadata", "Body must be a JSON object");
        }
    };
    if request.redirect_uris.is_empty() || request.redirect_uris.len() > MAX_REDIRECT_URIS {
        return registration_error(
            "invalid_redirect_uri",
            "Provide between 1 and 10 redirect_uris",
        );
    }
    for uri in &request.redirect_uris {
        if let Err(why) = validate_redirect_uri(uri) {
            return registration_error("invalid_redirect_uri", why);
        }
    }
    let auth_method = match request.token_endpoint_auth_method.as_deref() {
        Some("none") => TokenAuthMethod::None,
        Some("client_secret_post") => TokenAuthMethod::ClientSecretPost,
        // RFC 7591 section 2: the default is client_secret_basic.
        Some("client_secret_basic") | None => TokenAuthMethod::ClientSecretBasic,
        Some(_) => {
            return registration_error(
                "invalid_client_metadata",
                "token_endpoint_auth_method must be none, client_secret_post or client_secret_basic",
            );
        }
    };
    let grant_types = request
        .grant_types
        .unwrap_or_else(|| vec!["authorization_code".into(), "refresh_token".into()]);
    if grant_types.is_empty()
        || grant_types
            .iter()
            .any(|g| g != "authorization_code" && g != "refresh_token")
    {
        return registration_error(
            "invalid_client_metadata",
            "grant_types may only contain authorization_code and refresh_token",
        );
    }
    let response_types = request
        .response_types
        .unwrap_or_else(|| vec!["code".into()]);
    if response_types.iter().any(|r| r != "code") {
        return registration_error(
            "invalid_client_metadata",
            "response_types must be [\"code\"]",
        );
    }
    let client_name = request
        .client_name
        .map(|n| n.chars().filter(|c| !c.is_control()).collect::<String>())
        .map(|n| {
            n.trim()
                .chars()
                .take(MAX_CLIENT_NAME_LEN)
                .collect::<String>()
        })
        .filter(|n| !n.is_empty());
    let registration = ClientRegistration {
        redirect_uris: request.redirect_uris,
        client_name,
        auth_method,
    };
    let c = svc.config();
    let now = Utc::now();
    let client_id = match c
        .sealing_keys
        .seal_at(Purpose::Client, &registration, c.ttls.client, now)
    {
        Ok(id) => id,
        Err(_) => return server_error(),
    };
    let expires_at = now.timestamp() + c.ttls.client.as_secs() as i64;
    let mut body = json!({
        "client_id": client_id,
        "client_id_issued_at": now.timestamp(),
        "redirect_uris": registration.redirect_uris,
        "grant_types": grant_types,
        "response_types": response_types,
        "token_endpoint_auth_method": auth_method.as_str(),
    });
    if let Some(name) = &registration.client_name {
        body["client_name"] = json!(name);
    }
    if auth_method != TokenAuthMethod::None {
        let Some(secret) = c
            .sealing_keys
            .derive_for_token(CLIENT_SECRET_LABEL, &client_id)
        else {
            return server_error();
        };
        body["client_secret"] = json!(secret);
        body["client_secret_expires_at"] = json!(expires_at);
    }
    no_store_json(StatusCode::CREATED, body)
}

/// Redirect URIs must be `https`, or `http` on a loopback host, without
/// fragment or credentials.
fn validate_redirect_uri(raw: &str) -> Result<(), &'static str> {
    if raw.len() > MAX_REDIRECT_URI_LEN {
        return Err("redirect_uri is too long");
    }
    let url = Url::parse(raw).map_err(|_| "redirect_uri must be an absolute URL")?;
    if url.fragment().is_some() {
        return Err("redirect_uri must not contain a fragment");
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err("redirect_uri must not contain credentials");
    }
    let host = url.host_str().ok_or("redirect_uri needs a host")?;
    match url.scheme() {
        "https" => Ok(()),
        "http" if is_loopback(host) => Ok(()),
        _ => Err("redirect_uri must use https, or http on a loopback address"),
    }
}

fn is_loopback(host: &str) -> bool {
    matches!(host, "localhost" | "127.0.0.1" | "[::1]")
        || host
            .strip_prefix("127.")
            .is_some_and(|rest| rest.split('.').all(|p| p.parse::<u8>().is_ok()))
}

fn registration_error(code: &str, description: &str) -> Response {
    no_store_json(
        StatusCode::BAD_REQUEST,
        json!({"error": code, "error_description": description}),
    )
}

// ---------------------------------------------------------------------------
// Authorize

/// Parses a form or query string, rejecting repeated parameters (RFC 6749
/// section 3.1).
fn parse_params(raw: &[u8]) -> Result<HashMap<String, String>, String> {
    let mut map = HashMap::new();
    for (k, v) in url::form_urlencoded::parse(raw) {
        if map.insert(k.to_string(), v.to_string()).is_some() {
            return Err(format!("Parameter {k} is repeated"));
        }
    }
    Ok(map)
}

fn param<'a>(params: &'a HashMap<String, String>, name: &str) -> Option<&'a str> {
    params
        .get(name)
        .map(String::as_str)
        .filter(|v| !v.is_empty())
}

fn is_pkce_value(value: &str) -> bool {
    (43..=128).contains(&value.len())
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~'))
}

fn s256(verifier: &str) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()))
}

fn fingerprint(client_id: &str) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(client_id.as_bytes()))
}

fn random_token() -> String {
    let mut bytes = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    URL_SAFE_NO_PAD.encode(bytes)
}

/// Accepts the MCP resource URL, with or without a trailing slash, or the
/// bare origin; binds the canonical resource.
fn resolve_resource(svc: &AuthService, requested: Option<&str>) -> Result<String, ()> {
    let c = svc.config();
    let canonical = c.resource();
    match requested {
        None => Ok(canonical),
        Some(r) => {
            let r = r.trim_end_matches('/');
            if r == canonical.trim_end_matches('/') || r == c.public_base_url {
                Ok(canonical)
            } else {
                Err(())
            }
        }
    }
}

fn resolve_scope(svc: &AuthService, requested: Option<&str>) -> Result<String, ()> {
    let supported = &svc.config().scopes_supported;
    match requested {
        None => Ok(supported.join(" ")),
        Some(s) => {
            let mut granted: Vec<&str> = Vec::new();
            for scope in s.split_whitespace() {
                if !supported.iter().any(|x| x == scope) {
                    return Err(());
                }
                if !granted.contains(&scope) {
                    granted.push(scope);
                }
            }
            if granted.is_empty() {
                Ok(supported.join(" "))
            } else {
                Ok(granted.join(" "))
            }
        }
    }
}

/// Builds `redirect_uri?params...`, keeping any existing query.
fn client_redirect(redirect_uri: &str, params: &[(&str, &str)]) -> Response {
    let Ok(mut url) = Url::parse(redirect_uri) else {
        return server_error();
    };
    {
        let mut q = url.query_pairs_mut();
        for (k, v) in params {
            q.append_pair(k, v);
        }
    }
    redirect(url.as_str())
}

fn redirect(location: &str) -> Response {
    let mut response = StatusCode::FOUND.into_response();
    if let Ok(value) = HeaderValue::from_str(location) {
        response.headers_mut().insert(header::LOCATION, value);
    }
    let headers = response.headers_mut();
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    response
}

fn client_error_redirect(
    svc: &AuthService,
    redirect_uri: &str,
    state: Option<&str>,
    error: &str,
    description: &str,
) -> Response {
    let mut params = vec![("error", error), ("error_description", description)];
    if let Some(s) = state {
        params.push(("state", s));
    }
    params.push(("iss", &svc.config().public_base_url));
    client_redirect(redirect_uri, &params)
}

fn error_page(svc: &AuthService, status: StatusCode, message: &str) -> Response {
    page::html_response(
        status,
        page::error_page(&svc.config().service_name, message),
    )
}

async fn authorize(State(svc): State<AuthService>, RawQuery(query): RawQuery) -> Response {
    let params = match parse_params(query.unwrap_or_default().as_bytes()) {
        Ok(p) => p,
        Err(msg) => return error_page(&svc, StatusCode::BAD_REQUEST, &msg),
    };
    let c = svc.config();

    // Errors before the redirect URI is trusted are shown, never redirected.
    let Some(client_id) = param(&params, "client_id") else {
        return error_page(
            &svc,
            StatusCode::BAD_REQUEST,
            "The request has no client_id.",
        );
    };
    let client: ClientRegistration = match c.sealing_keys.open(Purpose::Client, client_id) {
        Ok(reg) => reg,
        Err(_) => {
            return error_page(
                &svc,
                StatusCode::BAD_REQUEST,
                "This app is not registered with this server, or its registration expired.",
            );
        }
    };
    let redirect_uri = match param(&params, "redirect_uri") {
        Some(uri) => match client.redirect_uris.iter().find(|r| r.as_str() == uri) {
            Some(registered) => registered.clone(),
            None => {
                return error_page(
                    &svc,
                    StatusCode::BAD_REQUEST,
                    "The redirect address does not match the app's registration.",
                );
            }
        },
        None if client.redirect_uris.len() == 1 => client.redirect_uris[0].clone(),
        None => {
            return error_page(
                &svc,
                StatusCode::BAD_REQUEST,
                "The request has no redirect_uri.",
            );
        }
    };

    let state = param(&params, "state");
    let fail = |error: &str, description: &str| {
        client_error_redirect(&svc, &redirect_uri, state, error, description)
    };
    if state.is_some_and(|s| s.len() > MAX_STATE_LEN) {
        return fail("invalid_request", "state is too long");
    }
    match param(&params, "response_type") {
        Some("code") => {}
        None => return fail("invalid_request", "response_type is required"),
        Some(_) => {
            return fail(
                "unsupported_response_type",
                "Only response_type=code is supported",
            );
        }
    }
    let Some(code_challenge) = param(&params, "code_challenge") else {
        return fail("invalid_request", "PKCE code_challenge is required");
    };
    if param(&params, "code_challenge_method") != Some("S256") {
        return fail("invalid_request", "code_challenge_method must be S256");
    }
    if code_challenge.len() != 43 || !is_pkce_value(code_challenge) {
        return fail("invalid_request", "code_challenge is malformed");
    }
    let Ok(scope) = resolve_scope(&svc, param(&params, "scope")) else {
        return fail("invalid_scope", "Unknown scope requested");
    };
    let Ok(resource) = resolve_resource(&svc, param(&params, "resource")) else {
        return fail("invalid_target", "Unknown resource");
    };

    let browser_secret = random_token();
    let browser_hash = URL_SAFE_NO_PAD.encode(Sha256::digest(browser_secret.as_bytes()));
    let client_fp = fingerprint(client_id);
    let mut choices = Vec::new();
    for kind in svc.provider_client().enabled() {
        let provider_verifier = random_token();
        let pending = PendingAuthorization {
            provider: kind,
            client: client_fp.clone(),
            redirect_uri: redirect_uri.clone(),
            state: state.map(str::to_string),
            code_challenge: code_challenge.to_string(),
            scope: scope.clone(),
            resource: resource.clone(),
            provider_verifier: provider_verifier.clone(),
            browser: browser_hash.clone(),
        };
        let Ok(sealed) = c.sealing_keys.seal(Purpose::State, &pending, c.ttls.state) else {
            return server_error();
        };
        let Ok(url) = svc
            .provider_client()
            .authorize_url(kind, &sealed, &s256(&provider_verifier))
        else {
            return server_error();
        };
        choices.push(Choice { kind, url });
    }
    let redirect_host = Url::parse(&redirect_uri)
        .ok()
        .and_then(|u| u.host_str().map(str::to_string))
        .unwrap_or_default();
    let html = page::choose_provider(
        &c.service_name,
        client.client_name.as_deref(),
        &redirect_host,
        &choices,
    );
    let mut response = page::html_response(StatusCode::OK, html);
    let secure = if c.public_base_url.starts_with("https://") {
        "; Secure"
    } else {
        ""
    };
    let cookie = format!(
        "{BROWSER_COOKIE}={browser_secret}; Path=/callback; Max-Age={}; HttpOnly; SameSite=Lax{secure}",
        c.ttls.state.as_secs()
    );
    if let Ok(value) = HeaderValue::from_str(&cookie) {
        response.headers_mut().append(header::SET_COOKIE, value);
    }
    response
}

// ---------------------------------------------------------------------------
// Provider callback

fn cookie_value<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|pair| pair.trim().split_once('='))
        .find(|(k, _)| *k == name)
        .map(|(_, v)| v)
}

async fn callback(
    State(svc): State<AuthService>,
    Path(provider): Path<String>,
    headers: HeaderMap,
    RawQuery(query): RawQuery,
) -> Response {
    let params = match parse_params(query.unwrap_or_default().as_bytes()) {
        Ok(p) => p,
        Err(msg) => return error_page(&svc, StatusCode::BAD_REQUEST, &msg),
    };
    let c = svc.config();
    let Some(kind) = ProviderKind::parse(&provider).filter(|k| k.as_str() == provider) else {
        return error_page(&svc, StatusCode::NOT_FOUND, "Unknown storage provider.");
    };
    let pending: PendingAuthorization = match param(&params, "state")
        .ok_or(SealError::Invalid)
        .and_then(|s| c.sealing_keys.open(Purpose::State, s))
    {
        Ok(p) => p,
        Err(SealError::Expired) => {
            return error_page(
                &svc,
                StatusCode::BAD_REQUEST,
                "This sign-in took too long and expired.",
            );
        }
        Err(_) => {
            return error_page(
                &svc,
                StatusCode::BAD_REQUEST,
                "This sign-in link is not valid.",
            );
        }
    };
    if pending.provider != kind {
        return error_page(
            &svc,
            StatusCode::BAD_REQUEST,
            "This sign-in link is not valid.",
        );
    }
    let browser_ok = cookie_value(&headers, BROWSER_COOKIE)
        .map(|v| URL_SAFE_NO_PAD.encode(Sha256::digest(v.as_bytes())))
        .is_some_and(|h| ct_eq(h.as_bytes(), pending.browser.as_bytes()));
    if !browser_ok {
        return error_page(
            &svc,
            StatusCode::BAD_REQUEST,
            "Sign-in has to finish in the same browser where it started.",
        );
    }

    let state = pending.state.as_deref();
    let fail = |error: &str, description: &str| {
        with_cleared_cookie(client_error_redirect(
            &svc,
            &pending.redirect_uri,
            state,
            error,
            description,
        ))
    };
    if let Some(error) = param(&params, "error") {
        tracing::info!(provider = %kind, "provider sign-in ended without consent");
        return if error == "access_denied" {
            fail("access_denied", "The learner did not grant storage access")
        } else {
            fail("server_error", "The storage provider reported an error")
        };
    }
    let Some(code) = param(&params, "code") else {
        return fail("server_error", "The storage provider returned no code");
    };
    let tokens: ProviderTokens = match svc
        .provider_client()
        .exchange_code(kind, code, &pending.provider_verifier)
        .await
    {
        Ok(t) => t,
        Err(ProviderError::Unavailable(_)) => {
            return fail(
                "temporarily_unavailable",
                "The storage provider is unavailable",
            );
        }
        Err(err) => {
            tracing::warn!(provider = %kind, error = %err, "provider code exchange failed");
            return fail("server_error", "Could not finish signing in to storage");
        }
    };
    let Some(refresh_token) = tokens.refresh_token.clone() else {
        tracing::warn!(provider = %kind, "provider returned no refresh token");
        return fail(
            "server_error",
            "The storage provider did not grant offline access",
        );
    };
    let Some(account_id) = tokens.account_id.clone() else {
        return fail(
            "server_error",
            "The storage provider returned no account id",
        );
    };
    let claims = CodeClaims {
        grant: GrantClaims {
            provider: kind,
            refresh_token,
            account_id,
            client_id: pending.client.clone(),
            scope: pending.scope.clone(),
            resource: pending.resource.clone(),
            auth_time: Utc::now().timestamp(),
            provider_access_token: cache_access_token(&svc, &tokens),
            verified_email: tokens.verified_email.clone(),
        },
        code_challenge: pending.code_challenge.clone(),
        redirect_uri: pending.redirect_uri.clone(),
    };
    let Ok(code) = c.sealing_keys.seal(Purpose::Code, &claims, c.ttls.code) else {
        return server_error();
    };
    let mut params = vec![("code", code.as_str())];
    if let Some(s) = state {
        params.push(("state", s));
    }
    params.push(("iss", &c.public_base_url));
    with_cleared_cookie(client_redirect(&pending.redirect_uri, &params))
}

fn with_cleared_cookie(mut response: Response) -> Response {
    let cookie = format!("{BROWSER_COOKIE}=; Path=/callback; Max-Age=0; HttpOnly; SameSite=Lax");
    if let Ok(value) = HeaderValue::from_str(&cookie) {
        response.headers_mut().append(header::SET_COOKIE, value);
    }
    response
}

fn cache_access_token(svc: &AuthService, tokens: &ProviderTokens) -> Option<CachedAccessToken> {
    (tokens.access_token.len() <= svc.config().max_embedded_access_token_len).then(|| {
        CachedAccessToken {
            token: tokens.access_token.clone(),
            expires_at: tokens.expires_at,
        }
    })
}

// ---------------------------------------------------------------------------
// Token endpoint

struct TokenError {
    status: StatusCode,
    code: &'static str,
    description: &'static str,
    basic_challenge: bool,
}

impl TokenError {
    fn new(code: &'static str, description: &'static str) -> Self {
        let status = match code {
            "invalid_client" => StatusCode::UNAUTHORIZED,
            "server_error" => StatusCode::INTERNAL_SERVER_ERROR,
            "temporarily_unavailable" => StatusCode::SERVICE_UNAVAILABLE,
            _ => StatusCode::BAD_REQUEST,
        };
        TokenError {
            status,
            code,
            description,
            basic_challenge: false,
        }
    }
}

impl IntoResponse for TokenError {
    fn into_response(self) -> Response {
        let mut response = no_store_json(
            self.status,
            json!({"error": self.code, "error_description": self.description}),
        );
        if self.basic_challenge {
            response.headers_mut().insert(
                header::WWW_AUTHENTICATE,
                HeaderValue::from_static("Basic realm=\"token\""),
            );
        }
        response
    }
}

#[derive(Serialize)]
struct TokenResponse {
    access_token: String,
    token_type: &'static str,
    expires_in: u64,
    refresh_token: String,
    scope: String,
}

/// Client credentials from `Authorization: Basic` (RFC 6749 section 2.3.1:
/// form-urlencoded id and secret) or the body.
fn client_credentials(
    headers: &HeaderMap,
    params: &HashMap<String, String>,
) -> Result<(String, Option<String>, bool), TokenError> {
    let basic = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| {
            let (scheme, rest) = v.split_once(' ')?;
            scheme.eq_ignore_ascii_case("basic").then(|| rest.trim())
        });
    if let Some(encoded) = basic {
        if params.contains_key("client_secret") {
            return Err(TokenError::new(
                "invalid_request",
                "Use one client authentication method",
            ));
        }
        let decoded = STANDARD
            .decode(encoded)
            .ok()
            .and_then(|b| String::from_utf8(b).ok())
            .ok_or_else(|| TokenError::new("invalid_client", "Malformed Basic credentials"))?;
        let (id, secret) = decoded
            .split_once(':')
            .ok_or_else(|| TokenError::new("invalid_client", "Malformed Basic credentials"))?;
        let decode = |s: &str| -> String {
            url::form_urlencoded::parse(format!("x={s}").as_bytes())
                .next()
                .map(|(_, v)| v.into_owned())
                .unwrap_or_default()
        };
        let id = decode(id);
        if let Some(body_id) = param(params, "client_id")
            && body_id != id
        {
            return Err(TokenError::new("invalid_client", "client_id mismatch"));
        }
        return Ok((id, Some(decode(secret)), true));
    }
    let id = param(params, "client_id")
        .ok_or_else(|| TokenError::new("invalid_client", "client_id is required"))?;
    Ok((
        id.to_string(),
        param(params, "client_secret").map(str::to_string),
        false,
    ))
}

fn authenticate_client(
    svc: &AuthService,
    headers: &HeaderMap,
    params: &HashMap<String, String>,
) -> Result<String, TokenError> {
    let (client_id, secret, used_basic) = client_credentials(headers, params)?;
    let invalid = |description| TokenError {
        basic_challenge: used_basic,
        ..TokenError::new("invalid_client", description)
    };
    let keys = &svc.config().sealing_keys;
    let registration: ClientRegistration = keys
        .open(Purpose::Client, &client_id)
        .map_err(|_| invalid("Unknown or expired client; register again"))?;
    if registration.auth_method != TokenAuthMethod::None {
        let expected = keys
            .derive_for_token(CLIENT_SECRET_LABEL, &client_id)
            .ok_or_else(|| invalid("Unknown client"))?;
        let given = secret.ok_or_else(|| invalid("client_secret is required"))?;
        if !ct_eq(given.as_bytes(), expected.as_bytes()) {
            return Err(invalid("Client authentication failed"));
        }
    }
    Ok(fingerprint(&client_id))
}

async fn token(State(svc): State<AuthService>, headers: HeaderMap, body: Bytes) -> Response {
    match token_inner(&svc, &headers, &body).await {
        Ok(response) => response,
        Err(err) => err.into_response(),
    }
}

async fn token_inner(
    svc: &AuthService,
    headers: &HeaderMap,
    body: &[u8],
) -> Result<Response, TokenError> {
    let params = parse_params(body)
        .map_err(|_| TokenError::new("invalid_request", "A parameter is repeated"))?;
    let client_fp = authenticate_client(svc, headers, &params)?;
    match param(&params, "grant_type") {
        Some("authorization_code") => exchange_code(svc, &params, &client_fp),
        Some("refresh_token") => refresh(svc, &params, &client_fp).await,
        None => Err(TokenError::new("invalid_request", "grant_type is required")),
        Some(_) => Err(TokenError::new(
            "unsupported_grant_type",
            "Supported grant types: authorization_code, refresh_token",
        )),
    }
}

fn exchange_code(
    svc: &AuthService,
    params: &HashMap<String, String>,
    client_fp: &str,
) -> Result<Response, TokenError> {
    let c = svc.config();
    let code = param(params, "code")
        .ok_or_else(|| TokenError::new("invalid_request", "code is required"))?;
    let verifier = param(params, "code_verifier")
        .ok_or_else(|| TokenError::new("invalid_request", "code_verifier is required"))?;
    let claims: CodeClaims = c
        .sealing_keys
        .open(Purpose::Code, code)
        .map_err(|e| match e {
            SealError::Expired => TokenError::new("invalid_grant", "The code expired"),
            _ => TokenError::new("invalid_grant", "The code is invalid"),
        })?;
    if !ct_eq(claims.grant.client_id.as_bytes(), client_fp.as_bytes()) {
        return Err(TokenError::new(
            "invalid_grant",
            "The code was issued to another client",
        ));
    }
    if let Some(uri) = param(params, "redirect_uri")
        && uri != claims.redirect_uri
    {
        return Err(TokenError::new(
            "invalid_grant",
            "redirect_uri does not match",
        ));
    }
    if !is_pkce_value(verifier)
        || !ct_eq(s256(verifier).as_bytes(), claims.code_challenge.as_bytes())
    {
        return Err(TokenError::new("invalid_grant", "PKCE verification failed"));
    }
    check_resource(svc, params, &claims.grant.resource)?;
    issue(svc, claims.grant)
}

fn check_resource(
    svc: &AuthService,
    params: &HashMap<String, String>,
    bound: &str,
) -> Result<(), TokenError> {
    match param(params, "resource") {
        None => Ok(()),
        Some(r) => match resolve_resource(svc, Some(r)) {
            Ok(res) if res == bound => Ok(()),
            _ => Err(TokenError::new(
                "invalid_target",
                "resource does not match the grant",
            )),
        },
    }
}

async fn refresh(
    svc: &AuthService,
    params: &HashMap<String, String>,
    client_fp: &str,
) -> Result<Response, TokenError> {
    let c = svc.config();
    let token = param(params, "refresh_token")
        .ok_or_else(|| TokenError::new("invalid_request", "refresh_token is required"))?;
    let mut claims: GrantClaims =
        c.sealing_keys
            .open(Purpose::Refresh, token)
            .map_err(|e| match e {
                SealError::Expired => TokenError::new("invalid_grant", "The refresh token expired"),
                _ => TokenError::new("invalid_grant", "The refresh token is invalid"),
            })?;
    if !ct_eq(claims.client_id.as_bytes(), client_fp.as_bytes()) {
        return Err(TokenError::new(
            "invalid_grant",
            "The refresh token was issued to another client",
        ));
    }
    check_resource(svc, params, &claims.resource)?;
    if let Some(requested) = param(params, "scope") {
        let granted: Vec<&str> = claims.scope.split_whitespace().collect();
        let mut narrowed: Vec<&str> = Vec::new();
        for s in requested.split_whitespace() {
            if !granted.contains(&s) {
                return Err(TokenError::new(
                    "invalid_scope",
                    "Requested scope exceeds the grant",
                ));
            }
            if !narrowed.contains(&s) {
                narrowed.push(s);
            }
        }
        if !narrowed.is_empty() {
            claims.scope = narrowed.join(" ");
        }
    }
    // Refresh at the provider: confirms the learner has not revoked access,
    // picks up a rotated provider refresh token, and primes the access token
    // cache for the next hour of tool calls.
    let fresh = svc
        .provider_client()
        .refresh(claims.provider, &claims.refresh_token)
        .await
        .map_err(|e| match e {
            ProviderError::Revoked | ProviderError::NotConfigured(_) => {
                TokenError::new("invalid_grant", "Storage access was revoked; sign in again")
            }
            ProviderError::Unavailable(_) => TokenError::new(
                "temporarily_unavailable",
                "The storage provider is unavailable",
            ),
            ProviderError::Protocol(_) => {
                TokenError::new("server_error", "The storage provider refresh failed")
            }
        })?;
    claims.provider_access_token = cache_access_token(svc, &fresh);
    if let Some(rotated) = fresh.refresh_token {
        claims.refresh_token = rotated;
    }
    issue(svc, claims)
}

fn issue(svc: &AuthService, claims: GrantClaims) -> Result<Response, TokenError> {
    let c = svc.config();
    let keys = &c.sealing_keys;
    let server = || TokenError::new("server_error", "Could not issue tokens");
    let access = keys
        .seal(Purpose::Access, &claims, c.ttls.access)
        .map_err(|_| server())?;
    let refresh_claims = GrantClaims {
        provider_access_token: None,
        ..claims
    };
    let refresh = keys
        .seal(Purpose::Refresh, &refresh_claims, c.ttls.refresh)
        .map_err(|_| server())?;
    let body = TokenResponse {
        access_token: access,
        token_type: "Bearer",
        expires_in: c.ttls.access.as_secs(),
        refresh_token: refresh,
        scope: refresh_claims.scope,
    };
    let value = serde_json::to_value(body).map_err(|_| server())?;
    Ok(no_store_json(StatusCode::OK, value))
}

// ---------------------------------------------------------------------------
// Helpers

fn no_store_json(status: StatusCode, body: Value) -> Response {
    let mut response = (status, Json(body)).into_response();
    let headers = response.headers_mut();
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
    response
}

fn server_error() -> Response {
    no_store_json(
        StatusCode::INTERNAL_SERVER_ERROR,
        json!({"error": "server_error"}),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redirect_uri_rules() {
        assert!(validate_redirect_uri("https://claude.ai/api/mcp/auth_callback").is_ok());
        assert!(validate_redirect_uri("http://localhost:6274/oauth/callback").is_ok());
        assert!(validate_redirect_uri("http://127.0.0.1:33418/").is_ok());
        assert!(validate_redirect_uri("http://[::1]:8080/cb").is_ok());
        assert!(validate_redirect_uri("http://example.com/cb").is_err());
        assert!(validate_redirect_uri("http://localhost.evil.com/cb").is_err());
        assert!(validate_redirect_uri("https://a.example/cb#frag").is_err());
        assert!(validate_redirect_uri("https://user:pw@a.example/cb").is_err());
        assert!(validate_redirect_uri("javascript:alert(1)").is_err());
        assert!(validate_redirect_uri("myapp://cb").is_err());
        assert!(validate_redirect_uri("/relative").is_err());
    }

    #[test]
    fn pkce_helpers() {
        // RFC 7636 appendix B.
        assert_eq!(
            s256("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"),
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
        );
        assert!(is_pkce_value("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"));
        assert!(!is_pkce_value("short"));
        assert!(!is_pkce_value(&"a".repeat(129)));
        assert!(!is_pkce_value(&format!("{}+", "a".repeat(43))));
    }

    #[test]
    fn repeated_params_are_rejected() {
        assert!(parse_params(b"a=1&b=2").is_ok());
        assert!(parse_params(b"a=1&a=2").is_err());
    }

    #[test]
    fn cookie_parsing() {
        let mut h = HeaderMap::new();
        h.insert(
            header::COOKIE,
            HeaderValue::from_static("x=1; cogniedufy_authz=abc; y=2"),
        );
        assert_eq!(cookie_value(&h, BROWSER_COOKIE), Some("abc"));
        assert_eq!(cookie_value(&h, "z"), None);
    }
}
