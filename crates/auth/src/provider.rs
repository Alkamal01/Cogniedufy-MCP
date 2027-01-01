//! Storage providers (Google Drive, Dropbox, OneDrive): authorize URLs,
//! app-folder scopes, code exchange, refresh, and account identity.
//!
//! Nothing here logs tokens or provider responses. Errors carry HTTP status
//! codes and OAuth error codes only, never response bodies.

use std::collections::HashMap;
use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::{DateTime, TimeDelta, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use url::Url;

use crate::grant::Grant;

/// How long before expiry a cached provider access token is considered stale.
const ACCESS_TOKEN_MARGIN_SECS: i64 = 120;
/// Used when a provider omits `expires_in`.
const DEFAULT_EXPIRES_IN_SECS: i64 = 3600;
/// Timeout for each provider HTTP call.
const HTTP_TIMEOUT: Duration = Duration::from_secs(15);

/// A storage provider the learner can sign in with.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ProviderKind {
    /// Google Drive, `drive.appdata` (hidden app data folder).
    Google,
    /// Dropbox, an app-folder app.
    Dropbox,
    /// Microsoft OneDrive, `Files.ReadWrite.AppFolder`, common tenant.
    Microsoft,
}

impl ProviderKind {
    /// All providers, in the order they are offered to the learner.
    pub const ALL: [ProviderKind; 3] = [
        ProviderKind::Google,
        ProviderKind::Dropbox,
        ProviderKind::Microsoft,
    ];

    /// Path and configuration identifier: `google`, `dropbox`, `microsoft`.
    pub fn as_str(self) -> &'static str {
        match self {
            ProviderKind::Google => "google",
            ProviderKind::Dropbox => "dropbox",
            ProviderKind::Microsoft => "microsoft",
        }
    }

    /// Parses an identifier; `onedrive` is accepted for Microsoft.
    pub fn parse(text: &str) -> Option<Self> {
        match text.trim().to_ascii_lowercase().as_str() {
            "google" | "gdrive" | "google-drive" => Some(ProviderKind::Google),
            "dropbox" => Some(ProviderKind::Dropbox),
            "microsoft" | "onedrive" => Some(ProviderKind::Microsoft),
            _ => None,
        }
    }

    /// Name shown to the learner.
    pub fn display_name(self) -> &'static str {
        match self {
            ProviderKind::Google => "Google Drive",
            ProviderKind::Dropbox => "Dropbox",
            ProviderKind::Microsoft => "OneDrive",
        }
    }

    /// Scopes requested at the provider: app-folder access plus identity.
    pub fn scopes(self) -> &'static [&'static str] {
        match self {
            ProviderKind::Google => &[
                "openid",
                "email",
                "https://www.googleapis.com/auth/drive.appdata",
            ],
            // App-folder access is a property of the Dropbox app itself; these
            // scopes only let it list, read and write inside that folder.
            ProviderKind::Dropbox => &[
                "files.metadata.read",
                "files.content.read",
                "files.content.write",
            ],
            ProviderKind::Microsoft => &[
                "Files.ReadWrite.AppFolder",
                "offline_access",
                "openid",
                "email",
            ],
        }
    }

    /// Provider-specific authorize parameters that ask for a refresh token.
    fn extra_authorize_params(self) -> &'static [(&'static str, &'static str)] {
        match self {
            ProviderKind::Google => &[("access_type", "offline"), ("prompt", "consent")],
            ProviderKind::Dropbox => &[("token_access_type", "offline")],
            ProviderKind::Microsoft => &[("response_mode", "query")],
        }
    }

    /// Production endpoints.
    pub fn default_endpoints(self) -> ProviderEndpoints {
        let (authorize, token, userinfo) = match self {
            ProviderKind::Google => (
                "https://accounts.google.com/o/oauth2/v2/auth",
                "https://oauth2.googleapis.com/token",
                Some("https://openidconnect.googleapis.com/v1/userinfo"),
            ),
            ProviderKind::Dropbox => (
                "https://www.dropbox.com/oauth2/authorize",
                "https://api.dropboxapi.com/oauth2/token",
                None,
            ),
            ProviderKind::Microsoft => (
                "https://login.microsoftonline.com/common/oauth2/v2.0/authorize",
                "https://login.microsoftonline.com/common/oauth2/v2.0/token",
                Some("https://graph.microsoft.com/oidc/userinfo"),
            ),
        };
        ProviderEndpoints {
            authorize_url: authorize.to_string(),
            token_url: token.to_string(),
            userinfo_url: userinfo.map(str::to_string),
        }
    }
}

impl fmt::Display for ProviderKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Provider OAuth endpoints. Injectable so tests can point at a local mock.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProviderEndpoints {
    /// Browser-facing authorization endpoint.
    pub authorize_url: String,
    /// Token endpoint (code exchange and refresh).
    pub token_url: String,
    /// OpenID userinfo endpoint, used only when the token response carries
    /// no usable account id.
    pub userinfo_url: Option<String>,
}

impl ProviderEndpoints {
    /// Endpoints under a single base URL: `<base>/<kind>/authorize`,
    /// `<base>/<kind>/token`, `<base>/<kind>/userinfo`. Meant for mocks.
    pub fn under_base(kind: ProviderKind, base: &str) -> Self {
        let base = base.trim_end_matches('/');
        let k = kind.as_str();
        ProviderEndpoints {
            authorize_url: format!("{base}/{k}/authorize"),
            token_url: format!("{base}/{k}/token"),
            userinfo_url: Some(format!("{base}/{k}/userinfo")),
        }
    }
}

/// Credentials and endpoints for one enabled provider.
#[derive(Clone)]
pub struct ProviderConfig {
    /// Which provider.
    pub kind: ProviderKind,
    /// OAuth client id (Dropbox: app key).
    pub client_id: String,
    /// OAuth client secret (Dropbox: app secret). Never logged.
    pub client_secret: String,
    /// Endpoints, normally [`ProviderKind::default_endpoints`].
    pub endpoints: ProviderEndpoints,
}

impl ProviderConfig {
    /// A provider with production endpoints.
    pub fn new(
        kind: ProviderKind,
        client_id: impl Into<String>,
        client_secret: impl Into<String>,
    ) -> Self {
        ProviderConfig {
            kind,
            client_id: client_id.into(),
            client_secret: client_secret.into(),
            endpoints: kind.default_endpoints(),
        }
    }
}

impl fmt::Debug for ProviderConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProviderConfig")
            .field("kind", &self.kind)
            .field("client_id", &self.client_id)
            .field("client_secret", &"<redacted>")
            .field("endpoints", &self.endpoints)
            .finish()
    }
}

/// A provider access token sealed inside an MCP access token so most tool
/// calls need no provider round trip.
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CachedAccessToken {
    /// The provider access token.
    pub token: String,
    /// When the provider said it expires.
    pub expires_at: DateTime<Utc>,
}

impl fmt::Debug for CachedAccessToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CachedAccessToken")
            .field("token", &"<redacted>")
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

/// A short-lived provider access token for one tool call.
#[derive(Clone)]
pub struct AccessToken {
    /// Bearer token for the provider's storage API.
    pub token: String,
    /// When it expires.
    pub expires_at: DateTime<Utc>,
    /// Set when the provider rotated the refresh token during this call.
    ///
    /// The connector is stateless, so it cannot persist this value. The old
    /// refresh token keeps working at Google, Microsoft and Dropbox until it
    /// expires or is revoked, and the authorization server refreshes at the
    /// provider on every MCP refresh and seals the newest provider refresh
    /// token into the new MCP tokens. Connectors may ignore this field; it is
    /// exposed so a future storage-backed deployment can keep it.
    pub rotated_refresh_token: Option<String>,
}

impl AccessToken {
    /// The bearer token.
    pub fn as_str(&self) -> &str {
        &self.token
    }
}

impl fmt::Debug for AccessToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AccessToken")
            .field("token", &"<redacted>")
            .field("expires_at", &self.expires_at)
            .field(
                "rotated_refresh_token",
                &self.rotated_refresh_token.is_some(),
            )
            .finish()
    }
}

/// Tokens returned by a provider token endpoint.
#[derive(Clone)]
pub struct ProviderTokens {
    /// Access token.
    pub access_token: String,
    /// Access token expiry.
    pub expires_at: DateTime<Utc>,
    /// Refresh token, when the provider issued (or rotated) one.
    pub refresh_token: Option<String>,
    /// Stable account id when the response identifies the account.
    pub account_id: Option<String>,
    /// Email address the provider states it has verified (Google only).
    pub verified_email: Option<String>,
}

impl fmt::Debug for ProviderTokens {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProviderTokens")
            .field("access_token", &"<redacted>")
            .field("expires_at", &self.expires_at)
            .field(
                "refresh_token",
                &self.refresh_token.as_ref().map(|_| "<redacted>"),
            )
            .field("account_id", &self.account_id.is_some())
            .field("verified_email", &self.verified_email.is_some())
            .finish()
    }
}

/// Errors talking to a provider.
#[derive(Debug, thiserror::Error, Clone, PartialEq, Eq)]
pub enum ProviderError {
    /// The provider rejected the grant (`invalid_grant`): the learner revoked
    /// access, the refresh token expired, or a code was bad. The connector
    /// should answer 401 so the chatbot asks the learner to reconnect.
    #[error("storage access was revoked or expired")]
    Revoked,
    /// The provider is not enabled in this deployment.
    #[error("provider {0} is not enabled")]
    NotConfigured(ProviderKind),
    /// Network error, timeout, rate limit or 5xx. Worth retrying later.
    #[error("provider unavailable: {0}")]
    Unavailable(String),
    /// Unexpected response (misconfiguration, missing fields).
    #[error("provider protocol error: {0}")]
    Protocol(String),
}

/// HTTP client for the enabled providers.
#[derive(Clone)]
pub struct ProviderClient {
    http: reqwest::Client,
    providers: Arc<HashMap<ProviderKind, ProviderConfig>>,
    public_base_url: Arc<str>,
}

impl fmt::Debug for ProviderClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProviderClient")
            .field("providers", &self.enabled())
            .field("public_base_url", &self.public_base_url)
            .finish_non_exhaustive()
    }
}

impl ProviderClient {
    /// Builds a client. `public_base_url` is this server's origin; provider
    /// redirect URIs are `<public_base_url>/callback/<provider>`.
    pub fn new(providers: Vec<ProviderConfig>, public_base_url: &str) -> Self {
        let http = reqwest::Client::builder()
            .timeout(HTTP_TIMEOUT)
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap_or_default();
        Self::with_http_client(http, providers, public_base_url)
    }

    /// Builds a client around an existing `reqwest::Client`.
    pub fn with_http_client(
        http: reqwest::Client,
        providers: Vec<ProviderConfig>,
        public_base_url: &str,
    ) -> Self {
        ProviderClient {
            http,
            providers: Arc::new(providers.into_iter().map(|p| (p.kind, p)).collect()),
            public_base_url: Arc::from(public_base_url.trim_end_matches('/')),
        }
    }

    /// Enabled providers in display order.
    pub fn enabled(&self) -> Vec<ProviderKind> {
        ProviderKind::ALL
            .into_iter()
            .filter(|k| self.providers.contains_key(k))
            .collect()
    }

    /// Whether `kind` is enabled.
    pub fn is_enabled(&self, kind: ProviderKind) -> bool {
        self.providers.contains_key(&kind)
    }

    fn config(&self, kind: ProviderKind) -> Result<&ProviderConfig, ProviderError> {
        self.providers
            .get(&kind)
            .ok_or(ProviderError::NotConfigured(kind))
    }

    /// The redirect URI registered at the provider.
    pub fn redirect_uri(&self, kind: ProviderKind) -> String {
        format!("{}/callback/{}", self.public_base_url, kind.as_str())
    }

    /// The provider consent URL for a sealed `state` and a PKCE challenge.
    pub(crate) fn authorize_url(
        &self,
        kind: ProviderKind,
        state: &str,
        code_challenge: &str,
    ) -> Result<String, ProviderError> {
        let cfg = self.config(kind)?;
        let mut url = Url::parse(&cfg.endpoints.authorize_url)
            .map_err(|_| ProviderError::Protocol("bad authorize url".into()))?;
        {
            let mut q = url.query_pairs_mut();
            q.append_pair("response_type", "code")
                .append_pair("client_id", &cfg.client_id)
                .append_pair("redirect_uri", &self.redirect_uri(kind))
                .append_pair("scope", &kind.scopes().join(" "))
                .append_pair("state", state)
                .append_pair("code_challenge", code_challenge)
                .append_pair("code_challenge_method", "S256");
            for (k, v) in kind.extra_authorize_params() {
                q.append_pair(k, v);
            }
        }
        Ok(url.into())
    }

    /// Exchanges a provider authorization code and resolves the account id.
    pub(crate) async fn exchange_code(
        &self,
        kind: ProviderKind,
        code: &str,
        code_verifier: &str,
    ) -> Result<ProviderTokens, ProviderError> {
        let cfg = self.config(kind)?;
        let redirect_uri = self.redirect_uri(kind);
        let form = [
            ("grant_type", "authorization_code"),
            ("code", code),
            ("redirect_uri", redirect_uri.as_str()),
            ("client_id", cfg.client_id.as_str()),
            ("client_secret", cfg.client_secret.as_str()),
            ("code_verifier", code_verifier),
        ];
        let raw = self.post_token(cfg, &form).await?;
        let mut tokens = parse_tokens(cfg, &raw)?;
        if tokens.account_id.is_none() {
            tokens.account_id = self.userinfo_subject(cfg, &tokens.access_token).await?;
        }
        if tokens.account_id.is_none() {
            return Err(ProviderError::Protocol("no account id".into()));
        }
        Ok(tokens)
    }

    /// Refreshes at the provider unconditionally.
    pub async fn refresh(
        &self,
        kind: ProviderKind,
        refresh_token: &str,
    ) -> Result<ProviderTokens, ProviderError> {
        let cfg = self.config(kind)?;
        let scope = kind.scopes().join(" ");
        let mut form = vec![
            ("grant_type", "refresh_token"),
            ("refresh_token", refresh_token),
            ("client_id", cfg.client_id.as_str()),
            ("client_secret", cfg.client_secret.as_str()),
        ];
        if kind == ProviderKind::Microsoft {
            form.push(("scope", scope.as_str()));
        }
        let raw = self.post_token(cfg, &form).await?;
        parse_tokens(cfg, &raw)
    }

    /// Returns a provider access token for a tool call: the one sealed in the
    /// MCP access token when it is still valid for at least two minutes,
    /// otherwise a fresh one from the provider's refresh grant.
    ///
    /// `invalid_grant` from the provider becomes [`ProviderError::Revoked`].
    pub async fn access_token(&self, grant: &Grant) -> Result<AccessToken, ProviderError> {
        self.access_token_at(grant, Utc::now()).await
    }

    /// Like [`access_token`](Self::access_token) with an explicit clock value.
    pub async fn access_token_at(
        &self,
        grant: &Grant,
        now: DateTime<Utc>,
    ) -> Result<AccessToken, ProviderError> {
        if let Some(cached) = &grant.provider_access_token
            && cached.expires_at - TimeDelta::seconds(ACCESS_TOKEN_MARGIN_SECS) > now
        {
            return Ok(AccessToken {
                token: cached.token.clone(),
                expires_at: cached.expires_at,
                rotated_refresh_token: None,
            });
        }
        let fresh = self.refresh(grant.provider, &grant.refresh_token).await?;
        let rotated = fresh
            .refresh_token
            .filter(|new| new.as_str() != grant.refresh_token.as_str());
        Ok(AccessToken {
            token: fresh.access_token,
            expires_at: fresh.expires_at,
            rotated_refresh_token: rotated,
        })
    }

    async fn post_token(
        &self,
        cfg: &ProviderConfig,
        form: &[(&str, &str)],
    ) -> Result<Value, ProviderError> {
        let response = self
            .http
            .post(&cfg.endpoints.token_url)
            .header(reqwest::header::ACCEPT, "application/json")
            .form(form)
            .send()
            .await
            .map_err(|e| ProviderError::Unavailable(transport_error(&e)))?;
        let status = response.status();
        let body: Value = response.json().await.unwrap_or(Value::Null);
        if status.is_success() {
            return Ok(body);
        }
        let code = body.get("error").and_then(Value::as_str).unwrap_or("");
        tracing::warn!(
            provider = %cfg.kind,
            status = status.as_u16(),
            error = code,
            "provider token endpoint rejected request"
        );
        if code == "invalid_grant" {
            return Err(ProviderError::Revoked);
        }
        if status.is_server_error() || status.as_u16() == 429 {
            return Err(ProviderError::Unavailable(format!(
                "status {}",
                status.as_u16()
            )));
        }
        Err(ProviderError::Protocol(format!(
            "status {} {}",
            status.as_u16(),
            sanitize_code(code)
        )))
    }

    async fn userinfo_subject(
        &self,
        cfg: &ProviderConfig,
        access_token: &str,
    ) -> Result<Option<String>, ProviderError> {
        let Some(url) = &cfg.endpoints.userinfo_url else {
            return Ok(None);
        };
        let response = self
            .http
            .get(url)
            .bearer_auth(access_token)
            .send()
            .await
            .map_err(|e| ProviderError::Unavailable(transport_error(&e)))?;
        if !response.status().is_success() {
            return Err(ProviderError::Protocol(format!(
                "userinfo status {}",
                response.status().as_u16()
            )));
        }
        let body: Value = response
            .json()
            .await
            .map_err(|_| ProviderError::Protocol("userinfo not json".into()))?;
        Ok(string_field(&body, "sub"))
    }
}

fn transport_error(e: &reqwest::Error) -> String {
    if e.is_timeout() {
        "timeout".into()
    } else if e.is_connect() {
        "connect".into()
    } else {
        "transport".into()
    }
}

fn sanitize_code(code: &str) -> String {
    code.chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '_')
        .take(40)
        .collect()
}

fn string_field(v: &Value, key: &str) -> Option<String> {
    v.get(key)
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

fn parse_tokens(cfg: &ProviderConfig, raw: &Value) -> Result<ProviderTokens, ProviderError> {
    let access_token = string_field(raw, "access_token")
        .ok_or_else(|| ProviderError::Protocol("no access_token".into()))?;
    let expires_in = match raw.get("expires_in") {
        Some(Value::Number(n)) => n.as_i64(),
        Some(Value::String(s)) => s.parse().ok(),
        _ => None,
    }
    .filter(|n| *n > 0)
    .unwrap_or(DEFAULT_EXPIRES_IN_SECS);
    let id_token = raw.get("id_token").and_then(Value::as_str);
    let account_id = match cfg.kind {
        ProviderKind::Dropbox => string_field(raw, "account_id"),
        ProviderKind::Google | ProviderKind::Microsoft => {
            id_token.and_then(|jwt| id_token_subject(cfg, jwt))
        }
    };
    let verified_email = id_token.and_then(|jwt| id_token_verified_email(cfg, jwt));
    Ok(ProviderTokens {
        access_token,
        expires_at: Utc::now() + TimeDelta::seconds(expires_in),
        refresh_token: string_field(raw, "refresh_token"),
        account_id,
        verified_email,
    })
}

/// Reads the account id from an ID token received directly from the
/// provider's token endpoint over TLS. OpenID Connect Core 3.1.3.7 allows the
/// TLS server validation to stand in for signature validation in this case;
/// the audience is still checked.
fn id_token_claims(cfg: &ProviderConfig, jwt: &str) -> Option<Value> {
    let payload = jwt.split('.').nth(1)?;
    let bytes = URL_SAFE_NO_PAD.decode(payload.trim_end_matches('=')).ok()?;
    let claims: Value = serde_json::from_slice(&bytes).ok()?;
    let aud_ok = match claims.get("aud") {
        Some(Value::String(a)) => *a == cfg.client_id,
        Some(Value::Array(list)) => list.iter().any(|a| a.as_str() == Some(&cfg.client_id)),
        _ => false,
    };
    aud_ok.then_some(claims)
}

/// The ID token's email when the provider marks it verified. Only Google is
/// trusted: Microsoft's `email` claim is not verified by the platform, so
/// using it could let one account claim another person's invitation.
fn id_token_verified_email(cfg: &ProviderConfig, jwt: &str) -> Option<String> {
    if cfg.kind != ProviderKind::Google {
        return None;
    }
    let claims = id_token_claims(cfg, jwt)?;
    let verified = matches!(claims.get("email_verified"), Some(Value::Bool(true)))
        || claims.get("email_verified").and_then(Value::as_str) == Some("true");
    if !verified {
        return None;
    }
    string_field(&claims, "email").map(|e| e.trim().to_ascii_lowercase())
}

fn id_token_subject(cfg: &ProviderConfig, jwt: &str) -> Option<String> {
    let claims = id_token_claims(cfg, jwt)?;
    match cfg.kind {
        // `oid` is stable across applications for the same Microsoft account;
        // `sub` is pairwise per application. Either is stable for this app.
        ProviderKind::Microsoft => {
            string_field(&claims, "oid").or_else(|| string_field(&claims, "sub"))
        }
        _ => string_field(&claims, "sub"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg(kind: ProviderKind) -> ProviderConfig {
        ProviderConfig::new(kind, "client-1", "secret-1")
    }

    fn jwt(claims: Value) -> String {
        format!(
            "eyJhbGciOiJub25lIn0.{}.sig",
            URL_SAFE_NO_PAD.encode(claims.to_string())
        )
    }

    #[test]
    fn parse_kinds() {
        assert_eq!(
            ProviderKind::parse("onedrive"),
            Some(ProviderKind::Microsoft)
        );
        assert_eq!(ProviderKind::parse("Google"), Some(ProviderKind::Google));
        assert_eq!(ProviderKind::parse("box"), None);
        for k in ProviderKind::ALL {
            assert_eq!(ProviderKind::parse(k.as_str()), Some(k));
        }
    }

    #[test]
    fn authorize_url_has_app_folder_scopes_and_offline() {
        let client = ProviderClient::new(
            ProviderKind::ALL.into_iter().map(cfg).collect(),
            "https://connector.example/",
        );
        let g = client
            .authorize_url(ProviderKind::Google, "st", "ch")
            .unwrap();
        let g = Url::parse(&g).unwrap();
        let q: HashMap<_, _> = g.query_pairs().into_owned().collect();
        assert_eq!(
            q["scope"],
            "openid email https://www.googleapis.com/auth/drive.appdata"
        );
        assert_eq!(q["access_type"], "offline");
        assert_eq!(q["prompt"], "consent");
        assert_eq!(
            q["redirect_uri"],
            "https://connector.example/callback/google"
        );
        assert_eq!(q["code_challenge_method"], "S256");

        let d = client
            .authorize_url(ProviderKind::Dropbox, "st", "ch")
            .unwrap();
        assert!(d.contains("token_access_type=offline"));

        let m = client
            .authorize_url(ProviderKind::Microsoft, "st", "ch")
            .unwrap();
        let m = Url::parse(&m).unwrap();
        assert!(m.path().starts_with("/common/"));
        let q: HashMap<_, _> = m.query_pairs().into_owned().collect();
        assert_eq!(
            q["scope"],
            "Files.ReadWrite.AppFolder offline_access openid email"
        );
    }

    #[test]
    fn verified_email_only_from_google_when_verified() {
        let g = cfg(ProviderKind::Google);
        let m = cfg(ProviderKind::Microsoft);
        let ok = jwt(
            serde_json::json!({ "aud": "client-1", "sub": "g-1", "email": "Ada@Example.org", "email_verified": true }),
        );
        assert_eq!(
            id_token_verified_email(&g, &ok).as_deref(),
            Some("ada@example.org")
        );
        let unverified = jwt(
            serde_json::json!({ "aud": "client-1", "email": "ada@example.org", "email_verified": false }),
        );
        assert_eq!(id_token_verified_email(&g, &unverified), None);
        let wrong_aud = jwt(
            serde_json::json!({ "aud": "other", "email": "ada@example.org", "email_verified": true }),
        );
        assert_eq!(id_token_verified_email(&g, &wrong_aud), None);
        assert_eq!(id_token_verified_email(&m, &ok), None);
    }

    #[test]
    fn id_token_subject_checks_audience() {
        let g = cfg(ProviderKind::Google);
        let ok = jwt(serde_json::json!({"sub": "g-1", "aud": "client-1"}));
        assert_eq!(id_token_subject(&g, &ok).as_deref(), Some("g-1"));
        let wrong = jwt(serde_json::json!({"sub": "g-1", "aud": "other"}));
        assert_eq!(id_token_subject(&g, &wrong), None);
        let m = cfg(ProviderKind::Microsoft);
        let ms = jwt(serde_json::json!({"sub": "pairwise", "oid": "oid-1", "aud": ["client-1"]}));
        assert_eq!(id_token_subject(&m, &ms).as_deref(), Some("oid-1"));
        assert_eq!(id_token_subject(&m, "not-a-jwt"), None);
    }

    #[test]
    fn parse_tokens_reads_dropbox_account_and_string_expiry() {
        let d = cfg(ProviderKind::Dropbox);
        let raw = serde_json::json!({
            "access_token": "sl.x", "expires_in": "14400", "account_id": "dbid:1"
        });
        let t = parse_tokens(&d, &raw).unwrap();
        assert_eq!(t.account_id.as_deref(), Some("dbid:1"));
        assert!(t.refresh_token.is_none());
        let secs = (t.expires_at - Utc::now()).num_seconds();
        assert!((14300..=14400).contains(&secs));
        assert!(parse_tokens(&d, &serde_json::json!({})).is_err());
    }

    #[test]
    fn debug_output_is_redacted() {
        let t = AccessToken {
            token: "secret-token".into(),
            expires_at: Utc::now(),
            rotated_refresh_token: Some("rt".into()),
        };
        assert!(!format!("{t:?}").contains("secret-token"));
        assert!(!format!("{:?}", cfg(ProviderKind::Google)).contains("secret-1"));
    }
}
