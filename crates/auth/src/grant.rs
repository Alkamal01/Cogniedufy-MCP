//! The learner's storage grant as carried by MCP access tokens, and bearer
//! authentication for the MCP endpoint.

use std::fmt;

use axum::Json;
use axum::extract::{FromRequestParts, Request, State};
use axum::http::request::Parts;
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::provider::{CachedAccessToken, ProviderKind};
use crate::service::AuthService;

/// A storage grant opened from an MCP access token.
///
/// Holds the provider refresh token; keep it in memory for the duration of
/// one request and never log it (`Debug` redacts secrets).
#[derive(Clone)]
pub struct Grant {
    /// Storage provider.
    pub provider: ProviderKind,
    /// Provider refresh token.
    pub refresh_token: String,
    /// Stable account id at the provider (Google `sub`, Dropbox `account_id`,
    /// Microsoft `oid` or `sub`). Use it to key per-learner caches or logs
    /// after hashing; it is not secret but it is personal data.
    pub account_id: String,
    /// Fingerprint of the OAuth client the grant was issued to: base64url
    /// SHA-256 of the sealed client id (client ids themselves are long).
    pub client_id: String,
    /// Granted MCP scopes, space separated.
    pub scope: String,
    /// Resource (RFC 8707) the token is bound to: the MCP endpoint URL.
    pub resource: String,
    /// When this access token was issued.
    pub issued_at: DateTime<Utc>,
    /// When this access token expires.
    pub expires_at: DateTime<Utc>,
    /// Provider access token cached at issuance, if it was small enough.
    pub provider_access_token: Option<CachedAccessToken>,
    /// Email the provider verified at sign-in (Google only), lowercased.
    pub verified_email: Option<String>,
}

impl Grant {
    /// Whether `scope` is among the granted scopes.
    pub fn has_scope(&self, scope: &str) -> bool {
        self.scope.split_whitespace().any(|s| s == scope)
    }
}

impl fmt::Debug for Grant {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Grant")
            .field("provider", &self.provider)
            .field("refresh_token", &"<redacted>")
            .field("account_id", &"<redacted>")
            .field(
                "verified_email",
                &self.verified_email.as_ref().map(|_| "<redacted>"),
            )
            .field("client_id", &self.client_id)
            .field("scope", &self.scope)
            .field("resource", &self.resource)
            .field("issued_at", &self.issued_at)
            .field("expires_at", &self.expires_at)
            .field("provider_access_token", &self.provider_access_token)
            .finish()
    }
}

/// The value sealed in MCP access and refresh tokens (and, with the PKCE and
/// redirect fields, in authorization codes). Field names are short because
/// they end up in bearer headers.
#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct GrantClaims {
    #[serde(rename = "p")]
    pub provider: ProviderKind,
    #[serde(rename = "rt")]
    pub refresh_token: String,
    #[serde(rename = "a")]
    pub account_id: String,
    #[serde(rename = "c")]
    pub client_id: String,
    #[serde(rename = "s")]
    pub scope: String,
    #[serde(rename = "r")]
    pub resource: String,
    /// Unix time of the learner's consent; survives refreshes.
    #[serde(rename = "t")]
    pub auth_time: i64,
    #[serde(rename = "pat", default, skip_serializing_if = "Option::is_none")]
    pub provider_access_token: Option<CachedAccessToken>,
    #[serde(rename = "e", default, skip_serializing_if = "Option::is_none")]
    pub verified_email: Option<String>,
}

impl GrantClaims {
    pub(crate) fn into_grant(self, issued_at: DateTime<Utc>, expires_at: DateTime<Utc>) -> Grant {
        Grant {
            provider: self.provider,
            refresh_token: self.refresh_token,
            account_id: self.account_id,
            client_id: self.client_id,
            scope: self.scope,
            resource: self.resource,
            issued_at,
            expires_at,
            provider_access_token: self.provider_access_token,
            verified_email: self.verified_email,
        }
    }
}

/// Why a request to the MCP endpoint is not authorized.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum AuthError {
    /// No `Authorization: Bearer` header.
    #[error("missing bearer token")]
    MissingToken,
    /// Not a token this server issued, tampered with, sealed for another
    /// purpose, or bound to another resource.
    #[error("invalid access token")]
    InvalidToken,
    /// The access token expired; the client should refresh.
    #[error("access token expired")]
    ExpiredToken,
    /// The provider says the storage grant was revoked; the learner must
    /// reconnect. Produced by the connector from
    /// [`ProviderError::Revoked`](crate::ProviderError::Revoked).
    #[error("storage access revoked")]
    Revoked,
}

impl AuthError {
    fn description(&self) -> &'static str {
        match self {
            AuthError::MissingToken => "Authorization required",
            AuthError::InvalidToken => "The access token is invalid",
            AuthError::ExpiredToken => "The access token expired",
            AuthError::Revoked => "Storage access was revoked; sign in again",
        }
    }
}

/// Builds the `WWW-Authenticate` challenge for `err`.
pub(crate) fn challenge(resource_metadata_url: &str, scope: &str, err: &AuthError) -> String {
    let mut value = format!(r#"Bearer resource_metadata="{resource_metadata_url}""#);
    if !scope.is_empty() {
        value.push_str(&format!(r#", scope="{scope}""#));
    }
    if *err != AuthError::MissingToken {
        value.push_str(&format!(
            r#", error="invalid_token", error_description="{}""#,
            err.description()
        ));
    }
    value
}

pub(crate) fn unauthorized_response(challenge: String, err: &AuthError) -> Response {
    let mut response = (
        StatusCode::UNAUTHORIZED,
        Json(serde_json::json!({
            "error": if *err == AuthError::MissingToken { "unauthorized" } else { "invalid_token" },
            "error_description": err.description(),
        })),
    )
        .into_response();
    if let Ok(value) = HeaderValue::from_str(&challenge) {
        response
            .headers_mut()
            .insert(header::WWW_AUTHENTICATE, value);
    }
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

/// Extracts the bearer token from an `Authorization` header.
pub fn bearer_token(headers: &HeaderMap) -> Option<&str> {
    let value = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    let (scheme, token) = value.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("bearer") {
        return None;
    }
    let token = token.trim();
    (!token.is_empty()).then_some(token)
}

/// Axum middleware: authenticates the bearer token, inserts the [`Grant`]
/// into request extensions, or answers 401 with
/// `WWW-Authenticate: Bearer resource_metadata="..."`.
///
/// ```ignore
/// let mcp = Router::new()
///     .route("/mcp", post(handle_mcp))
///     .route_layer(axum::middleware::from_fn_with_state(auth.clone(), require_grant));
/// let app = auth.router().merge(mcp);
/// ```
pub async fn require_grant(
    State(service): State<AuthService>,
    mut request: Request,
    next: Next,
) -> Response {
    match service.authenticate_headers(request.headers()) {
        Ok(grant) => {
            request.extensions_mut().insert(grant);
            next.run(request).await
        }
        Err(err) => service.unauthorized(&err),
    }
}

/// Extracting a [`Grant`] in a handler requires the [`require_grant`]
/// middleware on the route. Without it the extractor answers 500.
impl<S: Send + Sync> FromRequestParts<S> for Grant {
    type Rejection = Response;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        parts.extensions.get::<Grant>().cloned().ok_or_else(|| {
            tracing::error!("Grant extractor used without the require_grant middleware");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bearer_parsing() {
        let mut h = HeaderMap::new();
        assert_eq!(bearer_token(&h), None);
        h.insert(
            header::AUTHORIZATION,
            HeaderValue::from_static("Bearer abc"),
        );
        assert_eq!(bearer_token(&h), Some("abc"));
        h.insert(
            header::AUTHORIZATION,
            HeaderValue::from_static("bearer  abc "),
        );
        assert_eq!(bearer_token(&h), Some("abc"));
        h.insert(header::AUTHORIZATION, HeaderValue::from_static("Basic abc"));
        assert_eq!(bearer_token(&h), None);
        h.insert(header::AUTHORIZATION, HeaderValue::from_static("Bearer "));
        assert_eq!(bearer_token(&h), None);
    }

    #[test]
    fn challenge_shapes() {
        let url = "https://c.example/.well-known/oauth-protected-resource/mcp";
        assert_eq!(
            challenge(url, "learner", &AuthError::MissingToken),
            format!(r#"Bearer resource_metadata="{url}", scope="learner""#)
        );
        let expired = challenge(url, "learner", &AuthError::ExpiredToken);
        assert!(expired.contains(r#"error="invalid_token""#));
    }
}
