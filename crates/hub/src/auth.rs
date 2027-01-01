//! Hub authentication.
//!
//! A request carries `Authorization: Bearer <token>`. Two token forms:
//!
//! 1. **Signed request** (built in): `cgsig1.<claims>.<signature>`, both
//!    parts unpadded base64url. `claims` is the JCS JSON of
//!    [`RequestClaims`]; the signature is Ed25519 over
//!    `"cogniedufy-request-v1\n" || claims bytes`. The hub checks the
//!    method, path (with query), body SHA-256, a ±5 minute clock window and
//!    nonce uniqueness. The key is either a member's `ed25519` identity, or
//!    a trusted connector key acting for the learner named in `subject`.
//! 2. Anything else goes to the deployment's [`Authenticator`] (for example
//!    OIDC ID tokens from Google Workspace or Microsoft 365, or NIP-98 for
//!    Nostr keys), which returns a [`VerifiedIdentity`].

use async_trait::async_trait;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::Mutex;

use crate::canonical::to_canonical_bytes;
use crate::model::Identity;
use crate::signing::{KeyId, SigningKey, sha256_hex, verify_bytes};

const REQUEST_CONTEXT: &[u8] = b"cogniedufy-request-v1\n";
/// Prefix of signed-request bearer tokens.
pub const SIGNED_REQUEST_PREFIX: &str = "cgsig1.";
/// Accepted clock skew for signed requests, in seconds.
pub const MAX_SKEW_SECS: i64 = 300;

/// An identity proven by an authenticator.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct VerifiedIdentity {
    /// The proven identity.
    pub identity: Identity,
    /// An email address the authenticator verified, used to bind pending
    /// `email` member entries on first sign-in.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verified_email: Option<String>,
}

/// Authentication failure.
#[derive(Debug, thiserror::Error)]
pub enum AuthError {
    /// No or malformed credentials.
    #[error("invalid credentials")]
    Invalid,
    /// Credentials are valid but expired or replayed.
    #[error("stale credentials")]
    Stale,
    /// The authenticator backend failed.
    #[error("authenticator unavailable")]
    Unavailable,
}

/// Pluggable bearer authentication supplied by the deployment.
#[async_trait]
pub trait Authenticator: Send + Sync {
    /// Returns the identity proven by `bearer`, `Ok(None)` if this
    /// authenticator does not recognise the token form.
    async fn authenticate(&self, bearer: &str) -> Result<Option<VerifiedIdentity>, AuthError>;
}

/// Rejects every non-signed bearer.
pub struct NoAuthenticator;

#[async_trait]
impl Authenticator for NoAuthenticator {
    async fn authenticate(&self, _bearer: &str) -> Result<Option<VerifiedIdentity>, AuthError> {
        Ok(None)
    }
}

/// Fixed token table, for tests and local development.
#[derive(Default)]
pub struct StaticAuthenticator {
    tokens: HashMap<String, VerifiedIdentity>,
}

impl StaticAuthenticator {
    /// Empty table.
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds a token.
    pub fn with(mut self, token: impl Into<String>, identity: VerifiedIdentity) -> Self {
        self.tokens.insert(token.into(), identity);
        self
    }
}

#[async_trait]
impl Authenticator for StaticAuthenticator {
    async fn authenticate(&self, bearer: &str) -> Result<Option<VerifiedIdentity>, AuthError> {
        Ok(self.tokens.get(bearer).cloned())
    }
}

/// Claims of a signed request.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct RequestClaims {
    /// Signing key.
    pub key: KeyId,
    /// Upper-case HTTP method.
    pub method: String,
    /// Path including the query string.
    pub path: String,
    /// Unix seconds.
    pub iat: i64,
    /// Unique per request (at least 16 characters).
    pub nonce: String,
    /// Lowercase hex SHA-256 of the body (of the empty string for no body).
    pub body_sha256: String,
    /// For trusted connector keys: the learner the connector acts for.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject: Option<Identity>,
    /// For trusted connector keys: an email the connector verified at the
    /// storage provider, to bind a pending entry.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject_email: Option<String>,
}

/// Builds a signed-request bearer token (without the `Bearer ` prefix).
pub fn sign_request(
    key: &SigningKey,
    method: &str,
    path: &str,
    body: &[u8],
    subject: Option<Identity>,
    subject_email: Option<String>,
    now: DateTime<Utc>,
) -> String {
    let claims = RequestClaims {
        key: key.key_id(),
        method: method.to_ascii_uppercase(),
        path: path.to_owned(),
        iat: now.timestamp(),
        nonce: uuid::Uuid::new_v4().simple().to_string(),
        body_sha256: sha256_hex(body),
        subject,
        subject_email,
    };
    let bytes = to_canonical_bytes(&claims).unwrap_or_default();
    let mut message = REQUEST_CONTEXT.to_vec();
    message.extend_from_slice(&bytes);
    let signature = key.sign_bytes(&message);
    format!(
        "{SIGNED_REQUEST_PREFIX}{}.{}",
        URL_SAFE_NO_PAD.encode(&bytes),
        URL_SAFE_NO_PAD.encode(signature)
    )
}

/// Verifies a signed-request token against the request. Replay is checked
/// separately with [`ReplayCache`].
pub fn verify_signed_request(
    token: &str,
    method: &str,
    path: &str,
    body: &[u8],
    now: DateTime<Utc>,
) -> Result<RequestClaims, AuthError> {
    let rest = token
        .strip_prefix(SIGNED_REQUEST_PREFIX)
        .ok_or(AuthError::Invalid)?;
    let (claims_b64, sig_b64) = rest.split_once('.').ok_or(AuthError::Invalid)?;
    let claims_bytes = URL_SAFE_NO_PAD
        .decode(claims_b64)
        .map_err(|_| AuthError::Invalid)?;
    let signature = URL_SAFE_NO_PAD
        .decode(sig_b64)
        .map_err(|_| AuthError::Invalid)?;
    let claims: RequestClaims =
        serde_json::from_slice(&claims_bytes).map_err(|_| AuthError::Invalid)?;
    // The signed bytes must be the canonical form, so one request has one token shape.
    if to_canonical_bytes(&claims).map_err(|_| AuthError::Invalid)? != claims_bytes {
        return Err(AuthError::Invalid);
    }
    let key = claims.key.verifying_key().map_err(|_| AuthError::Invalid)?;
    let mut message = REQUEST_CONTEXT.to_vec();
    message.extend_from_slice(&claims_bytes);
    verify_bytes(&key, &message, &signature).map_err(|_| AuthError::Invalid)?;
    if !claims.method.eq_ignore_ascii_case(method)
        || claims.path != path
        || claims.body_sha256 != sha256_hex(body)
    {
        return Err(AuthError::Invalid);
    }
    if (now.timestamp() - claims.iat).abs() > MAX_SKEW_SECS {
        return Err(AuthError::Stale);
    }
    if claims.nonce.len() < 16 || claims.nonce.len() > 128 {
        return Err(AuthError::Invalid);
    }
    Ok(claims)
}

/// Remembers nonces for the skew window so a signed request is used once.
#[derive(Default)]
pub struct ReplayCache {
    seen: Mutex<HashMap<(KeyId, String), i64>>,
}

impl ReplayCache {
    /// Records the nonce; false if already seen within the window.
    pub fn check_and_insert(&self, claims: &RequestClaims, now: DateTime<Utc>) -> bool {
        let mut seen = self.seen.lock().unwrap_or_else(|e| e.into_inner());
        let cutoff = now.timestamp() - 2 * MAX_SKEW_SECS;
        if seen.len() > 10_000 {
            seen.retain(|_, at| *at >= cutoff);
        }
        let key = (claims.key.clone(), claims.nonce.clone());
        match seen.get(&key) {
            Some(at) if *at >= cutoff => false,
            _ => {
                seen.insert(key, now.timestamp());
                true
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signed_request_roundtrip_and_binding() {
        let key = SigningKey::generate();
        let now = Utc::now();
        let token = sign_request(&key, "post", "/v1/x?a=1", b"{}", None, None, now);
        let claims = verify_signed_request(&token, "POST", "/v1/x?a=1", b"{}", now).unwrap();
        assert_eq!(claims.key, key.key_id());
        assert!(verify_signed_request(&token, "POST", "/v1/y", b"{}", now).is_err());
        assert!(verify_signed_request(&token, "GET", "/v1/x?a=1", b"{}", now).is_err());
        assert!(verify_signed_request(&token, "POST", "/v1/x?a=1", b"{\"a\":1}", now).is_err());
        assert!(matches!(
            verify_signed_request(
                &token,
                "POST",
                "/v1/x?a=1",
                b"{}",
                now + chrono::Duration::minutes(6)
            ),
            Err(AuthError::Stale)
        ));
        let cache = ReplayCache::default();
        assert!(cache.check_and_insert(&claims, now));
        assert!(!cache.check_and_insert(&claims, now));
    }
}
