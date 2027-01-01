//! Shared HTTP plumbing for the provider adapters.

use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use reqwest::header::{HeaderMap, RETRY_AFTER};
use reqwest::{Response, StatusCode};
use serde_json::Value;

use crate::StoreError;

/// Supplies a bearer access token for each provider request.
///
/// Turning a refresh token into an access token is the job of the `auth`
/// crate; the connector either passes the access token as a `String` or
/// implements this trait over its token cache.
#[async_trait]
pub trait TokenSource: Send + Sync {
    /// A currently valid access token.
    async fn access_token(&self) -> Result<String, StoreError>;
}

/// A fixed access token. Its `Debug` output is redacted.
#[derive(Clone)]
pub struct StaticToken(String);

impl StaticToken {
    /// Wraps an access token.
    pub fn new(token: impl Into<String>) -> Self {
        StaticToken(token.into())
    }
}

impl std::fmt::Debug for StaticToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("StaticToken(<redacted>)")
    }
}

#[async_trait]
impl TokenSource for StaticToken {
    async fn access_token(&self) -> Result<String, StoreError> {
        Ok(self.0.clone())
    }
}

#[async_trait]
impl TokenSource for String {
    async fn access_token(&self) -> Result<String, StoreError> {
        Ok(self.clone())
    }
}

/// Total attempts for read requests that are rate limited.
pub(crate) const READ_ATTEMPTS: u32 = 3;
/// Longest wait honoured from a `Retry-After` header on read retries.
const MAX_READ_WAIT: Duration = Duration::from_secs(10);

/// Client, token source and provider name shared by each adapter.
#[derive(Clone)]
pub(crate) struct HttpCore {
    pub(crate) client: reqwest::Client,
    token: Arc<dyn TokenSource>,
    pub(crate) provider: &'static str,
}

impl HttpCore {
    pub(crate) fn new(provider: &'static str, token: Arc<dyn TokenSource>) -> Self {
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(30))
            .build()
            .unwrap_or_default();
        HttpCore {
            client,
            token,
            provider,
        }
    }

    pub(crate) fn with_client(mut self, client: reqwest::Client) -> Self {
        self.client = client;
        self
    }

    pub(crate) async fn token(&self) -> Result<String, StoreError> {
        self.token.access_token().await
    }

    /// Maps a transport error without echoing request bodies.
    pub(crate) fn send_error(&self, e: reqwest::Error) -> StoreError {
        let kind = if e.is_timeout() {
            "timeout"
        } else if e.is_connect() {
            "connection failed"
        } else if e.is_decode() || e.is_body() {
            "invalid response body"
        } else {
            "request failed"
        };
        StoreError::Provider(format!("{}: {kind}", self.provider))
    }

    /// Reads a JSON response body.
    pub(crate) async fn json(&self, resp: Response) -> Result<Value, StoreError> {
        resp.json::<Value>()
            .await
            .map_err(|_| StoreError::Provider(format!("{}: invalid JSON response", self.provider)))
    }

    /// Reads a raw response body.
    pub(crate) async fn bytes(&self, resp: Response) -> Result<Vec<u8>, StoreError> {
        resp.bytes()
            .await
            .map(|b| b.to_vec())
            .map_err(|e| self.send_error(e))
    }

    /// Generic mapping for a non-success response: 401 -> Unauthorized,
    /// 429/503 -> RateLimited, anything else -> Provider with the status and
    /// the provider's short error code (never the body itself).
    pub(crate) async fn error(&self, resp: Response) -> StoreError {
        let status = resp.status();
        let retry_after_secs = retry_after(resp.headers());
        let body: Option<Value> = resp.json().await.ok();
        map_status(self.provider, status, retry_after_secs, body.as_ref())
    }
}

/// See [`HttpCore::error`].
pub(crate) fn map_status(
    provider: &str,
    status: StatusCode,
    retry_after_secs: Option<u64>,
    body: Option<&Value>,
) -> StoreError {
    match status {
        StatusCode::UNAUTHORIZED => StoreError::Unauthorized,
        StatusCode::TOO_MANY_REQUESTS | StatusCode::SERVICE_UNAVAILABLE => {
            StoreError::RateLimited { retry_after_secs }
        }
        _ => {
            let code = body.and_then(error_code).unwrap_or_default();
            if code.is_empty() {
                StoreError::Provider(format!("{provider}: HTTP {}", status.as_u16()))
            } else {
                StoreError::Provider(format!("{provider}: HTTP {} ({code})", status.as_u16()))
            }
        }
    }
}

/// Short machine-readable error code from a provider error body.
pub(crate) fn error_code(body: &Value) -> Option<String> {
    let code = body
        .get("error_summary")
        .and_then(Value::as_str)
        .or_else(|| {
            body.pointer("/error/errors/0/reason")
                .and_then(Value::as_str)
        })
        .or_else(|| body.pointer("/error/code").and_then(Value::as_str))
        .or_else(|| body.get("error").and_then(Value::as_str))?;
    Some(code.chars().take(100).collect())
}

/// Seconds from a `Retry-After` header (HTTP dates are ignored).
pub(crate) fn retry_after(headers: &HeaderMap) -> Option<u64> {
    headers
        .get(RETRY_AFTER)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.trim().parse().ok())
}

/// Runs a read request, retrying up to [`READ_ATTEMPTS`] times in total when
/// it is rate limited. Waits for `Retry-After` (capped) or an exponential
/// backoff starting at 250 ms. Writes are never retried here: the caller
/// decides, since a write may have landed.
pub(crate) async fn read_with_retry<T, F, Fut>(provider: &str, mut op: F) -> Result<T, StoreError>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = Result<T, StoreError>>,
{
    let mut attempt = 0;
    loop {
        match op().await {
            Err(StoreError::RateLimited { retry_after_secs }) if attempt + 1 < READ_ATTEMPTS => {
                let wait = match retry_after_secs {
                    Some(s) => Duration::from_secs(s).min(MAX_READ_WAIT),
                    None => Duration::from_millis(250 << attempt),
                };
                tracing::debug!(provider, attempt, "rate limited read, retrying");
                tokio::time::sleep(wait).await;
                attempt += 1;
            }
            other => return other,
        }
    }
}

/// Trims a trailing slash from a configured base URL.
pub(crate) fn trim_base(base: &str) -> String {
    base.trim_end_matches('/').to_owned()
}
