// SPDX-License-Identifier: MIT
//! Talking to an institution hub on the learner's behalf.
//!
//! The connector signs hub requests with its own Ed25519 key. An institution
//! that lists that key in its trusted keys accepts requests made for the
//! signed-in learner, and accepts progress reports the key signs.
//!
//! The hub address comes from the chat, so every request is checked first:
//! HTTPS only, no private or loopback addresses, the resolved address pinned
//! for the request, no redirects, and a cap on response size.

use std::{
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::Duration,
};

use chrono::{DateTime, Utc};
use cogniedufy_hub::{Identity, SigningKey, auth::sign_request};
use reqwest::{Method, Url, redirect::Policy};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::Value;

/// File that lists the learner's institution enrolments.
pub const INSTITUTIONS_PATH: &str = "institutions.json";
/// Schema of the enrolments file.
pub const INSTITUTIONS_SCHEMA: &str = "cogniedufy.institutions";
/// Largest hub response read, in bytes.
const MAX_RESPONSE_BYTES: usize = 2 * 1024 * 1024;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(15);

/// Connector-wide settings for institution features.
#[derive(Clone, Default)]
pub struct InstitutionSettings {
    /// Key the connector signs hub requests, reports and badges with.
    pub key: Option<Arc<SigningKey>>,
    /// Allow plain HTTP and private addresses (local development and tests).
    pub allow_private: bool,
}

impl std::fmt::Debug for InstitutionSettings {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InstitutionSettings")
            .field("key", &self.key.as_ref().map(|k| k.key_id().to_string()))
            .field("allow_private", &self.allow_private)
            .finish()
    }
}

impl InstitutionSettings {
    /// Reads `COGNIEDUFY_CONNECTOR_KEY` (base64 Ed25519 seed, optional) and
    /// `COGNIEDUFY_ALLOW_PRIVATE_HUBS` (`1` or `true`, optional).
    pub fn from_env() -> anyhow::Result<Self> {
        let key = match std::env::var("COGNIEDUFY_CONNECTOR_KEY") {
            Ok(v) if !v.trim().is_empty() => Some(Arc::new(
                SigningKey::from_base64(v.trim())
                    .map_err(|e| anyhow::anyhow!("COGNIEDUFY_CONNECTOR_KEY: {e}"))?,
            )),
            _ => None,
        };
        let allow_private = matches!(
            std::env::var("COGNIEDUFY_ALLOW_PRIVATE_HUBS").as_deref(),
            Ok("1") | Ok("true")
        );
        Ok(Self { key, allow_private })
    }
}

/// One cohort the learner joined.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Enrollment {
    /// Hub origin, for example `https://hub.example.edu`.
    pub hub_url: String,
    /// Institution id.
    pub institution_id: String,
    /// Institution display name.
    pub institution_name: String,
    /// Hub signing key id.
    pub hub_key_id: String,
    /// Cohort id.
    pub cohort_id: String,
    /// Learner's member id at the institution.
    pub member_id: String,
    /// Formation id.
    pub formation_id: String,
    /// Formation version.
    pub formation_version: u64,
    /// Course created from the formation.
    pub course_id: String,
    /// Whether progress sharing is on.
    pub sharing: bool,
    /// Join time.
    pub enrolled_at: DateTime<Utc>,
    /// Last report sent.
    #[serde(default)]
    pub last_report_at: Option<DateTime<Utc>>,
}

/// A badge credential kept in the learner's storage.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HeldBadge {
    /// File the credential is stored in.
    pub path: String,
    /// Institution id.
    pub institution_id: String,
    /// Cohort the badge was earned in.
    pub cohort_id: String,
    /// `mastery` or `formation_completed`.
    pub kind: String,
    /// Concept, for mastery badges.
    #[serde(default)]
    pub concept_id: Option<String>,
    /// Issue time.
    pub issued_at: DateTime<Utc>,
}

/// The `institutions.json` document.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct InstitutionsFile {
    /// Enrolments.
    #[serde(default)]
    pub enrollments: Vec<Enrollment>,
    /// Badges held.
    #[serde(default)]
    pub badges: Vec<HeldBadge>,
}

impl InstitutionsFile {
    /// Enrolment in one cohort.
    pub fn find(&self, cohort_id: &str) -> Option<&Enrollment> {
        self.enrollments.iter().find(|e| e.cohort_id == cohort_id)
    }
}

/// Errors talking to a hub.
#[derive(Debug, thiserror::Error)]
pub enum HubClientError {
    /// The address is not allowed.
    #[error("{0}")]
    Address(String),
    /// The hub could not be reached.
    #[error("could not reach the institution: {0}")]
    Network(String),
    /// The hub refused the request.
    #[error("the institution refused the request ({status}): {message}")]
    Refused {
        /// HTTP status.
        status: u16,
        /// Hub error text.
        message: String,
    },
    /// The hub answered something unexpected.
    #[error("unexpected answer from the institution: {0}")]
    Protocol(String),
}

/// Checks a hub address and returns its origin.
pub fn parse_hub_url(raw: &str, allow_private: bool) -> Result<Url, HubClientError> {
    let url = Url::parse(raw.trim())
        .map_err(|_| HubClientError::Address("hub_url is not a valid address".into()))?;
    match url.scheme() {
        "https" => {}
        "http" if allow_private => {}
        _ => {
            return Err(HubClientError::Address(
                "hub_url must start with https://".into(),
            ));
        }
    }
    if url.host_str().is_none() || !url.username().is_empty() || url.password().is_some() {
        return Err(HubClientError::Address(
            "hub_url must be a plain https address".into(),
        ));
    }
    if url.path() != "/" || url.query().is_some() || url.fragment().is_some() {
        return Err(HubClientError::Address(
            "hub_url must be the hub's origin only, for example https://hub.example.edu".into(),
        ));
    }
    Ok(url)
}

/// Whether an address is on the public internet.
pub fn is_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            !(v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || v4.is_multicast()
                || v4.is_documentation()
                || o[0] == 0
                || (o[0] == 100 && (64..128).contains(&o[1]))
                || (o[0] == 198 && (o[1] == 18 || o[1] == 19))
                || o[0] >= 240)
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_public_ip(IpAddr::V4(v4));
            }
            let s = v6.segments();
            !(v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (s[0] & 0xfe00) == 0xfc00
                || (s[0] & 0xffc0) == 0xfe80
                || (s[0] == 0x2001 && s[1] == 0x0db8))
        }
    }
}

/// A client for one hub origin.
pub struct HubClient {
    origin: Url,
    http: reqwest::Client,
}

impl HubClient {
    /// Resolves the hub host, checks its addresses and pins the one used.
    pub async fn connect(raw_url: &str, allow_private: bool) -> Result<Self, HubClientError> {
        let origin = parse_hub_url(raw_url, allow_private)?;
        let host = origin.host_str().unwrap_or_default().to_string();
        let port = origin.port_or_known_default().unwrap_or(443);
        let lookup_host = host
            .trim_start_matches('[')
            .trim_end_matches(']')
            .to_string();
        let addrs: Vec<SocketAddr> = tokio::net::lookup_host((lookup_host.as_str(), port))
            .await
            .map_err(|e| HubClientError::Network(format!("cannot resolve {host}: {e}")))?
            .collect();
        let addr = addrs
            .iter()
            .copied()
            .find(|a| allow_private || is_public_ip(a.ip()))
            .ok_or_else(|| {
                HubClientError::Address(format!("{host} does not resolve to a public address"))
            })?;
        if !allow_private && addrs.iter().any(|a| !is_public_ip(a.ip())) {
            return Err(HubClientError::Address(format!(
                "{host} resolves to a private address"
            )));
        }
        let http = reqwest::Client::builder()
            .redirect(Policy::none())
            .timeout(REQUEST_TIMEOUT)
            .resolve(&lookup_host, addr)
            .user_agent("cogniedufy-connector")
            .build()
            .map_err(|e| HubClientError::Network(e.to_string()))?;
        Ok(Self { origin, http })
    }

    /// The hub origin without a trailing slash.
    pub fn origin(&self) -> String {
        self.origin.as_str().trim_end_matches('/').to_string()
    }

    /// Sends a request and decodes a JSON answer (`Value::Null` when empty).
    pub async fn send<T: DeserializeOwned>(
        &self,
        method: Method,
        path: &str,
        body: Option<&Value>,
        signer: Option<(&SigningKey, &Identity, Option<&str>)>,
    ) -> Result<T, HubClientError> {
        let url = self
            .origin
            .join(path)
            .map_err(|_| HubClientError::Address("bad hub path".into()))?;
        let bytes = body.map(|b| b.to_string().into_bytes()).unwrap_or_default();
        let mut req = self.http.request(method.clone(), url);
        if let Some((key, subject, email)) = signer {
            let token = sign_request(
                key,
                method.as_str(),
                path,
                &bytes,
                Some(subject.clone()),
                email.map(str::to_string),
                Utc::now(),
            );
            req = req.bearer_auth(token);
        }
        if body.is_some() {
            req = req
                .header(reqwest::header::CONTENT_TYPE, "application/json")
                .body(bytes);
        }
        let mut resp = req
            .send()
            .await
            .map_err(|e| HubClientError::Network(e.without_url().to_string()))?;
        let status = resp.status();
        let mut buf = Vec::new();
        while let Some(chunk) = resp
            .chunk()
            .await
            .map_err(|e| HubClientError::Network(e.without_url().to_string()))?
        {
            if buf.len() + chunk.len() > MAX_RESPONSE_BYTES {
                return Err(HubClientError::Protocol("response too large".into()));
            }
            buf.extend_from_slice(&chunk);
        }
        if !status.is_success() {
            let message = serde_json::from_slice::<Value>(&buf)
                .ok()
                .and_then(|v| {
                    v.get("message")
                        .or_else(|| v.get("error"))
                        .and_then(Value::as_str)
                        .map(str::to_string)
                })
                .unwrap_or_else(|| status.canonical_reason().unwrap_or("error").to_string());
            return Err(HubClientError::Refused {
                status: status.as_u16(),
                message,
            });
        }
        let value = if buf.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(&buf).map_err(|e| HubClientError::Protocol(e.to_string()))?
        };
        serde_json::from_value(value).map_err(|e| HubClientError::Protocol(e.to_string()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hub_urls() {
        assert!(parse_hub_url("https://hub.example.edu", false).is_ok());
        assert!(parse_hub_url("https://hub.example.edu/", false).is_ok());
        assert!(parse_hub_url("http://hub.example.edu", false).is_err());
        assert!(parse_hub_url("http://127.0.0.1:9", true).is_ok());
        assert!(parse_hub_url("https://hub.example.edu/api", false).is_err());
        assert!(parse_hub_url("https://user:pw@hub.example.edu", false).is_err());
        assert!(parse_hub_url("file:///etc/passwd", true).is_err());
    }

    #[test]
    fn public_addresses() {
        for private in [
            "127.0.0.1",
            "10.1.2.3",
            "172.16.0.1",
            "192.168.1.1",
            "169.254.169.254",
            "100.64.0.1",
            "0.0.0.0",
            "::1",
            "fd00::1",
            "fe80::1",
            "::ffff:10.0.0.1",
        ] {
            assert!(!is_public_ip(private.parse().unwrap()), "{private}");
        }
        for public in ["8.8.8.8", "1.1.1.1", "2606:4700:4700::1111"] {
            assert!(is_public_ip(public.parse().unwrap()), "{public}");
        }
    }

    #[tokio::test]
    async fn private_hosts_are_refused() {
        let err = HubClient::connect("https://127.0.0.1", false)
            .await
            .err()
            .unwrap();
        assert!(matches!(err, HubClientError::Address(_)), "{err}");
        let err = HubClient::connect("https://localhost", false)
            .await
            .err()
            .unwrap();
        assert!(matches!(err, HubClientError::Address(_)), "{err}");
    }
}
