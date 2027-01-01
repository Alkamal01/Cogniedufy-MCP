//! Configuration for the OAuth proxy.

use std::time::Duration;

use url::Url;

use crate::provider::{ProviderConfig, ProviderKind};
use crate::seal::{KeyError, SealingKeys};

/// Lifetimes of the sealed values.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TokenTtls {
    /// Dynamically registered client ids. After two key rotations a client id
    /// stops opening anyway and the client must register again.
    pub client: Duration,
    /// Pending authorization carried through the provider in `state`.
    pub state: Duration,
    /// MCP authorization codes. Kept very short because stateless codes can
    /// be replayed until they expire.
    pub code: Duration,
    /// MCP access tokens.
    pub access: Duration,
    /// MCP refresh tokens (sliding: each refresh issues a new one).
    pub refresh: Duration,
}

impl Default for TokenTtls {
    fn default() -> Self {
        TokenTtls {
            client: Duration::from_secs(2 * 365 * 24 * 3600),
            state: Duration::from_secs(10 * 60),
            code: Duration::from_secs(60),
            access: Duration::from_secs(3600),
            refresh: Duration::from_secs(90 * 24 * 3600),
        }
    }
}

/// Configuration errors.
#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    /// A required variable is missing.
    #[error("missing environment variable {0}")]
    Missing(&'static str),
    /// The public base URL is not an absolute http(s) origin.
    #[error("public base URL must be an absolute http(s) origin without path, query or fragment")]
    BadBaseUrl,
    /// The MCP path does not start with `/`.
    #[error("MCP path must start with '/'")]
    BadMcpPath,
    /// Sealing keys could not be parsed.
    #[error("sealing keys: {0}")]
    Keys(#[from] KeyError),
    /// A provider listed in `COGNIEDUFY_PROVIDERS` is unknown or lacks credentials.
    #[error("provider {0}: unknown or missing client id/secret")]
    Provider(String),
    /// No provider is enabled.
    #[error("no storage provider is enabled")]
    NoProvider,
}

/// Everything the OAuth proxy needs.
#[derive(Debug, Clone)]
pub struct AuthConfig {
    /// Public origin of the connector, e.g. `https://personal.cogniedufy.org`,
    /// without a trailing slash. It is the OAuth issuer.
    pub public_base_url: String,
    /// Path of the MCP endpoint, e.g. `/mcp`. The protected resource is
    /// `public_base_url + mcp_path`.
    pub mcp_path: String,
    /// Keys for sealed tokens.
    pub sealing_keys: SealingKeys,
    /// Enabled providers with credentials and endpoints.
    pub providers: Vec<ProviderConfig>,
    /// Scopes the MCP server advertises and grants.
    pub scopes_supported: Vec<String>,
    /// Lifetimes of sealed values.
    pub ttls: TokenTtls,
    /// Embed the provider access token inside the MCP access token when it is
    /// at most this many bytes, so most tool calls skip a provider refresh.
    /// `0` disables the cache. Large tokens are skipped to keep bearer
    /// headers well under common 8 KiB header limits.
    pub max_embedded_access_token_len: usize,
    /// Name shown on the sign-in page and in metadata.
    pub service_name: String,
}

/// Default MCP scope.
pub const DEFAULT_SCOPE: &str = "learner";

impl AuthConfig {
    /// A configuration with defaults for everything but the base URL, keys
    /// and providers. Validates the base URL.
    pub fn new(
        public_base_url: &str,
        sealing_keys: SealingKeys,
        providers: Vec<ProviderConfig>,
    ) -> Result<Self, ConfigError> {
        let config = AuthConfig {
            public_base_url: normalize_base_url(public_base_url)?,
            mcp_path: "/mcp".into(),
            sealing_keys,
            providers,
            scopes_supported: vec![DEFAULT_SCOPE.into()],
            ttls: TokenTtls::default(),
            max_embedded_access_token_len: 2048,
            service_name: "CogniEdufy".into(),
        };
        if config.providers.is_empty() {
            return Err(ConfigError::NoProvider);
        }
        Ok(config)
    }

    /// Loads configuration from the process environment. See
    /// [`from_lookup`](Self::from_lookup) for the variables.
    pub fn from_env() -> Result<Self, ConfigError> {
        Self::from_lookup(|name| std::env::var(name).ok())
    }

    /// Loads configuration through `lookup`.
    ///
    /// | Variable | Meaning |
    /// | --- | --- |
    /// | `COGNIEDUFY_PUBLIC_URL` | Public origin (required) |
    /// | `COGNIEDUFY_MCP_PATH` | MCP endpoint path, default `/mcp` |
    /// | `COGNIEDUFY_SEALING_KEYS` | `kid:base64[,previous_kid:base64]`, 32-byte keys (required) |
    /// | `COGNIEDUFY_PROVIDERS` | Optional comma list (`google,dropbox,microsoft`); default: every provider with credentials |
    /// | `COGNIEDUFY_GOOGLE_CLIENT_ID` / `_SECRET` | Google OAuth client |
    /// | `COGNIEDUFY_DROPBOX_CLIENT_ID` / `_SECRET` | Dropbox app key and secret |
    /// | `COGNIEDUFY_MICROSOFT_CLIENT_ID` / `_SECRET` | Microsoft Entra app (common tenant) |
    /// | `COGNIEDUFY_SCOPES` | Optional space list of MCP scopes, default `learner` |
    pub fn from_lookup(lookup: impl Fn(&str) -> Option<String>) -> Result<Self, ConfigError> {
        let get = |name: &str| {
            lookup(name)
                .map(|v| v.trim().to_string())
                .filter(|v| !v.is_empty())
        };
        let base =
            get("COGNIEDUFY_PUBLIC_URL").ok_or(ConfigError::Missing("COGNIEDUFY_PUBLIC_URL"))?;
        let keys = get("COGNIEDUFY_SEALING_KEYS")
            .ok_or(ConfigError::Missing("COGNIEDUFY_SEALING_KEYS"))?;
        let keys = SealingKeys::parse(&keys)?;

        let credentials = |kind: ProviderKind| -> Option<ProviderConfig> {
            let prefix = format!("COGNIEDUFY_{}", kind.as_str().to_ascii_uppercase());
            let id = get(&format!("{prefix}_CLIENT_ID"))?;
            let secret = get(&format!("{prefix}_CLIENT_SECRET"))?;
            Some(ProviderConfig::new(kind, id, secret))
        };
        let providers = match get("COGNIEDUFY_PROVIDERS") {
            Some(list) => list
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|name| {
                    ProviderKind::parse(name)
                        .and_then(credentials)
                        .ok_or_else(|| ConfigError::Provider(name.to_string()))
                })
                .collect::<Result<Vec<_>, _>>()?,
            None => ProviderKind::ALL
                .into_iter()
                .filter_map(credentials)
                .collect(),
        };
        let mut config = AuthConfig::new(&base, keys, providers)?;
        if let Some(path) = get("COGNIEDUFY_MCP_PATH") {
            config.mcp_path = path;
        }
        if let Some(scopes) = get("COGNIEDUFY_SCOPES") {
            config.scopes_supported = scopes.split_whitespace().map(str::to_string).collect();
        }
        config.validate()?;
        Ok(config)
    }

    /// Checks invariants that hand-built configurations may break.
    pub fn validate(&self) -> Result<(), ConfigError> {
        if normalize_base_url(&self.public_base_url)? != self.public_base_url {
            return Err(ConfigError::BadBaseUrl);
        }
        if !self.mcp_path.starts_with('/') || self.mcp_path.contains(['?', '#']) {
            return Err(ConfigError::BadMcpPath);
        }
        if self.providers.is_empty() {
            return Err(ConfigError::NoProvider);
        }
        Ok(())
    }

    /// The protected resource identifier: `public_base_url + mcp_path`.
    pub fn resource(&self) -> String {
        format!("{}{}", self.public_base_url, self.mcp_path)
    }

    /// RFC 9728 metadata URL for the MCP resource (path-suffixed form).
    pub fn resource_metadata_url(&self) -> String {
        let suffix = self.mcp_path.trim_end_matches('/');
        format!(
            "{}/.well-known/oauth-protected-resource{}",
            self.public_base_url, suffix
        )
    }
}

fn normalize_base_url(raw: &str) -> Result<String, ConfigError> {
    let url = Url::parse(raw.trim()).map_err(|_| ConfigError::BadBaseUrl)?;
    let ok = matches!(url.scheme(), "https" | "http")
        && url.host_str().is_some()
        && url.username().is_empty()
        && url.password().is_none()
        && (url.path() == "/" || url.path().is_empty())
        && url.query().is_none()
        && url.fragment().is_none();
    if !ok {
        return Err(ConfigError::BadBaseUrl);
    }
    Ok(url.origin().ascii_serialization())
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine;
    use std::collections::HashMap;

    fn env(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
        let map: HashMap<String, String> = pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        move |k| map.get(k).cloned()
    }

    fn key() -> String {
        format!(
            "k1:{}",
            base64::engine::general_purpose::STANDARD.encode([7u8; 32])
        )
    }

    #[test]
    fn loads_providers_with_credentials() {
        let k = key();
        let cfg = AuthConfig::from_lookup(env(&[
            ("COGNIEDUFY_PUBLIC_URL", "https://c.example/"),
            ("COGNIEDUFY_SEALING_KEYS", &k),
            ("COGNIEDUFY_GOOGLE_CLIENT_ID", "gid"),
            ("COGNIEDUFY_GOOGLE_CLIENT_SECRET", "gsecret"),
            ("COGNIEDUFY_DROPBOX_CLIENT_ID", "did"),
        ]))
        .unwrap();
        assert_eq!(cfg.public_base_url, "https://c.example");
        assert_eq!(cfg.providers.len(), 1);
        assert_eq!(cfg.providers[0].kind, ProviderKind::Google);
        assert_eq!(cfg.resource(), "https://c.example/mcp");
        assert_eq!(
            cfg.resource_metadata_url(),
            "https://c.example/.well-known/oauth-protected-resource/mcp"
        );
    }

    #[test]
    fn explicit_provider_list_requires_credentials() {
        let k = key();
        let err = AuthConfig::from_lookup(env(&[
            ("COGNIEDUFY_PUBLIC_URL", "https://c.example"),
            ("COGNIEDUFY_SEALING_KEYS", &k),
            ("COGNIEDUFY_PROVIDERS", "dropbox"),
            ("COGNIEDUFY_GOOGLE_CLIENT_ID", "gid"),
            ("COGNIEDUFY_GOOGLE_CLIENT_SECRET", "gsecret"),
        ]))
        .unwrap_err();
        assert!(matches!(err, ConfigError::Provider(_)));
    }

    #[test]
    fn rejects_bad_inputs() {
        let k = key();
        assert!(matches!(
            AuthConfig::from_lookup(env(&[("COGNIEDUFY_SEALING_KEYS", &k)])).unwrap_err(),
            ConfigError::Missing("COGNIEDUFY_PUBLIC_URL")
        ));
        assert!(matches!(
            AuthConfig::from_lookup(env(&[
                ("COGNIEDUFY_PUBLIC_URL", "https://c.example/sub"),
                ("COGNIEDUFY_SEALING_KEYS", &k),
                ("COGNIEDUFY_GOOGLE_CLIENT_ID", "gid"),
                ("COGNIEDUFY_GOOGLE_CLIENT_SECRET", "gsecret"),
            ]))
            .unwrap_err(),
            ConfigError::BadBaseUrl
        ));
        assert!(matches!(
            AuthConfig::from_lookup(env(&[
                ("COGNIEDUFY_PUBLIC_URL", "https://c.example"),
                ("COGNIEDUFY_SEALING_KEYS", &k),
            ]))
            .unwrap_err(),
            ConfigError::NoProvider
        ));
    }
}
