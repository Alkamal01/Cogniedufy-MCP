//! [`AuthService`]: the shared handle the connector keeps, owning the config,
//! the sealing keys and the provider client.

use std::fmt;
use std::sync::Arc;

use axum::Router;
use axum::http::HeaderMap;
use axum::response::Response;

use crate::config::AuthConfig;
use crate::grant::{self, AuthError, Grant, GrantClaims};
use crate::provider::{AccessToken, ProviderClient, ProviderError};
use crate::seal::{Purpose, SealError};

/// Cheaply clonable handle to the OAuth proxy.
#[derive(Clone)]
pub struct AuthService {
    inner: Arc<Inner>,
}

struct Inner {
    config: AuthConfig,
    providers: ProviderClient,
}

impl fmt::Debug for AuthService {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthService")
            .field("config", &self.inner.config)
            .finish_non_exhaustive()
    }
}

impl AuthService {
    /// Builds the service with a default HTTP client for the providers.
    pub fn new(config: AuthConfig) -> Self {
        let providers = ProviderClient::new(config.providers.clone(), &config.public_base_url);
        Self::with_provider_client(config, providers)
    }

    /// Builds the service around a given provider client.
    pub fn with_provider_client(config: AuthConfig, providers: ProviderClient) -> Self {
        AuthService {
            inner: Arc::new(Inner { config, providers }),
        }
    }

    /// The configuration.
    pub fn config(&self) -> &AuthConfig {
        &self.inner.config
    }

    /// The provider client, for [`ProviderClient::access_token`].
    pub fn provider_client(&self) -> &ProviderClient {
        &self.inner.providers
    }

    /// The OAuth endpoints as an axum router (state already applied).
    pub fn router(&self) -> Router {
        crate::oauth::router(self.clone())
    }

    /// Opens an MCP access token and checks its expiry and resource binding.
    pub fn authenticate(&self, bearer: &str) -> Result<Grant, AuthError> {
        let config = &self.inner.config;
        let opened = config
            .sealing_keys
            .open_at::<GrantClaims>(Purpose::Access, bearer, chrono::Utc::now())
            .map_err(|e| match e {
                SealError::Expired => AuthError::ExpiredToken,
                _ => AuthError::InvalidToken,
            })?;
        if opened.value.resource != config.resource() {
            return Err(AuthError::InvalidToken);
        }
        Ok(opened.value.into_grant(opened.issued_at, opened.expires_at))
    }

    /// Reads `Authorization: Bearer` and authenticates it.
    pub fn authenticate_headers(&self, headers: &HeaderMap) -> Result<Grant, AuthError> {
        let token = grant::bearer_token(headers).ok_or(AuthError::MissingToken)?;
        self.authenticate(token)
    }

    /// The `WWW-Authenticate` value for `err`.
    pub fn www_authenticate(&self, err: &AuthError) -> String {
        let config = &self.inner.config;
        grant::challenge(
            &config.resource_metadata_url(),
            &config.scopes_supported.join(" "),
            err,
        )
    }

    /// A 401 response with the proper `WWW-Authenticate` header.
    pub fn unauthorized(&self, err: &AuthError) -> Response {
        grant::unauthorized_response(self.www_authenticate(err), err)
    }

    /// Shorthand for `provider_client().access_token(grant)`.
    pub async fn access_token(&self, grant: &Grant) -> Result<AccessToken, ProviderError> {
        self.inner.providers.access_token(grant).await
    }
}

/// Builds the OAuth router from a configuration. Use [`AuthService`] when the
/// same process also authenticates MCP requests (it shares the keys).
pub fn oauth_router(config: AuthConfig) -> Router {
    AuthService::new(config).router()
}
