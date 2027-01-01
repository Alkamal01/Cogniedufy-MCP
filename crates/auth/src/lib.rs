//! `cogniedufy-auth`: the stateless OAuth proxy of CogniEdufy personal mode.
//!
//! The connector keeps no token tables and no database. MCP clients run the
//! MCP authorization flow (OAuth 2.1, PKCE S256, dynamic client registration,
//! resource indicators) against this crate's router. The sign-in page sends
//! the learner to Google Drive, Dropbox or OneDrive for app-folder access
//! only. The provider refresh token is sealed with XChaCha20-Poly1305 into the
//! MCP authorization code, access token and refresh token handed back to the
//! chatbot. Each tool call opens the access token, gets a short-lived
//! provider access token, and forgets everything afterwards.
//!
//! # Mounting in the connector
//!
//! ```no_run
//! use axum::{Router, routing::post, middleware};
//! use cogniedufy_auth::{AuthConfig, AuthService, Grant, ProviderError, AuthError, require_grant};
//!
//! # async fn run() -> Result<(), Box<dyn std::error::Error>> {
//! let auth = AuthService::new(AuthConfig::from_env()?);
//!
//! let mcp = Router::new()
//!     .route("/mcp", post(handle_mcp))
//!     .route_layer(middleware::from_fn_with_state(auth.clone(), require_grant))
//!     .with_state(auth.clone());
//! let app = auth.router().merge(mcp);
//! # let _ = app; Ok(()) }
//!
//! async fn handle_mcp(
//!     axum::extract::State(auth): axum::extract::State<AuthService>,
//!     grant: Grant,
//! ) -> axum::response::Response {
//!     match auth.access_token(&grant).await {
//!         Ok(token) => { /* call storage with token.as_str() */ todo!() }
//!         Err(ProviderError::Revoked) => auth.unauthorized(&AuthError::Revoked),
//!         Err(_) => todo!("503"),
//!     }
//! }
//! ```
//!
//! # Security notes
//!
//! * Sealed values bind their purpose (client, state, code, access, refresh)
//!   as associated data, so one kind cannot stand in for another.
//! * Authorization codes are stateless and can be replayed until they
//!   expire (60 s by default). Replay needs the PKCE verifier and the client
//!   credentials, which only the legitimate client holds.
//! * Refresh tokens are rotated on every use but old ones stay valid until
//!   they expire; there is no revocation list. Learners revoke at the
//!   provider, which the next MCP refresh (and any tool call needing a new
//!   provider access token) detects as `invalid_grant`.
//! * The pending authorization is bound to the browser that saw the sign-in
//!   page with an HttpOnly cookie, so a provider consent link cannot be
//!   forwarded to another person to capture their storage grant.
//! * Confidential clients (`client_secret_post` / `client_secret_basic`)
//!   get `client_secret = base64url(HMAC-SHA256(K, "client-secret|" + client_id))`
//!   where `K` is derived from the sealing key that sealed the client id.
//!   Nothing is stored; the secret stays valid as long as that key is
//!   accepted.
//! * Tokens, codes and provider responses are never logged.

#![warn(missing_docs)]

mod config;
mod grant;
mod oauth;
mod page;
mod provider;
mod seal;
mod service;

pub use config::{AuthConfig, ConfigError, DEFAULT_SCOPE, TokenTtls};
pub use grant::{AuthError, Grant, bearer_token, require_grant};
pub use provider::{
    AccessToken, CachedAccessToken, ProviderClient, ProviderConfig, ProviderEndpoints,
    ProviderError, ProviderKind, ProviderTokens,
};
pub use seal::{KeyError, KeyId, MAX_TOKEN_LEN, Opened, Purpose, SealError, SealingKeys};
pub use service::{AuthService, oauth_router};
