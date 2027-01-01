//! Which storage a tool call reads and writes.
//!
//! Over HTTP, the `require_grant` middleware of `cogniedufy-auth` opens the
//! sealed token; [`attach_storage`] then turns the grant into a short-lived
//! provider access token and a storage adapter for this request only. Over
//! stdio (the desktop install) the storage is a fixed local folder.

use std::sync::Arc;

use axum::{
    extract::{Request, State},
    middleware::Next,
    response::{IntoResponse, Response},
};
use cogniedufy_auth::{AuthError, AuthService, Grant, ProviderError, ProviderKind};
use cogniedufy_store::{DropboxStorage, GoogleDriveStorage, OneDriveStorage, Storage};
use http::StatusCode;
use sha2::{Digest, Sha256};

/// The learner's storage for one request, plus a stable learner id.
#[derive(Clone)]
pub struct LearnerStorage {
    /// Storage adapter scoped to the learner's app folder.
    pub storage: Arc<dyn Storage>,
    /// Pseudonymous learner id: hex SHA-256 of `provider:account_id`, or
    /// `local` for the desktop install.
    pub learner_id: String,
    /// Where the data lives, for messages shown to the learner.
    pub location: String,
    /// Identity an institution hub knows the learner by (storage sign-in only).
    pub identity: Option<cogniedufy_hub::Identity>,
    /// Email the storage provider verified, when it did.
    pub verified_email: Option<String>,
}

impl LearnerStorage {
    /// A fixed storage, used by the stdio transport and tests.
    pub fn fixed(storage: Arc<dyn Storage>, location: impl Into<String>) -> Self {
        Self {
            storage,
            learner_id: "local".into(),
            location: location.into(),
            identity: None,
            verified_email: None,
        }
    }

    /// Sets the hub identity and verified email (tests and custom hosts).
    pub fn with_identity(
        mut self,
        identity: cogniedufy_hub::Identity,
        verified_email: Option<String>,
    ) -> Self {
        self.identity = Some(identity);
        self.verified_email = verified_email;
        self
    }
}

/// Pseudonymous id derived from the provider account.
pub fn learner_id(provider: ProviderKind, account_id: &str) -> String {
    let digest = Sha256::digest(format!("{}:{}", provider.as_str(), account_id).as_bytes());
    hex::encode(digest)
}

/// Axum middleware that runs after `require_grant` and inserts a
/// [`LearnerStorage`] into the request extensions.
pub async fn attach_storage(
    State(auth): State<AuthService>,
    mut request: Request,
    next: Next,
) -> Response {
    let Some(grant) = request.extensions().get::<Grant>().cloned() else {
        return auth.unauthorized(&AuthError::MissingToken);
    };
    match auth.access_token(&grant).await {
        Ok(token) => {
            let token = token.as_str().to_owned();
            let (storage, location): (Arc<dyn Storage>, &str) = match grant.provider {
                ProviderKind::Google => (
                    Arc::new(GoogleDriveStorage::new(token)),
                    "your Google Drive app folder",
                ),
                ProviderKind::Dropbox => (
                    Arc::new(DropboxStorage::new(token)),
                    "your Dropbox app folder",
                ),
                ProviderKind::Microsoft => (
                    Arc::new(OneDriveStorage::new(token)),
                    "your OneDrive app folder",
                ),
            };
            request.extensions_mut().insert(LearnerStorage {
                storage,
                learner_id: learner_id(grant.provider, &grant.account_id),
                location: location.into(),
                identity: Some(cogniedufy_hub::Identity::Storage {
                    provider: grant.provider.as_str().into(),
                    account_id: grant.account_id.clone(),
                }),
                verified_email: grant.verified_email.clone(),
            });
            next.run(request).await
        }
        Err(ProviderError::Revoked) => auth.unauthorized(&AuthError::Revoked),
        Err(err) => {
            tracing::warn!(error = %err, "storage provider unavailable");
            (
                StatusCode::SERVICE_UNAVAILABLE,
                "Storage provider unavailable, try again shortly",
            )
                .into_response()
        }
    }
}
