use thiserror::Error;

/// Errors returned by every [`Storage`](crate::Storage) implementation and by
/// the document helpers.
///
/// Messages never contain file contents.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum StoreError {
    /// A conditional write or delete lost: the file exists when it should
    /// not, is missing when a revision was expected, or has a different
    /// revision. Re-read and retry.
    #[error("conflicting write: the file changed since it was read")]
    Conflict,
    /// The file does not exist (returned by `delete`).
    #[error("file not found")]
    NotFound,
    /// The access token was rejected (HTTP 401). The connector should ask
    /// `auth` for a fresh token or ask the learner to sign in again.
    #[error("storage provider rejected the access token")]
    Unauthorized,
    /// The provider throttled the request (HTTP 429 or 503).
    #[error("storage provider rate limited the request")]
    RateLimited {
        /// Seconds from the `Retry-After` header, when the provider sent one.
        retry_after_secs: Option<u64>,
    },
    /// The stored bytes are not a valid document: bad JSON, wrong schema
    /// name or a checksum mismatch.
    #[error("corrupt document: {0}")]
    Corrupt(String),
    /// Any other provider or I/O failure.
    #[error("storage provider error: {0}")]
    Provider(String),
    /// The path is not a valid relative app-folder path (see
    /// [`validate_path`](crate::validate_path)). Added to the README contract.
    #[error("invalid path: {0}")]
    InvalidPath(String),
    /// The stored document was written by a newer schema version than this
    /// build understands. Added to the README contract.
    #[error("document schema version {found} is newer than supported version {supported}")]
    SchemaTooNew {
        /// Version found in the file.
        found: u32,
        /// Highest version this build understands.
        supported: u32,
    },
}

impl StoreError {
    /// True for errors where retrying the same request later can succeed
    /// without re-reading (rate limiting).
    pub fn is_rate_limited(&self) -> bool {
        matches!(self, StoreError::RateLimited { .. })
    }
}
