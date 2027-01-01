use async_trait::async_trait;
use serde::{Deserialize, Serialize};

use crate::StoreError;

/// An opaque provider revision: a Drive `headRevisionId`, a Dropbox `rev`, a
/// OneDrive `eTag`, a counter or a content hash. Only compare for equality.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Revision(pub String);

impl Revision {
    /// The raw revision string.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Display for Revision {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// File contents together with the revision they were read at.
#[derive(Clone, PartialEq, Eq)]
pub struct StoredFile {
    /// Raw file bytes.
    pub bytes: Vec<u8>,
    /// Revision of exactly these bytes; pass it back as `expected` to write.
    pub revision: Revision,
}

impl std::fmt::Debug for StoredFile {
    // Never print file contents: they are learner data.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StoredFile")
            .field("len", &self.bytes.len())
            .field("revision", &self.revision)
            .finish()
    }
}

/// Byte storage with conditional writes, inside one app folder.
///
/// All paths are validated with [`validate_path`](crate::validate_path)
/// (prefixes with [`validate_prefix`](crate::validate_prefix)); invalid ones
/// fail with [`StoreError::InvalidPath`] before any I/O.
#[async_trait]
pub trait Storage: Send + Sync {
    /// Reads a file. `Ok(None)` when the file does not exist.
    async fn read(&self, path: &str) -> Result<Option<StoredFile>, StoreError>;

    /// Writes a file conditionally and returns its new revision.
    ///
    /// * `expected: None`: create; fails with [`StoreError::Conflict`] if the
    ///   file already exists.
    /// * `expected: Some(rev)`: replace; fails with [`StoreError::Conflict`]
    ///   unless the file exists with revision `rev`.
    async fn write(
        &self,
        path: &str,
        bytes: &[u8],
        expected: Option<&Revision>,
    ) -> Result<Revision, StoreError>;

    /// Deletes a file.
    ///
    /// * `expected: None`: unconditional delete.
    /// * `expected: Some(rev)`: fails with [`StoreError::Conflict`] unless the
    ///   current revision is `rev`.
    ///
    /// A missing file fails with [`StoreError::NotFound`].
    async fn delete(&self, path: &str, expected: Option<&Revision>) -> Result<(), StoreError>;

    /// Lists file paths (not folders) that start with `prefix`, sorted.
    /// An empty prefix lists every file.
    async fn list(&self, prefix: &str) -> Result<Vec<String>, StoreError>;
}

#[async_trait]
impl<S: Storage + ?Sized> Storage for std::sync::Arc<S> {
    async fn read(&self, path: &str) -> Result<Option<StoredFile>, StoreError> {
        (**self).read(path).await
    }
    async fn write(
        &self,
        path: &str,
        bytes: &[u8],
        expected: Option<&Revision>,
    ) -> Result<Revision, StoreError> {
        (**self).write(path, bytes, expected).await
    }
    async fn delete(&self, path: &str, expected: Option<&Revision>) -> Result<(), StoreError> {
        (**self).delete(path, expected).await
    }
    async fn list(&self, prefix: &str) -> Result<Vec<String>, StoreError> {
        (**self).list(prefix).await
    }
}

#[async_trait]
impl<S: Storage + ?Sized> Storage for Box<S> {
    async fn read(&self, path: &str) -> Result<Option<StoredFile>, StoreError> {
        (**self).read(path).await
    }
    async fn write(
        &self,
        path: &str,
        bytes: &[u8],
        expected: Option<&Revision>,
    ) -> Result<Revision, StoreError> {
        (**self).write(path, bytes, expected).await
    }
    async fn delete(&self, path: &str, expected: Option<&Revision>) -> Result<(), StoreError> {
        (**self).delete(path, expected).await
    }
    async fn list(&self, prefix: &str) -> Result<Vec<String>, StoreError> {
        (**self).list(prefix).await
    }
}
