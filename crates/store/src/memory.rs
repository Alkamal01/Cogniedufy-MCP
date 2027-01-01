use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;

use crate::path::{validate_path, validate_prefix};
use crate::{Revision, Storage, StoreError, StoredFile};

#[derive(Default)]
struct Inner {
    files: HashMap<String, (Vec<u8>, u64)>,
    counter: u64,
}

/// In-memory storage for tests. Revisions are an incrementing counter shared
/// by all files. Clones share the same files.
#[derive(Clone, Default)]
pub struct MemoryStorage {
    inner: Arc<Mutex<Inner>>,
}

impl MemoryStorage {
    /// An empty store.
    pub fn new() -> Self {
        Self::default()
    }

    fn inner(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }
}

impl std::fmt::Debug for MemoryStorage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MemoryStorage")
            .field("files", &self.inner().files.len())
            .finish()
    }
}

#[async_trait]
impl Storage for MemoryStorage {
    async fn read(&self, path: &str) -> Result<Option<StoredFile>, StoreError> {
        validate_path(path)?;
        Ok(self.inner().files.get(path).map(|(bytes, rev)| StoredFile {
            bytes: bytes.clone(),
            revision: Revision(rev.to_string()),
        }))
    }

    async fn write(
        &self,
        path: &str,
        bytes: &[u8],
        expected: Option<&Revision>,
    ) -> Result<Revision, StoreError> {
        validate_path(path)?;
        let mut inner = self.inner();
        let current = inner.files.get(path).map(|(_, rev)| rev.to_string());
        match (current.as_deref(), expected) {
            (None, None) => {}
            (Some(cur), Some(exp)) if cur == exp.0 => {}
            _ => return Err(StoreError::Conflict),
        }
        inner.counter += 1;
        let rev = inner.counter;
        inner.files.insert(path.to_owned(), (bytes.to_vec(), rev));
        Ok(Revision(rev.to_string()))
    }

    async fn delete(&self, path: &str, expected: Option<&Revision>) -> Result<(), StoreError> {
        validate_path(path)?;
        let mut inner = self.inner();
        let Some((_, rev)) = inner.files.get(path) else {
            return Err(StoreError::NotFound);
        };
        if let Some(exp) = expected {
            if rev.to_string() != exp.0 {
                return Err(StoreError::Conflict);
            }
        }
        inner.files.remove(path);
        Ok(())
    }

    async fn list(&self, prefix: &str) -> Result<Vec<String>, StoreError> {
        validate_prefix(prefix)?;
        let mut paths: Vec<String> = self
            .inner()
            .files
            .keys()
            .filter(|p| p.starts_with(prefix))
            .cloned()
            .collect();
        paths.sort();
        Ok(paths)
    }
}
