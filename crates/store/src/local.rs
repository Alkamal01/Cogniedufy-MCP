use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use async_trait::async_trait;
use rand::Rng;
use sha2::{Digest, Sha256};
use tokio::io::AsyncWriteExt;

use crate::locks::LOCKS;
use crate::path::{prefix_folder, validate_path, validate_prefix};
use crate::{Revision, Storage, StoreError, StoredFile};

/// Storage in a folder on local disk, for the desktop and self-host case.
///
/// * Revision: lowercase hex SHA-256 of the file contents.
/// * Writes go to a temporary file (`.name.tmp-<random>`, fsynced) in the
///   same folder and are moved into place with an atomic rename, so readers
///   never see a partial file.
/// * The check-and-rename runs under a process-wide lock per file, so
///   concurrent writers in one process are safe, including several
///   `LocalDirStorage` values on the same folder. Writers in other processes
///   are not coordinated.
#[derive(Debug, Clone)]
pub struct LocalDirStorage {
    root: PathBuf,
}

fn io_err(op: &str, e: std::io::Error) -> StoreError {
    StoreError::Provider(format!("local {op} failed: {}", e.kind()))
}

fn hash(bytes: &[u8]) -> Revision {
    Revision(hex::encode(Sha256::digest(bytes)))
}

impl LocalDirStorage {
    /// Uses `root` as the app folder, creating it if needed.
    pub fn new(root: impl AsRef<Path>) -> Result<Self, StoreError> {
        let root = root.as_ref();
        std::fs::create_dir_all(root).map_err(|e| io_err("create root", e))?;
        let root = root.canonicalize().map_err(|e| io_err("resolve root", e))?;
        Ok(LocalDirStorage { root })
    }

    /// The resolved root folder.
    pub fn root(&self) -> &Path {
        &self.root
    }

    fn full(&self, path: &str) -> PathBuf {
        let mut p = self.root.clone();
        p.extend(path.split('/'));
        p
    }

    fn lock_key(&self, path: &str) -> String {
        format!("local:{}/{}", self.root.display(), path)
    }

    async fn current(&self, full: &Path) -> Result<Option<Vec<u8>>, StoreError> {
        match tokio::fs::read(full).await {
            Ok(bytes) => Ok(Some(bytes)),
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
            Err(e) => Err(io_err("read", e)),
        }
    }
}

#[async_trait]
impl Storage for LocalDirStorage {
    async fn read(&self, path: &str) -> Result<Option<StoredFile>, StoreError> {
        validate_path(path)?;
        Ok(self
            .current(&self.full(path))
            .await?
            .map(|bytes| StoredFile {
                revision: hash(&bytes),
                bytes,
            }))
    }

    async fn write(
        &self,
        path: &str,
        bytes: &[u8],
        expected: Option<&Revision>,
    ) -> Result<Revision, StoreError> {
        validate_path(path)?;
        let full = self.full(path);
        let _guard = LOCKS.lock(&self.lock_key(path)).await;

        let current = self.current(&full).await?.map(|b| hash(&b));
        match (current.as_ref(), expected) {
            (None, None) => {}
            (Some(cur), Some(exp)) if cur == exp => {}
            _ => return Err(StoreError::Conflict),
        }

        let dir = full.parent().unwrap_or(&self.root).to_path_buf();
        tokio::fs::create_dir_all(&dir)
            .await
            .map_err(|e| io_err("create folder", e))?;
        let name = full
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        let suffix: u64 = rand::thread_rng().r#gen();
        let tmp = dir.join(format!(".{name}.tmp-{suffix:016x}"));

        let result = async {
            let mut file = tokio::fs::File::create(&tmp)
                .await
                .map_err(|e| io_err("create temp file", e))?;
            file.write_all(bytes)
                .await
                .map_err(|e| io_err("write", e))?;
            file.sync_all().await.map_err(|e| io_err("sync", e))?;
            drop(file);
            tokio::fs::rename(&tmp, &full)
                .await
                .map_err(|e| io_err("rename", e))
        }
        .await;
        if result.is_err() {
            let _ = tokio::fs::remove_file(&tmp).await;
        }
        result?;
        Ok(hash(bytes))
    }

    async fn delete(&self, path: &str, expected: Option<&Revision>) -> Result<(), StoreError> {
        validate_path(path)?;
        let full = self.full(path);
        let _guard = LOCKS.lock(&self.lock_key(path)).await;
        let Some(bytes) = self.current(&full).await? else {
            return Err(StoreError::NotFound);
        };
        if let Some(exp) = expected {
            if hash(&bytes) != *exp {
                return Err(StoreError::Conflict);
            }
        }
        match tokio::fs::remove_file(&full).await {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == ErrorKind::NotFound => Err(StoreError::NotFound),
            Err(e) => Err(io_err("delete", e)),
        }
    }

    async fn list(&self, prefix: &str) -> Result<Vec<String>, StoreError> {
        validate_prefix(prefix)?;
        let folder = prefix_folder(prefix).to_owned();
        let start = if folder.is_empty() {
            self.root.clone()
        } else {
            self.full(&folder)
        };
        let prefix = prefix.to_owned();
        tokio::task::spawn_blocking(move || {
            let mut out = Vec::new();
            walk(&start, &folder, &mut out)?;
            out.retain(|p| p.starts_with(&prefix));
            out.sort();
            Ok(out)
        })
        .await
        .map_err(|_| StoreError::Provider("local list task failed".into()))?
    }
}

fn walk(dir: &Path, rel: &str, out: &mut Vec<String>) -> Result<(), StoreError> {
    let entries = match std::fs::read_dir(dir) {
        Ok(e) => e,
        Err(e) if e.kind() == ErrorKind::NotFound || e.kind() == ErrorKind::NotADirectory => {
            return Ok(());
        }
        Err(e) => return Err(io_err("list", e)),
    };
    for entry in entries {
        let entry = entry.map_err(|e| io_err("list", e))?;
        let Ok(name) = entry.file_name().into_string() else {
            continue;
        };
        if name.starts_with('.') {
            continue; // temporary files and anything we did not write
        }
        let child = if rel.is_empty() {
            name
        } else {
            format!("{rel}/{name}")
        };
        let kind = entry.file_type().map_err(|e| io_err("list", e))?;
        if kind.is_dir() {
            walk(&entry.path(), &child, out)?;
        } else if kind.is_file() && validate_path(&child).is_ok() {
            out.push(child);
        }
    }
    Ok(())
}
