//! Hub persistence: a small key-value store with compare-and-swap writes and
//! an append-only audit log.
//!
//! Keys are slash-separated relative paths made of `[A-Za-z0-9_.-]`
//! segments (no `..`). A [`Revision`] is the SHA-256 of the stored bytes,
//! so both implementations agree on revisions. Conditional writes are
//! atomic: [`MemoryHubStore`] holds a mutex, [`JsonDirHubStore`] holds a
//! mutex around compare + write-temp + fsync + rename. One hub process per
//! data directory.
//!
//! The audit log has no delete or rewrite operation; generic key
//! operations refuse the `audit/` prefix.

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use serde::Serialize;
use serde::de::DeserializeOwned;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::sync::Mutex;

use crate::canonical::to_canonical_bytes;
use crate::model::AuditEntry;
use crate::signing::sha256_hex;

/// Revision of a stored value (SHA-256 hex of its bytes).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Revision(pub String);

/// A stored value with its revision.
#[derive(Clone, Debug)]
pub struct Stored {
    /// Bytes.
    pub bytes: Vec<u8>,
    /// Revision.
    pub revision: Revision,
}

/// Write precondition.
#[derive(Clone, Debug)]
pub enum Expect {
    /// Unconditional.
    Any,
    /// The key must not exist.
    Absent,
    /// The current revision must equal this.
    Revision(Revision),
}

/// Store errors.
#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    /// Precondition failed.
    #[error("conflict")]
    Conflict,
    /// Invalid or reserved key.
    #[error("invalid key")]
    InvalidKey,
    /// Stored data could not be decoded.
    #[error("corrupt data: {0}")]
    Corrupt(String),
    /// I/O failure.
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
}

/// What to append to the audit log; `seq` and hashes are assigned by the store.
#[derive(Clone, Debug)]
pub struct AuditDraft {
    /// Time.
    pub at: DateTime<Utc>,
    /// Actor.
    pub actor: String,
    /// Action.
    pub action: String,
    /// Target type.
    pub target_type: String,
    /// Target id.
    pub target_id: String,
    /// Non-sensitive details.
    pub details: serde_json::Value,
}

/// Hub persistence.
#[async_trait]
pub trait HubStore: Send + Sync {
    /// Reads a key.
    async fn read(&self, key: &str) -> Result<Option<Stored>, StoreError>;
    /// Writes a key under a precondition.
    async fn write(
        &self,
        key: &str,
        bytes: Vec<u8>,
        expect: Expect,
    ) -> Result<Revision, StoreError>;
    /// Deletes a key; returns whether it existed.
    async fn delete(&self, key: &str) -> Result<bool, StoreError>;
    /// Lists keys under a prefix (recursive), sorted.
    async fn list(&self, prefix: &str) -> Result<Vec<String>, StoreError>;
    /// Appends an audit entry.
    async fn append_audit(&self, draft: AuditDraft) -> Result<AuditEntry, StoreError>;
    /// Reads audit entries with `seq > after`, at most `limit`.
    async fn audit_entries(&self, after: u64, limit: usize) -> Result<Vec<AuditEntry>, StoreError>;
}

/// Validates a key.
pub fn valid_key(key: &str) -> bool {
    !key.is_empty()
        && key.len() <= 512
        && key.split('/').all(|seg| {
            !seg.is_empty()
                && seg != "."
                && seg != ".."
                && seg
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
        })
}

fn check_key(key: &str) -> Result<(), StoreError> {
    if !valid_key(key) || key == "audit" || key.starts_with("audit/") {
        return Err(StoreError::InvalidKey);
    }
    Ok(())
}

fn revision_of(bytes: &[u8]) -> Revision {
    Revision(sha256_hex(bytes))
}

fn chain(prev: Option<&AuditEntry>, seq: u64, draft: AuditDraft) -> Result<AuditEntry, StoreError> {
    let prev_hash = prev.map(|e| e.hash.clone()).unwrap_or_default();
    let mut entry = AuditEntry {
        seq,
        at: draft.at,
        actor: draft.actor,
        action: draft.action,
        target_type: draft.target_type,
        target_id: draft.target_id,
        details: draft.details,
        prev_hash: prev_hash.clone(),
        hash: String::new(),
    };
    entry.hash = audit_hash(&entry)?;
    Ok(entry)
}

/// Recomputes the hash of an audit entry (`hash` field ignored).
pub fn audit_hash(entry: &AuditEntry) -> Result<String, StoreError> {
    let mut body = entry.clone();
    body.hash = String::new();
    let mut bytes = entry.prev_hash.as_bytes().to_vec();
    bytes.extend(to_canonical_bytes(&body).map_err(|e| StoreError::Corrupt(e.to_string()))?);
    Ok(sha256_hex(&bytes))
}

/// Checks the hash chain of consecutive entries starting at seq 1.
pub fn verify_audit_chain(entries: &[AuditEntry]) -> bool {
    let mut prev = String::new();
    for (i, e) in entries.iter().enumerate() {
        if e.seq != i as u64 + 1
            || e.prev_hash != prev
            || audit_hash(e).ok().as_deref() != Some(e.hash.as_str())
        {
            return false;
        }
        prev = e.hash.clone();
    }
    true
}

/// In-memory store for tests and ephemeral hubs.
#[derive(Default, Clone)]
pub struct MemoryHubStore {
    inner: Arc<Mutex<MemoryInner>>,
}

#[derive(Default)]
struct MemoryInner {
    values: BTreeMap<String, Vec<u8>>,
    audit: Vec<AuditEntry>,
}

impl MemoryHubStore {
    /// Empty store.
    pub fn new() -> Self {
        Self::default()
    }
}

#[async_trait]
impl HubStore for MemoryHubStore {
    async fn read(&self, key: &str) -> Result<Option<Stored>, StoreError> {
        check_key(key)?;
        let inner = self.inner.lock().await;
        Ok(inner.values.get(key).map(|b| Stored {
            bytes: b.clone(),
            revision: revision_of(b),
        }))
    }

    async fn write(
        &self,
        key: &str,
        bytes: Vec<u8>,
        expect: Expect,
    ) -> Result<Revision, StoreError> {
        check_key(key)?;
        let mut inner = self.inner.lock().await;
        let current = inner.values.get(key).map(|b| revision_of(b));
        precondition(current.as_ref(), &expect)?;
        let rev = revision_of(&bytes);
        inner.values.insert(key.to_owned(), bytes);
        Ok(rev)
    }

    async fn delete(&self, key: &str) -> Result<bool, StoreError> {
        check_key(key)?;
        Ok(self.inner.lock().await.values.remove(key).is_some())
    }

    async fn list(&self, prefix: &str) -> Result<Vec<String>, StoreError> {
        let inner = self.inner.lock().await;
        Ok(inner
            .values
            .keys()
            .filter(|k| k.starts_with(prefix))
            .cloned()
            .collect())
    }

    async fn append_audit(&self, draft: AuditDraft) -> Result<AuditEntry, StoreError> {
        let mut inner = self.inner.lock().await;
        let seq = inner.audit.len() as u64 + 1;
        let entry = chain(inner.audit.last(), seq, draft)?;
        inner.audit.push(entry.clone());
        Ok(entry)
    }

    async fn audit_entries(&self, after: u64, limit: usize) -> Result<Vec<AuditEntry>, StoreError> {
        let inner = self.inner.lock().await;
        Ok(inner
            .audit
            .iter()
            .filter(|e| e.seq > after)
            .take(limit)
            .cloned()
            .collect())
    }
}

fn precondition(current: Option<&Revision>, expect: &Expect) -> Result<(), StoreError> {
    match (expect, current) {
        (Expect::Any, _) => Ok(()),
        (Expect::Absent, None) => Ok(()),
        (Expect::Revision(want), Some(have)) if want == have => Ok(()),
        _ => Err(StoreError::Conflict),
    }
}

/// A folder of JSON files. Writes go to a temporary file that is fsynced
/// and renamed over the target. Audit entries are individual files created
/// with `create_new`, so existing entries are never overwritten.
pub struct JsonDirHubStore {
    root: PathBuf,
    lock: Mutex<Option<AuditEntry>>, // last audit entry, loaded lazily
}

impl JsonDirHubStore {
    /// Opens (and creates) the data directory.
    pub async fn open(root: impl Into<PathBuf>) -> Result<Self, StoreError> {
        let root = root.into();
        tokio::fs::create_dir_all(root.join("audit")).await?;
        let store = JsonDirHubStore {
            root,
            lock: Mutex::new(None),
        };
        let last = store.load_last_audit().await?;
        *store.lock.lock().await = last;
        Ok(store)
    }

    fn path(&self, key: &str) -> PathBuf {
        self.root.join(key)
    }

    async fn load_last_audit(&self) -> Result<Option<AuditEntry>, StoreError> {
        let mut names = audit_files(&self.root.join("audit")).await?;
        names.sort();
        match names.last() {
            None => Ok(None),
            Some(name) => {
                let bytes = tokio::fs::read(self.root.join("audit").join(name)).await?;
                serde_json::from_slice(&bytes)
                    .map(Some)
                    .map_err(|e| StoreError::Corrupt(e.to_string()))
            }
        }
    }
}

async fn audit_files(dir: &Path) -> Result<Vec<String>, StoreError> {
    let mut out = Vec::new();
    let mut rd = tokio::fs::read_dir(dir).await?;
    while let Some(entry) = rd.next_entry().await? {
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.ends_with(".json") && name.len() == 25 {
            out.push(name);
        }
    }
    Ok(out)
}

async fn read_optional(path: &Path) -> Result<Option<Vec<u8>>, StoreError> {
    match tokio::fs::read(path).await {
        Ok(b) => Ok(Some(b)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.into()),
    }
}

async fn write_atomic(path: &Path, bytes: &[u8]) -> Result<(), StoreError> {
    use tokio::io::AsyncWriteExt;
    let dir = path.parent().ok_or(StoreError::InvalidKey)?;
    tokio::fs::create_dir_all(dir).await?;
    let tmp = dir.join(format!(".tmp-{}", uuid::Uuid::new_v4().simple()));
    let mut file = tokio::fs::File::create(&tmp).await?;
    file.write_all(bytes).await?;
    file.sync_all().await?;
    drop(file);
    if let Err(e) = tokio::fs::rename(&tmp, path).await {
        let _ = tokio::fs::remove_file(&tmp).await;
        return Err(e.into());
    }
    if let Ok(d) = tokio::fs::File::open(dir).await {
        let _ = d.sync_all().await;
    }
    Ok(())
}

#[async_trait]
impl HubStore for JsonDirHubStore {
    async fn read(&self, key: &str) -> Result<Option<Stored>, StoreError> {
        check_key(key)?;
        Ok(read_optional(&self.path(key)).await?.map(|bytes| Stored {
            revision: revision_of(&bytes),
            bytes,
        }))
    }

    async fn write(
        &self,
        key: &str,
        bytes: Vec<u8>,
        expect: Expect,
    ) -> Result<Revision, StoreError> {
        check_key(key)?;
        let _guard = self.lock.lock().await;
        let path = self.path(key);
        let current = read_optional(&path).await?.map(|b| revision_of(&b));
        precondition(current.as_ref(), &expect)?;
        write_atomic(&path, &bytes).await?;
        Ok(revision_of(&bytes))
    }

    async fn delete(&self, key: &str) -> Result<bool, StoreError> {
        check_key(key)?;
        let _guard = self.lock.lock().await;
        match tokio::fs::remove_file(self.path(key)).await {
            Ok(()) => Ok(true),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(e.into()),
        }
    }

    async fn list(&self, prefix: &str) -> Result<Vec<String>, StoreError> {
        let mut out = Vec::new();
        let mut stack = vec![(self.root.clone(), String::new())];
        while let Some((dir, rel)) = stack.pop() {
            let mut rd = match tokio::fs::read_dir(&dir).await {
                Ok(rd) => rd,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(e) => return Err(e.into()),
            };
            while let Some(entry) = rd.next_entry().await? {
                let name = entry.file_name().to_string_lossy().into_owned();
                if name.starts_with(".tmp-") {
                    continue;
                }
                let key = if rel.is_empty() {
                    name.clone()
                } else {
                    format!("{rel}/{name}")
                };
                if key == "audit" {
                    continue;
                }
                if entry.file_type().await?.is_dir() {
                    // Only descend where the prefix can still match.
                    if key.starts_with(prefix) || prefix.starts_with(&format!("{key}/")) {
                        stack.push((entry.path(), key));
                    }
                } else if key.starts_with(prefix) {
                    out.push(key);
                }
            }
        }
        out.sort();
        Ok(out)
    }

    async fn append_audit(&self, draft: AuditDraft) -> Result<AuditEntry, StoreError> {
        use tokio::io::AsyncWriteExt;
        let mut last = self.lock.lock().await;
        let seq = last.as_ref().map_or(1, |e| e.seq + 1);
        let entry = chain(last.as_ref(), seq, draft)?;
        let path = self.root.join("audit").join(format!("{seq:020}.json"));
        let bytes = serde_json::to_vec(&entry).map_err(|e| StoreError::Corrupt(e.to_string()))?;
        let mut file = tokio::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
            .await?;
        file.write_all(&bytes).await?;
        file.sync_all().await?;
        *last = Some(entry.clone());
        Ok(entry)
    }

    async fn audit_entries(&self, after: u64, limit: usize) -> Result<Vec<AuditEntry>, StoreError> {
        let dir = self.root.join("audit");
        let mut names = audit_files(&dir).await?;
        names.sort();
        let mut out = Vec::new();
        for name in names {
            let seq: u64 = name[..20].parse().unwrap_or(0);
            if seq <= after {
                continue;
            }
            if out.len() >= limit {
                break;
            }
            let bytes = tokio::fs::read(dir.join(&name)).await?;
            out.push(
                serde_json::from_slice(&bytes).map_err(|e| StoreError::Corrupt(e.to_string()))?,
            );
        }
        Ok(out)
    }
}

/// Reads and decodes a JSON value.
pub async fn read_json<T: DeserializeOwned>(
    store: &dyn HubStore,
    key: &str,
) -> Result<Option<(T, Revision)>, StoreError> {
    match store.read(key).await? {
        None => Ok(None),
        Some(s) => serde_json::from_slice(&s.bytes)
            .map(|v| Some((v, s.revision)))
            .map_err(|e| StoreError::Corrupt(format!("{key}: {e}"))),
    }
}

/// Encodes and writes a JSON value.
pub async fn write_json<T: Serialize>(
    store: &dyn HubStore,
    key: &str,
    value: &T,
    expect: Expect,
) -> Result<Revision, StoreError> {
    let bytes = serde_json::to_vec_pretty(value).map_err(|e| StoreError::Corrupt(e.to_string()))?;
    store.write(key, bytes, expect).await
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn exercise(store: &dyn HubStore) {
        assert!(store.read("a/b.json").await.unwrap().is_none());
        let r1 = store
            .write("a/b.json", b"1".to_vec(), Expect::Absent)
            .await
            .unwrap();
        assert!(matches!(
            store.write("a/b.json", b"2".to_vec(), Expect::Absent).await,
            Err(StoreError::Conflict)
        ));
        let r2 = store
            .write("a/b.json", b"2".to_vec(), Expect::Revision(r1.clone()))
            .await
            .unwrap();
        assert!(matches!(
            store
                .write("a/b.json", b"3".to_vec(), Expect::Revision(r1))
                .await,
            Err(StoreError::Conflict)
        ));
        assert_eq!(store.read("a/b.json").await.unwrap().unwrap().revision, r2);
        store
            .write("a/c/d.json", b"x".to_vec(), Expect::Any)
            .await
            .unwrap();
        store
            .write("z.json", b"x".to_vec(), Expect::Any)
            .await
            .unwrap();
        assert_eq!(
            store.list("a/").await.unwrap(),
            vec!["a/b.json", "a/c/d.json"]
        );
        assert!(store.delete("a/b.json").await.unwrap());
        assert!(!store.delete("a/b.json").await.unwrap());
        assert!(matches!(
            store.write("../x", vec![], Expect::Any).await,
            Err(StoreError::InvalidKey)
        ));
        assert!(matches!(
            store.delete("audit/00000000000000000001.json").await,
            Err(StoreError::InvalidKey)
        ));
        for i in 0..3 {
            store
                .append_audit(AuditDraft {
                    at: Utc::now(),
                    actor: "hub".into(),
                    action: format!("test.{i}"),
                    target_type: "t".into(),
                    target_id: "x".into(),
                    details: serde_json::Value::Null,
                })
                .await
                .unwrap();
        }
        let entries = store.audit_entries(0, 10).await.unwrap();
        assert_eq!(entries.len(), 3);
        assert!(verify_audit_chain(&entries));
        assert_eq!(store.audit_entries(2, 10).await.unwrap().len(), 1);
        let mut tampered = entries.clone();
        tampered[1].action = "rewritten".into();
        assert!(!verify_audit_chain(&tampered));
    }

    #[tokio::test]
    async fn memory_store_contract() {
        exercise(&MemoryHubStore::new()).await;
    }

    #[tokio::test]
    async fn json_dir_store_contract() {
        let dir = tempfile::tempdir().unwrap();
        let store = JsonDirHubStore::open(dir.path()).await.unwrap();
        exercise(&store).await;
        // Reopen: audit sequence continues.
        drop(store);
        let store = JsonDirHubStore::open(dir.path()).await.unwrap();
        let e = store
            .append_audit(AuditDraft {
                at: Utc::now(),
                actor: "hub".into(),
                action: "again".into(),
                target_type: "t".into(),
                target_id: "x".into(),
                details: serde_json::Value::Null,
            })
            .await
            .unwrap();
        assert_eq!(e.seq, 4);
        assert!(verify_audit_chain(
            &store.audit_entries(0, 10).await.unwrap()
        ));
    }
}
