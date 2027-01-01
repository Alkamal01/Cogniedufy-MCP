use std::sync::Arc;

use async_trait::async_trait;
use rand::Rng;
use reqwest::StatusCode;
use serde_json::{Value, json};

use crate::http::{HttpCore, map_status, read_with_retry, retry_after, trim_base};
use crate::locks::LOCKS;
use crate::path::{validate_path, validate_prefix};
use crate::{Revision, Storage, StoreError, StoredFile, TokenSource};

/// Default Google API base; `/drive/v3` and `/upload/drive/v3` are appended.
const DEFAULT_BASE: &str = "https://www.googleapis.com";
const FILE_FIELDS: &str = "id,name,headRevisionId,createdTime";

/// Google Drive storage in the hidden application data folder
/// (`drive.appdata` scope, `spaces=appDataFolder`, parent `appDataFolder`).
///
/// # Path mapping
///
/// The app data folder is used flat: the whole slash path is the Drive file
/// name (`courses/a.json` is one file named `courses/a.json` directly in
/// `appDataFolder`). Drive allows `/` in names, this needs no folder
/// bookkeeping, and listing a prefix is one paginated `files.list` with a
/// `name contains` query, filtered exactly on the client.
///
/// Drive does not enforce unique names. If two creates race, both files
/// exist; every reader picks the oldest (`createdTime`, then id), and each
/// creator lists the name again after creating and, if an older file
/// exists, deletes its own copy and returns [`StoreError::Conflict`].
///
/// # Revisions and conditional writes
///
/// The revision is the file's `headRevisionId`. Reads download exactly that
/// revision (`revisions.get?alt=media`), so bytes and revision always match.
///
/// Drive v3 has no precondition on `files.update`, so a replace is:
///
/// 1. take a process-wide lock on the file id (all writers in one connector
///    process are serialized, so there is no race among them);
/// 2. read `headRevisionId`; if it is not the expected revision, `Conflict`;
/// 3. upload the new content (`uploadType=media`);
/// 4. list the file's revisions and check that the revision just before ours
///    is the expected one. If another process wrote between steps 2 and 3,
///    it is not: we put that other writer's content back as the head
///    (best effort, guarded by the same check) and return `Conflict`, so
///    [`update_document`](crate::update_document) re-reads and re-applies
///    on top of it.
///
/// The remaining window is two connector processes writing the same file
/// within one round trip of each other. Step 4 repairs the common two-writer
/// case; with three or more interleaved cross-process writers an update can
/// still be lost. For one learner's files this is rare (one chat at a time).
///
/// Creates use `uploadType=multipart`; updates use `uploadType=media`.
#[derive(Clone)]
pub struct GoogleDriveStorage {
    core: HttpCore,
    base: String,
}

impl std::fmt::Debug for GoogleDriveStorage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GoogleDriveStorage")
            .field("base", &self.base)
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Clone)]
struct DriveFile {
    id: String,
    name: String,
    head: Option<String>,
    created: String,
}

impl DriveFile {
    fn from_json(v: &Value) -> Option<Self> {
        Some(DriveFile {
            id: v.get("id")?.as_str()?.to_owned(),
            name: v
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned(),
            head: v
                .get("headRevisionId")
                .and_then(Value::as_str)
                .map(str::to_owned),
            created: v
                .get("createdTime")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned(),
        })
    }
}

fn oldest(mut files: Vec<DriveFile>) -> Option<DriveFile> {
    files.sort_by(|a, b| a.created.cmp(&b.created).then_with(|| a.id.cmp(&b.id)));
    files.into_iter().next()
}

impl GoogleDriveStorage {
    /// Storage against the real Drive API with the given access token.
    pub fn new(token: impl TokenSource + 'static) -> Self {
        Self::with_token_source(Arc::new(token))
    }

    /// Like [`GoogleDriveStorage::new`] with a shared token source.
    pub fn with_token_source(token: Arc<dyn TokenSource>) -> Self {
        GoogleDriveStorage {
            core: HttpCore::new("gdrive", token),
            base: DEFAULT_BASE.to_owned(),
        }
    }

    /// Overrides the API base (default `https://www.googleapis.com`);
    /// `/drive/v3` and `/upload/drive/v3` are appended to it.
    pub fn with_base_url(mut self, base: &str) -> Self {
        self.base = trim_base(base);
        self
    }

    /// Uses a custom `reqwest` client.
    pub fn with_client(mut self, client: reqwest::Client) -> Self {
        self.core = self.core.with_client(client);
        self
    }

    fn api(&self, rest: &str) -> String {
        format!("{}/drive/v3/{rest}", self.base)
    }

    fn upload(&self, rest: &str) -> String {
        format!("{}/upload/drive/v3/{rest}", self.base)
    }

    /// Drive also signals rate limits as 403 with a `rateLimitExceeded`
    /// reason.
    async fn error(&self, resp: reqwest::Response) -> StoreError {
        let status = resp.status();
        let retry = retry_after(resp.headers());
        let body: Option<Value> = resp.json().await.ok();
        if status == StatusCode::FORBIDDEN {
            let reason = body
                .as_ref()
                .and_then(|b| b.pointer("/error/errors/0/reason"))
                .and_then(Value::as_str)
                .unwrap_or("");
            if reason == "rateLimitExceeded" || reason == "userRateLimitExceeded" {
                return StoreError::RateLimited {
                    retry_after_secs: retry,
                };
            }
        }
        map_status(self.core.provider, status, retry, body.as_ref())
    }

    async fn send(&self, req: reqwest::RequestBuilder) -> Result<reqwest::Response, StoreError> {
        let token = self.core.token().await?;
        req.bearer_auth(token)
            .send()
            .await
            .map_err(|e| self.core.send_error(e))
    }

    /// All app-data files matching a `q` expression (paginated).
    async fn query(&self, q: &str) -> Result<Vec<DriveFile>, StoreError> {
        let mut out = Vec::new();
        let mut page_token: Option<String> = None;
        loop {
            let page = read_with_retry(self.core.provider, || async {
                let mut params = vec![
                    ("spaces", "appDataFolder".to_owned()),
                    ("q", q.to_owned()),
                    ("fields", format!("nextPageToken,files({FILE_FIELDS})")),
                    ("pageSize", "1000".to_owned()),
                ];
                if let Some(t) = &page_token {
                    params.push(("pageToken", t.clone()));
                }
                let resp = self
                    .send(self.core.client.get(self.api("files")).query(&params))
                    .await?;
                if resp.status().is_success() {
                    self.core.json(resp).await
                } else {
                    Err(self.error(resp).await)
                }
            })
            .await?;
            out.extend(
                page.get("files")
                    .and_then(Value::as_array)
                    .into_iter()
                    .flatten()
                    .filter_map(DriveFile::from_json),
            );
            match page.get("nextPageToken").and_then(Value::as_str) {
                Some(t) if !t.is_empty() => page_token = Some(t.to_owned()),
                _ => return Ok(out),
            }
        }
    }

    async fn find_all(&self, path: &str) -> Result<Vec<DriveFile>, StoreError> {
        // Paths are validated: they contain no quotes or backslashes.
        let files = self
            .query(&format!("name = '{path}' and trashed = false"))
            .await?;
        Ok(files.into_iter().filter(|f| f.name == path).collect())
    }

    async fn find(&self, path: &str) -> Result<Option<DriveFile>, StoreError> {
        Ok(oldest(self.find_all(path).await?))
    }

    /// Current head revision by file id; `None` if the file is gone.
    async fn head(&self, id: &str) -> Result<Option<String>, StoreError> {
        read_with_retry(self.core.provider, || async {
            let resp = self
                .send(
                    self.core
                        .client
                        .get(self.api(&format!("files/{id}")))
                        .query(&[("fields", "id,headRevisionId,trashed")]),
                )
                .await?;
            match resp.status() {
                s if s.is_success() => {
                    let v = self.core.json(resp).await?;
                    if v.get("trashed").and_then(Value::as_bool) == Some(true) {
                        return Ok(None);
                    }
                    Ok(v.get("headRevisionId")
                        .and_then(Value::as_str)
                        .map(str::to_owned))
                }
                StatusCode::NOT_FOUND => Ok(None),
                _ => Err(self.error(resp).await),
            }
        })
        .await
    }

    /// Bytes of one revision; `None` if it no longer exists.
    async fn revision_bytes(&self, id: &str, rev: &str) -> Result<Option<Vec<u8>>, StoreError> {
        read_with_retry(self.core.provider, || async {
            let resp = self
                .send(
                    self.core
                        .client
                        .get(self.api(&format!("files/{id}/revisions/{rev}")))
                        .query(&[("alt", "media")]),
                )
                .await?;
            match resp.status() {
                s if s.is_success() => Ok(Some(self.core.bytes(resp).await?)),
                StatusCode::NOT_FOUND => Ok(None),
                _ => Err(self.error(resp).await),
            }
        })
        .await
    }

    /// All revision ids of a file, oldest first.
    async fn revision_ids(&self, id: &str) -> Result<Vec<String>, StoreError> {
        let mut out = Vec::new();
        let mut page_token: Option<String> = None;
        loop {
            let page = read_with_retry(self.core.provider, || async {
                let mut params = vec![
                    ("fields", "nextPageToken,revisions(id)".to_owned()),
                    ("pageSize", "1000".to_owned()),
                ];
                if let Some(t) = &page_token {
                    params.push(("pageToken", t.clone()));
                }
                let resp = self
                    .send(
                        self.core
                            .client
                            .get(self.api(&format!("files/{id}/revisions")))
                            .query(&params),
                    )
                    .await?;
                if resp.status().is_success() {
                    self.core.json(resp).await
                } else {
                    Err(self.error(resp).await)
                }
            })
            .await?;
            out.extend(
                page.get("revisions")
                    .and_then(Value::as_array)
                    .into_iter()
                    .flatten()
                    .filter_map(|r| r.get("id").and_then(Value::as_str).map(str::to_owned)),
            );
            match page.get("nextPageToken").and_then(Value::as_str) {
                Some(t) if !t.is_empty() => page_token = Some(t.to_owned()),
                _ => return Ok(out),
            }
        }
    }

    /// Uploads new content to an existing file; returns the new head.
    async fn upload_media(&self, id: &str, bytes: &[u8]) -> Result<String, StoreError> {
        let resp = self
            .send(
                self.core
                    .client
                    .patch(self.upload(&format!("files/{id}")))
                    .query(&[("uploadType", "media"), ("fields", "id,headRevisionId")])
                    .header("Content-Type", "application/json")
                    .body(bytes.to_vec()),
            )
            .await?;
        match resp.status() {
            s if s.is_success() => {
                let v = self.core.json(resp).await?;
                v.get("headRevisionId")
                    .and_then(Value::as_str)
                    .map(str::to_owned)
                    .ok_or_else(|| StoreError::Provider("gdrive: missing headRevisionId".into()))
            }
            StatusCode::NOT_FOUND => Err(StoreError::Conflict),
            _ => Err(self.error(resp).await),
        }
    }

    async fn create(&self, path: &str, bytes: &[u8]) -> Result<DriveFile, StoreError> {
        let metadata = json!({ "name": path, "parents": ["appDataFolder"] }).to_string();
        let boundary = loop {
            let b = format!("cogniedufy-{:032x}", rand::thread_rng().r#gen::<u128>());
            if !bytes.windows(b.len()).any(|w| w == b.as_bytes()) {
                break b;
            }
        };
        let mut body = Vec::with_capacity(bytes.len() + metadata.len() + 256);
        body.extend_from_slice(
            format!(
                "--{boundary}\r\nContent-Type: application/json; charset=UTF-8\r\n\r\n{metadata}\r\n--{boundary}\r\nContent-Type: application/json\r\n\r\n"
            )
            .as_bytes(),
        );
        body.extend_from_slice(bytes);
        body.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());

        let resp = self
            .send(
                self.core
                    .client
                    .post(self.upload("files"))
                    .query(&[("uploadType", "multipart"), ("fields", FILE_FIELDS)])
                    .header(
                        "Content-Type",
                        format!("multipart/related; boundary={boundary}"),
                    )
                    .body(body),
            )
            .await?;
        if !resp.status().is_success() {
            return Err(self.error(resp).await);
        }
        let v = self.core.json(resp).await?;
        DriveFile::from_json(&v)
            .ok_or_else(|| StoreError::Provider("gdrive: invalid create response".into()))
    }

    async fn delete_id(&self, id: &str) -> Result<(), StoreError> {
        let resp = self
            .send(self.core.client.delete(self.api(&format!("files/{id}"))))
            .await?;
        match resp.status() {
            s if s.is_success() => Ok(()),
            StatusCode::NOT_FOUND => Err(StoreError::NotFound),
            _ => Err(self.error(resp).await),
        }
    }

    /// Step 4 of the conditional write: checks that `ours` directly follows
    /// `expected`. On interleaving, restores the interleaved revision as the
    /// head (best effort) and returns `Conflict`.
    async fn verify_sequence(
        &self,
        id: &str,
        expected: &str,
        ours: &str,
    ) -> Result<(), StoreError> {
        let Ok(ids) = self.revision_ids(id).await else {
            return Ok(()); // our write landed; the check is best effort
        };
        let Some(pos) = ids.iter().position(|r| r == ours) else {
            return Ok(()); // revision history unavailable: cannot check
        };
        if pos == 0 || ids[pos - 1] == expected {
            return Ok(());
        }
        let interleaved = ids[pos - 1].clone();
        tracing::warn!(
            provider = "gdrive",
            "concurrent cross-process write detected; restoring the other write"
        );
        if let Ok(Some(bytes)) = self.revision_bytes(id, &interleaved).await {
            if self.head(id).await.ok().flatten().as_deref() == Some(ours) {
                let _ = self.upload_media(id, &bytes).await;
            }
        }
        Err(StoreError::Conflict)
    }
}

#[async_trait]
impl Storage for GoogleDriveStorage {
    async fn read(&self, path: &str) -> Result<Option<StoredFile>, StoreError> {
        validate_path(path)?;
        // A revision can vanish if the file changes between the lookup and
        // the download; look up again in that case.
        for _ in 0..3 {
            let Some(file) = self.find(path).await? else {
                return Ok(None);
            };
            let head = file
                .head
                .ok_or_else(|| StoreError::Provider("gdrive: file has no revision".into()))?;
            if let Some(bytes) = self.revision_bytes(&file.id, &head).await? {
                return Ok(Some(StoredFile {
                    bytes,
                    revision: Revision(head),
                }));
            }
        }
        Err(StoreError::Provider(
            "gdrive: file kept changing during read".into(),
        ))
    }

    async fn write(
        &self,
        path: &str,
        bytes: &[u8],
        expected: Option<&Revision>,
    ) -> Result<Revision, StoreError> {
        validate_path(path)?;
        match expected {
            None => {
                if self.find(path).await?.is_some() {
                    return Err(StoreError::Conflict);
                }
                let ours = self.create(path, bytes).await?;
                // Drive allows duplicate names: the oldest file wins.
                let winner = oldest(self.find_all(path).await?);
                if winner.as_ref().is_some_and(|w| w.id != ours.id) {
                    let _ = self.delete_id(&ours.id).await;
                    return Err(StoreError::Conflict);
                }
                ours.head
                    .map(Revision)
                    .ok_or_else(|| StoreError::Provider("gdrive: missing headRevisionId".into()))
            }
            Some(expected) => {
                let Some(file) = self.find(path).await? else {
                    return Err(StoreError::Conflict);
                };
                let _guard = LOCKS.lock(&format!("gdrive:{}", file.id)).await;
                if self.head(&file.id).await?.as_deref() != Some(expected.as_str()) {
                    return Err(StoreError::Conflict);
                }
                let new_head = self.upload_media(&file.id, bytes).await?;
                self.verify_sequence(&file.id, expected.as_str(), &new_head)
                    .await?;
                Ok(Revision(new_head))
            }
        }
    }

    async fn delete(&self, path: &str, expected: Option<&Revision>) -> Result<(), StoreError> {
        validate_path(path)?;
        let Some(file) = self.find(path).await? else {
            return Err(StoreError::NotFound);
        };
        let _guard = LOCKS.lock(&format!("gdrive:{}", file.id)).await;
        if let Some(expected) = expected {
            match self.head(&file.id).await? {
                None => return Err(StoreError::NotFound),
                Some(h) if h != expected.0 => return Err(StoreError::Conflict),
                Some(_) => {}
            }
        }
        self.delete_id(&file.id).await
    }

    async fn list(&self, prefix: &str) -> Result<Vec<String>, StoreError> {
        validate_prefix(prefix)?;
        let q = if prefix.is_empty() {
            "trashed = false".to_owned()
        } else {
            format!("name contains '{prefix}' and trashed = false")
        };
        let mut out: Vec<String> = self
            .query(&q)
            .await?
            .into_iter()
            .map(|f| f.name)
            .filter(|n| n.starts_with(prefix) && validate_path(n).is_ok())
            .collect();
        out.sort();
        out.dedup();
        Ok(out)
    }
}
