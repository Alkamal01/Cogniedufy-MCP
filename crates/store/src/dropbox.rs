use std::sync::Arc;

use async_trait::async_trait;
use reqwest::StatusCode;
use serde_json::{Value, json};

use crate::http::{HttpCore, error_code, read_with_retry, trim_base};
use crate::path::{prefix_folder, validate_path, validate_prefix};
use crate::{Revision, Storage, StoreError, StoredFile, TokenSource};

/// Default Dropbox RPC endpoint base.
const DEFAULT_API_BASE: &str = "https://api.dropboxapi.com/2";
/// Default Dropbox content endpoint base.
const DEFAULT_CONTENT_BASE: &str = "https://content.dropboxapi.com/2";

/// Dropbox app-folder storage (API v2).
///
/// With an app-folder access token `/` is the root of the app folder, so
/// `courses/a.json` is stored at `/courses/a.json`.
///
/// * Revision: the file's `rev`.
/// * Create: `files/upload` with `mode: add`, `autorename: false`.
/// * Replace: `files/upload` with `mode: {".tag": "update", "update": rev}`
///   and `strict_conflict: true`, so Dropbox itself enforces the
///   precondition. `path/conflict` errors map to [`StoreError::Conflict`].
/// * Read: `files/download`, revision from the `Dropbox-API-Result` header.
/// * Delete: `files/delete_v2` with `parent_rev`.
/// * List: `files/list_folder` (recursive) plus `list_folder/continue`.
///
/// Dropbox paths are case-insensitive; `list` returns `path_display`, so
/// callers should use lowercase paths to get back exactly what they wrote.
#[derive(Clone)]
pub struct DropboxStorage {
    core: HttpCore,
    api_base: String,
    content_base: String,
}

impl std::fmt::Debug for DropboxStorage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DropboxStorage")
            .field("api_base", &self.api_base)
            .field("content_base", &self.content_base)
            .finish_non_exhaustive()
    }
}

fn dropbox_path(path: &str) -> String {
    format!("/{path}")
}

impl DropboxStorage {
    /// Storage against the real Dropbox API with the given access token.
    pub fn new(token: impl TokenSource + 'static) -> Self {
        Self::with_token_source(Arc::new(token))
    }

    /// Like [`DropboxStorage::new`] with a shared token source.
    pub fn with_token_source(token: Arc<dyn TokenSource>) -> Self {
        DropboxStorage {
            core: HttpCore::new("dropbox", token),
            api_base: DEFAULT_API_BASE.to_owned(),
            content_base: DEFAULT_CONTENT_BASE.to_owned(),
        }
    }

    /// Overrides both endpoint bases (for example a mock server at
    /// `http://127.0.0.1:1234/2`).
    pub fn with_base_url(self, base: &str) -> Self {
        self.with_base_urls(base, base)
    }

    /// Overrides the RPC (`api.dropboxapi.com/2`) and content
    /// (`content.dropboxapi.com/2`) endpoint bases separately.
    pub fn with_base_urls(mut self, api_base: &str, content_base: &str) -> Self {
        self.api_base = trim_base(api_base);
        self.content_base = trim_base(content_base);
        self
    }

    /// Uses a custom `reqwest` client.
    pub fn with_client(mut self, client: reqwest::Client) -> Self {
        self.core = self.core.with_client(client);
        self
    }

    /// Splits a 409 body into its `error_summary`.
    async fn summary(&self, resp: reqwest::Response) -> String {
        resp.json::<Value>()
            .await
            .ok()
            .as_ref()
            .and_then(error_code)
            .unwrap_or_default()
    }

    async fn rpc(&self, endpoint: &str, body: Value) -> Result<reqwest::Response, StoreError> {
        let token = self.core.token().await?;
        self.core
            .client
            .post(format!("{}/{endpoint}", self.api_base))
            .bearer_auth(token)
            .json(&body)
            .send()
            .await
            .map_err(|e| self.core.send_error(e))
    }

    async fn read_once(&self, path: &str) -> Result<Option<StoredFile>, StoreError> {
        let token = self.core.token().await?;
        let arg = json!({ "path": dropbox_path(path) }).to_string();
        let resp = self
            .core
            .client
            .post(format!("{}/files/download", self.content_base))
            .bearer_auth(token)
            .header("Dropbox-API-Arg", arg)
            .send()
            .await
            .map_err(|e| self.core.send_error(e))?;
        match resp.status() {
            s if s.is_success() => {
                let meta: Value = resp
                    .headers()
                    .get("Dropbox-API-Result")
                    .and_then(|v| v.to_str().ok())
                    .and_then(|v| serde_json::from_str(v).ok())
                    .ok_or_else(|| {
                        StoreError::Provider("dropbox: missing Dropbox-API-Result".into())
                    })?;
                let rev = meta
                    .get("rev")
                    .and_then(Value::as_str)
                    .ok_or_else(|| StoreError::Provider("dropbox: missing rev".into()))?
                    .to_owned();
                let bytes = self.core.bytes(resp).await?;
                Ok(Some(StoredFile {
                    bytes,
                    revision: Revision(rev),
                }))
            }
            StatusCode::CONFLICT => {
                let summary = self.summary(resp).await;
                if summary.contains("not_found") || summary.contains("not_file") {
                    Ok(None)
                } else {
                    Err(StoreError::Provider(format!("dropbox: {summary}")))
                }
            }
            _ => Err(self.core.error(resp).await),
        }
    }

    /// Current revision of a file, `None` when it does not exist.
    async fn current_rev(&self, path: &str) -> Result<Option<String>, StoreError> {
        read_with_retry(self.core.provider, || async {
            let resp = self
                .rpc("files/get_metadata", json!({ "path": dropbox_path(path) }))
                .await?;
            match resp.status() {
                s if s.is_success() => {
                    let meta = self.core.json(resp).await?;
                    if meta.get(".tag").and_then(Value::as_str) != Some("file") {
                        return Ok(None);
                    }
                    Ok(meta.get("rev").and_then(Value::as_str).map(str::to_owned))
                }
                StatusCode::CONFLICT => {
                    let summary = self.summary(resp).await;
                    if summary.contains("not_found") {
                        Ok(None)
                    } else {
                        Err(StoreError::Provider(format!("dropbox: {summary}")))
                    }
                }
                _ => Err(self.core.error(resp).await),
            }
        })
        .await
    }

    fn collect_entries(value: &Value, out: &mut Vec<String>) {
        if let Some(entries) = value.get("entries").and_then(Value::as_array) {
            for entry in entries {
                if entry.get(".tag").and_then(Value::as_str) != Some("file") {
                    continue;
                }
                if let Some(p) = entry.get("path_display").and_then(Value::as_str) {
                    out.push(p.trim_start_matches('/').to_owned());
                }
            }
        }
    }

    async fn list_page(&self, endpoint: &str, body: Value) -> Result<Option<Value>, StoreError> {
        read_with_retry(self.core.provider, || async {
            let resp = self.rpc(endpoint, body.clone()).await?;
            match resp.status() {
                s if s.is_success() => Ok(Some(self.core.json(resp).await?)),
                StatusCode::CONFLICT => {
                    let summary = self.summary(resp).await;
                    if summary.contains("not_found") {
                        Ok(None)
                    } else {
                        Err(StoreError::Provider(format!("dropbox: {summary}")))
                    }
                }
                _ => Err(self.core.error(resp).await),
            }
        })
        .await
    }
}

#[async_trait]
impl Storage for DropboxStorage {
    async fn read(&self, path: &str) -> Result<Option<StoredFile>, StoreError> {
        validate_path(path)?;
        read_with_retry(self.core.provider, || self.read_once(path)).await
    }

    async fn write(
        &self,
        path: &str,
        bytes: &[u8],
        expected: Option<&Revision>,
    ) -> Result<Revision, StoreError> {
        validate_path(path)?;
        let mode = match expected {
            None => json!("add"),
            Some(rev) => json!({ ".tag": "update", "update": rev.0 }),
        };
        let arg = json!({
            "path": dropbox_path(path),
            "mode": mode,
            "autorename": false,
            "mute": true,
            "strict_conflict": true,
        })
        .to_string();
        let token = self.core.token().await?;
        let resp = self
            .core
            .client
            .post(format!("{}/files/upload", self.content_base))
            .bearer_auth(token)
            .header("Dropbox-API-Arg", arg)
            .header("Content-Type", "application/octet-stream")
            .body(bytes.to_vec())
            .send()
            .await
            .map_err(|e| self.core.send_error(e))?;
        match resp.status() {
            s if s.is_success() => {
                let meta = self.core.json(resp).await?;
                meta.get("rev")
                    .and_then(Value::as_str)
                    .map(|r| Revision(r.to_owned()))
                    .ok_or_else(|| StoreError::Provider("dropbox: missing rev".into()))
            }
            StatusCode::CONFLICT => {
                let summary = self.summary(resp).await;
                if summary.contains("conflict") || summary.contains("not_found") {
                    Err(StoreError::Conflict)
                } else {
                    Err(StoreError::Provider(format!("dropbox: {summary}")))
                }
            }
            _ => Err(self.core.error(resp).await),
        }
    }

    async fn delete(&self, path: &str, expected: Option<&Revision>) -> Result<(), StoreError> {
        validate_path(path)?;
        let mut body = json!({ "path": dropbox_path(path) });
        if let Some(rev) = expected {
            body["parent_rev"] = json!(rev.0);
        }
        let resp = self.rpc("files/delete_v2", body).await?;
        match resp.status() {
            s if s.is_success() => Ok(()),
            StatusCode::CONFLICT => {
                let summary = self.summary(resp).await;
                match expected {
                    // A parent_rev mismatch is reported as a lookup error;
                    // ask for the current revision to tell the cases apart.
                    Some(rev) => match self.current_rev(path).await? {
                        None => Err(StoreError::NotFound),
                        Some(cur) if cur != rev.0 => Err(StoreError::Conflict),
                        Some(_) => Err(StoreError::Provider(format!("dropbox: {summary}"))),
                    },
                    None if summary.contains("not_found") => Err(StoreError::NotFound),
                    None => Err(StoreError::Provider(format!("dropbox: {summary}"))),
                }
            }
            _ => Err(self.core.error(resp).await),
        }
    }

    async fn list(&self, prefix: &str) -> Result<Vec<String>, StoreError> {
        validate_prefix(prefix)?;
        let folder = prefix_folder(prefix);
        let root = if folder.is_empty() {
            String::new()
        } else {
            dropbox_path(folder)
        };
        let mut out = Vec::new();
        let first = self
            .list_page(
                "files/list_folder",
                json!({ "path": root, "recursive": true, "include_deleted": false }),
            )
            .await?;
        let Some(mut page) = first else {
            return Ok(out);
        };
        loop {
            Self::collect_entries(&page, &mut out);
            let more = page.get("has_more").and_then(Value::as_bool) == Some(true);
            let cursor = page
                .get("cursor")
                .and_then(Value::as_str)
                .map(str::to_owned);
            match (more, cursor) {
                (true, Some(cursor)) => {
                    page = self
                        .list_page("files/list_folder/continue", json!({ "cursor": cursor }))
                        .await?
                        .ok_or_else(|| StoreError::Provider("dropbox: cursor expired".into()))?;
                }
                _ => break,
            }
        }
        out.retain(|p| p.starts_with(prefix) && validate_path(p).is_ok());
        out.sort();
        out.dedup();
        Ok(out)
    }
}
