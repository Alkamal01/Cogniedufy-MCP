use std::sync::Arc;

use async_trait::async_trait;
use reqwest::StatusCode;
use serde_json::Value;

use crate::http::{HttpCore, read_with_retry, trim_base};
use crate::path::{prefix_folder, validate_path, validate_prefix};
use crate::{Revision, Storage, StoreError, StoredFile, TokenSource};

/// Default Microsoft Graph base.
const DEFAULT_BASE: &str = "https://graph.microsoft.com/v1.0";

/// OneDrive app-folder storage through Microsoft Graph
/// (`/me/drive/special/approot`).
///
/// * Revision: the item's `eTag`.
/// * Create: `PUT approot:/{path}:/content` with
///   `@microsoft.graph.conflictBehavior=fail` and `If-None-Match: *`.
///   Graph creates missing parent folders.
/// * Replace: the same `PUT` with `If-Match: <eTag>`. 412 (and 409) map to
///   [`StoreError::Conflict`], so Graph enforces the precondition.
/// * Read: item metadata (`eTag`), then content. The returned revision is
///   the `eTag` seen before the download, so the bytes are at least that
///   new. If the file changed in between, the pair is stale in the safe
///   direction: a write with that revision fails with `Conflict` and
///   [`update_document`](crate::update_document) re-reads. It can never
///   pair old bytes with a newer revision, which could lose an update.
/// * Delete: `DELETE` with `If-Match`.
/// * List: children of the prefix's folder, recursively, following
///   `@odata.nextLink` (only when it points at the configured base).
#[derive(Clone)]
pub struct OneDriveStorage {
    core: HttpCore,
    base: String,
}

impl std::fmt::Debug for OneDriveStorage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OneDriveStorage")
            .field("base", &self.base)
            .finish_non_exhaustive()
    }
}

impl OneDriveStorage {
    /// Storage against Microsoft Graph with the given access token.
    pub fn new(token: impl TokenSource + 'static) -> Self {
        Self::with_token_source(Arc::new(token))
    }

    /// Like [`OneDriveStorage::new`] with a shared token source.
    pub fn with_token_source(token: Arc<dyn TokenSource>) -> Self {
        OneDriveStorage {
            core: HttpCore::new("onedrive", token),
            base: DEFAULT_BASE.to_owned(),
        }
    }

    /// Overrides the Graph base (default `https://graph.microsoft.com/v1.0`).
    pub fn with_base_url(mut self, base: &str) -> Self {
        self.base = trim_base(base);
        self
    }

    /// Uses a custom `reqwest` client.
    pub fn with_client(mut self, client: reqwest::Client) -> Self {
        self.core = self.core.with_client(client);
        self
    }

    fn item_url(&self, path: &str) -> String {
        format!("{}/me/drive/special/approot:/{path}", self.base)
    }

    fn content_url(&self, path: &str) -> String {
        format!("{}/me/drive/special/approot:/{path}:/content", self.base)
    }

    fn children_url(&self, folder: &str) -> String {
        if folder.is_empty() {
            format!("{}/me/drive/special/approot/children", self.base)
        } else {
            format!("{}/me/drive/special/approot:/{folder}:/children", self.base)
        }
    }

    async fn get(&self, url: &str) -> Result<reqwest::Response, StoreError> {
        let token = self.core.token().await?;
        self.core
            .client
            .get(url)
            .bearer_auth(token)
            .send()
            .await
            .map_err(|e| self.core.send_error(e))
    }

    /// eTag of a file, `None` when missing or a folder.
    async fn etag(&self, path: &str) -> Result<Option<String>, StoreError> {
        let resp = self
            .get(&format!("{}?$select=id,eTag,file", self.item_url(path)))
            .await?;
        match resp.status() {
            s if s.is_success() => {
                let item = self.core.json(resp).await?;
                if item.get("file").is_none() {
                    return Ok(None);
                }
                item.get("eTag")
                    .and_then(Value::as_str)
                    .map(|e| Some(e.to_owned()))
                    .ok_or_else(|| StoreError::Provider("onedrive: missing eTag".into()))
            }
            StatusCode::NOT_FOUND => Ok(None),
            _ => Err(self.core.error(resp).await),
        }
    }

    async fn read_once(&self, path: &str) -> Result<Option<StoredFile>, StoreError> {
        let Some(etag) = self.etag(path).await? else {
            return Ok(None);
        };
        let resp = self.get(&self.content_url(path)).await?;
        match resp.status() {
            s if s.is_success() => Ok(Some(StoredFile {
                bytes: self.core.bytes(resp).await?,
                revision: Revision(etag),
            })),
            StatusCode::NOT_FOUND => Ok(None),
            _ => Err(self.core.error(resp).await),
        }
    }

    async fn children_page(&self, url: &str) -> Result<Option<Value>, StoreError> {
        read_with_retry(self.core.provider, || async {
            let resp = self.get(url).await?;
            match resp.status() {
                s if s.is_success() => Ok(Some(self.core.json(resp).await?)),
                StatusCode::NOT_FOUND => Ok(None),
                _ => Err(self.core.error(resp).await),
            }
        })
        .await
    }
}

#[async_trait]
impl Storage for OneDriveStorage {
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
        let token = self.core.token().await?;
        let url = self.content_url(path);
        let req = self.core.client.put(&url).bearer_auth(token);
        let req = match expected {
            None => req
                .query(&[("@microsoft.graph.conflictBehavior", "fail")])
                .header("If-None-Match", "*"),
            Some(rev) => req
                .query(&[("@microsoft.graph.conflictBehavior", "replace")])
                .header("If-Match", rev.0.as_str()),
        };
        let resp = req
            .header("Content-Type", "application/octet-stream")
            .body(bytes.to_vec())
            .send()
            .await
            .map_err(|e| self.core.send_error(e))?;
        match resp.status() {
            s if s.is_success() => {
                let item = self.core.json(resp).await?;
                item.get("eTag")
                    .and_then(Value::as_str)
                    .map(|e| Revision(e.to_owned()))
                    .ok_or_else(|| StoreError::Provider("onedrive: missing eTag".into()))
            }
            StatusCode::PRECONDITION_FAILED | StatusCode::CONFLICT => Err(StoreError::Conflict),
            StatusCode::NOT_FOUND if expected.is_some() => Err(StoreError::Conflict),
            _ => Err(self.core.error(resp).await),
        }
    }

    async fn delete(&self, path: &str, expected: Option<&Revision>) -> Result<(), StoreError> {
        validate_path(path)?;
        let token = self.core.token().await?;
        let mut req = self
            .core
            .client
            .delete(self.item_url(path))
            .bearer_auth(token);
        if let Some(rev) = expected {
            req = req.header("If-Match", rev.0.as_str());
        }
        let resp = req.send().await.map_err(|e| self.core.send_error(e))?;
        match resp.status() {
            s if s.is_success() => Ok(()),
            StatusCode::NOT_FOUND => Err(StoreError::NotFound),
            StatusCode::PRECONDITION_FAILED => Err(StoreError::Conflict),
            _ => Err(self.core.error(resp).await),
        }
    }

    async fn list(&self, prefix: &str) -> Result<Vec<String>, StoreError> {
        validate_prefix(prefix)?;
        let mut out = Vec::new();
        let mut folders = vec![prefix_folder(prefix).to_owned()];
        while let Some(folder) = folders.pop() {
            let mut url = format!(
                "{}?$select=name,file,folder&$top=200",
                self.children_url(&folder)
            );
            loop {
                let Some(page) = self.children_page(&url).await? else {
                    break;
                };
                for item in page
                    .get("value")
                    .and_then(Value::as_array)
                    .into_iter()
                    .flatten()
                {
                    let Some(name) = item.get("name").and_then(Value::as_str) else {
                        continue;
                    };
                    let child = if folder.is_empty() {
                        name.to_owned()
                    } else {
                        format!("{folder}/{name}")
                    };
                    if validate_path(&child).is_err() {
                        continue;
                    }
                    if item.get("folder").is_some() {
                        // Only descend where matches are possible.
                        let as_dir = format!("{child}/");
                        if as_dir.starts_with(prefix) || prefix.starts_with(&as_dir) {
                            folders.push(child);
                        }
                    } else if item.get("file").is_some() && child.starts_with(prefix) {
                        out.push(child);
                    }
                }
                match page.get("@odata.nextLink").and_then(Value::as_str) {
                    Some(next) if next.starts_with(&self.base) => url = next.to_owned(),
                    Some(_) => {
                        return Err(StoreError::Provider(
                            "onedrive: nextLink points outside the Graph base".into(),
                        ));
                    }
                    None => break,
                }
            }
        }
        out.sort();
        Ok(out)
    }
}
