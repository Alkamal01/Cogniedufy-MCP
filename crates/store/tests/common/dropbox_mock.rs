//! A small emulation of the Dropbox v2 file endpoints the adapter uses.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use serde_json::{Value, json};

use super::{gate, json_response, serve};

const PAGE: usize = 2;

/// lowercase path -> (display path, bytes, rev)
type Files = BTreeMap<String, (String, Vec<u8>, String)>;

#[derive(Default)]
pub struct DropboxMock {
    files: Mutex<Files>,
    counter: AtomicU64,
    pub rate_limit_next: AtomicU32,
}

pub async fn start() -> (String, Arc<DropboxMock>) {
    let state = Arc::new(DropboxMock::default());
    let router = Router::new().fallback(handle).with_state(state.clone());
    (format!("{}/2", serve(router).await), state)
}

fn err409(summary: &str) -> Response {
    json_response(
        StatusCode::CONFLICT,
        json!({ "error_summary": summary, "error": {".tag": summary.split('/').next()} }),
    )
}

fn file_meta(display: &str, rev: &str, size: usize) -> Value {
    json!({
        ".tag": "file",
        "name": display.rsplit('/').next(),
        "path_display": display,
        "path_lower": display.to_lowercase(),
        "rev": rev,
        "size": size,
    })
}

fn arg(headers: &HeaderMap) -> Option<Value> {
    serde_json::from_str(headers.get("dropbox-api-arg")?.to_str().ok()?).ok()
}

impl DropboxMock {
    fn rev(&self) -> String {
        format!(
            "{:09x}",
            self.counter.fetch_add(1, Ordering::SeqCst) + 0x100
        )
    }

    /// All entries (files and implied folders) under `root` ("" or "/x").
    fn entries(&self, root: &str) -> Option<Vec<Value>> {
        let files = self.files.lock().unwrap();
        let root_lower = root.to_lowercase();
        let mut folders = BTreeSet::new();
        let mut out = Vec::new();
        for (lower, (display, bytes, rev)) in files.iter() {
            if !root_lower.is_empty() && !lower.starts_with(&format!("{root_lower}/")) {
                continue;
            }
            let mut acc = String::new();
            let segs: Vec<&str> = display.trim_start_matches('/').split('/').collect();
            for seg in &segs[..segs.len() - 1] {
                acc.push('/');
                acc.push_str(seg);
                if acc.len() > root.len() {
                    folders.insert(acc.clone());
                }
            }
            out.push(file_meta(display, rev, bytes.len()));
        }
        if !root.is_empty() && out.is_empty() {
            return None;
        }
        for f in folders {
            out.push(json!({".tag": "folder", "name": f.rsplit('/').next(), "path_display": f, "path_lower": f.to_lowercase()}));
        }
        Some(out)
    }
}

fn list_page(entries: Vec<Value>, root: &str, offset: usize) -> Value {
    let end = (offset + PAGE).min(entries.len());
    json!({
        "entries": entries[offset.min(end)..end],
        "cursor": format!("{root}|{end}"),
        "has_more": end < entries.len(),
    })
}

async fn handle(
    State(s): State<Arc<DropboxMock>>,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if let Some(r) = gate(&headers, &s.rate_limit_next) {
        return r;
    }
    let body_json: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
    match uri.path() {
        "/2/files/upload" => {
            let Some(a) = arg(&headers) else {
                return json_response(StatusCode::BAD_REQUEST, json!({"error": "arg"}));
            };
            if a["autorename"] != json!(false) || a["strict_conflict"] != json!(true) {
                return json_response(StatusCode::BAD_REQUEST, json!({"error": "flags"}));
            }
            let display = a["path"].as_str().unwrap_or("").to_owned();
            let lower = display.to_lowercase();
            let mut files = s.files.lock().unwrap();
            let current = files.get(&lower).map(|f| f.2.clone());
            let mode = &a["mode"];
            let ok = if mode == "add" || mode[".tag"] == "add" {
                current.is_none()
            } else if mode[".tag"] == "update" {
                current.as_deref() == mode["update"].as_str()
            } else {
                true
            };
            if !ok {
                return err409("path/conflict/file/");
            }
            let rev = s.rev();
            files.insert(lower, (display.clone(), body.to_vec(), rev.clone()));
            json_response(StatusCode::OK, file_meta(&display, &rev, body.len()))
        }
        "/2/files/download" => {
            let Some(a) = arg(&headers) else {
                return json_response(StatusCode::BAD_REQUEST, json!({"error": "arg"}));
            };
            let lower = a["path"].as_str().unwrap_or("").to_lowercase();
            match s.files.lock().unwrap().get(&lower) {
                Some((display, bytes, rev)) => (
                    StatusCode::OK,
                    [(
                        "dropbox-api-result",
                        file_meta(display, rev, bytes.len()).to_string(),
                    )],
                    bytes.clone(),
                )
                    .into_response(),
                None => err409("path/not_found/"),
            }
        }
        "/2/files/get_metadata" => {
            let lower = body_json["path"].as_str().unwrap_or("").to_lowercase();
            match s.files.lock().unwrap().get(&lower) {
                Some((display, bytes, rev)) => {
                    json_response(StatusCode::OK, file_meta(display, rev, bytes.len()))
                }
                None => err409("path/not_found/"),
            }
        }
        "/2/files/delete_v2" => {
            let lower = body_json["path"].as_str().unwrap_or("").to_lowercase();
            let mut files = s.files.lock().unwrap();
            let Some((display, bytes, rev)) = files.get(&lower).cloned() else {
                return err409("path_lookup/not_found/");
            };
            if let Some(parent) = body_json["parent_rev"].as_str() {
                if parent != rev {
                    // Dropbox reports a parent_rev mismatch as a lookup error.
                    return err409("path_lookup/not_found/");
                }
            }
            files.remove(&lower);
            json_response(
                StatusCode::OK,
                json!({"metadata": file_meta(&display, &rev, bytes.len())}),
            )
        }
        "/2/files/list_folder" => {
            let root = body_json["path"].as_str().unwrap_or("").to_owned();
            if body_json["recursive"] != json!(true) {
                return json_response(StatusCode::BAD_REQUEST, json!({"error": "recursive"}));
            }
            match s.entries(&root) {
                Some(entries) => json_response(StatusCode::OK, list_page(entries, &root, 0)),
                None => err409("path/not_found/"),
            }
        }
        "/2/files/list_folder/continue" => {
            let cursor = body_json["cursor"].as_str().unwrap_or("");
            let (root, offset) = cursor.rsplit_once('|').unwrap_or(("", "0"));
            let entries = s.entries(root).unwrap_or_default();
            json_response(
                StatusCode::OK,
                list_page(entries, root, offset.parse().unwrap_or(0)),
            )
        }
        _ => json_response(StatusCode::NOT_FOUND, json!({"error": "no route"})),
    }
}
