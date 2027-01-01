//! A small emulation of the Microsoft Graph app-folder endpoints the
//! adapter uses.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

use axum::Router;
use axum::body::Bytes;
use axum::extract::{Query, State};
use axum::http::{HeaderMap, Method, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use serde_json::{Value, json};

use super::{gate, json_response, serve};

const PAGE: usize = 2;
const APPROOT: &str = "/v1.0/me/drive/special/approot";

/// path -> (id, bytes, version)
type Files = BTreeMap<String, (u64, Vec<u8>, u64)>;

#[derive(Default)]
pub struct OneDriveMock {
    files: Mutex<Files>,
    counter: AtomicU64,
    base: OnceLock<String>,
    pub rate_limit_next: AtomicU32,
}

pub async fn start() -> (String, Arc<OneDriveMock>) {
    let state = Arc::new(OneDriveMock::default());
    let router = Router::new().fallback(handle).with_state(state.clone());
    let base = format!("{}/v1.0", serve(router).await);
    state.base.set(base.clone()).unwrap();
    (base, state)
}

fn etag(id: u64, version: u64) -> String {
    format!("\"{{{id:08X}}},{version}\"")
}

fn not_found() -> Response {
    json_response(
        StatusCode::NOT_FOUND,
        json!({"error": {"code": "itemNotFound"}}),
    )
}

fn file_item(path: &str, id: u64, bytes: &[u8], version: u64) -> Value {
    json!({
        "id": format!("{id:08X}"),
        "name": path.rsplit('/').next(),
        "eTag": etag(id, version),
        "size": bytes.len(),
        "file": {"mimeType": "application/octet-stream"},
    })
}

fn header<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers.get(name).and_then(|v| v.to_str().ok())
}

impl OneDriveMock {
    fn is_folder(files: &Files, path: &str) -> bool {
        path.is_empty() || files.keys().any(|k| k.starts_with(&format!("{path}/")))
    }

    fn children(&self, folder: &str) -> Option<Vec<Value>> {
        let files = self.files.lock().unwrap();
        if !Self::is_folder(&files, folder) {
            return None;
        }
        let prefix = if folder.is_empty() {
            String::new()
        } else {
            format!("{folder}/")
        };
        let mut subfolders = BTreeSet::new();
        let mut out = Vec::new();
        for (path, (id, bytes, version)) in files.iter() {
            let Some(rest) = path.strip_prefix(&prefix) else {
                continue;
            };
            match rest.split_once('/') {
                Some((dir, _)) => {
                    subfolders.insert(dir.to_owned());
                }
                None => out.push(file_item(path, *id, bytes, *version)),
            }
        }
        for d in subfolders {
            out.push(json!({"id": format!("folder-{d}"), "name": d, "folder": {"childCount": 1}}));
        }
        Some(out)
    }
}

async fn handle(
    State(s): State<Arc<OneDriveMock>>,
    method: Method,
    uri: Uri,
    Query(q): Query<HashMap<String, String>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if let Some(r) = gate(&headers, &s.rate_limit_next) {
        return r;
    }
    let Some(rest) = uri.path().strip_prefix(APPROOT) else {
        return not_found();
    };
    // Forms: "/children", ":/{path}", ":/{path}:/content", ":/{path}:/children"
    let (path, op) = if rest == "/children" {
        (String::new(), "children")
    } else if let Some(p) = rest.strip_prefix(":/") {
        if let Some(p) = p.strip_suffix(":/content") {
            (p.to_owned(), "content")
        } else if let Some(p) = p.strip_suffix(":/children") {
            (p.to_owned(), "children")
        } else {
            (p.to_owned(), "item")
        }
    } else {
        return not_found();
    };

    match (method, op) {
        (Method::GET, "children") => {
            let Some(items) = s.children(&path) else {
                return not_found();
            };
            let offset: usize = q
                .get("$skiptoken")
                .and_then(|t| t.parse().ok())
                .unwrap_or(0);
            let end = (offset + PAGE).min(items.len());
            let mut out = json!({ "value": items[offset.min(end)..end] });
            if end < items.len() {
                let base = s.base.get().unwrap();
                let url = if path.is_empty() {
                    format!("{base}/me/drive/special/approot/children")
                } else {
                    format!("{base}/me/drive/special/approot:/{path}:/children")
                };
                out["@odata.nextLink"] = json!(format!("{url}?$skiptoken={end}"));
            }
            json_response(StatusCode::OK, out)
        }
        (Method::GET, "item") => {
            let files = s.files.lock().unwrap();
            if let Some((id, bytes, version)) = files.get(&path) {
                json_response(StatusCode::OK, file_item(&path, *id, bytes, *version))
            } else if OneDriveMock::is_folder(&files, &path) {
                json_response(
                    StatusCode::OK,
                    json!({"id": "folder", "name": path, "folder": {"childCount": 1}}),
                )
            } else {
                not_found()
            }
        }
        (Method::GET, "content") => match s.files.lock().unwrap().get(&path) {
            Some((_, bytes, _)) => (StatusCode::OK, bytes.clone()).into_response(),
            None => not_found(),
        },
        (Method::PUT, "content") => {
            let mut files = s.files.lock().unwrap();
            let current = files.get(&path).map(|(id, _, v)| (*id, *v));
            let behavior = q
                .get("@microsoft.graph.conflictBehavior")
                .map(String::as_str)
                .unwrap_or("replace");
            if let Some(m) = header(&headers, "if-match") {
                match current {
                    Some((id, v)) if etag(id, v) == m => {}
                    _ => {
                        return json_response(
                            StatusCode::PRECONDITION_FAILED,
                            json!({"error": {"code": "resourceModified"}}),
                        );
                    }
                }
            }
            if header(&headers, "if-none-match") == Some("*") && current.is_some() {
                return json_response(
                    StatusCode::PRECONDITION_FAILED,
                    json!({"error": {"code": "resourceModified"}}),
                );
            }
            if behavior == "fail" && current.is_some() {
                return json_response(
                    StatusCode::CONFLICT,
                    json!({"error": {"code": "nameAlreadyExists"}}),
                );
            }
            let (id, version, status) = match current {
                Some((id, v)) => (id, v + 1, StatusCode::OK),
                None => (
                    s.counter.fetch_add(1, Ordering::SeqCst) + 1,
                    1,
                    StatusCode::CREATED,
                ),
            };
            files.insert(path.clone(), (id, body.to_vec(), version));
            json_response(status, file_item(&path, id, &body, version))
        }
        (Method::DELETE, "item") => {
            let mut files = s.files.lock().unwrap();
            let Some((id, _, v)) = files.get(&path).cloned() else {
                return not_found();
            };
            if let Some(m) = header(&headers, "if-match") {
                if etag(id, v) != m {
                    return json_response(
                        StatusCode::PRECONDITION_FAILED,
                        json!({"error": {"code": "resourceModified"}}),
                    );
                }
            }
            files.remove(&path);
            StatusCode::NO_CONTENT.into_response()
        }
        _ => json_response(
            StatusCode::METHOD_NOT_ALLOWED,
            json!({"error": {"code": "invalidRequest"}}),
        ),
    }
}
