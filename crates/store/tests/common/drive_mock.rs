//! A small emulation of the Drive v3 endpoints the adapter uses, with
//! per-file revision history.

use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::body::Bytes;
use axum::extract::{Query, State};
use axum::http::{HeaderMap, Method, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use serde_json::{Value, json};

use super::{gate, json_response, serve};

const PAGE: usize = 2;

struct File {
    id: String,
    name: String,
    created: String,
    revisions: Vec<(String, Vec<u8>)>,
}

#[derive(Default)]
pub struct DriveMock {
    files: Mutex<BTreeMap<String, File>>,
    counter: AtomicU64,
    pub rate_limit_next: AtomicU32,
    /// When set, the next media update first records a write from "another
    /// process" with these bytes, emulating a cross-process race.
    pub inject_foreign_write: Mutex<Option<Vec<u8>>>,
    /// When set, the next multipart create also records an older file with
    /// the same name, emulating a create race lost to another process.
    pub inject_older_duplicate: Mutex<Option<Vec<u8>>>,
}

impl DriveMock {
    fn next(&self) -> u64 {
        self.counter.fetch_add(1, Ordering::SeqCst) + 1
    }

    /// Number of files currently named `name`.
    pub fn count_named(&self, name: &str) -> usize {
        self.files
            .lock()
            .unwrap()
            .values()
            .filter(|f| f.name == name)
            .count()
    }

    /// Adds a file directly, bypassing the API (to simulate a lost create
    /// race). `older` makes it sort before every existing file.
    pub fn insert_raw(&self, name: &str, bytes: &[u8], older: bool) {
        let n = self.next();
        let created = if older {
            "2000-01-01T00:00:00.000000000Z".to_owned()
        } else {
            created(n)
        };
        let id = format!("file{n}");
        self.files.lock().unwrap().insert(
            id.clone(),
            File {
                id,
                name: name.to_owned(),
                created,
                revisions: vec![(format!("rev{n}"), bytes.to_vec())],
            },
        );
    }
}

fn created(n: u64) -> String {
    format!("2027-01-01T00:00:00.{n:09}Z")
}

pub async fn start() -> (String, Arc<DriveMock>) {
    let state = Arc::new(DriveMock::default());
    let router = Router::new().fallback(handle).with_state(state.clone());
    (serve(router).await, state)
}

fn meta(f: &File) -> Value {
    json!({
        "id": f.id,
        "name": f.name,
        "createdTime": f.created,
        "headRevisionId": f.revisions.last().map(|r| r.0.clone()),
    })
}

fn extract<'a>(q: &'a str, marker: &str) -> Option<&'a str> {
    let start = q.find(marker)? + marker.len();
    let rest = &q[start..];
    Some(&rest[..rest.find('\'')?])
}

fn q_matches(q: &str, name: &str) -> bool {
    if let Some(v) = extract(q, "name = '") {
        name == v
    } else if let Some(v) = extract(q, "name contains '") {
        name.starts_with(v)
    } else {
        true
    }
}

fn not_found() -> Response {
    json_response(
        StatusCode::NOT_FOUND,
        json!({"error": {"code": 404, "errors": [{"reason": "notFound"}]}}),
    )
}

fn page_of<T: Clone>(items: &[T], token: Option<&String>) -> (Vec<T>, Option<String>) {
    let offset: usize = token.and_then(|t| t.parse().ok()).unwrap_or(0);
    let end = (offset + PAGE).min(items.len());
    let next = (end < items.len()).then(|| end.to_string());
    (items[offset.min(end)..end].to_vec(), next)
}

fn parse_multipart(content_type: &str, body: &[u8]) -> Option<(Value, Vec<u8>)> {
    let boundary = content_type.split("boundary=").nth(1)?.trim();
    let delim = format!("--{boundary}");
    let text = body;
    let mut parts = Vec::new();
    let mut rest = text;
    while let Some(pos) = find(rest, delim.as_bytes()) {
        let after = &rest[pos + delim.len()..];
        if after.starts_with(b"--") {
            break;
        }
        let next = find(after, delim.as_bytes())?;
        parts.push(&after[..next]);
        rest = &after[next..];
    }
    let body_of = |part: &[u8]| -> Vec<u8> {
        let start = find(part, b"\r\n\r\n").map(|i| i + 4).unwrap_or(0);
        let mut b = part[start..].to_vec();
        if b.ends_with(b"\r\n") {
            b.truncate(b.len() - 2);
        }
        b
    };
    let meta: Value = serde_json::from_slice(&body_of(parts.first()?)).ok()?;
    Some((meta, body_of(parts.get(1)?)))
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

async fn handle(
    State(s): State<Arc<DriveMock>>,
    method: Method,
    uri: Uri,
    Query(q): Query<HashMap<String, String>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if let Some(r) = gate(&headers, &s.rate_limit_next) {
        return r;
    }
    let path = uri.path().to_owned();
    let segs: Vec<&str> = path.trim_start_matches('/').split('/').collect();
    match (method.clone(), segs.as_slice()) {
        (Method::GET, ["drive", "v3", "files"]) => {
            if q.get("spaces").map(String::as_str) != Some("appDataFolder") {
                return json_response(StatusCode::BAD_REQUEST, json!({"error": "spaces"}));
            }
            let query = q.get("q").cloned().unwrap_or_default();
            let files = s.files.lock().unwrap();
            let matching: Vec<Value> = files
                .values()
                .filter(|f| q_matches(&query, &f.name))
                .map(meta)
                .collect();
            let (page, next) = page_of(&matching, q.get("pageToken"));
            let mut out = json!({ "files": page });
            if let Some(n) = next {
                out["nextPageToken"] = json!(n);
            }
            json_response(StatusCode::OK, out)
        }
        (Method::GET, ["drive", "v3", "files", id]) => {
            let files = s.files.lock().unwrap();
            let Some(f) = files.get(*id) else {
                return not_found();
            };
            if q.get("alt").map(String::as_str) == Some("media") {
                return (StatusCode::OK, f.revisions.last().unwrap().1.clone()).into_response();
            }
            let mut m = meta(f);
            m["trashed"] = json!(false);
            json_response(StatusCode::OK, m)
        }
        (Method::GET, ["drive", "v3", "files", id, "revisions"]) => {
            let files = s.files.lock().unwrap();
            let Some(f) = files.get(*id) else {
                return not_found();
            };
            let ids: Vec<Value> = f.revisions.iter().map(|r| json!({"id": r.0})).collect();
            let (page, next) = page_of(&ids, q.get("pageToken"));
            let mut out = json!({ "revisions": page });
            if let Some(n) = next {
                out["nextPageToken"] = json!(n);
            }
            json_response(StatusCode::OK, out)
        }
        (Method::GET, ["drive", "v3", "files", id, "revisions", rid]) => {
            let files = s.files.lock().unwrap();
            let Some(f) = files.get(*id) else {
                return not_found();
            };
            match f.revisions.iter().find(|r| r.0 == *rid) {
                Some(r) if q.get("alt").map(String::as_str) == Some("media") => {
                    (StatusCode::OK, r.1.clone()).into_response()
                }
                Some(r) => json_response(StatusCode::OK, json!({"id": r.0})),
                None => not_found(),
            }
        }
        (Method::DELETE, ["drive", "v3", "files", id]) => {
            match s.files.lock().unwrap().remove(*id) {
                Some(_) => StatusCode::NO_CONTENT.into_response(),
                None => not_found(),
            }
        }
        (Method::POST, ["upload", "drive", "v3", "files"]) => {
            if q.get("uploadType").map(String::as_str) != Some("multipart") {
                return json_response(StatusCode::BAD_REQUEST, json!({"error": "uploadType"}));
            }
            let ct = headers
                .get("content-type")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("");
            let Some((m, content)) = parse_multipart(ct, &body) else {
                return json_response(StatusCode::BAD_REQUEST, json!({"error": "multipart"}));
            };
            if m["parents"] != json!(["appDataFolder"]) {
                return json_response(StatusCode::BAD_REQUEST, json!({"error": "parents"}));
            }
            if let Some(older) = s.inject_older_duplicate.lock().unwrap().take() {
                s.insert_raw(m["name"].as_str().unwrap_or(""), &older, true);
            }
            let n = s.next();
            let f = File {
                id: format!("file{n}"),
                name: m["name"].as_str().unwrap_or("").to_owned(),
                created: created(n),
                revisions: vec![(format!("rev{n}"), content)],
            };
            let out = meta(&f);
            s.files.lock().unwrap().insert(f.id.clone(), f);
            json_response(StatusCode::OK, out)
        }
        (Method::PATCH, ["upload", "drive", "v3", "files", id]) => {
            if q.get("uploadType").map(String::as_str) != Some("media") {
                return json_response(StatusCode::BAD_REQUEST, json!({"error": "uploadType"}));
            }
            let foreign = s.inject_foreign_write.lock().unwrap().take();
            let foreign_rev = foreign.as_ref().map(|_| s.next());
            let n = s.next();
            let mut files = s.files.lock().unwrap();
            let Some(f) = files.get_mut(*id) else {
                return not_found();
            };
            if let (Some(bytes), Some(fr)) = (foreign, foreign_rev) {
                f.revisions.push((format!("rev{fr}"), bytes));
            }
            f.revisions.push((format!("rev{n}"), body.to_vec()));
            json_response(StatusCode::OK, meta(f))
        }
        _ => json_response(StatusCode::NOT_FOUND, json!({"error": "no route"})),
    }
}
