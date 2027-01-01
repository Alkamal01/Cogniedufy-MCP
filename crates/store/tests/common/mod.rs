//! Shared test support: mock provider servers and the conformance suite.
#![allow(dead_code)]

pub mod conformance;
pub mod drive_mock;
pub mod dropbox_mock;
pub mod onedrive_mock;

use std::sync::atomic::{AtomicU32, Ordering};

use axum::Router;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};

/// The bearer token every mock accepts.
pub const TOKEN: &str = "test-token";

/// Serves `router` on 127.0.0.1 with an ephemeral port; returns the origin.
pub async fn serve(router: Router) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, router).await.unwrap();
    });
    format!("http://{addr}")
}

/// Checks the bearer token and the "rate limit the next N requests" knob.
/// Returns the response to send instead of handling the request, if any.
pub fn gate(headers: &HeaderMap, rate_limit_next: &AtomicU32) -> Option<Response> {
    let auth = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if auth != format!("Bearer {TOKEN}") {
        return Some(
            (
                StatusCode::UNAUTHORIZED,
                axum::Json(serde_json::json!({"error": "invalid_token"})),
            )
                .into_response(),
        );
    }
    let mut n = rate_limit_next.load(Ordering::SeqCst);
    let mut limited = false;
    while n > 0 {
        match rate_limit_next.compare_exchange(n, n - 1, Ordering::SeqCst, Ordering::SeqCst) {
            Ok(_) => {
                limited = true;
                break;
            }
            Err(actual) => n = actual,
        }
    }
    if limited {
        return Some(
            (
                StatusCode::TOO_MANY_REQUESTS,
                [("retry-after", "0")],
                "slow down",
            )
                .into_response(),
        );
    }
    None
}

pub fn json_response(status: StatusCode, value: serde_json::Value) -> Response {
    (status, axum::Json(value)).into_response()
}
