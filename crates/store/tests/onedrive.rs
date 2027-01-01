//! Conformance suite against `OneDriveStorage` and a mock Graph server.

mod common;

use std::sync::Arc;
use std::sync::atomic::Ordering;

use cogniedufy_store::{OneDriveStorage, Storage, StoreError};
use common::conformance::Harness;
use common::{TOKEN, onedrive_mock};

async fn make() -> Harness {
    let (base, mock) = onedrive_mock::start().await;
    Harness {
        storage: Arc::new(OneDriveStorage::new(TOKEN.to_owned()).with_base_url(&base)),
        guard: Box::new(mock),
    }
}

conformance_suite!(make());

#[tokio::test]
async fn unauthorized_and_rate_limits() {
    let (base, mock) = onedrive_mock::start().await;
    let bad = OneDriveStorage::new("wrong".to_owned()).with_base_url(&base);
    assert_eq!(bad.read("a.json").await, Err(StoreError::Unauthorized));

    let s = OneDriveStorage::new(TOKEN.to_owned()).with_base_url(&base);
    s.write("a.json", b"x", None).await.unwrap();
    mock.rate_limit_next.store(2, Ordering::SeqCst);
    assert_eq!(s.read("a.json").await.unwrap().unwrap().bytes, b"x");
    mock.rate_limit_next.store(1, Ordering::SeqCst);
    assert!(matches!(
        s.write("b.json", b"x", None).await,
        Err(StoreError::RateLimited { .. })
    ));
}

#[tokio::test]
async fn list_follows_next_link_pages() {
    // The mock pages children two at a time; the adapter follows
    // @odata.nextLink (only under its configured base).
    let (base, _mock) = onedrive_mock::start().await;
    let s = OneDriveStorage::new(TOKEN.to_owned()).with_base_url(&base);
    for i in 0..5 {
        s.write(&format!("many/f{i}.json"), b"x", None)
            .await
            .unwrap();
    }
    assert_eq!(s.list("many/").await.unwrap().len(), 5);
}
