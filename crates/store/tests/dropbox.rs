//! Conformance suite against `DropboxStorage` and a mock Dropbox server.

mod common;

use std::sync::Arc;
use std::sync::atomic::Ordering;

use cogniedufy_store::{DropboxStorage, Storage, StoreError};
use common::conformance::Harness;
use common::{TOKEN, dropbox_mock};

async fn make() -> Harness {
    let (base, mock) = dropbox_mock::start().await;
    Harness {
        storage: Arc::new(DropboxStorage::new(TOKEN.to_owned()).with_base_url(&base)),
        guard: Box::new(mock),
    }
}

conformance_suite!(make());

#[tokio::test]
async fn unauthorized_and_rate_limits() {
    let (base, mock) = dropbox_mock::start().await;
    let bad = DropboxStorage::new("wrong".to_owned()).with_base_urls(&base, &base);
    assert_eq!(bad.list("").await, Err(StoreError::Unauthorized));

    let s = DropboxStorage::new(TOKEN.to_owned()).with_base_url(&base);
    s.write("a.json", b"x", None).await.unwrap();
    mock.rate_limit_next.store(2, Ordering::SeqCst);
    assert_eq!(s.read("a.json").await.unwrap().unwrap().bytes, b"x");
    mock.rate_limit_next.store(1, Ordering::SeqCst);
    assert!(matches!(
        s.write("b.json", b"x", None).await,
        Err(StoreError::RateLimited { .. })
    ));
    mock.rate_limit_next.store(3, Ordering::SeqCst);
    assert!(matches!(
        s.read("a.json").await,
        Err(StoreError::RateLimited { .. })
    ));
}
