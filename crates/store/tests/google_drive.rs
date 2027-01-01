//! Conformance suite against `GoogleDriveStorage` and a mock Drive server.

mod common;

use std::sync::Arc;
use std::sync::atomic::Ordering;

use cogniedufy_store::{
    AppliedOps, GoogleDriveStorage, Storage, StoreError, read_document, update_document,
    write_document,
};
use common::conformance::Harness;
use common::{TOKEN, drive_mock};
use serde::{Deserialize, Serialize};

async fn make() -> Harness {
    let (base, mock) = drive_mock::start().await;
    Harness {
        storage: Arc::new(GoogleDriveStorage::new(TOKEN.to_owned()).with_base_url(&base)),
        guard: Box::new(mock),
    }
}

conformance_suite!(make());

#[tokio::test]
async fn unauthorized_and_rate_limits() {
    let (base, mock) = drive_mock::start().await;
    let bad = GoogleDriveStorage::new("wrong".to_owned()).with_base_url(&base);
    assert_eq!(bad.read("a.json").await, Err(StoreError::Unauthorized));

    let s = GoogleDriveStorage::new(TOKEN.to_owned()).with_base_url(&base);
    s.write("a.json", b"x", None).await.unwrap();
    // Reads retry through rate limiting.
    mock.rate_limit_next.store(2, Ordering::SeqCst);
    assert_eq!(s.read("a.json").await.unwrap().unwrap().bytes, b"x");
    // The create's existence check is a read and retries; once retries are
    // exhausted the error surfaces.
    mock.rate_limit_next.store(3, Ordering::SeqCst);
    assert_eq!(
        s.write("b.json", b"x", None).await,
        Err(StoreError::RateLimited {
            retry_after_secs: Some(0)
        })
    );
    mock.rate_limit_next.store(0, Ordering::SeqCst);
}

#[tokio::test]
async fn duplicate_names_resolve_to_the_oldest_file() {
    let (base, mock) = drive_mock::start().await;
    let s = GoogleDriveStorage::new(TOKEN.to_owned()).with_base_url(&base);
    s.write("dup.json", b"mine", None).await.unwrap();
    // Another process created the same name earlier (a lost create race).
    mock.insert_raw("dup.json", b"theirs", true);
    assert_eq!(s.read("dup.json").await.unwrap().unwrap().bytes, b"theirs");

    // Pre-check: an existing file conflicts before any upload.
    mock.insert_raw("exists.json", b"x", true);
    assert_eq!(
        s.write("exists.json", b"y", None).await,
        Err(StoreError::Conflict)
    );

    // Post-check: another process creates the same name between our
    // pre-check and our upload. We lose (theirs is older), delete our copy
    // and conflict.
    *mock.inject_older_duplicate.lock().unwrap() = Some(b"winner".to_vec());
    assert_eq!(
        s.write("race.json", b"loser", None).await,
        Err(StoreError::Conflict)
    );
    assert_eq!(mock.count_named("race.json"), 1);
    assert_eq!(s.read("race.json").await.unwrap().unwrap().bytes, b"winner");
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct Counter {
    count: u64,
    applied: AppliedOps,
}

#[tokio::test]
async fn cross_process_interleaving_is_detected_and_repaired() {
    let (base, mock) = drive_mock::start().await;
    let s = GoogleDriveStorage::new(TOKEN.to_owned()).with_base_url(&base);
    let mut start = Counter::default();
    start.applied.record("seed");
    let rev = write_document(&s, "c.json", "t.counter", 1, &start, None)
        .await
        .unwrap();

    // Raw write: another process writes between our check and our upload.
    *mock.inject_foreign_write.lock().unwrap() = Some(b"foreign".to_vec());
    assert_eq!(
        s.write("c.json", b"ours", Some(&rev)).await,
        Err(StoreError::Conflict)
    );
    // The other process's content was restored as the head.
    assert_eq!(s.read("c.json").await.unwrap().unwrap().bytes, b"foreign");

    // Through update_document: the other writer's increment survives and
    // ours is re-applied on top of it.
    let mut theirs = Counter {
        count: 10,
        ..Default::default()
    };
    theirs.applied.record("their-op");
    let foreign =
        serde_json::to_vec(&cogniedufy_store::Document::new("t.counter", 1, &theirs).unwrap())
            .unwrap();
    let cur = s.read("c.json").await.unwrap().unwrap().revision;
    write_document(&s, "c.json", "t.counter", 1, &start, Some(&cur))
        .await
        .unwrap();
    *mock.inject_foreign_write.lock().unwrap() = Some(foreign);
    let out = update_document::<Counter, _, StoreError, _>(&s, "c.json", "t.counter", 1, |c| {
        let mut c = c.unwrap();
        if c.applied.record("our-op") {
            c.count += 1;
        }
        Ok(c)
    })
    .await
    .unwrap();
    assert_eq!(out.data.count, 11);
    let back = read_document::<Counter, _, _>(
        &s,
        "c.json",
        "t.counter",
        1,
        cogniedufy_store::identity_migration,
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(back.data.count, 11);
    assert!(back.data.applied.contains("their-op") && back.data.applied.contains("our-op"));
}
