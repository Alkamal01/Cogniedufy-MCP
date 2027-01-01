//! Conformance suite against `LocalDirStorage`, plus disk-specific checks.

mod common;

use std::sync::Arc;

use cogniedufy_store::{LocalDirStorage, Storage};
use common::conformance::Harness;

async fn make() -> Harness {
    let dir = tempfile::tempdir().unwrap();
    let storage = LocalDirStorage::new(dir.path().join("app")).unwrap();
    Harness {
        storage: Arc::new(storage),
        guard: Box::new(dir),
    }
}

conformance_suite!(make());

#[tokio::test]
async fn two_instances_on_one_folder_share_locks_and_skip_temp_files() {
    let dir = tempfile::tempdir().unwrap();
    let a = Arc::new(LocalDirStorage::new(dir.path()).unwrap());
    let b = Arc::new(LocalDirStorage::new(dir.path()).unwrap());
    let rev = a.write("x.json", b"0", None).await.unwrap();

    // Both race to replace the same revision: exactly one wins.
    let (ra, rb) = tokio::join!(
        a.write("x.json", b"a", Some(&rev)),
        b.write("x.json", b"b", Some(&rev))
    );
    assert_eq!([ra.is_ok(), rb.is_ok()].iter().filter(|ok| **ok).count(), 1);

    // Stray temp files and foreign hidden files are not listed.
    std::fs::write(dir.path().join(".x.json.tmp-123"), b"partial").unwrap();
    assert_eq!(a.list("").await.unwrap(), ["x.json"]);
    // Revisions are content hashes.
    let file = a.read("x.json").await.unwrap().unwrap();
    assert_eq!(file.revision.as_str().len(), 64);
}
