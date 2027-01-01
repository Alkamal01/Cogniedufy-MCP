//! The storage conformance suite. Every `Storage` implementation runs the
//! same cases through the `conformance_suite!` macro.

use std::collections::BTreeSet;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};

use cogniedufy_store::{
    AppliedOps, Document, Storage, StoreError, checksum_of, read_document, update_document,
    update_document_with, write_document,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

/// A storage under test plus whatever keeps it alive (temp dir, mock).
pub struct Harness {
    pub storage: Arc<dyn Storage>,
    pub guard: Box<dyn std::any::Any + Send + Sync>,
}

impl Harness {
    pub fn new(storage: impl Storage + 'static) -> Self {
        Harness {
            storage: Arc::new(storage),
            guard: Box::new(()),
        }
    }
}

/// Generates one `#[tokio::test]` per conformance case. `$make` is an
/// expression producing a `Future<Output = Harness>`.
#[macro_export]
macro_rules! conformance_suite {
    ($make:expr) => {
        $crate::conformance_suite!(@cases $make;
            read_missing_is_none,
            create_then_read,
            create_when_exists_conflicts,
            update_with_current_revision,
            update_with_stale_revision_conflicts,
            delete_file,
            list_by_prefix,
            invalid_paths_rejected,
            concurrent_update_document,
            corrupt_checksum_detected,
            schema_checks,
            schema_migration_hook_called,
            update_document_creates_and_skips_noop,
        );
    };
    (@cases $make:expr; $($case:ident),* $(,)?) => {
        $(
            #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
            async fn $case() {
                let harness = $make.await;
                common::conformance::$case(harness.storage.clone()).await;
                drop(harness);
            }
        )*
    };
}

pub async fn read_missing_is_none(s: Arc<dyn Storage>) {
    assert_eq!(s.read("missing.json").await.unwrap(), None);
    assert_eq!(s.read("nested/missing.json").await.unwrap(), None);
}

pub async fn create_then_read(s: Arc<dyn Storage>) {
    let rev = s.write("profile.json", b"{\"a\":1}", None).await.unwrap();
    let file = s.read("profile.json").await.unwrap().unwrap();
    assert_eq!(file.bytes, b"{\"a\":1}");
    assert_eq!(file.revision, rev);

    let rev2 = s.write("courses/c1.json", b"nested", None).await.unwrap();
    let file = s.read("courses/c1.json").await.unwrap().unwrap();
    assert_eq!(file.bytes, b"nested");
    assert_eq!(file.revision, rev2);
}

pub async fn create_when_exists_conflicts(s: Arc<dyn Storage>) {
    s.write("profile.json", b"one", None).await.unwrap();
    assert_eq!(
        s.write("profile.json", b"two", None).await,
        Err(StoreError::Conflict)
    );
    assert_eq!(s.read("profile.json").await.unwrap().unwrap().bytes, b"one");
}

pub async fn update_with_current_revision(s: Arc<dyn Storage>) {
    let r1 = s.write("memory.json", b"v1", None).await.unwrap();
    let r2 = s.write("memory.json", b"v2", Some(&r1)).await.unwrap();
    assert_ne!(r1, r2);
    let file = s.read("memory.json").await.unwrap().unwrap();
    assert_eq!(file.bytes, b"v2");
    assert_eq!(file.revision, r2);
    let r3 = s.write("memory.json", b"v3", Some(&r2)).await.unwrap();
    assert_eq!(s.read("memory.json").await.unwrap().unwrap().revision, r3);
}

pub async fn update_with_stale_revision_conflicts(s: Arc<dyn Storage>) {
    let r1 = s.write("memory.json", b"v1", None).await.unwrap();
    s.write("memory.json", b"v2", Some(&r1)).await.unwrap();
    assert_eq!(
        s.write("memory.json", b"v3", Some(&r1)).await,
        Err(StoreError::Conflict)
    );
    assert_eq!(s.read("memory.json").await.unwrap().unwrap().bytes, b"v2");
    // A revision for a file that does not exist is a conflict too.
    assert_eq!(
        s.write("absent.json", b"x", Some(&r1)).await,
        Err(StoreError::Conflict)
    );
    assert_eq!(s.read("absent.json").await.unwrap(), None);
}

pub async fn delete_file(s: Arc<dyn Storage>) {
    let r1 = s.write("badges/b1.json", b"v1", None).await.unwrap();
    let r2 = s.write("badges/b1.json", b"v2", Some(&r1)).await.unwrap();
    assert_eq!(
        s.delete("badges/b1.json", Some(&r1)).await,
        Err(StoreError::Conflict)
    );
    assert!(s.read("badges/b1.json").await.unwrap().is_some());
    s.delete("badges/b1.json", Some(&r2)).await.unwrap();
    assert_eq!(s.read("badges/b1.json").await.unwrap(), None);
    assert_eq!(
        s.delete("badges/b1.json", None).await,
        Err(StoreError::NotFound)
    );
    s.write("badges/b2.json", b"x", None).await.unwrap();
    s.delete("badges/b2.json", None).await.unwrap();
    assert_eq!(s.read("badges/b2.json").await.unwrap(), None);
    // Re-creating after delete works.
    s.write("badges/b1.json", b"again", None).await.unwrap();
}

pub async fn list_by_prefix(s: Arc<dyn Storage>) {
    for p in [
        "profile.json",
        "courses/a.json",
        "courses/b.json",
        "courses-x.json",
        "badges/deep/c.json",
        "memory.json",
    ] {
        s.write(p, b"{}", None).await.unwrap();
    }
    assert_eq!(
        s.list("courses/").await.unwrap(),
        ["courses/a.json", "courses/b.json"]
    );
    assert_eq!(
        s.list("courses").await.unwrap(),
        ["courses-x.json", "courses/a.json", "courses/b.json"]
    );
    assert_eq!(s.list("badges/").await.unwrap(), ["badges/deep/c.json"]);
    assert_eq!(s.list("courses/a").await.unwrap(), ["courses/a.json"]);
    assert_eq!(
        s.list("").await.unwrap(),
        [
            "badges/deep/c.json",
            "courses-x.json",
            "courses/a.json",
            "courses/b.json",
            "memory.json",
            "profile.json",
        ]
    );
    assert!(s.list("nothing/").await.unwrap().is_empty());
    assert!(s.list("zzz").await.unwrap().is_empty());
}

pub async fn invalid_paths_rejected(s: Arc<dyn Storage>) {
    for p in [
        "",
        "/abs.json",
        "../up.json",
        "a/../b.json",
        "a\\b",
        "a//b",
        ".hidden",
    ] {
        assert!(
            matches!(s.read(p).await, Err(StoreError::InvalidPath(_))),
            "read {p:?}"
        );
        assert!(
            matches!(
                s.write(p, b"x", None).await,
                Err(StoreError::InvalidPath(_))
            ),
            "write {p:?}"
        );
        assert!(
            matches!(s.delete(p, None).await, Err(StoreError::InvalidPath(_))),
            "delete {p:?}"
        );
    }
    assert!(matches!(
        s.list("/x").await,
        Err(StoreError::InvalidPath(_))
    ));
    assert!(matches!(
        s.list("../").await,
        Err(StoreError::InvalidPath(_))
    ));
}

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
struct Counter {
    count: u64,
    applied: AppliedOps,
}

const COUNTER_SCHEMA: &str = "test.counter";

pub async fn concurrent_update_document(s: Arc<dyn Storage>) {
    const TASKS: usize = 6;
    write_document(
        &*s,
        "counter.json",
        COUNTER_SCHEMA,
        1,
        &Counter::default(),
        None,
    )
    .await
    .unwrap();
    let applied_calls = Arc::new(AtomicU32::new(0));
    let mut handles = Vec::new();
    for i in 0..TASKS {
        let s = s.clone();
        let calls = applied_calls.clone();
        handles.push(tokio::spawn(async move {
            let op = format!("op-{i}");
            let mut succeeded = false;
            // Each operation is sent twice, like a tool call retried by the
            // chatbot; the second must not apply again.
            for _ in 0..2 {
                let result = update_document::<Counter, _, StoreError, _>(
                    &*s,
                    "counter.json",
                    COUNTER_SCHEMA,
                    1,
                    |c| {
                        let mut c = c.expect("counter exists");
                        if c.applied.record(&op) {
                            c.count += 1;
                            calls.fetch_add(1, Ordering::SeqCst);
                        }
                        Ok(c)
                    },
                )
                .await;
                match result {
                    Ok(doc) => {
                        assert!(doc.data.applied.contains(&op));
                        succeeded = true;
                    }
                    Err(StoreError::Conflict) => {}
                    Err(e) => panic!("unexpected error: {e}"),
                }
            }
            (op, succeeded)
        }));
    }
    let mut succeeded = BTreeSet::new();
    for h in handles {
        let (op, ok) = h.await.unwrap();
        if ok {
            succeeded.insert(op);
        }
    }
    let doc = read_document::<Counter, _, _>(
        &*s,
        "counter.json",
        COUNTER_SCHEMA,
        1,
        cogniedufy_store::identity_migration,
    )
    .await
    .unwrap()
    .unwrap();
    let recorded: BTreeSet<String> = doc.data.applied.iter().map(str::to_owned).collect();
    assert!(!succeeded.is_empty(), "no operation succeeded");
    assert_eq!(
        doc.data.count as usize,
        recorded.len(),
        "an op applied twice"
    );
    assert_eq!(
        recorded, succeeded,
        "recorded ops differ from successful ops"
    );
    assert_eq!(doc.data.count as usize, succeeded.len());
    assert!(applied_calls.load(Ordering::SeqCst) as usize >= succeeded.len());
}

pub async fn corrupt_checksum_detected(s: Arc<dyn Storage>) {
    let bad = json!({
        "schema": COUNTER_SCHEMA,
        "schema_version": 1,
        "checksum": "0".repeat(64),
        "data": {"count": 5, "applied": {}},
    });
    s.write("bad.json", bad.to_string().as_bytes(), None)
        .await
        .unwrap();
    let r = read_document::<Counter, _, _>(
        &*s,
        "bad.json",
        COUNTER_SCHEMA,
        1,
        cogniedufy_store::identity_migration,
    )
    .await;
    assert!(matches!(r, Err(StoreError::Corrupt(_))), "{r:?}");

    s.write("garbage.json", b"not json", None).await.unwrap();
    let r = read_document::<Counter, _, _>(
        &*s,
        "garbage.json",
        COUNTER_SCHEMA,
        1,
        cogniedufy_store::identity_migration,
    )
    .await;
    assert!(matches!(r, Err(StoreError::Corrupt(_))), "{r:?}");

    // update_document refuses to overwrite a corrupt file.
    let r = update_document::<Counter, _, StoreError, _>(&*s, "bad.json", COUNTER_SCHEMA, 1, |c| {
        Ok(c.unwrap_or_default())
    })
    .await;
    assert!(matches!(r, Err(StoreError::Corrupt(_))), "{r:?}");
}

pub async fn schema_checks(s: Arc<dyn Storage>) {
    write_document(
        &*s,
        "doc.json",
        "other.schema",
        1,
        &Counter::default(),
        None,
    )
    .await
    .unwrap();
    let r = read_document::<Counter, _, _>(
        &*s,
        "doc.json",
        COUNTER_SCHEMA,
        1,
        cogniedufy_store::identity_migration,
    )
    .await;
    assert!(matches!(r, Err(StoreError::Corrupt(_))), "{r:?}");

    write_document(
        &*s,
        "new.json",
        COUNTER_SCHEMA,
        7,
        &Counter::default(),
        None,
    )
    .await
    .unwrap();
    let r = read_document::<Counter, _, _>(
        &*s,
        "new.json",
        COUNTER_SCHEMA,
        3,
        cogniedufy_store::identity_migration,
    )
    .await;
    assert_eq!(
        r.unwrap_err(),
        StoreError::SchemaTooNew {
            found: 7,
            supported: 3
        }
    );
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
struct ProfileV2 {
    name: String,
    level: u32,
}

pub async fn schema_migration_hook_called(s: Arc<dyn Storage>) {
    // A v1 file: {"name": ...} without "level".
    let v1 = json!({"name": "Ada"});
    let envelope = Document {
        schema: "test.profile".to_owned(),
        schema_version: 1,
        checksum: checksum_of(&v1),
        data: v1,
    };
    s.write(
        "profile.json",
        &serde_json::to_vec(&envelope).unwrap(),
        None,
    )
    .await
    .unwrap();

    let calls = AtomicU32::new(0);
    let migrate = |from: u32, mut data: Value| {
        calls.fetch_add(1, Ordering::SeqCst);
        assert_eq!(from, 1);
        data["level"] = json!(1);
        Ok(data)
    };
    let doc = read_document::<ProfileV2, _, _>(&*s, "profile.json", "test.profile", 2, &migrate)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert_eq!(doc.stored_version, 1);
    assert_eq!(
        doc.data,
        ProfileV2 {
            name: "Ada".into(),
            level: 1
        }
    );

    // Updating persists the migrated shape at version 2, even without changes.
    let updated = update_document_with::<ProfileV2, _, StoreError, _, _>(
        &*s,
        "profile.json",
        "test.profile",
        2,
        &migrate,
        |p| Ok(p.unwrap()),
    )
    .await
    .unwrap();
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    let raw: Value =
        serde_json::from_slice(&s.read("profile.json").await.unwrap().unwrap().bytes).unwrap();
    assert_eq!(raw["schema_version"], 2);
    assert_eq!(raw["data"]["level"], 1);
    assert_eq!(
        s.read("profile.json").await.unwrap().unwrap().revision,
        updated.revision
    );

    // Current-version reads do not call the hook.
    read_document::<ProfileV2, _, _>(&*s, "profile.json", "test.profile", 2, &migrate)
        .await
        .unwrap();
    assert_eq!(calls.load(Ordering::SeqCst), 2);
}

pub async fn update_document_creates_and_skips_noop(s: Arc<dyn Storage>) {
    let created =
        update_document::<Counter, _, StoreError, _>(&*s, "fresh.json", COUNTER_SCHEMA, 1, |c| {
            assert!(c.is_none());
            Ok(Counter {
                count: 1,
                applied: AppliedOps::default(),
            })
        })
        .await
        .unwrap();
    let same =
        update_document::<Counter, _, StoreError, _>(&*s, "fresh.json", COUNTER_SCHEMA, 1, |c| {
            Ok(c.unwrap())
        })
        .await
        .unwrap();
    assert_eq!(
        created.revision, same.revision,
        "no-op update must not write"
    );
    assert_eq!(
        s.read("fresh.json").await.unwrap().unwrap().revision,
        created.revision
    );

    // Closure errors abort without writing.
    #[derive(Debug)]
    enum AppError {
        Store(StoreError),
        Nope,
    }
    impl From<StoreError> for AppError {
        fn from(e: StoreError) -> Self {
            AppError::Store(e)
        }
    }
    let r =
        update_document::<Counter, _, AppError, _>(&*s, "fresh.json", COUNTER_SCHEMA, 1, |_| {
            Err(AppError::Nope)
        })
        .await;
    assert!(matches!(r, Err(AppError::Nope)));
    let r = update_document::<Counter, _, AppError, _>(&*s, "/bad", COUNTER_SCHEMA, 1, |c| {
        Ok(c.unwrap_or_default())
    })
    .await;
    assert!(matches!(
        r,
        Err(AppError::Store(StoreError::InvalidPath(_)))
    ));
    assert_eq!(
        s.read("fresh.json").await.unwrap().unwrap().revision,
        created.revision
    );
}
