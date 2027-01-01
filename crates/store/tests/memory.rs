//! Conformance suite against `MemoryStorage`.

mod common;

use cogniedufy_store::MemoryStorage;
use common::conformance::Harness;

async fn make() -> Harness {
    Harness::new(MemoryStorage::new())
}

conformance_suite!(make());
