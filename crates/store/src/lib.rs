//! # cogniedufy-store
//!
//! File storage for CogniEdufy personal mode. There is no database: each
//! learner's data is a handful of small JSON files in an app-only folder of
//! the learner's own cloud storage. The stateless MCP connector reads and
//! writes those files on every tool call, using conditional writes so two
//! concurrent tool calls never silently overwrite each other.
//!
//! ## Layers
//!
//! * [`Storage`]: raw bytes with provider revisions and conditional writes.
//!   Implementations: [`MemoryStorage`] (tests), [`LocalDirStorage`] (desktop
//!   and self-host), [`GoogleDriveStorage`], [`DropboxStorage`] and
//!   [`OneDriveStorage`].
//! * [`Document`]: a typed JSON envelope with a schema name, a schema version
//!   and a SHA-256 checksum of the data. [`read_document`], [`write_document`]
//!   and [`update_document`] work on top of any [`Storage`].
//! * [`AppliedOps`]: a bounded set of operation ids stored inside a document,
//!   so a retried operation is applied at most once.
//!
//! ## Paths
//!
//! Paths are relative and slash separated, inside the app folder:
//! `profile.json`, `courses/<course-id>.json`. See [`validate_path`] for the
//! accepted syntax. Every adapter validates paths before any I/O.
//!
//! ## Privacy
//!
//! This crate never logs file contents. Log lines carry the provider, the
//! operation and HTTP status codes only.

mod document;
mod dropbox;
mod error;
mod gdrive;
mod http;
mod local;
mod locks;
mod memory;
mod onedrive;
mod path;
mod storage;

pub use document::{
    AppliedOps, DEFAULT_APPLIED_OPS_CAPACITY, Document, LoadedDocument, MAX_UPDATE_RETRIES,
    canonical_json, checksum_of, identity_migration, read_document, update_document,
    update_document_with, write_document,
};
pub use dropbox::DropboxStorage;
pub use error::StoreError;
pub use gdrive::GoogleDriveStorage;
pub use http::{StaticToken, TokenSource};
pub use local::LocalDirStorage;
pub use memory::MemoryStorage;
pub use onedrive::OneDriveStorage;
pub use path::{MAX_PATH_LEN, MAX_SEGMENT_LEN, validate_path, validate_prefix};
pub use storage::{Revision, Storage, StoredFile};
