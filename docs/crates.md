# Crates

CogniEdufy has no database. A learner adds the connector to their chatbot,
signs in to Google Drive, Dropbox or OneDrive, and every tool call reads and
writes small JSON files in an app-only folder of their storage. The connector
keeps nothing between calls.

## Crates

| Crate | Path | Role |
| --- | --- | --- |
| `cogniedufy-engine` | `crates/engine` | Pure learning engine: BKT, FSRS, KST, thresholds, assessment, phase machine, activity selection. No I/O. |
| `cogniedufy-store` | `crates/store` | File storage over Google Drive, Dropbox, OneDrive, a local folder and memory, with conditional writes. |
| `cogniedufy-auth` | `crates/auth` | OAuth proxy for MCP clients and sealed tokens that carry the learner's storage grant. |
| `cogniedufy-hub` | `crates/hub` | Institution hub: signed member lists and catalogues, inbox, seats, consented reports, statistics, badges. |
| `cogniedufy-connector` | `crates/connector` | The MCP server (rmcp, streamable HTTP and stdio) that joins the other crates. |

Dependencies point one way: `connector` uses `engine`, `store`, `auth` and the
report and badge types of `hub`. `engine`, `store`, `auth` and `hub` do not
depend on each other.

## Contracts between crates

### store

```rust
pub struct Revision(pub String);            // provider revision, rev or eTag
pub struct StoredFile { pub bytes: Vec<u8>, pub revision: Revision }

#[async_trait]
pub trait Storage: Send + Sync {
    /// None when the file does not exist.
    async fn read(&self, path: &str) -> Result<Option<StoredFile>, StoreError>;
    /// `expected: None` means the file must not exist yet.
    /// `Some(rev)` means the write only succeeds if the current revision is `rev`.
    async fn write(&self, path: &str, bytes: &[u8], expected: Option<&Revision>) -> Result<Revision, StoreError>;
    async fn delete(&self, path: &str, expected: Option<&Revision>) -> Result<(), StoreError>;
    async fn list(&self, prefix: &str) -> Result<Vec<String>, StoreError>;
}

pub enum StoreError { Conflict, NotFound, Unauthorized, RateLimited { retry_after_secs: Option<u64> }, Corrupt(String), Provider(String) }
```

Paths are relative, slash separated, inside the app folder: `profile.json`,
`courses/<course-id>.json`, `memory.json`, `badges/<id>.json`.

Typed documents are wrapped in an envelope with a schema name, a schema
version and a SHA-256 checksum of the data. `update_document` reads, applies a
closure, writes conditionally and retries up to three times on `Conflict`.

Provider adapters take a short-lived access token. Getting that token from a
refresh token is the job of `auth`.

### auth

- `SealingKeys`: current key with a key id, plus an optional previous key.
  Tokens are XChaCha20-Poly1305 sealed JSON, base64url, prefixed with the key id.
- `ProviderKind { Google, Dropbox, Microsoft }` with authorize and token URLs and
  the app-folder scopes.
- `Grant { provider, refresh_token, client_id, scope, issued_at, expires_at }`.
- `oauth_router(config) -> axum::Router` serves the MCP authorization endpoints
  (protected resource and authorization server metadata, dynamic client
  registration, authorize, provider callback, token).
- `authenticate(bearer) -> Result<Grant>` and
  `ProviderClient::access_token(&Grant) -> Result<String>`.

No token tables: client registrations, authorization codes, access tokens and
refresh tokens are all sealed values.

### hub

- `SignedDocument<T>`: JSON payload, Ed25519 signature, signer key id.
- Member list, catalogue versions, inbox items, seats, consented progress
  reports (signed by a connector key), k-anonymous statistics (at least 5
  learners per cell), collective BKT weights (at least 30 learners with 5
  observations each), Open Badges 3.0 credentials.
- `hub_router(state) -> axum::Router` over a `HubStore` trait with memory and
  JSON-folder implementations.

### engine

Pure functions and serde types. Deterministic given the same inputs and clock
value, so the connector can pass `now` explicitly. Outputs are checked against
the Go implementation with golden fixtures in `crates/engine/tests/fixtures`.

### connector

`cogniedufy-connector serve` runs the remote MCP server (sign-in at `/authorize`,
MCP at `/mcp`); `cogniedufy-connector stdio --data-dir <folder>` runs it for a
desktop client over a local folder. `generate-key` prints a sealing key. See
[docs/deploy.md](deploy.md).

Files in the learner's storage:

| File | Content |
| --- | --- |
| `courses/<id>.json` | Course map, phase, concept states, interaction log, evidence, open session |
| `profile.json` | Learner-stated preferences |
| `institutions.json` | Cohorts joined and badges held |
| `badges/*.json` | Badge credentials |
| `memory.json` | Learner memory, pending observations, concept notes, session summaries, archives |

Tools:

| Tool | What it does |
| --- | --- |
| `create_course`, `add_concepts`, `list_courses` | Course maps with prerequisites |
| `get_next_activity` | Runs the engine orchestrator: concept, activity type, difficulty, prompt |
| `record_interaction` | BKT and FSRS update for one answer; `mutation_id` makes retries safe |
| `get_learner_state` | Open learner model and alerts |
| `check_mastery`, `get_misconceptions` | Mastery evidence and misconception groups |
| `close_session` | Ends the open session |
| `prepare_assessment_attempt`, `submit_assessment_attempt`, `cancel_assessment_attempt` | Task and rubric frozen before the answer; `record_interaction` scores it |
| `transfer_challenge` | Instructions for a transfer probe in a new context |
| `calibration_check`, `record_calibration_result` | Learner's prediction against the result |
| `record_affect` | Mood check-ins at session start and end |
| `update_learner_profile`, `get_learner_profile` | Device, objective, language (`profile.json`) |
| `join_institution`, `list_institutions`, `leave_cohort` | Cohort enrolment through a hub; creates the course from the signed formation |
| `share_progress`, `set_progress_sharing` | Signed per-concept summaries, only with consent |
| `claim_badge` | Open Badges 3.0 credential for a demonstrated concept or a completed course |
| `update_learner_memory`, `get_memory_state` | Narrative memory with the Go context budget |
| `connection_status` | Storage location and files |

## Checks

```bash
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```
