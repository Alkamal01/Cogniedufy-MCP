//! Typed JSON documents on top of [`Storage`].

use std::collections::VecDeque;
use std::time::Duration;

use rand::Rng;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::{Revision, Storage, StoreError};

/// How many times [`update_document`] retries after a [`StoreError::Conflict`]
/// before giving up (so at most `1 + MAX_UPDATE_RETRIES` attempts).
pub const MAX_UPDATE_RETRIES: usize = 3;

/// The on-disk envelope of every typed file.
///
/// ```json
/// {"schema":"cogniedufy.profile","schema_version":2,"checksum":"<sha256 hex>","data":{...}}
/// ```
///
/// `checksum` is the lowercase hex SHA-256 of [`canonical_json`] of `data`,
/// so it does not depend on key order or whitespace in the file.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Document<T> {
    /// Schema name, for example `cogniedufy.course`.
    pub schema: String,
    /// Schema version the data was written with.
    pub schema_version: u32,
    /// SHA-256 hex of the canonical JSON of `data`.
    pub checksum: String,
    /// The payload.
    pub data: T,
}

impl<T: Serialize> Document<T> {
    /// Wraps `data` in an envelope, computing its checksum.
    pub fn new(schema: &str, schema_version: u32, data: T) -> Result<Self, StoreError> {
        let value = to_value(&data)?;
        Ok(Document {
            schema: schema.to_owned(),
            schema_version,
            checksum: checksum_of(&value),
            data,
        })
    }
}

/// A document read from storage.
#[derive(Debug, Clone, PartialEq)]
pub struct LoadedDocument<T> {
    /// The data, migrated to the requested schema version.
    pub data: T,
    /// Revision of the file the data came from (or was written as).
    pub revision: Revision,
    /// Schema version found in the file before migration.
    pub stored_version: u32,
}

/// Serializes a JSON value canonically: object keys sorted by their UTF-8
/// bytes, no whitespace, strings and numbers as `serde_json` prints them.
pub fn canonical_json(value: &Value) -> String {
    let mut out = String::new();
    write_canonical(value, &mut out);
    out
}

fn write_canonical(value: &Value, out: &mut String) {
    match value {
        Value::Object(map) => {
            let mut entries: Vec<(&String, &Value)> = map.iter().collect();
            entries.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
            out.push('{');
            for (i, (k, v)) in entries.into_iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push_str(&Value::String(k.clone()).to_string());
                out.push(':');
                write_canonical(v, out);
            }
            out.push('}');
        }
        Value::Array(items) => {
            out.push('[');
            for (i, v) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_canonical(v, out);
            }
            out.push(']');
        }
        other => out.push_str(&other.to_string()),
    }
}

/// Lowercase hex SHA-256 of [`canonical_json`] of `value`.
pub fn checksum_of(value: &Value) -> String {
    hex::encode(Sha256::digest(canonical_json(value).as_bytes()))
}

/// A migration hook that accepts older data unchanged. Use it when new
/// schema versions only add optional (`#[serde(default)]`) fields.
pub fn identity_migration(_from_version: u32, data: Value) -> Result<Value, StoreError> {
    Ok(data)
}

fn to_value<T: Serialize>(data: &T) -> Result<Value, StoreError> {
    serde_json::to_value(data)
        .map_err(|e| StoreError::Provider(format!("cannot serialize document data: {e}")))
}

/// Parsed, verified envelope with data still as JSON.
struct RawLoaded {
    data: Value,
    revision: Revision,
    stored_version: u32,
}

async fn read_raw<S: Storage + ?Sized>(
    storage: &S,
    path: &str,
    schema: &str,
    version: u32,
) -> Result<Option<RawLoaded>, StoreError> {
    let Some(file) = storage.read(path).await? else {
        return Ok(None);
    };
    let envelope: Document<Value> = serde_json::from_slice(&file.bytes)
        .map_err(|e| StoreError::Corrupt(format!("invalid document envelope: {e}")))?;
    if envelope.schema != schema {
        return Err(StoreError::Corrupt(format!(
            "expected schema {schema:?}, found {:?}",
            envelope.schema
        )));
    }
    if checksum_of(&envelope.data) != envelope.checksum.to_ascii_lowercase() {
        return Err(StoreError::Corrupt("checksum mismatch".into()));
    }
    if envelope.schema_version > version {
        return Err(StoreError::SchemaTooNew {
            found: envelope.schema_version,
            supported: version,
        });
    }
    Ok(Some(RawLoaded {
        data: envelope.data,
        revision: file.revision,
        stored_version: envelope.schema_version,
    }))
}

fn decode<T: DeserializeOwned, M>(
    raw: RawLoaded,
    version: u32,
    migrate: &M,
) -> Result<(LoadedDocument<T>, Value), StoreError>
where
    M: Fn(u32, Value) -> Result<Value, StoreError>,
{
    let data = if raw.stored_version < version {
        migrate(raw.stored_version, raw.data)?
    } else {
        raw.data
    };
    let typed: T = serde_json::from_value(data.clone())
        .map_err(|e| StoreError::Corrupt(format!("document data does not match schema: {e}")))?;
    Ok((
        LoadedDocument {
            data: typed,
            revision: raw.revision,
            stored_version: raw.stored_version,
        },
        data,
    ))
}

/// Reads and verifies a typed document.
///
/// Returns `Ok(None)` when the file does not exist. Fails with
/// [`StoreError::Corrupt`] when the bytes are not an envelope, the schema name
/// differs from `schema`, the checksum does not match or the data does not
/// deserialize into `T`; with [`StoreError::SchemaTooNew`] when the file's
/// version is above `version`.
///
/// When the file's `schema_version` is below `version`, `migrate` is called
/// once with the stored version and the stored data and must return data in
/// the current shape. The migrated data is not written back; the next
/// [`update_document`] persists it.
pub async fn read_document<T, S, M>(
    storage: &S,
    path: &str,
    schema: &str,
    version: u32,
    migrate: M,
) -> Result<Option<LoadedDocument<T>>, StoreError>
where
    T: DeserializeOwned,
    S: Storage + ?Sized,
    M: Fn(u32, Value) -> Result<Value, StoreError>,
{
    match read_raw(storage, path, schema, version).await? {
        None => Ok(None),
        Some(raw) => Ok(Some(decode(raw, version, &migrate)?.0)),
    }
}

/// Wraps `data` in a [`Document`] envelope and writes it conditionally (see
/// [`Storage::write`] for the meaning of `expected`).
pub async fn write_document<T, S>(
    storage: &S,
    path: &str,
    schema: &str,
    version: u32,
    data: &T,
    expected: Option<&Revision>,
) -> Result<Revision, StoreError>
where
    T: Serialize,
    S: Storage + ?Sized,
{
    let bytes = encode(schema, version, &to_value(data)?)?;
    storage.write(path, &bytes, expected).await
}

fn encode(schema: &str, version: u32, data: &Value) -> Result<Vec<u8>, StoreError> {
    let envelope = Document {
        schema: schema.to_owned(),
        schema_version: version,
        checksum: checksum_of(data),
        data,
    };
    serde_json::to_vec(&envelope)
        .map_err(|e| StoreError::Provider(format!("cannot serialize document: {e}")))
}

/// Read-modify-write of a typed document with optimistic concurrency.
///
/// Same as [`update_document_with`] using [`identity_migration`].
pub async fn update_document<T, S, E, F>(
    storage: &S,
    path: &str,
    schema: &str,
    version: u32,
    apply: F,
) -> Result<LoadedDocument<T>, E>
where
    T: Serialize + DeserializeOwned,
    S: Storage + ?Sized,
    E: From<StoreError>,
    F: FnMut(Option<T>) -> Result<T, E>,
{
    update_document_with(storage, path, schema, version, identity_migration, apply).await
}

/// Read-modify-write of a typed document with optimistic concurrency.
///
/// 1. Reads and verifies the document (as [`read_document`], migrating older
///    versions with `migrate`); `None` when it does not exist yet.
/// 2. Calls `apply` with the current data. An `Err` from `apply` aborts the
///    update and is returned unchanged.
/// 3. Writes the result conditionally on the revision read in step 1
///    (create-if-absent when the file did not exist). If the new data equals
///    the stored data and no migration is pending, nothing is written.
/// 4. On [`StoreError::Conflict`], sleeps a few jittered milliseconds and
///    starts again from step 1, at most [`MAX_UPDATE_RETRIES`] times, then
///    returns `Conflict`.
///
/// `apply` may run several times, each time on freshly read data, so it
/// must be a pure function of its input. To make an operation idempotent
/// across retries and repeated tool calls, record its id in an
/// [`AppliedOps`] inside the document and return the input unchanged when
/// the id is already present.
pub async fn update_document_with<T, S, E, F, M>(
    storage: &S,
    path: &str,
    schema: &str,
    version: u32,
    migrate: M,
    mut apply: F,
) -> Result<LoadedDocument<T>, E>
where
    T: Serialize + DeserializeOwned,
    S: Storage + ?Sized,
    E: From<StoreError>,
    F: FnMut(Option<T>) -> Result<T, E>,
    M: Fn(u32, Value) -> Result<Value, StoreError>,
{
    let mut attempt = 0;
    loop {
        let current = match read_raw(storage, path, schema, version).await? {
            None => None,
            Some(raw) => Some(decode::<T, M>(raw, version, &migrate)?),
        };
        let (input, previous) = match current {
            None => (None, None),
            Some((loaded, value)) => (
                Some(loaded.data),
                Some((loaded.revision, loaded.stored_version, value)),
            ),
        };
        let output = apply(input)?;
        let new_value = to_value(&output)?;

        if let Some((rev, stored_version, old_value)) = &previous {
            if *stored_version == version && canonical_json(old_value) == canonical_json(&new_value)
            {
                return Ok(LoadedDocument {
                    data: output,
                    revision: rev.clone(),
                    stored_version: version,
                });
            }
        }

        let bytes = encode(schema, version, &new_value)?;
        let expected = previous.as_ref().map(|(rev, _, _)| rev);
        match storage.write(path, &bytes, expected).await {
            Ok(revision) => {
                return Ok(LoadedDocument {
                    data: output,
                    revision,
                    stored_version: version,
                });
            }
            Err(StoreError::Conflict) if attempt < MAX_UPDATE_RETRIES => {
                attempt += 1;
                let jitter_ms = rand::thread_rng().gen_range(1..=10u64) * attempt as u64;
                tokio::time::sleep(Duration::from_millis(jitter_ms)).await;
            }
            Err(e) => return Err(e.into()),
        }
    }
}

/// Default capacity of [`AppliedOps`].
pub const DEFAULT_APPLIED_OPS_CAPACITY: usize = 256;

/// A bounded, insertion-ordered set of operation ids stored inside a
/// document, so an operation is applied at most once.
///
/// # How the connector uses it
///
/// Every mutating tool call carries an operation id: the MCP client's
/// request id or an idempotency key the model passes, combined with the tool
/// name. The document that the tool changes keeps an `AppliedOps` field, and
/// the [`update_document`] closure does:
///
/// ```
/// # use cogniedufy_store::AppliedOps;
/// # #[derive(Clone)] struct Course { xp: u32, applied: AppliedOps }
/// # fn apply(mut course: Course, op_id: &str) -> Course {
/// if !course.applied.record(op_id) {
///     return course; // already applied by an earlier attempt or call
/// }
/// course.xp += 10;
/// course
/// # }
/// ```
///
/// Because the id is written in the same conditional write as the change,
/// the change and the record are atomic. This covers the connector retrying
/// after a conflict, the chatbot repeating a tool call after a timeout, and
/// a write that succeeded although the provider reported an error.
///
/// When more than `capacity` ids are recorded the oldest are forgotten; size
/// it to cover the retry horizon (the default 256 covers many sessions).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppliedOps {
    #[serde(default = "default_capacity")]
    capacity: usize,
    #[serde(default)]
    ids: VecDeque<String>,
}

fn default_capacity() -> usize {
    DEFAULT_APPLIED_OPS_CAPACITY
}

impl Default for AppliedOps {
    fn default() -> Self {
        Self::new(DEFAULT_APPLIED_OPS_CAPACITY)
    }
}

impl AppliedOps {
    /// An empty set remembering at most `capacity` ids (at least 1).
    pub fn new(capacity: usize) -> Self {
        AppliedOps {
            capacity: capacity.max(1),
            ids: VecDeque::new(),
        }
    }

    /// True when `op_id` was recorded and not yet evicted.
    pub fn contains(&self, op_id: &str) -> bool {
        self.ids.iter().any(|id| id == op_id)
    }

    /// Records `op_id`. Returns `false` (and changes nothing) when it was
    /// already recorded, meaning the operation must not be applied again.
    pub fn record(&mut self, op_id: &str) -> bool {
        if self.contains(op_id) {
            return false;
        }
        self.ids.push_back(op_id.to_owned());
        while self.ids.len() > self.capacity {
            self.ids.pop_front();
        }
        true
    }

    /// Number of remembered ids.
    pub fn len(&self) -> usize {
        self.ids.len()
    }

    /// True when no id is remembered.
    pub fn is_empty(&self) -> bool {
        self.ids.is_empty()
    }

    /// Remembered ids, oldest first.
    pub fn iter(&self) -> impl Iterator<Item = &str> {
        self.ids.iter().map(String::as_str)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Floats must survive write and read unchanged, or the checksum breaks.
    #[tokio::test]
    async fn floats_round_trip_through_checksums() {
        let storage = crate::MemoryStorage::new();
        let mut x: f64 = 0.123_456_789_012_345_67;
        let values: Vec<f64> = (0..2000)
            .map(|i| {
                x = (x * 1.618_033_988_749_895 + f64::from(i) * 1e-7).fract();
                x
            })
            .chain([0.1 + 0.2, 1e-300, 5e-324, 0.857_391_823_759_213_2, f64::MAX])
            .collect();
        write_document(&storage, "f.json", "t", 1, &values, None)
            .await
            .unwrap();
        let back = read_document::<Vec<f64>, _, _>(&storage, "f.json", "t", 1, identity_migration)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(back.data, values);
    }
    use serde_json::json;

    #[test]
    fn canonical_json_sorts_keys_recursively() {
        let a = json!({"b": 1, "a": {"z": [1, {"y": 2, "x": "é"}], "c": null}});
        assert_eq!(
            canonical_json(&a),
            r#"{"a":{"c":null,"z":[1,{"x":"é","y":2}]},"b":1}"#
        );
        let b: Value =
            serde_json::from_str(r#"{ "a": {"z":[1,{"x":"é","y":2}],"c":null}, "b":1 }"#).unwrap();
        assert_eq!(checksum_of(&a), checksum_of(&b));
    }

    #[test]
    fn applied_ops_is_bounded_and_idempotent() {
        let mut ops = AppliedOps::new(2);
        assert!(ops.record("a"));
        assert!(!ops.record("a"));
        assert!(ops.record("b"));
        assert!(ops.record("c"));
        assert_eq!(ops.iter().collect::<Vec<_>>(), ["b", "c"]);
        assert!(!ops.contains("a"));
        let json = serde_json::to_string(&ops).unwrap();
        let back: AppliedOps = serde_json::from_str(&json).unwrap();
        assert_eq!(back, ops);
        let legacy: AppliedOps = serde_json::from_str("{}").unwrap();
        assert_eq!(legacy.capacity, DEFAULT_APPLIED_OPS_CAPACITY);
    }
}
