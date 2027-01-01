// SPDX-License-Identifier: MIT

//! Frozen rubric validation and criterion scoring, ported from the Go
//! `assessment` package. It verifies structure and arithmetic, never
//! evaluator identity or semantic truth.

mod curriculum;
mod decimal;
pub mod json;
mod rubric;
mod score;

pub use curriculum::*;
pub use json::{JsonObject, JsonValue, MAX_JSON_BYTES, decode_document, parse_strict};
pub use rubric::*;
pub use score::*;

/// An assessment validation error. Messages match the Go implementation
/// (parser details aside).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AssessmentError(pub String);

impl std::fmt::Display for AssessmentError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for AssessmentError {}

pub(crate) fn err<T>(msg: impl Into<String>) -> Result<T, AssessmentError> {
    Err(AssessmentError(msg.into()))
}

pub(crate) fn valid_criterion_id(id: &str) -> bool {
    let mut has_alphanumeric = false;
    for c in id.chars() {
        if crate::go::is_letter(c) || crate::go::is_digit(c) {
            has_alphanumeric = true;
        } else if c != '_' && c != '-' {
            return false;
        }
    }
    has_alphanumeric
}

pub(crate) fn reject_unknown_fields(
    object: &JsonObject,
    field: &str,
    allowed: &[&str],
) -> Result<(), AssessmentError> {
    for key in object.keys() {
        if !allowed.contains(&key.as_str()) {
            return err(format!(
                "{field} contains unsupported field {}; supported fields: {}",
                crate::go::quote(key),
                allowed.join(", ")
            ));
        }
    }
    Ok(())
}
