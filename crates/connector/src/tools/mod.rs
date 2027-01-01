//! MCP tools, grouped by area. Each group has its own router; they are
//! combined in [`crate::service::Connector`].

pub mod evidence_tools;
pub mod institution_tools;
pub mod learning_tools;
pub mod memory_tools;

use cogniedufy_store::StoreError;
use rmcp::{
    ErrorData,
    model::{CallToolResult, ContentBlock},
};
use serde::Serialize;

/// Error type used inside `update_document` closures.
#[derive(Debug)]
pub enum ToolFailure {
    /// Storage failed.
    Store(StoreError),
    /// The request was invalid.
    Invalid(String),
}

impl From<StoreError> for ToolFailure {
    fn from(e: StoreError) -> Self {
        Self::Store(e)
    }
}

impl From<ToolFailure> for ErrorData {
    fn from(f: ToolFailure) -> Self {
        match f {
            ToolFailure::Store(e) => store_error(e),
            ToolFailure::Invalid(m) => ErrorData::invalid_params(m, None),
        }
    }
}

/// Maps a storage error to an MCP error with a message the chatbot can relay.
pub fn store_error(e: StoreError) -> ErrorData {
    match e {
        StoreError::Unauthorized => ErrorData::internal_error(
            "The storage provider refused access. Ask the learner to reconnect CogniEdufy.",
            None,
        ),
        StoreError::RateLimited { .. } => {
            ErrorData::internal_error("The storage provider is busy. Try again in a moment.", None)
        }
        StoreError::Conflict => ErrorData::internal_error(
            "Another chat changed the same data at the same time. Try again.",
            None,
        ),
        other => ErrorData::internal_error(format!("Storage error: {other}"), None),
    }
}

/// JSON result for a tool.
pub fn json_result<T: Serialize>(value: &T) -> Result<CallToolResult, ErrorData> {
    let text =
        serde_json::to_string(value).map_err(|e| ErrorData::internal_error(e.to_string(), None))?;
    Ok(CallToolResult::success(vec![ContentBlock::text(text)]))
}
