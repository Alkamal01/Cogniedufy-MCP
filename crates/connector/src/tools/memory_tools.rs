//! Narrative memory tools.

use chrono::{DateTime, Utc};
use cogniedufy_store::{identity_migration, read_document, update_document};
use rmcp::{
    ErrorData, RoleServer, handler::server::wrapper::Parameters, model::CallToolResult,
    service::RequestContext, tool, tool_router,
};
use schemars::JsonSchema;
use serde::Deserialize;

use super::{ToolFailure, json_result, store_error};
use crate::{
    memory::{
        MEMORY_PATH, MEMORY_SCHEMA, MEMORY_VERSION, MemoryFile, OlmView, Operation, Scope,
        WriteRequest,
    },
    service::Connector,
};

/// Arguments of `update_learner_memory`.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct UpdateLearnerMemory {
    /// memory, memory_pending, session, concept or archive.
    pub scope: Scope,
    /// append, replace_section or replace_file.
    pub operation: Operation,
    /// Markdown content.
    pub content: String,
    /// Heading of the section for replace_section (without "## ").
    pub section_key: Option<String>,
    /// Domain id, for session and concept scopes.
    #[serde(default)]
    pub domain_id: String,
    /// Concept slug, for the concept scope.
    pub concept_slug: Option<String>,
    /// Period such as 2027-01 or 2026-Q4, for the archive scope.
    pub period: Option<String>,
    /// Session start time in ISO 8601, for the session scope.
    pub timestamp: Option<DateTime<Utc>>,
    /// Unique id for this write, so a retried call is not applied twice.
    pub mutation_id: Option<String>,
}

/// Arguments of `get_memory_state`.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct GetMemoryState {
    /// Course id: limits sessions and notes to it and adds its progress checks.
    #[serde(default)]
    pub domain_id: String,
    /// Concept whose notes should be included.
    pub focus_concept: Option<String>,
}

#[tool_router(router = memory_router, vis = "pub(crate)")]
impl Connector {
    #[tool(
        description = "Write to the learner's narrative memory: stable facts (memory), unconfirmed \
observations (memory_pending), a session summary (session), concept notes (concept) or a period \
archive (archive). Only write to scope=memory when the learner stated a clearly durable fact."
    )]
    async fn update_learner_memory(
        &self,
        Parameters(args): Parameters<UpdateLearnerMemory>,
        ctx: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, ErrorData> {
        let learner = self.learner(&ctx)?;
        let now = Utc::now();
        let req = WriteRequest {
            scope: args.scope,
            operation: args.operation,
            content: args.content,
            section_key: args.section_key,
            domain_id: args.domain_id,
            concept_slug: args.concept_slug,
            period: args.period,
            timestamp: args.timestamp,
        };
        let op_id = args
            .mutation_id
            .map(|id| format!("update_learner_memory:{id}"));
        update_document::<MemoryFile, _, ToolFailure, _>(
            learner.storage.as_ref(),
            MEMORY_PATH,
            MEMORY_SCHEMA,
            MEMORY_VERSION,
            |current| {
                let mut file = current.unwrap_or_default();
                if let Some(id) = &op_id
                    && !file.applied.record(id)
                {
                    return Ok(file);
                }
                file.apply(&req, now)
                    .map_err(|e| ToolFailure::Invalid(e.to_string()))?;
                Ok(file)
            },
        )
        .await
        .map_err(ErrorData::from)?;
        json_result(&serde_json::json!({ "status": "saved", "location": learner.location }))
    }

    #[tool(
        description = "Load the learner's narrative memory for this session: stable memory, \
pending observations, notes for the focus concept, the latest session summaries and archives."
    )]
    async fn get_memory_state(
        &self,
        Parameters(args): Parameters<GetMemoryState>,
        ctx: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, ErrorData> {
        let learner = self.learner(&ctx)?;
        let file = read_document::<MemoryFile, _, _>(
            learner.storage.as_ref(),
            MEMORY_PATH,
            MEMORY_SCHEMA,
            MEMORY_VERSION,
            identity_migration,
        )
        .await
        .map_err(store_error)?
        .map(|doc| doc.data)
        .unwrap_or_default();
        let now = Utc::now();
        // A domain id that names a course brings its progress into the checks.
        let (view, alerts) = match args.domain_id.is_empty() {
            true => (OlmView::default(), Vec::new()),
            false => {
                match super::learning_tools::load_course(learner.storage.as_ref(), &args.domain_id)
                    .await
                {
                    Ok(course) => course.memory_views(now),
                    Err(_) => (OlmView::default(), Vec::new()),
                }
            }
        };
        let focus = args
            .focus_concept
            .clone()
            .or_else(|| (!view.focus_concept.is_empty()).then(|| view.focus_concept.clone()));
        let context = file.load_context(&args.domain_id, focus.as_deref(), &view, &alerts, now);
        json_result(&context)
    }
}
