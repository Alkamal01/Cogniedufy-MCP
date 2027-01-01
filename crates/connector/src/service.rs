//! The MCP server handler.

use rmcp::{
    ErrorData, RoleServer, ServerHandler,
    handler::server::router::tool::ToolRouter,
    model::{CallToolResult, ContentBlock, ServerCapabilities, ServerConfig},
    service::RequestContext,
    tool, tool_handler, tool_router,
};

use crate::access::LearnerStorage;

/// Instructions sent to the chatbot at initialisation.
pub const INSTRUCTIONS: &str = "CogniEdufy is a learning engine. You write the lessons and questions; \
CogniEdufy keeps the course map, the learner's knowledge estimates and the review schedule in the \
learner's own storage. At the start of a chat, call list_courses and get_memory_state. To start a \
new subject, call create_course with small concepts and their prerequisites. Before teaching, call \
get_next_activity and follow its activity; after each answer, call record_interaction, then \
get_next_activity again. Before the chat ends, write a session summary with update_learner_memory \
(scope session) and call close_session. For a course joined through join_institution, call \
share_progress after close_session when the learner agreed to share.";

/// The CogniEdufy MCP server.
#[derive(Clone)]
pub struct Connector {
    tool_router: ToolRouter<Self>,
    fixed: Option<LearnerStorage>,
    /// Institution settings (connector key).
    pub(crate) institutions: crate::institution::InstitutionSettings,
}

impl Connector {
    /// A connector that resolves storage from each HTTP request.
    pub fn per_request() -> Self {
        Self {
            tool_router: Self::routers(),
            fixed: None,
            institutions: Default::default(),
        }
    }

    /// A connector bound to one storage (stdio transport, tests).
    pub fn with_storage(storage: LearnerStorage) -> Self {
        Self {
            tool_router: Self::routers(),
            fixed: Some(storage),
            institutions: Default::default(),
        }
    }

    /// Enables institution features with these settings.
    pub fn with_institutions(mut self, settings: crate::institution::InstitutionSettings) -> Self {
        self.institutions = settings;
        self
    }

    fn routers() -> ToolRouter<Self> {
        Self::tool_router()
            + Self::memory_router()
            + Self::learning_router()
            + Self::evidence_router()
            + Self::institution_router()
    }

    /// The learner storage for this call.
    pub fn learner(&self, ctx: &RequestContext<RoleServer>) -> Result<LearnerStorage, ErrorData> {
        if let Some(fixed) = &self.fixed {
            return Ok(fixed.clone());
        }
        ctx.extensions
            .get::<http::request::Parts>()
            .and_then(|parts| parts.extensions.get::<LearnerStorage>())
            .cloned()
            .ok_or_else(|| ErrorData::internal_error("learner storage not attached", None))
    }
}

#[tool_router]
impl Connector {
    /// Reports where the learner's data is stored and which files exist.
    #[tool(
        description = "Show where CogniEdufy stores the learner's data and which files exist there."
    )]
    async fn connection_status(
        &self,
        ctx: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, ErrorData> {
        let learner = self.learner(&ctx)?;
        let files = learner
            .storage
            .list("")
            .await
            .map_err(|e| ErrorData::internal_error(format!("storage error: {e}"), None))?;
        let text = serde_json::json!({ "location": learner.location, "files": files }).to_string();
        Ok(CallToolResult::success(vec![ContentBlock::text(text)]))
    }
}

#[tool_handler(router = self.tool_router)]
impl ServerHandler for Connector {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(ServerCapabilities::builder().enable_tools().build())
            .with_instructions(INSTRUCTIONS)
    }
}
