//! Course and learning tools: course maps, next activity, recording answers,
//! progress, mastery and misconceptions.

use std::collections::{BTreeMap, BTreeSet};

use chrono::Utc;
use cogniedufy_engine::{
    evidence::assess_mastery_status,
    history,
    models::{ActivityType, ConceptState},
    orchestrator::{OrchestratorInput, orchestrate},
    record::{ObservationInput, RecordAttemptInput, record_attempt},
};
use cogniedufy_store::{Storage, identity_migration, read_document, update_document};
use rmcp::{
    ErrorData, RoleServer, handler::server::wrapper::Parameters, model::CallToolResult,
    service::RequestContext, tool, tool_router,
};
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::json;

use super::{ToolFailure, json_result, store_error};
use crate::{
    course::{
        COURSE_SCHEMA, COURSE_VERSION, COURSES_DIR, CourseFile, course_path, extend_graph,
        new_course_id,
    },
    service::Connector,
};

/// Arguments of `create_course`.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct CreateCourse {
    /// Course name, for example "Go concurrency".
    pub name: String,
    /// What the learner wants to be able to do.
    #[serde(default)]
    pub personal_goal: String,
    /// Concepts in teaching order.
    pub concepts: Vec<String>,
    /// For each concept, the concepts that must come first.
    #[serde(default)]
    pub prerequisites: BTreeMap<String, Vec<String>>,
}

/// Arguments of `add_concepts`.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct AddConcepts {
    /// Course id.
    pub course_id: String,
    /// New concepts.
    #[serde(default)]
    pub concepts: Vec<String>,
    /// Prerequisites to add, for new or existing concepts.
    #[serde(default)]
    pub prerequisites: BTreeMap<String, Vec<String>>,
}

/// Arguments that name one course.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct CourseRef {
    /// Course id.
    pub course_id: String,
}

/// Arguments of `get_next_activity`.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct NextActivity {
    /// Course id.
    pub course_id: String,
    /// Only serve reviews of concepts already learnt.
    #[serde(default)]
    pub review_only: bool,
}

/// Arguments of `record_interaction`.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct RecordInteraction {
    /// Course id.
    pub course_id: String,
    /// Concept the learner worked on.
    pub concept: String,
    /// Activity type served by get_next_activity, for example RECALL_EXERCISE or PRACTICE.
    pub activity_type: String,
    /// Whether the learner's answer was correct.
    pub success: bool,
    /// Seconds the learner took.
    #[serde(default)]
    pub response_time_seconds: f64,
    /// Learner's confidence before seeing the result, from 0 to 1.
    #[serde(default)]
    pub confidence: f64,
    /// SYNTAX_ERROR, LOGIC_ERROR or KNOWLEDGE_GAP when the answer was wrong.
    #[serde(default)]
    pub error_type: String,
    /// Short note about the answer.
    #[serde(default)]
    pub notes: String,
    /// Hints the learner asked for.
    #[serde(default)]
    pub hints_requested: i64,
    /// Whether the learner started this practice without being asked.
    #[serde(default)]
    pub self_initiated: bool,
    /// Name of the misconception behind a wrong answer, if one is clear.
    #[serde(default)]
    pub misconception_type: String,
    /// What the learner believes that is wrong.
    #[serde(default)]
    pub misconception_detail: String,
    /// Attempt id from prepare_assessment_attempt, after submit_assessment_attempt.
    #[serde(default)]
    pub assessment_attempt_id: String,
    /// Criterion scores for the attempt, for example
    /// {"criteria_scores": [{"id": "correctness", "score": 2, "evidence": "quote from the answer"}]}.
    /// Every criterion needs a score and evidence quoted from the learner's answer. The pass or fail
    /// result comes from these scores and the frozen rubric.
    pub rubric_score: Option<serde_json::Value>,
    /// For TRANSFER_PROBE: near, far, real_world, interview, teaching, debugging or creative.
    #[serde(default)]
    pub transfer_dimension: String,
    /// For TRANSFER_PROBE without an attempt: score from 0 to 1.
    pub transfer_score: Option<f64>,
    /// Prediction id from calibration_check, when the learner predicted their result.
    #[serde(default)]
    pub calibration_id: String,
    /// Unique id for this answer, so a retried call is not counted twice.
    pub mutation_id: Option<String>,
}

/// Arguments of `check_mastery`.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct CheckMastery {
    /// Course id.
    pub course_id: String,
    /// Concept to check.
    pub concept: String,
}

/// Arguments of `get_misconceptions`.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct GetMisconceptions {
    /// Course id.
    pub course_id: String,
    /// Limit to one concept.
    pub concept: Option<String>,
}

pub(crate) fn invalid(message: impl Into<String>) -> ToolFailure {
    ToolFailure::Invalid(message.into())
}

/// Reads a course or fails with a message the chatbot can act on.
pub async fn load_course(storage: &dyn Storage, id: &str) -> Result<CourseFile, ErrorData> {
    check_id(id).map_err(ErrorData::from)?;
    read_document::<CourseFile, _, _>(
        storage,
        &course_path(id),
        COURSE_SCHEMA,
        COURSE_VERSION,
        identity_migration,
    )
    .await
    .map_err(store_error)?
    .map(|doc| doc.data)
    .ok_or_else(|| {
        ErrorData::invalid_params(
            format!("No course with id {id}. Call list_courses to see the learner's courses."),
            None,
        )
    })
}

fn check_id(id: &str) -> Result<(), ToolFailure> {
    let ok = !id.is_empty()
        && id.len() <= 80
        && !id.starts_with('.')
        && id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.');
    if ok {
        Ok(())
    } else {
        Err(invalid(format!("{id:?} is not a valid course id")))
    }
}

/// Runs `apply` on an existing course and saves it.
pub(crate) async fn change_course<T, F>(
    storage: &dyn Storage,
    id: &str,
    mut apply: F,
) -> Result<(CourseFile, T), ErrorData>
where
    F: FnMut(&mut CourseFile) -> Result<T, ToolFailure>,
{
    check_id(id).map_err(ErrorData::from)?;
    let mut out = None;
    let saved = update_document::<CourseFile, _, ToolFailure, _>(
        storage,
        &course_path(id),
        COURSE_SCHEMA,
        COURSE_VERSION,
        |current| {
            let mut course = current.ok_or_else(|| {
                invalid(format!(
                    "No course with id {id}. Call list_courses to see the learner's courses."
                ))
            })?;
            out = Some(apply(&mut course)?);
            Ok(course)
        },
    )
    .await
    .map_err(ErrorData::from)?;
    let value = out.ok_or_else(|| ErrorData::internal_error("course update did not run", None))?;
    Ok((saved.data, value))
}

pub(crate) fn concept_in_course(course: &CourseFile, concept: &str) -> Result<(), ToolFailure> {
    if course.domain.graph.concepts.iter().any(|c| c == concept) {
        Ok(())
    } else {
        Err(invalid(format!(
            "{concept} is not a concept of this course. Add it with add_concepts first."
        )))
    }
}

#[tool_router(router = learning_router, vis = "pub(crate)")]
impl Connector {
    #[tool(
        description = "Create a course from a list of concepts and their prerequisites. \
Keep concepts small enough to practise in a few minutes each. Returns the course id."
    )]
    async fn create_course(
        &self,
        Parameters(args): Parameters<CreateCourse>,
        ctx: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, ErrorData> {
        let learner = self.learner(&ctx)?;
        let name = args.name.trim();
        if name.is_empty() {
            return Err(ErrorData::invalid_params("name is required", None));
        }
        let graph = extend_graph(&Default::default(), &args.concepts, &args.prerequisites)
            .map_err(|e| ErrorData::invalid_params(e.to_string(), None))?;
        let id = new_course_id(name);
        let course = CourseFile::new(
            &id,
            &learner.learner_id,
            name,
            args.personal_goal.trim(),
            graph,
            Utc::now(),
        );
        update_document::<CourseFile, _, ToolFailure, _>(
            learner.storage.as_ref(),
            &course_path(&id),
            COURSE_SCHEMA,
            COURSE_VERSION,
            |current| match current {
                Some(_) => Err(invalid("a course with this id already exists; try again")),
                None => Ok(course.clone()),
            },
        )
        .await
        .map_err(ErrorData::from)?;
        json_result(&json!({
            "course_id": id,
            "name": name,
            "concepts": course.domain.graph.concepts,
            "next_step": "Call get_next_activity with this course_id.",
        }))
    }

    #[tool(description = "Add concepts or prerequisites to an existing course.")]
    async fn add_concepts(
        &self,
        Parameters(args): Parameters<AddConcepts>,
        ctx: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, ErrorData> {
        let learner = self.learner(&ctx)?;
        let (course, ()) = change_course(learner.storage.as_ref(), &args.course_id, |course| {
            let graph = extend_graph(&course.domain.graph, &args.concepts, &args.prerequisites)
                .map_err(|e| invalid(e.to_string()))?;
            if graph != course.domain.graph {
                course.domain.graph = graph;
                course.domain.graph_version += 1;
            }
            Ok(())
        })
        .await?;
        json_result(&json!({
            "course_id": course.domain.id,
            "concepts": course.domain.graph.concepts,
            "graph_version": course.domain.graph_version,
        }))
    }

    #[tool(description = "List the learner's courses with their ids and progress.")]
    async fn list_courses(
        &self,
        ctx: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, ErrorData> {
        let learner = self.learner(&ctx)?;
        let files = learner
            .storage
            .list(COURSES_DIR)
            .await
            .map_err(store_error)?;
        let now = Utc::now();
        let mut courses = Vec::new();
        for file in files {
            let name = file.rsplit('/').next().unwrap_or(&file);
            let Some(id) = name.strip_suffix(".json") else {
                continue;
            };
            let Ok(course) = load_course(learner.storage.as_ref(), id).await else {
                continue;
            };
            let olm = course.olm(now);
            courses.push(json!({
                "course_id": id,
                "name": course.domain.name,
                "personal_goal": course.domain.personal_goal,
                "concepts": course.domain.graph.concepts.len(),
                "solid": olm.solid,
                "in_progress": olm.in_progress,
                "focus_concept": olm.focus_concept,
            }));
        }
        json_result(&json!({ "courses": courses }))
    }

    #[tool(
        description = "Get the next activity for the learner in a course: which concept, \
what kind of exercise, the difficulty and instructions for writing it. Call this before teaching \
and after each recorded answer."
    )]
    async fn get_next_activity(
        &self,
        Parameters(args): Parameters<NextActivity>,
        ctx: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, ErrorData> {
        let learner = self.learner(&ctx)?;
        let now = Utc::now();
        let (course, (decision, session_id)) =
            change_course(learner.storage.as_ref(), &args.course_id, |course| {
                let session_id = course.ensure_session(now);
                let input = OrchestratorInput {
                    learner_id: course.domain.learner_id.clone(),
                    domain_id: course.domain.id.clone(),
                    now,
                    session_start: course.session_start(now),
                    review_only: args.review_only,
                    preview_only: false,
                    ..Default::default()
                };
                let decision = orchestrate(&course.orchestrator_snapshot(), &input)
                    .map_err(|e| invalid(format!("could not choose an activity: {e}")))?;
                if let Some(write) = &decision.phase_write {
                    course.apply_phase_write(write);
                }
                Ok((decision, session_id))
            })
            .await?;
        json_result(&json!({
            "course_id": course.domain.id,
            "session_id": session_id,
            "phase": decision.phase,
            "activity": decision.activity,
        }))
    }

    #[tool(
        description = "Record the learner's answer to an activity. This updates the \
knowledge estimate and the review schedule for the concept."
    )]
    async fn record_interaction(
        &self,
        Parameters(args): Parameters<RecordInteraction>,
        ctx: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, ErrorData> {
        let learner = self.learner(&ctx)?;
        let now = Utc::now();
        let op_id = args
            .mutation_id
            .as_ref()
            .map(|id| format!("record_interaction:{id}"));
        let (_course, outcome) =
            change_course(learner.storage.as_ref(), &args.course_id, |course| {
                concept_in_course(course, &args.concept)?;
                if let Some(id) = &op_id
                    && !course.applied.record(id)
                {
                    let state = course.states.get(&args.concept).cloned();
                    return Ok(json!({ "status": "already_recorded", "state": state }));
                }
                if !(0.0..=1.0).contains(&args.confidence) {
                    return Err(invalid("confidence must be between 0 and 1"));
                }
                let session_id = course.ensure_session(now);
                let prior = course
                    .states
                    .get(&args.concept)
                    .cloned()
                    .unwrap_or_else(|| {
                        ConceptState::new_in_domain(
                            &course.domain.learner_id,
                            &course.domain.id,
                            &args.concept,
                        )
                    });
                let activity_type = ActivityType::parse(args.activity_type.trim());
                let mut observation = ObservationInput {
                    learner_id: course.domain.learner_id.clone(),
                    domain_id: course.domain.id.clone(),
                    session_id: session_id.clone(),
                    concept: args.concept.clone(),
                    activity_type: activity_type.clone(),
                    success: args.success,
                    response_time_seconds: args.response_time_seconds.max(0.0),
                    confidence: args.confidence,
                    error_type: args.error_type.clone(),
                    notes: args.notes.clone(),
                    hints_requested: args.hints_requested.max(0),
                    self_initiated: args.self_initiated,
                    misconception_type: args.misconception_type.clone(),
                    misconception_detail: args.misconception_detail.clone(),
                    calibration_id: args.calibration_id.trim().to_string(),
                    ..Default::default()
                };
                let graded = match args.assessment_attempt_id.trim() {
                    "" => None,
                    id => Some(super::evidence_tools::grade_attempt(
                        course,
                        id,
                        &args.concept,
                        args.rubric_score.as_ref(),
                    )?),
                };
                let attempt_ctx = graded.as_ref().map(|g| {
                    observation.success = g.passed;
                    observation.assessment_attempt_id = g.attempt_id.clone();
                    observation.assessment_score = g.total;
                    observation.rubric_json = g.rubric_json.clone();
                    observation.rubric_score_json = g.score_json.clone();
                    g.context.clone()
                });
                let calibration = course
                    .calibrations
                    .iter()
                    .find(|c| !observation.calibration_id.is_empty() && c.prediction_id == observation.calibration_id)
                    .cloned();
                let input = RecordAttemptInput {
                    state: prior,
                    bkt_params: None,
                    observation,
                    attempt: attempt_ctx,
                    calibration,
                    now,
                };
                let outcome = record_attempt(&input).map_err(|e| invalid(e.to_string()))?;
                course
                    .states
                    .insert(args.concept.clone(), outcome.state.clone());
                course.push_interaction(
                    outcome.interaction.clone(),
                    Some(outcome.before_json.clone()),
                );
                if let Some(g) = &graded {
                    super::evidence_tools::mark_evaluated(course, g, course.domain.high_stakes, now);
                }
                let transfer = super::evidence_tools::record_transfer(
                    course,
                    &activity_type,
                    &args.concept,
                    &args.transfer_dimension,
                    args.transfer_score,
                    graded.as_ref(),
                    &session_id,
                    now,
                )?;
                course.trim_evidence();
                Ok(json!({
                    "status": "recorded",
                    "concept": args.concept,
                    "p_mastery": outcome.state.p_mastery,
                    "next_review": outcome.state.next_review,
                    "review_updated": outcome.fsrs_update_applied,
                    "success": outcome.interaction.success,
                    "assessment": graded.as_ref().map(|g| json!({ "attempt_id": g.attempt_id, "score": g.total, "max_score": g.context.max_total, "passed": g.passed })),
                    "transfer": transfer,
                    "next_step": "Call get_next_activity for what to do next.",
                }))
            })
            .await?;
        json_result(&outcome)
    }

    #[tool(
        description = "Show the learner's progress in a course: concepts solid, in progress \
and fragile, the current focus, and alerts such as concepts being forgotten."
    )]
    async fn get_learner_state(
        &self,
        Parameters(args): Parameters<CourseRef>,
        ctx: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, ErrorData> {
        let learner = self.learner(&ctx)?;
        let course = load_course(learner.storage.as_ref(), &args.course_id).await?;
        let now = Utc::now();
        json_result(&json!({
            "course_id": course.domain.id,
            "phase": course.domain.phase,
            "progress": course.olm(now),
            "alerts": course.alerts(now),
            "concept_states": course.states,
        }))
    }

    #[tool(
        description = "Check whether the learner has mastered a concept and what evidence \
is still missing."
    )]
    async fn check_mastery(
        &self,
        Parameters(args): Parameters<CheckMastery>,
        ctx: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, ErrorData> {
        let learner = self.learner(&ctx)?;
        let course = load_course(learner.storage.as_ref(), &args.course_id).await?;
        concept_in_course(&course, &args.concept).map_err(ErrorData::from)?;
        let interactions: Vec<_> = course
            .interaction_list()
            .into_iter()
            .filter(|i| i.concept == args.concept)
            .collect();
        let transfers: Vec<_> = course
            .transfers
            .iter()
            .filter(|t| t.concept_id == args.concept)
            .cloned()
            .collect();
        let assessments: Vec<_> = course
            .assessments
            .iter()
            .filter(|a| a.concept_id == args.concept)
            .cloned()
            .collect();
        let status = assess_mastery_status(
            &course.domain.learner_id,
            &args.concept,
            course.states.get(&args.concept),
            &interactions,
            &transfers,
            &assessments,
            Utc::now(),
        );
        json_result(&json!({ "concept": args.concept, "mastery": status }))
    }

    #[tool(
        description = "List the misconceptions seen in a course, most frequent first, and \
whether each is still active."
    )]
    async fn get_misconceptions(
        &self,
        Parameters(args): Parameters<GetMisconceptions>,
        ctx: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, ErrorData> {
        let learner = self.learner(&ctx)?;
        let course = load_course(learner.storage.as_ref(), &args.course_id).await?;
        let filter = args.concept.map(|c| BTreeSet::from([c]));
        let groups = history::misconception_groups(&course.interaction_list(), filter.as_ref());
        json_result(&json!({ "misconceptions": groups }))
    }

    #[tool(
        description = "Close the current study session in a course. Write the session \
summary with update_learner_memory (scope session) before or after calling this."
    )]
    async fn close_session(
        &self,
        Parameters(args): Parameters<CourseRef>,
        ctx: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, ErrorData> {
        let learner = self.learner(&ctx)?;
        let now = Utc::now();
        let (_, closed) = change_course(learner.storage.as_ref(), &args.course_id, |course| {
            Ok(course.open_session.take().map(|s| {
                let answers = course
                    .interactions
                    .iter()
                    .filter(|i| i.interaction.session_id == s.id)
                    .count();
                json!({
                    "session_id": s.id,
                    "started_at": s.started_at,
                    "ended_at": now,
                    "answers_recorded": answers,
                })
            }))
        })
        .await?;
        json_result(&json!({ "closed": closed }))
    }
}
