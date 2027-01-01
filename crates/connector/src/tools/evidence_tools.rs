//! Evidence tools: frozen-rubric assessments, transfer probes, confidence
//! calibration, mood check-ins and the learner profile.

use chrono::{DateTime, Utc};
use cogniedufy_engine::{
    assessment::{evaluate_json, parse_rubric, rubric_map},
    evidence::{build_transfer_profile, normalize_transfer_dimension},
    models::{
        ActivityType, AffectState, AssessmentAttempt, AssessmentAttemptStatus, CalibrationRecord,
        EvaluationMethod, LEARNING_EVENT_PROTOCOL, TransferRecord,
    },
    record::{AttemptContext, transfer_score_for},
};
use cogniedufy_store::{identity_migration, read_document, update_document};
use rmcp::{
    ErrorData, RoleServer, handler::server::wrapper::Parameters, model::CallToolResult,
    service::RequestContext, tool, tool_router,
};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use super::{
    ToolFailure, json_result,
    learning_tools::{change_course, concept_in_course, invalid, load_course},
    store_error,
};
use crate::{course::CourseFile, service::Connector};

/// Largest task or response text kept in a course file.
const MAX_TEXT: usize = 32 * 1024;
const TRANSFER_CONTEXTS: &str = "near, far, real_world, interview, teaching, debugging, creative";

/// An attempt scored against its frozen rubric, ready to record.
#[derive(Debug, Clone)]
pub struct GradedAttempt {
    /// Attempt id.
    pub attempt_id: String,
    /// Total score.
    pub total: f64,
    /// Whether the total reaches the passing score.
    pub passed: bool,
    /// Frozen rubric.
    pub rubric_json: String,
    /// Canonical score document.
    pub score_json: String,
    /// Facts the engine needs about the attempt.
    pub context: AttemptContext,
}

fn sha256_hex(text: &str) -> String {
    hex::encode(Sha256::digest(text.as_bytes()))
}

fn random_id(prefix: &str) -> String {
    let mut bytes = [0u8; 8];
    let _ = getrandom::fill(&mut bytes);
    format!("{prefix}-{}", hex::encode(bytes))
}

fn rubric_max(rubric: &cogniedufy_engine::models::AssessmentRubric) -> f64 {
    rubric.criteria.iter().map(|c| c.max_score.max(0.0)).sum()
}

/// Scores a submitted attempt of this course with the given criterion scores.
pub fn grade_attempt(
    course: &CourseFile,
    attempt_id: &str,
    concept: &str,
    rubric_score: Option<&Value>,
) -> Result<GradedAttempt, ToolFailure> {
    let attempt = course
        .assessments
        .iter()
        .find(|a| a.id == attempt_id)
        .ok_or_else(|| invalid(format!("No assessment attempt {attempt_id} in this course")))?;
    if attempt.concept_id != concept {
        return Err(invalid(format!(
            "Attempt {attempt_id} assesses {}, not {concept}",
            attempt.concept_id
        )));
    }
    match attempt.status {
        AssessmentAttemptStatus::Submitted => {}
        AssessmentAttemptStatus::Prepared => {
            return Err(invalid(
                "Call submit_assessment_attempt with the learner's answer before recording it",
            ));
        }
        _ => {
            return Err(invalid(format!(
                "Attempt {attempt_id} is already {}",
                attempt.status.as_str()
            )));
        }
    }
    let score = rubric_score
        .ok_or_else(|| invalid("rubric_score is required with assessment_attempt_id"))?;
    let rubric = parse_rubric(&attempt.rubric_json).map_err(|e| invalid(e.to_string()))?;
    let result = evaluate_json(&rubric, &score.to_string()).map_err(|e| invalid(e.to_string()))?;
    Ok(GradedAttempt {
        attempt_id: attempt.id.clone(),
        total: result.total,
        passed: result.passed,
        rubric_json: attempt.rubric_json.clone(),
        score_json: result.score.to_string(),
        context: AttemptContext {
            passing_score: attempt.passing_score,
            max_total: rubric_max(&rubric),
            event_protocol: attempt.event_protocol.clone(),
            submitted_at: attempt.submitted_at,
        },
    })
}

/// Marks a graded attempt as evaluated. Host grading against a rubric frozen
/// before the answer counts as trusted evidence outside high-stakes courses
/// (the Go decision-bound host policy).
pub fn mark_evaluated(
    course: &mut CourseFile,
    graded: &GradedAttempt,
    high_stakes: bool,
    now: DateTime<Utc>,
) {
    if let Some(a) = course
        .assessments
        .iter_mut()
        .find(|a| a.id == graded.attempt_id)
    {
        a.status = AssessmentAttemptStatus::Evaluated;
        a.rubric_score_json = graded.score_json.clone();
        a.score = graded.total;
        a.passed = graded.passed;
        a.evaluator_id = "host_llm".into();
        a.evaluation_method = EvaluationMethod::HostLlm;
        a.trusted_evaluation = !high_stakes;
        a.evaluated_at = Some(now);
    }
}

/// Adds a transfer record for a TRANSFER_PROBE answer.
#[allow(clippy::too_many_arguments)]
pub fn record_transfer(
    course: &mut CourseFile,
    activity_type: &ActivityType,
    concept: &str,
    dimension: &str,
    reported: Option<f64>,
    graded: Option<&GradedAttempt>,
    session_id: &str,
    now: DateTime<Utc>,
) -> Result<Option<Value>, ToolFailure> {
    if *activity_type != ActivityType::TransferProbe {
        return Ok(None);
    }
    let dimension = dimension.trim().to_lowercase();
    if dimension.is_empty() {
        return Ok(None);
    }
    if normalize_transfer_dimension(&dimension).is_none() {
        return Err(invalid(format!(
            "transfer_dimension must be one of: {TRANSFER_CONTEXTS}"
        )));
    }
    let reported = match (reported, graded) {
        (Some(v), _) if !(0.0..=1.0).contains(&v) => {
            return Err(invalid("transfer_score must be between 0 and 1"));
        }
        (Some(v), _) => v,
        (None, Some(g)) => f64::from(u8::from(g.passed)),
        (None, None) => {
            return Err(invalid(
                "transfer_score is required without an assessment attempt",
            ));
        }
    };
    let score = transfer_score_for(
        reported,
        graded.is_some(),
        graded.map_or(0.0, |g| g.total),
        graded.map_or(0.0, |g| g.context.max_total),
    );
    let id = course.transfers.iter().map(|t| t.id).max().unwrap_or(0) + 1;
    course.transfers.push(TransferRecord {
        id,
        learner_id: course.domain.learner_id.clone(),
        domain_id: course.domain.id.clone(),
        assessment_attempt_id: graded.map(|g| g.attempt_id.clone()).unwrap_or_default(),
        concept_id: concept.to_string(),
        context_type: dimension.clone(),
        score,
        session_id: session_id.to_string(),
        created_at: now,
    });
    Ok(Some(json!({ "dimension": dimension, "score": score })))
}

/// Arguments of `prepare_assessment_attempt`.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct PrepareAssessment {
    /// Course id.
    pub course_id: String,
    /// Concept assessed.
    pub concept: String,
    /// Activity type, for example PRACTICE, MASTERY_CHALLENGE or TRANSFER_PROBE.
    pub activity_type: String,
    /// What the learner must show, in one sentence.
    pub observable: String,
    /// Exact task shown to the learner.
    pub task_text: String,
    /// Rubric frozen before the answer:
    /// {"criteria": [{"id", "description", "max_score", "anchors"?: [{"score", "description"}]}],
    /// "passing_score", "answer_key"?}.
    pub rubric: Value,
    /// Unique id for this call, so a retry does not create a second attempt.
    pub mutation_id: Option<String>,
}

/// Arguments of `submit_assessment_attempt`.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct SubmitAssessment {
    /// Course id.
    pub course_id: String,
    /// Attempt id from prepare_assessment_attempt.
    pub attempt_id: String,
    /// Exact answer the learner committed.
    pub learner_response: String,
}

/// Arguments that name one attempt.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct AttemptRef {
    /// Course id.
    pub course_id: String,
    /// Attempt id.
    pub attempt_id: String,
}

/// Arguments of `transfer_challenge`.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct TransferChallenge {
    /// Course id.
    pub course_id: String,
    /// Concept to test in a new context.
    pub concept: String,
    /// near, far, real_world, interview, teaching, debugging or creative. Chosen for you when absent.
    #[serde(default)]
    pub context_type: String,
}

/// Arguments of `calibration_check`.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct CalibrationCheck {
    /// Course id.
    pub course_id: String,
    /// Concept about to be practised.
    pub concept: String,
    /// Learner's prediction from 1 (no mastery) to 5 (perfect mastery).
    pub predicted_mastery: f64,
}

/// Arguments of `record_calibration_result`.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct CalibrationResult {
    /// Course id.
    pub course_id: String,
    /// Prediction id from calibration_check.
    pub prediction_id: String,
    /// Actual result from 0 (total failure) to 1 (perfect).
    pub actual_score: f64,
}

/// Arguments of `record_affect`.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct RecordAffect {
    /// Course id.
    pub course_id: String,
    /// Session start: 1 tired, 2 neutral, 3 motivated, 4 on fire.
    #[serde(default)]
    pub energy: i64,
    /// Session start: 1 anxious, 2 foggy, 3 ok, 4 confident.
    #[serde(default)]
    pub confidence: i64,
    /// Session end: 1 frustrating, 2 hard, 3 good, 4 flow.
    #[serde(default)]
    pub satisfaction: i64,
    /// Session end: 1 too hard, 2 challenging, 3 ok, 4 too easy.
    #[serde(default)]
    pub perceived_difficulty: i64,
    /// Session end: 1 now, 2 tomorrow, 3 this week, 4 not sure.
    #[serde(default)]
    pub next_session_intent: i64,
}

/// The `profile.json` document.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct Profile {
    /// Main device, for example phone or laptop.
    #[serde(default)]
    pub device: String,
    /// Overall learning objective.
    #[serde(default)]
    pub objective: String,
    /// Preferred language for exercises (BCP-47 hint).
    #[serde(default)]
    pub language: String,
    /// Usual mood or energy, in the learner's words.
    #[serde(default)]
    pub affect_baseline: String,
}

const PROFILE_PATH: &str = "profile.json";
const PROFILE_SCHEMA: &str = "cogniedufy.profile";

/// Arguments of `update_learner_profile`: fields left out stay as they are.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct UpdateProfile {
    /// Main device.
    pub device: Option<String>,
    /// Overall learning objective.
    pub objective: Option<String>,
    /// Preferred language.
    pub language: Option<String>,
    /// Usual mood or energy.
    pub affect_baseline: Option<String>,
}

fn check_text(name: &str, value: &str, required: bool) -> Result<(), ToolFailure> {
    if required && value.trim().is_empty() {
        return Err(invalid(format!("{name} is required")));
    }
    if value.len() > MAX_TEXT {
        return Err(invalid(format!("{name} is limited to {MAX_TEXT} bytes")));
    }
    Ok(())
}

fn scale(name: &str, v: i64) -> Result<(), ToolFailure> {
    if (0..=4).contains(&v) {
        Ok(())
    } else {
        Err(invalid(format!("{name} must be between 1 and 4")))
    }
}

#[tool_router(router = evidence_router, vis = "pub(crate)")]
impl Connector {
    #[tool(
        description = "Freeze an assessment task and its rubric before showing the task to \
the learner. Returns attempt_id. After the learner answers, call submit_assessment_attempt, then \
record_interaction with assessment_attempt_id and rubric_score."
    )]
    async fn prepare_assessment_attempt(
        &self,
        Parameters(args): Parameters<PrepareAssessment>,
        ctx: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, ErrorData> {
        let learner = self.learner(&ctx)?;
        let now = Utc::now();
        let op_id = args
            .mutation_id
            .as_ref()
            .map(|id| format!("prepare_assessment:{id}"));
        let (_, out) = change_course(learner.storage.as_ref(), &args.course_id, |course| {
            concept_in_course(course, &args.concept)?;
            check_text("task_text", &args.task_text, true)?;
            check_text("observable", &args.observable, true)?;
            let rubric = parse_rubric(&args.rubric.to_string()).map_err(|e| invalid(e.to_string()))?;
            let max = rubric_max(&rubric);
            if !(rubric.passing_score > 0.0 && rubric.passing_score <= max) {
                return Err(invalid(
                    "rubric needs a positive passing_score no greater than the sum of max_score",
                ));
            }
            let task_hash = sha256_hex(&args.task_text);
            if let Some(id) = &op_id
                && !course.applied.record(id)
            {
                let existing = course
                    .assessments
                    .iter()
                    .rev()
                    .find(|a| a.concept_id == args.concept && a.task_content_hash == task_hash)
                    .map(|a| a.id.clone());
                return Ok(json!({ "attempt_id": existing, "status": "already_prepared" }));
            }
            let session_id = course.ensure_session(now);
            let rubric_json = rubric_map(&rubric).to_string();
            let attempt = AssessmentAttempt {
                id: random_id("att"),
                learner_id: course.domain.learner_id.clone(),
                domain_id: course.domain.id.clone(),
                concept_id: args.concept.clone(),
                session_id,
                activity_id: sha256_hex(&format!("{}\n{}\n{task_hash}\n{rubric_json}", args.concept, args.activity_type))[..16].to_string(),
                activity_version: 1,
                activity_type: ActivityType::parse(args.activity_type.trim()),
                observable: args.observable.trim().to_string(),
                task_text: args.task_text.clone(),
                task_content_hash: task_hash,
                rubric_json,
                passing_score: rubric.passing_score,
                status: AssessmentAttemptStatus::Prepared,
                event_protocol: LEARNING_EVENT_PROTOCOL.into(),
                created_at: now,
                ..Default::default()
            };
            let id = attempt.id.clone();
            course.assessments.push(attempt);
            course.trim_evidence();
            Ok(json!({ "attempt_id": id, "status": "prepared", "max_score": max, "passing_score": rubric.passing_score }))
        })
        .await?;
        json_result(&out)
    }

    #[tool(
        description = "Save the learner's committed answer to a prepared assessment. Call \
only after the learner has answered, and before giving feedback."
    )]
    async fn submit_assessment_attempt(
        &self,
        Parameters(args): Parameters<SubmitAssessment>,
        ctx: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, ErrorData> {
        let learner = self.learner(&ctx)?;
        let now = Utc::now();
        let (_, out) = change_course(learner.storage.as_ref(), &args.course_id, |course| {
            check_text("learner_response", &args.learner_response, true)?;
            let attempt = course
                .assessments
                .iter_mut()
                .find(|a| a.id == args.attempt_id)
                .ok_or_else(|| invalid(format!("No assessment attempt {} in this course", args.attempt_id)))?;
            let hash = sha256_hex(&args.learner_response);
            match attempt.status {
                AssessmentAttemptStatus::Prepared => {
                    attempt.response_text = args.learner_response.clone();
                    attempt.response_content_hash = hash;
                    attempt.status = AssessmentAttemptStatus::Submitted;
                    attempt.submitted_at = Some(now);
                    attempt.prior_exposure_at = Some(attempt.created_at);
                }
                AssessmentAttemptStatus::Submitted if attempt.response_content_hash == hash => {}
                _ => {
                    return Err(invalid(format!(
                        "Attempt {} is already {}",
                        attempt.id,
                        attempt.status.as_str()
                    )));
                }
            }
            Ok(json!({
                "attempt_id": attempt.id,
                "status": "submitted",
                "rubric": serde_json::from_str::<Value>(&attempt.rubric_json).unwrap_or(Value::Null),
                "next_step": "Score each criterion, then call record_interaction with assessment_attempt_id and rubric_score.",
            }))
        })
        .await?;
        json_result(&out)
    }

    #[tool(description = "Cancel an assessment attempt that will not be scored.")]
    async fn cancel_assessment_attempt(
        &self,
        Parameters(args): Parameters<AttemptRef>,
        ctx: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, ErrorData> {
        let learner = self.learner(&ctx)?;
        let now = Utc::now();
        let (_, out) = change_course(learner.storage.as_ref(), &args.course_id, |course| {
            let attempt = course
                .assessments
                .iter_mut()
                .find(|a| a.id == args.attempt_id)
                .ok_or_else(|| {
                    invalid(format!(
                        "No assessment attempt {} in this course",
                        args.attempt_id
                    ))
                })?;
            match attempt.status {
                AssessmentAttemptStatus::Prepared | AssessmentAttemptStatus::Submitted => {
                    attempt.status = AssessmentAttemptStatus::Cancelled;
                    attempt.cancelled_at = Some(now);
                }
                AssessmentAttemptStatus::Cancelled => {}
                _ => return Err(invalid("An evaluated attempt cannot be cancelled")),
            }
            Ok(json!({ "attempt_id": attempt.id, "status": "cancelled" }))
        })
        .await?;
        json_result(&out)
    }

    #[tool(
        description = "Get instructions for a transfer probe: a new situation that tests \
whether the learner can use a concept outside the contexts they practised in."
    )]
    async fn transfer_challenge(
        &self,
        Parameters(args): Parameters<TransferChallenge>,
        ctx: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, ErrorData> {
        let learner = self.learner(&ctx)?;
        let course = load_course(learner.storage.as_ref(), &args.course_id).await?;
        concept_in_course(&course, &args.concept).map_err(ErrorData::from)?;
        let mastery = course
            .states
            .get(&args.concept)
            .map_or(0.0, |s| s.p_mastery);
        if mastery < cogniedufy_engine::algorithms::MASTERY_THRESHOLD {
            return json_result(&json!({
                "eligible": false,
                "mastery_estimate": mastery,
                "message": "The mastery estimate has not reached the level for a transfer probe yet.",
            }));
        }
        let records: Vec<_> = course
            .transfers
            .iter()
            .filter(|t| t.concept_id == args.concept)
            .cloned()
            .collect();
        let profile = build_transfer_profile(&args.concept, &records);
        let context = match args.context_type.trim().to_lowercase() {
            c if c.is_empty() => {
                let tried: Vec<&str> = records.iter().map(|r| r.context_type.as_str()).collect();
                ["near", "far", "debugging", "teaching", "creative"]
                    .into_iter()
                    .find(|c| !tried.contains(c))
                    .unwrap_or("far")
                    .to_string()
            }
            c => c,
        };
        if normalize_transfer_dimension(&context).is_none() {
            return Err(ErrorData::invalid_params(
                format!("context_type must be one of: {TRANSFER_CONTEXTS}"),
                None,
            ));
        }
        json_result(&json!({
            "eligible": true,
            "concept": args.concept,
            "context_type": context,
            "transfer_profile": profile,
            "prompt_for_llm": format!(
                "Write a new situation that tests the concept '{}' in a '{context}' context. It must \
        not resemble earlier exercises. Before showing it, freeze the task and rubric with \
        prepare_assessment_attempt (activity_type TRANSFER_PROBE). After the learner answers, call \
        submit_assessment_attempt, then record_interaction with the attempt id, rubric_score and \
        transfer_dimension '{context}'.",
                args.concept
            ),
        }))
    }

    #[tool(
        description = "Record the learner's prediction of how well they will do on a concept, \
before an exercise. Returns prediction_id; pass it to record_interaction as calibration_id and \
then call record_calibration_result."
    )]
    async fn calibration_check(
        &self,
        Parameters(args): Parameters<CalibrationCheck>,
        ctx: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, ErrorData> {
        let learner = self.learner(&ctx)?;
        let now = Utc::now();
        if !(1.0..=5.0).contains(&args.predicted_mastery) {
            return Err(ErrorData::invalid_params(
                "predicted_mastery must be between 1 and 5",
                None,
            ));
        }
        let (_, out) = change_course(learner.storage.as_ref(), &args.course_id, |course| {
            concept_in_course(course, &args.concept)?;
            let record = CalibrationRecord {
                prediction_id: random_id("cal"),
                learner_id: course.domain.learner_id.clone(),
                domain_id: course.domain.id.clone(),
                concept_id: args.concept.clone(),
                predicted: (args.predicted_mastery - 1.0) / 4.0,
                actual: None,
                delta: None,
                created_at: now,
            };
            let id = record.prediction_id.clone();
            course.calibrations.push(record);
            course.trim_evidence();
            Ok(json!({ "prediction_id": id }))
        })
        .await?;
        json_result(&out)
    }

    #[tool(
        description = "Compare the learner's prediction with the actual result, to track \
whether they over- or under-estimate themselves."
    )]
    async fn record_calibration_result(
        &self,
        Parameters(args): Parameters<CalibrationResult>,
        ctx: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, ErrorData> {
        let learner = self.learner(&ctx)?;
        if !(0.0..=1.0).contains(&args.actual_score) {
            return Err(ErrorData::invalid_params(
                "actual_score must be between 0 and 1",
                None,
            ));
        }
        let (course, delta) = change_course(learner.storage.as_ref(), &args.course_id, |course| {
            let record = course
                .calibrations
                .iter_mut()
                .find(|c| c.prediction_id == args.prediction_id)
                .ok_or_else(|| {
                    invalid(format!(
                        "No prediction {} in this course",
                        args.prediction_id
                    ))
                })?;
            let delta = record.predicted - args.actual_score;
            record.actual = Some(args.actual_score);
            record.delta = Some(delta);
            Ok(delta)
        })
        .await?;
        let olm = course.olm(Utc::now());
        json_result(&json!({
            "delta": delta,
            "calibration_bias": olm.calibration_bias,
            "samples": olm.calibration_samples,
        }))
    }

    #[tool(
        description = "Record how the learner feels. At session start send energy and \
confidence; at session end send satisfaction, perceived_difficulty and next_session_intent. \
Each uses a 1 to 4 scale."
    )]
    async fn record_affect(
        &self,
        Parameters(args): Parameters<RecordAffect>,
        ctx: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, ErrorData> {
        let learner = self.learner(&ctx)?;
        let now = Utc::now();
        let (_, out) = change_course(learner.storage.as_ref(), &args.course_id, |course| {
            for (name, v) in [
                ("energy", args.energy),
                ("confidence", args.confidence),
                ("satisfaction", args.satisfaction),
                ("perceived_difficulty", args.perceived_difficulty),
                ("next_session_intent", args.next_session_intent),
            ] {
                scale(name, v)?;
            }
            let session_id = course.ensure_session(now);
            let id = course.affects.iter().map(|a| a.id).max().unwrap_or(0) + 1;
            course.affects.push(AffectState {
                id,
                learner_id: course.domain.learner_id.clone(),
                session_id: session_id.clone(),
                energy: args.energy,
                subject_confidence: args.confidence,
                satisfaction: args.satisfaction,
                perceived_difficulty: args.perceived_difficulty,
                next_session_intent: args.next_session_intent,
                created_at: now,
                ..Default::default()
            });
            course.trim_evidence();
            Ok(json!({ "status": "saved", "session_id": session_id }))
        })
        .await?;
        json_result(&out)
    }

    #[tool(
        description = "Update the learner's stated preferences: device, objective, language \
and usual mood. Fields left out stay as they are."
    )]
    async fn update_learner_profile(
        &self,
        Parameters(args): Parameters<UpdateProfile>,
        ctx: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, ErrorData> {
        let learner = self.learner(&ctx)?;
        for (name, v) in [
            ("device", &args.device),
            ("objective", &args.objective),
            ("language", &args.language),
            ("affect_baseline", &args.affect_baseline),
        ] {
            if v.as_ref().is_some_and(|s| s.len() > 2048) {
                return Err(ErrorData::invalid_params(
                    format!("{name} is limited to 2048 bytes"),
                    None,
                ));
            }
        }
        let saved = update_document::<Profile, _, ToolFailure, _>(
            learner.storage.as_ref(),
            PROFILE_PATH,
            PROFILE_SCHEMA,
            1,
            |current| {
                let mut p = current.unwrap_or_default();
                let set = |field: &mut String, v: &Option<String>| {
                    if let Some(v) = v {
                        *field = v.trim().to_string();
                    }
                };
                set(&mut p.device, &args.device);
                set(&mut p.objective, &args.objective);
                set(&mut p.language, &args.language);
                set(&mut p.affect_baseline, &args.affect_baseline);
                Ok(p)
            },
        )
        .await
        .map_err(ErrorData::from)?;
        json_result(&json!({ "profile": saved.data }))
    }

    #[tool(description = "Read the learner's stated preferences.")]
    async fn get_learner_profile(
        &self,
        ctx: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, ErrorData> {
        let learner = self.learner(&ctx)?;
        let profile = read_document::<Profile, _, _>(
            learner.storage.as_ref(),
            PROFILE_PATH,
            PROFILE_SCHEMA,
            1,
            identity_migration,
        )
        .await
        .map_err(store_error)?
        .map(|d| d.data)
        .unwrap_or_default();
        json_result(&json!({ "profile": profile }))
    }
}
