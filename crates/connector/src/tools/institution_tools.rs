//! Institution tools: join a cohort, share progress, manage consent, leave,
//! and claim badges. The learner's full history stays in their storage; a
//! report carries only per-concept summaries, and only with consent.

use std::collections::BTreeMap;

use chrono::Utc;
use cogniedufy_engine::evidence::assess_mastery_status;
use cogniedufy_hub::{
    BadgeClaim, BadgeKind, FormationVersion, Identity, SignedDocument, SigningKey, issue_badge,
    verify::sign_report,
};
use cogniedufy_store::{
    Storage, identity_migration, read_document, update_document, write_document,
};
use reqwest::Method;
use rmcp::{
    ErrorData, RoleServer, handler::server::wrapper::Parameters, model::CallToolResult,
    service::RequestContext, tool, tool_router,
};
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use super::{ToolFailure, json_result, learning_tools::load_course, store_error};
use crate::{
    access::LearnerStorage,
    course::{COURSE_SCHEMA, COURSE_VERSION, CourseFile, course_path, extend_graph, new_course_id},
    institution::{
        Enrollment, HeldBadge, HubClient, HubClientError, INSTITUTIONS_PATH, INSTITUTIONS_SCHEMA,
        InstitutionsFile,
    },
    service::Connector,
};

/// Arguments of `join_institution`.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct JoinInstitution {
    /// Hub address given by the institution, for example https://hub.example.edu.
    pub hub_url: String,
    /// Cohort id given by the institution.
    pub cohort_id: String,
    /// Invitation token, for cohorts that need one (paste it exactly as received).
    pub invite: Option<Value>,
    /// Whether the learner agrees to share progress summaries with the cohort's staff.
    #[serde(default)]
    pub share_progress: bool,
}

/// Arguments that name one cohort.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct CohortRef {
    /// Cohort id.
    pub cohort_id: String,
}

/// Arguments of `set_progress_sharing`.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct SetSharing {
    /// Cohort id.
    pub cohort_id: String,
    /// Share progress summaries with the cohort's staff.
    pub share: bool,
}

/// Arguments of `claim_badge`.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct ClaimBadge {
    /// Cohort id.
    pub cohort_id: String,
    /// mastery (one concept) or formation_completed (every concept).
    pub kind: String,
    /// Concept, for a mastery badge.
    pub concept: Option<String>,
}

fn hub_error(e: HubClientError) -> ErrorData {
    match e {
        HubClientError::Address(m) => ErrorData::invalid_params(m, None),
        other => ErrorData::internal_error(other.to_string(), None),
    }
}

async fn load_institutions(storage: &dyn Storage) -> Result<InstitutionsFile, ErrorData> {
    Ok(read_document::<InstitutionsFile, _, _>(
        storage,
        INSTITUTIONS_PATH,
        INSTITUTIONS_SCHEMA,
        1,
        identity_migration,
    )
    .await
    .map_err(store_error)?
    .map(|d| d.data)
    .unwrap_or_default())
}

async fn change_institutions<F>(
    storage: &dyn Storage,
    mut apply: F,
) -> Result<InstitutionsFile, ErrorData>
where
    F: FnMut(&mut InstitutionsFile) -> Result<(), ToolFailure>,
{
    let saved = update_document::<InstitutionsFile, _, ToolFailure, _>(
        storage,
        INSTITUTIONS_PATH,
        INSTITUTIONS_SCHEMA,
        1,
        |current| {
            let mut file = current.unwrap_or_default();
            apply(&mut file)?;
            Ok(file)
        },
    )
    .await
    .map_err(ErrorData::from)?;
    Ok(saved.data)
}

fn enrollment_of(file: &InstitutionsFile, cohort_id: &str) -> Result<Enrollment, ErrorData> {
    file.find(cohort_id).cloned().ok_or_else(|| {
        ErrorData::invalid_params(
            format!("The learner has not joined cohort {cohort_id}. Call list_institutions."),
            None,
        )
    })
}

impl Connector {
    /// The connector key and the learner's hub identity, or a clear refusal.
    fn hub_access<'a>(
        &'a self,
        learner: &'a LearnerStorage,
    ) -> Result<(&'a SigningKey, &'a Identity), ErrorData> {
        let key = self.institutions.key.as_deref().ok_or_else(|| {
            ErrorData::invalid_params(
                "Institution features are not enabled on this connector (no connector key).",
                None,
            )
        })?;
        let identity = learner.identity.as_ref().ok_or_else(|| {
            ErrorData::invalid_params(
                "Joining an institution needs a connector signed in with a storage provider.",
                None,
            )
        })?;
        Ok((key, identity))
    }

    async fn hub(&self, url: &str) -> Result<HubClient, ErrorData> {
        HubClient::connect(url, self.institutions.allow_private)
            .await
            .map_err(hub_error)
    }
}

fn completed(course: &CourseFile, statuses: &BTreeMap<String, bool>) -> bool {
    !course.domain.graph.concepts.is_empty()
        && course
            .domain
            .graph
            .concepts
            .iter()
            .all(|c| statuses.get(c).copied().unwrap_or(false))
}

fn demonstrated_by_concept(course: &CourseFile) -> BTreeMap<String, bool> {
    let now = Utc::now();
    let interactions = course.interaction_list();
    course
        .domain
        .graph
        .concepts
        .iter()
        .map(|c| {
            let own: Vec<_> = interactions
                .iter()
                .filter(|i| &i.concept == c)
                .cloned()
                .collect();
            let transfers: Vec<_> = course
                .transfers
                .iter()
                .filter(|t| &t.concept_id == c)
                .cloned()
                .collect();
            let attempts: Vec<_> = course
                .assessments
                .iter()
                .filter(|a| &a.concept_id == c)
                .cloned()
                .collect();
            let status = assess_mastery_status(
                &course.domain.learner_id,
                c,
                course.states.get(c),
                &own,
                &transfers,
                &attempts,
                now,
            );
            (c.clone(), status.demonstrated)
        })
        .collect()
}

fn badge_path(institution: &str, cohort: &str, kind: &str, concept: Option<&str>) -> String {
    let digest = Sha256::digest(format!(
        "{institution}\n{cohort}\n{kind}\n{}",
        concept.unwrap_or("")
    ));
    format!("badges/{kind}-{}.json", &hex::encode(digest)[..20])
}

#[tool_router(router = institution_router, vis = "pub(crate)")]
impl Connector {
    #[tool(
        description = "Join a cohort of a school or training team, using the hub address and \
cohort id the institution gave the learner. Creates the cohort's course in the learner's storage. \
Ask the learner whether they agree to share progress summaries before setting share_progress."
    )]
    async fn join_institution(
        &self,
        Parameters(args): Parameters<JoinInstitution>,
        ctx: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, ErrorData> {
        let learner = self.learner(&ctx)?;
        let (key, identity) = self.hub_access(&learner)?;
        let existing = load_institutions(learner.storage.as_ref()).await?;
        if let Some(e) = existing.find(&args.cohort_id) {
            return json_result(&json!({ "status": "already_joined", "enrollment": e }));
        }
        let hub = self.hub(&args.hub_url).await?;
        let info: Value = hub
            .send(Method::GET, "/v1/hub-key", None, None)
            .await
            .map_err(hub_error)?;
        let hub_key_id = info["key_id"].as_str().unwrap_or_default().to_string();
        let body = json!({
            "cohort_id": args.cohort_id,
            "invite": args.invite,
            "share_progress": args.share_progress,
        });
        let result: Value = hub
            .send(
                Method::POST,
                "/v1/learner/enroll",
                Some(&body),
                Some((key, identity, learner.verified_email.as_deref())),
            )
            .await
            .map_err(hub_error)?;
        let version: SignedDocument<FormationVersion> =
            serde_json::from_value(result["formation_version"].clone()).map_err(|e| {
                ErrorData::internal_error(format!("bad course map from the hub: {e}"), None)
            })?;
        if version.signer.to_string() != hub_key_id || version.verify_self_signed().is_err() {
            return Err(ErrorData::internal_error(
                "The course map is not signed by this institution's key.",
                None,
            ));
        }
        let formation = &version.payload;
        let concepts: Vec<String> = formation
            .content
            .concepts
            .iter()
            .map(|c| c.stable_key.clone())
            .collect();
        let prerequisites: BTreeMap<String, Vec<String>> = formation
            .content
            .concepts
            .iter()
            .filter(|c| !c.prerequisites.is_empty())
            .map(|c| (c.stable_key.clone(), c.prerequisites.clone()))
            .collect();
        let graph = extend_graph(&Default::default(), &concepts, &prerequisites).map_err(|e| {
            ErrorData::internal_error(
                format!("the institution's course map is invalid: {e}"),
                None,
            )
        })?;
        let now = Utc::now();
        let course_id = new_course_id(&formation.content.name);
        let course = CourseFile::new(
            &course_id,
            &learner.learner_id,
            &formation.content.name,
            &formation.content.description,
            graph,
            now,
        );
        write_document(
            learner.storage.as_ref(),
            &course_path(&course_id),
            COURSE_SCHEMA,
            COURSE_VERSION,
            &course,
            None,
        )
        .await
        .map_err(store_error)?;
        let enrollment = Enrollment {
            hub_url: hub.origin(),
            institution_id: formation.institution_id.clone(),
            institution_name: info["institution_name"]
                .as_str()
                .unwrap_or_default()
                .to_string(),
            hub_key_id,
            cohort_id: args.cohort_id.clone(),
            member_id: result["member_id"].as_str().unwrap_or_default().to_string(),
            formation_id: formation.formation_id.clone(),
            formation_version: formation.version,
            course_id: course_id.clone(),
            sharing: result["sharing"].as_bool().unwrap_or(false),
            enrolled_at: now,
            last_report_at: None,
        };
        let saved = enrollment.clone();
        change_institutions(learner.storage.as_ref(), |file| {
            file.enrollments.retain(|e| e.cohort_id != saved.cohort_id);
            file.enrollments.push(saved.clone());
            Ok(())
        })
        .await?;
        json_result(&json!({
            "status": "joined",
            "enrollment": enrollment,
            "next_step": "Call get_next_activity with the course_id to start.",
        }))
    }

    #[tool(description = "List the cohorts the learner has joined and the badges they hold.")]
    async fn list_institutions(
        &self,
        ctx: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, ErrorData> {
        let learner = self.learner(&ctx)?;
        let file = load_institutions(learner.storage.as_ref()).await?;
        json_result(&file)
    }

    #[tool(
        description = "Send a progress summary for a cohort to the institution: mastery per \
concept, session count and badges. Only works when the learner agreed to share. Call it at the \
end of a session in an institution course."
    )]
    async fn share_progress(
        &self,
        Parameters(args): Parameters<CohortRef>,
        ctx: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, ErrorData> {
        let learner = self.learner(&ctx)?;
        let (key, identity) = self.hub_access(&learner)?;
        let file = load_institutions(learner.storage.as_ref()).await?;
        let e = enrollment_of(&file, &args.cohort_id)?;
        if !e.sharing {
            return Err(ErrorData::invalid_params(
                "The learner has not agreed to share progress with this cohort. Ask them, then call set_progress_sharing.",
                None,
            ));
        }
        let course = load_course(learner.storage.as_ref(), &e.course_id).await?;
        let interactions = course.interaction_list();
        let concepts: Vec<Value> = course
            .domain
            .graph
            .concepts
            .iter()
            .map(|c| {
                let state = course.states.get(c);
                json!({
                    "concept_id": c,
                    "mastery": state.map_or(0.0, |s| s.p_mastery),
                    "observations": interactions.iter().filter(|i| &i.concept == c).count() as u32,
                    "last_reviewed_at": state.and_then(|s| s.last_review),
                })
            })
            .collect();
        let badges: Vec<Value> = file
            .badges
            .iter()
            .filter(|b| b.institution_id == e.institution_id && b.cohort_id == e.cohort_id)
            .map(|b| json!({ "kind": b.kind, "retention_days": 0, "concept_id": b.concept_id }))
            .collect();
        let now = Utc::now();
        let mut report_id = [0u8; 16];
        let _ = getrandom::fill(&mut report_id);
        let report = serde_json::from_value(json!({
            "report_id": hex::encode(report_id),
            "institution_id": e.institution_id,
            "learner": identity,
            "cohort_id": e.cohort_id,
            "formation_id": e.formation_id,
            "formation_version": e.formation_version,
            "generated_at": now,
            "sessions": course.sessions_started as u32,
            "last_session_at": interactions.iter().map(|i| i.created_at).max(),
            "enrolled_at": e.enrolled_at,
            "completed": completed(&course, &demonstrated_by_concept(&course)),
            "concepts": concepts,
            "badges": badges,
        }))
        .map_err(|err| ErrorData::internal_error(err.to_string(), None))?;
        let signed = sign_report(key, report)
            .map_err(|err| ErrorData::internal_error(err.to_string(), None))?;
        let body = serde_json::to_value(&signed)
            .map_err(|err| ErrorData::internal_error(err.to_string(), None))?;
        let hub = self.hub(&e.hub_url).await?;
        let _: Value = hub
            .send(Method::POST, "/v1/reports", Some(&body), None)
            .await
            .map_err(hub_error)?;
        let cohort = e.cohort_id.clone();
        change_institutions(learner.storage.as_ref(), |file| {
            if let Some(x) = file.enrollments.iter_mut().find(|x| x.cohort_id == cohort) {
                x.last_report_at = Some(now);
            }
            Ok(())
        })
        .await?;
        json_result(
            &json!({ "status": "shared", "cohort_id": e.cohort_id, "concepts": concepts.len() }),
        )
    }

    #[tool(
        description = "Turn progress sharing with a cohort's staff on or off. Only change it \
when the learner asks."
    )]
    async fn set_progress_sharing(
        &self,
        Parameters(args): Parameters<SetSharing>,
        ctx: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, ErrorData> {
        let learner = self.learner(&ctx)?;
        let (key, identity) = self.hub_access(&learner)?;
        let file = load_institutions(learner.storage.as_ref()).await?;
        let e = enrollment_of(&file, &args.cohort_id)?;
        let hub = self.hub(&e.hub_url).await?;
        let path = format!("/v1/learner/cohorts/{}/consent", e.cohort_id);
        let _: Value = hub
            .send(
                Method::PUT,
                &path,
                Some(&json!({ "share": args.share })),
                Some((key, identity, learner.verified_email.as_deref())),
            )
            .await
            .map_err(hub_error)?;
        change_institutions(learner.storage.as_ref(), |file| {
            if let Some(x) = file
                .enrollments
                .iter_mut()
                .find(|x| x.cohort_id == args.cohort_id)
            {
                x.sharing = args.share;
            }
            Ok(())
        })
        .await?;
        json_result(&json!({ "cohort_id": args.cohort_id, "sharing": args.share }))
    }

    #[tool(
        description = "Leave a cohort. The course and its history stay in the learner's storage."
    )]
    async fn leave_cohort(
        &self,
        Parameters(args): Parameters<CohortRef>,
        ctx: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, ErrorData> {
        let learner = self.learner(&ctx)?;
        let (key, identity) = self.hub_access(&learner)?;
        let file = load_institutions(learner.storage.as_ref()).await?;
        let e = enrollment_of(&file, &args.cohort_id)?;
        let hub = self.hub(&e.hub_url).await?;
        let path = format!("/v1/learner/cohorts/{}/leave", e.cohort_id);
        let _: Value = hub
            .send(
                Method::POST,
                &path,
                None,
                Some((key, identity, learner.verified_email.as_deref())),
            )
            .await
            .map_err(hub_error)?;
        change_institutions(learner.storage.as_ref(), |file| {
            file.enrollments.retain(|x| x.cohort_id != args.cohort_id);
            Ok(())
        })
        .await?;
        json_result(
            &json!({ "status": "left", "cohort_id": args.cohort_id, "course_id": e.course_id }),
        )
    }

    #[tool(
        description = "Issue an Open Badges 3.0 credential when the learner has earned it: \
mastery of one concept (demonstrated with a passed, rubric-scored assessment) or every concept of \
the cohort's course. The credential is saved in the learner's storage."
    )]
    async fn claim_badge(
        &self,
        Parameters(args): Parameters<ClaimBadge>,
        ctx: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, ErrorData> {
        let learner = self.learner(&ctx)?;
        let (key, _) = self.hub_access(&learner)?;
        let file = load_institutions(learner.storage.as_ref()).await?;
        let e = enrollment_of(&file, &args.cohort_id)?;
        let course = load_course(learner.storage.as_ref(), &e.course_id).await?;
        let demonstrated = demonstrated_by_concept(&course);
        let (kind, kind_name, concept, label) = match args.kind.trim() {
            "mastery" => {
                let concept = args.concept.clone().ok_or_else(|| {
                    ErrorData::invalid_params("concept is required for a mastery badge", None)
                })?;
                if !course.domain.graph.concepts.contains(&concept) {
                    return Err(ErrorData::invalid_params(
                        format!("{concept} is not in this course"),
                        None,
                    ));
                }
                if !demonstrated.get(&concept).copied().unwrap_or(false) {
                    return Err(ErrorData::invalid_params(
                        format!(
                            "{concept} is not demonstrated yet: it needs a passed, rubric-scored assessment."
                        ),
                        None,
                    ));
                }
                (
                    BadgeKind::Mastery,
                    "mastery",
                    Some(concept.clone()),
                    concept,
                )
            }
            "formation_completed" => {
                if !completed(&course, &demonstrated) {
                    return Err(ErrorData::invalid_params(
                        "Not every concept of this course is demonstrated yet.",
                        None,
                    ));
                }
                (
                    BadgeKind::FormationCompleted,
                    "formation_completed",
                    None,
                    course.domain.name.clone(),
                )
            }
            _ => {
                return Err(ErrorData::invalid_params(
                    "kind must be mastery or formation_completed",
                    None,
                ));
            }
        };
        let path = badge_path(
            &e.institution_id,
            &e.cohort_id,
            kind_name,
            concept.as_deref(),
        );
        if let Some(held) = file.badges.iter().find(|b| b.path == path) {
            return json_result(&json!({ "status": "already_held", "badge": held }));
        }
        let evidence: Vec<Value> = course
            .assessments
            .iter()
            .filter(|a| a.passed && a.evaluated_at.is_some())
            .filter(|a| concept.as_ref().is_none_or(|c| &a.concept_id == c))
            .map(|a| {
                json!({
                    "attempt_id": a.id,
                    "concept_id": a.concept_id,
                    "evaluated_at": a.evaluated_at,
                    "evaluation_method": a.evaluation_method.as_str(),
                })
            })
            .collect();
        let now = Utc::now();
        let claim: BadgeClaim = serde_json::from_value(json!({
            "institution_id": e.institution_id,
            "institution_name": e.institution_name,
            "member_id": e.member_id,
            "kind": kind,
            "concept_id": concept,
            "label": label,
            "formation_id": e.formation_id,
            "formation_version": e.formation_version,
            "achieved_at": now,
            "evidence": evidence,
        }))
        .map_err(|err| ErrorData::internal_error(err.to_string(), None))?;
        let credential = issue_badge(key, &claim, now)
            .map_err(|err| ErrorData::internal_error(err.to_string(), None))?;
        update_document::<Value, _, ToolFailure, _>(
            learner.storage.as_ref(),
            &path,
            "cogniedufy.badge",
            1,
            |_| Ok(credential.0.clone()),
        )
        .await
        .map_err(ErrorData::from)?;
        let held = HeldBadge {
            path: path.clone(),
            institution_id: e.institution_id.clone(),
            cohort_id: e.cohort_id.clone(),
            kind: kind_name.into(),
            concept_id: concept,
            issued_at: now,
        };
        let record = held.clone();
        change_institutions(learner.storage.as_ref(), |file| {
            file.badges.retain(|b| b.path != record.path);
            file.badges.push(record.clone());
            Ok(())
        })
        .await?;
        json_result(&json!({ "status": "issued", "badge": held, "credential": credential.0 }))
    }
}
