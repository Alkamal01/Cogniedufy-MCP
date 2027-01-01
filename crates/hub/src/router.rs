//! HTTP surface of the hub.
//!
//! Public, cacheable signed files (strong `ETag`, `If-None-Match` → 304):
//!
//! - `GET /v1/hub-key`
//! - `GET /v1/catalogue`
//! - `GET /v1/catalogue/formations/{formation}/versions/{version}`
//! - `GET /v1/catalogue/weights/{formation}/{version}`
//! - `GET /v1/trusted-keys`
//! - `GET /v1/member-list` (authenticated: it names members)
//!
//! Connector: `POST /v1/reports` (authenticated by the report signature),
//! `POST /v1/badges/verify` (public).
//!
//! Everything else needs `Authorization: Bearer …` (see [`crate::auth`]).

use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, FromRequest, OriginalUri, Path, Query, Request, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use axum::{Json, Router};
use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::json;
use std::sync::Arc;

use crate::auth::{Authenticator, ReplayCache, SIGNED_REQUEST_PREFIX, verify_signed_request};
use crate::badge::BadgeCredential;
use crate::hub::*;
use crate::model::{FormationDraft, InboxItem, OwnershipTransfer, ProgressReport, valid_id};
use crate::signing::SignedDocument;

/// Shared router state.
#[derive(Clone)]
pub struct HubState {
    /// The hub service.
    pub hub: Arc<Hub>,
    /// Deployment authenticator for non-signed bearers.
    pub authenticator: Arc<dyn Authenticator>,
    /// Nonce cache for signed requests.
    pub replay: Arc<ReplayCache>,
}

impl HubState {
    /// Builds the state.
    pub fn new(hub: Arc<Hub>, authenticator: Arc<dyn Authenticator>) -> Self {
        HubState {
            hub,
            authenticator,
            replay: Arc::new(ReplayCache::default()),
        }
    }
}

/// An error response `{"error": code}`.
pub struct ApiError(pub HubError);

impl From<HubError> for ApiError {
    fn from(e: HubError) -> Self {
        ApiError(e)
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let (status, code) = match &self.0 {
            HubError::Unauthenticated => (
                StatusCode::UNAUTHORIZED,
                "authentication_required".to_owned(),
            ),
            HubError::Forbidden => (StatusCode::FORBIDDEN, "forbidden".to_owned()),
            HubError::NotFound => (StatusCode::NOT_FOUND, "not_found".to_owned()),
            HubError::Conflict(c) => (StatusCode::CONFLICT, (*c).to_owned()),
            HubError::Invalid(m) => (StatusCode::UNPROCESSABLE_ENTITY, m.clone()),
            HubError::Signature(_) => (
                StatusCode::UNPROCESSABLE_ENTITY,
                "invalid_signature".to_owned(),
            ),
            HubError::Store(_) => (
                StatusCode::INTERNAL_SERVER_ERROR,
                "store_unavailable".to_owned(),
            ),
        };
        let mut resp = (status, Json(json!({ "error": code }))).into_response();
        if status == StatusCode::UNAUTHORIZED {
            resp.headers_mut()
                .insert(header::WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
        }
        resp
    }
}

type ApiResult<T> = Result<T, ApiError>;

/// An authenticated request: the resolved actor and the raw body.
pub struct Authed {
    /// Caller.
    pub actor: Actor,
    /// Raw body.
    pub body: Bytes,
}

impl Authed {
    fn json<T: DeserializeOwned>(&self) -> ApiResult<T> {
        serde_json::from_slice(&self.body)
            .map_err(|e| ApiError(HubError::Invalid(format!("invalid_json: {e}"))))
    }
}

impl FromRequest<HubState> for Authed {
    type Rejection = ApiError;

    async fn from_request(req: Request, state: &HubState) -> Result<Self, Self::Rejection> {
        let method = req.method().clone();
        let path = req
            .extensions()
            .get::<OriginalUri>()
            .map(|u| u.0.clone())
            .unwrap_or_else(|| req.uri().clone());
        let path = path
            .path_and_query()
            .map(|p| p.as_str().to_owned())
            .unwrap_or_default();
        let headers = req.headers().clone();
        let body = Bytes::from_request(req, state)
            .await
            .map_err(|_| ApiError(HubError::Invalid("body_too_large".into())))?;
        let actor = authenticate(state, &method, &path, &headers, &body).await?;
        Ok(Authed { actor, body })
    }
}

async fn authenticate(
    state: &HubState,
    method: &Method,
    path: &str,
    headers: &HeaderMap,
    body: &[u8],
) -> Result<Actor, HubError> {
    let bearer = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .map(str::trim)
        .ok_or(HubError::Unauthenticated)?;
    if bearer.starts_with(SIGNED_REQUEST_PREFIX) {
        let now = state.hub.now();
        let claims = verify_signed_request(bearer, method.as_str(), path, body, now)
            .map_err(|_| HubError::Unauthenticated)?;
        if !state.replay.check_and_insert(&claims, now) {
            return Err(HubError::Unauthenticated);
        }
        return state
            .hub
            .resolve_key(
                &claims.key,
                claims.subject.as_ref(),
                claims.subject_email.as_deref(),
            )
            .await;
    }
    match state.authenticator.authenticate(bearer).await {
        Ok(Some(verified)) => match state.hub.resolve_identity(&verified).await? {
            Some(member) => Ok(Actor::Member(member)),
            None => Err(HubError::Forbidden),
        },
        Ok(None) | Err(_) => Err(HubError::Unauthenticated),
    }
}

/// Builds the hub router.
pub fn hub_router(state: HubState) -> Router {
    Router::new()
        .route("/v1/hub-key", get(hub_key))
        .route("/v1/catalogue", get(catalogue))
        .route(
            "/v1/catalogue/formations/{formation}/versions/{version}",
            get(formation_version),
        )
        .route("/v1/catalogue/weights/{formation}/{version}", get(weights))
        .route("/v1/trusted-keys", get(trusted_keys))
        .route("/v1/member-list", get(member_list))
        .route("/v1/me", get(me))
        .route("/v1/reports", post(submit_report))
        .route("/v1/badges/verify", post(verify_badge))
        .route("/v1/contributions", post(submit_contribution))
        // admin
        .route("/v1/admin/members", get(list_members).post(invite_member))
        .route(
            "/v1/admin/members/{member}",
            axum::routing::delete(remove_member),
        )
        .route("/v1/admin/members/{member}/roles", put(set_member_roles))
        .route("/v1/admin/ownership-transfer", post(transfer_ownership))
        .route(
            "/v1/admin/formations/{formation}/versions",
            post(publish_version),
        )
        .route("/v1/admin/cohorts", post(create_cohort))
        .route("/v1/admin/cohorts/{cohort}/seats", get(seat_status))
        .route("/v1/admin/cohorts/{cohort}/invites", post(issue_invite))
        .route("/v1/admin/inbox", get(list_inbox))
        .route("/v1/admin/inbox/{item}/decision", post(decide))
        .route("/v1/admin/trusted-keys", put(set_trusted_keys))
        .route(
            "/v1/admin/weights/{formation}/{version}/recompute",
            post(recompute_weights),
        )
        .route("/v1/admin/audit", get(audit_log))
        .route("/v1/admin/legal-holds", get(list_holds).post(place_hold))
        .route("/v1/admin/legal-holds/{hold}/release", post(release_hold))
        // staff
        .route("/v1/staff/cohorts", get(list_trainer_cohorts))
        .route("/v1/staff/cohorts/{cohort}/insights", get(cohort_insights))
        .route(
            "/v1/staff/cohorts/{cohort}/statistics",
            get(cohort_statistics),
        )
        .route(
            "/v1/staff/cohorts/{cohort}/learners/{member}/progress",
            get(learner_progress),
        )
        // learner
        .route("/v1/learner/enroll", post(enroll))
        .route("/v1/learner/cohorts/{cohort}/leave", post(leave_cohort))
        .route("/v1/learner/cohorts/{cohort}/consent", put(set_consent))
        .route(
            "/v1/learner/cohorts/{cohort}/admission-requests",
            post(request_admission),
        )
        .route("/v1/learner/cohorts/{cohort}/admission", get(get_admission))
        .route("/v1/learner/leave-institution", post(leave_institution))
        .layer(DefaultBodyLimit::max(4 * 1024 * 1024))
        .with_state(state)
}

// ------------------------------------------------------------ static files

fn etag_response(
    bytes: Vec<u8>,
    revision: &str,
    headers: &HeaderMap,
    cache: &'static str,
) -> Response {
    let etag = format!("\"{revision}\"");
    let matches = headers
        .get(header::IF_NONE_MATCH)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.split(',').any(|t| t.trim() == etag || t.trim() == "*"));
    let mut resp = if matches {
        StatusCode::NOT_MODIFIED.into_response()
    } else {
        ([(header::CONTENT_TYPE, "application/json")], bytes).into_response()
    };
    let h = resp.headers_mut();
    if let Ok(v) = HeaderValue::from_str(&etag) {
        h.insert(header::ETAG, v);
    }
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static(cache));
    resp
}

async fn serve_file(
    state: &HubState,
    key: &str,
    headers: &HeaderMap,
    cache: &'static str,
) -> ApiResult<Response> {
    let stored = state.hub.raw_file(key).await?.ok_or(HubError::NotFound)?;
    Ok(etag_response(
        stored.bytes,
        &stored.revision.0,
        headers,
        cache,
    ))
}

async fn hub_key(State(s): State<HubState>) -> Json<serde_json::Value> {
    Json(json!({
        "institution_id": s.hub.config().institution_id,
        "institution_name": s.hub.config().institution_name,
        "key_id": s.hub.key_id(),
    }))
}

async fn catalogue(State(s): State<HubState>, headers: HeaderMap) -> ApiResult<Response> {
    serve_file(&s, "catalogue.json", &headers, "public, no-cache").await
}

async fn trusted_keys(State(s): State<HubState>, headers: HeaderMap) -> ApiResult<Response> {
    serve_file(&s, "trusted_keys.json", &headers, "public, no-cache").await
}

async fn formation_version(
    State(s): State<HubState>,
    Path((formation, version)): Path<(String, u64)>,
    headers: HeaderMap,
) -> ApiResult<Response> {
    if !valid_id(&formation) {
        return Err(HubError::NotFound.into());
    }
    serve_file(
        &s,
        &format!("formations/{formation}/{version}.json"),
        &headers,
        "public, max-age=31536000, immutable",
    )
    .await
}

async fn weights(
    State(s): State<HubState>,
    Path((formation, version)): Path<(String, u64)>,
    headers: HeaderMap,
) -> ApiResult<Response> {
    if !valid_id(&formation) {
        return Err(HubError::NotFound.into());
    }
    let doc = s.hub.weights(&formation, version).await?;
    serve_file(
        &s,
        &format!("weights/{formation}/{version}/{}.json", doc.payload.version),
        &headers,
        "public, no-cache",
    )
    .await
}

async fn member_list(
    State(s): State<HubState>,
    headers: HeaderMap,
    _auth: Authed,
) -> ApiResult<Response> {
    s.hub.member_list().await?; // re-signs when close to expiry
    serve_file(&s, "members.json", &headers, "private, no-cache").await
}

// ------------------------------------------------------------- connector

async fn me(auth: Authed) -> ApiResult<Json<serde_json::Value>> {
    Ok(Json(match &auth.actor {
        Actor::Member(m) => json!({ "type": "member", "member": m }),
        Actor::Connector(k) => json!({ "type": "connector", "key_id": k }),
    }))
}

async fn submit_report(State(s): State<HubState>, body: Bytes) -> ApiResult<StatusCode> {
    // No bearer: the report signature by a trusted connector key is the
    // authentication. The body is never logged.
    let doc: SignedDocument<ProgressReport> = serde_json::from_slice(&body)
        .map_err(|_| ApiError(HubError::Invalid("invalid_report".into())))?;
    s.hub.submit_report(doc).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn verify_badge(
    State(s): State<HubState>,
    Json(credential): Json<BadgeCredential>,
) -> ApiResult<Json<serde_json::Value>> {
    let v = s.hub.verify_badge(&credential).await?;
    Ok(Json(json!({
        "valid": true,
        "issuer_key": v.issuer_key,
        "id": v.id,
        "achievement_id": v.achievement_id,
        "subject_id": v.subject_id,
    })))
}

#[derive(Deserialize)]
struct ContributionBody {
    formation_id: String,
    #[serde(default)]
    base_version: u64,
    proposal: FormationDraft,
    #[serde(default)]
    rationale: Option<String>,
}

async fn submit_contribution(
    State(s): State<HubState>,
    auth: Authed,
) -> ApiResult<(StatusCode, Json<InboxItem>)> {
    let b: ContributionBody = auth.json()?;
    let item = s
        .hub
        .submit_contribution(
            &auth.actor,
            &b.formation_id,
            b.base_version,
            b.proposal,
            b.rationale,
        )
        .await?;
    Ok((StatusCode::CREATED, Json(item)))
}

// ----------------------------------------------------------------- admin

async fn list_members(
    State(s): State<HubState>,
    auth: Authed,
) -> ApiResult<Json<crate::model::MemberList>> {
    Ok(Json(s.hub.list_members(&auth.actor).await?))
}

async fn invite_member(
    State(s): State<HubState>,
    auth: Authed,
) -> ApiResult<(StatusCode, Json<crate::model::Member>)> {
    let input: InviteMember = auth.json()?;
    Ok((
        StatusCode::CREATED,
        Json(s.hub.invite_member(&auth.actor, input).await?),
    ))
}

async fn set_member_roles(
    State(s): State<HubState>,
    Path(member): Path<String>,
    auth: Authed,
) -> ApiResult<Json<crate::model::Member>> {
    let input: SetMemberRoles = auth.json()?;
    Ok(Json(
        s.hub.set_member_roles(&auth.actor, &member, input).await?,
    ))
}

async fn remove_member(
    State(s): State<HubState>,
    Path(member): Path<String>,
    auth: Authed,
) -> ApiResult<StatusCode> {
    s.hub.remove_member(&auth.actor, &member).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn transfer_ownership(
    State(s): State<HubState>,
    auth: Authed,
) -> ApiResult<Json<crate::model::MemberList>> {
    let doc: SignedDocument<OwnershipTransfer> = auth.json()?;
    Ok(Json(s.hub.transfer_ownership(&auth.actor, doc).await?))
}

async fn publish_version(
    State(s): State<HubState>,
    Path(formation): Path<String>,
    auth: Authed,
) -> ApiResult<(
    StatusCode,
    Json<SignedDocument<crate::model::FormationVersion>>,
)> {
    let draft: FormationDraft = auth.json()?;
    Ok((
        StatusCode::CREATED,
        Json(
            s.hub
                .publish_formation_version(&auth.actor, &formation, draft)
                .await?,
        ),
    ))
}

async fn create_cohort(
    State(s): State<HubState>,
    auth: Authed,
) -> ApiResult<(StatusCode, Json<crate::model::CohortRef>)> {
    let input: CreateCohort = auth.json()?;
    Ok((
        StatusCode::CREATED,
        Json(s.hub.create_cohort(&auth.actor, input).await?),
    ))
}

async fn seat_status(
    State(s): State<HubState>,
    Path(cohort): Path<String>,
    auth: Authed,
) -> ApiResult<Json<crate::model::SeatStatus>> {
    Ok(Json(s.hub.seat_status(&auth.actor, &cohort).await?))
}

async fn issue_invite(
    State(s): State<HubState>,
    Path(cohort): Path<String>,
    auth: Authed,
) -> ApiResult<(StatusCode, Json<SignedDocument<crate::model::InviteToken>>)> {
    let input: IssueInvite = if auth.body.is_empty() {
        IssueInvite::default()
    } else {
        auth.json()?
    };
    Ok((
        StatusCode::CREATED,
        Json(s.hub.issue_invite(&auth.actor, &cohort, input).await?),
    ))
}

#[derive(Deserialize)]
struct InboxQuery {
    #[serde(default)]
    pending: Option<bool>,
}

async fn list_inbox(
    State(s): State<HubState>,
    Query(q): Query<InboxQuery>,
    auth: Authed,
) -> ApiResult<Json<Vec<InboxItem>>> {
    Ok(Json(
        s.hub
            .list_inbox(&auth.actor, q.pending.unwrap_or(true))
            .await?,
    ))
}

async fn decide(
    State(s): State<HubState>,
    Path(item): Path<String>,
    auth: Authed,
) -> ApiResult<Json<DecisionOutcome>> {
    let d: Decision = auth.json()?;
    Ok(Json(s.hub.decide(&auth.actor, &item, d).await?))
}

async fn set_trusted_keys(
    State(s): State<HubState>,
    auth: Authed,
) -> ApiResult<Json<crate::model::TrustedConnectorKeys>> {
    let change: TrustedKeysChange = auth.json()?;
    Ok(Json(s.hub.set_trusted_keys(&auth.actor, change).await?))
}

async fn recompute_weights(
    State(s): State<HubState>,
    Path((formation, version)): Path<(String, u64)>,
    auth: Authed,
) -> ApiResult<Response> {
    Ok(
        match s
            .hub
            .recompute_weights(&auth.actor, &formation, version)
            .await?
        {
            Some(doc) => (StatusCode::CREATED, Json(doc)).into_response(),
            None => StatusCode::NO_CONTENT.into_response(),
        },
    )
}

#[derive(Deserialize)]
struct AuditQuery {
    #[serde(default)]
    after: u64,
    #[serde(default)]
    limit: Option<usize>,
}

async fn audit_log(
    State(s): State<HubState>,
    Query(q): Query<AuditQuery>,
    auth: Authed,
) -> ApiResult<Json<Vec<crate::model::AuditEntry>>> {
    Ok(Json(
        s.hub
            .audit_log(&auth.actor, q.after, q.limit.unwrap_or(100))
            .await?,
    ))
}

#[derive(Deserialize)]
struct HoldBody {
    member_id: String,
    reason: String,
}

async fn list_holds(
    State(s): State<HubState>,
    auth: Authed,
) -> ApiResult<Json<Vec<crate::model::LegalHold>>> {
    Ok(Json(s.hub.list_holds(&auth.actor).await?))
}

async fn place_hold(
    State(s): State<HubState>,
    auth: Authed,
) -> ApiResult<(StatusCode, Json<crate::model::LegalHold>)> {
    let b: HoldBody = auth.json()?;
    Ok((
        StatusCode::CREATED,
        Json(
            s.hub
                .place_hold(&auth.actor, &b.member_id, &b.reason)
                .await?,
        ),
    ))
}

async fn release_hold(
    State(s): State<HubState>,
    Path(hold): Path<String>,
    auth: Authed,
) -> ApiResult<Json<crate::model::LegalHold>> {
    Ok(Json(s.hub.release_hold(&auth.actor, &hold).await?))
}

// ----------------------------------------------------------------- staff

async fn list_trainer_cohorts(
    State(s): State<HubState>,
    auth: Authed,
) -> ApiResult<Json<Vec<TrainerCohort>>> {
    Ok(Json(s.hub.list_trainer_cohorts(&auth.actor).await?))
}

async fn cohort_insights(
    State(s): State<HubState>,
    Path(cohort): Path<String>,
    auth: Authed,
) -> ApiResult<Json<CohortInsights>> {
    Ok(Json(s.hub.get_cohort_insights(&auth.actor, &cohort).await?))
}

async fn cohort_statistics(
    State(s): State<HubState>,
    Path(cohort): Path<String>,
    auth: Authed,
) -> ApiResult<Json<crate::stats::CohortStatistics>> {
    Ok(Json(
        s.hub.get_cohort_statistics(&auth.actor, &cohort).await?,
    ))
}

async fn learner_progress(
    State(s): State<HubState>,
    Path((cohort, member)): Path<(String, String)>,
    auth: Authed,
) -> ApiResult<Json<LearnerProgress>> {
    Ok(Json(
        s.hub
            .get_learner_progress(&auth.actor, &cohort, &member)
            .await?,
    ))
}

// --------------------------------------------------------------- learner

async fn enroll(State(s): State<HubState>, auth: Authed) -> ApiResult<Json<EnrollResult>> {
    let input: Enroll = auth.json()?;
    Ok(Json(s.hub.enroll(&auth.actor, input).await?))
}

async fn leave_cohort(
    State(s): State<HubState>,
    Path(cohort): Path<String>,
    auth: Authed,
) -> ApiResult<Json<crate::model::SeatStatus>> {
    Ok(Json(s.hub.leave_cohort(&auth.actor, &cohort).await?))
}

#[derive(Deserialize)]
struct ConsentBody {
    share: bool,
}

async fn set_consent(
    State(s): State<HubState>,
    Path(cohort): Path<String>,
    auth: Authed,
) -> ApiResult<StatusCode> {
    let b: ConsentBody = auth.json()?;
    s.hub.set_consent(&auth.actor, &cohort, b.share).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize, Default)]
struct AdmissionRequestBody {
    #[serde(default)]
    note: Option<String>,
}

async fn request_admission(
    State(s): State<HubState>,
    Path(cohort): Path<String>,
    auth: Authed,
) -> ApiResult<(StatusCode, Json<InboxItem>)> {
    let b: AdmissionRequestBody = if auth.body.is_empty() {
        AdmissionRequestBody::default()
    } else {
        auth.json()?
    };
    Ok((
        StatusCode::CREATED,
        Json(
            s.hub
                .request_admission(&auth.actor, &cohort, b.note)
                .await?,
        ),
    ))
}

async fn get_admission(
    State(s): State<HubState>,
    Path(cohort): Path<String>,
    auth: Authed,
) -> ApiResult<Json<SignedDocument<crate::model::Admission>>> {
    Ok(Json(s.hub.get_admission(&auth.actor, &cohort).await?))
}

async fn leave_institution(State(s): State<HubState>, auth: Authed) -> ApiResult<StatusCode> {
    s.hub.leave_institution(&auth.actor).await?;
    Ok(StatusCode::NO_CONTENT)
}
