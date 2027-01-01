// SPDX-License-Identifier: MIT

use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use super::{
    EvidenceQuality, EvidenceQualityAssessment, MasteryConfidenceLabel, MasteryEvidenceProfile,
    MasteryUncertainty, TransferProfile, TransferReadinessLabel, build_evidence_profile,
    build_trusted_transfer_profile, compute_mastery_uncertainty, mastery_evidence_quality,
};
use crate::algorithms::{RETENTION_RECALL_ROUTING_THRESHOLD, current_retrievability, mastery_bkt};
use crate::assessment::parse_rubric;
use crate::go::{self, string_enum};
use crate::models::{
    ActivityType, AssessmentAttempt, AssessmentAttemptStatus, ConceptState, EvaluationMethod,
    Interaction, LEARNING_EVENT_PROTOCOL, TransferRecord,
};

/// Minimum gap before a retrieval counts as delayed (24 hours).
pub const MINIMUM_DELAYED_RECALL_GAP_NANOS: i64 = 24 * go::HOUR_NANOS;

string_enum! {
    /// Learner-facing mastery stage.
    MasteryStage {
        /// Not started.
        NotStarted => "not_started",
        /// Developing.
        Developing => "developing",
        /// Estimated above threshold.
        Estimated => "estimated",
        /// Retained after a delay.
        Retained => "retained",
        /// Demonstrated by a trusted assessment.
        Demonstrated => "demonstrated",
        /// Demonstrated and transferred.
        Transferred => "transferred",
    }
}

string_enum! {
    /// Trust of retention evidence.
    RetentionEvidenceTrust {
        /// None.
        None => "none",
        /// Only unverified observations.
        UnverifiedOnly => "unverified_observations_only",
        /// Assessment-linked delayed recall.
        AssessmentLinked => "assessment_linked",
    }
}

/// Learner-facing mastery status of a concept.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct MasteryStatus {
    /// Stage.
    pub stage: MasteryStage,
    /// Estimate above threshold.
    pub estimated: bool,
    /// Retained.
    pub retained: bool,
    /// Demonstrated.
    pub demonstrated: bool,
    /// Transferred.
    pub transferred: bool,
    /// P(L).
    #[serde(with = "go::f64_nonfinite")]
    pub mastery_estimate: f64,
    /// Current retrievability.
    #[serde(with = "go::f64_nonfinite")]
    pub retention_estimate: f64,
    /// Retention evidence trust.
    pub retention_evidence: RetentionEvidenceTrust,
    /// Evidence quality.
    pub evidence_quality: EvidenceQuality,
    /// Confidence.
    pub confidence: MasteryConfidenceLabel,
    /// Transfer readiness.
    pub transfer_readiness: TransferReadinessLabel,
}

/// Assesses the learner-facing mastery status of one concept.
pub fn assess_mastery_status(
    learner_id: &str,
    concept: &str,
    cs: Option<&ConceptState>,
    interactions: &[Interaction],
    transfers: &[TransferRecord],
    assessments: &[AssessmentAttempt],
    now: DateTime<Utc>,
) -> MasteryStatus {
    let mut status = MasteryStatus {
        stage: MasteryStage::NotStarted,
        evidence_quality: EvidenceQuality::Weak,
        confidence: MasteryConfidenceLabel::Low,
        transfer_readiness: TransferReadinessLabel::Unobserved,
        retention_evidence: RetentionEvidenceTrust::None,
        ..Default::default()
    };
    if let Some(cs) = cs {
        status.mastery_estimate = cs.p_mastery;
        status.estimated = cs.p_mastery >= mastery_bkt();
        if cs.card_state.as_str() != "new" {
            status.stage = MasteryStage::Developing;
            status.retention_estimate =
                current_retrievability(now, cs.last_review.as_ref(), cs.stability);
        }
        let profile = MasteryEvidenceProfile {
            now,
            ..Default::default()
        };
        status.confidence =
            compute_mastery_uncertainty(Some(cs), interactions, &[profile]).confidence_label;
    }
    let assessments = assessment_evidence_at(learner_id, concept, assessments, now);
    let evidence = mastery_evidence_quality(&build_evidence_profile(
        learner_id,
        concept,
        interactions,
        now,
    ));
    let verified = trusted_transfer_records(concept, transfers, &assessments);
    let transfer = build_trusted_transfer_profile(concept, &verified, now);
    status.evidence_quality = evidence.quality;
    status.transfer_readiness = transfer.readiness_label.clone();
    let timeline =
        assessment_response_timeline(learner_id, concept, interactions, &assessments, now);
    let linked = has_assessment_linked_delayed_successful_recall(
        learner_id,
        concept,
        &timeline,
        &assessments,
        MINIMUM_DELAYED_RECALL_GAP_NANOS,
        now,
    );
    if linked {
        status.retention_evidence = RetentionEvidenceTrust::AssessmentLinked;
    } else if !delayed_retrieval_candidates(
        learner_id,
        concept,
        &timeline,
        MINIMUM_DELAYED_RECALL_GAP_NANOS,
        now,
    )
    .is_empty()
    {
        status.retention_evidence = RetentionEvidenceTrust::UnverifiedOnly;
    }
    status.retained = cs.is_some_and(|cs| cs.card_state.as_str() != "new")
        && status.retention_estimate >= RETENTION_RECALL_ROUTING_THRESHOLD
        && linked;
    status.demonstrated =
        status.estimated && has_trusted_passed_demonstration(concept, &assessments);
    status.transferred = status.demonstrated
        && matches!(
            transfer.readiness_label,
            TransferReadinessLabel::Ready | TransferReadinessLabel::Robust
        );
    if status.transferred {
        status.stage = MasteryStage::Transferred;
    } else if status.demonstrated {
        status.stage = MasteryStage::Demonstrated;
    } else if status.retained {
        status.stage = MasteryStage::Retained;
    } else if status.estimated {
        status.stage = MasteryStage::Estimated;
    }
    status
}

fn assessment_evidence_at(
    learner_id: &str,
    concept: &str,
    assessments: &[AssessmentAttempt],
    now: DateTime<Utc>,
) -> Vec<AssessmentAttempt> {
    assessments
        .iter()
        .filter(|a| {
            let (Some(submitted), Some(evaluated)) = (a.submitted_at, a.evaluated_at) else {
                return false;
            };
            a.learner_id == learner_id
                && a.concept_id == concept
                && a.status == AssessmentAttemptStatus::Evaluated
                && a.curriculum_invalidated_version == 0
                && !go::is_zero(&submitted)
                && !go::is_zero(&evaluated)
                && submitted <= evaluated
                && (go::is_zero(&now) || evaluated <= now)
        })
        .cloned()
        .collect()
}

fn assessment_response_timeline(
    learner_id: &str,
    concept: &str,
    interactions: &[Interaction],
    assessments: &[AssessmentAttempt],
    now: DateTime<Utc>,
) -> Vec<Interaction> {
    let mut attempts: BTreeMap<&str, &AssessmentAttempt> = BTreeMap::new();
    for a in assessments {
        attempts.insert(&a.id, a);
    }
    let mut timeline = Vec::with_capacity(interactions.len());
    for i in interactions {
        if !go::is_zero(&now) && i.created_at > now {
            continue;
        }
        let attempt = attempts.get(i.assessment_attempt_id.as_str()).copied();
        if let Some(attempt) = attempt
            .filter(|a| assessment_matches_evaluated_interaction(Some(a), i, learner_id, concept))
        {
            let submitted = attempt
                .submitted_at
                .expect("matched attempt has submitted_at");
            let mut observation = i.clone();
            observation.created_at = submitted;
            observation.success = attempt.passed;
            if attempt.event_protocol == LEARNING_EVENT_PROTOCOL
                && attempt.prior_exposure_at.is_some_and(|p| p >= submitted)
            {
                observation.success = false;
            }
            let add_feedback =
                attempt.event_protocol.is_empty() && i.created_at > observation.created_at;
            timeline.push(observation);
            if add_feedback {
                let mut feedback = i.clone();
                feedback.success = false;
                feedback.assessment_attempt_id = String::new();
                timeline.push(feedback);
            }
        } else {
            timeline.push(i.clone());
        }
    }
    let mut seen: BTreeSet<DateTime<Utc>> = timeline.iter().map(|i| i.created_at).collect();
    for a in assessments {
        let Some(prior) = a.prior_exposure_at else {
            continue;
        };
        if a.event_protocol != LEARNING_EVENT_PROTOCOL
            || seen.contains(&prior)
            || (!go::is_zero(&now) && prior > now)
        {
            continue;
        }
        seen.insert(prior);
        timeline.push(Interaction {
            learner_id: learner_id.into(),
            concept: concept.into(),
            activity_type: ActivityType::NewConcept,
            created_at: prior,
            ..Default::default()
        });
    }
    timeline
}

fn delayed_retrieval_candidates<'a>(
    learner_id: &str,
    concept: &str,
    interactions: &'a [Interaction],
    minimum_gap: i64,
    now: DateTime<Utc>,
) -> Vec<&'a Interaction> {
    let minimum_gap = if minimum_gap <= 0 {
        MINIMUM_DELAYED_RECALL_GAP_NANOS
    } else {
        minimum_gap
    };
    let mut relevant: Vec<&Interaction> = interactions
        .iter()
        .filter(|i| {
            i.learner_id == learner_id
                && i.concept == concept
                && !go::is_zero(&i.created_at)
                && (go::is_zero(&now) || i.created_at <= now)
                && is_cognitive_exposure_activity(&i.activity_type)
        })
        .collect();
    if relevant.len() < 2 {
        return Vec::new();
    }
    relevant.sort_by_key(|i| i.created_at);
    let mut previous = go::zero_time();
    let mut candidates = Vec::new();
    let mut i = 0;
    while i < relevant.len() {
        let current = relevant[i];
        let mut j = i + 1;
        while j < relevant.len() && relevant[j].created_at == current.created_at {
            j += 1;
        }
        if j == i + 1
            && !go::is_zero(&previous)
            && go::sub_nanos(&current.created_at, &previous) >= minimum_gap
            && current.success
            && current.hints_requested == 0
            && is_retrieval_activity(&current.activity_type)
        {
            candidates.push(current);
        }
        previous = current.created_at;
        i = j;
    }
    candidates
}

fn has_assessment_linked_delayed_successful_recall(
    learner_id: &str,
    concept: &str,
    interactions: &[Interaction],
    assessments: &[AssessmentAttempt],
    minimum_gap: i64,
    now: DateTime<Utc>,
) -> bool {
    let mut attempts: BTreeMap<&str, &AssessmentAttempt> = BTreeMap::new();
    for a in assessments {
        if !a.id.is_empty() {
            attempts.insert(&a.id, a);
        }
    }
    delayed_retrieval_candidates(learner_id, concept, interactions, minimum_gap, now)
        .into_iter()
        .any(|i| {
            let attempt = attempts.get(i.assessment_attempt_id.as_str()).copied();
            assessment_matches_evaluated_interaction(attempt, i, learner_id, concept)
                && attempt.is_some_and(|a| a.passed)
        })
}

pub(crate) fn is_cognitive_exposure_activity(t: &ActivityType) -> bool {
    is_retrieval_activity(t)
        || matches!(
            t,
            ActivityType::NewConcept | ActivityType::Practice | ActivityType::DebugMisconception
        )
}

pub(crate) fn is_retrieval_activity(t: &ActivityType) -> bool {
    matches!(
        t,
        ActivityType::Recall
            | ActivityType::DiagnosticAssessment
            | ActivityType::MasteryChallenge
            | ActivityType::DebuggingCase
            | ActivityType::FeynmanPrompt
            | ActivityType::TransferProbe
    )
}

fn is_demonstration(a: &AssessmentAttempt) -> bool {
    matches!(
        a.activity_type,
        ActivityType::MasteryChallenge | ActivityType::TransferProbe
    )
}

fn has_trusted_passed_demonstration(concept: &str, assessments: &[AssessmentAttempt]) -> bool {
    let mut latest: Option<&AssessmentAttempt> = None;
    for a in assessments {
        if !is_trusted_evaluated_assessment(Some(a), concept) || !is_demonstration(a) {
            continue;
        }
        let replace = match latest {
            None => true,
            Some(l) => {
                a.submitted_at > l.submitted_at || (a.submitted_at == l.submitted_at && a.id > l.id)
            }
        };
        if replace {
            latest = Some(a);
        }
    }
    latest.is_some_and(|l| l.passed)
}

/// Submission time of the latest trusted passed demonstration.
pub fn latest_trusted_demonstration_at(
    concept: &str,
    assessments: &[AssessmentAttempt],
) -> Option<DateTime<Utc>> {
    let mut latest: Option<DateTime<Utc>> = None;
    for a in assessments {
        if !is_trusted_evaluated_assessment(Some(a), concept) || !a.passed || !is_demonstration(a) {
            continue;
        }
        let submitted = a.submitted_at.expect("trusted attempt has submitted_at");
        if latest.is_none_or(|l| submitted > l) {
            latest = Some(submitted);
        }
    }
    latest
}

fn trusted_transfer_records(
    concept: &str,
    transfers: &[TransferRecord],
    assessments: &[AssessmentAttempt],
) -> Vec<TransferRecord> {
    let mut trusted: BTreeMap<&str, &AssessmentAttempt> = BTreeMap::new();
    for a in assessments {
        if is_trusted_evaluated_assessment(Some(a), concept)
            && a.activity_type == ActivityType::TransferProbe
        {
            trusted.insert(&a.id, a);
        }
    }
    let mut verified = Vec::with_capacity(transfers.len());
    for record in transfers {
        if record.concept_id != concept || record.assessment_attempt_id.is_empty() {
            continue;
        }
        let Some(attempt) = trusted.get(record.assessment_attempt_id.as_str()) else {
            continue;
        };
        let mut r = record.clone();
        let maximum = attempt_rubric_maximum(&attempt.rubric_json);
        if maximum > 0.0 {
            let v = attempt.score / maximum;
            r.score = if v.is_nan() { v } else { v.clamp(0.0, 1.0) };
        }
        if !attempt.passed {
            r.score = 0.0;
        }
        if go::is_zero(&r.created_at) {
            if let Some(evaluated) = attempt.evaluated_at {
                r.created_at = evaluated;
            }
        }
        verified.push(r);
    }
    verified
}

/// Criteria maximum of a rubric; legacy documents fall back to a lenient
/// decode summing positive `max_score` values (0 when undecodable).
pub(crate) fn attempt_rubric_maximum(rubric_json: &str) -> f64 {
    if let Ok(rubric) = parse_rubric(rubric_json) {
        return rubric.criteria.iter().map(|c| c.max_score).sum();
    }
    legacy_rubric_maximum(rubric_json).unwrap_or(0.0)
}

fn get_fold<'a>(
    m: &'a serde_json::Map<String, serde_json::Value>,
    key: &str,
) -> Option<&'a serde_json::Value> {
    m.get(key).or_else(|| {
        m.iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(key))
            .map(|(_, v)| v)
    })
}

fn legacy_rubric_maximum(raw: &str) -> Option<f64> {
    use serde_json::Value;
    let value: Value = serde_json::from_str(raw).ok()?;
    let object = match value {
        Value::Null => return Some(0.0),
        Value::Object(o) => o,
        _ => return None,
    };
    let criteria = match get_fold(&object, "criteria") {
        None | Some(Value::Null) => return Some(0.0),
        Some(Value::Array(a)) => a,
        Some(_) => return None,
    };
    let mut maximum = 0.0;
    for item in criteria {
        let score = match item {
            Value::Null => 0.0,
            Value::Object(o) => match get_fold(o, "max_score") {
                None | Some(Value::Null) => 0.0,
                Some(Value::Number(n)) => n.as_f64()?,
                Some(_) => return None,
            },
            _ => return None,
        };
        if score > 0.0 {
            maximum += score;
        }
    }
    Some(maximum)
}

pub(crate) fn is_trusted_evaluated_assessment(
    a: Option<&AssessmentAttempt>,
    concept: &str,
) -> bool {
    let Some(a) = a else { return false };
    if a.concept_id != concept
        || a.id.is_empty()
        || a.status != AssessmentAttemptStatus::Evaluated
        || a.curriculum_invalidated_version != 0
        || !a.trusted_evaluation
        || a.submitted_at.is_none()
        || a.evaluated_at.is_none()
    {
        return false;
    }
    matches!(
        a.evaluation_method,
        EvaluationMethod::External
            | EvaluationMethod::HumanReview
            | EvaluationMethod::Deterministic
            | EvaluationMethod::HostLlm
    )
}

pub(crate) fn assessment_matches_evaluated_interaction(
    a: Option<&AssessmentAttempt>,
    i: &Interaction,
    learner_id: &str,
    concept: &str,
) -> bool {
    a.is_some_and(|a| {
        !i.assessment_attempt_id.is_empty()
            && a.id == i.assessment_attempt_id
            && a.learner_id == learner_id
            && a.concept_id == concept
            && a.activity_type == i.activity_type
            && a.status == AssessmentAttemptStatus::Evaluated
            && a.curriculum_invalidated_version == 0
            && a.submitted_at.is_some()
            && a.evaluated_at.is_some()
    })
}

/// Trusted transfer profile from attempt-linked evidence.
pub fn build_trusted_transfer_profile_from_evidence(
    concept: &str,
    transfers: &[TransferRecord],
    assessments: &[AssessmentAttempt],
    now: DateTime<Utc>,
) -> TransferProfile {
    build_trusted_transfer_profile(
        concept,
        &trusted_transfer_records(concept, transfers, assessments),
        now,
    )
}

/// Whether a mastery challenge is warranted.
pub fn ready_for_mastery_challenge(
    status: &MasteryStatus,
    evidence: &EvidenceQualityAssessment,
    uncertainty: &MasteryUncertainty,
    transfer: &TransferProfile,
) -> bool {
    status.estimated
        && status.retained
        && evidence.quality != EvidenceQuality::Weak
        && uncertainty.confidence_label != MasteryConfidenceLabel::Low
        && transfer.readiness_label != TransferReadinessLabel::Blocked
}
