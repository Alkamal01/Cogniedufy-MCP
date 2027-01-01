// SPDX-License-Identifier: MIT

//! Pedagogical alerts (FORGETTING, MASTERY_READY, ZPD_DRIFT, OVERLOAD) and
//! metacognitive alerts, plus the per-domain evidence snapshot they read.

use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::algorithms::{
    RETENTION_ALERT_CRITICAL_THRESHOLD, RETENTION_ALERT_WARNING_THRESHOLD, current_retrievability,
    days_until_retrievability, mastery_bkt,
};
use crate::evidence::{
    MasteryEvidenceProfile, assess_mastery_status, build_evidence_profile,
    build_trusted_transfer_profile_from_evidence, compute_mastery_uncertainty,
    mastery_evidence_quality, ready_for_mastery_challenge,
};
use crate::go;
use crate::models::{
    AffectState, Alert, AlertType, AlertUrgency, AssessmentAttempt, ConceptState, Interaction,
    TransferRecord,
};
use crate::policy::{calibration_bias_is_actionable, recall_eligible};

/// Maximum evaluated attempts loaded per concept.
pub const EVIDENCE_ASSESSMENT_LIMIT_PER_CONCEPT: usize = 100;

/// Session length above which OVERLOAD fires (45 minutes).
pub const OVERLOAD_SESSION_NANOS: i64 = 45 * go::MINUTE_NANOS;

/// Trusted evidence of one concept used by MASTERY_READY.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct MasteryAlertEvidence {
    /// Transfer records.
    #[serde(deserialize_with = "go::null_default")]
    pub transfers: Vec<TransferRecord>,
    /// Evaluated assessment attempts.
    #[serde(deserialize_with = "go::null_default")]
    pub assessments: Vec<AssessmentAttempt>,
}

/// Transfer records and evaluated attempts of one learner/domain, keyed by
/// concept (the host loads them; see [`EVIDENCE_ASSESSMENT_LIMIT_PER_CONCEPT`]).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct EvidenceSnapshot {
    /// Learner.
    pub learner_id: String,
    /// Domain.
    pub domain_id: String,
    /// Transfers by concept.
    #[serde(deserialize_with = "go::null_default")]
    pub transfers_by_concept: BTreeMap<String, Vec<TransferRecord>>,
    /// Attempts by concept.
    #[serde(deserialize_with = "go::null_default")]
    pub assessments_by_concept: BTreeMap<String, Vec<AssessmentAttempt>>,
}

impl EvidenceSnapshot {
    /// Evidence of one concept.
    pub fn for_concept(&self, concept: &str) -> MasteryAlertEvidence {
        MasteryAlertEvidence {
            transfers: self
                .transfers_by_concept
                .get(concept)
                .cloned()
                .unwrap_or_default(),
            assessments: self
                .assessments_by_concept
                .get(concept)
                .cloned()
                .unwrap_or_default(),
        }
    }

    /// Evidence of every named state.
    pub fn for_mastery_alerts(
        &self,
        states: &[ConceptState],
    ) -> BTreeMap<String, MasteryAlertEvidence> {
        states
            .iter()
            .filter(|s| !s.concept.is_empty())
            .map(|s| (s.concept.clone(), self.for_concept(&s.concept)))
            .collect()
    }
}

/// Deduplicated non-empty concepts in first-seen order.
pub fn unique_evidence_concepts(concepts: &[String]) -> Vec<String> {
    let mut seen = BTreeSet::new();
    concepts
        .iter()
        .filter(|c| !c.is_empty() && seen.insert(c.as_str()))
        .cloned()
        .collect()
}

/// Computes FORGETTING, MASTERY_READY, ZPD_DRIFT and OVERLOAD alerts.
/// `recent_interactions` are most recent first; a zero `session_start`
/// disables OVERLOAD.
pub fn compute_alerts_with_evidence(
    states: &[ConceptState],
    recent_interactions: &[Interaction],
    evidence_by_concept: &BTreeMap<String, MasteryAlertEvidence>,
    session_start: DateTime<Utc>,
    now: DateTime<Utc>,
) -> Vec<Alert> {
    let mut alerts = Vec::new();
    let mut critical: BTreeSet<String> = BTreeSet::new();
    let empty = MasteryAlertEvidence::default();
    for cs in states {
        if cs.card_state.as_str() == "new" {
            continue;
        }
        let retention = current_retrievability(now, cs.last_review.as_ref(), cs.stability);
        if recall_eligible(Some(cs)) && retention < RETENTION_ALERT_WARNING_THRESHOLD {
            let mut urgency = AlertUrgency::Warning;
            if retention < RETENTION_ALERT_CRITICAL_THRESHOLD {
                urgency = AlertUrgency::Critical;
                critical.insert(cs.concept.clone());
            }
            let hours_left = 24.0
                * days_until_retrievability(
                    cs.stability,
                    retention,
                    RETENTION_ALERT_CRITICAL_THRESHOLD,
                );
            alerts.push(Alert {
                alert_type: AlertType::Forgetting,
                concept: cs.concept.clone(),
                urgency,
                retention,
                hours_until_critical: hours_left,
                recommended_action: format!(
                    "immediate review - {} minutes",
                    estimate_review_minutes(cs)
                ),
                ..Default::default()
            });
        }
        let evidence = evidence_by_concept.get(&cs.concept).unwrap_or(&empty);
        if mastery_challenge_ready_for_alert(
            cs,
            recent_interactions,
            &evidence.transfers,
            &evidence.assessments,
            now,
        ) && !critical.contains(&cs.concept)
        {
            alerts.push(Alert {
                alert_type: AlertType::MasteryReady,
                concept: cs.concept.clone(),
                urgency: AlertUrgency::Info,
                recommended_action: "mastery challenge disponible".into(),
                ..Default::default()
            });
        }
    }

    let mut streaks: BTreeMap<&str, i64> = BTreeMap::new();
    let mut processed: BTreeSet<&str> = BTreeSet::new();
    let mut observed: BTreeMap<&str, i64> = BTreeMap::new();
    let mut failed: BTreeMap<&str, i64> = BTreeMap::new();
    for i in recent_interactions {
        let c = i.concept.as_str();
        *observed.entry(c).or_default() += 1;
        if !i.success {
            *failed.entry(c).or_default() += 1;
        }
        if processed.contains(c) {
            continue;
        }
        if !i.success {
            *streaks.entry(c).or_default() += 1;
        } else {
            processed.insert(c);
        }
    }
    for (concept, streak) in &streaks {
        if critical.contains(*concept) || *streak < 3 {
            continue;
        }
        let error_rate =
            failed.get(concept).copied().unwrap_or(0) as f64 / observed[concept] as f64;
        let mut counts: BTreeMap<&str, i64> = BTreeMap::new();
        for i in recent_interactions {
            if i.concept == *concept && !i.success && !i.error_type.is_empty() {
                *counts.entry(i.error_type.as_str()).or_default() += 1;
            }
        }
        let count = |k: &str| counts.get(k).copied().unwrap_or(0);
        let recommended = if count("KNOWLEDGE_GAP") >= 3 {
            "reduce difficulty - conceptual gap - revisit the fundamentals"
        } else if count("LOGIC_ERROR") >= 3 {
            "reduce difficulty - recurring logic errors - reasoning exercises"
        } else if count("SYNTAX_ERROR") >= 3 {
            "reduce difficulty - recurring syntax errors - practice exercises"
        } else {
            "reduce difficulty"
        };
        alerts.push(Alert {
            alert_type: AlertType::ZpdDrift,
            concept: (*concept).to_string(),
            urgency: AlertUrgency::Warning,
            error_rate,
            recommended_action: recommended.into(),
            ..Default::default()
        });
    }
    if !go::is_zero(&session_start) && go::sub_nanos(&now, &session_start) > OVERLOAD_SESSION_NANOS
    {
        alerts.push(Alert {
            alert_type: AlertType::Overload,
            urgency: AlertUrgency::Info,
            recommended_action: "pause recommandee".into(),
            ..Default::default()
        });
    }
    alerts
}

fn mastery_challenge_ready_for_alert(
    cs: &ConceptState,
    interactions: &[Interaction],
    transfers: &[TransferRecord],
    assessments: &[AssessmentAttempt],
    now: DateTime<Utc>,
) -> bool {
    let relevant: Vec<Interaction> = interactions
        .iter()
        .filter(|i| i.concept == cs.concept)
        .filter(|i| {
            cs.learner_id.is_empty() || i.learner_id.is_empty() || i.learner_id == cs.learner_id
        })
        .cloned()
        .collect();
    let status = assess_mastery_status(
        &cs.learner_id,
        &cs.concept,
        Some(cs),
        &relevant,
        transfers,
        assessments,
        now,
    );
    let evidence = mastery_evidence_quality(&build_evidence_profile(
        &cs.learner_id,
        &cs.concept,
        &relevant,
        now,
    ));
    let uncertainty = compute_mastery_uncertainty(
        Some(cs),
        &relevant,
        &[MasteryEvidenceProfile {
            now,
            ..Default::default()
        }],
    );
    let transfer =
        build_trusted_transfer_profile_from_evidence(&cs.concept, transfers, assessments, now);
    ready_for_mastery_challenge(&status, &evidence, &uncertainty, &transfer)
}

fn estimate_review_minutes(cs: &ConceptState) -> i64 {
    if cs.lapses > 2 { 12 } else { 8 }
}

/// Optional inputs of [`compute_metacognitive_alerts`].
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct MetacognitiveAlertOptions {
    /// Concept states (TRANSFER_BLOCKED needs both states and records).
    pub concept_states: Option<Vec<ConceptState>>,
    /// Transfer records.
    pub transfer_records: Option<Vec<TransferRecord>>,
    /// Completed calibration predictions backing the bias.
    pub calibration_samples: i64,
}

/// Computes CALIBRATION_DIVERGING, AFFECT_NEGATIVE and TRANSFER_BLOCKED
/// alerts. TRANSFER_BLOCKED alerts are emitted in concept order (Go emits
/// them in map order).
pub fn compute_metacognitive_alerts(
    _autonomy_scores: &[f64],
    calibration_bias: f64,
    recent_affects: &[AffectState],
    _interactions: &[Interaction],
    options: &MetacognitiveAlertOptions,
) -> Vec<Alert> {
    let mut alerts = Vec::new();
    if calibration_bias_is_actionable(calibration_bias, options.calibration_samples) {
        let direction = if calibration_bias < 0.0 {
            "sous-estimation"
        } else {
            "sur-estimation"
        };
        alerts.push(Alert {
            alert_type: AlertType::CalibrationDiverging,
            urgency: AlertUrgency::Warning,
            recommended_action: format!("calibration divergente: {direction} persistante"),
            ..Default::default()
        });
    }
    let affect_negative = || Alert {
        alert_type: AlertType::AffectNegative,
        urgency: AlertUrgency::Warning,
        recommended_action: "adapter le tutor_mode".into(),
        ..Default::default()
    };
    if recent_affects.len() >= 2 {
        let (a0, a1) = (&recent_affects[0], &recent_affects[1]);
        let low = |s: i64| s > 0 && s <= 2;
        if low(a0.satisfaction) && low(a1.satisfaction) {
            alerts.push(affect_negative());
        }
        if a0.perceived_difficulty == 1
            && a1.perceived_difficulty == 1
            && !alerts
                .iter()
                .any(|a| a.alert_type == AlertType::AffectNegative)
        {
            alerts.push(affect_negative());
        }
    }
    if let (Some(states), Some(records)) = (&options.concept_states, &options.transfer_records) {
        let mastered: BTreeSet<&str> = states
            .iter()
            .filter(|cs| cs.p_mastery >= mastery_bkt())
            .map(|cs| cs.concept.as_str())
            .collect();
        for concept in mastered {
            let low = records
                .iter()
                .filter(|tr| tr.concept_id == concept && tr.score < 0.50)
                .count();
            if low >= 2 {
                alerts.push(Alert {
                    alert_type: AlertType::TransferBlocked,
                    concept: concept.to_string(),
                    urgency: AlertUrgency::Warning,
                    recommended_action: "feynman challenge recommande".into(),
                    ..Default::default()
                });
            }
        }
    }
    alerts
}
