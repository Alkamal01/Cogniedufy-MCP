// SPDX-License-Identifier: MIT

//! Autonomy metrics, session grouping, autonomy trend, mirror patterns and
//! tutor mode.

use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::algorithms::mastery_mid;
use crate::go;
use crate::models::{
    ActivityType, AffectState, Alert, AlertType, AutonomyMetrics, ConceptState, Interaction,
    MirrorMessage, MirrorWindow,
};
use crate::policy::calibration_bias_is_actionable;

/// Default session gap (2 hours).
pub const DEFAULT_SESSION_GAP_NANOS: i64 = 2 * go::HOUR_NANOS;
/// Webhook alert kind of mirror messages.
pub const MIRROR_ALERT_KIND: &str = "MIRROR_MESSAGE";

/// Inputs of [`compute_autonomy_metrics`].
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct AutonomyInput {
    /// Interactions.
    #[serde(deserialize_with = "go::null_default")]
    pub interactions: Vec<Interaction>,
    /// Concept states.
    #[serde(deserialize_with = "go::null_default")]
    pub concept_states: Vec<ConceptState>,
    /// Completed prediction minus outcome, each in [-1, 1].
    #[serde(deserialize_with = "go::null_default")]
    pub calibration_deltas: Vec<f64>,
    /// Legacy mean bias (unused by the score).
    pub calibration_bias: f64,
    /// Session gap in nanoseconds (<= 0: 2 h).
    pub session_gap: i64,
}

/// Descriptive autonomy metrics; `now` stamps `computed_at` (Go reads the
/// wall clock here).
pub fn compute_autonomy_metrics(input: &AutonomyInput, now: DateTime<Utc>) -> AutonomyMetrics {
    let interactions = &input.interactions;
    let gap = if input.session_gap <= 0 {
        DEFAULT_SESSION_GAP_NANOS
    } else {
        input.session_gap
    };
    let sessions = group_into_sessions(interactions, gap);
    let mut initiative_rate = 0.0;
    if !sessions.is_empty() {
        let self_init = sessions
            .iter()
            .filter(|s| s.first().is_some_and(|i| i.self_initiated))
            .count();
        initiative_rate = self_init as f64 / sessions.len() as f64;
    }
    let (mut calibration_accuracy, mut calibration_samples, mut abs_sum) = (0.0, 0i64, 0.0);
    for d in &input.calibration_deltas {
        if !d.is_finite() {
            continue;
        }
        abs_sum += d.abs().min(1.0);
        calibration_samples += 1;
    }
    if calibration_samples > 0 {
        calibration_accuracy = 1.0 - abs_sum / calibration_samples as f64;
    }
    let (mut hint_independence, mut hint_observations) = (0.0, 0i64);
    let mastered: BTreeSet<(&str, &str)> = input
        .concept_states
        .iter()
        .filter(|cs| cs.p_mastery >= mastery_mid())
        .map(|cs| (cs.domain_id.as_str(), cs.concept.as_str()))
        .collect();
    if !mastered.is_empty() {
        let on: Vec<&Interaction> = interactions
            .iter()
            .filter(|i| mastered.contains(&(i.domain_id.as_str(), i.concept.as_str())))
            .collect();
        if !on.is_empty() {
            let hints = on.iter().filter(|i| i.hints_requested > 0).count();
            hint_observations = on.len() as i64;
            hint_independence = 1.0 - (hints as f64 / on.len() as f64).min(1.0);
        }
    }
    let reviews: Vec<&Interaction> = interactions
        .iter()
        .filter(|i| i.activity_type == ActivityType::Recall)
        .collect();
    let review_count = reviews.len() as i64;
    let mut proactive_rate = 0.0;
    if review_count > 0 {
        proactive_rate =
            reviews.iter().filter(|i| i.is_proactive_review).count() as f64 / review_count as f64;
    }
    let mut score = 0.0;
    let mut observed = 0;
    for (value, count) in [
        (initiative_rate, sessions.len() as i64),
        (calibration_accuracy, calibration_samples),
        (hint_independence, hint_observations),
        (proactive_rate, review_count),
    ] {
        if count > 0 {
            score += value;
            observed += 1;
        }
    }
    let mut status = "unavailable";
    if observed > 0 {
        score /= observed as f64;
        status = if observed == 4 {
            "descriptive"
        } else {
            "partial"
        };
    }
    AutonomyMetrics {
        score,
        score_status: status.into(),
        observed_components: observed,
        session_count: sessions.len() as i64,
        initiative_rate,
        calibration_accuracy,
        calibration_samples,
        hint_independence,
        hint_observations,
        proactive_review_rate: proactive_rate,
        review_observations: review_count,
        computed_at: now,
        trend: String::new(),
    }
}

/// Groups interactions into sessions (session IDs when present, otherwise
/// a time gap in nanoseconds), oldest first.
pub fn group_into_sessions(interactions: &[Interaction], gap: i64) -> Vec<Vec<&Interaction>> {
    let mut sorted: Vec<&Interaction> = interactions.iter().collect();
    sorted.sort_by_key(|i| i.created_at);
    let mut sessions: Vec<Vec<&Interaction>> = Vec::new();
    let mut current: Vec<&Interaction> = Vec::new();
    for i in sorted {
        if let Some(previous) = current.last() {
            let boundary = if !previous.session_id.is_empty() || !i.session_id.is_empty() {
                previous.session_id.is_empty()
                    || i.session_id.is_empty()
                    || previous.session_id != i.session_id
            } else {
                go::sub_nanos(&i.created_at, &previous.created_at) > gap
            };
            if boundary {
                sessions.push(std::mem::take(&mut current));
            }
        }
        current.push(i);
    }
    if !current.is_empty() {
        sessions.push(current);
    }
    sessions
}

/// Trend of autonomy scores, most recent first.
pub fn compute_autonomy_trend(scores: &[f64]) -> &'static str {
    if scores.len() < 6 {
        return "stable";
    }
    let recent_n = if scores.len() < 10 {
        scores.len() / 2
    } else {
        5
    };
    let recent_avg = scores[..recent_n].iter().sum::<f64>() / recent_n as f64;
    let previous_n = if scores.len() < 2 * recent_n {
        scores.len() - recent_n
    } else {
        recent_n
    };
    let previous_avg =
        scores[recent_n..recent_n + previous_n].iter().sum::<f64>() / previous_n as f64;
    let diff = recent_avg - previous_avg;
    if diff > 0.05 {
        "improving"
    } else if diff < -0.05 {
        "declining"
    } else {
        "stable"
    }
}

/// Inputs of [`detect_mirror_pattern`].
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct MirrorInput {
    /// Interactions.
    #[serde(deserialize_with = "go::null_default")]
    pub interactions: Vec<Interaction>,
    /// Concept states.
    #[serde(deserialize_with = "go::null_default")]
    pub concept_states: Vec<ConceptState>,
    /// Legacy input.
    #[serde(deserialize_with = "go::null_default")]
    pub autonomy_scores: Vec<f64>,
    /// Mean signed calibration error.
    pub calibration_bias: f64,
    /// Completed predictions.
    pub calibration_samples: i64,
    /// Sessions observed.
    pub session_count: i64,
}

/// Detects a descriptive mirror pattern (hint use, no initiative,
/// calibration drift).
pub fn detect_mirror_pattern(input: &MirrorInput) -> Option<MirrorMessage> {
    if input.session_count < 3 {
        return None;
    }
    let interaction_count = input.interactions.len() as i64;
    let observation =
        |pattern: &str, intent: &str, facts: BTreeMap<String, serde_json::Value>| MirrorMessage {
            pattern: pattern.into(),
            facts,
            window: Some(MirrorWindow {
                session_count: input.session_count,
                interaction_count,
            }),
            confidence: "descriptive_only".into(),
            dialogue_intent: intent.into(),
            ..Default::default()
        };
    let mid = mastery_mid();
    let mastered: BTreeSet<&str> = input
        .concept_states
        .iter()
        .filter(|cs| cs.p_mastery >= mid)
        .map(|cs| cs.concept.as_str())
        .collect();
    if !mastered.is_empty() {
        let on: Vec<&Interaction> = input
            .interactions
            .iter()
            .filter(|i| mastered.contains(i.concept.as_str()))
            .collect();
        let hints: i64 = on.iter().map(|i| i.hints_requested).sum();
        let total = on.len() as i64;
        if total >= 5 && hints as f64 / total as f64 > 0.5 {
            return Some(observation(
                "hint_use_observed",
                "explore_help_use_and_remaining_questions",
                BTreeMap::from([
                    ("hints_requested".to_string(), json!(hints)),
                    (
                        "interactions_on_currently_high_estimate_concepts".to_string(),
                        json!(total),
                    ),
                    ("estimate_threshold".to_string(), json!(mid)),
                    (
                        "estimate_scope".to_string(),
                        json!("current_state_not_state_when_hint_was_requested"),
                    ),
                ]),
            ));
        }
    }
    if interaction_count > 0 && !input.interactions.iter().any(|i| i.self_initiated) {
        return Some(observation(
            "no_recorded_initiative",
            "clarify_session_initiation_preference",
            BTreeMap::from([
                ("self_initiated_interactions".to_string(), json!(0)),
                ("notification_origin_verified".to_string(), json!(false)),
            ]),
        ));
    }
    if calibration_bias_is_actionable(input.calibration_bias, input.calibration_samples) {
        let direction = if input.calibration_bias < 0.0 {
            "predictions_below_outcomes"
        } else {
            "predictions_above_outcomes"
        };
        return Some(observation(
            "calibration_drift",
            "compare_predictions_with_observed_outcomes",
            BTreeMap::from([
                (
                    "mean_signed_error".to_string(),
                    json!(input.calibration_bias),
                ),
                (
                    "completed_predictions".to_string(),
                    json!(input.calibration_samples),
                ),
                ("direction".to_string(), json!(direction)),
            ]),
        ));
    }
    None
}

/// Webhook payload of a mirror message.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct MirrorWebhookContent {
    /// Pattern.
    pub pattern: String,
    /// Message.
    pub message: String,
    /// Open question.
    pub open_question: String,
}

/// Payload to enqueue for a mirror (`None` when there is nothing to send).
/// The host enqueues it once per day with a 24 h expiry.
pub fn mirror_webhook_content(
    learner_id: &str,
    mirror: Option<&MirrorMessage>,
) -> Option<MirrorWebhookContent> {
    let mirror = mirror?;
    if learner_id.is_empty() || go::trim_space(&mirror.message).is_empty() {
        return None;
    }
    Some(MirrorWebhookContent {
        pattern: mirror.pattern.clone(),
        message: mirror.message.clone(),
        open_question: mirror.open_question.clone(),
    })
}

/// "normal", "lighter" or "scaffolding".
pub fn compute_tutor_mode(affect: Option<&AffectState>, alerts: &[Alert]) -> &'static str {
    let Some(affect) = affect else {
        return "normal";
    };
    let negative = alerts
        .iter()
        .any(|a| a.alert_type == AlertType::AffectNegative);
    if negative && affect.satisfaction <= 2 {
        return "lighter";
    }
    if affect.subject_confidence == 1 {
        return "scaffolding";
    }
    if affect.energy == 1 {
        return "lighter";
    }
    "normal"
}
