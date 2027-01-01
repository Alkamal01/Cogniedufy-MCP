// SPDX-License-Identifier: MIT

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::algorithms::{RETENTION_RECALL_ROUTING_THRESHOLD, current_retrievability, mastery_bkt};
use crate::go::{self, fmt_fixed};
use crate::models::{ActivityType, Alert, AlertType, ConceptState, MisconceptionGroup, Phase};
use crate::policy::recall_eligible;

/// Heuristic generation difficulty of practice.
pub const PRACTICE_DIFFICULTY_TARGET: f64 = 0.55;
/// Interactions above the routing threshold before high-mastery actions.
pub const HIGH_MASTERY_STABILITY_WINDOW: i64 = 3;
/// Difficulty reduction after a ZPD_DRIFT failure streak.
pub const FAILURE_STREAK_DIFFICULTY_STEP: f64 = 0.20;

/// A pedagogical action for a concept.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Action {
    /// Activity type.
    #[serde(rename = "type")]
    pub activity_type: ActivityType,
    /// Generation difficulty.
    #[serde(with = "go::f64_nonfinite")]
    pub difficulty_target: f64,
    /// Format.
    pub format: String,
    /// Estimated minutes.
    pub estimated_minutes: i64,
    /// Rationale.
    pub rationale: String,
}

/// Activity history of a concept used by high-mastery rotation.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ActionHistory {
    /// Consecutive recent interactions above the routing threshold.
    pub interactions_above_bkt: i64,
    /// MASTERY_CHALLENGE count.
    pub mastery_challenge_count: i64,
    /// FEYNMAN_PROMPT count.
    pub feynman_count: i64,
    /// TRANSFER_PROBE count.
    pub transfer_count: i64,
}

fn action(t: ActivityType, d: f64, format: &str, minutes: i64, rationale: String) -> Action {
    Action {
        activity_type: t,
        difficulty_target: d,
        format: format.into(),
        estimated_minutes: minutes,
        rationale,
    }
}

/// Selects the action for a concept, with the DIAGNOSTIC cold assessment.
pub fn select_action_for_phase(
    phase: &Phase,
    concept: &str,
    cs: Option<&ConceptState>,
    mc: Option<&MisconceptionGroup>,
    history: ActionHistory,
    now: DateTime<Utc>,
) -> Action {
    if *phase == Phase::Diagnostic {
        return action(
            ActivityType::DiagnosticAssessment,
            0.50,
            "cold_assessment",
            8,
            "diagnostic froid : mesurer avant toute explication ou aide".into(),
        );
    }
    select_action(concept, cs, mc, history, now)
}

/// Selects the action for a concept.
pub fn select_action(
    _concept: &str,
    cs: Option<&ConceptState>,
    mc: Option<&MisconceptionGroup>,
    history: ActionHistory,
    now: DateTime<Utc>,
) -> Action {
    let Some(cs) = cs else {
        return rest_fallback("concept_state nil — fallback REST");
    };
    if !cs.p_mastery.is_finite() {
        return rest_fallback("concept_state corrupted (NaN) — fallback REST");
    }
    if let Some(mc) = mc {
        return action(
            ActivityType::DebugMisconception,
            0.55,
            "misconception_targeted",
            12,
            format!("misconception active : {}", mc.misconception_type),
        );
    }
    if recall_eligible(Some(cs)) {
        let retention = current_retrievability(now, cs.last_review.as_ref(), cs.stability);
        if retention < RETENTION_RECALL_ROUTING_THRESHOLD {
            return action(
                ActivityType::Recall,
                0.65,
                "cold_retrieval",
                8,
                format!(
                    "retention FSRS basse ({}%)",
                    fmt_fixed(retention * 100.0, 0)
                ),
            );
        }
    }
    let p = cs.p_mastery;
    if p < 0.30 {
        return action(
            ActivityType::NewConcept,
            0.55,
            "introduction",
            15,
            format!("introduction : model estimate {} < 0.30", fmt_fixed(p, 2)),
        );
    }
    if p < 0.70 {
        return action(
            ActivityType::Practice,
            0.55,
            "practice_standard",
            10,
            format!("practice standard : model estimate {}", fmt_fixed(p, 2)),
        );
    }
    if p < mastery_bkt() {
        return action(
            ActivityType::Practice,
            PRACTICE_DIFFICULTY_TARGET,
            "practice_zpd",
            12,
            format!(
                "practice heuristic: model estimate {}, generation difficulty {}; no calibrated success probability",
                fmt_fixed(p, 2),
                fmt_fixed(PRACTICE_DIFFICULTY_TARGET, 2)
            ),
        );
    }
    if history.interactions_above_bkt < HIGH_MASTERY_STABILITY_WINDOW {
        return action(
            ActivityType::Practice,
            PRACTICE_DIFFICULTY_TARGET,
            "practice_zpd",
            12,
            format!(
                "model estimate {} >= threshold but stability insufficient ({}/{}); heuristic generation difficulty {}",
                fmt_fixed(p, 2),
                history.interactions_above_bkt,
                HIGH_MASTERY_STABILITY_WINDOW,
                fmt_fixed(PRACTICE_DIFFICULTY_TARGET, 2)
            ),
        );
    }
    select_high_mastery_action(history)
}

fn select_high_mastery_action(history: ActionHistory) -> Action {
    if history.mastery_challenge_count == 0 {
        return action(
            ActivityType::MasteryChallenge,
            0.75,
            "integrated_performance_task",
            45,
            "stable high model estimate: first mastery challenge".into(),
        );
    }
    if history.feynman_count < history.mastery_challenge_count {
        return action(
            ActivityType::FeynmanPrompt,
            0.50,
            "feynman_explanation",
            15,
            "deep-evidence probe after high estimate via Feynman".into(),
        );
    }
    if history.transfer_count < history.feynman_count {
        return action(
            ActivityType::TransferProbe,
            0.65,
            "transfer_novel_context",
            20,
            "transfert hors contexte initial".into(),
        );
    }
    action(
        ActivityType::MasteryChallenge,
        0.75,
        "integrated_performance_task",
        45,
        "stable high model estimate: new challenge cycle".into(),
    )
}

/// Lowers generation difficulty after a ZPD_DRIFT alert on the concept.
pub fn ease_difficulty_after_failure_streak(
    mut action: Action,
    alerts: &[Alert],
    concept: &str,
) -> Action {
    match action.activity_type {
        ActivityType::DiagnosticAssessment
        | ActivityType::MasteryChallenge
        | ActivityType::TransferProbe
        | ActivityType::Recall
        | ActivityType::DebugMisconception
        | ActivityType::Rest => return action,
        _ => {}
    }
    if concept.is_empty() || action.difficulty_target <= 0.0 {
        return action;
    }
    if alerts
        .iter()
        .any(|a| a.alert_type == AlertType::ZpdDrift && a.concept == concept)
    {
        let eased =
            clamp_action_difficulty(action.difficulty_target - FAILURE_STREAK_DIFFICULTY_STEP);
        if eased < action.difficulty_target {
            action.rationale += &format!(
                " - ZPD_DRIFT: generation difficulty {} -> {} after consecutive failures",
                fmt_fixed(action.difficulty_target, 2),
                fmt_fixed(eased, 2)
            );
            action.difficulty_target = eased;
        }
    }
    action
}

/// Clamps a generation difficulty to [0.30, 0.85].
pub fn clamp_action_difficulty(d: f64) -> f64 {
    if d < 0.30 {
        return 0.30;
    }
    if d > 0.85 {
        return 0.85;
    }
    d
}

pub(crate) fn rest_fallback(rationale: &str) -> Action {
    action(
        ActivityType::Rest,
        0.0,
        "concept_state_corrupted",
        0,
        rationale.into(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    fn now() -> DateTime<Utc> {
        Utc.with_ymd_and_hms(2026, 5, 1, 12, 0, 0).unwrap()
    }

    fn cs(p: f64) -> ConceptState {
        ConceptState {
            p_mastery: p,
            ..ConceptState::new_in_domain("l", "d", "c")
        }
    }

    #[test]
    fn bands() {
        let h = ActionHistory::default();
        assert_eq!(
            select_action("c", Some(&cs(0.1)), None, h, now()).activity_type,
            ActivityType::NewConcept
        );
        assert_eq!(
            select_action("c", Some(&cs(0.5)), None, h, now()).format,
            "practice_standard"
        );
        assert_eq!(
            select_action("c", Some(&cs(0.8)), None, h, now()).format,
            "practice_zpd"
        );
        assert_eq!(
            select_action("c", Some(&cs(0.9)), None, h, now()).format,
            "practice_zpd"
        );
        let h = ActionHistory {
            interactions_above_bkt: 3,
            ..Default::default()
        };
        assert_eq!(
            select_action("c", Some(&cs(0.9)), None, h, now()).activity_type,
            ActivityType::MasteryChallenge
        );
        assert_eq!(
            select_action("c", None, None, h, now()).activity_type,
            ActivityType::Rest
        );
        assert_eq!(
            select_action("c", Some(&cs(f64::NAN)), None, h, now()).activity_type,
            ActivityType::Rest
        );
    }

    #[test]
    fn high_mastery_rotation() {
        let mut h = ActionHistory {
            interactions_above_bkt: 3,
            mastery_challenge_count: 1,
            ..Default::default()
        };
        assert_eq!(
            select_high_mastery_action(h).activity_type,
            ActivityType::FeynmanPrompt
        );
        h.feynman_count = 1;
        assert_eq!(
            select_high_mastery_action(h).activity_type,
            ActivityType::TransferProbe
        );
        h.transfer_count = 1;
        assert_eq!(
            select_high_mastery_action(h).rationale,
            "stable high model estimate: new challenge cycle"
        );
    }

    #[test]
    fn misconception_wins() {
        let mc = MisconceptionGroup {
            misconception_type: "off_by_one".into(),
            ..Default::default()
        };
        let a = select_action(
            "c",
            Some(&cs(0.9)),
            Some(&mc),
            ActionHistory::default(),
            now(),
        );
        assert_eq!(a.rationale, "misconception active : off_by_one");
    }

    #[test]
    fn ease_after_zpd_drift() {
        let a = select_action("c", Some(&cs(0.5)), None, ActionHistory::default(), now());
        let alert = Alert {
            alert_type: AlertType::ZpdDrift,
            concept: "c".into(),
            ..Default::default()
        };
        let eased = ease_difficulty_after_failure_streak(a, &[alert], "c");
        assert!((eased.difficulty_target - 0.35).abs() < 1e-12);
        assert!(
            eased
                .rationale
                .ends_with("generation difficulty 0.55 -> 0.35 after consecutive failures")
        );
    }
}
