// SPDX-License-Identifier: MIT

use chrono::{DateTime, TimeDelta, Utc};
use serde::{Deserialize, Serialize};

use super::OlmSnapshot;
use crate::go;
use crate::models::{AffectState, Domain};

/// Sparkline length in days.
pub const SPARKLINE_WINDOW: usize = 30;
/// Recent event window in days.
pub const RECENT_EVENT_DAYS: i64 = 7;

/// One sparkline point.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct TimePoint {
    /// YYYY-MM-DD (UTC).
    pub day: String,
    /// Value.
    pub value: f64,
}

/// Per-domain summary line.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct DomainSummary {
    /// Domain.
    pub domain_id: String,
    /// Name.
    pub domain_name: String,
    /// Goal.
    pub personal_goal: String,
    /// Solid nodes.
    pub solid: i64,
    /// Estimated.
    pub estimated: i64,
    /// Retained.
    pub retained: i64,
    /// Demonstrated.
    pub demonstrated: i64,
    /// Transferred.
    pub transferred: i64,
    /// In progress.
    pub in_progress: i64,
    /// Fragile.
    pub fragile: i64,
    /// Not started.
    pub not_started: i64,
    /// Evidence progress.
    pub evidence_progress: f64,
    /// Deprecated alias.
    pub kst_progress: f64,
}

/// Goal progress line.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct GoalProgress {
    /// Domain.
    pub domain_id: String,
    /// Goal.
    pub personal_goal: String,
    /// Evidence progress.
    pub evidence_progress: f64,
    /// Deprecated alias.
    pub progress: f64,
}

/// A notable learner event.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct LearnerEvent {
    /// Time.
    pub at: DateTime<Utc>,
    /// Kind.
    pub kind: String,
    /// Message.
    pub message: String,
    /// Concept.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub concept: String,
}

impl Default for LearnerEvent {
    fn default() -> Self {
        Self {
            at: go::zero_time(),
            kind: String::new(),
            message: String::new(),
            concept: String::new(),
        }
    }
}

/// Cross-domain learner model.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct GlobalOlmSnapshot {
    /// Activity streak in days.
    pub streak: i64,
    /// Sum of estimated.
    pub total_estimated: i64,
    /// Sum of retained.
    pub total_retained: i64,
    /// Sum of demonstrated.
    pub total_demonstrated: i64,
    /// Sum of transferred.
    pub total_transferred: i64,
    /// Sum of solid.
    pub total_solid: i64,
    /// Domains.
    pub domains: Option<Vec<DomainSummary>>,
    /// Calibration sparkline.
    pub calibration_history: Option<Vec<TimePoint>>,
    /// Autonomy sparkline.
    pub autonomy_history: Option<Vec<TimePoint>>,
    /// Satisfaction sparkline.
    pub satisfaction_history: Option<Vec<TimePoint>>,
    /// Goals.
    pub goals: Option<Vec<GoalProgress>>,
    /// Recent events.
    pub recent_events: Option<Vec<LearnerEvent>>,
}

/// Inputs of [`build_global_olm_snapshot`], loaded by the host.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct GlobalOlmInput {
    /// Active domains with their per-domain snapshot.
    pub domains: Vec<(Domain, OlmSnapshot)>,
    /// Activity streak.
    pub streak: i64,
    /// Up to [`SPARKLINE_WINDOW`] calibration values, index 0 = today.
    pub calibration_history: Vec<f64>,
    /// Up to [`SPARKLINE_WINDOW`] affect check-ins, newest first.
    pub affects: Vec<AffectState>,
    /// Learner events since `now - RECENT_EVENT_DAYS`.
    pub recent_events: Vec<LearnerEvent>,
}

/// Builds the cross-domain snapshot; `now` dates the calibration sparkline.
pub fn build_global_olm_snapshot(input: &GlobalOlmInput, now: DateTime<Utc>) -> GlobalOlmSnapshot {
    let mut g = GlobalOlmSnapshot {
        streak: input.streak,
        ..Default::default()
    };
    fn push<T>(v: &mut Option<Vec<T>>, item: T) {
        v.get_or_insert_with(Vec::new).push(item);
    }
    for (d, snap) in &input.domains {
        push(
            &mut g.domains,
            DomainSummary {
                domain_id: d.id.clone(),
                domain_name: d.name.clone(),
                personal_goal: d.personal_goal.clone(),
                solid: snap.solid,
                estimated: snap.estimated,
                retained: snap.retained,
                demonstrated: snap.demonstrated,
                transferred: snap.transferred,
                in_progress: snap.in_progress,
                fragile: snap.fragile,
                not_started: snap.not_started,
                evidence_progress: snap.evidence_progress,
                kst_progress: snap.evidence_progress,
            },
        );
        g.total_estimated += snap.estimated;
        g.total_retained += snap.retained;
        g.total_demonstrated += snap.demonstrated;
        g.total_transferred += snap.transferred;
        g.total_solid += snap.solid;
        push(
            &mut g.goals,
            GoalProgress {
                domain_id: d.id.clone(),
                personal_goal: d.personal_goal.clone(),
                evidence_progress: snap.evidence_progress,
                progress: snap.evidence_progress,
            },
        );
    }
    for (i, value) in input.calibration_history.iter().enumerate().rev() {
        let day = (now - TimeDelta::days(i as i64))
            .format("%Y-%m-%d")
            .to_string();
        push(&mut g.calibration_history, TimePoint { day, value: *value });
    }
    for af in input.affects.iter().rev() {
        let day = af.created_at.format("%Y-%m-%d").to_string();
        push(
            &mut g.autonomy_history,
            TimePoint {
                day: day.clone(),
                value: af.autonomy_score,
            },
        );
        push(
            &mut g.satisfaction_history,
            TimePoint {
                day,
                value: af.satisfaction as f64,
            },
        );
    }
    for e in &input.recent_events {
        push(&mut g.recent_events, e.clone());
    }
    g
}
