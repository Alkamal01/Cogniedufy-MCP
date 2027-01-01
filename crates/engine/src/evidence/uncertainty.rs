// SPDX-License-Identifier: MIT

use std::collections::BTreeSet;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::algorithms::mastery_bkt;
use crate::go::{self, string_enum};
use crate::models::{ConceptState, Interaction};

string_enum! {
    /// Confidence in a mastery estimate.
    MasteryConfidenceLabel {
        /// Low.
        Low => "low",
        /// Medium.
        Medium => "medium",
        /// High.
        High => "high",
    }
}

string_enum! {
    /// Reason contributing to mastery uncertainty.
    MasteryUncertaintyReason {
        /// Too few observations.
        FewObservations => "few_observations",
        /// Evidence is old.
        StaleEvidence => "stale_evidence",
        /// Recent error rate is high.
        HighErrorRate => "high_error_rate",
        /// Estimate close to the threshold.
        ModelNearThreshold => "model_near_threshold",
        /// Few activity types.
        LowDiversity => "low_diversity",
    }
}

/// Uncertainty of a mastery estimate.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct MasteryUncertainty {
    /// Score in [0, 1].
    pub uncertainty_score: f64,
    /// Confidence label.
    pub confidence_label: MasteryConfidenceLabel,
    /// Reasons.
    #[serde(deserialize_with = "go::null_default")]
    pub reasons: Vec<MasteryUncertaintyReason>,
}

/// Overrides of the uncertainty profile; zero fields keep the defaults.
#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct MasteryEvidenceProfile {
    /// Reference time (zero: no time-based rules).
    #[serde(default = "go::default_time")]
    pub now: DateTime<Utc>,
    /// Minimum observations.
    pub min_observations: i64,
    /// Staleness age (nanoseconds).
    pub stale_after: i64,
    /// Recent error window (nanoseconds).
    pub recent_error_window: i64,
    /// Sample size when no time is known.
    pub recent_error_sample_size: i64,
    /// Observations required for the error-rate rule.
    pub high_error_rate_min_observations: i64,
    /// Error-rate threshold.
    pub high_error_rate_threshold: f64,
    /// Distance to the threshold considered "near".
    pub threshold_margin: f64,
    /// Minimum distinct activity types.
    pub min_diversity: i64,
}

impl Default for MasteryEvidenceProfile {
    fn default() -> Self {
        Self {
            now: go::zero_time(),
            min_observations: 0,
            stale_after: 0,
            recent_error_window: 0,
            recent_error_sample_size: 0,
            high_error_rate_min_observations: 0,
            high_error_rate_threshold: 0.0,
            threshold_margin: 0.0,
            min_diversity: 0,
        }
    }
}

/// Uncertainty of the mastery estimate of `cs` given its interactions.
pub fn compute_mastery_uncertainty(
    cs: Option<&ConceptState>,
    interactions: &[Interaction],
    profiles: &[MasteryEvidenceProfile],
) -> MasteryUncertainty {
    let profile = normalize_profile(profiles);
    let relevant = relevant_interactions(cs, interactions);
    let mut observation_count = relevant.len() as i64;
    if let Some(cs) = cs {
        observation_count = observation_count.max(cs.reps);
    }
    let mut reasons = Vec::new();
    let mut score = 0.0;
    if observation_count < profile.min_observations {
        reasons.push(MasteryUncertaintyReason::FewObservations);
        let missing =
            (profile.min_observations - observation_count) as f64 / profile.min_observations as f64;
        score += 0.45 + 0.25 * missing;
    }
    if is_stale(cs, &relevant, &profile) {
        reasons.push(MasteryUncertaintyReason::StaleEvidence);
        score += 0.30;
    }
    let (error_rate, count) = recent_error_rate(&relevant, &profile);
    if count >= profile.high_error_rate_min_observations
        && error_rate >= profile.high_error_rate_threshold
    {
        reasons.push(MasteryUncertaintyReason::HighErrorRate);
        score += 0.20 + 0.30 * error_rate;
    }
    if let Some(cs) = cs.filter(|cs| near_threshold(cs, profile.threshold_margin)) {
        reasons.push(MasteryUncertaintyReason::ModelNearThreshold);
        let distance = (cs.p_mastery - mastery_bkt()).abs();
        score += 0.20 + 0.20 * clamp01(1.0 - distance / profile.threshold_margin);
    }
    if observation_count >= profile.min_observations && !relevant.is_empty() {
        let diversity: BTreeSet<&str> = relevant.iter().map(|i| i.activity_type.as_str()).collect();
        if (diversity.len() as i64) < profile.min_diversity {
            reasons.push(MasteryUncertaintyReason::LowDiversity);
            score += 0.20;
        }
    }
    let score = clamp01(score);
    MasteryUncertainty {
        uncertainty_score: score,
        confidence_label: confidence_label(score),
        reasons,
    }
}

fn normalize_profile(overrides: &[MasteryEvidenceProfile]) -> MasteryEvidenceProfile {
    let mut p = MasteryEvidenceProfile {
        now: go::zero_time(),
        min_observations: 3,
        stale_after: 21 * go::DAY_NANOS,
        recent_error_window: 7 * go::DAY_NANOS,
        recent_error_sample_size: 5,
        high_error_rate_min_observations: 3,
        high_error_rate_threshold: 0.50,
        threshold_margin: 0.05,
        min_diversity: 2,
    };
    for o in overrides {
        if !go::is_zero(&o.now) {
            p.now = o.now;
        }
        if o.min_observations > 0 {
            p.min_observations = o.min_observations;
        }
        if o.stale_after > 0 {
            p.stale_after = o.stale_after;
        }
        if o.recent_error_window > 0 {
            p.recent_error_window = o.recent_error_window;
        }
        if o.recent_error_sample_size > 0 {
            p.recent_error_sample_size = o.recent_error_sample_size;
        }
        if o.high_error_rate_min_observations > 0 {
            p.high_error_rate_min_observations = o.high_error_rate_min_observations;
        }
        if o.high_error_rate_threshold > 0.0 {
            p.high_error_rate_threshold = o.high_error_rate_threshold;
        }
        if o.threshold_margin > 0.0 {
            p.threshold_margin = o.threshold_margin;
        }
        if o.min_diversity > 0 {
            p.min_diversity = o.min_diversity;
        }
    }
    p
}

fn relevant_interactions<'a>(
    cs: Option<&ConceptState>,
    interactions: &'a [Interaction],
) -> Vec<&'a Interaction> {
    let concept = cs.map(|c| c.concept.as_str()).unwrap_or("");
    let mut relevant: Vec<&Interaction> = interactions
        .iter()
        .filter(|i| concept.is_empty() || i.concept == concept)
        .collect();
    relevant.sort_by_key(|i| std::cmp::Reverse(i.created_at));
    relevant
}

fn is_stale(
    cs: Option<&ConceptState>,
    interactions: &[&Interaction],
    p: &MasteryEvidenceProfile,
) -> bool {
    let mut latest = go::zero_time();
    if let Some(cs) = cs {
        if let Some(lr) = cs.last_review {
            if lr > latest {
                latest = lr;
            }
        }
        if cs.updated_at > latest {
            latest = cs.updated_at;
        }
    }
    for i in interactions {
        if i.created_at > latest {
            latest = i.created_at;
        }
    }
    if go::is_zero(&p.now) || go::is_zero(&latest) || latest > p.now {
        return false;
    }
    go::sub_nanos(&p.now, &latest) > p.stale_after
}

fn recent_error_rate(interactions: &[&Interaction], p: &MasteryEvidenceProfile) -> (f64, i64) {
    let (mut failures, mut total) = (0i64, 0i64);
    if !go::is_zero(&p.now) {
        let cutoff = go::add_nanos(&p.now, -p.recent_error_window);
        for i in interactions {
            if go::is_zero(&i.created_at) || i.created_at < cutoff {
                continue;
            }
            total += 1;
            if !i.success {
                failures += 1;
            }
        }
    } else {
        let limit = (p.recent_error_sample_size.max(0) as usize).min(interactions.len());
        for i in &interactions[..limit] {
            total += 1;
            if !i.success {
                failures += 1;
            }
        }
    }
    if total == 0 {
        return (0.0, 0);
    }
    (failures as f64 / total as f64, total)
}

fn near_threshold(cs: &ConceptState, margin: f64) -> bool {
    if margin <= 0.0 || !cs.p_mastery.is_finite() {
        return false;
    }
    (cs.p_mastery - mastery_bkt()).abs() <= margin
}

fn confidence_label(score: f64) -> MasteryConfidenceLabel {
    if score >= 0.60 {
        MasteryConfidenceLabel::Low
    } else if score >= 0.33 {
        MasteryConfidenceLabel::Medium
    } else {
        MasteryConfidenceLabel::High
    }
}

pub(crate) fn clamp01(v: f64) -> f64 {
    if v.is_nan() || v < 0.0 {
        0.0
    } else if v > 1.0 {
        1.0
    } else {
        v
    }
}
