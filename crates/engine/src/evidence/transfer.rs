// SPDX-License-Identifier: MIT

use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::go::{self, string_enum};
use crate::models::TransferRecord;

string_enum! {
    /// Canonical transfer dimension.
    TransferDimension {
        /// Near transfer.
        Near => "near",
        /// Far transfer.
        Far => "far",
        /// Debugging.
        Debugging => "debugging",
        /// Teaching.
        Teaching => "teaching",
        /// Creative.
        Creative => "creative",
    }
}

string_enum! {
    /// Transfer readiness.
    TransferReadinessLabel {
        /// No attempt.
        Unobserved => "unobserved",
        /// A failing dimension.
        Blocked => "blocked",
        /// Coverage below 40%.
        Narrow => "narrow",
        /// In progress.
        Developing => "developing",
        /// Ready.
        Ready => "ready",
        /// Robust.
        Robust => "robust",
    }
}

string_enum! {
    /// Trust level of transfer evidence.
    TransferEvidenceTrust {
        /// Self-reported observations.
        Unverified => "unverified_observations",
        /// Attempt-linked assessment evidence.
        Trusted => "trusted_assessment_evidence",
    }
}

/// Score below which a transfer attempt is a failure.
pub const TRANSFER_FAILURE_THRESHOLD: f64 = 0.50;
/// Dimension passing score.
pub const TRANSFER_PASSING_THRESHOLD: f64 = 0.60;
/// Observed score for "ready".
pub const TRANSFER_READY_SCORE_THRESHOLD: f64 = 0.65;
/// Observed score for "robust".
pub const TRANSFER_ROBUST_SCORE_THRESHOLD: f64 = 0.80;
/// Age after which a failing dimension stops blocking (30 days).
pub const TRANSFER_BLOCKING_FAILURE_WINDOW_NANOS: i64 = 30 * go::DAY_NANOS;

const CANONICAL: [TransferDimension; 5] = [
    TransferDimension::Near,
    TransferDimension::Far,
    TransferDimension::Debugging,
    TransferDimension::Teaching,
    TransferDimension::Creative,
];

/// Transfer profile of a concept.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct TransferProfile {
    /// Concept.
    pub concept: String,
    /// Mean over all five dimensions (missing = 0).
    pub global_score: f64,
    /// Mean over covered dimensions.
    pub observed_score: f64,
    /// Covered / 5.
    pub coverage: f64,
    /// Passing / 5.
    pub passing_coverage: f64,
    /// Failures / attempts.
    pub failure_rate: f64,
    /// Attempts.
    pub attempts: i64,
    /// Failures.
    pub failure_count: i64,
    /// Recent failing dimensions (trusted profiles).
    pub blocking_failures: i64,
    /// Latest blocking failure.
    #[serde(
        rename = "latest_blocking_failure_at",
        skip_serializing_if = "Option::is_none"
    )]
    pub latest_failure_at: Option<DateTime<Utc>>,
    /// Records with an unknown dimension.
    pub unknown_count: i64,
    /// Covered dimensions.
    #[serde(deserialize_with = "go::null_default")]
    pub covered_dimensions: Vec<TransferDimension>,
    /// Missing dimensions.
    #[serde(deserialize_with = "go::null_default")]
    pub missing_dimensions: Vec<TransferDimension>,
    /// Weakest covered dimensions.
    #[serde(deserialize_with = "go::null_default")]
    pub weakest_dimensions: Vec<TransferDimension>,
    /// Readiness.
    pub readiness_label: TransferReadinessLabel,
    /// Evidence trust.
    pub evidence_trust: TransferEvidenceTrust,
    /// Per-dimension summaries in canonical order.
    #[serde(deserialize_with = "go::null_default")]
    pub dimension_summaries: Vec<TransferDimensionSummary>,
}

/// Summary of one dimension.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct TransferDimensionSummary {
    /// Dimension.
    pub dimension: TransferDimension,
    /// Attempts.
    pub attempts: i64,
    /// Mean of the latest same-time scores.
    pub average_score: f64,
    /// Best score.
    pub best_score: f64,
    /// Any attempt.
    pub covered: bool,
    /// Average at or above the passing threshold.
    pub passing: bool,
    /// Failures.
    pub failure_count: i64,
}

#[derive(Default)]
struct Bucket {
    attempts: i64,
    best: f64,
    failure_count: i64,
    latest_sum: f64,
    latest_count: i64,
    latest_at: Option<DateTime<Utc>>,
}

/// Maps a context type (with legacy aliases) to a canonical dimension.
pub fn normalize_transfer_dimension(context_type: &str) -> Option<TransferDimension> {
    match go::to_lower(go::trim_space(context_type)).as_str() {
        "near" => Some(TransferDimension::Near),
        "far" | "real_world" | "interview" => Some(TransferDimension::Far),
        "debugging" => Some(TransferDimension::Debugging),
        "teaching" => Some(TransferDimension::Teaching),
        "creative" => Some(TransferDimension::Creative),
        _ => None,
    }
}

fn dim_index(d: &TransferDimension) -> usize {
    CANONICAL
        .iter()
        .position(|c| c == d)
        .expect("canonical dimension")
}

/// Builds an (unverified) transfer profile.
pub fn build_transfer_profile(concept: &str, scores: &[TransferRecord]) -> TransferProfile {
    let mut buckets: [Bucket; 5] = Default::default();
    let mut profile = TransferProfile {
        concept: concept.into(),
        evidence_trust: TransferEvidenceTrust::Unverified,
        ..Default::default()
    };
    for score in scores {
        if !concept.is_empty() && score.concept_id != concept {
            continue;
        }
        let Some(dimension) = normalize_transfer_dimension(&score.context_type) else {
            profile.unknown_count += 1;
            continue;
        };
        let value = clamp_transfer_score(score.score);
        let b = &mut buckets[dim_index(&dimension)];
        b.attempts += 1;
        let latest_at = b.latest_at.unwrap_or_else(go::zero_time);
        if b.attempts == 1 || score.created_at > latest_at {
            b.latest_sum = value;
            b.latest_count = 1;
            b.latest_at = Some(score.created_at);
        } else if score.created_at == latest_at {
            b.latest_sum += value;
            b.latest_count += 1;
        }
        if b.attempts == 1 || value > b.best {
            b.best = value;
        }
        if value < TRANSFER_FAILURE_THRESHOLD {
            b.failure_count += 1;
            profile.failure_count += 1;
        }
        profile.attempts += 1;
    }
    let mut total_observed = 0.0;
    let mut total_effective = 0.0;
    let mut covered = 0;
    let mut passing = 0;
    let mut min_observed = f64::INFINITY;
    for (i, dimension) in CANONICAL.iter().enumerate() {
        let b = &buckets[i];
        let mut summary = TransferDimensionSummary {
            dimension: dimension.clone(),
            attempts: b.attempts,
            failure_count: b.failure_count,
            ..Default::default()
        };
        if b.attempts > 0 {
            summary.covered = true;
            summary.average_score = round_transfer_score(b.latest_sum / b.latest_count as f64);
            summary.best_score = round_transfer_score(b.best);
            summary.passing = summary.average_score >= TRANSFER_PASSING_THRESHOLD;
            covered += 1;
            total_observed += summary.average_score;
            total_effective += summary.average_score;
            profile.covered_dimensions.push(dimension.clone());
            if summary.passing {
                passing += 1;
            }
            if summary.average_score < min_observed {
                min_observed = summary.average_score;
                profile.weakest_dimensions = vec![dimension.clone()];
            } else if summary.average_score == min_observed {
                profile.weakest_dimensions.push(dimension.clone());
            }
        } else {
            profile.missing_dimensions.push(dimension.clone());
        }
        profile.dimension_summaries.push(summary);
    }
    let n = CANONICAL.len() as f64;
    if covered > 0 {
        profile.observed_score = round_transfer_score(total_observed / covered as f64);
    }
    profile.global_score = round_transfer_score(total_effective / n);
    profile.coverage = round_transfer_score(covered as f64 / n);
    profile.passing_coverage = round_transfer_score(passing as f64 / n);
    if profile.attempts > 0 {
        profile.failure_rate =
            round_transfer_score(profile.failure_count as f64 / profile.attempts as f64);
    }
    profile.readiness_label = transfer_readiness_label(
        profile.attempts,
        profile.coverage,
        profile.passing_coverage,
        profile.observed_score,
        min_observed,
    );
    profile
}

/// Builds a profile from attempt-linked records: the latest record of each
/// dimension blocks while failing and younger than 30 days.
pub fn build_trusted_transfer_profile(
    concept: &str,
    scores: &[TransferRecord],
    now: DateTime<Utc>,
) -> TransferProfile {
    let mut profile = build_transfer_profile(concept, scores);
    profile.evidence_trust = TransferEvidenceTrust::Trusted;
    let mut latest: BTreeMap<usize, (DateTime<Utc>, f64)> = BTreeMap::new();
    for record in scores {
        if !concept.is_empty() && record.concept_id != concept {
            continue;
        }
        let Some(dimension) = normalize_transfer_dimension(&record.context_type) else {
            continue;
        };
        let idx = dim_index(&dimension);
        match latest.get(&idx) {
            Some((at, _)) if !(record.created_at > *at) => {}
            _ => {
                latest.insert(idx, (record.created_at, clamp_transfer_score(record.score)));
            }
        }
    }
    for (at, score) in latest.values() {
        if *score >= TRANSFER_FAILURE_THRESHOLD {
            continue;
        }
        if !go::is_zero(&now)
            && !go::is_zero(at)
            && go::sub_nanos(&now, at) > TRANSFER_BLOCKING_FAILURE_WINDOW_NANOS
        {
            continue;
        }
        profile.blocking_failures += 1;
        if !go::is_zero(at) && profile.latest_failure_at.is_none_or(|l| *at > l) {
            profile.latest_failure_at = Some(*at);
        }
    }
    if profile.blocking_failures > 0 {
        profile.readiness_label = TransferReadinessLabel::Blocked;
    } else if profile.readiness_label == TransferReadinessLabel::Blocked {
        profile.readiness_label = transfer_readiness_label(
            profile.attempts,
            profile.coverage,
            profile.passing_coverage,
            profile.observed_score.max(TRANSFER_FAILURE_THRESHOLD),
            1.0,
        );
    }
    profile
}

fn transfer_readiness_label(
    attempts: i64,
    coverage: f64,
    passing_coverage: f64,
    observed: f64,
    min_observed: f64,
) -> TransferReadinessLabel {
    if attempts == 0 {
        TransferReadinessLabel::Unobserved
    } else if min_observed < TRANSFER_FAILURE_THRESHOLD || observed < TRANSFER_FAILURE_THRESHOLD {
        TransferReadinessLabel::Blocked
    } else if coverage < 0.40 {
        TransferReadinessLabel::Narrow
    } else if passing_coverage >= 0.80 && observed >= TRANSFER_ROBUST_SCORE_THRESHOLD {
        TransferReadinessLabel::Robust
    } else if passing_coverage >= 0.60 && observed >= TRANSFER_READY_SCORE_THRESHOLD {
        TransferReadinessLabel::Ready
    } else {
        TransferReadinessLabel::Developing
    }
}

/// Go `math.Round(v*10000)/10000` (half away from zero).
fn round_transfer_score(v: f64) -> f64 {
    (v * 10000.0).round() / 10000.0
}

fn clamp_transfer_score(v: f64) -> f64 {
    if v.is_nan() || v < 0.0 {
        0.0
    } else if v > 1.0 {
        1.0
    } else {
        v
    }
}
