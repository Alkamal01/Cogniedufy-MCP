// SPDX-License-Identifier: MIT

use std::collections::BTreeSet;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::go::{self, fmt_fixed, string_enum, trim_space};
use crate::models::Interaction;

/// Default recency window of evidence profiles (14 days).
pub const DEFAULT_EVIDENCE_RECENT_WINDOW_NANOS: i64 = 14 * go::DAY_NANOS;

/// Observed evidence for one learner/concept.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct EvidenceProfile {
    /// Learner.
    pub learner_id: String,
    /// Concept.
    pub concept: String,
    /// Interactions.
    pub count: i64,
    /// Interactions inside the recency window.
    pub recent_count: i64,
    /// Distinct activity types.
    pub activity_type_diversity: i64,
    /// Any recall.
    pub has_recall: bool,
    /// Any practice.
    pub has_practice: bool,
    /// Any Feynman prompt.
    pub has_feynman: bool,
    /// Any transfer probe.
    pub has_transfer: bool,
    /// Any mastery challenge.
    pub has_mastery: bool,
    /// Activity types with a success, sorted.
    #[serde(deserialize_with = "go::null_default")]
    pub successful_types: Vec<String>,
    /// Activity types with a failure, sorted.
    #[serde(deserialize_with = "go::null_default")]
    pub failure_types: Vec<String>,
    /// Interactions carrying rubric evidence.
    pub rubric_present_count: i64,
    /// rubric_present_count / count.
    pub rubric_presence_ratio: f64,
}

string_enum! {
    /// Evidence quality band (Go zero value: "").
    EvidenceQuality {
        /// Weak.
        Weak => "weak",
        /// Moderate.
        Moderate => "moderate",
        /// Strong.
        Strong => "strong",
    }
}

/// Quality with reasons.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct EvidenceQualityAssessment {
    /// Quality band.
    pub quality: EvidenceQuality,
    /// Reasons.
    #[serde(deserialize_with = "go::null_default")]
    pub reasons: Vec<String>,
}

/// Evidence profile with the default 14-day window.
pub fn build_evidence_profile(
    learner_id: &str,
    concept: &str,
    interactions: &[Interaction],
    now: DateTime<Utc>,
) -> EvidenceProfile {
    build_evidence_profile_with_window(
        learner_id,
        concept,
        interactions,
        now,
        DEFAULT_EVIDENCE_RECENT_WINDOW_NANOS,
    )
}

/// Evidence profile with an explicit window in nanoseconds (<= 0 or a zero
/// `now` disables recency counting).
pub fn build_evidence_profile_with_window(
    learner_id: &str,
    concept: &str,
    interactions: &[Interaction],
    now: DateTime<Utc>,
    recent_window_nanos: i64,
) -> EvidenceProfile {
    let mut profile = EvidenceProfile {
        learner_id: learner_id.into(),
        concept: concept.into(),
        ..Default::default()
    };
    let mut activity_types = BTreeSet::new();
    let mut successful = BTreeSet::new();
    let mut failures = BTreeSet::new();
    let count_recency = !go::is_zero(&now) && recent_window_nanos > 0;
    let cutoff = if count_recency {
        go::add_nanos(&now, -recent_window_nanos)
    } else {
        go::zero_time()
    };
    for i in interactions {
        if i.learner_id != learner_id || i.concept != concept {
            continue;
        }
        profile.count += 1;
        if count_recency && !go::is_zero(&i.created_at) && i.created_at >= cutoff {
            profile.recent_count += 1;
        }
        if has_rubric_evidence(i) {
            profile.rubric_present_count += 1;
        }
        let activity_type = trim_space(i.activity_type.as_str()).to_string();
        if activity_type.is_empty() {
            continue;
        }
        mark_evidence_flags(&activity_type, &mut profile);
        activity_types.insert(activity_type.clone());
        if i.success {
            successful.insert(activity_type);
        } else {
            failures.insert(activity_type);
        }
    }
    profile.activity_type_diversity = activity_types.len() as i64;
    profile.successful_types = successful.into_iter().collect();
    profile.failure_types = failures.into_iter().collect();
    if profile.count > 0 {
        profile.rubric_presence_ratio = profile.rubric_present_count as f64 / profile.count as f64;
    }
    profile
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Kind {
    Recall,
    Practice,
    Feynman,
    Transfer,
    Mastery,
}

fn evidence_kind(activity_type: &str) -> Option<Kind> {
    match trim_space(activity_type) {
        "RECALL_EXERCISE" | "RECALL" => Some(Kind::Recall),
        "PRACTICE" => Some(Kind::Practice),
        "FEYNMAN_PROMPT" => Some(Kind::Feynman),
        "TRANSFER_PROBE" => Some(Kind::Transfer),
        "MASTERY_CHALLENGE" => Some(Kind::Mastery),
        _ => None,
    }
}

fn mark_evidence_flags(activity_type: &str, p: &mut EvidenceProfile) {
    match evidence_kind(activity_type) {
        Some(Kind::Recall) => p.has_recall = true,
        Some(Kind::Practice) => p.has_practice = true,
        Some(Kind::Feynman) => p.has_feynman = true,
        Some(Kind::Transfer) => p.has_transfer = true,
        Some(Kind::Mastery) => p.has_mastery = true,
        None => {}
    }
}

fn successful_kinds(p: &EvidenceProfile) -> BTreeSet<Kind> {
    p.successful_types
        .iter()
        .filter_map(|t| evidence_kind(t))
        .collect()
}

pub(crate) fn has_rubric_evidence(i: &Interaction) -> bool {
    !trim_space(&i.rubric_json).is_empty() || !trim_space(&i.rubric_score_json).is_empty()
}

/// Classifies the quality of mastery evidence.
pub fn mastery_evidence_quality(p: &EvidenceProfile) -> EvidenceQualityAssessment {
    let kinds = successful_kinds(p);
    let diversity = p.successful_types.len();
    let has_mastery = kinds.contains(&Kind::Mastery);
    let has_deep = kinds.contains(&Kind::Feynman) || kinds.contains(&Kind::Transfer);
    let quality =
        if p.count >= 5 && p.recent_count >= 2 && diversity >= 3 && has_mastery && has_deep {
            EvidenceQuality::Strong
        } else if p.count >= 3 && p.recent_count >= 1 && diversity >= 2 {
            EvidenceQuality::Moderate
        } else {
            EvidenceQuality::Weak
        };
    let reasons = reasons(p, &quality, &kinds);
    EvidenceQualityAssessment { quality, reasons }
}

fn reasons(p: &EvidenceProfile, quality: &EvidenceQuality, kinds: &BTreeSet<Kind>) -> Vec<String> {
    let mut r = vec![
        format!("{} total interactions, {} recent", p.count, p.recent_count),
        format!(
            "{} distinct activity types, {} successful activity types",
            p.activity_type_diversity,
            p.successful_types.len()
        ),
    ];
    if p.rubric_present_count > 0 {
        r.push(format!(
            "rubric evidence present on {}/{} interactions ({}%)",
            p.rubric_present_count,
            p.count,
            fmt_fixed(p.rubric_presence_ratio * 100.0, 0)
        ));
    } else if p.count > 0 {
        r.push("no rubric evidence present".into());
    }
    if !p.failure_types.is_empty() {
        r.push(format!(
            "failures observed in: {}",
            p.failure_types.join(", ")
        ));
    }
    match quality {
        EvidenceQuality::Strong => r.push(
            "successful mastery evidence plus successful feynman or transfer evidence".into(),
        ),
        EvidenceQuality::Moderate => {
            if p.count < 5 {
                r.push("strong evidence needs at least 5 interactions".into());
            }
            if p.recent_count < 2 {
                r.push("strong evidence needs at least 2 recent interactions".into());
            }
            if p.successful_types.len() < 3 {
                r.push("strong evidence needs at least 3 successful activity types".into());
            }
            if !kinds.contains(&Kind::Mastery) {
                r.push("strong evidence needs a successful mastery challenge".into());
            }
            if !kinds.contains(&Kind::Feynman) && !kinds.contains(&Kind::Transfer) {
                r.push("strong evidence needs successful feynman or transfer evidence".into());
            }
        }
        _ => {
            if p.count < 3 {
                r.push("moderate evidence needs at least 3 interactions".into());
            }
            if p.recent_count < 1 {
                r.push("moderate evidence needs at least 1 recent interaction".into());
            }
            if p.successful_types.len() < 2 {
                r.push("moderate evidence needs at least 2 successful activity types".into());
            }
        }
    }
    r
}
