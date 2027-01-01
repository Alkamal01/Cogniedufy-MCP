// SPDX-License-Identifier: MIT

//! Derivations the Go store computes in SQL, over plain interaction lists.
//! Every function expects the *current* interactions (curriculum not
//! invalidated) of one learner and domain.

use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::algorithms::mastery_bkt;
use crate::go;
use crate::models::{
    ActivityType, AssessmentAttempt, AssessmentAttemptStatus, DiagnosticObservation, Interaction,
    MisconceptionGroup,
};
use crate::selection::ActionHistory;

/// Recent interactions that decide whether a misconception is active.
pub const MISCONCEPTION_RESOLUTION_WINDOW: usize = 3;
/// Default action history window.
pub const ACTION_HISTORY_LIMIT: usize = 50;
/// Legacy session window of interactions without a session (2 hours).
pub const LEGACY_SESSION_WINDOW_NANOS: i64 = 2 * go::HOUR_NANOS;

fn newest_first(interactions: &[Interaction]) -> Vec<&Interaction> {
    let mut v: Vec<&Interaction> = interactions.iter().collect();
    v.sort_by(|a, b| b.created_at.cmp(&a.created_at).then(b.id.cmp(&a.id)));
    v
}

/// The `limit` most recent interactions, newest first (created_at, then id).
pub fn recent_interactions(interactions: &[Interaction], limit: usize) -> Vec<Interaction> {
    newest_first(interactions)
        .into_iter()
        .take(limit)
        .cloned()
        .collect()
}

/// Distinct concepts among the `limit` most recent interactions, newest
/// first.
pub fn recent_concepts(interactions: &[Interaction], limit: usize) -> Vec<String> {
    let mut seen = BTreeSet::new();
    newest_first(interactions)
        .into_iter()
        .take(limit)
        .filter(|i| seen.insert(i.concept.as_str()))
        .map(|i| i.concept.clone())
        .collect()
}

/// Concepts (among `concepts`) with a misconception in one of their
/// [`MISCONCEPTION_RESOLUTION_WINDOW`] most recent interactions. An empty
/// misconception type counts as none.
pub fn active_misconceptions(
    interactions: &[Interaction],
    concepts: &[String],
) -> BTreeMap<String, bool> {
    let wanted: BTreeSet<&String> = concepts.iter().collect();
    let mut per_concept: BTreeMap<&str, usize> = BTreeMap::new();
    let mut out = BTreeMap::new();
    for i in newest_first(interactions) {
        if !wanted.contains(&i.concept) {
            continue;
        }
        let rank = per_concept.entry(&i.concept).or_default();
        *rank += 1;
        if *rank <= MISCONCEPTION_RESOLUTION_WINDOW && !i.misconception_type.is_empty() {
            out.insert(i.concept.clone(), true);
        }
    }
    out
}

/// Misconception groups of the domain (optionally restricted to
/// `concept_filter`), by count descending; ties ordered by concept and type
/// (SQL leaves them unordered).
pub fn misconception_groups(
    interactions: &[Interaction],
    concept_filter: Option<&BTreeSet<String>>,
) -> Vec<MisconceptionGroup> {
    let ordered = newest_first(interactions);
    let mut groups: BTreeMap<(&str, &str), MisconceptionGroup> = BTreeMap::new();
    for i in &ordered {
        if i.misconception_type.is_empty()
            || concept_filter.is_some_and(|f| !f.contains(&i.concept))
        {
            continue;
        }
        let g = groups
            .entry((&i.concept, &i.misconception_type))
            .or_insert_with(|| MisconceptionGroup {
                concept: i.concept.clone(),
                misconception_type: i.misconception_type.clone(),
                first_seen: i.created_at,
                last_seen: i.created_at,
                // newest first: the first row seen carries the last detail
                last_error_detail: i.misconception_detail.clone(),
                ..Default::default()
            });
        g.count += 1;
        g.first_seen = g.first_seen.min(i.created_at);
        g.last_seen = g.last_seen.max(i.created_at);
    }
    let mut active: BTreeSet<(String, String)> = BTreeSet::new();
    let mut ranks: BTreeMap<&str, usize> = BTreeMap::new();
    for i in &ordered {
        let rank = ranks.entry(&i.concept).or_default();
        *rank += 1;
        if *rank <= MISCONCEPTION_RESOLUTION_WINDOW && !i.misconception_type.is_empty() {
            active.insert((i.concept.clone(), i.misconception_type.clone()));
        }
    }
    let mut out: Vec<MisconceptionGroup> = groups
        .into_values()
        .map(|mut g| {
            g.status = if active.contains(&(g.concept.clone(), g.misconception_type.clone())) {
                "active".into()
            } else {
                "resolved".into()
            };
            g
        })
        .collect();
    out.sort_by_key(|g| std::cmp::Reverse(g.count));
    out
}

/// First active misconception group of a concept.
pub fn first_active_misconception(
    interactions: &[Interaction],
    concept: &str,
) -> Option<MisconceptionGroup> {
    let filter = BTreeSet::from([concept.to_string()]);
    misconception_groups(interactions, Some(&filter))
        .into_iter()
        .find(|g| g.status == "active")
}

/// An interaction with the `before_json` of its first pedagogical snapshot.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct HistoryRow {
    /// Interaction.
    pub interaction: Interaction,
    /// Snapshot before state (`None` for legacy rows without snapshot).
    pub before_json: Option<String>,
}

fn prior_mastery(before: &str) -> Result<Option<f64>, ()> {
    use serde_json::Value;
    let value: Value = serde_json::from_str(before).map_err(|_| ())?;
    let object = match value {
        Value::Null => return Ok(None),
        Value::Object(o) => o,
        _ => return Err(()),
    };
    let field = object.get("p_mastery").or_else(|| {
        object
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("p_mastery"))
            .map(|(_, v)| v)
    });
    match field {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Number(n)) => n.as_f64().map(Some).ok_or(()),
        Some(_) => Err(()),
    }
}

/// Activity counts of the `limit` most recent interactions of a concept
/// (<= 0 or 0: 50) and the streak of interactions whose prior estimate was
/// above the routing threshold (success for legacy rows).
pub fn action_history(rows: &[HistoryRow], concept: &str, limit: usize) -> ActionHistory {
    let limit = if limit == 0 {
        ACTION_HISTORY_LIMIT
    } else {
        limit
    };
    let mut ordered: Vec<&HistoryRow> = rows
        .iter()
        .filter(|r| r.interaction.concept == concept)
        .collect();
    ordered.sort_by(|a, b| {
        b.interaction
            .created_at
            .cmp(&a.interaction.created_at)
            .then(b.interaction.id.cmp(&a.interaction.id))
    });
    let mut h = ActionHistory::default();
    let mut live = true;
    for row in ordered.into_iter().take(limit) {
        match row.interaction.activity_type {
            ActivityType::MasteryChallenge => h.mastery_challenge_count += 1,
            ActivityType::FeynmanPrompt => h.feynman_count += 1,
            ActivityType::TransferProbe => h.transfer_count += 1,
            _ => {}
        }
        if live {
            let above = match &row.before_json {
                None => row.interaction.success,
                Some(b) => matches!(prior_mastery(b), Ok(Some(p)) if p >= mastery_bkt()),
            };
            if above {
                h.interactions_above_bkt += 1;
            } else {
                live = false;
            }
        }
    }
    h
}

fn linked_evaluated_attempt<'a>(
    i: &Interaction,
    attempts: &'a BTreeMap<&str, &AssessmentAttempt>,
) -> Option<&'a AssessmentAttempt> {
    let a = attempts.get(i.assessment_attempt_id.as_str())?;
    (a.learner_id == i.learner_id
        && a.domain_id == i.domain_id
        && a.concept_id == i.concept
        && a.activity_type == i.activity_type
        && a.status == AssessmentAttemptStatus::Evaluated
        && a.curriculum_invalidated_version == 0
        && a.submitted_at.is_some()
        && a.evaluated_at.is_some())
    .then_some(*a)
}

fn qualified(
    i: &Interaction,
    since: DateTime<Utc>,
    attempts: &BTreeMap<&str, &AssessmentAttempt>,
) -> bool {
    i.created_at >= since
        && i.activity_type == ActivityType::DiagnosticAssessment
        && i.hints_requested == 0
        && linked_evaluated_attempt(i, attempts).is_some()
}

fn attempt_index(attempts: &[AssessmentAttempt]) -> BTreeMap<&str, &AssessmentAttempt> {
    attempts
        .iter()
        .filter(|a| !a.id.is_empty())
        .map(|a| (a.id.as_str(), a))
        .collect()
}

/// Qualified diagnostic observations since `since` (the DIAGNOSTIC phase
/// start), oldest first: hint-free DIAGNOSTIC_ASSESSMENT interactions
/// linked to a matching evaluated attempt. A zero `since` yields none.
pub fn qualified_diagnostic_observations(
    interactions: &[Interaction],
    attempts: &[AssessmentAttempt],
    since: DateTime<Utc>,
) -> Vec<DiagnosticObservation> {
    if go::is_zero(&since) {
        return Vec::new();
    }
    let index = attempt_index(attempts);
    let mut rows: Vec<&Interaction> = interactions
        .iter()
        .filter(|i| qualified(i, since, &index))
        .collect();
    rows.sort_by(|a, b| a.created_at.cmp(&b.created_at).then(a.id.cmp(&b.id)));
    rows.into_iter()
        .map(|i| DiagnosticObservation {
            concept: i.concept.clone(),
            success: i.success,
            observed_at: i.created_at,
        })
        .collect()
}

/// Concepts with any interaction that is not a qualified diagnostic of
/// the current placement, sorted.
pub fn concepts_with_non_placement_evidence(
    interactions: &[Interaction],
    attempts: &[AssessmentAttempt],
    since: DateTime<Utc>,
) -> BTreeSet<String> {
    let index = attempt_index(attempts);
    interactions
        .iter()
        .filter(|i| !qualified(i, since, &index))
        .map(|i| i.concept.clone())
        .collect()
}

/// Session start for the OVERLOAD alert: the open (non-idle) session's
/// start, else the earliest session-less interaction of the last 2 hours,
/// else `now`.
pub fn session_start(
    open_session_started_at: Option<DateTime<Utc>>,
    interactions: &[Interaction],
    now: DateTime<Utc>,
) -> DateTime<Utc> {
    if let Some(started) = open_session_started_at {
        return started;
    }
    let cutoff = go::add_nanos(&now, -LEGACY_SESSION_WINDOW_NANOS);
    interactions
        .iter()
        .filter(|i| i.session_id.is_empty() && i.created_at > cutoff)
        .map(|i| i.created_at)
        .min()
        .unwrap_or(now)
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::{TimeDelta, TimeZone};

    fn t(min: i64) -> DateTime<Utc> {
        Utc.with_ymd_and_hms(2026, 1, 1, 12, 0, 0).unwrap() + TimeDelta::minutes(min)
    }

    fn i(id: i64, concept: &str, min: i64, success: bool, misc: &str) -> Interaction {
        Interaction {
            id,
            learner_id: "l".into(),
            domain_id: "d".into(),
            concept: concept.into(),
            activity_type: ActivityType::Practice,
            success,
            misconception_type: misc.into(),
            created_at: t(min),
            ..Default::default()
        }
    }

    #[test]
    fn misconception_resolves_after_three_clean_interactions() {
        let mut rows = vec![
            i(1, "a", 0, false, "m"),
            i(2, "a", 1, true, ""),
            i(3, "a", 2, true, ""),
        ];
        let concepts = vec!["a".to_string()];
        assert_eq!(
            active_misconceptions(&rows, &concepts).get("a"),
            Some(&true)
        );
        rows.push(i(4, "a", 3, true, ""));
        assert!(active_misconceptions(&rows, &concepts).is_empty());
        let groups = misconception_groups(&rows, None);
        assert_eq!(groups.len(), 1);
        assert_eq!(groups[0].status, "resolved");
        assert!(first_active_misconception(&rows, "a").is_none());
    }

    #[test]
    fn recent_concepts_dedupes_newest_first() {
        let rows = vec![
            i(1, "a", 0, true, ""),
            i(2, "b", 1, true, ""),
            i(3, "a", 2, true, ""),
        ];
        assert_eq!(recent_concepts(&rows, 20), vec!["a", "b"]);
        assert_eq!(recent_interactions(&rows, 1)[0].id, 3);
    }

    #[test]
    fn action_history_streak_uses_snapshot_prior() {
        let mut mc = i(3, "a", 2, true, "");
        mc.activity_type = ActivityType::MasteryChallenge;
        let rows = vec![
            HistoryRow {
                interaction: i(1, "a", 0, true, ""),
                before_json: None,
            },
            HistoryRow {
                interaction: i(2, "a", 1, true, ""),
                before_json: Some(r#"{"p_mastery":0.5}"#.into()),
            },
            HistoryRow {
                interaction: mc,
                before_json: Some(r#"{"p_mastery":0.9}"#.into()),
            },
        ];
        let h = action_history(&rows, "a", 0);
        assert_eq!(h.mastery_challenge_count, 1);
        assert_eq!(h.interactions_above_bkt, 1);
    }

    #[test]
    fn session_start_prefers_open_session_then_legacy_window() {
        let now = t(200);
        let rows = vec![
            i(1, "a", 0, true, ""),
            i(2, "a", 150, true, ""),
            i(3, "a", 190, true, ""),
        ];
        assert_eq!(session_start(Some(t(5)), &rows, now), t(5));
        assert_eq!(session_start(None, &rows, now), t(150));
        assert_eq!(session_start(None, &[], now), now);
    }
}
