//! Collective statistics and collective BKT weights, computed on the hub
//! from the last shared report of each consenting learner.
//!
//! Statistics mirror Go `db/statistics.go`:
//! - a cell (mean/median mastery) is published only with at least
//!   [`MINIMUM_CONTRIBUTORS`] learners, otherwise every field is `null`
//!   with status `insufficient_data`;
//! - the cohort is "open" only when its overall cell is published; a closed
//!   cohort publishes no concept cell, no participant count and no badge
//!   count;
//! - holder counts (completed learners, badge holders) use complementary
//!   suppression: shown only when neither the holders nor the non-holders
//!   are a non-empty group smaller than the threshold.
//!
//! Weights mirror Go `db/collective_weights.go` and
//! `docs/institution-phase-7.md`: per concept, at least 30 distinct learners
//! each with at least 5 admissible observations; parameter = median of the
//! learners' independent estimates, clamped to `[0.01, 0.5]`; a new version
//! only when some parameter moves at least 0.01, and never more than 0.02
//! per version.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

use crate::model::{
    BadgeKind, BktParams, COLLECTIVE_WEIGHTS_POLICY_VERSION, CollectiveWeights, ConceptWeight,
    MINIMUM_CONTRIBUTORS, ProgressReport, STATISTICS_POLICY_VERSION,
};

/// Minimum distinct learners for a concept weight (Go `CollectiveWeightMinContributors`).
pub const COLLECTIVE_MIN_CONTRIBUTORS: usize = 30;
/// Minimum admissible observations per learner (Go `CollectiveWeightMinObservations`).
pub const COLLECTIVE_MIN_OBSERVATIONS: u32 = 5;
/// Hysteresis (Go `CollectiveWeightMinChange`).
pub const COLLECTIVE_MIN_CHANGE: f64 = 0.01;
/// Step cap (Go `CollectiveWeightMaxStep`).
pub const COLLECTIVE_MAX_STEP: f64 = 0.02;
/// Lower bound (Go `CollectiveParamMin`).
pub const COLLECTIVE_PARAM_MIN: f64 = 0.01;
/// Upper bound (Go `CollectiveParamMax`).
pub const COLLECTIVE_PARAM_MAX: f64 = 0.5;

/// Availability of a statistic.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StatStatus {
    /// Published.
    Available,
    /// Suppressed below the threshold.
    InsufficientData,
}

/// A possibly suppressed count.
#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
pub struct StatInt {
    /// Value, `null` when suppressed.
    pub value: Option<usize>,
    /// Status.
    pub status: StatStatus,
}

/// A possibly suppressed real value.
#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
pub struct StatFloat {
    /// Value, `null` when suppressed.
    pub value: Option<f64>,
    /// Status.
    pub status: StatStatus,
}

impl StatInt {
    fn of(v: Option<usize>) -> Self {
        StatInt {
            value: v,
            status: if v.is_some() {
                StatStatus::Available
            } else {
                StatStatus::InsufficientData
            },
        }
    }
}

impl StatFloat {
    fn of(v: Option<f64>) -> Self {
        StatFloat {
            value: v,
            status: if v.is_some() {
                StatStatus::Available
            } else {
                StatStatus::InsufficientData
            },
        }
    }
}

/// Statistics of one concept.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ConceptStatistics {
    /// Concept.
    pub concept_id: String,
    /// Learners with at least one observation.
    pub observed_learners: StatInt,
    /// Mean mastery.
    pub mean_mastery: StatFloat,
    /// Median mastery.
    pub median_mastery: StatFloat,
}

/// Holder count of one badge kind.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct BadgeStatistics {
    /// Kind.
    pub kind: BadgeKind,
    /// Retention days (0 unless retention).
    pub retention_days: u32,
    /// Distinct learners holding it.
    pub learners: StatInt,
}

/// k-anonymous statistics of one cohort.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct CohortStatistics {
    /// Cohort.
    pub cohort_id: String,
    /// Policy version.
    pub policy_version: String,
    /// Computation time.
    pub computed_at: DateTime<Utc>,
    /// Threshold applied.
    pub minimum_contributors: usize,
    /// `available` when the cohort is open, else `insufficient_data`.
    pub status: StatStatus,
    /// Learners contributing to the overall cell.
    pub contributors: StatInt,
    /// Consenting learners with a shared report.
    pub participants: StatInt,
    /// Learners who completed the formation.
    pub completed_learners: StatInt,
    /// Mean of per-learner mean mastery.
    pub mean_mastery: StatFloat,
    /// Median of per-learner mean mastery.
    pub median_mastery: StatFloat,
    /// Per-concept cells.
    pub concepts: Vec<ConceptStatistics>,
    /// Badge holder counts.
    pub badges: Vec<BadgeStatistics>,
}

/// A non-empty group below the disclosure threshold (Go `smallStatisticsGroup`).
pub fn small_group(n: usize) -> bool {
    n > 0 && n < MINIMUM_CONTRIBUTORS
}

/// Complementary suppression (Go `holdersVisible`).
pub fn holders_visible(holders: usize, total: usize) -> bool {
    !small_group(holders) && !small_group(total.saturating_sub(holders))
}

fn mean(values: &[f64]) -> f64 {
    values.iter().sum::<f64>() / values.len() as f64
}

/// Median (Go `medianOf`): average of the two middle values for even sizes.
pub fn median(values: &[f64]) -> f64 {
    let mut sorted = values.to_vec();
    sorted.sort_by(f64::total_cmp);
    let n = sorted.len();
    if n % 2 == 1 {
        sorted[n / 2]
    } else {
        (sorted[n / 2 - 1] + sorted[n / 2]) / 2.0
    }
}

struct Cell {
    count: Option<usize>,
    mean: Option<f64>,
    median: Option<f64>,
}

/// All-null below the threshold (Go `masteryCell`).
fn mastery_cell(values: &[f64]) -> Cell {
    if values.len() < MINIMUM_CONTRIBUTORS {
        return Cell {
            count: None,
            mean: None,
            median: None,
        };
    }
    Cell {
        count: Some(values.len()),
        mean: Some(mean(values)),
        median: Some(median(values)),
    }
}

/// Computes cohort statistics from the last report of each consenting
/// learner. `concepts` lists the formation version's concept keys (cells
/// are produced for each, in order); `reports` holds one report per member.
pub fn cohort_statistics<'a>(
    cohort_id: &str,
    concepts: &[String],
    reports: impl IntoIterator<Item = (&'a str, &'a ProgressReport)>,
    now: DateTime<Utc>,
) -> CohortStatistics {
    let known: BTreeSet<&str> = concepts.iter().map(String::as_str).collect();
    let mut per_concept: BTreeMap<&str, Vec<f64>> = BTreeMap::new();
    let mut learner_means = Vec::new();
    let mut participants = 0usize;
    let mut completed = 0usize;
    let mut holders: BTreeMap<(BadgeKind, u32), BTreeSet<&str>> = BTreeMap::new();
    for (member, report) in reports {
        participants += 1;
        if report.completed {
            completed += 1;
        }
        let mut mine = Vec::new();
        for c in &report.concepts {
            // Same evidence rule as Go: observed concepts only.
            if c.observations == 0
                || !known.contains(c.concept_id.as_str())
                || !c.mastery.is_finite()
            {
                continue;
            }
            let m = c.mastery.clamp(0.0, 1.0);
            per_concept
                .entry(c.concept_id.as_str())
                .or_default()
                .push(m);
            mine.push(m);
        }
        if !mine.is_empty() {
            learner_means.push(mean(&mine));
        }
        for b in &report.badges {
            holders
                .entry((b.kind, b.retention_days))
                .or_default()
                .insert(member);
        }
    }
    let overall = mastery_cell(&learner_means);
    let open = overall.count.is_some();
    let participant_count = open.then_some(participants);
    let completed_count = (open && holders_visible(completed, participants)).then_some(completed);
    let concept_stats = concepts
        .iter()
        .map(|id| {
            let cell = if open {
                mastery_cell(
                    per_concept
                        .get(id.as_str())
                        .map(Vec::as_slice)
                        .unwrap_or(&[]),
                )
            } else {
                Cell {
                    count: None,
                    mean: None,
                    median: None,
                }
            };
            ConceptStatistics {
                concept_id: id.clone(),
                observed_learners: StatInt::of(cell.count),
                mean_mastery: StatFloat::of(cell.mean),
                median_mastery: StatFloat::of(cell.median),
            }
        })
        .collect();
    let badges = [
        (BadgeKind::Mastery, 0),
        (BadgeKind::FormationCompleted, 0),
        (BadgeKind::Retention, 7),
        (BadgeKind::Retention, 30),
        (BadgeKind::Retention, 90),
    ]
    .into_iter()
    .map(|(kind, days)| {
        let n = holders.get(&(kind, days)).map_or(0, BTreeSet::len);
        BadgeStatistics {
            kind,
            retention_days: days,
            learners: StatInt::of((open && holders_visible(n, participants)).then_some(n)),
        }
    })
    .collect();
    CohortStatistics {
        cohort_id: cohort_id.to_owned(),
        policy_version: STATISTICS_POLICY_VERSION.to_owned(),
        computed_at: now,
        minimum_contributors: MINIMUM_CONTRIBUTORS,
        status: if open {
            StatStatus::Available
        } else {
            StatStatus::InsufficientData
        },
        contributors: StatInt::of(overall.count),
        participants: StatInt::of(participant_count),
        completed_learners: StatInt::of(completed_count),
        mean_mastery: StatFloat::of(overall.mean),
        median_mastery: StatFloat::of(overall.median),
        concepts: concept_stats,
        badges,
    }
}

fn clamp_param(v: f64) -> f64 {
    v.clamp(COLLECTIVE_PARAM_MIN, COLLECTIVE_PARAM_MAX)
}

fn step_toward(from: f64, to: f64, max_step: f64) -> f64 {
    from + (to - from).clamp(-max_step, max_step)
}

/// Next collective parameters (Go `nextCollectiveParams`): `None` when the
/// median stays within the hysteresis band of the current parameters.
pub fn next_collective_params(median: BktParams, current: Option<&BktParams>) -> Option<BktParams> {
    let target = BktParams {
        p_learn: clamp_param(median.p_learn),
        p_forget: clamp_param(median.p_forget),
        p_slip: clamp_param(median.p_slip),
        p_guess: clamp_param(median.p_guess),
    };
    let Some(current) = current else {
        return Some(target);
    };
    let moved = (target.p_learn - current.p_learn).abs() >= COLLECTIVE_MIN_CHANGE
        || (target.p_forget - current.p_forget).abs() >= COLLECTIVE_MIN_CHANGE
        || (target.p_slip - current.p_slip).abs() >= COLLECTIVE_MIN_CHANGE
        || (target.p_guess - current.p_guess).abs() >= COLLECTIVE_MIN_CHANGE;
    if !moved {
        return None;
    }
    let s = COLLECTIVE_MAX_STEP;
    Some(BktParams {
        p_learn: clamp_param(step_toward(current.p_learn, target.p_learn, s)),
        p_forget: clamp_param(step_toward(current.p_forget, target.p_forget, s)),
        p_slip: clamp_param(step_toward(current.p_slip, target.p_slip, s)),
        p_guess: clamp_param(step_toward(current.p_guess, target.p_guess, s)),
    })
}

/// Recomputes collective weights of one formation version.
///
/// `reports` are the last shared reports of that version across its
/// cohorts; a learner reporting in several cohorts votes once per concept
/// with their newest report. Returns the next weights file, or `None` when
/// no concept changed. Unchanged concepts keep their previous weight, so
/// the file is a complete, append-only snapshot.
pub fn recompute_collective_weights<'a>(
    institution_id: &str,
    formation_id: &str,
    formation_version: u64,
    concepts: &[String],
    reports: impl IntoIterator<Item = (&'a str, &'a ProgressReport)>,
    current: Option<&CollectiveWeights>,
    now: DateTime<Utc>,
) -> Option<CollectiveWeights> {
    let known: BTreeSet<&str> = concepts.iter().map(String::as_str).collect();
    // concept -> learner -> (generated_at, params)
    let mut votes: BTreeMap<&str, BTreeMap<&str, (DateTime<Utc>, BktParams)>> = BTreeMap::new();
    for (member, report) in reports {
        if report.formation_id != formation_id || report.formation_version != formation_version {
            continue;
        }
        for c in &report.concepts {
            let Some(params) = c.bkt_estimate else {
                continue;
            };
            if c.observations < COLLECTIVE_MIN_OBSERVATIONS
                || !known.contains(c.concept_id.as_str())
            {
                continue;
            }
            if ![
                params.p_learn,
                params.p_forget,
                params.p_slip,
                params.p_guess,
            ]
            .iter()
            .all(|p| p.is_finite() && (0.0..=1.0).contains(p))
            {
                continue;
            }
            let slot = votes.entry(c.concept_id.as_str()).or_default();
            match slot.get(member) {
                Some((at, _)) if *at >= report.generated_at => {}
                _ => {
                    slot.insert(member, (report.generated_at, params));
                }
            }
        }
    }
    let mut by_concept: BTreeMap<String, ConceptWeight> = current
        .map(|w| {
            w.concepts
                .iter()
                .map(|c| (c.concept_id.clone(), c.clone()))
                .collect()
        })
        .unwrap_or_default();
    let mut changed = false;
    for (concept, learners) in votes {
        if learners.len() < COLLECTIVE_MIN_CONTRIBUTORS {
            continue;
        }
        let pick = |f: fn(&BktParams) -> f64| {
            median(&learners.values().map(|(_, p)| f(p)).collect::<Vec<_>>())
        };
        let med = BktParams {
            p_learn: pick(|p| p.p_learn),
            p_forget: pick(|p| p.p_forget),
            p_slip: pick(|p| p.p_slip),
            p_guess: pick(|p| p.p_guess),
        };
        let existing = by_concept.get(concept);
        if let Some(next) = next_collective_params(med, existing.map(|w| &w.params)) {
            let version = existing.map_or(1, |w| w.version + 1);
            by_concept.insert(
                concept.to_owned(),
                ConceptWeight {
                    concept_id: concept.to_owned(),
                    version,
                    contributors: learners.len(),
                    computed_at: now,
                    params: next,
                },
            );
            changed = true;
        }
    }
    if !changed {
        return None;
    }
    Some(CollectiveWeights {
        institution_id: institution_id.to_owned(),
        formation_id: formation_id.to_owned(),
        formation_version,
        version: current.map_or(1, |w| w.version + 1),
        policy_version: COLLECTIVE_WEIGHTS_POLICY_VERSION.to_owned(),
        computed_at: now,
        concepts: by_concept.into_values().collect(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{BadgeSummary, ConceptSummary, Identity};

    fn report(member: usize, masteries: &[(&str, f64, u32)], completed: bool) -> ProgressReport {
        ProgressReport {
            report_id: format!("r{member}"),
            institution_id: "inst".into(),
            learner: Identity::Nostr {
                pubkey: format!("{member:064x}"),
            },
            cohort_id: "c1".into(),
            formation_id: "f1".into(),
            formation_version: 1,
            generated_at: Utc::now(),
            sessions: 3,
            last_session_at: None,
            enrolled_at: Utc::now(),
            completed,
            concepts: masteries
                .iter()
                .map(|(id, m, obs)| ConceptSummary {
                    concept_id: (*id).into(),
                    mastery: *m,
                    observations: *obs,
                    last_reviewed_at: None,
                    bkt_estimate: Some(BktParams {
                        p_learn: 0.3,
                        p_forget: 0.05,
                        p_slip: 0.1,
                        p_guess: 0.2,
                    }),
                })
                .collect(),
            badges: vec![],
        }
    }

    fn ids(n: usize) -> Vec<String> {
        (0..n).map(|i| format!("m{i}")).collect()
    }

    #[test]
    fn four_learners_are_suppressed_five_are_published() {
        let concepts = vec!["a".to_owned(), "b".to_owned()];
        for (n, published) in [(4, false), (5, true)] {
            let reports: Vec<_> = (0..n)
                .map(|i| report(i, &[("a", 0.5, 2), ("b", 0.9, 0)], false))
                .collect();
            let members = ids(n);
            let stats = cohort_statistics(
                "c1",
                &concepts,
                members.iter().map(String::as_str).zip(reports.iter()),
                Utc::now(),
            );
            assert_eq!(stats.mean_mastery.value.is_some(), published, "n={n}");
            assert_eq!(stats.participants.value.is_some(), published);
            assert_eq!(stats.concepts[0].mean_mastery.value.is_some(), published);
            // Concept b has no observations: always suppressed.
            assert_eq!(stats.concepts[1].observed_learners.value, None);
            if published {
                assert_eq!(stats.contributors.value, Some(5));
                assert_eq!(stats.mean_mastery.value, Some(0.5));
            } else {
                assert_eq!(stats.status, StatStatus::InsufficientData);
            }
        }
    }

    #[test]
    fn complementary_suppression_of_holders() {
        assert!(holders_visible(0, 10));
        assert!(!holders_visible(4, 10));
        assert!(holders_visible(5, 10));
        assert!(!holders_visible(6, 10)); // 4 non-holders would be exposed
        assert!(holders_visible(10, 10));
        let concepts = vec!["a".to_owned()];
        let mut reports: Vec<_> = (0..10)
            .map(|i| report(i, &[("a", 0.5, 2)], i < 4))
            .collect();
        for r in reports.iter_mut().take(5) {
            r.badges.push(BadgeSummary {
                kind: BadgeKind::Mastery,
                retention_days: 0,
                concept_id: Some("a".into()),
            });
        }
        let members = ids(10);
        let stats = cohort_statistics(
            "c1",
            &concepts,
            members.iter().map(String::as_str).zip(reports.iter()),
            Utc::now(),
        );
        assert_eq!(stats.completed_learners.value, None);
        assert_eq!(stats.badges[0].learners.value, Some(5));
        assert_eq!(stats.badges[1].learners.value, Some(0));
    }

    fn weight_reports(learners: usize, observations: u32) -> Vec<ProgressReport> {
        (0..learners)
            .map(|i| report(i, &[("a", 0.5, observations)], false))
            .collect()
    }

    fn recompute(
        reports: &[ProgressReport],
        current: Option<&CollectiveWeights>,
    ) -> Option<CollectiveWeights> {
        let members = ids(reports.len());
        recompute_collective_weights(
            "inst",
            "f1",
            1,
            &["a".to_owned()],
            members.iter().map(String::as_str).zip(reports.iter()),
            current,
            Utc::now(),
        )
    }

    #[test]
    fn weights_need_thirty_learners() {
        assert!(recompute(&weight_reports(29, 5), None).is_none());
        let w = recompute(&weight_reports(30, 5), None).unwrap();
        assert_eq!(w.concepts.len(), 1);
        assert_eq!(w.concepts[0].contributors, 30);
        assert_eq!(w.concepts[0].params.p_learn, 0.3);
        assert_eq!(w.policy_version, COLLECTIVE_WEIGHTS_POLICY_VERSION);
    }

    #[test]
    fn weights_need_five_observations_each() {
        assert!(recompute(&weight_reports(40, 4), None).is_none());
        let mut reports = weight_reports(30, 5);
        reports[0].concepts[0].observations = 4;
        assert!(recompute(&reports, None).is_none());
        reports.push(report(99, &[("a", 0.5, 5)], false));
        let members: Vec<String> = (0..31).map(|i| format!("m{i}")).collect();
        let w = recompute_collective_weights(
            "inst",
            "f1",
            1,
            &["a".to_owned()],
            members.iter().map(String::as_str).zip(reports.iter()),
            None,
            Utc::now(),
        )
        .unwrap();
        assert_eq!(w.concepts[0].contributors, 30);
    }

    #[test]
    fn weights_hysteresis_and_step_cap() {
        let first = recompute(&weight_reports(30, 5), None).unwrap();
        // Same median: no new version.
        assert!(recompute(&weight_reports(30, 5), Some(&first)).is_none());
        // A large move is capped at 0.02 per version.
        let mut moved = weight_reports(30, 5);
        for r in &mut moved {
            r.concepts[0].bkt_estimate = Some(BktParams {
                p_learn: 0.45,
                p_forget: 0.05,
                p_slip: 0.1,
                p_guess: 0.2,
            });
        }
        let second = recompute(&moved, Some(&first)).unwrap();
        assert_eq!(second.version, 2);
        assert_eq!(second.concepts[0].version, 2);
        assert!((second.concepts[0].params.p_learn - 0.32).abs() < 1e-12);
        // Clamp to the safe bounds.
        assert_eq!(
            next_collective_params(
                BktParams {
                    p_learn: 0.9,
                    p_forget: 0.0,
                    p_slip: 0.1,
                    p_guess: 0.2
                },
                None
            )
            .unwrap()
            .p_learn,
            0.5
        );
    }

    #[test]
    fn median_is_robust_to_an_outlier() {
        assert_eq!(median(&[0.1, 0.2, 0.3, 0.99]), 0.25);
        assert_eq!(median(&[0.3, 0.1, 0.2]), 0.2);
    }
}
