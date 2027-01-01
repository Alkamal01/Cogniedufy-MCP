// SPDX-License-Identifier: MIT

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use serde::{Deserialize, Serialize};

use crate::algorithms::{BktState, bkt_observe};
use crate::models::{ConceptState, DiagnosticObservation, KnowledgeSpace, bkt_reference_params};

/// Uninformative starting estimate of a concept during placement.
pub const PLACEMENT_PRIOR: f64 = 0.5;
/// Lower edge of the ambiguous band.
pub const PLACEMENT_LOWER_BOUND: f64 = 0.15;
/// Upper edge of the ambiguous band.
pub const PLACEMENT_UPPER_BOUND: f64 = 0.85;
/// Direct diagnostic items per concept.
pub const PLACEMENT_MAX_ITEMS_PER_CONCEPT: i64 = 2;
/// Default qualified-item budget of one DIAGNOSTIC phase.
pub const DEFAULT_DIAGNOSTIC_ITEM_BUDGET: i64 = 12;

/// Placement state of one concept.
#[derive(Clone, Copy, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct PlacementEstimate {
    /// Current estimate.
    pub estimate: f64,
    /// Direct items applied.
    pub direct_items: i64,
    /// Propagated observations applied.
    pub propagated_items: i64,
    /// Longest prerequisite chain below the concept.
    pub depth: i64,
    /// Stored P(L) is not finite.
    pub unplaceable: bool,
}

impl PlacementEstimate {
    /// Any direct or propagated observation.
    pub fn observed(&self) -> bool {
        self.direct_items + self.propagated_items > 0
    }

    /// No longer needs testing.
    pub fn classified(&self) -> bool {
        if self.direct_items >= PLACEMENT_MAX_ITEMS_PER_CONCEPT {
            return true;
        }
        self.observed()
            && (self.estimate <= PLACEMENT_LOWER_BOUND || self.estimate >= PLACEMENT_UPPER_BOUND)
    }
}

/// Replayed adaptive placement over one domain graph.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Placement {
    /// One estimate per graph concept.
    pub concepts: BTreeMap<String, PlacementEstimate>,
    /// Direct observations applied.
    pub items: i64,
    /// Item budget (<= 0: unbounded).
    pub budget: i64,
    #[serde(skip)]
    ancestors: BTreeMap<String, Vec<String>>,
    #[serde(skip)]
    descendants: BTreeMap<String, Vec<String>>,
}

impl Placement {
    /// Rebuilds the placement from qualified diagnostic observations, oldest
    /// first. `states` supplies the current slip/guess of each concept.
    pub fn replay(
        graph: &KnowledgeSpace,
        states: &BTreeMap<String, ConceptState>,
        observations: &[DiagnosticObservation],
        budget: i64,
    ) -> Placement {
        let (ancestors, descendants) = prerequisite_closure(graph);
        let depths = prerequisite_depths(graph);
        let mut p = Placement {
            budget,
            ..Default::default()
        };
        for concept in &graph.concepts {
            p.concepts.insert(
                concept.clone(),
                PlacementEstimate {
                    estimate: PLACEMENT_PRIOR,
                    depth: depths.get(concept).copied().unwrap_or(0),
                    unplaceable: unplaceable_state(states.get(concept)),
                    ..Default::default()
                },
            );
        }
        p.ancestors = ancestors;
        p.descendants = descendants;
        for obs in observations {
            match p.concepts.get(&obs.concept) {
                Some(e) if e.direct_items < PLACEMENT_MAX_ITEMS_PER_CONCEPT => {}
                _ => continue,
            }
            p.items += 1;
            p.observe(&obs.concept, obs.success, states, true);
            let targets = if obs.success {
                p.ancestors.get(&obs.concept).cloned().unwrap_or_default()
            } else {
                p.descendants.get(&obs.concept).cloned().unwrap_or_default()
            };
            for target in targets {
                p.observe(&target, obs.success, states, false);
            }
        }
        p
    }

    fn observe(
        &mut self,
        concept: &str,
        success: bool,
        states: &BTreeMap<String, ConceptState>,
        direct: bool,
    ) {
        let (slip, guess) = placement_observation_params(states.get(concept));
        let Some(estimate) = self.concepts.get_mut(concept) else {
            return;
        };
        estimate.estimate = bkt_observe(
            BktState {
                p_mastery: estimate.estimate,
                p_slip: slip,
                p_guess: guess,
                ..Default::default()
            },
            success,
        )
        .p_mastery;
        if direct {
            estimate.direct_items += 1;
        } else {
            estimate.propagated_items += 1;
        }
    }

    /// Placeable concepts still to place, sorted by name.
    pub fn unclassified(&self) -> Vec<String> {
        self.concepts
            .iter()
            .filter(|(_, e)| !e.unplaceable && !e.classified())
            .map(|(c, _)| c.clone())
            .collect()
    }

    /// Item budget spent.
    pub fn budget_reached(&self) -> bool {
        self.budget > 0 && self.items >= self.budget
    }

    /// The placement can stop.
    pub fn complete(&self) -> bool {
        self.budget_reached() || self.unclassified().is_empty()
    }

    /// Next concept to test among admitted unclassified concepts (`None`
    /// admits all): lower median depth, then widest unclassified reach, then
    /// lexical order. Returns `(concept, rationale)`.
    pub fn next_concept(&self, allowed: Option<&BTreeSet<String>>) -> Option<(String, String)> {
        if self.budget_reached() {
            return None;
        }
        let unclassified = self.unclassified();
        let open: BTreeSet<&String> = unclassified.iter().collect();
        let mut candidates: Vec<&String> = unclassified
            .iter()
            .filter(|c| allowed.is_none_or(|a| a.contains(*c)))
            .collect();
        if candidates.is_empty() {
            return None;
        }
        candidates.sort_by(|a, b| {
            self.concepts[*a]
                .depth
                .cmp(&self.concepts[*b].depth)
                .then_with(|| a.cmp(b))
        });
        let median_depth = self.concepts[candidates[(candidates.len() - 1) / 2]].depth;
        let mut best = String::new();
        let mut best_reach: i64 = -1;
        for concept in &candidates {
            if self.concepts[*concept].depth != median_depth {
                continue;
            }
            let count = |m: &BTreeMap<String, Vec<String>>| {
                m.get(*concept)
                    .map(|v| v.iter().filter(|r| open.contains(r)).count())
                    .unwrap_or(0) as i64
            };
            let reach = count(&self.ancestors) + count(&self.descendants);
            if reach > best_reach {
                best = (*concept).clone();
                best_reach = reach;
            }
        }
        let rationale = format!(
            "adaptive placement: median depth {} among {} unclassified concepts, outcome reaches {} unclassified relatives (items {}/{})",
            median_depth,
            candidates.len(),
            best_reach,
            self.items,
            placement_budget_label(self.budget)
        );
        Some((best, rationale))
    }

    /// Estimate of every observed concept not listed in `foreign`.
    pub fn persistable_estimates(&self, foreign: &BTreeSet<String>) -> BTreeMap<String, f64> {
        self.concepts
            .iter()
            .filter(|(c, e)| e.observed() && !foreign.contains(*c))
            .map(|(c, e)| (c.clone(), e.estimate))
            .collect()
    }
}

fn placement_budget_label(budget: i64) -> String {
    if budget <= 0 {
        return "unbounded".to_string();
    }
    budget.to_string()
}

fn placement_observation_params(cs: Option<&ConceptState>) -> (f64, f64) {
    let reference = bkt_reference_params();
    let Some(cs) = cs else {
        return (reference.p_slip, reference.p_guess);
    };
    if valid_observation_probability(cs.p_slip)
        && valid_observation_probability(cs.p_guess)
        && cs.p_slip + cs.p_guess < 1.0
    {
        return (cs.p_slip, cs.p_guess);
    }
    (reference.p_slip, reference.p_guess)
}

fn valid_observation_probability(v: f64) -> bool {
    !v.is_nan() && v > 0.0 && v < 1.0
}

fn unplaceable_state(cs: Option<&ConceptState>) -> bool {
    cs.is_some_and(|cs| !cs.p_mastery.is_finite())
}

type Relatives = BTreeMap<String, Vec<String>>;

/// Transitive prerequisites and dependents of every graph concept, sorted.
pub(crate) fn prerequisite_closure(graph: &KnowledgeSpace) -> (Relatives, Relatives) {
    let in_graph: BTreeSet<&String> = graph.concepts.iter().collect();
    let mut parents: Relatives = BTreeMap::new();
    let mut children: Relatives = BTreeMap::new();
    for (concept, prereqs) in &graph.prerequisites {
        if !in_graph.contains(concept) {
            continue;
        }
        for prereq in prereqs {
            if !in_graph.contains(prereq) || prereq == concept {
                continue;
            }
            parents
                .entry(concept.clone())
                .or_default()
                .push(prereq.clone());
            children
                .entry(prereq.clone())
                .or_default()
                .push(concept.clone());
        }
    }
    let walk = |start: &String, next: &Relatives| -> Vec<String> {
        let mut seen: BTreeSet<String> = BTreeSet::from([start.clone()]);
        let mut queue: VecDeque<String> = next.get(start).cloned().unwrap_or_default().into();
        let mut out = Vec::new();
        while let Some(current) = queue.pop_front() {
            if !seen.insert(current.clone()) {
                continue;
            }
            out.push(current.clone());
            queue.extend(next.get(&current).cloned().unwrap_or_default());
        }
        out.sort();
        out
    };
    let mut ancestors = BTreeMap::new();
    let mut descendants = BTreeMap::new();
    for concept in &graph.concepts {
        ancestors.insert(concept.clone(), walk(concept, &parents));
        descendants.insert(concept.clone(), walk(concept, &children));
    }
    (ancestors, descendants)
}

/// Longest prerequisite chain below each concept (roots: 0; cycles add none).
pub(crate) fn prerequisite_depths(graph: &KnowledgeSpace) -> BTreeMap<String, i64> {
    fn depth(
        concept: &str,
        graph: &KnowledgeSpace,
        in_graph: &BTreeSet<&String>,
        depths: &mut BTreeMap<String, i64>,
        visiting: &mut BTreeSet<String>,
    ) -> i64 {
        if let Some(d) = depths.get(concept) {
            return *d;
        }
        if visiting.contains(concept) {
            return -1;
        }
        visiting.insert(concept.to_string());
        let mut best = 0;
        if let Some(prereqs) = graph.prerequisites.get(concept) {
            for prereq in prereqs {
                if !in_graph.contains(prereq) || prereq == concept {
                    continue;
                }
                let d = depth(prereq, graph, in_graph, depths, visiting);
                if d >= 0 && d + 1 > best {
                    best = d + 1;
                }
            }
        }
        visiting.remove(concept);
        depths.insert(concept.to_string(), best);
        best
    }
    let in_graph: BTreeSet<&String> = graph.concepts.iter().collect();
    let mut depths = BTreeMap::new();
    let mut visiting = BTreeSet::new();
    for concept in &graph.concepts {
        depth(concept, graph, &in_graph, &mut depths, &mut visiting);
    }
    depths
}

/// Placement estimates to persist after an attempt-linked diagnostic
/// (Go `ApplyPlacementEstimates` without the writes): `None` outside
/// DIAGNOSTIC or without a phase start. The host writes P(L) only, for each
/// returned concept whose stored value differs, in sorted order.
pub fn placement_estimates_for_domain(
    domain: &crate::models::Domain,
    states: &BTreeMap<String, ConceptState>,
    observations: &[DiagnosticObservation],
    foreign: &BTreeSet<String>,
    cfg: &super::PhaseConfig,
) -> Option<BTreeMap<String, f64>> {
    if domain.id.is_empty()
        || domain.phase != crate::models::Phase::Diagnostic
        || crate::go::is_zero(&domain.phase_changed_at)
    {
        return None;
    }
    let placement = Placement::replay(&domain.graph, states, observations, cfg.n_diagnostic_max);
    Some(placement.persistable_estimates(foreign))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn graph() -> KnowledgeSpace {
        KnowledgeSpace {
            concepts: vec!["a".into(), "b".into(), "c".into()],
            prerequisites: BTreeMap::from([
                ("b".into(), vec!["a".into()]),
                ("c".into(), vec!["b".into()]),
            ]),
        }
    }

    fn obs(c: &str, success: bool) -> DiagnosticObservation {
        DiagnosticObservation {
            concept: c.into(),
            success,
            observed_at: crate::go::zero_time(),
        }
    }

    #[test]
    fn prior_and_one_item_moves() {
        let p = Placement::replay(&graph(), &BTreeMap::new(), &[obs("b", true)], 12);
        assert!((p.concepts["b"].estimate - 0.818_181_818_181_818_2).abs() < 1e-12);
        assert_eq!(p.concepts["a"].propagated_items, 1);
        assert_eq!(p.concepts["c"].propagated_items, 0);
        let p = Placement::replay(&graph(), &BTreeMap::new(), &[obs("b", false)], 12);
        assert!(p.concepts["b"].classified() && p.concepts["c"].classified());
    }

    #[test]
    fn next_concept_uses_median_depth() {
        let p = Placement::replay(&graph(), &BTreeMap::new(), &[], 12);
        let (c, rationale) = p.next_concept(None).unwrap();
        assert_eq!(c, "b");
        assert!(rationale.contains("median depth 1 among 3"));
    }

    #[test]
    fn cap_per_concept_and_budget() {
        let p = Placement::replay(
            &graph(),
            &BTreeMap::new(),
            &[obs("b", true), obs("b", true), obs("b", true)],
            2,
        );
        assert_eq!(p.items, 2);
        assert!(p.budget_reached() && p.complete());
    }
}
