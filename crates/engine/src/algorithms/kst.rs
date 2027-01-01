// SPDX-License-Identifier: MIT

//! Knowledge Space Theory frontier.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use super::mastery_kst;
use crate::go;

/// A prerequisite graph for the KST frontier.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct KstGraph {
    /// Concepts in order.
    #[serde(deserialize_with = "go::null_default")]
    pub concepts: Vec<String>,
    /// Concept -> prerequisites.
    #[serde(deserialize_with = "go::null_default")]
    pub prerequisites: BTreeMap<String, Vec<String>>,
}

fn mastery_of(mastery: &BTreeMap<String, f64>, concept: &str) -> f64 {
    mastery.get(concept).copied().unwrap_or(0.0)
}

/// Concepts below [`mastery_kst`] whose prerequisites all reach it, in graph
/// order. Missing mastery counts as 0.
pub fn compute_frontier(graph: &KstGraph, mastery: &BTreeMap<String, f64>) -> Vec<String> {
    let threshold = mastery_kst();
    let mut frontier = Vec::new();
    for concept in &graph.concepts {
        if mastery_of(mastery, concept) >= threshold {
            continue;
        }
        let all_met = graph
            .prerequisites
            .get(concept)
            .map(|p| p.iter().all(|pre| !(mastery_of(mastery, pre) < threshold)))
            .unwrap_or(true);
        if all_met {
            frontier.push(concept.clone());
        }
    }
    frontier
}

/// "done", "locked" or "current" for one concept.
pub fn concept_status(
    graph: &KstGraph,
    mastery: &BTreeMap<String, f64>,
    concept: &str,
) -> &'static str {
    let threshold = mastery_kst();
    if mastery_of(mastery, concept) >= threshold {
        return "done";
    }
    if let Some(prereqs) = graph.prerequisites.get(concept) {
        for prereq in prereqs {
            if mastery_of(mastery, prereq) < threshold {
                return "locked";
            }
        }
    }
    "current"
}

#[cfg(test)]
mod tests {
    use super::*;

    fn graph(concepts: &[&str], prereqs: &[(&str, &[&str])]) -> KstGraph {
        KstGraph {
            concepts: concepts.iter().map(|s| s.to_string()).collect(),
            prerequisites: prereqs
                .iter()
                .map(|(k, v)| (k.to_string(), v.iter().map(|s| s.to_string()).collect()))
                .collect(),
        }
    }

    fn mastery(values: &[(&str, f64)]) -> BTreeMap<String, f64> {
        values.iter().map(|(k, v)| (k.to_string(), *v)).collect()
    }

    #[test]
    fn frontier() {
        let g = graph(
            &["A", "B", "C", "D"],
            &[("B", &["A"]), ("C", &["A", "B"]), ("D", &["C"])],
        );
        let mut m = mastery(&[("A", 0.9), ("B", 0.1), ("C", 0.0), ("D", 0.0)]);
        assert_eq!(compute_frontier(&g, &m), vec!["B"]);
        m.insert("B".into(), 0.85);
        assert_eq!(compute_frontier(&g, &m), vec!["C"]);
        let m = mastery(&[("A", 0.1), ("B", 0.1), ("C", 0.0), ("D", 0.0)]);
        assert_eq!(compute_frontier(&g, &m), vec!["A"]);
    }

    #[test]
    fn status() {
        let g = graph(&["A", "B", "C"], &[("B", &["A"]), ("C", &["B"])]);
        let m = mastery(&[("A", 0.85), ("B", 0.5), ("C", 0.0)]);
        assert_eq!(concept_status(&g, &m, "A"), "done");
        assert_eq!(concept_status(&g, &m, "B"), "current");
        assert_eq!(concept_status(&g, &m, "C"), "locked");
    }
}
