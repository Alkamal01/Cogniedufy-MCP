// SPDX-License-Identifier: MIT

use std::collections::{BTreeMap, BTreeSet};

use super::{AssessmentError, decode_document, err};
use crate::go::trim_space;
use crate::models::{CurriculumConceptStatus, CurriculumFinding, CurriculumSnapshot};

/// Outcome of [`validate_curriculum_findings`].
#[derive(Clone, Debug, PartialEq)]
pub struct CurriculumReviewCoverage {
    /// Findings sorted by (concept, aspect, related concept).
    pub findings: Vec<CurriculumFinding>,
    /// partial_opinion, complete_opinion or changes_requested.
    pub disposition: String,
    /// Expected sections reviewed (not "not_assessed").
    pub reviewed: usize,
    /// Expected sections.
    pub total: usize,
}

fn key(concept: &str, aspect: &str, related: &str) -> String {
    format!("{concept}\u{0}{aspect}\u{0}{related}")
}

/// Measures explicit review coverage of a curriculum snapshot; it cannot
/// verify semantic truth or certify the reviewer.
pub fn validate_curriculum_findings(
    snapshot: Option<&CurriculumSnapshot>,
    raw: &str,
) -> Result<CurriculumReviewCoverage, AssessmentError> {
    let findings: Option<Vec<CurriculumFinding>> =
        decode_document::<Option<Vec<CurriculumFinding>>>(raw)
            .ok()
            .flatten();
    let (Some(snapshot), Some(mut findings)) = (snapshot, findings) else {
        return err("invalid curriculum findings");
    };
    if findings.is_empty() || findings.len() > 1000 {
        return err("invalid curriculum findings");
    }
    let mut concepts: BTreeSet<&str> = BTreeSet::new();
    let mut keys: BTreeMap<&str, &str> = BTreeMap::new();
    let mut expected: BTreeSet<String> = BTreeSet::new();
    for c in &snapshot.concepts {
        if c.status != CurriculumConceptStatus::Active {
            continue;
        }
        concepts.insert(&c.id);
        keys.insert(&c.key, &c.id);
        for aspect in ["definition", "outcomes", "criteria"] {
            expected.insert(key(&c.id, aspect, ""));
        }
    }
    for (target, prerequisites) in &snapshot.graph.prerequisites {
        for prerequisite in prerequisites {
            let t = keys.get(target.as_str()).copied().unwrap_or("");
            let p = keys.get(prerequisite.as_str()).copied().unwrap_or("");
            if !t.is_empty() && !p.is_empty() {
                expected.insert(key(t, "prerequisite", p));
            }
        }
    }
    let mut seen: BTreeSet<String> = BTreeSet::new();
    let mut reviewed = 0;
    let mut needs_revision = false;
    for f in &findings {
        if !concepts.contains(f.concept_id.as_str())
            || trim_space(&f.rationale).is_empty()
            || f.rationale.len() > 2000
            || !matches!(
                f.judgment.as_str(),
                "adequate" | "needs_revision" | "not_assessed"
            )
        {
            return err("invalid finding scope or judgment");
        }
        let k = key(&f.concept_id, &f.aspect, &f.related_concept_id);
        if !seen.insert(k.clone()) {
            return err("duplicate curriculum finding");
        }
        match f.aspect.as_str() {
            "definition" | "outcomes" | "criteria" => {
                if !f.related_concept_id.is_empty() {
                    return err("unexpected related concept");
                }
            }
            "prerequisite" => {
                if !concepts.contains(f.related_concept_id.as_str())
                    || f.related_concept_id == f.concept_id
                    || (!expected.contains(&k) && f.judgment != "needs_revision")
                {
                    return err("invalid prerequisite finding");
                }
            }
            _ => return err("unknown review aspect"),
        }
        if expected.contains(&k) && f.judgment != "not_assessed" {
            reviewed += 1;
        }
        needs_revision = needs_revision || f.judgment == "needs_revision";
    }
    let mut disposition = "partial_opinion";
    if reviewed == expected.len() {
        disposition = "complete_opinion";
    }
    if needs_revision {
        disposition = "changes_requested";
    }
    findings.sort_by(|a, b| {
        key(&a.concept_id, &a.aspect, &a.related_concept_id).cmp(&key(
            &b.concept_id,
            &b.aspect,
            &b.related_concept_id,
        ))
    });
    Ok(CurriculumReviewCoverage {
        findings,
        disposition: disposition.to_string(),
        reviewed,
        total: expected.len(),
    })
}
