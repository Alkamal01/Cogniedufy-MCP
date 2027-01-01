// SPDX-License-Identifier: MIT

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use super::KnowledgeSpace;
use crate::go::{self, string_enum};

string_enum! {
    /// Lifecycle of a curriculum concept.
    CurriculumConceptStatus {
        /// Active.
        Active => "active",
        /// Retired.
        Retired => "retired",
    }
}

/// A learning outcome.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct CurriculumOutcome {
    /// Identifier.
    pub id: String,
    /// Statement.
    pub statement: String,
    /// Observable.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub observable: String,
}

/// A success criterion.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct CurriculumCriterion {
    /// Identifier.
    pub id: String,
    /// Description.
    pub description: String,
    /// Evidence.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub evidence: String,
}

/// A curriculum concept (competency).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct CurriculumConcept {
    /// Formation concept identifier.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub formation_concept_id: String,
    /// Stable identifier.
    pub id: String,
    /// Graph key.
    pub key: String,
    /// Label.
    pub label: String,
    /// Description.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub description: String,
    /// unspecified | foundation | intermediate | advanced.
    pub level: String,
    /// Outcomes.
    pub outcomes: Vec<CurriculumOutcome>,
    /// Criteria.
    pub criteria: Vec<CurriculumCriterion>,
    /// Status.
    pub status: CurriculumConceptStatus,
    /// Replacement concepts.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub replaced_by: Vec<String>,
}

/// A versioned curriculum snapshot (the parts used by review validation).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct CurriculumSnapshot {
    /// Domain.
    pub domain_id: String,
    /// Version.
    pub version: i64,
    /// Parent version.
    pub parent_version: i64,
    /// Graph keyed by concept keys.
    pub graph: KnowledgeSpace,
    /// Concepts.
    pub concepts: Vec<CurriculumConcept>,
    /// Author.
    pub created_by: String,
    /// Creation time.
    pub created_at: DateTime<Utc>,
}

impl Default for CurriculumSnapshot {
    fn default() -> Self {
        Self {
            domain_id: String::new(),
            version: 0,
            parent_version: 0,
            graph: KnowledgeSpace::default(),
            concepts: Vec::new(),
            created_by: String::new(),
            created_at: go::zero_time(),
        }
    }
}

/// One finding of a curriculum review.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CurriculumFinding {
    /// Concept identifier.
    #[serde(default)]
    pub concept_id: String,
    /// definition | outcomes | criteria | prerequisite.
    #[serde(default)]
    pub aspect: String,
    /// Related concept for prerequisite findings.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub related_concept_id: String,
    /// adequate | needs_revision | not_assessed.
    #[serde(default)]
    pub judgment: String,
    /// Rationale.
    #[serde(default)]
    pub rationale: String,
}
