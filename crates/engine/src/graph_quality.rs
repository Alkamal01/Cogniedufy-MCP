// SPDX-License-Identifier: MIT

//! Structural quality report of a prerequisite graph.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use serde::{Deserialize, Serialize};

use crate::go::{self, fmt_fixed, quote, string_enum};
use crate::models::KnowledgeSpace;

string_enum! {
    /// Overall graph quality.
    GraphQuality {
        /// No issue.
        Ok => "ok",
        /// Warnings only.
        Warning => "warning",
        /// At least one critical issue.
        Critical => "critical",
    }
}

string_enum! {
    /// Severity of an issue.
    GraphIssueSeverity {
        /// Warning.
        Warning => "warning",
        /// Critical.
        Critical => "critical",
    }
}

/// One graph issue.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct GraphIssue {
    /// Issue type.
    #[serde(rename = "type")]
    pub issue_type: String,
    /// Severity.
    pub severity: GraphIssueSeverity,
    /// Concepts involved, sorted.
    #[serde(
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "go::null_default"
    )]
    pub concepts: Vec<String>,
    /// Message.
    pub message: String,
    /// Suggestion.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub suggestion: String,
}

/// Topology metrics.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct GraphQualityMetrics {
    /// Concepts (with duplicates).
    pub concept_count: i64,
    /// Valid edges.
    pub edge_count: i64,
    /// Concepts without valid prerequisites.
    pub root_count: i64,
    /// Concepts without dependents.
    pub leaf_count: i64,
    /// Longest chain (levels).
    pub max_depth: i64,
    /// Undirected components.
    pub component_count: i64,
    /// Roots that are also leaves.
    pub isolated_count: i64,
    /// root_count / concept_count.
    pub root_ratio: f64,
}

/// Graph quality report. Issues from prerequisite entries are listed in
/// concept order (Go lists them in map order).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct GraphQualityReport {
    /// Quality.
    pub quality: GraphQuality,
    /// Metrics.
    pub metrics: GraphQualityMetrics,
    /// Issues.
    pub issues: Option<Vec<GraphIssue>>,
    /// Repair prompt when not ok.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub llm_repair_prompt: String,
    /// Quality is not ok.
    pub should_ask_llm_review: bool,
}

impl GraphQualityReport {
    /// Any critical issue.
    pub fn has_critical_issues(&self) -> bool {
        self.issues
            .iter()
            .flatten()
            .any(|i| i.severity == GraphIssueSeverity::Critical)
    }
}

fn issue(
    t: &str,
    severity: GraphIssueSeverity,
    concepts: &[&str],
    message: String,
    suggestion: &str,
) -> GraphIssue {
    let mut concepts: Vec<String> = concepts.iter().map(|s| s.to_string()).collect();
    concepts.sort();
    GraphIssue {
        issue_type: t.into(),
        severity,
        concepts,
        message,
        suggestion: suggestion.into(),
    }
}

/// Evaluates the quality of a prerequisite graph.
pub fn evaluate_graph_quality(graph: &KnowledgeSpace) -> GraphQualityReport {
    let concepts = &graph.concepts;
    let prereqs = &graph.prerequisites;
    let mut issues: Vec<GraphIssue> = Vec::new();
    let mut concept_set: BTreeSet<&str> = BTreeSet::new();
    let mut dependents: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    let mut valid_prereq_count: BTreeMap<&str, i64> = BTreeMap::new();
    let mut connected: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    for concept in concepts {
        connected.entry(concept).or_default();
        if !concept_set.insert(concept) {
            issues.push(issue(
                "duplicate_concept",
                GraphIssueSeverity::Critical,
                &[concept],
                format!("duplicate concept {}", quote(concept)),
                "Keep one canonical concept name and migrate prerequisites to it.",
            ));
        }
    }
    issues.extend(normalized_duplicate_issues(concepts));
    issues.extend(vague_concept_issues(concepts));
    let mut edge_count = 0;
    for (concept, ps) in prereqs {
        if !concept_set.contains(concept.as_str()) {
            issues.push(issue(
                "unknown_prerequisite_key",
                GraphIssueSeverity::Critical,
                &[concept],
                format!(
                    "prerequisite entry {} references a concept not present in concepts",
                    quote(concept)
                ),
                "Add the concept to the graph or remove this prerequisite entry.",
            ));
            continue;
        }
        if ps.len() > 5 {
            issues.push(issue(
                "too_many_prerequisites",
                GraphIssueSeverity::Warning,
                &[concept],
                format!("concept {} has {} prerequisites", quote(concept), ps.len()),
                "Consider splitting the concept or keeping only the prerequisites that truly block progress.",
            ));
        }
        for prereq in ps {
            if !concept_set.contains(prereq.as_str()) {
                issues.push(issue(
                    "unknown_prerequisite",
                    GraphIssueSeverity::Critical,
                    &[concept, prereq],
                    format!(
                        "concept {} depends on unknown prerequisite {}",
                        quote(concept),
                        quote(prereq)
                    ),
                    "Add the prerequisite as a concept or remove the edge.",
                ));
                continue;
            }
            if prereq == concept {
                issues.push(issue(
                    "self_loop",
                    GraphIssueSeverity::Critical,
                    &[concept],
                    format!("concept {} depends on itself", quote(concept)),
                    "Remove the self dependency.",
                ));
                continue;
            }
            edge_count += 1;
            *valid_prereq_count.entry(concept).or_default() += 1;
            dependents.entry(prereq).or_default().push(concept);
            connected.entry(concept).or_default().insert(prereq);
            connected.entry(prereq).or_default().insert(concept);
        }
    }
    let cycle = graph_quality_cycle(concepts, prereqs, &concept_set);
    if !cycle.is_empty() {
        let refs: Vec<&str> = cycle.iter().map(String::as_str).collect();
        issues.push(issue(
            "cycle",
            GraphIssueSeverity::Critical,
            &refs,
            format!(
                "prerequisite graph contains a cycle: {}",
                cycle.join(" -> ")
            ),
            "Break the loop by removing or reversing the weakest prerequisite edge.",
        ));
    }
    let metrics = graph_quality_metrics(
        concepts,
        edge_count,
        &valid_prereq_count,
        &dependents,
        &connected,
    );
    issues.extend(topology_warning_issues(&metrics));
    let quality = quality_from_issues(&issues);
    let should_ask = quality != GraphQuality::Ok;
    let mut report = GraphQualityReport {
        quality,
        metrics,
        issues: (!issues.is_empty()).then_some(issues),
        should_ask_llm_review: should_ask,
        ..Default::default()
    };
    if should_ask {
        report.llm_repair_prompt = format!(
            "Use graph_quality_report to propose a concise graph repair plan. Do not invent learner progress. For critical issues, propose the smallest structural fix before continuing. For warnings, suggest merges, renames, splits, or prerequisite edges and ask for confirmation before mutating the domain. Metrics: concepts={} edges={} roots={} components={}.",
            report.metrics.concept_count,
            report.metrics.edge_count,
            report.metrics.root_count,
            report.metrics.component_count
        );
    }
    report
}

fn normalized_duplicate_issues(concepts: &[String]) -> Vec<GraphIssue> {
    let mut by_norm: BTreeMap<String, BTreeSet<&str>> = BTreeMap::new();
    for concept in concepts {
        let norm = compact_concept_key(concept);
        if !norm.is_empty() {
            by_norm.entry(norm).or_default().insert(concept);
        }
    }
    by_norm
        .values()
        .filter(|v| v.len() > 1)
        .map(|v| {
            let list: Vec<&str> = v.iter().copied().collect();
            issue(
                "near_duplicate_concept",
                GraphIssueSeverity::Warning,
                &list,
                format!(
                    "concepts look equivalent after normalization: {}",
                    list.join(", ")
                ),
                "Ask the learner whether these should be merged or renamed with clearer scope.",
            )
        })
        .collect()
}

fn vague_concept_issues(concepts: &[String]) -> Vec<GraphIssue> {
    const VAGUE: [&str; 11] = [
        "advanced",
        "basics",
        "general",
        "intro",
        "introduction",
        "misc",
        "other",
        "overview",
        "practice",
        "project",
        "stuff",
    ];
    let mut issues = Vec::new();
    for concept in concepts {
        let trimmed = go::trim_space(concept);
        if VAGUE.contains(&go::to_lower(trimmed).as_str()) {
            issues.push(issue(
                "vague_concept",
                GraphIssueSeverity::Warning,
                &[concept],
                format!(
                    "concept {} is too vague to support reliable mastery tracking",
                    quote(concept)
                ),
                "Rename it as a specific observable skill.",
            ));
            continue;
        }
        if trimmed.chars().count() < 3 {
            issues.push(issue(
                "underspecified_concept",
                GraphIssueSeverity::Warning,
                &[concept],
                format!(
                    "concept {} is very short and may be underspecified",
                    quote(concept)
                ),
                "Use a more descriptive concept name.",
            ));
        }
    }
    issues
}

fn graph_quality_cycle(
    concepts: &[String],
    prereqs: &BTreeMap<String, Vec<String>>,
    concept_set: &BTreeSet<&str>,
) -> Vec<String> {
    let mut adj: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for (dependent, ps) in prereqs {
        if !concept_set.contains(dependent.as_str()) {
            continue;
        }
        for prereq in ps {
            if !concept_set.contains(prereq.as_str()) || prereq == dependent {
                continue;
            }
            adj.entry(prereq).or_default().push(dependent);
        }
    }
    for v in adj.values_mut() {
        v.sort();
    }
    let mut ordered: Vec<&str> = concepts.iter().map(String::as_str).collect();
    ordered.sort();
    struct Dfs<'a> {
        adj: BTreeMap<&'a str, Vec<&'a str>>,
        color: BTreeMap<&'a str, u8>,
        parent: BTreeMap<&'a str, &'a str>,
        found: Option<(&'a str, &'a str)>,
    }
    fn visit<'a>(d: &mut Dfs<'a>, node: &'a str) -> bool {
        d.color.insert(node, 1);
        let children = d.adj.get(node).cloned().unwrap_or_default();
        for child in children {
            match d.color.get(child).copied().unwrap_or(0) {
                0 => {
                    d.parent.insert(child, node);
                    if visit(d, child) {
                        return true;
                    }
                }
                1 => {
                    d.found = Some((child, node));
                    return true;
                }
                _ => {}
            }
        }
        d.color.insert(node, 2);
        false
    }
    let mut d = Dfs {
        adj,
        color: BTreeMap::new(),
        parent: BTreeMap::new(),
        found: None,
    };
    for concept in ordered {
        if d.color.get(concept).copied().unwrap_or(0) == 0 && visit(&mut d, concept) {
            break;
        }
    }
    let Some((start, end)) = d.found else {
        return Vec::new();
    };
    let mut path = vec![end.to_string()];
    let mut node = end;
    while node != start {
        let Some(p) = d.parent.get(node) else {
            return vec![start.to_string(), end.to_string(), start.to_string()];
        };
        node = p;
        path.push(node.to_string());
    }
    path.reverse();
    path.push(start.to_string());
    path
}

fn graph_quality_metrics(
    concepts: &[String],
    edge_count: i64,
    prereq_count: &BTreeMap<&str, i64>,
    dependents: &BTreeMap<&str, Vec<&str>>,
    connected: &BTreeMap<&str, BTreeSet<&str>>,
) -> GraphQualityMetrics {
    let count = |c: &str| prereq_count.get(c).copied().unwrap_or(0);
    let deps = |c: &str| dependents.get(c).map(Vec::len).unwrap_or(0);
    let (mut roots, mut leaves, mut isolated) = (0, 0, 0);
    for c in concepts {
        let root = count(c) == 0;
        let leaf = deps(c) == 0;
        roots += i64::from(root);
        leaves += i64::from(leaf);
        isolated += i64::from(root && leaf);
    }
    let mut seen: BTreeSet<&str> = BTreeSet::new();
    let mut components = 0;
    for c in concepts {
        if !seen.insert(c) {
            continue;
        }
        components += 1;
        let mut stack = vec![c.as_str()];
        while let Some(node) = stack.pop() {
            for next in connected.get(node).into_iter().flatten() {
                if seen.insert(next) {
                    stack.push(next);
                }
            }
        }
    }
    let max_depth = graph_max_depth(concepts, prereq_count.clone(), dependents);
    GraphQualityMetrics {
        concept_count: concepts.len() as i64,
        edge_count,
        root_count: roots,
        leaf_count: leaves,
        max_depth,
        component_count: components,
        isolated_count: isolated,
        root_ratio: if concepts.is_empty() {
            0.0
        } else {
            roots as f64 / concepts.len() as f64
        },
    }
}

fn graph_max_depth<'a>(
    concepts: &'a [String],
    mut prereq_count: BTreeMap<&'a str, i64>,
    dependents: &BTreeMap<&'a str, Vec<&'a str>>,
) -> i64 {
    let mut depth: BTreeMap<&str, i64> = BTreeMap::new();
    let mut initial: Vec<&str> = Vec::new();
    for c in concepts {
        if prereq_count.get(c.as_str()).copied().unwrap_or(0) == 0 {
            depth.insert(c, 1);
            initial.push(c);
        }
    }
    initial.sort();
    let mut queue: VecDeque<&str> = initial.into();
    let mut max_depth = 0;
    while let Some(node) = queue.pop_front() {
        let d = depth.get(node).copied().unwrap_or(0);
        max_depth = max_depth.max(d);
        let mut children = dependents.get(node).cloned().unwrap_or_default();
        children.sort();
        for child in children {
            let cd = depth.entry(child).or_insert(0);
            if *cd < d + 1 {
                *cd = d + 1;
            }
            let pc = prereq_count.entry(child).or_insert(0);
            *pc -= 1;
            if *pc == 0 {
                queue.push_back(child);
            }
        }
    }
    max_depth
}

fn topology_warning_issues(m: &GraphQualityMetrics) -> Vec<GraphIssue> {
    if m.concept_count < 4 {
        return Vec::new();
    }
    let mut issues = Vec::new();
    let w = GraphIssueSeverity::Warning;
    if m.edge_count == 0 {
        issues.push(issue(
            "graph_too_flat",
            w.clone(),
            &[],
            "graph has no prerequisite edges".into(),
            "Ask the LLM to identify the minimum prerequisite order between concepts.",
        ));
    } else if m.root_ratio >= 0.75 {
        issues.push(issue(
            "too_many_roots",
            w.clone(),
            &[],
            format!(
                "{}% of concepts have no prerequisites",
                fmt_fixed(m.root_ratio * 100.0, 0)
            ),
            "Check whether some roots should depend on more foundational concepts.",
        ));
    }
    if m.component_count > 1 {
        issues.push(issue(
            "disconnected_graph",
            w.clone(),
            &[],
            format!("graph has {} disconnected components", m.component_count),
            "Ask whether the domain should be split or bridged with missing prerequisite links.",
        ));
    }
    if m.isolated_count > 0 {
        issues.push(issue(
            "isolated_concepts",
            w.clone(),
            &[],
            format!("graph has {} isolated concepts", m.isolated_count),
            "Connect isolated concepts or move them to a separate domain.",
        ));
    }
    if m.max_depth > 8 {
        issues.push(issue(
            "graph_too_deep",
            w,
            &[],
            format!("graph depth is {}", m.max_depth),
            "Check whether the chain should be compressed into milestones.",
        ));
    }
    issues
}

fn quality_from_issues(issues: &[GraphIssue]) -> GraphQuality {
    let mut q = GraphQuality::Ok;
    for i in issues {
        match i.severity {
            GraphIssueSeverity::Critical => return GraphQuality::Critical,
            GraphIssueSeverity::Warning => q = GraphQuality::Warning,
            _ => {}
        }
    }
    q
}

fn compact_concept_key(concept: &str) -> String {
    go::to_lower(go::trim_space(concept))
        .chars()
        .filter(|c| go::is_letter(*c) || go::is_digit(*c))
        .collect()
}
