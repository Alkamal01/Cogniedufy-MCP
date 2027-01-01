// SPDX-License-Identifier: MIT
//! Narrative memory, stored as `memory.json` in the learner's storage.
//!
//! A port of the Go `memory` package for personal mode: the stable learner
//! memory, pending observations, per-concept notes, session summaries and
//! period archives, with the same write operations (append, replace a
//! `## section`, replace the whole text) and the same context budget when the
//! memory is loaded for the chatbot.

use std::collections::BTreeMap;

use chrono::{DateTime, Duration, Utc};
use cogniedufy_store::AppliedOps;
use serde::{Deserialize, Serialize};

/// File path of the memory document.
pub const MEMORY_PATH: &str = "memory.json";
/// Schema name of the memory document.
pub const MEMORY_SCHEMA: &str = "cogniedufy.memory";
/// Current schema version of the memory document.
pub const MEMORY_VERSION: u32 = 1;

/// Largest single write, in bytes (Go default `MaxWriteBytes`).
pub const MAX_WRITE_BYTES: usize = 256 << 10;
/// Largest narrative after a write, in bytes (Go default `MaxFileBytes`).
pub const MAX_NARRATIVE_BYTES: usize = 1 << 20;
/// Session summaries kept in the file; older ones are dropped first.
pub const MAX_SESSIONS: usize = 500;
/// Total budget of the loaded context, in bytes.
pub const CONTEXT_BUDGET_BYTES: usize = 40 * 1024;
const LEARNER_MEMORY_CONTEXT_CAP: usize = 12 * 1024;
const PENDING_MEMORY_CONTEXT_CAP: usize = 8 * 1024;
const CONCEPT_NOTES_CONTEXT_CAP: usize = 8 * 1024;
const RECENT_SESSIONS: usize = 3;
const RECENT_ARCHIVES: usize = 2;
const TRUNCATION_MARKER: &str = "\n[truncated to fit the context budget]";

/// Which narrative a write targets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Scope {
    /// Stable, confirmed facts about the learner.
    Memory,
    /// Observations that may be durable but are not confirmed yet.
    MemoryPending,
    /// One session summary.
    Session,
    /// Notes about one concept in one domain.
    Concept,
    /// A consolidated period (month or quarter).
    Archive,
}

/// How a write changes the narrative.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Operation {
    /// Add the content at the end, on its own line.
    Append,
    /// Replace the `## <section_key>` section, or add it at the end.
    ReplaceSection,
    /// Replace the whole text.
    ReplaceFile,
}

/// One narrative text with its last change time.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Narrative {
    /// Markdown text.
    pub content: String,
    /// Last change.
    pub updated_at: Option<DateTime<Utc>>,
}

/// One stored session summary.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SessionRecord {
    /// Session start time (from the frontmatter when present).
    pub timestamp: DateTime<Utc>,
    /// Domain the session belongs to, if any.
    pub domain_id: String,
    /// Full markdown with optional YAML frontmatter.
    pub content: String,
}

/// The `memory.json` document.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct MemoryFile {
    /// Stable learner memory.
    pub learner_memory: Narrative,
    /// Pending observations.
    pub pending: Narrative,
    /// Concept notes keyed by `domain_id/concept_slug` (domain may be empty).
    pub concepts: BTreeMap<String, Narrative>,
    /// Session summaries, oldest first.
    pub sessions: Vec<SessionRecord>,
    /// Archives keyed by period (e.g. `2027-01`, `2026-Q4`).
    pub archives: BTreeMap<String, Narrative>,
    /// Operation ids already applied, for idempotent retries.
    #[serde(default)]
    pub applied: AppliedOps,
}

/// A write request from the `update_learner_memory` tool.
#[derive(Debug, Clone)]
pub struct WriteRequest {
    /// Target narrative.
    pub scope: Scope,
    /// Operation.
    pub operation: Operation,
    /// Markdown content.
    pub content: String,
    /// Section heading for `replace_section`.
    pub section_key: Option<String>,
    /// Domain for sessions and concepts.
    pub domain_id: String,
    /// Concept slug for the concept scope.
    pub concept_slug: Option<String>,
    /// Period for the archive scope.
    pub period: Option<String>,
    /// Session time for the session scope; defaults to now.
    pub timestamp: Option<DateTime<Utc>>,
}

/// Why a memory write was refused.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum MemoryError {
    /// A required field is missing or invalid.
    #[error("{0}")]
    Invalid(String),
    /// The write or the resulting text is too large.
    #[error("memory quota exceeded: {0}")]
    Quota(String),
}

impl MemoryFile {
    /// Applies one write at `now`.
    pub fn apply(&mut self, req: &WriteRequest, now: DateTime<Utc>) -> Result<(), MemoryError> {
        if req.content.len() > MAX_WRITE_BYTES {
            return Err(MemoryError::Quota(format!(
                "a single write is limited to {MAX_WRITE_BYTES} bytes"
            )));
        }
        match req.scope {
            Scope::Memory => apply_to(&mut self.learner_memory, req, now),
            Scope::MemoryPending => apply_to(&mut self.pending, req, now),
            Scope::Concept => {
                let slug = non_empty(
                    req.concept_slug.as_deref(),
                    "concept_slug is required for the concept scope",
                )?;
                let key = concept_key(&req.domain_id, slug);
                let narrative = self.concepts.entry(key).or_default();
                apply_to(narrative, req, now)
            }
            Scope::Archive => {
                let period = non_empty(
                    req.period.as_deref(),
                    "period is required for the archive scope",
                )?;
                let narrative = self.archives.entry(period.to_string()).or_default();
                apply_to(narrative, req, now)
            }
            Scope::Session => {
                let parsed = parse_session_payload(req.timestamp.unwrap_or(now), &req.content);
                let timestamp = req.timestamp.unwrap_or(parsed.timestamp);
                let domain_id = if req.domain_id.is_empty() {
                    parsed
                        .frontmatter
                        .get("domain_id")
                        .and_then(|v| v.as_str())
                        .unwrap_or_default()
                        .to_string()
                } else {
                    req.domain_id.clone()
                };
                let existing = self
                    .sessions
                    .iter()
                    .position(|s| s.timestamp == timestamp && s.domain_id == domain_id);
                let current = existing
                    .map(|i| self.sessions[i].content.clone())
                    .unwrap_or_default();
                let content = apply_operation(&current, req)?;
                check_size(&content)?;
                let record = SessionRecord {
                    timestamp,
                    domain_id,
                    content,
                };
                match existing {
                    Some(i) => self.sessions[i] = record,
                    None => {
                        self.sessions.push(record);
                        self.sessions.sort_by_key(|s| s.timestamp);
                        if self.sessions.len() > MAX_SESSIONS {
                            let drop = self.sessions.len() - MAX_SESSIONS;
                            self.sessions.drain(..drop);
                        }
                    }
                }
                Ok(())
            }
        }
    }

    /// Notes for one concept, if any.
    pub fn concept_notes(&self, domain_id: &str, slug: &str) -> Option<&Narrative> {
        self.concepts
            .get(&concept_key(domain_id, slug))
            .or_else(|| self.concepts.get(&concept_key("", slug)))
    }

    /// Builds the episodic context sent to the chatbot at session start.
    pub fn load_context(
        &self,
        domain_id: &str,
        focus_concept: Option<&str>,
        olm: &OlmView,
        alerts: &[AlertView],
        now: DateTime<Utc>,
    ) -> EpisodicContext {
        let recent_sessions = self
            .sessions
            .iter()
            .rev()
            .filter(|s| domain_id.is_empty() || s.domain_id == domain_id)
            .take(RECENT_SESSIONS)
            .map(|s| parse_session_payload(s.timestamp, &s.content))
            .collect();
        let mut periods: Vec<&String> = self.archives.keys().collect();
        periods.sort_by(|a, b| b.cmp(a));
        let recent_archives = periods
            .into_iter()
            .take(RECENT_ARCHIVES)
            .map(|p| ArchivePayload {
                period: p.clone(),
                body: self.archives[p].content.clone(),
            })
            .collect();
        let concept_notes = focus_concept
            .and_then(|c| self.concept_notes(domain_id, c))
            .map(|n| n.content.clone())
            .unwrap_or_default();
        let mut ec = EpisodicContext {
            learner_memory: self.learner_memory.content.clone(),
            pending_memory: self.pending.content.clone(),
            concept_notes,
            recent_sessions,
            recent_archives,
            olm_inconsistencies: detect_olm_inconsistencies(olm, alerts),
            loaded_at: now,
            recent_narrative_signal: false,
        };
        ec.recent_narrative_signal = has_recent_narrative_signal(self, &ec, now);
        enforce_context_budget(&mut ec, CONTEXT_BUDGET_BYTES);
        ec
    }
}

fn concept_key(domain_id: &str, slug: &str) -> String {
    format!("{domain_id}/{slug}")
}

fn non_empty<'a>(value: Option<&'a str>, message: &str) -> Result<&'a str, MemoryError> {
    match value.map(str::trim) {
        Some(v) if !v.is_empty() => Ok(v),
        _ => Err(MemoryError::Invalid(message.into())),
    }
}

fn check_size(content: &str) -> Result<(), MemoryError> {
    if content.len() > MAX_NARRATIVE_BYTES {
        return Err(MemoryError::Quota(format!(
            "a narrative is limited to {MAX_NARRATIVE_BYTES} bytes"
        )));
    }
    Ok(())
}

fn apply_to(
    narrative: &mut Narrative,
    req: &WriteRequest,
    now: DateTime<Utc>,
) -> Result<(), MemoryError> {
    let next = apply_operation(&narrative.content, req)?;
    check_size(&next)?;
    narrative.content = next;
    narrative.updated_at = Some(now);
    Ok(())
}

/// Applies an operation to a narrative text (Go `applyNarrativeOperation`).
pub fn apply_operation(current: &str, req: &WriteRequest) -> Result<String, MemoryError> {
    match req.operation {
        Operation::ReplaceFile => Ok(req.content.clone()),
        Operation::Append => {
            let mut next = current.to_string();
            if !next.is_empty() && !next.ends_with('\n') {
                next.push('\n');
            }
            next.push_str(&req.content);
            if !next.ends_with('\n') {
                next.push('\n');
            }
            Ok(next)
        }
        Operation::ReplaceSection => {
            let key = non_empty(
                req.section_key.as_deref(),
                "section_key is required for replace_section",
            )?;
            Ok(replace_markdown_section(current, key, &req.content))
        }
    }
}

/// Replaces or adds a `## heading` section (Go `replaceMarkdownSection`).
pub fn replace_markdown_section(current: &str, section_key: &str, content: &str) -> String {
    let heading = format!("## {}", section_key.trim());
    let replacement = format!("{heading}\n{}\n", content.trim_end_matches('\n'));
    if current.trim().is_empty() {
        return replacement;
    }
    let lines: Vec<&str> = current.split_inclusive('\n').collect();
    let mut start = None;
    let mut end = lines.len();
    for (i, line) in lines.iter().enumerate() {
        if line.trim_end_matches(['\r', '\n']) == heading {
            start = Some(i);
            for (j, next) in lines.iter().enumerate().skip(i + 1) {
                let trimmed = next.trim();
                if trimmed.starts_with("## ") && !trimmed.starts_with("### ") {
                    end = j;
                    break;
                }
            }
            break;
        }
    }
    match start {
        None => {
            let mut out = current.to_string();
            if !out.ends_with('\n') {
                out.push('\n');
            }
            out.push('\n');
            out.push_str(&replacement);
            out
        }
        Some(start) => format!(
            "{}{}{}",
            lines[..start].concat(),
            replacement,
            lines[end..].concat()
        ),
    }
}

/// A parsed session summary.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct SessionPayload {
    /// Session time.
    pub timestamp: DateTime<Utc>,
    /// YAML frontmatter as JSON values.
    pub frontmatter: serde_json::Map<String, serde_json::Value>,
    /// Markdown body.
    pub body: String,
}

/// Splits YAML frontmatter from a session summary (Go `ParseSessionPayload`).
/// Invalid frontmatter is kept as body text rather than failing the load.
pub fn parse_session_payload(fallback: DateTime<Utc>, raw: &str) -> SessionPayload {
    let mut payload = SessionPayload {
        timestamp: fallback,
        frontmatter: Default::default(),
        body: String::new(),
    };
    let trimmed = raw.trim_start_matches(['\u{feff}', '\r', '\n', '\t', ' ']);
    let body = if let Some(rest) = trimmed.strip_prefix("---\r\n") {
        rest
    } else if let Some(rest) = trimmed.strip_prefix("---\n") {
        rest
    } else {
        payload.body = raw.trim().to_string();
        return payload;
    };
    let end_unix = body.find("\n---");
    let end_win = body.find("\r\n---");
    let end = match (end_unix, end_win) {
        (Some(u), Some(w)) => Some(u.min(w)),
        (u, w) => u.or(w),
    };
    let Some(end) = end else {
        payload.body = raw.trim().to_string();
        return payload;
    };
    let fm_raw = &body[..end];
    let mut rest = &body[end..];
    for prefix in ["\r\n---", "\n---"] {
        if let Some(r) = rest.strip_prefix(prefix) {
            rest = r;
            break;
        }
    }
    for prefix in ["\r\n", "\n"] {
        if let Some(r) = rest.strip_prefix(prefix) {
            rest = r;
            break;
        }
    }
    match serde_yaml_ng::from_str::<serde_json::Value>(fm_raw) {
        Ok(serde_json::Value::Object(map)) => {
            if let Some(ts) = map.get("timestamp").and_then(|v| v.as_str())
                && let Ok(parsed) = DateTime::parse_from_rfc3339(ts)
            {
                payload.timestamp = parsed.with_timezone(&Utc);
            }
            payload.frontmatter = map;
            payload.body = rest.trim().to_string();
        }
        _ => payload.body = raw.trim().to_string(),
    }
    payload
}

/// A consolidated period in the loaded context.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ArchivePayload {
    /// Period key.
    pub period: String,
    /// Markdown body.
    pub body: String,
}

/// A mismatch between the open learner model and current alerts.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct OlmInconsistency {
    /// Kind of mismatch.
    #[serde(rename = "type")]
    pub kind: String,
    /// Concept concerned.
    pub concept: String,
    /// Explanation for the chatbot.
    pub description: String,
}

/// Narrow view of the open learner model used by memory.
#[derive(Debug, Clone, Default)]
pub struct OlmView {
    /// Current focus concept.
    pub focus_concept: String,
    /// Concept to bucket (`solid`, `fragile`, ...).
    pub concept_bucket: BTreeMap<String, String>,
}

/// Narrow view of an alert used by memory.
#[derive(Debug, Clone)]
pub struct AlertView {
    /// True for a forgetting alert.
    pub forgetting: bool,
    /// True for critical urgency.
    pub critical: bool,
    /// Concept concerned.
    pub concept: String,
    /// Estimated retention.
    pub retention: f64,
}

/// Context loaded for the chatbot at session start.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct EpisodicContext {
    /// Stable learner memory.
    pub learner_memory: String,
    /// Pending observations.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub pending_memory: String,
    /// Notes for the focus concept.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub concept_notes: String,
    /// Latest sessions, newest first.
    pub recent_sessions: Vec<SessionPayload>,
    /// Latest archives, newest first.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub recent_archives: Vec<ArchivePayload>,
    /// Model and alert mismatches.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub olm_inconsistencies: Vec<OlmInconsistency>,
    /// Load time.
    pub loaded_at: DateTime<Utc>,
    /// Whether something recent in memory deserves attention (Go
    /// `HasRecentNarrativeSignal`).
    pub recent_narrative_signal: bool,
}

fn has_recent_narrative_signal(
    file: &MemoryFile,
    ec: &EpisodicContext,
    now: DateTime<Utc>,
) -> bool {
    if file
        .pending
        .updated_at
        .is_some_and(|t| now - t <= Duration::days(7))
    {
        return true;
    }
    if ec
        .recent_sessions
        .iter()
        .any(|s| truthy(s.frontmatter.get("novelty_flag")))
    {
        return true;
    }
    file.learner_memory
        .updated_at
        .is_some_and(|t| now - t <= Duration::days(3))
}

fn truthy(v: Option<&serde_json::Value>) -> bool {
    match v {
        Some(serde_json::Value::Bool(b)) => *b,
        Some(serde_json::Value::String(s)) => {
            matches!(s.trim().to_ascii_lowercase().as_str(), "true" | "yes" | "1")
        }
        Some(serde_json::Value::Number(n)) => n.as_f64().is_some_and(|f| f != 0.0),
        _ => false,
    }
}

/// Go `DetectOLMInconsistencies`.
pub fn detect_olm_inconsistencies(view: &OlmView, alerts: &[AlertView]) -> Vec<OlmInconsistency> {
    let bucket = |c: &str| view.concept_bucket.get(c).map(String::as_str).unwrap_or("");
    let focus = view.focus_concept.as_str();
    let mut out = Vec::new();
    let mut critical: Vec<&AlertView> = Vec::new();
    for alert in alerts {
        if alert.forgetting && alert.critical {
            critical.push(alert);
            if bucket(&alert.concept) == "solid" {
                out.push(OlmInconsistency {
                    kind: "solid_but_forgetting".into(),
                    concept: alert.concept.clone(),
                    description: format!(
                        "The concept {} is counted as 'solid' in OLM counters, but it is in critical forgetting (retention={:.2}). The OLM counter is misleading on this point.",
                        alert.concept, alert.retention
                    ),
                });
            }
        }
        if !alert.concept.is_empty()
            && bucket(&alert.concept) == "fragile"
            && !focus.is_empty()
            && alert.concept != focus
        {
            out.push(OlmInconsistency {
                kind: "fragile_but_in_focus".into(),
                concept: alert.concept.clone(),
                description: format!(
                    "The concept {} is fragile according to the OLM but is not the current focus ({}). Check whether the focus should be negotiated.",
                    alert.concept, focus
                ),
            });
        }
    }
    if !critical.is_empty() && focus.is_empty() {
        out.push(OlmInconsistency {
            kind: "no_focus_despite_critical".into(),
            concept: critical[0].concept.clone(),
            description: format!(
                "A FORGETTING-Critical alert exists on {}, but the OLM exposes no focus.",
                critical[0].concept
            ),
        });
    }
    if critical.len() > 1 && !focus.is_empty() {
        critical.sort_by(|a, b| a.retention.total_cmp(&b.retention));
        if critical[0].concept != focus {
            out.push(OlmInconsistency {
                kind: "multiple_critical_unsorted".into(),
                concept: critical[0].concept.clone(),
                description: format!(
                    "Multiple concepts are in critical forgetting. The OLM chose '{}' as focus, but '{}' has the lowest retention ({:.2}). Consider prioritizing the latter.",
                    focus, critical[0].concept, critical[0].retention
                ),
            });
        }
    }
    out
}

fn truncate_narrative(text: &str, limit: usize) -> String {
    if limit == 0 {
        return String::new();
    }
    if text.len() <= limit {
        return text.to_string();
    }
    if limit <= TRUNCATION_MARKER.len() {
        return TRUNCATION_MARKER[..limit].to_string();
    }
    let mut keep = limit - TRUNCATION_MARKER.len();
    while !text.is_char_boundary(keep) {
        keep -= 1;
    }
    format!("{}{}", &text[..keep], TRUNCATION_MARKER)
}

fn context_size(ec: &EpisodicContext) -> usize {
    let mut size = ec.learner_memory.len() + ec.pending_memory.len() + ec.concept_notes.len();
    for s in &ec.recent_sessions {
        size += s.body.len();
        for (k, v) in &s.frontmatter {
            size += k.len() + value_len(v);
        }
    }
    size += ec
        .recent_archives
        .iter()
        .map(|a| a.body.len())
        .sum::<usize>();
    size += ec
        .olm_inconsistencies
        .iter()
        .map(|i| i.kind.len() + i.concept.len() + i.description.len())
        .sum::<usize>();
    size
}

fn value_len(v: &serde_json::Value) -> usize {
    match v {
        serde_json::Value::String(s) => s.len(),
        other => other.to_string().len(),
    }
}

/// Go `enforceContextBudget`: per-field caps, then drop older sessions (keep
/// one), archives, frontmatter, bodies, and finally trim pending and concept
/// notes. The stable learner memory is never evicted beyond its cap.
pub fn enforce_context_budget(ec: &mut EpisodicContext, budget: usize) {
    if budget == 0 {
        return;
    }
    ec.learner_memory = truncate_narrative(&ec.learner_memory, LEARNER_MEMORY_CONTEXT_CAP);
    ec.pending_memory = truncate_narrative(&ec.pending_memory, PENDING_MEMORY_CONTEXT_CAP);
    ec.concept_notes = truncate_narrative(&ec.concept_notes, CONCEPT_NOTES_CONTEXT_CAP);
    let mut size = context_size(ec);
    while size > budget && ec.recent_sessions.len() > 1 {
        ec.recent_sessions.pop();
        size = context_size(ec);
    }
    while size > budget && !ec.recent_archives.is_empty() {
        ec.recent_archives.pop();
        size = context_size(ec);
    }
    while size > budget {
        let mut cleared = false;
        for s in &mut ec.recent_sessions {
            if !s.frontmatter.is_empty() {
                s.frontmatter.clear();
                cleared = true;
            }
        }
        if !cleared {
            break;
        }
        size = context_size(ec);
    }
    'bodies: while size > budget {
        let mut cleared = false;
        for i in 0..ec.recent_sessions.len() {
            if !ec.recent_sessions[i].body.is_empty() {
                ec.recent_sessions[i].body.clear();
                cleared = true;
                size = context_size(ec);
                if size <= budget {
                    return;
                }
            }
        }
        if !cleared {
            break 'bodies;
        }
    }
    for pending in [true, false] {
        if size <= budget {
            return;
        }
        let excess = size - budget;
        let field = if pending {
            &mut ec.pending_memory
        } else {
            &mut ec.concept_notes
        };
        if field.len() <= excess {
            field.clear();
        } else {
            let limit = field.len() - excess - TRUNCATION_MARKER.len();
            *field = truncate_narrative(field, limit);
        }
        size = context_size(ec);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn now() -> DateTime<Utc> {
        DateTime::parse_from_rfc3339("2027-01-01T12:00:00Z")
            .unwrap()
            .with_timezone(&Utc)
    }

    fn req(scope: Scope, op: Operation, content: &str) -> WriteRequest {
        WriteRequest {
            scope,
            operation: op,
            content: content.into(),
            section_key: None,
            domain_id: String::new(),
            concept_slug: None,
            period: None,
            timestamp: None,
        }
    }

    #[test]
    fn append_adds_newlines() {
        let r = req(Scope::Memory, Operation::Append, "b");
        assert_eq!(apply_operation("a", &r).unwrap(), "a\nb\n");
        assert_eq!(apply_operation("", &r).unwrap(), "b\n");
    }

    #[test]
    fn replace_section_replaces_until_next_h2() {
        let current = "# T\n\n## A\nold\n### sub\nkeep?\n## B\nb\n";
        let out = replace_markdown_section(current, "A", "new\n");
        assert_eq!(out, "# T\n\n## A\nnew\n## B\nb\n");
        let added = replace_markdown_section("x", "C", "c");
        assert_eq!(added, "x\n\n## C\nc\n");
        assert_eq!(replace_markdown_section("  ", "C", "c"), "## C\nc\n");
    }

    #[test]
    fn replace_section_requires_key() {
        let r = req(Scope::Memory, Operation::ReplaceSection, "x");
        assert!(matches!(
            apply_operation("", &r),
            Err(MemoryError::Invalid(_))
        ));
    }

    #[test]
    fn session_frontmatter_parsed() {
        let raw = "---\ntimestamp: 2026-12-30T10:00:00Z\ndomain_id: go\nnovelty_flag: true\n---\n\n## Summary\nDid goroutines.\n";
        let p = parse_session_payload(now(), raw);
        assert_eq!(p.timestamp.to_rfc3339(), "2026-12-30T10:00:00+00:00");
        assert_eq!(p.frontmatter["domain_id"], "go");
        assert_eq!(p.body, "## Summary\nDid goroutines.");
        let plain = parse_session_payload(now(), "just text");
        assert_eq!(plain.body, "just text");
        assert!(plain.frontmatter.is_empty());
    }

    #[test]
    fn sessions_by_domain_newest_first_and_capped() {
        let mut file = MemoryFile::default();
        for i in 0..5 {
            let mut r = req(Scope::Session, Operation::ReplaceFile, &format!("s{i}"));
            r.domain_id = if i % 2 == 0 { "go".into() } else { "py".into() };
            r.timestamp = Some(now() + Duration::minutes(i));
            file.apply(&r, now()).unwrap();
        }
        let ec = file.load_context("go", None, &OlmView::default(), &[], now());
        let bodies: Vec<_> = ec.recent_sessions.iter().map(|s| s.body.as_str()).collect();
        assert_eq!(bodies, ["s4", "s2", "s0"]);
        let mut r = req(Scope::Session, Operation::ReplaceFile, "s4 updated");
        r.domain_id = "go".into();
        r.timestamp = Some(now() + Duration::minutes(4));
        file.apply(&r, now()).unwrap();
        assert_eq!(file.sessions.len(), 5);
    }

    #[test]
    fn concept_and_archive_require_keys() {
        let mut file = MemoryFile::default();
        assert!(
            file.apply(&req(Scope::Concept, Operation::Append, "x"), now())
                .is_err()
        );
        assert!(
            file.apply(&req(Scope::Archive, Operation::Append, "x"), now())
                .is_err()
        );
        let mut r = req(Scope::Concept, Operation::ReplaceSection, "ok");
        r.concept_slug = Some("goroutines".into());
        r.section_key = Some("Current state".into());
        r.domain_id = "go".into();
        file.apply(&r, now()).unwrap();
        let ec = file.load_context("go", Some("goroutines"), &OlmView::default(), &[], now());
        assert_eq!(ec.concept_notes, "## Current state\nok\n");
    }

    #[test]
    fn write_quota() {
        let mut file = MemoryFile::default();
        let big = "x".repeat(MAX_WRITE_BYTES + 1);
        assert!(matches!(
            file.apply(&req(Scope::Memory, Operation::Append, &big), now()),
            Err(MemoryError::Quota(_))
        ));
    }

    #[test]
    fn budget_keeps_latest_session_and_caps_memory() {
        let mut ec = EpisodicContext {
            learner_memory: "m".repeat(20 * 1024),
            pending_memory: "p".repeat(20 * 1024),
            concept_notes: String::new(),
            recent_sessions: (0..3)
                .map(|_| SessionPayload {
                    timestamp: now(),
                    frontmatter: Default::default(),
                    body: "b".repeat(10 * 1024),
                })
                .collect(),
            recent_archives: vec![ArchivePayload {
                period: "2026-12".into(),
                body: "a".repeat(10 * 1024),
            }],
            olm_inconsistencies: vec![],
            loaded_at: now(),
            recent_narrative_signal: false,
        };
        enforce_context_budget(&mut ec, CONTEXT_BUDGET_BYTES);
        assert!(ec.learner_memory.len() <= LEARNER_MEMORY_CONTEXT_CAP);
        assert!(ec.learner_memory.ends_with(TRUNCATION_MARKER));
        assert_eq!(ec.recent_sessions.len(), 1);
        assert!(context_size(&ec) <= CONTEXT_BUDGET_BYTES);
    }

    #[test]
    fn inconsistencies_match_go_rules() {
        let mut view = OlmView {
            focus_concept: "a".into(),
            ..Default::default()
        };
        view.concept_bucket.insert("b".into(), "solid".into());
        view.concept_bucket.insert("c".into(), "fragile".into());
        let alerts = vec![
            AlertView {
                forgetting: true,
                critical: true,
                concept: "b".into(),
                retention: 0.2,
            },
            AlertView {
                forgetting: true,
                critical: true,
                concept: "c".into(),
                retention: 0.1,
            },
        ];
        let kinds: Vec<_> = detect_olm_inconsistencies(&view, &alerts)
            .into_iter()
            .map(|i| i.kind)
            .collect();
        assert_eq!(
            kinds,
            [
                "solid_but_forgetting",
                "fragile_but_in_focus",
                "multiple_critical_unsorted"
            ]
        );
        let none = OlmView::default();
        let kinds: Vec<_> = detect_olm_inconsistencies(&none, &alerts[..1])
            .into_iter()
            .map(|i| i.kind)
            .collect();
        assert_eq!(kinds, ["no_focus_despite_critical"]);
    }

    #[test]
    fn recent_signal() {
        let mut file = MemoryFile::default();
        file.apply(
            &req(Scope::MemoryPending, Operation::Append, "- note"),
            now(),
        )
        .unwrap();
        let ec = file.load_context(
            "",
            None,
            &OlmView::default(),
            &[],
            now() + Duration::days(6),
        );
        assert!(ec.recent_narrative_signal);
        let ec = file.load_context(
            "",
            None,
            &OlmView::default(),
            &[],
            now() + Duration::days(8),
        );
        assert!(!ec.recent_narrative_signal);
    }
}
