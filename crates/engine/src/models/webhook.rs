// SPDX-License-Identifier: MIT

use serde::{Deserialize, Serialize};

/// Current [`WebhookBrief`] schema version.
pub const WEBHOOK_BRIEF_VERSION: i64 = 1;

/// Structured nudge brief (a short pedagogical reason for reopening the tutor).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct WebhookBrief {
    /// Schema version.
    pub version: i64,
    /// Brief kind.
    pub kind: String,
    /// Domain.
    pub domain_id: String,
    /// Domain name.
    pub domain_name: String,
    /// Concept.
    pub concept: String,
    /// Trigger label.
    pub trigger: String,
    /// Pedagogical intent.
    pub pedagogical_intent: String,
    /// Expected learning gain.
    pub learning_gain: String,
    /// Why now.
    pub why_now: String,
    /// Evidence lines.
    pub evidence: Vec<String>,
    /// Goal link.
    pub goal_link: String,
    /// Open loop.
    pub open_loop: String,
    /// Next action.
    pub next_action: String,
    /// Estimated minutes.
    pub estimated_minutes: i64,
    /// Language.
    pub language: String,
    /// Tone.
    pub tone: String,
}
