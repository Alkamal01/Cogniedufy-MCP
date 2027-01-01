// SPDX-License-Identifier: MIT

//! Learner-facing nudge briefs built from the OLM snapshot and from
//! metacognitive alerts. Delivery is the host's concern.

use serde::{Deserialize, Serialize};

use crate::go;
use crate::models::{Alert, AlertType, AlertUrgency, Domain, WEBHOOK_BRIEF_VERSION, WebhookBrief};
use crate::olm::{OlmSnapshot, compact_buckets, metacog_line, progress_phrase};

/// A candidate nudge.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct NudgeCandidate {
    /// Webhook kind.
    pub kind: String,
    /// Dedup tag.
    pub alert_tag: String,
    /// Priority (higher first).
    pub priority: i64,
    /// Urgency.
    pub urgency: AlertUrgency,
    /// Brief.
    pub brief: WebhookBrief,
}

/// Webhook kind of a metacognitive alert ("" when not a nudge).
pub fn metacog_kind_to_webhook_kind(t: &AlertType) -> &'static str {
    match t {
        AlertType::DependencyIncreasing => "metacog_dependency",
        AlertType::CalibrationDiverging => "metacog_calibration",
        AlertType::AffectNegative => "metacog_affect",
        AlertType::TransferBlocked => "metacog_transfer",
        _ => "",
    }
}

/// Brief of the daily OLM nudge.
pub fn build_olm_nudge_brief(snap: Option<&OlmSnapshot>) -> WebhookBrief {
    let Some(snap) = snap else {
        return WebhookBrief::default();
    };
    let concept = snap.focus_concept.clone();
    let mut trigger = "Learning state".to_string();
    let mut why_now = "One part of your learning model is worth a short review today.".to_string();
    if !concept.is_empty() {
        match snap.focus_urgency {
            AlertUrgency::Critical => {
                trigger = "Priority review".into();
                why_now = format!(
                    "{concept} is in a fragile zone ({}). Reviewing it now avoids a heavier review later.",
                    snap.focus_reason
                );
            }
            AlertUrgency::Warning => {
                trigger = "Current focus".into();
                why_now = format!(
                    "{concept} currently looks like the best learning lever ({}).",
                    snap.focus_reason
                );
            }
            _ => {
                trigger = "Next frontier".into();
                why_now = format!("{concept} is the next useful small step.");
            }
        }
    }
    let mut evidence = Vec::new();
    let buckets = compact_buckets(snap);
    if !buckets.is_empty() {
        evidence.push(format!("Distribution: {buckets}"));
    }
    if !snap.focus_reason.is_empty() {
        evidence.push(format!("Signal: {}", snap.focus_reason));
    }
    let line = metacog_line(snap);
    if !line.is_empty() {
        evidence.push(format!("Meta: {line}"));
    }
    let (open_loop, next_action) = if concept.is_empty() {
        (
            "I kept a small challenge to check this point without giving the solution here."
                .to_string(),
            "Open Claude and start with today's focus.".to_string(),
        )
    } else {
        (
            format!(
                "I kept a small challenge on {concept}: short enough to try, not trivial enough to solve in Discord."
            ),
            format!("Open Claude and ask for the challenge on {concept}."),
        )
    };
    WebhookBrief {
        version: WEBHOOK_BRIEF_VERSION,
        kind: "olm".into(),
        domain_id: snap.domain_id.clone(),
        domain_name: snap.domain_name.clone(),
        concept,
        trigger,
        pedagogical_intent: "Route the next session toward the highest learning gain.".into(),
        learning_gain:
            "Avoid vague review: you know what to revisit, why, and which action to start with."
                .into(),
        why_now,
        evidence,
        goal_link: goal_link_sentence(&snap.personal_goal, snap.evidence_progress),
        open_loop,
        next_action,
        estimated_minutes: 8,
        language: "en".into(),
        tone: "clear, concrete, encouraging".into(),
    }
}

/// Nudge candidates for metacognitive alerts, highest priority first
/// (stable).
pub fn build_metacognitive_nudge_candidates(
    domains: &[Domain],
    alerts: &[Alert],
) -> Vec<NudgeCandidate> {
    let mut out: Vec<NudgeCandidate> = alerts
        .iter()
        .filter_map(|alert| {
            let kind = metacog_kind_to_webhook_kind(&alert.alert_type);
            if kind.is_empty() {
                return None;
            }
            let domain = domain_for_alert(domains, alert);
            Some(NudgeCandidate {
                kind: kind.into(),
                alert_tag: kind.into(),
                priority: metacognitive_nudge_priority(&alert.alert_type),
                urgency: alert.urgency.clone(),
                brief: metacognitive_brief(domain, alert, kind),
            })
        })
        .collect();
    out.sort_by_key(|c| std::cmp::Reverse(c.priority));
    out
}

fn metacognitive_nudge_priority(t: &AlertType) -> i64 {
    match t {
        AlertType::TransferBlocked => 95,
        AlertType::CalibrationDiverging => 90,
        AlertType::DependencyIncreasing => 80,
        AlertType::AffectNegative => 70,
        _ => 0,
    }
}

fn metacognitive_brief(domain: Option<&Domain>, alert: &Alert, kind: &str) -> WebhookBrief {
    let mut b = WebhookBrief {
        version: WEBHOOK_BRIEF_VERSION,
        kind: kind.into(),
        domain_id: domain.map(|d| d.id.clone()).unwrap_or_default(),
        domain_name: domain.map(|d| d.name.clone()).unwrap_or_default(),
        concept: alert.concept.clone(),
        estimated_minutes: 8,
        language: "en".into(),
        tone: "simple, concrete, non-blaming".into(),
        pedagogical_intent: "Turn a metacognitive signal into a short learning action.".into(),
        ..Default::default()
    };
    match alert.alert_type {
        AlertType::TransferBlocked => {
            let concept = if alert.concept.is_empty() {
                "a previously practiced concept"
            } else {
                alert.concept.as_str()
            };
            b.trigger = "Transfer blocked".into();
            b.learning_gain =
                "Turn recognized knowledge into reusable competence in a new context.".into();
            b.why_now = format!(
                "{concept} looks familiar, but transfer is still fragile: this is the right moment to change context."
            );
            b.evidence = vec![
                "High model estimate".into(),
                "At least two weak transfer contexts".into(),
            ];
            b.open_loop = format!(
                "I kept a Feynman question on {concept}: it forces explanation, not just recognition."
            );
            b.next_action =
                format!("Open Claude and start by explaining {concept} in your own words.");
        }
        AlertType::CalibrationDiverging => {
            b.trigger = "Calibration to revisit".into();
            b.learning_gain = "Estimate your level more accurately so exercises are neither too easy nor too hard.".into();
            b.why_now = "Your self-rating is drifting away from recent results: a cold check will give you a better compass.".into();
            b.evidence = vec![alert.recommended_action.clone()];
            b.open_loop = "I kept a mini-test without hints: it will quickly show whether your impression matches what you can do.".into();
            b.next_action =
                "Open Claude and start with a short check before any new exercise.".into();
        }
        AlertType::DependencyIncreasing => {
            b.trigger = "Autonomy declining".into();
            b.learning_gain =
                "Regain control gradually, without removing help when it is useful.".into();
            b.why_now = "Recent signals show more reliance on tutoring. The gain comes from a short attempt with less help.".into();
            b.evidence = vec![
                "Trend across several sessions".into(),
                alert.recommended_action.clone(),
            ];
            b.open_loop = "I kept an exercise where the first move is yours; help returns only after your attempt.".into();
            b.next_action = "Open Claude and ask for a first attempt without hints, then compare with feedback.".into();
        }
        AlertType::AffectNegative => {
            b.trigger = "Load to adjust".into();
            b.learning_gain =
                "Keep progressing without turning difficulty into unnecessary fatigue.".into();
            b.why_now = "Recent sessions were costly. A shorter, better-calibrated return will produce more learning.".into();
            b.evidence = vec!["Low satisfaction or difficulty across two recent sessions".into()];
            b.open_loop = "I kept a lighter version of the next exercise: same concept, less extraneous load.".into();
            b.next_action = "Open Claude and start with a short activity, then decide whether to increase difficulty.".into();
        }
        _ => {
            b.trigger = "Learning signal".into();
            b.learning_gain = "Turn the signal into a clear next action.".into();
            b.why_now = alert.recommended_action.clone();
            b.open_loop = "I kept a short question to check the useful point.".into();
            b.next_action = "Open Claude and start with that point.".into();
        }
    }
    b.goal_link = goal_link_from_domain(domain);
    b
}

fn domain_for_alert<'a>(domains: &'a [Domain], alert: &Alert) -> Option<&'a Domain> {
    if !alert.concept.is_empty() {
        if let Some(d) = domains
            .iter()
            .find(|d| d.graph.concepts.contains(&alert.concept))
        {
            return Some(d);
        }
    }
    domains.first()
}

fn goal_link_sentence(goal: &str, progress: f64) -> String {
    let goal = go::trim_space(goal);
    if goal.is_empty() {
        return String::new();
    }
    format!(
        "Goal: {goal}. Current state: {}.",
        progress_phrase(progress)
    )
}

fn goal_link_from_domain(domain: Option<&Domain>) -> String {
    match domain.map(|d| go::trim_space(&d.personal_goal)) {
        Some(goal) if !goal.is_empty() => format!("Goal link: {goal}."),
        _ => String::new(),
    }
}
