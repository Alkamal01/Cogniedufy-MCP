// SPDX-License-Identifier: MIT

//! Motivation brief selection and composition. The host loads the inputs
//! and persists the rotated value axis.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::algorithms::mastery_bkt;
use crate::go;
use crate::models::{
    ActivityType, AffectMeta, AffectState, ConceptState, Domain, DomainValueFramings, FailureMeta,
    INTEREST_PHASE_EMERGING, INTEREST_PHASE_INDIVIDUAL, INTEREST_PHASE_SUSTAINED,
    INTEREST_PHASE_TRIGGERED, Interaction, MOTIVATION_KIND_AFFECT_REFRAME,
    MOTIVATION_KIND_COMPETENCE_VALUE, MOTIVATION_KIND_GROWTH_MINDSET, MOTIVATION_KIND_MILESTONE,
    MOTIVATION_KIND_PLATEAU_RECONTEXT, MOTIVATION_KIND_WHY_THIS_EXERCISE, MotivationBrief,
    ProgressDelta, VALUE_AXES, ValueFraming,
};

const INDIVIDUAL_INTEREST_MASTERY_THRESHOLD: f64 = 0.85;
/// Degradation component name of a failed value framings parse.
pub const MOTIVATION_COMPONENT_VALUE_FRAMINGS: &str = "value_framings";

/// Inputs of the motivation brief.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct BriefInput {
    /// Domain.
    pub domain: Option<Domain>,
    /// Concept.
    pub concept: String,
    /// Activity type.
    pub activity_type: ActivityType,
    /// Concept state.
    pub concept_state: Option<ConceptState>,
    /// Last failure on the concept within 24 h.
    pub last_failure: Option<Interaction>,
    /// Latest affect check-in.
    pub latest_affect: Option<AffectState>,
    /// Sessions on the concept.
    pub sessions_on_concept: i64,
    /// Self-initiated ratio.
    pub self_initiated_ratio: f64,
    /// Concepts already practised in this session.
    pub session_exercise_count: i64,
    /// A PLATEAU alert is active on the concept.
    pub plateau_active: bool,
    /// Reference time.
    #[serde(default = "go::default_time")]
    pub now: DateTime<Utc>,
}

impl Default for BriefInput {
    fn default() -> Self {
        Self {
            domain: None,
            concept: String::new(),
            activity_type: ActivityType::default(),
            concept_state: None,
            last_failure: None,
            latest_affect: None,
            sessions_on_concept: 0,
            self_initiated_ratio: 0.0,
            session_exercise_count: 0,
            plateau_active: false,
            now: go::zero_time(),
        }
    }
}

/// Interest development phase (Hidi & Renninger).
pub fn infer_interest_phase(sessions: i64, mastery: f64, self_init_ratio: f64) -> &'static str {
    if mastery > INDIVIDUAL_INTEREST_MASTERY_THRESHOLD || (self_init_ratio > 0.6 && sessions >= 3) {
        return INTEREST_PHASE_INDIVIDUAL;
    }
    if mastery >= 0.5 {
        return INTEREST_PHASE_EMERGING;
    }
    if sessions >= 3 {
        return INTEREST_PHASE_SUSTAINED;
    }
    INTEREST_PHASE_TRIGGERED
}

fn crossed_milestone(p: f64) -> f64 {
    for t in [mastery_bkt(), 0.7, 0.5] {
        if p >= t - 0.02 && p <= t + 0.02 {
            return t;
        }
    }
    0.0
}

fn should_fire_competence_value(input: &BriefInput, milestone: f64) -> bool {
    if input.domain.is_none() {
        return false;
    }
    if milestone > 0.0 {
        return true;
    }
    if input.sessions_on_concept <= 1 && input.session_exercise_count <= 1 {
        return true;
    }
    input.sessions_on_concept > 0
        && input.sessions_on_concept % 5 == 0
        && input.session_exercise_count <= 1
}

/// Next value axis after `last_axis`, preferring authored framings.
pub fn next_value_axis(last_axis: &str, framings: Option<&DomainValueFramings>) -> String {
    let axes = VALUE_AXES;
    let start = axes
        .iter()
        .position(|a| *a == last_axis)
        .map(|i| (i + 1) % axes.len())
        .unwrap_or(0);
    if let Some(f) = framings {
        let authored = !f.financial.is_empty()
            || !f.employment.is_empty()
            || !f.intellectual.is_empty()
            || !f.innovation.is_empty();
        if authored {
            for i in 0..axes.len() {
                let a = axes[(start + i) % axes.len()];
                if !f.statement_for(a).is_empty() {
                    return a.to_string();
                }
            }
        }
    }
    axes[start].to_string()
}

/// Brief kind for the input ("" when none applies).
pub fn select_brief(input: &BriefInput) -> &'static str {
    let milestone = input
        .concept_state
        .as_ref()
        .map(|cs| crossed_milestone(cs.p_mastery))
        .unwrap_or(0.0);
    if milestone > 0.0 {
        return MOTIVATION_KIND_MILESTONE;
    }
    if should_fire_competence_value(input, milestone) {
        return MOTIVATION_KIND_COMPETENCE_VALUE;
    }
    if input.last_failure.as_ref().is_some_and(|f| !f.success) {
        return MOTIVATION_KIND_GROWTH_MINDSET;
    }
    if affect_is_negative(input.latest_affect.as_ref(), input.now) {
        return MOTIVATION_KIND_AFFECT_REFRAME;
    }
    if input.plateau_active {
        return MOTIVATION_KIND_PLATEAU_RECONTEXT;
    }
    if input
        .domain
        .as_ref()
        .is_some_and(|d| !d.personal_goal.is_empty())
        && (input.activity_type == ActivityType::NewConcept || input.session_exercise_count <= 1)
    {
        return MOTIVATION_KIND_WHY_THIS_EXERCISE;
    }
    ""
}

/// Whether the affect check-in (within 24 h of `now`) is negative.
/// Unlike Go, a zero `now` is used as is instead of the wall clock.
fn affect_is_negative(a: Option<&AffectState>, now: DateTime<Utc>) -> bool {
    let Some(a) = a else { return false };
    if go::sub_nanos(&now, &a.created_at) > 24 * go::HOUR_NANOS {
        return false;
    }
    (a.satisfaction > 0 && a.satisfaction <= 2)
        || a.perceived_difficulty == 4
        || (a.energy > 0 && a.energy <= 1)
}

fn hours_ago(now: DateTime<Utc>, then: DateTime<Utc>) -> i64 {
    go::f64_to_int(go::duration_hours(go::sub_nanos(&now, &then)))
}

/// Composes the brief of `kind`. `framings` is used when `framings_loaded`,
/// otherwise the domain framings are parsed here.
pub fn compose_brief(
    input: &BriefInput,
    kind: &str,
    picked_axis: &str,
    framings: Option<&DomainValueFramings>,
    framings_loaded: bool,
) -> MotivationBrief {
    if kind.is_empty() {
        return MotivationBrief::default();
    }
    let mut brief = MotivationBrief {
        kind: kind.into(),
        ..Default::default()
    };
    if let Some(cs) = &input.concept_state {
        brief.interest_phase = infer_interest_phase(
            input.sessions_on_concept,
            cs.p_mastery,
            input.self_initiated_ratio,
        )
        .into();
    }
    match kind {
        MOTIVATION_KIND_MILESTONE => {
            if let Some(cs) = &input.concept_state {
                brief.progress_delta = Some(ProgressDelta {
                    concept: input.concept.clone(),
                    mastery_now: cs.p_mastery,
                    threshold: crossed_milestone(cs.p_mastery),
                    ..Default::default()
                });
            }
            brief.instruction = "Briefly celebrate crossing the threshold, without excessive emphasis. Tie it to overall progress in one sentence.".into();
        }
        MOTIVATION_KIND_COMPETENCE_VALUE => {
            let parsed;
            let framings = if framings_loaded {
                framings
            } else {
                parsed = parse_domain_value_framings(input.domain.as_ref())
                    .ok()
                    .flatten();
                parsed.as_ref()
            };
            let statement = framings
                .map(|f| f.statement_for(picked_axis).to_string())
                .unwrap_or_default();
            brief.instruction = if statement.is_empty() {
                format!(
                    "Compose one sentence highlighting the concrete gain on the {picked_axis} axis from mastering this concept. Then ground it by reminding the user this is one view among others."
                )
            } else {
                format!(
                    "Integrate the gain on the {picked_axis} axis in one sentence, tied to the exercise concept. No invented numbers, no verbatim copy of the statement."
                )
            };
            brief.value_framing = Some(ValueFraming {
                axis: picked_axis.into(),
                statement,
                ..Default::default()
            });
            if let Some(d) = &input.domain {
                brief.goal_link = d.personal_goal.clone();
            }
        }
        MOTIVATION_KIND_GROWTH_MINDSET => {
            if let Some(f) = &input.last_failure {
                brief.failure_context = Some(FailureMeta {
                    concept: f.concept.clone(),
                    hints_requested: f.hints_requested,
                    error_type: f.error_type.clone(),
                    misconception_type: f.misconception_type.clone(),
                    hours_ago: hours_ago(input.now, f.created_at),
                });
            }
            brief.instruction = "Reframe l'echec precedent en termes d'effort/strategie, jamais d'aptitude personnelle. Une phrase courte qui valide et relance.".into();
        }
        MOTIVATION_KIND_AFFECT_REFRAME => {
            if let Some(a) = &input.latest_affect {
                let mut am = AffectMeta {
                    session_id: a.session_id.clone(),
                    ..Default::default()
                };
                if a.satisfaction > 0 && a.satisfaction <= 2 {
                    am.dimension = "satisfaction".into();
                    am.value = a.satisfaction;
                } else if a.perceived_difficulty == 4 {
                    am.dimension = "difficulty".into();
                    am.value = a.perceived_difficulty;
                } else if a.energy > 0 && a.energy <= 1 {
                    am.dimension = "energy".into();
                    am.value = a.energy;
                }
                am.hours_ago = hours_ago(input.now, a.created_at);
                brief.affect_context = Some(am);
            }
            brief.instruction = "Valide d'abord l'emotion detectee, puis reframe brievement (frustration = bord du ZPD ; fatigue = sois plus leger). Une phrase.".into();
        }
        MOTIVATION_KIND_PLATEAU_RECONTEXT => {
            brief.instruction = "Propose un angle d'attaque different pour sortir du plateau. Pas de discours general, un hook concret sur ce concept precis.".into();
        }
        MOTIVATION_KIND_WHY_THIS_EXERCISE => {
            if let Some(d) = &input.domain {
                brief.goal_link = d.personal_goal.clone();
            }
            brief.instruction =
                "Tie exercise -> concept -> goal_link in ONE sentence. No more, no less.".into();
        }
        _ => {}
    }
    brief
}

/// Parses the authored value framings of a domain (`None` when absent).
pub fn parse_domain_value_framings(
    domain: Option<&Domain>,
) -> Result<Option<DomainValueFramings>, String> {
    let Some(d) = domain.filter(|d| !go::trim_space(&d.value_framings_json).is_empty()) else {
        return Ok(None);
    };
    serde_json::from_str(&d.value_framings_json)
        .map(Some)
        .map_err(|e| format!("parse domain value framings: {e}"))
}

/// Result of [`build_motivation_brief`].
#[derive(Clone, Debug, Default, PartialEq)]
pub struct MotivationOutcome {
    /// The brief.
    pub brief: MotivationBrief,
    /// Axis to persist as the domain's last value axis ("" when unchanged).
    pub picked_axis: String,
    /// Optional enrichments that degraded (e.g. [`MOTIVATION_COMPONENT_VALUE_FRAMINGS`]).
    pub degraded: Vec<String>,
}

/// Selects and composes the brief; the host persists `picked_axis`.
pub fn build_motivation_brief(input: &BriefInput) -> MotivationOutcome {
    let kind = select_brief(input);
    let mut out = MotivationOutcome::default();
    let mut framings = None;
    let mut loaded = false;
    if kind == MOTIVATION_KIND_COMPETENCE_VALUE {
        if let Some(domain) = &input.domain {
            loaded = true;
            match parse_domain_value_framings(Some(domain)) {
                Ok(f) => framings = f,
                Err(_) => out
                    .degraded
                    .push(MOTIVATION_COMPONENT_VALUE_FRAMINGS.into()),
            }
            out.picked_axis = next_value_axis(&domain.last_value_axis, framings.as_ref());
        }
    }
    out.brief = compose_brief(input, kind, &out.picked_axis, framings.as_ref(), loaded);
    out
}
