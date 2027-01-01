// SPDX-License-Identifier: MIT

use serde::{Deserialize, Serialize};

use super::{
    EvidenceQuality, EvidenceQualityAssessment, MasteryUncertainty, TransferProfile,
    TransferReadinessLabel,
};
use crate::algorithms::mastery_bkt;
use crate::models::{Activity, ActivityType, ConceptState};

/// Evidence controller input.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct EvidenceControllerInput {
    /// Candidate activity.
    pub activity: Activity,
    /// Concept state.
    pub concept_state: Option<ConceptState>,
    /// Evidence quality.
    pub evidence_quality: EvidenceQualityAssessment,
    /// Mastery uncertainty.
    pub mastery_uncertainty: MasteryUncertainty,
    /// Transfer profile.
    pub transfer_profile: TransferProfile,
}

/// Evidence controller decision.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct EvidenceControllerDecision {
    /// Final activity.
    pub activity: Activity,
    /// Whether the activity was changed.
    pub adjusted: bool,
    /// Adjustment rationale.
    pub rationale: String,
}

/// Redirects high-estimate activities towards missing evidence.
pub fn apply_evidence_controller(input: &EvidenceControllerInput) -> EvidenceControllerDecision {
    let activity = input.activity.clone();
    let unchanged = || EvidenceControllerDecision {
        activity: activity.clone(),
        ..Default::default()
    };
    let Some(cs) = input
        .concept_state
        .as_ref()
        .filter(|_| evidence_controller_eligible(&activity))
    else {
        return unchanged();
    };
    if cs.p_mastery < mastery_bkt() {
        return unchanged();
    }
    match input.transfer_profile.readiness_label {
        TransferReadinessLabel::Blocked => {
            return adjusted(
                activity,
                ActivityType::FeynmanPrompt,
                "transfer_repair",
                15,
                "evidence controller: transfer blocked -> Feynman explanation before further challenge",
            );
        }
        TransferReadinessLabel::Unobserved => {
            return adjusted(
                activity,
                ActivityType::TransferProbe,
                "transfer_novel_context",
                20,
                "evidence controller: high mastery but transfer unobserved -> transfer probe",
            );
        }
        _ => {}
    }
    if activity.activity_type == ActivityType::MasteryChallenge
        && input.evidence_quality.quality == EvidenceQuality::Weak
    {
        return adjusted(
            activity,
            ActivityType::Practice,
            "varied_evidence_probe",
            12,
            "evidence controller: weak mastery evidence -> varied proof before mastery challenge",
        );
    }
    unchanged()
}

fn evidence_controller_eligible(a: &Activity) -> bool {
    !a.concept.is_empty()
        && matches!(
            a.activity_type,
            ActivityType::Practice
                | ActivityType::MasteryChallenge
                | ActivityType::FeynmanPrompt
                | ActivityType::TransferProbe
        )
}

fn adjusted(
    mut a: Activity,
    t: ActivityType,
    format: &str,
    minutes: i64,
    rationale: &str,
) -> EvidenceControllerDecision {
    a.activity_type = t;
    a.format = format.into();
    a.estimated_minutes = minutes;
    a.rationale = format!("{}; {}", a.rationale, rationale);
    a.prompt_for_llm = build_activity_prompt(&a.activity_type, &a.concept, &a.format);
    EvidenceControllerDecision {
        activity: a,
        adjusted: true,
        rationale: rationale.into(),
    }
}

/// The host-facing generation prompt of an activity.
pub fn build_activity_prompt(t: &ActivityType, concept: &str, format: &str) -> String {
    match t {
        ActivityType::DiagnosticAssessment => format!("Generate one cold diagnostic assessment on {concept}. Format: {format}. Freeze the exact task and domain-appropriate scoring rubric with prepare_assessment_attempt before showing it. Ask for an observable response before giving any explanation, hint, worked example, correction, or feedback. Do not teach the concept before the learner commits an answer. Persist that response with submit_assessment_attempt before scoring it, then record the derived evaluation with record_interaction."),
        ActivityType::TransferProbe => format!("Generate a novel transfer activity on {concept}. Format: {format}. Choose one canonical transfer dimension (near, far, debugging, teaching, or creative). Freeze the task and rubric with prepare_assessment_attempt before showing it (passing_score at least 60% of the criteria maximum); after the learner responds, call submit_assessment_attempt before evaluating, then pass the attempt_id, criterion scores, transfer dimension and transfer_score to record_interaction with activity_type=TRANSFER_PROBE. transfer_score must equal the criterion total divided by the rubric maximum (within 0.05)."),
        ActivityType::MasteryChallenge => format!("Generate a domain-appropriate integrated performance task on {concept}. Format: {format}. Require autonomous application and evaluate correctness, completeness, boundary conditions or counterexamples appropriate to the domain, and clarity of reasoning or execution. Freeze the exact task and rubric with prepare_assessment_attempt before showing it (at least two independently scored criteria; passing_score at least 60% of the criteria maximum); persist the learner response with submit_assessment_attempt before evaluating; then record criterion scores through record_interaction."),
        ActivityType::Rest if format == "maintenance_complete" => "Nothing is due for review and every goal concept is demonstrated. Tell the learner the domain is up to date, when the next review is expected, and offer a new goal or a break.".to_string(),
        _ => format!("Generate a {t} activity on {concept}. Format: {format}. Use the final structured activity.difficulty_target field as the difficulty target."),
    }
}
