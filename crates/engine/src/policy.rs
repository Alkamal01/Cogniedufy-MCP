// SPDX-License-Identifier: MIT

//! Small runtime policies: BKT update mode per activity, recall
//! eligibility, calibration actionability and interaction windows.

use crate::algorithms::CardState;
use crate::go;
use crate::models::{ActivityType, BktUpdateMode, ConceptState};

/// Default number of most recent interactions fed to alerts and the OLM.
pub const DEFAULT_RECENT_INTERACTIONS_WINDOW: usize = 20;

/// Calibration mean absolute error that warrants intervention.
pub const CALIBRATION_ACTIONABLE_THRESHOLD: f64 = 0.25;
/// Minimum completed predictions before labelling calibration.
pub const CALIBRATION_MINIMUM_SAMPLES: i64 = 5;

/// BKT update mode of an activity: practice-like activities are learning
/// opportunities; diagnostics, summative probes and unknown activities are
/// observation-only.
pub fn bkt_update_mode_for_activity(activity: &ActivityType) -> BktUpdateMode {
    match activity {
        ActivityType::NewConcept
        | ActivityType::Practice
        | ActivityType::Recall
        | ActivityType::DebuggingCase
        | ActivityType::DebugMisconception
        | ActivityType::FeynmanPrompt => BktUpdateMode::LearningOpportunity,
        _ => BktUpdateMode::ObservationOnly,
    }
}

/// Whether a concept can be the target of a recall need or a FORGETTING
/// alert: its card reached the FSRS review state at least once.
pub fn recall_eligible(cs: Option<&ConceptState>) -> bool {
    let Some(cs) = cs else { return false };
    match &cs.last_review {
        None => return false,
        Some(t) if go::is_zero(t) => return false,
        _ => {}
    }
    matches!(cs.card_state, CardState::Review | CardState::Relearning)
}

/// A calibration bias is actionable with enough samples and a large mean.
pub fn calibration_bias_is_actionable(bias: f64, samples: i64) -> bool {
    samples >= CALIBRATION_MINIMUM_SAMPLES && bias.abs() >= CALIBRATION_ACTIONABLE_THRESHOLD
}
