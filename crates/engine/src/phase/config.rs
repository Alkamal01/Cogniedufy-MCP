// SPDX-License-Identifier: MIT

use serde::{Deserialize, Serialize};

use super::DEFAULT_DIAGNOSTIC_ITEM_BUDGET;
use crate::algorithms::mastery_bkt;
use crate::gate::DEFAULT_ANTI_REPEAT_WINDOW;

/// Tunable parameters of the phase controller.
#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct PhaseConfig {
    /// Qualified-item budget of one DIAGNOSTIC phase (<= 0 disables it).
    pub n_diagnostic_max: i64,
    /// A concept is goal-relevant iff its relevance is above this cutoff.
    pub goal_relevant_cutoff: f64,
    /// Anti-repeat window forwarded to the gate.
    pub anti_repeat_window: i64,
    /// MAINTENANCE hysteresis floor (<= 0 means the routing threshold).
    pub mastery_exit_threshold: f64,
}

impl Default for PhaseConfig {
    /// The zero configuration (Go zero value); see [`PhaseConfig::new_default`].
    fn default() -> Self {
        Self {
            n_diagnostic_max: 0,
            goal_relevant_cutoff: 0.0,
            anti_repeat_window: 0,
            mastery_exit_threshold: 0.0,
        }
    }
}

/// MAINTENANCE hysteresis floor.
pub const DEFAULT_MASTERY_EXIT_THRESHOLD: f64 = 0.70;

impl PhaseConfig {
    /// The canonical production configuration.
    pub fn new_default() -> Self {
        Self {
            n_diagnostic_max: DEFAULT_DIAGNOSTIC_ITEM_BUDGET,
            goal_relevant_cutoff: 0.0,
            anti_repeat_window: DEFAULT_ANTI_REPEAT_WINDOW,
            mastery_exit_threshold: DEFAULT_MASTERY_EXIT_THRESHOLD,
        }
    }

    /// The configured exit floor, or the routing threshold when unset.
    pub fn effective_mastery_exit_threshold(&self) -> f64 {
        if self.mastery_exit_threshold > 0.0 {
            return self.mastery_exit_threshold;
        }
        mastery_bkt()
    }
}
