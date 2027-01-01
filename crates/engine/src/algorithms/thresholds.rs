// SPDX-License-Identifier: MIT

//! Unified mastery threshold and retention bands. Compile-time constants,
//! never read from the environment.

/// Unified mastery threshold shared by [`mastery_bkt`], [`mastery_kst`] and
/// [`mastery_mid`].
pub const MASTERY_THRESHOLD: f64 = 0.85;

/// FSRS retrievability below which a FORGETTING warning is emitted.
pub const RETENTION_ALERT_WARNING_THRESHOLD: f64 = 0.40;

/// Stricter FORGETTING band (critical urgency).
pub const RETENTION_ALERT_CRITICAL_THRESHOLD: f64 = 0.30;

/// Retention below which the action selector turns work into a recall.
pub const RETENTION_RECALL_ROUTING_THRESHOLD: f64 = 0.50;

/// Routing threshold on the BKT estimate ("estimated", never "mastered").
pub fn mastery_bkt() -> f64 {
    MASTERY_THRESHOLD
}

/// Threshold for a prerequisite to unlock its successors.
pub fn mastery_kst() -> f64 {
    MASTERY_THRESHOLD
}

/// Intermediate threshold of hint-independence checks.
pub fn mastery_mid() -> f64 {
    MASTERY_THRESHOLD
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mastery_thresholds_are_unified() {
        assert_eq!(mastery_bkt(), 0.85);
        assert_eq!(mastery_kst(), 0.85);
        assert_eq!(mastery_mid(), 0.85);
    }

    #[test]
    fn retention_thresholds_named_forgetting_bands() {
        assert_eq!(RETENTION_ALERT_WARNING_THRESHOLD, 0.40);
        assert_eq!(RETENTION_ALERT_CRITICAL_THRESHOLD, 0.30);
        assert_eq!(RETENTION_RECALL_ROUTING_THRESHOLD, 0.50);
        const {
            assert!(RETENTION_ALERT_CRITICAL_THRESHOLD < RETENTION_ALERT_WARNING_THRESHOLD);
            assert!(RETENTION_ALERT_WARNING_THRESHOLD < RETENTION_RECALL_ROUTING_THRESHOLD);
        }
    }
}
