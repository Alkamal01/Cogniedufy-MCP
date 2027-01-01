// SPDX-License-Identifier: MIT

//! Bayesian Knowledge Tracing with fixed parameters.

use serde::{Deserialize, Serialize};

use super::{clamp, mastery_bkt};
use crate::go;

/// BKT state of one concept.
#[derive(Clone, Copy, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct BktState {
    /// P(L).
    #[serde(with = "go::f64_nonfinite")]
    pub p_mastery: f64,
    /// P(T).
    #[serde(with = "go::f64_nonfinite")]
    pub p_learn: f64,
    /// P(F).
    #[serde(with = "go::f64_nonfinite")]
    pub p_forget: f64,
    /// P(S).
    #[serde(with = "go::f64_nonfinite")]
    pub p_slip: f64,
    /// P(G).
    #[serde(with = "go::f64_nonfinite")]
    pub p_guess: f64,
}

/// Minimum marginal probability of an observation (guards 0/0).
const BKT_EPSILON: f64 = 1e-9;

/// Posterior P(L) after one response; P(T) and P(F) are kept but unused.
pub fn bkt_observe(state: BktState, correct: bool) -> BktState {
    let posterior = if correct {
        let p_correct_mastery = 1.0 - state.p_slip;
        let p_correct_not_mastery = state.p_guess;
        let mut p_correct =
            p_correct_mastery * state.p_mastery + p_correct_not_mastery * (1.0 - state.p_mastery);
        if p_correct < BKT_EPSILON {
            p_correct = BKT_EPSILON;
        }
        p_correct_mastery * state.p_mastery / p_correct
    } else {
        let p_incorrect_mastery = state.p_slip;
        let p_incorrect_not_mastery = 1.0 - state.p_guess;
        let mut p_incorrect = p_incorrect_mastery * state.p_mastery
            + p_incorrect_not_mastery * (1.0 - state.p_mastery);
        if p_incorrect < BKT_EPSILON {
            p_incorrect = BKT_EPSILON;
        }
        p_incorrect_mastery * state.p_mastery / p_incorrect
    };
    BktState {
        p_mastery: clamp(posterior, 0.0, 1.0),
        ..state
    }
}

/// One modeled learning opportunity applied to a posterior.
pub fn bkt_transition(state: BktState) -> BktState {
    BktState {
        p_mastery: clamp(
            state.p_mastery * (1.0 - state.p_forget) + (1.0 - state.p_mastery) * state.p_learn,
            0.0,
            1.0,
        ),
        ..state
    }
}

/// P(L) at or above [`mastery_bkt`].
pub fn bkt_is_mastered(state: BktState) -> bool {
    state.p_mastery >= mastery_bkt()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(m: f64, l: f64, f: f64, sl: f64, g: f64) -> BktState {
        BktState {
            p_mastery: m,
            p_learn: l,
            p_forget: f,
            p_slip: sl,
            p_guess: g,
        }
    }

    #[test]
    fn update_correct() {
        let u = bkt_transition(bkt_observe(s(0.5, 0.3, 0.05, 0.1, 0.2), true));
        assert!((u.p_mastery - 0.8318).abs() <= 0.01, "{}", u.p_mastery);
    }

    #[test]
    fn update_incorrect() {
        let u = bkt_transition(bkt_observe(s(0.5, 0.3, 0.05, 0.1, 0.2), false));
        assert!((u.p_mastery - 0.3722).abs() <= 0.01, "{}", u.p_mastery);
    }

    #[test]
    fn mastery_threshold() {
        assert!(bkt_is_mastered(s(0.86, 0.0, 0.0, 0.0, 0.0)));
        assert!(!bkt_is_mastered(s(0.84, 0.0, 0.0, 0.0, 0.0)));
    }

    #[test]
    fn convergence() {
        let mut st = s(0.1, 0.3, 0.05, 0.1, 0.2);
        for _ in 0..10 {
            st = bkt_transition(bkt_observe(st, true));
        }
        assert!(st.p_mastery >= 0.85);
    }

    #[test]
    fn clamps_to_one() {
        let u = bkt_transition(bkt_observe(s(0.99, 0.99, 0.0, 0.0, 0.0), true));
        assert!((u.p_mastery - 1.0).abs() <= 1e-9);
    }

    #[test]
    fn no_nan_on_degenerate_inputs() {
        for (st, correct) in [
            (s(0.0, 0.3, 0.05, 0.0, 0.0), true),
            (s(1.0, 0.3, 0.05, 1.0, 0.0), true),
            (s(0.0, 0.3, 0.05, 0.0, 1.0), false),
            (s(1.0, 0.3, 0.05, 0.0, 1.0), false),
        ] {
            let got = bkt_transition(bkt_observe(st, correct));
            assert!(got.p_mastery.is_finite() && (0.0..=1.0).contains(&got.p_mastery));
        }
    }
}
