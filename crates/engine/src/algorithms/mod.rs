// SPDX-License-Identifier: MIT

//! Learner-model algorithms ported from the Go `algorithms` package: BKT,
//! individualized BKT, FSRS-5, the KST frontier, binary entropy and the
//! unified thresholds.

pub mod bkt;
pub mod entropy;
pub mod fsrs;
pub mod individual_bkt;
pub mod kst;
pub mod thresholds;

pub use bkt::*;
pub use entropy::*;
pub use fsrs::*;
pub use individual_bkt::*;
pub use kst::*;
pub use thresholds::*;

/// Go `clamp` helper of the algorithms package (NaN passes through).
pub(crate) fn clamp(v: f64, min: f64, max: f64) -> f64 {
    if v < min {
        return min;
    }
    if v > max {
        return max;
    }
    v
}
