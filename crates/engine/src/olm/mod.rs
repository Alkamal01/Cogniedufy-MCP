// SPDX-License-Identifier: MIT

//! Open learner model: per-domain snapshot and cross-domain summary. The
//! host loads the inputs; these functions only compute.

mod domain;
mod global;

pub use domain::*;
pub use global::*;
