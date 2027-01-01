// SPDX-License-Identifier: MIT

//! Domain types shared by the engine, ported from the Go `models` package.
//!
//! Every type derives serde with stable snake_case field names so the
//! connector can persist them as JSON documents in the learner's storage.
//! Fields of Go type `time.Time` default to Go's zero time
//! ([`crate::go::zero_time`]); pointer times are `Option`.

mod assessment;
mod curriculum;
mod decision;
mod domain;
mod learner;
mod metacognition;
mod motivation;
mod webhook;

pub use assessment::*;
pub use curriculum::*;
pub use decision::*;
pub use domain::*;
pub use learner::*;
pub use metacognition::*;
pub use motivation::*;
pub use webhook::*;
