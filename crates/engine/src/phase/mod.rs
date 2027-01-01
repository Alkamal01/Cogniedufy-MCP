// SPDX-License-Identifier: MIT

//! Phase controller: configuration, the DIAGNOSTIC / INSTRUCTION /
//! MAINTENANCE state machine and the adaptive placement.

mod config;
mod fsm;
mod placement;

pub use config::*;
pub use fsm::*;
pub use placement::*;
