// SPDX-License-Identifier: MIT

//! Pure CogniEdufy learning engine, ported from the Go implementation.
//!
//! The crate performs no I/O and never reads the clock: every function takes
//! its time (`now`) and its data as plain values. Hosts load learner data
//! from their own storage, call the engine and persist what it returns.
//!
//! Main entry points:
//! - [`record::record_attempt`]: apply one learner response (BKT update,
//!   FSRS rating and scheduling, interaction row to store).
//! - [`orchestrator::orchestrate`]: choose the next activity for a domain
//!   from an [`orchestrator::OrchestratorSnapshot`].
//! - [`orchestrator::recall_due`] and [`alerts::compute_alerts_with_evidence`]:
//!   due reviews and forgetting alerts.
//! - [`phase::Placement::replay`] / [`phase::Placement::next_concept`] and
//!   [`phase::placement_estimates_for_domain`]: adaptive placement.
//! - [`assessment::parse_rubric`] / [`assessment::evaluate_json`]: rubric
//!   validation and scoring.
//! - [`history`]: the derivations the Go store computed in SQL.

// Negated float comparisons keep Go's NaN semantics verbatim.
#![allow(clippy::neg_cmp_op_on_partial_ord)]

pub mod alerts;
pub mod algorithms;
pub mod assessment;
pub mod evidence;
pub mod gate;
pub mod go;
pub mod graph_quality;
pub mod history;
pub mod metacognition;
pub mod models;
pub mod motivation;
pub mod nudge;
pub mod olm;
pub mod orchestrator;
pub mod phase;
pub mod policy;
pub mod record;
pub mod selection;
