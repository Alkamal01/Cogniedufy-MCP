//! # cogniedufy-hub
//!
//! The institution hub of CogniEdufy. In personal mode every learner's data
//! lives in their own cloud storage; an institution runs this small hub,
//! which holds only institution-owned data:
//!
//! - a signed, versioned **member list** with combinable roles
//!   ([`model::MemberList`], [`rbac`]);
//! - signed, immutable **formation versions** and a signed **catalogue**
//!   index ([`model::FormationVersion`], [`model::Catalogue`]);
//! - an **inbox** of admission requests and curriculum contributions;
//! - atomic **cohort seat** counters;
//! - the **last progress report** each consenting learner's connector
//!   shares, signed by a trusted connector key ([`model::ProgressReport`]);
//! - k-anonymous **statistics** and collective **BKT weights** computed from
//!   those reports ([`stats`]);
//! - an append-only, hash-chained **audit log** and **legal holds**.
//!
//! Learners keep their **badges** themselves: Open Badges 3.0 credentials
//! with an `eddsa-jcs-2022` proof ([`badge`]).
//!
//! ## Connector-facing API
//!
//! - [`signing::SigningKey`], [`signing::SignedDocument`]: keys and signed files.
//! - [`verify::sign_report`] then `POST /v1/reports`.
//! - [`badge::issue_badge`], [`badge::verify_badge`].
//! - [`verify::MemberListTracker`] / [`verify::accept_member_list`] and
//!   [`verify::open_enrollment_member`] for open admission.
//! - [`verify::verify_invite`], [`verify::verify_admission`].
//! - [`auth::sign_request`] to call authenticated endpoints, optionally on
//!   behalf of a learner.

#![warn(missing_docs)]

pub mod auth;
pub mod badge;
pub mod canonical;
pub mod hub;
pub mod model;
pub mod rbac;
pub mod router;
pub mod signing;
pub mod stats;
pub mod store;
pub mod verify;

pub use auth::{Authenticator, StaticAuthenticator, VerifiedIdentity};
pub use badge::{BadgeClaim, BadgeCredential, issue_badge, verify_badge};
pub use hub::{Actor, Hub, HubConfig, HubError};
pub use model::*;
pub use rbac::{Permission, Role};
pub use router::{HubState, hub_router};
pub use signing::{KeyId, Signable, SignedDocument, SigningKey};
pub use store::{HubStore, JsonDirHubStore, MemoryHubStore};
