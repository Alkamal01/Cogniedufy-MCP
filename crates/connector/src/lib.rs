//! `cogniedufy-connector`: the MCP server of CogniEdufy personal mode.
//!
//! It keeps nothing between calls. Each tool call reads and writes the
//! learner's files in their own storage: a provider app folder over HTTP, or
//! a local folder for the desktop install over stdio.

pub mod access;
pub mod course;
pub mod institution;
pub mod memory;
pub mod server;
pub mod service;
pub mod tools;

pub use access::LearnerStorage;
pub use service::Connector;
