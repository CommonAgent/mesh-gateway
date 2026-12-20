//! A small public host for testing gateways.
//!
//! It keeps one organization with an Agent Mandate charter whose domain is the
//! host's own hostname, one public mesh, and two test agents served by the same
//! process behind their own A2A Agent Cards. The mesh's gateway is the
//! `mesh-gateway` library. No AI models and no outside calls.

pub mod agents;
pub mod config;
pub mod flow;
pub mod host;
pub mod identity;
pub mod server;
pub mod store;

pub use config::HostConfig;
pub use server::{spawn, RunningHost};
