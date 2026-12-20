//! A reference implementation of The Agent Meshes gateway 0.1.0-draft.
//!
//! * [`gateway`]: the gateway itself. It talks to its host only through the
//!   [`host::Host`] trait.
//! * [`mandate`]: charters, mandates, chains and the domain proof that identify a
//!   calling organization (Agent Mandate).
//! * [`acts`], [`card`]: signed acts of a connection, and the signed mesh card and
//!   index (Agent Meshes).
//! * [`scrub`]: removing where an agent is from what a gateway returns.
//! * [`client`]: the calling side, which builds signed requests.

pub mod acts;
pub mod card;
pub mod client;
pub mod gateway;
pub mod host;
pub mod mandate;
pub mod org;
pub mod rate;
pub mod scrub;

pub use gateway::{
    not_found_response, Gateway, GatewayConfig, GatewayIdentity, GatewayRequest, GatewayResponse,
};
pub use host::Host;
