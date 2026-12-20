// Copyright the Agent Messaging authors.
// Licensed under the Apache License, Version 2.0; see the LICENSE file at the
// root of this repository.

//! The Agent Messaging envelope, its canonical signing and checking, and the
//! inbound protections of Agent Messaging section 22.
//!
//! * [`envelope`]: the wire envelope (section 5).
//! * [`identity`]: canonical JSON (RFC 8785), Ed25519/nkeys signing and checking
//!   of an envelope, and the tagged signatures other documents use.
//! * [`inbound`]: duplicate, freshness, addressing and size checks (section 22).

pub mod envelope;
pub mod identity;
pub mod inbound;

pub use envelope::{Envelope, PrimitiveType, TraceContext, PROTOCOL_VERSION};
pub use identity::{
    canonical_envelope_bytes, canonical_json, create_agent_identity, keypair_from_seed,
    sign_envelope, sign_tagged, signed_envelope_bytes, verify_envelope_sig, verify_tagged_sig,
    KeyPair, ENVELOPE_SIG_PREFIX,
};

/// Errors from signing, key handling and decoding.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("json: {0}")]
    Json(#[from] serde_json::Error),
    #[error("key: {0}")]
    Key(String),
    #[error("envelope: {0}")]
    Envelope(String),
}

pub type Result<T> = std::result::Result<T, Error>;

/// Decode an envelope from bytes, checking the protocol major version and the
/// signature. A decoded envelope has a verified `sig` by its `from` key.
pub fn decode(bytes: &[u8]) -> Result<Envelope> {
    let env: Envelope = serde_json::from_slice(bytes)?;
    decode_envelope(env)
}

/// As [`decode`], from an already parsed value.
pub fn decode_value(value: serde_json::Value) -> Result<Envelope> {
    let env: Envelope = serde_json::from_value(value)?;
    decode_envelope(env)
}

fn decode_envelope(env: Envelope) -> Result<Envelope> {
    let major = |v: &str| v.split('.').next().unwrap_or("").to_string();
    if major(&env.v) != major(PROTOCOL_VERSION) {
        return Err(Error::Envelope(format!(
            "unsupported protocol version {}",
            env.v
        )));
    }
    if !verify_envelope_sig(&env) {
        return Err(Error::Envelope("signature does not verify".into()));
    }
    Ok(env)
}
