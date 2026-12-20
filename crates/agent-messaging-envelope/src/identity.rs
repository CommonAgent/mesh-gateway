// Copyright the Agent Messaging authors.
// Licensed under the Apache License, Version 2.0; see the LICENSE file at the
// root of this repository.

//! Agent identity and per-envelope signing (Agent Messaging sections 4 and 5).
//!
//! The canonical-JSON procedure here produces byte-identical output to the
//! TypeScript implementation, so an envelope signed by a TypeScript agent
//! verifies here and the other way round. Keys are NATS nkeys (Ed25519); an
//! agent's public nkey is its agent ID.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
pub use nkeys::KeyPair;
use serde_json::Value;

use crate::envelope::Envelope;
use crate::{Error, Result};

/// Canonical JSON per RFC 8785 (JCS). Numbers serialize as ECMAScript does,
/// object keys sort by UTF-16 code units, and string escaping is minimal.
pub fn canonical_json(v: &Value) -> String {
    // Cannot fail for a `serde_json::Value`: the writer is a Vec and a `Value`
    // holds no non-finite floats.
    serde_jcs::to_string(v).expect("JCS serialization of a serde_json::Value cannot fail")
}

/// Canonical bytes of an envelope: the canonical JSON excluding `sig`. The
/// signature covers [`ENVELOPE_SIG_PREFIX`] plus these bytes.
pub fn canonical_envelope_bytes(env: &Envelope) -> Result<Vec<u8>> {
    let mut v = serde_json::to_value(env)?;
    if let Value::Object(ref mut map) = v {
        map.remove("sig");
    }
    Ok(canonical_json(&v).into_bytes())
}

/// The domain tag inside the envelope's signed bytes. A signature over bare
/// canonical JSON cannot say what it is, so the signed bytes carry a versioned
/// prefix. It never appears in the envelope itself.
pub const ENVELOPE_SIG_PREFIX: &str = "agentmesh-envelope-v1\n";

/// The bytes an envelope's `sig` covers: [`ENVELOPE_SIG_PREFIX`] plus the
/// canonical envelope JSON (all fields except `sig`).
pub fn signed_envelope_bytes(env: &Envelope) -> Result<Vec<u8>> {
    Ok(tagged_bytes(
        ENVELOPE_SIG_PREFIX,
        &canonical_envelope_bytes(env)?,
    ))
}

fn tagged_bytes(prefix: &str, canonical: &[u8]) -> Vec<u8> {
    let mut bytes = prefix.as_bytes().to_vec();
    bytes.extend_from_slice(canonical);
    bytes
}

pub fn b64url(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

pub fn unb64url(s: &str) -> Result<Vec<u8>> {
    URL_SAFE_NO_PAD
        .decode(s.as_bytes())
        .map_err(|e| Error::Key(format!("base64: {e}")))
}

/// Create a fresh agent identity: the public nkey (agent ID) and the seed to
/// persist. The seed is the private key and must be kept secret.
pub fn create_agent_identity() -> Result<(String, String)> {
    let kp = KeyPair::new_user();
    let public = kp.public_key();
    let seed = kp.seed().map_err(|e| Error::Key(e.to_string()))?;
    Ok((public, seed))
}

/// Reconstruct a keypair from a persisted seed string.
pub fn keypair_from_seed(seed: &str) -> Result<KeyPair> {
    KeyPair::from_seed(seed).map_err(|e| Error::Key(e.to_string()))
}

/// Sign an envelope in place with the keypair, setting `sig`.
pub fn sign_envelope(env: &mut Envelope, kp: &KeyPair) -> Result<()> {
    let bytes = signed_envelope_bytes(env)?;
    let sig = kp.sign(&bytes).map_err(|e| Error::Key(e.to_string()))?;
    env.sig = Some(b64url(&sig));
    Ok(())
}

/// Verify an envelope's `sig` against its `from` public key. Only the tagged
/// form verifies; a signature over bare canonical JSON is refused.
pub fn verify_envelope_sig(env: &Envelope) -> bool {
    let Some(sig_str) = env.sig.as_ref() else {
        return false;
    };
    let Ok(sig) = unb64url(sig_str) else {
        return false;
    };
    let Ok(canonical) = canonical_envelope_bytes(env) else {
        return false;
    };
    match KeyPair::from_public_key(&env.from) {
        Ok(vpub) => vpub
            .verify(&tagged_bytes(ENVELOPE_SIG_PREFIX, &canonical), &sig)
            .is_ok(),
        Err(_) => false,
    }
}

/// Sign any JSON document under a tag, as Agent Mandate and Agent Meshes do: the
/// signed bytes are the ASCII tag, one newline, then the canonical JSON of the
/// document. The caller removes `signatures` or `signature` first. Returns the
/// signature as base64url without padding.
pub fn sign_tagged(kp: &KeyPair, tag: &str, doc: &Value) -> Result<String> {
    let bytes = tagged_bytes(&format!("{tag}\n"), canonical_json(doc).as_bytes());
    let sig = kp.sign(&bytes).map_err(|e| Error::Key(e.to_string()))?;
    Ok(b64url(&sig))
}

/// Check a signature made by [`sign_tagged`] against a public nkey. Accepts
/// base64url, with or without padding, and standard base64.
pub fn verify_tagged_sig(public_key: &str, tag: &str, doc: &Value, sig: &str) -> bool {
    let sig = sig.trim_end_matches('=');
    let bytes_sig = match URL_SAFE_NO_PAD.decode(sig) {
        Ok(b) => b,
        Err(_) => {
            let std_sig = sig.replace('+', "-").replace('/', "_");
            match URL_SAFE_NO_PAD.decode(std_sig) {
                Ok(b) => b,
                Err(_) => return false,
            }
        }
    };
    let bytes = tagged_bytes(&format!("{tag}\n"), canonical_json(doc).as_bytes());
    match KeyPair::from_public_key(public_key) {
        Ok(k) => k.verify(&bytes, &bytes_sig).is_ok(),
        Err(_) => false,
    }
}
