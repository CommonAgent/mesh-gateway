//! Signed acts of an organization (Connections between organizations section 1)
//! and signed cards (Agent Meshes rule 29).
//!
//! A signature string is `<signing public key>:<base64url signature>`. The key is
//! in the string so a reader can look for the mandate behind it.

use agent_messaging_envelope::{sign_tagged, verify_tagged_sig, KeyPair};
use serde_json::{json, Value};

use crate::host::Connection;

/// The tag of a connection act.
pub const CONNECTION_TAG: &str = "agent-meshes-connection-v1";
/// The tag of a card.
pub const CARD_TAG: &str = "agent-meshes-card-v1";

/// What an act signs. The act's name is inside the signed bytes so a relay cannot
/// turn a proposal into an acceptance. `reason` is set for `end`.
fn act_doc(act: &str, c: &Connection, by: &str, at: &str, reason: Option<&str>) -> Value {
    let mut d = json!({
        "act": act,
        "id": c.id,
        "from": c.from,
        "to": c.to,
        "items": c.items,
        "until": c.until,
        "by": by,
        "at": at,
    });
    if let Some(t) = &c.terms {
        d["terms"] = t.clone();
    }
    if let Some(r) = reason {
        d["reason"] = json!(r);
    }
    d
}

pub fn sign_act(
    kp: &KeyPair,
    act: &str,
    c: &Connection,
    by: &str,
    at: &str,
    reason: Option<&str>,
) -> agent_messaging_envelope::Result<String> {
    let sig = sign_tagged(kp, CONNECTION_TAG, &act_doc(act, c, by, at, reason))?;
    Ok(format!("{}:{}", kp.public_key(), sig))
}

/// The key that signed the act, when the signature verifies; `None` otherwise.
pub fn verify_act(
    signature: &str,
    act: &str,
    c: &Connection,
    by: &str,
    at: &str,
    reason: Option<&str>,
) -> Option<String> {
    let (key, sig) = signature.split_once(':')?;
    verify_tagged_sig(key, CONNECTION_TAG, &act_doc(act, c, by, at, reason), sig)
        .then(|| key.to_string())
}

/// Sign a card: the signature covers every member but `signature`.
pub fn sign_card(kp: &KeyPair, card: &mut Value) -> agent_messaging_envelope::Result<()> {
    if let Value::Object(m) = card {
        m.remove("signature");
    }
    let sig = sign_tagged(kp, CARD_TAG, card)?;
    card["signature"] = json!(format!("{}:{}", kp.public_key(), sig));
    Ok(())
}

/// The key that signed the card, when the signature verifies.
pub fn verify_card_signature(card: &Value) -> Option<String> {
    let signature = card.get("signature")?.as_str()?;
    let (key, sig) = signature.split_once(':')?;
    let mut body = card.clone();
    body.as_object_mut()?.remove("signature");
    verify_tagged_sig(key, CARD_TAG, &body, sig).then(|| key.to_string())
}
