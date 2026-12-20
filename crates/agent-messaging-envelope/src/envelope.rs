// Copyright the Agent Messaging authors.
// Licensed under the Apache License, Version 2.0; see the LICENSE file at the
// root of this repository.

//! The message envelope (Agent Messaging section 5): the wire format for every
//! primitive, including the `sig` field.

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// The protocol version envelopes minted here carry (`v`). Receivers compare the
/// major component only, so 0.3.0 envelopes are still accepted.
pub const PROTOCOL_VERSION: &str = "0.4.0";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PrimitiveType {
    Register,
    Discover,
    Request,
    Respond,
    Emit,
    Subscribe,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TraceContext {
    pub trace_id: String,
    pub span_id: String,
    /// Serialized as `null` when absent (NOT omitted) to match the TypeScript
    /// implementation exactly: the canonical signing must byte-match, and it emits
    /// `parent_span_id: null`. Do not add `skip_serializing_if` here.
    #[serde(default)]
    pub parent_span_id: Option<String>,
    /// W3C `tracestate`, carried verbatim. OMITTED when absent, as the
    /// TypeScript implementation leaves the key out.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tracestate: Option<String>,
}

impl TraceContext {
    /// A fresh trace with random ids.
    pub fn new_random() -> Self {
        use rand::RngCore;
        let mut rng = rand::thread_rng();
        let mut t = [0u8; 16];
        let mut s = [0u8; 8];
        rng.fill_bytes(&mut t);
        rng.fill_bytes(&mut s);
        TraceContext {
            trace_id: hex(&t),
            span_id: hex(&s),
            parent_span_id: None,
            tracestate: None,
        }
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// The standard envelope. Optional fields are omitted from the wire when unset,
/// which canonical signing relies on. `budget` and `error` are carried as plain
/// JSON values: this crate neither interprets nor changes them, it only has to
/// round-trip them byte for byte.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Envelope {
    pub v: String,
    pub id: String,
    #[serde(rename = "type")]
    pub kind: PrimitiveType,
    pub ts: String,
    pub from: String,
    pub trace: TraceContext,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub to: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub task_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub in_reply_to: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub context_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub budget: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub payload: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub artifacts: Option<Vec<Value>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub meta: Option<Value>,
    /// Ed25519 signature over the tagged canonical envelope (all fields except
    /// `sig`) by the `from` key, base64url without padding.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sig: Option<String>,
}

impl Envelope {
    /// A new unsigned envelope with `v`, `id`, `ts` and `trace` filled in. Set
    /// any optional fields, then sign it with [`crate::sign_envelope`].
    pub fn new(kind: PrimitiveType, from: impl Into<String>) -> Self {
        Envelope {
            v: PROTOCOL_VERSION.to_string(),
            id: uuid::Uuid::now_v7().to_string(),
            kind,
            ts: chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
            from: from.into(),
            trace: TraceContext::new_random(),
            to: None,
            task_id: None,
            in_reply_to: None,
            context_id: None,
            budget: None,
            error: None,
            payload: None,
            artifacts: None,
            meta: None,
            sig: None,
        }
    }
}
