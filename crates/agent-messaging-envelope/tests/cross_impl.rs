// Copyright the Agent Messaging authors.
// Licensed under the Apache License, Version 2.0; see the LICENSE file at the
// root of this repository.

//! Cross-language guard. `ts_signed.json` was signed by the TypeScript
//! implementation and `rust_signed.json` by the Rust one. Each must verify here,
//! and the bytes this crate canonicalizes must equal the bytes canonicalized
//! straight from the JSON on the wire, which is what the signature covers.

use agent_messaging_envelope::{
    canonical_envelope_bytes, canonical_json, create_agent_identity, decode, keypair_from_seed,
    sign_envelope, verify_envelope_sig, Envelope, PrimitiveType,
};
use serde_json::Value;

const TS_SIGNED: &str = include_str!("fixtures/ts_signed.json");
const RUST_SIGNED: &str = include_str!("fixtures/rust_signed.json");

/// What the TypeScript implementation canonicalized, written out by hand from
/// RFC 8785: keys sorted by UTF-16 code unit, no whitespace, `null` kept.
const TS_CANONICAL: &str = concat!(
    r#"{"from":"UDXI5W3GIPRUIF3FMYRTQUTDIJRYKXONZUETKDH2HNINC4PQHWIRS5SI","#,
    r#""id":"01a01075-4bd5-7000-aaca-713882f7376e","#,
    r#""payload":{"a":"héllo/世界","nested":{"arr":[3,2,1],"b":true,"n":null},"z":1},"#,
    r#""to":"UDEST","#,
    r#""trace":{"parent_span_id":null,"span_id":"c228e3d8d2e7a57c","trace_id":"68797cb3586fffa188a044ccb3f58af0"},"#,
    r#""ts":"2026-08-17T16:01:57.717Z","type":"request","v":"0.3.0"}"#
);

fn without_sig(raw: &str) -> Value {
    let mut v: Value = serde_json::from_str(raw).unwrap();
    v.as_object_mut().unwrap().remove("sig");
    v
}

#[test]
fn verifies_a_typescript_signed_envelope() {
    let env = decode(TS_SIGNED.as_bytes()).expect("TypeScript-signed envelope verifies");
    assert!(env.sig.is_some());
    assert!(verify_envelope_sig(&env));
}

#[test]
fn produces_the_same_bytes_as_typescript() {
    let env = decode(TS_SIGNED.as_bytes()).unwrap();
    let ours = canonical_envelope_bytes(&env).unwrap();
    // Straight from the wire JSON, never touching the Envelope struct.
    let from_wire = canonical_json(&without_sig(TS_SIGNED));
    assert_eq!(String::from_utf8(ours.clone()).unwrap(), from_wire);
    assert_eq!(String::from_utf8(ours).unwrap(), TS_CANONICAL);
}

#[test]
fn verifies_a_rust_signed_envelope_and_keeps_its_bytes() {
    let env = decode(RUST_SIGNED.as_bytes()).expect("Rust-signed envelope verifies");
    let ours = canonical_envelope_bytes(&env).unwrap();
    assert_eq!(
        String::from_utf8(ours).unwrap(),
        canonical_json(&without_sig(RUST_SIGNED))
    );
}

#[test]
fn a_changed_byte_breaks_the_signature() {
    let mut env = decode(TS_SIGNED.as_bytes()).unwrap();
    env.payload = Some(serde_json::json!({"z": 2}));
    assert!(!verify_envelope_sig(&env));
}

#[test]
fn a_signature_over_untagged_canonical_json_is_refused() {
    let (public, seed) = create_agent_identity().unwrap();
    let kp = keypair_from_seed(&seed).unwrap();
    let mut env = Envelope::new(PrimitiveType::Request, public);
    env.payload = Some(serde_json::json!({"x": 1}));
    let bare = canonical_envelope_bytes(&env).unwrap();
    let sig = kp.sign(&bare).unwrap();
    env.sig = Some(agent_messaging_envelope::identity::b64url(&sig));
    assert!(!verify_envelope_sig(&env));
    sign_envelope(&mut env, &kp).unwrap();
    assert!(verify_envelope_sig(&env));
}

#[test]
fn a_new_envelope_round_trips_through_json() {
    let (public, seed) = create_agent_identity().unwrap();
    let kp = keypair_from_seed(&seed).unwrap();
    let mut env = Envelope::new(PrimitiveType::Request, public);
    env.to = Some("UTO".into());
    env.payload = Some(serde_json::json!({"a": [1, 2.5, "é"], "b": null}));
    sign_envelope(&mut env, &kp).unwrap();
    let wire = serde_json::to_vec(&env).unwrap();
    let back = decode(&wire).unwrap();
    assert_eq!(back.id, env.id);
    assert_eq!(back.payload, env.payload);
}
