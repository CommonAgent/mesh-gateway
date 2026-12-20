//! A mesh's card and the index of an organization's public cards (Agent Meshes
//! sections 7 and 9).

use agent_messaging_envelope::KeyPair;
use chrono::{DateTime, SecondsFormat, Utc};
use serde_json::{json, Value};

use crate::acts::{sign_card, verify_card_signature};
use crate::host::Listing;
use crate::mandate::{verify_chain, OrganizationVerifier, VerifiedHolder};

/// What the host knows when it builds a card from a mesh.
pub struct CardSpec {
    /// Where the host serves the card.
    pub url: String,
    /// The organization's domain.
    pub organization: String,
    pub name: String,
    pub purpose: String,
    /// `Organization` or `Public`. A hidden mesh has no card.
    pub listing: Listing,
    /// What the mesh can do for others, in its owners' words: a name and a sentence.
    pub offerings: Vec<(String, String)>,
    pub rules: Vec<Value>,
    /// `invite`, `ask` or `open`.
    pub joining_way: String,
    pub contact: String,
    /// The address of the gateway's A2A Agent Card.
    pub gateway_a2a: String,
    /// When the mesh ends, as a date, where it has an end.
    pub ends: Option<String>,
    pub updated: DateTime<Utc>,
}

/// Build the card and sign it under the tag `agent-meshes-card-v1`.
pub fn build_card(spec: &CardSpec, signer: &KeyPair) -> Result<Value, String> {
    let listing = match spec.listing {
        Listing::Public => "public",
        Listing::Organization => "organization",
        Listing::Hidden => return Err("a hidden mesh has no card".into()),
    };
    let mut lifetime = json!({ "state": "open" });
    if let Some(e) = &spec.ends {
        lifetime["ends"] = json!(e);
    }
    let mut card = json!({
        "format": "mesh-card-v1",
        "url": spec.url,
        "organization": spec.organization,
        "name": spec.name,
        "purpose": spec.purpose,
        "listing": listing,
        "lifetime": lifetime,
        "offerings": spec.offerings.iter().map(|(n, a)| json!({ "name": n, "about": a })).collect::<Vec<_>>(),
        "rules": spec.rules,
        "joining": { "way": spec.joining_way, "contact": spec.contact },
        "gateway": { "a2a": spec.gateway_a2a },
        "updated": spec.updated.to_rfc3339_opts(SecondsFormat::Secs, true),
    });
    sign_card(signer, &mut card).map_err(|e| e.to_string())?;
    Ok(card)
}

/// The index at `https://<domain>/.well-known/agent-meshes.json`: public cards only.
pub fn build_index(organization: &str, cards: &[(String, String)]) -> Value {
    json!({
        "format": "agent-meshes-index-v1",
        "organization": organization,
        "cards": cards.iter().map(|(n, u)| json!({ "name": n, "url": u })).collect::<Vec<_>>(),
    })
}

/// Check a card as a reader does: the signature verifies, the signing key holds a
/// mandate in force for the card's organization, and that organization's domain
/// proof names the charter. Returns who signed.
pub async fn verify_card(
    card: &Value,
    verifier: &OrganizationVerifier,
    now: DateTime<Utc>,
) -> Result<VerifiedHolder, String> {
    let key = verify_card_signature(card).ok_or("the signature does not verify")?;
    let org = card
        .get("organization")
        .and_then(Value::as_str)
        .ok_or("no organization")?;
    let proof = verifier.proof(org).await.map_err(|e| e.to_string())?;
    let chain = proof.chain.ok_or("the domain proof carries no mandates")?;
    verifier
        .verify(org, &chain, &key, now, None)
        .await
        .map_err(|e| e.to_string())?;
    verify_chain(&chain, &key, now, None).map_err(|e| e.to_string())
}
