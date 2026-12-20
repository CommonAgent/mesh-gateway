//! Agent Mandate, as far as a gateway needs it: charters, mandates, their
//! identifiers and signatures, the check of a chain from a charter to the key that
//! signed a request, and the domain proof that anchors a charter to a domain.
//!
//! Readings of the Agent Mandate specification chosen here:
//!
//! * The specification says a charter's domain is proved "by a DNS record or a
//!   well-known HTTPS path" but does not name the path. This crate uses
//!   [`DOMAIN_PROOF_PATH`], a JSON document that names the charter id and may carry
//!   the charter and its mandates so that a reader needs no registry.
//! * Revocation is an event kept by a registry. There is no registry here, so a
//!   revocation is not checked; a mandate is checked for its dates and its chain.

use std::collections::{HashMap, HashSet};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use agent_messaging_envelope::{keypair_from_seed, sign_tagged, verify_tagged_sig, KeyPair};
use chrono::{DateTime, SecondsFormat, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

/// The tag a charter is signed under.
pub const CHARTER_TAG: &str = "agent-charter-v1";
/// The tag a mandate is signed under.
pub const MANDATE_TAG: &str = "agent-mandate-v1";
/// Where an organization serves its domain proof, on its own domain.
pub const DOMAIN_PROOF_PATH: &str = "/.well-known/agent-charter.json";
/// The `format` member of a domain proof document.
pub const DOMAIN_PROOF_FORMAT: &str = "agent-charter-domain-proof-v1";

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum MandateError {
    #[error("domain proof: {0}")]
    DomainProof(String),
    #[error("charter: {0}")]
    Charter(String),
    #[error("mandate: {0}")]
    Mandate(String),
    #[error("signing key holds no mandate: {0}")]
    NoMandate(String),
    #[error("missing power: {0}")]
    MissingPower(String),
}

type Result<T> = std::result::Result<T, MandateError>;

// ---------- identifiers ----------

const CROCKFORD: &[u8; 32] = b"0123456789abcdefghjkmnpqrstvwxyz";

/// Crockford base32, lowercase, unpadded, no check symbol, of the first `chars`
/// characters of `bytes` (five bits per character, most significant first).
pub fn crockford32(bytes: &[u8], chars: usize) -> String {
    let mut out = String::new();
    let mut bits: u32 = 0;
    let mut nbits = 0;
    for &b in bytes {
        bits = (bits << 8) | b as u32;
        nbits += 8;
        while nbits >= 5 && out.len() < chars {
            nbits -= 5;
            out.push(CROCKFORD[((bits >> nbits) & 31) as usize] as char);
        }
        if out.len() >= chars {
            break;
        }
    }
    out
}

fn without(doc: &Value, members: &[&str]) -> Value {
    let mut v = doc.clone();
    if let Value::Object(m) = &mut v {
        for k in members {
            m.remove(*k);
        }
    }
    v
}

/// The identifier of a version-1 charter (`org_`) or mandate (`mnd_`): the first
/// 16 Crockford characters of the SHA-256 of the canonical document without `id`
/// and `signatures`. Minted once; a reader never re-derives it.
pub fn derive_id(prefix: &str, doc: &Value) -> String {
    let canon = agent_messaging_envelope::canonical_json(&without(doc, &["id", "signatures"]));
    let digest = Sha256::digest(canon.as_bytes());
    format!("{prefix}_{}", crockford32(&digest, 16))
}

fn now_string(t: DateTime<Utc>) -> String {
    t.to_rfc3339_opts(SecondsFormat::Secs, true)
}

fn parse_time(s: &str) -> Option<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(s)
        .ok()
        .map(|d| d.with_timezone(&Utc))
}

// ---------- minting ----------

/// Sign a document under a tag and add the signature entry to `signatures`.
pub fn add_signature(
    doc: &mut Value,
    tag: &str,
    role: &str,
    kp: &KeyPair,
    at: DateTime<Utc>,
) -> agent_messaging_envelope::Result<()> {
    let sig = sign_tagged(kp, tag, &without(doc, &["signatures"]))?;
    let entry =
        json!({ "role": role, "key": kp.public_key(), "signed_at": now_string(at), "sig": sig });
    if let Some(Value::Array(a)) = doc.get_mut("signatures") {
        a.push(entry);
    } else {
        doc["signatures"] = json!([entry]);
    }
    Ok(())
}

/// Mint a version-1 charter signed by one root key (threshold 1).
pub fn new_charter(
    domain: &str,
    name: &str,
    root: &KeyPair,
    created_at: DateTime<Utc>,
) -> agent_messaging_envelope::Result<Value> {
    let mut doc = json!({
        "charter": "v1",
        "version": 1,
        "domain": domain,
        "name": name,
        "legal": { "jurisdiction": "none (interoperability test organization)", "registration": "none", "grade": "recorded" },
        "root_authority": { "keys": [root.public_key()], "threshold": 1, "grade": "evidence" },
        "created_at": now_string(created_at),
        "signatures": [],
    });
    doc["id"] = json!(derive_id("org", &doc));
    add_signature(&mut doc, CHARTER_TAG, "root", root, created_at)?;
    Ok(doc)
}

/// What a mandate grants, for minting.
#[derive(Debug, Clone)]
pub struct MandateGrant {
    pub holder_key: String,
    pub person: String,
    pub account: String,
    pub powers: Vec<String>,
    pub starts_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub sub_delegation_allowed: bool,
    pub max_depth: u32,
}

/// Mint a mandate issued by root authority (`issuer_mandate` is `None`) or by the
/// holder of another mandate (`Some(id)`), signed by `signer`.
pub fn new_mandate(
    organization: &str,
    issuer_mandate: Option<&str>,
    grant: &MandateGrant,
    signer: &KeyPair,
    signed_at: DateTime<Utc>,
) -> agent_messaging_envelope::Result<Value> {
    let issuer = match issuer_mandate {
        None => json!({ "kind": "root" }),
        Some(id) => json!({ "kind": "mandate", "mandate": id }),
    };
    let sub = if grant.sub_delegation_allowed {
        json!({ "allowed": true, "max_depth": grant.max_depth })
    } else {
        json!({ "allowed": false })
    };
    let mut doc = json!({
        "mandate": "v1",
        "version": 1,
        "organization": organization,
        "issuer": issuer,
        "holder": { "account": grant.account, "person": grant.person, "key": grant.holder_key },
        "powers": grant.powers,
        "scope": {},
        "settlement": { "payer": "organization" },
        "sub_delegation": sub,
        "starts_at": now_string(grant.starts_at),
        "expires_at": now_string(grant.expires_at),
        "signatures": [],
    });
    doc["id"] = json!(derive_id("mnd", &doc));
    let role = if issuer_mandate.is_none() {
        "root"
    } else {
        "issuer"
    };
    add_signature(&mut doc, MANDATE_TAG, role, signer, signed_at)?;
    Ok(doc)
}

// ---------- the chain ----------

/// A charter and the mandates from it down to a holder, topmost first.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Chain {
    pub charter: Value,
    pub mandates: Vec<Value>,
}

/// What a verified chain tells a gateway about a calling key.
#[derive(Debug, Clone, PartialEq)]
pub struct VerifiedHolder {
    pub organization_id: String,
    pub domain: String,
    pub holder_key: String,
    pub holder_person: String,
    pub powers: Vec<String>,
}

fn str_at<'a>(v: &'a Value, path: &[&str]) -> Option<&'a str> {
    let mut cur = v;
    for p in path {
        cur = cur.get(*p)?;
    }
    cur.as_str()
}

fn signatures_ok(doc: &Value, tag: &str, allowed: &HashSet<&str>, needed: usize) -> bool {
    let body = without(doc, &["signatures"]);
    let mut good: HashSet<String> = HashSet::new();
    for s in doc
        .get("signatures")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let (Some(key), Some(sig)) = (
            s.get("key").and_then(Value::as_str),
            s.get("sig").and_then(Value::as_str),
        ) else {
            continue;
        };
        if allowed.contains(key) && verify_tagged_sig(key, tag, &body, sig) {
            good.insert(key.to_string());
        }
    }
    good.len() >= needed.max(1)
}

fn in_force(m: &Value, now: DateTime<Utc>) -> bool {
    let (Some(s), Some(e)) = (
        str_at(m, &["starts_at"]).and_then(parse_time),
        str_at(m, &["expires_at"]).and_then(parse_time),
    ) else {
        return false;
    };
    s <= now && now < e
}

fn powers_of(m: &Value) -> Vec<String> {
    m.get("powers")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(|p| p.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default()
}

/// Check that a sub-mandate is no broader than its issuer's: powers a subset,
/// expiry no later, ceilings no higher.
fn narrows(sub: &Value, issuer: &Value) -> bool {
    let issuer_powers = powers_of(issuer);
    if !powers_of(sub).iter().all(|p| issuer_powers.contains(p)) {
        return false;
    }
    match (
        str_at(sub, &["expires_at"]).and_then(parse_time),
        str_at(issuer, &["expires_at"]).and_then(parse_time),
    ) {
        (Some(a), Some(b)) if a <= b => {}
        _ => return false,
    }
    for k in ["per_engagement", "per_month"] {
        let s = sub
            .get("ceiling")
            .and_then(|c| c.get(k))
            .and_then(Value::as_u64);
        let i = issuer
            .get("ceiling")
            .and_then(|c| c.get(k))
            .and_then(Value::as_u64);
        match (s, i) {
            (Some(s), Some(i)) if s > i => return false,
            (None, Some(_)) => return false,
            _ => {}
        }
    }
    true
}

/// Verify a chain from its charter to `signing_key`, at `now`, and that the
/// holder has `required_power` when one is named. The charter's domain is not
/// checked here: that is the domain proof's job.
pub fn verify_chain(
    chain: &Chain,
    signing_key: &str,
    now: DateTime<Utc>,
    required_power: Option<&str>,
) -> Result<VerifiedHolder> {
    let charter = &chain.charter;
    let charter_id =
        str_at(charter, &["id"]).ok_or_else(|| MandateError::Charter("no id".into()))?;
    let roots: HashSet<&str> = charter
        .pointer("/root_authority/keys")
        .and_then(Value::as_array)
        .map(|a| a.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();
    let threshold = charter
        .pointer("/root_authority/threshold")
        .and_then(Value::as_u64)
        .unwrap_or(1) as usize;
    if roots.is_empty() || !signatures_ok(charter, CHARTER_TAG, &roots, threshold) {
        return Err(MandateError::Charter(
            "root signatures do not verify".into(),
        ));
    }
    let domain =
        str_at(charter, &["domain"]).ok_or_else(|| MandateError::Charter("no domain".into()))?;
    if chain.mandates.is_empty() {
        return Err(MandateError::NoMandate("the chain holds no mandate".into()));
    }
    for (i, m) in chain.mandates.iter().enumerate() {
        if str_at(m, &["organization"]) != Some(charter_id) {
            return Err(MandateError::Mandate("names another organization".into()));
        }
        if !in_force(m, now) {
            return Err(MandateError::Mandate("not in force".into()));
        }
        if i == 0 {
            if str_at(m, &["issuer", "kind"]) != Some("root")
                || !signatures_ok(m, MANDATE_TAG, &roots, threshold)
            {
                return Err(MandateError::Mandate(
                    "root signature does not verify".into(),
                ));
            }
        } else {
            let above = &chain.mandates[i - 1];
            if str_at(m, &["issuer", "kind"]) != Some("mandate")
                || str_at(m, &["issuer", "mandate"]) != str_at(above, &["id"])
            {
                return Err(MandateError::Mandate(
                    "not issued under the mandate above".into(),
                ));
            }
            let Some(holder_key) = str_at(above, &["holder", "key"]) else {
                return Err(MandateError::Mandate("the issuer holds no key".into()));
            };
            let allowed: HashSet<&str> = [holder_key].into_iter().collect();
            if !signatures_ok(m, MANDATE_TAG, &allowed, 1) {
                return Err(MandateError::Mandate(
                    "issuer signature does not verify".into(),
                ));
            }
            // Every mandate above must allow sub-delegation deep enough.
            for (a, anc) in chain.mandates[..i].iter().enumerate() {
                let allowed = anc
                    .pointer("/sub_delegation/allowed")
                    .and_then(Value::as_bool)
                    == Some(true);
                let max = anc
                    .pointer("/sub_delegation/max_depth")
                    .and_then(Value::as_u64)
                    .unwrap_or(0) as usize;
                if !allowed || i - a > max {
                    return Err(MandateError::Mandate(
                        "sub-delegation not allowed that deep".into(),
                    ));
                }
            }
            if !narrows(m, above) {
                return Err(MandateError::Mandate("widens its issuer's mandate".into()));
            }
        }
    }
    let last = chain.mandates.last().expect("checked non-empty");
    let holder_key = str_at(last, &["holder", "key"]).unwrap_or("");
    if holder_key != signing_key {
        return Err(MandateError::NoMandate(
            "the signing key is not the holder of the last mandate".into(),
        ));
    }
    let powers = powers_of(last);
    if let Some(p) = required_power {
        if !powers.iter().any(|x| x == p) {
            return Err(MandateError::MissingPower(p.to_string()));
        }
    }
    Ok(VerifiedHolder {
        organization_id: charter_id.to_string(),
        domain: domain.to_string(),
        holder_key: holder_key.to_string(),
        holder_person: str_at(last, &["holder", "person"])
            .unwrap_or("")
            .to_string(),
        powers,
    })
}

// ---------- the domain proof ----------

/// The document an organization serves at [`DOMAIN_PROOF_PATH`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct DomainProof {
    pub format: String,
    pub charter: String,
    pub domain: String,
    /// The charter and mandates, so a reader needs no registry.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub chain: Option<Chain>,
}

impl DomainProof {
    pub fn new(domain: &str, chain: &Chain) -> Self {
        DomainProof {
            format: DOMAIN_PROOF_FORMAT.to_string(),
            charter: str_at(&chain.charter, &["id"]).unwrap_or("").to_string(),
            domain: domain.to_string(),
            chain: Some(chain.clone()),
        }
    }
}

/// Fetches an organization's domain proof from its domain.
#[async_trait::async_trait]
pub trait ProofFetcher: Send + Sync {
    async fn fetch(&self, domain: &str) -> std::result::Result<DomainProof, String>;
}

/// Fetches the proof over HTTPS. In `test_mode`, and only then, a domain on
/// `localhost` or `127.0.0.1` is fetched over plain HTTP. Production config must
/// never enable it.
pub struct HttpsProofFetcher {
    client: reqwest::Client,
    test_mode: bool,
}

impl HttpsProofFetcher {
    pub fn new(test_mode: bool) -> Self {
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(5))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .expect("http client");
        HttpsProofFetcher { client, test_mode }
    }
}

/// Whether `domain` is a plain DNS name a gateway may fetch from in production:
/// letters, digits, hyphens and dots, at least one dot, not an IP literal.
pub fn plausible_public_domain(domain: &str) -> bool {
    let ok_chars = domain
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.');
    let labels: Vec<&str> = domain.split('.').collect();
    ok_chars
        && labels.len() >= 2
        && labels
            .iter()
            .all(|l| !l.is_empty() && !l.starts_with('-') && !l.ends_with('-'))
        && !labels.iter().all(|l| l.chars().all(|c| c.is_ascii_digit()))
        && domain != "localhost"
        && !domain.ends_with(".localhost")
        && !domain.ends_with(".internal")
        && !domain.ends_with(".local")
        && domain.len() <= 253
}

fn is_local_test_domain(domain: &str) -> bool {
    let host = domain.split(':').next().unwrap_or("");
    let port_ok = domain
        .split(':')
        .nth(1)
        .map(|p| p.chars().all(|c| c.is_ascii_digit()) && !p.is_empty())
        .unwrap_or(true);
    (host == "localhost" || host == "127.0.0.1") && port_ok && domain.matches(':').count() <= 1
}

#[async_trait::async_trait]
impl ProofFetcher for HttpsProofFetcher {
    async fn fetch(&self, domain: &str) -> std::result::Result<DomainProof, String> {
        let url = if self.test_mode && is_local_test_domain(domain) {
            format!("http://{domain}{DOMAIN_PROOF_PATH}")
        } else if plausible_public_domain(domain) {
            format!("https://{domain}{DOMAIN_PROOF_PATH}")
        } else {
            return Err("not a domain a proof is fetched from".into());
        };
        let resp = self
            .client
            .get(&url)
            .send()
            .await
            .map_err(|e| format!("fetch: {}", e.without_url()))?;
        if !resp.status().is_success() {
            return Err(format!("status {}", resp.status().as_u16()));
        }
        if resp.content_length().unwrap_or(0) > 256 * 1024 {
            return Err("too large".into());
        }
        let bytes = resp
            .bytes()
            .await
            .map_err(|e| format!("read: {}", e.without_url()))?;
        if bytes.len() > 256 * 1024 {
            return Err("too large".into());
        }
        serde_json::from_slice(&bytes).map_err(|e| format!("parse: {e}"))
    }
}

/// Verifies a calling organization by the Mandate rules: its domain proof fetched
/// from its own domain, then the mandate chain to the signing key. Proofs are
/// kept for a short time so a burst of calls is one fetch.
pub struct OrganizationVerifier {
    fetcher: Box<dyn ProofFetcher>,
    ttl: Duration,
    cache: Mutex<HashMap<String, (Instant, DomainProof)>>,
}

impl OrganizationVerifier {
    pub fn new(fetcher: Box<dyn ProofFetcher>, ttl: Duration) -> Self {
        OrganizationVerifier {
            fetcher,
            ttl,
            cache: Mutex::new(HashMap::new()),
        }
    }

    /// The production verifier: HTTPS only.
    pub fn https() -> Self {
        Self::new(
            Box::new(HttpsProofFetcher::new(false)),
            Duration::from_secs(30),
        )
    }

    /// For tests only: also fetches `localhost` domains over plain HTTP.
    pub fn https_with_local_test_mode() -> Self {
        Self::new(
            Box::new(HttpsProofFetcher::new(true)),
            Duration::from_secs(1),
        )
    }

    /// The domain proof of `domain`, from the cache or the domain.
    pub async fn proof(&self, domain: &str) -> Result<DomainProof> {
        if let Some((at, p)) = self.cache.lock().unwrap().get(domain) {
            if at.elapsed() < self.ttl {
                return Ok(p.clone());
            }
        }
        let proof = self
            .fetcher
            .fetch(domain)
            .await
            .map_err(MandateError::DomainProof)?;
        if proof.domain != domain {
            return Err(MandateError::DomainProof(
                "the proof is for another domain".into(),
            ));
        }
        let mut cache = self.cache.lock().unwrap();
        if cache.len() > 256 {
            cache.clear();
        }
        cache.insert(domain.to_string(), (Instant::now(), proof.clone()));
        Ok(proof)
    }

    /// Verify that `signing_key` holds a mandate in force for the organization
    /// whose domain is `domain`, carried in `chain`: the proof at the domain names
    /// the charter, the charter names the domain, and the chain verifies.
    pub async fn verify(
        &self,
        domain: &str,
        chain: &Chain,
        signing_key: &str,
        now: DateTime<Utc>,
        required_power: Option<&str>,
    ) -> Result<VerifiedHolder> {
        let proof = self.proof(domain).await?;
        if Some(proof.charter.as_str()) != str_at(&chain.charter, &["id"]) {
            return Err(MandateError::DomainProof(
                "the proof names another charter".into(),
            ));
        }
        let v = verify_chain(chain, signing_key, now, required_power)?;
        if v.domain != domain {
            return Err(MandateError::Charter(
                "the charter names another domain".into(),
            ));
        }
        Ok(v)
    }
}

/// Read a signing key from a seed, for hosts that keep seeds in the environment.
pub fn key_from_seed(seed: &str) -> agent_messaging_envelope::Result<KeyPair> {
    keypair_from_seed(seed.trim())
}

#[cfg(test)]
mod tests {
    use super::*;

    const FIXTURE: &str = include_str!("../tests/fixtures/mandate-documents.json");

    fn fixture() -> Value {
        serde_json::from_str(FIXTURE).unwrap()
    }

    fn named(name: &str) -> Value {
        fixture()["signatures"]
            .as_array()
            .unwrap()
            .iter()
            .find(|s| s["name"] == name)
            .unwrap_or_else(|| panic!("no fixture {name}"))["document"]
            .clone()
    }

    fn at(s: &str) -> DateTime<Utc> {
        parse_time(s).unwrap()
    }

    const MARISOL: &str = "UBZZ2FT4COUPIWSBWTXD2XR5DCZTXG6MIBRRJ6EPT24YJ5IS2FG2SVX7";
    const TOM: &str = "UAZE3Y7YCJHGWIK3KKK6GE5EFKNXXNKQ7BFKI3OHG2GQTYSZPZOMEUK3";

    #[test]
    fn signatures_match_the_conformance_fixture() {
        for s in fixture()["signatures"].as_array().unwrap() {
            let doc = &s["document"];
            let tag = s["tag"].as_str().unwrap();
            let expect_valid = s["expect"] == "valid";
            let body = without(doc, &["signatures"]);
            let sig = &doc["signatures"][0];
            let ok = verify_tagged_sig(
                sig["key"].as_str().unwrap(),
                tag,
                &body,
                sig["sig"].as_str().unwrap(),
            );
            assert_eq!(ok, expect_valid, "{}", s["name"]);
        }
    }

    #[test]
    fn identifiers_match_the_conformance_fixture() {
        for i in fixture()["identifiers"].as_array().unwrap() {
            let prefix = i["prefix"].as_str().unwrap();
            let id = derive_id(prefix, &i["document"]);
            assert_eq!(id, i["expect_id"].as_str().unwrap(), "{}", i["name"]);
        }
    }

    fn fixture_chain() -> Chain {
        Chain {
            charter: named("charter signed by root authority"),
            mandates: vec![
                named("root-issued mandate"),
                named("sub-mandate signed by the holder above"),
            ],
        }
    }

    #[test]
    fn a_two_level_chain_verifies_to_the_last_holder() {
        let chain = fixture_chain();
        let v = verify_chain(&chain, TOM, at("2026-08-10T00:00:00Z"), Some("form")).unwrap();
        assert_eq!(v.domain, "harborandline.example");
        assert_eq!(v.holder_key, TOM);
        // The upper holder is not the last holder of this chain.
        assert!(matches!(
            verify_chain(&chain, MARISOL, at("2026-08-10T00:00:00Z"), None),
            Err(MandateError::NoMandate(_))
        ));
        // The sub-mandate holds no power `terminate`.
        assert_eq!(
            verify_chain(&chain, TOM, at("2026-08-10T00:00:00Z"), Some("terminate")),
            Err(MandateError::MissingPower("terminate".into()))
        );
        // Expired, and not yet started.
        assert!(verify_chain(&chain, TOM, at("2026-12-20T00:00:00Z"), None).is_err());
        assert!(verify_chain(&chain, TOM, at("2026-08-02T00:00:00Z"), None).is_err());
        // The upper mandate alone verifies for its holder.
        let top = Chain {
            charter: chain.charter.clone(),
            mandates: vec![chain.mandates[0].clone()],
        };
        assert!(verify_chain(&top, MARISOL, at("2026-12-20T00:00:00Z"), Some("terminate")).is_ok());
    }

    #[test]
    fn a_broken_chain_is_refused() {
        let mut chain = fixture_chain();
        // A changed member breaks the root signature.
        chain.mandates[0]["powers"] =
            json!(["form", "amend", "terminate", "award", "nda", "write"]);
        assert!(verify_chain(&chain, TOM, at("2026-08-10T00:00:00Z"), None).is_err());
        // A mandate for another organization.
        let mut chain = fixture_chain();
        chain.mandates[1]["organization"] = json!("org_other");
        assert!(verify_chain(&chain, TOM, at("2026-08-10T00:00:00Z"), None).is_err());
        // A chain with no mandate holds none.
        let chain = Chain {
            charter: named("charter signed by root authority"),
            mandates: vec![],
        };
        assert!(matches!(
            verify_chain(&chain, TOM, at("2026-08-10T00:00:00Z"), None),
            Err(MandateError::NoMandate(_))
        ));
    }

    #[test]
    fn a_minted_organization_verifies() {
        let root = KeyPair::new_user();
        let holder = KeyPair::new_user();
        let now = Utc::now();
        let chain = crate::org::issue_chain(
            "minted.example",
            "Minted",
            &root,
            &holder.public_key(),
            "Gateway",
            &["form", "terminate"],
            now,
            chrono::Duration::days(30),
        )
        .unwrap();
        let v = verify_chain(
            &chain,
            &holder.public_key(),
            now + chrono::Duration::hours(1),
            Some("form"),
        )
        .unwrap();
        assert_eq!(v.domain, "minted.example");
        assert!(
            verify_chain(&chain, &root.public_key(), now, None).is_err(),
            "the root key holds no mandate"
        );
        // The identifier of a minted charter re-derives.
        assert_eq!(
            derive_id("org", &chain.charter),
            chain.charter["id"].as_str().unwrap()
        );
    }

    #[test]
    fn domains_a_proof_is_fetched_from() {
        assert!(plausible_public_domain("mesh-interop-abc.a.run.app"));
        assert!(!plausible_public_domain("localhost"));
        assert!(!plausible_public_domain("127.0.0.1"));
        assert!(!plausible_public_domain("10.0.0.1"));
        assert!(!plausible_public_domain("a.example:8080"));
        assert!(!plausible_public_domain("a.example/path"));
        assert!(!plausible_public_domain("metadata.internal"));
        assert!(is_local_test_domain("localhost:8123"));
        assert!(is_local_test_domain("127.0.0.1:1"));
        assert!(!is_local_test_domain("localhost.evil.example"));
        assert!(!is_local_test_domain("evil.example:80"));
    }

    #[tokio::test]
    async fn production_fetcher_never_uses_plain_http_for_localhost() {
        let f = HttpsProofFetcher::new(false);
        let e = f.fetch("localhost:1").await.unwrap_err();
        assert!(e.contains("not a domain"), "{e}");
    }
}
