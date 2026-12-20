//! Minting an organization's charter and a mandate for a key, for hosts and tests.

use agent_messaging_envelope::KeyPair;
use chrono::{DateTime, Duration, Utc};

use crate::mandate::{new_charter, new_mandate, Chain, MandateGrant};

/// A charter for `domain` signed by `root`, and one mandate issued by root
/// authority to `holder_key`, valid from `now` for `valid_for`.
#[allow(clippy::too_many_arguments)]
pub fn issue_chain(
    domain: &str,
    name: &str,
    root: &KeyPair,
    holder_key: &str,
    person: &str,
    powers: &[&str],
    now: DateTime<Utc>,
    valid_for: Duration,
) -> agent_messaging_envelope::Result<Chain> {
    let charter = new_charter(domain, name, root, now)?;
    let org_id = charter["id"].as_str().unwrap_or_default().to_string();
    let grant = MandateGrant {
        holder_key: holder_key.to_string(),
        person: person.to_string(),
        account: "acct_gateway".to_string(),
        powers: powers.iter().map(|p| p.to_string()).collect(),
        starts_at: now,
        expires_at: now + valid_for,
        sub_delegation_allowed: false,
        max_depth: 0,
    };
    let mandate = new_mandate(&org_id, None, &grant, root, now)?;
    Ok(Chain {
        charter,
        mandates: vec![mandate],
    })
}
