//! The host's organization: its charter, the gateway's key and the mandate that
//! lets the key speak for the organization.

use agent_messaging_envelope::{create_agent_identity, keypair_from_seed, KeyPair};
use chrono::{Duration, SecondsFormat, Utc};
use mesh_gateway::mandate::Chain;
use mesh_gateway::org::issue_chain;
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::store::Store;

/// What is persisted. The charter's root key is not: it signs once and is then
/// kept only as a secret of the deployment.
#[derive(Clone, Serialize, Deserialize)]
struct Saved {
    domain: String,
    chain: Chain,
    gateway_public: String,
    gateway_id: String,
    mesh_id: String,
    card_updated: String,
}

pub struct Identity {
    pub domain: String,
    pub chain: Chain,
    gateway_seed: String,
    pub gateway_public: String,
    /// The opaque id in the gateway's address.
    pub gateway_id: String,
    pub mesh_id: String,
    pub card_updated: String,
}

fn random_hex(n: usize) -> String {
    uuid::Uuid::new_v4().simple().to_string()[..n].to_string()
}

impl Identity {
    pub fn gateway_keypair(&self) -> KeyPair {
        keypair_from_seed(&self.gateway_seed).expect("a seed that was valid at start is valid")
    }

    /// Load the organization from the store, or mint it. The charter is minted
    /// once for a domain and kept, so its identifier and the gateway's address stay
    /// the same across restarts (the gateway's addresses must not change while its
    /// mesh is open).
    pub async fn load_or_create(
        store: &dyn Store,
        domain: &str,
        root_seed: Option<&str>,
        gateway_seed: Option<&str>,
    ) -> Result<Identity, String> {
        let (gateway_public, gateway_seed) = match gateway_seed {
            Some(s) => {
                let kp = keypair_from_seed(s).map_err(|e| format!("GATEWAY_SEED: {e}"))?;
                (kp.public_key(), s.to_string())
            }
            None => create_agent_identity().map_err(|e| e.to_string())?,
        };
        let saved: Option<Saved> = store
            .kv_get("org")
            .await
            .and_then(|v| serde_json::from_value(v).ok());
        if let Some(s) = &saved {
            if s.domain == domain && s.gateway_public == gateway_public {
                return Ok(Identity {
                    domain: s.domain.clone(),
                    chain: s.chain.clone(),
                    gateway_seed,
                    gateway_public,
                    gateway_id: s.gateway_id.clone(),
                    mesh_id: s.mesh_id.clone(),
                    card_updated: s.card_updated.clone(),
                });
            }
        }
        let root = match root_seed {
            Some(s) => keypair_from_seed(s).map_err(|e| format!("ROOT_SEED: {e}"))?,
            None => keypair_from_seed(&create_agent_identity().map_err(|e| e.to_string())?.1)
                .map_err(|e| e.to_string())?,
        };
        let now = Utc::now();
        let chain = issue_chain(
            domain,
            "Interop test organization",
            &root,
            &gateway_public,
            "Interop test gateway",
            &["form", "terminate", "amend"],
            now,
            Duration::days(5 * 365),
        )
        .map_err(|e| e.to_string())?;
        // Keep the addresses when only a key or a domain moved.
        let (gateway_id, mesh_id) = match &saved {
            Some(s) => (s.gateway_id.clone(), s.mesh_id.clone()),
            None => (
                format!("g_{}", random_hex(16)),
                format!("m_{}", random_hex(10)),
            ),
        };
        let identity = Identity {
            domain: domain.to_string(),
            chain,
            gateway_seed,
            gateway_public,
            gateway_id,
            mesh_id,
            card_updated: now.to_rfc3339_opts(SecondsFormat::Secs, true),
        };
        let saved = Saved {
            domain: identity.domain.clone(),
            chain: identity.chain.clone(),
            gateway_public: identity.gateway_public.clone(),
            gateway_id: identity.gateway_id.clone(),
            mesh_id: identity.mesh_id.clone(),
            card_updated: identity.card_updated.clone(),
        };
        store.kv_put("org", &json!(saved)).await;
        Ok(identity)
    }
}
