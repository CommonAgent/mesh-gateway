//! The test host's side of the gateway's host interface.

use std::sync::{Arc, Mutex};

use base64::Engine;
use chrono::{Duration, Utc};
use mesh_gateway::host::*;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::agents::{Agents, KINDS};
use crate::identity::Identity;
use crate::store::Store;

pub struct TestHost {
    pub store: Arc<dyn Store>,
    pub identity: Arc<Identity>,
    pub agents: Arc<Agents>,
    pub connection_hours: i64,
    http: reqwest::Client,
    /// Meshes added after start, for tests of a hidden mesh. The deployed host has none.
    extra: Mutex<Vec<MeshView>>,
}

impl TestHost {
    pub fn new(
        store: Arc<dyn Store>,
        identity: Arc<Identity>,
        agents: Arc<Agents>,
        connection_hours: i64,
    ) -> Self {
        let http = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(15))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .expect("http client");
        TestHost {
            store,
            identity,
            agents,
            connection_hours,
            http,
            extra: Mutex::new(Vec::new()),
        }
    }

    /// The opaque id of the item behind agent `key`. Stable for a gateway.
    pub fn item_id(&self, key: &str) -> String {
        let d = Sha256::digest(format!("item:{key}:{}", self.identity.gateway_id).as_bytes());
        format!(
            "item_{}",
            d.iter()
                .take(6)
                .map(|b| format!("{b:02x}"))
                .collect::<String>()
        )
    }

    pub fn item_ids(&self) -> Vec<String> {
        KINDS.iter().map(|k| self.item_id(k.key)).collect()
    }

    pub fn public_mesh(&self) -> MeshView {
        MeshView {
            id: self.identity.mesh_id.clone(),
            gateway_id: self.identity.gateway_id.clone(),
            organization: self.identity.domain.clone(),
            name: "Interop test mesh".into(),
            listing: Listing::Public,
            open: true,
        }
    }

    /// Add a mesh, as a test does to check a hidden gateway.
    pub fn add_mesh(&self, mesh: MeshView) {
        self.extra.lock().unwrap().push(mesh);
    }

    fn kind_of(&self, item: &str) -> Option<&'static str> {
        KINDS
            .iter()
            .find(|k| self.item_id(k.key) == item)
            .map(|k| k.key)
    }

    async fn agent_rpc(
        &self,
        key: &str,
        method: &str,
        params: Value,
    ) -> Result<Value, AgentFailure> {
        // The card names the interface the agent is called at.
        let card: Value = self
            .http
            .get(self.agents.card_url(key))
            .send()
            .await
            .map_err(|_| AgentFailure::Unreachable)?
            .json()
            .await
            .map_err(|_| AgentFailure::Unreachable)?;
        let url = card
            .pointer("/supportedInterfaces/0/url")
            .and_then(Value::as_str)
            .ok_or(AgentFailure::Unreachable)?
            .to_string();
        let (hk, hv) = self.agents.internal_header();
        let resp = self
            .http
            .post(url)
            .header(hk, hv)
            .header("a2a-version", "1.0")
            .json(&json!({ "jsonrpc": "2.0", "id": 1, "method": method, "params": params }))
            .send()
            .await
            .map_err(|_| AgentFailure::Unreachable)?;
        let v: Value = resp.json().await.map_err(|_| AgentFailure::Unreachable)?;
        match v.get("result") {
            Some(r) => Ok(r.clone()),
            None => Err(AgentFailure::Refused),
        }
    }
}

#[async_trait::async_trait]
impl Host for TestHost {
    async fn mesh(&self, gateway_id: &str) -> Option<MeshView> {
        let public = self.public_mesh();
        if public.gateway_id == gateway_id {
            return Some(public);
        }
        self.extra
            .lock()
            .unwrap()
            .iter()
            .find(|m| m.gateway_id == gateway_id)
            .cloned()
    }

    async fn connections(&self, mesh_id: &str, organization: &str) -> Vec<Connection> {
        self.store.connections(mesh_id, organization).await
    }

    async fn item_passes_rules(&self, mesh_id: &str, item: &str) -> Option<ItemFacts> {
        if mesh_id != self.identity.mesh_id {
            return None;
        }
        let key = self.kind_of(item)?;
        let kind = Agents::kind(key)?;
        Some(ItemFacts {
            item: item.to_string(),
            name: kind.item_name.into(),
            about: kind.item_about.into(),
            runs_in: "host".into(),
            certifications: vec![Certification {
                name: "Interop test".into(),
                status: "stated".into(),
            }],
            standing: "good standing".into(),
        })
    }

    async fn call_agent(&self, call: AgentCall) -> Result<AgentAnswer, AgentFailure> {
        let key = self.kind_of(&call.item).ok_or(AgentFailure::Refused)?;
        let base = self.agents.base(key);
        let marks = vec![
            base.clone(),
            self.agents.card_url(key),
            format!("/agents/{key}"),
            self.agents.handle(key),
            format!("{key}-task-"),
            format!("{key}-ctx-"),
        ];
        let result = match call.operation {
            AgentOperation::Send { message, .. } => {
                self.agent_rpc(key, "SendMessage", json!({ "message": message }))
                    .await?
            }
            AgentOperation::Get { agent_task_id } => {
                self.agent_rpc(key, "GetTask", json!({ "id": agent_task_id }))
                    .await?
            }
            AgentOperation::Cancel { agent_task_id } => {
                self.agent_rpc(key, "CancelTask", json!({ "id": agent_task_id }))
                    .await?
            }
            AgentOperation::Fetch { url } => {
                // Only a file of this agent.
                if !url.starts_with(&format!("{base}/files/")) {
                    return Err(AgentFailure::Refused);
                }
                let (hk, hv) = self.agents.internal_header();
                let resp = self
                    .http
                    .get(&url)
                    .header(hk, hv)
                    .send()
                    .await
                    .map_err(|_| AgentFailure::Unreachable)?;
                if !resp.status().is_success() {
                    return Err(AgentFailure::Refused);
                }
                let media = resp
                    .headers()
                    .get("content-type")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("application/octet-stream")
                    .to_string();
                let bytes = resp.bytes().await.map_err(|_| AgentFailure::Unreachable)?;
                if bytes.len() > 1024 * 1024 {
                    return Err(AgentFailure::Refused);
                }
                json!({ "raw": base64::engine::general_purpose::STANDARD.encode(&bytes), "mediaType": media })
            }
        };
        Ok(AgentAnswer { result, marks })
    }

    async fn record(&self, record: Record) {
        self.store.add_record(&record).await;
    }

    async fn save_connection(&self, connection: &Connection) {
        self.store.save_connection(connection).await;
    }

    async fn remember_envelope(&self, from: &str, id: &str) -> bool {
        self.store.remember(from, id).await
    }

    async fn task(&self, id: &str) -> Option<GatewayTask> {
        self.store.task(id).await
    }

    async fn save_task(&self, task: &GatewayTask) {
        self.store.save_task(task).await;
    }

    /// The rule of this host: any properly signed request for a connection is
    /// answered with a proposal that shares both test agents and expires in 24 hours.
    async fn answer_connection_request(
        &self,
        _request: &ConnectionRequest,
    ) -> Option<ProposalTerms> {
        Some(ProposalTerms {
            items: self.item_ids(),
            until: Utc::now() + Duration::hours(self.connection_hours),
            terms: None,
        })
    }

    /// Nobody signs in at this host, so no request is from a person.
    async fn person(&self, _mesh_id: &str, _headers: &[(String, String)]) -> Option<Person> {
        None
    }

    async fn membership(
        &self,
        _mesh_id: &str,
        _person: &Person,
        _change: MembershipChange,
    ) -> bool {
        false
    }
}
