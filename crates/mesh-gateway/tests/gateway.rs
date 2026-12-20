//! The gateway against a mock host, with no network: every operation, the order of
//! the checks, the identical refusals, the scrubbing and the records.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use agent_messaging_envelope::KeyPair;
use base64::Engine;
use chrono::{DateTime, Utc};
use mesh_gateway::client::{BuildOptions, CallerIdentity, GatewayClient, Target};
use mesh_gateway::host::*;
use mesh_gateway::mandate::{DomainProof, OrganizationVerifier, ProofFetcher};
use mesh_gateway::org::issue_chain;
use mesh_gateway::{
    not_found_response, Gateway, GatewayConfig, GatewayIdentity, GatewayRequest, GatewayResponse,
};
use serde_json::{json, Value};

const SECRET: &str = "SECRET-CONTENT-4711";
const AGENT_HOST: &str = "agents.private.example";
const AGENT_HANDLE: &str = "echo.agent@sharer.example";

struct MapFetcher(Mutex<HashMap<String, DomainProof>>);

#[async_trait::async_trait]
impl ProofFetcher for MapFetcher {
    async fn fetch(&self, domain: &str) -> Result<DomainProof, String> {
        self.0
            .lock()
            .unwrap()
            .get(domain)
            .cloned()
            .ok_or_else(|| "no proof".to_string())
    }
}

#[derive(Default)]
struct State {
    connections: Vec<Connection>,
    tasks: HashMap<String, GatewayTask>,
    records: Vec<Record>,
    seen: HashSet<(String, String)>,
    agent_calls: Vec<AgentCall>,
    memberships: Vec<(String, String)>,
}

struct Mock {
    meshes: Vec<MeshView>,
    state: Mutex<State>,
    items_passing: Mutex<HashSet<String>>,
}

#[async_trait::async_trait]
impl Host for Mock {
    async fn mesh(&self, gateway_id: &str) -> Option<MeshView> {
        self.meshes
            .iter()
            .find(|m| m.gateway_id == gateway_id)
            .cloned()
    }
    async fn connections(&self, mesh_id: &str, organization: &str) -> Vec<Connection> {
        let s = self.state.lock().unwrap();
        s.connections
            .iter()
            .filter(|c| {
                (c.from.mesh == mesh_id && c.to.organization == organization)
                    || (c.to.mesh == mesh_id && c.from.organization == organization)
            })
            .cloned()
            .collect()
    }
    async fn item_passes_rules(&self, _mesh_id: &str, item: &str) -> Option<ItemFacts> {
        if !self.items_passing.lock().unwrap().contains(item) {
            return None;
        }
        Some(ItemFacts {
            item: item.to_string(),
            name: "Echo".into(),
            about: "Echoes what it is sent.".into(),
            runs_in: "host".into(),
            certifications: vec![Certification {
                name: "Test cert".into(),
                status: "stated".into(),
            }],
            standing: "good".into(),
        })
    }
    async fn call_agent(&self, call: AgentCall) -> Result<AgentAnswer, AgentFailure> {
        self.state.lock().unwrap().agent_calls.push(call.clone());
        let marks = vec![AGENT_HOST.to_string(), AGENT_HANDLE.to_string()];
        match call.operation {
            AgentOperation::Send { message, .. } => {
                let text = message["parts"][0]["text"]
                    .as_str()
                    .unwrap_or("")
                    .to_string();
                Ok(AgentAnswer {
                    result: json!({ "task": {
                        "id": "agent-task-77", "contextId": "agent-ctx-77",
                        "status": { "state": "TASK_STATE_COMPLETED", "message": { "role": "ROLE_AGENT", "parts": [{ "text": format!("done by {AGENT_HANDLE}") }] } },
                        "artifacts": [{ "artifactId": "a1", "parts": [
                            { "text": format!("echo: {text} (from https://{AGENT_HOST}/echo)") },
                            { "url": format!("https://{AGENT_HOST}/echo/files/r.txt"), "filename": "r.txt", "mediaType": "text/plain" } ],
                            "metadata": { "agentCard": format!("https://{AGENT_HOST}/echo/.well-known/agent-card.json") } }],
                        "metadata": { "agent": AGENT_HANDLE }
                    } }),
                    marks,
                })
            }
            AgentOperation::Get { agent_task_id } => Ok(AgentAnswer {
                result: json!({ "task": { "id": agent_task_id, "contextId": "agent-ctx-77", "status": { "state": "TASK_STATE_WORKING" } } }),
                marks,
            }),
            AgentOperation::Cancel { .. } => Err(AgentFailure::Refused),
            AgentOperation::Fetch { .. } => Ok(AgentAnswer {
                result: json!({ "raw": base64::engine::general_purpose::STANDARD.encode("file body"), "mediaType": "text/plain", "filename": "r.txt" }),
                marks,
            }),
        }
    }
    async fn record(&self, record: Record) {
        self.state.lock().unwrap().records.push(record);
    }
    async fn save_connection(&self, c: &Connection) {
        let mut s = self.state.lock().unwrap();
        s.connections.retain(|x| x.id != c.id);
        s.connections.push(c.clone());
    }
    async fn remember_envelope(&self, from: &str, id: &str) -> bool {
        self.state
            .lock()
            .unwrap()
            .seen
            .insert((from.to_string(), id.to_string()))
    }
    async fn task(&self, id: &str) -> Option<GatewayTask> {
        self.state.lock().unwrap().tasks.get(id).cloned()
    }
    async fn save_task(&self, task: &GatewayTask) {
        self.state
            .lock()
            .unwrap()
            .tasks
            .insert(task.id.clone(), task.clone());
    }
    async fn answer_connection_request(
        &self,
        request: &ConnectionRequest,
    ) -> Option<ProposalTerms> {
        if request.organization.starts_with("noanswer") {
            return None;
        }
        Some(ProposalTerms {
            items: vec!["item_echo".into()],
            until: Utc::now() + chrono::Duration::hours(24),
            terms: None,
        })
    }
    async fn person(&self, _mesh_id: &str, headers: &[(String, String)]) -> Option<Person> {
        let who = headers.iter().find(|(k, _)| k == "x-person")?.1.clone();
        let organization = who.split('@').nth(1)?.to_string();
        Some(Person {
            id: who,
            organization,
        })
    }
    async fn membership(&self, mesh_id: &str, person: &Person, change: MembershipChange) -> bool {
        if matches!(change, MembershipChange::Join) {
            return false; // the mesh's way in is `ask`
        }
        self.state
            .lock()
            .unwrap()
            .memberships
            .push((mesh_id.to_string(), format!("{}:{:?}", person.id, change)));
        true
    }
}

struct World {
    gateway: Gateway,
    host: Arc<Mock>,
    caller: GatewayClient,
    target: Target,
    sharer_mesh: String,
}

fn mesh(id: &str, gateway_id: &str, listing: Listing) -> MeshView {
    MeshView {
        id: id.into(),
        gateway_id: gateway_id.into(),
        organization: "sharer.example".into(),
        name: "Sharer".into(),
        listing,
        open: true,
    }
}

fn identity(domain: &str, mesh: &str, now: DateTime<Utc>) -> (CallerIdentity, DomainProof) {
    let root = KeyPair::new_user();
    let key = KeyPair::new_user();
    let chain = issue_chain(
        domain,
        domain,
        &root,
        &key.public_key(),
        "Gateway",
        &["form", "terminate"],
        now,
        chrono::Duration::days(30),
    )
    .unwrap();
    let proof = DomainProof::new(domain, &chain);
    (
        CallerIdentity {
            keypair: key,
            domain: domain.into(),
            mesh: mesh.into(),
            chain,
            label: format!("gateway@{domain}"),
        },
        proof,
    )
}

fn world_with(max_chars: usize, rate: Option<(u32, Duration)>) -> World {
    let now = Utc::now();
    let (sharer_id, sharer_proof) = identity("sharer.example", "m_sharer", now);
    let (caller_id, caller_proof) = identity("caller.example", "m_caller", now);
    let fetcher = MapFetcher(Mutex::new(HashMap::from([
        ("sharer.example".to_string(), sharer_proof),
        ("caller.example".to_string(), caller_proof),
    ])));
    let verifier = Arc::new(OrganizationVerifier::new(Box::new(fetcher), Duration::ZERO));
    let host = Arc::new(Mock {
        meshes: vec![
            mesh("m_sharer", "g_public", Listing::Public),
            mesh("m_hidden", "g_hidden", Listing::Hidden),
            MeshView {
                open: false,
                ..mesh("m_closed", "g_closed", Listing::Public)
            },
        ],
        state: Mutex::new(State::default()),
        items_passing: Mutex::new(HashSet::from(["item_echo".to_string()])),
    });
    let sharer_domain = sharer_id.domain.clone();
    let gateway = Gateway::new(
        host.clone(),
        GatewayConfig {
            base_url: "https://host.example".into(),
            path_prefix: "/gw".into(),
            identity: GatewayIdentity {
                keypair: sharer_id.keypair,
                chain: sharer_id.chain,
                domain: sharer_domain,
                label: "gateway@sharer.example".into(),
            },
            max_inbound_chars: max_chars,
            rate_limit: rate,
        },
        verifier,
    );
    let target = Target {
        a2a_url: "https://host.example/gw/g_public/a2a".into(),
        agent_id: gateway.agent_id(),
    };
    World {
        gateway,
        host,
        caller: GatewayClient::new(caller_id),
        target,
        sharer_mesh: "m_sharer".into(),
    }
}

fn world() -> World {
    world_with(65_536, None)
}

impl World {
    async fn post(&self, gateway_id: &str, body: &Value) -> GatewayResponse {
        self.gateway
            .handle(GatewayRequest {
                gateway_id: gateway_id.into(),
                method: "POST".into(),
                path: "/a2a".into(),
                headers: vec![],
                body: serde_json::to_vec(body).unwrap(),
            })
            .await
    }

    async fn send(
        &self,
        method: &str,
        meta: Value,
        parts: Option<Value>,
        id: Option<&str>,
    ) -> (GatewayResponse, String) {
        self.send_with(method, meta, parts, id, &BuildOptions::default())
            .await
    }

    async fn send_with(
        &self,
        method: &str,
        meta: Value,
        parts: Option<Value>,
        id: Option<&str>,
        opts: &BuildOptions,
    ) -> (GatewayResponse, String) {
        let built = self
            .caller
            .build(&self.target, method, meta, parts, id, opts);
        (self.post("g_public", &built.body).await, built.envelope_id)
    }

    /// Ask, and accept the proposal. Returns the open connection.
    async fn connect(&self) -> Connection {
        let (resp, _) = self
            .send(
                "SendMessage",
                json!({ "operation": "ask-for-connection", "items": ["Echo"] }),
                Some(json!([{"text":"ask"}])),
                None,
            )
            .await;
        let v: Value = serde_json::from_slice(&resp.body).unwrap();
        assert_eq!(resp.status, 200, "{v}");
        let proposal: Connection =
            serde_json::from_value(v["result"]["message"]["parts"][0]["data"]["proposal"].clone())
                .unwrap();
        assert_eq!(proposal.state, ConnectionState::Proposed);
        let at = chrono::Utc::now().to_rfc3339();
        let sig = mesh_gateway::acts::sign_act(
            &self.caller.identity.keypair,
            "accept",
            &proposal,
            "caller",
            &at,
            None,
        )
        .unwrap();
        let (resp, _) = self
            .send(
                "SendMessage",
                json!({ "operation": "accept", "connection": proposal.id, "act": { "by": "caller", "at": at, "signature": sig } }),
                Some(json!([{"text":"accept"}])),
                None,
            )
            .await;
        let v: Value = serde_json::from_slice(&resp.body).unwrap();
        assert_eq!(resp.status, 200, "{v}");
        let open: Connection = serde_json::from_value(
            v["result"]["message"]["parts"][0]["data"]["connection"].clone(),
        )
        .unwrap();
        assert_eq!(open.state, ConnectionState::Open);
        open
    }

    fn call_meta(&self, c: &str, item: &str) -> Value {
        json!({ "operation": "call", "connection": c, "item": item, "started_by": { "person": "pat@caller.example" } })
    }

    fn records(&self) -> Vec<Record> {
        self.host.state.lock().unwrap().records.clone()
    }
}

fn body_of(r: &GatewayResponse) -> Value {
    serde_json::from_slice(&r.body).unwrap_or(Value::Null)
}

#[tokio::test]
async fn the_whole_flow_and_nothing_leaks() {
    let w = world();
    // Anyone reads the public card: no skills (conformance 1).
    let card = w
        .gateway
        .handle(GatewayRequest {
            gateway_id: "g_public".into(),
            method: "GET".into(),
            path: "/.well-known/agent-card.json".into(),
            headers: vec![],
            body: vec![],
        })
        .await;
    assert_eq!(card.status, 200);
    assert_eq!(body_of(&card)["skills"], json!([]));

    let c = w.connect().await;
    // The extended card lists exactly what the connection shares, never the agent.
    let (resp, _) = w.send("GetExtendedAgentCard", json!({}), None, None).await;
    let skills = body_of(&resp)["result"]["skills"].clone();
    assert_eq!(skills.as_array().unwrap().len(), 1);
    assert_eq!(skills[0]["id"], "item_echo");

    // Facts: signed, and they do not name the agent.
    let (resp, rid) = w
        .send(
            "SendMessage",
            json!({ "operation": "facts", "connection": c.id, "item": "item_echo" }),
            Some(json!([{"text":"f"}])),
            None,
        )
        .await;
    assert_eq!(resp.status, 200);
    let result = body_of(&resp)["result"].clone();
    mesh_gateway::client::check_signed_answer(
        &result,
        &w.gateway.agent_id(),
        &w.caller.identity.keypair.public_key(),
        &rid,
    )
    .unwrap();
    assert_eq!(result["message"]["parts"][0]["data"]["runs_in"], "host");

    // A call: its own Task id, a signed answer, no address anywhere.
    let (resp, rid) = w
        .send(
            "SendMessage",
            w.call_meta(&c.id, "item_echo"),
            Some(json!([{ "text": SECRET }])),
            None,
        )
        .await;
    assert_eq!(resp.status, 200);
    let whole = String::from_utf8(resp.body.clone()).unwrap();
    for leak in [
        AGENT_HOST,
        AGENT_HANDLE,
        "agent-task-77",
        "agent-ctx-77",
        "agentCard",
        "well-known/agent",
    ] {
        assert!(!whole.contains(leak), "{leak} leaked in {whole}");
    }
    assert!(resp
        .headers
        .iter()
        .all(|(k, v)| !v.contains(AGENT_HOST) && !k.contains("agent")));
    let result = body_of(&resp)["result"].clone();
    mesh_gateway::client::check_signed_answer(
        &result,
        &w.gateway.agent_id(),
        &w.caller.identity.keypair.public_key(),
        &rid,
    )
    .unwrap();
    let task = &result["task"];
    assert!(task["id"].as_str().unwrap().starts_with("gt_"));
    assert_eq!(task["status"]["state"], "TASK_STATE_COMPLETED");
    let parts = &task["artifacts"][0]["parts"];
    assert!(parts[0]["text"].as_str().unwrap().contains(SECRET));
    // The file came in the answer, not as an address.
    assert_eq!(
        mesh_gateway::gateway::decode_raw(&parts[1]).unwrap(),
        b"file body"
    );
    assert!(parts[1].get("url").is_none());
    // Nothing of the caller went to the agent.
    let sent = w
        .host
        .state
        .lock()
        .unwrap()
        .agent_calls
        .iter()
        .find_map(|c| match &c.operation {
            AgentOperation::Send { message, .. } => Some(message.to_string()),
            _ => None,
        });
    let sent = sent.unwrap();
    assert!(
        !sent.contains("caller.example") && !sent.contains("chain") && !sent.contains("envelope"),
        "{sent}"
    );

    // The gateway's Task can be read, but not by another key.
    let task_id = task["id"].as_str().unwrap().to_string();
    let (resp, _) = w.send("GetTask", json!({}), None, Some(&task_id)).await;
    assert_eq!(resp.status, 200, "{}", String::from_utf8_lossy(&resp.body));
    assert_eq!(
        body_of(&resp)["result"]["task"]["status"]["state"],
        "TASK_STATE_WORKING"
    );
    assert!(!String::from_utf8_lossy(&resp.body).contains("agent-task-77"));
    let other = world();
    let built = other.caller.build(
        &w.target,
        "GetTask",
        json!({}),
        None,
        Some(&task_id),
        &BuildOptions::default(),
    );
    assert_eq!(w.post("g_public", &built.body).await, not_found_response());

    // End it: the next call is refused exactly as an item that does not exist (conformance 3).
    let (resp, _) = w
        .send(
            "SendMessage",
            json!({ "operation": "end", "connection": c.id,
            "act": act_for_end(&w, &c) }),
            Some(json!([{"text":"end"}])),
            None,
        )
        .await;
    assert_eq!(resp.status, 200, "{}", String::from_utf8_lossy(&resp.body));
    let (after_end, _) = w
        .send(
            "SendMessage",
            w.call_meta(&c.id, "item_echo"),
            Some(json!([{"text":"x"}])),
            None,
        )
        .await;
    let (no_such_item, _) = w
        .send(
            "SendMessage",
            w.call_meta(&c.id, "item_nope"),
            Some(json!([{"text":"x"}])),
            None,
        )
        .await;
    let (no_such_conn, _) = w
        .send(
            "SendMessage",
            w.call_meta("c_nope", "item_echo"),
            Some(json!([{"text":"x"}])),
            None,
        )
        .await;
    assert_eq!(after_end, not_found_response());
    assert_eq!(no_such_item, not_found_response());
    assert_eq!(no_such_conn, not_found_response());
    // And the task cannot be read after the end.
    let (resp, _) = w.send("GetTask", json!({}), None, Some(&task_id)).await;
    assert_eq!(resp, not_found_response());
}

fn act_for_end(w: &World, c: &Connection) -> Value {
    let at = chrono::Utc::now().to_rfc3339();
    let sig = mesh_gateway::acts::sign_act(
        &w.caller.identity.keypair,
        "end",
        c,
        "caller",
        &at,
        Some("ended-by-receiver"),
    )
    .unwrap();
    json!({ "by": "caller", "at": at, "signature": sig })
}

#[tokio::test]
async fn an_item_that_stops_passing_the_rules_is_refused_like_one_that_does_not_exist() {
    let w = world();
    let c = w.connect().await;
    w.host.items_passing.lock().unwrap().clear();
    let (r, _) = w
        .send(
            "SendMessage",
            w.call_meta(&c.id, "item_echo"),
            Some(json!([{"text":"x"}])),
            None,
        )
        .await;
    assert_eq!(r, not_found_response());
    // And the extended card no longer lists it.
    let (r, _) = w.send("GetExtendedAgentCard", json!({}), None, None).await;
    assert_eq!(body_of(&r)["result"]["skills"], json!([]));
}

#[tokio::test]
async fn unsigned_replayed_stale_and_no_mandate_are_each_refused() {
    let w = world();
    let c = w.connect().await;
    let good = || w.call_meta(&c.id, "item_echo");
    let parts = || Some(json!([{"text":"hi"}]));

    // Unsigned: the envelope has no signature.
    let (r, _) = w
        .send_with(
            "SendMessage",
            good(),
            parts(),
            None,
            &BuildOptions {
                unsigned: true,
                ..Default::default()
            },
        )
        .await;
    assert_eq!(r, not_found_response());
    // No envelope at all.
    let (r, _) = w
        .send_with(
            "SendMessage",
            good(),
            parts(),
            None,
            &BuildOptions {
                no_envelope: true,
                ..Default::default()
            },
        )
        .await;
    assert_eq!(r, not_found_response());
    // Replayed: the same bytes twice.
    let built = w.caller.build(
        &w.target,
        "SendMessage",
        good(),
        parts(),
        None,
        &BuildOptions::default(),
    );
    assert_eq!(w.post("g_public", &built.body).await.status, 200);
    assert_eq!(w.post("g_public", &built.body).await, not_found_response());
    // Stale, and from the future.
    let old = (Utc::now() - chrono::Duration::minutes(30)).to_rfc3339();
    let (r, _) = w
        .send_with(
            "SendMessage",
            good(),
            parts(),
            None,
            &BuildOptions {
                ts: Some(old),
                ..Default::default()
            },
        )
        .await;
    assert_eq!(r, not_found_response());
    let future = (Utc::now() + chrono::Duration::minutes(30)).to_rfc3339();
    let (r, _) = w
        .send_with(
            "SendMessage",
            good(),
            parts(),
            None,
            &BuildOptions {
                ts: Some(future),
                ..Default::default()
            },
        )
        .await;
    assert_eq!(r, not_found_response());
    // Addressed to someone else.
    let (r, _) = w
        .send_with(
            "SendMessage",
            good(),
            parts(),
            None,
            &BuildOptions {
                to: Some("UOTHER".into()),
                ..Default::default()
            },
        )
        .await;
    assert_eq!(r, not_found_response());
    // No mandate: no chain, or a key that holds none.
    let (r, _) = w
        .send_with(
            "SendMessage",
            good(),
            parts(),
            None,
            &BuildOptions {
                no_chain: true,
                ..Default::default()
            },
        )
        .await;
    assert_eq!(r, not_found_response());
    let stranger_key = KeyPair::new_user();
    let impostor = GatewayClient::new(CallerIdentity {
        keypair: stranger_key,
        domain: w.caller.identity.domain.clone(),
        mesh: w.caller.identity.mesh.clone(),
        chain: w.caller.identity.chain.clone(),
        label: "impostor".into(),
    });
    let built = impostor.build(
        &w.target,
        "SendMessage",
        good(),
        parts(),
        None,
        &BuildOptions::default(),
    );
    assert_eq!(w.post("g_public", &built.body).await, not_found_response());
    // A mandate that lacks the power: `end` needs `terminate`, which this chain has,
    // so ask with a power the chain lacks by tampering with the chain.
    // Every refusal was recorded as refused, with no content.
    let refused = w
        .records()
        .iter()
        .filter(|r| r.outcome == "refused")
        .count();
    assert!(refused >= 7, "{refused}");
}

#[tokio::test]
async fn a_call_for_a_connection_of_another_mesh_or_organization_is_refused() {
    let w = world();
    let c = w.connect().await;
    // The calling mesh differs from the connection's receiving mesh.
    let mut meta = w.call_meta(&c.id, "item_echo");
    meta["mesh"] = json!("m_somewhere_else");
    let (r, _) = w
        .send("SendMessage", meta, Some(json!([{"text":"x"}])), None)
        .await;
    assert_eq!(r, not_found_response());
    // An operation the table does not have.
    let (r, _) = w
        .send(
            "SendMessage",
            json!({ "operation": "delete-everything" }),
            Some(json!([{"text":"x"}])),
            None,
        )
        .await;
    assert_eq!(r, not_found_response());
    // A person's operation from a host.
    let (r, _) = w
        .send(
            "SendMessage",
            json!({ "operation": "ask-to-join" }),
            Some(json!([{"text":"x"}])),
            None,
        )
        .await;
    assert_eq!(r, not_found_response());
}

#[tokio::test]
async fn a_hidden_gateway_answers_a_stranger_as_an_address_that_does_not_exist() {
    let w = world();
    let hidden_target = Target {
        a2a_url: "x".into(),
        agent_id: w.gateway.agent_id(),
    };
    let signed = w.caller.build(
        &hidden_target,
        "SendMessage",
        json!({ "operation": "ask-for-connection" }),
        Some(json!([{"text":"ask"}])),
        None,
        &BuildOptions::default(),
    );
    let nothing = w.post("g_does_not_exist", &signed.body).await;
    let hidden = w.post("g_hidden", &signed.body).await;
    assert_eq!(nothing, not_found_response());
    assert_eq!(hidden, nothing);
    for (method, path) in [
        ("GET", "/.well-known/agent-card.json"),
        ("GET", "/a2a"),
        ("POST", "/other"),
    ] {
        let req = |g: &str| GatewayRequest {
            gateway_id: g.into(),
            method: method.into(),
            path: path.into(),
            headers: vec![],
            body: b"{}".to_vec(),
        };
        assert_eq!(
            w.gateway.handle(req("g_hidden")).await,
            w.gateway.handle(req("g_does_not_exist")).await,
            "{method} {path}"
        );
    }
    // A public mesh's card, by contrast, answers.
    let public_card = w
        .gateway
        .handle(GatewayRequest {
            gateway_id: "g_public".into(),
            method: "GET".into(),
            path: "/.well-known/agent-card.json".into(),
            headers: vec![],
            body: vec![],
        })
        .await;
    assert_eq!(public_card.status, 200);
    // The hidden gateway did record that someone knocked, for its owners.
    assert!(w
        .records()
        .iter()
        .any(|r| r.mesh == "m_hidden" && r.outcome == "refused"));
}

#[tokio::test]
async fn a_closed_mesh_has_no_gateway() {
    let w = world();
    let r = w
        .gateway
        .handle(GatewayRequest {
            gateway_id: "g_closed".into(),
            method: "GET".into(),
            path: "/.well-known/agent-card.json".into(),
            headers: vec![],
            body: vec![],
        })
        .await;
    assert_eq!(r, not_found_response());
}

#[tokio::test]
async fn a_message_over_the_size_cap_is_answered_context_too_large() {
    let w = world_with(2_000, None);
    let c = w.connect().await;
    let big = "x".repeat(5_000);
    let (r, _) = w
        .send(
            "SendMessage",
            w.call_meta(&c.id, "item_echo"),
            Some(json!([{ "text": big }])),
            None,
        )
        .await;
    assert_eq!(r.status, 413);
    assert_eq!(
        body_of(&r)["error"]["data"]["agentmesh_code"],
        "CONTEXT_TOO_LARGE"
    );
    // A stranger gets no such answer.
    let (r, _) = w
        .send_with(
            "SendMessage",
            w.call_meta(&c.id, "item_echo"),
            Some(json!([{ "text": big }])),
            None,
            &BuildOptions {
                unsigned: true,
                ..Default::default()
            },
        )
        .await;
    assert_eq!(r, not_found_response());
}

#[tokio::test]
async fn a_call_over_the_rate_limit_is_told_when_to_try_again() {
    let w = world_with(65_536, Some((4, Duration::from_secs(60))));
    let c = w.connect().await; // two requests
    let mut limited = None;
    for _ in 0..4 {
        let (r, _) = w
            .send(
                "SendMessage",
                w.call_meta(&c.id, "item_echo"),
                Some(json!([{"text":"x"}])),
                None,
            )
            .await;
        if r.status == 429 {
            limited = Some(r);
            break;
        }
    }
    let r = limited.expect("a call was limited");
    assert!(r
        .headers
        .iter()
        .any(|(k, v)| k == "retry-after" && v.parse::<u64>().unwrap() >= 1));
    assert_eq!(body_of(&r)["error"]["data"]["retryable"], true);
}

#[tokio::test]
async fn records_hold_no_content_and_cover_taken_and_refused() {
    let w = world();
    let c = w.connect().await;
    let (r, _) = w
        .send(
            "SendMessage",
            w.call_meta(&c.id, "item_echo"),
            Some(json!([{ "text": SECRET }])),
            None,
        )
        .await;
    assert_eq!(r.status, 200);
    let (r, _) = w
        .send(
            "SendMessage",
            w.call_meta(&c.id, "item_nope"),
            Some(json!([{ "text": SECRET }])),
            None,
        )
        .await;
    assert_eq!(r.status, 404);
    let recs = w.records();
    assert!(recs.len() >= 4);
    let dump = serde_json::to_string(&recs).unwrap();
    assert!(!dump.contains(SECRET), "{dump}");
    let taken = recs
        .iter()
        .find(|r| {
            r.operation == "call"
                || r.operation == "SendMessage" && r.item.as_deref() == Some("item_echo")
        })
        .unwrap();
    assert_eq!(taken.mesh, w.sharer_mesh);
    assert_eq!(taken.organization.as_deref(), Some("caller.example"));
    assert_eq!(taken.calling_mesh.as_deref(), Some("m_caller"));
    assert_eq!(taken.item.as_deref(), Some("item_echo"));
    assert_eq!(
        taken.started_by.as_deref(),
        Some("person:pat@caller.example")
    );
    assert_eq!(taken.outcome, "taken");
    assert!(recs
        .iter()
        .any(|r| r.item.as_deref() == Some("item_nope") && r.outcome == "refused"));
}

#[tokio::test]
async fn a_person_of_the_organization_may_ask_to_join_but_a_stranger_may_not() {
    let w = world();
    let post = |who: Option<&str>, op: &str| {
        let body = json!({ "jsonrpc": "2.0", "id": 1, "method": "SendMessage", "params": { "message": {
            "messageId": "m", "role": "ROLE_USER", "parts": [{"text": "hi"}],
            "metadata": { mesh_gateway::gateway::GATEWAY_URI: { "operation": op, "note": "please" } } } } });
        let headers = who
            .map(|p| vec![("x-person".to_string(), p.to_string())])
            .unwrap_or_default();
        GatewayRequest {
            gateway_id: "g_public".into(),
            method: "POST".into(),
            path: "/a2a".into(),
            headers,
            body: serde_json::to_vec(&body).unwrap(),
        }
    };
    assert_eq!(
        w.gateway
            .handle(post(Some("sam@sharer.example"), "ask-to-join"))
            .await
            .status,
        200
    );
    assert_eq!(
        w.gateway
            .handle(post(Some("sam@sharer.example"), "withdraw"))
            .await
            .status,
        200
    );
    // The host refuses `join` here, and the answer is the usual one.
    assert_eq!(
        w.gateway
            .handle(post(Some("sam@sharer.example"), "join"))
            .await,
        not_found_response()
    );
    // A person of another organization, an anonymous caller, and a person asking for a host's operation.
    assert_eq!(
        w.gateway
            .handle(post(Some("eve@elsewhere.example"), "ask-to-join"))
            .await,
        not_found_response()
    );
    assert_eq!(
        w.gateway.handle(post(None, "ask-to-join")).await,
        not_found_response()
    );
    assert_eq!(
        w.gateway
            .handle(post(Some("sam@sharer.example"), "call"))
            .await,
        not_found_response()
    );
    let m = w.host.state.lock().unwrap().memberships.clone();
    assert_eq!(m.len(), 2);
}

#[tokio::test]
async fn a_proposal_from_another_host_is_checked_and_recorded() {
    // The receiving gateway takes a signed proposal from the sharing host.
    let w = world();
    // Here the caller plays the sharing organization, and the gateway is the receiving mesh `m_sharer`
    // of organization sharer.example: build a proposal that names it as receiver.
    let key = &w.caller.identity.keypair;
    let mut c = Connection {
        format: Connection::FORMAT.into(),
        id: "c_proposed1".into(),
        from: End {
            mesh: "m_caller".into(),
            organization: "caller.example".into(),
        },
        to: End {
            mesh: "m_sharer".into(),
            organization: "sharer.example".into(),
        },
        items: vec![ConnectionItem {
            agent: "item_x".into(),
        }],
        until: (Utc::now() + chrono::Duration::hours(24)).to_rfc3339(),
        state: ConnectionState::Proposed,
        terms: None,
        trail: Trail::default(),
    };
    let at = Utc::now().to_rfc3339();
    let signature = mesh_gateway::acts::sign_act(key, "propose", &c, "caller", &at, None).unwrap();
    c.trail.proposed = Some(Act {
        by: "caller".into(),
        at,
        signature,
    });
    let (r, _) = w
        .send(
            "SendMessage",
            json!({ "operation": "propose", "proposal": c }),
            Some(json!([{"text":"p"}])),
            None,
        )
        .await;
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(w.host.state.lock().unwrap().connections.len(), 1);
    // The same proposal again is refused, and so is one whose act was signed as something else.
    let (r, _) = w
        .send(
            "SendMessage",
            json!({ "operation": "propose", "proposal": c }),
            Some(json!([{"text":"p"}])),
            None,
        )
        .await;
    assert_eq!(r, not_found_response());
    let mut forged = c.clone();
    forged.id = "c_proposed2".into();
    forged.trail.proposed.as_mut().unwrap().signature = mesh_gateway::acts::sign_act(
        key,
        "accept",
        &forged,
        "caller",
        &forged.trail.proposed.clone().unwrap().at,
        None,
    )
    .unwrap();
    let (r, _) = w
        .send(
            "SendMessage",
            json!({ "operation": "propose", "proposal": forged }),
            Some(json!([{"text":"p"}])),
            None,
        )
        .await;
    assert_eq!(r, not_found_response());
}

#[tokio::test]
async fn an_organization_with_no_domain_proof_is_refused() {
    let w = world();
    let client = GatewayClient::new(identity("noanswer.example", "m_n", Utc::now()).0);
    let built = client.build(
        &w.target,
        "SendMessage",
        json!({ "operation": "ask-for-connection" }),
        Some(json!([{"text":"a"}])),
        None,
        &BuildOptions::default(),
    );
    assert_eq!(w.post("g_public", &built.body).await, not_found_response());
}
