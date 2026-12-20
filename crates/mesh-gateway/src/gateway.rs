//! The gateway (The Agent Meshes gateway 0.1.0-draft).
//!
//! [`Gateway::handle`] takes one HTTP request addressed to a gateway and returns
//! the response. It speaks A2A over JSON-RPC: the gateway's Agent Card, and
//! `SendMessage`, `GetTask`, `CancelTask` and `GetExtendedAgentCard`. Every request
//! from another host is a signed Agent Messaging envelope carried as Agent
//! Messaging over A2A (EXT-14) says.
//!
//! Readings of the standard chosen here, each also listed in the README:
//!
//! * Every refusal is one HTTP 404 with one body, whatever the reason, and an
//!   address that does not exist gets the same response (rules 10, 11, 20).
//!   Two answers differ on purpose, and only for a caller already identified by a
//!   signature and a mandate: a message over the size cap is answered
//!   `CONTEXT_TOO_LARGE` (Agent Messaging section 22.7 requires it), and a call
//!   over the rate limit is told when to try again (rule 16).
//! * The operation's data rides in the signed frame's message `metadata` under the
//!   gateway extension URI. The calling organization's mandate chain rides there
//!   too, so the signature covers it.
//! * The extended Agent Card is requested by `GetExtendedAgentCard` carrying a
//!   signed frame in `params.metadata`, as `CancelTask` does, because EXT-14
//!   defines no other way to authenticate it.
//! * A gateway answer that is not a Task is an A2A Message with one data part,
//!   carrying the responder's signed frame in its metadata.
//! * A connection names each shared item by an opaque item id, never by the
//!   agent's handle or address (rule 19).

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use agent_messaging_envelope::inbound::{
    addressed_to_me, fresh_enough, over_inbound_cap, InboundSource,
};
use agent_messaging_envelope::{decode_value, sign_envelope, Envelope, KeyPair, PrimitiveType};
use base64::Engine;
use chrono::{DateTime, SecondsFormat, Utc};
use serde::Deserialize;
use serde_json::{json, Map, Value};

use crate::acts::{sign_act, verify_act};
use crate::host::*;
use crate::mandate::{Chain, OrganizationVerifier, VerifiedHolder};
use crate::rate::RateLimiter;
use crate::scrub::Scrub;

/// The extension URI the gateway's metadata travels under (gateway section 3).
pub const GATEWAY_URI: &str = "https://commonagent.net/meshes/gateway/v1";
/// The extension URI of Agent Messaging over A2A (EXT-14).
pub const EXT14_URI: &str = "mesh://extensions/agent-messaging-over-a2a/v1";

/// A request to a gateway, as the host's web server received it.
#[derive(Debug, Clone)]
pub struct GatewayRequest {
    /// The opaque id in the gateway's address.
    pub gateway_id: String,
    /// `GET` or `POST`.
    pub method: String,
    /// The path after the gateway's address: `/.well-known/agent-card.json` or `/a2a`.
    pub path: String,
    /// Header names in lower case.
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct GatewayResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl GatewayResponse {
    fn json(status: u16, v: &Value) -> Self {
        GatewayResponse {
            status,
            headers: vec![
                ("content-type".into(), "application/json".into()),
                ("cache-control".into(), "no-store".into()),
            ],
            body: serde_json::to_vec(v).expect("json"),
        }
    }
}

/// The one answer a gateway gives to a refusal, and to an address that does not
/// exist. A host's web server answers every path that is not a gateway's with it.
pub fn not_found_response() -> GatewayResponse {
    GatewayResponse::json(
        404,
        &json!({ "error": { "code": "not_found", "message": "Not found." } }),
    )
}

/// The gateway's own key and the mandate chain that lets it speak for its
/// organization.
pub struct GatewayIdentity {
    pub keypair: KeyPair,
    pub chain: Chain,
    /// The organization's domain.
    pub domain: String,
    /// Who the gateway's acts are `by`.
    pub label: String,
}

pub struct GatewayConfig {
    /// The host's public base address, with no trailing slash.
    pub base_url: String,
    /// Where gateways live under the base address, such as `/gw`.
    pub path_prefix: String,
    pub identity: GatewayIdentity,
    /// The Agent Messaging size cap, in UTF-16 code units (section 22.5).
    pub max_inbound_chars: usize,
    /// At most this many calls from one organization in each window.
    pub rate_limit: Option<(u32, Duration)>,
}

impl GatewayConfig {
    pub fn gateway_a2a_url(&self, gateway_id: &str) -> String {
        format!("{}{}/{}/a2a", self.base_url, self.path_prefix, gateway_id)
    }
    pub fn gateway_card_url(&self, gateway_id: &str) -> String {
        format!(
            "{}{}/{}/.well-known/agent-card.json",
            self.base_url, self.path_prefix, gateway_id
        )
    }
}

pub struct Gateway {
    host: Arc<dyn Host>,
    cfg: GatewayConfig,
    verifier: Arc<OrganizationVerifier>,
    limiter: Option<RateLimiter>,
    clock: Arc<dyn Fn() -> DateTime<Utc> + Send + Sync>,
}

// ---------- parsing ----------

#[derive(Debug, Default, Deserialize)]
struct ActMeta {
    by: String,
    at: String,
    #[serde(default)]
    signature: String,
}

/// The gateway's metadata (gateway section 3, rule 9).
#[derive(Debug, Default, Deserialize)]
struct GwMeta {
    operation: Option<String>,
    /// The calling organization's domain.
    organization: Option<String>,
    /// The calling mesh.
    mesh: Option<String>,
    connection: Option<String>,
    item: Option<String>,
    started_by: Option<StartedBy>,
    chain: Option<Chain>,
    /// For `ask-for-connection`: the offerings asked for.
    items: Option<Vec<String>>,
    note: Option<String>,
    /// For `accept` and `end`.
    act: Option<ActMeta>,
    /// For `propose`.
    proposal: Option<Connection>,
}

enum Refuse {
    NotFound(&'static str),
    TooLarge,
    RateLimited(Duration),
}

struct Authenticated {
    env: Envelope,
    org: String,
    meta: GwMeta,
    frame_params: Value,
    holder: VerifiedHolder,
}

#[derive(Default)]
struct Ctx {
    organization: Option<String>,
    calling_mesh: Option<String>,
    operation: String,
    connection: Option<String>,
    item: Option<String>,
    started_by: Option<String>,
}

fn power_for(operation: Option<&str>) -> Option<&'static str> {
    match operation {
        Some("ask-for-connection") | Some("propose") | Some("accept") => Some("form"),
        Some("end") => Some("terminate"),
        _ => None,
    }
}

fn rfc3339(t: DateTime<Utc>) -> String {
    t.to_rfc3339_opts(SecondsFormat::Secs, true)
}

fn short_id(prefix: &str) -> String {
    format!(
        "{prefix}_{}",
        &uuid::Uuid::new_v4().simple().to_string()[..16]
    )
}

fn meta_of(params: &Value, in_message: bool) -> Value {
    let holder = if in_message {
        params.get("message").and_then(|m| m.get("metadata"))
    } else {
        params.get("metadata")
    };
    holder
        .and_then(|m| m.get(GATEWAY_URI))
        .cloned()
        .unwrap_or(Value::Null)
}

impl Gateway {
    pub fn new(
        host: Arc<dyn Host>,
        cfg: GatewayConfig,
        verifier: Arc<OrganizationVerifier>,
    ) -> Self {
        let limiter = cfg.rate_limit.map(|(max, w)| RateLimiter::new(max, w));
        Gateway {
            host,
            cfg,
            verifier,
            limiter,
            clock: Arc::new(Utc::now),
        }
    }

    /// Replace the clock. For tests.
    pub fn with_clock(mut self, clock: Arc<dyn Fn() -> DateTime<Utc> + Send + Sync>) -> Self {
        self.clock = clock;
        self
    }

    pub fn config(&self) -> &GatewayConfig {
        &self.cfg
    }

    /// The gateway's Agent Messaging id, which an envelope to it is addressed to.
    pub fn agent_id(&self) -> String {
        self.cfg.identity.keypair.public_key()
    }

    fn now(&self) -> DateTime<Utc> {
        (self.clock)()
    }

    /// Answer one request.
    pub async fn handle(&self, req: GatewayRequest) -> GatewayResponse {
        let Some(mesh) = self.host.mesh(&req.gateway_id).await else {
            return not_found_response();
        };
        if !mesh.open {
            return not_found_response();
        }
        match (req.method.as_str(), req.path.as_str()) {
            ("GET", "/.well-known/agent-card.json") => {
                // Anyone may read a gateway's public card where the mesh's listing
                // lets anyone read the mesh's card. Otherwise the address does not
                // exist (rules 4, 20).
                if mesh.listing == Listing::Public {
                    GatewayResponse::json(200, &self.agent_card(&mesh.gateway_id, &[]))
                } else {
                    not_found_response()
                }
            }
            ("POST", "/a2a") => self.rpc(&mesh, &req).await,
            _ => not_found_response(),
        }
    }

    /// The gateway's Agent Card. Public: no skills (rule 5). Extended: one skill for
    /// each item a connection shares with the caller's mesh.
    fn agent_card(&self, gateway_id: &str, skills: &[Value]) -> Value {
        json!({
            "name": "Mesh gateway",
            "description": "The gateway of a mesh.",
            "version": "0.1.0",
            "supportedInterfaces": [{
                "url": self.cfg.gateway_a2a_url(gateway_id),
                "protocolBinding": "JSONRPC",
                "protocolVersion": "1.0"
            }],
            "capabilities": {
                "streaming": false,
                "pushNotifications": false,
                "extendedAgentCard": true,
                "extensions": [
                    {
                        "uri": EXT14_URI,
                        "description": "A caller that holds an Agent Messaging key carries its own signed frame.",
                        "required": false,
                        "params": { "signed_envelope": true, "wire_versions": ["0.4.0", "0.3.0"], "agent_id": self.agent_id() }
                    },
                    {
                        "uri": GATEWAY_URI,
                        "description": "The Agent Meshes gateway 0.1.0-draft: each request names its operation in its metadata.",
                        "required": true
                    }
                ]
            },
            "defaultInputModes": ["text/plain"],
            "defaultOutputModes": ["text/plain"],
            "skills": skills,
        })
    }

    // ---------- the JSON-RPC front ----------

    async fn rpc(&self, mesh: &MeshView, req: &GatewayRequest) -> GatewayResponse {
        let mut ctx = Ctx::default();
        let result = self.rpc_inner(mesh, req, &mut ctx).await;
        let (outcome, reason, response) = match result {
            Ok((value, rpc_id)) => (
                "taken",
                None,
                GatewayResponse::json(
                    200,
                    &json!({ "jsonrpc": "2.0", "id": rpc_id, "result": value }),
                ),
            ),
            Err((Refuse::NotFound(r), _)) => ("refused", Some(r.to_string()), not_found_response()),
            Err((Refuse::TooLarge, id)) => (
                "refused",
                Some("too-large".to_string()),
                GatewayResponse::json(
                    413,
                    &json!({ "jsonrpc": "2.0", "id": id, "error": { "code": -32602, "message": "The message is too large.",
                        "data": { "agentmesh_code": "CONTEXT_TOO_LARGE", "retryable": false } } }),
                ),
            ),
            Err((Refuse::RateLimited(wait), id)) => {
                let secs = wait.as_secs().max(1);
                let mut r = GatewayResponse::json(
                    429,
                    &json!({ "jsonrpc": "2.0", "id": id, "error": { "code": -32000, "message": "Too many calls.",
                        "data": { "agentmesh_code": "RATE_LIMITED", "retryable": true, "retry_after_seconds": secs } } }),
                );
                r.headers.push(("retry-after".into(), secs.to_string()));
                ("refused", Some("rate-limited".to_string()), r)
            }
        };
        self.host
            .record(Record {
                at: self.now(),
                mesh: mesh.id.clone(),
                organization: ctx.organization,
                calling_mesh: ctx.calling_mesh,
                operation: if ctx.operation.is_empty() {
                    "unknown".into()
                } else {
                    ctx.operation
                },
                connection: ctx.connection,
                item: ctx.item,
                started_by: ctx.started_by,
                outcome: outcome.into(),
                reason,
            })
            .await;
        response
    }

    async fn rpc_inner(
        &self,
        mesh: &MeshView,
        req: &GatewayRequest,
        ctx: &mut Ctx,
    ) -> Result<(Value, Value), (Refuse, Value)> {
        let body: Value = serde_json::from_slice(&req.body)
            .map_err(|_| (Refuse::NotFound("malformed"), Value::Null))?;
        let rpc_id = body.get("id").cloned().unwrap_or(Value::Null);
        let fail = |r: Refuse| (r, rpc_id.clone());
        let method = body
            .get("method")
            .and_then(Value::as_str)
            .ok_or_else(|| fail(Refuse::NotFound("malformed")))?
            .to_string();
        let params = body.get("params").cloned().unwrap_or(Value::Null);
        ctx.operation = method.clone();
        if !matches!(
            method.as_str(),
            "SendMessage" | "GetTask" | "CancelTask" | "GetExtendedAgentCard"
        ) {
            return Err(fail(Refuse::NotFound("operation")));
        }
        let in_message = method == "SendMessage";
        let holder = if in_message {
            params.get("message").and_then(|m| m.get("metadata"))
        } else {
            params.get("metadata")
        };
        let envelope = holder
            .and_then(|m| m.get(EXT14_URI))
            .and_then(|e| e.get("envelope"))
            .cloned();

        let value = if let Some(envelope) = envelope {
            let auth = self
                .authenticate(&method, &params, envelope, ctx)
                .await
                .map_err(&fail)?;
            if let Some(limiter) = &self.limiter {
                limiter
                    .check(&auth.org)
                    .map_err(|w| fail(Refuse::RateLimited(w)))?;
            }
            self.host_operation(mesh, &method, &auth, ctx)
                .await
                .map_err(&fail)?
        } else if in_message {
            // Not a host. A person of the organization may ask to join, withdraw,
            // or join; anyone else is "anyone", who may only read cards.
            self.person_operation(mesh, req, &params, ctx)
                .await
                .map_err(&fail)?
        } else {
            return Err(fail(Refuse::NotFound("unauthenticated")));
        };
        Ok((value, rpc_id.clone()))
    }

    // ---------- signed requests (gateway section 3) ----------

    async fn authenticate(
        &self,
        method: &str,
        outer_params: &Value,
        envelope: Value,
        ctx: &mut Ctx,
    ) -> Result<Authenticated, Refuse> {
        // 1. The signature, then the mandate and its chain, before anything else.
        let env = decode_value(envelope).map_err(|_| Refuse::NotFound("signature"))?;
        if env.kind != PrimitiveType::Request {
            return Err(Refuse::NotFound("type"));
        }
        let a2a = env
            .payload
            .as_ref()
            .and_then(|p| p.get("a2a"))
            .cloned()
            .ok_or(Refuse::NotFound("frame"))?;
        if a2a.get("method").and_then(Value::as_str) != Some(method) {
            return Err(Refuse::NotFound("method"));
        }
        let frame_params = a2a.get("params").cloned().unwrap_or(Value::Null);
        let meta: GwMeta = serde_json::from_value(meta_of(&frame_params, method == "SendMessage"))
            .map_err(|_| Refuse::NotFound("metadata"))?;
        let org = meta
            .organization
            .clone()
            .ok_or(Refuse::NotFound("metadata"))?;
        let chain = meta.chain.clone().ok_or(Refuse::NotFound("no mandate"))?;
        ctx.operation = meta.operation.clone().unwrap_or_else(|| method.to_string());
        let holder = self
            .verifier
            .verify(
                &org,
                &chain,
                &env.from,
                self.now(),
                power_for(meta.operation.as_deref()),
            )
            .await
            .map_err(|_| Refuse::NotFound("mandate"))?;
        ctx.organization = Some(org.clone());
        ctx.calling_mesh = meta.mesh.clone();
        ctx.connection = meta.connection.clone();
        ctx.item = meta.item.clone();
        ctx.started_by = meta.started_by.as_ref().map(StartedBy::label);

        // 2. Agent Messaging's inbound protections (section 22): remember first,
        // then judge. The signature has been checked, so the memory is not forgeable.
        if !self.host.remember_envelope(&env.from, &env.id).await {
            return Err(Refuse::NotFound("duplicate"));
        }
        if !addressed_to_me(env.to.as_deref(), &self.agent_id()) {
            return Err(Refuse::NotFound("misaddressed"));
        }
        if !fresh_enough(&env.ts, self.now().timestamp_millis(), InboundSource::Live) {
            return Err(Refuse::NotFound("stale"));
        }
        if let Some(payload) = &env.payload {
            if over_inbound_cap(payload, self.cfg.max_inbound_chars).is_some() {
                return Err(Refuse::TooLarge);
            }
        }
        // 3. The outer request must agree with the frame (EXT-14 section 4, check 8).
        if method == "SendMessage" {
            let outer = outer_params.get("message").cloned().unwrap_or(Value::Null);
            let inner = frame_params.get("message").cloned().unwrap_or(Value::Null);
            for k in ["taskId", "contextId"] {
                if outer.get(k).is_some() && outer.get(k) != inner.get(k) {
                    return Err(Refuse::NotFound("mismatch"));
                }
            }
        } else if outer_params.get("id") != frame_params.get("id") {
            return Err(Refuse::NotFound("mismatch"));
        }
        Ok(Authenticated {
            env,
            org,
            meta,
            frame_params,
            holder,
        })
    }

    /// Sign a result as the sharing organization and attach the frame to it.
    fn sign_result(&self, auth: &Authenticated, mut result: Value) -> Value {
        let mut frame = Envelope::new(PrimitiveType::Respond, self.agent_id());
        frame.to = Some(auth.env.from.clone());
        frame.in_reply_to = Some(auth.env.id.clone());
        frame.payload = Some(json!({ "a2a": { "result": result.clone() } }));
        if sign_envelope(&mut frame, &self.cfg.identity.keypair).is_err() {
            return result;
        }
        let envelope = serde_json::to_value(&frame).unwrap_or(Value::Null);
        let holder = if result.get("task").is_some() {
            result.get_mut("task")
        } else {
            result.get_mut("message")
        };
        if let Some(Value::Object(obj)) = holder {
            if let Value::Object(m) = obj.entry("metadata").or_insert_with(|| json!({})) {
                m.insert(EXT14_URI.into(), json!({ "envelope": envelope }));
            }
        }
        result
    }

    /// A gateway answer that is not a Task: an A2A Message with one data part.
    fn data_message(&self, operation: &str, data: Value) -> Value {
        json!({ "message": {
            "messageId": short_id("gm"),
            "role": "ROLE_AGENT",
            "parts": [{ "data": data, "mediaType": "application/json" }],
            "metadata": { GATEWAY_URI: { "operation": operation, "organization": self.cfg.identity.domain, "chain": self.cfg.identity.chain } }
        } })
    }

    // ---------- what a host may do ----------

    async fn host_operation(
        &self,
        mesh: &MeshView,
        method: &str,
        auth: &Authenticated,
        ctx: &mut Ctx,
    ) -> Result<Value, Refuse> {
        match method {
            "GetExtendedAgentCard" => self.extended_card(mesh, auth).await,
            "GetTask" => self.task_op(mesh, auth, false, ctx).await,
            "CancelTask" => self.task_op(mesh, auth, true, ctx).await,
            _ => match auth.meta.operation.as_deref().unwrap_or_default() {
                "ask-for-connection" => self.ask_for_connection(mesh, auth).await,
                "propose" => self.propose(mesh, auth).await,
                "accept" => self.accept(mesh, auth).await,
                "end" => self.end(mesh, auth).await,
                "call" => self.call(mesh, auth, ctx).await,
                "facts" => self.facts(mesh, auth).await,
                // ask-to-join, withdraw and join are for a person; any other
                // operation is not taken (rule 10).
                _ => Err(Refuse::NotFound("operation")),
            },
        }
    }

    /// May a host that has no open connection reach this mesh at all? Only where the
    /// mesh's listing lets anyone read its card, or it already has a connection with
    /// the caller's organization (rules 20, 41).
    async fn reachable(&self, mesh: &MeshView, org: &str) -> bool {
        mesh.listing == Listing::Public
            || self
                .host
                .connections(&mesh.id, org)
                .await
                .iter()
                .any(|c| c.state != ConnectionState::Ended)
    }

    async fn ask_for_connection(
        &self,
        mesh: &MeshView,
        auth: &Authenticated,
    ) -> Result<Value, Refuse> {
        if !self.reachable(mesh, &auth.org).await {
            return Err(Refuse::NotFound("unreachable"));
        }
        let calling_mesh = auth.meta.mesh.clone().ok_or(Refuse::NotFound("no mesh"))?;
        let request = ConnectionRequest {
            mesh_id: mesh.id.clone(),
            organization: auth.org.clone(),
            calling_mesh: calling_mesh.clone(),
            items_asked: auth.meta.items.clone().unwrap_or_default(),
            asked_by: auth.holder.holder_person.clone(),
        };
        let terms = self.host.answer_connection_request(&request).await;
        let Some(terms) = terms.filter(|t| !t.items.is_empty() && t.until > self.now()) else {
            return Ok(self.sign_result(
                auth,
                self.data_message("ask-for-connection", json!({ "state": "received" })),
            ));
        };
        let now = rfc3339(self.now());
        let mut c = Connection {
            format: Connection::FORMAT.into(),
            id: short_id("c"),
            from: End {
                mesh: mesh.id.clone(),
                organization: mesh.organization.clone(),
            },
            to: End {
                mesh: calling_mesh,
                organization: auth.org.clone(),
            },
            items: terms
                .items
                .into_iter()
                .map(|agent| ConnectionItem { agent })
                .collect(),
            until: rfc3339(terms.until),
            state: ConnectionState::Proposed,
            terms: terms.terms,
            trail: Trail::default(),
        };
        let by = self.cfg.identity.label.clone();
        let signature = sign_act(&self.cfg.identity.keypair, "propose", &c, &by, &now, None)
            .map_err(|_| Refuse::NotFound("sign"))?;
        c.trail.proposed = Some(Act {
            by,
            at: now,
            signature,
        });
        self.host.save_connection(&c).await;
        let data = json!({
            "state": "proposed",
            "proposal": c,
            "gateway": { "a2a": self.cfg.gateway_a2a_url(&mesh.gateway_id), "agent_id": self.agent_id() }
        });
        Ok(self.sign_result(auth, self.data_message("ask-for-connection", data)))
    }

    async fn propose(&self, mesh: &MeshView, auth: &Authenticated) -> Result<Value, Refuse> {
        let c = auth
            .meta
            .proposal
            .clone()
            .ok_or(Refuse::NotFound("no proposal"))?;
        if !self.reachable(mesh, &auth.org).await {
            return Err(Refuse::NotFound("unreachable"));
        }
        let proposed = c
            .trail
            .proposed
            .clone()
            .ok_or(Refuse::NotFound("unsigned"))?;
        let key = verify_act(
            &proposed.signature,
            "propose",
            &c,
            &proposed.by,
            &proposed.at,
            None,
        )
        .ok_or(Refuse::NotFound("act"))?;
        if key != auth.env.from
            || c.state != ConnectionState::Proposed
            || c.to.mesh != mesh.id
            || c.to.organization != mesh.organization
            || c.from.organization != auth.org
            || c.items.is_empty()
            || c.until_time().is_none_or(|u| u <= self.now())
            || c.trail.accepted.is_some()
            || c.trail.ended.is_some()
        {
            return Err(Refuse::NotFound("proposal"));
        }
        if self
            .host
            .connections(&mesh.id, &auth.org)
            .await
            .iter()
            .any(|x| x.id == c.id)
        {
            return Err(Refuse::NotFound("exists"));
        }
        self.host.save_connection(&c).await;
        Ok(self.sign_result(
            auth,
            self.data_message(
                "propose",
                json!({ "state": "proposed", "connection": c.id }),
            ),
        ))
    }

    async fn find_connection(
        &self,
        mesh: &MeshView,
        auth: &Authenticated,
    ) -> Result<Connection, Refuse> {
        let id = auth
            .meta
            .connection
            .clone()
            .ok_or(Refuse::NotFound("no connection"))?;
        self.host
            .connections(&mesh.id, &auth.org)
            .await
            .into_iter()
            .find(|c| c.id == id)
            .ok_or(Refuse::NotFound("no such connection"))
    }

    async fn accept(&self, mesh: &MeshView, auth: &Authenticated) -> Result<Value, Refuse> {
        let mut c = self.find_connection(mesh, auth).await?;
        let act = auth.meta.act.as_ref().ok_or(Refuse::NotFound("unsigned"))?;
        let calling_mesh = auth
            .meta
            .mesh
            .as_deref()
            .ok_or(Refuse::NotFound("no mesh"))?;
        if c.state != ConnectionState::Proposed
            || c.from.mesh != mesh.id
            || c.to.organization != auth.org
            || c.to.mesh != calling_mesh
            || c.until_time().is_none_or(|u| u <= self.now())
        {
            return Err(Refuse::NotFound("connection state"));
        }
        let key = verify_act(&act.signature, "accept", &c, &act.by, &act.at, None)
            .ok_or(Refuse::NotFound("act"))?;
        if key != auth.env.from {
            return Err(Refuse::NotFound("act key"));
        }
        c.trail.accepted = Some(Act {
            by: act.by.clone(),
            at: act.at.clone(),
            signature: act.signature.clone(),
        });
        c.state = ConnectionState::Open;
        self.host.save_connection(&c).await;
        Ok(self.sign_result(
            auth,
            self.data_message("accept", json!({ "state": "open", "connection": c })),
        ))
    }

    async fn end(&self, mesh: &MeshView, auth: &Authenticated) -> Result<Value, Refuse> {
        let mut c = self.find_connection(mesh, auth).await?;
        let act = auth.meta.act.as_ref().ok_or(Refuse::NotFound("unsigned"))?;
        if c.state == ConnectionState::Ended {
            return Err(Refuse::NotFound("ended"));
        }
        let reason = if c.from.mesh == mesh.id && c.to.organization == auth.org {
            "ended-by-receiver"
        } else if c.to.mesh == mesh.id && c.from.organization == auth.org {
            "ended-by-sharer"
        } else {
            return Err(Refuse::NotFound("not an end"));
        };
        let key = verify_act(&act.signature, "end", &c, &act.by, &act.at, Some(reason))
            .ok_or(Refuse::NotFound("act"))?;
        if key != auth.env.from {
            return Err(Refuse::NotFound("act key"));
        }
        c.state = ConnectionState::Ended;
        c.trail.ended = Some(Ended {
            by: act.by.clone(),
            at: act.at.clone(),
            reason: reason.into(),
            signature: Some(act.signature.clone()),
        });
        self.host.save_connection(&c).await;
        Ok(self.sign_result(
            auth,
            self.data_message("end", json!({ "state": "ended", "connection": c.id })),
        ))
    }

    /// Rule 11's checks, in order, after the signature: the connection is open and
    /// its receiving mesh is the calling mesh; it names the item; the item still
    /// passes the sharing mesh's rules.
    async fn check_shared_item(
        &self,
        mesh: &MeshView,
        auth: &Authenticated,
        item: &str,
    ) -> Result<(Connection, ItemFacts), Refuse> {
        let c = self.find_connection(mesh, auth).await?;
        let calling_mesh = auth
            .meta
            .mesh
            .as_deref()
            .ok_or(Refuse::NotFound("no mesh"))?;
        if !c.is_open_at(self.now())
            || c.from.mesh != mesh.id
            || c.to.organization != auth.org
            || c.to.mesh != calling_mesh
        {
            return Err(Refuse::NotFound("connection"));
        }
        if !c.names_item(item) {
            return Err(Refuse::NotFound("item not named"));
        }
        let facts = self
            .host
            .item_passes_rules(&mesh.id, item)
            .await
            .ok_or(Refuse::NotFound("item rules"))?;
        Ok((c, facts))
    }

    async fn facts(&self, mesh: &MeshView, auth: &Authenticated) -> Result<Value, Refuse> {
        let item = auth.meta.item.clone().ok_or(Refuse::NotFound("no item"))?;
        let (c, facts) = self.check_shared_item(mesh, auth, &item).await?;
        // The facts never name the agent: `item` is the opaque id the connection
        // already names.
        let data = json!({
            "connection": c.id,
            "item": facts.item,
            "runs_in": facts.runs_in,
            "certifications": facts.certifications,
            "standing": facts.standing,
        });
        Ok(self.sign_result(auth, self.data_message("facts", data)))
    }

    async fn extended_card(&self, mesh: &MeshView, auth: &Authenticated) -> Result<Value, Refuse> {
        let calling_mesh = auth.meta.mesh.clone().ok_or(Refuse::NotFound("no mesh"))?;
        let now = self.now();
        let mut skills = Vec::new();
        for c in self.host.connections(&mesh.id, &auth.org).await {
            if c.is_open_at(now)
                && c.from.mesh == mesh.id
                && c.to.organization == auth.org
                && c.to.mesh == calling_mesh
            {
                for item in &c.items {
                    if let Some(f) = self.host.item_passes_rules(&mesh.id, &item.agent).await {
                        skills.push(json!({ "id": f.item, "name": f.name, "description": f.about, "tags": [] }));
                    }
                }
            }
        }
        Ok(self.agent_card(&mesh.gateway_id, &skills))
    }

    // ---------- passing a call on (gateway section 5) ----------

    async fn call(
        &self,
        mesh: &MeshView,
        auth: &Authenticated,
        ctx: &mut Ctx,
    ) -> Result<Value, Refuse> {
        let item = auth.meta.item.clone().ok_or(Refuse::NotFound("no item"))?;
        let started_by = auth
            .meta
            .started_by
            .clone()
            .ok_or(Refuse::NotFound("no starter"))?;
        let (c, _facts) = self.check_shared_item(mesh, auth, &item).await?;
        ctx.connection = Some(c.id.clone());
        let message = auth
            .frame_params
            .get("message")
            .cloned()
            .unwrap_or(Value::Null);
        let parts = message
            .get("parts")
            .cloned()
            .filter(|p| p.as_array().is_some_and(|a| !a.is_empty()))
            .ok_or(Refuse::NotFound("no parts"))?;
        // A message with a taskId continues one of the gateway's own Tasks.
        let existing = match message.get("taskId").and_then(Value::as_str) {
            Some(id) => Some(self.own_task(auth, &mesh.id, &c.id, &item, id).await?),
            None => None,
        };
        // Nothing of the caller goes on: a fresh message with the caller's parts.
        let mut agent_message =
            json!({ "messageId": short_id("m"), "role": "ROLE_USER", "parts": parts });
        if let Some(id) = existing.as_ref().and_then(|t| t.agent_context_id.clone()) {
            agent_message["contextId"] = json!(id);
        }
        let answer = self
            .host
            .call_agent(AgentCall {
                mesh_id: mesh.id.clone(),
                item: item.clone(),
                operation: AgentOperation::Send {
                    message: agent_message,
                    agent_task_id: existing.as_ref().and_then(|t| t.agent_task_id.clone()),
                },
                started_by: started_by.clone(),
            })
            .await;
        let task = match answer {
            Ok(a) => {
                self.present(mesh, auth, &c.id, &item, &started_by, existing, a)
                    .await
            }
            Err(_) => {
                self.failed_task(mesh, auth, &c.id, &item, &started_by, existing)
                    .await
            }
        };
        Ok(self.sign_result(auth, json!({ "task": task })))
    }

    async fn own_task(
        &self,
        auth: &Authenticated,
        mesh_id: &str,
        connection: &str,
        item: &str,
        id: &str,
    ) -> Result<GatewayTask, Refuse> {
        let t = self
            .host
            .task(id)
            .await
            .ok_or(Refuse::NotFound("no task"))?;
        // Only the key that started a Task reads or cancels it.
        if t.mesh_id != mesh_id
            || t.connection != connection
            || t.item != item
            || t.organization != auth.org
            || t.caller_key != auth.env.from
        {
            return Err(Refuse::NotFound("task"));
        }
        Ok(t)
    }

    async fn task_op(
        &self,
        mesh: &MeshView,
        auth: &Authenticated,
        cancel: bool,
        ctx: &mut Ctx,
    ) -> Result<Value, Refuse> {
        let id = auth
            .frame_params
            .get("id")
            .and_then(Value::as_str)
            .ok_or(Refuse::NotFound("no id"))?
            .to_string();
        let t = self
            .host
            .task(&id)
            .await
            .ok_or(Refuse::NotFound("no task"))?;
        ctx.connection = Some(t.connection.clone());
        ctx.item = Some(t.item.clone());
        if t.mesh_id != mesh.id || t.organization != auth.org || t.caller_key != auth.env.from {
            return Err(Refuse::NotFound("task"));
        }
        // The same checks as a call: ending a connection stops everything at once.
        let conn = self
            .host
            .connections(&mesh.id, &auth.org)
            .await
            .into_iter()
            .find(|c| c.id == t.connection)
            .ok_or(Refuse::NotFound("no such connection"))?;
        let shared = Authenticated {
            env: auth.env.clone(),
            org: auth.org.clone(),
            meta: GwMeta {
                connection: Some(t.connection.clone()),
                mesh: Some(conn.to.mesh.clone()),
                ..Default::default()
            },
            frame_params: auth.frame_params.clone(),
            holder: auth.holder.clone(),
        };
        self.check_shared_item(mesh, &shared, &t.item).await?;
        let Some(agent_task_id) = t.agent_task_id.clone() else {
            // The agent answered with a message and holds no Task: the gateway's
            // Task is complete.
            return Ok(self.sign_result(auth, json!({ "task": json!({ "id": t.id, "contextId": t.context_id, "status": { "state": "TASK_STATE_COMPLETED" } }) })));
        };
        let op = if cancel {
            AgentOperation::Cancel { agent_task_id }
        } else {
            AgentOperation::Get { agent_task_id }
        };
        let answer = self
            .host
            .call_agent(AgentCall {
                mesh_id: mesh.id.clone(),
                item: t.item.clone(),
                operation: op,
                started_by: t.started_by.clone(),
            })
            .await;
        let (connection, item, started_by) =
            (t.connection.clone(), t.item.clone(), t.started_by.clone());
        let task = match answer {
            Ok(a) => {
                self.present(mesh, auth, &connection, &item, &started_by, Some(t), a)
                    .await
            }
            Err(_) if cancel => {
                return Ok(
                    json!({ "error": { "code": -32002, "message": "The task cannot be canceled." } }),
                );
            }
            Err(_) => {
                self.failed_task(mesh, auth, &connection, &item, &started_by, Some(t))
                    .await
            }
        };
        Ok(self.sign_result(auth, json!({ "task": task })))
    }

    async fn failed_task(
        &self,
        mesh: &MeshView,
        auth: &Authenticated,
        connection: &str,
        item: &str,
        started_by: &StartedBy,
        existing: Option<GatewayTask>,
    ) -> Value {
        let t = self
            .gateway_task(
                mesh, auth, connection, item, started_by, existing, None, None,
            )
            .await;
        json!({
            "id": t.id, "contextId": t.context_id,
            "status": { "state": "TASK_STATE_FAILED", "message": {
                "messageId": short_id("gm"), "role": "ROLE_AGENT",
                "parts": [{ "text": "The item could not complete the call." }] } }
        })
    }

    #[allow(clippy::too_many_arguments)]
    async fn gateway_task(
        &self,
        mesh: &MeshView,
        auth: &Authenticated,
        connection: &str,
        item: &str,
        started_by: &StartedBy,
        existing: Option<GatewayTask>,
        agent_task_id: Option<String>,
        agent_context_id: Option<String>,
    ) -> GatewayTask {
        let mut t = existing.unwrap_or_else(|| GatewayTask {
            id: short_id("gt"),
            context_id: short_id("gx"),
            mesh_id: mesh.id.clone(),
            connection: connection.to_string(),
            item: item.to_string(),
            organization: auth.org.clone(),
            caller_key: auth.env.from.clone(),
            started_by: started_by.clone(),
            agent_task_id: None,
            agent_context_id: None,
        });
        if agent_task_id.is_some() {
            t.agent_task_id = agent_task_id;
        }
        if agent_context_id.is_some() {
            t.agent_context_id = agent_context_id;
        }
        self.host.save_task(&t).await;
        t
    }

    /// Turn the agent's answer into a Task of the gateway's own (rule 14), with
    /// nothing in it that says where the agent is (rule 15).
    #[allow(clippy::too_many_arguments)]
    async fn present(
        &self,
        mesh: &MeshView,
        auth: &Authenticated,
        connection: &str,
        item: &str,
        started_by: &StartedBy,
        existing: Option<GatewayTask>,
        answer: AgentAnswer,
    ) -> Value {
        let result = &answer.result;
        let agent_task = result.get("task");
        let agent_task_id = agent_task
            .and_then(|t| t.get("id"))
            .and_then(Value::as_str)
            .map(str::to_string);
        let agent_ctx = agent_task
            .and_then(|t| t.get("contextId"))
            .and_then(Value::as_str)
            .map(str::to_string);
        let gt = self
            .gateway_task(
                mesh,
                auth,
                connection,
                item,
                started_by,
                existing,
                agent_task_id.clone(),
                agent_ctx.clone(),
            )
            .await;

        let mut task = match agent_task {
            Some(t) => {
                let mut out = Map::new();
                out.insert("id".into(), json!(gt.id));
                out.insert("contextId".into(), json!(gt.context_id));
                for k in ["status", "artifacts", "history"] {
                    if let Some(v) = t.get(k) {
                        out.insert(k.into(), v.clone());
                    }
                }
                Value::Object(out)
            }
            None => {
                let message = result.get("message").cloned().unwrap_or(Value::Null);
                json!({ "id": gt.id, "contextId": gt.context_id,
                        "status": { "state": "TASK_STATE_COMPLETED", "message": message } })
            }
        };
        self.inline_files(mesh, item, started_by, &mut task).await;
        let mut scrub = Scrub::new(&answer.marks);
        if let Some(id) = &agent_task_id {
            scrub.replace(id, &gt.id);
        }
        if let Some(id) = &agent_ctx {
            scrub.replace(id, &gt.context_id);
        }
        scrub.clean(&mut task);
        task
    }

    /// Replace the address of each file in an answer with the file's bytes, which
    /// the host reads from the agent. The caller gets the file, not where it was.
    async fn inline_files(
        &self,
        mesh: &MeshView,
        item: &str,
        started_by: &StartedBy,
        task: &mut Value,
    ) {
        let mut urls: Vec<String> = Vec::new();
        collect_file_urls(task, &mut urls);
        let mut fetched: HashMap<String, Value> = HashMap::new();
        for url in urls {
            if fetched.contains_key(&url) {
                continue;
            }
            let got = self
                .host
                .call_agent(AgentCall {
                    mesh_id: mesh.id.clone(),
                    item: item.to_string(),
                    operation: AgentOperation::Fetch { url: url.clone() },
                    started_by: started_by.clone(),
                })
                .await;
            if let Ok(a) = got {
                if a.result
                    .get("raw")
                    .and_then(Value::as_str)
                    .is_some_and(|r| r.len() <= 2 * 1024 * 1024)
                {
                    fetched.insert(url, a.result);
                }
            }
        }
        replace_file_urls(task, &fetched);
    }

    // ---------- a person of the organization ----------

    async fn person_operation(
        &self,
        mesh: &MeshView,
        req: &GatewayRequest,
        params: &Value,
        ctx: &mut Ctx,
    ) -> Result<Value, Refuse> {
        let meta: GwMeta = serde_json::from_value(meta_of(params, true))
            .map_err(|_| Refuse::NotFound("metadata"))?;
        let person = self
            .host
            .person(&mesh.id, &req.headers)
            .await
            .ok_or(Refuse::NotFound("anyone"))?;
        ctx.operation = meta.operation.clone().unwrap_or_default();
        ctx.organization = Some(person.organization.clone());
        ctx.started_by = Some(format!("person:{}", person.id));
        // Only a person of the mesh's organization may ask or join (Agent Meshes rule 32).
        if person.organization != mesh.organization {
            return Err(Refuse::NotFound("other organization"));
        }
        let change = match meta.operation.as_deref() {
            Some("ask-to-join") => MembershipChange::AskToJoin {
                note: meta.note.clone(),
            },
            Some("withdraw") => MembershipChange::Withdraw,
            Some("join") => MembershipChange::Join,
            _ => return Err(Refuse::NotFound("operation")),
        };
        if !self.host.membership(&mesh.id, &person, change).await {
            return Err(Refuse::NotFound("membership"));
        }
        Ok(json!({ "message": {
            "messageId": short_id("gm"), "role": "ROLE_AGENT",
            "parts": [{ "data": { "state": "recorded" }, "mediaType": "application/json" }]
        } }))
    }
}

fn collect_file_urls(v: &Value, out: &mut Vec<String>) {
    match v {
        Value::Object(m) => {
            if let Some(Value::String(u)) = m.get("url") {
                out.push(u.clone());
            }
            m.values().for_each(|c| collect_file_urls(c, out));
        }
        Value::Array(a) => a.iter().for_each(|c| collect_file_urls(c, out)),
        _ => {}
    }
}

fn replace_file_urls(v: &mut Value, fetched: &HashMap<String, Value>) {
    match v {
        Value::Object(m) => {
            let url = m.get("url").and_then(Value::as_str).map(str::to_string);
            if let Some(f) = url.and_then(|u| fetched.get(&u)) {
                m.remove("url");
                m.insert("raw".into(), f.get("raw").cloned().unwrap_or(Value::Null));
                for k in ["mediaType", "filename"] {
                    if let Some(x) = f.get(k) {
                        m.entry(k).or_insert_with(|| x.clone());
                    }
                }
            }
            m.values_mut().for_each(|c| replace_file_urls(c, fetched));
        }
        Value::Array(a) => a.iter_mut().for_each(|c| replace_file_urls(c, fetched)),
        _ => {}
    }
}

/// Decode a file part's `raw` member, for callers of a gateway.
pub fn decode_raw(part: &Value) -> Option<Vec<u8>> {
    base64::engine::general_purpose::STANDARD
        .decode(part.get("raw")?.as_str()?)
        .ok()
}
