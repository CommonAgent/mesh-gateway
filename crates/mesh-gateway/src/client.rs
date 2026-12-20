//! The calling side: what a host does to ask another host's gateway for
//! something. It builds signed requests (gateway section 3) and reads the answers.
//! The conformance tests use it as the "checker acting as a host".

use std::time::Duration;

use agent_messaging_envelope::{decode_value, sign_envelope, Envelope, KeyPair, PrimitiveType};
use chrono::{SecondsFormat, Utc};
use serde_json::{json, Value};

use crate::acts::sign_act;
use crate::gateway::{EXT14_URI, GATEWAY_URI};
use crate::host::{Connection, StartedBy};
use crate::mandate::Chain;

/// Who is calling: a key, the organization it holds a mandate for, and the mesh
/// the calls are made for.
pub struct CallerIdentity {
    pub keypair: KeyPair,
    /// The organization's domain.
    pub domain: String,
    /// The calling (receiving) mesh.
    pub mesh: String,
    pub chain: Chain,
    /// Who acts are `by`.
    pub label: String,
}

/// Where a gateway is: its A2A address and the Agent Messaging id to address
/// envelopes to.
#[derive(Debug, Clone)]
pub struct Target {
    pub a2a_url: String,
    pub agent_id: String,
}

/// What a test may change in a request before it is signed, or after.
#[derive(Default)]
pub struct BuildOptions {
    /// Replace the envelope's `ts`.
    pub ts: Option<String>,
    /// Replace the envelope's `to`.
    pub to: Option<String>,
    /// Drop the envelope's signature, or the whole envelope.
    pub unsigned: bool,
    pub no_envelope: bool,
    /// Leave the mandate chain out of the metadata.
    pub no_chain: bool,
}

pub struct Raw {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl Raw {
    pub fn json(&self) -> Value {
        serde_json::from_slice(&self.body).unwrap_or(Value::Null)
    }
    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }
    /// The `result` member of a JSON-RPC answer.
    pub fn result(&self) -> Option<Value> {
        self.json().get("result").cloned()
    }
    /// The data part of a gateway answer that is a Message.
    pub fn data(&self) -> Option<Value> {
        self.result()?.pointer("/message/parts/0/data").cloned()
    }
    /// The Task of a call's answer.
    pub fn task(&self) -> Option<Value> {
        self.result()?.get("task").cloned()
    }
}

pub struct Built {
    pub body: Value,
    pub envelope_id: String,
}

pub struct GatewayClient {
    http: reqwest::Client,
    pub identity: CallerIdentity,
}

fn now_string() -> String {
    Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true)
}

impl GatewayClient {
    pub fn new(identity: CallerIdentity) -> Self {
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(20))
            .build()
            .expect("http client");
        GatewayClient { http, identity }
    }

    pub fn http(&self) -> &reqwest::Client {
        &self.http
    }

    /// Build a signed JSON-RPC request. `meta` is the gateway metadata beyond the
    /// organization, mesh and chain, which are added. `parts` is a message's parts
    /// for `SendMessage`; `id` is a Task id for `GetTask` and `CancelTask`.
    pub fn build(
        &self,
        target: &Target,
        method: &str,
        meta: Value,
        parts: Option<Value>,
        id: Option<&str>,
        opts: &BuildOptions,
    ) -> Built {
        let mut gw = json!({ "organization": self.identity.domain, "mesh": self.identity.mesh });
        if !opts.no_chain {
            gw["chain"] = serde_json::to_value(&self.identity.chain).expect("chain");
        }
        if let (Value::Object(g), Value::Object(m)) = (&mut gw, meta) {
            g.extend(m);
        }
        let (frame_params, mut outer_params) = if method == "SendMessage" {
            let mut message = json!({
                "messageId": format!("msg-{}", uuid::Uuid::new_v4().simple()),
                "role": "ROLE_USER",
                "parts": parts.unwrap_or_else(|| json!([{ "text": "" }])),
                "metadata": { GATEWAY_URI: gw },
            });
            if let Some(task) = id {
                message["taskId"] = json!(task);
            }
            (
                json!({ "message": message.clone() }),
                json!({ "message": message }),
            )
        } else {
            let mut p = json!({ "metadata": { GATEWAY_URI: gw } });
            if let Some(task) = id {
                p["id"] = json!(task);
            }
            (p.clone(), p)
        };
        let mut env = Envelope::new(PrimitiveType::Request, self.identity.keypair.public_key());
        env.to = Some(opts.to.clone().unwrap_or_else(|| target.agent_id.clone()));
        if let Some(ts) = &opts.ts {
            env.ts = ts.clone();
        }
        env.payload = Some(json!({ "a2a": { "method": method, "params": frame_params } }));
        env.meta = Some(json!({ "a2a": { "A2A-Version": "1.0" } }));
        sign_envelope(&mut env, &self.identity.keypair).expect("sign");
        let envelope_id = env.id.clone();
        let mut envelope = serde_json::to_value(&env).expect("envelope");
        if opts.unsigned {
            envelope.as_object_mut().map(|o| o.remove("sig"));
        }
        if !opts.no_envelope {
            let holder = if method == "SendMessage" {
                outer_params.pointer_mut("/message/metadata")
            } else {
                outer_params.pointer_mut("/metadata")
            };
            if let Some(Value::Object(m)) = holder {
                m.insert(EXT14_URI.into(), json!({ "envelope": envelope }));
            }
            if method == "SendMessage" {
                outer_params["message"]["extensions"] = json!([EXT14_URI, GATEWAY_URI]);
            }
        }
        Built {
            body: json!({ "jsonrpc": "2.0", "id": format!("rpc-{}", uuid::Uuid::new_v4().simple()), "method": method, "params": outer_params }),
            envelope_id,
        }
    }

    pub async fn post(&self, url: &str, body: &Value) -> Result<Raw, String> {
        let resp = self
            .http
            .post(url)
            .header("content-type", "application/json")
            .header("a2a-extensions", EXT14_URI)
            .body(serde_json::to_vec(body).map_err(|e| e.to_string())?)
            .send()
            .await
            .map_err(|e| e.without_url().to_string())?;
        let status = resp.status().as_u16();
        let headers = resp
            .headers()
            .iter()
            .map(|(k, v)| (k.as_str().to_string(), v.to_str().unwrap_or("").to_string()))
            .collect();
        let body = resp
            .bytes()
            .await
            .map_err(|e| e.without_url().to_string())?
            .to_vec();
        Ok(Raw {
            status,
            headers,
            body,
        })
    }

    pub async fn get(&self, url: &str) -> Result<Raw, String> {
        let resp = self
            .http
            .get(url)
            .send()
            .await
            .map_err(|e| e.without_url().to_string())?;
        let status = resp.status().as_u16();
        let headers = resp
            .headers()
            .iter()
            .map(|(k, v)| (k.as_str().to_string(), v.to_str().unwrap_or("").to_string()))
            .collect();
        let body = resp
            .bytes()
            .await
            .map_err(|e| e.without_url().to_string())?
            .to_vec();
        Ok(Raw {
            status,
            headers,
            body,
        })
    }

    async fn send(
        &self,
        target: &Target,
        method: &str,
        meta: Value,
        parts: Option<Value>,
        id: Option<&str>,
    ) -> Result<Raw, String> {
        let built = self.build(target, method, meta, parts, id, &BuildOptions::default());
        self.post(&target.a2a_url, &built.body).await
    }

    /// Ask the sharing mesh for a connection, naming the offerings wanted.
    pub async fn ask_for_connection(
        &self,
        target: &Target,
        offerings: &[&str],
    ) -> Result<Raw, String> {
        self.send(
            target,
            "SendMessage",
            json!({ "operation": "ask-for-connection", "items": offerings }),
            Some(json!([{ "text": "ask for a connection" }])),
            None,
        )
        .await
    }

    /// Accept a proposal: sign the act `accept` over the connection and send it.
    pub async fn accept(&self, target: &Target, connection: &Connection) -> Result<Raw, String> {
        let at = now_string();
        let signature = sign_act(
            &self.identity.keypair,
            "accept",
            connection,
            &self.identity.label,
            &at,
            None,
        )
        .map_err(|e| e.to_string())?;
        let meta = json!({ "operation": "accept", "connection": connection.id,
            "act": { "by": self.identity.label, "at": at, "signature": signature } });
        self.send(
            target,
            "SendMessage",
            meta,
            Some(json!([{ "text": "accept" }])),
            None,
        )
        .await
    }

    /// End a connection. `as_receiver` is true when this caller is the receiving
    /// mesh, calling the sharing gateway.
    pub async fn end(
        &self,
        target: &Target,
        connection: &Connection,
        as_receiver: bool,
    ) -> Result<Raw, String> {
        let at = now_string();
        let reason = if as_receiver {
            "ended-by-receiver"
        } else {
            "ended-by-sharer"
        };
        let signature = sign_act(
            &self.identity.keypair,
            "end",
            connection,
            &self.identity.label,
            &at,
            Some(reason),
        )
        .map_err(|e| e.to_string())?;
        let meta = json!({ "operation": "end", "connection": connection.id,
            "act": { "by": self.identity.label, "at": at, "signature": signature } });
        self.send(
            target,
            "SendMessage",
            meta,
            Some(json!([{ "text": "end" }])),
            None,
        )
        .await
    }

    /// Call a shared item with a text message, for a person of the receiving mesh.
    pub async fn call(
        &self,
        target: &Target,
        connection: &str,
        item: &str,
        text: &str,
        person: &str,
    ) -> Result<Raw, String> {
        let meta = json!({ "operation": "call", "connection": connection, "item": item, "started_by": StartedBy::Person(person.into()) });
        self.send(
            target,
            "SendMessage",
            meta,
            Some(json!([{ "text": text }])),
            None,
        )
        .await
    }

    pub async fn facts(
        &self,
        target: &Target,
        connection: &str,
        item: &str,
    ) -> Result<Raw, String> {
        let meta = json!({ "operation": "facts", "connection": connection, "item": item });
        self.send(
            target,
            "SendMessage",
            meta,
            Some(json!([{ "text": "facts" }])),
            None,
        )
        .await
    }

    pub async fn extended_card(&self, target: &Target) -> Result<Raw, String> {
        self.send(target, "GetExtendedAgentCard", json!({}), None, None)
            .await
    }

    pub async fn get_task(
        &self,
        target: &Target,
        connection: &str,
        task: &str,
    ) -> Result<Raw, String> {
        let _ = connection;
        self.send(target, "GetTask", json!({}), None, Some(task))
            .await
    }

    pub async fn cancel_task(&self, target: &Target, task: &str) -> Result<Raw, String> {
        self.send(target, "CancelTask", json!({}), None, Some(task))
            .await
    }
}

/// Check that a gateway's answer carries the responder's signed frame, addressed
/// to the caller as an answer to `request_id`, from `gateway_agent_id`. Returns
/// the result the frame signed.
pub fn check_signed_answer(
    result: &Value,
    gateway_agent_id: &str,
    caller_key: &str,
    request_id: &str,
) -> Result<Value, String> {
    let holder = result
        .get("task")
        .or_else(|| result.get("message"))
        .ok_or("neither a task nor a message")?;
    let envelope = holder
        .pointer(&format!(
            "/metadata/{}/envelope",
            EXT14_URI.replace('/', "~1")
        ))
        .cloned()
        .ok_or("no signed frame")?;
    let env = decode_value(envelope).map_err(|e| e.to_string())?;
    if env.from != gateway_agent_id {
        return Err("signed by another key".into());
    }
    if env.to.as_deref() != Some(caller_key) || env.in_reply_to.as_deref() != Some(request_id) {
        return Err("not an answer to this request".into());
    }
    let signed = env
        .payload
        .as_ref()
        .and_then(|p| p.pointer("/a2a/result"))
        .cloned()
        .ok_or("no result in frame")?;
    // The signed result is the result without the frame attached.
    let mut shown = result.clone();
    let key = if shown.get("task").is_some() {
        "task"
    } else {
        "message"
    };
    if let Some(Value::Object(m)) = shown.get_mut(key).and_then(|h| h.get_mut("metadata")) {
        m.remove(EXT14_URI);
    }
    if shown
        .get(key)
        .and_then(|h| h.get("metadata"))
        .and_then(Value::as_object)
        .is_some_and(|m| m.is_empty())
    {
        shown[key].as_object_mut().map(|o| o.remove("metadata"));
    }
    let mut signed_cmp = signed.clone();
    if signed_cmp
        .get(key)
        .and_then(|h| h.get("metadata"))
        .and_then(Value::as_object)
        .is_some_and(|m| m.is_empty())
    {
        signed_cmp[key]
            .as_object_mut()
            .map(|o| o.remove("metadata"));
    }
    if signed_cmp != shown {
        return Err("the answer differs from what was signed".into());
    }
    Ok(signed)
}
