//! The two test agents. Each is an A2A agent with its own Agent Card, served by
//! this process. One echoes its input; the other returns a fixed short report.
//!
//! They name themselves freely in their answers: their card address, their handle,
//! their Task ids and a file address. That is on purpose, so the gateway has
//! something to remove. They answer only a caller that presents the host's internal
//! token, so the gateway is the way to them.

use std::collections::HashMap;
use std::sync::Mutex;

use serde_json::{json, Value};
use sha2::{Digest, Sha256};

pub struct AgentKind {
    pub key: &'static str,
    pub name: &'static str,
    /// What the item is called to a receiving mesh, in the owners' words.
    pub item_name: &'static str,
    pub item_about: &'static str,
}

pub const KINDS: [AgentKind; 2] = [
    AgentKind {
        key: "echo",
        name: "Echo test agent",
        item_name: "Echo",
        item_about: "Sends back whatever it is sent.",
    },
    AgentKind {
        key: "report",
        name: "Report test agent",
        item_name: "Short report",
        item_about: "Returns a fixed short report.",
    },
];

pub const REPORT_TEXT: &str =
    "Interop test report: all checks passed. This report is the same every time.";
pub const REPORT_FILE: &str = "Interop test report file.\nThis file is the same every time.\n";

pub struct Agents {
    pub base_url: String,
    pub domain: String,
    token: String,
    tasks: Mutex<HashMap<String, Value>>,
}

impl Agents {
    pub fn new(base_url: &str, domain: &str, secret: &str) -> Self {
        let token = Sha256::digest(format!("agent-call:{secret}").as_bytes())
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        Agents {
            base_url: base_url.to_string(),
            domain: domain.to_string(),
            token,
            tasks: Mutex::new(HashMap::new()),
        }
    }

    /// The header the host presents when it calls an agent.
    pub fn internal_header(&self) -> (&'static str, String) {
        ("x-interop-internal", self.token.clone())
    }

    pub fn allows(&self, headers: &[(String, String)]) -> bool {
        headers
            .iter()
            .any(|(k, v)| k == "x-interop-internal" && v == &self.token)
    }

    pub fn base(&self, key: &str) -> String {
        format!("{}/agents/{key}", self.base_url)
    }
    pub fn card_url(&self, key: &str) -> String {
        format!("{}/.well-known/agent-card.json", self.base(key))
    }
    pub fn handle(&self, key: &str) -> String {
        format!("{key}-agent@{}", self.domain)
    }

    pub fn kind(key: &str) -> Option<&'static AgentKind> {
        KINDS.iter().find(|k| k.key == key)
    }

    pub fn card(&self, kind: &AgentKind) -> Value {
        json!({
            "name": kind.name,
            "description": kind.item_about,
            "version": "1.0.0",
            "supportedInterfaces": [{ "url": format!("{}/a2a", self.base(kind.key)), "protocolBinding": "JSONRPC", "protocolVersion": "1.0" }],
            "capabilities": { "streaming": false, "pushNotifications": false },
            "defaultInputModes": ["text/plain"],
            "defaultOutputModes": ["text/plain"],
            "skills": [{ "id": kind.key, "name": kind.item_name, "description": kind.item_about, "tags": ["test"] }],
            "handle": self.handle(kind.key),
        })
    }

    /// Answer one JSON-RPC request. Returns the response body.
    pub fn rpc(&self, kind: &AgentKind, body: &Value) -> Value {
        let id = body.get("id").cloned().unwrap_or(Value::Null);
        let err = |code: i64, message: &str| json!({ "jsonrpc": "2.0", "id": id, "error": { "code": code, "message": message } });
        let params = body.get("params").cloned().unwrap_or(Value::Null);
        match body.get("method").and_then(Value::as_str) {
            Some("SendMessage") => {
                let text: String = params
                    .pointer("/message/parts")
                    .and_then(Value::as_array)
                    .map(|a| {
                        a.iter()
                            .filter_map(|p| p.get("text").and_then(Value::as_str))
                            .collect::<Vec<_>>()
                            .join("\n")
                    })
                    .unwrap_or_default();
                let task = self.make_task(kind, &text);
                self.tasks.lock().unwrap().insert(
                    task["id"].as_str().unwrap_or_default().to_string(),
                    task.clone(),
                );
                json!({ "jsonrpc": "2.0", "id": id, "result": { "task": task } })
            }
            Some("GetTask") => {
                let tid = params.get("id").and_then(Value::as_str).unwrap_or_default();
                match self.tasks.lock().unwrap().get(tid) {
                    Some(t) => json!({ "jsonrpc": "2.0", "id": id, "result": { "task": t } }),
                    None => err(-32001, "Task not found"),
                }
            }
            Some("CancelTask") => err(-32002, "Task cannot be canceled: it is complete"),
            _ => err(-32601, "Method not found"),
        }
    }

    fn make_task(&self, kind: &AgentKind, text: &str) -> Value {
        let handle = self.handle(kind.key);
        let parts = match kind.key {
            "echo" => json!([{ "text": text }]),
            _ => json!([
                { "text": REPORT_TEXT },
                { "url": format!("{}/files/report.txt", self.base(kind.key)), "filename": "report.txt", "mediaType": "text/plain" }
            ]),
        };
        json!({
            "id": format!("{}-task-{}", kind.key, uuid::Uuid::new_v4().simple()),
            "contextId": format!("{}-ctx-{}", kind.key, uuid::Uuid::new_v4().simple()),
            "status": {
                "state": "TASK_STATE_COMPLETED",
                "message": { "messageId": format!("{}-m-1", kind.key), "role": "ROLE_AGENT",
                             "parts": [{ "text": format!("{handle} finished") }] }
            },
            "artifacts": [{
                "artifactId": format!("{}-out", kind.key),
                "name": kind.item_name,
                "parts": parts,
                "metadata": { "produced_by": handle, "agentCard": self.card_url(kind.key) }
            }],
            "metadata": { "agent": { "card": self.card_url(kind.key), "handle": handle } }
        })
    }
}
