//! The host interface: everything a gateway asks of the host that keeps its mesh.
//!
//! The gateway holds no state of its own. It asks the host which mesh an address
//! belongs to and what connections it has, whether an item still passes the mesh's
//! rules, to call an agent, and to record what happened. Joining, the owners'
//! answer to a request for a connection, and the gateway's own Tasks need a few
//! more questions, each documented below.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Who may read a mesh's card (Agent Meshes section 7.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Listing {
    Hidden,
    Organization,
    Public,
}

/// A mesh, as the gateway needs to see it.
#[derive(Debug, Clone, PartialEq)]
pub struct MeshView {
    pub id: String,
    /// The opaque id in the mesh's gateway address.
    pub gateway_id: String,
    /// The organization's domain.
    pub organization: String,
    pub name: String,
    pub listing: Listing,
    /// False once the mesh has closed. A closed mesh has no gateway.
    pub open: bool,
}

/// One end of a connection.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct End {
    pub mesh: String,
    pub organization: String,
}

/// An item a connection shares. Agent Meshes names an agent item by its handle or
/// address; a gateway must not reveal either (rule 19), so a connection written by
/// this gateway names each item by an opaque item id the host chose.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ConnectionItem {
    pub agent: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ConnectionState {
    Proposed,
    Open,
    Ended,
}

/// A signed act of an organization (Connections between organizations, section 1).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Act {
    pub by: String,
    pub at: String,
    /// `<signing key>:<base64url signature>` over the act's signed bytes.
    pub signature: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Ended {
    pub by: String,
    pub at: String,
    /// `until`, `ended-by-sharer`, `ended-by-receiver` or `mesh-closed`.
    pub reason: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signature: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Trail {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub proposed: Option<Act>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub accepted: Option<Act>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ended: Option<Ended>,
}

/// The connection document of Agent Meshes section 9.2 with the additions of
/// Connections between organizations section 6.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Connection {
    pub format: String,
    pub id: String,
    /// The sharing mesh.
    pub from: End,
    /// The receiving mesh.
    pub to: End,
    pub items: Vec<ConnectionItem>,
    /// RFC 3339.
    pub until: String,
    pub state: ConnectionState,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub terms: Option<Value>,
    pub trail: Trail,
}

impl Connection {
    pub const FORMAT: &'static str = "mesh-connection-v1";

    pub fn until_time(&self) -> Option<DateTime<Utc>> {
        DateTime::parse_from_rfc3339(&self.until)
            .ok()
            .map(|d| d.with_timezone(&Utc))
    }

    /// Open, and not past its `until`. Ending stops access at once, and so does
    /// reaching the end time (Agent Meshes rule 17).
    pub fn is_open_at(&self, now: DateTime<Utc>) -> bool {
        self.state == ConnectionState::Open && self.until_time().is_some_and(|u| now < u)
    }

    pub fn names_item(&self, item: &str) -> bool {
        self.items.iter().any(|i| i.agent == item)
    }
}

/// What the sharing mesh's rules say about an item, in the words of
/// section 6 of the gateway: where the agent runs, each certification with whether
/// it is stated or attested, and its standing in the sharing organization. None of
/// it names the agent.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ItemFacts {
    /// The item's opaque id, as a connection names it.
    pub item: String,
    /// What the item is called to the receiving mesh, in the owners' words. Shown
    /// as the skill's name in the extended Agent Card.
    pub name: String,
    pub about: String,
    pub runs_in: String,
    pub certifications: Vec<Certification>,
    pub standing: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Certification {
    pub name: String,
    /// `stated` or `attested`.
    pub status: String,
}

/// Who started a piece of work in the receiving mesh (gateway rule 12).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum StartedBy {
    Person(String),
    Agent(String),
}

impl StartedBy {
    pub fn label(&self) -> String {
        match self {
            StartedBy::Person(p) => format!("person:{p}"),
            StartedBy::Agent(a) => format!("agent:{a}"),
        }
    }
}

/// What the host is asked to do with an agent.
#[derive(Debug, Clone)]
pub enum AgentOperation {
    /// Start work, or continue the agent's own Task when `agent_task_id` is set.
    /// `message` is an A2A Message: `role` and `parts`, nothing of the caller's.
    Send {
        message: Value,
        agent_task_id: Option<String>,
    },
    /// Read the agent's Task.
    Get { agent_task_id: String },
    /// Cancel the agent's Task.
    Cancel { agent_task_id: String },
    /// Read a file the agent's answer pointed at, so the gateway can carry the
    /// bytes in the answer instead of the agent's address.
    Fetch { url: String },
}

#[derive(Debug, Clone)]
pub struct AgentCall {
    pub mesh_id: String,
    pub item: String,
    pub operation: AgentOperation,
    /// Who started the work in the receiving mesh.
    pub started_by: StartedBy,
}

/// What an agent answered.
#[derive(Debug, Clone)]
pub struct AgentAnswer {
    /// The A2A result: `{"task": ...}` or `{"message": ...}`. For
    /// [`AgentOperation::Fetch`], `{"raw": "<base64>", "mediaType": ..., "filename": ...}`.
    pub result: Value,
    /// Strings that say where the agent is: its addresses, handle, Agent Card
    /// address and the names of its servers. The gateway removes each from
    /// everything it returns.
    pub marks: Vec<String>,
}

/// Why a call did not return an answer. Either way, the caller is told only that
/// the item could not complete the call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AgentFailure {
    Unreachable,
    Refused,
}

/// A Task the gateway presents as its own (gateway rule 14).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GatewayTask {
    /// The gateway's own Task id.
    pub id: String,
    pub context_id: String,
    pub mesh_id: String,
    pub connection: String,
    pub item: String,
    /// The calling organization, and the key that started the Task. Only that key
    /// may read or cancel it.
    pub organization: String,
    pub caller_key: String,
    pub started_by: StartedBy,
    /// The agent's own Task id, which is never shown to the caller.
    pub agent_task_id: Option<String>,
    pub agent_context_id: Option<String>,
}

/// What the host tells the gateway about a record of use. Never the work's content.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Record {
    pub at: DateTime<Utc>,
    /// The sharing mesh whose gateway took or refused the request.
    pub mesh: String,
    /// The calling organization and mesh, where the caller was identified.
    pub organization: Option<String>,
    pub calling_mesh: Option<String>,
    pub operation: String,
    pub connection: Option<String>,
    pub item: Option<String>,
    pub started_by: Option<String>,
    /// `taken` or `refused`.
    pub outcome: String,
    /// Why a request was refused. Kept for the owners; the caller never sees it.
    pub reason: Option<String>,
}

/// A request for a connection, signed by the asking organization.
#[derive(Debug, Clone)]
pub struct ConnectionRequest {
    pub mesh_id: String,
    pub organization: String,
    pub calling_mesh: String,
    /// The offerings the asker names, in the words of the sharing mesh's card.
    pub items_asked: Vec<String>,
    pub asked_by: String,
}

/// How the sharing mesh's owners answer a request: what to share and until when.
#[derive(Debug, Clone)]
pub struct ProposalTerms {
    pub items: Vec<String>,
    pub until: DateTime<Utc>,
    pub terms: Option<Value>,
}

/// A person of the mesh's organization, as the host knows them.
#[derive(Debug, Clone, PartialEq)]
pub struct Person {
    pub id: String,
    pub organization: String,
}

#[derive(Debug, Clone, PartialEq)]
pub enum MembershipChange {
    AskToJoin { note: Option<String> },
    Withdraw,
    Join,
}

/// The host interface.
#[async_trait::async_trait]
pub trait Host: Send + Sync {
    // ---- the four questions ----

    /// Which mesh does this gateway address belong to? `None` when no gateway has
    /// that address. The view says whether the mesh is open and who may read its
    /// card.
    async fn mesh(&self, gateway_id: &str) -> Option<MeshView>;

    /// The connections of `mesh_id` with `organization`, in any state: those the
    /// mesh shares, and those it receives. The gateway finds the one a request
    /// names, and decides whether it is open.
    async fn connections(&self, mesh_id: &str, organization: &str) -> Vec<Connection>;

    /// Does this item still pass the sharing mesh's rules? `None` when it does
    /// not, or is not an item of the mesh. Otherwise the facts the rules test.
    async fn item_passes_rules(&self, mesh_id: &str, item: &str) -> Option<ItemFacts>;

    /// Call the agent behind an item, as the host itself and in any way the
    /// agent declares. The caller's signature and credentials are not passed.
    async fn call_agent(&self, call: AgentCall) -> Result<AgentAnswer, AgentFailure>;

    /// Record a request the gateway took or refused. A record holds no content.
    async fn record(&self, record: Record);

    // ---- what the gateway keeps ----

    /// Save a connection: a proposal made or received, an acceptance, an end.
    async fn save_connection(&self, connection: &Connection);

    /// Remember an envelope as seen. `false` when `(from, id)` was seen before
    /// (Agent Messaging section 22.2). The memory should outlive a restart and be
    /// shared by every instance of the host.
    async fn remember_envelope(&self, from: &str, id: &str) -> bool;

    /// A Task the gateway presents as its own, by the gateway's Task id.
    async fn task(&self, id: &str) -> Option<GatewayTask>;
    async fn save_task(&self, task: &GatewayTask);

    // ---- decisions that belong to the owners ----

    /// A request for a connection arrived. Record it and tell the owners; return
    /// the proposal the owners' rule makes, or `None` to leave it for them.
    async fn answer_connection_request(&self, request: &ConnectionRequest)
        -> Option<ProposalTerms>;

    /// Who is this person? `None` when the request is not from a person signed in
    /// at the host, or from an agent acting for one (Agent Messaging section 4.16).
    /// `headers` are the request's HTTP headers, names in lower case.
    async fn person(&self, mesh_id: &str, headers: &[(String, String)]) -> Option<Person>;

    /// Ask to join, withdraw, or join. `false` refuses, for any reason, and the
    /// caller is not told which.
    async fn membership(&self, mesh_id: &str, person: &Person, change: MembershipChange) -> bool;
}
