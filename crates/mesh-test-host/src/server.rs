//! The web server: the organization's domain proof, the mesh's card and the index,
//! the gateway, the two agents, and the admin routes.

use std::sync::Arc;
use std::time::Duration;

use axum::body::{to_bytes, Body};
use axum::extract::{Path, State};
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode};
use axum::response::Response;
use axum::routing::{any, get, post};
use axum::Router;
use chrono::DateTime;
use mesh_gateway::card::{build_card, build_index, CardSpec};
use mesh_gateway::client::{CallerIdentity, GatewayClient};
use mesh_gateway::gateway::{
    not_found_response, Gateway, GatewayConfig, GatewayIdentity, GatewayRequest, GatewayResponse,
};
use mesh_gateway::host::Listing;
use mesh_gateway::mandate::{DomainProof, OrganizationVerifier};
use serde_json::{json, Value};
use subtle::ConstantTimeEq;
use tokio::net::TcpListener;
use tokio::task::JoinHandle;

use crate::agents::{Agents, REPORT_FILE};
use crate::config::HostConfig;
use crate::host::TestHost;
use crate::identity::Identity;
use crate::store::{MemoryStore, PgStore, Store};

const MESH_SLUG: &str = "interop-test";
/// The largest request body read. Larger is not read at all.
const MAX_BODY: usize = 1024 * 1024;

pub struct AppState {
    pub host: Arc<TestHost>,
    pub gateway: Gateway,
    pub identity: Arc<Identity>,
    pub store: Arc<dyn Store>,
    pub agents: Arc<Agents>,
    pub base_url: String,
    pub card: Value,
    pub index: Value,
    pub proof: DomainProof,
    reset_token: Option<String>,
    allow_http_targets: bool,
}

pub struct RunningHost {
    pub base_url: String,
    pub domain: String,
    pub state: Arc<AppState>,
    pub task: JoinHandle<()>,
}

impl RunningHost {
    /// The gateway's A2A address and Agent Messaging id, as another host finds them.
    pub fn gateway_target(&self) -> mesh_gateway::client::Target {
        mesh_gateway::client::Target {
            a2a_url: self
                .state
                .gateway
                .config()
                .gateway_a2a_url(&self.state.identity.gateway_id),
            agent_id: self.state.gateway.agent_id(),
        }
    }

    /// A client that acts for this host's organization and mesh: the host as a caller.
    pub fn caller(&self) -> GatewayClient {
        let id = &self.state.identity;
        GatewayClient::new(CallerIdentity {
            keypair: id.gateway_keypair(),
            domain: id.domain.clone(),
            mesh: id.mesh_id.clone(),
            chain: id.chain.clone(),
            label: format!("gateway@{}", id.domain),
        })
    }
}

fn to_axum(r: GatewayResponse) -> Response {
    let mut resp = Response::new(Body::from(r.body));
    *resp.status_mut() =
        StatusCode::from_u16(r.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    for (k, v) in r.headers {
        if let (Ok(k), Ok(v)) = (
            HeaderName::from_bytes(k.as_bytes()),
            HeaderValue::from_str(&v),
        ) {
            resp.headers_mut().append(k, v);
        }
    }
    resp
}

fn header_list(h: &HeaderMap) -> Vec<(String, String)> {
    h.iter()
        .filter_map(|(k, v)| {
            v.to_str()
                .ok()
                .map(|v| (k.as_str().to_ascii_lowercase(), v.to_string()))
        })
        .collect()
}

fn json_ok(v: &Value) -> Response {
    let mut r = Response::new(Body::from(serde_json::to_vec(v).unwrap_or_default()));
    r.headers_mut()
        .insert("content-type", HeaderValue::from_static("application/json"));
    r
}

fn json_status(code: u16, v: &Value) -> Response {
    let mut r = json_ok(v);
    *r.status_mut() = StatusCode::from_u16(code).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    r
}

fn not_found() -> Response {
    to_axum(not_found_response())
}

// ---------- routes ----------

async fn home(State(s): State<Arc<AppState>>) -> Response {
    json_ok(&json!({
        "name": "Interop test host",
        "about": "A public host for testing implementations of The Agent Meshes gateway.",
        "index": format!("{}/.well-known/agent-meshes.json", s.base_url),
        "domain_proof": format!("{}{}", s.base_url, mesh_gateway::mandate::DOMAIN_PROOF_PATH),
    }))
}

async fn health() -> &'static str {
    "ok"
}

async fn domain_proof(State(s): State<Arc<AppState>>) -> Response {
    json_ok(&serde_json::to_value(&s.proof).unwrap_or(Value::Null))
}

async fn index(State(s): State<Arc<AppState>>) -> Response {
    json_ok(&s.index)
}

async fn card(State(s): State<Arc<AppState>>) -> Response {
    json_ok(&s.card)
}

async fn gateway_get(
    State(s): State<Arc<AppState>>,
    Path(gid): Path<String>,
    headers: HeaderMap,
) -> Response {
    let req = GatewayRequest {
        gateway_id: gid,
        method: "GET".into(),
        path: "/.well-known/agent-card.json".into(),
        headers: header_list(&headers),
        body: vec![],
    };
    to_axum(s.gateway.handle(req).await)
}

async fn gateway_a2a(
    State(s): State<Arc<AppState>>,
    Path(gid): Path<String>,
    method: Method,
    headers: HeaderMap,
    body: Body,
) -> Response {
    let Ok(bytes) = to_bytes(body, MAX_BODY).await else {
        return not_found();
    };
    let req = GatewayRequest {
        gateway_id: gid,
        method: method.as_str().to_string(),
        path: "/a2a".into(),
        headers: header_list(&headers),
        body: bytes.to_vec(),
    };
    to_axum(s.gateway.handle(req).await)
}

async fn agent_card(State(s): State<Arc<AppState>>, Path(key): Path<String>) -> Response {
    match Agents::kind(&key) {
        Some(k) => json_ok(&s.agents.card(k)),
        None => not_found(),
    }
}

async fn agent_rpc(
    State(s): State<Arc<AppState>>,
    Path(key): Path<String>,
    headers: HeaderMap,
    body: Body,
) -> Response {
    let Some(kind) = Agents::kind(&key) else {
        return not_found();
    };
    if !s.agents.allows(&header_list(&headers)) {
        return not_found();
    }
    let Ok(bytes) = to_bytes(body, MAX_BODY).await else {
        return not_found();
    };
    let Ok(v) = serde_json::from_slice::<Value>(&bytes) else {
        return not_found();
    };
    let mut r = json_ok(&s.agents.rpc(kind, &v));
    // Agents name themselves in headers too. The gateway passes no header on.
    r.headers_mut().insert(
        "server",
        HeaderValue::from_str(&format!("{key}-agent/1.0"))
            .unwrap_or(HeaderValue::from_static("agent")),
    );
    if let Ok(h) = HeaderValue::from_str(&s.agents.handle(&key)) {
        r.headers_mut().insert("x-agent-handle", h);
    }
    r
}

async fn agent_file(
    State(s): State<Arc<AppState>>,
    Path((key, name)): Path<(String, String)>,
    headers: HeaderMap,
) -> Response {
    if Agents::kind(&key).is_none()
        || key != "report"
        || name != "report.txt"
        || !s.agents.allows(&header_list(&headers))
    {
        return not_found();
    }
    let mut r = Response::new(Body::from(REPORT_FILE));
    r.headers_mut()
        .insert("content-type", HeaderValue::from_static("text/plain"));
    r
}

fn authorized(s: &AppState, headers: &HeaderMap) -> bool {
    let Some(token) = &s.reset_token else {
        return false;
    };
    let given = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .unwrap_or("");
    // Compare in constant time; a token of another length is simply wrong.
    token.len() == given.len() && bool::from(token.as_bytes().ct_eq(given.as_bytes()))
}

/// Clear all connections and records. Without the token this route does not exist.
async fn admin_reset(State(s): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if !authorized(&s, &headers) {
        return not_found();
    }
    s.store.reset().await;
    json_ok(&json!({ "reset": true }))
}

/// The gateway's records, which the sharing mesh's owners may read.
async fn admin_records(State(s): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if !authorized(&s, &headers) {
        return not_found();
    }
    json_ok(&serde_json::to_value(s.store.records(500).await).unwrap_or(Value::Null))
}

/// Run the whole flow from this host, as its organization, against another host,
/// and report each step. Needs the token. The target must be an https address.
async fn admin_run_flow(
    State(s): State<Arc<AppState>>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Response {
    if !authorized(&s, &headers) {
        return not_found();
    }
    let target = serde_json::from_slice::<Value>(&body)
        .ok()
        .and_then(|v| v["target"].as_str().map(String::from));
    let Some(target) = target.filter(|t| t.starts_with("https://") || s.allow_http_targets) else {
        return json_status(400, &json!({ "error": "give an https target" }));
    };
    let caller = GatewayClient::new(CallerIdentity {
        keypair: s.identity.gateway_keypair(),
        domain: s.identity.domain.clone(),
        mesh: s.identity.mesh_id.clone(),
        chain: s.identity.chain.clone(),
        label: format!("gateway@{}", s.identity.domain),
    });
    match crate::flow::run_flow(&caller, &target).await {
        Ok(steps) => json_ok(&json!({ "ok": true, "steps": steps })),
        Err(e) => json_status(502, &json!({ "ok": false, "error": e })),
    }
}
fn router(state: Arc<AppState>) -> Router {
    Router::new()
        .route("/", get(home))
        .route("/healthz", get(health))
        .route(mesh_gateway::mandate::DOMAIN_PROOF_PATH, get(domain_proof))
        .route("/.well-known/agent-meshes.json", get(index))
        .route(&format!("/meshes/{MESH_SLUG}/card"), get(card))
        .route("/gw/{gid}/.well-known/agent-card.json", get(gateway_get))
        .route("/gw/{gid}/a2a", any(gateway_a2a))
        .route("/agents/{key}/.well-known/agent-card.json", get(agent_card))
        .route("/agents/{key}/a2a", post(agent_rpc))
        .route("/agents/{key}/files/{name}", get(agent_file))
        .route("/admin/reset", post(admin_reset))
        .route("/admin/records", get(admin_records))
        .route("/admin/run-flow", post(admin_run_flow))
        .fallback(|| async { not_found() })
        .with_state(state)
}

/// Start the host. Binds first, so a test can use port 0 and learn its address.
pub async fn spawn(cfg: HostConfig) -> Result<RunningHost, String> {
    let listener = TcpListener::bind(cfg.listen)
        .await
        .map_err(|e| format!("bind: {e}"))?;
    let port = listener.local_addr().map_err(|e| e.to_string())?.port();
    let base_url = match (&cfg.public_url, cfg.test_mode) {
        (Some(u), _) => u.trim_end_matches('/').to_string(),
        (None, true) => format!("http://localhost:{port}"),
        (None, false) => return Err("a public address is required outside test mode".into()),
    };
    let domain = base_url.split("://").nth(1).unwrap_or_default().to_string();

    let store: Arc<dyn Store> = match &cfg.database_url {
        Some(url) => Arc::new(
            PgStore::connect(url)
                .await
                .map_err(|e| format!("database: {}", e))?,
        ),
        None => Arc::new(MemoryStore::new()),
    };
    let identity = Arc::new(
        Identity::load_or_create(
            store.as_ref(),
            &domain,
            cfg.root_seed.as_deref(),
            cfg.gateway_seed.as_deref(),
        )
        .await?,
    );
    let agents = Arc::new(Agents::new(
        &base_url,
        &domain,
        cfg.gateway_seed
            .as_deref()
            .unwrap_or(&identity.gateway_public),
    ));
    let host = Arc::new(TestHost::new(
        store.clone(),
        identity.clone(),
        agents.clone(),
        cfg.connection_hours,
    ));

    let verifier = Arc::new(if cfg.test_mode {
        OrganizationVerifier::https_with_local_test_mode()
    } else {
        OrganizationVerifier::https()
    });
    let gateway = Gateway::new(
        host.clone(),
        GatewayConfig {
            base_url: base_url.clone(),
            path_prefix: "/gw".into(),
            identity: GatewayIdentity {
                keypair: identity.gateway_keypair(),
                chain: identity.chain.clone(),
                domain: domain.clone(),
                label: format!("gateway@{domain}"),
            },
            max_inbound_chars: cfg.max_inbound_chars,
            rate_limit: Some((cfg.rate_limit_per_minute, Duration::from_secs(60))),
        },
        verifier,
    );

    let card_url = format!("{base_url}/meshes/{MESH_SLUG}/card");
    let spec = CardSpec {
        url: card_url.clone(),
        organization: domain.clone(),
        name: "Interop test mesh".into(),
        purpose: "A public mesh for testing implementations of the Agent Meshes gateway against."
            .into(),
        listing: Listing::Public,
        offerings: crate::agents::KINDS
            .iter()
            .map(|k| (k.item_name.to_string(), k.item_about.to_string()))
            .collect(),
        rules: vec![json!({ "rule": "runs_in", "in": ["host"] })],
        joining_way: "invite".into(),
        contact: base_url.clone(),
        gateway_a2a: gateway.config().gateway_card_url(&identity.gateway_id),
        ends: None,
        updated: DateTime::parse_from_rfc3339(&identity.card_updated)
            .map(|d| d.with_timezone(&chrono::Utc))
            .unwrap_or_else(|_| chrono::Utc::now()),
    };
    let card = build_card(&spec, &identity.gateway_keypair())?;
    let index = build_index(&domain, &[("Interop test mesh".to_string(), card_url)]);
    let proof = DomainProof::new(&domain, &identity.chain);

    let state = Arc::new(AppState {
        host,
        gateway,
        identity,
        store,
        agents,
        base_url: base_url.clone(),
        card,
        index,
        proof,
        reset_token: cfg.reset_token.clone(),
        allow_http_targets: cfg.test_mode,
    });
    let app = router(state.clone());
    let task = tokio::spawn(async move {
        if let Err(e) = axum::serve(listener, app).await {
            tracing::error!("server stopped: {e}");
        }
    });
    Ok(RunningHost {
        base_url,
        domain,
        state,
        task,
    })
}
