//! Two hosts, two organizations, on localhost against each other, end to end, and
//! every numbered item of the gateway's section 9 (Conformance).
//!
//! Host A is the sharing host under test. Host B is the second organization: its
//! gateway key and charter sign A's requests, and A fetches B's domain proof from
//! B's own address, so the whole Mandate check runs over real HTTP.

use std::time::Duration;

use agent_messaging_envelope::KeyPair;
use chrono::Utc;
use mesh_gateway::acts::verify_act;
use mesh_gateway::card::verify_card;
use mesh_gateway::client::{
    check_signed_answer, BuildOptions, CallerIdentity, GatewayClient, Raw, Target,
};
use mesh_gateway::gateway::{decode_raw, EXT14_URI};
use mesh_gateway::host::{Connection, ConnectionState, Listing, MeshView};
use mesh_gateway::mandate::{verify_chain, OrganizationVerifier};
use mesh_test_host::agents::{REPORT_FILE, REPORT_TEXT};
use mesh_test_host::{spawn, HostConfig, RunningHost};
use serde_json::{json, Value};

const SECRET: &str = "SECRET-CONTENT-31415";
const CARD_SCHEMA: &str = include_str!("../../mesh-gateway/tests/fixtures/mesh-card.schema.json");

async fn host() -> RunningHost {
    spawn(HostConfig::for_test()).await.expect("host starts")
}

async fn host_with(f: impl FnOnce(&mut HostConfig)) -> RunningHost {
    let mut cfg = HostConfig::for_test();
    f(&mut cfg);
    spawn(cfg).await.expect("host starts")
}

fn get_json(raw: &Raw) -> Value {
    raw.json()
}

/// Status, headers other than `date`, and body: what "the same answer" means.
fn answer(raw: &Raw) -> (u16, Vec<(String, String)>, Vec<u8>) {
    let mut h: Vec<_> = raw
        .headers
        .iter()
        .filter(|(k, _)| k != "date")
        .cloned()
        .collect();
    h.sort();
    (raw.status, h, raw.body.clone())
}

/// What a checker learns about a host from its public documents.
struct Discovered {
    target: Target,
    gateway_card_url: String,
    card: Value,
}

async fn discover(client: &GatewayClient, host: &RunningHost) -> Discovered {
    let index = client
        .get(&format!("{}/.well-known/agent-meshes.json", host.base_url))
        .await
        .unwrap();
    assert_eq!(index.status, 200);
    let index = get_json(&index);
    assert_eq!(index["format"], "agent-meshes-index-v1");
    assert_eq!(index["organization"], host.domain);
    let card_url = index["cards"][0]["url"].as_str().unwrap().to_string();
    let card = get_json(&client.get(&card_url).await.unwrap());
    let gateway_card_url = card["gateway"]["a2a"].as_str().unwrap().to_string();
    let gw_card = get_json(&client.get(&gateway_card_url).await.unwrap());
    let a2a_url = gw_card["supportedInterfaces"][0]["url"]
        .as_str()
        .unwrap()
        .to_string();
    let agent_id = gw_card["capabilities"]["extensions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["uri"] == EXT14_URI)
        .unwrap()["params"]["agent_id"]
        .as_str()
        .unwrap()
        .to_string();
    Discovered {
        target: Target { a2a_url, agent_id },
        gateway_card_url,
        card,
    }
}

/// Ask, and accept the proposal. Returns the open connection.
async fn connect(client: &GatewayClient, t: &Target) -> Connection {
    let ask = client
        .ask_for_connection(t, &["Echo", "Short report"])
        .await
        .unwrap();
    assert_eq!(ask.status, 200, "{}", ask.text());
    let proposal: Connection =
        serde_json::from_value(ask.data().unwrap()["proposal"].clone()).unwrap();
    assert_eq!(proposal.state, ConnectionState::Proposed);
    let acc = client.accept(t, &proposal).await.unwrap();
    assert_eq!(acc.status, 200, "{}", acc.text());
    let open: Connection =
        serde_json::from_value(acc.data().unwrap()["connection"].clone()).unwrap();
    assert_eq!(open.state, ConnectionState::Open);
    open
}

fn leaks(host: &RunningHost, raw: &Raw) -> Vec<String> {
    let a = &host.state.agents;
    let marks = [
        a.base("echo"),
        a.base("report"),
        a.card_url("echo"),
        a.card_url("report"),
        "/agents/".to_string(),
        a.handle("echo"),
        a.handle("report"),
        "echo-task-".to_string(),
        "echo-ctx-".to_string(),
        "report-task-".to_string(),
        "agent-card".to_string(),
        "x-agent".to_string(),
        "echo-agent".to_string(),
        "report-agent".to_string(),
    ];
    let mut whole = raw.text().to_ascii_lowercase();
    for (k, v) in &raw.headers {
        whole.push_str(&format!("\n{k}: {v}").to_ascii_lowercase());
    }
    marks
        .iter()
        .filter(|m| whole.contains(&m.to_ascii_lowercase()))
        .cloned()
        .collect()
}

#[tokio::test]
async fn two_hosts_end_to_end() {
    let a = host().await;
    let b = host().await;
    let client = b.caller();

    // ---- read the card ----
    let d = discover(&client, &a).await;
    let schema: Value = serde_json::from_str(CARD_SCHEMA).unwrap();
    let validator = jsonschema::validator_for(&schema).unwrap();
    // The schema wants https addresses; the test hosts are on http://localhost, so check the card as if they were https.
    let https_card: Value = serde_json::from_str(
        &d.card
            .to_string()
            .replace("http://localhost", "https://localhost"),
    )
    .unwrap();
    assert!(
        validator.is_valid(&https_card),
        "card does not validate: {:?}",
        validator
            .iter_errors(&https_card)
            .map(|e| e.to_string())
            .collect::<Vec<_>>()
    );
    assert_eq!(d.card["name"], "Interop test mesh");
    assert_eq!(d.card["listing"], "public");
    // The card is signed by a key holding a mandate in force for the organization,
    // whose domain proof is served by the host at its own address.
    let verifier = OrganizationVerifier::https_with_local_test_mode();
    let signer = verify_card(&d.card, &verifier, Utc::now())
        .await
        .expect("card verifies");
    assert_eq!(signer.domain, a.domain);
    // The card names no agent and no address but the gateway's (Agent Meshes rules 27, 28).
    let card_text = d.card.to_string().to_ascii_lowercase();
    assert!(!card_text.contains("/agents/") && !card_text.contains("echo-agent"));
    // The domain proof names the charter and the chain verifies.
    let proof = verifier.proof(&a.domain).await.unwrap();
    assert_eq!(
        proof.charter,
        a.state.identity.chain.charter["id"].as_str().unwrap()
    );
    verify_chain(
        proof.chain.as_ref().unwrap(),
        &a.state.gateway.agent_id(),
        Utc::now(),
        Some("form"),
    )
    .unwrap();

    // ---- conformance 1: the public Agent Card lists no skills ----
    let public_card = get_json(&client.get(&d.gateway_card_url).await.unwrap());
    assert_eq!(public_card["skills"], json!([]));
    assert!(public_card["capabilities"]["extendedAgentCard"]
        .as_bool()
        .unwrap());
    // A stranger cannot get the extended card.
    let stranger = client
        .post(
            &d.target.a2a_url,
            &json!({ "jsonrpc": "2.0", "id": 1, "method": "GetExtendedAgentCard", "params": {} }),
        )
        .await
        .unwrap();
    assert_eq!(stranger.status, 404);

    // Before a connection the extended card lists nothing.
    let ext = client.extended_card(&d.target).await.unwrap();
    assert_eq!(ext.status, 200);
    assert_eq!(ext.result().unwrap()["skills"], json!([]));

    // ---- ask for a connection, get the proposal, accept it ----
    let ask = client
        .ask_for_connection(&d.target, &["Echo", "Short report"])
        .await
        .unwrap();
    assert_eq!(ask.status, 200, "{}", ask.text());
    let data = ask.data().unwrap();
    assert_eq!(data["state"], "proposed");
    assert_eq!(data["gateway"]["agent_id"], d.target.agent_id);
    let proposal: Connection = serde_json::from_value(data["proposal"].clone()).unwrap();
    assert_eq!(proposal.items.len(), 2, "both test agents are shared");
    assert_eq!(proposal.from.organization, a.domain);
    assert_eq!(proposal.to.organization, b.domain);
    let until = proposal.until_time().unwrap();
    let hours = (until - Utc::now()).num_minutes();
    assert!(
        (23 * 60..=24 * 60).contains(&hours),
        "expires 24 hours later, got {hours} minutes"
    );
    let p = proposal.trail.proposed.clone().unwrap();
    let signer_key = verify_act(&p.signature, "propose", &proposal, &p.by, &p.at, None)
        .expect("the host signed the proposal");
    assert_eq!(signer_key, a.state.gateway.agent_id());
    // The connection names items by opaque ids, never by an agent's handle or address.
    assert!(proposal.items.iter().all(|i| i.agent.starts_with("item_")));

    let acc = client.accept(&d.target, &proposal).await.unwrap();
    assert_eq!(acc.status, 200, "{}", acc.text());
    let conn: Connection =
        serde_json::from_value(acc.data().unwrap()["connection"].clone()).unwrap();
    assert_eq!(conn.state, ConnectionState::Open);
    assert!(conn.trail.accepted.is_some());
    // The proposal cannot be accepted twice.
    assert_eq!(
        client.accept(&d.target, &proposal).await.unwrap().status,
        404
    );

    // ---- conformance 1: the extended card lists what the connection shares ----
    let ext = client
        .extended_card(&d.target)
        .await
        .unwrap()
        .result()
        .unwrap();
    let skills = ext["skills"].as_array().unwrap();
    assert_eq!(skills.len(), 2);
    let echo_item = a.state.host.item_id("echo");
    let report_item = a.state.host.item_id("report");
    assert!(
        skills.iter().any(|s| s["id"] == echo_item.as_str())
            && skills.iter().any(|s| s["id"] == report_item.as_str())
    );
    assert!(!ext.to_string().contains("/agents/"));

    // ---- facts ----
    let facts = client.facts(&d.target, &conn.id, &echo_item).await.unwrap();
    assert_eq!(facts.status, 200, "{}", facts.text());
    let fd = facts.data().unwrap();
    assert_eq!(fd["runs_in"], "host");
    assert_eq!(fd["certifications"][0]["status"], "stated");
    assert!(leaks(&a, &facts).is_empty(), "{:?}", leaks(&a, &facts));

    // ---- call the echo agent through the gateway ----
    let call = client
        .call(&d.target, &conn.id, &echo_item, SECRET, "pat@b.example")
        .await
        .unwrap();
    assert_eq!(call.status, 200, "{}", call.text());
    let task = call.task().unwrap();
    assert!(
        task["id"].as_str().unwrap().starts_with("gt_"),
        "the gateway's own Task id"
    );
    assert_eq!(task["status"]["state"], "TASK_STATE_COMPLETED");
    assert_eq!(
        task["artifacts"][0]["parts"][0]["text"], SECRET,
        "the echo agent answered through the gateway"
    );
    // ---- conformance 4: nothing in the answer, an artifact, a header or an error says where the agent is ----
    assert_eq!(leaks(&a, &call), Vec::<String>::new());
    // The answer is the sharing organization's signed frame.

    // ---- the report agent: a fixed report, and its file by bytes ----
    let rep = client
        .call(
            &d.target,
            &conn.id,
            &report_item,
            "give me the report",
            "pat@b.example",
        )
        .await
        .unwrap();
    assert_eq!(rep.status, 200, "{}", rep.text());
    let rt = rep.task().unwrap();
    assert_eq!(rt["artifacts"][0]["parts"][0]["text"], REPORT_TEXT);
    assert_eq!(
        decode_raw(&rt["artifacts"][0]["parts"][1]).unwrap(),
        REPORT_FILE.as_bytes()
    );
    assert!(rt["artifacts"][0]["parts"][1].get("url").is_none());
    assert_eq!(leaks(&a, &rep), Vec::<String>::new());

    // The Task can be read through the gateway, by the key that started it.
    let tid = task["id"].as_str().unwrap();
    let got = client.get_task(&d.target, &conn.id, tid).await.unwrap();
    assert_eq!(got.status, 200, "{}", got.text());
    assert_eq!(got.task().unwrap()["id"], tid);
    assert_eq!(leaks(&a, &got), Vec::<String>::new());
    // A cancel of a finished Task is refused by the agent, and the caller is told only that.
    let cancel = client.cancel_task(&d.target, tid).await.unwrap();
    assert_eq!(cancel.status, 200);
    assert!(
        cancel.json()["result"]["error"]["code"] == -32002,
        "{}",
        cancel.text()
    );
    assert_eq!(leaks(&a, &cancel), Vec::<String>::new());

    // ---- conformance 6: every request taken or refused is recorded, without content ----
    let records = a.state.store.records(1000).await;
    let dump = serde_json::to_string(&records).unwrap();
    assert!(!dump.contains(SECRET));
    assert!(records.iter().any(|r| r.operation == "call"
        && r.outcome == "taken"
        && r.item.as_deref() == Some(echo_item.as_str())));
    assert!(records
        .iter()
        .any(|r| r.operation == "facts" && r.outcome == "taken"));
    assert!(records.iter().all(|r| r.mesh == a.state.identity.mesh_id));
    let stranger_record = records
        .iter()
        .find(|r| r.outcome == "refused" && r.organization.is_none())
        .expect("a refused stranger is recorded");
    assert_eq!(stranger_record.operation, "GetExtendedAgentCard");
    let call_record = records.iter().find(|r| r.operation == "call").unwrap();
    assert_eq!(call_record.organization.as_deref(), Some(b.domain.as_str()));
    assert_eq!(
        call_record.calling_mesh.as_deref(),
        Some(b.state.identity.mesh_id.as_str())
    );
    assert_eq!(
        call_record.started_by.as_deref(),
        Some("person:pat@b.example")
    );

    // ---- end the connection; a call after the end is refused like an item that does not exist ----
    let ended = client.end(&d.target, &conn, true).await.unwrap();
    assert_eq!(ended.status, 200, "{}", ended.text());
    let after_end = client
        .call(&d.target, &conn.id, &echo_item, "again", "pat@b.example")
        .await
        .unwrap();
    let no_item = client
        .call(
            &d.target,
            &conn.id,
            "item_does_not_exist",
            "again",
            "pat@b.example",
        )
        .await
        .unwrap();
    let no_conn = client
        .call(
            &d.target,
            "c_does_not_exist",
            &echo_item,
            "again",
            "pat@b.example",
        )
        .await
        .unwrap();
    assert_eq!(after_end.status, 404);
    assert_eq!(answer(&after_end), answer(&no_item), "conformance 3");
    assert_eq!(answer(&after_end), answer(&no_conn));
    let ext = client
        .extended_card(&d.target)
        .await
        .unwrap()
        .result()
        .unwrap();
    assert_eq!(
        ext["skills"],
        json!([]),
        "an ended connection shares nothing"
    );
    // The ended connection cannot be ended again, accepted, or called through the Task.
    assert_eq!(
        client.end(&d.target, &conn, true).await.unwrap().status,
        404
    );
    assert_eq!(
        client
            .get_task(&d.target, &conn.id, tid)
            .await
            .unwrap()
            .status,
        404
    );
    // And a call for an item the connection does not name: open a new one, then name a stranger's item.
    let conn2 = connect(&client, &d.target).await;
    let not_named = client
        .call(
            &d.target,
            &conn2.id,
            "item_not_named_here",
            "x",
            "pat@b.example",
        )
        .await
        .unwrap();
    assert_eq!(answer(&not_named), answer(&after_end));
}

#[tokio::test]
async fn a_signed_answer_verifies_against_the_request() {
    let a = host().await;
    let b = host().await;
    let client = b.caller();
    let d = discover(&client, &a).await;
    let conn = connect(&client, &d.target).await;
    let echo_item = a.state.host.item_id("echo");
    let built = client.build(
        &d.target,
        "SendMessage",
        json!({ "operation": "call", "connection": conn.id, "item": echo_item, "started_by": { "agent": "agent-7" } }),
        Some(json!([{ "text": "signed" }])),
        None,
        &BuildOptions::default(),
    );
    let raw = client.post(&d.target.a2a_url, &built.body).await.unwrap();
    assert_eq!(raw.status, 200);
    let signed = check_signed_answer(
        &raw.result().unwrap(),
        &d.target.agent_id,
        &client.identity.keypair.public_key(),
        &built.envelope_id,
    )
    .unwrap();
    assert_eq!(signed["task"]["artifacts"][0]["parts"][0]["text"], "signed");
    // An answer to another request does not verify as this one's.
    assert!(check_signed_answer(
        &raw.result().unwrap(),
        &d.target.agent_id,
        &client.identity.keypair.public_key(),
        "some-other-request"
    )
    .is_err());
    // The record names who started the work: an agent this time.
    let rec = a
        .state
        .store
        .records(100)
        .await
        .into_iter()
        .find(|r| r.operation == "call")
        .unwrap();
    assert_eq!(rec.started_by.as_deref(), Some("agent:agent-7"));
}

#[tokio::test]
async fn conformance_2_unsigned_replayed_stale_and_no_mandate_are_each_refused() {
    let a = host().await;
    let b = host().await;
    let client = b.caller();
    let d = discover(&client, &a).await;
    let conn = connect(&client, &d.target).await;
    let item = a.state.host.item_id("echo");
    let meta = || json!({ "operation": "call", "connection": conn.id, "item": item, "started_by": { "person": "pat@b.example" } });
    let parts = || Some(json!([{ "text": "hello" }]));
    let nothing = client
        .call(&d.target, "c_x", "item_x", "x", "p")
        .await
        .unwrap();

    // Unsigned.
    for opts in [
        BuildOptions {
            unsigned: true,
            ..Default::default()
        },
        BuildOptions {
            no_envelope: true,
            ..Default::default()
        },
    ] {
        let built = client.build(&d.target, "SendMessage", meta(), parts(), None, &opts);
        let raw = client.post(&d.target.a2a_url, &built.body).await.unwrap();
        assert_eq!(answer(&raw), answer(&nothing));
    }
    // Replayed.
    let built = client.build(
        &d.target,
        "SendMessage",
        meta(),
        parts(),
        None,
        &BuildOptions::default(),
    );
    assert_eq!(
        client
            .post(&d.target.a2a_url, &built.body)
            .await
            .unwrap()
            .status,
        200
    );
    let replay = client.post(&d.target.a2a_url, &built.body).await.unwrap();
    assert_eq!(answer(&replay), answer(&nothing));
    // Stale.
    let old = (Utc::now() - chrono::Duration::minutes(45)).to_rfc3339();
    let built = client.build(
        &d.target,
        "SendMessage",
        meta(),
        parts(),
        None,
        &BuildOptions {
            ts: Some(old),
            ..Default::default()
        },
    );
    assert_eq!(
        answer(&client.post(&d.target.a2a_url, &built.body).await.unwrap()),
        answer(&nothing)
    );
    // Signed by a key with no mandate in force: a key that is in no chain, and a chain whose mandate is for another key.
    let impostor = GatewayClient::new(CallerIdentity {
        keypair: KeyPair::new_user(),
        domain: b.domain.clone(),
        mesh: b.state.identity.mesh_id.clone(),
        chain: b.state.identity.chain.clone(),
        label: "impostor".into(),
    });
    let built = impostor.build(
        &d.target,
        "SendMessage",
        meta(),
        parts(),
        None,
        &BuildOptions::default(),
    );
    assert_eq!(
        answer(&impostor.post(&d.target.a2a_url, &built.body).await.unwrap()),
        answer(&nothing)
    );
    let built = client.build(
        &d.target,
        "SendMessage",
        meta(),
        parts(),
        None,
        &BuildOptions {
            no_chain: true,
            ..Default::default()
        },
    );
    assert_eq!(
        answer(&client.post(&d.target.a2a_url, &built.body).await.unwrap()),
        answer(&nothing)
    );
    // A mandate for an organization whose domain proof does not name its charter: a charter
    // of the caller's own making, claiming B's domain.
    let rogue_root = KeyPair::new_user();
    let rogue_key = KeyPair::new_user();
    let rogue_chain = mesh_gateway::org::issue_chain(
        &b.domain,
        "rogue",
        &rogue_root,
        &rogue_key.public_key(),
        "rogue",
        &["form"],
        Utc::now(),
        chrono::Duration::days(1),
    )
    .unwrap();
    let rogue = GatewayClient::new(CallerIdentity {
        keypair: rogue_key,
        domain: b.domain.clone(),
        mesh: "m_rogue".into(),
        chain: rogue_chain,
        label: "rogue".into(),
    });
    let built = rogue.build(
        &d.target,
        "SendMessage",
        meta(),
        parts(),
        None,
        &BuildOptions::default(),
    );
    assert_eq!(
        answer(&rogue.post(&d.target.a2a_url, &built.body).await.unwrap()),
        answer(&nothing)
    );
    // An organization that serves no domain proof at all.
    let gone = host().await;
    let gone_caller = gone.caller();
    let mut stale_identity = CallerIdentity {
        keypair: KeyPair::new_user(),
        domain: "localhost:1".into(),
        mesh: "m_gone".into(),
        chain: gone.state.identity.chain.clone(),
        label: "gone".into(),
    };
    stale_identity.keypair = gone.state.identity.gateway_keypair();
    let _ = gone_caller;
    let nowhere = GatewayClient::new(stale_identity);
    let built = nowhere.build(
        &d.target,
        "SendMessage",
        meta(),
        parts(),
        None,
        &BuildOptions::default(),
    );
    assert_eq!(
        answer(&nowhere.post(&d.target.a2a_url, &built.body).await.unwrap()),
        answer(&nothing)
    );

    // The good call still works, and every refusal above is in the records as refused.
    let ok = client
        .call(&d.target, &conn.id, &item, "fine", "pat@b.example")
        .await
        .unwrap();
    assert_eq!(ok.status, 200);
    let refused = a
        .state
        .store
        .records(1000)
        .await
        .into_iter()
        .filter(|r| r.outcome == "refused")
        .count();
    assert!(refused >= 9, "{refused}");
}

#[tokio::test]
async fn conformance_5_a_hidden_gateway_answers_as_an_address_that_does_not_exist() {
    let a = host().await;
    let b = host().await;
    let client = b.caller();
    let d = discover(&client, &a).await;
    a.state.host.add_mesh(MeshView {
        id: "m_hidden".into(),
        gateway_id: "g_hiddenhiddenhidd".into(),
        organization: a.domain.clone(),
        name: "A name that must not leak".into(),
        listing: Listing::Hidden,
        open: true,
    });
    let base = &a.base_url;
    let hidden_card = client
        .get(&format!(
            "{base}/gw/g_hiddenhiddenhidd/.well-known/agent-card.json"
        ))
        .await
        .unwrap();
    let missing_card = client
        .get(&format!(
            "{base}/gw/g_neverexisted0000/.well-known/agent-card.json"
        ))
        .await
        .unwrap();
    assert_eq!(hidden_card.status, 404);
    assert_eq!(answer(&hidden_card), answer(&missing_card));
    // A signed ask from a host with no connection gets the same.
    let built = client.build(
        &d.target,
        "SendMessage",
        json!({ "operation": "ask-for-connection" }),
        Some(json!([{ "text": "ask" }])),
        None,
        &BuildOptions::default(),
    );
    let hidden = client
        .post(&format!("{base}/gw/g_hiddenhiddenhidd/a2a"), &built.body)
        .await
        .unwrap();
    let missing = client
        .post(&format!("{base}/gw/g_neverexisted0000/a2a"), &built.body)
        .await
        .unwrap();
    assert_eq!(hidden.status, 404);
    assert_eq!(answer(&hidden), answer(&missing));
    // It leaks neither the mesh's name nor that it exists.
    assert!(!hidden.text().contains("must not leak") && !hidden_card.text().contains("hidden"));
    // And every other path of the host that is no gateway is the same answer.
    let elsewhere = client.get(&format!("{base}/nothing/here")).await.unwrap();
    assert_eq!(answer(&elsewhere), answer(&missing_card));
}

#[tokio::test]
async fn the_size_cap_and_the_reset() {
    let a = host().await;
    let b = host().await;
    let client = b.caller();
    let d = discover(&client, &a).await;
    let conn = connect(&client, &d.target).await;
    let item = a.state.host.item_id("echo");

    // Over the Agent Messaging size cap: told so, and not retryable.
    let big = "x".repeat(70_000);
    let raw = client
        .call(&d.target, &conn.id, &item, &big, "pat@b.example")
        .await
        .unwrap();
    assert_eq!(raw.status, 413);
    assert_eq!(
        raw.json()["error"]["data"]["agentmesh_code"],
        "CONTEXT_TOO_LARGE"
    );
    assert_eq!(raw.json()["error"]["data"]["retryable"], false);
    // At the cap is a message.
    let at_cap = "y".repeat(40_000);
    assert_eq!(
        client
            .call(&d.target, &conn.id, &item, &at_cap, "pat@b.example")
            .await
            .unwrap()
            .status,
        200
    );

    // The admin reset: no token and a wrong token are the answer for a path that does not exist.
    let url = format!("{}/admin/reset", a.base_url);
    let http = reqwest::Client::new();
    let nothing = http
        .get(format!("{}/nope", a.base_url))
        .send()
        .await
        .unwrap();
    for auth in [
        None,
        Some("Bearer wrong"),
        Some("Bearer test-reset-token-and-more"),
    ] {
        let mut req = http.post(&url);
        if let Some(h) = auth {
            req = req.header("authorization", h);
        }
        let r = req.send().await.unwrap();
        assert_eq!(r.status().as_u16(), nothing.status().as_u16());
    }
    assert!(!a.state.store.records(10).await.is_empty());
    let r = http
        .post(&url)
        .header("authorization", "Bearer test-reset-token")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status().as_u16(), 200);
    assert!(
        a.state.store.records(10).await.is_empty(),
        "records cleared"
    );
    assert!(
        a.state
            .store
            .connections(&a.state.identity.mesh_id, &b.domain)
            .await
            .is_empty(),
        "connections cleared"
    );
    // The call is refused like any item that does not exist, and the organization and mesh are still there.
    tokio::time::sleep(Duration::from_millis(50)).await;
    let after = client
        .call(&d.target, &conn.id, &item, "x", "pat@b.example")
        .await
        .unwrap();
    assert_eq!(after.status, 404);
    assert_eq!(client.get(&d.gateway_card_url).await.unwrap().status, 200);
    // A connection can be made again after a reset.
    let again = connect(&client, &d.target).await;
    assert_eq!(
        client
            .call(&d.target, &again.id, &item, "again", "pat@b.example")
            .await
            .unwrap()
            .status,
        200
    );
}

#[tokio::test]
async fn a_host_without_a_reset_token_has_no_admin_routes() {
    let a = host_with(|c| c.reset_token = None).await;
    let r = reqwest::Client::new()
        .post(format!("{}/admin/reset", a.base_url))
        .header("authorization", "Bearer ")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status().as_u16(), 404);
}

#[tokio::test]
async fn the_agents_answer_only_the_host() {
    let a = host().await;
    let http = reqwest::Client::new();
    let card = http
        .get(a.state.agents.card_url("echo"))
        .send()
        .await
        .unwrap();
    assert_eq!(
        card.status().as_u16(),
        200,
        "the agent's own Agent Card is public"
    );
    let call = http
        .post(format!("{}/a2a", a.state.agents.base("echo")))
        .json(&json!({ "jsonrpc": "2.0", "id": 1, "method": "SendMessage", "params": { "message": { "parts": [{ "text": "hi" }] } } }))
        .send()
        .await
        .unwrap();
    assert_eq!(
        call.status().as_u16(),
        404,
        "without the host's token an agent does not answer"
    );
}

#[test]
fn production_config_never_enables_the_test_mode() {
    // `from_env` has no way to turn it on, whatever the environment says.
    std::env::set_var("PUBLIC_URL", "https://mesh-interop.example.com");
    std::env::set_var("TEST_MODE", "1");
    std::env::set_var("MESH_TEST_MODE", "1");
    std::env::set_var("ACCEPT_LOCALHOST_PROOFS", "1");
    let cfg = HostConfig::from_env().unwrap();
    assert!(!cfg.test_mode);
    assert_eq!(
        cfg.public_url.as_deref(),
        Some("https://mesh-interop.example.com")
    );
    // And a public address that is not a plain https hostname is refused.
    std::env::set_var("PUBLIC_URL", "http://localhost:8080");
    assert!(HostConfig::from_env().is_err());
    std::env::set_var("PUBLIC_URL", "https://localhost");
    assert!(HostConfig::from_env().is_err());
}

#[tokio::test]
async fn a_call_over_the_rate_limit_is_told_when_to_try_again() {
    let a = host_with(|c| c.rate_limit_per_minute = 8).await;
    let b = host().await;
    let client = b.caller();
    let d = discover(&client, &a).await;
    let conn = connect(&client, &d.target).await;
    let item = a.state.host.item_id("echo");
    let mut limited = None;
    for _ in 0..20 {
        let r = client
            .call(&d.target, &conn.id, &item, "x", "pat@b.example")
            .await
            .unwrap();
        if r.status == 429 {
            limited = Some(r);
            break;
        }
    }
    let r = limited.expect("a call was limited");
    let wait: u64 = r
        .headers
        .iter()
        .find(|(k, _)| k == "retry-after")
        .unwrap()
        .1
        .parse()
        .unwrap();
    assert!((1..=60).contains(&wait));
    assert_eq!(r.json()["error"]["data"]["agentmesh_code"], "RATE_LIMITED");
    // The limit is for the calling organization: a stranger is not counted, and gets the usual answer.
    let stranger = client
        .post(
            &d.target.a2a_url,
            &json!({ "jsonrpc": "2.0", "id": 1, "method": "SendMessage", "params": {} }),
        )
        .await
        .unwrap();
    assert_eq!(stranger.status, 404);
}

#[tokio::test]
async fn the_admin_flow_runs_the_whole_exchange_from_one_host_against_another() {
    let a = host().await;
    let b = host().await;
    let http = reqwest::Client::new();
    let url = format!("{}/admin/run-flow", b.base_url);
    let body = json!({ "target": a.base_url });
    // Without the token the route does not exist.
    let r = http.post(&url).json(&body).send().await.unwrap();
    assert_eq!(r.status().as_u16(), 404);
    let r = http
        .post(&url)
        .header("authorization", "Bearer test-reset-token")
        .json(&body)
        .send()
        .await
        .unwrap();
    let status = r.status().as_u16();
    let text = r.text().await.unwrap();
    assert_eq!(status, 200, "{text}");
    let v: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(v["ok"], true);
    assert_eq!(v["steps"].as_array().unwrap().len(), 7);
}
