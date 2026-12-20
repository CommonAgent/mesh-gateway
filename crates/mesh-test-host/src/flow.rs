//! The whole conformance flow, run from one host against another over the network:
//! read the card, ask for a connection, accept the proposal, call the echo agent,
//! ask facts, end the connection, and call again after the end. It reports each
//! step and fails on the first one that does not hold. Used by the admin route
//! `POST /admin/run-flow` and by the nightly check.

use chrono::Utc;
use mesh_gateway::client::{GatewayClient, Raw, Target};
use mesh_gateway::gateway::EXT14_URI;
use mesh_gateway::host::{Connection, ConnectionState};
use serde_json::{json, Value};

const SECRET: &str = "nightly-flow-text";

/// Words an agent's answer would carry if its address leaked through.
const MARKS: [&str; 7] = [
    "/agents/",
    "-agent@",
    "echo-task-",
    "echo-ctx-",
    "report-task-",
    "agentcard",
    "agent-card.json",
];

fn leak_free(what: &str, raw: &Raw) -> Result<(), String> {
    let mut whole = raw.text().to_ascii_lowercase();
    for (k, v) in &raw.headers {
        whole.push_str(&format!("\n{k}: {v}").to_ascii_lowercase());
    }
    for m in MARKS {
        if whole.contains(m) {
            return Err(format!("{what}: the answer contains {m:?}"));
        }
    }
    Ok(())
}

fn same_refusal(a: &Raw, b: &Raw) -> bool {
    let strip = |r: &Raw| {
        let mut h: Vec<_> = r
            .headers
            .iter()
            .filter(|(k, _)| {
                !matches!(
                    k.as_str(),
                    "date" | "x-cloud-trace-context" | "server" | "alt-svc" | "via"
                )
            })
            .cloned()
            .collect();
        h.sort();
        (r.status, h, r.body.clone())
    };
    strip(a) == strip(b)
}

fn expect(ok: bool, what: &str, raw: &Raw) -> Result<(), String> {
    if ok {
        Ok(())
    } else {
        Err(format!(
            "{what}: status {} body {}",
            raw.status,
            raw.text().chars().take(200).collect::<String>()
        ))
    }
}

/// Run the flow as `caller` against the host at `base`. Returns the steps taken.
pub async fn run_flow(caller: &GatewayClient, base: &str) -> Result<Vec<String>, String> {
    let base = base.trim_end_matches('/');
    let mut steps = Vec::new();

    let index = caller
        .get(&format!("{base}/.well-known/agent-meshes.json"))
        .await?;
    expect(index.status == 200, "index", &index)?;
    let card_url = index.json()["cards"][0]["url"]
        .as_str()
        .ok_or("the index lists no card")?
        .to_string();
    let card = caller.get(&card_url).await?;
    expect(card.status == 200, "card", &card)?;
    let card = card.json();
    let gw_card_url = card["gateway"]["a2a"]
        .as_str()
        .ok_or("the card names no gateway")?
        .to_string();
    let gw_card = caller.get(&gw_card_url).await?;
    expect(gw_card.status == 200, "gateway card", &gw_card)?;
    let gw_card = gw_card.json();
    if gw_card["skills"] != json!([]) {
        return Err("the public Agent Card lists skills".into());
    }
    let a2a_url = gw_card["supportedInterfaces"][0]["url"]
        .as_str()
        .ok_or("no interface")?
        .to_string();
    let agent_id = gw_card["capabilities"]["extensions"]
        .as_array()
        .and_then(|e| e.iter().find(|e| e["uri"] == EXT14_URI))
        .and_then(|e| e["params"]["agent_id"].as_str())
        .ok_or("no gateway id")?
        .to_string();
    let target = Target { a2a_url, agent_id };
    steps.push("read the index, the card and the public Agent Card (no skills)".into());

    let ask = caller
        .ask_for_connection(&target, &["Echo", "Short report"])
        .await?;
    expect(ask.status == 200, "ask for a connection", &ask)?;
    leak_free("ask", &ask)?;
    let proposal: Connection = serde_json::from_value(
        ask.data()
            .ok_or("no data in the answer")?
            .get("proposal")
            .cloned()
            .unwrap_or(Value::Null),
    )
    .map_err(|e| format!("proposal: {e}"))?;
    if proposal.state != ConnectionState::Proposed || proposal.items.len() != 2 {
        return Err("the proposal is not a proposed connection with two items".into());
    }
    if proposal.items.iter().any(|i| !i.agent.starts_with("item_")) {
        return Err("the proposal names an item by something but an opaque id".into());
    }
    let hours = (proposal.until_time().ok_or("no until")? - Utc::now()).num_minutes();
    if !(23 * 60..=24 * 60).contains(&hours) {
        return Err(format!("the proposal expires in {hours} minutes"));
    }
    steps.push("asked for a connection and got a signed proposal sharing two items".into());

    let acc = caller.accept(&target, &proposal).await?;
    expect(acc.status == 200, "accept", &acc)?;
    leak_free("accept", &acc)?;
    let conn: Connection =
        serde_json::from_value(acc.data().ok_or("no data")?["connection"].clone())
            .map_err(|e| format!("connection: {e}"))?;
    if conn.state != ConnectionState::Open {
        return Err("the connection is not open".into());
    }
    steps.push("accepted the proposal; the connection is open".into());

    // The echo item is the first item whose call returns our text.
    let mut echo_item = None;
    for item in &conn.items {
        let call = caller
            .call(&target, &conn.id, &item.agent, SECRET, "flow@peer")
            .await?;
        if call.status == 200 {
            leak_free("call", &call)?;
            let task = call.task().ok_or("no task")?;
            if !task["id"].as_str().unwrap_or("").starts_with("gt_") {
                return Err("the answer's Task id is not the gateway's own".into());
            }
            if task["artifacts"][0]["parts"][0]["text"] == SECRET {
                echo_item = Some(item.agent.clone());
                break;
            }
        }
    }
    let echo_item = echo_item.ok_or("no shared item echoed the text back")?;
    steps.push("called the echo agent through the gateway; the answer is the gateway's own Task and names no agent address".into());

    let facts = caller.facts(&target, &conn.id, &echo_item).await?;
    expect(facts.status == 200, "facts", &facts)?;
    leak_free("facts", &facts)?;
    steps.push("asked for facts of the item".into());

    let ended = caller.end(&target, &conn, true).await?;
    expect(ended.status == 200, "end", &ended)?;
    steps.push("ended the connection".into());

    let after = caller
        .call(&target, &conn.id, &echo_item, "again", "flow@peer")
        .await?;
    let missing = caller
        .call(
            &target,
            &conn.id,
            "item_does_not_exist",
            "again",
            "flow@peer",
        )
        .await?;
    if after.status != 404 || !same_refusal(&after, &missing) {
        return Err("a call after the end is not refused like a missing item".into());
    }
    steps.push("a call after the end is refused exactly like an item that does not exist".into());
    Ok(steps)
}
