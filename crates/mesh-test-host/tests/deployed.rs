//! Conformance checks that need only one host, run against a deployed test host.
//! They run when `INTEROP_URL` is set and are skipped otherwise.
//!
//! The checker acts as a stranger and as a host with no connection: it reads the
//! card, the index and the domain proof, checks that the public Agent Card lists
//! no skills, and checks that an unsigned, a stale and a no-mandate request are
//! each refused with the answer for an address that does not exist.

use agent_messaging_envelope::KeyPair;
use chrono::Utc;
use mesh_gateway::card::verify_card;
use mesh_gateway::client::{BuildOptions, CallerIdentity, GatewayClient, Raw, Target};
use mesh_gateway::gateway::EXT14_URI;
use mesh_gateway::mandate::{verify_chain, OrganizationVerifier};
use mesh_gateway::org::issue_chain;
use serde_json::{json, Value};

fn answer(raw: &Raw) -> (u16, Vec<(String, String)>, Vec<u8>) {
    let mut h: Vec<_> = raw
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
    (raw.status, h, raw.body.clone())
}

#[tokio::test]
async fn the_deployed_host_conforms_for_a_stranger() {
    let Ok(base) = std::env::var("INTEROP_URL") else {
        eprintln!("INTEROP_URL is not set: skipping the checks against a deployed host");
        return;
    };
    let base = base.trim_end_matches('/').to_string();
    let domain = base
        .strip_prefix("https://")
        .expect("INTEROP_URL is an https address")
        .to_string();
    // A checker with its own organization, which the deployed host cannot verify
    // (its domain serves no proof): every signed request it makes must be refused.
    let root = KeyPair::new_user();
    let key = KeyPair::new_user();
    let chain = issue_chain(
        "checker.invalid",
        "checker",
        &root,
        &key.public_key(),
        "checker",
        &["form"],
        Utc::now(),
        chrono::Duration::days(1),
    )
    .unwrap();
    let client = GatewayClient::new(CallerIdentity {
        keypair: key,
        domain: "checker.invalid".into(),
        mesh: "m_checker".into(),
        chain,
        label: "checker".into(),
    });

    // The index, the card and the domain proof.
    let index = client
        .get(&format!("{base}/.well-known/agent-meshes.json"))
        .await
        .unwrap();
    assert_eq!(index.status, 200);
    let index = index.json();
    assert_eq!(index["format"], "agent-meshes-index-v1");
    assert_eq!(index["organization"], domain);
    let card_url = index["cards"][0]["url"].as_str().unwrap().to_string();
    let card = client.get(&card_url).await.unwrap().json();
    assert_eq!(card["format"], "mesh-card-v1");
    assert_eq!(card["listing"], "public");
    let verifier = OrganizationVerifier::https();
    let holder = verify_card(&card, &verifier, Utc::now())
        .await
        .expect("the card is signed under a mandate that the domain proof anchors");
    assert_eq!(holder.domain, domain);
    let proof = verifier.proof(&domain).await.unwrap();
    verify_chain(
        proof.chain.as_ref().unwrap(),
        &holder.holder_key,
        Utc::now(),
        Some("form"),
    )
    .unwrap();

    // The public Agent Card lists no skills.
    let gw_card_url = card["gateway"]["a2a"].as_str().unwrap().to_string();
    let gw_card: Value = client.get(&gw_card_url).await.unwrap().json();
    assert_eq!(gw_card["skills"], json!([]));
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
    assert_eq!(
        agent_id, holder.holder_key,
        "the gateway's key is the one the card is signed by"
    );
    let target = Target {
        a2a_url: a2a_url.clone(),
        agent_id,
    };

    // Refusals. The same answer as for an address that does not exist.
    let nothing = client
        .get(&format!(
            "{base}/gw/g_does_not_exist/.well-known/agent-card.json"
        ))
        .await
        .unwrap();
    assert_eq!(nothing.status, 404);
    let meta = json!({ "operation": "ask-for-connection" });
    let parts = Some(json!([{ "text": "ask" }]));
    let unsigned = client.build(
        &target,
        "SendMessage",
        meta.clone(),
        parts.clone(),
        None,
        &BuildOptions {
            unsigned: true,
            ..Default::default()
        },
    );
    let stale = client.build(
        &target,
        "SendMessage",
        meta.clone(),
        parts.clone(),
        None,
        &BuildOptions {
            ts: Some((Utc::now() - chrono::Duration::hours(2)).to_rfc3339()),
            ..Default::default()
        },
    );
    let no_mandate = client.build(
        &target,
        "SendMessage",
        meta.clone(),
        parts.clone(),
        None,
        &BuildOptions {
            no_chain: true,
            ..Default::default()
        },
    );
    let extended =
        json!({ "jsonrpc": "2.0", "id": 1, "method": "GetExtendedAgentCard", "params": {} });
    let first = client.post(&a2a_url, &unsigned.body).await.unwrap();
    assert_eq!(first.status, 404);
    for body in [&stale.body, &no_mandate.body, &extended] {
        let r = client.post(&a2a_url, body).await.unwrap();
        assert_eq!(answer(&r), answer(&first));
    }
    // Replaying a request: the same bytes twice are refused both times here, as nothing was valid.
    assert_eq!(
        answer(&client.post(&a2a_url, &stale.body).await.unwrap()),
        answer(&first)
    );
    // The admin routes do not answer without the token.
    let no_token = reqwest::Client::new()
        .post(format!("{base}/admin/reset"))
        .body("{}")
        .send()
        .await
        .unwrap();
    assert_eq!(no_token.status().as_u16(), 404);
}
