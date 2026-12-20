//! The store contract, for memory always and for Postgres when `TEST_DATABASE_URL`
//! points at a database that may be written to (CI provides one).

use chrono::Utc;
use mesh_gateway::host::*;
use mesh_test_host::store::{MemoryStore, PgStore, Store};
use serde_json::json;

fn conn(id: &str, from_mesh: &str, from_org: &str, to_mesh: &str, to_org: &str) -> Connection {
    Connection {
        format: Connection::FORMAT.into(),
        id: id.into(),
        from: End {
            mesh: from_mesh.into(),
            organization: from_org.into(),
        },
        to: End {
            mesh: to_mesh.into(),
            organization: to_org.into(),
        },
        items: vec![ConnectionItem {
            agent: "item_1".into(),
        }],
        until: "2030-01-01T00:00:00Z".into(),
        state: ConnectionState::Proposed,
        terms: None,
        trail: Trail::default(),
    }
}

async fn contract(s: &dyn Store, tag: &str) {
    let (m1, m2) = (format!("m_{tag}_1"), format!("m_{tag}_2"));
    // key-value
    assert_eq!(s.kv_get(&format!("{tag}-k")).await, None);
    s.kv_put(&format!("{tag}-k"), &json!({ "a": 1 })).await;
    s.kv_put(&format!("{tag}-k"), &json!({ "a": 2 })).await;
    assert_eq!(s.kv_get(&format!("{tag}-k")).await, Some(json!({ "a": 2 })));
    // connections, found from either end, and updated in place
    let mut c = conn(&format!("c_{tag}"), &m1, "a.example", &m2, "b.example");
    s.save_connection(&c).await;
    assert_eq!(s.connections(&m1, "b.example").await.len(), 1);
    assert_eq!(s.connections(&m2, "a.example").await.len(), 1);
    assert!(s.connections(&m1, "c.example").await.is_empty());
    c.state = ConnectionState::Open;
    s.save_connection(&c).await;
    let got = s.connections(&m1, "b.example").await;
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].state, ConnectionState::Open);
    // tasks
    let t = GatewayTask {
        id: format!("gt_{tag}"),
        context_id: "gx".into(),
        mesh_id: m1.clone(),
        connection: c.id.clone(),
        item: "item_1".into(),
        organization: "b.example".into(),
        caller_key: "UKEY".into(),
        started_by: StartedBy::Person("pat".into()),
        agent_task_id: Some("agent-1".into()),
        agent_context_id: None,
    };
    s.save_task(&t).await;
    assert_eq!(s.task(&t.id).await, Some(t.clone()));
    assert_eq!(s.task("gt_missing").await, None);
    // records
    let r = Record {
        at: Utc::now(),
        mesh: m1.clone(),
        organization: Some("b.example".into()),
        calling_mesh: Some(m2.clone()),
        operation: "call".into(),
        connection: Some(c.id.clone()),
        item: Some("item_1".into()),
        started_by: Some("person:pat".into()),
        outcome: "taken".into(),
        reason: None,
    };
    s.add_record(&r).await;
    assert!(s
        .records(100)
        .await
        .iter()
        .any(|x| x.mesh == m1 && x.operation == "call"));
    // remembered envelopes
    assert!(s.remember(&format!("UFROM{tag}"), "id-1").await);
    assert!(!s.remember(&format!("UFROM{tag}"), "id-1").await);
    assert!(s.remember(&format!("UOTHER{tag}"), "id-1").await);
    // reset clears all of it but the key-value store
    s.reset().await;
    assert!(s.connections(&m1, "b.example").await.is_empty());
    assert_eq!(s.task(&t.id).await, None);
    assert!(s.records(100).await.is_empty());
    assert!(
        s.remember(&format!("UFROM{tag}"), "id-1").await,
        "the memory was cleared too"
    );
    assert_eq!(s.kv_get(&format!("{tag}-k")).await, Some(json!({ "a": 2 })));
}

#[tokio::test]
async fn memory_store() {
    contract(&MemoryStore::new(), "mem").await;
}

#[tokio::test]
async fn postgres_store_when_a_database_is_given() {
    let Ok(url) = std::env::var("TEST_DATABASE_URL") else {
        eprintln!("TEST_DATABASE_URL is not set: skipping the Postgres store test");
        return;
    };
    let s = PgStore::connect(&url).await.expect("connects and migrates");
    contract(&s, "pg").await;
    // Migrations are repeatable.
    PgStore::connect(&url)
        .await
        .expect("a second start migrates cleanly");
}
