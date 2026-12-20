//! The host's state: in Postgres through sqlx, or in memory for tests.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::Mutex;

use mesh_gateway::host::{Connection, GatewayTask, Record};
use serde_json::Value;
use sqlx::postgres::PgPoolOptions;
use sqlx::{PgPool, Row};

/// The most records kept. Older ones are dropped, so an anonymous caller cannot
/// fill the database.
pub const MAX_RECORDS: i64 = 20_000;

#[async_trait::async_trait]
pub trait Store: Send + Sync {
    async fn kv_get(&self, key: &str) -> Option<Value>;
    async fn kv_put(&self, key: &str, value: &Value);
    async fn connections(&self, mesh_id: &str, organization: &str) -> Vec<Connection>;
    async fn save_connection(&self, c: &Connection);
    async fn task(&self, id: &str) -> Option<GatewayTask>;
    async fn save_task(&self, t: &GatewayTask);
    async fn add_record(&self, r: &Record);
    async fn records(&self, limit: i64) -> Vec<Record>;
    /// `false` when `(from, id)` was seen before.
    async fn remember(&self, from: &str, id: &str) -> bool;
    /// Clear all connections, Tasks, records and remembered envelopes. The
    /// organization, its keys and the mesh stay.
    async fn reset(&self);
}

// ---------- memory ----------

#[derive(Default)]
struct Mem {
    kv: HashMap<String, Value>,
    connections: Vec<Connection>,
    tasks: HashMap<String, GatewayTask>,
    records: VecDeque<Record>,
    seen: HashSet<(String, String)>,
    seen_order: VecDeque<(String, String)>,
}

#[derive(Default)]
pub struct MemoryStore(Mutex<Mem>);

impl MemoryStore {
    pub fn new() -> Self {
        Self::default()
    }
}

#[async_trait::async_trait]
impl Store for MemoryStore {
    async fn kv_get(&self, key: &str) -> Option<Value> {
        self.0.lock().unwrap().kv.get(key).cloned()
    }
    async fn kv_put(&self, key: &str, value: &Value) {
        self.0
            .lock()
            .unwrap()
            .kv
            .insert(key.to_string(), value.clone());
    }
    async fn connections(&self, mesh_id: &str, organization: &str) -> Vec<Connection> {
        self.0
            .lock()
            .unwrap()
            .connections
            .iter()
            .filter(|c| {
                (c.from.mesh == mesh_id && c.to.organization == organization)
                    || (c.to.mesh == mesh_id && c.from.organization == organization)
            })
            .cloned()
            .collect()
    }
    async fn save_connection(&self, c: &Connection) {
        let mut m = self.0.lock().unwrap();
        m.connections.retain(|x| x.id != c.id);
        m.connections.push(c.clone());
    }
    async fn task(&self, id: &str) -> Option<GatewayTask> {
        self.0.lock().unwrap().tasks.get(id).cloned()
    }
    async fn save_task(&self, t: &GatewayTask) {
        self.0.lock().unwrap().tasks.insert(t.id.clone(), t.clone());
    }
    async fn add_record(&self, r: &Record) {
        let mut m = self.0.lock().unwrap();
        m.records.push_back(r.clone());
        while m.records.len() as i64 > MAX_RECORDS {
            m.records.pop_front();
        }
    }
    async fn records(&self, limit: i64) -> Vec<Record> {
        let m = self.0.lock().unwrap();
        m.records
            .iter()
            .rev()
            .take(limit.max(0) as usize)
            .cloned()
            .collect()
    }
    async fn remember(&self, from: &str, id: &str) -> bool {
        let mut m = self.0.lock().unwrap();
        let k = (from.to_string(), id.to_string());
        if !m.seen.insert(k.clone()) {
            return false;
        }
        m.seen_order.push_back(k);
        if m.seen_order.len() > 50_000 {
            if let Some(old) = m.seen_order.pop_front() {
                m.seen.remove(&old);
            }
        }
        true
    }
    async fn reset(&self) {
        let mut m = self.0.lock().unwrap();
        m.connections.clear();
        m.tasks.clear();
        m.records.clear();
        m.seen.clear();
        m.seen_order.clear();
    }
}

// ---------- postgres ----------

pub struct PgStore {
    pool: PgPool,
}

impl PgStore {
    /// Connect and run the migrations.
    pub async fn connect(database_url: &str) -> Result<Self, sqlx::Error> {
        let pool = PgPoolOptions::new()
            .max_connections(5)
            .acquire_timeout(std::time::Duration::from_secs(10))
            .connect(database_url)
            .await?;
        sqlx::migrate!("./migrations").run(&pool).await?;
        Ok(PgStore { pool })
    }
}

fn warn(what: &str, e: sqlx::Error) {
    tracing::warn!("database: {what}: {e}");
}

#[async_trait::async_trait]
impl Store for PgStore {
    async fn kv_get(&self, key: &str) -> Option<Value> {
        let row = sqlx::query("SELECT value FROM kv WHERE key = $1")
            .bind(key)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| warn("kv_get", e))
            .ok()??;
        row.try_get::<Value, _>("value").ok()
    }
    async fn kv_put(&self, key: &str, value: &Value) {
        if let Err(e) = sqlx::query("INSERT INTO kv (key, value) VALUES ($1, $2) ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value")
            .bind(key)
            .bind(value)
            .execute(&self.pool)
            .await
        {
            warn("kv_put", e);
        }
    }
    async fn connections(&self, mesh_id: &str, organization: &str) -> Vec<Connection> {
        let rows = sqlx::query(
            "SELECT doc FROM connections WHERE (from_mesh = $1 AND to_org = $2) OR (to_mesh = $1 AND from_org = $2)",
        )
        .bind(mesh_id)
        .bind(organization)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| warn("connections", e))
        .unwrap_or_default();
        rows.iter()
            .filter_map(|r| r.try_get::<Value, _>("doc").ok())
            .filter_map(|v| serde_json::from_value(v).ok())
            .collect()
    }
    async fn save_connection(&self, c: &Connection) {
        let doc = serde_json::to_value(c).unwrap_or(Value::Null);
        if let Err(e) = sqlx::query(
            "INSERT INTO connections (id, from_mesh, from_org, to_mesh, to_org, doc) VALUES ($1,$2,$3,$4,$5,$6)
             ON CONFLICT (id) DO UPDATE SET doc = EXCLUDED.doc, updated_at = now()",
        )
        .bind(&c.id)
        .bind(&c.from.mesh)
        .bind(&c.from.organization)
        .bind(&c.to.mesh)
        .bind(&c.to.organization)
        .bind(doc)
        .execute(&self.pool)
        .await
        {
            warn("save_connection", e);
        }
    }
    async fn task(&self, id: &str) -> Option<GatewayTask> {
        let row = sqlx::query("SELECT doc FROM tasks WHERE id = $1")
            .bind(id)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| warn("task", e))
            .ok()??;
        serde_json::from_value(row.try_get::<Value, _>("doc").ok()?).ok()
    }
    async fn save_task(&self, t: &GatewayTask) {
        let doc = serde_json::to_value(t).unwrap_or(Value::Null);
        if let Err(e) = sqlx::query("INSERT INTO tasks (id, doc) VALUES ($1, $2) ON CONFLICT (id) DO UPDATE SET doc = EXCLUDED.doc")
            .bind(&t.id)
            .bind(doc)
            .execute(&self.pool)
            .await
        {
            warn("save_task", e);
        }
    }
    async fn add_record(&self, r: &Record) {
        let doc = serde_json::to_value(r).unwrap_or(Value::Null);
        if let Err(e) = sqlx::query("INSERT INTO records (doc) VALUES ($1)")
            .bind(doc)
            .execute(&self.pool)
            .await
        {
            warn("add_record", e);
            return;
        }
        if let Err(e) = sqlx::query(
            "DELETE FROM records WHERE id <= (SELECT COALESCE(MAX(id), 0) FROM records) - $1",
        )
        .bind(MAX_RECORDS)
        .execute(&self.pool)
        .await
        {
            warn("trim records", e);
        }
    }
    async fn records(&self, limit: i64) -> Vec<Record> {
        let rows = sqlx::query("SELECT doc FROM records ORDER BY id DESC LIMIT $1")
            .bind(limit)
            .fetch_all(&self.pool)
            .await
            .map_err(|e| warn("records", e))
            .unwrap_or_default();
        rows.iter()
            .filter_map(|r| r.try_get::<Value, _>("doc").ok())
            .filter_map(|v| serde_json::from_value(v).ok())
            .collect()
    }
    async fn remember(&self, from: &str, id: &str) -> bool {
        // Envelopes older than a day could not pass the freshness window anyway.
        let _ = sqlx::query("DELETE FROM seen_envelopes WHERE seen_at < now() - interval '1 day'")
            .execute(&self.pool)
            .await;
        match sqlx::query(
            "INSERT INTO seen_envelopes (from_key, env_id) VALUES ($1, $2) ON CONFLICT DO NOTHING",
        )
        .bind(from)
        .bind(id)
        .execute(&self.pool)
        .await
        {
            Ok(r) => r.rows_affected() == 1,
            Err(e) => {
                warn("remember", e);
                // When the memory cannot be consulted, refuse: a replay must not pass.
                false
            }
        }
    }
    async fn reset(&self) {
        for table in ["connections", "tasks", "records", "seen_envelopes"] {
            if let Err(e) = sqlx::query(&format!("DELETE FROM {table}"))
                .execute(&self.pool)
                .await
            {
                warn("reset", e);
            }
        }
    }
}
