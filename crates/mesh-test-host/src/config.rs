//! The host's configuration, read from the environment by the binary.

use std::net::SocketAddr;

use mesh_gateway::mandate::plausible_public_domain;

#[derive(Clone)]
pub struct HostConfig {
    pub listen: SocketAddr,
    /// The host's public address. In production an `https` address whose hostname
    /// is the charter's domain.
    pub public_url: Option<String>,
    /// Postgres. When absent the host keeps its state in memory.
    pub database_url: Option<String>,
    /// nkey seeds of the charter's root key and the gateway's key.
    pub root_seed: Option<String>,
    pub gateway_seed: Option<String>,
    /// The bearer token that authorizes `/admin/reset`. Without it the admin
    /// routes do not exist.
    pub reset_token: Option<String>,
    /// Accept domain proofs from `localhost` over plain HTTP, and listen on
    /// loopback only. Used only in tests. `from_env` never sets it.
    pub test_mode: bool,
    pub rate_limit_per_minute: u32,
    pub connection_hours: i64,
    pub max_inbound_chars: usize,
}

// Secrets must never reach a log line, so Debug shows only whether they are set.
impl std::fmt::Debug for HostConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HostConfig")
            .field("listen", &self.listen)
            .field("public_url", &self.public_url)
            .field("database", &self.database_url.is_some())
            .field("root_seed", &self.root_seed.is_some())
            .field("gateway_seed", &self.gateway_seed.is_some())
            .field("reset_token", &self.reset_token.is_some())
            .field("test_mode", &self.test_mode)
            .finish()
    }
}

fn env(name: &str) -> Option<String> {
    std::env::var(name)
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
}

impl HostConfig {
    /// Production configuration. Reads `PORT`, `PUBLIC_URL`, `DATABASE_URL`,
    /// `ROOT_SEED`, `GATEWAY_SEED`, `INTEROP_RESET_TOKEN` and
    /// `RATE_LIMIT_PER_MINUTE`. The public address must be an `https` address
    /// with a plain DNS hostname, because the charter's domain is that hostname.
    pub fn from_env() -> Result<Self, String> {
        let port: u16 = env("PORT")
            .map(|p| p.parse().map_err(|_| "PORT is not a port".to_string()))
            .transpose()?
            .unwrap_or(8080);
        let public_url = env("PUBLIC_URL").ok_or("PUBLIC_URL is required")?;
        let host = public_url
            .strip_prefix("https://")
            .ok_or("PUBLIC_URL must be an https address")?
            .trim_end_matches('/');
        if !plausible_public_domain(host) {
            return Err("PUBLIC_URL must name a plain DNS hostname with no port or path".into());
        }
        Ok(HostConfig {
            listen: SocketAddr::from(([0, 0, 0, 0], port)),
            public_url: Some(format!("https://{host}")),
            database_url: env("DATABASE_URL"),
            root_seed: env("ROOT_SEED"),
            gateway_seed: env("GATEWAY_SEED"),
            reset_token: env("INTEROP_RESET_TOKEN"),
            test_mode: false,
            rate_limit_per_minute: env("RATE_LIMIT_PER_MINUTE")
                .and_then(|v| v.parse().ok())
                .unwrap_or(60),
            connection_hours: 24,
            max_inbound_chars: 65_536,
        })
    }

    /// A configuration for a test: loopback, a free port, memory, test mode.
    pub fn for_test() -> Self {
        HostConfig {
            listen: SocketAddr::from(([127, 0, 0, 1], 0)),
            public_url: None,
            database_url: None,
            root_seed: None,
            gateway_seed: None,
            reset_token: Some("test-reset-token".into()),
            test_mode: true,
            rate_limit_per_minute: 600,
            connection_hours: 24,
            max_inbound_chars: 65_536,
        }
    }
}
