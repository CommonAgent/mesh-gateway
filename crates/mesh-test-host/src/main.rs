use mesh_test_host::{spawn, HostConfig};

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .init();
    let cfg = match HostConfig::from_env() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("configuration: {e}");
            std::process::exit(2);
        }
    };
    tracing::info!("starting: {cfg:?}");
    match spawn(cfg).await {
        Ok(host) => {
            tracing::info!("serving {}", host.base_url);
            let _ = host.task.await;
        }
        Err(e) => {
            eprintln!("start: {e}");
            std::process::exit(1);
        }
    }
}
