//! `cogniedufy-connector serve` runs the public HTTP connector.
//! `cogniedufy-connector stdio --data-dir <path>` runs it for a desktop MCP
//! client with a local folder as storage.

use std::sync::Arc;

use anyhow::{Context, bail};
use cogniedufy_auth::{AuthConfig, AuthService};
use cogniedufy_connector::{Connector, LearnerStorage, server};
use cogniedufy_store::LocalDirStorage;
use rmcp::ServiceExt;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .with_writer(std::io::stderr)
        .init();

    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("serve") | None => serve().await,
        Some("stdio") => {
            let dir = flag(&args, "--data-dir")
                .or_else(|| std::env::var("COGNIEDUFY_DATA_DIR").ok())
                .context("stdio needs --data-dir <path> or COGNIEDUFY_DATA_DIR")?;
            stdio(&dir).await
        }
        Some("generate-key") => {
            let kid = flag(&args, "--kid")
                .unwrap_or_else(|| chrono::Utc::now().format("k%Y%m%d").to_string());
            let mut key = [0u8; 32];
            getrandom::fill(&mut key).map_err(|e| anyhow::anyhow!("no randomness: {e}"))?;
            cogniedufy_auth::KeyId::new(kid.clone())
                .map_err(|e| anyhow::anyhow!("bad key id: {e:?}"))?;
            use base64::Engine;
            println!(
                "{kid}:{}",
                base64::engine::general_purpose::STANDARD.encode(key)
            );
            Ok(())
        }
        Some("generate-connector-key") => {
            let key = cogniedufy_hub::SigningKey::generate();
            println!("COGNIEDUFY_CONNECTOR_KEY={}", key.to_base64());
            println!("# Key id for institutions to trust: {}", key.key_id());
            Ok(())
        }
        Some(other) => bail!(
            "unknown command {other}; use serve, stdio, generate-key or generate-connector-key"
        ),
    }
}

fn flag(args: &[String], name: &str) -> Option<String> {
    args.iter()
        .position(|a| a == name)
        .and_then(|i| args.get(i + 1))
        .cloned()
}

async fn serve() -> anyhow::Result<()> {
    let config = AuthConfig::from_env().context("reading connector configuration")?;
    let institutions = cogniedufy_connector::institution::InstitutionSettings::from_env()?;
    match &institutions.key {
        Some(key) => tracing::info!(key_id = %key.key_id(), "institution features on"),
        None => tracing::info!("institution features off: COGNIEDUFY_CONNECTOR_KEY not set"),
    }
    let app = server::app_with(AuthService::new(config), institutions);
    let port = std::env::var("PORT").unwrap_or_else(|_| "8080".into());
    let listener = tokio::net::TcpListener::bind(format!("0.0.0.0:{port}")).await?;
    tracing::info!(%port, "cogniedufy connector listening");
    axum::serve(listener, app)
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
        })
        .await?;
    Ok(())
}

async fn stdio(dir: &str) -> anyhow::Result<()> {
    let storage = LocalDirStorage::new(dir).context("opening data folder")?;
    let connector =
        Connector::with_storage(LearnerStorage::fixed(Arc::new(storage), dir.to_string()));
    let running = connector.serve(rmcp::transport::stdio()).await?;
    running.waiting().await?;
    Ok(())
}
