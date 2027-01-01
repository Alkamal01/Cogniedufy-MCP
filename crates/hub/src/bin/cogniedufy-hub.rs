//! `cogniedufy-hub` server.
//!
//! Environment:
//!
//! - `COGNIEDUFY_HUB_DATA_DIR` (required): JSON data folder.
//! - `COGNIEDUFY_HUB_SIGNING_KEY` (required): base64 32-byte Ed25519 seed.
//!   Run with `--generate-key` to print a new one.
//! - `COGNIEDUFY_HUB_INSTITUTION_ID` (required) and
//!   `COGNIEDUFY_HUB_INSTITUTION_NAME` (defaults to the id).
//! - `COGNIEDUFY_HUB_OWNER`: first owner identity, needed only on the first
//!   start: `ed25519:<base64url key>`, `nostr:<hex>`, `email:<address>` or
//!   `storage:<provider>:<account id>`.
//! - `PORT` (default 8080), `COGNIEDUFY_HUB_BIND` (default `0.0.0.0`).
//!
//! The binary ships without an OIDC authenticator: members authenticate
//! with signed requests (Ed25519 member keys or trusted connector keys).
//! Deployments that want OIDC embed the library and pass their own
//! [`cogniedufy_hub::Authenticator`].

use std::sync::Arc;
use std::time::Duration;

use cogniedufy_hub::auth::NoAuthenticator;
use cogniedufy_hub::{
    Hub, HubConfig, HubState, Identity, JsonDirHubStore, KeyId, SigningKey, hub_router,
};

fn parse_owner(spec: &str) -> Result<Identity, String> {
    let (kind, rest) = spec.split_once(':').ok_or("owner must be <type>:<value>")?;
    let identity = match kind {
        "ed25519" => Identity::Ed25519 {
            key: KeyId(spec.to_owned()),
        },
        "nostr" => Identity::Nostr {
            pubkey: rest.to_owned(),
        },
        "email" => Identity::Email {
            email: rest.to_owned(),
        },
        "storage" => {
            let (provider, account) = rest
                .split_once(':')
                .ok_or("storage:<provider>:<account id>")?;
            Identity::Storage {
                provider: provider.to_owned(),
                account_id: account.to_owned(),
            }
        }
        _ => return Err(format!("unknown owner identity type {kind}")),
    };
    identity.normalized().map_err(str::to_owned)
}

fn required(var: &str) -> Result<String, String> {
    std::env::var(var).map_err(|_| format!("{var} is required"))
}

async fn run() -> Result<(), String> {
    if std::env::args().any(|a| a == "--generate-key") {
        let key = SigningKey::generate();
        use std::io::Write;
        let _ = writeln!(
            std::io::stdout(),
            "COGNIEDUFY_HUB_SIGNING_KEY={}\n# key id: {}",
            key.to_base64(),
            key.key_id()
        );
        return Ok(());
    }
    let data_dir = required("COGNIEDUFY_HUB_DATA_DIR")?;
    let key = SigningKey::from_env("COGNIEDUFY_HUB_SIGNING_KEY")
        .map_err(|_| "COGNIEDUFY_HUB_SIGNING_KEY must be a base64 32-byte seed".to_owned())?;
    let institution_id = required("COGNIEDUFY_HUB_INSTITUTION_ID")?;
    let institution_name =
        std::env::var("COGNIEDUFY_HUB_INSTITUTION_NAME").unwrap_or_else(|_| institution_id.clone());
    let owner = std::env::var("COGNIEDUFY_HUB_OWNER")
        .ok()
        .map(|s| parse_owner(&s))
        .transpose()?;
    let port: u16 = std::env::var("PORT")
        .ok()
        .map(|p| p.parse())
        .transpose()
        .map_err(|_| "PORT must be a number")?
        .unwrap_or(8080);
    let bind = std::env::var("COGNIEDUFY_HUB_BIND").unwrap_or_else(|_| "0.0.0.0".to_owned());

    let store = JsonDirHubStore::open(&data_dir)
        .await
        .map_err(|e| format!("open data dir: {e}"))?;
    let hub = Arc::new(Hub::new(
        Arc::new(store),
        key,
        HubConfig::new(institution_id, institution_name),
    ));
    hub.bootstrap(owner)
        .await
        .map_err(|e| format!("bootstrap: {e}"))?;

    // Collective weights worker, every six hours like the Go worker.
    let worker = hub.clone();
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(6 * 3600));
        loop {
            tick.tick().await;
            if let Err(e) = worker.recompute_all_weights().await {
                eprintln!("collective weights: {e}");
            }
        }
    });

    let app = hub_router(HubState::new(hub.clone(), Arc::new(NoAuthenticator)));
    let listener = tokio::net::TcpListener::bind((bind.as_str(), port))
        .await
        .map_err(|e| format!("bind: {e}"))?;
    eprintln!(
        "cogniedufy-hub listening on {bind}:{port}, hub key {}",
        hub.key_id()
    );
    axum::serve(listener, app)
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
        })
        .await
        .map_err(|e| format!("serve: {e}"))
}

#[tokio::main]
async fn main() {
    if let Err(e) = run().await {
        eprintln!("cogniedufy-hub: {e}");
        std::process::exit(1);
    }
}
