use fair_mahjong_relay::{
    api::{build_router, AppState},
    config::RelayConfig,
    crypto::secp::ArbiterSigner,
};
use std::time::Duration;
use tracing::info;
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| EnvFilter::new("fair_mahjong_relay=info")),
        )
        .init();

    let config = RelayConfig::from_env();
    let signer = ArbiterSigner::load_or_create(
        config.arbiter_private_key_env.as_deref(),
        config.arbiter_key_file.as_deref(),
    )?;

    info!(
        bind_addr = %config.bind_addr,
        arbiter_address = %signer.address_hex(),
        account_api_url = ?config.account_api_url,
        settlement_webhook_url = ?config.settlement_webhook_url,
        crypto_timeout_ms = config.crypto_step_timeout_ms,
        turn_timeout_ms = config.turn_decision_timeout_ms,
        show_ack_timeout_ms = config.show_ack_timeout_ms,
        "Starting fair-mahjong-relay direct encrypted matchmaking, WebSocket & arbiter hub"
    );

    let state = AppState::new(config.clone(), signer);

    // Background watchdog task: proactively evaluates expired match deadlines, broadcasts
    // terminal rounds over WebSocket, and dispatches signed settlement webhooks every second.
    let bg_hub = state.hub.clone();
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(Duration::from_millis(1_000));
        loop {
            ticker.tick().await;
            bg_hub.run_watchdog_tick().await;
        }
    });

    let app = build_router(state);
    let listener = tokio::net::TcpListener::bind(&config.bind_addr).await?;
    axum::serve(listener, app).await?;
    Ok(())
}
