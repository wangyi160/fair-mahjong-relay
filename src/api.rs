use crate::{
    arbiter::{
        state::{
            now_unix_ms, ActionSubmission, ArbiterError, EncryptedMatchState, RegisterGameInput,
            SettlementVerdict, TimerSnapshot,
        },
        tee::{build_attestation_report, AttestationReport},
    },
    config::RelayConfig,
    crypto::secp::ArbiterSigner,
    rules::scoring::VerifiedScore,
};
use axum::{
    extract::{Path, State},
    http::StatusCode,
    response::IntoResponse,
    routing::{get, post},
    Json, Router,
};
use serde::{Deserialize, Serialize};
use std::{collections::HashMap, sync::Arc};
use tokio::sync::RwLock;
use tower_http::cors::CorsLayer;

pub struct AppEntry {
    pub state: EncryptedMatchState,
    pub settlement_acked: bool,
}

#[derive(Clone)]
pub struct AppState {
    pub config: RelayConfig,
    pub signer: ArbiterSigner,
    pub games: Arc<RwLock<HashMap<u64, AppEntry>>>,
}

impl AppState {
    pub fn new(config: RelayConfig, signer: ArbiterSigner) -> Self {
        Self {
            config,
            signer,
            games: Arc::new(RwLock::new(HashMap::new())),
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SyncGameRequest {
    #[serde(flatten)]
    pub game: RegisterGameInput,
    #[serde(default)]
    pub actions: Vec<ActionSubmission>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ActionIngestResponse {
    pub snapshot: TimerSnapshot,
    pub verified_show_score: Option<VerifiedScore>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AdjudicateRequest {
    pub now_ms: Option<u64>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ExpiredSweepResponse {
    pub verdicts: Vec<SettlementVerdict>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct ErrorBody {
    pub ok: bool,
    pub error: String,
}

fn err_response(code: StatusCode, msg: impl Into<String>) -> (StatusCode, Json<ErrorBody>) {
    (
        code,
        Json(ErrorBody {
            ok: false,
            error: msg.into(),
        }),
    )
}

fn map_arbiter_err(err: ArbiterError) -> (StatusCode, Json<ErrorBody>) {
    let status = match &err {
        ArbiterError::AlreadyFinalized(_) => StatusCode::CONFLICT,
        ArbiterError::BadPlayerSignature { .. } => StatusCode::UNAUTHORIZED,
        _ => StatusCode::BAD_REQUEST,
    };
    err_response(status, err.to_string())
}

pub fn build_router(state: AppState) -> Router {
    Router::new()
        .route("/health", get(health_handler))
        .route("/v1/attestation", get(attestation_handler))
        .route("/v1/games", post(sync_game_handler))
        .route("/v1/games/sync", post(sync_game_handler))
        .route("/v1/games/:game_id", get(get_game_handler))
        .route("/v1/games/:game_id/actions", post(ingest_action_handler))
        .route(
            "/v1/games/:game_id/adjudicate",
            post(adjudicate_game_handler),
        )
        .route(
            "/v1/games/:game_id/ack-settlement",
            post(ack_settlement_handler),
        )
        .route("/v1/expired", get(sweep_expired_handler))
        .route("/v1/verify-transcript", post(verify_transcript_handler))
        .layer(CorsLayer::permissive())
        .with_state(state)
}

async fn health_handler(State(app): State<AppState>) -> impl IntoResponse {
    let games = app.games.read().await;
    let total = games.len();
    let finalized = games.values().filter(|g| g.state.verdict.is_some()).count();
    Json(serde_json::json!({
        "ok": true,
        "service": "fair-mahjong-relay",
        "version": env!("CARGO_PKG_VERSION"),
        "arbiterAddress": app.signer.address_hex(),
        "arbiterPubkey": app.signer.pubkey_hex(),
        "trackedGames": total,
        "activeGames": total.saturating_sub(finalized),
        "finalizedGames": finalized,
        "config": app.config,
    }))
}

async fn attestation_handler(State(app): State<AppState>) -> Json<AttestationReport> {
    let report = build_attestation_report(
        app.signer.address_hex(),
        app.signer.pubkey_hex(),
        app.config.tee_attestation_url.as_deref(),
    )
    .await;
    Json(report)
}

async fn sync_game_handler(
    State(app): State<AppState>,
    Json(req): Json<SyncGameRequest>,
) -> Result<Json<TimerSnapshot>, (StatusCode, Json<ErrorBody>)> {
    let now_ms = now_unix_ms();
    let game_id = req.game.game_id;
    let mut map = app.games.write().await;
    match map.entry(game_id) {
        std::collections::hash_map::Entry::Vacant(v) => {
            let st = EncryptedMatchState::new(req.game, now_ms).map_err(map_arbiter_err)?;
            v.insert(AppEntry {
                state: st,
                settlement_acked: false,
            });
        }
        std::collections::hash_map::Entry::Occupied(mut o) => {
            let entry = o.get_mut();
            if entry.state.player1_game_pubkey.is_none() {
                entry.state.player1_game_pubkey = req.game.player1_game_pubkey;
            }
            if entry.state.player2_game_pubkey.is_none() {
                entry.state.player2_game_pubkey = req.game.player2_game_pubkey;
            }
        }
    }

    let entry = map.get_mut(&game_id).expect("just inserted");
    let mut sorted_actions = req.actions;
    sorted_actions.sort_by_key(|a| a.round);
    for act in sorted_actions {
        if act.round > entry.state.last_round && entry.state.verdict.is_none() {
            entry
                .state
                .ingest_action(act, &app.config, &app.signer)
                .await
                .map_err(map_arbiter_err)?;
        }
    }

    Ok(Json(entry.state.timer_snapshot(&app.config, now_ms)))
}

async fn get_game_handler(
    State(app): State<AppState>,
    Path(game_id): Path<u64>,
) -> Result<Json<TimerSnapshot>, (StatusCode, Json<ErrorBody>)> {
    let now_ms = now_unix_ms();
    let map = app.games.read().await;
    let entry = map.get(&game_id).ok_or_else(|| {
        err_response(
            StatusCode::NOT_FOUND,
            format!("encrypted game {} is not registered on relay", game_id),
        )
    })?;
    Ok(Json(entry.state.timer_snapshot(&app.config, now_ms)))
}

async fn ingest_action_handler(
    State(app): State<AppState>,
    Path(game_id): Path<u64>,
    Json(sub): Json<ActionSubmission>,
) -> Result<Json<ActionIngestResponse>, (StatusCode, Json<ErrorBody>)> {
    let is_show = sub.action.trim() == "show";
    let mut map = app.games.write().await;
    let entry = map.get_mut(&game_id).ok_or_else(|| {
        err_response(
            StatusCode::NOT_FOUND,
            format!("encrypted game {} is not registered on relay", game_id),
        )
    })?;
    let snapshot = entry
        .state
        .ingest_action(sub, &app.config, &app.signer)
        .await
        .map_err(map_arbiter_err)?;

    let verified_show_score = if is_show && snapshot.verdict.is_none() {
        // Expose verified authoritative score immediately when `show` succeeds
        entry.state.adjudicate_preview_show_score()
    } else {
        snapshot
            .verdict
            .as_ref()
            .and_then(|v| v.verified_score.clone())
    };

    Ok(Json(ActionIngestResponse {
        snapshot,
        verified_show_score,
    }))
}

async fn adjudicate_game_handler(
    State(app): State<AppState>,
    Path(game_id): Path<u64>,
    body: Option<Json<AdjudicateRequest>>,
) -> Result<Json<TimerSnapshot>, (StatusCode, Json<ErrorBody>)> {
    let now_ms = body.and_then(|b| b.now_ms).unwrap_or_else(now_unix_ms);
    let mut map = app.games.write().await;
    let entry = map.get_mut(&game_id).ok_or_else(|| {
        err_response(
            StatusCode::NOT_FOUND,
            format!("encrypted game {} is not registered on relay", game_id),
        )
    })?;
    let _ = entry
        .state
        .adjudicate_if_expired(&app.config, now_ms, &app.signer);
    Ok(Json(entry.state.timer_snapshot(&app.config, now_ms)))
}

async fn ack_settlement_handler(
    State(app): State<AppState>,
    Path(game_id): Path<u64>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<ErrorBody>)> {
    let mut map = app.games.write().await;
    let entry = map.get_mut(&game_id).ok_or_else(|| {
        err_response(
            StatusCode::NOT_FOUND,
            format!("encrypted game {} not found", game_id),
        )
    })?;
    entry.settlement_acked = true;
    Ok(Json(serde_json::json!({
        "ok": true,
        "gameId": game_id,
        "acknowledged": true
    })))
}

async fn sweep_expired_handler(State(app): State<AppState>) -> Json<ExpiredSweepResponse> {
    let now_ms = now_unix_ms();
    let mut map = app.games.write().await;
    let mut verdicts = Vec::new();
    for entry in map.values_mut() {
        if entry.settlement_acked {
            continue;
        }
        if let Some(v) = entry
            .state
            .adjudicate_if_expired(&app.config, now_ms, &app.signer)
        {
            verdicts.push(v);
        }
    }
    Json(ExpiredSweepResponse { verdicts })
}

async fn verify_transcript_handler(
    State(app): State<AppState>,
    Json(req): Json<SyncGameRequest>,
) -> Result<Json<TimerSnapshot>, (StatusCode, Json<ErrorBody>)> {
    let now_ms = now_unix_ms();
    let mut st = EncryptedMatchState::new(req.game, now_ms).map_err(map_arbiter_err)?;
    let mut actions = req.actions;
    actions.sort_by_key(|a| a.round);
    for act in actions {
        st.ingest_action(act, &app.config, &app.signer)
            .await
            .map_err(map_arbiter_err)?;
        if st.verdict.is_some() {
            break;
        }
    }
    Ok(Json(st.timer_snapshot(&app.config, now_ms)))
}
