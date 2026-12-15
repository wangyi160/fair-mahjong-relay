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
    relay_hub::{
        create_game_detail_http_handler, finalize_room_if_expired, get_active_game_http_handler,
        get_game_details_by_game_http_handler, get_single_game_detail_http_handler,
        get_single_game_http_handler, list_all_game_details_http_handler, list_games_http_handler,
        start_game_http_handler, waiting_games_http_handler, ws_majiang_handler,
        MajiangGameDetailDto, RelayHub,
    },
    rules::scoring::VerifiedScore,
};
use axum::{
    extract::{FromRef, Path, State},
    http::StatusCode,
    response::IntoResponse,
    routing::{get, post},
    Json, Router,
};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use tower_http::cors::CorsLayer;

#[derive(Clone)]
pub struct AppState {
    pub hub: Arc<RelayHub>,
}

impl AppState {
    pub fn new(config: RelayConfig, signer: ArbiterSigner) -> Self {
        Self {
            hub: RelayHub::new(config, signer),
        }
    }
}

impl FromRef<AppState> for Arc<RelayHub> {
    fn from_ref(input: &AppState) -> Self {
        input.hub.clone()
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
        // === Health & TEE / Arbiter Verification API ===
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
        // === Direct Encrypted Gameplay & WebSocket Relay Hub (Browser & Bot Direct Access) ===
        .route("/ws/majiang", get(ws_majiang_handler))
        .route("/api/v1/majiang/start_game", post(start_game_http_handler))
        .route("/api/v1/majiang/waiting", get(waiting_games_http_handler))
        .route("/api/v1/majiang/games", get(list_games_http_handler))
        .route(
            "/api/v1/majiang/game/:game_id",
            get(get_single_game_http_handler),
        )
        .route(
            "/api/v1/majiang/game/active/:player",
            get(get_active_game_http_handler),
        )
        .route(
            "/api/v1/majiang/game_detail",
            post(create_game_detail_http_handler),
        )
        .route(
            "/api/v1/majiang/game_details",
            get(list_all_game_details_http_handler),
        )
        .route(
            "/api/v1/majiang/game_details/:game_id",
            get(get_game_details_by_game_http_handler),
        )
        .route(
            "/api/v1/majiang/game_detail/:game_id/:round",
            get(get_single_game_detail_http_handler),
        )
        .layer(CorsLayer::permissive())
        .with_state(state)
}

async fn health_handler(State(app): State<AppState>) -> impl IntoResponse {
    Json(app.hub.stats_json().await)
}

async fn attestation_handler(State(app): State<AppState>) -> Json<AttestationReport> {
    let report = build_attestation_report(
        app.hub.signer.address_hex(),
        app.hub.signer.pubkey_hex(),
        app.hub.config.tee_attestation_url.as_deref(),
    )
    .await;
    Json(report)
}

async fn sync_game_handler(
    State(app): State<AppState>,
    Json(req): Json<SyncGameRequest>,
) -> Result<Json<TimerSnapshot>, (StatusCode, Json<ErrorBody>)> {
    let snap = app
        .hub
        .sync_or_register_external_game(req.game, req.actions)
        .await
        .map_err(map_arbiter_err)?;
    Ok(Json(snap))
}

async fn get_game_handler(
    State(app): State<AppState>,
    Path(game_id): Path<u64>,
) -> Result<Json<TimerSnapshot>, (StatusCode, Json<ErrorBody>)> {
    let now_ms = now_unix_ms();
    let rooms = app.hub.rooms.read().await;
    let room = rooms.get(&game_id).ok_or_else(|| {
        err_response(
            StatusCode::NOT_FOUND,
            format!("encrypted game {} is not registered on relay", game_id),
        )
    })?;
    let st = room.arbiter_state.as_ref().ok_or_else(|| {
        err_response(
            StatusCode::CONFLICT,
            format!(
                "encrypted game {} is still waiting for a second player",
                game_id
            ),
        )
    })?;
    Ok(Json(st.timer_snapshot(&app.hub.config, now_ms)))
}

async fn ingest_action_handler(
    State(app): State<AppState>,
    Path(game_id): Path<u64>,
    Json(sub): Json<ActionSubmission>,
) -> Result<Json<ActionIngestResponse>, (StatusCode, Json<ErrorBody>)> {
    let is_show = sub.action.trim() == "show";
    let round = sub.round;
    let turn = sub.turn.clone();
    let action = sub.action.clone();
    let content = sub.content.clone();

    let mut rooms = app.hub.rooms.write().await;
    let room = rooms.get_mut(&game_id).ok_or_else(|| {
        err_response(
            StatusCode::NOT_FOUND,
            format!("encrypted game {} is not registered on relay", game_id),
        )
    })?;
    let st = room.arbiter_state.as_mut().ok_or_else(|| {
        err_response(
            StatusCode::CONFLICT,
            format!("encrypted game {} is not yet paired", game_id),
        )
    })?;
    let prev_round = st.last_round;
    let snapshot = st
        .ingest_action(sub, &app.hub.config, &app.hub.signer)
        .await
        .map_err(map_arbiter_err)?;

    if round > prev_round {
        room.details.push(MajiangGameDetailDto {
            game_id,
            round,
            turn,
            action,
            content,
        });
    }
    if snapshot.finalized && room.end_time_ms.is_none() {
        room.end_time_ms = Some(now_unix_ms());
    }

    let verified_show_score = if is_show && snapshot.verdict.is_none() {
        st.adjudicate_preview_show_score()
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
    let (snap, broadcast_pair) = {
        let mut rooms = app.hub.rooms.write().await;
        let room = rooms.get_mut(&game_id).ok_or_else(|| {
            err_response(
                StatusCode::NOT_FOUND,
                format!("encrypted game {} is not registered on relay", game_id),
            )
        })?;
        let pair = finalize_room_if_expired(room, &app.hub.config, now_ms, &app.hub.signer);
        let st = room.arbiter_state.as_ref().ok_or_else(|| {
            err_response(
                StatusCode::CONFLICT,
                format!("encrypted game {} is not yet paired", game_id),
            )
        })?;
        (st.timer_snapshot(&app.hub.config, now_ms), pair)
    };
    if let Some((detail, game_dto)) = broadcast_pair {
        app.hub.dispatch_settlement_webhook(game_id).await;
        app.hub.broadcast_game_detail(&detail).await;
        app.hub.broadcast_game(&game_dto).await;
    }
    Ok(Json(snap))
}

async fn ack_settlement_handler(
    State(app): State<AppState>,
    Path(game_id): Path<u64>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<ErrorBody>)> {
    let mut rooms = app.hub.rooms.write().await;
    let room = rooms.get_mut(&game_id).ok_or_else(|| {
        err_response(
            StatusCode::NOT_FOUND,
            format!("encrypted game {} not found", game_id),
        )
    })?;
    room.settlement_acked = true;
    Ok(Json(serde_json::json!({
        "ok": true,
        "gameId": game_id,
        "acknowledged": true
    })))
}

async fn sweep_expired_handler(State(app): State<AppState>) -> Json<ExpiredSweepResponse> {
    let now_ms = now_unix_ms();
    let mut verdicts = Vec::new();
    let mut newly_ended = Vec::new();
    {
        let mut rooms = app.hub.rooms.write().await;
        for room in rooms.values_mut() {
            if room.settlement_acked || room.player2.is_none() {
                continue;
            }
            if let Some((detail, game_dto)) =
                finalize_room_if_expired(room, &app.hub.config, now_ms, &app.hub.signer)
            {
                newly_ended.push((detail, game_dto));
            }
            if let Some(v) = room.arbiter_state.as_ref().and_then(|s| s.verdict.clone()) {
                verdicts.push(v);
            }
        }
    }
    for (detail, game_dto) in newly_ended {
        app.hub.broadcast_game_detail(&detail).await;
        app.hub.broadcast_game(&game_dto).await;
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
        st.ingest_action(act, &app.hub.config, &app.hub.signer)
            .await
            .map_err(map_arbiter_err)?;
        if st.verdict.is_some() {
            break;
        }
    }
    Ok(Json(st.timer_snapshot(&app.hub.config, now_ms)))
}
