use crate::{
    arbiter::state::{
        now_unix_ms, ActionSubmission, ArbiterError, EncryptedMatchState, RegisterGameInput,
        SettlementVerdict, TimerSnapshot, VerdictKind,
    },
    config::{normalize_rule_code, required_margin_mj, validate_stake_level, RelayConfig},
    crypto::secp::{verify_player_signature, ArbiterSigner, EthSignatureParts},
    http_client::{get_json_http, post_json_http, post_json_http_status},
    rules::scoring::VerifiedScore,
};
use axum::{
    extract::{
        ws::{Message, WebSocket, WebSocketUpgrade},
        Path, Query, State,
    },
    http::{HeaderMap, StatusCode},
    response::IntoResponse,
    Json,
};
use futures_util::{SinkExt, StreamExt};
use rand::Rng;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    collections::{HashMap, VecDeque},
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc,
    },
    time::Duration,
};
use tokio::sync::{mpsc, Notify, RwLock};
use tracing::{info, warn};

/// Wire-compatible `MajiangGame` DTO returned by `/api/v1/majiang/*` and `/ws/majiang`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MajiangGameDto {
    pub id: u64,
    pub player1: String,
    pub player2: Option<String>,
    pub rule_code: String,
    pub stake: u64,
    pub create_time: Option<String>,
    pub start_time: Option<String>,
    pub end_time: Option<String>,
    pub create_time_ms: u64,
    pub start_time_ms: Option<u64>,
    pub end_time_ms: Option<u64>,
    pub ended: bool,
}

/// Wire-compatible `MajiangGameDetail` DTO returned by `/api/v1/majiang/game_detail*` and `/ws/majiang`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MajiangGameDetailDto {
    pub game_id: u64,
    pub round: u64,
    pub turn: String,
    pub action: String,
    pub content: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SpringPageDto<T> {
    pub content: Vec<T>,
    pub total_elements: usize,
    pub total_pages: usize,
    pub number: usize,
    pub size: usize,
}

impl<T: Clone> SpringPageDto<T> {
    pub fn from_slice(all: &[T], page: usize, size: usize) -> Self {
        let safe_size = size.max(1);
        let total_elements = all.len();
        let total_pages = if total_elements == 0 {
            0
        } else {
            total_elements.div_ceil(safe_size)
        };
        let start = page.saturating_mul(safe_size);
        let content = if start >= total_elements {
            Vec::new()
        } else {
            let end = (start + safe_size).min(total_elements);
            all[start..end].to_vec()
        };
        Self {
            content,
            total_elements,
            total_pages,
            number: page,
            size: safe_size,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PageQuery {
    pub page: Option<usize>,
    pub size: Option<usize>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StartGameRequest {
    pub player: String,
    pub rule: Option<String>,
    pub stake: Option<u64>,
    pub game_id: Option<u64>,
    pub msg: String,
    pub signature: EthSignatureParts,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IncomingGameDetail {
    pub game_id: u64,
    pub round: u64,
    pub turn: String,
    pub action: String,
    pub content: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateGameDetailRequest {
    pub majiang_game_detail: IncomingGameDetail,
    pub msg: String,
    pub signature: EthSignatureParts,
}

#[derive(Debug, Clone)]
pub struct CachedAccount {
    pub pubkey: String,
    pub player_name: String,
    pub game_pubkey: String,
    pub value_balance: i64,
    pub fetched_at_ms: u64,
}

pub struct EncryptedRoom {
    pub id: u64,
    pub player1: String,
    pub player2: Option<String>,
    pub pending_joiner: Option<String>,
    pub player1_game_pubkey: Option<String>,
    pub player2_game_pubkey: Option<String>,
    pub rule_code: String,
    pub stake: u64,
    pub create_time_ms: u64,
    pub start_time_ms: Option<u64>,
    pub end_time_ms: Option<u64>,
    pub details: Vec<MajiangGameDetailDto>,
    pub arbiter_state: Option<EncryptedMatchState>,
    pub settlement_acked: bool,
    pub webhook_in_flight: bool,
    pub next_webhook_retry_ms: u64,
    pub webhook_attempts: u32,
    pub escrow_release_pending: bool,
    pub next_escrow_release_retry_ms: u64,
    pub escrow_release_attempts: u32,
    pub pair_notify: Arc<Notify>,
}

impl EncryptedRoom {
    pub fn to_dto(&self) -> MajiangGameDto {
        MajiangGameDto {
            id: self.id,
            player1: self.player1.clone(),
            player2: self.player2.clone(),
            rule_code: self.rule_code.clone(),
            stake: self.stake,
            create_time: Some(format_iso8601_utc(self.create_time_ms)),
            start_time: self.start_time_ms.map(format_iso8601_utc),
            end_time: self.end_time_ms.map(format_iso8601_utc),
            create_time_ms: self.create_time_ms,
            start_time_ms: self.start_time_ms,
            end_time_ms: self.end_time_ms,
            ended: self.end_time_ms.is_some(),
        }
    }

    pub fn is_waiting(&self) -> bool {
        self.player2.is_none()
            && self.pending_joiner.is_none()
            && self.start_time_ms.is_none()
            && self.end_time_ms.is_none()
    }

    pub fn is_seated(&self, player: &str) -> bool {
        self.player1 == player || self.player2.as_deref() == Some(player)
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ChatMessageDto {
    pub id: String,
    pub game_id: u64,
    pub mode: String,
    pub player: String,
    pub name: String,
    pub text: String,
    pub voice: String,
    pub sent_at: u64,
}

#[derive(Default)]
struct ChatRoom {
    messages: VecDeque<(String, ChatMessageDto)>,
    last_sent_ms: HashMap<String, u64>,
    voices: HashMap<String, String>,
}

struct WsClientEntry {
    tx: mpsc::UnboundedSender<String>,
    subscribed_games: HashMap<u64, String>,
    waiting_subscribed: bool,
    chat_subscription: Option<(String, String)>,
}

pub struct RelayHub {
    pub config: RelayConfig,
    pub signer: ArbiterSigner,
    next_game_id: AtomicU64,
    next_conn_id: AtomicU64,
    pub rooms: RwLock<HashMap<u64, EncryptedRoom>>,
    accounts: RwLock<HashMap<String, CachedAccount>>,
    ws_clients: RwLock<HashMap<u64, WsClientEntry>>,
    chat_rooms: RwLock<HashMap<String, ChatRoom>>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HubErrorBody {
    pub ok: bool,
    pub error: String,
    pub message: String,
    pub detail: String,
}

pub type HubResult<T> = Result<T, (StatusCode, Json<HubErrorBody>)>;

pub fn hub_err(code: StatusCode, msg: impl Into<String>) -> (StatusCode, Json<HubErrorBody>) {
    let m = msg.into();
    (
        code,
        Json(HubErrorBody {
            ok: false,
            error: m.clone(),
            message: m,
            detail: "RelayException".to_string(),
        }),
    )
}

fn map_arbiter_to_hub_err(err: ArbiterError) -> (StatusCode, Json<HubErrorBody>) {
    let code = match &err {
        ArbiterError::AlreadyFinalized(_) => StatusCode::CONFLICT,
        ArbiterError::BadPlayerSignature { .. } => StatusCode::UNAUTHORIZED,
        _ => StatusCode::BAD_REQUEST,
    };
    hub_err(code, err.to_string())
}

/// Convert Unix epoch milliseconds into standard ISO-8601 UTC (`YYYY-MM-DDTHH:MM:SS.mmmZ`)
/// without requiring external datetime crates.
pub fn format_iso8601_utc(ms: u64) -> String {
    let total_secs = (ms / 1_000) as i64;
    let millis = ms % 1_000;
    let days = total_secs.div_euclid(86_400);
    let secs_of_day = total_secs.rem_euclid(86_400);
    let hour = secs_of_day / 3_600;
    let minute = (secs_of_day % 3_600) / 60;
    let second = secs_of_day % 60;

    // Howard Hinnant's civil_from_days algorithm
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let mut y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    if m <= 2 {
        y += 1;
    }
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:03}Z",
        y, m, d, hour, minute, second, millis
    )
}

impl RelayHub {
    pub fn new(config: RelayConfig, signer: ArbiterSigner) -> Arc<Self> {
        // Use monotonic millisecond-seeded IDs so direct-relay game IDs stay within
        // IEEE-754 JS MAX_SAFE_INTEGER (9e15) while never colliding across restarts or H2 rows.
        let seed_id = ((now_unix_ms() / 1_000).max(1_700_000_000)) * 1_000 + 1;
        Arc::new(Self {
            config,
            signer,
            next_game_id: AtomicU64::new(seed_id),
            next_conn_id: AtomicU64::new(1),
            rooms: RwLock::new(HashMap::new()),
            accounts: RwLock::new(HashMap::new()),
            ws_clients: RwLock::new(HashMap::new()),
            chat_rooms: RwLock::new(HashMap::new()),
        })
    }

    pub async fn stats_json(&self) -> Value {
        let rooms = self.rooms.read().await;
        let total = rooms.len();
        let waiting = rooms.values().filter(|r| r.is_waiting()).count();
        let finalized = rooms.values().filter(|r| r.end_time_ms.is_some()).count();
        let active_paired = total.saturating_sub(waiting).saturating_sub(finalized);
        let ws_count = self.ws_clients.read().await.len();
        json!({
            "ok": true,
            "service": "fair-mahjong-relay",
            "mode": "direct_encrypted_hub",
            "version": env!("CARGO_PKG_VERSION"),
            "arbiterAddress": self.signer.address_hex(),
            "arbiterPubkey": self.signer.pubkey_hex(),
            "trackedGames": total,
            "waitingGames": waiting,
            "activeGames": active_paired,
            "finalizedGames": finalized,
            "connectedWebSockets": ws_count,
            "config": self.config,
        })
    }

    async fn fetch_remote_account(&self, pubkey: &str) -> Result<CachedAccount, String> {
        let Some(base) = self.config.account_api_url.as_deref() else {
            return Ok(CachedAccount {
                pubkey: pubkey.to_string(),
                player_name: short_player_label(pubkey),
                game_pubkey: pubkey.to_string(),
                value_balance: i64::MAX / 4,
                fetched_at_ms: now_unix_ms(),
            });
        };
        let url = format!("{}/api/v1/majiang/account/{}", base, pubkey.trim());
        let (status, body) = get_json_http(&url, Duration::from_secs(4)).await?;
        if status == 404 {
            return Err("account not registered".to_string());
        }
        if !(200..300).contains(&status) {
            return Err(format!("account lookup failed with HTTP {}", status));
        }
        if body
            .get("message")
            .and_then(|v| v.as_str())
            .map(|m| m.eq_ignore_ascii_case("resource not found"))
            .unwrap_or(false)
        {
            return Err("account not registered".to_string());
        }
        let game_pubkey = body
            .get("gamePubkey")
            .and_then(|v| v.as_str())
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(pubkey)
            .to_string();
        let player_name = body
            .get("player")
            .and_then(|v| v.as_str())
            .filter(|s| !s.trim().is_empty())
            .map(|s| s.to_string())
            .unwrap_or_else(|| short_player_label(pubkey));
        let value_balance = body
            .get("valueBalance")
            .and_then(|v| v.as_i64())
            .unwrap_or(0);
        let acc = CachedAccount {
            pubkey: pubkey.to_string(),
            player_name,
            game_pubkey,
            value_balance,
            fetched_at_ms: now_unix_ms(),
        };
        self.accounts
            .write()
            .await
            .insert(pubkey.to_string(), acc.clone());
        Ok(acc)
    }

    /// Resolve account (`gamePubkey` & `MJ` balance) and verify `signature` over `msg`.
    pub async fn resolve_account_and_verify(
        &self,
        pubkey: &str,
        msg: &str,
        sig: &EthSignatureParts,
        force_fresh_balance: bool,
    ) -> Result<CachedAccount, (StatusCode, Json<HubErrorBody>)> {
        let clean_pk = pubkey.trim();
        if clean_pk.is_empty() {
            return Err(hub_err(StatusCode::BAD_REQUEST, "missing player pubkey"));
        }

        if self.config.account_api_url.is_none() {
            if self.config.enforce_player_signatures && !verify_player_signature(msg, clean_pk, sig)
            {
                return Err(hub_err(
                    StatusCode::UNAUTHORIZED,
                    "signature verification failed",
                ));
            }
            return Ok(CachedAccount {
                pubkey: clean_pk.to_string(),
                player_name: short_player_label(clean_pk),
                game_pubkey: clean_pk.to_string(),
                value_balance: i64::MAX / 4,
                fetched_at_ms: now_unix_ms(),
            });
        }

        if !force_fresh_balance {
            let cached_opt = self.accounts.read().await.get(clean_pk).cloned();
            if let Some(cached) = cached_opt {
                if !self.config.enforce_player_signatures
                    || verify_player_signature(msg, &cached.game_pubkey, sig)
                    || verify_player_signature(msg, clean_pk, sig)
                {
                    return Ok(cached);
                }
            }
        }

        let fresh = self
            .fetch_remote_account(clean_pk)
            .await
            .map_err(|e| hub_err(StatusCode::BAD_REQUEST, e))?;
        if self.config.enforce_player_signatures
            && !verify_player_signature(msg, &fresh.game_pubkey, sig)
            && !verify_player_signature(msg, clean_pk, sig)
        {
            return Err(hub_err(
                StatusCode::UNAUTHORIZED,
                "signature verification failed",
            ));
        }
        Ok(fresh)
    }

    fn send_ws_envelope(tx: &mpsc::UnboundedSender<String>, msg_type: &str, data: &Value) {
        let payload = json!({
            "type": msg_type,
            "data": data,
        });
        if let Ok(text) = serde_json::to_string(&payload) {
            let _ = tx.send(text);
        }
    }

    pub async fn broadcast_waiting_changed(&self, game_id_opt: Option<u64>) {
        let data = match game_id_opt {
            Some(gid) => json!({ "gameId": gid, "transportMode": "encrypted" }),
            None => json!({ "transportMode": "encrypted" }),
        };
        let clients = self.ws_clients.read().await;
        for client in clients.values() {
            if client.waiting_subscribed {
                Self::send_ws_envelope(&client.tx, "waiting_changed", &data);
            }
        }
    }

    pub async fn broadcast_game(&self, game: &MajiangGameDto) {
        let Ok(val) = serde_json::to_value(game) else {
            return;
        };
        let clients = self.ws_clients.read().await;
        for client in clients.values() {
            if client.subscribed_games.contains_key(&game.id) {
                Self::send_ws_envelope(&client.tx, "game", &val);
            }
        }
    }

    pub async fn broadcast_game_detail(&self, detail: &MajiangGameDetailDto) {
        let Ok(val) = serde_json::to_value(detail) else {
            return;
        };
        let clients = self.ws_clients.read().await;
        for client in clients.values() {
            if client.subscribed_games.contains_key(&detail.game_id) {
                Self::send_ws_envelope(&client.tx, "game_detail", &val);
            }
        }
    }

    /// Core direct matchmaking logic (`POST /api/v1/majiang/start_game` and WS `start_game`).
    pub async fn start_game_direct(
        self: &Arc<Self>,
        req: StartGameRequest,
        bot_token_header: Option<&str>,
        wait_briefly_for_peer: bool,
    ) -> HubResult<MajiangGameDto> {
        let player = req.player.trim().to_string();
        let signed: Value = serde_json::from_str(&req.msg)
            .map_err(|_| hub_err(StatusCode::BAD_REQUEST, "invalid signed start_game JSON"))?;

        let signed_player = signed.get("player").and_then(|v| v.as_str()).unwrap_or("");
        if signed_player != player {
            return Err(hub_err(
                StatusCode::BAD_REQUEST,
                "player does not match signed message",
            ));
        }

        let rule = normalize_rule_code(req.rule.as_deref().unwrap_or("liaoning")).to_string();
        if let Some(sr) = signed.get("rule").and_then(|v| v.as_str()) {
            if normalize_rule_code(sr) != rule {
                return Err(hub_err(
                    StatusCode::BAD_REQUEST,
                    "rule does not match signed message",
                ));
            }
        }

        let signed_stake = match signed.get("stake") {
            Some(v) if !v.is_null() => {
                let s = v
                    .as_u64()
                    .ok_or_else(|| hub_err(StatusCode::BAD_REQUEST, "invalid stake level"))?;
                validate_stake_level(s).map_err(|e| hub_err(StatusCode::BAD_REQUEST, e))?;
                if let Some(supplied) = req.stake {
                    if supplied != s {
                        return Err(hub_err(
                            StatusCode::BAD_REQUEST,
                            "stake does not match signed message",
                        ));
                    }
                }
                Some(s)
            }
            _ => {
                if req.stake.is_some() {
                    return Err(hub_err(StatusCode::BAD_REQUEST, "stake is not signed"));
                }
                None
            }
        };
        let effective_stake = signed_stake.unwrap_or(1);
        validate_stake_level(effective_stake).map_err(|e| hub_err(StatusCode::BAD_REQUEST, e))?;

        let target_game_id = signed
            .get("gameId")
            .and_then(|v| {
                v.as_u64()
                    .or_else(|| v.as_str().and_then(|s| s.parse().ok()))
            })
            .or(req.game_id);
        let force_new = signed
            .get("forceNew")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let managed_bot = self
            .config
            .verify_bot_admission_token(bot_token_header, target_game_id.is_some());

        let account = self
            .resolve_account_and_verify(&player, &req.msg, &req.signature, !managed_bot)
            .await?;

        let now_ms = now_unix_ms();
        let mut retired_waiting_gids: Vec<u64> = Vec::new();
        let mut waiting_changed_gid: Option<u64> = None;
        let mut paired_dto_to_broadcast: Option<MajiangGameDto> = None;
        let mut wait_notify_opt: Option<(u64, Arc<Notify>)> = None;

        enum MatchmakingPlan {
            ReuseExisting(MajiangGameDto, Option<(u64, Arc<Notify>)>),
            JoinWaiting { gid: u64, stake: u64 },
            CreateNew { stake: u64 },
        }

        let plan = {
            let mut rooms = self.rooms.write().await;

            // 1. Retire any abandoned unpaired waiting tables (> empty_waiting_timeout_ms)
            for room in rooms.values_mut() {
                if room.end_time_ms.is_none()
                    && room.details.is_empty()
                    && room.player2.is_none()
                    && room.pending_joiner.is_none()
                    && now_ms.saturating_sub(room.create_time_ms)
                        >= self.config.empty_waiting_timeout_ms
                {
                    room.end_time_ms = Some(now_ms);
                    room.escrow_release_pending = self.config.account_api_url.is_some();
                    retired_waiting_gids.push(room.id);
                    waiting_changed_gid = Some(room.id);
                }
            }

            // 2. Reuse the SAME active table idempotently on poll/resume, while allowing concurrent
            //    additional matches (`forceNew == true`, different `(rule, stake)`, or joining a different `gameId`),
            //    each of which locks an additional `16 * stake` MJ margin!
            let reusable_id = if force_new {
                None
            } else if let Some(tid) = target_game_id {
                rooms
                    .get(&tid)
                    .filter(|r| r.end_time_ms.is_none() && r.is_seated(&player))
                    .map(|r| r.id)
            } else {
                rooms
                    .values()
                    .filter(|r| {
                        r.end_time_ms.is_none()
                            && r.is_seated(&player)
                            && r.rule_code == rule
                            && r.stake == effective_stake
                    })
                    .map(|r| r.id)
                    .max()
            };

            if let Some(eid) = reusable_id {
                let room = rooms.get(&eid).expect("just found");
                if room.rule_code != rule {
                    drop(rooms);
                    for rgid in &retired_waiting_gids {
                        self.release_margin_on_ledger(*rgid, "waiting_timeout")
                            .await;
                    }
                    return Err(hub_err(
                        StatusCode::BAD_REQUEST,
                        "rule does not match existing encrypted table",
                    ));
                }
                let notify_opt = if room.player2.is_none() && wait_briefly_for_peer {
                    Some((room.id, room.pair_notify.clone()))
                } else {
                    None
                };
                MatchmakingPlan::ReuseExisting(room.to_dto(), notify_opt)
            } else if let Some(tid) = target_game_id {
                // 3. Targeted join (e.g. managed bot or joining a specific waiting table)
                let Some(room) = rooms.get_mut(&tid) else {
                    drop(rooms);
                    for rgid in &retired_waiting_gids {
                        self.release_margin_on_ledger(*rgid, "waiting_timeout")
                            .await;
                    }
                    return Err(hub_err(
                        StatusCode::BAD_REQUEST,
                        "requested encrypted table is no longer waiting",
                    ));
                };
                if !room.is_waiting() || room.rule_code != rule || room.player1 == player {
                    drop(rooms);
                    for rgid in &retired_waiting_gids {
                        self.release_margin_on_ledger(*rgid, "waiting_timeout")
                            .await;
                    }
                    return Err(hub_err(
                        StatusCode::BAD_REQUEST,
                        "requested encrypted table is no longer waiting",
                    ));
                }
                if let Some(explicit_stake) = signed_stake {
                    if explicit_stake != room.stake {
                        drop(rooms);
                        for rgid in &retired_waiting_gids {
                            self.release_margin_on_ledger(*rgid, "waiting_timeout")
                                .await;
                        }
                        return Err(hub_err(
                            StatusCode::BAD_REQUEST,
                            "stake differs from requested table",
                        ));
                    }
                }
                room.pending_joiner = Some(player.clone());
                MatchmakingPlan::JoinWaiting {
                    gid: room.id,
                    stake: room.stake,
                }
            } else {
                // 4. Open matchmaking by (rule, stake)
                let waiting_id = rooms
                    .values()
                    .filter(|r| {
                        r.is_waiting()
                            && r.rule_code == rule
                            && r.stake == effective_stake
                            && r.player1 != player
                    })
                    .min_by_key(|r| r.create_time_ms)
                    .map(|r| r.id);

                if let Some(wid) = waiting_id {
                    let room = rooms.get_mut(&wid).expect("just found waiting room");
                    room.pending_joiner = Some(player.clone());
                    MatchmakingPlan::JoinWaiting {
                        gid: wid,
                        stake: room.stake,
                    }
                } else {
                    MatchmakingPlan::CreateNew {
                        stake: effective_stake,
                    }
                }
            }
        };

        for rgid in &retired_waiting_gids {
            self.release_margin_on_ledger(*rgid, "waiting_timeout")
                .await;
        }

        let result_dto = match plan {
            MatchmakingPlan::ReuseExisting(dto, notify_opt) => {
                wait_notify_opt = notify_opt;
                dto
            }
            MatchmakingPlan::JoinWaiting { gid, stake } => {
                if !managed_bot {
                    if let Err(err) = self
                        .lock_margin_on_ledger(gid, &player, stake, account.value_balance)
                        .await
                    {
                        let mut rooms = self.rooms.write().await;
                        if let Some(room) = rooms.get_mut(&gid) {
                            if room.pending_joiner.as_deref() == Some(player.as_str()) {
                                room.pending_joiner = None;
                            }
                        }
                        return Err(err);
                    }
                }
                let mut rooms = self.rooms.write().await;
                let Some(room) = rooms.get_mut(&gid) else {
                    if !managed_bot {
                        drop(rooms);
                        self.release_margin_on_ledger(gid, "join_aborted").await;
                    }
                    return Err(hub_err(
                        StatusCode::BAD_REQUEST,
                        "requested encrypted table is no longer waiting",
                    ));
                };
                room.pending_joiner = None;
                if room.end_time_ms.is_some() || room.player2.is_some() {
                    if !managed_bot {
                        drop(rooms);
                        self.release_margin_on_ledger(gid, "join_aborted").await;
                    }
                    return Err(hub_err(
                        StatusCode::BAD_REQUEST,
                        "requested encrypted table is no longer waiting",
                    ));
                }
                seat_second_player_and_init_arbiter(
                    room,
                    player,
                    Some(account.game_pubkey),
                    now_ms,
                    self.config.randomize_dealer,
                )?;
                let dto = room.to_dto();
                room.pair_notify.notify_waiters();
                paired_dto_to_broadcast = Some(dto.clone());
                waiting_changed_gid = Some(room.id);
                dto
            }
            MatchmakingPlan::CreateNew { stake } => {
                let gid = self.next_game_id.fetch_add(1, Ordering::SeqCst);
                if !managed_bot {
                    self.lock_margin_on_ledger(gid, &player, stake, account.value_balance)
                        .await?;
                }
                let notify = Arc::new(Notify::new());
                let new_room = EncryptedRoom {
                    id: gid,
                    player1: player,
                    player2: None,
                    pending_joiner: None,
                    player1_game_pubkey: Some(account.game_pubkey),
                    player2_game_pubkey: None,
                    rule_code: rule,
                    stake,
                    create_time_ms: now_ms,
                    start_time_ms: None,
                    end_time_ms: None,
                    details: Vec::new(),
                    arbiter_state: None,
                    settlement_acked: false,
                    webhook_in_flight: false,
                    next_webhook_retry_ms: 0,
                    webhook_attempts: 0,
                    escrow_release_pending: false,
                    next_escrow_release_retry_ms: 0,
                    escrow_release_attempts: 0,
                    pair_notify: notify.clone(),
                };
                let dto = new_room.to_dto();
                self.rooms.write().await.insert(gid, new_room);
                waiting_changed_gid = Some(gid);
                if wait_briefly_for_peer {
                    wait_notify_opt = Some((gid, notify));
                }
                dto
            }
        };

        if let Some(ref paired) = paired_dto_to_broadcast {
            self.broadcast_game(paired).await;
        }
        if let Some(gid) = waiting_changed_gid {
            self.broadcast_waiting_changed(Some(gid)).await;
        }

        // Wait briefly (up to 1.5s) when a 1-player room was just created/polled so a live
        // WebSocket-triggered bot or peer joining immediately returns a ready 2P match on the first call.
        if let Some((gid, notify)) = wait_notify_opt {
            let _ = tokio::time::timeout(Duration::from_millis(1_500), notify.notified()).await;
            if let Some(latest) = self.rooms.read().await.get(&gid) {
                return Ok(latest.to_dto());
            }
        }

        Ok(result_dto)
    }

    /// Core direct round submission (`POST /api/v1/majiang/game_detail` and WS `create_game_detail`).
    pub async fn submit_game_detail_direct(
        self: &Arc<Self>,
        req: CreateGameDetailRequest,
    ) -> HubResult<MajiangGameDetailDto> {
        let incoming = req.majiang_game_detail;
        let turn = incoming.turn.trim().to_string();
        let action = incoming.action.trim().to_string();
        let raw_content = incoming.content.unwrap_or_default();

        // Verify signed JSON envelope binds (gameId, round, turn, action)
        let signed: Value = serde_json::from_str(&req.msg)
            .map_err(|_| hub_err(StatusCode::BAD_REQUEST, "invalid signed game_detail JSON"))?;
        let signed_gid = signed
            .get("gameId")
            .and_then(|v| {
                v.as_u64()
                    .or_else(|| v.as_str().and_then(|s| s.parse().ok()))
            })
            .unwrap_or(0);
        let signed_round = signed
            .get("round")
            .and_then(|v| {
                v.as_u64()
                    .or_else(|| v.as_str().and_then(|s| s.parse().ok()))
            })
            .unwrap_or(u64::MAX);
        let signed_turn = signed.get("turn").and_then(|v| v.as_str()).unwrap_or("");
        let signed_action = signed.get("action").and_then(|v| v.as_str()).unwrap_or("");
        if signed_gid != incoming.game_id
            || signed_round != incoming.round
            || signed_turn != turn
            || signed_action != action
        {
            return Err(hub_err(
                StatusCode::BAD_REQUEST,
                "game_detail fields do not match signed message",
            ));
        }

        let account = self
            .resolve_account_and_verify(&turn, &req.msg, &req.signature, false)
            .await?;

        let now_ms = now_unix_ms();
        let mut details_to_broadcast: Vec<MajiangGameDetailDto> = Vec::new();
        let mut ended_game_dto: Option<MajiangGameDto> = None;
        let mut should_settle_now = false;
        let returned_detail: MajiangGameDetailDto;

        {
            let mut rooms = self.rooms.write().await;
            let room = rooms.get_mut(&incoming.game_id).ok_or_else(|| {
                hub_err(
                    StatusCode::NOT_FOUND,
                    format!("encrypted game {} not found", incoming.game_id),
                )
            })?;
            if !room.is_seated(&turn) || room.player2.is_none() {
                return Err(hub_err(
                    StatusCode::BAD_REQUEST,
                    "player is not seated in a paired encrypted game",
                ));
            }

            // Refresh stored game_pubkey on room if rotated
            if room.player1 == turn {
                room.player1_game_pubkey = Some(account.game_pubkey.clone());
            } else {
                room.player2_game_pubkey = Some(account.game_pubkey.clone());
            }

            // First check if the match ALREADY timed out prior to this submission
            if room.end_time_ms.is_none() {
                if let Some((expired_detail, expired_game)) =
                    finalize_room_if_expired(room, &self.config, now_ms, &self.signer)
                {
                    details_to_broadcast.push(expired_detail);
                    ended_game_dto = Some(expired_game);
                    should_settle_now = true;
                }
            }

            if room.end_time_ms.is_some() && ended_game_dto.is_none() {
                // Allow idempotent replay of an already-recorded round
                if let Some(existing) = room
                    .details
                    .iter()
                    .find(|d| d.round == incoming.round && d.turn == turn && d.action == action)
                {
                    return Ok(existing.clone());
                }
                return Err(hub_err(
                    StatusCode::CONFLICT,
                    format!("match {} is already finalized", incoming.game_id),
                ));
            }

            if ended_game_dto.is_none() {
                // Idempotent replay check before mutating arbiter state
                if let Some(existing) = room
                    .details
                    .iter()
                    .find(|d| d.round == incoming.round && d.turn == turn && d.action == action)
                {
                    return Ok(existing.clone());
                }

                let st = room.arbiter_state.as_mut().ok_or_else(|| {
                    hub_err(StatusCode::BAD_REQUEST, "arbiter state not initialized")
                })?;
                if st.player1 == turn {
                    st.player1_game_pubkey = Some(account.game_pubkey.clone());
                } else {
                    st.player2_game_pubkey = Some(account.game_pubkey.clone());
                }

                let sub = ActionSubmission {
                    round: incoming.round,
                    turn: turn.clone(),
                    action: action.clone(),
                    content: raw_content.clone(),
                    msg: Some(req.msg),
                    signature: Some(req.signature),
                    game_pubkey: Some(account.game_pubkey),
                    observed_at_ms: Some(now_ms),
                };

                let snap = st
                    .ingest_action(sub, &self.config, &self.signer)
                    .await
                    .map_err(map_arbiter_to_hub_err)?;

                match snap.verdict.as_ref().map(|v| v.verdict_kind) {
                    Some(VerdictKind::FraudForfeit) => {
                        let verdict = snap.verdict.as_ref().expect("fraud verdict present");
                        let fraud_detail = build_terminal_detail_from_verdict(
                            incoming.game_id,
                            incoming.round,
                            &room.player1,
                            verdict,
                        );
                        room.details.push(fraud_detail.clone());
                        room.end_time_ms = Some(now_ms);
                        details_to_broadcast.push(fraud_detail.clone());
                        ended_game_dto = Some(room.to_dto());
                        should_settle_now = true;
                        returned_detail = fraud_detail;
                    }
                    Some(VerdictKind::WallExhaustedDraw) => {
                        let committed = MajiangGameDetailDto {
                            game_id: incoming.game_id,
                            round: incoming.round,
                            turn: turn.clone(),
                            action: action.clone(),
                            content: raw_content,
                        };
                        room.details.push(committed.clone());
                        details_to_broadcast.push(committed.clone());

                        if action != "draw" {
                            let verdict = snap.verdict.as_ref().expect("draw verdict present");
                            let draw_detail = build_terminal_detail_from_verdict(
                                incoming.game_id,
                                incoming.round + 1,
                                &room.player1,
                                verdict,
                            );
                            room.details.push(draw_detail.clone());
                            details_to_broadcast.push(draw_detail);
                        }
                        room.end_time_ms = Some(now_ms);
                        ended_game_dto = Some(room.to_dto());
                        should_settle_now = true;
                        returned_detail = committed;
                    }
                    Some(VerdictKind::VerifiedWin) => {
                        // `hu` acknowledged a verified `show`!
                        let committed = MajiangGameDetailDto {
                            game_id: incoming.game_id,
                            round: incoming.round,
                            turn,
                            action,
                            content: raw_content,
                        };
                        room.details.push(committed.clone());
                        room.end_time_ms = Some(now_ms);
                        details_to_broadcast.push(committed.clone());
                        ended_game_dto = Some(room.to_dto());
                        should_settle_now = true;
                        returned_detail = committed;
                    }
                    _ => {
                        // Active non-terminal action (including a verified `show` awaiting peer `hu`)
                        let final_content = if action == "show" {
                            if let Some(score) = st.adjudicate_preview_show_score() {
                                rewrite_show_content_with_authoritative_score(&raw_content, &score)
                            } else {
                                raw_content
                            }
                        } else {
                            raw_content
                        };
                        let committed = MajiangGameDetailDto {
                            game_id: incoming.game_id,
                            round: incoming.round,
                            turn,
                            action,
                            content: final_content,
                        };
                        room.details.push(committed.clone());
                        details_to_broadcast.push(committed.clone());
                        returned_detail = committed;
                    }
                }
            } else {
                // Match had just expired right as this action arrived
                return Err(hub_err(
                    StatusCode::CONFLICT,
                    format!("match {} expired and was finalized", incoming.game_id),
                ));
            }
        }

        // If finalized right now (e.g. `hu`, `fraud_forfeit`, `draw`), settle synchronously first
        // so that when clients receive the final round and refresh `/account/{pubkey}`, MJ balances
        // are already updated on Spring Boot & queued to Arbitrum One!
        if should_settle_now {
            self.dispatch_settlement_webhook(incoming.game_id).await;
        }

        for d in &details_to_broadcast {
            self.broadcast_game_detail(d).await;
        }
        if let Some(ref g) = ended_game_dto {
            self.broadcast_game(g).await;
        }

        Ok(returned_detail)
    }

    /// Periodic 1-second background sweep:
    /// 1. Retires abandoned 1P waiting rooms (> 5 min)
    /// 2. Adjudicates expired paired encrypted games (`TIMEOUT_FORFEIT`, `show -> hu` auto-win, or wall-exhaustion draw)
    /// 3. Dispatches / retries signed settlement webhooks to Spring Boot `8080`
    pub async fn run_watchdog_tick(self: &Arc<Self>) {
        let now_ms = now_unix_ms();
        let mut waiting_retired: Vec<u64> = Vec::new();
        let mut pending_escrow_releases: Vec<u64> = Vec::new();
        let mut newly_ended: Vec<(MajiangGameDetailDto, MajiangGameDto)> = Vec::new();
        let mut pending_webhooks: Vec<u64> = Vec::new();

        {
            let mut rooms = self.rooms.write().await;
            for room in rooms.values_mut() {
                if room.end_time_ms.is_none()
                    && room.player2.is_none()
                    && room.pending_joiner.is_none()
                    && room.details.is_empty()
                    && now_ms.saturating_sub(room.create_time_ms)
                        >= self.config.empty_waiting_timeout_ms
                {
                    room.end_time_ms = Some(now_ms);
                    room.escrow_release_pending = self.config.account_api_url.is_some();
                    waiting_retired.push(room.id);
                    if room.escrow_release_pending {
                        pending_escrow_releases.push(room.id);
                    }
                    continue;
                }

                if room.escrow_release_pending
                    && self.config.account_api_url.is_some()
                    && room.escrow_release_attempts < 20
                    && now_ms >= room.next_escrow_release_retry_ms
                {
                    pending_escrow_releases.push(room.id);
                }

                if room.end_time_ms.is_none() && room.player2.is_some() {
                    if let Some((term_detail, game_dto)) =
                        finalize_room_if_expired(room, &self.config, now_ms, &self.signer)
                    {
                        info!(
                            game_id = room.id,
                            action = %term_detail.action,
                            round = term_detail.round,
                            "Watchdog adjudicated expired encrypted match"
                        );
                        newly_ended.push((term_detail, game_dto));
                    }
                }

                if room.end_time_ms.is_some()
                    && !room.settlement_acked
                    && !room.webhook_in_flight
                    && room
                        .arbiter_state
                        .as_ref()
                        .and_then(|s| s.verdict.as_ref())
                        .is_some()
                    && self.config.settlement_webhook_url.is_some()
                    && room.webhook_attempts < 25
                    && now_ms >= room.next_webhook_retry_ms
                {
                    pending_webhooks.push(room.id);
                }
            }
        }

        for gid in waiting_retired {
            self.broadcast_waiting_changed(Some(gid)).await;
        }

        for gid in pending_escrow_releases {
            self.release_margin_on_ledger(gid, "waiting_timeout").await;
        }

        for (detail, game_dto) in newly_ended {
            let gid = game_dto.id;
            self.dispatch_settlement_webhook(gid).await;
            self.broadcast_game_detail(&detail).await;
            self.broadcast_game(&game_dto).await;
            pending_webhooks.retain(|&id| id != gid);
        }

        for gid in pending_webhooks {
            let hub = self.clone();
            tokio::spawn(async move {
                hub.dispatch_settlement_webhook(gid).await;
            });
        }
    }

    /// Lock `16 * stake` MJ margin for `player` on `(game_id, stake)` via EIP-191 signed arbiter call
    /// to `{account_api_url}/api/v1/majiang/encrypted_relay/escrow/lock`.
    pub async fn lock_margin_on_ledger(
        &self,
        game_id: u64,
        player: &str,
        stake: u64,
        fallback_balance: i64,
    ) -> HubResult<()> {
        let margin_mj = required_margin_mj(stake);
        let Some(base) = self.config.account_api_url.as_deref() else {
            if fallback_balance < (margin_mj as i64) {
                return Err(hub_err(
                    StatusCode::BAD_REQUEST,
                    format!(
                        "MJ 保证金不足：进行 {} 倍加密游戏需锁定 {} MJ 保证金，当前可用余额 {} MJ",
                        stake, margin_mj, fallback_balance
                    ),
                ));
            }
            return Ok(());
        };

        let ts = now_unix_ms();
        let canonical_msg = format!(
            "FairMahjongEscrowLock/v1\ngameId: {}\nplayer: {}\nstakeMj: {}\nmarginMj: {}\ntimestampMs: {}",
            game_id, player, stake, margin_mj, ts
        );
        let attestation = self
            .signer
            .sign_eip191(&canonical_msg)
            .map_err(|e| hub_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
        let url = format!("{}/api/v1/majiang/encrypted_relay/escrow/lock", base);
        let payload = json!({
            "gameId": game_id,
            "player": player,
            "stakeMj": stake,
            "marginMj": margin_mj,
            "timestampMs": ts,
            "attestation": attestation,
        });

        let (status, body) = post_json_http_status(&url, &payload, Duration::from_secs(4))
            .await
            .map_err(|e| {
                hub_err(
                    StatusCode::BAD_GATEWAY,
                    format!("margin escrow service unreachable: {}", e),
                )
            })?;

        if (200..300).contains(&status) && body.get("ok").and_then(|v| v.as_bool()).unwrap_or(true)
        {
            if let Some(avail) = body.get("availableMj").and_then(|v| v.as_i64()) {
                if let Some(cached) = self.accounts.write().await.get_mut(player) {
                    cached.value_balance = avail;
                    cached.fetched_at_ms = now_unix_ms();
                }
            }
            return Ok(());
        }

        let err_msg = body
            .get("message")
            .and_then(|v| v.as_str())
            .filter(|s| !s.trim().is_empty())
            .or_else(|| {
                body.get("error")
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.trim().is_empty())
            })
            .map(|s| s.to_string())
            .unwrap_or_else(|| format!("MJ 保证金锁定失败 (HTTP {})", status));

        Err(hub_err(StatusCode::BAD_REQUEST, err_msg))
    }

    /// Release/refund locked `16 * stake` MJ margins for `game_id` (e.g. unpaired waiting timeout).
    pub async fn release_margin_on_ledger(&self, game_id: u64, reason: &str) -> bool {
        let Some(base) = self.config.account_api_url.as_deref() else {
            return true;
        };
        let ts = now_unix_ms();
        let canonical_msg = format!(
            "FairMahjongEscrowRelease/v1\ngameId: {}\nreason: {}\ntimestampMs: {}",
            game_id, reason, ts
        );
        let Ok(attestation) = self.signer.sign_eip191(&canonical_msg) else {
            return false;
        };
        let url = format!("{}/api/v1/majiang/encrypted_relay/escrow/release", base);
        let payload = json!({
            "gameId": game_id,
            "reason": reason,
            "timestampMs": ts,
            "attestation": attestation,
        });
        let ok = match post_json_http_status(&url, &payload, Duration::from_secs(4)).await {
            Ok((status, body)) => {
                (200..300).contains(&status)
                    && body.get("ok").and_then(|v| v.as_bool()).unwrap_or(true)
            }
            Err(_) => false,
        };
        let mut rooms = self.rooms.write().await;
        if let Some(room) = rooms.get_mut(&game_id) {
            room.escrow_release_attempts = room.escrow_release_attempts.saturating_add(1);
            if ok {
                room.escrow_release_pending = false;
                info!(
                    game_id,
                    reason, "Encrypted margin escrow refunded on ledger"
                );
            } else {
                room.escrow_release_pending = true;
                room.next_escrow_release_retry_ms = now_unix_ms() + 5_000;
                warn!(game_id, reason, "Escrow release failed; will retry");
            }
        }
        ok
    }

    /// Dispatch EIP-191 signed `SettlementVerdict` + `MajiangGame` snapshot to `settlement_webhook_url`.
    pub async fn dispatch_settlement_webhook(&self, game_id: u64) {
        let Some(webhook_url) = self.config.settlement_webhook_url.clone() else {
            return;
        };

        let payload_opt = {
            let mut rooms = self.rooms.write().await;
            let Some(room) = rooms.get_mut(&game_id) else {
                return;
            };
            if room.settlement_acked || room.webhook_in_flight {
                return;
            }
            let Some(verdict) = room.arbiter_state.as_ref().and_then(|s| s.verdict.clone()) else {
                return;
            };
            room.webhook_in_flight = true;
            let tail_start = room.details.len().saturating_sub(2);
            let terminal_details = room.details[tail_start..].to_vec();
            Some(json!({
                "game": room.to_dto(),
                "verdict": verdict,
                "terminalDetails": terminal_details,
            }))
        };

        let Some(payload) = payload_opt else {
            return;
        };

        let send_res = post_json_http(&webhook_url, &payload, Duration::from_secs(4)).await;
        let mut rooms = self.rooms.write().await;
        if let Some(room) = rooms.get_mut(&game_id) {
            room.webhook_in_flight = false;
            room.webhook_attempts = room.webhook_attempts.saturating_add(1);
            match send_res {
                Ok(resp) => {
                    let ok = resp.get("ok").and_then(|v| v.as_bool()).unwrap_or(true);
                    if ok {
                        room.settlement_acked = true;
                        info!(
                            game_id,
                            "Encrypted match settlement acknowledged by ledger webhook"
                        );
                    } else {
                        room.next_webhook_retry_ms = now_unix_ms() + 3_000;
                        warn!(
                            game_id,
                            ?resp,
                            "Settlement webhook returned ok=false; will retry"
                        );
                    }
                }
                Err(err) => {
                    room.next_webhook_retry_ms = now_unix_ms() + 3_000;
                    warn!(game_id, error = %err, "Settlement webhook delivery failed; will retry");
                }
            }
        }
    }

    pub async fn sync_or_register_external_game(
        &self,
        game: RegisterGameInput,
        actions: Vec<ActionSubmission>,
    ) -> Result<TimerSnapshot, ArbiterError> {
        let now_ms = now_unix_ms();
        let game_id = game.game_id;
        let mut rooms = self.rooms.write().await;
        let room = rooms.entry(game_id).or_insert_with(|| {
            let started = game.started_at_ms.unwrap_or(now_ms);
            EncryptedRoom {
                id: game_id,
                player1: game.player1.clone(),
                player2: Some(game.player2.clone()),
                pending_joiner: None,
                player1_game_pubkey: game.player1_game_pubkey.clone(),
                player2_game_pubkey: game.player2_game_pubkey.clone(),
                rule_code: normalize_rule_code(&game.rule_code).to_string(),
                stake: game.stake.max(1),
                create_time_ms: started,
                start_time_ms: Some(started),
                end_time_ms: None,
                details: Vec::new(),
                arbiter_state: None,
                settlement_acked: false,
                webhook_in_flight: false,
                next_webhook_retry_ms: 0,
                webhook_attempts: 0,
                escrow_release_pending: false,
                next_escrow_release_retry_ms: 0,
                escrow_release_attempts: 0,
                pair_notify: Arc::new(Notify::new()),
            }
        });
        if room.arbiter_state.is_none() {
            room.arbiter_state = Some(EncryptedMatchState::new(game, now_ms)?);
        } else if let Some(st) = room.arbiter_state.as_mut() {
            if st.player1_game_pubkey.is_none() {
                st.player1_game_pubkey = game.player1_game_pubkey;
            }
            if st.player2_game_pubkey.is_none() {
                st.player2_game_pubkey = game.player2_game_pubkey;
            }
        }
        let st = room.arbiter_state.as_mut().expect("initialized");
        let mut sorted = actions;
        sorted.sort_by_key(|a| a.round);
        for act in sorted {
            if act.round > st.last_round && st.verdict.is_none() {
                let dto = MajiangGameDetailDto {
                    game_id,
                    round: act.round,
                    turn: act.turn.clone(),
                    action: act.action.clone(),
                    content: act.content.clone(),
                };
                st.ingest_action(act, &self.config, &self.signer).await?;
                room.details.push(dto);
            }
        }
        if st.verdict.is_some() && room.end_time_ms.is_none() {
            room.end_time_ms = Some(now_ms);
        }
        Ok(st.timer_snapshot(&self.config, now_ms))
    }

    async fn handle_ws_connection(self: Arc<Self>, socket: WebSocket) {
        let conn_id = self.next_conn_id.fetch_add(1, Ordering::SeqCst);
        let (mut ws_sink, mut ws_stream) = socket.split();
        let (tx, mut rx) = mpsc::unbounded_channel::<String>();

        self.ws_clients.write().await.insert(
            conn_id,
            WsClientEntry {
                tx: tx.clone(),
                subscribed_games: HashMap::new(),
                waiting_subscribed: false,
                chat_subscription: None,
            },
        );

        Self::send_ws_envelope(&tx, "connected", &json!({ "status": "ok" }));

        let writer_task = tokio::spawn(async move {
            while let Some(msg) = rx.recv().await {
                if ws_sink.send(Message::Text(msg)).await.is_err() {
                    break;
                }
            }
        });

        while let Some(Ok(frame)) = ws_stream.next().await {
            match frame {
                Message::Text(text) => {
                    if !text.trim().is_empty() {
                        self.handle_ws_text_frame(conn_id, &tx, &text).await;
                    }
                }
                Message::Binary(bytes) => {
                    if let Ok(text) = String::from_utf8(bytes) {
                        if !text.trim().is_empty() {
                            self.handle_ws_text_frame(conn_id, &tx, &text).await;
                        }
                    }
                }
                Message::Close(_) => break,
                _ => {}
            }
        }

        self.ws_clients.write().await.remove(&conn_id);
        writer_task.abort();
    }

    async fn handle_ws_text_frame(
        self: &Arc<Self>,
        conn_id: u64,
        tx: &mpsc::UnboundedSender<String>,
        raw: &str,
    ) {
        let Ok(root) = serde_json::from_str::<Value>(raw) else {
            Self::send_ws_envelope(
                tx,
                "error",
                &json!({ "code": "invalid_json", "message": "Failed to parse JSON payload" }),
            );
            return;
        };

        let action = root
            .get("action")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .or_else(|| root.get("type").and_then(|v| v.as_str()))
            .unwrap_or("");

        match action {
            "subscribe_waiting" => {
                if let Some(entry) = self.ws_clients.write().await.get_mut(&conn_id) {
                    entry.waiting_subscribed = true;
                }
                Self::send_ws_envelope(
                    tx,
                    "waiting_changed",
                    &json!({ "transportMode": "encrypted" }),
                );
            }
            "subscribe" => {
                let data = root.get("data").unwrap_or(&root);
                let player = data
                    .get("player")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .trim()
                    .to_string();
                let msg = data.get("msg").and_then(|v| v.as_str()).unwrap_or("");
                let sig_opt = data
                    .get("signature")
                    .and_then(|v| serde_json::from_value::<EthSignatureParts>(v.clone()).ok());
                let Some(sig) = sig_opt else {
                    Self::send_ws_envelope(
                        tx,
                        "error",
                        &json!({ "code": "invalid_subscribe", "message": "Missing signature" }),
                    );
                    return;
                };
                if self
                    .resolve_account_and_verify(&player, msg, &sig, false)
                    .await
                    .is_err()
                {
                    Self::send_ws_envelope(
                        tx,
                        "error",
                        &json!({ "code": "sig_failed", "message": "Signature verification failed" }),
                    );
                    return;
                }
                let Ok(signed) = serde_json::from_str::<Value>(msg) else {
                    Self::send_ws_envelope(
                        tx,
                        "error",
                        &json!({ "code": "invalid_subscribe", "message": "Invalid signed JSON" }),
                    );
                    return;
                };
                let gid_opt = signed.get("gameId").and_then(|v| {
                    v.as_u64()
                        .or_else(|| v.as_str().and_then(|s| s.parse().ok()))
                });
                let signed_player = signed.get("player").and_then(|v| v.as_str()).unwrap_or("");
                let signed_action = signed.get("action").and_then(|v| v.as_str()).unwrap_or("");
                let Some(gid) = gid_opt else {
                    Self::send_ws_envelope(
                        tx,
                        "error",
                        &json!({ "code": "invalid_subscribe", "message": "Missing gameId" }),
                    );
                    return;
                };
                if signed_player != player || !signed_action.eq_ignore_ascii_case("subscribe") {
                    Self::send_ws_envelope(
                        tx,
                        "error",
                        &json!({ "code": "invalid_subscribe", "message": "Signed subscription does not match" }),
                    );
                    return;
                }

                if let Some(entry) = self.ws_clients.write().await.get_mut(&conn_id) {
                    entry.subscribed_games.insert(gid, player);
                }
                Self::send_ws_envelope(tx, "subscribed", &json!({ "gameId": gid }));
            }
            "start_game" => {
                let data = root.get("data").unwrap_or(&root).clone();
                match serde_json::from_value::<StartGameRequest>(data) {
                    Ok(req) => {
                        let player = req.player.clone();
                        match self.start_game_direct(req, None, false).await {
                            Ok(game) => {
                                if let Some(entry) = self.ws_clients.write().await.get_mut(&conn_id)
                                {
                                    entry.subscribed_games.insert(game.id, player);
                                }
                                if let Ok(val) = serde_json::to_value(&game) {
                                    Self::send_ws_envelope(tx, "game_started", &val);
                                }
                            }
                            Err((_, err_json)) => {
                                Self::send_ws_envelope(
                                    tx,
                                    "error",
                                    &json!({ "code": "start_game_error", "message": err_json.error }),
                                );
                            }
                        }
                    }
                    Err(e) => {
                        Self::send_ws_envelope(
                            tx,
                            "error",
                            &json!({ "code": "start_game_error", "message": e.to_string() }),
                        );
                    }
                }
            }
            "create_game_detail" | "game_detail" => {
                let data = root.get("data").unwrap_or(&root).clone();
                match serde_json::from_value::<CreateGameDetailRequest>(data) {
                    Ok(req) => match self.submit_game_detail_direct(req).await {
                        Ok(created) => {
                            if let Ok(val) = serde_json::to_value(&created) {
                                Self::send_ws_envelope(tx, "game_detail_ack", &val);
                            }
                        }
                        Err((_, err_json)) => {
                            Self::send_ws_envelope(
                                tx,
                                "error",
                                &json!({ "code": "game_detail_error", "message": err_json.error }),
                            );
                        }
                    },
                    Err(e) => {
                        Self::send_ws_envelope(
                            tx,
                            "error",
                            &json!({ "code": "game_detail_error", "message": e.to_string() }),
                        );
                    }
                }
            }
            "get_game_details" => {
                let data = root.get("data").unwrap_or(&root);
                let gid = data.get("gameId").and_then(|v| v.as_u64()).unwrap_or(0);
                let page = data.get("page").and_then(|v| v.as_u64()).unwrap_or(0) as usize;
                let size = data.get("size").and_then(|v| v.as_u64()).unwrap_or(1_000) as usize;
                let rooms = self.rooms.read().await;
                let all = rooms.get(&gid).map(|r| r.details.as_slice()).unwrap_or(&[]);
                let paged = SpringPageDto::from_slice(all, page, size);
                Self::send_ws_envelope(
                    tx,
                    "game_details_list",
                    &json!({
                        "gameId": gid,
                        "content": paged.content,
                        "totalPages": paged.total_pages,
                    }),
                );
            }
            "chat_subscribe" | "chat_send" | "chat_voice" => {
                self.handle_ws_chat(conn_id, tx, action, &root).await;
            }
            other => {
                Self::send_ws_envelope(
                    tx,
                    "error",
                    &json!({
                        "code": "unknown_action",
                        "message": format!("Action '{}' is not supported", other),
                    }),
                );
            }
        }
    }

    async fn handle_ws_chat(
        self: &Arc<Self>,
        conn_id: u64,
        tx: &mpsc::UnboundedSender<String>,
        action: &str,
        root: &Value,
    ) {
        let data = root.get("data").unwrap_or(root);
        let player = data
            .get("player")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim()
            .to_string();
        let raw_msg = data.get("msg").and_then(|v| v.as_str()).unwrap_or("");
        let mut request_id = String::new();

        if let Ok(parsed_preview) = serde_json::from_str::<Value>(raw_msg) {
            if let Some(rid) = parsed_preview.get("requestId").and_then(|v| v.as_str()) {
                request_id = rid.to_string();
            }
        }

        let send_chat_err = |code: &str, req_id: &str| {
            Self::send_ws_envelope(
                tx,
                "chat_error",
                &json!({ "requestId": req_id, "code": code }),
            );
        };

        let Some(sig) = data
            .get("signature")
            .and_then(|v| serde_json::from_value::<EthSignatureParts>(v.clone()).ok())
        else {
            send_chat_err("unauthorized", &request_id);
            return;
        };

        let Ok(account) = self
            .resolve_account_and_verify(&player, raw_msg, &sig, false)
            .await
        else {
            send_chat_err("unauthorized", &request_id);
            return;
        };

        let Ok(signed) = serde_json::from_str::<Value>(raw_msg) else {
            send_chat_err("invalid_request", &request_id);
            return;
        };
        let mode = signed.get("mode").and_then(|v| v.as_str()).unwrap_or("");
        let game_id = signed.get("gameId").and_then(|v| v.as_u64()).unwrap_or(0);
        let ts = signed
            .get("timestamp")
            .and_then(|v| v.as_u64())
            .unwrap_or(0);
        let signed_act = signed.get("action").and_then(|v| v.as_str()).unwrap_or("");
        let signed_player = signed.get("player").and_then(|v| v.as_str()).unwrap_or("");
        let now_ms = now_unix_ms();

        if signed_act != action
            || signed_player != player
            || mode != "encrypted"
            || game_id == 0
            || now_ms.abs_diff(ts) > 300_000
        {
            send_chat_err("invalid_request", &request_id);
            return;
        }

        let is_seated = self
            .rooms
            .read()
            .await
            .get(&game_id)
            .map(|r| r.is_seated(&player))
            .unwrap_or(false);
        if !is_seated {
            send_chat_err("not_seated", &request_id);
            return;
        }

        let room_key = format!("encrypted:{}", game_id);

        if action == "chat_subscribe" {
            if let Some(client) = self.ws_clients.write().await.get_mut(&conn_id) {
                client.chat_subscription = Some((room_key.clone(), player.clone()));
            }
            let voice_opt = signed
                .get("voice")
                .and_then(|v| v.as_str())
                .filter(|v| *v == "male" || *v == "female")
                .map(|s| s.to_string());

            let (history_msgs, voices_snapshot, voice_changed) = {
                let mut chat_rooms = self.chat_rooms.write().await;
                let croom = chat_rooms.entry(room_key.clone()).or_default();
                let mut changed = false;
                if let Some(v) = voice_opt {
                    if croom.voices.insert(player.clone(), v.clone()).as_deref() != Some(v.as_str())
                    {
                        changed = true;
                    }
                }
                let msgs: Vec<ChatMessageDto> =
                    croom.messages.iter().map(|(_, m)| m.clone()).collect();
                (msgs, croom.voices.clone(), changed)
            };

            if voice_changed {
                self.broadcast_chat_room(
                    &room_key,
                    "chat_voices",
                    &json!({ "gameId": game_id, "mode": "encrypted", "voices": voices_snapshot }),
                )
                .await;
            }
            Self::send_ws_envelope(
                tx,
                "chat_history",
                &json!({
                    "gameId": game_id,
                    "mode": "encrypted",
                    "messages": history_msgs,
                    "voices": voices_snapshot,
                }),
            );
            return;
        }

        let subscribed_ok = self
            .ws_clients
            .read()
            .await
            .get(&conn_id)
            .and_then(|c| c.chat_subscription.as_ref())
            .map(|(rk, pl)| rk == &room_key && pl == &player)
            .unwrap_or(false);
        if !subscribed_ok {
            send_chat_err("not_subscribed", &request_id);
            return;
        }

        if action == "chat_voice" {
            let voice = signed.get("voice").and_then(|v| v.as_str()).unwrap_or("");
            if voice != "male" && voice != "female" {
                send_chat_err("invalid_voice", &request_id);
                return;
            }
            let voices_opt = {
                let mut chat_rooms = self.chat_rooms.write().await;
                let croom = chat_rooms.entry(room_key.clone()).or_default();
                if croom.voices.insert(player, voice.to_string()).as_deref() != Some(voice) {
                    Some(croom.voices.clone())
                } else {
                    None
                }
            };
            if let Some(voices) = voices_opt {
                self.broadcast_chat_room(
                    &room_key,
                    "chat_voices",
                    &json!({ "gameId": game_id, "mode": "encrypted", "voices": voices }),
                )
                .await;
            }
            return;
        }

        // chat_send
        let valid_req_id = (16..=64).contains(&request_id.len())
            && request_id
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-');
        if !valid_req_id {
            send_chat_err("invalid_request", &request_id);
            return;
        }
        let text = signed
            .get("text")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim()
            .to_string();
        let voice = signed
            .get("voice")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let text_len = text.chars().count();
        if text.is_empty()
            || text_len > 120
            || text.chars().any(|c| c.is_control())
            || (voice != "male" && voice != "female")
        {
            send_chat_err("invalid_text", &request_id);
            return;
        }

        let dedup_key = format!("{}:{}", player, request_id);
        let chat_msg = {
            let mut chat_rooms = self.chat_rooms.write().await;
            let croom = chat_rooms.entry(room_key.clone()).or_default();
            if let Some((_, existing)) = croom.messages.iter().find(|(k, _)| k == &dedup_key) {
                if let Ok(val) = serde_json::to_value(existing) {
                    Self::send_ws_envelope(tx, "chat_message", &val);
                }
                return;
            }
            let prev_ts = croom.last_sent_ms.get(&player).copied().unwrap_or(0);
            if now_ms.saturating_sub(prev_ts) < 1_500 {
                send_chat_err("too_fast", &request_id);
                return;
            }
            croom.last_sent_ms.insert(player.clone(), now_ms);
            let msg_dto = ChatMessageDto {
                id: request_id.clone(),
                game_id,
                mode: "encrypted".to_string(),
                player: player.clone(),
                name: account.player_name,
                text: text.clone(),
                voice: voice.clone(),
                sent_at: now_ms,
            };
            croom.messages.push_back((dedup_key, msg_dto.clone()));
            while croom.messages.len() > 30 {
                croom.messages.pop_front();
            }
            msg_dto
        };

        if let Ok(val) = serde_json::to_value(&chat_msg) {
            self.broadcast_chat_room(&room_key, "chat_message", &val)
                .await;
        }

        // Synthesize speech asynchronously via optional TTS sidecar (falls back to client speech on error)
        let hub = self.clone();
        let tts_url_opt = self.config.tts_url.clone();
        tokio::spawn(async move {
            let mut base_payload = json!({
                "id": chat_msg.id,
                "gameId": chat_msg.game_id,
                "mode": "encrypted",
                "player": chat_msg.player,
                "voice": chat_msg.voice,
            });
            if let Some(tts_url) = tts_url_opt {
                if let Ok(resp) = post_json_http(
                    &tts_url,
                    &json!({ "text": text, "voice": voice }),
                    Duration::from_secs(6),
                )
                .await
                {
                    if let (Some(audio), Some(mime), Some(vname)) = (
                        resp.get("audio").and_then(|v| v.as_str()),
                        resp.get("mimeType").and_then(|v| v.as_str()),
                        resp.get("voiceName").and_then(|v| v.as_str()),
                    ) {
                        if let Some(obj) = base_payload.as_object_mut() {
                            obj.insert("audio".to_string(), Value::String(audio.to_string()));
                            obj.insert("mimeType".to_string(), Value::String(mime.to_string()));
                            obj.insert("voiceName".to_string(), Value::String(vname.to_string()));
                        }
                        hub.broadcast_chat_room(&room_key, "chat_audio", &base_payload)
                            .await;
                        return;
                    }
                }
            }
            hub.broadcast_chat_room(&room_key, "chat_audio_error", &base_payload)
                .await;
        });
    }

    async fn broadcast_chat_room(&self, room_key: &str, msg_type: &str, data: &Value) {
        let clients = self.ws_clients.read().await;
        for client in clients.values() {
            if client
                .chat_subscription
                .as_ref()
                .map(|(rk, _)| rk == room_key)
                .unwrap_or(false)
            {
                Self::send_ws_envelope(&client.tx, msg_type, data);
            }
        }
    }
}

fn short_player_label(pubkey: &str) -> String {
    let t = pubkey.trim();
    if t.len() > 12 {
        format!("{}…{}", &t[..6], &t[t.len() - 4..])
    } else {
        t.to_string()
    }
}

fn seat_second_player_and_init_arbiter(
    room: &mut EncryptedRoom,
    second_player: String,
    second_game_pubkey: Option<String>,
    now_ms: u64,
    randomize_dealer: bool,
) -> Result<(), (StatusCode, Json<HubErrorBody>)> {
    room.player2 = Some(second_player);
    room.player2_game_pubkey = second_game_pubkey;

    if randomize_dealer && rand::thread_rng().gen_bool(0.5) {
        let old_p1 = room.player1.clone();
        let old_p1_gk = room.player1_game_pubkey.take();
        if let Some(p2) = room.player2.take() {
            room.player1 = p2;
            room.player1_game_pubkey = room.player2_game_pubkey.take();
            room.player2 = Some(old_p1);
            room.player2_game_pubkey = old_p1_gk;
        }
    }

    room.start_time_ms = Some(now_ms);
    let p2 = room.player2.clone().expect("just seated player2");
    let st = EncryptedMatchState::new(
        RegisterGameInput {
            game_id: room.id,
            player1: room.player1.clone(),
            player2: p2,
            player1_game_pubkey: room.player1_game_pubkey.clone(),
            player2_game_pubkey: room.player2_game_pubkey.clone(),
            rule_code: room.rule_code.clone(),
            stake: room.stake,
            started_at_ms: Some(now_ms),
        },
        now_ms,
    )
    .map_err(map_arbiter_to_hub_err)?;
    room.arbiter_state = Some(st);
    Ok(())
}

fn rewrite_show_content_with_authoritative_score(
    raw_content: &str,
    score: &VerifiedScore,
) -> String {
    let Ok(mut obj) = serde_json::from_str::<Value>(raw_content) else {
        return raw_content.to_string();
    };
    if let Some(map) = obj.as_object_mut() {
        map.insert("reward".to_string(), json!(score.reward));
        map.insert("arbiterVerified".to_string(), Value::Bool(true));
        if let Ok(rd) = serde_json::to_value(&score.reward_datas) {
            map.insert("rewardDatas".to_string(), rd);
        }
    }
    serde_json::to_string(&obj).unwrap_or_else(|_| raw_content.to_string())
}

pub fn build_terminal_detail_from_verdict(
    game_id: u64,
    round: u64,
    default_turn: &str,
    verdict: &SettlementVerdict,
) -> MajiangGameDetailDto {
    match verdict.verdict_kind {
        VerdictKind::TimeoutForfeit | VerdictKind::FraudForfeit => {
            let action = if verdict.verdict_kind == VerdictKind::FraudForfeit {
                "fraud_forfeit"
            } else {
                "timeout_forfeit"
            };
            let turn = verdict
                .winner
                .clone()
                .unwrap_or_else(|| default_turn.to_string());
            let content = json!({
                "winner": verdict.winner,
                "loser": verdict.loser,
                "reward": verdict.reward_units,
                "payoutMj": verdict.payout_mj,
                "reason": verdict.reason,
                "transcriptHash": verdict.transcript_hash,
                "arbiterVerified": true,
                "attestation": verdict.attestation,
            });
            MajiangGameDetailDto {
                game_id,
                round,
                turn,
                action: action.to_string(),
                content: content.to_string(),
            }
        }
        VerdictKind::VerifiedWin => {
            // Auto-finalized after `show_ack_timeout_ms` when loser failed to send `hu`
            let turn = verdict
                .loser
                .clone()
                .unwrap_or_else(|| default_turn.to_string());
            let content = json!({
                "autoFinalized": true,
                "winner": verdict.winner,
                "loser": verdict.loser,
                "reward": verdict.reward_units,
                "payoutMj": verdict.payout_mj,
                "reason": verdict.reason,
                "transcriptHash": verdict.transcript_hash,
                "arbiterVerified": true,
                "attestation": verdict.attestation,
            });
            MajiangGameDetailDto {
                game_id,
                round,
                turn,
                action: "hu".to_string(),
                content: content.to_string(),
            }
        }
        VerdictKind::WallExhaustedDraw => {
            let content = json!({
                "reason": verdict.reason,
                "transcriptHash": verdict.transcript_hash,
                "arbiterVerified": true,
                "attestation": verdict.attestation,
            });
            MajiangGameDetailDto {
                game_id,
                round,
                turn: default_turn.to_string(),
                action: "draw".to_string(),
                content: content.to_string(),
            }
        }
    }
}

pub fn finalize_room_if_expired(
    room: &mut EncryptedRoom,
    cfg: &RelayConfig,
    now_ms: u64,
    signer: &ArbiterSigner,
) -> Option<(MajiangGameDetailDto, MajiangGameDto)> {
    if room.end_time_ms.is_some() {
        return None;
    }
    let st = room.arbiter_state.as_mut()?;
    if st.verdict.is_some() {
        room.end_time_ms = Some(now_ms);
        return None;
    }
    let verdict = st.adjudicate_if_expired(cfg, now_ms, signer)?;
    let next_round = room
        .details
        .last()
        .map(|d| d.round + 1)
        .unwrap_or(st.last_round + 1);
    let term_detail =
        build_terminal_detail_from_verdict(room.id, next_round, &room.player1, &verdict);
    room.details.push(term_detail.clone());
    room.end_time_ms = Some(now_ms);
    Some((term_detail, room.to_dto()))
}

// === Direct `/api/v1/majiang/*` and `/ws/majiang` Axum Handlers ===

pub async fn start_game_http_handler(
    State(hub): State<Arc<RelayHub>>,
    headers: HeaderMap,
    Json(req): Json<StartGameRequest>,
) -> HubResult<Json<MajiangGameDto>> {
    let bot_token = headers
        .get("X-Majiang-Bot-Token")
        .and_then(|v| v.to_str().ok());
    let dto = hub.start_game_direct(req, bot_token, true).await?;
    Ok(Json(dto))
}

pub async fn waiting_games_http_handler(
    State(hub): State<Arc<RelayHub>>,
) -> Json<Vec<MajiangGameDto>> {
    let now_ms = now_unix_ms();
    let rooms = hub.rooms.read().await;
    let mut list: Vec<MajiangGameDto> = rooms
        .values()
        .filter(|r| {
            r.is_waiting()
                && now_ms.saturating_sub(r.create_time_ms) < hub.config.empty_waiting_timeout_ms
        })
        .map(|r| r.to_dto())
        .collect();
    list.sort_by_key(|g| g.create_time_ms);
    Json(list)
}

pub async fn list_games_http_handler(
    State(hub): State<Arc<RelayHub>>,
    Query(q): Query<PageQuery>,
) -> Json<SpringPageDto<MajiangGameDto>> {
    let rooms = hub.rooms.read().await;
    let mut all: Vec<MajiangGameDto> = rooms.values().map(|r| r.to_dto()).collect();
    all.sort_by(|a, b| b.id.cmp(&a.id));
    Json(SpringPageDto::from_slice(
        &all,
        q.page.unwrap_or(0),
        q.size.unwrap_or(50),
    ))
}

pub async fn get_single_game_http_handler(
    State(hub): State<Arc<RelayHub>>,
    Path(game_id): Path<u64>,
) -> HubResult<Json<MajiangGameDto>> {
    let rooms = hub.rooms.read().await;
    let room = rooms
        .get(&game_id)
        .ok_or_else(|| hub_err(StatusCode::NOT_FOUND, "resource not found"))?;
    Ok(Json(room.to_dto()))
}

pub async fn get_active_game_http_handler(
    State(hub): State<Arc<RelayHub>>,
    Path(player): Path<String>,
) -> HubResult<Json<MajiangGameDto>> {
    let clean = player.trim();
    let rooms = hub.rooms.read().await;
    let active = rooms
        .values()
        .filter(|r| r.end_time_ms.is_none() && r.is_seated(clean))
        .max_by_key(|r| r.create_time_ms)
        .ok_or_else(|| hub_err(StatusCode::NOT_FOUND, "resource not found"))?;
    Ok(Json(active.to_dto()))
}

pub async fn create_game_detail_http_handler(
    State(hub): State<Arc<RelayHub>>,
    Json(req): Json<CreateGameDetailRequest>,
) -> HubResult<Json<MajiangGameDetailDto>> {
    let created = hub.submit_game_detail_direct(req).await?;
    Ok(Json(created))
}

pub async fn list_all_game_details_http_handler(
    State(hub): State<Arc<RelayHub>>,
    Query(q): Query<PageQuery>,
) -> Json<SpringPageDto<MajiangGameDetailDto>> {
    let rooms = hub.rooms.read().await;
    let mut all: Vec<MajiangGameDetailDto> = rooms
        .values()
        .flat_map(|r| r.details.iter().cloned())
        .collect();
    all.sort_by_key(|d| (d.game_id, d.round));
    Json(SpringPageDto::from_slice(
        &all,
        q.page.unwrap_or(0),
        q.size.unwrap_or(100),
    ))
}

pub async fn get_game_details_by_game_http_handler(
    State(hub): State<Arc<RelayHub>>,
    Path(game_id): Path<u64>,
    Query(q): Query<PageQuery>,
) -> Json<SpringPageDto<MajiangGameDetailDto>> {
    let rooms = hub.rooms.read().await;
    let slice = rooms
        .get(&game_id)
        .map(|r| r.details.as_slice())
        .unwrap_or(&[]);
    Json(SpringPageDto::from_slice(
        slice,
        q.page.unwrap_or(0),
        q.size.unwrap_or(1_000),
    ))
}

pub async fn get_single_game_detail_http_handler(
    State(hub): State<Arc<RelayHub>>,
    Path((game_id, round)): Path<(u64, u64)>,
) -> Json<Option<MajiangGameDetailDto>> {
    let rooms = hub.rooms.read().await;
    let found = rooms
        .get(&game_id)
        .and_then(|r| r.details.iter().find(|d| d.round == round).cloned());
    Json(found)
}

pub async fn ws_majiang_handler(
    ws: WebSocketUpgrade,
    State(hub): State<Arc<RelayHub>>,
) -> impl IntoResponse {
    ws.on_upgrade(move |socket| hub.handle_ws_connection(socket))
}
