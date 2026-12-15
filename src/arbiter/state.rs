use crate::{
    config::{normalize_rule_code, RelayConfig},
    crypto::{
        secp::{
            keccak256_bytes, verify_player_signature, ArbiterSignatureBundle, ArbiterSigner,
            EthSignatureParts,
        },
        sra::{apply_sra_scalar, canonical_point_hex},
    },
    rules::{
        scoring::{
            dazhong_action_reward, score_verified_win, RewardDatum, ScoreContext, VerifiedScore,
        },
        tiles::{
            initial_hand_size_for_rule, is_riichi_dead_wall_pos, tile_num_to_face,
            ENCRYPTED_TILE_COUNT, RIICHI_LIVE_WALL_END,
        },
        win::{ExposedMeld, MeldKind},
    },
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum ArbiterError {
    #[error("invalid game registration: {0}")]
    InvalidGame(String),
    #[error("round sequence mismatch: expected round {expected}, got {got}")]
    RoundMismatch { expected: u64, got: u64 },
    #[error("unexpected turn actor: expected {expected}, got {got}")]
    WrongActor { expected: String, got: String },
    #[error("invalid protocol transition: action '{action}' is not allowed after '{prev}'")]
    InvalidTransition { prev: String, action: String },
    #[error("player ECDSA signature verification failed for round {round}")]
    BadPlayerSignature { round: u64 },
    #[error("malformed action payload for '{action}': {reason}")]
    MalformedPayload { action: String, reason: String },
    #[error("match {0} is already finalized")]
    AlreadyFinalized(u64),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum StepTimeoutKind {
    CryptoStep,
    TurnDecision,
    ShowAck,
    None,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum VerdictKind {
    VerifiedWin,
    TimeoutForfeit,
    FraudForfeit,
    WallExhaustedDraw,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SettlementVerdict {
    pub game_id: u64,
    pub rule: String,
    pub stake_mj: u64,
    pub verdict_kind: VerdictKind,
    pub winner: Option<String>,
    pub loser: Option<String>,
    pub reward_units: u64,
    pub payout_mj: u64,
    pub reason: String,
    pub final_round: u64,
    pub transcript_hash: String,
    pub decided_at_ms: u64,
    pub verified_score: Option<VerifiedScore>,
    pub attestation: ArbiterSignatureBundle,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TimerSnapshot {
    pub game_id: u64,
    pub rule: String,
    pub stake_mj: u64,
    pub round: u64,
    pub last_action: String,
    pub expected_actor: Option<String>,
    pub timeout_kind: StepTimeoutKind,
    pub step_started_at_ms: u64,
    pub deadline_at_ms: Option<u64>,
    pub remaining_ms: Option<i64>,
    pub expired: bool,
    pub finalized: bool,
    pub verdict: Option<SettlementVerdict>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RegisterGameInput {
    pub game_id: u64,
    pub player1: String,
    pub player2: String,
    pub player1_game_pubkey: Option<String>,
    pub player2_game_pubkey: Option<String>,
    pub rule_code: String,
    pub stake: u64,
    pub started_at_ms: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ActionSubmission {
    pub round: u64,
    pub turn: String,
    pub action: String,
    pub content: String,
    pub msg: Option<String>,
    pub signature: Option<EthSignatureParts>,
    pub game_pubkey: Option<String>,
    pub observed_at_ms: Option<u64>,
}

#[derive(Debug, Clone)]
struct PendingDiscard {
    player: String,
    pos: usize,
    num: usize,
}

#[derive(Debug, Clone, Default)]
struct SeatCryptoTracker {
    /// `pos -> dec_hex` peeled by the *opponent* for this player (cannot be forged by this player).
    received_peels: BTreeMap<usize, String>,
    /// Wall positions currently in this player's concealed hand.
    hand_positions: BTreeSet<usize>,
    /// Last drawn wall position (for Tsumo winning-tile & rinshan detection).
    last_drawn_pos: Option<usize>,
    /// Historical `(pos, num)` claims made by this player in `output` or exposed melds.
    revealed_claims: Vec<(usize, usize)>,
    /// Exposed melds declared by this player.
    melds: Vec<ExposedMeld>,
    /// Dazhong action rewards earned directly by this player's melds.
    own_dazhong_rewards: Vec<RewardDatum>,
    /// Riichi `立直` flag.
    riichi_declared: bool,
}

#[derive(Debug, Clone)]
struct VerifiedShowRecord {
    winner: String,
    loser: String,
    score: VerifiedScore,
}

#[derive(Debug, Clone)]
pub struct EncryptedMatchState {
    pub game_id: u64,
    pub player1: String,
    pub player2: String,
    pub player1_game_pubkey: Option<String>,
    pub player2_game_pubkey: Option<String>,
    pub rule: String,
    pub stake_mj: u64,
    pub hand_size: usize,

    pub last_round: u64,
    pub last_action: String,
    pub last_turn: Option<String>,
    pub step_started_at_ms: u64,

    /// Canonical lowercase 130-char P-256 hash commitments committed by P1 in `enc`.
    hashes: Vec<String>,
    hash_to_num: HashMap<String, usize>,
    /// Doubly-encrypted wall points committed by P2 in `enc2`.
    wall_big_numbers: Vec<String>,
    used_wall_pos: HashSet<usize>,
    current_index: usize,
    dead_index: usize,
    pending_peel_pos: Option<usize>,
    pending_discard: Option<PendingDiscard>,

    p1_tracker: SeatCryptoTracker,
    p2_tracker: SeatCryptoTracker,

    /// Running Keccak-256 chain over `(round, turn, action, keccak256(content))`.
    transcript_chain_hash: [u8; 32],
    verified_show: Option<VerifiedShowRecord>,
    pub verdict: Option<SettlementVerdict>,
}

pub fn now_unix_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

impl EncryptedMatchState {
    pub fn new(input: RegisterGameInput, now_ms: u64) -> Result<Self, ArbiterError> {
        let p1 = input.player1.trim().to_string();
        let p2 = input.player2.trim().to_string();
        if p1.is_empty() || p2.is_empty() || p1 == p2 {
            return Err(ArbiterError::InvalidGame(
                "player1 and player2 must be two distinct non-empty public keys".to_string(),
            ));
        }
        let rule = normalize_rule_code(&input.rule_code).to_string();
        let hand_size = initial_hand_size_for_rule(&rule);
        let init_seed = format!("fair-mahjong-game:{}:{}:{}:{}", input.game_id, p1, p2, rule);
        Ok(Self {
            game_id: input.game_id,
            player1: p1,
            player2: p2,
            player1_game_pubkey: input.player1_game_pubkey,
            player2_game_pubkey: input.player2_game_pubkey,
            rule,
            stake_mj: input.stake.max(1),
            hand_size,
            last_round: 0,
            last_action: "start".to_string(),
            last_turn: None,
            step_started_at_ms: input.started_at_ms.unwrap_or(now_ms),
            hashes: Vec::new(),
            hash_to_num: HashMap::new(),
            wall_big_numbers: Vec::new(),
            used_wall_pos: HashSet::new(),
            current_index: 0,
            dead_index: ENCRYPTED_TILE_COUNT - 1,
            pending_peel_pos: None,
            pending_discard: None,
            p1_tracker: SeatCryptoTracker::default(),
            p2_tracker: SeatCryptoTracker::default(),
            transcript_chain_hash: keccak256_bytes(init_seed.as_bytes()),
            verified_show: None,
            verdict: None,
        })
    }

    pub fn other_player(&self, who: &str) -> Option<String> {
        if who == self.player1 {
            Some(self.player2.clone())
        } else if who == self.player2 {
            Some(self.player1.clone())
        } else {
            None
        }
    }

    fn tracker_mut(&mut self, who: &str) -> &mut SeatCryptoTracker {
        if who == self.player1 {
            &mut self.p1_tracker
        } else {
            &mut self.p2_tracker
        }
    }

    fn tracker(&self, who: &str) -> &SeatCryptoTracker {
        if who == self.player1 {
            &self.p1_tracker
        } else {
            &self.p2_tracker
        }
    }

    /// Deterministically identify who MUST submit the next action and which timeout budget applies.
    pub fn expected_next_step(&self) -> (Option<String>, StepTimeoutKind) {
        if self.verdict.is_some() {
            return (None, StepTimeoutKind::None);
        }
        let last_turn = self.last_turn.as_deref().unwrap_or(&self.player1);
        match self.last_action.as_str() {
            "start" => (Some(self.player1.clone()), StepTimeoutKind::CryptoStep),
            "enc" => (Some(self.player2.clone()), StepTimeoutKind::CryptoStep),
            "enc2" => (Some(self.player1.clone()), StepTimeoutKind::CryptoStep),
            "init" => (Some(self.player2.clone()), StepTimeoutKind::CryptoStep),
            "pretake" => (self.other_player(last_turn), StepTimeoutKind::CryptoStep),
            "take" => (self.other_player(last_turn), StepTimeoutKind::TurnDecision),
            "output" => (self.other_player(last_turn), StepTimeoutKind::TurnDecision),
            "chi" | "peng" | "fang" => (Some(last_turn.to_string()), StepTimeoutKind::TurnDecision),
            "gang" | "angang" | "jiagang" | "fenggang" => {
                (Some(last_turn.to_string()), StepTimeoutKind::CryptoStep)
            }
            "show" => (self.other_player(last_turn), StepTimeoutKind::ShowAck),
            _ => (None, StepTimeoutKind::None),
        }
    }

    pub fn deadline_at_ms(&self, cfg: &RelayConfig) -> Option<u64> {
        let (_, kind) = self.expected_next_step();
        let budget = match kind {
            StepTimeoutKind::CryptoStep => cfg.crypto_step_timeout_ms,
            StepTimeoutKind::TurnDecision => cfg.turn_decision_timeout_ms,
            StepTimeoutKind::ShowAck => cfg.show_ack_timeout_ms,
            StepTimeoutKind::None => return None,
        };
        Some(self.step_started_at_ms.saturating_add(budget))
    }

    pub fn timer_snapshot(&self, cfg: &RelayConfig, now_ms: u64) -> TimerSnapshot {
        let (expected_actor, timeout_kind) = self.expected_next_step();
        let deadline = self.deadline_at_ms(cfg);
        let remaining_ms = deadline.map(|d| (d as i64) - (now_ms as i64));
        let expired = remaining_ms.map(|r| r <= 0).unwrap_or(false);
        TimerSnapshot {
            game_id: self.game_id,
            rule: self.rule.clone(),
            stake_mj: self.stake_mj,
            round: self.last_round,
            last_action: self.last_action.clone(),
            expected_actor,
            timeout_kind,
            step_started_at_ms: self.step_started_at_ms,
            deadline_at_ms: deadline,
            remaining_ms,
            expired,
            finalized: self.verdict.is_some(),
            verdict: self.verdict.clone(),
        }
    }

    pub fn transcript_hash_hex(&self) -> String {
        format!("0x{}", hex::encode(self.transcript_chain_hash))
    }

    pub fn adjudicate_preview_show_score(&self) -> Option<VerifiedScore> {
        self.verified_show.as_ref().map(|r| r.score.clone())
    }

    fn live_wall_end(&self) -> usize {
        if self.rule == "riichi" {
            RIICHI_LIVE_WALL_END
        } else {
            ENCRYPTED_TILE_COUNT
        }
    }

    fn is_live_wall_exhausted(&self) -> bool {
        self.current_index >= self.live_wall_end()
    }

    /// Process a newly submitted `MajiangGameDetail` round.
    pub async fn ingest_action(
        &mut self,
        sub: ActionSubmission,
        cfg: &RelayConfig,
        signer: &ArbiterSigner,
    ) -> Result<TimerSnapshot, ArbiterError> {
        let now_ms = sub.observed_at_ms.unwrap_or_else(now_unix_ms);

        // Idempotent replay of an already-ingested round
        if sub.round <= self.last_round {
            return Ok(self.timer_snapshot(cfg, now_ms));
        }
        if self.verdict.is_some() {
            return Err(ArbiterError::AlreadyFinalized(self.game_id));
        }
        if sub.round != self.last_round + 1 {
            return Err(ArbiterError::RoundMismatch {
                expected: self.last_round + 1,
                got: sub.round,
            });
        }

        let (expected_actor_opt, _) = self.expected_next_step();
        let expected_actor =
            expected_actor_opt.ok_or(ArbiterError::AlreadyFinalized(self.game_id))?;
        if sub.turn != expected_actor {
            return Err(ArbiterError::WrongActor {
                expected: expected_actor,
                got: sub.turn,
            });
        }

        // Verify player's secp256k1 signature if configured or provided
        let stored_game_pk = if sub.turn == self.player1 {
            self.player1_game_pubkey.as_deref()
        } else {
            self.player2_game_pubkey.as_deref()
        };
        let verify_key = sub
            .game_pubkey
            .as_deref()
            .or(stored_game_pk)
            .unwrap_or(sub.turn.as_str());

        if let (Some(msg), Some(sig)) = (sub.msg.as_deref(), sub.signature.as_ref()) {
            if !verify_player_signature(msg, verify_key, sig) {
                return Err(ArbiterError::BadPlayerSignature { round: sub.round });
            }
        } else if cfg.enforce_player_signatures
            && (self.player1_game_pubkey.is_some() || self.player2_game_pubkey.is_some())
        {
            return Err(ArbiterError::BadPlayerSignature { round: sub.round });
        }

        self.validate_transition(&sub.action)?;

        // Update transcript Merkle/chain hash BEFORE adjudication so verdict commits to this exact round
        let content_hash = keccak256_bytes(sub.content.as_bytes());
        let step_preimage = format!(
            "{}:{}:{}:{}:0x{}",
            hex::encode(self.transcript_chain_hash),
            sub.round,
            sub.turn,
            sub.action,
            hex::encode(content_hash)
        );
        self.transcript_chain_hash = keccak256_bytes(step_preimage.as_bytes());

        // Apply cryptographic & Mahjong state transition
        let action_name = sub.action.trim().to_string();
        let turn_actor = sub.turn.clone();

        match action_name.as_str() {
            "enc" => self.apply_enc(&sub.content)?,
            "enc2" => self.apply_enc2(&sub.content)?,
            "init" => self.apply_init(&sub.content)?,
            "pretake" => {
                let requested_pos = parse_pretake_pos(&sub.content);
                self.pending_peel_pos = requested_pos;
                self.pending_discard = None;
                let is_dead_peel = self.rule == "riichi"
                    && requested_pos.map(is_riichi_dead_wall_pos).unwrap_or(false);
                if self.is_live_wall_exhausted() && !is_dead_peel {
                    self.last_round = sub.round;
                    self.last_action = action_name;
                    self.last_turn = Some(turn_actor);
                    self.step_started_at_ms = now_ms;
                    self.finalize_verdict(
                        VerdictKind::WallExhaustedDraw,
                        None,
                        None,
                        0,
                        "Live wall exhausted with no winning claim (流局)".to_string(),
                        None,
                        now_ms,
                        signer,
                    );
                    return Ok(self.timer_snapshot(cfg, now_ms));
                }
            }
            "take" => self.apply_take(&turn_actor, &sub.content)?,
            "output" => self.apply_output(&turn_actor, &sub.content)?,
            "chi" | "peng" | "gang" | "angang" | "jiagang" | "fang" | "fenggang" => {
                self.apply_meld(&turn_actor, &action_name, &sub.content)?;
            }
            "show" => {
                let verify_res = self
                    .verify_and_score_show(&turn_actor, &sub.content, cfg)
                    .await;
                self.last_round = sub.round;
                self.last_action = action_name;
                self.last_turn = Some(turn_actor.clone());
                self.step_started_at_ms = now_ms;

                match verify_res {
                    Ok(score) => {
                        let loser = self.other_player(&turn_actor).unwrap_or_default();
                        self.verified_show = Some(VerifiedShowRecord {
                            winner: turn_actor,
                            loser,
                            score,
                        });
                    }
                    Err(fraud_reason) => {
                        let innocent = self.other_player(&turn_actor);
                        let penalty_units = cfg.forfeit_base_units(&self.rule);
                        self.finalize_verdict(
                            VerdictKind::FraudForfeit,
                            innocent,
                            Some(turn_actor),
                            penalty_units,
                            format!(
                                "Invalid/fraudulent 'show' rejected by arbiter: {}",
                                fraud_reason
                            ),
                            None,
                            now_ms,
                            signer,
                        );
                    }
                }
                return Ok(self.timer_snapshot(cfg, now_ms));
            }
            "hu" => {
                self.last_round = sub.round;
                self.last_action = action_name;
                self.last_turn = Some(turn_actor);
                self.step_started_at_ms = now_ms;
                if let Some(record) = self.verified_show.clone() {
                    self.finalize_verdict(
                        VerdictKind::VerifiedWin,
                        Some(record.winner),
                        Some(record.loser),
                        record.score.reward,
                        "Cryptographically verified SRA Mahjong win acknowledged by peer"
                            .to_string(),
                        Some(record.score),
                        now_ms,
                        signer,
                    );
                }
                return Ok(self.timer_snapshot(cfg, now_ms));
            }
            "draw" => {
                self.last_round = sub.round;
                self.last_action = action_name;
                self.last_turn = Some(turn_actor);
                self.step_started_at_ms = now_ms;
                if self.is_live_wall_exhausted() {
                    self.finalize_verdict(
                        VerdictKind::WallExhaustedDraw,
                        None,
                        None,
                        0,
                        "Wall exhausted draw (流局)".to_string(),
                        None,
                        now_ms,
                        signer,
                    );
                }
                return Ok(self.timer_snapshot(cfg, now_ms));
            }
            _ => {
                return Err(ArbiterError::InvalidTransition {
                    prev: self.last_action.clone(),
                    action: action_name,
                });
            }
        }

        self.last_round = sub.round;
        self.last_action = action_name;
        self.last_turn = Some(turn_actor);
        self.step_started_at_ms = now_ms;
        Ok(self.timer_snapshot(cfg, now_ms))
    }

    /// Check if the active step deadline has expired; if so, deterministically adjudicate and sign the verdict.
    pub fn adjudicate_if_expired(
        &mut self,
        cfg: &RelayConfig,
        now_ms: u64,
        signer: &ArbiterSigner,
    ) -> Option<SettlementVerdict> {
        if self.verdict.is_some() {
            return self.verdict.clone();
        }
        let deadline = self.deadline_at_ms(cfg)?;
        if now_ms < deadline {
            return None;
        }

        // Case 1: Winner already submitted a cryptographically verified `show`, and loser failed to send `hu` in time.
        if self.last_action == "show" {
            if let Some(record) = self.verified_show.clone() {
                self.finalize_verdict(
                    VerdictKind::VerifiedWin,
                    Some(record.winner),
                    Some(record.loser),
                    record.score.reward,
                    "Verified 'show' auto-finalized after peer 'hu' acknowledgment timeout"
                        .to_string(),
                    Some(record.score),
                    now_ms,
                    signer,
                );
                return self.verdict.clone();
            }
        }

        // Case 2: Live wall was exhausted on the final `output` and the opponent didn't claim Ron before deadline -> Draw!
        if self.last_action == "output" && self.is_live_wall_exhausted() {
            self.finalize_verdict(
                VerdictKind::WallExhaustedDraw,
                None,
                None,
                0,
                "Final discard unclaimed at wall exhaustion (流局)".to_string(),
                None,
                now_ms,
                signer,
            );
            return self.verdict.clone();
        }

        // Case 3: Active expected responder timed out -> Timeout Forfeit!
        let (expected_actor_opt, timeout_kind) = self.expected_next_step();
        let stalling_player = expected_actor_opt?;
        let waiting_winner = self.other_player(&stalling_player)?;
        let forfeit_units = cfg.forfeit_base_units(&self.rule);
        let reason = format!(
            "Player timed out after '{}' at round {} ({:?})",
            self.last_action, self.last_round, timeout_kind
        );
        self.finalize_verdict(
            VerdictKind::TimeoutForfeit,
            Some(waiting_winner),
            Some(stalling_player),
            forfeit_units,
            reason,
            None,
            now_ms,
            signer,
        );
        self.verdict.clone()
    }

    #[allow(clippy::too_many_arguments)]
    fn finalize_verdict(
        &mut self,
        verdict_kind: VerdictKind,
        winner: Option<String>,
        loser: Option<String>,
        reward_units: u64,
        reason: String,
        verified_score: Option<VerifiedScore>,
        decided_at_ms: u64,
        signer: &ArbiterSigner,
    ) {
        let payout_mj = if winner.is_some() {
            reward_units.saturating_mul(self.stake_mj)
        } else {
            0
        };
        let transcript_hash = self.transcript_hash_hex();
        let verdict_str = match verdict_kind {
            VerdictKind::VerifiedWin => "VERIFIED_WIN",
            VerdictKind::TimeoutForfeit => "TIMEOUT_FORFEIT",
            VerdictKind::FraudForfeit => "FRAUD_FORFEIT",
            VerdictKind::WallExhaustedDraw => "WALL_EXHAUSTED_DRAW",
        };
        let canonical_msg = [
            "FairMahjongArbiterAttestation/v1".to_string(),
            format!("gameId: {}", self.game_id),
            format!("rule: {}", self.rule),
            format!("verdict: {}", verdict_str),
            format!("winner: {}", winner.as_deref().unwrap_or("none")),
            format!("loser: {}", loser.as_deref().unwrap_or("none")),
            format!("rewardUnits: {}", reward_units),
            format!("stakeMj: {}", self.stake_mj),
            format!("payoutMj: {}", payout_mj),
            format!("round: {}", self.last_round),
            format!("transcriptHash: {}", transcript_hash),
            format!("decidedAtMs: {}", decided_at_ms),
        ]
        .join("\n");

        let attestation = signer
            .sign_eip191(&canonical_msg)
            .expect("valid secp256k1 arbiter key");

        self.verdict = Some(SettlementVerdict {
            game_id: self.game_id,
            rule: self.rule.clone(),
            stake_mj: self.stake_mj,
            verdict_kind,
            winner,
            loser,
            reward_units,
            payout_mj,
            reason,
            final_round: self.last_round,
            transcript_hash,
            decided_at_ms,
            verified_score,
            attestation,
        });
    }

    fn validate_transition(&self, next_action: &str) -> Result<(), ArbiterError> {
        let ok = match self.last_action.as_str() {
            "start" => next_action == "enc",
            "enc" => next_action == "enc2",
            "enc2" => next_action == "init",
            "init" => next_action == "take",
            "pretake" => next_action == "take",
            "take" => matches!(
                next_action,
                "output" | "angang" | "jiagang" | "fang" | "fenggang" | "show"
            ),
            "output" => matches!(
                next_action,
                "pretake" | "chi" | "peng" | "gang" | "show" | "draw"
            ),
            "chi" | "peng" | "fang" => {
                matches!(next_action, "output" | "fang" | "fenggang" | "show")
            }
            "gang" | "angang" | "jiagang" | "fenggang" => next_action == "pretake",
            "show" => next_action == "hu",
            _ => false,
        };
        if !ok {
            return Err(ArbiterError::InvalidTransition {
                prev: self.last_action.clone(),
                action: next_action.to_string(),
            });
        }
        Ok(())
    }

    fn apply_enc(&mut self, content: &str) -> Result<(), ArbiterError> {
        let val: serde_json::Value =
            serde_json::from_str(content).map_err(|e| ArbiterError::MalformedPayload {
                action: "enc".to_string(),
                reason: e.to_string(),
            })?;
        let hashes_arr = val
            .get("hashes")
            .and_then(|v| v.as_array())
            .ok_or_else(|| ArbiterError::MalformedPayload {
                action: "enc".to_string(),
                reason: "missing hashes array".to_string(),
            })?;
        let big_arr = val
            .get("bigNumbers")
            .and_then(|v| v.as_array())
            .ok_or_else(|| ArbiterError::MalformedPayload {
                action: "enc".to_string(),
                reason: "missing bigNumbers array".to_string(),
            })?;
        if hashes_arr.len() != ENCRYPTED_TILE_COUNT || big_arr.len() != ENCRYPTED_TILE_COUNT {
            return Err(ArbiterError::MalformedPayload {
                action: "enc".to_string(),
                reason: format!("expected {} wall commitments", ENCRYPTED_TILE_COUNT),
            });
        }

        let mut hashes = Vec::with_capacity(ENCRYPTED_TILE_COUNT);
        let mut map = HashMap::with_capacity(ENCRYPTED_TILE_COUNT);
        for (idx, h_val) in hashes_arr.iter().enumerate() {
            let raw = h_val
                .as_str()
                .ok_or_else(|| ArbiterError::MalformedPayload {
                    action: "enc".to_string(),
                    reason: format!("hashes[{}] is not a string", idx),
                })?;
            let canon = canonical_point_hex(raw).map_err(|e| ArbiterError::MalformedPayload {
                action: "enc".to_string(),
                reason: format!("hashes[{}] invalid P-256 point: {}", idx, e),
            })?;
            if map.insert(canon.clone(), idx).is_some() {
                return Err(ArbiterError::MalformedPayload {
                    action: "enc".to_string(),
                    reason: format!("duplicate hash commitment at index {}", idx),
                });
            }
            hashes.push(canon);
        }
        for (idx, b_val) in big_arr.iter().enumerate() {
            let raw = b_val
                .as_str()
                .ok_or_else(|| ArbiterError::MalformedPayload {
                    action: "enc".to_string(),
                    reason: format!("bigNumbers[{}] is not a string", idx),
                })?;
            canonical_point_hex(raw).map_err(|e| ArbiterError::MalformedPayload {
                action: "enc".to_string(),
                reason: format!("bigNumbers[{}] invalid P-256 point: {}", idx, e),
            })?;
        }
        self.hashes = hashes;
        self.hash_to_num = map;
        Ok(())
    }

    fn apply_enc2(&mut self, content: &str) -> Result<(), ArbiterError> {
        let val: serde_json::Value =
            serde_json::from_str(content).map_err(|e| ArbiterError::MalformedPayload {
                action: "enc2".to_string(),
                reason: e.to_string(),
            })?;
        let big_arr = val
            .get("bigNumbers")
            .and_then(|v| v.as_array())
            .ok_or_else(|| ArbiterError::MalformedPayload {
                action: "enc2".to_string(),
                reason: "missing bigNumbers".to_string(),
            })?;
        let dec_arr = val
            .get("decNumbers")
            .and_then(|v| v.as_array())
            .ok_or_else(|| ArbiterError::MalformedPayload {
                action: "enc2".to_string(),
                reason: "missing decNumbers".to_string(),
            })?;
        if big_arr.len() != ENCRYPTED_TILE_COUNT || dec_arr.len() != self.hand_size {
            return Err(ArbiterError::MalformedPayload {
                action: "enc2".to_string(),
                reason: "unexpected bigNumbers or decNumbers length".to_string(),
            });
        }
        let mut wall = Vec::with_capacity(ENCRYPTED_TILE_COUNT);
        for (idx, b_val) in big_arr.iter().enumerate() {
            let raw = b_val
                .as_str()
                .ok_or_else(|| ArbiterError::MalformedPayload {
                    action: "enc2".to_string(),
                    reason: format!("bigNumbers[{}] not string", idx),
                })?;
            let canon = canonical_point_hex(raw).map_err(|e| ArbiterError::MalformedPayload {
                action: "enc2".to_string(),
                reason: format!("bigNumbers[{}] invalid point: {}", idx, e),
            })?;
            wall.push(canon);
        }
        for (pos, d_val) in dec_arr.iter().enumerate() {
            let raw = d_val
                .as_str()
                .ok_or_else(|| ArbiterError::MalformedPayload {
                    action: "enc2".to_string(),
                    reason: format!("decNumbers[{}] not string", pos),
                })?;
            let canon = canonical_point_hex(raw).map_err(|e| ArbiterError::MalformedPayload {
                action: "enc2".to_string(),
                reason: format!("decNumbers[{}] invalid point: {}", pos, e),
            })?;
            self.p1_tracker.received_peels.insert(pos, canon);
            self.p1_tracker.hand_positions.insert(pos);
            self.used_wall_pos.insert(pos);
        }
        self.wall_big_numbers = wall;
        self.current_index = self.hand_size;
        Ok(())
    }

    fn apply_init(&mut self, content: &str) -> Result<(), ArbiterError> {
        let val: serde_json::Value =
            serde_json::from_str(content).map_err(|e| ArbiterError::MalformedPayload {
                action: "init".to_string(),
                reason: e.to_string(),
            })?;
        let dec_arr = val
            .get("decNumbers")
            .and_then(|v| v.as_array())
            .ok_or_else(|| ArbiterError::MalformedPayload {
                action: "init".to_string(),
                reason: "missing decNumbers".to_string(),
            })?;
        if dec_arr.len() != self.hand_size {
            return Err(ArbiterError::MalformedPayload {
                action: "init".to_string(),
                reason: format!("expected {} decNumbers", self.hand_size),
            });
        }
        for (offset, d_val) in dec_arr.iter().enumerate() {
            let pos = self.hand_size + offset;
            let raw = d_val
                .as_str()
                .ok_or_else(|| ArbiterError::MalformedPayload {
                    action: "init".to_string(),
                    reason: format!("decNumbers[{}] not string", offset),
                })?;
            let canon = canonical_point_hex(raw).map_err(|e| ArbiterError::MalformedPayload {
                action: "init".to_string(),
                reason: format!("decNumbers[{}] invalid point: {}", offset, e),
            })?;
            self.p2_tracker.received_peels.insert(pos, canon);
            self.p2_tracker.hand_positions.insert(pos);
            self.used_wall_pos.insert(pos);
        }
        self.current_index = self.hand_size * 2;
        Ok(())
    }

    fn apply_take(&mut self, peeler: &str, content: &str) -> Result<(), ArbiterError> {
        let val: serde_json::Value =
            serde_json::from_str(content).map_err(|e| ArbiterError::MalformedPayload {
                action: "take".to_string(),
                reason: e.to_string(),
            })?;
        let pos = val.get("pos").and_then(|v| v.as_u64()).ok_or_else(|| {
            ArbiterError::MalformedPayload {
                action: "take".to_string(),
                reason: "missing numeric pos".to_string(),
            }
        })? as usize;
        let dec_raw = val
            .get("decNumber")
            .and_then(|v| v.as_str())
            .ok_or_else(|| ArbiterError::MalformedPayload {
                action: "take".to_string(),
                reason: "missing decNumber".to_string(),
            })?;
        let dec_canon =
            canonical_point_hex(dec_raw).map_err(|e| ArbiterError::MalformedPayload {
                action: "take".to_string(),
                reason: format!("invalid decNumber point: {}", e),
            })?;

        if pos >= ENCRYPTED_TILE_COUNT || self.used_wall_pos.contains(&pos) {
            return Err(ArbiterError::MalformedPayload {
                action: "take".to_string(),
                reason: format!("wall pos {} out of range or already drawn", pos),
            });
        }
        let valid_pos =
            pos == self.current_index || (self.rule == "riichi" && is_riichi_dead_wall_pos(pos));
        if !valid_pos {
            return Err(ArbiterError::MalformedPayload {
                action: "take".to_string(),
                reason: format!(
                    "unexpected draw pos {} (current_index={})",
                    pos, self.current_index
                ),
            });
        }

        self.used_wall_pos.insert(pos);
        if pos == self.current_index {
            self.current_index += 1;
        } else if pos == self.dead_index && self.dead_index > 0 {
            self.dead_index -= 1;
        }
        self.pending_peel_pos = None;

        let drawer = self
            .other_player(peeler)
            .ok_or_else(|| ArbiterError::MalformedPayload {
                action: "take".to_string(),
                reason: "unknown peeler".to_string(),
            })?;
        let tr = self.tracker_mut(&drawer);
        tr.received_peels.insert(pos, dec_canon);
        tr.hand_positions.insert(pos);
        tr.last_drawn_pos = Some(pos);
        Ok(())
    }

    fn apply_output(&mut self, actor: &str, content: &str) -> Result<(), ArbiterError> {
        let val: serde_json::Value =
            serde_json::from_str(content).map_err(|e| ArbiterError::MalformedPayload {
                action: "output".to_string(),
                reason: e.to_string(),
            })?;
        let pos = val.get("pos").and_then(|v| v.as_u64()).ok_or_else(|| {
            ArbiterError::MalformedPayload {
                action: "output".to_string(),
                reason: "missing pos".to_string(),
            }
        })? as usize;
        let num = val.get("num").and_then(|v| v.as_u64()).ok_or_else(|| {
            ArbiterError::MalformedPayload {
                action: "output".to_string(),
                reason: "missing num".to_string(),
            }
        })? as usize;
        if num >= ENCRYPTED_TILE_COUNT {
            return Err(ArbiterError::MalformedPayload {
                action: "output".to_string(),
                reason: format!("tile num {} out of range", num),
            });
        }
        let lizhi = val.get("lizhi").and_then(|v| v.as_bool()).unwrap_or(false);

        let tr = self.tracker_mut(actor);
        if !tr.hand_positions.remove(&pos) {
            return Err(ArbiterError::MalformedPayload {
                action: "output".to_string(),
                reason: format!("discarded pos {} is not in player's concealed hand", pos),
            });
        }
        tr.revealed_claims.push((pos, num));
        if lizhi {
            tr.riichi_declared = true;
        }
        self.pending_discard = Some(PendingDiscard {
            player: actor.to_string(),
            pos,
            num,
        });
        Ok(())
    }

    fn apply_meld(&mut self, actor: &str, action: &str, content: &str) -> Result<(), ArbiterError> {
        let val: serde_json::Value =
            serde_json::from_str(content).map_err(|e| ArbiterError::MalformedPayload {
                action: action.to_string(),
                reason: e.to_string(),
            })?;
        let nums: Vec<usize> = val
            .get("comboNumbers")
            .and_then(|v| v.as_array())
            .ok_or_else(|| ArbiterError::MalformedPayload {
                action: action.to_string(),
                reason: "missing comboNumbers".to_string(),
            })?
            .iter()
            .filter_map(|x| x.as_u64().map(|n| n as usize))
            .collect();
        let poses: Vec<usize> = val
            .get("poses")
            .and_then(|v| v.as_array())
            .ok_or_else(|| ArbiterError::MalformedPayload {
                action: action.to_string(),
                reason: "missing poses".to_string(),
            })?
            .iter()
            .filter_map(|x| x.as_u64().map(|n| n as usize))
            .collect();
        if nums.is_empty() || nums.len() != poses.len() {
            return Err(ArbiterError::MalformedPayload {
                action: action.to_string(),
                reason: "comboNumbers and poses length mismatch".to_string(),
            });
        }

        let mut faces = Vec::with_capacity(nums.len());
        for &n in &nums {
            let f = tile_num_to_face(n).ok_or_else(|| ArbiterError::MalformedPayload {
                action: action.to_string(),
                reason: format!("tile num {} out of range", n),
            })?;
            faces.push(f);
        }

        let claimed_from_discard = matches!(action, "chi" | "peng" | "gang");
        let pending = self.pending_discard.clone();
        if claimed_from_discard && pending.is_none() {
            return Err(ArbiterError::MalformedPayload {
                action: action.to_string(),
                reason: "claim action has no pending discard".to_string(),
            });
        }

        let rule_copy = self.rule.clone();
        let tr = self.tracker_mut(actor);
        for (&n, &p) in nums.iter().zip(poses.iter()) {
            if claimed_from_discard {
                if let Some(pd) = &pending {
                    if pd.pos == p && pd.num == n {
                        continue;
                    }
                }
            }
            if tr.hand_positions.remove(&p) {
                tr.revealed_claims.push((p, n));
            } else if action != "jiagang" {
                return Err(ArbiterError::MalformedPayload {
                    action: action.to_string(),
                    reason: format!("meld pos {} is not in player's concealed hand", p),
                });
            }
        }

        if action == "jiagang" {
            let target_face = faces[0];
            if let Some(existing) = tr.melds.iter_mut().find(|m| {
                m.kind == MeldKind::Pong
                    && m.action == "peng"
                    && m.faces.first() == Some(&target_face)
            }) {
                existing.kind = MeldKind::Kong;
                existing.action = "jiagang".to_string();
                existing.faces = vec![target_face; 4];
            } else {
                return Err(ArbiterError::MalformedPayload {
                    action: "jiagang".to_string(),
                    reason: "no matching peng meld to upgrade".to_string(),
                });
            }
        } else {
            let kind = match action {
                "chi" => MeldKind::Chow,
                "peng" | "fang" => MeldKind::Pong,
                _ => MeldKind::Kong,
            };
            let meld = ExposedMeld {
                kind,
                action: action.to_string(),
                faces,
                concealed: action == "angang",
            };
            if !meld.is_valid_structure(&rule_copy) {
                return Err(ArbiterError::MalformedPayload {
                    action: action.to_string(),
                    reason: "illegal meld tile combination".to_string(),
                });
            }
            tr.melds.push(meld);
        }

        if rule_copy == "dazhong" {
            if let Some(r) = dazhong_action_reward(action) {
                tr.own_dazhong_rewards.push(r);
            }
        }
        self.pending_discard = None;
        Ok(())
    }

    /// Zero-trust NIST P-256 SRA hand decryption & Mahjong rule score verification on `show`.
    async fn verify_and_score_show(
        &self,
        winner: &str,
        content: &str,
        cfg: &RelayConfig,
    ) -> Result<VerifiedScore, String> {
        let val: serde_json::Value =
            serde_json::from_str(content).map_err(|e| format!("invalid show JSON: {}", e))?;
        let winner_k = val
            .get("publicKey")
            .and_then(|v| v.as_str())
            .ok_or_else(|| "show payload missing publicKey (eccInvKey)".to_string())?;

        if self.hashes.len() != ENCRYPTED_TILE_COUNT {
            return Err("deal commitments (enc.hashes) were never completed".to_string());
        }

        let tr = self.tracker(winner);
        let loser = self
            .other_player(winner)
            .ok_or_else(|| "unknown winner".to_string())?;
        let opp_tr = self.tracker(&loser);

        let mut verified_num_by_pos: HashMap<usize, usize> = HashMap::new();
        let mut seen_nums: HashSet<usize> = HashSet::new();

        // 1. Cryptographically verify EVERY concealed hand position via NIST P-256: `H' = k_winner * D_pos`
        let mut concealed_faces = Vec::with_capacity(tr.hand_positions.len() + 1);
        for &pos in &tr.hand_positions {
            let dec_hex = tr
                .received_peels
                .get(&pos)
                .ok_or_else(|| format!("missing opponent peel for concealed pos {}", pos))?;
            let decrypted_pt = apply_sra_scalar(dec_hex, winner_k)
                .map_err(|e| format!("P-256 SRA decryption failed at pos {}: {}", pos, e))?;
            let &num = self.hash_to_num.get(&decrypted_pt).ok_or_else(|| {
                format!(
                    "decrypted point at pos {} did not match any committed wall hash",
                    pos
                )
            })?;
            if !seen_nums.insert(num) {
                return Err(format!("duplicate physical tile num {} detected", num));
            }
            verified_num_by_pos.insert(pos, num);
            let face = tile_num_to_face(num).ok_or("invalid tile num")?;
            concealed_faces.push(face);
        }

        // 2. Cryptographically verify EVERY historical discard & exposed meld tile revealed earlier by winner!
        for &(pos, claimed_num) in &tr.revealed_claims {
            let dec_hex = tr
                .received_peels
                .get(&pos)
                .ok_or_else(|| format!("missing opponent peel for historical pos {}", pos))?;
            let decrypted_pt = apply_sra_scalar(dec_hex, winner_k)
                .map_err(|e| format!("P-256 SRA check failed at historical pos {}: {}", pos, e))?;
            let &actual_num = self
                .hash_to_num
                .get(&decrypted_pt)
                .ok_or_else(|| format!("historical pos {} did not decrypt to a valid hash", pos))?;
            if actual_num != claimed_num {
                return Err(format!(
                    "historical tile lie at pos {}: claimed num {}, P-256 proved {}",
                    pos, claimed_num, actual_num
                ));
            }
            if !seen_nums.insert(actual_num) {
                return Err(format!(
                    "duplicate physical tile num {} in history",
                    actual_num
                ));
            }
            verified_num_by_pos.insert(pos, actual_num);
        }

        // 3. Determine Tsumo vs Ron and winning tile face
        let (self_draw, winning_face) = if let Some(pd) = &self.pending_discard {
            if pd.player == loser {
                let f = tile_num_to_face(pd.num).ok_or("invalid ron discard num")?;
                concealed_faces.push(f);
                (false, Some(f))
            } else {
                return Err("cannot declare show right after own discard".to_string());
            }
        } else {
            let drawn_face = tr
                .last_drawn_pos
                .and_then(|p| verified_num_by_pos.get(&p).copied())
                .and_then(tile_num_to_face);
            (true, drawn_face)
        };

        // 4. Build authoritative ScoreContext
        let is_dealer = winner == self.player1;
        let seat_wind_index = if is_dealer { 0 } else { 2 };
        let opponent_closed = opp_tr
            .melds
            .iter()
            .all(|m| m.action == "fang" || m.action == "fenggang");
        let any_wind_set = tr
            .melds
            .iter()
            .chain(opp_tr.melds.iter())
            .any(|m| m.action == "fenggang");
        let any_dragon_set = tr
            .melds
            .iter()
            .chain(opp_tr.melds.iter())
            .any(|m| m.action == "fang");

        let mut dazhong_action_rewards = tr.own_dazhong_rewards.clone();
        for opp_r in &opp_tr.own_dazhong_rewards {
            dazhong_action_rewards.push(RewardDatum {
                action: opp_r.action.clone(),
                reward: -opp_r.reward,
            });
        }

        let kong_draw = self_draw
            && tr
                .last_drawn_pos
                .map(|p| self.rule == "riichi" && is_riichi_dead_wall_pos(p))
                .unwrap_or(false);
        let last_tile = self.is_live_wall_exhausted() && !kong_draw;
        let claimed_reward = val.get("reward").and_then(|v| v.as_i64());

        let ctx = ScoreContext {
            concealed_faces,
            melds: tr.melds.clone(),
            winning_face,
            self_draw,
            seat_wind_index,
            is_dealer,
            dazhong_action_rewards,
            opponent_closed,
            any_wind_set,
            any_dragon_set,
            kong_draw,
            last_tile,
            riichi_declared: tr.riichi_declared,
            riichi_baopai: Vec::new(),
            riichi_fubaopai: Vec::new(),
            claimed_reward,
        };

        score_verified_win(&self.rule, &ctx, cfg.riichi_hule_url.as_deref()).await
    }
}

fn parse_pretake_pos(content: &str) -> Option<usize> {
    let trimmed = content.trim();
    if let Ok(n) = trimmed.parse::<usize>() {
        return Some(n);
    }
    if let Ok(val) = serde_json::from_str::<serde_json::Value>(trimmed) {
        if let Some(n) = val.as_u64() {
            return Some(n as usize);
        }
        if let Some(n) = val.get("pos").and_then(|v| v.as_u64()) {
            return Some(n as usize);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{
        secp::recover_pubkey_from_digest,
        sra::{apply_sra_scalar, generate_sra_keypair, map_u64_to_point},
    };

    /// Build a deterministic 136-tile doubly-encrypted SRA wall in tests where `wall_order[pos] = num`.
    fn setup_sra_deal(
        wall_order: &[usize; ENCRYPTED_TILE_COUNT],
        hand_size: usize,
    ) -> (
        crate::crypto::sra::SraKeyPair,
        crate::crypto::sra::SraKeyPair,
        String,
        String,
        String,
        Vec<String>,
    ) {
        let p1_sra = generate_sra_keypair();
        let p2_sra = generate_sra_keypair();

        let hashes: Vec<String> = (0..ENCRYPTED_TILE_COUNT)
            .map(|i| map_u64_to_point((i as u64) + 1000))
            .collect();
        let enc_big: Vec<String> = wall_order
            .iter()
            .map(|&num| apply_sra_scalar(&hashes[num], &p1_sra.d).unwrap())
            .collect();
        let enc2_big: Vec<String> = enc_big
            .iter()
            .map(|pt| apply_sra_scalar(pt, &p2_sra.d).unwrap())
            .collect();

        let p1_dec: Vec<String> = (0..hand_size)
            .map(|pos| apply_sra_scalar(&enc2_big[pos], &p2_sra.k).unwrap())
            .collect();
        let p2_dec: Vec<String> = (hand_size..hand_size * 2)
            .map(|pos| apply_sra_scalar(&enc2_big[pos], &p1_sra.k).unwrap())
            .collect();

        let enc_json = serde_json::json!({
            "hashes": hashes,
            "bigNumbers": enc_big,
        })
        .to_string();
        let enc2_json = serde_json::json!({
            "bigNumbers": enc2_big,
            "decNumbers": p1_dec,
        })
        .to_string();
        let init_json = serde_json::json!({
            "decNumbers": p2_dec,
        })
        .to_string();

        (p1_sra, p2_sra, enc_json, enc2_json, init_json, enc2_big)
    }

    #[tokio::test]
    async fn verifies_honest_sra_liaoning_win_and_overrides_inflated_client_reward() {
        let cfg = RelayConfig {
            enforce_player_signatures: false,
            riichi_hule_url: None,
            ..RelayConfig::default()
        };
        let arbiter = ArbiterSigner::generate();

        // Construct a legal Liaoning 14-tile Tsumo hand for P1 at pos 0..12 + first draw pos 26:
        // Faces: [0,1,2] (123万), [9,10,11] (123条), [18,18,18] (111饼 triplet), [24,25,26] (789饼), [27,27] (东东 pair)
        let p1_faces = [0usize, 1, 2, 9, 10, 11, 18, 18, 18, 24, 25, 26, 27];
        let first_draw_face = 27usize;

        // Assign distinct physical tile nums `0..135` (`face * 4 + copy`)
        let mut copy_used = [0usize; 34];
        let mut wall_order = [0usize; ENCRYPTED_TILE_COUNT];
        let mut used_nums = HashSet::new();

        for (pos, &face) in p1_faces.iter().enumerate() {
            let num = face * 4 + copy_used[face];
            copy_used[face] += 1;
            wall_order[pos] = num;
            used_nums.insert(num);
        }
        let draw_num = first_draw_face * 4 + copy_used[first_draw_face];
        copy_used[first_draw_face] += 1;
        wall_order[26] = draw_num;
        used_nums.insert(draw_num);

        let mut filler_iter = (0..ENCRYPTED_TILE_COUNT).filter(|n| !used_nums.contains(n));
        for (pos, slot) in wall_order.iter_mut().enumerate() {
            if pos >= 13 && pos != 26 {
                *slot = filler_iter.next().unwrap();
            }
        }

        let (p1_sra, p2_sra, enc_json, enc2_json, init_json, enc2_big) =
            setup_sra_deal(&wall_order, 13);

        let mut game = EncryptedMatchState::new(
            RegisterGameInput {
                game_id: 77,
                player1: "0x04p1".to_string(),
                player2: "0x04p2".to_string(),
                player1_game_pubkey: None,
                player2_game_pubkey: None,
                rule_code: "liaoning".to_string(),
                stake: 5,
                started_at_ms: Some(1_000),
            },
            1_000,
        )
        .unwrap();

        game.ingest_action(
            ActionSubmission {
                round: 1,
                turn: "0x04p1".to_string(),
                action: "enc".to_string(),
                content: enc_json,
                msg: None,
                signature: None,
                game_pubkey: None,
                observed_at_ms: Some(1_100),
            },
            &cfg,
            &arbiter,
        )
        .await
        .unwrap();

        game.ingest_action(
            ActionSubmission {
                round: 2,
                turn: "0x04p2".to_string(),
                action: "enc2".to_string(),
                content: enc2_json,
                msg: None,
                signature: None,
                game_pubkey: None,
                observed_at_ms: Some(1_200),
            },
            &cfg,
            &arbiter,
        )
        .await
        .unwrap();

        game.ingest_action(
            ActionSubmission {
                round: 3,
                turn: "0x04p1".to_string(),
                action: "init".to_string(),
                content: init_json,
                msg: None,
                signature: None,
                game_pubkey: None,
                observed_at_ms: Some(1_300),
            },
            &cfg,
            &arbiter,
        )
        .await
        .unwrap();

        // P2 peels pos 26 for P1's first draw
        let take_dec = apply_sra_scalar(&enc2_big[26], &p2_sra.k).unwrap();
        game.ingest_action(
            ActionSubmission {
                round: 4,
                turn: "0x04p2".to_string(),
                action: "take".to_string(),
                content: serde_json::json!({ "pos": 26, "decNumber": take_dec }).to_string(),
                msg: None,
                signature: None,
                game_pubkey: None,
                observed_at_ms: Some(1_400),
            },
            &cfg,
            &arbiter,
        )
        .await
        .unwrap();

        // P1 (dealer / 庄家) submits `show` trying to claim inflated reward 9999!
        // Real Liaoning score: dandiao (1 fan on pair wait 27) + bimen (1 fan opponent closed)
        // + zhuangjia (1 fan dealer) = 3 fan -> 2^3 = 8 units!
        game.ingest_action(
            ActionSubmission {
                round: 5,
                turn: "0x04p1".to_string(),
                action: "show".to_string(),
                content: serde_json::json!({
                    "publicKey": p1_sra.k,
                    "reward": 9999
                })
                .to_string(),
                msg: None,
                signature: None,
                game_pubkey: None,
                observed_at_ms: Some(1_500),
            },
            &cfg,
            &arbiter,
        )
        .await
        .unwrap();

        assert!(game.verdict.is_none()); // waiting up to show_ack_timeout_ms for P2 `hu`

        let preview = game
            .adjudicate_preview_show_score()
            .expect("verified show score cached");
        assert!(preview
            .reward_datas
            .iter()
            .any(|r| r.action == "zhuangjia" && r.reward == 1));
        assert_eq!(preview.fan, Some(3));
        assert_eq!(preview.reward, 8);

        // Suppose P2 rage-quits and NEVER sends `hu`! After 8s, arbiter auto-finalizes P1's verified win!
        let verdict = game
            .adjudicate_if_expired(&cfg, 1_500 + 8_500, &arbiter)
            .expect("should auto-finalize verified show");
        assert_eq!(verdict.verdict_kind, VerdictKind::VerifiedWin);
        assert_eq!(verdict.winner.as_deref(), Some("0x04p1"));
        assert_eq!(verdict.reward_units, 8); // Authoritative 8 (2^3), NOT client's fake 9999!
        assert_eq!(verdict.payout_mj, 40); // 8 * stake(5) = 40 MJ

        // Verify arbiter's EIP-191 attestation signature recovers to arbiter's exact address
        let digest = crate::crypto::secp::eip191_digest_utf8_len(&verdict.attestation.message);
        let (_, rec_addr) = recover_pubkey_from_digest(
            &digest,
            &EthSignatureParts {
                r: verdict.attestation.r,
                s: verdict.attestation.s,
                v: verdict.attestation.v,
            },
        )
        .unwrap();
        assert_eq!(rec_addr, arbiter.address_hex());
    }

    #[tokio::test]
    async fn detects_false_hu_and_adjudicates_fraud_forfeit() {
        let cfg = RelayConfig {
            enforce_player_signatures: false,
            riichi_hule_url: None,
            ..RelayConfig::default()
        };
        let arbiter = ArbiterSigner::generate();

        // Sequential non-winning garbage hand
        let mut wall_order = [0usize; ENCRYPTED_TILE_COUNT];
        for (i, slot) in wall_order.iter_mut().enumerate() {
            *slot = i;
        }
        // Make P1's 14 tiles non-winning: 0, 4, 8, 12, 16, 20, 24, 28, 32, 36, 40, 44, 48, and draw 52
        let bad = [0, 4, 8, 12, 16, 20, 24, 28, 32, 36, 40, 44, 48];
        let mut used: HashSet<usize> = bad.iter().copied().collect();
        used.insert(52);
        for (i, &b) in bad.iter().enumerate() {
            wall_order[i] = b;
        }
        wall_order[26] = 52;
        let mut rest = (0..ENCRYPTED_TILE_COUNT).filter(|n| !used.contains(n));
        for (pos, slot) in wall_order.iter_mut().enumerate() {
            if pos >= 13 && pos != 26 {
                *slot = rest.next().unwrap();
            }
        }

        let (p1_sra, p2_sra, enc_json, enc2_json, init_json, enc2_big) =
            setup_sra_deal(&wall_order, 13);

        let mut game = EncryptedMatchState::new(
            RegisterGameInput {
                game_id: 88,
                player1: "0x04p1".to_string(),
                player2: "0x04p2".to_string(),
                player1_game_pubkey: None,
                player2_game_pubkey: None,
                rule_code: "dazhong".to_string(),
                stake: 2,
                started_at_ms: Some(1_000),
            },
            1_000,
        )
        .unwrap();

        for (round, turn, action, content) in [
            (1, "0x04p1", "enc", enc_json),
            (2, "0x04p2", "enc2", enc2_json),
            (3, "0x04p1", "init", init_json),
            (
                4,
                "0x04p2",
                "take",
                serde_json::json!({
                    "pos": 26,
                    "decNumber": apply_sra_scalar(&enc2_big[26], &p2_sra.k).unwrap()
                })
                .to_string(),
            ),
        ] {
            game.ingest_action(
                ActionSubmission {
                    round,
                    turn: turn.to_string(),
                    action: action.to_string(),
                    content,
                    msg: None,
                    signature: None,
                    game_pubkey: None,
                    observed_at_ms: Some(1_000 + round * 100),
                },
                &cfg,
                &arbiter,
            )
            .await
            .unwrap();
        }

        // P1 attempts a fraudulent `show` on a non-winning hand
        let snap = game
            .ingest_action(
                ActionSubmission {
                    round: 5,
                    turn: "0x04p1".to_string(),
                    action: "show".to_string(),
                    content: serde_json::json!({ "publicKey": p1_sra.k, "reward": 12 }).to_string(),
                    msg: None,
                    signature: None,
                    game_pubkey: None,
                    observed_at_ms: Some(2_000),
                },
                &cfg,
                &arbiter,
            )
            .await
            .unwrap();

        let verdict = snap
            .verdict
            .expect("fraudulent show must be penalized immediately");
        assert_eq!(verdict.verdict_kind, VerdictKind::FraudForfeit);
        assert_eq!(verdict.winner.as_deref(), Some("0x04p2"));
        assert_eq!(verdict.loser.as_deref(), Some("0x04p1"));
        assert_eq!(verdict.payout_mj, 36); // Dazhong min win 6 * 3x * stake 2 = 36 MJ
    }

    #[tokio::test]
    async fn adjudicates_timeout_forfeit_when_peer_stalls_on_peel_or_discard() {
        let cfg = RelayConfig {
            crypto_step_timeout_ms: 15_000,
            turn_decision_timeout_ms: 25_000,
            enforce_player_signatures: false,
            ..RelayConfig::default()
        };
        let arbiter = ArbiterSigner::generate();

        let mut game = EncryptedMatchState::new(
            RegisterGameInput {
                game_id: 99,
                player1: "0x04alice".to_string(),
                player2: "0x04bob".to_string(),
                player1_game_pubkey: None,
                player2_game_pubkey: None,
                rule_code: "taiwanese".to_string(),
                stake: 10,
                started_at_ms: Some(10_000),
            },
            10_000,
        )
        .unwrap();

        // At t = 20_000 (10s elapsed < 15s crypto timeout), not expired yet
        assert!(game.adjudicate_if_expired(&cfg, 20_000, &arbiter).is_none());

        // At t = 26_000 (16s elapsed >= 15s), Alice failed to submit round 1 `enc` -> Bob wins by TimeoutForfeit!
        let verdict = game
            .adjudicate_if_expired(&cfg, 26_000, &arbiter)
            .expect("must forfeit stalling player1");
        assert_eq!(verdict.verdict_kind, VerdictKind::TimeoutForfeit);
        assert_eq!(verdict.winner.as_deref(), Some("0x04bob"));
        assert_eq!(verdict.loser.as_deref(), Some("0x04alice"));
        assert_eq!(verdict.reward_units, 3); // Taiwanese min win 1 * 3x = 3
        assert_eq!(verdict.payout_mj, 30); // 3 * 10 MJ
    }
}
