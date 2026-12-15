use serde::{Deserialize, Serialize};
use std::{env, fs, path::Path};

pub const VALID_STAKES: [u64; 6] = [1, 10, 100, 1_000, 10_000, 100_000];
pub const ENCRYPTED_MARGIN_MULTIPLIER: u64 = 16;

pub fn required_margin_mj(stake: u64) -> u64 {
    stake.saturating_mul(ENCRYPTED_MARGIN_MULTIPLIER)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RelayConfig {
    /// Network bind address. Defaults to `0.0.0.0:8098` so browsers and bots connect directly.
    pub bind_addr: String,
    /// Timeout (ms) for automated cryptographic handshake & tile-peel steps (`enc`, `enc2`, `init`, `take`, kong `pretake`).
    pub crypto_step_timeout_ms: u64,
    /// Timeout (ms) for human gameplay decisions (`output` discard, `chi`/`peng`/`gang`/`show`/`pretake` pass).
    pub turn_decision_timeout_ms: u64,
    /// Timeout (ms) after a verified `show` before auto-finalizing the win without waiting for loser's `hu`.
    pub show_ack_timeout_ms: u64,
    /// Timeout (ms) before retiring an unpaired 1-player waiting table with zero actions.
    pub empty_waiting_timeout_ms: u64,
    /// Optional external `riichi-bot` `/v1/hule` URL for exact Japanese Riichi yaku/fu cross-scoring.
    pub riichi_hule_url: Option<String>,
    /// Optional account/identity API base URL (`GET {url}/api/v1/majiang/account/{pubkey}`) for `gamePubkey` & `MJ` stake admission.
    pub account_api_url: Option<String>,
    /// Optional signed settlement webhook URL (`POST {url}`) to credit/debit `MJ` balances & persist completed match history.
    pub settlement_webhook_url: Option<String>,
    /// Optional local TTS endpoint (`POST {url}`) for ephemeral encrypted table chat speech synthesis.
    pub tts_url: Option<String>,
    /// Optional path to shared `admission-token` file allowing managed bots to join waiting human tables.
    pub bot_admission_token_file: Option<String>,
    /// Optional explicit bot admission token from environment (`RELAY_BOT_ADMISSION_TOKEN`).
    #[serde(skip_serializing)]
    pub bot_admission_token: Option<String>,
    /// Path to persist/load the arbiter's secp256k1 private key (hex) when running outside an ephemeral TEE.
    pub arbiter_key_file: Option<String>,
    /// Optional explicit arbiter private key hex from environment (`RELAY_ARBITER_PRIVATE_KEY`).
    #[serde(skip_serializing)]
    pub arbiter_private_key_env: Option<String>,
    /// Optional Phala dstack / TDX simulator or tappd HTTP endpoint for remote attestation quotes.
    pub tee_attestation_url: Option<String>,
    /// Whether player ECDSA signature verification is strictly enforced on submitted rounds.
    pub enforce_player_signatures: bool,
    /// Randomly assign dealer (`player1` vs `player2`) with 50% probability when the second player joins.
    pub randomize_dealer: bool,
}

impl Default for RelayConfig {
    fn default() -> Self {
        Self {
            bind_addr: "0.0.0.0:8098".to_string(),
            crypto_step_timeout_ms: 30_000,
            turn_decision_timeout_ms: 30_000,
            show_ack_timeout_ms: 8_000,
            empty_waiting_timeout_ms: 300_000,
            riichi_hule_url: Some("http://127.0.0.1:18091/v1/hule".to_string()),
            account_api_url: Some("http://127.0.0.1:8080".to_string()),
            settlement_webhook_url: Some(
                "http://127.0.0.1:8080/api/v1/majiang/encrypted_relay/settle".to_string(),
            ),
            tts_url: Some("http://127.0.0.1:8096/synthesize".to_string()),
            bot_admission_token_file: None,
            bot_admission_token: None,
            arbiter_key_file: None,
            arbiter_private_key_env: None,
            tee_attestation_url: None,
            enforce_player_signatures: true,
            randomize_dealer: true,
        }
    }
}

fn parse_opt_url_env(key: &str, target: &mut Option<String>) {
    if let Ok(v) = env::var(key) {
        let t = v.trim();
        *target = if t.is_empty() || t.eq_ignore_ascii_case("none") {
            None
        } else {
            Some(t.trim_end_matches('/').to_string())
        };
    }
}

impl RelayConfig {
    pub fn from_env() -> Self {
        let mut cfg = Self::default();
        if let Ok(v) = env::var("RELAY_BIND_ADDR") {
            if !v.trim().is_empty() {
                cfg.bind_addr = v.trim().to_string();
            }
        }
        if let Ok(v) = env::var("RELAY_CRYPTO_STEP_TIMEOUT_MS") {
            if let Ok(ms) = v.trim().parse::<u64>() {
                cfg.crypto_step_timeout_ms = ms.max(1_000);
            }
        }
        if let Ok(v) = env::var("RELAY_TURN_DECISION_TIMEOUT_MS") {
            if let Ok(ms) = v.trim().parse::<u64>() {
                cfg.turn_decision_timeout_ms = ms.max(2_000);
            }
        }
        if let Ok(v) = env::var("RELAY_SHOW_ACK_TIMEOUT_MS") {
            if let Ok(ms) = v.trim().parse::<u64>() {
                cfg.show_ack_timeout_ms = ms.max(1_000);
            }
        }
        if let Ok(v) = env::var("RELAY_EMPTY_WAITING_TIMEOUT_MS") {
            if let Ok(ms) = v.trim().parse::<u64>() {
                cfg.empty_waiting_timeout_ms = ms.max(5_000);
            }
        }
        parse_opt_url_env("RELAY_RIICHI_HULE_URL", &mut cfg.riichi_hule_url);
        parse_opt_url_env("RELAY_ACCOUNT_API_URL", &mut cfg.account_api_url);
        parse_opt_url_env(
            "RELAY_SETTLEMENT_WEBHOOK_URL",
            &mut cfg.settlement_webhook_url,
        );
        parse_opt_url_env("RELAY_TTS_URL", &mut cfg.tts_url);

        if let Ok(v) = env::var("RELAY_BOT_ADMISSION_TOKEN_FILE") {
            if !v.trim().is_empty() {
                cfg.bot_admission_token_file = Some(v.trim().to_string());
            }
        }
        if let Ok(v) = env::var("RELAY_BOT_ADMISSION_TOKEN") {
            if !v.trim().is_empty() {
                cfg.bot_admission_token = Some(v.trim().to_string());
            }
        }
        if let Ok(v) = env::var("RELAY_ARBITER_KEY_FILE") {
            if !v.trim().is_empty() {
                cfg.arbiter_key_file = Some(v.trim().to_string());
            }
        }
        if let Ok(v) = env::var("RELAY_ARBITER_PRIVATE_KEY") {
            if !v.trim().is_empty() {
                cfg.arbiter_private_key_env = Some(v.trim().to_string());
            }
        }
        if let Ok(v) = env::var("RELAY_TEE_ATTESTATION_URL") {
            if !v.trim().is_empty() {
                cfg.tee_attestation_url = Some(v.trim().to_string());
            }
        }
        if let Ok(v) = env::var("RELAY_ENFORCE_SIGNATURES") {
            cfg.enforce_player_signatures =
                !matches!(v.trim().to_ascii_lowercase().as_str(), "0" | "false" | "no");
        }
        if let Ok(v) = env::var("RELAY_RANDOMIZE_DEALER") {
            cfg.randomize_dealer =
                !matches!(v.trim().to_ascii_lowercase().as_str(), "0" | "false" | "no");
        }
        cfg
    }

    /// Minimum single-opponent winning hand units for each rule before applying the 3x forfeit multiplier.
    pub fn min_win_units(&self, rule: &str) -> u64 {
        match normalize_rule_code(rule) {
            "dazhong" => 6,   // Dazhong basic win = 6 points
            "taiwanese" => 1, // Taiwanese base 1 + 0 tai = 1 unit
            "riichi" => 1,    // Riichi 1-han 30-fu = 1000 pts / 1000 = 1 unit
            _ => 1,           // Liaoning 0-fan minimum win (2^0 = 1 unit)
        }
    }

    /// Penalty units (multiplied by `stake`) awarded to the non-stalling player on a timeout/fraud forfeit (3x minimum win).
    pub fn forfeit_base_units(&self, rule: &str) -> u64 {
        self.min_win_units(rule) * 3
    }

    /// Verify `X-Majiang-Bot-Token` header for managed platform bots joining an existing human waiting table.
    pub fn verify_bot_admission_token(
        &self,
        provided: Option<&str>,
        has_target_game: bool,
    ) -> bool {
        if !has_target_game {
            return false;
        }
        let Some(token) = provided.map(str::trim).filter(|s| !s.is_empty()) else {
            return false;
        };
        let expected_opt = if let Some(explicit) = &self.bot_admission_token {
            Some(explicit.trim().to_string())
        } else if let Some(path_str) = &self.bot_admission_token_file {
            fs::read_to_string(Path::new(path_str))
                .ok()
                .map(|s| s.trim().to_string())
        } else {
            None
        };
        let Some(expected) = expected_opt else {
            return false;
        };
        if expected.len() < 32 || expected.len() != token.len() {
            return false;
        }
        // Constant-time byte comparison
        let mut diff = 0u8;
        for (a, b) in expected.bytes().zip(token.bytes()) {
            diff |= a ^ b;
        }
        diff == 0
    }
}

pub fn validate_stake_level(stake: u64) -> Result<u64, String> {
    if VALID_STAKES.contains(&stake) {
        Ok(stake)
    } else {
        Err("invalid stake level".to_string())
    }
}

pub fn normalize_rule_code(raw: &str) -> &'static str {
    let trimmed = raw.trim();
    let lower = trimmed.to_ascii_lowercase();
    match lower.as_str() {
        "taiwanese" | "taiwan" | "tw" => "taiwanese",
        "riichi" | "reach" | "japanese" | "jp" | "nihon" => "riichi",
        "dazhong" | "classic" | "standard" | "dz" => "dazhong",
        "liaoning" | "ln" => "liaoning",
        _ => {
            if trimmed == "台湾" || trimmed == "台湾16张" {
                "taiwanese"
            } else if trimmed == "日本" || trimmed == "日本麻将" || trimmed == "立直" {
                "riichi"
            } else if trimmed == "大众" {
                "dazhong"
            } else {
                "liaoning"
            }
        }
    }
}
