use serde::{Deserialize, Serialize};
use std::env;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RelayConfig {
    pub bind_addr: String,
    /// Timeout (ms) for automated cryptographic handshake & tile-peel steps (`enc`, `enc2`, `init`, `take`, kong `pretake`).
    pub crypto_step_timeout_ms: u64,
    /// Timeout (ms) for human gameplay decisions (`output` discard, `chi`/`peng`/`gang`/`show`/`pretake` pass).
    pub turn_decision_timeout_ms: u64,
    /// Timeout (ms) after a verified `show` before auto-finalizing the win without waiting for loser's `hu`.
    pub show_ack_timeout_ms: u64,
    /// Optional external `riichi-bot` `/v1/hule` URL for exact Japanese Riichi yaku/fu cross-scoring.
    pub riichi_hule_url: Option<String>,
    /// Path to persist/load the arbiter's secp256k1 private key (hex) when running outside an ephemeral TEE.
    pub arbiter_key_file: Option<String>,
    /// Optional explicit arbiter private key hex from environment (`RELAY_ARBITER_PRIVATE_KEY`).
    #[serde(skip_serializing)]
    pub arbiter_private_key_env: Option<String>,
    /// Optional Phala dstack / TDX simulator or tappd HTTP endpoint for remote attestation quotes.
    pub tee_attestation_url: Option<String>,
    /// Whether player ECDSA signature verification is strictly enforced on submitted rounds.
    pub enforce_player_signatures: bool,
}

impl Default for RelayConfig {
    fn default() -> Self {
        Self {
            bind_addr: "127.0.0.1:8098".to_string(),
            crypto_step_timeout_ms: 20_000,
            turn_decision_timeout_ms: 30_000,
            show_ack_timeout_ms: 8_000,
            riichi_hule_url: Some("http://127.0.0.1:18091/v1/hule".to_string()),
            arbiter_key_file: None,
            arbiter_private_key_env: None,
            tee_attestation_url: None,
            enforce_player_signatures: true,
        }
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
        if let Ok(v) = env::var("RELAY_RIICHI_HULE_URL") {
            let t = v.trim();
            cfg.riichi_hule_url = if t.is_empty() || t.eq_ignore_ascii_case("none") {
                None
            } else {
                Some(t.to_string())
            };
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
        cfg
    }

    /// Base penalty units (multiplied by `stake`) awarded to the non-stalling player on a timeout forfeit.
    pub fn forfeit_base_units(&self, rule: &str) -> u64 {
        match normalize_rule_code(rule) {
            "dazhong" => 6,   // Dazhong basic win = 6 points
            "taiwanese" => 2, // Taiwanese base 1 + 1 tai = 2 units
            "riichi" => 2,    // Riichi ~2000 pts / 1000 = 2 units
            _ => 1,           // Liaoning 0-fan base win (2^0 = 1 unit)
        }
    }
}

pub fn normalize_rule_code(raw: &str) -> &'static str {
    let trimmed = raw.trim();
    let lower = trimmed.to_ascii_lowercase();
    match lower.as_str() {
        "taiwanese" | "taiwan" | "tw" => "taiwanese",
        "riichi" | "reach" | "japanese" | "jp" | "nihon" => "riichi",
        "dazhong" => "dazhong",
        "liaoning" => "liaoning",
        _ => {
            if trimmed == "台湾" || trimmed == "台湾16张" {
                "taiwanese"
            } else if trimmed == "日本" || trimmed == "日本麻将" || trimmed == "立直" {
                "riichi"
            } else {
                "liaoning"
            }
        }
    }
}
