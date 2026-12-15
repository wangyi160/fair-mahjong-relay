use crate::crypto::secp::keccak256_bytes;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AttestationReport {
    /// `"tdx-dstack"` when running inside an Intel TDX / Phala dstack TEE, or `"software-open-source"` outside TEE.
    pub mode: String,
    pub crate_version: String,
    pub arbiter_address: String,
    pub arbiter_pubkey: String,
    /// `0x` + 32-byte Keccak-256 binding `arbiter_pubkey` into the TEE `report_data` field.
    pub report_data_hex: String,
    /// Raw hex TDX / Nitro quote when running inside a hardware enclave.
    pub hardware_quote_hex: Option<String>,
}

pub async fn build_attestation_report(
    arbiter_address: &str,
    arbiter_pubkey: &str,
    tee_attestation_url: Option<&str>,
) -> AttestationReport {
    let binding_input = format!(
        "fair-mahjong-relay:{}:{}",
        env!("CARGO_PKG_VERSION"),
        arbiter_pubkey.to_ascii_lowercase()
    );
    let report_data = keccak256_bytes(binding_input.as_bytes());
    let report_data_hex = format!("0x{}", hex::encode(report_data));

    if let Some(url) = tee_attestation_url {
        if let Ok(quote) = request_tee_quote(url, &report_data_hex).await {
            return AttestationReport {
                mode: "tdx-dstack".to_string(),
                crate_version: env!("CARGO_PKG_VERSION").to_string(),
                arbiter_address: arbiter_address.to_string(),
                arbiter_pubkey: arbiter_pubkey.to_string(),
                report_data_hex,
                hardware_quote_hex: Some(quote),
            };
        }
    }

    AttestationReport {
        mode: "software-open-source".to_string(),
        crate_version: env!("CARGO_PKG_VERSION").to_string(),
        arbiter_address: arbiter_address.to_string(),
        arbiter_pubkey: arbiter_pubkey.to_string(),
        report_data_hex,
        hardware_quote_hex: None,
    }
}

async fn request_tee_quote(endpoint: &str, report_data_hex: &str) -> Result<String, String> {
    let val = crate::http_client::post_json_http(
        endpoint,
        &serde_json::json!({ "report_data": report_data_hex }),
        std::time::Duration::from_secs(4),
    )
    .await?;
    val.get("quote")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string())
        .ok_or_else(|| "missing quote field in TEE response".to_string())
}
