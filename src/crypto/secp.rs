use k256::ecdsa::{RecoveryId, Signature, SigningKey, VerifyingKey};
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use sha3::{Digest, Keccak256};
use std::{fs, path::Path};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum SecpError {
    #[error("invalid hex input")]
    InvalidHex,
    #[error("invalid secp256k1 signature")]
    InvalidSignature,
    #[error("invalid ECDSA recovery id")]
    InvalidRecoveryId,
    #[error("public key recovery failed")]
    RecoveryFailed,
    #[error("secp256k1 signing failed")]
    SignFailed,
    #[error("invalid secp256k1 private key")]
    InvalidPrivateKey,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EthSignatureParts {
    pub r: String,
    pub s: String,
    pub v: u8,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ArbiterSignatureBundle {
    pub arbiter_address: String,
    pub arbiter_pubkey: String,
    pub message: String,
    pub signature_hex: String,
    pub r: String,
    pub s: String,
    pub v: u8,
}

#[derive(Clone)]
pub struct ArbiterSigner {
    signing_key: SigningKey,
    pubkey_hex: String,
    address_hex: String,
}

fn strip_0x(s: &str) -> &str {
    let t = s.trim();
    t.strip_prefix("0x")
        .or_else(|| t.strip_prefix("0X"))
        .unwrap_or(t)
}

fn decode_padded_32(hex_str: &str) -> Result<[u8; 32], SecpError> {
    let clean = strip_0x(hex_str);
    if clean.is_empty() || clean.len() > 64 || !clean.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(SecpError::InvalidHex);
    }
    let padded = format!("{:0>64}", clean);
    let vec = hex::decode(padded).map_err(|_| SecpError::InvalidHex)?;
    let mut out = [0u8; 32];
    out.copy_from_slice(&vec);
    Ok(out)
}

pub fn keccak256_bytes(data: &[u8]) -> [u8; 32] {
    let d = Keccak256::digest(data);
    let mut out = [0u8; 32];
    out.copy_from_slice(&d);
    out
}

/// Fair Mahjong Java/JS `hashMessageJavaLength`: prefixes with UTF-16 code unit count (`String.length()`).
pub fn eip191_digest_utf16_len(message: &str) -> [u8; 32] {
    let utf16_len = message.encode_utf16().count();
    let prefix = format!("\x19Ethereum Signed Message:\n{}", utf16_len);
    let mut hasher = Keccak256::new();
    hasher.update(prefix.as_bytes());
    hasher.update(message.as_bytes());
    let d = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&d);
    out
}

/// Standard Ethereum `personal_sign` EIP-191 digest: prefixes with UTF-8 byte length.
pub fn eip191_digest_utf8_len(message: &str) -> [u8; 32] {
    let prefix = format!("\x19Ethereum Signed Message:\n{}", message.len());
    let mut hasher = Keccak256::new();
    hasher.update(prefix.as_bytes());
    hasher.update(message.as_bytes());
    let d = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&d);
    out
}

/// Compute lowercase `0x...` Ethereum address from a 65-byte uncompressed public key (`04 || X || Y`) or 64-byte (`X || Y`).
pub fn pubkey_hex_to_eth_address(pubkey_hex: &str) -> Result<String, SecpError> {
    let clean = strip_0x(pubkey_hex);
    let bytes = hex::decode(clean).map_err(|_| SecpError::InvalidHex)?;
    let xy: &[u8] = if bytes.len() == 65 && bytes[0] == 0x04 {
        &bytes[1..]
    } else if bytes.len() == 64 {
        &bytes[..]
    } else {
        let vk = VerifyingKey::from_sec1_bytes(&bytes).map_err(|_| SecpError::InvalidHex)?;
        let unc = vk.to_encoded_point(false);
        let hash = Keccak256::digest(&unc.as_bytes()[1..]);
        return Ok(format!("0x{}", hex::encode(&hash[12..])));
    };
    let hash = Keccak256::digest(xy);
    Ok(format!("0x{}", hex::encode(&hash[12..])))
}

pub fn recover_pubkey_from_digest(
    digest: &[u8; 32],
    sig_parts: &EthSignatureParts,
) -> Result<(String, String), SecpError> {
    let r = decode_padded_32(&sig_parts.r)?;
    let s = decode_padded_32(&sig_parts.s)?;
    let mut rs = [0u8; 64];
    rs[..32].copy_from_slice(&r);
    rs[32..].copy_from_slice(&s);
    let sig = Signature::from_slice(&rs).map_err(|_| SecpError::InvalidSignature)?;
    let rec_byte = if sig_parts.v >= 27 {
        sig_parts.v - 27
    } else {
        sig_parts.v
    };
    let recid = RecoveryId::from_byte(rec_byte).ok_or(SecpError::InvalidRecoveryId)?;
    let vk = VerifyingKey::recover_from_prehash(digest, &sig, recid)
        .map_err(|_| SecpError::RecoveryFailed)?;
    let unc = vk.to_encoded_point(false);
    let pubkey_hex = format!("0x{}", hex::encode(unc.as_bytes()));
    let hash = Keccak256::digest(&unc.as_bytes()[1..]);
    let address_hex = format!("0x{}", hex::encode(&hash[12..]));
    Ok((pubkey_hex, address_hex))
}

/// Verify a player's `gamePubkey` (or Ethereum `0x...` address) signature over `message`.
/// Accepts both Fair Mahjong's UTF-16 length EIP-191 prefix and standard UTF-8 byte-length EIP-191 prefix.
pub fn verify_player_signature(
    message: &str,
    expected_pubkey_or_address: &str,
    sig_parts: &EthSignatureParts,
) -> bool {
    let exp_clean = strip_0x(expected_pubkey_or_address).to_ascii_lowercase();
    if exp_clean.is_empty() {
        return false;
    }
    let exp_addr = if exp_clean.len() == 40 {
        format!("0x{}", exp_clean)
    } else {
        match pubkey_hex_to_eth_address(expected_pubkey_or_address) {
            Ok(a) => a.to_ascii_lowercase(),
            Err(_) => return false,
        }
    };

    let digests = [
        eip191_digest_utf16_len(message),
        eip191_digest_utf8_len(message),
    ];
    for d in &digests {
        if let Ok((_rec_pub, rec_addr)) = recover_pubkey_from_digest(d, sig_parts) {
            if rec_addr.eq_ignore_ascii_case(&exp_addr) {
                return true;
            }
        }
    }
    false
}

impl ArbiterSigner {
    pub fn generate() -> Self {
        let mut rng = OsRng;
        let sk = SigningKey::random(&mut rng);
        Self::from_signing_key(sk)
    }

    pub fn from_private_key_hex(pk_hex: &str) -> Result<Self, SecpError> {
        let bytes = decode_padded_32(pk_hex)?;
        let sk =
            SigningKey::from_bytes((&bytes).into()).map_err(|_| SecpError::InvalidPrivateKey)?;
        Ok(Self::from_signing_key(sk))
    }

    pub fn load_or_create(
        explicit_env_key: Option<&str>,
        key_file: Option<&str>,
    ) -> Result<Self, SecpError> {
        if let Some(env_pk) = explicit_env_key {
            if !env_pk.trim().is_empty() {
                return Self::from_private_key_hex(env_pk);
            }
        }
        if let Some(path_str) = key_file {
            let path = Path::new(path_str);
            if path.exists() {
                if let Ok(raw) = fs::read_to_string(path) {
                    let trimmed = raw.trim();
                    if let Ok(json) = serde_json::from_str::<serde_json::Value>(trimmed) {
                        if let Some(pk) = json.get("privateKey").and_then(|v| v.as_str()) {
                            return Self::from_private_key_hex(pk);
                        }
                    }
                    return Self::from_private_key_hex(trimmed);
                }
            }
            let generated = Self::generate();
            let payload = serde_json::json!({
                "address": generated.address_hex,
                "publicKey": generated.pubkey_hex,
                "privateKey": format!("0x{}", hex::encode(generated.signing_key.to_bytes())),
            });
            if let Some(parent) = path.parent() {
                let _ = fs::create_dir_all(parent);
            }
            let _ = fs::write(
                path,
                serde_json::to_string_pretty(&payload).unwrap_or_default(),
            );
            return Ok(generated);
        }
        Ok(Self::generate())
    }

    fn from_signing_key(signing_key: SigningKey) -> Self {
        let vk = signing_key.verifying_key();
        let unc = vk.to_encoded_point(false);
        let pubkey_hex = format!("0x{}", hex::encode(unc.as_bytes()));
        let hash = Keccak256::digest(&unc.as_bytes()[1..]);
        let address_hex = format!("0x{}", hex::encode(&hash[12..]));
        Self {
            signing_key,
            pubkey_hex,
            address_hex,
        }
    }

    pub fn pubkey_hex(&self) -> &str {
        &self.pubkey_hex
    }

    pub fn address_hex(&self) -> &str {
        &self.address_hex
    }

    /// Sign a message using standard Ethereum EIP-191 (`\x19Ethereum Signed Message:\n<byte_len><msg>`),
    /// directly verifiable by Solidity `ecrecover` on Arbitrum One and by `ethers.verifyMessage`.
    pub fn sign_eip191(&self, message: &str) -> Result<ArbiterSignatureBundle, SecpError> {
        let digest = eip191_digest_utf8_len(message);
        let (sig, recid) = self
            .signing_key
            .sign_prehash_recoverable(&digest)
            .map_err(|_| SecpError::SignFailed)?;
        let bytes = sig.to_bytes();
        let r_raw = hex::encode(&bytes[..32]);
        let s_raw = hex::encode(&bytes[32..]);
        let v = recid.to_byte() + 27;
        Ok(ArbiterSignatureBundle {
            arbiter_address: self.address_hex.clone(),
            arbiter_pubkey: self.pubkey_hex.clone(),
            message: message.to_string(),
            signature_hex: format!("0x{}{}{:02x}", r_raw, s_raw, v),
            r: format!("0x{}", r_raw),
            s: format!("0x{}", s_raw),
            v,
        })
    }

    /// Helper for tests: sign using Fair Mahjong's UTF-16 length EIP-191 convention (`fastSign`).
    pub fn sign_fast_utf16(&self, message: &str) -> Result<EthSignatureParts, SecpError> {
        let digest = eip191_digest_utf16_len(message);
        let (sig, recid) = self
            .signing_key
            .sign_prehash_recoverable(&digest)
            .map_err(|_| SecpError::SignFailed)?;
        let bytes = sig.to_bytes();
        Ok(EthSignatureParts {
            r: format!("0x{}", hex::encode(&bytes[..32])),
            s: format!("0x{}", hex::encode(&bytes[32..])),
            v: recid.to_byte() + 27,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verifies_non_ascii_utf16_java_length_and_utf8_eip191_signatures() {
        let signer = ArbiterSigner::generate();
        let msg = r#"{"action":"show","rewardDatas":[{"action":"立直","reward":1},{"action":"飘胡","reward":3}]}"#;
        // Note: UTF-16 length != UTF-8 byte length for Chinese/Japanese characters!
        assert_ne!(msg.len(), msg.encode_utf16().count());

        let utf16_sig = signer.sign_fast_utf16(msg).unwrap();
        assert!(verify_player_signature(
            msg,
            signer.pubkey_hex(),
            &utf16_sig
        ));
        assert!(verify_player_signature(
            msg,
            signer.address_hex(),
            &utf16_sig
        ));

        let bundle = signer.sign_eip191(msg).unwrap();
        let utf8_parts = EthSignatureParts {
            r: bundle.r,
            s: bundle.s,
            v: bundle.v,
        };
        assert!(verify_player_signature(
            msg,
            signer.pubkey_hex(),
            &utf8_parts
        ));
    }
}
