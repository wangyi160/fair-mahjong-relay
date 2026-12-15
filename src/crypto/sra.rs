use elliptic_curve::{
    ops::Reduce,
    sec1::{FromEncodedPoint, ToEncodedPoint},
    Field, Group,
};
use p256::{EncodedPoint, ProjectivePoint, Scalar, U256};
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum SraError {
    #[error("invalid NIST P-256 point hex")]
    InvalidPointHex,
    #[error("point is not on NIST P-256 curve")]
    PointNotOnCurve,
    #[error("SRA operation resulted in point at infinity")]
    IdentityPoint,
    #[error("invalid NIST P-256 scalar hex")]
    InvalidScalarHex,
    #[error("SRA scalar cannot be zero mod n")]
    ZeroScalar,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SraKeyPair {
    /// Decryption / peel scalar `k` (`k * d ≡ 1 mod n`), published as `publicKey` (`eccInvKey`) on `show`.
    pub k: String,
    /// Encryption scalar `d` (`eccKey`), kept private during deal.
    pub d: String,
}

fn strip_0x(s: &str) -> &str {
    let t = s.trim();
    t.strip_prefix("0x")
        .or_else(|| t.strip_prefix("0X"))
        .unwrap_or(t)
}

/// Parse an uncompressed (`04...`, 65-byte) or compressed (`02/03...`, 33-byte) NIST P-256 point.
pub fn hex_to_point(point_hex: &str) -> Result<ProjectivePoint, SraError> {
    let clean = strip_0x(point_hex);
    if clean.is_empty() || clean.len() % 2 != 0 {
        return Err(SraError::InvalidPointHex);
    }
    let bytes = hex::decode(clean).map_err(|_| SraError::InvalidPointHex)?;
    let encoded = EncodedPoint::from_bytes(&bytes).map_err(|_| SraError::InvalidPointHex)?;
    let opt_pt: Option<ProjectivePoint> = ProjectivePoint::from_encoded_point(&encoded).into();
    let pt = opt_pt.ok_or(SraError::PointNotOnCurve)?;
    if bool::from(pt.is_identity()) {
        return Err(SraError::IdentityPoint);
    }
    Ok(pt)
}

/// Encode a NIST P-256 point as lowercase 130-char uncompressed SEC1 hex (`04 || x || y`),
/// matching JavaScript `elliptic` `point.encode("hex", false)`.
pub fn point_to_hex(point: &ProjectivePoint) -> Result<String, SraError> {
    if bool::from(point.is_identity()) {
        return Err(SraError::IdentityPoint);
    }
    let affine = point.to_affine();
    let encoded = affine.to_encoded_point(false);
    Ok(hex::encode(encoded.as_bytes()))
}

/// Parse a hex scalar (supports unpadded / odd-length hex emitted by `bn.js` `.toString(16)`).
pub fn parse_scalar_hex(key_hex: &str) -> Result<Scalar, SraError> {
    let clean = strip_0x(key_hex);
    if clean.is_empty() || clean.len() > 64 || !clean.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(SraError::InvalidScalarHex);
    }
    let padded = format!("{:0>64}", clean);
    let bytes = hex::decode(&padded).map_err(|_| SraError::InvalidScalarHex)?;
    let uint = U256::from_be_slice(&bytes);
    let scalar = <Scalar as Reduce<U256>>::reduce(uint);
    if bool::from(scalar.is_zero()) {
        return Err(SraError::ZeroScalar);
    }
    Ok(scalar)
}

/// Commutative SRA encryption / decryption on NIST P-256: `Q = scalar * P`.
pub fn apply_sra_scalar(point_hex: &str, key_hex: &str) -> Result<String, SraError> {
    let pt = hex_to_point(point_hex)?;
    let scalar = parse_scalar_hex(key_hex)?;
    let out = pt * scalar;
    point_to_hex(&out)
}

/// Normalize an uncompressed P-256 point hex to canonical lowercase 130-char hex while validating curve membership.
pub fn canonical_point_hex(point_hex: &str) -> Result<String, SraError> {
    let pt = hex_to_point(point_hex)?;
    point_to_hex(&pt)
}

/// Generate a random NIST P-256 SRA key pair `(k, d)` with `k * d ≡ 1 (mod n)`.
pub fn generate_sra_keypair() -> SraKeyPair {
    let mut rng = OsRng;
    loop {
        let k = Scalar::random(&mut rng);
        if bool::from(k.is_zero()) {
            continue;
        }
        let inv: Option<Scalar> = k.invert().into();
        if let Some(d) = inv {
            return SraKeyPair {
                k: hex::encode(k.to_bytes()),
                d: hex::encode(d.to_bytes()),
            };
        }
    }
}

/// Generate a random valid commitment point on NIST P-256 (for tests & deal simulation).
pub fn random_commitment_point() -> String {
    let mut rng = OsRng;
    loop {
        let s = Scalar::random(&mut rng);
        if bool::from(s.is_zero()) {
            continue;
        }
        let pt = ProjectivePoint::GENERATOR * s;
        if let Ok(h) = point_to_hex(&pt) {
            return h;
        }
    }
}

/// Deterministic scalar-to-point hash helper matching `sra.ts` `mapScalarToPoint` for uint64 inputs.
pub fn map_u64_to_point(m: u64) -> String {
    let be = if m == 0 {
        vec![0u8]
    } else {
        m.to_be_bytes()
            .into_iter()
            .skip_while(|b| *b == 0)
            .collect::<Vec<u8>>()
    };
    let digest = Sha256::digest(&be);
    let mut x = U256::from_be_slice(&digest);
    loop {
        let scalar = <Scalar as Reduce<U256>>::reduce(x);
        if !bool::from(scalar.is_zero()) {
            let pt = ProjectivePoint::GENERATOR * scalar;
            if let Ok(hex_pt) = point_to_hex(&pt) {
                return hex_pt;
            }
        }
        x = x.wrapping_add(&U256::ONE);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn commutative_sra_round_trip_matches_p256() {
        let p1 = generate_sra_keypair();
        let p2 = generate_sra_keypair();
        let commitment = map_u64_to_point(42);

        // Encrypt with d1 then d2
        let enc1 = apply_sra_scalar(&commitment, &p1.d).unwrap();
        let enc12 = apply_sra_scalar(&enc1, &p2.d).unwrap();
        assert_ne!(commitment, enc1);
        assert_ne!(enc1, enc12);

        // Peel P2 first (k2), then P1 (k1) -> recovers commitment
        let peeled_by_p2 = apply_sra_scalar(&enc12, &p2.k).unwrap();
        let rec_by_p1 = apply_sra_scalar(&peeled_by_p2, &p1.k).unwrap();
        assert_eq!(rec_by_p1, commitment);

        // Peel P1 first (k1), then P2 (k2) -> also recovers commitment (commutativity!)
        let peeled_by_p1 = apply_sra_scalar(&enc12, &p1.k).unwrap();
        let rec_by_p2 = apply_sra_scalar(&peeled_by_p1, &p2.k).unwrap();
        assert_eq!(rec_by_p2, commitment);
    }

    #[test]
    fn unpadded_odd_length_bn_js_hex_scalar_parses_cleanly() {
        let commitment = random_commitment_point();
        let res = apply_sra_scalar(&commitment, "a1b2c").unwrap();
        assert_eq!(res.len(), 130);
        assert!(res.starts_with("04"));
    }
}
