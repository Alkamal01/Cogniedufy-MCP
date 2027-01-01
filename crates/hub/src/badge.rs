//! Open Badges 3.0 credentials (W3C VC Data Model 2.0, `OpenBadgeCredential`).
//!
//! Proof format: **Data Integrity `eddsa-jcs-2022`**. The connector that
//! observed the achievement issues the credential with its Ed25519 key; the
//! issuer and verification method are the `did:key` of that key. Per the
//! cryptosuite:
//!
//! ```text
//! proofConfig  = proof without proofValue, plus the document's @context
//! hashData     = SHA-256(JCS(proofConfig)) || SHA-256(JCS(document without proof))
//! proofValue   = "z" + base58btc(Ed25519(hashData))
//! ```
//!
//! The learner keeps the credential in their own storage. The institution
//! accepts it only when the signing key is in its hub-signed
//! [`TrustedConnectorKeys`] list ([`verify_badge`]).

use chrono::{DateTime, SecondsFormat, Utc};
use ed25519_dalek::VerifyingKey;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::canonical::{CanonicalError, canonical_value};
use crate::model::{BADGE_POLICY_VERSION, BadgeKind, TrustedConnectorKeys};
use crate::signing::{KeyId, SigningKey, verify_bytes};

/// W3C VC 2.0 context.
pub const VC_CONTEXT_V2: &str = "https://www.w3.org/ns/credentials/v2";
/// Open Badges 3.0 context.
pub const OB_CONTEXT_V3: &str = "https://purl.imsglobal.org/spec/ob/v3p0/context-3.0.3.json";
/// Cryptosuite name.
pub const CRYPTOSUITE: &str = "eddsa-jcs-2022";

/// Errors raised by badge issue or verification.
#[derive(Debug, thiserror::Error)]
pub enum BadgeError {
    /// The credential JSON does not have the expected shape.
    #[error("malformed credential: {0}")]
    Malformed(&'static str),
    /// Canonicalisation failed.
    #[error("canonicalisation: {0}")]
    Canonical(#[from] CanonicalError),
    /// JSON error.
    #[error("json: {0}")]
    Json(#[from] serde_json::Error),
    /// The proof does not verify.
    #[error("bad proof")]
    BadProof,
    /// The key is not in the trusted list.
    #[error("untrusted issuer key")]
    UntrustedKey,
    /// Not yet valid or past `validUntil`.
    #[error("not valid at this time")]
    NotValidNow,
}

/// What the connector asserts when issuing a badge.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct BadgeClaim {
    /// Institution id.
    pub institution_id: String,
    /// Institution display name (issuer profile name).
    pub institution_name: String,
    /// Learner member id at the institution.
    pub member_id: String,
    /// Kind.
    pub kind: BadgeKind,
    /// Retention days for retention badges.
    #[serde(default)]
    pub retention_days: u32,
    /// Concept for mastery and retention badges.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub concept_id: Option<String>,
    /// Achievement label (concept label or formation name).
    pub label: String,
    /// Formation.
    pub formation_id: String,
    /// Formation version.
    pub formation_version: u64,
    /// Achievement time.
    pub achieved_at: DateTime<Utc>,
    /// Evidence identifiers (attempt ids), never answers.
    #[serde(default)]
    pub evidence: Vec<BadgeEvidence>,
}

/// One piece of evidence (identifiers only).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct BadgeEvidence {
    /// Attempt id in the learner's storage.
    pub attempt_id: String,
    /// Concept.
    pub concept_id: String,
    /// Evaluation time.
    pub evaluated_at: DateTime<Utc>,
    /// Evaluation method.
    pub evaluation_method: String,
}

/// An OpenBadgeCredential as JSON. Kept as a [`Value`] so that fields added
/// by other tools survive and verification covers exactly what was signed.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct BadgeCredential(pub Value);

/// Result of a successful verification.
#[derive(Clone, Debug, PartialEq)]
pub struct VerifiedBadge {
    /// Signing connector key.
    pub issuer_key: KeyId,
    /// Credential id.
    pub id: String,
    /// Achievement id.
    pub achievement_id: String,
    /// Subject id (`urn:cogniedufy:member:<institution>:<member>`).
    pub subject_id: String,
}

/// Encodes an Ed25519 key as `did:key` (multicodec `0xed01`, base58btc).
pub fn did_key(key: &VerifyingKey) -> String {
    let mut bytes = vec![0xed, 0x01];
    bytes.extend_from_slice(key.as_bytes());
    format!("did:key:z{}", base58_encode(&bytes))
}

/// Decodes a `did:key` (optionally with a `#fragment`) to an Ed25519 key.
pub fn did_key_to_verifying_key(did: &str) -> Result<VerifyingKey, BadgeError> {
    let did = did.split('#').next().unwrap_or(did);
    let encoded = did
        .strip_prefix("did:key:z")
        .ok_or(BadgeError::Malformed("verification method is not did:key"))?;
    let bytes = base58_decode(encoded).ok_or(BadgeError::Malformed("bad base58"))?;
    if bytes.len() != 34 || bytes[0] != 0xed || bytes[1] != 0x01 {
        return Err(BadgeError::Malformed("not an ed25519 did:key"));
    }
    let raw: [u8; 32] = bytes[2..]
        .try_into()
        .map_err(|_| BadgeError::Malformed("key length"))?;
    VerifyingKey::from_bytes(&raw).map_err(|_| BadgeError::Malformed("invalid key"))
}

fn achievement_id(claim: &BadgeClaim) -> String {
    let kind = match claim.kind {
        BadgeKind::Mastery => "mastery".to_owned(),
        BadgeKind::FormationCompleted => "formation_completed".to_owned(),
        BadgeKind::Retention => format!("retention-{}d", claim.retention_days),
    };
    let mut id = format!(
        "urn:cogniedufy:achievement:{}:{}:{}:{}",
        claim.institution_id, claim.formation_id, claim.formation_version, kind
    );
    if let Some(concept) = &claim.concept_id {
        id.push(':');
        id.push_str(concept);
    }
    id
}

fn rfc3339(t: DateTime<Utc>) -> String {
    t.to_rfc3339_opts(SecondsFormat::Secs, true)
}

/// Issues a signed OpenBadgeCredential for `claim` with the connector key.
pub fn issue_badge(
    key: &SigningKey,
    claim: &BadgeClaim,
    now: DateTime<Utc>,
) -> Result<BadgeCredential, BadgeError> {
    let did = did_key(&key.verifying_key());
    let (criteria, achievement_type) = match claim.kind {
        BadgeKind::Mastery => (
            "Passed the mastery challenge of this concept.".to_owned(),
            "Competency",
        ),
        BadgeKind::FormationCompleted => (
            "Mastered every concept of this formation version.".to_owned(),
            "Course",
        ),
        BadgeKind::Retention => (
            format!(
                "Kept succeeding on this concept over {} days of spaced reviews.",
                claim.retention_days
            ),
            "ext:Retention",
        ),
    };
    let evidence: Vec<Value> = claim
        .evidence
        .iter()
        .map(|e| {
            json!({
                "id": format!("urn:cogniedufy:attempt:{}", e.attempt_id),
                "type": ["Evidence"],
                "name": "Evaluated attempt",
                "narrative": format!("Concept {} evaluated at {} by {}.", e.concept_id, rfc3339(e.evaluated_at), e.evaluation_method),
            })
        })
        .collect();
    let mut document = json!({
        "@context": [VC_CONTEXT_V2, OB_CONTEXT_V3],
        "id": format!("urn:uuid:{}", uuid::Uuid::new_v4()),
        "type": ["VerifiableCredential", "OpenBadgeCredential"],
        "issuer": {
            "id": did,
            "type": ["Profile"],
            "name": claim.institution_name,
        },
        "validFrom": rfc3339(claim.achieved_at),
        "name": claim.label,
        "credentialSubject": {
            "id": format!("urn:cogniedufy:member:{}:{}", claim.institution_id, claim.member_id),
            "type": ["AchievementSubject"],
            "achievement": {
                "id": achievement_id(claim),
                "type": ["Achievement"],
                "achievementType": achievement_type,
                "name": claim.label,
                "description": format!("{} ({})", claim.label, BADGE_POLICY_VERSION),
                "criteria": { "narrative": criteria },
                "tag": [BADGE_POLICY_VERSION],
            },
        },
        "evidence": evidence,
    });
    let proof_config = json!({
        "@context": document["@context"].clone(),
        "type": "DataIntegrityProof",
        "cryptosuite": CRYPTOSUITE,
        "created": rfc3339(now),
        "verificationMethod": format!("{did}#{}", did.trim_start_matches("did:key:")),
        "proofPurpose": "assertionMethod",
    });
    let hash = hash_data(&proof_config, &document)?;
    let signature = key.sign_bytes(&hash);
    let mut proof = proof_config;
    if let Value::Object(map) = &mut proof {
        map.remove("@context");
        map.insert(
            "proofValue".into(),
            Value::String(format!("z{}", base58_encode(&signature))),
        );
    }
    document["proof"] = proof;
    Ok(BadgeCredential(document))
}

fn hash_data(proof_config: &Value, document: &Value) -> Result<Vec<u8>, BadgeError> {
    let mut out = Sha256::digest(canonical_value(proof_config)?).to_vec();
    out.extend_from_slice(&Sha256::digest(canonical_value(document)?));
    Ok(out)
}

/// Verifies the `eddsa-jcs-2022` proof only (no trust decision). Returns
/// the key that signed.
pub fn verify_badge_proof(credential: &BadgeCredential) -> Result<VerifyingKey, BadgeError> {
    let Value::Object(map) = &credential.0 else {
        return Err(BadgeError::Malformed("not an object"));
    };
    let types = map
        .get("type")
        .and_then(Value::as_array)
        .ok_or(BadgeError::Malformed("type"))?;
    if !types.iter().any(|t| t == "OpenBadgeCredential") {
        return Err(BadgeError::Malformed("not an OpenBadgeCredential"));
    }
    let proof = map
        .get("proof")
        .and_then(Value::as_object)
        .ok_or(BadgeError::Malformed("proof"))?;
    if proof.get("type").and_then(Value::as_str) != Some("DataIntegrityProof")
        || proof.get("cryptosuite").and_then(Value::as_str) != Some(CRYPTOSUITE)
        || proof.get("proofPurpose").and_then(Value::as_str) != Some("assertionMethod")
    {
        return Err(BadgeError::Malformed("unsupported proof"));
    }
    let method = proof
        .get("verificationMethod")
        .and_then(Value::as_str)
        .ok_or(BadgeError::Malformed("verificationMethod"))?;
    let key = did_key_to_verifying_key(method)?;
    // The issuer must be the same did:key as the verification method.
    let issuer = map
        .get("issuer")
        .and_then(|i| i.get("id").and_then(Value::as_str).or_else(|| i.as_str()))
        .ok_or(BadgeError::Malformed("issuer"))?;
    if issuer != method.split('#').next().unwrap_or_default() {
        return Err(BadgeError::Malformed(
            "issuer does not match verification method",
        ));
    }
    let proof_value = proof
        .get("proofValue")
        .and_then(Value::as_str)
        .and_then(|v| v.strip_prefix('z'))
        .ok_or(BadgeError::Malformed("proofValue"))?;
    let signature =
        base58_decode(proof_value).ok_or(BadgeError::Malformed("proofValue encoding"))?;
    let mut document = map.clone();
    document.remove("proof");
    let document = Value::Object(document);
    let mut proof_config = proof.clone();
    proof_config.remove("proofValue");
    proof_config.insert(
        "@context".into(),
        document
            .get("@context")
            .cloned()
            .ok_or(BadgeError::Malformed("@context"))?,
    );
    let hash = hash_data(&Value::Object(proof_config), &document)?;
    verify_bytes(&key, &hash, &signature).map_err(|_| BadgeError::BadProof)?;
    Ok(key)
}

/// Verifies a badge for the institution: valid proof, signing key in the
/// trusted connector keys at `now`, within `validFrom`/`validUntil`, and the
/// subject belongs to the same institution.
pub fn verify_badge(
    credential: &BadgeCredential,
    trusted: &TrustedConnectorKeys,
    now: DateTime<Utc>,
) -> Result<VerifiedBadge, BadgeError> {
    let key = verify_badge_proof(credential)?;
    let key_id = KeyId::from_verifying_key(&key);
    if !trusted.trusts(&key_id, now) {
        return Err(BadgeError::UntrustedKey);
    }
    let doc = &credential.0;
    let parse = |field: &str| -> Result<Option<DateTime<Utc>>, BadgeError> {
        match doc.get(field).and_then(Value::as_str) {
            None => Ok(None),
            Some(s) => DateTime::parse_from_rfc3339(s)
                .map(|t| Some(t.with_timezone(&Utc)))
                .map_err(|_| BadgeError::Malformed("date")),
        }
    };
    if parse("validFrom")?.is_some_and(|t| t > now)
        || parse("validUntil")?.is_some_and(|t| t <= now)
    {
        return Err(BadgeError::NotValidNow);
    }
    let subject = &doc["credentialSubject"];
    let subject_id = subject["id"]
        .as_str()
        .ok_or(BadgeError::Malformed("credentialSubject.id"))?;
    let prefix = format!("urn:cogniedufy:member:{}:", trusted.institution_id);
    if !subject_id.starts_with(&prefix) {
        return Err(BadgeError::Malformed(
            "subject belongs to another institution",
        ));
    }
    Ok(VerifiedBadge {
        issuer_key: key_id,
        id: doc["id"].as_str().unwrap_or_default().to_owned(),
        achievement_id: subject["achievement"]["id"]
            .as_str()
            .unwrap_or_default()
            .to_owned(),
        subject_id: subject_id.to_owned(),
    })
}

const BASE58_ALPHABET: &[u8; 58] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

/// Bitcoin base58 encoding.
pub fn base58_encode(input: &[u8]) -> String {
    let zeros = input.iter().take_while(|&&b| b == 0).count();
    let mut digits: Vec<u8> = Vec::with_capacity(input.len() * 138 / 100 + 1);
    for &byte in &input[zeros..] {
        let mut carry = byte as u32;
        for d in digits.iter_mut() {
            carry += (*d as u32) << 8;
            *d = (carry % 58) as u8;
            carry /= 58;
        }
        while carry > 0 {
            digits.push((carry % 58) as u8);
            carry /= 58;
        }
    }
    let mut out = String::with_capacity(zeros + digits.len());
    out.extend(std::iter::repeat_n('1', zeros));
    out.extend(
        digits
            .iter()
            .rev()
            .map(|&d| BASE58_ALPHABET[d as usize] as char),
    );
    out
}

/// Bitcoin base58 decoding.
pub fn base58_decode(input: &str) -> Option<Vec<u8>> {
    let zeros = input.bytes().take_while(|&b| b == b'1').count();
    let mut bytes: Vec<u8> = Vec::with_capacity(input.len());
    for c in input.bytes().skip(zeros) {
        let mut carry = BASE58_ALPHABET.iter().position(|&a| a == c)? as u32;
        for b in bytes.iter_mut() {
            carry += (*b as u32) * 58;
            *b = (carry & 0xff) as u8;
            carry >>= 8;
        }
        while carry > 0 {
            bytes.push((carry & 0xff) as u8);
            carry >>= 8;
        }
    }
    let mut out = vec![0u8; zeros];
    out.extend(bytes.iter().rev());
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::TrustedKey;

    fn claim(now: DateTime<Utc>) -> BadgeClaim {
        BadgeClaim {
            institution_id: "inst".into(),
            institution_name: "Institute".into(),
            member_id: "m_1".into(),
            kind: BadgeKind::Mastery,
            retention_days: 0,
            concept_id: Some("fractions".into()),
            label: "Fractions".into(),
            formation_id: "math".into(),
            formation_version: 1,
            achieved_at: now - chrono::Duration::hours(1),
            evidence: vec![BadgeEvidence {
                attempt_id: "a1".into(),
                concept_id: "fractions".into(),
                evaluated_at: now - chrono::Duration::hours(1),
                evaluation_method: "rubric".into(),
            }],
        }
    }

    fn trusted(keys: &[&SigningKey], now: DateTime<Utc>) -> TrustedConnectorKeys {
        TrustedConnectorKeys {
            institution_id: "inst".into(),
            version: 1,
            issued_at: now,
            keys: keys
                .iter()
                .map(|k| TrustedKey {
                    key_id: k.key_id(),
                    label: "connector".into(),
                    added_at: now,
                    expires_at: None,
                })
                .collect(),
        }
    }

    #[test]
    fn base58_roundtrip() {
        for input in [&b""[..], b"\0\0abc", b"hello world", &[0xff; 40]] {
            assert_eq!(base58_decode(&base58_encode(input)).unwrap(), input);
        }
        assert_eq!(base58_encode(b"hello world"), "StV1DL6CwTryKyV");
    }

    #[test]
    fn did_key_roundtrip() {
        let key = SigningKey::generate();
        let did = did_key(&key.verifying_key());
        assert!(did.starts_with("did:key:z6Mk"));
        assert_eq!(did_key_to_verifying_key(&did).unwrap(), key.verifying_key());
    }

    #[test]
    fn issue_and_verify() {
        let now = Utc::now();
        let connector = SigningKey::generate();
        let badge = issue_badge(&connector, &claim(now), now).unwrap();
        assert_eq!(badge.0["type"][1], "OpenBadgeCredential");
        assert_eq!(badge.0["proof"]["cryptosuite"], CRYPTOSUITE);
        let verified = verify_badge(&badge, &trusted(&[&connector], now), now).unwrap();
        assert_eq!(verified.issuer_key, connector.key_id());
        assert_eq!(verified.subject_id, "urn:cogniedufy:member:inst:m_1");
        // Survives a JSON round trip with reordered keys.
        let text = serde_json::to_string(&badge).unwrap();
        let back: BadgeCredential = serde_json::from_str(&text).unwrap();
        verify_badge(&back, &trusted(&[&connector], now), now).unwrap();
    }

    #[test]
    fn untrusted_connector_key_is_rejected() {
        let now = Utc::now();
        let connector = SigningKey::generate();
        let other = SigningKey::generate();
        let badge = issue_badge(&connector, &claim(now), now).unwrap();
        assert!(matches!(
            verify_badge(&badge, &trusted(&[&other], now), now),
            Err(BadgeError::UntrustedKey)
        ));
        // Expired trust is not trust.
        let mut list = trusted(&[&connector], now);
        list.keys[0].expires_at = Some(now - chrono::Duration::seconds(1));
        assert!(matches!(
            verify_badge(&badge, &list, now),
            Err(BadgeError::UntrustedKey)
        ));
    }

    #[test]
    fn tampered_badge_is_rejected() {
        let now = Utc::now();
        let connector = SigningKey::generate();
        let mut badge = issue_badge(&connector, &claim(now), now).unwrap();
        badge.0["credentialSubject"]["id"] = json!("urn:cogniedufy:member:inst:m_2");
        assert!(matches!(
            verify_badge(&badge, &trusted(&[&connector], now), now),
            Err(BadgeError::BadProof)
        ));
    }

    #[test]
    fn swapped_issuer_is_rejected() {
        let now = Utc::now();
        let connector = SigningKey::generate();
        let attacker = SigningKey::generate();
        let mut badge = issue_badge(&attacker, &claim(now), now).unwrap();
        // Claim a trusted issuer while keeping the attacker's proof.
        badge.0["issuer"]["id"] = json!(did_key(&connector.verifying_key()));
        assert!(verify_badge(&badge, &trusted(&[&connector], now), now).is_err());
    }
}
