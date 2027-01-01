//! Sealed tokens: authenticated encryption of small JSON values with a server key.
//!
//! Every value the OAuth layer would normally keep in a table (client
//! registrations, pending authorizations, authorization codes, access and
//! refresh tokens) is instead sealed and handed to the party that needs it.
//!
//! Format: `v1.<kid>.<base64url(nonce || ciphertext)>`
//!
//! * XChaCha20-Poly1305 with a random 24-byte nonce per token.
//! * The associated data is `cogniedufy-seal|v1|<kid>|<purpose>`, so a token
//!   sealed for one purpose (for example an authorization code) fails
//!   authentication when opened for another (for example an access token).
//! * The plaintext is JSON `{"iat": <unix>, "exp": <unix>, "d": <value>}`;
//!   expiry is checked on open.
//! * Key rotation: tokens carry the key id; the current and the previous key
//!   are accepted on open, new tokens are always sealed with the current key.

use std::fmt;
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::{STANDARD_NO_PAD, URL_SAFE_NO_PAD};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use chrono::{DateTime, Utc};
use hmac::{Hmac, Mac};
use rand::RngCore;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use sha2::Sha256;

const VERSION: &str = "v1";
const NONCE_LEN: usize = 24;
const TAG_LEN: usize = 16;
const MAX_KID_LEN: usize = 32;
/// Upper bound on the size of a token accepted by [`SealingKeys::open`].
pub const MAX_TOKEN_LEN: usize = 16 * 1024;

/// What a sealed token is for. Bound into the associated data.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Purpose {
    /// A dynamically registered client; the token is the `client_id`.
    Client,
    /// The provider `state` parameter carrying a pending MCP authorization.
    State,
    /// An MCP authorization code.
    Code,
    /// An MCP access token.
    Access,
    /// An MCP refresh token.
    Refresh,
}

impl Purpose {
    /// Stable label used in the associated data.
    pub fn as_str(self) -> &'static str {
        match self {
            Purpose::Client => "client",
            Purpose::State => "state",
            Purpose::Code => "code",
            Purpose::Access => "access",
            Purpose::Refresh => "refresh",
        }
    }
}

/// A key identifier: 1 to 32 characters from `[A-Za-z0-9_-]`.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct KeyId(String);

impl KeyId {
    /// Validates and wraps a key id.
    pub fn new(kid: impl Into<String>) -> Result<Self, KeyError> {
        let kid = kid.into();
        let valid = !kid.is_empty()
            && kid.len() <= MAX_KID_LEN
            && kid
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
        if valid {
            Ok(KeyId(kid))
        } else {
            Err(KeyError::InvalidKeyId)
        }
    }

    /// The key id as a string.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for KeyId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "KeyId({})", self.0)
    }
}

impl fmt::Display for KeyId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Errors loading sealing keys.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum KeyError {
    /// A key id is empty, too long or contains characters outside `[A-Za-z0-9_-]`.
    #[error("key id must be 1-32 characters of [A-Za-z0-9_-]")]
    InvalidKeyId,
    /// A key is not standard or URL-safe base64 of exactly 32 bytes.
    #[error("sealing key must be base64 of exactly 32 bytes")]
    InvalidKey,
    /// The key list is empty or has more than two entries, or an entry lacks `kid:`.
    #[error("expected \"kid:base64\" or \"kid:base64,previous_kid:base64\"")]
    InvalidFormat,
    /// The current and previous keys share a key id.
    #[error("current and previous key ids must differ")]
    DuplicateKeyId,
}

/// Errors opening a sealed token. Deliberately coarse: callers should not
/// tell clients which check failed beyond "invalid" or "expired".
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum SealError {
    /// Wrong shape, unknown key id, failed authentication (tampered, wrong
    /// key or wrong purpose) or unparsable payload.
    #[error("invalid token")]
    Invalid,
    /// Authentic but past its expiry.
    #[error("expired token")]
    Expired,
    /// The value could not be serialized when sealing.
    #[error("could not serialize value")]
    Serialize,
}

/// The server's sealing keys: a current key and an optional previous key
/// accepted during rotation.
#[derive(Clone)]
pub struct SealingKeys {
    /// Key used to seal new tokens (and accepted on open).
    pub current: (KeyId, [u8; 32]),
    /// Older key still accepted on open, never used to seal.
    pub previous: Option<(KeyId, [u8; 32])>,
}

impl fmt::Debug for SealingKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SealingKeys")
            .field("current", &self.current.0)
            .field("previous", &self.previous.as_ref().map(|p| &p.0))
            .finish_non_exhaustive()
    }
}

#[derive(Serialize)]
struct EnvelopeOut<'a, T> {
    iat: i64,
    exp: i64,
    d: &'a T,
}

#[derive(Deserialize)]
struct EnvelopeIn<T> {
    iat: i64,
    exp: i64,
    d: T,
}

/// An opened token with its issue and expiry times.
#[derive(Debug, Clone)]
pub struct Opened<T> {
    /// The sealed value.
    pub value: T,
    /// When the token was sealed.
    pub issued_at: DateTime<Utc>,
    /// When the token stops being accepted.
    pub expires_at: DateTime<Utc>,
    /// Key id the token was sealed with.
    pub kid: KeyId,
}

impl SealingKeys {
    /// Builds keys from a current key and an optional previous key.
    pub fn new(
        current: (KeyId, [u8; 32]),
        previous: Option<(KeyId, [u8; 32])>,
    ) -> Result<Self, KeyError> {
        if let Some((kid, _)) = &previous
            && *kid == current.0
        {
            return Err(KeyError::DuplicateKeyId);
        }
        Ok(SealingKeys { current, previous })
    }

    /// Parses `"kid1:base64,kid0:base64"`: the first entry is the current key,
    /// the optional second entry the previous key. Keys are 32 bytes in
    /// standard or URL-safe base64, with or without padding.
    pub fn parse(spec: &str) -> Result<Self, KeyError> {
        let entries: Vec<&str> = spec
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .collect();
        if entries.is_empty() || entries.len() > 2 {
            return Err(KeyError::InvalidFormat);
        }
        let parse_entry = |entry: &str| -> Result<(KeyId, [u8; 32]), KeyError> {
            let (kid, key) = entry.split_once(':').ok_or(KeyError::InvalidFormat)?;
            Ok((KeyId::new(kid.trim())?, decode_key(key.trim())?))
        };
        let current = parse_entry(entries[0])?;
        let previous = entries.get(1).map(|e| parse_entry(e)).transpose()?;
        SealingKeys::new(current, previous)
    }

    /// Generates a fresh random key with the given id (for tests and tooling).
    pub fn generate(kid: &str) -> Result<Self, KeyError> {
        let mut key = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut key);
        SealingKeys::new((KeyId::new(kid)?, key), None)
    }

    /// Returns keys where `self.current` becomes the previous key and `next`
    /// the current one.
    pub fn rotate(&self, next: (KeyId, [u8; 32])) -> Result<Self, KeyError> {
        SealingKeys::new(next, Some(self.current.clone()))
    }

    fn key_for(&self, kid: &str) -> Option<(&KeyId, &[u8; 32])> {
        if self.current.0.as_str() == kid {
            return Some((&self.current.0, &self.current.1));
        }
        match &self.previous {
            Some((id, key)) if id.as_str() == kid => Some((id, key)),
            _ => None,
        }
    }

    /// Seals `value` for `purpose`, valid for `ttl` from now.
    pub fn seal<T: Serialize>(
        &self,
        purpose: Purpose,
        value: &T,
        ttl: Duration,
    ) -> Result<String, SealError> {
        self.seal_at(purpose, value, ttl, Utc::now())
    }

    /// Like [`seal`](Self::seal) with an explicit clock value.
    pub fn seal_at<T: Serialize>(
        &self,
        purpose: Purpose,
        value: &T,
        ttl: Duration,
        now: DateTime<Utc>,
    ) -> Result<String, SealError> {
        let iat = now.timestamp();
        let ttl_secs = i64::try_from(ttl.as_secs()).unwrap_or(i64::MAX);
        let exp = iat.saturating_add(ttl_secs);
        let plaintext = serde_json::to_vec(&EnvelopeOut { iat, exp, d: value })
            .map_err(|_| SealError::Serialize)?;
        let (kid, key) = (&self.current.0, &self.current.1);
        let cipher = XChaCha20Poly1305::new(key.into());
        let mut nonce = [0u8; NONCE_LEN];
        rand::rngs::OsRng.fill_bytes(&mut nonce);
        let aad = associated_data(kid.as_str(), purpose);
        let ciphertext = cipher
            .encrypt(
                XNonce::from_slice(&nonce),
                Payload {
                    msg: &plaintext,
                    aad: aad.as_bytes(),
                },
            )
            .map_err(|_| SealError::Serialize)?;
        let mut blob = Vec::with_capacity(NONCE_LEN + ciphertext.len());
        blob.extend_from_slice(&nonce);
        blob.extend_from_slice(&ciphertext);
        Ok(format!(
            "{VERSION}.{}.{}",
            kid.as_str(),
            URL_SAFE_NO_PAD.encode(blob)
        ))
    }

    /// Opens a token sealed for `purpose`, checking authenticity and expiry.
    pub fn open<T: DeserializeOwned>(&self, purpose: Purpose, token: &str) -> Result<T, SealError> {
        self.open_at(purpose, token, Utc::now()).map(|o| o.value)
    }

    /// Like [`open`](Self::open) with an explicit clock value, returning the
    /// token's times as well.
    pub fn open_at<T: DeserializeOwned>(
        &self,
        purpose: Purpose,
        token: &str,
        now: DateTime<Utc>,
    ) -> Result<Opened<T>, SealError> {
        if token.len() > MAX_TOKEN_LEN {
            return Err(SealError::Invalid);
        }
        let mut parts = token.splitn(3, '.');
        let (Some(version), Some(kid), Some(body)) = (parts.next(), parts.next(), parts.next())
        else {
            return Err(SealError::Invalid);
        };
        if version != VERSION {
            return Err(SealError::Invalid);
        }
        let (kid, key) = self.key_for(kid).ok_or(SealError::Invalid)?;
        let blob = URL_SAFE_NO_PAD
            .decode(body)
            .map_err(|_| SealError::Invalid)?;
        if blob.len() < NONCE_LEN + TAG_LEN {
            return Err(SealError::Invalid);
        }
        let (nonce, ciphertext) = blob.split_at(NONCE_LEN);
        let aad = associated_data(kid.as_str(), purpose);
        let plaintext = XChaCha20Poly1305::new(key.into())
            .decrypt(
                XNonce::from_slice(nonce),
                Payload {
                    msg: ciphertext,
                    aad: aad.as_bytes(),
                },
            )
            .map_err(|_| SealError::Invalid)?;
        let envelope: EnvelopeIn<T> =
            serde_json::from_slice(&plaintext).map_err(|_| SealError::Invalid)?;
        if now.timestamp() >= envelope.exp {
            return Err(SealError::Expired);
        }
        let issued_at = DateTime::from_timestamp(envelope.iat, 0).ok_or(SealError::Invalid)?;
        let expires_at = DateTime::from_timestamp(envelope.exp, 0).ok_or(SealError::Invalid)?;
        Ok(Opened {
            value: envelope.d,
            issued_at,
            expires_at,
            kid: kid.clone(),
        })
    }

    /// Computes a base64url HMAC-SHA256 over `label | token` with the key that
    /// sealed `token`, so the MAC stays valid for as long as that key is
    /// accepted. Used to derive client secrets from sealed client ids.
    /// Returns `None` when the token's key id is not known.
    pub(crate) fn derive_for_token(&self, label: &str, token: &str) -> Option<String> {
        let kid = token.split('.').nth(1)?;
        let (_, key) = self.key_for(kid)?;
        // Domain-separate the MAC key from the encryption key.
        let mut mac_key = <Hmac<Sha256> as Mac>::new_from_slice(key).ok()?;
        mac_key.update(b"cogniedufy-derive-key|v1");
        let derived = mac_key.finalize().into_bytes();
        let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(&derived).ok()?;
        mac.update(label.as_bytes());
        mac.update(b"|");
        mac.update(token.as_bytes());
        Some(URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes()))
    }
}

fn associated_data(kid: &str, purpose: Purpose) -> String {
    format!("cogniedufy-seal|{VERSION}|{kid}|{}", purpose.as_str())
}

fn decode_key(text: &str) -> Result<[u8; 32], KeyError> {
    let trimmed = text.trim_end_matches('=');
    let bytes = URL_SAFE_NO_PAD
        .decode(trimmed)
        .or_else(|_| STANDARD_NO_PAD.decode(trimmed))
        .map_err(|_| KeyError::InvalidKey)?;
    bytes.try_into().map_err(|_| KeyError::InvalidKey)
}

/// Constant-time byte comparison.
pub(crate) fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::engine::general_purpose::STANDARD;
    use chrono::TimeDelta;

    #[derive(Debug, Serialize, Deserialize, PartialEq)]
    struct Sample {
        name: String,
        n: u32,
    }

    fn sample() -> Sample {
        Sample {
            name: "ada".into(),
            n: 7,
        }
    }

    fn keys(kid: &str, byte: u8) -> SealingKeys {
        SealingKeys::new((KeyId::new(kid).unwrap(), [byte; 32]), None).unwrap()
    }

    const HOUR: Duration = Duration::from_secs(3600);

    #[test]
    fn round_trip() {
        let k = keys("k1", 1);
        let token = k.seal(Purpose::Access, &sample(), HOUR).unwrap();
        assert!(token.starts_with("v1.k1."));
        let back: Sample = k.open(Purpose::Access, &token).unwrap();
        assert_eq!(back, sample());
    }

    #[test]
    fn nonces_differ() {
        let k = keys("k1", 1);
        let a = k.seal(Purpose::Access, &sample(), HOUR).unwrap();
        let b = k.seal(Purpose::Access, &sample(), HOUR).unwrap();
        assert_ne!(a, b);
    }

    #[test]
    fn tampered_body_is_rejected() {
        let k = keys("k1", 1);
        let token = k.seal(Purpose::Access, &sample(), HOUR).unwrap();
        let (prefix, body) = token.rsplit_once('.').unwrap();
        let mut raw = URL_SAFE_NO_PAD.decode(body).unwrap();
        let last = raw.len() - 1;
        raw[last] ^= 0x01;
        let forged = format!("{prefix}.{}", URL_SAFE_NO_PAD.encode(&raw));
        assert_eq!(
            k.open::<Sample>(Purpose::Access, &forged).unwrap_err(),
            SealError::Invalid
        );
        let mut raw = URL_SAFE_NO_PAD.decode(body).unwrap();
        raw[NONCE_LEN + 2] ^= 0x80;
        let forged = format!("{prefix}.{}", URL_SAFE_NO_PAD.encode(&raw));
        assert_eq!(
            k.open::<Sample>(Purpose::Access, &forged).unwrap_err(),
            SealError::Invalid
        );
    }

    #[test]
    fn garbage_is_rejected() {
        let k = keys("k1", 1);
        for bad in [
            "",
            "v1",
            "v1.k1",
            "v1.k1.",
            "v1.k1.!!!",
            "v2.k1.AAAA",
            "v1.k1.AAAA",
        ] {
            assert_eq!(
                k.open::<Sample>(Purpose::Access, bad).unwrap_err(),
                SealError::Invalid,
                "{bad}"
            );
        }
        let huge = "v1.k1.".to_string() + &"A".repeat(MAX_TOKEN_LEN);
        assert_eq!(
            k.open::<Sample>(Purpose::Access, &huge).unwrap_err(),
            SealError::Invalid
        );
    }

    #[test]
    fn wrong_purpose_is_rejected() {
        let k = keys("k1", 1);
        let code = k.seal(Purpose::Code, &sample(), HOUR).unwrap();
        for p in [
            Purpose::Access,
            Purpose::Refresh,
            Purpose::Client,
            Purpose::State,
        ] {
            assert_eq!(k.open::<Sample>(p, &code).unwrap_err(), SealError::Invalid);
        }
    }

    #[test]
    fn swapping_kid_label_is_rejected() {
        // Same key bytes under two ids: the kid is bound into the AAD.
        let a = keys("a", 9);
        let b = SealingKeys::new(
            (KeyId::new("b").unwrap(), [9; 32]),
            Some((KeyId::new("a").unwrap(), [9; 32])),
        )
        .unwrap();
        let token = a.seal(Purpose::Access, &sample(), HOUR).unwrap();
        let relabelled = token.replacen("v1.a.", "v1.b.", 1);
        assert_eq!(
            b.open::<Sample>(Purpose::Access, &relabelled).unwrap_err(),
            SealError::Invalid
        );
        assert!(b.open::<Sample>(Purpose::Access, &token).is_ok());
    }

    #[test]
    fn expiry_is_checked() {
        let k = keys("k1", 1);
        let now = Utc::now();
        let token = k
            .seal_at(Purpose::Code, &sample(), Duration::from_secs(60), now)
            .unwrap();
        let ok = k
            .open_at::<Sample>(Purpose::Code, &token, now + TimeDelta::seconds(59))
            .unwrap();
        assert_eq!(ok.expires_at.timestamp(), now.timestamp() + 60);
        assert_eq!(
            k.open_at::<Sample>(Purpose::Code, &token, now + TimeDelta::seconds(60))
                .unwrap_err(),
            SealError::Expired
        );
        let zero = k.seal(Purpose::Code, &sample(), Duration::ZERO).unwrap();
        assert_eq!(
            k.open::<Sample>(Purpose::Code, &zero).unwrap_err(),
            SealError::Expired
        );
    }

    #[test]
    fn rotation_accepts_previous_key() {
        let old = keys("k0", 1);
        let token = old.seal(Purpose::Refresh, &sample(), HOUR).unwrap();
        let rotated = old.rotate((KeyId::new("k1").unwrap(), [2; 32])).unwrap();
        let back: Sample = rotated.open(Purpose::Refresh, &token).unwrap();
        assert_eq!(back, sample());
        let fresh = rotated.seal(Purpose::Refresh, &sample(), HOUR).unwrap();
        assert!(fresh.starts_with("v1.k1."));
        // After a second rotation the oldest key is gone.
        let twice = rotated
            .rotate((KeyId::new("k2").unwrap(), [3; 32]))
            .unwrap();
        assert_eq!(
            twice.open::<Sample>(Purpose::Refresh, &token).unwrap_err(),
            SealError::Invalid
        );
        assert!(twice.open::<Sample>(Purpose::Refresh, &fresh).is_ok());
    }

    #[test]
    fn unknown_kid_is_rejected() {
        let a = keys("a", 1);
        let b = keys("b", 1);
        let token = a.seal(Purpose::Access, &sample(), HOUR).unwrap();
        assert_eq!(
            b.open::<Sample>(Purpose::Access, &token).unwrap_err(),
            SealError::Invalid
        );
    }

    #[test]
    fn wrong_key_same_kid_is_rejected() {
        let a = keys("k", 1);
        let b = keys("k", 2);
        let token = a.seal(Purpose::Access, &sample(), HOUR).unwrap();
        assert_eq!(
            b.open::<Sample>(Purpose::Access, &token).unwrap_err(),
            SealError::Invalid
        );
    }

    #[test]
    fn parse_keys() {
        let k1 = STANDARD.encode([1u8; 32]);
        let k0 = URL_SAFE_NO_PAD.encode([0u8; 32]);
        let keys = SealingKeys::parse(&format!("kid1:{k1}, kid0:{k0}")).unwrap();
        assert_eq!(keys.current.0.as_str(), "kid1");
        assert_eq!(keys.current.1, [1u8; 32]);
        let prev = keys.previous.unwrap();
        assert_eq!(prev.0.as_str(), "kid0");
        assert_eq!(prev.1, [0u8; 32]);

        assert!(
            SealingKeys::parse(&format!("only:{k1}"))
                .unwrap()
                .previous
                .is_none()
        );
        assert_eq!(SealingKeys::parse("").unwrap_err(), KeyError::InvalidFormat);
        assert_eq!(
            SealingKeys::parse(&format!("a:{k1},b:{k1},c:{k1}")).unwrap_err(),
            KeyError::InvalidFormat
        );
        assert_eq!(
            SealingKeys::parse(&k1).unwrap_err(),
            KeyError::InvalidFormat
        );
        assert_eq!(
            SealingKeys::parse("a:c2hvcnQ=").unwrap_err(),
            KeyError::InvalidKey
        );
        assert_eq!(
            SealingKeys::parse(&format!("a.b:{k1}")).unwrap_err(),
            KeyError::InvalidKeyId
        );
        assert_eq!(
            SealingKeys::parse(&format!("a:{k1},a:{k0}")).unwrap_err(),
            KeyError::DuplicateKeyId
        );
    }

    #[test]
    fn debug_hides_key_material() {
        let k = keys("k1", 0xAB);
        let text = format!("{k:?}");
        assert!(text.contains("k1"));
        assert!(!text.contains("171"));
    }

    #[test]
    fn derived_mac_follows_sealing_key() {
        let old = keys("k0", 1);
        let token = old.seal(Purpose::Client, &sample(), HOUR).unwrap();
        let mac = old.derive_for_token("secret", &token).unwrap();
        let rotated = old.rotate((KeyId::new("k1").unwrap(), [2; 32])).unwrap();
        assert_eq!(rotated.derive_for_token("secret", &token).unwrap(), mac);
        assert_ne!(old.derive_for_token("other", &token).unwrap(), mac);
        assert!(keys("zz", 1).derive_for_token("secret", &token).is_none());
    }

    #[test]
    fn constant_time_eq() {
        assert!(ct_eq(b"abc", b"abc"));
        assert!(!ct_eq(b"abc", b"abd"));
        assert!(!ct_eq(b"abc", b"ab"));
    }
}
