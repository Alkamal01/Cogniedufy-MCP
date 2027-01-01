//! Ed25519 keys and signed documents.
//!
//! A [`SignedDocument`] carries a JSON payload, a `kind` naming the payload
//! type, the signer's [`KeyId`] and a base64 (standard alphabet, padded)
//! Ed25519 signature. The signed message is
//!
//! ```text
//! "cogniedufy-signed-v1\n" || JCS({"kind": kind, "payload": payload, "signer": signer})
//! ```
//!
//! so a signature made for one document kind can never be replayed as
//! another (an invite token cannot pass as an admission, for example).

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE, URL_SAFE_NO_PAD};
use ed25519_dalek::{Signature, Signer, Verifier, VerifyingKey};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::fmt;

use crate::canonical::{CanonicalError, to_canonical_bytes};

const SIGNED_DOCUMENT_CONTEXT: &[u8] = b"cogniedufy-signed-v1\n";

/// Errors raised by key handling and signature checks.
#[derive(Debug, thiserror::Error)]
pub enum SignatureError {
    /// The key material is not valid base64 or has the wrong length.
    #[error("invalid key material")]
    InvalidKey,
    /// A key id does not have the `ed25519:<base64url>` shape.
    #[error("invalid key id")]
    InvalidKeyId,
    /// The signature is malformed or does not match.
    #[error("signature verification failed")]
    BadSignature,
    /// The document was signed by another key than expected.
    #[error("unexpected signer")]
    UnexpectedSigner,
    /// The document kind is not the expected one.
    #[error("unexpected document kind")]
    UnexpectedKind,
    /// The payload could not be canonicalised.
    #[error("canonicalisation failed: {0}")]
    Canonical(#[from] CanonicalError),
}

/// Identifier of an Ed25519 public key: `ed25519:` followed by the
/// unpadded base64url encoding of the 32-byte public key. It is
/// self-describing, so verifiers can recover the key from the id; trust is
/// still decided by comparing it to a known key or a trusted-keys list.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct KeyId(pub String);

impl KeyId {
    /// Builds the id of a verifying key.
    pub fn from_verifying_key(key: &VerifyingKey) -> Self {
        KeyId(format!(
            "ed25519:{}",
            URL_SAFE_NO_PAD.encode(key.as_bytes())
        ))
    }

    /// Decodes the public key the id names.
    pub fn verifying_key(&self) -> Result<VerifyingKey, SignatureError> {
        let raw = self
            .0
            .strip_prefix("ed25519:")
            .ok_or(SignatureError::InvalidKeyId)?;
        let bytes = URL_SAFE_NO_PAD
            .decode(raw)
            .map_err(|_| SignatureError::InvalidKeyId)?;
        let bytes: [u8; 32] = bytes.try_into().map_err(|_| SignatureError::InvalidKeyId)?;
        VerifyingKey::from_bytes(&bytes).map_err(|_| SignatureError::InvalidKeyId)
    }

    /// The id as a string slice.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for KeyId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// An Ed25519 signing key (hub key or connector key).
#[derive(Clone)]
pub struct SigningKey {
    inner: ed25519_dalek::SigningKey,
}

impl fmt::Debug for SigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SigningKey")
            .field("key_id", &self.key_id())
            .finish_non_exhaustive()
    }
}

impl SigningKey {
    /// Generates a fresh random key.
    pub fn generate() -> Self {
        let mut seed = [0u8; 32];
        rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut seed);
        Self::from_seed(seed)
    }

    /// Builds a key from its 32-byte seed.
    pub fn from_seed(seed: [u8; 32]) -> Self {
        SigningKey {
            inner: ed25519_dalek::SigningKey::from_bytes(&seed),
        }
    }

    /// Parses a 32-byte seed encoded in standard or URL-safe base64, with or
    /// without padding (the format of `COGNIEDUFY_HUB_SIGNING_KEY`).
    pub fn from_base64(encoded: &str) -> Result<Self, SignatureError> {
        let encoded = encoded.trim();
        let bytes = STANDARD
            .decode(encoded)
            .or_else(|_| URL_SAFE.decode(encoded))
            .or_else(|_| URL_SAFE_NO_PAD.decode(encoded))
            .or_else(|_| base64::engine::general_purpose::STANDARD_NO_PAD.decode(encoded))
            .map_err(|_| SignatureError::InvalidKey)?;
        let seed: [u8; 32] = bytes.try_into().map_err(|_| SignatureError::InvalidKey)?;
        Ok(Self::from_seed(seed))
    }

    /// Reads the seed from an environment variable.
    pub fn from_env(var: &str) -> Result<Self, SignatureError> {
        let value = std::env::var(var).map_err(|_| SignatureError::InvalidKey)?;
        Self::from_base64(&value)
    }

    /// The seed in standard base64, for provisioning.
    pub fn to_base64(&self) -> String {
        STANDARD.encode(self.inner.to_bytes())
    }

    /// The public half.
    pub fn verifying_key(&self) -> VerifyingKey {
        self.inner.verifying_key()
    }

    /// The id of the public half.
    pub fn key_id(&self) -> KeyId {
        KeyId::from_verifying_key(&self.verifying_key())
    }

    /// Signs raw bytes.
    pub fn sign_bytes(&self, message: &[u8]) -> [u8; 64] {
        self.inner.sign(message).to_bytes()
    }

    /// Signs a payload into a [`SignedDocument`].
    pub fn sign<T: Signable>(&self, payload: T) -> Result<SignedDocument<T>, SignatureError> {
        let signer = self.key_id();
        let message = signed_message(T::KIND, &payload, &signer)?;
        let signature = STANDARD.encode(self.sign_bytes(&message));
        Ok(SignedDocument {
            kind: T::KIND.to_owned(),
            payload,
            signer,
            signature,
        })
    }
}

/// Verifies a raw Ed25519 signature.
pub fn verify_bytes(
    key: &VerifyingKey,
    message: &[u8],
    signature: &[u8],
) -> Result<(), SignatureError> {
    let signature: [u8; 64] = signature
        .try_into()
        .map_err(|_| SignatureError::BadSignature)?;
    key.verify(message, &Signature::from_bytes(&signature))
        .map_err(|_| SignatureError::BadSignature)
}

/// A payload type that can be signed. `KIND` is bound into the signature.
pub trait Signable: Serialize {
    /// Stable name of the document type, e.g. `member_list`.
    const KIND: &'static str;
}

/// A JSON payload with an Ed25519 signature.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct SignedDocument<T> {
    /// Document type, equal to `T::KIND`.
    pub kind: String,
    /// The signed data.
    pub payload: T,
    /// Key that produced the signature.
    pub signer: KeyId,
    /// Base64 (standard, padded) Ed25519 signature.
    pub signature: String,
}

fn signed_message<T: Serialize>(
    kind: &str,
    payload: &T,
    signer: &KeyId,
) -> Result<Vec<u8>, SignatureError> {
    let body = json!({ "kind": kind, "payload": serde_json::to_value(payload).map_err(CanonicalError::from)?, "signer": signer });
    let mut message = SIGNED_DOCUMENT_CONTEXT.to_vec();
    message.extend(to_canonical_bytes(&body)?);
    Ok(message)
}

impl<T: Signable> SignedDocument<T> {
    /// Checks the kind and the signature against the key the document names.
    /// This proves integrity only; callers must still decide whether the
    /// signer is trusted (use [`SignedDocument::verify_with`] for a known key).
    pub fn verify_self_signed(&self) -> Result<VerifyingKey, SignatureError> {
        if self.kind != T::KIND {
            return Err(SignatureError::UnexpectedKind);
        }
        let key = self.signer.verifying_key()?;
        let signature = STANDARD
            .decode(&self.signature)
            .map_err(|_| SignatureError::BadSignature)?;
        let message = signed_message(&self.kind, &self.payload, &self.signer)?;
        verify_bytes(&key, &message, &signature)?;
        Ok(key)
    }

    /// Verifies that `key` signed this document.
    pub fn verify_with(&self, key: &VerifyingKey) -> Result<(), SignatureError> {
        if self.signer != KeyId::from_verifying_key(key) {
            return Err(SignatureError::UnexpectedSigner);
        }
        self.verify_self_signed().map(|_| ())
    }

    /// SHA-256 (hex) of the canonical JSON of the whole signed document.
    /// Used as the HTTP ETag and as the digest recorded in indexes.
    pub fn digest(&self) -> Result<String, SignatureError> {
        Ok(sha256_hex(&to_canonical_bytes(self)?))
    }
}

impl<T: Signable + DeserializeOwned> SignedDocument<T> {
    /// Parses and verifies a document against a known key in one step.
    pub fn from_json_verified(bytes: &[u8], key: &VerifyingKey) -> Result<Self, SignatureError> {
        let doc: Self =
            serde_json::from_slice(bytes).map_err(|e| SignatureError::Canonical(e.into()))?;
        doc.verify_with(key)?;
        Ok(doc)
    }
}

/// Lowercase hex SHA-256.
pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
    struct Note {
        text: String,
        n: u32,
    }
    impl Signable for Note {
        const KIND: &'static str = "note";
    }
    #[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
    struct Other {
        text: String,
        n: u32,
    }
    impl Signable for Other {
        const KIND: &'static str = "other";
    }

    #[test]
    fn sign_and_verify_roundtrip() {
        let key = SigningKey::generate();
        let doc = key
            .sign(Note {
                text: "hi".into(),
                n: 1,
            })
            .unwrap();
        doc.verify_with(&key.verifying_key()).unwrap();
        let json = serde_json::to_vec(&doc).unwrap();
        let back = SignedDocument::<Note>::from_json_verified(&json, &key.verifying_key()).unwrap();
        assert_eq!(back, doc);
    }

    #[test]
    fn tampered_payload_is_rejected() {
        let key = SigningKey::generate();
        let mut doc = key
            .sign(Note {
                text: "hi".into(),
                n: 1,
            })
            .unwrap();
        doc.payload.n = 2;
        assert!(matches!(
            doc.verify_with(&key.verifying_key()),
            Err(SignatureError::BadSignature)
        ));
    }

    #[test]
    fn other_signer_is_rejected() {
        let key = SigningKey::generate();
        let other = SigningKey::generate();
        let doc = key
            .sign(Note {
                text: "hi".into(),
                n: 1,
            })
            .unwrap();
        assert!(matches!(
            doc.verify_with(&other.verifying_key()),
            Err(SignatureError::UnexpectedSigner)
        ));
        // Swapping the signer field to the other key breaks the signature.
        let mut forged = doc.clone();
        forged.signer = other.key_id();
        assert!(forged.verify_with(&other.verifying_key()).is_err());
    }

    #[test]
    fn kind_is_bound_into_signature() {
        let key = SigningKey::generate();
        let doc = key
            .sign(Note {
                text: "hi".into(),
                n: 1,
            })
            .unwrap();
        let recast = SignedDocument::<Other> {
            kind: "other".into(),
            payload: Other {
                text: "hi".into(),
                n: 1,
            },
            signer: doc.signer.clone(),
            signature: doc.signature.clone(),
        };
        assert!(recast.verify_with(&key.verifying_key()).is_err());
    }

    #[test]
    fn key_loading_formats() {
        let key = SigningKey::generate();
        let b64 = key.to_base64();
        assert_eq!(
            SigningKey::from_base64(&b64).unwrap().key_id(),
            key.key_id()
        );
        let url = URL_SAFE_NO_PAD.encode(key.inner.to_bytes());
        assert_eq!(
            SigningKey::from_base64(&url).unwrap().key_id(),
            key.key_id()
        );
        assert!(SigningKey::from_base64("c2hvcnQ=").is_err());
        assert_eq!(key.key_id().verifying_key().unwrap(), key.verifying_key());
    }
}
