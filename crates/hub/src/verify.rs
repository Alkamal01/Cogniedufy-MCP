//! Offline checks the connector (and the hub) run on signed hub files.
//!
//! The connector pins the hub's public key (from institution configuration
//! or `GET /v1/hub-key` on first contact) and verifies every file against
//! it. None of these functions touch the network.

use chrono::{DateTime, Utc};
use ed25519_dalek::VerifyingKey;

use crate::model::{
    Admission, Catalogue, CollectiveWeights, EnrollmentPolicy, FormationVersion, Identity,
    InviteToken, Member, MemberList, ProgressReport, TrustedConnectorKeys,
};
use crate::rbac::Role;
use crate::signing::{SignatureError, SignedDocument, SigningKey};

/// Why a signed hub file was rejected.
#[derive(Debug, thiserror::Error)]
pub enum VerifyError {
    /// Signature, signer or kind mismatch.
    #[error("signature: {0}")]
    Signature(#[from] SignatureError),
    /// Member list older than one already accepted.
    #[error("member list version {got} is older than last seen {last_seen}")]
    Rollback {
        /// Version presented.
        got: u64,
        /// Highest version accepted before.
        last_seen: u64,
    },
    /// Past its expiry.
    #[error("expired")]
    Expired,
    /// Belongs to another institution.
    #[error("wrong institution")]
    WrongInstitution,
    /// Issued for another member or cohort.
    #[error("not valid for this member or cohort")]
    WrongSubject,
    /// The connector key is not in the trusted-keys list.
    #[error("untrusted connector key")]
    UntrustedKey,
}

/// Verifies a member list against the hub key, its expiry, and the highest
/// version the caller accepted before (`last_seen`). Equal versions are
/// accepted (re-fetch of the same list); lower ones are a rollback.
pub fn accept_member_list<'a>(
    doc: &'a SignedDocument<MemberList>,
    hub_key: &VerifyingKey,
    last_seen: Option<u64>,
    now: DateTime<Utc>,
) -> Result<&'a MemberList, VerifyError> {
    doc.verify_with(hub_key)?;
    let list = &doc.payload;
    if let Some(last_seen) = last_seen {
        if list.version < last_seen {
            return Err(VerifyError::Rollback {
                got: list.version,
                last_seen,
            });
        }
    }
    if list.expires_at <= now {
        return Err(VerifyError::Expired);
    }
    Ok(list)
}

/// Remembers the highest member list version accepted, so older lists are
/// refused even when correctly signed.
#[derive(Clone, Debug, Default)]
pub struct MemberListTracker {
    last_seen: Option<u64>,
}

impl MemberListTracker {
    /// Starts from a persisted version (or none).
    pub fn new(last_seen: Option<u64>) -> Self {
        MemberListTracker { last_seen }
    }

    /// Highest version accepted so far.
    pub fn last_seen(&self) -> Option<u64> {
        self.last_seen
    }

    /// Verifies and, on success, records the version.
    pub fn accept<'a>(
        &mut self,
        doc: &'a SignedDocument<MemberList>,
        hub_key: &VerifyingKey,
        now: DateTime<Utc>,
    ) -> Result<&'a MemberList, VerifyError> {
        let list = accept_member_list(doc, hub_key, self.last_seen, now)?;
        self.last_seen = Some(self.last_seen.map_or(list.version, |v| v.max(list.version)));
        Ok(list)
    }
}

/// Connector check for an `open` formation: the identity must belong to a
/// listed member holding the learner role. Returns that member.
pub fn open_enrollment_member<'a>(list: &'a MemberList, identity: &Identity) -> Option<&'a Member> {
    list.member_by_identity(identity)
        .filter(|m| m.has_role(Role::Learner))
}

/// Verifies an invite token offline: hub signature, institution, expiry,
/// cohort, and (when the token is bound to a member) the presenting member.
pub fn verify_invite<'a>(
    doc: &'a SignedDocument<InviteToken>,
    hub_key: &VerifyingKey,
    institution_id: &str,
    cohort_id: &str,
    member_id: &str,
    now: DateTime<Utc>,
) -> Result<&'a InviteToken, VerifyError> {
    doc.verify_with(hub_key)?;
    let token = &doc.payload;
    if token.institution_id != institution_id {
        return Err(VerifyError::WrongInstitution);
    }
    if token.expires_at <= now {
        return Err(VerifyError::Expired);
    }
    if token.cohort_id != cohort_id || token.member_id.as_deref().is_some_and(|m| m != member_id) {
        return Err(VerifyError::WrongSubject);
    }
    Ok(token)
}

/// Verifies a signed admission offline.
pub fn verify_admission<'a>(
    doc: &'a SignedDocument<Admission>,
    hub_key: &VerifyingKey,
    institution_id: &str,
    cohort_id: &str,
    member_id: &str,
    now: DateTime<Utc>,
) -> Result<&'a Admission, VerifyError> {
    doc.verify_with(hub_key)?;
    let admission = &doc.payload;
    if admission.institution_id != institution_id {
        return Err(VerifyError::WrongInstitution);
    }
    if admission.expires_at <= now {
        return Err(VerifyError::Expired);
    }
    if admission.cohort_id != cohort_id || admission.member_id != member_id {
        return Err(VerifyError::WrongSubject);
    }
    Ok(admission)
}

/// Verifies the trusted connector keys list against the hub key.
pub fn verify_trusted_keys<'a>(
    doc: &'a SignedDocument<TrustedConnectorKeys>,
    hub_key: &VerifyingKey,
) -> Result<&'a TrustedConnectorKeys, VerifyError> {
    doc.verify_with(hub_key)?;
    Ok(&doc.payload)
}

/// Verifies a catalogue index against the hub key.
pub fn verify_catalogue<'a>(
    doc: &'a SignedDocument<Catalogue>,
    hub_key: &VerifyingKey,
) -> Result<&'a Catalogue, VerifyError> {
    doc.verify_with(hub_key)?;
    Ok(&doc.payload)
}

/// Verifies a formation version file against the hub key.
pub fn verify_formation_version<'a>(
    doc: &'a SignedDocument<FormationVersion>,
    hub_key: &VerifyingKey,
) -> Result<&'a FormationVersion, VerifyError> {
    doc.verify_with(hub_key)?;
    Ok(&doc.payload)
}

/// Verifies a collective weights file against the hub key.
pub fn verify_weights<'a>(
    doc: &'a SignedDocument<CollectiveWeights>,
    hub_key: &VerifyingKey,
) -> Result<&'a CollectiveWeights, VerifyError> {
    doc.verify_with(hub_key)?;
    Ok(&doc.payload)
}

/// Verifies a progress report: signature by its signer, and the signer
/// listed in `trusted` at `now`.
pub fn verify_report<'a>(
    doc: &'a SignedDocument<ProgressReport>,
    trusted: &TrustedConnectorKeys,
    now: DateTime<Utc>,
) -> Result<&'a ProgressReport, VerifyError> {
    doc.verify_self_signed()?;
    if !trusted.trusts(&doc.signer, now) {
        return Err(VerifyError::UntrustedKey);
    }
    if doc.payload.institution_id != trusted.institution_id {
        return Err(VerifyError::WrongInstitution);
    }
    Ok(&doc.payload)
}

/// Connector side: signs a report with the connector key, ready for
/// `POST /v1/reports`.
pub fn sign_report(
    connector_key: &SigningKey,
    report: ProgressReport,
) -> Result<SignedDocument<ProgressReport>, SignatureError> {
    connector_key.sign(report)
}

/// True when the policy requires a hub decision artefact at enrollment.
pub fn policy_requires_artefact(policy: EnrollmentPolicy) -> bool {
    !matches!(policy, EnrollmentPolicy::Open)
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Duration;

    fn list(version: u64, now: DateTime<Utc>) -> MemberList {
        MemberList {
            institution_id: "inst".into(),
            version,
            issued_at: now,
            expires_at: now + Duration::days(30),
            previous_digest: None,
            members: vec![],
        }
    }

    #[test]
    fn member_list_versions_are_monotonic() {
        let hub = SigningKey::generate();
        let now = Utc::now();
        let mut tracker = MemberListTracker::default();
        let v2 = hub.sign(list(2, now)).unwrap();
        let v1 = hub.sign(list(1, now)).unwrap();
        let v3 = hub.sign(list(3, now)).unwrap();
        tracker.accept(&v2, &hub.verifying_key(), now).unwrap();
        tracker.accept(&v2, &hub.verifying_key(), now).unwrap();
        assert!(matches!(
            tracker.accept(&v1, &hub.verifying_key(), now),
            Err(VerifyError::Rollback {
                got: 1,
                last_seen: 2
            })
        ));
        tracker.accept(&v3, &hub.verifying_key(), now).unwrap();
        assert_eq!(tracker.last_seen(), Some(3));
        assert!(matches!(
            tracker.accept(&v2, &hub.verifying_key(), now),
            Err(VerifyError::Rollback { .. })
        ));
    }

    #[test]
    fn expired_or_foreign_member_list_is_rejected() {
        let hub = SigningKey::generate();
        let other = SigningKey::generate();
        let now = Utc::now();
        let doc = hub.sign(list(1, now)).unwrap();
        assert!(matches!(
            accept_member_list(&doc, &hub.verifying_key(), None, now + Duration::days(31)),
            Err(VerifyError::Expired)
        ));
        let forged = other.sign(list(9, now)).unwrap();
        assert!(accept_member_list(&forged, &hub.verifying_key(), None, now).is_err());
    }

    fn token(now: DateTime<Utc>, member: Option<&str>) -> InviteToken {
        InviteToken {
            token_id: "t1".into(),
            institution_id: "inst".into(),
            cohort_id: "c1".into(),
            formation_id: "f1".into(),
            formation_version: 1,
            member_id: member.map(str::to_owned),
            single_use: true,
            issued_by: "m_admin".into(),
            issued_at: now,
            expires_at: now + Duration::days(7),
        }
    }

    #[test]
    fn invite_tokens_verify_offline_and_expire() {
        let hub = SigningKey::generate();
        let now = Utc::now();
        let key = hub.verifying_key();
        let open = hub.sign(token(now, None)).unwrap();
        verify_invite(&open, &key, "inst", "c1", "anyone", now).unwrap();
        assert!(matches!(
            verify_invite(&open, &key, "inst", "c1", "anyone", now + Duration::days(8)),
            Err(VerifyError::Expired)
        ));
        assert!(matches!(
            verify_invite(&open, &key, "inst", "c2", "anyone", now),
            Err(VerifyError::WrongSubject)
        ));
        assert!(matches!(
            verify_invite(&open, &key, "other", "c1", "anyone", now),
            Err(VerifyError::WrongInstitution)
        ));
        let bound = hub.sign(token(now, Some("m1"))).unwrap();
        verify_invite(&bound, &key, "inst", "c1", "m1", now).unwrap();
        assert!(matches!(
            verify_invite(&bound, &key, "inst", "c1", "m2", now),
            Err(VerifyError::WrongSubject)
        ));
        let mut tampered = bound.clone();
        tampered.payload.member_id = Some("m2".into());
        assert!(matches!(
            verify_invite(&tampered, &key, "inst", "c1", "m2", now),
            Err(VerifyError::Signature(_))
        ));
        let forged = SigningKey::generate().sign(token(now, None)).unwrap();
        assert!(verify_invite(&forged, &key, "inst", "c1", "m1", now).is_err());
    }
}
