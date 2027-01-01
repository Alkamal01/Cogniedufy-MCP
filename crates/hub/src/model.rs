//! Domain types shared by the hub and the connector.
//!
//! Every type that the hub publishes or accepts as a signed file implements
//! [`Signable`]. Timestamps are RFC 3339 UTC. Identifiers the hub allocates
//! (member, cohort, inbox item) match `[A-Za-z0-9_-]{1,128}`.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

use crate::rbac::{Permission, Resource, Role, Subject, authorize};
use crate::signing::{KeyId, Signable};

/// Current statistics policy (Go `StatisticsPolicyVersion`).
pub const STATISTICS_POLICY_VERSION: &str = "institution-statistics-v1";
/// Minimum learners per published cell (Go `ProgressMinimumContributors`).
pub const MINIMUM_CONTRIBUTORS: usize = 5;
/// Mastery at or above this is "mastered" (Go `ProgressMasteryThreshold`).
pub const MASTERY_THRESHOLD: f64 = 0.8;
/// Collective weights policy (Go `CollectiveWeightsPolicyVersion`).
pub const COLLECTIVE_WEIGHTS_POLICY_VERSION: &str = "institution-collective-weights-v2";
/// Badge policy (Go `BadgePolicyVersion`).
pub const BADGE_POLICY_VERSION: &str = "institution-badges-v1";

/// How a learner is identified.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Identity {
    /// Phone learners: the storage provider account they signed in with.
    Storage {
        /// `google`, `dropbox` or `microsoft`.
        provider: String,
        /// Stable account id at the provider.
        account_id: String,
    },
    /// Desktop learners: native Nostr key, x-only secp256k1 public key, 64 hex chars.
    Nostr {
        /// Lowercase hex public key.
        pubkey: String,
    },
    /// An Ed25519 key the member signs hub requests with.
    Ed25519 {
        /// The key id.
        key: KeyId,
    },
    /// Pending entry entered by an admin. Replaced by the verified identity
    /// at the member's first sign-in that proves this address.
    Email {
        /// Lowercased address.
        email: String,
    },
    /// Identity asserted by a deployment [`crate::auth::Authenticator`] such
    /// as OIDC (`issuer` + `subject`).
    External {
        /// Issuer, e.g. `https://accounts.google.com`.
        issuer: String,
        /// Subject at the issuer.
        subject: String,
    },
}

impl Identity {
    /// Normalises and validates an identity (lowercase email and hex,
    /// bounded lengths).
    pub fn normalized(&self) -> Result<Identity, &'static str> {
        fn bounded(s: &str) -> Result<(), &'static str> {
            if s.is_empty() || s.len() > 256 || s.chars().any(char::is_control) {
                Err("invalid identity value")
            } else {
                Ok(())
            }
        }
        Ok(match self {
            Identity::Storage {
                provider,
                account_id,
            } => {
                let provider = provider.to_ascii_lowercase();
                if !matches!(provider.as_str(), "google" | "dropbox" | "microsoft") {
                    return Err("unknown storage provider");
                }
                bounded(account_id)?;
                Identity::Storage {
                    provider,
                    account_id: account_id.clone(),
                }
            }
            Identity::Nostr { pubkey } => {
                let pubkey = pubkey.to_ascii_lowercase();
                if pubkey.len() != 64 || !pubkey.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return Err("nostr pubkey must be 64 hex characters");
                }
                Identity::Nostr { pubkey }
            }
            Identity::Ed25519 { key } => {
                key.verifying_key().map_err(|_| "invalid ed25519 key id")?;
                Identity::Ed25519 { key: key.clone() }
            }
            Identity::Email { email } => {
                let email = email.trim().to_lowercase();
                bounded(&email)?;
                let Some((local, domain)) = email.split_once('@') else {
                    return Err("invalid email");
                };
                if local.is_empty() || !domain.contains('.') || email.contains(char::is_whitespace)
                {
                    return Err("invalid email");
                }
                Identity::Email { email }
            }
            Identity::External { issuer, subject } => {
                bounded(issuer)?;
                bounded(subject)?;
                Identity::External {
                    issuer: issuer.clone(),
                    subject: subject.clone(),
                }
            }
        })
    }

    /// True for the pending email form.
    pub fn is_pending(&self) -> bool {
        matches!(self, Identity::Email { .. })
    }
}

/// One member of the institution.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Member {
    /// Stable hub-allocated id (`m_…`).
    pub id: String,
    /// Identities that sign in as this member. Pending emails bind on first
    /// verified sign-in.
    pub identities: Vec<Identity>,
    /// Roles; they combine.
    pub roles: BTreeSet<Role>,
    /// Display name chosen by an admin.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    /// Cohorts a trainer is assigned to.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub assigned_cohorts: Vec<String>,
    /// Formations a pedagogy manager is assigned to.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub assigned_formations: Vec<String>,
    /// When the member was added.
    pub added_at: DateTime<Utc>,
}

impl Member {
    /// Checks `permission` on `resource` with [`crate::rbac::authorize`].
    pub fn authorize(&self, permission: Permission, resource: &Resource<'_>) -> bool {
        let roles = self.roles_vec();
        let subject = Subject {
            member_id: &self.id,
            roles: &roles,
            assigned_cohorts: &self.assigned_cohorts,
            assigned_formations: &self.assigned_formations,
        };
        authorize(subject, permission, resource)
    }

    /// Roles as a vector.
    pub fn roles_vec(&self) -> Vec<Role> {
        self.roles.iter().copied().collect()
    }

    /// True when the member holds `role`.
    pub fn has_role(&self, role: Role) -> bool {
        self.roles.contains(&role)
    }

    /// True when one of the member's identities equals `identity`.
    pub fn matches(&self, identity: &Identity) -> bool {
        self.identities.iter().any(|i| i == identity)
    }
}

/// The signed member list. Consumers must reject a list whose `version` is
/// lower than the last one they accepted, and any expired list.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct MemberList {
    /// Institution id.
    pub institution_id: String,
    /// Strictly increasing on every change or refresh.
    pub version: u64,
    /// Signing time.
    pub issued_at: DateTime<Utc>,
    /// After this time the list must not be trusted.
    pub expires_at: DateTime<Utc>,
    /// Digest of the previous signed list, chaining versions.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_digest: Option<String>,
    /// Members.
    pub members: Vec<Member>,
}

impl Signable for MemberList {
    const KIND: &'static str = "member_list";
}

impl MemberList {
    /// Finds a member by id.
    pub fn member(&self, id: &str) -> Option<&Member> {
        self.members.iter().find(|m| m.id == id)
    }

    /// Finds the member holding `identity`.
    pub fn member_by_identity(&self, identity: &Identity) -> Option<&Member> {
        self.members.iter().find(|m| m.matches(identity))
    }

    /// Members holding the owner role.
    pub fn owners(&self) -> impl Iterator<Item = &Member> {
        self.members.iter().filter(|m| m.has_role(Role::Owner))
    }
}

/// A recorded ownership handover, signed by the current owner's Ed25519
/// member key.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct OwnershipTransfer {
    /// Institution id.
    pub institution_id: String,
    /// Current owner (must be the signer).
    pub from_member: String,
    /// New owner (must already be a member).
    pub to_member: String,
    /// Member list version the owner saw when signing; must be current.
    pub member_list_version: u64,
    /// Signing time.
    pub signed_at: DateTime<Utc>,
}

impl Signable for OwnershipTransfer {
    const KIND: &'static str = "ownership_transfer";
}

/// Who may enroll in a formation's cohorts.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EnrollmentPolicy {
    /// Any listed learner (checked by the connector against the member list).
    Open,
    /// A learner presenting a hub-signed [`InviteToken`].
    Invitation,
    /// A learner holding a hub-signed [`Admission`] after manager approval.
    Approval,
}

/// One concept of a formation version.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct FormationConcept {
    /// Stable key within the formation.
    pub stable_key: String,
    /// Label.
    pub label: String,
    /// Description.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Module stable key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub module: Option<String>,
    /// Stable keys of prerequisite concepts.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub prerequisites: Vec<String>,
    /// Free-form pedagogy data (outcomes, criteria, level…).
    #[serde(default, skip_serializing_if = "serde_json::Value::is_null")]
    pub metadata: serde_json::Value,
}

/// Editable content of a formation version (what authors propose and
/// managers publish).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct FormationDraft {
    /// Formation name.
    pub name: String,
    /// Description.
    #[serde(default)]
    pub description: String,
    /// Enrollment policy.
    pub enrollment_policy: EnrollmentPolicy,
    /// Concepts.
    pub concepts: Vec<FormationConcept>,
    /// Free-form metadata.
    #[serde(default, skip_serializing_if = "serde_json::Value::is_null")]
    pub metadata: serde_json::Value,
}

/// An immutable, signed formation version. Enrolling copies this file into
/// the learner's storage.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct FormationVersion {
    /// Institution id.
    pub institution_id: String,
    /// Formation id.
    pub formation_id: String,
    /// Version number, starting at 1.
    pub version: u64,
    /// Content.
    #[serde(flatten)]
    pub content: FormationDraft,
    /// Publication time.
    pub published_at: DateTime<Utc>,
    /// Publishing member.
    pub published_by: String,
    /// Inbox contribution this version came from, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_contribution: Option<String>,
}

impl Signable for FormationVersion {
    const KIND: &'static str = "formation_version";
}

/// Index entry of a published version.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct VersionRef {
    /// Version number.
    pub version: u64,
    /// Digest of the signed version file.
    pub digest: String,
    /// Publication time.
    pub published_at: DateTime<Utc>,
    /// GET path of the signed file.
    pub path: String,
    /// GET path and version of the current collective weights, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub weights: Option<WeightsRef>,
}

/// Pointer to a collective weights file.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct WeightsRef {
    /// Weights file version.
    pub version: u64,
    /// GET path.
    pub path: String,
    /// Digest of the signed file.
    pub digest: String,
}

/// Catalogue entry for one formation.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct CatalogueEntry {
    /// Formation id.
    pub formation_id: String,
    /// Name of the latest version.
    pub name: String,
    /// Policy of the latest version.
    pub enrollment_policy: EnrollmentPolicy,
    /// Member who created the formation (pedagogy-manager scoping).
    pub owner_member_id: String,
    /// Latest version.
    pub current_version: u64,
    /// Every published version.
    pub versions: Vec<VersionRef>,
}

/// Public description of a cohort.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct CohortRef {
    /// Cohort id.
    pub cohort_id: String,
    /// Formation id.
    pub formation_id: String,
    /// Formation version the cohort follows.
    pub formation_version: u64,
    /// Name.
    pub name: String,
    /// Seat capacity.
    pub capacity: u32,
}

/// The signed catalogue index.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Catalogue {
    /// Institution id.
    pub institution_id: String,
    /// Strictly increasing.
    pub version: u64,
    /// Signing time.
    pub issued_at: DateTime<Utc>,
    /// Formations.
    pub formations: Vec<CatalogueEntry>,
    /// Cohorts.
    pub cohorts: Vec<CohortRef>,
}

impl Signable for Catalogue {
    const KIND: &'static str = "catalogue";
}

/// A hub-signed invitation to one cohort, verifiable offline.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct InviteToken {
    /// Unique token id.
    pub token_id: String,
    /// Institution id.
    pub institution_id: String,
    /// Cohort.
    pub cohort_id: String,
    /// Formation.
    pub formation_id: String,
    /// Formation version.
    pub formation_version: u64,
    /// If set, only this member may use the token.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub member_id: Option<String>,
    /// If true the hub accepts the token for one enrollment only.
    pub single_use: bool,
    /// Issuing manager.
    pub issued_by: String,
    /// Issue time.
    pub issued_at: DateTime<Utc>,
    /// Expiry.
    pub expires_at: DateTime<Utc>,
}

impl Signable for InviteToken {
    const KIND: &'static str = "invite_token";
}

/// A hub-signed admission to a cohort after manager approval.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Admission {
    /// Unique admission id (the inbox item id).
    pub admission_id: String,
    /// Institution id.
    pub institution_id: String,
    /// Cohort.
    pub cohort_id: String,
    /// Formation.
    pub formation_id: String,
    /// Formation version.
    pub formation_version: u64,
    /// Admitted member.
    pub member_id: String,
    /// Approving manager.
    pub decided_by: String,
    /// Decision time.
    pub decided_at: DateTime<Utc>,
    /// Expiry of the right to enroll.
    pub expires_at: DateTime<Utc>,
}

impl Signable for Admission {
    const KIND: &'static str = "admission";
}

/// Four BKT probabilities (Go `BKTParams`).
#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
pub struct BktParams {
    /// P(learn).
    pub p_learn: f64,
    /// P(forget).
    pub p_forget: f64,
    /// P(slip).
    pub p_slip: f64,
    /// P(guess).
    pub p_guess: f64,
}

impl BktParams {
    /// Go `BKTReferenceParams`.
    pub const REFERENCE: BktParams = BktParams {
        p_learn: 0.15,
        p_forget: 0.05,
        p_slip: 0.1,
        p_guess: 0.2,
    };
}

/// Concept-level summary in a progress report. No raw attempts or answers.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ConceptSummary {
    /// Concept stable key.
    pub concept_id: String,
    /// Estimated mastery in `[0, 1]`.
    pub mastery: f64,
    /// Admissible committed observations of this concept.
    pub observations: u32,
    /// Last review time.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_reviewed_at: Option<DateTime<Utc>>,
    /// The learner's independent BKT estimate, used for collective weights.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bkt_estimate: Option<BktParams>,
}

/// Badge kinds (Go `BadgeMastery`, `BadgeFormation`, `BadgeRetention`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BadgeKind {
    /// A concept's mastery challenge passed.
    Mastery,
    /// Every concept of the formation mastered.
    FormationCompleted,
    /// Retention over 7, 30 or 90 days.
    Retention,
}

/// A badge held, as summarised in a report.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BadgeSummary {
    /// Kind.
    pub kind: BadgeKind,
    /// Retention days (7, 30, 90) for retention badges, else 0.
    #[serde(default)]
    pub retention_days: u32,
    /// Concept, for mastery and retention badges.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub concept_id: Option<String>,
}

/// A learner's progress summary for one cohort, signed by a connector key.
/// The hub keeps only the last one per learner per cohort.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ProgressReport {
    /// Unique report id.
    pub report_id: String,
    /// Institution id.
    pub institution_id: String,
    /// The learner as the connector knows them.
    pub learner: Identity,
    /// Cohort.
    pub cohort_id: String,
    /// Formation.
    pub formation_id: String,
    /// Formation version.
    pub formation_version: u64,
    /// Generation time; a report older than the stored one is rejected.
    pub generated_at: DateTime<Utc>,
    /// Total sessions in this enrollment.
    pub sessions: u32,
    /// Last session time.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_session_at: Option<DateTime<Utc>>,
    /// Enrollment time.
    pub enrolled_at: DateTime<Utc>,
    /// Formation completed.
    #[serde(default)]
    pub completed: bool,
    /// Per-concept summary.
    pub concepts: Vec<ConceptSummary>,
    /// Badges held for this enrollment.
    #[serde(default)]
    pub badges: Vec<BadgeSummary>,
}

impl Signable for ProgressReport {
    const KIND: &'static str = "progress_report";
}

/// One trusted connector key.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct TrustedKey {
    /// Key id.
    pub key_id: KeyId,
    /// Human label.
    pub label: String,
    /// When it was added.
    pub added_at: DateTime<Utc>,
    /// Optional expiry.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<DateTime<Utc>>,
}

/// The hub-signed list of connector keys whose reports and badges the
/// institution accepts.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct TrustedConnectorKeys {
    /// Institution id.
    pub institution_id: String,
    /// Strictly increasing.
    pub version: u64,
    /// Signing time.
    pub issued_at: DateTime<Utc>,
    /// Keys.
    pub keys: Vec<TrustedKey>,
}

impl Signable for TrustedConnectorKeys {
    const KIND: &'static str = "trusted_connector_keys";
}

impl TrustedConnectorKeys {
    /// True when `key` is listed and not expired at `now`.
    pub fn trusts(&self, key: &KeyId, now: DateTime<Utc>) -> bool {
        self.keys
            .iter()
            .any(|k| &k.key_id == key && k.expires_at.is_none_or(|e| e > now))
    }
}

/// Collective weight of one concept.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ConceptWeight {
    /// Concept stable key.
    pub concept_id: String,
    /// Per-concept weight version (Go `CollectiveWeight.Version`).
    pub version: u64,
    /// Distinct learners that contributed.
    pub contributors: usize,
    /// Computation time of this concept's version.
    pub computed_at: DateTime<Utc>,
    /// Parameters.
    #[serde(flatten)]
    pub params: BktParams,
}

/// Signed collective BKT weights of one formation version, published in
/// the catalogue. Contains no learner identifier.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct CollectiveWeights {
    /// Institution id.
    pub institution_id: String,
    /// Formation.
    pub formation_id: String,
    /// Formation version.
    pub formation_version: u64,
    /// File version, increasing whenever a concept weight changes.
    pub version: u64,
    /// Policy version.
    pub policy_version: String,
    /// Computation time.
    pub computed_at: DateTime<Utc>,
    /// Concepts with a weight.
    pub concepts: Vec<ConceptWeight>,
}

impl Signable for CollectiveWeights {
    const KIND: &'static str = "collective_weights";
}

/// Stored cohort with its seat counter.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Cohort {
    /// Cohort id.
    pub id: String,
    /// Formation.
    pub formation_id: String,
    /// Formation version.
    pub formation_version: u64,
    /// Name.
    pub name: String,
    /// Maximum seats.
    pub capacity: u32,
    /// Members holding a seat.
    pub seated: BTreeSet<String>,
    /// Single-use invite tokens already consumed.
    #[serde(default)]
    pub used_invites: BTreeSet<String>,
    /// Creation time.
    pub created_at: DateTime<Utc>,
}

/// Seat counts of a cohort.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct SeatStatus {
    /// Cohort id.
    pub cohort_id: String,
    /// Maximum seats.
    pub capacity: u32,
    /// Seats taken.
    pub occupied: u32,
}

/// Inbox item status.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InboxStatus {
    /// Waiting for a decision.
    Pending,
    /// Approved.
    Approved,
    /// Rejected.
    Rejected,
}

/// Inbox item body.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum InboxBody {
    /// A learner asks to join an approval cohort.
    AdmissionRequest {
        /// Cohort.
        cohort_id: String,
        /// Optional note from the learner.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        note: Option<String>,
    },
    /// An author proposes a new formation version.
    CurriculumContribution {
        /// Formation (new or existing).
        formation_id: String,
        /// Version the proposal is based on (0 for a new formation).
        base_version: u64,
        /// Proposed content.
        proposal: FormationDraft,
        /// Rationale.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        rationale: Option<String>,
    },
}

/// An inbox item.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct InboxItem {
    /// Item id.
    pub id: String,
    /// Submitting member.
    pub member_id: String,
    /// Submission time.
    pub submitted_at: DateTime<Utc>,
    /// Status.
    pub status: InboxStatus,
    /// Deciding member.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decided_by: Option<String>,
    /// Decision time.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decided_at: Option<DateTime<Utc>>,
    /// Reviewer note.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decision_note: Option<String>,
    /// Body.
    pub body: InboxBody,
}

/// A learner's consent to share progress with a cohort's staff.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Consent {
    /// Member.
    pub member_id: String,
    /// Cohort.
    pub cohort_id: String,
    /// Grant time.
    pub granted_at: DateTime<Utc>,
}

/// One append-only audit entry. Hash-chained: `hash = SHA-256(prev_hash ||
/// JCS(entry without hash))`. Never contains report contents.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct AuditEntry {
    /// Sequence number starting at 1.
    pub seq: u64,
    /// Time.
    pub at: DateTime<Utc>,
    /// Acting member id, key id or `hub`.
    pub actor: String,
    /// Action, e.g. `member.invite`.
    pub action: String,
    /// Target type.
    pub target_type: String,
    /// Target id.
    pub target_id: String,
    /// Non-sensitive details.
    #[serde(default, skip_serializing_if = "serde_json::Value::is_null")]
    pub details: serde_json::Value,
    /// Hash of the previous entry (empty for the first).
    pub prev_hash: String,
    /// Hash of this entry.
    pub hash: String,
}

/// A legal hold. Holds are never erased; while active, the reports of a
/// held member survive erasure until the hold is released.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct LegalHold {
    /// Hold id.
    pub id: String,
    /// Member under hold.
    pub member_id: String,
    /// Reason.
    pub reason: String,
    /// Placing member.
    pub placed_by: String,
    /// Placement time.
    pub placed_at: DateTime<Utc>,
    /// Release time.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub released_at: Option<DateTime<Utc>>,
    /// Releasing member.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub released_by: Option<String>,
}

/// Returns true when `id` is a safe identifier (`[A-Za-z0-9_-]{1,128}`).
pub fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}
