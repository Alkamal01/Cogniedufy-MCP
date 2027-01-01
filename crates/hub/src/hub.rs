//! The hub service: every institution operation, independent of HTTP.
//!
//! Storage layout (keys of the [`HubStore`]):
//!
//! | Key | Content |
//! | --- | --- |
//! | `members.json` | `SignedDocument<MemberList>` |
//! | `catalogue.json` | `SignedDocument<Catalogue>` |
//! | `trusted_keys.json` | `SignedDocument<TrustedConnectorKeys>` |
//! | `formations/<formation>/<version>.json` | `SignedDocument<FormationVersion>` (immutable) |
//! | `weights/<formation>/<version>/<n>.json` | `SignedDocument<CollectiveWeights>` (append-only) |
//! | `cohorts/<cohort>.json` | [`Cohort`] with its seat set |
//! | `inbox/<id>.json` | [`InboxItem`] |
//! | `admissions/<cohort>/<member>.json` | `SignedDocument<Admission>` |
//! | `consents/<cohort>/<member>.json` | [`Consent`] |
//! | `reports/<cohort>/<member>.json` | last `SignedDocument<ProgressReport>` |
//! | `holds/<id>.json` | [`LegalHold`] |
//! | `transfers/<list-version>.json` | `SignedDocument<OwnershipTransfer>` |
//!
//! Report contents are never written to the audit log or to any log.

use chrono::{DateTime, Duration, Utc};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::BTreeSet;
use std::sync::Arc;

use crate::auth::VerifiedIdentity;
use crate::model::*;
use crate::rbac::{Permission, Resource, Role, can_read_institution_progress};
use crate::signing::{KeyId, Signable, SignatureError, SignedDocument, SigningKey};
use crate::stats::{CohortStatistics, cohort_statistics, recompute_collective_weights};
use crate::store::{AuditDraft, Expect, HubStore, StoreError, read_json, write_json};
use crate::verify::{verify_admission, verify_invite, verify_report};

const MEMBERS_KEY: &str = "members.json";
const CATALOGUE_KEY: &str = "catalogue.json";
const TRUSTED_KEYS_KEY: &str = "trusted_keys.json";
const MAX_CAS_ATTEMPTS: usize = 10_000;

/// Hub errors, mapped to HTTP statuses by the router.
#[derive(Debug, thiserror::Error)]
pub enum HubError {
    /// 401.
    #[error("authentication required")]
    Unauthenticated,
    /// 403.
    #[error("forbidden")]
    Forbidden,
    /// 404.
    #[error("not found")]
    NotFound,
    /// 409 with a machine-readable code.
    #[error("conflict: {0}")]
    Conflict(&'static str),
    /// 422 / 400 with a machine-readable code.
    #[error("invalid: {0}")]
    Invalid(String),
    /// Signature problems on a presented document.
    #[error("signature: {0}")]
    Signature(#[from] SignatureError),
    /// Storage failure.
    #[error("store: {0}")]
    Store(#[from] StoreError),
}

fn invalid(msg: impl Into<String>) -> HubError {
    HubError::Invalid(msg.into())
}

/// Static hub settings.
#[derive(Clone, Debug)]
pub struct HubConfig {
    /// Institution id.
    pub institution_id: String,
    /// Display name (badge issuer name).
    pub institution_name: String,
    /// Validity of a signed member list.
    pub member_list_ttl: Duration,
    /// A served member list closer than this to expiry is re-signed.
    pub member_list_refresh: Duration,
    /// Default invite validity.
    pub invite_ttl: Duration,
    /// Validity of an admission.
    pub admission_ttl: Duration,
}

impl HubConfig {
    /// Defaults: 30-day lists refreshed 7 days before expiry, 14-day
    /// invites, 30-day admissions.
    pub fn new(institution_id: impl Into<String>, institution_name: impl Into<String>) -> Self {
        HubConfig {
            institution_id: institution_id.into(),
            institution_name: institution_name.into(),
            member_list_ttl: Duration::days(30),
            member_list_refresh: Duration::days(7),
            invite_ttl: Duration::days(14),
            admission_ttl: Duration::days(30),
        }
    }
}

/// Who is calling.
#[derive(Clone, Debug)]
pub enum Actor {
    /// A listed member.
    Member(Member),
    /// A trusted connector key acting for nobody in particular.
    Connector(KeyId),
}

impl Actor {
    /// The member, or `Forbidden`.
    pub fn member(&self) -> Result<&Member, HubError> {
        match self {
            Actor::Member(m) => Ok(m),
            Actor::Connector(_) => Err(HubError::Forbidden),
        }
    }

    /// Audit label: member id or key id.
    pub fn label(&self) -> String {
        match self {
            Actor::Member(m) => m.id.clone(),
            Actor::Connector(k) => k.0.clone(),
        }
    }
}

/// `invite_member` input.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct InviteMember {
    /// Identities (an `email` entry binds at first verified sign-in).
    pub identities: Vec<Identity>,
    /// Roles.
    pub roles: BTreeSet<Role>,
    /// Display name.
    #[serde(default)]
    pub display_name: Option<String>,
    /// Trainer cohorts.
    #[serde(default)]
    pub assigned_cohorts: Vec<String>,
    /// Pedagogy manager formations.
    #[serde(default)]
    pub assigned_formations: Vec<String>,
}

/// `set_member_roles` input.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct SetMemberRoles {
    /// New roles.
    pub roles: BTreeSet<Role>,
    /// Replace trainer cohorts when set.
    #[serde(default)]
    pub assigned_cohorts: Option<Vec<String>>,
    /// Replace pedagogy manager formations when set.
    #[serde(default)]
    pub assigned_formations: Option<Vec<String>>,
}

/// `create_cohort` input.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct CreateCohort {
    /// Optional id; generated when absent.
    #[serde(default)]
    pub cohort_id: Option<String>,
    /// Formation.
    pub formation_id: String,
    /// Published version.
    pub formation_version: u64,
    /// Name.
    pub name: String,
    /// Capacity (at least 1).
    pub capacity: u32,
}

/// `issue_invite` input.
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
pub struct IssueInvite {
    /// Bind the token to one member.
    #[serde(default)]
    pub member_id: Option<String>,
    /// One enrollment only (default true).
    #[serde(default)]
    pub single_use: Option<bool>,
    /// Validity in hours (default from config, at most 90 days).
    #[serde(default)]
    pub ttl_hours: Option<i64>,
}

/// `enroll` input.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct Enroll {
    /// Cohort.
    pub cohort_id: String,
    /// For invitation cohorts.
    #[serde(default)]
    pub invite: Option<SignedDocument<InviteToken>>,
    /// For approval cohorts (optional: the hub also finds a stored one).
    #[serde(default)]
    pub admission: Option<SignedDocument<Admission>>,
    /// Consent to share progress summaries with the cohort's staff.
    #[serde(default)]
    pub share_progress: bool,
}

/// `enroll` output. The connector copies `formation_version` into the
/// learner's storage.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct EnrollResult {
    /// Member id of the learner.
    pub member_id: String,
    /// Seats after joining.
    pub seat: SeatStatus,
    /// Whether progress sharing is on.
    pub sharing: bool,
    /// The signed version to copy.
    pub formation_version: SignedDocument<FormationVersion>,
}

/// An inbox decision.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct Decision {
    /// Approve or reject.
    pub approve: bool,
    /// Optional note.
    #[serde(default)]
    pub note: Option<String>,
}

/// Result of a decision.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DecisionOutcome {
    /// Updated item.
    pub item: InboxItem,
    /// Signed admission (approved admission request).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub admission: Option<SignedDocument<Admission>>,
    /// Published version (approved contribution).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub published: Option<SignedDocument<FormationVersion>>,
}

/// `set_trusted_keys` input.
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
pub struct TrustedKeysChange {
    /// Keys to add (or relabel).
    #[serde(default)]
    pub add: Vec<TrustedKeyInput>,
    /// Keys to remove.
    #[serde(default)]
    pub remove: Vec<KeyId>,
}

/// One key to trust.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct TrustedKeyInput {
    /// Key id.
    pub key_id: KeyId,
    /// Label.
    pub label: String,
    /// Optional expiry.
    #[serde(default)]
    pub expires_at: Option<DateTime<Utc>>,
}

/// Row of `list_trainer_cohorts`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TrainerCohort {
    /// Cohort.
    pub cohort: CohortRef,
    /// Formation name.
    pub formation_name: String,
    /// Seats taken.
    pub occupied: u32,
    /// Learners sharing progress.
    pub sharing: usize,
    /// Learners with a shared report.
    pub reporting: usize,
}

/// `get_learner_progress` output.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LearnerProgress {
    /// Member id.
    pub member_id: String,
    /// Display name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    /// Connector key that signed the report.
    pub signer: KeyId,
    /// The last shared report.
    pub report: ProgressReport,
    /// Concepts at or above the mastery threshold.
    pub mastered_concepts: usize,
}

/// One learner row in cohort insights.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LearnerRow {
    /// Member id.
    pub member_id: String,
    /// Display name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    /// Report time.
    pub generated_at: DateTime<Utc>,
    /// Sessions.
    pub sessions: u32,
    /// Last session.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_session_at: Option<DateTime<Utc>>,
    /// Concepts reported.
    pub concept_count: usize,
    /// Concepts with observations.
    pub observed_concepts: usize,
    /// Concepts at or above the mastery threshold.
    pub mastered_concepts: usize,
    /// Completed.
    pub completed: bool,
}

/// `get_cohort_insights` output.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CohortInsights {
    /// Cohort.
    pub cohort: CohortRef,
    /// Seats taken.
    pub occupied: u32,
    /// Learners sharing (the others are invisible to staff).
    pub learners: Vec<LearnerRow>,
    /// k-anonymous aggregates.
    pub statistics: CohortStatistics,
}

/// The hub.
pub struct Hub {
    store: Arc<dyn HubStore>,
    key: SigningKey,
    config: HubConfig,
    clock: Arc<dyn Fn() -> DateTime<Utc> + Send + Sync>,
    catalogue_lock: tokio::sync::Mutex<()>,
}

impl Hub {
    /// Creates a hub over a store with the hub signing key.
    pub fn new(store: Arc<dyn HubStore>, key: SigningKey, config: HubConfig) -> Self {
        Hub {
            store,
            key,
            config,
            clock: Arc::new(Utc::now),
            catalogue_lock: tokio::sync::Mutex::new(()),
        }
    }

    /// Replaces the clock (tests).
    pub fn with_clock(mut self, clock: impl Fn() -> DateTime<Utc> + Send + Sync + 'static) -> Self {
        self.clock = Arc::new(clock);
        self
    }

    /// Current time.
    pub fn now(&self) -> DateTime<Utc> {
        (self.clock)()
    }

    /// Settings.
    pub fn config(&self) -> &HubConfig {
        &self.config
    }

    /// The hub public key id.
    pub fn key_id(&self) -> KeyId {
        self.key.key_id()
    }

    /// The hub public key.
    pub fn verifying_key(&self) -> ed25519_dalek::VerifyingKey {
        self.key.verifying_key()
    }

    /// The store.
    pub fn store(&self) -> &dyn HubStore {
        self.store.as_ref()
    }

    // ----------------------------------------------------------------- utils

    async fn audit(
        &self,
        actor: &str,
        action: &str,
        target_type: &str,
        target_id: &str,
        details: serde_json::Value,
    ) -> Result<(), HubError> {
        self.store
            .append_audit(AuditDraft {
                at: self.now(),
                actor: actor.to_owned(),
                action: action.to_owned(),
                target_type: target_type.to_owned(),
                target_id: target_id.to_owned(),
                details,
            })
            .await?;
        Ok(())
    }

    /// Read-modify-write with compare-and-swap, retried on conflict.
    async fn update<T, R>(
        &self,
        key: &str,
        mut f: impl FnMut(Option<T>) -> Result<(T, R), HubError>,
    ) -> Result<R, HubError>
    where
        T: Serialize + DeserializeOwned,
    {
        for _ in 0..MAX_CAS_ATTEMPTS {
            let current = read_json::<T>(self.store.as_ref(), key).await?;
            let (expect, value) = match current {
                Some((v, rev)) => (Expect::Revision(rev), Some(v)),
                None => (Expect::Absent, None),
            };
            let (next, out) = f(value)?;
            match write_json(self.store.as_ref(), key, &next, expect).await {
                Ok(_) => return Ok(out),
                Err(StoreError::Conflict) => tokio::task::yield_now().await,
                Err(e) => return Err(e.into()),
            }
        }
        Err(HubError::Conflict("contention"))
    }

    async fn read_signed<T: Signable + DeserializeOwned>(
        &self,
        key: &str,
    ) -> Result<Option<SignedDocument<T>>, HubError> {
        Ok(read_json::<SignedDocument<T>>(self.store.as_ref(), key)
            .await?
            .map(|(d, _)| d))
    }

    /// Signs and re-publishes a signed document with CAS. `f` gets the
    /// current payload and returns the next one (version handling is the
    /// caller's job).
    async fn republish<T, R>(
        &self,
        key: &str,
        mut f: impl FnMut(Option<(&SignedDocument<T>, T)>) -> Result<(T, R), HubError>,
    ) -> Result<(SignedDocument<T>, R), HubError>
    where
        T: Signable + Serialize + DeserializeOwned + Clone,
    {
        let signer = self.key.clone();
        self.update::<SignedDocument<T>, (SignedDocument<T>, R)>(key, |current| {
            let (payload, out) = match &current {
                Some(doc) => f(Some((doc, doc.payload.clone())))?,
                None => f(None)?,
            };
            let doc = signer.sign(payload)?;
            Ok((doc.clone(), (doc, out)))
        })
        .await
    }

    // ------------------------------------------------------------- bootstrap

    /// Creates the first member list (with `owner`), an empty catalogue and
    /// an empty trusted-keys list if they do not exist yet.
    pub async fn bootstrap(&self, owner: Option<Identity>) -> Result<(), HubError> {
        let now = self.now();
        if self.store.read(MEMBERS_KEY).await?.is_none() {
            let owner =
                owner.ok_or_else(|| invalid("an owner identity is required to bootstrap"))?;
            let owner = owner.normalized().map_err(invalid)?;
            let list = MemberList {
                institution_id: self.config.institution_id.clone(),
                version: 1,
                issued_at: now,
                expires_at: now + self.config.member_list_ttl,
                previous_digest: None,
                members: vec![Member {
                    id: new_id("m"),
                    identities: vec![owner],
                    roles: BTreeSet::from([Role::Owner]),
                    display_name: None,
                    assigned_cohorts: vec![],
                    assigned_formations: vec![],
                    added_at: now,
                }],
            };
            let doc = self.key.sign(list)?;
            match write_json(self.store.as_ref(), MEMBERS_KEY, &doc, Expect::Absent).await {
                Ok(_) => {
                    self.audit(
                        "hub",
                        "hub.bootstrap",
                        "member",
                        &doc.payload.members[0].id,
                        json!({}),
                    )
                    .await?
                }
                Err(StoreError::Conflict) => {}
                Err(e) => return Err(e.into()),
            }
        }
        if self.store.read(CATALOGUE_KEY).await?.is_none() {
            let doc = self.key.sign(Catalogue {
                institution_id: self.config.institution_id.clone(),
                version: 1,
                issued_at: now,
                formations: vec![],
                cohorts: vec![],
            })?;
            match write_json(self.store.as_ref(), CATALOGUE_KEY, &doc, Expect::Absent).await {
                Ok(_) | Err(StoreError::Conflict) => {}
                Err(e) => return Err(e.into()),
            }
        }
        if self.store.read(TRUSTED_KEYS_KEY).await?.is_none() {
            let doc = self.key.sign(TrustedConnectorKeys {
                institution_id: self.config.institution_id.clone(),
                version: 1,
                issued_at: now,
                keys: vec![],
            })?;
            match write_json(self.store.as_ref(), TRUSTED_KEYS_KEY, &doc, Expect::Absent).await {
                Ok(_) | Err(StoreError::Conflict) => {}
                Err(e) => return Err(e.into()),
            }
        }
        Ok(())
    }

    // --------------------------------------------------------- signed files

    /// Current signed member list, re-signed first when close to expiry.
    pub async fn member_list(&self) -> Result<SignedDocument<MemberList>, HubError> {
        let doc: SignedDocument<MemberList> = self
            .read_signed(MEMBERS_KEY)
            .await?
            .ok_or(HubError::NotFound)?;
        if doc.payload.expires_at - self.now() < self.config.member_list_refresh {
            let (doc, ()) = self.mutate_members(|_| Ok(())).await?;
            return Ok(doc);
        }
        Ok(doc)
    }

    /// Current signed catalogue.
    pub async fn catalogue(&self) -> Result<SignedDocument<Catalogue>, HubError> {
        self.read_signed(CATALOGUE_KEY)
            .await?
            .ok_or(HubError::NotFound)
    }

    /// Current signed trusted connector keys.
    pub async fn trusted_keys(&self) -> Result<SignedDocument<TrustedConnectorKeys>, HubError> {
        self.read_signed(TRUSTED_KEYS_KEY)
            .await?
            .ok_or(HubError::NotFound)
    }

    /// A signed formation version.
    pub async fn formation_version(
        &self,
        formation_id: &str,
        version: u64,
    ) -> Result<SignedDocument<FormationVersion>, HubError> {
        if !valid_id(formation_id) {
            return Err(HubError::NotFound);
        }
        self.read_signed(&format!("formations/{formation_id}/{version}.json"))
            .await?
            .ok_or(HubError::NotFound)
    }

    /// Current signed collective weights of a formation version.
    pub async fn weights(
        &self,
        formation_id: &str,
        version: u64,
    ) -> Result<SignedDocument<CollectiveWeights>, HubError> {
        let catalogue = self.catalogue().await?;
        let weights = catalogue
            .payload
            .formations
            .iter()
            .find(|f| f.formation_id == formation_id)
            .and_then(|f| f.versions.iter().find(|v| v.version == version))
            .and_then(|v| v.weights.clone())
            .ok_or(HubError::NotFound)?;
        self.read_signed(&format!(
            "weights/{formation_id}/{version}/{}.json",
            weights.version
        ))
        .await?
        .ok_or(HubError::NotFound)
    }

    /// Raw bytes and revision of a signed static file (for ETag serving).
    pub async fn raw_file(&self, key: &str) -> Result<Option<crate::store::Stored>, HubError> {
        Ok(self.store.read(key).await?)
    }

    // ------------------------------------------------------- authentication

    /// Resolves an authenticator identity to a member, binding a pending
    /// `email` entry to the verified identity on first sign-in.
    pub async fn resolve_identity(
        &self,
        verified: &VerifiedIdentity,
    ) -> Result<Option<Member>, HubError> {
        let identity = verified.identity.normalized().map_err(invalid)?;
        if identity.is_pending() {
            // An email alone never authenticates; it only binds.
            return Err(HubError::Unauthenticated);
        }
        let list = self.member_list().await?;
        if let Some(m) = list.payload.member_by_identity(&identity) {
            return Ok(Some(m.clone()));
        }
        let Some(email) = &verified.verified_email else {
            return Ok(None);
        };
        let pending = Identity::Email {
            email: email.clone(),
        }
        .normalized()
        .map_err(invalid)?;
        if list.payload.member_by_identity(&pending).is_none() {
            return Ok(None);
        }
        let (_, member) = self
            .mutate_members(|list| {
                if let Some(m) = list.member_by_identity(&identity) {
                    return Ok(Some(m.clone()));
                }
                let Some(m) = list.members.iter_mut().find(|m| m.matches(&pending)) else {
                    return Ok(None);
                };
                m.identities.retain(|i| i != &pending);
                m.identities.push(identity.clone());
                Ok(Some(m.clone()))
            })
            .await?;
        if let Some(m) = &member {
            self.audit(
                &m.id,
                "member.bind_identity",
                "member",
                &m.id,
                json!({ "identity_type": identity_type(&identity) }),
            )
            .await?;
        }
        Ok(member)
    }

    /// Resolves a signed-request key: a member's Ed25519 identity, or a
    /// trusted connector key (optionally acting for `subject`).
    pub async fn resolve_key(
        &self,
        key: &KeyId,
        subject: Option<&Identity>,
        subject_email: Option<&str>,
    ) -> Result<Actor, HubError> {
        let trusted = self.trusted_keys().await?;
        let is_connector = trusted.payload.trusts(key, self.now());
        match subject {
            Some(subject) => {
                if !is_connector {
                    return Err(HubError::Unauthenticated);
                }
                let verified = VerifiedIdentity {
                    identity: subject.clone(),
                    verified_email: subject_email.map(str::to_owned),
                };
                match self.resolve_identity(&verified).await? {
                    Some(m) => Ok(Actor::Member(m)),
                    None => Err(HubError::Forbidden),
                }
            }
            None => {
                let list = self.member_list().await?;
                if let Some(m) = list
                    .payload
                    .member_by_identity(&Identity::Ed25519 { key: key.clone() })
                {
                    return Ok(Actor::Member(m.clone()));
                }
                if is_connector {
                    return Ok(Actor::Connector(key.clone()));
                }
                Err(HubError::Unauthenticated)
            }
        }
    }

    // --------------------------------------------------------------- members

    async fn mutate_members<R>(
        &self,
        mut f: impl FnMut(&mut MemberList) -> Result<R, HubError>,
    ) -> Result<(SignedDocument<MemberList>, R), HubError> {
        let now = self.now();
        let ttl = self.config.member_list_ttl;
        self.republish::<MemberList, R>(MEMBERS_KEY, |current| {
            let (doc, mut list) = current.ok_or(HubError::NotFound)?;
            let out = f(&mut list)?;
            list.previous_digest = Some(doc.digest()?);
            list.version = doc.payload.version + 1;
            list.issued_at = now;
            list.expires_at = now + ttl;
            Ok((list, out))
        })
        .await
    }

    fn check_role_grant(actor: &Member, roles: &BTreeSet<Role>) -> Result<(), HubError> {
        let privileged = [Role::Owner, Role::Support, Role::ServiceAccount];
        if roles.iter().any(|r| privileged.contains(r)) && !actor.has_role(Role::Owner) {
            return Err(HubError::Forbidden);
        }
        Ok(())
    }

    fn validate_assignments(cohorts: &[String], formations: &[String]) -> Result<(), HubError> {
        if cohorts.len() > 500
            || formations.len() > 500
            || !cohorts.iter().chain(formations).all(|id| valid_id(id))
        {
            return Err(invalid("invalid assignment ids"));
        }
        Ok(())
    }

    /// `list_members`: the current member list payload.
    pub async fn list_members(&self, actor: &Actor) -> Result<MemberList, HubError> {
        let m = actor.member()?;
        if !m.authorize(Permission::MembershipManage, &Resource::default())
            && !m.authorize(Permission::AuditRead, &Resource::default())
        {
            return Err(HubError::Forbidden);
        }
        Ok(self.member_list().await?.payload)
    }

    /// `invite_member`: adds a member and publishes a new list version.
    pub async fn invite_member(
        &self,
        actor: &Actor,
        input: InviteMember,
    ) -> Result<Member, HubError> {
        let me = actor.member()?;
        if !me.authorize(Permission::MembershipManage, &Resource::default()) {
            return Err(HubError::Forbidden);
        }
        if input.roles.is_empty() || input.identities.is_empty() || input.identities.len() > 16 {
            return Err(invalid("roles and identities are required"));
        }
        Self::check_role_grant(me, &input.roles)?;
        Self::validate_assignments(&input.assigned_cohorts, &input.assigned_formations)?;
        let identities = input
            .identities
            .iter()
            .map(Identity::normalized)
            .collect::<Result<Vec<_>, _>>()
            .map_err(invalid)?;
        if let Some(name) = &input.display_name {
            if name.len() > 200 || name.chars().any(char::is_control) {
                return Err(invalid("invalid display name"));
            }
        }
        let now = self.now();
        let (_, member) = self
            .mutate_members(|list| {
                if identities
                    .iter()
                    .any(|i| list.member_by_identity(i).is_some())
                {
                    return Err(HubError::Conflict("already_member"));
                }
                let member = Member {
                    id: new_id("m"),
                    identities: identities.clone(),
                    roles: input.roles.clone(),
                    display_name: input.display_name.clone(),
                    assigned_cohorts: input.assigned_cohorts.clone(),
                    assigned_formations: input.assigned_formations.clone(),
                    added_at: now,
                };
                list.members.push(member.clone());
                Ok(member)
            })
            .await?;
        self.audit(
            &me.id,
            "member.invite",
            "member",
            &member.id,
            json!({ "roles": member.roles }),
        )
        .await?;
        Ok(member)
    }

    /// `set_member_roles`: replaces a member's roles (Go
    /// `UpdateTenantMember` rules: only an owner grants or removes
    /// `owner`, the institution keeps an owner).
    pub async fn set_member_roles(
        &self,
        actor: &Actor,
        member_id: &str,
        input: SetMemberRoles,
    ) -> Result<Member, HubError> {
        let me = actor.member()?;
        if !me.authorize(Permission::MembershipManage, &Resource::default()) {
            return Err(HubError::Forbidden);
        }
        if input.roles.is_empty() {
            return Err(invalid("at least one role is required"));
        }
        Self::validate_assignments(
            input.assigned_cohorts.as_deref().unwrap_or_default(),
            input.assigned_formations.as_deref().unwrap_or_default(),
        )?;
        let actor_is_owner = me.has_role(Role::Owner);
        let (_, member) = self
            .mutate_members(|list| {
                let other_owners = list.owners().filter(|o| o.id != member_id).count();
                let target = list
                    .members
                    .iter_mut()
                    .find(|m| m.id == member_id)
                    .ok_or(HubError::NotFound)?;
                let was_owner = target.has_role(Role::Owner);
                let will_own = input.roles.contains(&Role::Owner);
                let newly_privileged = input.roles.iter().any(|r| {
                    matches!(r, Role::Support | Role::ServiceAccount) && !target.roles.contains(r)
                });
                if (was_owner || will_own || newly_privileged) && !actor_is_owner {
                    return Err(HubError::Forbidden);
                }
                if was_owner && !will_own && other_owners == 0 {
                    return Err(HubError::Conflict("last_owner"));
                }
                target.roles = input.roles.clone();
                if let Some(c) = &input.assigned_cohorts {
                    target.assigned_cohorts = c.clone();
                }
                if let Some(f) = &input.assigned_formations {
                    target.assigned_formations = f.clone();
                }
                Ok(target.clone())
            })
            .await?;
        self.audit(
            &me.id,
            "member.set_roles",
            "member",
            &member.id,
            json!({ "roles": member.roles }),
        )
        .await?;
        Ok(member)
    }

    /// `transfer_ownership`: records a handover signed by the current
    /// owner's Ed25519 member key and republishes the list. The new owner
    /// gains `owner`; the previous owner keeps their other roles plus `admin`.
    pub async fn transfer_ownership(
        &self,
        actor: &Actor,
        doc: SignedDocument<OwnershipTransfer>,
    ) -> Result<MemberList, HubError> {
        let me = actor.member()?;
        let t = &doc.payload;
        if t.institution_id != self.config.institution_id
            || t.from_member != me.id
            || !me.has_role(Role::Owner)
        {
            return Err(HubError::Forbidden);
        }
        if !me.matches(&Identity::Ed25519 {
            key: doc.signer.clone(),
        }) {
            return Err(HubError::Forbidden);
        }
        doc.verify_self_signed()?;
        if (self.now() - t.signed_at).num_minutes().abs() > 60 {
            return Err(invalid("transfer signature is too old"));
        }
        let (list, ()) = self
            .mutate_members(|list| {
                if list.version != t.member_list_version {
                    return Err(HubError::Conflict("member_list_changed"));
                }
                if t.to_member == t.from_member || list.member(&t.to_member).is_none() {
                    return Err(HubError::NotFound);
                }
                for m in &mut list.members {
                    if m.id == t.to_member {
                        m.roles.insert(Role::Owner);
                    } else if m.id == t.from_member {
                        m.roles.remove(&Role::Owner);
                        m.roles.insert(Role::Admin);
                    }
                }
                Ok(())
            })
            .await?;
        write_json(
            self.store.as_ref(),
            &format!("transfers/{}.json", t.member_list_version),
            &doc,
            Expect::Absent,
        )
        .await?;
        self.audit(
            &me.id,
            "ownership.transfer",
            "member",
            &t.to_member,
            json!({ "list_version": list.payload.version }),
        )
        .await?;
        Ok(list.payload)
    }

    /// Admin erasure of a member (Go: nobody removes their own membership;
    /// only an owner removes an owner; an owner must remain).
    pub async fn remove_member(&self, actor: &Actor, member_id: &str) -> Result<(), HubError> {
        let me = actor.member()?;
        if !me.authorize(Permission::MembershipManage, &Resource::default()) {
            return Err(HubError::Forbidden);
        }
        if me.id == member_id {
            return Err(HubError::Conflict("cannot_remove_self"));
        }
        self.erase_member(&me.id, member_id, !me.has_role(Role::Owner))
            .await
    }

    /// A member leaves the institution (self erasure).
    pub async fn leave_institution(&self, actor: &Actor) -> Result<(), HubError> {
        let me = actor.member()?;
        self.erase_member(&me.id, &me.id.clone(), false).await
    }

    /// Erasure: removes the list entry, seats, consents, admissions and
    /// pending admission requests, and the learner's reports unless a legal
    /// hold is active. The audit log and legal holds are kept.
    async fn erase_member(
        &self,
        actor_id: &str,
        member_id: &str,
        forbid_owner_target: bool,
    ) -> Result<(), HubError> {
        self.mutate_members(|list| {
            let target = list.member(member_id).ok_or(HubError::NotFound)?;
            if target.has_role(Role::Owner) {
                if forbid_owner_target {
                    return Err(HubError::Forbidden);
                }
                if list.owners().count() <= 1 {
                    return Err(HubError::Conflict("last_owner"));
                }
            }
            list.members.retain(|m| m.id != member_id);
            Ok(())
        })
        .await?;
        for key in self.store.list("cohorts/").await? {
            self.update::<Cohort, ()>(&key, |c| {
                let mut c = c.ok_or(HubError::NotFound)?;
                c.seated.remove(member_id);
                Ok((c, ()))
            })
            .await
            .or_else(|e| {
                if matches!(e, HubError::NotFound) {
                    Ok(())
                } else {
                    Err(e)
                }
            })?;
        }
        let suffix = format!("/{member_id}.json");
        for prefix in ["consents/", "admissions/"] {
            for key in self.store.list(prefix).await? {
                if key.ends_with(&suffix) {
                    self.store.delete(&key).await?;
                }
            }
        }
        for key in self.store.list("inbox/").await? {
            if let Some((item, _)) = read_json::<InboxItem>(self.store.as_ref(), &key).await? {
                if item.member_id == member_id
                    && matches!(item.body, InboxBody::AdmissionRequest { .. })
                {
                    self.store.delete(&key).await?;
                }
            }
        }
        let held = self.purge_unconsented_reports(member_id).await?;
        self.audit(
            actor_id,
            "member.erase",
            "member",
            member_id,
            json!({ "reports_retained_by_legal_hold": held }),
        )
        .await?;
        Ok(())
    }

    async fn active_hold(&self, member_id: &str) -> Result<bool, HubError> {
        for key in self.store.list("holds/").await? {
            if let Some((hold, _)) = read_json::<LegalHold>(self.store.as_ref(), &key).await? {
                if hold.member_id == member_id && hold.released_at.is_none() {
                    return Ok(true);
                }
            }
        }
        Ok(false)
    }

    /// Deletes the member's reports in cohorts without consent, unless a
    /// legal hold is active. Returns true when reports were retained.
    async fn purge_unconsented_reports(&self, member_id: &str) -> Result<bool, HubError> {
        let suffix = format!("/{member_id}.json");
        let reports: Vec<String> = self
            .store
            .list("reports/")
            .await?
            .into_iter()
            .filter(|k| k.ends_with(&suffix))
            .collect();
        if reports.is_empty() {
            return Ok(false);
        }
        if self.active_hold(member_id).await? {
            return Ok(true);
        }
        for key in reports {
            let consent_key = key.replacen("reports/", "consents/", 1);
            if self.store.read(&consent_key).await?.is_none() {
                self.store.delete(&key).await?;
            }
        }
        Ok(false)
    }

    // ------------------------------------------------------------ catalogue

    fn formation_resource<'a>(catalogue: &'a Catalogue, formation_id: &'a str) -> Resource<'a> {
        let owner = catalogue
            .formations
            .iter()
            .find(|f| f.formation_id == formation_id)
            .map(|f| f.owner_member_id.as_str());
        Resource {
            formation_id: Some(formation_id),
            formation_owner: owner,
            ..Default::default()
        }
    }

    fn validate_draft(draft: &FormationDraft) -> Result<(), HubError> {
        if draft.name.trim().is_empty()
            || draft.name.len() > 200
            || draft.description.len() > 10_000
        {
            return Err(invalid("invalid formation name or description"));
        }
        if draft.concepts.len() > 2_000 {
            return Err(invalid("too many concepts"));
        }
        let mut keys = BTreeSet::new();
        for c in &draft.concepts {
            if !valid_id(&c.stable_key)
                || c.label.trim().is_empty()
                || c.label.len() > 300
                || !keys.insert(c.stable_key.as_str())
            {
                return Err(invalid(format!(
                    "invalid or duplicate concept {}",
                    c.stable_key
                )));
            }
        }
        for c in &draft.concepts {
            if c.prerequisites
                .iter()
                .any(|p| !keys.contains(p.as_str()) || p == &c.stable_key)
            {
                return Err(invalid(format!("unknown prerequisite in {}", c.stable_key)));
            }
        }
        if serde_json::to_vec(draft)
            .map(|b| b.len())
            .unwrap_or(usize::MAX)
            > 2 * 1024 * 1024
        {
            return Err(invalid("formation too large"));
        }
        Ok(())
    }

    /// Publishes a new immutable formation version and updates the index.
    pub async fn publish_formation_version(
        &self,
        actor: &Actor,
        formation_id: &str,
        draft: FormationDraft,
    ) -> Result<SignedDocument<FormationVersion>, HubError> {
        let me = actor.member()?;
        let _guard = self.catalogue_lock.lock().await;
        let catalogue = self.catalogue().await?.payload;
        let exists = catalogue
            .formations
            .iter()
            .any(|f| f.formation_id == formation_id);
        let resource = if exists {
            Self::formation_resource(&catalogue, formation_id)
        } else {
            Resource::default()
        };
        if !me.authorize(Permission::FormationWrite, &resource) {
            return Err(HubError::Forbidden);
        }
        self.publish_locked(&me.id, formation_id, draft, None).await
    }

    async fn publish_locked(
        &self,
        actor_id: &str,
        formation_id: &str,
        draft: FormationDraft,
        source_contribution: Option<String>,
    ) -> Result<SignedDocument<FormationVersion>, HubError> {
        if !valid_id(formation_id) || formation_id.len() > 64 {
            return Err(invalid("invalid formation id"));
        }
        Self::validate_draft(&draft)?;
        let catalogue = self.catalogue().await?.payload;
        let version = catalogue
            .formations
            .iter()
            .find(|f| f.formation_id == formation_id)
            .map_or(1, |f| f.current_version + 1);
        let now = self.now();
        let doc = self.key.sign(FormationVersion {
            institution_id: self.config.institution_id.clone(),
            formation_id: formation_id.to_owned(),
            version,
            content: draft.clone(),
            published_at: now,
            published_by: actor_id.to_owned(),
            source_contribution,
        })?;
        let path = format!("formations/{formation_id}/{version}.json");
        match write_json(self.store.as_ref(), &path, &doc, Expect::Absent).await {
            Ok(_) => {}
            Err(StoreError::Conflict) => return Err(HubError::Conflict("version_exists")),
            Err(e) => return Err(e.into()),
        }
        let digest = doc.digest()?;
        let actor_owned = actor_id.to_owned();
        self.mutate_catalogue(|cat| {
            let vref = VersionRef {
                version,
                digest: digest.clone(),
                published_at: now,
                path: format!("/v1/catalogue/formations/{formation_id}/versions/{version}"),
                weights: None,
            };
            match cat
                .formations
                .iter_mut()
                .find(|f| f.formation_id == formation_id)
            {
                Some(entry) => {
                    entry.name = draft.name.clone();
                    entry.enrollment_policy = draft.enrollment_policy;
                    entry.current_version = version;
                    entry.versions.push(vref);
                }
                None => cat.formations.push(CatalogueEntry {
                    formation_id: formation_id.to_owned(),
                    name: draft.name.clone(),
                    enrollment_policy: draft.enrollment_policy,
                    owner_member_id: actor_owned.clone(),
                    current_version: version,
                    versions: vec![vref],
                }),
            }
            Ok(())
        })
        .await?;
        self.audit(
            actor_id,
            "formation.publish",
            "formation",
            formation_id,
            json!({ "version": version }),
        )
        .await?;
        Ok(doc)
    }

    async fn mutate_catalogue<R>(
        &self,
        mut f: impl FnMut(&mut Catalogue) -> Result<R, HubError>,
    ) -> Result<(SignedDocument<Catalogue>, R), HubError> {
        let now = self.now();
        self.republish::<Catalogue, R>(CATALOGUE_KEY, |current| {
            let (doc, mut cat) = current.ok_or(HubError::NotFound)?;
            let out = f(&mut cat)?;
            cat.version = doc.payload.version + 1;
            cat.issued_at = now;
            Ok((cat, out))
        })
        .await
    }

    async fn cohort(&self, cohort_id: &str) -> Result<Cohort, HubError> {
        if !valid_id(cohort_id) {
            return Err(HubError::NotFound);
        }
        read_json::<Cohort>(self.store.as_ref(), &format!("cohorts/{cohort_id}.json"))
            .await?
            .map(|(c, _)| c)
            .ok_or(HubError::NotFound)
    }

    fn cohort_ref(c: &Cohort) -> CohortRef {
        CohortRef {
            cohort_id: c.id.clone(),
            formation_id: c.formation_id.clone(),
            formation_version: c.formation_version,
            name: c.name.clone(),
            capacity: c.capacity,
        }
    }

    /// Creates a cohort with a seat capacity.
    pub async fn create_cohort(
        &self,
        actor: &Actor,
        input: CreateCohort,
    ) -> Result<CohortRef, HubError> {
        let me = actor.member()?;
        let _guard = self.catalogue_lock.lock().await;
        let catalogue = self.catalogue().await?.payload;
        if !me.authorize(
            Permission::CohortManage,
            &Self::formation_resource(&catalogue, &input.formation_id),
        ) {
            return Err(HubError::Forbidden);
        }
        self.formation_version(&input.formation_id, input.formation_version)
            .await?;
        let id = input.cohort_id.clone().unwrap_or_else(|| new_id("c"));
        if !valid_id(&id)
            || id.len() > 64
            || input.capacity == 0
            || input.name.trim().is_empty()
            || input.name.len() > 200
        {
            return Err(invalid("invalid cohort"));
        }
        let cohort = Cohort {
            id: id.clone(),
            formation_id: input.formation_id.clone(),
            formation_version: input.formation_version,
            name: input.name.clone(),
            capacity: input.capacity,
            seated: BTreeSet::new(),
            used_invites: BTreeSet::new(),
            created_at: self.now(),
        };
        match write_json(
            self.store.as_ref(),
            &format!("cohorts/{id}.json"),
            &cohort,
            Expect::Absent,
        )
        .await
        {
            Ok(_) => {}
            Err(StoreError::Conflict) => return Err(HubError::Conflict("cohort_exists")),
            Err(e) => return Err(e.into()),
        }
        let r = Self::cohort_ref(&cohort);
        self.mutate_catalogue(|cat| {
            cat.cohorts.push(r.clone());
            Ok(())
        })
        .await?;
        self.audit(
            &me.id,
            "cohort.create",
            "cohort",
            &id,
            json!({ "capacity": input.capacity }),
        )
        .await?;
        Ok(r)
    }

    async fn cohort_access(
        &self,
        me: &Member,
        cohort: &Cohort,
        permission: Permission,
    ) -> Result<(), HubError> {
        let catalogue = self.catalogue().await?.payload;
        let mut resource = Self::formation_resource(&catalogue, &cohort.formation_id);
        resource.cohort_id = Some(&cohort.id);
        if me.authorize(permission, &resource) {
            Ok(())
        } else {
            Err(HubError::Forbidden)
        }
    }

    /// Seat counts of a cohort (cohort managers and progress readers).
    pub async fn seat_status(
        &self,
        actor: &Actor,
        cohort_id: &str,
    ) -> Result<SeatStatus, HubError> {
        let me = actor.member()?;
        let cohort = self.cohort(cohort_id).await?;
        if self
            .cohort_access(me, &cohort, Permission::CohortManage)
            .await
            .is_err()
        {
            self.cohort_access(me, &cohort, Permission::ProgressRead)
                .await?;
        }
        Ok(SeatStatus {
            cohort_id: cohort.id.clone(),
            capacity: cohort.capacity,
            occupied: cohort.seated.len() as u32,
        })
    }

    /// Atomically takes a seat (idempotent for an already seated member).
    /// `invite` marks a single-use token as consumed in the same write.
    pub async fn join_seat(
        &self,
        cohort_id: &str,
        member_id: &str,
        invite: Option<&InviteToken>,
    ) -> Result<SeatStatus, HubError> {
        if !valid_id(cohort_id) {
            return Err(HubError::NotFound);
        }
        self.update::<Cohort, SeatStatus>(&format!("cohorts/{cohort_id}.json"), |c| {
            let mut c = c.ok_or(HubError::NotFound)?;
            if !c.seated.contains(member_id) {
                if let Some(t) = invite.filter(|t| t.single_use) {
                    if !c.used_invites.insert(t.token_id.clone()) {
                        return Err(HubError::Conflict("invite_used"));
                    }
                }
                if c.seated.len() as u32 >= c.capacity {
                    return Err(HubError::Conflict("cohort_full"));
                }
                c.seated.insert(member_id.to_owned());
            }
            let status = SeatStatus {
                cohort_id: c.id.clone(),
                capacity: c.capacity,
                occupied: c.seated.len() as u32,
            };
            Ok((c, status))
        })
        .await
    }

    /// Atomically releases a seat.
    pub async fn leave_seat(
        &self,
        cohort_id: &str,
        member_id: &str,
    ) -> Result<SeatStatus, HubError> {
        if !valid_id(cohort_id) {
            return Err(HubError::NotFound);
        }
        self.update::<Cohort, SeatStatus>(&format!("cohorts/{cohort_id}.json"), |c| {
            let mut c = c.ok_or(HubError::NotFound)?;
            c.seated.remove(member_id);
            let status = SeatStatus {
                cohort_id: c.id.clone(),
                capacity: c.capacity,
                occupied: c.seated.len() as u32,
            };
            Ok((c, status))
        })
        .await
    }

    // ---------------------------------------------------- admission, invites

    async fn cohort_policy(
        &self,
        cohort: &Cohort,
    ) -> Result<(EnrollmentPolicy, SignedDocument<FormationVersion>), HubError> {
        let version = self
            .formation_version(&cohort.formation_id, cohort.formation_version)
            .await?;
        Ok((version.payload.content.enrollment_policy, version))
    }

    /// Issues a hub-signed invite token for an invitation cohort.
    pub async fn issue_invite(
        &self,
        actor: &Actor,
        cohort_id: &str,
        input: IssueInvite,
    ) -> Result<SignedDocument<InviteToken>, HubError> {
        let me = actor.member()?;
        let cohort = self.cohort(cohort_id).await?;
        self.cohort_access(me, &cohort, Permission::CohortManage)
            .await?;
        let (policy, _) = self.cohort_policy(&cohort).await?;
        if policy != EnrollmentPolicy::Invitation {
            return Err(HubError::Conflict("not_an_invitation_cohort"));
        }
        if let Some(m) = &input.member_id {
            let list = self.member_list().await?;
            if !list
                .payload
                .member(m)
                .is_some_and(|m| m.has_role(Role::Learner))
            {
                return Err(invalid("invitee must be a listed learner"));
            }
        }
        let ttl = match input.ttl_hours {
            Some(h) if (1..=24 * 90).contains(&h) => Duration::hours(h),
            Some(_) => return Err(invalid("ttl_hours must be between 1 and 2160")),
            None => self.config.invite_ttl,
        };
        let now = self.now();
        let token = InviteToken {
            token_id: new_id("inv"),
            institution_id: self.config.institution_id.clone(),
            cohort_id: cohort.id.clone(),
            formation_id: cohort.formation_id.clone(),
            formation_version: cohort.formation_version,
            member_id: input.member_id.clone(),
            single_use: input.single_use.unwrap_or(true),
            issued_by: me.id.clone(),
            issued_at: now,
            expires_at: now + ttl,
        };
        let doc = self.key.sign(token)?;
        self.audit(
            &me.id,
            "invite.issue",
            "cohort",
            &cohort.id,
            json!({ "token_id": doc.payload.token_id }),
        )
        .await?;
        Ok(doc)
    }

    fn require_learner(actor: &Actor) -> Result<&Member, HubError> {
        let me = actor.member()?;
        if !me.authorize(
            Permission::LearningSelf,
            &Resource {
                owner_member: Some(&me.id),
                ..Default::default()
            },
        ) {
            return Err(HubError::Forbidden);
        }
        Ok(me)
    }

    /// A learner asks to join an approval cohort (inbox).
    pub async fn request_admission(
        &self,
        actor: &Actor,
        cohort_id: &str,
        note: Option<String>,
    ) -> Result<InboxItem, HubError> {
        let me = Self::require_learner(actor)?;
        let cohort = self.cohort(cohort_id).await?;
        let (policy, _) = self.cohort_policy(&cohort).await?;
        if policy != EnrollmentPolicy::Approval {
            return Err(HubError::Conflict("not_an_approval_cohort"));
        }
        if note.as_ref().is_some_and(|n| n.len() > 2_000) {
            return Err(invalid("note too long"));
        }
        let id = format!("adm_{}_{}", cohort.id, me.id);
        let now = self.now();
        let item = self
            .update::<InboxItem, InboxItem>(&format!("inbox/{id}.json"), |current| {
                if let Some(existing) = current {
                    match existing.status {
                        InboxStatus::Pending => return Err(HubError::Conflict("request_pending")),
                        InboxStatus::Approved => {
                            return Err(HubError::Conflict("already_admitted"));
                        }
                        InboxStatus::Rejected => {}
                    }
                }
                let item = InboxItem {
                    id: id.clone(),
                    member_id: me.id.clone(),
                    submitted_at: now,
                    status: InboxStatus::Pending,
                    decided_by: None,
                    decided_at: None,
                    decision_note: None,
                    body: InboxBody::AdmissionRequest {
                        cohort_id: cohort.id.clone(),
                        note: note.clone(),
                    },
                };
                Ok((item.clone(), item))
            })
            .await?;
        self.audit(
            &me.id,
            "admission.request",
            "cohort",
            &cohort.id,
            json!({ "item": item.id }),
        )
        .await?;
        Ok(item)
    }

    /// An author submits a curriculum contribution (inbox).
    pub async fn submit_contribution(
        &self,
        actor: &Actor,
        formation_id: &str,
        base_version: u64,
        proposal: FormationDraft,
        rationale: Option<String>,
    ) -> Result<InboxItem, HubError> {
        let me = actor.member()?;
        if !me.authorize(Permission::CurriculumContribute, &Resource::default()) {
            return Err(HubError::Forbidden);
        }
        if !valid_id(formation_id) || formation_id.len() > 64 {
            return Err(invalid("invalid formation id"));
        }
        Self::validate_draft(&proposal)?;
        if rationale.as_ref().is_some_and(|r| r.len() > 10_000) {
            return Err(invalid("rationale too long"));
        }
        let item = InboxItem {
            id: new_id("ctb"),
            member_id: me.id.clone(),
            submitted_at: self.now(),
            status: InboxStatus::Pending,
            decided_by: None,
            decided_at: None,
            decision_note: None,
            body: InboxBody::CurriculumContribution {
                formation_id: formation_id.to_owned(),
                base_version,
                proposal,
                rationale,
            },
        };
        write_json(
            self.store.as_ref(),
            &format!("inbox/{}.json", item.id),
            &item,
            Expect::Absent,
        )
        .await?;
        self.audit(
            &me.id,
            "curriculum.contribute",
            "formation",
            formation_id,
            json!({ "item": item.id, "base_version": base_version }),
        )
        .await?;
        Ok(item)
    }

    async fn may_decide(
        &self,
        me: &Member,
        item: &InboxItem,
        catalogue: &Catalogue,
    ) -> Result<bool, HubError> {
        Ok(match &item.body {
            InboxBody::AdmissionRequest { cohort_id, .. } => match self.cohort(cohort_id).await {
                Ok(c) => {
                    let mut r = Self::formation_resource(catalogue, &c.formation_id);
                    r.cohort_id = Some(cohort_id);
                    me.authorize(Permission::CohortManage, &r)
                }
                Err(HubError::NotFound) => false,
                Err(e) => return Err(e),
            },
            InboxBody::CurriculumContribution { formation_id, .. } => {
                let exists = catalogue
                    .formations
                    .iter()
                    .any(|f| &f.formation_id == formation_id);
                let r = if exists {
                    Self::formation_resource(catalogue, formation_id)
                } else {
                    Resource::default()
                };
                me.authorize(Permission::CurriculumReview, &r)
                    && me.authorize(Permission::FormationWrite, &r)
            }
        })
    }

    /// Inbox items the actor may decide, optionally only pending ones.
    pub async fn list_inbox(
        &self,
        actor: &Actor,
        pending_only: bool,
    ) -> Result<Vec<InboxItem>, HubError> {
        let me = actor.member()?;
        let catalogue = self.catalogue().await?.payload;
        let mut out = Vec::new();
        for key in self.store.list("inbox/").await? {
            if let Some((item, _)) = read_json::<InboxItem>(self.store.as_ref(), &key).await? {
                if (!pending_only || item.status == InboxStatus::Pending)
                    && self.may_decide(me, &item, &catalogue).await?
                {
                    out.push(item);
                }
            }
        }
        out.sort_by(|a, b| a.submitted_at.cmp(&b.submitted_at).then(a.id.cmp(&b.id)));
        Ok(out)
    }

    /// Decides an inbox item. Approving an admission request returns a
    /// signed [`Admission`]; approving a contribution publishes a new
    /// version (rejected as stale if the formation moved on).
    pub async fn decide(
        &self,
        actor: &Actor,
        item_id: &str,
        decision: Decision,
    ) -> Result<DecisionOutcome, HubError> {
        let me = actor.member()?;
        if !valid_id(item_id) {
            return Err(HubError::NotFound);
        }
        if decision.note.as_ref().is_some_and(|n| n.len() > 2_000) {
            return Err(invalid("note too long"));
        }
        let key = format!("inbox/{item_id}.json");
        let _guard = self.catalogue_lock.lock().await;
        let (item, _) = read_json::<InboxItem>(self.store.as_ref(), &key)
            .await?
            .ok_or(HubError::NotFound)?;
        let catalogue = self.catalogue().await?.payload;
        if !self.may_decide(me, &item, &catalogue).await? {
            return Err(HubError::Forbidden);
        }
        if item.status != InboxStatus::Pending {
            return Err(HubError::Conflict("already_decided"));
        }
        let now = self.now();
        let mut published = None;
        let mut admission = None;
        if decision.approve {
            match &item.body {
                InboxBody::CurriculumContribution {
                    formation_id,
                    base_version,
                    proposal,
                    ..
                } => {
                    let current = catalogue
                        .formations
                        .iter()
                        .find(|f| &f.formation_id == formation_id)
                        .map_or(0, |f| f.current_version);
                    if current != *base_version {
                        return Err(HubError::Conflict("stale_contribution"));
                    }
                    published = Some(
                        self.publish_locked(
                            &me.id,
                            formation_id,
                            proposal.clone(),
                            Some(item.id.clone()),
                        )
                        .await?,
                    );
                }
                InboxBody::AdmissionRequest { cohort_id, .. } => {
                    let cohort = self.cohort(cohort_id).await?;
                    let list = self.member_list().await?;
                    if list.payload.member(&item.member_id).is_none() {
                        return Err(HubError::Conflict("member_gone"));
                    }
                    let doc = self.key.sign(Admission {
                        admission_id: item.id.clone(),
                        institution_id: self.config.institution_id.clone(),
                        cohort_id: cohort.id.clone(),
                        formation_id: cohort.formation_id.clone(),
                        formation_version: cohort.formation_version,
                        member_id: item.member_id.clone(),
                        decided_by: me.id.clone(),
                        decided_at: now,
                        expires_at: now + self.config.admission_ttl,
                    })?;
                    write_json(
                        self.store.as_ref(),
                        &format!("admissions/{}/{}.json", cohort.id, item.member_id),
                        &doc,
                        Expect::Any,
                    )
                    .await?;
                    admission = Some(doc);
                }
            }
        }
        let updated = self
            .update::<InboxItem, InboxItem>(&key, |current| {
                let mut it = current.ok_or(HubError::NotFound)?;
                if it.status != InboxStatus::Pending {
                    return Err(HubError::Conflict("already_decided"));
                }
                it.status = if decision.approve {
                    InboxStatus::Approved
                } else {
                    InboxStatus::Rejected
                };
                it.decided_by = Some(me.id.clone());
                it.decided_at = Some(now);
                it.decision_note = decision.note.clone();
                Ok((it.clone(), it))
            })
            .await?;
        let action = if decision.approve {
            "inbox.approve"
        } else {
            "inbox.reject"
        };
        self.audit(&me.id, action, "inbox", item_id, json!({}))
            .await?;
        Ok(DecisionOutcome {
            item: updated,
            admission,
            published,
        })
    }

    /// The learner's stored admission for a cohort.
    pub async fn get_admission(
        &self,
        actor: &Actor,
        cohort_id: &str,
    ) -> Result<SignedDocument<Admission>, HubError> {
        let me = Self::require_learner(actor)?;
        if !valid_id(cohort_id) {
            return Err(HubError::NotFound);
        }
        self.read_signed(&format!("admissions/{cohort_id}/{}.json", me.id))
            .await?
            .ok_or(HubError::NotFound)
    }

    // ------------------------------------------------------------ enrollment

    /// Enrolls the learner: checks the admission policy, takes a seat
    /// atomically and records consent. Returns the signed version to copy.
    pub async fn enroll(&self, actor: &Actor, input: Enroll) -> Result<EnrollResult, HubError> {
        let me = Self::require_learner(actor)?;
        let cohort = self.cohort(&input.cohort_id).await?;
        let (policy, version) = self.cohort_policy(&cohort).await?;
        let now = self.now();
        let hub_key = self.key.verifying_key();
        let inst = &self.config.institution_id;
        let mut invite = None;
        match policy {
            EnrollmentPolicy::Open => {}
            EnrollmentPolicy::Invitation => {
                let doc = input
                    .invite
                    .as_ref()
                    .ok_or(HubError::Conflict("invite_required"))?;
                let token = verify_invite(doc, &hub_key, inst, &cohort.id, &me.id, now)
                    .map_err(|_| HubError::Forbidden)?;
                invite = Some(token.clone());
            }
            EnrollmentPolicy::Approval => {
                let stored: Option<SignedDocument<Admission>> = self
                    .read_signed(&format!("admissions/{}/{}.json", cohort.id, me.id))
                    .await?;
                let valid = [input.admission.as_ref(), stored.as_ref()]
                    .into_iter()
                    .flatten()
                    .any(|doc| {
                        verify_admission(doc, &hub_key, inst, &cohort.id, &me.id, now).is_ok()
                    });
                if !valid {
                    return Err(HubError::Conflict("admission_required"));
                }
            }
        }
        let seat = self.join_seat(&cohort.id, &me.id, invite.as_ref()).await?;
        if input.share_progress {
            self.write_consent(&me.id, &cohort.id).await?;
        }
        self.audit(
            &me.id,
            "cohort.join",
            "cohort",
            &cohort.id,
            json!({ "sharing": input.share_progress }),
        )
        .await?;
        Ok(EnrollResult {
            member_id: me.id.clone(),
            seat,
            sharing: input.share_progress,
            formation_version: version,
        })
    }

    async fn write_consent(&self, member_id: &str, cohort_id: &str) -> Result<(), HubError> {
        let consent = Consent {
            member_id: member_id.to_owned(),
            cohort_id: cohort_id.to_owned(),
            granted_at: self.now(),
        };
        write_json(
            self.store.as_ref(),
            &format!("consents/{cohort_id}/{member_id}.json"),
            &consent,
            Expect::Any,
        )
        .await?;
        Ok(())
    }

    /// Grants or withdraws progress sharing. Withdrawing deletes the stored
    /// report (unless under legal hold) and refuses later reports.
    pub async fn set_consent(
        &self,
        actor: &Actor,
        cohort_id: &str,
        share: bool,
    ) -> Result<(), HubError> {
        let me = Self::require_learner(actor)?;
        let cohort = self.cohort(cohort_id).await?;
        if share {
            if !cohort.seated.contains(&me.id) {
                return Err(HubError::Conflict("not_enrolled"));
            }
            self.write_consent(&me.id, &cohort.id).await?;
        } else {
            self.store
                .delete(&format!("consents/{}/{}.json", cohort.id, me.id))
                .await?;
            self.purge_unconsented_reports(&me.id).await?;
        }
        let action = if share {
            "consent.grant"
        } else {
            "consent.withdraw"
        };
        self.audit(&me.id, action, "cohort", &cohort.id, json!({}))
            .await?;
        Ok(())
    }

    /// Leaves a cohort: releases the seat, withdraws consent, deletes the report.
    pub async fn leave_cohort(
        &self,
        actor: &Actor,
        cohort_id: &str,
    ) -> Result<SeatStatus, HubError> {
        let me = Self::require_learner(actor)?;
        let seat = self.leave_seat(cohort_id, &me.id).await?;
        self.store
            .delete(&format!("consents/{cohort_id}/{}.json", me.id))
            .await?;
        self.purge_unconsented_reports(&me.id).await?;
        self.audit(&me.id, "cohort.leave", "cohort", cohort_id, json!({}))
            .await?;
        Ok(seat)
    }

    // --------------------------------------------------------------- reports

    /// Accepts a signed progress report from a trusted connector key and
    /// keeps it as the learner's last report for the cohort. Older or
    /// equal-time reports are refused. Contents are never logged.
    pub async fn submit_report(&self, doc: SignedDocument<ProgressReport>) -> Result<(), HubError> {
        let now = self.now();
        let trusted = self.trusted_keys().await?;
        let report = verify_report(&doc, &trusted.payload, now).map_err(|e| match e {
            crate::verify::VerifyError::Signature(s) => HubError::Signature(s),
            _ => HubError::Forbidden,
        })?;
        if report.concepts.len() > 5_000
            || report.badges.len() > 5_000
            || report.generated_at > now + Duration::minutes(5)
            || !valid_id(&report.cohort_id)
            || report.report_id.len() > 128
            || report
                .concepts
                .iter()
                .any(|c| c.concept_id.len() > 128 || !c.mastery.is_finite())
        {
            return Err(invalid("invalid report"));
        }
        let learner = report.learner.normalized().map_err(invalid)?;
        if learner.is_pending() {
            return Err(invalid("a report must name a verified learner identity"));
        }
        let list = self.member_list().await?;
        let member = list
            .payload
            .member_by_identity(&learner)
            .filter(|m| m.has_role(Role::Learner))
            .ok_or(HubError::Forbidden)?
            .clone();
        let cohort = self.cohort(&report.cohort_id).await?;
        if cohort.formation_id != report.formation_id
            || cohort.formation_version != report.formation_version
        {
            return Err(invalid(
                "report does not match the cohort's formation version",
            ));
        }
        if !cohort.seated.contains(&member.id) {
            return Err(HubError::Conflict("not_enrolled"));
        }
        let consent_key = format!("consents/{}/{}.json", cohort.id, member.id);
        if self.store.read(&consent_key).await?.is_none() {
            return Err(HubError::Conflict("consent_required"));
        }
        let key = format!("reports/{}/{}.json", cohort.id, member.id);
        self.update::<SignedDocument<ProgressReport>, ()>(&key, |current| {
            if let Some(cur) = current {
                if cur.payload.generated_at >= doc.payload.generated_at {
                    return Err(HubError::Conflict("stale_report"));
                }
            }
            Ok((doc.clone(), ()))
        })
        .await?;
        // Close the race with a concurrent withdrawal or erasure.
        let still_member = self
            .member_list()
            .await?
            .payload
            .member(&member.id)
            .is_some();
        if !still_member || self.store.read(&consent_key).await?.is_none() {
            self.store.delete(&key).await?;
            return Err(HubError::Conflict("consent_required"));
        }
        Ok(())
    }

    async fn cohort_reports(
        &self,
        cohort_id: &str,
    ) -> Result<Vec<(String, SignedDocument<ProgressReport>)>, HubError> {
        let mut out = Vec::new();
        for key in self.store.list(&format!("reports/{cohort_id}/")).await? {
            let member = key
                .rsplit('/')
                .next()
                .unwrap_or_default()
                .trim_end_matches(".json")
                .to_owned();
            // Only reports that are currently consented are ever shown.
            if self
                .store
                .read(&format!("consents/{cohort_id}/{member}.json"))
                .await?
                .is_none()
            {
                continue;
            }
            if let Some((doc, _)) =
                read_json::<SignedDocument<ProgressReport>>(self.store.as_ref(), &key).await?
            {
                out.push((member, doc));
            }
        }
        Ok(out)
    }

    // ----------------------------------------------------------------- staff

    async fn staff_cohort(
        &self,
        actor: &Actor,
        cohort_id: &str,
    ) -> Result<(Member, Cohort), HubError> {
        let me = actor.member()?;
        if !can_read_institution_progress(&me.roles_vec()) {
            return Err(HubError::Forbidden);
        }
        let cohort = self.cohort(cohort_id).await?;
        self.cohort_access(me, &cohort, Permission::ProgressRead)
            .await?;
        Ok((me.clone(), cohort))
    }

    /// `list_trainer_cohorts`: cohorts whose progress the actor may read.
    pub async fn list_trainer_cohorts(
        &self,
        actor: &Actor,
    ) -> Result<Vec<TrainerCohort>, HubError> {
        let me = actor.member()?;
        if !can_read_institution_progress(&me.roles_vec()) {
            return Err(HubError::Forbidden);
        }
        let catalogue = self.catalogue().await?.payload;
        let mut out = Vec::new();
        for r in &catalogue.cohorts {
            let mut resource = Self::formation_resource(&catalogue, &r.formation_id);
            resource.cohort_id = Some(&r.cohort_id);
            if !me.authorize(Permission::ProgressRead, &resource) {
                continue;
            }
            let cohort = match self.cohort(&r.cohort_id).await {
                Ok(c) => c,
                Err(HubError::NotFound) => continue,
                Err(e) => return Err(e),
            };
            let sharing = self
                .store
                .list(&format!("consents/{}/", r.cohort_id))
                .await?
                .len();
            let reporting = self.cohort_reports(&r.cohort_id).await?.len();
            let formation_name = catalogue
                .formations
                .iter()
                .find(|f| f.formation_id == r.formation_id)
                .map(|f| f.name.clone())
                .unwrap_or_default();
            out.push(TrainerCohort {
                cohort: r.clone(),
                formation_name,
                occupied: cohort.seated.len() as u32,
                sharing,
                reporting,
            });
        }
        Ok(out)
    }

    /// `get_learner_progress`: the last shared report of one learner.
    pub async fn get_learner_progress(
        &self,
        actor: &Actor,
        cohort_id: &str,
        member_id: &str,
    ) -> Result<LearnerProgress, HubError> {
        let (_, cohort) = self.staff_cohort(actor, cohort_id).await?;
        if !valid_id(member_id) {
            return Err(HubError::NotFound);
        }
        if self
            .store
            .read(&format!("consents/{}/{member_id}.json", cohort.id))
            .await?
            .is_none()
        {
            return Err(HubError::NotFound);
        }
        let doc: SignedDocument<ProgressReport> = self
            .read_signed(&format!("reports/{}/{member_id}.json", cohort.id))
            .await?
            .ok_or(HubError::NotFound)?;
        let list = self.member_list().await?;
        let display_name = list
            .payload
            .member(member_id)
            .and_then(|m| m.display_name.clone());
        let mastered = doc
            .payload
            .concepts
            .iter()
            .filter(|c| c.observations > 0 && c.mastery >= MASTERY_THRESHOLD)
            .count();
        Ok(LearnerProgress {
            member_id: member_id.to_owned(),
            display_name,
            signer: doc.signer,
            report: doc.payload,
            mastered_concepts: mastered,
        })
    }

    /// `get_cohort_insights`: per-learner summary rows (sharing learners
    /// only) plus k-anonymous aggregates.
    pub async fn get_cohort_insights(
        &self,
        actor: &Actor,
        cohort_id: &str,
    ) -> Result<CohortInsights, HubError> {
        let (_, cohort) = self.staff_cohort(actor, cohort_id).await?;
        let reports = self.cohort_reports(&cohort.id).await?;
        let list = self.member_list().await?;
        let learners = reports
            .iter()
            .map(|(member, doc)| {
                let r = &doc.payload;
                LearnerRow {
                    member_id: member.clone(),
                    display_name: list
                        .payload
                        .member(member)
                        .and_then(|m| m.display_name.clone()),
                    generated_at: r.generated_at,
                    sessions: r.sessions,
                    last_session_at: r.last_session_at,
                    concept_count: r.concepts.len(),
                    observed_concepts: r.concepts.iter().filter(|c| c.observations > 0).count(),
                    mastered_concepts: r
                        .concepts
                        .iter()
                        .filter(|c| c.observations > 0 && c.mastery >= MASTERY_THRESHOLD)
                        .count(),
                    completed: r.completed,
                }
            })
            .collect();
        let statistics = self.compute_statistics(&cohort, &reports).await?;
        Ok(CohortInsights {
            cohort: Self::cohort_ref(&cohort),
            occupied: cohort.seated.len() as u32,
            learners,
            statistics,
        })
    }

    /// `get_cohort_statistics`: k-anonymous aggregates only.
    pub async fn get_cohort_statistics(
        &self,
        actor: &Actor,
        cohort_id: &str,
    ) -> Result<CohortStatistics, HubError> {
        let (_, cohort) = self.staff_cohort(actor, cohort_id).await?;
        let reports = self.cohort_reports(&cohort.id).await?;
        self.compute_statistics(&cohort, &reports).await
    }

    async fn compute_statistics(
        &self,
        cohort: &Cohort,
        reports: &[(String, SignedDocument<ProgressReport>)],
    ) -> Result<CohortStatistics, HubError> {
        let version = self
            .formation_version(&cohort.formation_id, cohort.formation_version)
            .await?;
        let concepts: Vec<String> = version
            .payload
            .content
            .concepts
            .iter()
            .map(|c| c.stable_key.clone())
            .collect();
        Ok(cohort_statistics(
            &cohort.id,
            &concepts,
            reports
                .iter()
                .filter(|(_, d)| d.payload.formation_version == cohort.formation_version)
                .map(|(m, d)| (m.as_str(), &d.payload)),
            self.now(),
        ))
    }

    // --------------------------------------------------------------- weights

    /// Recomputes and, when changed, publishes the collective weights of a
    /// formation version (FormationWrite on the formation).
    pub async fn recompute_weights(
        &self,
        actor: &Actor,
        formation_id: &str,
        version: u64,
    ) -> Result<Option<SignedDocument<CollectiveWeights>>, HubError> {
        let me = actor.member()?;
        let catalogue = self.catalogue().await?.payload;
        if !me.authorize(
            Permission::FormationWrite,
            &Self::formation_resource(&catalogue, formation_id),
        ) {
            return Err(HubError::Forbidden);
        }
        let out = self
            .recompute_weights_unchecked(formation_id, version)
            .await?;
        if let Some(doc) = &out {
            self.audit(
                &me.id,
                "weights.publish",
                "formation",
                formation_id,
                json!({ "version": version, "weights_version": doc.payload.version }),
            )
            .await?;
        }
        Ok(out)
    }

    /// Recomputes weights without an actor (background worker).
    pub async fn recompute_weights_unchecked(
        &self,
        formation_id: &str,
        version: u64,
    ) -> Result<Option<SignedDocument<CollectiveWeights>>, HubError> {
        let _guard = self.catalogue_lock.lock().await;
        let formation = self.formation_version(formation_id, version).await?;
        let concepts: Vec<String> = formation
            .payload
            .content
            .concepts
            .iter()
            .map(|c| c.stable_key.clone())
            .collect();
        let catalogue = self.catalogue().await?.payload;
        let mut reports = Vec::new();
        for c in catalogue
            .cohorts
            .iter()
            .filter(|c| c.formation_id == formation_id && c.formation_version == version)
        {
            reports.extend(self.cohort_reports(&c.cohort_id).await?);
        }
        let current = match self.weights(formation_id, version).await {
            Ok(doc) => Some(doc.payload),
            Err(HubError::NotFound) => None,
            Err(e) => return Err(e),
        };
        let Some(next) = recompute_collective_weights(
            &self.config.institution_id,
            formation_id,
            version,
            &concepts,
            reports.iter().map(|(m, d)| (m.as_str(), &d.payload)),
            current.as_ref(),
            self.now(),
        ) else {
            return Ok(None);
        };
        let doc = self.key.sign(next)?;
        let n = doc.payload.version;
        write_json(
            self.store.as_ref(),
            &format!("weights/{formation_id}/{version}/{n}.json"),
            &doc,
            Expect::Absent,
        )
        .await?;
        let digest = doc.digest()?;
        self.mutate_catalogue(|cat| {
            let v = cat
                .formations
                .iter_mut()
                .find(|f| f.formation_id == formation_id)
                .and_then(|f| f.versions.iter_mut().find(|v| v.version == version))
                .ok_or(HubError::NotFound)?;
            v.weights = Some(WeightsRef {
                version: n,
                path: format!("/v1/catalogue/weights/{formation_id}/{version}"),
                digest: digest.clone(),
            });
            Ok(())
        })
        .await?;
        Ok(Some(doc))
    }

    /// Recomputes weights of every published version; returns how many
    /// files were published.
    pub async fn recompute_all_weights(&self) -> Result<usize, HubError> {
        let catalogue = self.catalogue().await?.payload;
        let mut published = 0;
        for f in &catalogue.formations {
            for v in &f.versions {
                if self
                    .recompute_weights_unchecked(&f.formation_id, v.version)
                    .await?
                    .is_some()
                {
                    self.audit(
                        "hub",
                        "weights.publish",
                        "formation",
                        &f.formation_id,
                        json!({ "version": v.version }),
                    )
                    .await?;
                    published += 1;
                }
            }
        }
        Ok(published)
    }

    // ---------------------------------------------------------- trusted keys

    /// Adds or removes trusted connector keys and republishes the list.
    pub async fn set_trusted_keys(
        &self,
        actor: &Actor,
        change: TrustedKeysChange,
    ) -> Result<TrustedConnectorKeys, HubError> {
        let me = actor.member()?;
        if !me.authorize(Permission::IntegrationManage, &Resource::default()) {
            return Err(HubError::Forbidden);
        }
        for k in &change.add {
            k.key_id
                .verifying_key()
                .map_err(|_| invalid("invalid key id"))?;
            if k.label.len() > 200 {
                return Err(invalid("label too long"));
            }
        }
        let now = self.now();
        let (doc, ()) = self
            .republish::<TrustedConnectorKeys, ()>(TRUSTED_KEYS_KEY, |current| {
                let (doc, mut keys) = current.ok_or(HubError::NotFound)?;
                keys.keys.retain(|k| {
                    !change.remove.contains(&k.key_id)
                        && !change.add.iter().any(|a| a.key_id == k.key_id)
                });
                for a in &change.add {
                    keys.keys.push(TrustedKey {
                        key_id: a.key_id.clone(),
                        label: a.label.clone(),
                        added_at: now,
                        expires_at: a.expires_at,
                    });
                }
                keys.version = doc.payload.version + 1;
                keys.issued_at = now;
                Ok((keys, ()))
            })
            .await?;
        self.audit(
            &me.id,
            "trusted_keys.update",
            "trusted_keys",
            &doc.payload.version.to_string(),
            json!({ "added": change.add.iter().map(|k| &k.key_id).collect::<Vec<_>>(), "removed": change.remove }),
        )
        .await?;
        Ok(doc.payload)
    }

    /// Verifies a badge credential against the institution's trusted keys.
    pub async fn verify_badge(
        &self,
        credential: &crate::badge::BadgeCredential,
    ) -> Result<crate::badge::VerifiedBadge, HubError> {
        let trusted = self.trusted_keys().await?;
        crate::badge::verify_badge(credential, &trusted.payload, self.now())
            .map_err(|e| invalid(e.to_string()))
    }

    // ----------------------------------------------------------- legal holds

    /// Places a legal hold on a member (tenant management).
    pub async fn place_hold(
        &self,
        actor: &Actor,
        member_id: &str,
        reason: &str,
    ) -> Result<LegalHold, HubError> {
        let me = actor.member()?;
        if !me.authorize(Permission::TenantManage, &Resource::default()) {
            return Err(HubError::Forbidden);
        }
        if !valid_id(member_id) || reason.trim().is_empty() || reason.len() > 2_000 {
            return Err(invalid("invalid hold"));
        }
        let hold = LegalHold {
            id: new_id("hold"),
            member_id: member_id.to_owned(),
            reason: reason.to_owned(),
            placed_by: me.id.clone(),
            placed_at: self.now(),
            released_at: None,
            released_by: None,
        };
        write_json(
            self.store.as_ref(),
            &format!("holds/{}.json", hold.id),
            &hold,
            Expect::Absent,
        )
        .await?;
        self.audit(
            &me.id,
            "legal_hold.place",
            "member",
            member_id,
            json!({ "hold": hold.id }),
        )
        .await?;
        Ok(hold)
    }

    /// Releases a hold; the record stays. Reports retained only because of
    /// the hold are then deleted.
    pub async fn release_hold(&self, actor: &Actor, hold_id: &str) -> Result<LegalHold, HubError> {
        let me = actor.member()?;
        if !me.authorize(Permission::TenantManage, &Resource::default()) {
            return Err(HubError::Forbidden);
        }
        if !valid_id(hold_id) {
            return Err(HubError::NotFound);
        }
        let now = self.now();
        let hold = self
            .update::<LegalHold, LegalHold>(&format!("holds/{hold_id}.json"), |h| {
                let mut h = h.ok_or(HubError::NotFound)?;
                if h.released_at.is_some() {
                    return Err(HubError::Conflict("already_released"));
                }
                h.released_at = Some(now);
                h.released_by = Some(me.id.clone());
                Ok((h.clone(), h))
            })
            .await?;
        self.purge_unconsented_reports(&hold.member_id).await?;
        self.audit(
            &me.id,
            "legal_hold.release",
            "member",
            &hold.member_id,
            json!({ "hold": hold.id }),
        )
        .await?;
        Ok(hold)
    }

    /// Lists legal holds (tenant management or audit readers).
    pub async fn list_holds(&self, actor: &Actor) -> Result<Vec<LegalHold>, HubError> {
        let me = actor.member()?;
        if !me.authorize(Permission::TenantManage, &Resource::default())
            && !me.authorize(Permission::AuditRead, &Resource::default())
        {
            return Err(HubError::Forbidden);
        }
        let mut out = Vec::new();
        for key in self.store.list("holds/").await? {
            if let Some((h, _)) = read_json::<LegalHold>(self.store.as_ref(), &key).await? {
                out.push(h);
            }
        }
        Ok(out)
    }

    /// Reads the audit log.
    pub async fn audit_log(
        &self,
        actor: &Actor,
        after: u64,
        limit: usize,
    ) -> Result<Vec<AuditEntry>, HubError> {
        let me = actor.member()?;
        if !me.authorize(Permission::AuditRead, &Resource::default()) {
            return Err(HubError::Forbidden);
        }
        Ok(self
            .store
            .audit_entries(after, limit.clamp(1, 1_000))
            .await?)
    }
}

fn identity_type(identity: &Identity) -> &'static str {
    match identity {
        Identity::Storage { .. } => "storage",
        Identity::Nostr { .. } => "nostr",
        Identity::Ed25519 { .. } => "ed25519",
        Identity::Email { .. } => "email",
        Identity::External { .. } => "external",
    }
}

/// Allocates an id `<prefix>_<32 hex>`.
pub fn new_id(prefix: &str) -> String {
    format!("{prefix}_{}", uuid::Uuid::new_v4().simple())
}

#[cfg(test)]
#[path = "hub_tests.rs"]
mod tests;
