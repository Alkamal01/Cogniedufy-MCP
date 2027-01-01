use super::*;
use crate::store::{JsonDirHubStore, MemoryHubStore, verify_audit_chain};

struct Fixture {
    hub: Arc<Hub>,
    owner_key: SigningKey,
    connector: SigningKey,
}

fn nostr(n: u64) -> Identity {
    Identity::Nostr {
        pubkey: format!("{n:064x}"),
    }
}

async fn fixture_with(store: Arc<dyn HubStore>) -> Fixture {
    let owner_key = SigningKey::generate();
    let connector = SigningKey::generate();
    let hub = Arc::new(Hub::new(
        store,
        SigningKey::generate(),
        HubConfig::new("inst", "Institute"),
    ));
    hub.bootstrap(Some(Identity::Ed25519 {
        key: owner_key.key_id(),
    }))
    .await
    .unwrap();
    let f = Fixture {
        hub,
        owner_key,
        connector,
    };
    let owner = f.owner().await;
    f.hub
        .set_trusted_keys(
            &owner,
            TrustedKeysChange {
                add: vec![TrustedKeyInput {
                    key_id: f.connector.key_id(),
                    label: "connector".into(),
                    expires_at: None,
                }],
                remove: vec![],
            },
        )
        .await
        .unwrap();
    f
}

async fn fixture() -> Fixture {
    fixture_with(Arc::new(MemoryHubStore::new())).await
}

impl Fixture {
    async fn owner(&self) -> Actor {
        self.hub
            .resolve_key(&self.owner_key.key_id(), None, None)
            .await
            .unwrap()
    }

    async fn actor(&self, identity: &Identity) -> Actor {
        let list = self.hub.member_list().await.unwrap();
        Actor::Member(list.payload.member_by_identity(identity).unwrap().clone())
    }

    async fn add(&self, identity: Identity, roles: &[Role], cohorts: &[&str]) -> Member {
        let owner = self.owner().await;
        self.hub
            .invite_member(
                &owner,
                InviteMember {
                    identities: vec![identity],
                    roles: roles.iter().copied().collect(),
                    display_name: None,
                    assigned_cohorts: cohorts.iter().map(|c| (*c).to_owned()).collect(),
                    assigned_formations: vec![],
                },
            )
            .await
            .unwrap()
    }

    async fn formation(&self, policy: EnrollmentPolicy, capacity: u32) -> String {
        let owner = self.owner().await;
        self.hub
            .publish_formation_version(
                &owner,
                "math",
                FormationDraft {
                    name: "Math".into(),
                    description: String::new(),
                    enrollment_policy: policy,
                    concepts: vec![FormationConcept {
                        stable_key: "a".into(),
                        label: "A".into(),
                        description: None,
                        module: None,
                        prerequisites: vec![],
                        metadata: serde_json::Value::Null,
                    }],
                    metadata: serde_json::Value::Null,
                },
            )
            .await
            .unwrap();
        self.hub
            .create_cohort(
                &owner,
                CreateCohort {
                    cohort_id: Some("c1".into()),
                    formation_id: "math".into(),
                    formation_version: 1,
                    name: "Cohort".into(),
                    capacity,
                },
            )
            .await
            .unwrap()
            .cohort_id
    }

    fn report(&self, learner: &Identity, at: DateTime<Utc>) -> SignedDocument<ProgressReport> {
        self.connector
            .sign(ProgressReport {
                report_id: new_id("r"),
                institution_id: "inst".into(),
                learner: learner.clone(),
                cohort_id: "c1".into(),
                formation_id: "math".into(),
                formation_version: 1,
                generated_at: at,
                sessions: 2,
                last_session_at: Some(at),
                enrolled_at: at,
                completed: false,
                concepts: vec![ConceptSummary {
                    concept_id: "a".into(),
                    mastery: 0.9,
                    observations: 6,
                    last_reviewed_at: Some(at),
                    bkt_estimate: None,
                }],
                badges: vec![],
            })
            .unwrap()
    }
}

fn enroll(cohort: &str, share: bool) -> Enroll {
    Enroll {
        cohort_id: cohort.into(),
        invite: None,
        admission: None,
        share_progress: share,
    }
}

#[tokio::test]
async fn member_list_versions_increase_and_chain() {
    let f = fixture().await;
    let v0 = f.hub.member_list().await.unwrap();
    let m = f.add(nostr(1), &[Role::Learner], &[]).await;
    let v1 = f.hub.member_list().await.unwrap();
    assert_eq!(v1.payload.version, v0.payload.version + 1);
    assert_eq!(v1.payload.previous_digest, Some(v0.digest().unwrap()));
    let owner = f.owner().await;
    f.hub
        .set_member_roles(
            &owner,
            &m.id,
            SetMemberRoles {
                roles: [Role::Learner, Role::Author].into(),
                assigned_cohorts: None,
                assigned_formations: None,
            },
        )
        .await
        .unwrap();
    let v2 = f.hub.member_list().await.unwrap();
    assert_eq!(v2.payload.version, v1.payload.version + 1);
    v2.verify_with(&f.hub.verifying_key()).unwrap();
    let mut tracker = crate::verify::MemberListTracker::default();
    tracker
        .accept(&v2, &f.hub.verifying_key(), f.hub.now())
        .unwrap();
    assert!(
        tracker
            .accept(&v1, &f.hub.verifying_key(), f.hub.now())
            .is_err()
    );
}

#[tokio::test]
async fn owner_rules_follow_go() {
    let f = fixture().await;
    let admin = f.add(nostr(2), &[Role::Admin], &[]).await;
    let admin_actor = Actor::Member(admin.clone());
    let learner = f.add(nostr(3), &[Role::Learner], &[]).await;
    // An admin cannot grant owner, support or service_account.
    for role in [Role::Owner, Role::Support, Role::ServiceAccount] {
        let r = f
            .hub
            .set_member_roles(
                &admin_actor,
                &learner.id,
                SetMemberRoles {
                    roles: [role].into(),
                    assigned_cohorts: None,
                    assigned_formations: None,
                },
            )
            .await;
        assert!(matches!(r, Err(HubError::Forbidden)), "{role:?}");
    }
    // An admin cannot remove the owner.
    let owner = f.owner().await;
    let owner_id = owner.member().unwrap().id.clone();
    assert!(matches!(
        f.hub.remove_member(&admin_actor, &owner_id).await,
        Err(HubError::Forbidden)
    ));
    // The last owner cannot be demoted, nor remove themselves.
    let r = f
        .hub
        .set_member_roles(
            &owner,
            &owner_id,
            SetMemberRoles {
                roles: [Role::Admin].into(),
                assigned_cohorts: None,
                assigned_formations: None,
            },
        )
        .await;
    assert!(matches!(r, Err(HubError::Conflict("last_owner"))));
    assert!(matches!(
        f.hub.remove_member(&owner, &owner_id).await,
        Err(HubError::Conflict("cannot_remove_self"))
    ));
    assert!(matches!(
        f.hub.leave_institution(&owner).await,
        Err(HubError::Conflict("last_owner"))
    ));
    // A learner cannot manage members.
    let la = Actor::Member(learner);
    assert!(matches!(
        f.hub.list_members(&la).await,
        Err(HubError::Forbidden)
    ));
    // Duplicate identity.
    let r = f
        .hub
        .invite_member(
            &owner,
            InviteMember {
                identities: vec![nostr(3)],
                roles: [Role::Learner].into(),
                display_name: None,
                assigned_cohorts: vec![],
                assigned_formations: vec![],
            },
        )
        .await;
    assert!(matches!(r, Err(HubError::Conflict("already_member"))));
}

#[tokio::test]
async fn ownership_transfer_requires_owner_signature() {
    let f = fixture().await;
    let next_key = SigningKey::generate();
    let next = f
        .add(
            Identity::Ed25519 {
                key: next_key.key_id(),
            },
            &[Role::Admin],
            &[],
        )
        .await;
    let owner = f.owner().await;
    let owner_id = owner.member().unwrap().id.clone();
    let version = f.hub.member_list().await.unwrap().payload.version;
    let transfer = OwnershipTransfer {
        institution_id: "inst".into(),
        from_member: owner_id.clone(),
        to_member: next.id.clone(),
        member_list_version: version,
        signed_at: f.hub.now(),
    };
    // Signed by the wrong key.
    let forged = next_key.sign(transfer.clone()).unwrap();
    assert!(f.hub.transfer_ownership(&owner, forged).await.is_err());
    let signed = f.owner_key.sign(transfer).unwrap();
    let list = f
        .hub
        .transfer_ownership(&owner, signed.clone())
        .await
        .unwrap();
    assert!(list.member(&next.id).unwrap().has_role(Role::Owner));
    let old = list.member(&owner_id).unwrap();
    assert!(!old.has_role(Role::Owner) && old.has_role(Role::Admin));
    // Replay against the new list version fails.
    let owner = f
        .actor(&Identity::Ed25519 {
            key: next_key.key_id(),
        })
        .await;
    assert!(f.hub.transfer_ownership(&owner, signed).await.is_err());
}

#[tokio::test]
async fn pending_email_binds_on_first_verified_sign_in() {
    let f = fixture().await;
    let m = f
        .add(
            Identity::Email {
                email: "Ada@Example.org".into(),
            },
            &[Role::Learner],
            &[],
        )
        .await;
    let storage = Identity::Storage {
        provider: "google".into(),
        account_id: "1234".into(),
    };
    // Without a verified email nothing binds.
    let none = f
        .hub
        .resolve_identity(&VerifiedIdentity {
            identity: storage.clone(),
            verified_email: None,
        })
        .await
        .unwrap();
    assert!(none.is_none());
    let bound = f
        .hub
        .resolve_identity(&VerifiedIdentity {
            identity: storage.clone(),
            verified_email: Some("ada@example.org".into()),
        })
        .await
        .unwrap()
        .unwrap();
    assert_eq!(bound.id, m.id);
    assert_eq!(bound.identities, vec![storage.clone()]);
    // Later sign-ins match the account id directly.
    let again = f
        .hub
        .resolve_identity(&VerifiedIdentity {
            identity: storage,
            verified_email: None,
        })
        .await
        .unwrap()
        .unwrap();
    assert_eq!(again.id, m.id);
    // An email identity alone never authenticates.
    assert!(
        f.hub
            .resolve_identity(&VerifiedIdentity {
                identity: Identity::Email {
                    email: "ada@example.org".into()
                },
                verified_email: None
            })
            .await
            .is_err()
    );
}

async fn concurrent_joins(store: Arc<dyn HubStore>) {
    let f = fixture_with(store).await;
    f.formation(EnrollmentPolicy::Open, 10).await;
    let mut tasks = Vec::new();
    for i in 0..60u64 {
        let hub = f.hub.clone();
        tasks.push(tokio::spawn(async move {
            hub.join_seat("c1", &format!("m_{i}"), None).await
        }));
    }
    let mut ok = 0;
    let mut full = 0;
    for t in tasks {
        match t.await.unwrap() {
            Ok(_) => ok += 1,
            Err(HubError::Conflict("cohort_full")) => full += 1,
            Err(e) => panic!("{e}"),
        }
    }
    assert_eq!((ok, full), (10, 50));
    let owner = f.owner().await;
    assert_eq!(f.hub.seat_status(&owner, "c1").await.unwrap().occupied, 10);
    // Idempotent re-join of a seated member, then leave frees a seat.
    let seated = f
        .hub
        .cohort("c1")
        .await
        .unwrap()
        .seated
        .iter()
        .next()
        .unwrap()
        .clone();
    f.hub.join_seat("c1", &seated, None).await.unwrap();
    assert_eq!(f.hub.leave_seat("c1", &seated).await.unwrap().occupied, 9);
    assert_eq!(
        f.hub.join_seat("c1", "m_new", None).await.unwrap().occupied,
        10
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn seat_capacity_holds_under_concurrent_joins_memory() {
    concurrent_joins(Arc::new(MemoryHubStore::new())).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn seat_capacity_holds_under_concurrent_joins_json_dir() {
    let dir = tempfile::tempdir().unwrap();
    concurrent_joins(Arc::new(JsonDirHubStore::open(dir.path()).await.unwrap())).await;
}

#[tokio::test]
async fn reports_need_trust_consent_and_freshness() {
    let f = fixture().await;
    f.formation(EnrollmentPolicy::Open, 5).await;
    let id = nostr(7);
    f.add(id.clone(), &[Role::Learner], &[]).await;
    let learner = f.actor(&id).await;
    let now = f.hub.now();
    // Not enrolled yet.
    assert!(matches!(
        f.hub.submit_report(f.report(&id, now)).await,
        Err(HubError::Conflict("not_enrolled"))
    ));
    f.hub.enroll(&learner, enroll("c1", false)).await.unwrap();
    assert!(matches!(
        f.hub.submit_report(f.report(&id, now)).await,
        Err(HubError::Conflict("consent_required"))
    ));
    f.hub.set_consent(&learner, "c1", true).await.unwrap();
    f.hub.submit_report(f.report(&id, now)).await.unwrap();
    // Same or older report refused; newer accepted.
    assert!(matches!(
        f.hub.submit_report(f.report(&id, now)).await,
        Err(HubError::Conflict("stale_report"))
    ));
    f.hub
        .submit_report(f.report(&id, now + Duration::seconds(1)))
        .await
        .unwrap();
    // Untrusted key.
    let rogue = SigningKey::generate();
    let mut doc = f.report(&id, now + Duration::seconds(2));
    doc = rogue.sign(doc.payload).unwrap();
    assert!(matches!(
        f.hub.submit_report(doc).await,
        Err(HubError::Forbidden)
    ));
    // Tampered.
    let mut doc = f.report(&id, now + Duration::seconds(3));
    doc.payload.concepts[0].mastery = 0.1;
    assert!(matches!(
        f.hub.submit_report(doc).await,
        Err(HubError::Signature(_))
    ));
    // Withdrawal deletes and excludes.
    f.hub.set_consent(&learner, "c1", false).await.unwrap();
    assert!(
        f.hub
            .store()
            .read(&format!("reports/c1/{}.json", learner.member().unwrap().id))
            .await
            .unwrap()
            .is_none()
    );
    assert!(matches!(
        f.hub
            .submit_report(f.report(&id, now + Duration::seconds(4)))
            .await,
        Err(HubError::Conflict("consent_required"))
    ));
}

#[tokio::test]
async fn erasure_removes_reports_but_keeps_audit() {
    let f = fixture().await;
    f.formation(EnrollmentPolicy::Open, 5).await;
    let id = nostr(8);
    let member = f.add(id.clone(), &[Role::Learner], &[]).await;
    let learner = f.actor(&id).await;
    f.hub.enroll(&learner, enroll("c1", true)).await.unwrap();
    f.hub
        .submit_report(f.report(&id, f.hub.now()))
        .await
        .unwrap();
    let before = f.hub.store().audit_entries(0, 1000).await.unwrap();
    let owner = f.owner().await;
    f.hub.remove_member(&owner, &member.id).await.unwrap();
    let report_key = format!("reports/c1/{}.json", member.id);
    assert!(f.hub.store().read(&report_key).await.unwrap().is_none());
    assert!(
        f.hub
            .store()
            .read(&format!("consents/c1/{}.json", member.id))
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        f.hub
            .member_list()
            .await
            .unwrap()
            .payload
            .member(&member.id)
            .is_none()
    );
    assert!(
        !f.hub
            .cohort("c1")
            .await
            .unwrap()
            .seated
            .contains(&member.id)
    );
    let after = f.hub.store().audit_entries(0, 1000).await.unwrap();
    assert!(after.len() > before.len());
    assert_eq!(&after[..before.len()], &before[..]);
    assert!(verify_audit_chain(&after));
    assert!(
        after
            .iter()
            .any(|e| e.action == "member.erase" && e.target_id == member.id)
    );
    // Audit entries never carry report contents.
    assert!(!serde_json::to_string(&after).unwrap().contains("mastery"));
    // The erased learner is excluded from new reports.
    assert!(matches!(
        f.hub.submit_report(f.report(&id, f.hub.now())).await,
        Err(HubError::Forbidden)
    ));
}

#[tokio::test]
async fn legal_hold_retains_reports_until_release() {
    let f = fixture().await;
    f.formation(EnrollmentPolicy::Open, 5).await;
    let id = nostr(9);
    let member = f.add(id.clone(), &[Role::Learner], &[]).await;
    let learner = f.actor(&id).await;
    f.hub.enroll(&learner, enroll("c1", true)).await.unwrap();
    f.hub
        .submit_report(f.report(&id, f.hub.now()))
        .await
        .unwrap();
    let owner = f.owner().await;
    let hold = f
        .hub
        .place_hold(&owner, &member.id, "litigation")
        .await
        .unwrap();
    f.hub.leave_institution(&learner).await.unwrap();
    let report_key = format!("reports/c1/{}.json", member.id);
    assert!(f.hub.store().read(&report_key).await.unwrap().is_some());
    // Staff cannot read it: consent is gone.
    assert!(
        f.hub
            .get_learner_progress(&owner, "c1", &member.id)
            .await
            .is_err()
    );
    let released = f.hub.release_hold(&owner, &hold.id).await.unwrap();
    assert!(released.released_at.is_some());
    assert!(f.hub.store().read(&report_key).await.unwrap().is_none());
    // The hold record stays.
    assert_eq!(f.hub.list_holds(&owner).await.unwrap().len(), 1);
}

#[tokio::test]
async fn trainer_reads_only_assigned_cohorts() {
    let f = fixture().await;
    f.formation(EnrollmentPolicy::Open, 5).await;
    let t1 = Actor::Member(f.add(nostr(20), &[Role::Trainer], &["c1"]).await);
    let t2 = Actor::Member(f.add(nostr(21), &[Role::Trainer], &["other"]).await);
    let support = Actor::Member(f.add(nostr(22), &[Role::Admin, Role::Support], &[]).await);
    let id = nostr(23);
    let member = f.add(id.clone(), &[Role::Learner], &[]).await;
    let learner = f.actor(&id).await;
    f.hub.enroll(&learner, enroll("c1", true)).await.unwrap();
    f.hub
        .submit_report(f.report(&id, f.hub.now()))
        .await
        .unwrap();
    let p = f
        .hub
        .get_learner_progress(&t1, "c1", &member.id)
        .await
        .unwrap();
    assert_eq!(p.mastered_concepts, 1);
    assert_eq!(p.signer, f.connector.key_id());
    assert!(matches!(
        f.hub.get_learner_progress(&t2, "c1", &member.id).await,
        Err(HubError::Forbidden)
    ));
    assert!(matches!(
        f.hub.get_learner_progress(&support, "c1", &member.id).await,
        Err(HubError::Forbidden)
    ));
    assert_eq!(f.hub.list_trainer_cohorts(&t1).await.unwrap().len(), 1);
    assert!(f.hub.list_trainer_cohorts(&t2).await.unwrap().is_empty());
    // One learner: aggregates suppressed.
    let insights = f.hub.get_cohort_insights(&t1, "c1").await.unwrap();
    assert_eq!(insights.learners.len(), 1);
    assert_eq!(insights.statistics.mean_mastery.value, None);
}

#[tokio::test]
async fn collective_weights_are_published_in_the_catalogue() {
    let f = fixture().await;
    f.formation(EnrollmentPolicy::Open, 100).await;
    let now = f.hub.now();
    for i in 0..30u64 {
        let id = nostr(100 + i);
        f.add(id.clone(), &[Role::Learner], &[]).await;
        let learner = f.actor(&id).await;
        f.hub.enroll(&learner, enroll("c1", true)).await.unwrap();
        let mut report = f.report(&id, now).payload;
        report.concepts[0].bkt_estimate = Some(BktParams {
            p_learn: 0.3,
            p_forget: 0.05,
            p_slip: 0.1,
            p_guess: 0.2,
        });
        f.hub
            .submit_report(f.connector.sign(report).unwrap())
            .await
            .unwrap();
    }
    let owner = f.owner().await;
    let doc = f
        .hub
        .recompute_weights(&owner, "math", 1)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(doc.payload.concepts[0].contributors, 30);
    doc.verify_with(&f.hub.verifying_key()).unwrap();
    let cat = f.hub.catalogue().await.unwrap();
    assert_eq!(
        cat.payload.formations[0].versions[0]
            .weights
            .as_ref()
            .unwrap()
            .version,
        1
    );
    assert_eq!(f.hub.weights("math", 1).await.unwrap(), doc);
    // Unchanged inputs publish nothing new.
    assert!(
        f.hub
            .recompute_weights(&owner, "math", 1)
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn admission_by_invitation_and_approval() {
    let f = fixture().await;
    f.formation(EnrollmentPolicy::Invitation, 5).await;
    let owner = f.owner().await;
    let a = nostr(30);
    let b = nostr(31);
    f.add(a.clone(), &[Role::Learner], &[]).await;
    f.add(b.clone(), &[Role::Learner], &[]).await;
    let la = f.actor(&a).await;
    let lb = f.actor(&b).await;
    assert!(matches!(
        f.hub.enroll(&la, enroll("c1", false)).await,
        Err(HubError::Conflict("invite_required"))
    ));
    let invite = f
        .hub
        .issue_invite(&owner, "c1", IssueInvite::default())
        .await
        .unwrap();
    let mut with_invite = enroll("c1", false);
    with_invite.invite = Some(invite.clone());
    f.hub.enroll(&la, with_invite.clone()).await.unwrap();
    // Single use: another learner cannot reuse it.
    assert!(matches!(
        f.hub.enroll(&lb, with_invite).await,
        Err(HubError::Conflict("invite_used"))
    ));

    // Approval formation version 2 with its own cohort.
    let cohort = {
        let mut draft = f
            .hub
            .formation_version("math", 1)
            .await
            .unwrap()
            .payload
            .content;
        draft.enrollment_policy = EnrollmentPolicy::Approval;
        f.hub
            .publish_formation_version(&owner, "math", draft)
            .await
            .unwrap();
        f.hub
            .create_cohort(
                &owner,
                CreateCohort {
                    cohort_id: Some("c2".into()),
                    formation_id: "math".into(),
                    formation_version: 2,
                    name: "Approval".into(),
                    capacity: 5,
                },
            )
            .await
            .unwrap()
    };
    assert!(matches!(
        f.hub.enroll(&lb, enroll(&cohort.cohort_id, false)).await,
        Err(HubError::Conflict("admission_required"))
    ));
    let item = f
        .hub
        .request_admission(&lb, "c2", Some("please".into()))
        .await
        .unwrap();
    assert!(matches!(
        f.hub.request_admission(&lb, "c2", None).await,
        Err(HubError::Conflict("request_pending"))
    ));
    // A learner cannot decide.
    assert!(matches!(
        f.hub
            .decide(
                &la,
                &item.id,
                Decision {
                    approve: true,
                    note: None
                }
            )
            .await,
        Err(HubError::Forbidden)
    ));
    assert_eq!(f.hub.list_inbox(&owner, true).await.unwrap().len(), 1);
    let outcome = f
        .hub
        .decide(
            &owner,
            &item.id,
            Decision {
                approve: true,
                note: None,
            },
        )
        .await
        .unwrap();
    let admission = outcome.admission.unwrap();
    admission.verify_with(&f.hub.verifying_key()).unwrap();
    assert_eq!(f.hub.get_admission(&lb, "c2").await.unwrap(), admission);
    f.hub.enroll(&lb, enroll("c2", false)).await.unwrap();
    assert!(matches!(
        f.hub
            .decide(
                &owner,
                &item.id,
                Decision {
                    approve: true,
                    note: None
                }
            )
            .await,
        Err(HubError::Conflict("already_decided"))
    ));
}

#[tokio::test]
async fn contributions_are_reviewed_and_published() {
    let f = fixture().await;
    f.formation(EnrollmentPolicy::Open, 5).await;
    let author = Actor::Member(f.add(nostr(40), &[Role::Author], &[]).await);
    let learner = Actor::Member(f.add(nostr(41), &[Role::Learner], &[]).await);
    let owner = f.owner().await;
    let mut draft = f
        .hub
        .formation_version("math", 1)
        .await
        .unwrap()
        .payload
        .content;
    draft.name = "Math, revised".into();
    assert!(matches!(
        f.hub
            .submit_contribution(&learner, "math", 1, draft.clone(), None)
            .await,
        Err(HubError::Forbidden)
    ));
    let item = f
        .hub
        .submit_contribution(&author, "math", 1, draft.clone(), Some("clearer".into()))
        .await
        .unwrap();
    let stale = f
        .hub
        .submit_contribution(&author, "math", 0, draft, None)
        .await
        .unwrap();
    assert!(matches!(
        f.hub
            .decide(
                &author,
                &item.id,
                Decision {
                    approve: true,
                    note: None
                }
            )
            .await,
        Err(HubError::Forbidden)
    ));
    let outcome = f
        .hub
        .decide(
            &owner,
            &item.id,
            Decision {
                approve: true,
                note: Some("ok".into()),
            },
        )
        .await
        .unwrap();
    let published = outcome.published.unwrap();
    assert_eq!(published.payload.version, 2);
    assert_eq!(
        published.payload.source_contribution.as_deref(),
        Some(item.id.as_str())
    );
    assert_eq!(
        f.hub.catalogue().await.unwrap().payload.formations[0].current_version,
        2
    );
    assert!(matches!(
        f.hub
            .decide(
                &owner,
                &stale.id,
                Decision {
                    approve: true,
                    note: None
                }
            )
            .await,
        Err(HubError::Conflict("stale_contribution"))
    ));
}
