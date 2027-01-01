//! Roles and permissions, mirroring the Go `models/rbac.go` matrix.
//!
//! Roles combine: a member holds the union of the permissions of its roles.
//! Authorization is deny-by-default. Scoping follows Go:
//!
//! - a `pedagogy_manager` acting on a formation needs to own it or be
//!   assigned to it;
//! - a `trainer` reading progress, reviewing assessments or reviewing a
//!   curriculum needs an explicit assignment to the cohort;
//! - `learning:self` needs exact self ownership.
//!
//! Hub additions: the `author` role carries `curriculum:contribute` (submit
//! a contribution to the inbox). Individual progress reads additionally use
//! [`can_read_institution_progress`], which, like Go, excludes `support`
//! and `service_account` and only admits owner, admin, pedagogy manager and
//! trainer.

use serde::{Deserialize, Serialize};

/// A member role.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    /// Owns the institution; the only role that grants or removes `owner`.
    Owner,
    /// Administers members, catalogue and integrations.
    Admin,
    /// Manages formations it owns or is assigned to, their cohorts and reviews.
    PedagogyManager,
    /// Reads progress of assigned cohorts.
    Trainer,
    /// Submits curriculum contributions for review.
    Author,
    /// Enrolls and learns.
    Learner,
    /// Reads audit trail, usage and aggregate progress.
    Auditor,
    /// Operator-side support: audit and usage reads, never individual progress.
    Support,
    /// Automation identity with no human permissions.
    ServiceAccount,
}

impl Role {
    /// Every role, in declaration order.
    pub const ALL: [Role; 9] = [
        Role::Owner,
        Role::Admin,
        Role::PedagogyManager,
        Role::Trainer,
        Role::Author,
        Role::Learner,
        Role::Auditor,
        Role::Support,
        Role::ServiceAccount,
    ];

    /// Permissions granted by this role (before scoping).
    pub fn permissions(self) -> &'static [Permission] {
        use Permission::*;
        match self {
            Role::Owner => &[
                CurriculumReview,
                CurriculumContribute,
                AssessmentAdjudicate,
                TenantManage,
                MembershipManage,
                FormationWrite,
                FormationDelete,
                CohortManage,
                ProgressRead,
                BillingManage,
                AuditRead,
                IntegrationManage,
                UsageRead,
                AssessmentReview,
            ],
            Role::Admin => &[
                CurriculumReview,
                CurriculumContribute,
                AssessmentAdjudicate,
                TenantManage,
                MembershipManage,
                FormationWrite,
                FormationDelete,
                CohortManage,
                ProgressRead,
                AuditRead,
                IntegrationManage,
                UsageRead,
                AssessmentReview,
            ],
            Role::PedagogyManager => &[
                CurriculumReview,
                CurriculumContribute,
                AssessmentAdjudicate,
                FormationWrite,
                FormationDelete,
                CohortManage,
                ProgressRead,
                UsageRead,
                AssessmentReview,
            ],
            Role::Trainer => &[CurriculumReview, ProgressRead, AssessmentReview],
            Role::Author => &[CurriculumContribute],
            Role::Learner => &[LearningSelf],
            Role::Auditor => &[ProgressRead, AuditRead, UsageRead],
            Role::Support => &[ProgressRead, AuditRead, UsageRead],
            Role::ServiceAccount => &[],
        }
    }
}

/// A permission checked by hub endpoints.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Permission {
    /// Institution settings and legal holds.
    TenantManage,
    /// Invite members, change roles, erase members.
    MembershipManage,
    /// Publish formation versions.
    FormationWrite,
    /// Retire formations.
    FormationDelete,
    /// Create cohorts, issue invites, decide admissions.
    CohortManage,
    /// Read learner progress (scoped for trainers).
    ProgressRead,
    /// Read raw assessment material.
    AssessmentReview,
    /// Adjudicate assessments.
    AssessmentAdjudicate,
    /// Review curriculum contributions.
    CurriculumReview,
    /// Submit curriculum contributions (hub addition, `author` role).
    CurriculumContribute,
    /// Act on one's own learning.
    LearningSelf,
    /// Billing.
    BillingManage,
    /// Read the audit log.
    AuditRead,
    /// Manage trusted connector keys and integrations.
    IntegrationManage,
    /// Read usage.
    UsageRead,
}

/// Trusted identifiers of the resource being accessed.
#[derive(Clone, Debug, Default)]
pub struct Resource<'a> {
    /// Formation the action targets, if any.
    pub formation_id: Option<&'a str>,
    /// Member that owns the formation (catalogue `owner_member_id`).
    pub formation_owner: Option<&'a str>,
    /// Cohort the action targets, if any.
    pub cohort_id: Option<&'a str>,
    /// Member that owns the resource, for `learning:self`.
    pub owner_member: Option<&'a str>,
}

/// The parts of a member relevant to authorization.
#[derive(Clone, Copy, Debug)]
pub struct Subject<'a> {
    /// Member id.
    pub member_id: &'a str,
    /// Roles held.
    pub roles: &'a [Role],
    /// Cohorts a trainer is assigned to.
    pub assigned_cohorts: &'a [String],
    /// Formations a pedagogy manager is assigned to.
    pub assigned_formations: &'a [String],
}

/// Deny-by-default authorization, ported from Go `Principal.Authorize`.
pub fn authorize(subject: Subject<'_>, permission: Permission, resource: &Resource<'_>) -> bool {
    for &role in subject.roles {
        if !role.permissions().contains(&permission) {
            continue;
        }
        if role == Role::PedagogyManager {
            if let Some(formation) = resource.formation_id {
                if resource.formation_owner == Some(subject.member_id)
                    || subject.assigned_formations.iter().any(|f| f == formation)
                {
                    return true;
                }
                continue;
            }
        }
        if permission == Permission::LearningSelf {
            return resource.owner_member.is_some()
                && resource.owner_member == Some(subject.member_id);
        }
        if role == Role::Trainer
            && matches!(
                permission,
                Permission::ProgressRead
                    | Permission::AssessmentReview
                    | Permission::CurriculumReview
            )
        {
            if let Some(cohort) = resource.cohort_id {
                if subject.assigned_cohorts.iter().any(|c| c == cohort) {
                    return true;
                }
            }
            // An inapplicable cohort grant must not mask another role's grant.
            continue;
        }
        return true;
    }
    false
}

/// Coarse eligibility to read individual learner progress (Go
/// `CanReadInstitutionProgress`): owner, admin, pedagogy manager or trainer,
/// and neither support nor service account.
pub fn can_read_institution_progress(roles: &[Role]) -> bool {
    if roles.contains(&Role::Support) || roles.contains(&Role::ServiceAccount) {
        return false;
    }
    roles.iter().any(|r| {
        matches!(
            r,
            Role::Owner | Role::Admin | Role::PedagogyManager | Role::Trainer
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use Permission::*;

    fn subject<'a>(
        roles: &'a [Role],
        cohorts: &'a [String],
        formations: &'a [String],
    ) -> Subject<'a> {
        Subject {
            member_id: "m1",
            roles,
            assigned_cohorts: cohorts,
            assigned_formations: formations,
        }
    }

    #[test]
    fn unscoped_matrix_matches_go() {
        let none: Vec<String> = vec![];
        let r = Resource::default();
        let expect = |role: Role, allowed: &[Permission]| {
            let roles = [role];
            for p in [
                TenantManage,
                MembershipManage,
                FormationWrite,
                FormationDelete,
                CohortManage,
                AuditRead,
                IntegrationManage,
                UsageRead,
                BillingManage,
                AssessmentAdjudicate,
                CurriculumContribute,
            ] {
                assert_eq!(
                    authorize(subject(&roles, &none, &none), p, &r),
                    allowed.contains(&p),
                    "{role:?} {p:?}"
                );
            }
        };
        expect(
            Role::Owner,
            &[
                TenantManage,
                MembershipManage,
                FormationWrite,
                FormationDelete,
                CohortManage,
                AuditRead,
                IntegrationManage,
                UsageRead,
                BillingManage,
                AssessmentAdjudicate,
                CurriculumContribute,
            ],
        );
        expect(
            Role::Admin,
            &[
                TenantManage,
                MembershipManage,
                FormationWrite,
                FormationDelete,
                CohortManage,
                AuditRead,
                IntegrationManage,
                UsageRead,
                AssessmentAdjudicate,
                CurriculumContribute,
            ],
        );
        expect(
            Role::PedagogyManager,
            &[
                FormationWrite,
                FormationDelete,
                CohortManage,
                UsageRead,
                AssessmentAdjudicate,
                CurriculumContribute,
            ],
        );
        expect(Role::Trainer, &[]);
        expect(Role::Author, &[CurriculumContribute]);
        expect(Role::Learner, &[]);
        expect(Role::Auditor, &[AuditRead, UsageRead]);
        expect(Role::Support, &[AuditRead, UsageRead]);
        expect(Role::ServiceAccount, &[]);
    }

    #[test]
    fn pedagogy_manager_is_scoped_to_formations() {
        let none: Vec<String> = vec![];
        let assigned = vec!["f1".to_owned()];
        let roles = [Role::PedagogyManager];
        let f1 = Resource {
            formation_id: Some("f1"),
            ..Default::default()
        };
        let f2 = Resource {
            formation_id: Some("f2"),
            ..Default::default()
        };
        let owned = Resource {
            formation_id: Some("f2"),
            formation_owner: Some("m1"),
            ..Default::default()
        };
        assert!(authorize(
            subject(&roles, &none, &assigned),
            FormationWrite,
            &f1
        ));
        assert!(!authorize(
            subject(&roles, &none, &assigned),
            FormationWrite,
            &f2
        ));
        assert!(authorize(
            subject(&roles, &none, &none),
            FormationWrite,
            &owned
        ));
        // Combined with admin, the admin grant applies.
        let both = [Role::PedagogyManager, Role::Admin];
        assert!(authorize(subject(&both, &none, &none), FormationWrite, &f2));
    }

    #[test]
    fn trainer_needs_cohort_assignment() {
        let none: Vec<String> = vec![];
        let cohorts = vec!["c1".to_owned()];
        let roles = [Role::Trainer];
        let c1 = Resource {
            cohort_id: Some("c1"),
            ..Default::default()
        };
        let c2 = Resource {
            cohort_id: Some("c2"),
            ..Default::default()
        };
        assert!(authorize(
            subject(&roles, &cohorts, &none),
            ProgressRead,
            &c1
        ));
        assert!(!authorize(
            subject(&roles, &cohorts, &none),
            ProgressRead,
            &c2
        ));
        assert!(!authorize(
            subject(&roles, &cohorts, &none),
            ProgressRead,
            &Resource::default()
        ));
        // Trainer + auditor: the auditor's unscoped grant is not masked.
        let both = [Role::Trainer, Role::Auditor];
        assert!(authorize(subject(&both, &none, &none), ProgressRead, &c2));
    }

    #[test]
    fn learning_self_requires_ownership() {
        let none: Vec<String> = vec![];
        let roles = [Role::Learner];
        let mine = Resource {
            owner_member: Some("m1"),
            ..Default::default()
        };
        let theirs = Resource {
            owner_member: Some("m2"),
            ..Default::default()
        };
        assert!(authorize(
            subject(&roles, &none, &none),
            LearningSelf,
            &mine
        ));
        assert!(!authorize(
            subject(&roles, &none, &none),
            LearningSelf,
            &theirs
        ));
        assert!(!authorize(
            subject(&[Role::Owner], &none, &none),
            LearningSelf,
            &mine
        ));
    }

    #[test]
    fn progress_eligibility_excludes_support_and_service_accounts() {
        assert!(can_read_institution_progress(&[Role::Trainer]));
        assert!(can_read_institution_progress(&[Role::Owner, Role::Learner]));
        assert!(!can_read_institution_progress(&[Role::Auditor]));
        assert!(!can_read_institution_progress(&[
            Role::Admin,
            Role::Support
        ]));
        assert!(!can_read_institution_progress(&[
            Role::Trainer,
            Role::ServiceAccount
        ]));
        assert!(!can_read_institution_progress(&[Role::Learner]));
    }
}
