//! What every storage backend must do, whatever database it uses.
//!
//! Each public function of the modules below is a scenario over the storage
//! traits. A backend's integration tests run them all with
//! [`identity_contract!`], each on empty storage of its own, so the backends
//! cannot drift apart.

use std::sync::Arc;

use hekatekey_identity::audit::AuditStore;
use hekatekey_identity::credential::CredentialStore;
use hekatekey_identity::group::GroupStore;
use hekatekey_identity::invitation::InvitationStore;
use hekatekey_identity::lockout::LockoutStore;
use hekatekey_identity::mfa::MfaStore;
use hekatekey_identity::org_store::OrganizationStore;
use hekatekey_identity::password_reset::PasswordResetStore;
use hekatekey_identity::rate_limit::RateLimitStore;
use hekatekey_identity::session::SessionStore;
use hekatekey_identity::storage::{AdminStorage, MfaChallengeStorage, Provisioner, Storage};

pub mod administration;
pub mod identity;
pub mod login_hardening;
pub mod password_reset;
pub mod provision;

/// The stores the scenarios use, all of one backend.
#[derive(Clone)]
pub struct Stores {
    pub orgs: Arc<dyn OrganizationStore>,
    pub sessions: Arc<dyn SessionStore>,
    pub credentials: Arc<dyn CredentialStore>,
    pub invitations: Arc<dyn InvitationStore>,
    pub provisioner: Arc<dyn Provisioner>,
    pub password_resets: Arc<dyn PasswordResetStore>,
    pub groups: Arc<dyn GroupStore>,
    pub admin: Arc<dyn AdminStorage>,
    pub lockouts: Arc<dyn LockoutStore>,
    pub rate_limits: Arc<dyn RateLimitStore>,
    pub audit: Arc<dyn AuditStore>,
    pub mfa: Arc<dyn MfaStore>,
    pub mfa_challenges: Arc<dyn MfaChallengeStorage>,
}

impl From<Storage> for Stores {
    fn from(s: Storage) -> Self {
        Stores {
            orgs: s.orgs,
            sessions: s.sessions,
            credentials: s.credentials,
            invitations: s.invitations,
            provisioner: s.provisioner,
            password_resets: s.password_resets,
            groups: s.groups,
            admin: s.admin,
            lockouts: s.lockouts,
            rate_limits: s.rate_limits,
            audit: s.audit,
            mfa: s.mfa,
            mfa_challenges: s.mfa_challenges,
        }
    }
}

/// One `#[tokio::test]` per scenario. `$open` is an async function returning
/// `Option<(Stores, Guard)>`, `None` to skip; `Guard` has an async `cleanup`.
#[macro_export]
macro_rules! identity_contract {
    ($open:path) => {
        $crate::contract_tests! { $open;
            identity::create_org_and_add_members_with_different_roles,
            identity::organization_timezone_defaults_to_utc_and_can_be_updated,
            identity::add_member_rejects_super_admin,
            identity::last_active_owner_guard_blocks_removal_and_demotion,
            identity::pending_owner_invite_does_not_count_as_an_active_owner,
            identity::invite_lifecycle_guards,
            identity::transfer_ownership_guard,
            identity::create_group_hierarchy_and_list_members,
            identity::group_parent_must_belong_to_the_same_org,
            identity::authenticate_with_correct_wrong_and_unknown_credentials,
            identity::session_created_then_revoked_is_no_longer_active,
            identity::revoke_all_sessions_for_user_signs_out_everywhere,
            identity::totp_confirm_with_correct_code_activates,
            identity::totp_confirm_with_wrong_code_is_rejected_and_does_not_activate,
            identity::totp_verify_accepts_current_code_and_rejects_replay,
            identity::totp_verify_refuses_codes_not_newer_than_the_last_accepted,
            identity::totp_backup_code_is_single_use,
            identity::totp_disable_deactivates_mfa_and_backup_codes,
            identity::deleting_an_organization_deletes_the_second_factors_enrolled_in_it,
            administration::member_directory_searches_filters_pages_and_reports_activity,
            administration::suspension_disable_and_org_suspension_drive_access_state_and_owner_count,
            administration::platform_admin_registry_grants_and_revokes_idempotently,
            administration::session_administration_never_crosses_the_organization_boundary,
            login_hardening::lockout_counts_locks_and_clears,
            login_hardening::concurrent_failures_are_all_counted,
            login_hardening::rate_limit_counts_exactly_under_concurrency,
            login_hardening::mfa_challenges_are_single_use_expire_and_burn_after_too_many_wrong_codes,
            login_hardening::audit_events_are_recorded_sanitized_filtered_and_paginated,
            login_hardening::unused_backup_codes_are_counted,
            password_reset::a_reset_is_found_by_hash_and_redeemed_exactly_once,
            password_reset::a_new_reset_supersedes_the_previous_pending_one,
            password_reset::an_expired_reset_cannot_be_redeemed,
            password_reset::requests_are_counted_per_user_within_the_window,
            password_reset::a_reset_for_an_unknown_user_is_not_found,
            password_reset::concurrent_requests_leave_exactly_one_pending_reset,
            provision::signup_is_atomic_and_rejects_a_taken_email_without_leftovers,
            provision::an_organization_can_take_a_chosen_id_and_be_renamed,
            provision::an_invitation_is_redeemed_once_by_a_new_user,
            provision::an_existing_user_joins_and_a_failed_join_keeps_the_invitation_open,
            provision::an_expired_invitation_cannot_be_redeemed,
        }
    };
}

#[doc(hidden)]
#[macro_export]
macro_rules! contract_tests {
    ($open:path; $($module:ident :: $name:ident,)*) => {$(
        #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
        async fn $name() {
            let Some((stores, guard)) = $open().await else {
                eprintln!("skipping: no test database configured");
                return;
            };
            $crate::$module::$name(&stores).await;
            guard.cleanup().await;
        }
    )*};
}
