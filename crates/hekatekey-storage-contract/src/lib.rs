//! What every storage backend must do, whatever database it uses.
//!
//! Each public function of the modules below is a scenario over the storage
//! traits. A backend's integration tests run them all with
//! [`identity_contract!`], each on empty storage of its own, so the backends
//! cannot drift apart. One with Keycloak storage runs [`keycloak_contract!`]
//! too.

use std::sync::Arc;

use chrono::{DateTime, Duration, Utc};
use hekatekey_identity::agent::AgentStore;
use hekatekey_identity::audit::AuditStore;
use hekatekey_identity::backchannel::BackchannelStore;
use hekatekey_identity::client::ClientStore;
use hekatekey_identity::credential::CredentialStore;
use hekatekey_identity::device::DeviceAuthorizationStore;
use hekatekey_identity::group::GroupStore;
use hekatekey_identity::invitation::InvitationStore;
use hekatekey_identity::keycloak_import::KeycloakImporter;
use hekatekey_identity::keycloak_storage::KeycloakStore;
use hekatekey_identity::ldap::store::DirectoryStore;
use hekatekey_identity::lockout::LockoutStore;
use hekatekey_identity::mfa::MfaStore;
use hekatekey_identity::org_store::OrganizationStore;
use hekatekey_identity::par::PushedRequestStore;
use hekatekey_identity::password_reset::PasswordResetStore;
use hekatekey_identity::rate_limit::RateLimitStore;
use hekatekey_identity::required_actions::RequiredActionStore;
use hekatekey_identity::rules::OrgRuleViolation;
use hekatekey_identity::scim::store::ScimStore;
use hekatekey_identity::session::{NewSession, Proof, SessionLimits, SessionStore};
use hekatekey_identity::signing_key::SigningKeyStore;
use hekatekey_identity::ssf::store::SsfStore;
use hekatekey_identity::storage::{
    AdminStorage, AuthorizationStorage, FederatedIdentityStore, InitialAccessTokenStore,
    JwtReplayStore, MfaChallengeStorage, OAuthClientStorage, OidcStore, Provisioner,
    RefreshTokenStorage, Storage, SubjectSaltStore, TokenBindingStore,
};
use hekatekey_identity::webauthn::WebAuthnStore;
use uuid::Uuid;

pub mod administration;
pub mod authorization_services;
pub mod broker;
pub mod clients;
pub mod configuration;
pub mod directories;
pub mod grants;
pub mod identity;
pub mod installation;
pub mod keycloak;
pub mod keycloak_import;
pub mod keycloak_sessions;
pub mod keycloak_tokens;
pub mod login_hardening;
pub mod logout;
pub mod member_names;
pub mod pages;
pub mod passkeys;
pub mod password_reset;
pub mod provision;
pub mod required_actions;
pub mod saml;
pub mod ssf_streams;
pub mod tokens;
pub mod webauthn;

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
    pub clients: Arc<dyn ClientStore>,
    pub agents: Arc<dyn AgentStore>,
    pub signing_keys: Arc<dyn SigningKeyStore>,
    pub refresh_tokens: Arc<dyn RefreshTokenStorage>,
    pub token_bindings: Arc<dyn TokenBindingStore>,
    pub authorization: Arc<dyn AuthorizationStorage>,
    pub pushed_requests: Arc<dyn PushedRequestStore>,
    pub device: Arc<dyn DeviceAuthorizationStore>,
    pub backchannel: Arc<dyn BackchannelStore>,
    pub oauth_clients: Arc<dyn OAuthClientStorage>,
    pub initial_access_tokens: Arc<dyn InitialAccessTokenStore>,
    pub jwt_replay: Arc<dyn JwtReplayStore>,
    pub federated_identities: Arc<dyn FederatedIdentityStore>,
    pub subject_salt: Arc<dyn SubjectSaltStore>,
    /// `None` for a backend without Keycloak's realms.
    pub keycloak: Option<Arc<dyn KeycloakStore>>,
}

impl From<Storage> for Stores {
    fn from(s: Storage) -> Self {
        s.mfa.install_seed_key(&[7; 32]);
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
            clients: s.clients,
            agents: s.agents,
            signing_keys: s.signing_keys,
            refresh_tokens: s.refresh_tokens,
            token_bindings: s.token_bindings,
            authorization: s.authorization,
            pushed_requests: s.pushed_requests,
            device: s.device,
            backchannel: s.backchannel,
            oauth_clients: s.oauth_clients,
            initial_access_tokens: s.initial_access_tokens,
            jwt_replay: s.jwt_replay,
            federated_identities: s.federated_identities,
            subject_salt: s.subject_salt,
            keycloak: s.keycloak,
        }
    }
}

/// Later than any event of a scenario, for a sign-in that none of them ends.
pub fn after_all() -> DateTime<Utc> {
    Utc::now() + Duration::days(1)
}

/// A session to create, from a proof that nothing in the scenario ends.
pub fn started<'a>(
    session_id: Uuid,
    user_id: Uuid,
    org_id: Uuid,
    limits: SessionLimits,
    ip_address: Option<&'a str>,
    user_agent: Option<&'a str>,
) -> NewSession<'a> {
    NewSession {
        session_id,
        user_id,
        org_id,
        limits,
        ip_address,
        user_agent,
        proof: Proof {
            began_at: after_all(),
            password: None,
            own_event: None,
        },
    }
}

/// The change was refused for taking the last owner away.
pub(crate) fn last_owner<T: std::fmt::Debug>(result: Result<T, hekatekey_core::Error>) {
    let refused = OrgRuleViolation::of(&result.unwrap_err());
    assert_eq!(refused, Some(OrgRuleViolation::LastActiveOwner));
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
            identity::change_member_role_rejects_super_admin,
            identity::the_last_owner_is_neither_removed_nor_demoted,
            identity::owners_going_at_once_leave_one,
            identity::owners_suspended_at_once_leave_one,
            identity::an_account_enabled_meanwhile_does_not_leave_nobody,
            identity::ownership_goes_to_one_who_is_still_there,
            identity::invite_lifecycle_guards,
            identity::ownership_goes_from_an_owner_to_an_active_member,
            identity::ownership_goes_only_to_who_can_act,
            identity::create_group_hierarchy_and_list_members,
            identity::group_parent_must_belong_to_the_same_org,
            identity::groups_end_with_the_membership,
            identity::the_last_owner_keeps_their_groups,
            identity::links_end_with_the_membership,
            identity::authenticate_with_correct_wrong_and_unknown_credentials,
            identity::previous_passwords_are_kept_newest_first,
            identity::a_password_is_replaced_only_as_it_was_seen,
            identity::session_created_then_revoked_is_no_longer_active,
            identity::an_idle_session_ends_and_never_comes_back,
            identity::revoke_all_sessions_for_user_signs_out_everywhere,
            identity::totp_confirm_with_correct_code_activates,
            identity::totp_confirm_with_wrong_code_is_rejected_and_does_not_activate,
            identity::totp_verify_accepts_current_code_and_rejects_replay,
            identity::totp_verify_refuses_codes_not_newer_than_the_last_accepted,
            identity::totp_backup_code_is_single_use,
            identity::totp_disable_deactivates_mfa_and_backup_codes,
            identity::deleting_an_organization_preserves_second_factors_of_active_accounts,
            identity::an_account_without_an_email_belongs_to_one_organization,
            identity::an_empty_email_is_refused,
            identity::deleting_an_organization_deletes_its_accounts_without_an_email,
            administration::member_directory_searches_filters_pages_and_reports_activity,
            administration::suspension_disable_and_org_suspension_drive_access_state_and_the_last_owner,
            administration::sign_ins_in_progress_end_where_the_event_was,
            administration::no_session_starts_from_a_sign_in_that_ended,
            administration::a_second_factor_is_confirmed_by_the_sign_in_that_began_it,
            administration::a_second_factor_is_not_confirmed_by_a_proof_that_ended,
            administration::the_session_its_user_acts_in_stays_open_and_proves_no_more,
            administration::an_event_of_its_own_hides_no_other,
            administration::an_event_and_a_session_at_once_leave_none_open,
            administration::a_former_member_starts_over,
            administration::tokens_are_refused_by_age,
            administration::platform_admin_registry_grants_and_revokes_idempotently,
            administration::session_administration_never_crosses_the_organization_boundary,
            login_hardening::lockout_counts_locks_and_clears,
            login_hardening::a_permanent_lock_ends_only_when_cleared,
            login_hardening::an_organizations_count_is_apart_from_the_deployments,
            login_hardening::concurrent_failures_are_all_counted,
            login_hardening::rate_limit_counts_exactly_under_concurrency,
            login_hardening::mfa_challenges_are_single_use_expire_and_burn_after_too_many_wrong_codes,
            login_hardening::audit_events_are_recorded_sanitized_filtered_and_paginated,
            login_hardening::unused_backup_codes_are_counted,
            login_hardening::backup_codes_are_only_of_the_enrollment_they_were_asked_for,
            login_hardening::a_second_factor_of_another_server_is_stored_once,
            login_hardening::recovery_codes_without_totp_outlive_enrolling_one,
            login_hardening::each_authenticator_app_has_its_own_secret_and_parameters,
            login_hardening::a_code_sent_many_times_at_once_counts_once,
            login_hardening::a_removed_or_added_device_ends_the_enrollment_in_progress,
            password_reset::a_reset_is_found_by_hash_and_redeemed_exactly_once,
            password_reset::a_new_reset_supersedes_the_previous_pending_one,
            password_reset::an_expired_reset_cannot_be_redeemed,
            password_reset::a_reset_is_given_back_unless_there_is_a_newer_one,
            password_reset::requests_are_counted_per_user_within_the_window,
            password_reset::a_reset_for_an_unknown_user_is_not_found,
            password_reset::concurrent_requests_leave_exactly_one_pending_reset,
            password_reset::a_reset_ends_when_the_account_gets_another_email,
            password_reset::a_reset_and_another_email_at_once_leave_no_link,
            password_reset::a_link_for_a_first_password_says_whose_it_is,
            provision::signup_is_atomic_and_rejects_a_taken_email_without_leftovers,
            provision::of_several_first_accounts_one_is_created,
            provision::an_organization_can_take_a_chosen_id_and_be_renamed,
            provision::an_invitation_is_redeemed_once_by_a_new_user,
            provision::an_existing_user_joins_and_a_failed_join_keeps_the_invitation_open,
            provision::an_expired_invitation_cannot_be_redeemed,
            clients::api_key_secret_rotation_and_revocation,
            clients::api_key_token_settings,
            clients::oauth_clients_round_trip_and_deletion_removes_every_credential,
            clients::abandoned_registrations_are_swept,
            clients::initial_access_tokens_are_counted_atomically,
            clients::a_jti_is_accepted_once_until_it_expires,
            clients::federated_links_and_the_pairwise_salt,
            clients::agents_are_disabled_once_and_go_with_their_client,
            clients::deleting_an_organization_deletes_its_clients,
            grants::a_pushed_request_is_used_once,
            grants::an_authorization_code_is_redeemed_once,
            grants::a_code_and_its_replay_never_miss_each_other,
            grants::consent_accumulates_scopes_until_it_is_revoked,
            grants::an_organizations_resource_wins_over_a_global_one,
            grants::a_device_is_approved_and_its_grant_used_once,
            grants::polling_a_device_too_fast_slows_it_down,
            grants::a_backchannel_request_is_decided_by_its_user,
            grants::backchannel_deliveries_are_leased_retried_and_completed,
            tokens::replaying_an_old_refresh_token_revokes_the_whole_family,
            tokens::concurrent_exchanges_rotate_once_and_burn_the_family,
            tokens::renewing_keeps_the_refresh_token,
            tokens::a_limit_shortened_since_ends_what_was_issued_before,
            tokens::rotation_is_audited_with_the_rotation,
            tokens::ending_a_session_ends_its_families,
            tokens::a_clients_families_are_revoked_together,
            tokens::a_users_families_are_revoked_together,
            tokens::a_kept_session_is_kept_by_each_of_several_calls,
            tokens::an_organizations_families_are_revoked_together,
            tokens::a_family_goes_with_its_organization,
            tokens::a_family_is_bound_to_one_key_and_certificate,
            tokens::revoking_a_token_revokes_all_exchanged_from_it,
            tokens::signing_keys_rotate_and_retire,
            tokens::a_signing_key_is_published_before_it_signs,
        }
    };
}

/// What the [`member_names`] scenarios use. Apart from [`Stores`], which a
/// backend without SCIM storage fills too.
#[derive(Clone)]
pub struct MemberNameStores {
    pub orgs: Arc<dyn OrganizationStore>,
    pub scim: Arc<dyn ScimStore>,
    pub credentials: Arc<dyn CredentialStore>,
}

/// [`identity_contract!`] for the user names of members; `$open` returns
/// [`MemberNameStores`].
#[macro_export]
macro_rules! member_name_contract {
    ($open:path) => {
        $crate::contract_tests! { $open;
            member_names::a_member_is_found_by_user_name_or_email_in_the_organization_only,
            member_names::a_member_without_a_user_name_goes_by_the_email,
            member_names::a_name_and_an_email_never_name_two_members,
            member_names::a_user_without_an_email_goes_with_the_membership,
            member_names::an_account_shared_with_another_organization_keeps_its_email,
            member_names::a_password_only_its_organization_may_set_is_replaced_with_its_history,
            member_names::an_owners_email_and_password_are_changed_by_owners_only,
        }
    };
}

/// What the [`ssf_streams`] scenarios use.
#[derive(Clone)]
pub struct SsfStores {
    pub orgs: Arc<dyn OrganizationStore>,
    pub ssf: Arc<dyn SsfStore>,
}

/// [`identity_contract!`] for a backend that has an `SsfStore`; `$open`
/// returns [`SsfStores`].
#[macro_export]
macro_rules! ssf_stream_contract {
    ($open:path) => {
        $crate::contract_tests! { $open;
            ssf_streams::a_receiver_never_resumes_a_stream_an_administrator_stopped,
            ssf_streams::a_receiver_and_an_administrator_at_once_leave_the_stream_stopped,
            ssf_streams::a_stream_names_a_bounded_number_of_subjects,
            ssf_streams::subjects_added_at_once_stay_within_the_limit,
        }
    };
}

/// What the [`keycloak_import`] scenarios use.
#[derive(Clone)]
pub struct ImportStores {
    pub importer: Arc<dyn KeycloakImporter>,
    pub keycloak: Arc<dyn KeycloakStore>,
    pub mfa: Arc<dyn MfaStore>,
    pub webauthn: Arc<dyn WebAuthnStore>,
}

/// [`identity_contract!`] for a backend that has a `KeycloakImporter`; `$open`
/// returns [`ImportStores`].
#[macro_export]
macro_rules! keycloak_import_contract {
    ($open:path) => {
        $crate::contract_tests! { $open;
            keycloak_import::a_realm_comes_with_what_its_tokens_are_made_from,
            keycloak_import::a_client_imported_again_has_only_what_the_export_gives,
            keycloak_import::a_new_realm_has_its_own_scopes_only,
            keycloak_import::a_client_put_in_a_realm_is_restricted_as_it_was,
            keycloak_import::second_factors_come_with_their_user,
            keycloak_import::second_factors_do_not_come_back,
        }
    };
}

/// What the [`directories`] scenarios use.
#[derive(Clone)]
pub struct DirectoryStores {
    pub orgs: Arc<dyn OrganizationStore>,
    pub directories: Arc<dyn DirectoryStore>,
    pub admin: Arc<dyn AdminStorage>,
    pub groups: Arc<dyn GroupStore>,
    pub scim: Arc<dyn ScimStore>,
}

/// [`identity_contract!`] for a backend that has a `DirectoryStore`; `$open`
/// returns [`DirectoryStores`].
#[macro_export]
macro_rules! directory_contract {
    ($open:path) => {
        $crate::contract_tests! { $open;
            directories::components_are_one_organizations_and_go_together,
            directories::an_entry_is_imported_once_and_never_into_an_account,
            directories::concurrent_imports_of_an_entry_make_one_member,
            directories::links_are_kept_per_organization,
            directories::a_member_goes_by_the_email_of_the_document,
            directories::a_suspension_has_its_reasons,
            directories::a_suspension_ends_the_sign_ins_begun,
            directories::the_later_answer_about_a_member_stands,
            directories::a_mappers_group_is_created_once,
            directories::one_instance_synchronizes_a_directory,
        }
    };
}

/// What the [`required_actions`] scenarios use.
#[derive(Clone)]
pub struct RequiredActionStores {
    pub orgs: Arc<dyn OrganizationStore>,
    pub provisioner: Arc<dyn Provisioner>,
    pub scim: Arc<dyn ScimStore>,
    pub required_actions: Arc<dyn RequiredActionStore>,
    pub oidc: Arc<dyn OidcStore>,
}

/// [`identity_contract!`] for a backend that has a `RequiredActionStore`;
/// `$open` returns [`RequiredActionStores`].
#[macro_export]
macro_rules! required_action_contract {
    ($open:path) => {
        $crate::contract_tests! { $open;
            required_actions::a_realm_keeps_what_it_changed_of_its_actions,
            required_actions::an_action_is_demanded_and_done_in_one_realm,
            required_actions::new_members_have_the_default_actions,
            required_actions::an_email_is_verified_only_while_it_is_the_accounts,
            required_actions::a_verified_phone_is_unique_and_released_on_delete,
            required_actions::an_address_is_proved_in_one_organization,
        }
    };
}

/// [`identity_contract!`] for a backend that has a `KeycloakStore`.
#[macro_export]
macro_rules! keycloak_contract {
    ($open:path) => {
        $crate::contract_tests! { $open;
            keycloak::a_service_account_is_stored_in_its_realm,
            keycloak::a_service_account_goes_with_its_client_and_the_grant,
            keycloak::a_service_account_holds_roles_and_groups,
            keycloak::what_a_realm_links_is_all_its_own,
            keycloak::a_realm_gets_its_admin_roles_once,
            keycloak::a_realm_gets_its_broker_client_once,
            keycloak_tokens::protocol_mappers_are_kept_per_container,
            keycloak_tokens::a_clients_tokens_are_made_from_its_scopes,
            keycloak_tokens::a_client_of_another_organization_has_the_realms_scopes,
            keycloak_tokens::a_tokens_subject_is_the_member_as_stored,
            keycloak_tokens::role_scope_mappings_bound_a_clients_roles,
            keycloak::a_realm_keeps_its_mail_server_and_password_together,
            keycloak::a_group_keeps_its_attributes_in_its_realm,
            keycloak::a_group_keeps_its_description_in_its_realm,
            keycloak::a_group_moves_within_its_realm_without_cycles,
            keycloak::client_id_rename_checks_alias_and_unaliased_conflicts,
        }
    };
}

/// The same for SAML, which a backend may not have yet: `$open` returns
/// `Option<(SamlStores, Guard)>`.
#[macro_export]
macro_rules! saml_contract {
    ($open:path) => {
        $crate::contract_tests! { $open;
            saml::a_saml_key_is_rolled_over_one_step_at_a_time,
            saml::instances_agree_on_one_saml_key,
            saml::a_service_provider_keeps_its_settings,
            saml::a_realm_may_have_its_own_saml_key,
            saml::an_identity_provider_keeps_its_settings,
            saml::provider_metadata_is_refreshed_once_and_not_over_a_change,
            saml::a_link_goes_with_its_provider,
            saml::an_alias_is_one_providers,
            saml::a_saml_request_is_answered_once_for_its_interaction,
        }
    };
}

/// [`saml_contract!`] for what SAML shares with Keycloak realms; `$open`
/// returns `Option<(SamlStores, Guard)>`.
#[macro_export]
macro_rules! saml_keycloak_contract {
    ($open:path) => {
        $crate::contract_tests! { $open;
            saml::a_client_name_is_one_clients,
            saml::a_saml_clients_roles_are_of_its_realm,
            saml::a_persistent_name_id_is_given_once,
        }
    };
}

/// [`identity_contract!`] for passkeys; `$open` returns
/// [`WebAuthnStores`](webauthn::WebAuthnStores).
#[macro_export]
macro_rules! webauthn_contract {
    ($open:path) => {
        $crate::contract_tests! { $open;
            webauthn::a_passkey_is_one_accounts,
            webauthn::of_registrations_at_once_one_has_the_passkey,
            webauthn::a_passkeys_counter_only_advances,
            webauthn::a_webauthn_challenge_is_answered_once,
        }
    };
}

/// [`saml_contract!`] for who is signed in to a service provider; `$open`
/// returns `Option<(SamlSessionStores, Guard)>`.
#[macro_export]
macro_rules! saml_session_contract {
    ($open:path) => {
        $crate::contract_tests! { $open;
            saml::an_ended_session_leaves_its_service_providers_to_be_told,
            saml::a_replaced_session_is_no_logout,
        }
    };
}

/// The same for OpenID Connect and OAuth 2.0 identity providers, which a
/// backend may not have yet: `$open` returns
/// `Option<(BrokerStores, Guard)>`.
#[macro_export]
macro_rules! broker_contract {
    ($open:path) => {
        $crate::contract_tests! { $open;
            broker::a_provider_keeps_its_settings,
            broker::an_organization_has_one_default_provider,
            broker::links_go_when_the_provider_becomes_another,
            broker::a_token_is_kept_with_its_link,
            broker::a_sign_in_under_way_writes_nothing_to_a_changed_provider,
            broker::a_token_is_replaced_by_who_read_it,
            broker::a_link_takes_a_new_subject_once,
            broker::a_broker_link_goes_with_the_membership,
            broker::one_refreshes_a_token_at_a_time,
        }
    };
}

/// [`identity_contract!`] for settings and client policies; `$open` returns
/// [`ConfigurationStores`](configuration::ConfigurationStores).
#[macro_export]
macro_rules! configuration_contract {
    ($open:path) => {
        $crate::contract_tests! { $open;
            configuration::a_client_policy_keeps_the_clients_lifetimes,
            configuration::settings_are_replaced_only_at_the_version_that_was_read,
            configuration::a_custom_domain_is_of_one_organization,
            configuration::of_writes_at_once_one_has_the_custom_domain,
        }
    };
}

/// The scenarios of Keycloak's Authorization Services, for a backend that
/// has them. `$open` returns
/// [`AuthorizationServicesStores`](authorization_services::AuthorizationServicesStores).
#[macro_export]
macro_rules! authorization_services_contract {
    ($open:path) => {
        $crate::contract_tests! { $open;
            authorization_services::a_client_of_the_realm_becomes_a_resource_server_once,
            authorization_services::a_resource_server_reads_back_what_was_written,
            authorization_services::changes_are_made_together_or_not_at_all,
            authorization_services::a_policy_does_not_find_a_new_thing_under_an_old_id,
            authorization_services::a_permission_goes_with_the_last_resource_it_was_about,
            authorization_services::a_change_is_made_to_what_was_read,
            authorization_services::settings_and_resources_are_read_at_one_moment,
            authorization_services::a_change_and_a_deletion_of_what_it_is_about_both_end,
            authorization_services::a_resource_server_and_a_public_client_exclude_each_other,
        }
    };
}

/// [`identity_contract!`] for what `init` writes; `$open` returns
/// [`InstallationStores`](installation::InstallationStores).
#[macro_export]
macro_rules! installation_contract {
    ($open:path) => {
        $crate::contract_tests! { $open;
            installation::an_installation_writes_everything_once,
            installation::a_seed_is_written_with_the_installation,
            installation::a_failed_installation_leaves_nothing,
            installation::storage_with_accounts_is_not_initialized,
        }
    };
}

/// [`identity_contract!`] for the rights `init` gives; `$open` returns
/// [`OperatorStores`](installation::OperatorStores).
#[macro_export]
macro_rules! operator_contract {
    ($open:path) => {
        $crate::contract_tests! { $open;
            installation::only_the_operator_administers_the_platform,
        }
    };
}

/// [`identity_contract!`] for OpenID Connect logout; `$open` returns
/// [`LogoutStores`](logout::LogoutStores).
#[macro_export]
macro_rules! logout_contract {
    ($open:path) => {
        $crate::contract_tests! { $open;
            logout::a_grant_ends_with_its_session_and_is_handled_once,
            logout::a_logout_request_is_leased_and_retried_until_it_is_finished,
            logout::a_lease_that_ran_out_is_given_again,
            logout::ending_offline_access_ends_the_sessions_offline_families_only,
            logout::a_confirmation_is_of_one_browser_and_answered_once,
            logout::housekeeping_drops_only_what_is_finished,
        }
    };
}

/// [`identity_contract!`] for the sessions of a Keycloak realm; `$open`
/// returns [`KeycloakSessionStores`](keycloak_sessions::KeycloakSessionStores).
#[macro_export]
macro_rules! keycloak_session_contract {
    ($open:path) => {
        $crate::contract_tests! { $open;
            keycloak_sessions::the_sessions_listed_are_the_active_ones,
            keycloak_sessions::the_offline_sessions_listed_are_the_usable_ones,
            keycloak_sessions::sessions_ended_all_at_once_are_not_listed,
            keycloak_sessions::many_sessions_are_listed_a_page_at_a_time,
            keycloak_sessions::a_listed_session_names_its_user_and_clients,
        }
    };
}

/// [`identity_contract!`] for the hosted pages; `$open` returns
/// [`PagesStores`](pages::PagesStores).
#[macro_export]
macro_rules! pages_contract {
    ($open:path) => {
        $crate::contract_tests! { $open;
            pages::an_asset_is_of_one_scope,
            pages::one_stylesheet_of_a_scope_is_active,
            pages::one_template_of_a_page_is_active,
            pages::the_fingerprint_follows_what_is_active,
        }
    };
}

/// [`identity_contract!`] for passkeys; `$open` returns
/// [`PasskeyStores`](passkeys::PasskeyStores).
#[macro_export]
macro_rules! passkey_contract {
    ($open:path) => {
        $crate::contract_tests! { $open;
            passkeys::removing_a_passkey_ends_the_sign_ins_begun,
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
