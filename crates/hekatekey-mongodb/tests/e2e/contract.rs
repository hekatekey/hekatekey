//! The scenarios of the storage contract whose stores exist here. It becomes
//! `identity_contract!` with the last one.

use std::sync::Arc;

use crate::support::{migrated, TestDb};
use chrono::{DateTime, Utc};
use hekatekey_identity::mfa::MfaStore;
use hekatekey_mongodb::bson::{doc, Document};
use hekatekey_mongodb::store::*;
use hekatekey_storage_contract::administration;
use hekatekey_storage_contract::authorization_services::AuthorizationServicesStores;
use hekatekey_storage_contract::broker::BrokerStores;
use hekatekey_storage_contract::configuration::ConfigurationStores;
use hekatekey_storage_contract::installation::{InstallationStores, OperatorStores};
use hekatekey_storage_contract::logout::LogoutStores;
use hekatekey_storage_contract::pages::PagesStores;
use hekatekey_storage_contract::passkeys::PasskeyStores;
use hekatekey_storage_contract::saml::{SamlSessionStores, SamlStores};
use hekatekey_storage_contract::webauthn::WebAuthnStores;
use hekatekey_storage_contract::{
    DirectoryStores, ImportStores, MemberNameStores, RequiredActionStores, Stores,
};
use uuid::Uuid;

struct Guard(TestDb);

impl Guard {
    async fn cleanup(self) {
        self.0.drop().await;
    }
}

async fn open() -> Option<(Stores, Guard)> {
    let test = migrated().await?;
    let db = || test.db.clone();
    let mfa = Arc::new(MongoMfaStore::new(db()));
    mfa.install_seed_key(&[7; 32]);
    let stores = Stores {
        orgs: Arc::new(MongoOrganizationStore::new(db())),
        sessions: Arc::new(MongoSessionStore::new(db())),
        groups: Arc::new(MongoGroupStore::new(db())),
        admin: Arc::new(MongoAdminStore::new(db())),
        lockouts: Arc::new(MongoLockoutStore::new(db())),
        rate_limits: Arc::new(MongoRateLimitStore::new(db())),
        audit: Arc::new(MongoAuditStore::new(db())),
        credentials: Arc::new(MongoCredentialStore::new(db())),
        invitations: Arc::new(MongoInvitationStore::new(db())),
        password_resets: Arc::new(MongoPasswordResetStore::new(db())),
        provisioner: Arc::new(MongoProvisioner::new(db())),
        mfa,
        mfa_challenges: Arc::new(MongoMfaChallengeStore::new(db())),
        clients: Arc::new(MongoClientStore::new(db())),
        oauth_clients: Arc::new(MongoOAuthClientStore::new(db())),
        agents: Arc::new(MongoAgentStore::new(db())),
        initial_access_tokens: Arc::new(MongoInitialAccessTokenStore::new(db())),
        signing_keys: Arc::new(MongoSigningKeyStore::new(db())),
        refresh_tokens: Arc::new(MongoRefreshTokenStore::new(db())),
        token_bindings: Arc::new(MongoTokenBindingStore::new(db())),
        authorization: Arc::new(MongoAuthorizationStore::new(db())),
        pushed_requests: Arc::new(MongoPushedRequestStore::new(db())),
        device: Arc::new(MongoDeviceAuthorizationStore::new(db())),
        backchannel: Arc::new(MongoBackchannelStore::new(db())),
        jwt_replay: Arc::new(MongoJwtReplayStore::new(db())),
        federated_identities: Arc::new(MongoFederatedIdentityStore::new(db())),
        subject_salt: Arc::new(MongoSubjectSaltStore::new(db())),
        keycloak: Some(Arc::new(MongoKeycloakStore::new(db()))),
    };
    Some((stores, Guard(test)))
}

hekatekey_storage_contract::contract_tests! { open;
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
    identity::groups_end_with_the_membership,
    identity::links_end_with_the_membership,
    identity::the_last_owner_keeps_their_groups,
    identity::an_account_without_an_email_belongs_to_one_organization,
    identity::an_empty_email_is_refused,
    identity::deleting_an_organization_deletes_its_accounts_without_an_email,
    login_hardening::lockout_counts_locks_and_clears,
    login_hardening::a_permanent_lock_ends_only_when_cleared,
    login_hardening::an_organizations_count_is_apart_from_the_deployments,
    login_hardening::concurrent_failures_are_all_counted,
    login_hardening::rate_limit_counts_exactly_under_concurrency,
    login_hardening::mfa_challenges_are_single_use_expire_and_burn_after_too_many_wrong_codes,
    login_hardening::unused_backup_codes_are_counted,
    login_hardening::audit_events_are_recorded_sanitized_filtered_and_paginated,
    password_reset::a_reset_is_found_by_hash_and_redeemed_exactly_once,
    password_reset::a_new_reset_supersedes_the_previous_pending_one,
    password_reset::an_expired_reset_cannot_be_redeemed,
    password_reset::a_reset_is_given_back_unless_there_is_a_newer_one,
    password_reset::requests_are_counted_per_user_within_the_window,
    password_reset::a_reset_for_an_unknown_user_is_not_found,
    password_reset::a_reset_ends_when_the_account_gets_another_email,
    password_reset::a_reset_and_another_email_at_once_leave_no_link,
    password_reset::concurrent_requests_leave_exactly_one_pending_reset,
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
    clients::agents_are_disabled_once_and_go_with_their_client,
    clients::deleting_an_organization_deletes_its_clients,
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
    grants::a_pushed_request_is_used_once,
    grants::an_authorization_code_is_redeemed_once,
    grants::a_code_and_its_replay_never_miss_each_other,
    grants::consent_accumulates_scopes_until_it_is_revoked,
    grants::an_organizations_resource_wins_over_a_global_one,
    grants::a_device_is_approved_and_its_grant_used_once,
    grants::polling_a_device_too_fast_slows_it_down,
    grants::a_backchannel_request_is_decided_by_its_user,
    grants::backchannel_deliveries_are_leased_retried_and_completed,
    administration::member_directory_searches_filters_pages_and_reports_activity,
    administration::sign_ins_in_progress_end_where_the_event_was,
    administration::a_second_factor_is_confirmed_by_the_sign_in_that_began_it,
    administration::no_session_starts_from_a_sign_in_that_ended,
    administration::the_session_its_user_acts_in_stays_open_and_proves_no_more,
    administration::an_event_of_its_own_hides_no_other,
    administration::an_event_and_a_session_at_once_leave_none_open,
    administration::a_former_member_starts_over,
    administration::suspension_disable_and_org_suspension_drive_access_state_and_the_last_owner,
    administration::tokens_are_refused_by_age,
    administration::platform_admin_registry_grants_and_revokes_idempotently,
    administration::session_administration_never_crosses_the_organization_boundary,
}

async fn open_configuration() -> Option<(ConfigurationStores, Guard)> {
    let test = migrated().await?;
    let stores = ConfigurationStores {
        orgs: Arc::new(MongoOrganizationStore::new(test.db.clone())),
        oidc: Arc::new(MongoOidcStore::new(test.db.clone())),
        settings: Arc::new(MongoSettingsStore::new(test.db.clone())),
    };
    Some((stores, Guard(test)))
}

hekatekey_storage_contract::configuration_contract!(open_configuration);

#[tokio::test]
async fn passwords_are_in_order_whatever_the_clock_says() {
    let Some((stores, guard)) = open().await else {
        return;
    };
    let ahead = async |user: Uuid, at: DateTime<Utc>| {
        for (name, time) in [("users", "sign_ins_since"), ("credentials", "set_at")] {
            let documents = guard.0.db.collection::<Document>(name);
            let set = doc! { "$set": { time: at.timestamp_micros() } };
            let id = doc! { "_id": hekatekey_mongodb::bson::Uuid::from_bytes(*user.as_bytes()) };
            let set = documents.update_one(id, set).await.unwrap();
            assert_eq!(set.matched_count, 1, "{name}");
        }
    };
    administration::passwords_are_in_order_whatever_the_clock_says(&stores, ahead).await;
    guard.cleanup().await;
}

#[tokio::test]
async fn events_are_in_order_whatever_the_clock_says() {
    let Some((stores, guard)) = open().await else {
        return;
    };
    let ahead = async |user: Uuid, org: Uuid, at: DateTime<Utc>| {
        let micros = at.timestamp_micros();
        let set = doc! { "$set": { "sign_ins_since": micros } };
        let user_id = hekatekey_mongodb::bson::Uuid::from_bytes(*user.as_bytes());
        let org_id = hekatekey_mongodb::bson::Uuid::from_bytes(*org.as_bytes());
        let member_id = format!("{org}:{user}");
        for (collection, filter) in [
            ("users", doc! { "_id": user_id }),
            ("organizations", doc! { "_id": org_id }),
            ("memberships", doc! { "_id": &member_id }),
            ("session_activity", doc! { "_id": &member_id }),
        ] {
            let docs = guard.0.db.collection::<Document>(collection);
            docs.update_one(filter, set.clone()).await.unwrap();
        }
    };
    administration::events_are_in_order_whatever_the_clock_says(&stores, ahead).await;
    guard.cleanup().await;
}

async fn open_operator() -> Option<(OperatorStores, Guard)> {
    let test = migrated().await?;
    let db = || test.db.clone();
    let stores = OperatorStores {
        installer: Arc::new(MongoInstaller::new(db())),
        orgs: Arc::new(MongoOrganizationStore::new(db())),
        admin: Arc::new(MongoAdminStore::new(db())),
    };
    Some((stores, Guard(test)))
}

async fn open_passkeys() -> Option<(PasskeyStores, Guard)> {
    let test = migrated().await?;
    let db = || test.db.clone();
    let stores = PasskeyStores {
        orgs: Arc::new(MongoOrganizationStore::new(db())),
        sessions: Arc::new(MongoSessionStore::new(db())),
        admin: Arc::new(MongoAdminStore::new(db())),
        passkeys: Arc::new(MongoWebAuthnStore::new(db())),
    };
    Some((stores, Guard(test)))
}

async fn open_installation() -> Option<(InstallationStores, Guard)> {
    let test = migrated().await?;
    let db = || test.db.clone();
    let stores = InstallationStores {
        installer: Arc::new(MongoInstaller::new(db())),
        seal: Arc::new(MongoSealStore::new(db())),
        settings: Arc::new(MongoSettingsStore::new(db())),
        orgs: Arc::new(MongoOrganizationStore::new(db())),
        credentials: Arc::new(MongoCredentialStore::new(db())),
    };
    Some((stores, Guard(test)))
}

async fn open_pages() -> Option<(PagesStores, Guard)> {
    let test = migrated().await?;
    let ui = Arc::new(MongoUiStore::new(test.db.clone()));
    Some((PagesStores { ui }, Guard(test)))
}

async fn open_broker() -> Option<(BrokerStores, Guard)> {
    let (stores, guard) = open().await?;
    let db = || guard.0.db.clone();
    let stores = BrokerStores {
        providers: Arc::new(MongoIdentityProviderStore::new(db())),
        links: Arc::new(MongoBrokerIdentityStore::new(db())),
        tokens: Arc::new(MongoBrokerTokenStore::new(db())),
        stores,
    };
    Some((stores, guard))
}

async fn open_saml() -> Option<(SamlStores, Guard)> {
    let (stores, guard) = open().await?;
    let db = || guard.0.db.clone();
    let stores = SamlStores {
        saml: Arc::new(MongoSamlStore::new(db())),
        identity_providers: Arc::new(MongoIdentityProviderStore::new(db())),
        links: Arc::new(MongoBrokerIdentityStore::saml(db())),
        stores,
    };
    Some((stores, guard))
}

hekatekey_storage_contract::saml_contract!(open_saml);
hekatekey_storage_contract::saml_keycloak_contract!(open_saml);
hekatekey_storage_contract::keycloak_contract!(open);

async fn open_logout() -> Option<(LogoutStores, Guard)> {
    let test = migrated().await?;
    let db = || test.db.clone();
    let stores = LogoutStores {
        orgs: Arc::new(MongoOrganizationStore::new(db())),
        sessions: Arc::new(MongoSessionStore::new(db())),
        refresh_tokens: Arc::new(MongoRefreshTokenStore::new(db())),
        logout: Arc::new(MongoLogoutStore::new(db())),
    };
    Some((stores, Guard(test)))
}

async fn open_saml_sessions() -> Option<(SamlSessionStores, Guard)> {
    let (stores, guard) = open().await?;
    let db = || guard.0.db.clone();
    let stores = SamlSessionStores {
        saml: Arc::new(MongoSamlStore::new(db())),
        stores,
    };
    Some((stores, guard))
}

hekatekey_storage_contract::logout_contract!(open_logout);
hekatekey_storage_contract::saml_session_contract!(open_saml_sessions);
async fn open_webauthn() -> Option<(WebAuthnStores, Guard)> {
    let test = migrated().await?;
    let stores = WebAuthnStores {
        orgs: Arc::new(MongoOrganizationStore::new(test.db.clone())),
        webauthn: Arc::new(MongoWebAuthnStore::new(test.db.clone())),
    };
    Some((stores, Guard(test)))
}

hekatekey_storage_contract::webauthn_contract!(open_webauthn);
hekatekey_storage_contract::passkey_contract!(open_passkeys);

async fn open_member_names() -> Option<(MemberNameStores, Guard)> {
    let test = migrated().await?;
    let db = || test.db.clone();
    let stores = MemberNameStores {
        orgs: Arc::new(MongoOrganizationStore::new(db())),
        scim: Arc::new(MongoScimStore::new(db())),
        credentials: Arc::new(MongoCredentialStore::new(db())),
    };
    Some((stores, Guard(test)))
}

hekatekey_storage_contract::member_name_contract!(open_member_names);

async fn open_required_actions() -> Option<(RequiredActionStores, Guard)> {
    let test = migrated().await?;
    let db = || test.db.clone();
    let stores = RequiredActionStores {
        orgs: Arc::new(MongoOrganizationStore::new(db())),
        provisioner: Arc::new(MongoProvisioner::new(db())),
        scim: Arc::new(MongoScimStore::new(db())),
        oidc: Arc::new(MongoOidcStore::new(db())),
        required_actions: Arc::new(MongoRequiredActionStore::new(db())),
    };
    Some((stores, Guard(test)))
}

hekatekey_storage_contract::required_action_contract!(open_required_actions);

async fn open_keycloak_import() -> Option<(ImportStores, Guard)> {
    let test = migrated().await?;
    let stores = ImportStores {
        importer: Arc::new(MongoKeycloakImporter::new(test.db.clone())),
        keycloak: Arc::new(MongoKeycloakStore::new(test.db.clone())),
    };
    Some((stores, Guard(test)))
}

hekatekey_storage_contract::keycloak_import_contract!(open_keycloak_import);

async fn open_directories() -> Option<(DirectoryStores, Guard)> {
    let test = migrated().await?;
    let db = || test.db.clone();
    let stores = DirectoryStores {
        orgs: Arc::new(MongoOrganizationStore::new(db())),
        groups: Arc::new(MongoGroupStore::new(db())),
        admin: Arc::new(MongoAdminStore::new(db())),
        scim: Arc::new(MongoScimStore::new(db())),
        directories: Arc::new(MongoDirectoryStore::new(db())),
    };
    Some((stores, Guard(test)))
}

hekatekey_storage_contract::directory_contract!(open_directories);

async fn open_authorization_services() -> Option<(AuthorizationServicesStores, Guard)> {
    let (stores, guard) = open().await?;
    let db = guard.0.db.clone();
    let stores = AuthorizationServicesStores {
        stores,
        authorization_services: Arc::new(MongoAuthorizationServicesStore::new(db)),
    };
    Some((stores, guard))
}

hekatekey_storage_contract::authorization_services_contract!(open_authorization_services);
hekatekey_storage_contract::broker_contract!(open_broker);
hekatekey_storage_contract::installation_contract!(open_installation);
hekatekey_storage_contract::operator_contract!(open_operator);
hekatekey_storage_contract::pages_contract!(open_pages);

async fn open_ssf() -> Option<(hekatekey_storage_contract::SsfStores, Guard)> {
    let test = migrated().await?;
    let stores = hekatekey_storage_contract::SsfStores {
        orgs: Arc::new(MongoOrganizationStore::new(test.db.clone())),
        ssf: Arc::new(MongoSsfStore::new(test.db.clone())),
    };
    Some((stores, Guard(test)))
}
hekatekey_storage_contract::ssf_stream_contract!(open_ssf);
