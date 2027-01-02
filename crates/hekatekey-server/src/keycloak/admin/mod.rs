//! The Keycloak Admin REST API, so automation written for Keycloak — the
//! `@keycloak/keycloak-admin-client` library, python-keycloak's
//! `KeycloakAdmin`, the `keycloak/keycloak` Terraform provider — can manage
//! Hekatekey. It is a part of Keycloak's API: `docs/keycloak-parity/admin-api.md`
//! says route by route what works, and `interop/keycloak-admin/README.md` has
//! the mapping the interop suite exercises.
//!
//! **Realms are organizations.** A realm's name is the organization's slug
//! (or its id, while it has none). `master` is the platform itself: only
//! platform operators sign in to it, and its admin tokens administer every
//! realm. An organization's own owners and admins administer their realm,
//! and so does an API key of the organization holding [`ADMIN_SCOPE`], or a
//! token with that scope one of them gave an application: that realm alone,
//! also when they operate the platform. A
//! service account, or a member, with roles of the `realm-management`
//! client may do what those roles allow and no more ([`permissions`]).
//! Anyone else is answered 404 for a realm that is not theirs, exactly like
//! one that does not exist.
//!
//! **Users and groups** are the organization's members and groups, written
//! through the same service as SCIM (`crate::scim::service`): the same
//! rules about owners, accounts other organizations share, passwords and
//! sessions apply, and every change is an audit event of the organization.
//!
//! **Service accounts** ([`service_accounts`]) are users of this API only:
//! no account, membership or credential stands behind one.
//!
//! **Roles.** Hekatekey's membership roles (`owner`, `admin`, `member`,
//! `viewer`) are realm roles that cannot be edited; mapping one to a user
//! changes that user's membership role. Other realm roles and client
//! roles, their composites and their mappings to users and groups are kept
//! in their own tables (`hekatekey_identity::keycloak_storage`).
//!
//! **Clients** are the organization's OAuth clients, each with a Hekatekey
//! id (`wsc_…`) and its Keycloak `clientId` (unique in the realm, kept in
//! `hekatekey_identity::keycloak_storage`); the representation's `id` is a UUID
//! derived from the Hekatekey id.
//!
//! Errors carry Keycloak's body, `{"error": ..., "errorMessage": ...}`.
//! Creations answer 201 with the new resource's `Location`.

mod attack;
pub(crate) mod authentication_flows;
mod authz;
pub(crate) use authz::directory as authorization_directory;
mod cache;
mod clients;
mod components;
mod consents;
mod contents;
mod credentials;
mod evaluate_scopes;
mod events;
mod federated_identity;
pub(crate) mod groups;
mod identity_providers;
mod idp_mappers;
mod initial_access;
mod installation;
mod keys;
mod localization;
mod mappers;
pub(crate) mod organizations;
mod partial;
mod permissions;
mod profile;
mod realms;
mod required_actions;
pub(crate) mod roles;
pub(crate) use roles::{group_administers, role_administers};
mod saml_clients;
mod scope_mappings;
pub(crate) mod scopes;
pub(crate) mod service_accounts;
mod sessions;
pub mod settings;
mod smtp;
mod token;
pub(super) mod users;
mod whoami;

use axum::extract::{FromRequestParts, MatchedPath};
use axum::http::request::Parts;
use axum::http::{header, HeaderName, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post, put};
use axum::Json;
use hekatekey_identity::audit::AuditEventType;
use hekatekey_identity::keycloak_representation::{type_fields, Kind, Refusal};
use hekatekey_identity::role::Role;
use hekatekey_identity::scim::token::DEFAULT_PROVISIONING_DOMAIN;
use hekatekey_identity::scim::ScimError;
use serde_json::{json, Value};
use utoipa_axum::router::OpenApiRouter;
use uuid::Uuid;

use self::permissions::{Access, Need};
use crate::auth::federated::acting_role;
use crate::auth::login_hardening::{record, ClientContext};
use crate::auth::DelegatedToken;
use crate::scim::auth::{Actor, Caller};
use crate::scim::render::Base;
use crate::scim::service::Ctx;
use crate::{HekatekeyState, Principal, VerifiedToken};

/// The scope an API key (or a client-credentials token) needs to administer
/// its own organization through this API, all of it: what Keycloak's
/// `realm-admin` role grants.
pub const ADMIN_SCOPE: &str = "realm-admin";

/// The platform's realm.
pub const MASTER_REALM: &str = "master";

/// Deterministic organization ID backing the `master` platform realm.
/// Provisioned lazily on first operator access to `/admin/realms/master/...`
/// and never exposed to non-operators.
pub(crate) const MASTER_ORG_ID: Uuid = Uuid::from_u128(0x0000_0000_0000_4000_8000_6d61_7374_6572);

/// The Keycloak version this API answers like, in `/admin/serverinfo`
/// (tools pick request shapes by it).
pub const COMPATIBLE_VERSION: &str = "26.0.0";

/// Every route of this API (merged into the authenticated API router).
pub fn router() -> OpenApiRouter<HekatekeyState> {
    let r = "/admin/realms/{realm}";
    Routes(OpenApiRouter::new())
        .at(
            "/realms/master/protocol/openid-connect/token",
            post(token::token),
        )
        .at("/admin/serverinfo", get(server_info))
        .at("/admin/{realm}/console/whoami", get(whoami::get))
        .at("/admin/realms", get(realms::list).post(realms::create))
        .at(
            r,
            get(realms::get).put(realms::update).delete(realms::delete),
        )
        .at(
            &format!("{r}/authentication/flows"),
            get(authentication_flows::list).post(authentication_flows::create),
        )
        .at(
            &format!("{r}/authentication/flows/{{id}}"),
            get(authentication_flows::get)
                .put(authentication_flows::update)
                .delete(authentication_flows::delete),
        )
        .at(
            &format!("{r}/authentication/flows/{{alias}}/executions"),
            get(authentication_flows::executions).put(authentication_flows::update_executions),
        )
        .at(
            &format!("{r}/authentication/flows/{{alias}}/copy"),
            post(authentication_flows::copy_flow),
        )
        .at(
            &format!("{r}/authentication/flows/{{alias}}/executions/flow"),
            post(authentication_flows::add_execution_flow),
        )
        .at(
            &format!("{r}/authentication/flows/{{alias}}/executions/execution"),
            post(authentication_flows::add_execution),
        )
        .at(
            &format!("{r}/authentication/executions"),
            post(authentication_flows::create_execution),
        )
        .at(
            &format!("{r}/authentication/executions/{{id}}"),
            get(authentication_flows::get_execution).delete(authentication_flows::delete_execution),
        )
        .at(
            &format!("{r}/authentication/executions/{{id}}/raise-priority"),
            post(authentication_flows::raise_priority),
        )
        .at(
            &format!("{r}/authentication/executions/{{id}}/lower-priority"),
            post(authentication_flows::lower_priority),
        )
        .at(
            &format!("{r}/authentication/executions/{{id}}/config"),
            get(authentication_flows::get_execution_config)
                .post(authentication_flows::create_execution_config),
        )
        .at(
            &format!("{r}/authentication/config/{{id}}"),
            get(authentication_flows::get_config)
                .put(authentication_flows::update_config)
                .delete(authentication_flows::delete_config),
        )
        .only(&format!("{r}/partialImport"), post(partial::import))
        .only(&format!("{r}/partial-export"), post(partial::export))
        // cache clearing, localization, initial access tokens
        .only(&format!("{r}/clear-realm-cache"), post(cache::clear_realm))
        .only(&format!("{r}/clear-user-cache"), post(cache::clear_noop))
        .only(&format!("{r}/clear-keys-cache"), post(cache::clear_noop))
        .only(&format!("{r}/clear-crl-cache"), post(cache::clear_noop))
        .at(
            &format!("{r}/localization"),
            get(localization::list_locales),
        )
        .at(
            &format!("{r}/localization/{{locale}}"),
            get(localization::get_locale)
                .post(localization::upsert_locale)
                .delete(localization::delete_locale),
        )
        .only(
            &format!("{r}/localization/{{locale}}/{{key}}"),
            get(localization::get_key)
                .put(localization::put_key)
                .delete(localization::delete_key),
        )
        .at(
            &format!("{r}/clients-initial-access"),
            get(initial_access::list).post(initial_access::create),
        )
        .only(
            &format!("{r}/clients-initial-access/{{id}}"),
            delete(initial_access::delete),
        )
        // realm sessions, attack detection, keys, events
        .only(
            &format!("{r}/sessions/{{session}}"),
            delete(sessions::delete),
        )
        .only(&format!("{r}/logout-all"), post(sessions::logout_all))
        .at(
            &format!("{r}/client-session-stats"),
            get(sessions::client_stats),
        )
        .at(
            &format!("{r}/clients/{{id}}/session-count"),
            get(sessions::client_count),
        )
        .at(
            &format!("{r}/clients/{{id}}/user-sessions"),
            get(sessions::of_client),
        )
        .at(
            &format!("{r}/clients/{{id}}/offline-session-count"),
            get(sessions::client_offline_count),
        )
        .at(
            &format!("{r}/clients/{{id}}/offline-sessions"),
            get(sessions::offline_of_client),
        )
        .only(
            &format!("{r}/push-revocation"),
            post(sessions::push_revocation),
        )
        .at(
            &format!("{r}/attack-detection/brute-force/users"),
            delete(attack::clear_all),
        )
        .only(
            &format!("{r}/attack-detection/brute-force/users/{{id}}"),
            get(attack::user_status).delete(attack::clear_user),
        )
        .at(&format!("{r}/keys"), get(keys::list))
        .at(
            &format!("{r}/events"),
            get(events::list).delete(events::clear),
        )
        .at(
            &format!("{r}/admin-events"),
            get(events::list_admin).delete(events::clear),
        )
        .only(
            &format!("{r}/events/config"),
            get(events::get_config).put(events::put_config),
        )
        // client scopes
        .at(
            &format!("{r}/client-scopes"),
            get(scopes::list).post(scopes::create),
        )
        .only(
            &format!("{r}/client-scopes/{{id}}"),
            get(scopes::get).put(scopes::update).delete(scopes::delete),
        )
        .at(
            &format!("{r}/default-default-client-scopes"),
            get(scopes::default_defaults),
        )
        .only(
            &format!("{r}/default-default-client-scopes/{{id}}"),
            put(scopes::add_default_default).delete(scopes::remove_default_default),
        )
        .at(
            &format!("{r}/default-optional-client-scopes"),
            get(scopes::default_optionals),
        )
        .only(
            &format!("{r}/default-optional-client-scopes/{{id}}"),
            put(scopes::add_default_optional).delete(scopes::remove_default_optional),
        )
        .at(
            &format!("{r}/clients/{{id}}/default-client-scopes"),
            get(scopes::client_defaults),
        )
        .only(
            &format!("{r}/clients/{{id}}/default-client-scopes/{{scope}}"),
            put(scopes::add_client_default).delete(scopes::remove_client_default),
        )
        .at(
            &format!("{r}/clients/{{id}}/optional-client-scopes"),
            get(scopes::client_optionals),
        )
        .only(
            &format!("{r}/clients/{{id}}/optional-client-scopes/{{scope}}"),
            put(scopes::add_client_optional).delete(scopes::remove_client_optional),
        )
        .only(
            &format!("{r}/clients/{{id}}/available-client-scopes"),
            get(scopes::client_available),
        )
        // protocol mappers
        .at(
            &format!("{r}/clients/{{id}}/protocol-mappers/models"),
            get(mappers::of_client::models).post(mappers::of_client::create),
        )
        .only(
            &format!("{r}/clients/{{id}}/protocol-mappers/add-models"),
            post(mappers::of_client::create_all),
        )
        .only(
            &format!("{r}/clients/{{id}}/protocol-mappers/protocol/{{protocol}}"),
            get(mappers::of_client::by_protocol),
        )
        .only(
            &format!("{r}/clients/{{id}}/protocol-mappers/models/{{mapper}}"),
            get(mappers::of_client::get)
                .put(mappers::of_client::update)
                .delete(mappers::of_client::delete),
        )
        .at(
            &format!("{r}/client-scopes/{{id}}/protocol-mappers/models"),
            get(mappers::of_scope::models).post(mappers::of_scope::create),
        )
        .only(
            &format!("{r}/client-scopes/{{id}}/protocol-mappers/add-models"),
            post(mappers::of_scope::create_all),
        )
        .only(
            &format!("{r}/client-scopes/{{id}}/protocol-mappers/protocol/{{protocol}}"),
            get(mappers::of_scope::by_protocol),
        )
        .only(
            &format!("{r}/client-scopes/{{id}}/protocol-mappers/models/{{mapper}}"),
            get(mappers::of_scope::get)
                .put(mappers::of_scope::update)
                .delete(mappers::of_scope::delete),
        )
        // role scope mappings
        .at(
            &format!("{r}/clients/{{id}}/scope-mappings"),
            get(scope_mappings::of_client::all),
        )
        .at(
            &format!("{r}/clients/{{id}}/scope-mappings/realm"),
            get(scope_mappings::of_client::realm)
                .post(scope_mappings::of_client::add_realm)
                .delete(scope_mappings::of_client::remove_realm),
        )
        .only(
            &format!("{r}/clients/{{id}}/scope-mappings/realm/available"),
            get(scope_mappings::of_client::realm_available),
        )
        .only(
            &format!("{r}/clients/{{id}}/scope-mappings/realm/composite"),
            get(scope_mappings::of_client::realm_composite),
        )
        .at(
            &format!("{r}/clients/{{id}}/scope-mappings/clients/{{client}}"),
            get(scope_mappings::of_client::client)
                .post(scope_mappings::of_client::add_client)
                .delete(scope_mappings::of_client::remove_client),
        )
        .only(
            &format!("{r}/clients/{{id}}/scope-mappings/clients/{{client}}/available"),
            get(scope_mappings::of_client::client_available),
        )
        .only(
            &format!("{r}/clients/{{id}}/scope-mappings/clients/{{client}}/composite"),
            get(scope_mappings::of_client::client_composite),
        )
        .at(
            &format!("{r}/client-scopes/{{id}}/scope-mappings"),
            get(scope_mappings::of_scope::all),
        )
        .at(
            &format!("{r}/client-scopes/{{id}}/scope-mappings/realm"),
            get(scope_mappings::of_scope::realm)
                .post(scope_mappings::of_scope::add_realm)
                .delete(scope_mappings::of_scope::remove_realm),
        )
        .only(
            &format!("{r}/client-scopes/{{id}}/scope-mappings/realm/available"),
            get(scope_mappings::of_scope::realm_available),
        )
        .only(
            &format!("{r}/client-scopes/{{id}}/scope-mappings/realm/composite"),
            get(scope_mappings::of_scope::realm_composite),
        )
        .at(
            &format!("{r}/client-scopes/{{id}}/scope-mappings/clients/{{client}}"),
            get(scope_mappings::of_scope::client)
                .post(scope_mappings::of_scope::add_client)
                .delete(scope_mappings::of_scope::remove_client),
        )
        .only(
            &format!("{r}/client-scopes/{{id}}/scope-mappings/clients/{{client}}/available"),
            get(scope_mappings::of_scope::client_available),
        )
        .only(
            &format!("{r}/client-scopes/{{id}}/scope-mappings/clients/{{client}}/composite"),
            get(scope_mappings::of_scope::client_composite),
        )
        .only(
            &format!("{r}/clients/{{id}}/evaluate-scopes/protocol-mappers"),
            get(evaluate_scopes::protocol_mappers),
        )
        .only(
            &format!("{r}/clients/{{id}}/evaluate-scopes/scope-mappings/{{container}}/granted"),
            get(evaluate_scopes::granted),
        )
        .only(
            &format!("{r}/clients/{{id}}/evaluate-scopes/scope-mappings/{{container}}/not-granted"),
            get(evaluate_scopes::not_granted),
        )
        .only(
            &format!("{r}/clients/{{id}}/evaluate-scopes/generate-example-access-token"),
            get(evaluate_scopes::access_token),
        )
        .only(
            &format!("{r}/clients/{{id}}/evaluate-scopes/generate-example-id-token"),
            get(evaluate_scopes::id_token),
        )
        .only(
            &format!("{r}/clients/{{id}}/evaluate-scopes/generate-example-userinfo"),
            get(evaluate_scopes::userinfo),
        )
        // users
        .only(
            &format!("{r}/users/profile"),
            get(profile::get).put(profile::put),
        )
        .only(
            &format!("{r}/users/profile/metadata"),
            get(profile::metadata),
        )
        .at(
            &format!("{r}/users/{{id}}/credentials"),
            get(credentials::list),
        )
        .only(
            &format!("{r}/users/{{id}}/credentials/{{credential}}"),
            delete(credentials::delete),
        )
        .only(
            &format!("{r}/users/{{id}}/credentials/{{credential}}/userLabel"),
            put(credentials::set_label),
        )
        .only(
            &format!("{r}/users/{{id}}/credentials/{{credential}}/moveToFirst"),
            post(credentials::move_to_first),
        )
        .only(
            &format!("{r}/users/{{id}}/credentials/{{credential}}/moveAfter/{{previous}}"),
            post(credentials::move_after),
        )
        .only(
            &format!("{r}/users/{{id}}/configured-user-storage-credential-types"),
            get(credentials::storage_credential_types),
        )
        .at(
            &format!("{r}/users/{{id}}/federated-identity"),
            get(federated_identity::list),
        )
        .only(
            &format!("{r}/users/{{id}}/federated-identity/{{provider}}"),
            post(federated_identity::add).delete(federated_identity::remove),
        )
        .at(
            &format!("{r}/users/{{id}}/federated-identity-links"),
            get(federated_identity::links),
        )
        .at(&format!("{r}/users"), get(users::list).post(users::create))
        .at(&format!("{r}/users/count"), get(users::count))
        .at(
            &format!("{r}/users/{{id}}"),
            get(users::get).put(users::update).delete(users::delete),
        )
        .at(
            &format!("{r}/users/{{id}}/reset-password"),
            put(users::reset_password),
        )
        .at(
            &format!("{r}/users/{{id}}/execute-actions-email"),
            put(users::execute_actions_email),
        )
        .at(
            &format!("{r}/users/{{id}}/send-verify-email"),
            put(users::send_verify_email),
        )
        .at(
            &format!("{r}/users/{{id}}/sessions"),
            get(sessions::of_user),
        )
        .at(
            &format!("{r}/users/{{id}}/offline-sessions/{{client}}"),
            get(sessions::offline_of_user),
        )
        .at(&format!("{r}/users/{{id}}/consents"), get(consents::list))
        .at(
            &format!("{r}/users/{{id}}/consents/{{client}}"),
            delete(consents::revoke),
        )
        .at(&format!("{r}/users/{{id}}/logout"), post(users::logout))
        .only(
            &format!("{r}/users/{{id}}/impersonation"),
            post(users::impersonate),
        )
        .at(&format!("{r}/users/{{id}}/groups"), get(users::groups))
        .at(
            &format!("{r}/users/{{id}}/groups/count"),
            get(users::groups_count),
        )
        .at(
            &format!("{r}/users/{{id}}/groups/{{group_id}}"),
            put(users::join_group).delete(users::leave_group),
        )
        .at(
            &format!("{r}/users/{{id}}/role-mappings"),
            get(roles::user_mappings),
        )
        .at(
            &format!("{r}/users/{{id}}/role-mappings/realm"),
            get(roles::user_realm_mappings)
                .post(roles::add_user_realm_mappings)
                .delete(roles::remove_user_realm_mappings),
        )
        .at(
            &format!("{r}/users/{{id}}/role-mappings/realm/composite"),
            get(roles::user_realm_effective),
        )
        .at(
            &format!("{r}/users/{{id}}/role-mappings/realm/available"),
            get(roles::user_realm_available),
        )
        .at(
            &format!("{r}/users/{{id}}/role-mappings/clients/{{client}}"),
            get(roles::user_client_mappings)
                .post(roles::add_user_client_mappings)
                .delete(roles::remove_user_client_mappings),
        )
        .at(
            &format!("{r}/users/{{id}}/role-mappings/clients/{{client}}/composite"),
            get(roles::user_client_effective),
        )
        .at(
            &format!("{r}/users/{{id}}/role-mappings/clients/{{client}}/available"),
            get(roles::user_client_available),
        )
        // groups
        .at(
            &format!("{r}/groups"),
            get(groups::list).post(groups::create),
        )
        .at(&format!("{r}/groups/count"), get(groups::count))
        .at(
            &format!("{r}/groups/{{id}}"),
            get(groups::get).put(groups::update).delete(groups::delete),
        )
        .at(
            &format!("{r}/groups/{{id}}/children"),
            get(groups::children).post(groups::create_child),
        )
        .at(&format!("{r}/groups/{{id}}/members"), get(groups::members))
        .only(
            &format!("{r}/group-by-path/{{*path}}"),
            get(groups::by_path),
        )
        .at(&format!("{r}/default-groups"), get(groups::default_groups))
        .at(
            &format!("{r}/default-groups/{{groupId}}"),
            put(groups::add_default_group).delete(groups::remove_default_group),
        )
        .at(
            &format!("{r}/groups/{{id}}/role-mappings"),
            get(roles::group_mappings),
        )
        .at(
            &format!("{r}/groups/{{id}}/role-mappings/realm"),
            get(roles::group_realm_mappings)
                .post(roles::add_group_realm_mappings)
                .delete(roles::remove_group_realm_mappings),
        )
        .at(
            &format!("{r}/groups/{{id}}/role-mappings/clients/{{client}}"),
            get(roles::group_client_mappings)
                .post(roles::add_group_client_mappings)
                .delete(roles::remove_group_client_mappings),
        )
        // realm roles
        .at(
            &format!("{r}/roles"),
            get(roles::list_realm).post(roles::create_realm),
        )
        .at(
            &format!("{r}/roles/{{name}}"),
            get(roles::get_realm)
                .put(roles::update_realm)
                .delete(roles::delete_realm),
        )
        .at(
            &format!("{r}/roles/{{name}}/composites"),
            get(roles::realm_composites)
                .post(roles::add_realm_composites)
                .delete(roles::remove_realm_composites),
        )
        .at(
            &format!("{r}/roles/{{name}}/users"),
            get(roles::realm_role_users),
        )
        .at(
            &format!("{r}/roles/{{name}}/groups"),
            get(roles::realm_role_groups),
        )
        .at(
            &format!("{r}/roles-by-id/{{id}}"),
            get(roles::get_by_id)
                .put(roles::update_by_id)
                .delete(roles::delete_by_id),
        )
        .at(
            &format!("{r}/roles-by-id/{{id}}/composites"),
            get(roles::composites_by_id)
                .post(roles::add_composites_by_id)
                .delete(roles::remove_composites_by_id),
        )
        // clients
        .at(
            &format!("{r}/clients"),
            get(clients::list).post(clients::create),
        )
        .at(
            &format!("{r}/clients/{{id}}"),
            get(clients::get)
                .put(clients::update)
                .delete(clients::delete),
        )
        .at(
            &format!("{r}/clients/{{id}}/client-secret"),
            get(clients::get_secret).post(clients::regenerate_secret),
        )
        .at(
            &format!("{r}/clients/{{id}}/client-secret/rotated"),
            get(clients::get_rotated_secret).delete(clients::delete_rotated_secret),
        )
        .only(
            &format!("{r}/clients/{{id}}/registration-access-token"),
            post(clients::registration_access_token),
        )
        .only(
            &format!("{r}/clients/{{id}}/installation/providers/{{provider_id}}"),
            get(installation::provider),
        )
        .at(
            &format!("{r}/clients/{{id}}/certificates/{{attr}}"),
            get(saml_clients::get_certificate),
        )
        .at(
            &format!("{r}/clients/{{id}}/certificates/{{attr}}/generate"),
            post(saml_clients::generate_certificate),
        )
        .at(
            &format!("{r}/clients/{{id}}/certificates/{{attr}}/upload-certificate"),
            post(saml_clients::upload_certificate),
        )
        .at(
            &format!("{r}/clients/{{id}}/certificates/{{attr}}/download"),
            post(saml_clients::keystore),
        )
        .at(
            &format!("{r}/clients/{{id}}/certificates/{{attr}}/generate-and-download"),
            post(saml_clients::keystore),
        )
        .at(
            &format!("{r}/clients/{{id}}/service-account-user"),
            get(clients::service_account_user),
        )
        .at(
            &format!("{r}/clients/{{id}}/roles"),
            get(roles::list_client).post(roles::create_client),
        )
        .at(
            &format!("{r}/clients/{{id}}/roles/{{name}}"),
            get(roles::get_client)
                .put(roles::update_client)
                .delete(roles::delete_client),
        )
        .at(
            &format!("{r}/clients/{{id}}/roles/{{name}}/composites"),
            get(roles::client_composites)
                .post(roles::add_client_composites)
                .delete(roles::remove_client_composites),
        )
        .at(
            &format!("{r}/clients/{{id}}/roles/{{name}}/users"),
            get(roles::client_role_users),
        )
        // authorization services
        .at(
            &format!("{r}/clients/{{id}}/authz/resource-server"),
            get(authz::get).put(authz::update),
        )
        .at(
            &format!("{r}/clients/{{id}}/authz/resource-server/settings"),
            get(authz::get_settings),
        )
        .at(
            &format!("{r}/clients/{{id}}/authz/resource-server/import"),
            post(authz::import),
        )
        .at(
            &format!("{r}/clients/{{id}}/authz/resource-server/resource"),
            get(authz::list_resources).post(authz::create_resource),
        )
        .at(
            &format!("{r}/clients/{{id}}/authz/resource-server/resource/search"),
            get(authz::search_resource),
        )
        .at(
            &format!("{r}/clients/{{id}}/authz/resource-server/resource/{{item}}"),
            get(authz::get_resource)
                .put(authz::update_resource)
                .delete(authz::delete_resource),
        )
        .at(
            &format!("{r}/clients/{{id}}/authz/resource-server/resource/{{item}}/{{what}}"),
            get(authz::of_resource),
        )
        .at(
            &format!("{r}/clients/{{id}}/authz/resource-server/scope"),
            get(authz::list_scopes).post(authz::create_scope),
        )
        .at(
            &format!("{r}/clients/{{id}}/authz/resource-server/scope/search"),
            get(authz::search_scope),
        )
        .at(
            &format!("{r}/clients/{{id}}/authz/resource-server/scope/{{item}}"),
            get(authz::get_scope)
                .put(authz::update_scope)
                .delete(authz::delete_scope),
        )
        .at(
            &format!("{r}/clients/{{id}}/authz/resource-server/scope/{{item}}/{{what}}"),
            get(authz::of_scope),
        )
        .at(
            &format!("{r}/clients/{{id}}/authz/resource-server/policy"),
            get(authz::list_policies::<false>).post(authz::create_policy::<false>),
        )
        .at(
            &format!("{r}/clients/{{id}}/authz/resource-server/policy/search"),
            get(authz::search_policy::<false>),
        )
        .at(
            &format!("{r}/clients/{{id}}/authz/resource-server/policy/providers"),
            get(authz::providers::<false>),
        )
        .at(
            &format!("{r}/clients/{{id}}/authz/resource-server/policy/evaluate"),
            post(authz::evaluation::evaluate),
        )
        // A type or an id: both are at the same place.
        .at(
            &format!("{r}/clients/{{id}}/authz/resource-server/policy/{{item}}"),
            get(authz::get_policy::<false>)
                .post(authz::create_typed::<false>)
                .put(authz::update_policy)
                .delete(authz::delete_policy),
        )
        .at(
            &format!("{r}/clients/{{id}}/authz/resource-server/policy/{{item}}/{{what}}"),
            get(authz::get_typed::<false>)
                .put(authz::update_typed)
                .delete(authz::delete_typed),
        )
        .at(
            &format!("{r}/clients/{{id}}/authz/resource-server/policy/{{item}}/{{what}}/{{links}}"),
            get(authz::of_typed),
        )
        .at(
            &format!("{r}/clients/{{id}}/authz/resource-server/permission"),
            get(authz::list_policies::<true>).post(authz::create_policy::<true>),
        )
        .at(
            &format!("{r}/clients/{{id}}/authz/resource-server/permission/search"),
            get(authz::search_policy::<true>),
        )
        .at(
            &format!("{r}/clients/{{id}}/authz/resource-server/permission/providers"),
            get(authz::providers::<true>),
        )
        .at(
            &format!("{r}/clients/{{id}}/authz/resource-server/permission/evaluate"),
            post(authz::evaluation::evaluate),
        )
        .at(
            &format!("{r}/clients/{{id}}/authz/resource-server/permission/{{item}}"),
            get(authz::get_policy::<true>)
                .post(authz::create_typed::<true>)
                .put(authz::update_policy)
                .delete(authz::delete_policy),
        )
        .at(
            &format!("{r}/clients/{{id}}/authz/resource-server/permission/{{item}}/{{what}}"),
            get(authz::get_typed::<true>)
                .put(authz::update_typed)
                .delete(authz::delete_typed),
        )
        .at(
            &format!(
                "{r}/clients/{{id}}/authz/resource-server/permission/{{item}}/{{what}}/{{links}}"
            ),
            get(authz::of_typed),
        )
        // identity providers
        .at(
            &format!("{r}/identity-provider/providers/{{provider_id}}"),
            get(identity_providers::provider),
        )
        .at(
            &format!("{r}/identity-provider/instances"),
            get(identity_providers::list).post(identity_providers::create),
        )
        .at(
            &format!("{r}/identity-provider/instances/{{alias}}"),
            get(identity_providers::get)
                .put(identity_providers::update)
                .delete(identity_providers::delete),
        )
        .at(
            &format!("{r}/identity-provider/instances/{{alias}}/export"),
            get(identity_providers::export),
        )
        .at(
            &format!("{r}/identity-provider/instances/{{alias}}/mappers"),
            get(idp_mappers::list).post(idp_mappers::create),
        )
        .at(
            &format!("{r}/identity-provider/instances/{{alias}}/mappers/{{id}}"),
            get(idp_mappers::get)
                .put(idp_mappers::update)
                .delete(idp_mappers::delete),
        )
        .at(
            &format!("{r}/identity-provider/instances/{{alias}}/mapper-types"),
            get(idp_mappers::types),
        )
        // required actions that register a credential
        .at(
            &format!("{r}/credential-registrators"),
            get(required_actions::credential_registrators),
        )
        // required actions
        .at(
            &format!("{r}/authentication/required-actions"),
            get(required_actions::list),
        )
        .at(
            &format!("{r}/authentication/required-actions/{{alias}}"),
            get(required_actions::get).put(required_actions::update),
        )
        .at(
            &format!("{r}/authentication/required-actions/{{alias}}/raise-priority"),
            post(required_actions::raise),
        )
        .at(
            &format!("{r}/authentication/required-actions/{{alias}}/lower-priority"),
            post(required_actions::lower),
        )
        // LDAP directories
        .at(
            &format!("{r}/components"),
            get(components::list).post(components::create),
        )
        .at(
            &format!("{r}/components/{{id}}"),
            get(components::get)
                .put(components::update)
                .delete(components::delete),
        )
        .at(
            &format!("{r}/testLDAPConnection"),
            post(components::test_connection),
        )
        .at(
            &format!("{r}/testSMTPConnection"),
            post(smtp::test_connection),
        )
        .at(
            &format!("{r}/user-storage/{{id}}/name"),
            get(components::storage_name),
        )
        .at(
            &format!("{r}/user-storage/{{id}}/sync"),
            post(components::synchronize),
        )
        .at(
            &format!("{r}/user-storage/{{id}}/remove-imported-users"),
            post(components::remove_imported),
        )
        .at(
            &format!("{r}/user-storage/{{id}}/unlink-users"),
            post(components::unlink),
        )
        // Not Keycloak's
        .at(
            &format!("{r}/user-storage/{{id}}/status"),
            get(components::status),
        )
        .at(
            &format!("{r}/user-storage/{{id}}/confirm-removals"),
            post(components::confirm_removals),
        )
        .at(
            &format!("{r}/user-storage/{{id}}/members/{{user}}/release-name"),
            post(components::release_name),
        )
        .at(
            &format!("{r}/user-storage/{{id}}/mappers/{{mapper}}/sync"),
            post(components::synchronize_mapper),
        )
        .at(
            &format!("{r}/organizations"),
            get(organizations::list).post(organizations::create),
        )
        .at(
            &format!("{r}/organizations/count"),
            get(organizations::count),
        )
        .at(
            &format!("{r}/organizations/members/{{id}}/organizations"),
            get(organizations::of_member),
        )
        .at(
            &format!("{r}/organizations/{{id}}"),
            get(organizations::get)
                .put(organizations::update)
                .delete(organizations::delete),
        )
        .at(
            &format!("{r}/organizations/{{id}}/members"),
            get(organizations::members).post(organizations::add_member),
        )
        .at(
            &format!("{r}/organizations/{{id}}/members/count"),
            get(organizations::member_count),
        )
        .at(
            &format!("{r}/organizations/{{id}}/members/{{member}}"),
            get(organizations::member).delete(organizations::remove_member),
        )
        .at(
            &format!("{r}/organizations/{{id}}/identity-providers"),
            get(organizations::providers).post(organizations::add_provider),
        )
        .at(
            &format!("{r}/organizations/{{id}}/identity-providers/{{alias}}"),
            delete(organizations::remove_provider),
        )
        .0
        // Many of the answers have a secret in them.
        .layer(axum::middleware::map_response(
            |mut response: Response| async {
                crate::oauth::no_store(&mut response);
                response
            },
        ))
}

/// Routes registered with and without a trailing slash (the admin
/// client asks for collection paths either way).
struct Routes(OpenApiRouter<HekatekeyState>);

impl Routes {
    fn at(self, path: &str, method: axum::routing::MethodRouter<HekatekeyState>) -> Self {
        Routes(
            self.0
                .route(path, method.clone())
                .route(&format!("{path}/"), method),
        )
    }

    fn only(self, path: &str, method: axum::routing::MethodRouter<HekatekeyState>) -> Self {
        Routes(self.0.route(path, method))
    }
}

// ── errors ───────────────────────────────────────────────────────────────

/// An error in Keycloak's shape.
#[derive(Debug)]
pub(crate) struct KcError {
    status: StatusCode,
    message: String,
    /// Optional attribute/field name matching Keycloak's `ErrorRepresentation.field`.
    field: Option<String>,
    /// Optional human-readable description accompanying a Keycloak message key.
    error_description: Option<String>,
    /// Optional positional parameters matching Keycloak's `ErrorRepresentation.params`.
    params: Option<Vec<String>>,
    /// A response already in another standard's shape (RFC 7591 client
    /// metadata errors), sent as it is.
    raw: Option<Box<Response>>,
}

pub(crate) type KcResult<T> = Result<T, KcError>;

impl KcError {
    pub fn new(status: StatusCode, message: impl Into<String>) -> Self {
        KcError {
            status,
            message: message.into(),
            field: None,
            error_description: None,
            params: None,
            raw: None,
        }
    }

    /// An error carrying Keycloak's message key (`errorMessage` / `error`),
    /// positional `params`, and a human-readable `error_description`.
    pub fn with_policy_error(
        status: StatusCode,
        key: &'static str,
        description: String,
        params: Vec<String>,
    ) -> Self {
        KcError {
            status,
            message: key.to_string(),
            field: None,
            error_description: Some(description),
            params: Some(params),
            raw: None,
        }
    }

    /// 400 Bad Request carrying a Keycloak declarative User Profile
    /// `ErrorRepresentation` (`field`, `errorMessage`, `params`,
    /// `error_description`).
    pub fn profile_validation(
        err: hekatekey_identity::keycloak_representation::profile::ProfileValidationError,
    ) -> Self {
        KcError {
            status: StatusCode::BAD_REQUEST,
            message: err.message_key,
            field: Some(err.field),
            error_description: Some(err.description),
            params: Some(err.params),
            raw: None,
        }
    }

    /// This error, saying what was `done` before it.
    pub fn after(mut self, done: &str) -> Self {
        self.message = format!("{done}: {}", self.message);
        self
    }

    /// Send `response` as the error.
    pub fn raw(response: Response) -> Self {
        KcError {
            status: response.status(),
            message: String::new(),
            field: None,
            error_description: None,
            params: None,
            raw: Some(Box::new(response)),
        }
    }

    pub fn bad_request(message: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, message)
    }

    pub fn not_found(message: impl Into<String>) -> Self {
        Self::new(StatusCode::NOT_FOUND, message)
    }

    pub fn conflict(message: impl Into<String>) -> Self {
        Self::new(StatusCode::CONFLICT, message)
    }

    pub fn forbidden() -> Self {
        Self::new(StatusCode::FORBIDDEN, "HTTP 403 Forbidden")
    }

    pub fn not_implemented(message: impl Into<String>) -> Self {
        Self::new(StatusCode::NOT_IMPLEMENTED, message)
    }

    pub fn internal(context: &str, e: impl std::fmt::Display) -> Self {
        tracing::error!(error = %e, "keycloak admin: {context}");
        Self::new(StatusCode::INTERNAL_SERVER_ERROR, "unknown_error")
    }

    pub fn status(&self) -> StatusCode {
        self.status
    }

    pub fn message(&self) -> &str {
        &self.message
    }
}

impl IntoResponse for KcError {
    fn into_response(self) -> Response {
        if let Some(raw) = self.raw {
            return *raw;
        }
        let mut body = json!({ "error": self.message, "errorMessage": self.message });
        if let Some(field) = self.field {
            body["field"] = Value::String(field);
        }
        if let Some(description) = self.error_description {
            body["error_description"] = Value::String(description);
        }
        if let Some(params) = self.params {
            body["params"] = json!(params);
        }
        let mut response = (self.status, Json(body)).into_response();
        if self.status == StatusCode::UNAUTHORIZED {
            response.headers_mut().insert(
                header::WWW_AUTHENTICATE,
                HeaderValue::from_static("Bearer realm=\"hekatekey\""),
            );
        }
        response
    }
}

impl From<Refusal> for KcError {
    fn from(refusal: Refusal) -> Self {
        match refusal {
            Refusal::Invalid(message) => KcError::bad_request(message),
            Refusal::Unsupported(message) => KcError::not_implemented(message),
            Refusal::Conflict(message) => KcError::conflict(message),
        }
    }
}

impl From<crate::ApiError> for KcError {
    fn from(e: crate::ApiError) -> Self {
        if let Some(key) = e.code() {
            if key.starts_with("invalidPassword") {
                return KcError::with_policy_error(
                    e.status(),
                    key,
                    e.message().to_string(),
                    e.policy_params().to_vec(),
                );
            }
        }
        KcError::new(e.status(), e.message().to_string())
    }
}

impl From<hekatekey_core::Error> for KcError {
    fn from(e: hekatekey_core::Error) -> Self {
        match e {
            hekatekey_core::Error::Forbidden(message) => {
                KcError::new(StatusCode::FORBIDDEN, message)
            }
            _ => match e.status_code() {
                400 => KcError::bad_request(e.to_string()),
                404 => KcError::not_found(e.to_string()),
                409 => KcError::conflict(e.to_string()),
                _ => KcError::internal("storage", e),
            },
        }
    }
}

impl From<ScimError> for KcError {
    fn from(e: ScimError) -> Self {
        let status = StatusCode::from_u16(e.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
        if status == StatusCode::INTERNAL_SERVER_ERROR {
            return KcError::new(status, "unknown_error");
        }
        if let Some(meta) = e.keycloak {
            return KcError::with_policy_error(status, meta.key, e.detail, meta.params);
        }
        KcError::new(status, e.detail)
    }
}

pub(crate) fn db(context: &'static str) -> impl Fn(hekatekey_core::Error) -> KcError {
    move |e| KcError::internal(context, e)
}

// ── who is calling ───────────────────────────────────────────────────────

/// An authenticated caller of this API.
#[derive(Clone, Debug)]
pub(crate) struct Admin {
    pub principal: Principal,
    /// A platform operator: administers every realm.
    pub operator: bool,
    /// The role the caller acts with on the members of a realm
    /// (`hekatekey_identity::admin::acts_on`).
    acting_as: Role,
    /// What the caller may do in their own organization.
    access: Access,
    /// What the route asks for.
    need: Need,
    /// Where the request came from, for the audit log.
    pub client: ClientContext,
}

impl FromRequestParts<HekatekeyState> for Admin {
    type Rejection = KcError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &HekatekeyState,
    ) -> Result<Self, KcError> {
        let Some(principal) = parts.extensions.get::<Principal>().cloned() else {
            return Err(KcError::new(
                StatusCode::UNAUTHORIZED,
                "HTTP 401 Unauthorized",
            ));
        };
        // An agent never administers identities, nor in a person's name, nor
        // through a token delegated to an agent via `may_act`.
        let acted = |token: &VerifiedToken| {
            token.0.act.is_some() || token.0.agent_id.is_some() || token.0.may_act.is_some()
        };
        if parts.extensions.get::<VerifiedToken>().is_some_and(acted) {
            return Err(KcError::forbidden());
        }
        // A token a person gave an application is not the person at the
        // keyboard. It administers their organization only with the scope for
        // it, and never the platform.
        let application = parts.extensions.get::<DelegatedToken>().is_some();
        let delegated = application && !principal.allows(ADMIN_SCOPE);
        let operator = match &principal {
            Principal::User { .. } if application => false,
            Principal::User {
                user_id,
                session_id,
                ..
            } => crate::auth::federated::is_operator(state, *user_id, *session_id).await?,
            Principal::ApiKey { .. } => false,
            Principal::Agent { .. } => return Err(KcError::forbidden()),
        };
        let acting_as = match &principal {
            _ if operator => Role::SuperAdmin,
            Principal::User {
                role: Role::Owner,
                session_id,
                ..
            } if !application => acting_role(state, Role::Owner, *session_id).await?,
            _ => Role::Admin,
        };
        let access = Admin::access_of(state, &principal, operator, delegated).await?;
        let need = parts
            .extensions
            .get::<MatchedPath>()
            .and_then(|path| permissions::need(&parts.method, path.as_str()))
            .unwrap_or(Need::Full);
        Ok(Admin {
            principal,
            operator,
            acting_as,
            access,
            need,
            client: ClientContext::from_request_parts(parts, state).await?,
        })
    }
}

/// A realm the caller may administer.
#[derive(Clone, Debug)]
pub(crate) struct Realm {
    pub org_id: Uuid,
    /// Its name: the slug, or the organization id.
    pub name: String,
}

/// The realm name of an organization.
pub(crate) fn realm_name(org_id: Uuid, slug: Option<String>) -> String {
    if org_id == MASTER_ORG_ID {
        return MASTER_REALM.to_string();
    }
    slug.unwrap_or_else(|| org_id.to_string())
}

/// Ensure the backing organization for the `master` realm exists and return
/// its [`Realm`] handle. Only called after verifying `admin.operator`.
pub(crate) async fn ensure_master_realm(state: &HekatekeyState) -> KcResult<Realm> {
    if state
        .keycloak()
        .realm(MASTER_ORG_ID)
        .await
        .map_err(db("checking the master realm"))?
        .is_none()
    {
        match state
            .orgs
            .create_organization_with_id(MASTER_ORG_ID, "Hekatekey")
            .await
        {
            Ok(_) => {}
            Err(e) if e.status_code() == 409 => {}
            Err(e) => return Err(e.into()),
        }
    }
    Ok(Realm {
        org_id: MASTER_ORG_ID,
        name: MASTER_REALM.to_string(),
    })
}

/// The organization a realm name names, if any. Never resolves `master` or
/// `MASTER_ORG_ID`: callers must go through [`Admin::realm`], which enforces
/// platform-operator access for `master`.
pub(crate) async fn find_realm(state: &HekatekeyState, name: &str) -> KcResult<Option<Realm>> {
    if name.eq_ignore_ascii_case(MASTER_REALM) {
        return Ok(None);
    }
    let oidc = &state.storage.oidc;
    if let Some((org_id, slug)) = oidc.organization_by_slug(name).await? {
        if org_id == MASTER_ORG_ID {
            return Ok(None);
        }
        let realm = Realm { org_id, name: slug };
        // Realm names are told apart by case, as in Keycloak.
        return Ok(Some(realm).filter(|realm| realm.name == name));
    }
    let Ok(org_id) = Uuid::parse_str(name) else {
        return Ok(None);
    };
    if org_id == MASTER_ORG_ID {
        return Ok(None);
    }
    let exists = state
        .keycloak()
        .realm(org_id)
        .await
        .map_err(db("looking up a realm"))?;
    Ok(exists.map(|org| Realm {
        org_id,
        name: realm_name(org_id, org.slug),
    }))
}

fn realm_not_found() -> KcError {
    KcError::not_found("Realm not found.")
}

impl Admin {
    /// Whether the caller may do this in `org_id`: `Ok(true)` yes, `Ok(false)`
    /// it is the caller's organization but they may not, `Err` not theirs.
    fn manages(&self, org_id: Uuid) -> Result<bool, ()> {
        if org_id == MASTER_ORG_ID {
            return if self.operator { Ok(true) } else { Err(()) };
        }
        if self.operator {
            return Ok(true);
        }
        if self.principal.org_id() != org_id {
            return Err(());
        }
        Ok(self.meets(self.need))
    }

    /// The realm `name`, if the caller may do this there (404 when it is not
    /// theirs or does not exist, 403 when it is theirs but they may not).
    /// `master` is resolved exclusively for platform operators.
    pub async fn realm(&self, state: &HekatekeyState, name: &str) -> KcResult<Realm> {
        if name == MASTER_REALM {
            if !self.operator {
                return Err(realm_not_found());
            }
            return ensure_master_realm(state).await;
        }
        let realm = find_realm(state, name).await?.ok_or_else(realm_not_found)?;
        match self.manages(realm.org_id) {
            Ok(true) => Ok(realm),
            Ok(false) => Err(KcError::forbidden()),
            Err(()) => Err(realm_not_found()),
        }
    }

    /// Whether the caller may see `org_id` in the realm list.
    pub fn lists(&self, org_id: Uuid) -> bool {
        matches!(self.manages(org_id), Ok(true))
    }

    /// Record in the audit log what the caller did in the realm `org_id`,
    /// to `target` when it was to a user.
    pub async fn audit(
        &self,
        state: &HekatekeyState,
        org_id: Uuid,
        event_type: AuditEventType,
        target: Option<Uuid>,
        metadata: Value,
    ) {
        let event = self
            .client
            .event(event_type)
            .org(org_id)
            .maybe_target_user(target)
            .metadata(metadata);
        let event = match &self.principal {
            Principal::User { user_id, .. } => event.actor_user(*user_id),
            Principal::ApiKey { client_id, .. } => event.actor_client(*client_id),
            Principal::Agent { .. } => event,
        };
        record(state, event).await;
    }

    /// The SCIM service context acting for this caller in `realm`.
    pub async fn scim(
        &self,
        state: &HekatekeyState,
        realm: &Realm,
        client: ClientContext,
    ) -> KcResult<Ctx> {
        let settings = state.org_settings(realm.org_id).await?;
        let actor = match &self.principal {
            Principal::User { user_id, .. } => Actor::User(*user_id),
            Principal::ApiKey { client_id, .. } => Actor::ApiKey(*client_id),
            Principal::Agent { .. } => return Err(KcError::forbidden()),
        };
        Ok(Ctx {
            state: state.clone(),
            base: Base::new(settings.issuer.as_deref(), realm.org_id),
            caller: Caller {
                org_id: realm.org_id,
                domain: DEFAULT_PROVISIONING_DOMAIN.to_string(),
                read_only: false,
                actor,
                acting_as: self.acting_as,
            },
            settings,
            client,
            user_name_is_email: false,
        })
    }
}

// ── helpers ──────────────────────────────────────────────────────────────

/// Percent-encode the realm segment of an Admin API or realm path.
fn canonical_realm_path(path: &str) -> String {
    let (prefix, rest) = if let Some(rest) = path.strip_prefix("/admin/realms/") {
        ("/admin/realms/", rest)
    } else if let Some(rest) = path.strip_prefix("/realms/") {
        ("/realms/", rest)
    } else {
        return path.to_string();
    };
    let (realm, tail) = rest.split_once('/').unwrap_or((rest, ""));
    let realm = crate::keycloak::realm_path_segment(realm);
    if tail.is_empty() {
        format!("{prefix}{realm}")
    } else {
        format!("{prefix}{realm}/{tail}")
    }
}

/// The absolute URL of `path` on this server, for a `Location` header.
pub(crate) async fn absolute(state: &HekatekeyState, path: &str) -> String {
    let path = canonical_realm_path(path);
    let base = match state.global_settings().await {
        Ok(settings) => settings
            .issuer
            .clone()
            .or_else(|| settings.auth.public_url.clone())
            .unwrap_or_default(),
        Err(_) => String::new(),
    };
    format!("{}{}", base.trim_end_matches('/'), path)
}

/// 201 Created with `Location` set to `path`.
pub(crate) async fn created(state: &HekatekeyState, path: &str) -> Response {
    let location = absolute(state, path).await;
    let mut response = StatusCode::CREATED.into_response();
    if let Ok(value) = HeaderValue::from_str(&location) {
        response.headers_mut().insert(header::LOCATION, value);
    }
    response
}

/// Names what a representation asks for and this server does not do.
const WITHOUT_EFFECT: HeaderName = HeaderName::from_static("hekatekey-without-effect");

/// `response`, naming the `fields` it kept that have no effect.
pub(crate) fn without_effect(mut response: Response, fields: &[String]) -> Response {
    if !fields.is_empty() {
        if let Ok(value) = HeaderValue::from_str(&fields.join(", ")) {
            response.headers_mut().insert(WITHOUT_EFFECT, value);
        }
    }
    response
}

pub(crate) fn log_without_effect(what: &str, name: &str, fields: &[String]) {
    if !fields.is_empty() {
        tracing::warn!(what, name, ?fields, "keycloak admin: kept without effect");
    }
}

/// Maximum number of items returned in a single paged Admin API listing.
pub(crate) const MAX_PAGE: usize = 1000;

/// Keycloak's `first`/`max` paging over an in-memory list, capped at
/// [`MAX_PAGE`] (including negative values such as `max = -1`).
pub(crate) fn page<T>(items: Vec<T>, first: Option<i64>, max: Option<i64>) -> Vec<T> {
    let first = first.unwrap_or(0).max(0) as usize;
    let max = match max {
        Some(max) if max >= 0 => (max as usize).min(MAX_PAGE),
        _ => MAX_PAGE,
    };
    items.into_iter().skip(first).take(max).collect()
}

/// A Keycloak search term: `*` wildcards dropped, lowercase.
pub(crate) fn search_term(raw: &str) -> String {
    raw.replace('*', "").trim().to_lowercase()
}

/// Milliseconds since the epoch.
pub(crate) fn millis(at: chrono::DateTime<chrono::Utc>) -> i64 {
    at.timestamp_millis()
}

/// The body as a JSON object (Keycloak representations are objects).
pub(crate) fn object(body: Value) -> KcResult<serde_json::Map<String, Value>> {
    match body {
        Value::Object(map) => Ok(map),
        _ => Err(KcError::bad_request("the body must be a JSON object")),
    }
}

#[cfg(feature = "test-support")]
pub(crate) use authz::evaluation::every_place as hold_authorization_work;

/// [`object`], its switches and numbers read as Keycloak reads them.
pub(crate) fn typed(kind: Kind, body: Value) -> KcResult<serde_json::Map<String, Value>> {
    let mut body = object(body)?;
    type_fields(kind, &mut body)?;
    Ok(body)
}

/// `GET /admin/serverinfo`: enough of Keycloak's for the tools that check
/// the version before they talk.
async fn server_info(admin: Admin) -> KcResult<Json<Value>> {
    if !admin.meets(Need::AnyRole) {
        return Err(KcError::forbidden());
    }
    Ok(Json(json!({
        "systemInfo": {
            "version": COMPATIBLE_VERSION,
            "serverTime": chrono::Utc::now().to_rfc2822(),
            "uptime": "0 seconds",
            "uptimeMillis": 0
        },
        "profileInfo": {
            "name": "community",
            "disabledFeatures": [],
            "previewFeatures": [],
            "experimentalFeatures": []
        },
        "features": [],
        "themes": {},
        "socialProviders": [],
        "identityProviders": [],
        "clientImporters": [],
        "providers": {},
        "protocolMapperTypes": {},
        "builtinProtocolMappers": {},
        "clientInstallations": {},
        "componentTypes": {},
        "passwordPolicies": [],
        "enums": {},
        "cryptoInfo": {
            "cryptoProvider": "hekatekey",
            "supportedKeystoreTypes": [],
            "clientSignatureSymmetricAlgorithms": [],
            "clientSignatureAsymmetricAlgorithms": []
        }
    })))
}

/// A query-string boolean as clients send it (`true`, `True`, `1`, ...).
pub(crate) fn lenient_bool<'de, D>(deserializer: D) -> Result<Option<bool>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let raw: Option<String> = serde::Deserialize::deserialize(deserializer)?;
    Ok(
        raw.and_then(|raw| match raw.trim().to_ascii_lowercase().as_str() {
            "true" | "1" | "yes" => Some(true),
            "false" | "0" | "no" => Some(false),
            _ => None,
        }),
    )
}
