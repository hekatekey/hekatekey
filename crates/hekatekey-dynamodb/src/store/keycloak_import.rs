//! Keycloak realm importer (`KeycloakImporter`) for DynamoDB, enabling
//! `hekatekey import-keycloak`, `POST /admin/realms`, and `partialImport`
//! across DynamoDB and AWS Lambda without any `dynamodb:Scan`.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use hekatekey_core::Error;
use hekatekey_identity::admin::UserAdminStore;
use hekatekey_identity::authorization::ConsentStore;
use hekatekey_identity::client::{hash_client_secret, verify_client_secret_hash};
use hekatekey_identity::client_scope;
use hekatekey_identity::credential::CredentialStore;
use hekatekey_identity::group::GroupStore;
use hekatekey_identity::idp_mapper;
use hekatekey_identity::keycloak_contents::partial::ResourceType;
use hekatekey_identity::keycloak_default_roles::default_role_id;
use hekatekey_identity::keycloak_import::{
    keep_masked_rotated_secret, render_imported_organizations, seal_client_secret_jwt, Finding,
    GeneratedSecret, ImportPlan, ImportRun, ImportSummary, ImportedClientSecret, KeycloakImporter,
    PlannedClient, PlannedUser, Severity, TotpSeeds,
};
use hekatekey_identity::keycloak_representation::client::client_uuid;
use hekatekey_identity::keycloak_representation::scope as scope_repr;
use hekatekey_identity::keycloak_second_factors::{mfa_to_store, MfaToStore, PasskeysImported};
use hekatekey_identity::keycloak_storage::{
    ClientScopeRow, KeycloakRole, MapperContainer, RoleHolder, DEFAULT_GROUPS_DOC_FIELD,
    ORGANIZATIONS_DOC_FIELD,
};
use hekatekey_identity::oauth_client::{
    validate_metadata, ClientSource, NewOAuthClient, OAuthClientStore, RegistrationPolicy,
    TokenEndpointAuthMethod, GRANT_CLIENT_CREDENTIALS,
};
use hekatekey_identity::org_store::OrganizationStore;
use hekatekey_identity::protocol_mapper::OPENID_CONNECT;
use hekatekey_identity::role::{MemberStatus, Role};
use hekatekey_identity::rules::MemberStanding;
use hekatekey_identity::saml::keys::{seal_label, NewSamlSigningKey};
use hekatekey_identity::saml::models::{NewSamlServiceProvider, UpdateSamlServiceProvider};
use hekatekey_identity::saml::store::{SamlServiceProviderStore, SamlSigningKeyStore};
use hekatekey_identity::scim::precis::user_name_key;
use hekatekey_identity::scim::store::{AccountEmail, ScimStore, ScimStoreError, UserWrite};
use hekatekey_identity::signing_key::seal_private_key;
use hekatekey_identity::storage::{OidcStore, SettingsScope, SettingsStore};
use hekatekey_identity::webauthn::WebAuthnStore;
use serde_json::{Map, Value};
use uuid::Uuid;

use super::admin::DynamoAdminStore;
use super::authorization::DynamoAuthorizationStore;
use super::credential::DynamoCredentialStore;
use super::group::DynamoGroupStore;
use super::keycloak::{snapshot_client_service_account, DynamoKeycloakStore};
use super::member_key;
use super::mfa;
use super::oauth_client::{client_key, policy_key, secret_key, DynamoOAuthClientStore};
use super::oidc::{origin_key, DynamoOidcStore};
use super::org::{membership_from, DynamoOrganizationStore};
use super::owners;
use super::saml::DynamoSamlStore;
use super::scim::DynamoScimStore;
use super::settings::DynamoSettingsStore;
use super::webauthn::DynamoWebAuthnStore;
use super::{get_array, opt_from_json};
use crate::item::Item;
use crate::key::Key;
use crate::tx::{Expr, Tx};

store! {
    /// Keycloak realm creation and import on DynamoDB.
    DynamoKeycloakImporter
}

fn refused_finding(subject: impl Into<String>, message: impl Into<String>) -> ImportSummary {
    ImportSummary {
        refused: true,
        findings: vec![Finding {
            severity: Severity::Error,
            subject: subject.into(),
            message: message.into(),
        }],
        ..ImportSummary::default()
    }
}

fn push_finding(
    summary: &mut ImportSummary,
    severity: Severity,
    subject: impl Into<String>,
    message: impl Into<String>,
) {
    summary.findings.push(Finding {
        severity,
        subject: subject.into(),
        message: message.into(),
    });
}

fn scim_err(err: ScimStoreError) -> Error {
    match err {
        ScimStoreError::Storage(e) => e,
        ScimStoreError::NotFound => Error::not_found("User", "unknown"),
        ScimStoreError::Uniqueness(msg) => Error::Conflict(msg),
        ScimStoreError::InvalidValue(msg) | ScimStoreError::Mutability(msg) => {
            Error::bad_request(msg)
        }
        other => Error::Conflict(other.to_string()),
    }
}

/// What `user` has in the export besides a password and passkeys.
fn second_factor_of(user: &PlannedUser) -> Result<Option<MfaToStore>, Error> {
    let totp = user
        .totp_secret_base32
        .as_ref()
        .map(|secret| secret.as_str());
    mfa_to_store(totp, !user.recovery_code_hashes.is_empty())
}

fn uses_client_credentials(client: &PlannedClient) -> bool {
    client
        .metadata
        .grant_types()
        .iter()
        .any(|grant| grant == GRANT_CLIENT_CREDENTIALS)
}

/// Snapshot of an existing organization member before SCIM linking, so a
/// rollback restores the SCIM link, prior role / suspension state, prior user
/// attributes and `notBefore` clock, and removes any role mappings or group
/// memberships added by the failed import.
struct LinkedUserUndo {
    user_id: Uuid,
    user_name_key: String,
    prior_role: Role,
    prior_suspended_at: Option<DateTime<Utc>>,
    required_actions_modified: bool,
    prior_member_actions: Option<Item>,
    prior_user_demand: Option<Item>,
    attributes_modified: bool,
    prior_attributes: Option<Item>,
    not_before_modified: bool,
    prior_not_before: Option<Item>,
    added_roles: Vec<Uuid>,
    added_groups: Vec<Uuid>,
    prior_consents: Vec<(String, Option<Item>)>,
}

/// Snapshot of an existing OAuth/OIDC client before a re-import updates its
/// metadata, enabled state, secret/sealed secret, policy/CORS origin pointers,
/// service account, protocol mappers, or client scope links.
struct ExistingClientUndo {
    client_id: String,
    prior_client: Option<Item>,
    prior_secret: Option<Item>,
    prior_policy: Option<Item>,
    prior_service_account: Vec<Item>,
    prior_scope_links: Vec<Item>,
    prior_mappers: Vec<Item>,
}

impl ExistingClientUndo {
    async fn snapshot(
        table: &crate::table::Table,
        kc: &DynamoKeycloakStore,
        org_id: Uuid,
        client_id: &str,
    ) -> Result<Self, Error> {
        let [prior_client, prior_secret, prior_policy] = get_array(
            table,
            [
                client_key(client_id),
                secret_key(client_id),
                policy_key(client_id),
            ],
        )
        .await?;
        let prior_service_account =
            snapshot_client_service_account(table, org_id, client_id).await?;
        let prior_scope_links = kc.snapshot_client_scope_links(org_id, client_id).await?;
        let prior_mappers = kc.snapshot_client_mappers(org_id, client_id).await?;
        Ok(Self {
            client_id: client_id.to_string(),
            prior_client,
            prior_secret,
            prior_policy,
            prior_service_account,
            prior_scope_links,
            prior_mappers,
        })
    }

    async fn restore(
        self,
        table: &crate::table::Table,
        kc: &DynamoKeycloakStore,
        org_id: Uuid,
    ) -> Result<(), Error> {
        let current_policy = table.get(policy_key(&self.client_id)).await?;
        let current_origins: BTreeSet<String> = current_policy
            .as_ref()
            .and_then(|item| {
                opt_from_json::<Vec<String>>(item, "web_origins")
                    .ok()
                    .flatten()
            })
            .unwrap_or_default()
            .into_iter()
            .map(|o| o.to_lowercase())
            .collect();
        let prior_origins: BTreeSet<String> = self
            .prior_policy
            .as_ref()
            .and_then(|item| {
                opt_from_json::<Vec<String>>(item, "web_origins")
                    .ok()
                    .flatten()
            })
            .unwrap_or_default()
            .into_iter()
            .map(|o| o.to_lowercase())
            .collect();
        let removed_origins: Vec<Key> = current_origins
            .difference(&prior_origins)
            .map(|o| origin_key(o, &self.client_id))
            .collect();
        if !removed_origins.is_empty() {
            table.delete_many(&removed_origins).await?;
        }
        for origin in prior_origins.difference(&current_origins) {
            let ptr = Item::new(origin_key(origin, &self.client_id), "origin_pointer")
                .with("origin", origin.as_str())
                .with("client_id", self.client_id.as_str());
            table.put(ptr, None).await?;
        }
        match self.prior_policy {
            Some(item) => {
                table.put(item, None).await?;
            }
            None => {
                table.delete_many(&[policy_key(&self.client_id)]).await?;
            }
        }
        kc.restore_client_scope_links(org_id, &self.client_id, self.prior_scope_links)
            .await?;
        kc.restore_client_mappers(org_id, &self.client_id, self.prior_mappers)
            .await?;
        match self.prior_secret {
            Some(item) => {
                table.put(item, None).await?;
            }
            None => {
                table.delete_many(&[secret_key(&self.client_id)]).await?;
            }
        }
        for item in self.prior_service_account {
            table.put(item, None).await?;
        }
        if let Some(item) = self.prior_client {
            table.put(item, None).await?;
        }
        Ok(())
    }
}

/// Tracks every item written or replaced during an import call so any
/// mid-import failure or refusal can roll back completely instead of leaving
/// partial state or permanently deleted replaced records.
struct ImportUndo {
    org_id: Uuid,
    created_org: bool,
    created_scopes: Vec<Uuid>,
    created_roles: Vec<Uuid>,
    added_default_role_composites: Vec<Uuid>,
    created_groups: Vec<Uuid>,
    created_clients: Vec<String>,
    updated_clients: Vec<ExistingClientUndo>,
    created_saml_clients: Vec<Uuid>,
    updated_saml_clients: Vec<(Uuid, UpdateSamlServiceProvider)>,
    created_saml_key: bool,
    prior_saml_key: Option<NewSamlSigningKey>,
    created_users: Vec<Uuid>,
    created_consents: Vec<(Uuid, String)>,
    linked_users: Vec<LinkedUserUndo>,
    created_webauthn: Vec<(Uuid, Uuid)>,
    created_mfa: Vec<Uuid>,
    created_directories: Vec<String>,
    required_actions_modified: bool,
    prior_required_actions: Option<Item>,
    realm_doc_modified: bool,
    prior_realm_document: Option<Item>,
    replaced_items: Vec<Item>,
}

impl ImportUndo {
    fn new(org_id: Uuid) -> Self {
        Self {
            org_id,
            created_org: false,
            created_scopes: Vec::new(),
            created_roles: Vec::new(),
            added_default_role_composites: Vec::new(),
            created_groups: Vec::new(),
            created_clients: Vec::new(),
            updated_clients: Vec::new(),
            created_saml_clients: Vec::new(),
            updated_saml_clients: Vec::new(),
            created_saml_key: false,
            prior_saml_key: None,
            created_users: Vec::new(),
            created_consents: Vec::new(),
            linked_users: Vec::new(),
            created_webauthn: Vec::new(),
            created_mfa: Vec::new(),
            created_directories: Vec::new(),
            required_actions_modified: false,
            prior_required_actions: None,
            realm_doc_modified: false,
            prior_realm_document: None,
            replaced_items: Vec::new(),
        }
    }

    async fn rollback(self, table: &crate::table::Table) -> Result<(), Error> {
        let orgs = DynamoOrganizationStore::new(table.clone());
        let oidc = DynamoOidcStore::new(table.clone());
        let settings = DynamoSettingsStore::new(table.clone());
        let kc = DynamoKeycloakStore::new(table.clone());
        let groups = DynamoGroupStore::new(table.clone());
        let clients = DynamoOAuthClientStore::new(table.clone());
        let saml = DynamoSamlStore::new(table.clone());
        let scim = DynamoScimStore::new(table.clone());
        let passkeys = DynamoWebAuthnStore::new(table.clone());
        let authz = DynamoAuthorizationStore::new(table.clone());
        let directories = super::directory::DynamoDirectoryStore::new(table.clone());

        let mut first_error: Option<Error> = None;
        let mut record = |res: Result<(), Error>| {
            if let Err(err) = res {
                tracing::error!(org_id = %self.org_id, error = %err, "dynamodb realm import rollback failed");
                if first_error.is_none() {
                    first_error = Some(err);
                }
            }
        };

        for (user_id, client_id) in self.created_consents.into_iter().rev() {
            record(
                authz
                    .revoke_consent(user_id, &client_id, self.org_id)
                    .await
                    .map(|_| ()),
            );
        }
        for (user_id, cred_id) in self.created_webauthn.into_iter().rev() {
            record(
                passkeys
                    .delete_credential(user_id, cred_id)
                    .await
                    .map(|_| ()),
            );
        }
        for user_id in self.created_mfa.into_iter().rev() {
            record(
                table
                    .delete_many(&[mfa::mfa_key(user_id), mfa::codes_key(user_id)])
                    .await,
            );
        }
        for user_id in self.created_users.into_iter().rev() {
            let res = match scim.delete_user(self.org_id, user_id).await {
                Ok(_) | Err(ScimStoreError::NotFound) => Ok(()),
                Err(err) => Err(Error::Database(format!("rollback delete user: {err}"))),
            };
            record(res);
        }
        for linked in self.linked_users.into_iter().rev() {
            for (client_id, prior) in linked.prior_consents.into_iter().rev() {
                let res = match prior {
                    Some(item) => table.put(item, None).await.map(|_| ()),
                    None => authz
                        .revoke_consent(linked.user_id, &client_id, self.org_id)
                        .await
                        .map(|_| ()),
                };
                record(res);
            }
            for gid in linked.added_groups.into_iter().rev() {
                let res = match groups
                    .remove_group_member(self.org_id, gid, linked.user_id)
                    .await
                {
                    Ok(()) => Ok(()),
                    Err(err) if err.is_not_found() => Ok(()),
                    Err(err) => Err(err),
                };
                record(res);
            }
            for rid in linked.added_roles.into_iter().rev() {
                record(
                    kc.set_role_mapping(self.org_id, RoleHolder::User(linked.user_id), rid, false)
                        .await,
                );
            }
            if linked.attributes_modified {
                let attr_res = match linked.prior_attributes {
                    Some(prior_item) => table.put(prior_item, None).await.map(|_| ()),
                    None => {
                        table
                            .delete_many(&[super::keycloak::user_attributes_key(
                                self.org_id,
                                linked.user_id,
                            )])
                            .await
                    }
                };
                record(attr_res);
            }
            if linked.required_actions_modified {
                let actions_res = match linked.prior_member_actions {
                    Some(prior_item) => table.put(prior_item, None).await.map(|_| ()),
                    None => {
                        table
                            .delete_many(&[super::required_actions::member_actions_key(
                                self.org_id,
                                linked.user_id,
                            )])
                            .await
                    }
                };
                record(actions_res);
                let demand_res = match linked.prior_user_demand {
                    Some(prior_item) => table.put(prior_item, None).await.map(|_| ()),
                    None => {
                        table
                            .delete_many(&[super::required_actions::user_demand_key(
                                linked.user_id,
                                self.org_id,
                            )])
                            .await
                    }
                };
                record(demand_res);
            }
            if linked.not_before_modified {
                let nb_res = match linked.prior_not_before {
                    Some(prior_item) => table.put(prior_item, None).await.map(|_| ()),
                    None => {
                        table
                            .delete_many(&[super::keycloak::user_not_before_key(
                                self.org_id,
                                linked.user_id,
                            )])
                            .await
                    }
                };
                record(nb_res);
            }
            record(
                scim.unlink_scim_user(self.org_id, linked.user_id, &linked.user_name_key)
                    .await,
            );
            let prior_role = linked.prior_role;
            let prior_suspended_at = linked.prior_suspended_at;
            let update = |_: &Item| {
                Ok(match prior_suspended_at {
                    Some(at) => Expr::new("SET member_role = :role, suspended_at = :at")
                        .value(":role", prior_role.as_str())
                        .value(":at", at),
                    None => Expr::new("SET member_role = :role REMOVE suspended_at")
                        .value(":role", prior_role.as_str()),
                })
            };
            let next = |now: MemberStanding| MemberStanding {
                role: prior_role,
                suspended: prior_suspended_at.is_some(),
                ..now
            };
            record(
                owners::change_member(table, (self.org_id, linked.user_id), update, next)
                    .await
                    .map(|_| ()),
            );
        }
        if let Some(prior_key) = self.prior_saml_key {
            record(
                saml.set_realm_saml_key(self.org_id, &prior_key)
                    .await
                    .map(|_| ()),
            );
        } else if self.created_saml_key {
            record(saml.delete_realm_saml_key(self.org_id).await.map(|_| ()));
        }
        for sp_id in self.created_saml_clients.into_iter().rev() {
            record(
                saml.delete_service_provider(self.org_id, sp_id)
                    .await
                    .map(|_| ()),
            );
        }
        for (sp_id, prior) in self.updated_saml_clients.into_iter().rev() {
            record(
                saml.update_service_provider(self.org_id, sp_id, &prior)
                    .await
                    .map(|_| ()),
            );
        }
        for client_id in self.created_clients.into_iter().rev() {
            record(clients.delete(&client_id).await.map(|_| ()));
        }
        for updated in self.updated_clients.into_iter().rev() {
            record(updated.restore(table, &kc, self.org_id).await);
        }
        for group_id in self.created_groups.into_iter().rev() {
            let res = match groups.delete_group(self.org_id, group_id).await {
                Ok(()) => Ok(()),
                Err(err) if err.is_not_found() => Ok(()),
                Err(err) => Err(err),
            };
            record(res);
        }
        for child_id in self.added_default_role_composites.into_iter().rev() {
            record(
                kc.remove_composite(default_role_id(self.org_id), child_id)
                    .await,
            );
        }
        for role_id in self.created_roles.into_iter().rev() {
            record(kc.delete_role(self.org_id, role_id).await.map(|_| ()));
        }
        for component_id in self.created_directories.into_iter().rev() {
            use hekatekey_identity::ldap::store::DirectoryStore;
            record(
                directories
                    .delete_component(self.org_id, &component_id)
                    .await
                    .map(|_| ()),
            );
        }
        if !self.created_org && self.required_actions_modified {
            let req_res = match self.prior_required_actions {
                Some(item) => table.put(item, None).await.map(|_| ()),
                None => {
                    table
                        .delete_many(&[super::required_actions::realm_actions_key(self.org_id)])
                        .await
                }
            };
            record(req_res);
        }
        for scope_id in self.created_scopes.into_iter().rev() {
            record(
                kc.delete_client_scope(self.org_id, scope_id)
                    .await
                    .map(|_| ()),
            );
        }
        if self.created_org {
            let slug_res = match oidc.set_organization_slug(self.org_id, None).await {
                Ok(()) => Ok(()),
                Err(err) if err.is_not_found() => Ok(()),
                Err(err) => Err(err),
            };
            record(slug_res);
            record(settings.delete_organization(self.org_id).await.map(|_| ()));
            let org_res = match orgs.delete_organization(self.org_id).await {
                Ok(()) => Ok(()),
                Err(err) if err.is_not_found() => Ok(()),
                Err(err) => Err(err),
            };
            record(org_res);
        }
        // Restore every snapshotted `partial.replaced` item AFTER newly created
        // items have been deleted so unique aliases and keys never collide.
        if !self.created_org && self.realm_doc_modified {
            let doc_res = match self.prior_realm_document {
                Some(item) => table.put(item, None).await.map(|_| ()),
                None => {
                    table
                        .delete_many(&[super::keycloak::realm_key(self.org_id)])
                        .await
                }
            };
            record(doc_res);
        }
        for item in self.replaced_items.into_iter().rev() {
            record(table.put(item, None).await.map(|_| ()));
        }

        match first_error {
            Some(err) => Err(err),
            None => Ok(()),
        }
    }
}

impl DynamoKeycloakImporter {
    /// Give the account an import just created the second factors of `user`.
    async fn second_factors(
        &self,
        (org_id, user_id): (Uuid, Uuid),
        user: &PlannedUser,
        seeds: &TotpSeeds,
        summary: &mut ImportSummary,
        undo: &mut ImportUndo,
    ) -> Result<(), Error> {
        let subject = format!("user:{}", user.username);
        let hashes = &user.recovery_code_hashes;
        match (second_factor_of(user)?, seeds) {
            (None, _) => {}
            (Some(own), TotpSeeds::Sealed(keeper)) => {
                let secret = (keeper.seal(user_id, &own.secret_base32)?, own.confirmed);
                let ids = (org_id, user_id);
                let imported = mfa::insert_imported(&self.table, ids, secret, hashes).await?;
                if imported {
                    undo.created_mfa.push(user_id);
                }
                summary.totp_imported += usize::from(imported && own.confirmed);
                summary.recovery_codes_imported += usize::from(imported && !hashes.is_empty());
            }
            // This store never has a seed that is not sealed.
            (Some(_), TotpSeeds::AsTheyCame) => summary.findings.push(Finding {
                severity: Severity::Skipped,
                subject: subject.clone(),
                message: "TOTP and recovery codes not imported: there is no key to seal them"
                    .to_string(),
            }),
        }
        let passkeys = DynamoWebAuthnStore::new(self.table.clone());
        let mut done = PasskeysImported::default();
        for passkey in &user.passkeys {
            match passkeys
                .create_credential(passkey.for_account(user_id))
                .await
            {
                Ok(cred) => {
                    undo.created_webauthn.push((user_id, cred.id));
                    done.imported += 1;
                }
                Err(Error::Validation { .. }) => done.elsewhere += 1,
                Err(e) => return Err(e),
            }
        }
        done.tell(&subject, summary);
        Ok(())
    }
}

#[async_trait]
impl KeycloakImporter for DynamoKeycloakImporter {
    async fn import(
        &self,
        plan: &ImportPlan,
        policy: &RegistrationPolicy,
        run: &ImportRun,
    ) -> Result<ImportSummary, Error> {
        if plan.is_blocked() {
            return Err(Error::bad_request(
                "import plan has blocking errors and cannot be applied",
            ));
        }
        if let Some(partial) = &run.partial {
            if partial.limited
                && (!partial.replaced.providers.is_empty()
                    || plan
                        .identity_providers
                        .iter()
                        .any(|p| p.link_by_verified_email)
                    || plan
                        .saml_identity_providers
                        .iter()
                        .any(|p| p.settings.link_by_email))
            {
                return Err(Error::forbidden(
                    "this would reach administration rights you do not hold",
                ));
            }
        }

        let orgs = DynamoOrganizationStore::new(self.table.clone());
        let oidc = DynamoOidcStore::new(self.table.clone());
        let admin = DynamoAdminStore::new(self.table.clone());
        let settings = DynamoSettingsStore::new(self.table.clone());
        let kc = DynamoKeycloakStore::new(self.table.clone());
        let groups = DynamoGroupStore::new(self.table.clone());
        let clients = DynamoOAuthClientStore::new(self.table.clone());
        let saml = DynamoSamlStore::new(self.table.clone());
        let scim = DynamoScimStore::new(self.table.clone());
        let credentials = DynamoCredentialStore::new(self.table.clone());

        let mut summary = ImportSummary {
            dry_run: run.dry_run,
            ..ImportSummary::default()
        };

        // ── Phase 1: Upfront pre-validation (before any delete or write) ─────

        let existing_org_id = if run.new_realm.is_some() {
            if oidc.organization_by_slug(&plan.slug).await?.is_some() {
                return Ok(refused_finding(
                    &plan.slug,
                    format!("realm `{}` already exists", plan.slug),
                ));
            }
            None
        } else if let Some(partial) = &run.partial {
            orgs.get_organization(partial.org_id).await?;
            if !partial.replaced.providers.is_empty() {
                return Ok(refused_finding(
                    &plan.slug,
                    "partial import identity provider replacement is not supported on this backend",
                ));
            }
            // Validate every declared replacement belongs to `partial.org_id`
            // before any deletion or write occurs.
            for client_id in &partial.replaced.clients {
                let owned = clients
                    .get(client_id)
                    .await?
                    .is_some_and(|c| c.org_id == Some(partial.org_id));
                if !owned {
                    return Ok(refused_finding(
                        format!("client:{client_id}"),
                        format!("replaced client `{client_id}` does not exist in this realm"),
                    ));
                }
            }
            for &sp_id in &partial.replaced.saml_clients {
                if saml
                    .get_service_provider(partial.org_id, sp_id)
                    .await?
                    .is_none()
                {
                    return Ok(refused_finding(
                        format!("client:saml:{sp_id}"),
                        format!("replaced SAML client `{sp_id}` does not exist in this realm"),
                    ));
                }
            }
            if !partial.replaced.roles.is_empty() {
                let existing_role_ids: HashSet<Uuid> = kc
                    .all_roles(partial.org_id)
                    .await?
                    .into_iter()
                    .map(|r| r.role_id)
                    .collect();
                for &role_id in &partial.replaced.roles {
                    if !existing_role_ids.contains(&role_id) {
                        return Ok(refused_finding(
                            format!("role:{role_id}"),
                            format!("replaced role `{role_id}` does not exist in this realm"),
                        ));
                    }
                }
            }
            if !partial.replaced.groups.is_empty() {
                let existing_group_ids: HashSet<Uuid> = groups
                    .list_groups_for_org(partial.org_id)
                    .await?
                    .into_iter()
                    .map(|g| g.group_id)
                    .collect();
                for &group_id in &partial.replaced.groups {
                    if !existing_group_ids.contains(&group_id) {
                        return Ok(refused_finding(
                            format!("group:{group_id}"),
                            format!("replaced group `{group_id}` does not exist in this realm"),
                        ));
                    }
                }
            }
            // Refuse replacing any Owner member (or non-existent member) in
            // Phase 1 BEFORE deleting any replaced clients, roles, or groups.
            for &user_id in &partial.replaced.users {
                let Some(member_item) = self.table.get(member_key(partial.org_id, user_id)).await?
                else {
                    return Ok(refused_finding(
                        format!("user:{user_id}"),
                        format!("replaced user `{user_id}` does not exist in this realm"),
                    ));
                };
                if membership_from(&member_item)?.role == Role::Owner {
                    return Ok(refused_finding(
                        format!("user:{user_id}"),
                        "owners cannot be replaced or deleted through import",
                    ));
                }
            }
            Some(partial.org_id)
        } else {
            oidc.organization_by_slug(&plan.slug)
                .await?
                .map(|(id, _)| id)
        };

        let strict = run.new_realm.is_some() || run.partial.is_some();
        let replaced_clients: HashSet<&str> = run
            .partial
            .as_ref()
            .map(|p| p.replaced.clients.iter().map(String::as_str).collect())
            .unwrap_or_default();
        let replaced_saml: HashSet<Uuid> = run
            .partial
            .as_ref()
            .map(|p| p.replaced.saml_clients.iter().copied().collect())
            .unwrap_or_default();
        let replaced_roles: HashSet<Uuid> = run
            .partial
            .as_ref()
            .map(|p| p.replaced.roles.iter().copied().collect())
            .unwrap_or_default();
        let replaced_users: HashSet<Uuid> = run
            .partial
            .as_ref()
            .map(|p| p.replaced.users.iter().copied().collect())
            .unwrap_or_default();

        if let (false, TotpSeeds::Sealed(keeper)) = (run.dry_run, &run.totp_seeds) {
            for user in &plan.users {
                if let Some(own) = second_factor_of(user)? {
                    keeper.seal(Uuid::nil(), &own.secret_base32)?;
                }
            }
        }

        // Verify realm SAML signing key KEK availability upfront for strict runs.
        if let Some(key) = &plan.saml_key {
            if strict && run.kek.is_none() {
                let already_kept = match existing_org_id {
                    Some(org_id) => saml
                        .realm_saml_key(org_id)
                        .await?
                        .is_some_and(|(existing, _)| existing.kid == key.kid),
                    None => false,
                };
                if !already_kept {
                    return Ok(refused_finding(
                        "realm.keys",
                        "the key the realm signs SAML with cannot be sealed: unseal the server first",
                    ));
                }
            }
        }

        if strict {
            let passkeys = DynamoWebAuthnStore::new(self.table.clone());
            let mut seen_passkeys: HashSet<&[u8]> = HashSet::new();
            for user in &plan.users {
                for passkey in &user.passkeys {
                    let id = passkey.credential_id.as_slice();
                    if !seen_passkeys.insert(id) {
                        return Ok(refused_finding(
                            format!("user:{}", user.username),
                            "duplicate passkey credential in import plan",
                        ));
                    }
                    if passkeys
                        .get_credential_by_credential_id(id)
                        .await?
                        .is_some()
                    {
                        return Ok(refused_finding(
                            format!("user:{}", user.username),
                            "another account has a passkey of this user",
                        ));
                    }
                }
            }
        }

        // Load existing OIDC/SAML clients in `existing_org_id` once (excluding replaced ones).
        let existing_oidc_by_id = match existing_org_id {
            Some(org_id) => kc.keycloak_client_ids(org_id).await?,
            None => HashMap::new(),
        };
        let existing_saml_list = match existing_org_id {
            Some(org_id) => saml.list_service_providers(org_id).await?,
            None => Vec::new(),
        };
        let live_oidc_names: HashSet<&str> = existing_oidc_by_id
            .iter()
            .filter(|(cid, _)| !replaced_clients.contains(cid.as_str()))
            .map(|(_, kc_id)| kc_id.as_str())
            .collect();
        let live_saml_names: HashSet<&str> = existing_saml_list
            .iter()
            .filter(|sp| !replaced_saml.contains(&sp.id))
            .map(|sp| sp.entity_id.as_str())
            .collect();
        let live_url_names: HashSet<&str> = existing_saml_list
            .iter()
            .filter(|sp| !replaced_saml.contains(&sp.id))
            .filter_map(|sp| sp.settings.idp_initiated_url_name.as_deref())
            .collect();

        // Pre-validate every OIDC client's metadata, unconditional intra-plan
        // uniqueness (CLI + Admin API), and conflicts against existing clients.
        let mut validated_clients = Vec::with_capacity(plan.clients.len());
        let mut seen_client_ids: HashSet<&str> = HashSet::new();
        let mut seen_kc_client_ids: HashSet<&str> = HashSet::new();
        for client in &plan.clients {
            if !seen_client_ids.insert(client.client_id.as_str())
                || !seen_kc_client_ids.insert(client.keycloak_client_id.as_str())
            {
                return Ok(refused_finding(
                    &client.keycloak_client_id,
                    format!(
                        "duplicate clientId `{}` in import plan",
                        client.keycloak_client_id
                    ),
                ));
            }
            let validated = match validate_metadata(client.metadata.clone(), policy) {
                Ok(m) => m,
                Err(e) => {
                    return Ok(refused_finding(
                        &client.keycloak_client_id,
                        format!("client metadata rejected: {}", e.description),
                    ));
                }
            };
            if !replaced_clients.contains(client.client_id.as_str()) {
                if let Some(existing) = clients.get(&client.client_id).await? {
                    let same_org_update =
                        !strict && existing_org_id.is_some() && existing_org_id == existing.org_id;
                    if !same_org_update {
                        return Ok(refused_finding(
                            &client.keycloak_client_id,
                            format!("client `{}` already exists", client.keycloak_client_id),
                        ));
                    }
                }
                if strict
                    && (live_oidc_names.contains(client.keycloak_client_id.as_str())
                        || live_saml_names.contains(client.keycloak_client_id.as_str()))
                {
                    return Ok(refused_finding(
                        &client.keycloak_client_id,
                        format!(
                            "client `{}` already exists in this realm",
                            client.keycloak_client_id
                        ),
                    ));
                }
                if strict
                    && client
                        .issued
                        .as_ref()
                        .is_none_or(|issued| issued.sealed.is_none())
                    && validated.auth_method() == TokenEndpointAuthMethod::ClientSecretJwt
                    && (run.kek.is_none() || client.secret.as_deref().is_none_or(str::is_empty))
                {
                    return Ok(refused_finding(
                        &client.keycloak_client_id,
                        "client-secret-jwt needs the unseal passphrase: without the sealed secret \
                         the client cannot authenticate",
                    ));
                }
            }
            validated_clients.push(validated);
        }

        // Pre-validate every SAML client's unconditional intra-plan uniqueness
        // (including cross-protocol collisions) and existing conflicts.
        let mut seen_url_names: HashSet<&str> = HashSet::new();
        for client in &plan.saml_clients {
            if !seen_kc_client_ids.insert(client.keycloak_client_id.as_str()) {
                return Ok(refused_finding(
                    &client.keycloak_client_id,
                    format!(
                        "duplicate or cross-protocol clientId `{}` in import plan",
                        client.keycloak_client_id
                    ),
                ));
            }
            if strict
                && (live_oidc_names.contains(client.keycloak_client_id.as_str())
                    || live_saml_names.contains(client.keycloak_client_id.as_str()))
            {
                return Ok(refused_finding(
                    &client.keycloak_client_id,
                    format!(
                        "client `{}` already exists in this realm",
                        client.keycloak_client_id
                    ),
                ));
            }
            if let Some(url_name) = client.client.settings.idp_initiated_url_name.as_deref() {
                if strict && (!seen_url_names.insert(url_name) || live_url_names.contains(url_name))
                {
                    return Ok(refused_finding(
                        &client.keycloak_client_id,
                        format!(
                            "another client already has the IdP-initiated URL name {url_name:?}"
                        ),
                    ));
                }
            }
        }

        // Pre-validate non-replaced role collisions on `partialImport`.
        if let Some(partial) = &run.partial {
            let existing_roles = kc.all_roles(partial.org_id).await?;
            let existing_kc_by_stored: HashMap<String, String> = existing_oidc_by_id
                .iter()
                .filter(|(cid, _)| !replaced_clients.contains(cid.as_str()))
                .map(|(cid, kc_id)| (cid.clone(), kc_id.clone()))
                .chain(
                    existing_saml_list
                        .iter()
                        .filter(|sp| !replaced_saml.contains(&sp.id))
                        .map(|sp| (format!("saml:{}", sp.id), sp.entity_id.clone())),
                )
                .collect();
            let live_roles: HashSet<(Option<String>, String)> = existing_roles
                .into_iter()
                .filter(|r| !replaced_roles.contains(&r.role_id))
                .filter_map(|r| match r.client_id {
                    None => Some((None, r.name)),
                    Some(cid) => existing_kc_by_stored
                        .get(&cid)
                        .map(|kc_name| (Some(kc_name.clone()), r.name)),
                })
                .collect();
            for role in &plan.roles {
                if live_roles.contains(&(role.client.clone(), role.name.clone())) {
                    return Ok(refused_finding(
                        format!("role:{}", role.name),
                        "a role with this name already exists in the realm",
                    ));
                }
            }
        }

        // Pre-validate every user's role, unconditional intra-plan username/email
        // uniqueness (CLI + Admin API), and conflicts against existing users/members.
        let mut seen_usernames: HashSet<String> = HashSet::new();
        let mut seen_emails: HashSet<String> = HashSet::new();
        for user in &plan.users {
            if user.role == Role::Owner {
                return Ok(refused_finding(
                    &user.username,
                    "SCIM cannot grant the owner role",
                ));
            }
            let key = user_name_key(&user.username).unwrap_or_else(|| user.username.to_lowercase());
            if !seen_usernames.insert(key.clone()) {
                return Ok(refused_finding(
                    &user.username,
                    format!("duplicate username `{}` in import plan", user.username),
                ));
            }
            if let Some(org_id) = existing_org_id {
                if let Some(existing_uid) = scim.member_named(org_id, &key, false).await? {
                    if !replaced_users.contains(&existing_uid) {
                        return Ok(refused_finding(
                            &user.username,
                            format!("username `{}` already exists in this realm", user.username),
                        ));
                    }
                }
            }
            if let Some(email) = user
                .email
                .as_deref()
                .map(str::trim)
                .filter(|e| !e.is_empty())
            {
                let lower = email.to_lowercase();
                if !seen_emails.insert(lower.clone()) {
                    return Ok(refused_finding(
                        &user.username,
                        format!("duplicate email `{lower}` in import plan"),
                    ));
                }
                match orgs.get_user_by_email(&lower).await {
                    Ok(existing) if !replaced_users.contains(&existing.user_id) => {
                        let second = second_factor_of(user)?.is_some() || !user.passkeys.is_empty();
                        let allow_existing_account =
                            user.password_hash.as_ref().filter(|_| second).is_none();
                        if !allow_existing_account {
                            return Ok(refused_finding(
                                &user.username,
                                "an account with this email already exists",
                            ));
                        }
                        let Some(org_id) = existing_org_id else {
                            return Ok(refused_finding(
                                &user.username,
                                "an account with this email already exists outside this organization",
                            ));
                        };
                        match orgs.get_membership(org_id, existing.user_id).await {
                            Ok(_) => {}
                            Err(e) if e.is_not_found() => {
                                return Ok(refused_finding(
                                    &user.username,
                                    "an account with this email already exists outside this organization",
                                ));
                            }
                            Err(e) => return Err(e),
                        }
                        if scim
                            .get_user(org_id, "default", existing.user_id)
                            .await?
                            .is_some_and(|r| r.provisioned.is_some())
                        {
                            return Ok(refused_finding(
                                &user.username,
                                "a user with this email already exists in this organization",
                            ));
                        }
                        if user.password_hash.is_some() {
                            return Ok(refused_finding(
                                &user.username,
                                "an account with this email already exists and its password cannot be set through import",
                            ));
                        }
                        let mut scratch = Tx::new();
                        let desired_role = user.role;
                        let desired_suspended = !user.enabled;
                        if let Err(e) = owners::check_change(
                            &self.table,
                            &mut scratch,
                            (org_id, existing.user_id),
                            None,
                            |now| {
                                Some(MemberStanding {
                                    role: desired_role,
                                    suspended: desired_suspended,
                                    ..now
                                })
                            },
                        )
                        .await
                        {
                            return Ok(refused_finding(&user.username, e.to_string()));
                        }
                    }
                    Ok(_) => {}
                    Err(e) if e.is_not_found() => {}
                    Err(e) => return Err(e),
                }
            }
        }

        // Determine target org id.
        let (org_id, will_create_org) = if let Some(new_realm) = &run.new_realm {
            (new_realm.org_id, true)
        } else if let Some(org_id) = existing_org_id {
            (org_id, false)
        } else {
            (Uuid::now_v7(), true)
        };
        summary.org_id = org_id;
        summary.organization_created = will_create_org;
        if run.dry_run {
            return Ok(summary);
        }

        // ── Phase 2: Transactional-style write phase with full rollback ──────

        let mut undo = ImportUndo::new(org_id);
        let outcome: Result<Result<ImportSummary, ImportSummary>, Error> = async {
            if let Some(new_realm) = &run.new_realm {
                let org_name = if plan.display_name.trim().is_empty() {
                    &plan.slug
                } else {
                    &plan.display_name
                };
                orgs.create_organization_with_id(org_id, org_name).await?;
                undo.created_org = true;
                oidc.set_organization_slug(org_id, Some(&plan.slug)).await?;
                if let Some(creator) = new_realm.created_by {
                    match orgs
                        .add_member(org_id, creator, Role::Owner, MemberStatus::Active)
                        .await
                    {
                        Ok(_) | Err(Error::Conflict(_)) => {}
                        Err(e) => return Err(e),
                    }
                }
                if !new_realm.enabled {
                    admin.set_organization_suspended(org_id, true).await?;
                }
                if let Some(nb) = new_realm.tokens_not_before {
                    admin.set_tokens_not_before(org_id, Some(nb)).await?;
                }
                settings
                    .put(
                        SettingsScope::Organization(org_id),
                        &new_realm.settings,
                        new_realm.created_by,
                    )
                    .await?;
                kc.set_realm_document(org_id, &new_realm.document).await?;
                if let Some(mail) = &new_realm.mail_server {
                    kc.set_realm_mail_server(org_id, Some(mail)).await?;
                }
            } else if will_create_org {
                let org_name = if plan.display_name.trim().is_empty() {
                    &plan.slug
                } else {
                    &plan.display_name
                };
                orgs.create_organization_with_id(org_id, org_name).await?;
                undo.created_org = true;
                oidc.set_organization_slug(org_id, Some(&plan.slug)).await?;
            }

            // Snapshot and apply validated partial-import replacements so any
            // subsequent refusal or mid-delete/mid-write error restores them
            // completely (except OwnerProtected, which returns before mutating
            // and must not overwrite a concurrent promotion to Owner).
            if let Some(partial) = &run.partial {
                for client_id in &partial.replaced.clients {
                    let snap = super::oauth_client::snapshot_client(&self.table, client_id).await?;
                    match clients.delete(client_id).await {
                        Ok(true) => undo.replaced_items.extend(snap),
                        Ok(false) => {}
                        Err(e) => {
                            undo.replaced_items.extend(snap);
                            return Err(e);
                        }
                    }
                }
                for &sp_id in &partial.replaced.saml_clients {
                    let snap = saml.snapshot_service_provider(org_id, sp_id).await?;
                    match saml.delete_service_provider(org_id, sp_id).await {
                        Ok(true) => undo.replaced_items.extend(snap),
                        Ok(false) => {}
                        Err(e) => {
                            undo.replaced_items.extend(snap);
                            return Err(e);
                        }
                    }
                }
                for &role_id in &partial.replaced.roles {
                    let snap = kc.snapshot_role(org_id, role_id).await?;
                    match kc.delete_role(org_id, role_id).await {
                        Ok(()) => undo.replaced_items.extend(snap),
                        Err(e) if e.is_not_found() => {}
                        Err(e) => {
                            undo.replaced_items.extend(snap);
                            return Err(e);
                        }
                    }
                }
                for &group_id in &partial.replaced.groups {
                    let snap = groups.snapshot_group_subtree(org_id, group_id).await?;
                    match groups.delete_group(org_id, group_id).await {
                        Ok(()) => undo.replaced_items.extend(snap),
                        Err(e) if e.is_not_found() => {}
                        Err(e) => {
                            undo.replaced_items.extend(snap);
                            return Err(e);
                        }
                    }
                }
                for &user_id in &partial.replaced.users {
                    let snap = scim.snapshot_user_delete(org_id, user_id).await?;
                    match scim.delete_user(org_id, user_id).await {
                        Ok(_) => undo.replaced_items.extend(snap),
                        Err(ScimStoreError::NotFound) => {}
                        Err(ScimStoreError::OwnerProtected) => {
                            return Err(scim_err(ScimStoreError::OwnerProtected));
                        }
                        Err(e) => {
                            undo.replaced_items.extend(snap);
                            return Err(scim_err(e));
                        }
                    }
                }
            }

            if !plan.required_actions.is_empty() {
                if !undo.created_org {
                    undo.prior_required_actions = self
                        .table
                        .get(super::required_actions::realm_actions_key(org_id))
                        .await?;
                    undo.required_actions_modified = true;
                }
                super::required_actions::write_realm_actions(
                    &self.table,
                    org_id,
                    &plan.required_actions,
                )
                .await?;
            }
            for directory in &plan.directories {
                if super::directory::import_directory(&self.table, org_id, directory).await? {
                    undo.created_directories
                        .push(directory.component.id.clone());
                    summary.directories_created += 1;
                }
            }

            // Import client scopes (OIDC and SAML) and their protocol mappers,
            // keeping OIDC scope IDs strictly separated from SAML scopes.
            let mut scope_ids: HashMap<String, Uuid> = HashMap::new();
            let mut oidc_scope_ids: HashMap<String, Uuid> = HashMap::new();
            if let Some(new_scopes) = &plan.scopes {
                kc.mark_client_scopes_seeded(org_id).await?;
                for scope in new_scopes {
                    let scope_id = Uuid::now_v7();
                    let row = ClientScopeRow {
                        scope_id,
                        name: scope.name.clone(),
                        representation: scope.representation.clone(),
                    };
                    if kc.create_client_scope(org_id, &row, &scope.mappers).await? {
                        undo.created_scopes.push(scope_id);
                        if let Some(optional) = scope.optional {
                            kc.set_realm_default_scope(org_id, scope_id, optional)
                                .await?;
                        }
                        scope_ids.insert(scope.name.clone(), scope_id);
                        if scope_repr::protocol_of(&row) == OPENID_CONNECT {
                            oidc_scope_ids.insert(scope.name.clone(), scope_id);
                        }
                        summary.client_scopes += 1;
                    }
                }
            } else if !plan.client_scopes.is_empty()
                || plan.default_client_scopes.is_some()
                || plan.clients.iter().any(|c| c.scopes.is_some())
            {
                kc.seed_client_scopes(org_id, &client_scope::builtins())
                    .await?;
                for existing in kc.client_scopes(org_id).await? {
                    if scope_repr::protocol_of(&existing) == OPENID_CONNECT {
                        oidc_scope_ids.insert(existing.name.clone(), existing.scope_id);
                    }
                    scope_ids.insert(existing.name, existing.scope_id);
                }
                for scope in &plan.client_scopes {
                    let (scope_id, row) = if let Some(&existing_id) = scope_ids.get(&scope.name) {
                        let row = ClientScopeRow {
                            scope_id: existing_id,
                            name: scope.name.clone(),
                            representation: scope.representation.clone(),
                        };
                        kc.update_client_scope(org_id, &row).await?;
                        kc.replace_protocol_mappers(
                            org_id,
                            &MapperContainer::Scope(existing_id),
                            &scope.mappers,
                        )
                        .await?;
                        (existing_id, row)
                    } else {
                        let new_id = Uuid::now_v7();
                        let row = ClientScopeRow {
                            scope_id: new_id,
                            name: scope.name.clone(),
                            representation: scope.representation.clone(),
                        };
                        kc.create_client_scope(org_id, &row, &scope.mappers).await?;
                        undo.created_scopes.push(new_id);
                        scope_ids.insert(scope.name.clone(), new_id);
                        (new_id, row)
                    };
                    if scope_repr::protocol_of(&row) == OPENID_CONNECT {
                        oidc_scope_ids.insert(scope.name.clone(), scope_id);
                    } else {
                        oidc_scope_ids.remove(&scope.name);
                    }
                    summary.client_scopes += 1;
                }
                if let Some(defaults) = &plan.default_client_scopes {
                    let current_defaults = kc.realm_default_scopes(org_id).await?;
                    for (existing_id, optional) in current_defaults {
                        kc.remove_realm_default_scope(org_id, existing_id, optional)
                            .await?;
                    }
                    for name in &defaults.default {
                        if let Some(&id) = oidc_scope_ids.get(name) {
                            kc.set_realm_default_scope(org_id, id, false).await?;
                        }
                    }
                    for name in &defaults.optional {
                        if let Some(&id) = oidc_scope_ids.get(name) {
                            kc.set_realm_default_scope(org_id, id, true).await?;
                        }
                    }
                }
            } else {
                for existing in kc.client_scopes(org_id).await? {
                    if scope_repr::protocol_of(&existing) == OPENID_CONNECT {
                        oidc_scope_ids.insert(existing.name.clone(), existing.scope_id);
                    }
                    scope_ids.insert(existing.name, existing.scope_id);
                }
            }

            // Seed known clients (OIDC + SAML) in the realm so client roles can
            // target both existing and newly imported clients.
            let mut client_ids: BTreeMap<String, String> = BTreeMap::new();
            for (client_id, kc_id) in kc.keycloak_client_ids(org_id).await? {
                client_ids.insert(kc_id, client_id);
            }
            for sp in saml.list_service_providers(org_id).await? {
                client_ids.insert(sp.entity_id, format!("saml:{}", sp.id));
            }

            // Import OAuth / OIDC clients (using atomic `create_with_enabled`
            // and treating `set_keycloak_client_id` returning `Ok(false)` as a
            // refusal that triggers full `ImportUndo` rollback).
            for (client, mut validated) in plan.clients.iter().zip(validated_clients) {
                let subject = format!("client:{}", client.keycloak_client_id);
                if saml
                    .get_service_provider_by_entity_id(org_id, &client.keycloak_client_id)
                    .await?
                    .is_some()
                {
                    push_finding(
                        &mut summary,
                        Severity::Skipped,
                        subject,
                        "the organization has a SAML client with this clientId",
                    );
                    continue;
                }
                let existing_id = kc
                    .hekatekey_client_id(org_id, &client.keycloak_client_id)
                    .await?;
                let target_client_id = existing_id
                    .as_deref()
                    .unwrap_or(client.client_id.as_str());
                let sealed_now =
                    match seal_client_secret_jwt(client, target_client_id, run.kek.as_deref())? {
                        ImportedClientSecret::NeedsPassphrase => {
                            push_finding(
                                &mut summary,
                                Severity::Skipped,
                                subject,
                                "client-secret-jwt needs the unseal passphrase: without the \
                                 sealed secret the client cannot authenticate",
                            );
                            continue;
                        }
                        ImportedClientSecret::Sealed(sealed) => Some(sealed),
                        ImportedClientSecret::Ready => None,
                    };
                if let Some(rotated) = client.rotated_secret.as_deref() {
                    validated.secret_rotated_hash = Some(hash_client_secret(rotated)?);
                }
                let client_id = match existing_id {
                    Some(existing_id) => {
                        let snapshot =
                            ExistingClientUndo::snapshot(&self.table, &kc, org_id, &existing_id)
                                .await?;
                        undo.updated_clients.push(snapshot);
                        if client.rotated_secret_masked {
                            if let Some(stored) = clients.get(&existing_id).await? {
                                keep_masked_rotated_secret(&mut validated, &stored.metadata);
                            }
                        }
                        clients.update_metadata(&existing_id, &validated).await?;
                        clients.set_enabled(&existing_id, client.enabled).await?;
                        let seal = sealed_now
                            .as_ref()
                            .or_else(|| client.issued.as_ref().and_then(|i| i.sealed.as_ref()));
                        if let Some(secret) = client
                            .secret
                            .as_deref()
                            .filter(|_| !client.secret_generated)
                        {
                            let stored_hash = clients.secret_hash(&existing_id).await?;
                            let has_seal = clients.sealed_secret(&existing_id).await?.is_some();
                            let same = stored_hash
                                .as_deref()
                                .is_some_and(|h| verify_client_secret_hash(secret, h));
                            if seal.is_some() && (!same || !has_seal) {
                                let hash = match &client.issued {
                                    Some(issued) => issued.hash.clone(),
                                    None => hash_client_secret(secret)?,
                                };
                                let expires = client.issued.as_ref().and_then(|i| i.expires_at);
                                clients
                                    .set_secret(&existing_id, Some((&hash, seal)), expires)
                                    .await?;
                            } else if !same {
                                let hash = match &client.issued {
                                    Some(issued) => issued.hash.clone(),
                                    None => hash_client_secret(secret)?,
                                };
                                let expires = client.issued.as_ref().and_then(|i| i.expires_at);
                                clients
                                    .set_secret(&existing_id, Some((&hash, None)), expires)
                                    .await?;
                            }
                        } else if client.secret_generated {
                            push_finding(
                                &mut summary,
                                Severity::Info,
                                subject.clone(),
                                "already imported: its Hekatekey secret is kept",
                            );
                            if seal.is_some()
                                && clients.sealed_secret(&existing_id).await?.is_none()
                            {
                                push_finding(
                                    &mut summary,
                                    Severity::Info,
                                    subject.clone(),
                                    "client-secret-jwt keeps that secret, and the export has no \
                                     readable secret to seal, so an assertion cannot be checked",
                                );
                            }
                        }
                        summary.clients_updated += 1;
                        existing_id
                    }
                    None => {
                        let (secret_hash, sealed_secret, secret_expires_at) = match &client.issued {
                            Some(issued) => (
                                Some(issued.hash.clone()),
                                issued.sealed.clone().or(sealed_now),
                                issued.expires_at,
                            ),
                            None => (
                                match &client.secret {
                                    Some(secret) => Some(hash_client_secret(secret)?),
                                    None => None,
                                },
                                sealed_now,
                                None,
                            ),
                        };
                        let new_client = NewOAuthClient {
                            client_id: client.client_id.clone(),
                            org_id,
                            metadata: validated,
                            source: ClientSource::Admin,
                            secret_hash,
                            sealed_secret,
                            secret_expires_at,
                            registration_token_hash: None,
                            created_by: run.new_realm.as_ref().and_then(|r| r.created_by),
                        };
                        clients
                            .create_with_enabled(new_client, client.enabled)
                            .await?;
                        undo.created_clients.push(client.client_id.clone());
                        if client.secret_generated {
                            if let Some(secret) = &client.secret {
                                summary.generated_secrets.push(GeneratedSecret {
                                    keycloak_client_id: client.keycloak_client_id.clone(),
                                    client_id: client.client_id.clone(),
                                    secret: secret.clone(),
                                });
                            }
                        }
                        summary.clients_created += 1;
                        client.client_id.clone()
                    }
                };
                oidc.set_client_policy(&client_id, &client.policy, None)
                    .await?;
                kc.set_client_extras(&client_id, &Value::Object(client.extras.clone()))
                    .await?;
                if !kc
                    .set_keycloak_client_id(org_id, &client.keycloak_client_id, &client_id)
                    .await?
                {
                    return Ok(Err(refused_finding(
                        &client.keycloak_client_id,
                        format!(
                            "client {} already exists in the organization under another Hekatekey id",
                            client.keycloak_client_id
                        ),
                    )));
                }
                if !client.protocol_mappers.is_empty() {
                    kc.replace_protocol_mappers(
                        org_id,
                        &MapperContainer::Client(client_id.clone()),
                        &client.protocol_mappers,
                    )
                    .await?;
                }
                if let Some(wanted_scopes) = &client.scopes {
                    // Only link OpenID Connect scopes to OIDC clients (never SAML scopes).
                    let mut links = Vec::new();
                    for name in &wanted_scopes.default {
                        if let Some(&sid) = oidc_scope_ids.get(name) {
                            if !links.iter().any(|(existing, _)| *existing == sid) {
                                links.push((sid, false));
                            }
                        }
                    }
                    for name in &wanted_scopes.optional {
                        if let Some(&sid) = oidc_scope_ids.get(name) {
                            if !links.iter().any(|(existing, _)| *existing == sid) {
                                links.push((sid, true));
                            }
                        }
                    }
                    if let Some(&sid) = oidc_scope_ids.get("service_account") {
                        client_scope::reconcile_service_account_scope(
                            &mut links,
                            sid,
                            uses_client_credentials(client),
                        );
                    }
                    kc.set_client_scope_links(&client_id, &links).await?;
                }
                summary.written.insert(
                    (ResourceType::Client, client.keycloak_client_id.clone()),
                    client_uuid(&client_id),
                );
                client_ids.insert(client.keycloak_client_id.clone(), client_id);
            }

            // Import SAML 2.0 Service Provider clients.
            for client in &plan.saml_clients {
                let subject = format!("client:{}", client.keycloak_client_id);
                if kc
                    .hekatekey_client_id(org_id, &client.keycloak_client_id)
                    .await?
                    .is_some()
                {
                    push_finding(
                        &mut summary,
                        Severity::Skipped,
                        subject,
                        "the organization has an OpenID Connect client with this clientId",
                    );
                    continue;
                }
                let existing = saml
                    .get_service_provider_by_entity_id(org_id, &client.keycloak_client_id)
                    .await?;
                let mut wanted = client.client.clone();
                if let Some(name) = &wanted.settings.idp_initiated_url_name {
                    if let Some(other) = saml.get_service_provider_by_url_name(org_id, name).await?
                    {
                        if existing.as_ref().map(|sp| sp.id) != Some(other.id) {
                            push_finding(
                                &mut summary,
                                Severity::Changed,
                                subject,
                                format!(
                                    "another client has the IdP-initiated URL name {name:?}: left out"
                                ),
                            );
                            wanted.settings.idp_initiated_url_name = None;
                        }
                    }
                }
                let sp_id = match existing {
                    Some(existing) => {
                        let prior = UpdateSamlServiceProvider {
                            entity_id: existing.entity_id.clone(),
                            acs_url: existing.acs_url.clone(),
                            slo_url: existing.slo_url.clone(),
                            sp_x509_cert_pem: existing.sp_x509_cert_pem.clone(),
                            sign_response: existing.sign_response,
                            sign_assertion: existing.sign_assertion,
                            name_id_format: existing.name_id_format.clone(),
                            enabled: existing.enabled,
                            settings: existing.settings.clone(),
                        };
                        saml.update_service_provider(org_id, existing.id, &wanted)
                            .await?;
                        undo.updated_saml_clients.push((existing.id, prior));
                        summary.clients_updated += 1;
                        existing.id
                    }
                    None => {
                        let created = saml
                            .create_service_provider(&NewSamlServiceProvider {
                                org_id,
                                entity_id: wanted.entity_id,
                                acs_url: wanted.acs_url,
                                slo_url: wanted.slo_url,
                                sp_x509_cert_pem: wanted.sp_x509_cert_pem,
                                sign_response: wanted.sign_response,
                                sign_assertion: wanted.sign_assertion,
                                name_id_format: wanted.name_id_format,
                                enabled: wanted.enabled,
                                settings: wanted.settings,
                            })
                            .await?;
                        undo.created_saml_clients.push(created.id);
                        summary.clients_created += 1;
                        created.id
                    }
                };
                let stored_id = format!("saml:{sp_id}");
                summary.written.insert(
                    (ResourceType::Client, client.keycloak_client_id.clone()),
                    client_uuid(&stored_id),
                );
                client_ids.insert(client.keycloak_client_id.clone(), stored_id);
            }

            // Import realm SAML signing key if present.
            if let Some(key) = &plan.saml_key {
                let subject = "realm.keys";
                match &run.kek {
                    Some(kek) => {
                        let sealed_private =
                            seal_private_key(kek, &seal_label(&key.kid), &key.private_pkcs8)?;
                        let prior_key = saml.realm_saml_key(org_id).await?;
                        saml.set_realm_saml_key(
                            org_id,
                            &NewSamlSigningKey {
                                kid: key.kid.clone(),
                                certificate_pem: key.certificate_pem.clone(),
                                sealed_private,
                                created_at: Utc::now(),
                            },
                        )
                        .await?;
                        if let Some((prior, prior_sealed)) = prior_key {
                            undo.prior_saml_key = Some(NewSamlSigningKey {
                                kid: prior.kid,
                                certificate_pem: prior.certificate_pem,
                                sealed_private: prior_sealed,
                                created_at: prior.created_at,
                            });
                        } else {
                            undo.created_saml_key = true;
                        }
                        push_finding(
                            &mut summary,
                            Severity::Info,
                            subject,
                            "the realm keeps the key and certificate it signs SAML with",
                        );
                    }
                    None => {
                        let kept = saml
                            .realm_saml_key(org_id)
                            .await?
                            .is_some_and(|(existing, _)| existing.kid == key.kid);
                        if !kept {
                            push_finding(
                                &mut summary,
                                Severity::Changed,
                                subject,
                                "the key the realm signs SAML with is not kept: pass \
                                 --unseal-passphrase-file to seal it. Without it every service \
                                 provider needs the certificate of this server's metadata",
                            );
                        }
                    }
                }
            }

            // Import realm roles and client roles (OIDC and SAML).
            let mut role_ids: HashMap<(Option<String>, String), Uuid> = HashMap::new();
            for existing in kc.all_roles(org_id).await? {
                role_ids.insert((existing.client_id, existing.name), existing.role_id);
            }
            for role in &plan.roles {
                let resolved_client = match &role.client {
                    None => None,
                    Some(kc_client_id) => match client_ids.get(kc_client_id) {
                        Some(id) => Some(id.clone()),
                        None => continue,
                    },
                };
                let key = (resolved_client.clone(), role.name.clone());
                let role_id = if let Some(&existing_id) = role_ids.get(&key) {
                    existing_id
                } else {
                    let new_id = Uuid::now_v7();
                    let created = kc
                        .create_role(
                            org_id,
                            &KeycloakRole {
                                role_id: new_id,
                                client_id: resolved_client.clone(),
                                name: role.name.clone(),
                                description: role.description.clone(),
                                attributes: role.attributes.clone(),
                            },
                        )
                        .await?;
                    if created {
                        undo.created_roles.push(new_id);
                        summary.roles += 1;
                        role_ids.insert(key, new_id);
                        new_id
                    } else {
                        continue;
                    }
                };
                let (kind, written_name) = match &role.client {
                    None => (ResourceType::RealmRole, role.name.clone()),
                    Some(c) => (ResourceType::ClientRole, format!("{c}-->{}", role.name)),
                };
                summary.written.insert((kind, written_name), role_id);
            }

            // Attach extra composites to the realm's built-in `default-roles-{realm}`.
            if !plan.default_role_composites.is_empty() {
                kc.seed_default_roles(org_id).await?;
                let default_id = default_role_id(org_id);
                let prior_children: HashSet<Uuid> = kc
                    .composite_children(default_id)
                    .await?
                    .into_iter()
                    .map(|r| r.role_id)
                    .collect();
                for name in &plan.default_role_composites.realm {
                    if let Some(&child_id) = role_ids.get(&(None, name.clone())) {
                        if child_id != default_id {
                            kc.add_composite(default_id, child_id).await?;
                            if !prior_children.contains(&child_id)
                                && !undo.added_default_role_composites.contains(&child_id)
                            {
                                undo.added_default_role_composites.push(child_id);
                            }
                        }
                    }
                }
                for (kc_cid, names) in &plan.default_role_composites.client {
                    if let Some(cid) = client_ids.get(kc_cid) {
                        for name in names {
                            if let Some(&child_id) =
                                role_ids.get(&(Some(cid.clone()), name.clone()))
                            {
                                kc.add_composite(default_id, child_id).await?;
                                if !prior_children.contains(&child_id)
                                    && !undo.added_default_role_composites.contains(&child_id)
                                {
                                    undo.added_default_role_composites.push(child_id);
                                }
                            }
                        }
                    }
                }
            }

            // Import top-level and nested groups.
            let mut group_ids: HashMap<String, Uuid> = HashMap::new();
            for group in &plan.groups {
                let parent = group
                    .parent_path
                    .as_deref()
                    .and_then(|p| group_ids.get(p).copied());
                let created = groups.create_group(org_id, &group.name, parent).await?;
                undo.created_groups.push(created.group_id);
                group_ids.insert(group.path.clone(), created.group_id);
                summary.groups += 1;
                summary
                    .written
                    .insert((ResourceType::Group, group.path.clone()), created.group_id);
                for role_name in &group.realm_roles {
                    if let Some(&rid) = role_ids.get(&(None, role_name.clone())) {
                        kc.set_role_mapping(org_id, RoleHolder::Group(created.group_id), rid, true)
                            .await?;
                    }
                }
                for (kc_client_id, names) in &group.client_roles {
                    if let Some(cid) = client_ids.get(kc_client_id) {
                        for role_name in names {
                            if let Some(&rid) =
                                role_ids.get(&(Some(cid.clone()), role_name.clone()))
                            {
                                kc.set_role_mapping(
                                    org_id,
                                    RoleHolder::Group(created.group_id),
                                    rid,
                                    true,
                                )
                                .await?;
                            }
                        }
                    }
                }
            }

            // Import users via SCIM store, preserving `#532`'s prior-standing
            // rollback snapshot for linked existing members.
            for user in &plan.users {
                let key =
                    user_name_key(&user.username).unwrap_or_else(|| user.username.to_lowercase());
                let mut doc = Map::new();
                if user.first_name.is_some() || user.last_name.is_some() {
                    let mut name = Map::new();
                    if let Some(f) = &user.first_name {
                        name.insert("givenName".into(), Value::String(f.clone()));
                    }
                    if let Some(l) = &user.last_name {
                        name.insert("familyName".into(), Value::String(l.clone()));
                    }
                    doc.insert("name".into(), Value::Object(name));
                }
                let second = second_factor_of(user)?.is_some() || !user.passkeys.is_empty();
                let held_back = user.password_hash.as_ref().filter(|_| second);
                let write = UserWrite {
                    user_name: user.username.clone(),
                    user_name_key: key.clone(),
                    document: doc,
                    domain: "default".to_string(),
                    external_id: None,
                    role: Some(user.role),
                    active: Some(user.enabled),
                    password_hash: user.password_hash.clone().filter(|_| !second),
                    keep_passwords: 0,
                    account_email: AccountEmail::Set(user.email.clone()),
                    account_display_name: user.display_name.clone(),
                    allow_existing_account: held_back.is_none(),
                    acting_as: Role::Owner,
                    required_actions: user.required_actions.clone(),
                };
                let prior_member = if !will_create_org {
                    match user
                        .email
                        .as_deref()
                        .map(str::trim)
                        .filter(|e| !e.is_empty())
                    {
                        Some(email) => match orgs.get_user_by_email(&email.to_lowercase()).await {
                            Ok(existing) => match self
                                .table
                                .get(member_key(org_id, existing.user_id))
                                .await?
                            {
                                Some(item) => {
                                    let (prior_member_actions, prior_user_demand) =
                                        if !user.required_actions.is_empty() {
                                            let [actions, demand] = get_array(
                                                &self.table,
                                                [
                                                    super::required_actions::member_actions_key(
                                                        org_id,
                                                        existing.user_id,
                                                    ),
                                                    super::required_actions::user_demand_key(
                                                        existing.user_id,
                                                        org_id,
                                                    ),
                                                ],
                                            )
                                            .await?;
                                            (actions, demand)
                                        } else {
                                            (None, None)
                                        };
                                    Some((
                                        existing.user_id,
                                        membership_from(&item)?.role,
                                        item.opt_time("suspended_at")?,
                                        prior_member_actions,
                                        prior_user_demand,
                                    ))
                                }
                                None => None,
                            },
                            Err(e) if e.is_not_found() => None,
                            Err(e) => return Err(e),
                        },
                        None => None,
                    }
                } else {
                    None
                };
                let created = match scim.create_user(org_id, &write).await {
                    Ok(created) => created,
                    Err(e) => {
                        if let Some((
                            uid,
                            prior_role,
                            prior_suspended_at,
                            prior_member_actions,
                            prior_user_demand,
                        )) = prior_member
                        {
                            if scim
                                .get_user(org_id, "default", uid)
                                .await?
                                .is_some_and(|r| r.provisioned.is_some())
                            {
                                undo.linked_users.push(LinkedUserUndo {
                                    user_id: uid,
                                    user_name_key: key,
                                    prior_role,
                                    prior_suspended_at,
                                    required_actions_modified: !user.required_actions.is_empty(),
                                    prior_member_actions,
                                    prior_user_demand,
                                    attributes_modified: false,
                                    prior_attributes: None,
                                    not_before_modified: false,
                                    prior_not_before: None,
                                    added_roles: Vec::new(),
                                    added_groups: Vec::new(),
                                    prior_consents: Vec::new(),
                                });
                            }
                        }
                        match e {
                            ScimStoreError::Storage(err) => return Err(err),
                            other => {
                                return Ok(Err(refused_finding(&user.username, other.to_string())));
                            }
                        }
                    }
                };
                let linked_idx = if created.account_created {
                    undo.created_users.push(created.user_id);
                    summary.users_created += 1;
                    let ids = (org_id, created.user_id);
                    self.second_factors(ids, user, &run.totp_seeds, &mut summary, &mut undo)
                        .await?;
                    if let Some(hash) = held_back {
                        credentials
                            .set_password_hash(created.user_id, hash, 0, None)
                            .await?;
                    }
                    None
                } else {
                    let (
                        prior_role,
                        prior_suspended_at,
                        prior_member_actions,
                        prior_user_demand,
                    ) = match prior_member {
                        Some((uid, role, suspended_at, actions, demand))
                            if uid == created.user_id =>
                        {
                            (role, suspended_at, actions, demand)
                        }
                        _ => {
                            return Err(Error::Database(
                                "linked existing member without prior standing snapshot"
                                    .to_string(),
                            ));
                        }
                    };
                    let idx = undo.linked_users.len();
                    undo.linked_users.push(LinkedUserUndo {
                        user_id: created.user_id,
                        user_name_key: key,
                        prior_role,
                        prior_suspended_at,
                        required_actions_modified: !user.required_actions.is_empty(),
                        prior_member_actions,
                        prior_user_demand,
                        attributes_modified: false,
                        prior_attributes: None,
                        not_before_modified: false,
                        prior_not_before: None,
                        added_roles: Vec::new(),
                        added_groups: Vec::new(),
                        prior_consents: Vec::new(),
                    });
                    summary.users_linked += 1;
                    Some(idx)
                };
                if !user.attributes.is_empty() {
                    if let Some(idx) = linked_idx {
                        let prior_attr = self
                            .table
                            .get(super::keycloak::user_attributes_key(
                                org_id,
                                created.user_id,
                            ))
                            .await?;
                        undo.linked_users[idx].prior_attributes = prior_attr;
                        undo.linked_users[idx].attributes_modified = true;
                    }
                    let attrs: Map<String, Value> = user
                        .attributes
                        .iter()
                        .map(|(k, vals)| {
                            (
                                k.clone(),
                                Value::Array(
                                    vals.iter().map(|v| Value::String(v.clone())).collect(),
                                ),
                            )
                        })
                        .collect();
                    kc.set_user_attributes(org_id, created.user_id, &Value::Object(attrs))
                        .await?;
                }
                // Absent leaves a clock from an earlier import. 0 clears it.
                if let Some(clock) = user.not_before {
                    let Some(seconds) = i32::try_from(clock).ok().filter(|seconds| *seconds >= 0)
                    else {
                        return Err(Error::bad_request(
                            "notBefore: seconds since the epoch, or 0 for no limit",
                        ));
                    };
                    if let Some(idx) = linked_idx {
                        let prior_nb = self
                            .table
                            .get(super::keycloak::user_not_before_key(
                                org_id,
                                created.user_id,
                            ))
                            .await?;
                        undo.linked_users[idx].prior_not_before = prior_nb;
                        undo.linked_users[idx].not_before_modified = true;
                    }
                    kc.set_user_not_before(org_id, created.user_id, i64::from(seconds))
                        .await?;
                }
                let prior_role_ids: HashSet<Uuid> = if linked_idx.is_some()
                    && (!user.realm_roles.is_empty() || !user.client_roles.is_empty())
                {
                    kc.held_roles(org_id, RoleHolder::User(created.user_id))
                        .await?
                        .into_iter()
                        .map(|r| r.role_id)
                        .collect()
                } else {
                    HashSet::new()
                };
                for role_name in &user.realm_roles {
                    if let Some(&rid) = role_ids.get(&(None, role_name.clone())) {
                        kc.set_role_mapping(org_id, RoleHolder::User(created.user_id), rid, true)
                            .await?;
                        if let Some(idx) = linked_idx {
                            if !prior_role_ids.contains(&rid)
                                && !undo.linked_users[idx].added_roles.contains(&rid)
                            {
                                undo.linked_users[idx].added_roles.push(rid);
                            }
                        }
                    }
                }
                for (kc_client_id, names) in &user.client_roles {
                    if let Some(cid) = client_ids.get(kc_client_id) {
                        for role_name in names {
                            if let Some(&rid) =
                                role_ids.get(&(Some(cid.clone()), role_name.clone()))
                            {
                                kc.set_role_mapping(
                                    org_id,
                                    RoleHolder::User(created.user_id),
                                    rid,
                                    true,
                                )
                                .await?;
                                if let Some(idx) = linked_idx {
                                    if !prior_role_ids.contains(&rid)
                                        && !undo.linked_users[idx].added_roles.contains(&rid)
                                    {
                                        undo.linked_users[idx].added_roles.push(rid);
                                    }
                                }
                            }
                        }
                    }
                }
                let prior_group_ids: HashSet<Uuid> =
                    if linked_idx.is_some() && !user.groups.is_empty() {
                        groups
                            .list_groups_for_user(org_id, created.user_id)
                            .await?
                            .into_iter()
                            .map(|g| g.group_id)
                            .collect()
                    } else {
                        HashSet::new()
                    };
                for group_path in &user.groups {
                    if let Some(&gid) = group_ids.get(group_path) {
                        groups
                            .add_group_member(org_id, gid, created.user_id)
                            .await?;
                        if let Some(idx) = linked_idx {
                            if !prior_group_ids.contains(&gid)
                                && !undo.linked_users[idx].added_groups.contains(&gid)
                            {
                                undo.linked_users[idx].added_groups.push(gid);
                            }
                        }
                    }
                }
                if !user.consents.is_empty() {
                    let authz = DynamoAuthorizationStore::new(self.table.clone());
                    for consent in &user.consents {
                        let Some(cid) = client_ids.get(&consent.client_id) else {
                            continue;
                        };
                        if let Some(idx) = linked_idx {
                            if !undo.linked_users[idx]
                                .prior_consents
                                .iter()
                                .any(|(existing_cid, _)| existing_cid == cid)
                            {
                                let prior = authz
                                    .snapshot_consent(created.user_id, org_id, cid)
                                    .await?;
                                undo.linked_users[idx]
                                    .prior_consents
                                    .push((cid.clone(), prior));
                            }
                        } else {
                            undo.created_consents
                                .push((created.user_id, cid.clone()));
                        }
                        authz
                            .grant_consent(created.user_id, cid, org_id, &consent.scopes)
                            .await?;
                    }
                }
                summary
                    .written
                    .insert((ResourceType::User, user.username.clone()), created.user_id);
            }

            // Persist CLI realm document fields, resolved `_hkDefaultGroups`,
            // `_hkIdpMappers`, and `_hkOrganizations` on the realm document.
            let is_cli = run.new_realm.is_none() && run.partial.is_none();
            let needs_cli_doc = is_cli
                && (plan.realm_document.is_some()
                    || !plan.identity_provider_mappers.is_empty()
                    || !plan.organizations.is_empty());
            if needs_cli_doc || !plan.default_groups.is_empty() {
                if !undo.created_org && !undo.realm_doc_modified {
                    undo.prior_realm_document =
                        self.table.get(super::keycloak::realm_key(org_id)).await?;
                    undo.realm_doc_modified = true;
                }
                let mut doc = kc.realm_document(org_id).await?;
                if !doc.is_object() {
                    doc = serde_json::json!({});
                }
                if is_cli {
                    if let Some(Value::Object(extra)) = &plan.realm_document {
                        if let Some(obj) = doc.as_object_mut() {
                            for (k, v) in extra {
                                obj.insert(k.clone(), v.clone());
                            }
                        }
                    }
                    if !plan.identity_provider_mappers.is_empty() {
                        doc[idp_mapper::REALM_DOC_FIELD] =
                            Value::Array(plan.identity_provider_mappers.clone());
                    }
                    if !plan.organizations.is_empty() {
                        let mut users_by_id: BTreeSet<Uuid> = BTreeSet::new();
                        let mut users_by_name: BTreeMap<String, Uuid> = BTreeMap::new();
                        for ((kind, uname), uid) in &summary.written {
                            if *kind == ResourceType::User {
                                users_by_id.insert(*uid);
                                if let Some(k) = user_name_key(uname) {
                                    users_by_name.insert(k, *uid);
                                }
                            }
                        }
                        let rendered = render_imported_organizations(
                            &plan.organizations,
                            &users_by_id,
                            &users_by_name,
                        );
                        doc[ORGANIZATIONS_DOC_FIELD] = Value::Array(rendered);
                    }
                }
                if !plan.default_groups.is_empty() {
                    let mut resolved: Vec<Value> = Vec::new();
                    for path in &plan.default_groups {
                        if let Some(&gid) = group_ids.get(path) {
                            let id_str = Value::String(gid.to_string());
                            if !resolved.contains(&id_str) {
                                resolved.push(id_str);
                            }
                        }
                    }
                    if !resolved.is_empty() {
                        doc[DEFAULT_GROUPS_DOC_FIELD] = Value::Array(resolved);
                    }
                }
                kc.set_realm_document(org_id, &doc).await?;
            }

            Ok(Ok(summary))
        }
        .await;

        match outcome {
            Ok(Ok(summary)) => Ok(summary),
            Ok(Err(refused)) => {
                undo.rollback(&self.table).await?;
                Ok(refused)
            }
            Err(err) => {
                undo.rollback(&self.table).await?;
                Err(err)
            }
        }
    }
}
