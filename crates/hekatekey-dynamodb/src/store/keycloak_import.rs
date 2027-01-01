//! Keycloak realm importer (`KeycloakImporter`) for DynamoDB, enabling
//! `POST /admin/realms` realm creation and realm-level imports on DynamoDB and
//! AWS Lambda.

use std::collections::{HashMap, HashSet};

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use hekatekey_core::Error;
use hekatekey_identity::admin::UserAdminStore;
use hekatekey_identity::client::hash_client_secret;
use hekatekey_identity::credential::CredentialStore;
use hekatekey_identity::group::GroupStore;
use hekatekey_identity::keycloak_import::{
    Finding, GeneratedSecret, ImportPlan, ImportRun, ImportSummary, KeycloakImporter, PlannedUser,
    Severity, TotpSeeds,
};
use hekatekey_identity::keycloak_second_factors::{mfa_to_store, MfaToStore, PasskeysImported};
use hekatekey_identity::keycloak_storage::KeycloakRole;
use hekatekey_identity::oauth_client::{
    validate_metadata, ClientSource, NewOAuthClient, OAuthClientStore, RegistrationPolicy,
};
use hekatekey_identity::org_store::OrganizationStore;
use hekatekey_identity::role::{MemberStatus, Role};
use hekatekey_identity::rules::MemberStanding;
use hekatekey_identity::scim::precis::user_name_key;
use hekatekey_identity::scim::store::{AccountEmail, ScimStore, ScimStoreError, UserWrite};
use hekatekey_identity::storage::{OidcStore, SettingsScope, SettingsStore};
use hekatekey_identity::webauthn::WebAuthnStore;
use serde_json::{Map, Value};
use uuid::Uuid;

use super::admin::DynamoAdminStore;
use super::credential::DynamoCredentialStore;
use super::group::DynamoGroupStore;
use super::keycloak::DynamoKeycloakStore;
use super::member_key;
use super::mfa;
use super::oauth_client::DynamoOAuthClientStore;
use super::oidc::DynamoOidcStore;
use super::org::{membership_from, DynamoOrganizationStore};
use super::owners;
use super::scim::DynamoScimStore;
use super::settings::DynamoSettingsStore;
use super::webauthn::DynamoWebAuthnStore;
use crate::item::Item;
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

/// What `user` has in the export besides a password and passkeys.
fn second_factor_of(user: &PlannedUser) -> Result<Option<MfaToStore>, Error> {
    let totp = user
        .totp_secret_base32
        .as_ref()
        .map(|secret| secret.as_str());
    mfa_to_store(totp, !user.recovery_code_hashes.is_empty())
}

/// Snapshot of an existing organization member before SCIM linking, so a
/// rollback restores both the SCIM link and the prior role / suspension state.
struct LinkedUserUndo {
    user_id: Uuid,
    user_name_key: String,
    prior_role: Role,
    prior_suspended_at: Option<DateTime<Utc>>,
}

/// Tracks every item written during an import call so any mid-import failure
/// or refusal can roll back completely instead of leaving partial state.
struct ImportUndo {
    org_id: Uuid,
    created_org: bool,
    created_roles: Vec<Uuid>,
    created_groups: Vec<Uuid>,
    created_clients: Vec<String>,
    created_users: Vec<Uuid>,
    linked_users: Vec<LinkedUserUndo>,
    created_webauthn: Vec<(Uuid, Uuid)>,
    created_mfa: Vec<Uuid>,
}

impl ImportUndo {
    fn new(org_id: Uuid) -> Self {
        Self {
            org_id,
            created_org: false,
            created_roles: Vec::new(),
            created_groups: Vec::new(),
            created_clients: Vec::new(),
            created_users: Vec::new(),
            linked_users: Vec::new(),
            created_webauthn: Vec::new(),
            created_mfa: Vec::new(),
        }
    }

    async fn rollback(self, table: &crate::table::Table) -> Result<(), Error> {
        let orgs = DynamoOrganizationStore::new(table.clone());
        let oidc = DynamoOidcStore::new(table.clone());
        let settings = DynamoSettingsStore::new(table.clone());
        let kc = DynamoKeycloakStore::new(table.clone());
        let groups = DynamoGroupStore::new(table.clone());
        let clients = DynamoOAuthClientStore::new(table.clone());
        let scim = DynamoScimStore::new(table.clone());
        let passkeys = DynamoWebAuthnStore::new(table.clone());

        let mut first_error: Option<Error> = None;
        let mut record = |res: Result<(), Error>| {
            if let Err(err) = res {
                tracing::error!(org_id = %self.org_id, error = %err, "dynamodb realm import rollback failed");
                if first_error.is_none() {
                    first_error = Some(err);
                }
            }
        };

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
        for client_id in self.created_clients.into_iter().rev() {
            record(clients.delete(&client_id).await.map(|_| ()));
        }
        for group_id in self.created_groups.into_iter().rev() {
            let res = match groups.delete_group(self.org_id, group_id).await {
                Ok(()) => Ok(()),
                Err(err) if err.is_not_found() => Ok(()),
                Err(err) => Err(err),
            };
            record(res);
        }
        for role_id in self.created_roles.into_iter().rev() {
            record(kc.delete_role(self.org_id, role_id).await.map(|_| ()));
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

        let orgs = DynamoOrganizationStore::new(self.table.clone());
        let oidc = DynamoOidcStore::new(self.table.clone());
        let admin = DynamoAdminStore::new(self.table.clone());
        let settings = DynamoSettingsStore::new(self.table.clone());
        let kc = DynamoKeycloakStore::new(self.table.clone());
        let groups = DynamoGroupStore::new(self.table.clone());
        let clients = DynamoOAuthClientStore::new(self.table.clone());
        let scim = DynamoScimStore::new(self.table.clone());
        let credentials = DynamoCredentialStore::new(self.table.clone());

        let mut summary = ImportSummary {
            dry_run: run.dry_run,
            ..ImportSummary::default()
        };

        // ── Upfront pre-validation (before any write to DynamoDB) ────────────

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
            let has_replaced = !partial.replaced.clients.is_empty()
                || !partial.replaced.saml_clients.is_empty()
                || !partial.replaced.roles.is_empty()
                || !partial.replaced.groups.is_empty()
                || !partial.replaced.users.is_empty()
                || !partial.replaced.providers.is_empty();
            if has_replaced {
                return Ok(refused_finding(
                    &plan.slug,
                    "partial import OVERWRITE replacement is not supported by this importer yet",
                ));
            }
            Some(partial.org_id)
        } else {
            oidc.organization_by_slug(&plan.slug)
                .await?
                .map(|(id, _)| id)
        };

        let replaced_clients: HashSet<&str> = run
            .partial
            .as_ref()
            .map(|p| p.replaced.clients.iter().map(String::as_str).collect())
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
        if run.new_realm.is_some() {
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

        // Pre-validate every client's metadata, intra-plan uniqueness, and
        // conflicts against existing clients.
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
                if clients.get(&client.client_id).await?.is_some() {
                    return Ok(refused_finding(
                        &client.keycloak_client_id,
                        format!("client `{}` already exists", client.keycloak_client_id),
                    ));
                }
                if let Some(org_id) = existing_org_id {
                    if kc
                        .hekatekey_client_id(org_id, &client.keycloak_client_id)
                        .await?
                        .is_some()
                    {
                        return Ok(refused_finding(
                            &client.keycloak_client_id,
                            format!(
                                "client `{}` already exists in this realm",
                                client.keycloak_client_id
                            ),
                        ));
                    }
                }
            }
            validated_clients.push(validated);
        }

        // Pre-validate every user's role, intra-plan username/email uniqueness,
        // and conflicts against existing users/members.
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

        // ── Transactional-style write phase with full rollback ───────────────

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
                    let _ = orgs
                        .add_member(org_id, creator, Role::Owner, MemberStatus::Active)
                        .await;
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

            // Import realm roles.
            for role in &plan.roles {
                if role.client.is_some() {
                    continue;
                }
                let role_id = Uuid::now_v7();
                let created = kc
                    .create_role(
                        org_id,
                        &KeycloakRole {
                            role_id,
                            client_id: None,
                            name: role.name.clone(),
                            description: role.description.clone(),
                            attributes: role.attributes.clone(),
                        },
                    )
                    .await?;
                if created {
                    undo.created_roles.push(role_id);
                    summary.roles += 1;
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
            }

            // Import OAuth clients.
            for (client, validated) in plan.clients.iter().zip(validated_clients) {
                let (secret_hash, sealed_secret, secret_expires_at) = match &client.issued {
                    Some(issued) => (
                        Some(issued.hash.clone()),
                        issued.sealed.clone(),
                        issued.expires_at,
                    ),
                    None => (
                        match &client.secret {
                            Some(secret) => Some(hash_client_secret(secret)?),
                            None => None,
                        },
                        None,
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
                oidc.set_client_policy(&client.client_id, &client.policy, None)
                    .await?;
                kc.set_client_extras(&client.client_id, &Value::Object(client.extras.clone()))
                    .await?;
                if !kc
                    .set_keycloak_client_id(org_id, &client.keycloak_client_id, &client.client_id)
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
            }

            // Import users via SCIM store.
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
                // A password comes after the second factors: the user never signs in
                // without them. An account that exists was refused one anyway.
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
                    required_actions: Vec::new(),
                };
                // Snapshot an existing member's standing before SCIM linking
                // so a rollback restores their exact prior role and suspension.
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
                                Some(item) => Some((
                                    existing.user_id,
                                    membership_from(&item)?.role,
                                    item.opt_time("suspended_at")?,
                                )),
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
                match scim.create_user(org_id, &write).await {
                    Ok(created) => {
                        if created.account_created {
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
                        } else {
                            let (prior_role, prior_suspended_at) = match prior_member {
                                Some((uid, role, suspended_at)) if uid == created.user_id => {
                                    (role, suspended_at)
                                }
                                _ => {
                                    return Err(Error::Database(
                                        "linked existing member without prior standing snapshot"
                                            .to_string(),
                                    ));
                                }
                            };
                            undo.linked_users.push(LinkedUserUndo {
                                user_id: created.user_id,
                                user_name_key: key,
                                prior_role,
                                prior_suspended_at,
                            });
                            summary.users_linked += 1;
                        }
                    }
                    Err(e) => {
                        // If `create_user` linked an existing member and then
                        // failed while adjusting role/suspension (e.g. a
                        // concurrent owner-count race), register it for undo so
                        // rollback unlinks the SCIM item and restores standing.
                        if let Some((uid, prior_role, prior_suspended_at)) = prior_member {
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
                }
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
