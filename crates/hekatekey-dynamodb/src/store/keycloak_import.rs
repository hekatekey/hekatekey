//! Keycloak realm importer (`KeycloakImporter`) for DynamoDB, enabling
//! `POST /admin/realms` realm creation and realm-level imports on DynamoDB and
//! AWS Lambda.

use std::collections::HashMap;

use async_trait::async_trait;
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
use hekatekey_identity::scim::precis::user_name_key;
use hekatekey_identity::scim::store::{AccountEmail, ScimStore, UserWrite};
use hekatekey_identity::storage::{OidcStore, SettingsScope, SettingsStore};
use hekatekey_identity::webauthn::WebAuthnStore;
use serde_json::{Map, Value};
use uuid::Uuid;

use super::admin::DynamoAdminStore;
use super::credential::DynamoCredentialStore;
use super::group::DynamoGroupStore;
use super::keycloak::DynamoKeycloakStore;
use super::mfa;
use super::oauth_client::DynamoOAuthClientStore;
use super::oidc::DynamoOidcStore;
use super::org::DynamoOrganizationStore;
use super::scim::DynamoScimStore;
use super::settings::DynamoSettingsStore;
use super::webauthn::DynamoWebAuthnStore;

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

impl DynamoKeycloakImporter {
    /// Give the account an import just created the second factors of `user`.
    async fn second_factors(
        &self,
        (org_id, user_id): (Uuid, Uuid),
        user: &PlannedUser,
        seeds: &TotpSeeds,
        summary: &mut ImportSummary,
    ) -> Result<(), Error> {
        let subject = format!("user:{}", user.username);
        let hashes = &user.recovery_code_hashes;
        match (second_factor_of(user)?, seeds) {
            (None, _) => {}
            (Some(own), TotpSeeds::Sealed(keeper)) => {
                let secret = (keeper.seal(user_id, &own.secret_base32)?, own.confirmed);
                let ids = (org_id, user_id);
                let imported = mfa::insert_imported(&self.table, ids, secret, hashes).await?;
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
                Ok(_) => done.imported += 1,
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

        // Nothing here undoes what was written, so what a new realm must have
        // whole, and what would fail halfway, is looked at first.
        if let (false, TotpSeeds::Sealed(keeper)) = (run.dry_run, &run.totp_seeds) {
            for user in &plan.users {
                if let Some(own) = second_factor_of(user)? {
                    keeper.seal(Uuid::nil(), &own.secret_base32)?;
                }
            }
        }
        if run.new_realm.is_some() {
            let passkeys = DynamoWebAuthnStore::new(self.table.clone());
            for user in &plan.users {
                for passkey in &user.passkeys {
                    let id = &passkey.credential_id;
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

        // Validate every client's metadata before creating the organization or
        // persisting any item, so a rejected client never leaves partial state.
        let mut validated_clients = Vec::with_capacity(plan.clients.len());
        for client in &plan.clients {
            match validate_metadata(client.metadata.clone(), policy) {
                Ok(m) => validated_clients.push(m),
                Err(e) => {
                    return Ok(refused_finding(
                        &client.keycloak_client_id,
                        format!("client metadata rejected: {}", e.description),
                    ));
                }
            }
        }

        // Resolve or create the target organization (realm).
        let org_id = if let Some(new_realm) = &run.new_realm {
            if oidc.organization_by_slug(&plan.slug).await?.is_some() {
                return Ok(refused_finding(
                    &plan.slug,
                    format!("realm `{}` already exists", plan.slug),
                ));
            }
            if !run.dry_run {
                let org_name = if plan.display_name.trim().is_empty() {
                    &plan.slug
                } else {
                    &plan.display_name
                };
                orgs.create_organization_with_id(new_realm.org_id, org_name)
                    .await?;
                oidc.set_organization_slug(new_realm.org_id, Some(&plan.slug))
                    .await?;
                if let Some(creator) = new_realm.created_by {
                    let _ = orgs
                        .add_member(new_realm.org_id, creator, Role::Owner, MemberStatus::Active)
                        .await;
                }
                if !new_realm.enabled {
                    admin
                        .set_organization_suspended(new_realm.org_id, true)
                        .await?;
                }
                if let Some(nb) = new_realm.tokens_not_before {
                    admin
                        .set_tokens_not_before(new_realm.org_id, Some(nb))
                        .await?;
                }
                settings
                    .put(
                        SettingsScope::Organization(new_realm.org_id),
                        &new_realm.settings,
                        new_realm.created_by,
                    )
                    .await?;
                kc.set_realm_document(new_realm.org_id, &new_realm.document)
                    .await?;
                if let Some(mail) = &new_realm.mail_server {
                    kc.set_realm_mail_server(new_realm.org_id, Some(mail))
                        .await?;
                }
            }
            summary.organization_created = true;
            new_realm.org_id
        } else if let Some(partial) = &run.partial {
            partial.org_id
        } else if let Some((existing_id, _)) = oidc.organization_by_slug(&plan.slug).await? {
            existing_id
        } else {
            let new_id = Uuid::now_v7();
            if !run.dry_run {
                let org_name = if plan.display_name.trim().is_empty() {
                    &plan.slug
                } else {
                    &plan.display_name
                };
                orgs.create_organization_with_id(new_id, org_name).await?;
                oidc.set_organization_slug(new_id, Some(&plan.slug)).await?;
            }
            summary.organization_created = true;
            new_id
        };

        summary.org_id = org_id;
        if run.dry_run {
            return Ok(summary);
        }

        // Import realm roles.
        for role in &plan.roles {
            if role.client.is_some() {
                continue;
            }
            let created = kc
                .create_role(
                    org_id,
                    &KeycloakRole {
                        role_id: Uuid::now_v7(),
                        client_id: None,
                        name: role.name.clone(),
                        description: role.description.clone(),
                        attributes: role.attributes.clone(),
                    },
                )
                .await?;
            if created {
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
            if let Ok(created) = groups.create_group(org_id, &group.name, parent).await {
                group_ids.insert(group.path.clone(), created.group_id);
                summary.groups += 1;
            }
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
            let stored = async {
                oidc.set_client_policy(&client.client_id, &client.policy, None)
                    .await?;
                kc.set_client_extras(&client.client_id, &Value::Object(client.extras.clone()))
                    .await?;
                if !kc
                    .set_keycloak_client_id(org_id, &client.keycloak_client_id, &client.client_id)
                    .await?
                {
                    return Err(Error::Validation {
                        field: String::new(),
                        message: format!(
                            "client {} already exists in the organization under another Hekatekey id",
                            client.keycloak_client_id
                        ),
                    });
                }
                Ok::<_, Error>(())
            };
            if let Err(e) = stored.await {
                if let Err(undo) = clients.delete(&client.client_id).await {
                    tracing::error!(
                        client_id = %client.client_id,
                        error = %undo,
                        "failed to roll back partially imported client"
                    );
                }
                return Err(e);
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
            let key = user_name_key(&user.username).unwrap_or_else(|| user.username.to_lowercase());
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
                user_name_key: key,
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
            match scim.create_user(org_id, &write).await {
                Ok(created) => {
                    if created.account_created {
                        summary.users_created += 1;
                        let ids = (org_id, created.user_id);
                        let stored = async {
                            self.second_factors(ids, user, &run.totp_seeds, &mut summary)
                                .await?;
                            if let Some(hash) = held_back {
                                credentials
                                    .set_password_hash(created.user_id, hash, 0, None)
                                    .await?;
                            }
                            Ok::<_, Error>(())
                        };
                        if let Err(e) = stored.await {
                            if let Err(undo) = scim.delete_user(org_id, created.user_id).await {
                                tracing::error!(
                                    user_id = %created.user_id, error = %undo,
                                    "a user without its credentials was left"
                                );
                            }
                            return Err(e);
                        }
                    } else {
                        summary.users_linked += 1;
                    }
                }
                Err(e) => {
                    return Ok(refused_finding(&user.username, e.to_string()));
                }
            }
        }

        Ok(summary)
    }
}
