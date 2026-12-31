//! Keycloak realm importer (`KeycloakImporter`) for DynamoDB, enabling
//! `POST /admin/realms` realm creation and realm-level imports on DynamoDB and
//! AWS Lambda.

use std::collections::HashMap;

use async_trait::async_trait;
use hekatekey_core::Error;
use hekatekey_identity::admin::UserAdminStore;
use hekatekey_identity::client::hash_client_secret;
use hekatekey_identity::group::GroupStore;
use hekatekey_identity::keycloak_import::{
    Finding, ImportPlan, ImportRun, ImportSummary, KeycloakImporter, Severity,
};
use hekatekey_identity::keycloak_storage::KeycloakRole;
use hekatekey_identity::oauth_client::{
    validate_metadata, ClientSource, NewOAuthClient, OAuthClientStore, RegistrationPolicy,
};
use hekatekey_identity::org_store::OrganizationStore;
use hekatekey_identity::role::{MemberStatus, Role};
use hekatekey_identity::scim::precis::user_name_key;
use hekatekey_identity::scim::store::{AccountEmail, ScimStore, UserWrite};
use hekatekey_identity::storage::{OidcStore, SettingsScope, SettingsStore};
use serde_json::{Map, Value};
use uuid::Uuid;

use super::admin::DynamoAdminStore;
use super::group::DynamoGroupStore;
use super::keycloak::DynamoKeycloakStore;
use super::oauth_client::DynamoOAuthClientStore;
use super::oidc::DynamoOidcStore;
use super::org::DynamoOrganizationStore;
use super::scim::DynamoScimStore;
use super::settings::DynamoSettingsStore;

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

        let mut summary = ImportSummary {
            dry_run: run.dry_run,
            ..ImportSummary::default()
        };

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
        for client in &plan.clients {
            let validated = match validate_metadata(client.metadata.clone(), policy) {
                Ok(m) => m,
                Err(e) => {
                    return Ok(refused_finding(
                        &client.keycloak_client_id,
                        format!("client metadata rejected: {}", e.description),
                    ));
                }
            };
            let secret_hash = match &client.secret {
                Some(secret) => Some(hash_client_secret(secret)?),
                None => None,
            };
            let new_client = NewOAuthClient {
                client_id: client.client_id.clone(),
                org_id,
                metadata: validated,
                source: ClientSource::Admin,
                secret_hash,
                sealed_secret: None,
                secret_expires_at: None,
                registration_token_hash: None,
                created_by: run.new_realm.as_ref().and_then(|r| r.created_by),
            };
            clients.create(new_client).await?;
            oidc.set_client_policy(&client.client_id, &client.policy, None)
                .await?;
            kc.set_keycloak_client_id(org_id, &client.client_id, &client.keycloak_client_id)
                .await?;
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
            let write = UserWrite {
                user_name: user.username.clone(),
                user_name_key: key,
                document: doc,
                domain: "default".to_string(),
                external_id: None,
                role: Some(user.role),
                active: Some(user.enabled),
                password_hash: user.password_hash.clone(),
                keep_passwords: 0,
                account_email: AccountEmail::Set(user.email.clone()),
                account_display_name: user.display_name.clone(),
                allow_existing_account: true,
                acting_as: Role::Owner,
                required_actions: Vec::new(),
            };
            match scim.create_user(org_id, &write).await {
                Ok(created) => {
                    if created.account_created {
                        summary.users_created += 1;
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
