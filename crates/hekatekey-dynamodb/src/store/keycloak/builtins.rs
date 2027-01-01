use std::collections::HashSet;

use hekatekey_core::Error;
use hekatekey_identity::keycloak_admin_roles::{
    broker_client_id, realm_management_client_id, AdminRole, BROKER, READ_TOKEN, REALM_MANAGEMENT,
};
use hekatekey_identity::keycloak_storage::KeycloakRole;
use hekatekey_identity::oauth_client::{ClientMetadata, ClientSource, NewOAuthClient};
use serde_json::json;
use uuid::Uuid;

use super::super::oauth_client::client_key;
use super::super::DynamoOAuthClientStore;
use super::DynamoKeycloakStore;

impl DynamoKeycloakStore {
    async fn ensure_roles_client(&self, org_id: Uuid, name: &str) -> Result<String, Error> {
        if let Some(client_id) = self.hekatekey_client_id(org_id, name).await? {
            return Ok(client_id);
        }
        let client_id = match name {
            REALM_MANAGEMENT => realm_management_client_id(org_id),
            BROKER => broker_client_id(org_id),
            _ => return Err(Error::bad_request("unknown built-in Keycloak client")),
        };
        let existing = self.table.get(client_key(&client_id)).await?;
        if existing
            .as_ref()
            .is_some_and(|item| item.opt_uuid("org_id").ok().flatten() != Some(org_id))
        {
            return Err(Error::not_found("Client", client_id));
        }
        if existing.is_none() {
            let metadata = ClientMetadata::from_json(&json!({
                "client_name": format!("${{client_{name}}}"),
                "grant_types": [],
                "response_types": [],
                "token_endpoint_auth_method": "client_secret_basic"
            }))
            .map_err(|e| Error::Internal(format!("the {name} client: {}", e.description)))?;
            let created = DynamoOAuthClientStore::new(self.table.clone())
                .create_if_absent(NewOAuthClient {
                    client_id: client_id.clone(),
                    org_id,
                    metadata,
                    source: ClientSource::Admin,
                    secret_hash: None,
                    sealed_secret: None,
                    secret_expires_at: None,
                    registration_token_hash: None,
                    created_by: None,
                })
                .await?;
            if !created {
                // Another concurrent request created this built-in client first;
                // verify ownership before proceeding idempotently.
                let raced = self.table.get(client_key(&client_id)).await?;
                if raced
                    .as_ref()
                    .is_none_or(|item| item.opt_uuid("org_id").ok().flatten() != Some(org_id))
                {
                    return Err(Error::not_found("Client", client_id));
                }
            }
        }
        if !self
            .set_keycloak_client_id(org_id, name, &client_id)
            .await?
        {
            if let Some(owner) = self.hekatekey_client_id(org_id, name).await? {
                return Ok(owner);
            }
        }
        Ok(client_id)
    }

    pub async fn seed_realm_management(&self, org_id: Uuid) -> Result<(), Error> {
        let client_id = self.ensure_roles_client(org_id, REALM_MANAGEMENT).await?;
        let mut present = HashSet::new();
        for admin_role in AdminRole::ALL {
            let role_id = admin_role.id(org_id);
            let existing = self
                .all_roles(org_id)
                .await?
                .into_iter()
                .find(|role| role.role_id == role_id);
            if existing.is_some() {
                present.insert(role_id);
                continue;
            }
            let by_name = self
                .roles(org_id, Some(&client_id))
                .await?
                .into_iter()
                .find(|role| role.name == admin_role.name());
            if by_name.is_some() {
                continue;
            }
            let role = KeycloakRole {
                role_id,
                client_id: Some(client_id.clone()),
                name: admin_role.name().to_string(),
                description: Some(format!("${{role_{}}}", admin_role.name())),
                attributes: json!({}),
            };
            if self.create_role(org_id, &role).await?
                || self
                    .all_roles(org_id)
                    .await?
                    .into_iter()
                    .any(|stored| stored.role_id == role_id)
            {
                present.insert(role_id);
            }
        }
        for admin_role in AdminRole::ALL {
            let parent = admin_role.id(org_id);
            if !present.contains(&parent) {
                continue;
            }
            for child in admin_role.composites() {
                let child = child.id(org_id);
                if present.contains(&child) {
                    self.add_composite(parent, child).await?;
                }
            }
        }
        Ok(())
    }

    pub async fn seed_broker(&self, org_id: Uuid) -> Result<Uuid, Error> {
        let client_id = self.ensure_roles_client(org_id, BROKER).await?;
        if let Some(role) = self
            .roles(org_id, Some(&client_id))
            .await?
            .into_iter()
            .find(|role| role.name == READ_TOKEN)
        {
            return Ok(role.role_id);
        }
        let role = KeycloakRole {
            role_id: Uuid::now_v7(),
            client_id: Some(client_id.clone()),
            name: READ_TOKEN.to_string(),
            description: Some(format!("${{role_{READ_TOKEN}}}")),
            attributes: json!({}),
        };
        self.create_role(org_id, &role).await?;
        Ok(self
            .roles(org_id, Some(&client_id))
            .await?
            .into_iter()
            .find(|stored| stored.name == READ_TOKEN)
            .map(|role| role.role_id)
            .unwrap_or(role.role_id))
    }
}
