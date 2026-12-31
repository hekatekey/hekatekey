use hekatekey_core::Error;
use hekatekey_identity::keycloak_default_roles::{
    default_role_id, default_role_names, description, CONTAINED, DEFAULT_ROLE_DESCRIPTION,
    OFFLINE_ACCESS,
};
use hekatekey_identity::keycloak_storage::{KeycloakRole, MapperContainer, ScopeMappings};
use serde_json::json;
use uuid::Uuid;

use super::super::{live, org_key, org_pk};
use super::DynamoKeycloakStore;
use crate::item::Item;
use crate::key::Key;
use crate::tx::{Expr, Tx};

fn seeded_key(org_id: Uuid) -> Key {
    Key::new(org_pk(org_id), "KC#DEFAULT_ROLES_SEEDED")
}

fn role(name: &str, description: Option<String>) -> KeycloakRole {
    KeycloakRole {
        role_id: Uuid::now_v7(),
        client_id: None,
        name: name.to_string(),
        description,
        attributes: json!({}),
    }
}

impl DynamoKeycloakStore {
    pub async fn seed_default_roles(&self, org_id: Uuid) -> Result<(), Error> {
        if self
            .table
            .get(seeded_key(org_id))
            .await?
            .is_some_and(|item| item.flag("done").unwrap_or(false))
        {
            return Ok(());
        }
        let org = live(self.table.get(org_key(org_id)).await?)?
            .ok_or_else(|| Error::not_found("Organization", org_id.to_string()))?;
        let mut contained = Vec::new();
        let mut offline = None;
        for name in CONTAINED {
            let existing = self
                .roles(org_id, None)
                .await?
                .into_iter()
                .find(|role| role.name == name);
            let role = match existing {
                Some(role) => role,
                None => {
                    let new = role(name, Some(description(name)));
                    self.create_role(org_id, &new).await?;
                    self.roles(org_id, None)
                        .await?
                        .into_iter()
                        .find(|role| role.name == name)
                        .ok_or_else(|| {
                            Error::Database("default Keycloak role was not stored".into())
                        })?
                }
            };
            let is_parent = self
                .composite_edges(org_id)
                .await?
                .into_iter()
                .any(|(parent, _)| parent == role.role_id);
            if !is_parent {
                contained.push(role.role_id);
            }
            if name == OFFLINE_ACCESS {
                offline = Some(role.role_id);
            }
        }

        let default_id = default_role_id(org_id);
        if !self
            .all_roles(org_id)
            .await?
            .iter()
            .any(|role| role.role_id == default_id)
        {
            let realm = org
                .opt_str("slug")?
                .or_else(|| org.opt_str("name").ok().flatten())
                .map(str::to_string)
                .unwrap_or_else(|| org_id.to_string());
            for name in default_role_names(&realm).take(100) {
                let mut new = role(&name, Some(DEFAULT_ROLE_DESCRIPTION.to_string()));
                new.role_id = default_id;
                if self.create_role(org_id, &new).await? {
                    break;
                }
                if self
                    .all_roles(org_id)
                    .await?
                    .iter()
                    .any(|role| role.role_id == default_id)
                {
                    break;
                }
            }
        }
        if !self
            .all_roles(org_id)
            .await?
            .iter()
            .any(|role| role.role_id == default_id)
        {
            return Err(Error::Database(
                "could not name the default Keycloak role".into(),
            ));
        }
        for child in contained {
            self.add_composite(default_id, child).await?;
        }

        if let Some(role_id) = offline {
            if let Some(scope) = self
                .client_scopes(org_id)
                .await?
                .into_iter()
                .find(|scope| scope.name == OFFLINE_ACCESS)
            {
                let container = MapperContainer::Scope(scope.scope_id);
                if self
                    .scope_mappings(org_id, &container)
                    .await?
                    .roles
                    .is_empty()
                {
                    let mappings = ScopeMappings {
                        roles: vec![role_id],
                        membership: Vec::new(),
                    };
                    self.change_scope_mappings(org_id, &container, &mappings, true)
                        .await?;
                }
            }
        }
        let mut tx = Tx::new();
        tx.check(&self.table, org_key(org_id), Expr::live());
        tx.put(
            &self.table,
            Item::new(seeded_key(org_id), "keycloak_default_roles_seeded").with("done", true),
            None,
        );
        self.table
            .commit(tx)
            .await
            .map_err(|e| e.unexpected("seed Keycloak default roles"))
    }
}
