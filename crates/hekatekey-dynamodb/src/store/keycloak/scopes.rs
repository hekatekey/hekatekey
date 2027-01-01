use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use hekatekey_core::Error;
use hekatekey_identity::keycloak_storage::{
    BuiltinScope, ClientScopeRow, MapperContainer, MapperWrite, RoleName, ScopeMappings,
    TokenConfiguration, TokenScope,
};
use hekatekey_identity::oauth_client::{looks_like_client_id, ClientMetadata};
use hekatekey_identity::protocol_mapper::{check_count, validate, ProtocolMapper, MAX_MAPPERS};
use hekatekey_identity::role::{normalize_role, Role};
use uuid::Uuid;

use super::super::oauth_client::{client_key, policy_key};
use super::super::saml::sp_entity_sentinel;
use super::super::{
    from_json, in_live_org, lost_race, now, opt_from_json, org_key, org_pk, query_org, to_json,
    MAX_RACES,
};
use super::DynamoKeycloakStore;
use crate::item::{Item, REVISION};
use crate::key::{hashed, Key};
use crate::tx::{backoff, Expr, Tx, MAX_ACTIONS};
use crate::unique::Unique;

pub(super) fn scope_key(org_id: Uuid, scope_id: Uuid) -> Key {
    Key::new(org_pk(org_id), format!("KC#SCOPE#{scope_id}"))
}

fn scope_pointer_key(scope_id: Uuid) -> Key {
    Key::meta(format!("KCSCOPE#{scope_id}"))
}

fn seeded_key(org_id: Uuid) -> Key {
    Key::new(org_pk(org_id), "KC#SCOPES_SEEDED")
}

fn default_scope_key(org_id: Uuid, scope_id: Uuid) -> Key {
    Key::new(org_pk(org_id), format!("KC#DEFAULT_SCOPE#{scope_id}"))
}

fn client_link_prefix(client_id: &str) -> String {
    format!("KC#CLIENT_SCOPE#{}#SCOPE#", hashed(&[client_id]))
}

fn client_link_key(org_id: Uuid, client_id: &str, scope_id: Uuid) -> Key {
    Key::new(
        org_pk(org_id),
        format!("{}{scope_id}", client_link_prefix(client_id)),
    )
}

fn container_identity(container: &MapperContainer) -> (&'static str, String) {
    match container {
        MapperContainer::Scope(scope_id) => ("scope", scope_id.to_string()),
        MapperContainer::Client(client_id) => ("client", client_id.clone()),
    }
}

fn mapper_prefix(container: &MapperContainer) -> String {
    let (kind, id) = container_identity(container);
    format!("KC#MAP#{}#N#", hashed(&[kind, &id]))
}

fn mapper_container_key(org_id: Uuid, container: &MapperContainer) -> Key {
    match container {
        MapperContainer::Scope(scope_id) => scope_key(org_id, *scope_id),
        MapperContainer::Client(client_id) => client_key(client_id),
    }
}

fn scope_mapping_prefix(container: &MapperContainer) -> String {
    let (kind, id) = container_identity(container);
    format!("KC#SCOPEMAP#{}#", hashed(&[kind, &id]))
}

fn role_scope_mapping_key(org_id: Uuid, container: &MapperContainer, role_id: Uuid) -> Key {
    Key::new(
        org_pk(org_id),
        format!("{}R#{role_id}", scope_mapping_prefix(container)),
    )
}

fn membership_scope_mapping_key(org_id: Uuid, container: &MapperContainer, role: Role) -> Key {
    Key::new(
        org_pk(org_id),
        format!("{}M#{}", scope_mapping_prefix(container), role.as_str()),
    )
}

fn mapper_key(org_id: Uuid, container: &MapperContainer, name: &str) -> Key {
    Key::new(
        org_pk(org_id),
        format!("{}{}", mapper_prefix(container), hashed(&[name])),
    )
}

fn scope_item(scope: &ClientScopeRow, org_id: Uuid) -> Result<Item, Error> {
    Ok(
        Item::new(scope_key(org_id, scope.scope_id), "keycloak_client_scope")
            .with("org_id", org_id)
            .with("scope_id", scope.scope_id)
            .with("name", scope.name.as_str())
            .with("representation", &scope.representation)
            .with("created_at", now())
            .with("mg", 1_i64),
    )
}

fn scope_from(item: &Item) -> Result<ClientScopeRow, Error> {
    Ok(ClientScopeRow {
        scope_id: item.uuid("scope_id")?,
        name: item.str("name")?.to_string(),
        representation: item.json("representation")?,
    })
}

fn scope_name<'a>(value: &'a [&'a str; 2]) -> Unique<'a> {
    Unique {
        kind: "KC_SCOPE_NAME",
        value,
    }
}

fn keycloak_client_name<'a>(value: &'a [&'a str; 2]) -> Unique<'a> {
    Unique {
        kind: "KC_CLIENT_NAME",
        value,
    }
}

fn no_scope(scope_id: Uuid) -> Error {
    Error::not_found("ClientScope", scope_id.to_string())
}

fn no_client(client_id: &str) -> Error {
    Error::not_found("Client", client_id.to_string())
}

fn no_container(container: &MapperContainer) -> Error {
    match container {
        MapperContainer::Scope(scope_id) => no_scope(*scope_id),
        MapperContainer::Client(client_id) => no_client(client_id),
    }
}

fn validate_mappers(mappers: &[ProtocolMapper]) -> Result<(), Error> {
    check_count(mappers.len()).map_err(Error::bad_request)?;
    let mut names = HashSet::new();
    let mut ids = HashSet::new();
    for mapper in mappers {
        if mapper.protocol == hekatekey_identity::saml::keycloak::PROTOCOL {
            if mapper.name.trim().is_empty()
                || !hekatekey_identity::saml::keycloak::SUPPORTED_SAML_MAPPERS
                    .contains(&mapper.protocol_mapper.as_str())
            {
                return Err(Error::bad_request("invalid SAML protocol mapper"));
            }
        } else {
            validate(mapper).map_err(Error::bad_request)?;
        }
        if !names.insert(&mapper.name) || !ids.insert(mapper.id) {
            return Err(Error::bad_request(
                "protocol mapper names and ids must be unique in a container",
            ));
        }
    }
    Ok(())
}

fn mapper_item(
    org_id: Uuid,
    container: &MapperContainer,
    mapper: &ProtocolMapper,
    generation: i64,
) -> Result<Item, Error> {
    let (kind, container_id) = container_identity(container);
    Ok(Item::new(
        mapper_key(org_id, container, &mapper.name),
        "keycloak_protocol_mapper",
    )
    .with("org_id", org_id)
    .with("container_kind", kind)
    .with("container_id", container_id)
    .with("mg", generation)
    .with("mapper", &to_json(mapper)?))
}

fn mapper_from(item: &Item) -> Result<ProtocolMapper, Error> {
    from_json(item, "mapper")
}

pub(super) fn bump() -> Expr {
    Expr::new("SET v = v + :one").value(":one", 1)
}

impl DynamoKeycloakStore {
    pub async fn client_scopes(&self, org_id: Uuid) -> Result<Vec<ClientScopeRow>, Error> {
        let items = query_org(&self.table, org_id, "KC#SCOPE#").await?;
        let mut scopes = items
            .iter()
            .map(scope_from)
            .collect::<Result<Vec<_>, _>>()?;
        scopes.sort_by(|a, b| {
            a.name
                .cmp(&b.name)
                .then_with(|| a.scope_id.cmp(&b.scope_id))
        });
        Ok(scopes)
    }

    pub async fn create_client_scope(
        &self,
        org_id: Uuid,
        scope: &ClientScopeRow,
        mappers: &[ProtocolMapper],
    ) -> Result<bool, Error> {
        validate_mappers(mappers)?;
        let owner = scope.scope_id.to_string();
        let org = org_id.to_string();
        let value = [org.as_str(), scope.name.as_str()];
        let unique = scope_name(&value);
        let mut tx = Tx::new();
        let scope_put = tx.put(
            &self.table,
            scope_item(scope, org_id)?,
            Some(Expr::absent()),
        );
        let name = unique.claim(&self.table, &mut tx, &owner);
        let pointer = tx.put(
            &self.table,
            Item::new(scope_pointer_key(scope.scope_id), "keycloak_scope_pointer")
                .with("org_id", org_id),
            Some(Expr::absent()),
        );
        tx.check(&self.table, org_key(org_id), Expr::live());
        let container = MapperContainer::Scope(scope.scope_id);
        for mapper in mappers {
            tx.put(
                &self.table,
                mapper_item(org_id, &container, mapper, 1)?,
                Some(Expr::absent()),
            );
        }
        match self.table.commit(tx).await {
            Ok(()) => Ok(true),
            Err(e) if e.failed_at(scope_put) || e.failed_at(name) || e.failed_at(pointer) => {
                Ok(false)
            }
            Err(e) => Err(e.unexpected("create Keycloak client scope")),
        }
    }

    pub async fn update_client_scope(
        &self,
        org_id: Uuid,
        scope: &ClientScopeRow,
    ) -> Result<bool, Error> {
        for attempt in 0..MAX_RACES {
            let current = in_live_org(
                &self.table,
                self.table.get(scope_key(org_id, scope.scope_id)).await?,
            )
            .await?;
            let Some(current) = current else {
                return Ok(false);
            };
            let previous = scope_from(&current)?;
            let revision = current.revision()?;
            let generation = current.opt_int("mg")?.unwrap_or(0);
            let item = scope_item(scope, org_id)?
                .with(REVISION, revision + 1)
                .with("mg", generation);
            let item = match current.opt_time("created_at")? {
                Some(created_at) => item.with("created_at", created_at),
                None => item,
            };
            let owner = scope.scope_id.to_string();
            let org = org_id.to_string();
            let old_value = [org.as_str(), previous.name.as_str()];
            let new_value = [org.as_str(), scope.name.as_str()];
            let old_unique = scope_name(&old_value);
            let new_unique = scope_name(&new_value);
            let mut tx = Tx::new();
            let put = tx.put(&self.table, item, Some(Expr::at_revision(revision)));
            let mut claim = None;
            if previous.name != scope.name {
                claim = Some(new_unique.claim(&self.table, &mut tx, &owner));
                old_unique.release(&self.table, &mut tx, &owner);
            }
            tx.check(&self.table, org_key(org_id), Expr::live());
            match self.table.commit(tx).await {
                Ok(()) => return Ok(true),
                Err(e) if claim.is_some_and(|index| e.failed_at(index)) => return Ok(false),
                Err(e) if e.failed_at(put) => backoff(attempt).await,
                Err(e) => return Err(e.unexpected("update Keycloak client scope")),
            }
        }
        Err(lost_race("Keycloak client scope"))
    }

    pub async fn client_scope_in_use(&self, scope_id: Uuid) -> Result<bool, Error> {
        let Some(pointer) = self.table.get(scope_pointer_key(scope_id)).await? else {
            return Ok(false);
        };
        let org_id = pointer.uuid("org_id")?;
        if in_live_org(
            &self.table,
            self.table.get(scope_key(org_id, scope_id)).await?,
        )
        .await?
        .is_none()
        {
            return Ok(false);
        }
        let links = query_org(&self.table, org_id, "KC#CLIENT_SCOPE#").await?;
        for link in links {
            if link.uuid("scope_id")? == scope_id {
                return Ok(true);
            }
        }
        Ok(false)
    }

    pub async fn delete_client_scope(&self, org_id: Uuid, scope_id: Uuid) -> Result<(), Error> {
        for attempt in 0..MAX_RACES {
            let current = in_live_org(
                &self.table,
                self.table.get(scope_key(org_id, scope_id)).await?,
            )
            .await?;
            let Some(current) = current else {
                return Ok(());
            };
            let scope = scope_from(&current)?;
            let container = MapperContainer::Scope(scope_id);
            let mut mappers = query_org(&self.table, org_id, &mapper_prefix(&container)).await?;
            mappers
                .extend(query_org(&self.table, org_id, &scope_mapping_prefix(&container)).await?);
            let links = query_org(&self.table, org_id, "KC#CLIENT_SCOPE#").await?;
            let links: Vec<_> = links
                .into_iter()
                .filter(|link| link.opt_uuid("scope_id").ok().flatten() == Some(scope_id))
                .collect();
            let default = self.table.get(default_scope_key(org_id, scope_id)).await?;
            let actions = mappers.len() + links.len() + usize::from(default.is_some()) + 6;
            if actions > MAX_ACTIONS {
                return Err(Error::Database(
                    "Keycloak client scope has too many dependent items for one deletion".into(),
                ));
            }
            let owner = scope_id.to_string();
            let org = org_id.to_string();
            let value = [org.as_str(), scope.name.as_str()];
            let unique = scope_name(&value);
            let mut tx = Tx::new();
            let deleted = tx.delete(
                &self.table,
                scope_key(org_id, scope_id),
                Some(Expr::at_revision(current.revision()?)),
            );
            unique.release(&self.table, &mut tx, &owner);
            tx.delete(&self.table, scope_pointer_key(scope_id), None);
            tx.delete(&self.table, default_scope_key(org_id, scope_id), None);
            for mapper in mappers {
                tx.delete(&self.table, mapper.key()?, None);
            }
            for link in links {
                tx.delete(&self.table, link.key()?, None);
            }
            match self.table.commit(tx).await {
                Ok(()) => return Ok(()),
                Err(e) if e.failed_at(deleted) => backoff(attempt).await,
                Err(e) => return Err(e.unexpected("delete Keycloak client scope")),
            }
        }
        Err(lost_race("delete Keycloak client scope"))
    }

    pub async fn realm_default_scopes(&self, org_id: Uuid) -> Result<Vec<(Uuid, bool)>, Error> {
        let items = query_org(&self.table, org_id, "KC#DEFAULT_SCOPE#").await?;
        let mut scopes = items
            .iter()
            .map(|item| Ok((item.uuid("scope_id")?, item.flag("optional")?)))
            .collect::<Result<Vec<_>, Error>>()?;
        scopes.sort_unstable();
        Ok(scopes)
    }

    pub async fn set_realm_default_scope(
        &self,
        org_id: Uuid,
        scope_id: Uuid,
        optional: bool,
    ) -> Result<(), Error> {
        let mut tx = Tx::new();
        tx.check(&self.table, org_key(org_id), Expr::live());
        let scope = tx.update(
            &self.table,
            scope_key(org_id, scope_id),
            bump(),
            Some(Expr::live()),
        );
        let item = Item::new(
            default_scope_key(org_id, scope_id),
            "keycloak_realm_default_scope",
        )
        .with("org_id", org_id)
        .with("scope_id", scope_id)
        .with("optional", optional);
        tx.put(&self.table, item, None);
        match self.table.commit(tx).await {
            Ok(()) => Ok(()),
            Err(e) if e.failed_at(scope) => Err(no_scope(scope_id)),
            Err(e) => Err(e.unexpected("set Keycloak realm default scope")),
        }
    }

    pub async fn remove_realm_default_scope(
        &self,
        org_id: Uuid,
        scope_id: Uuid,
        optional: bool,
    ) -> Result<(), Error> {
        let condition = Expr::new("optional = :optional").value(":optional", optional);
        let mut tx = Tx::new();
        tx.delete(
            &self.table,
            default_scope_key(org_id, scope_id),
            Some(condition),
        );
        match self.table.commit(tx).await {
            Ok(()) | Err(crate::TxError::Condition(_)) => Ok(()),
            Err(e) => Err(e.unexpected("remove Keycloak realm default scope")),
        }
    }
}

fn client_link_item(org_id: Uuid, client_id: &str, scope_id: Uuid, optional: bool) -> Item {
    Item::new(
        client_link_key(org_id, client_id, scope_id),
        "keycloak_client_scope_link",
    )
    .with("org_id", org_id)
    .with("client_id", client_id)
    .with("scope_id", scope_id)
    .with("optional", optional)
}

impl DynamoKeycloakStore {
    async fn live_client(&self, org_id: Uuid, client_id: &str) -> Result<Option<Item>, Error> {
        let client = self.table.get(client_key(client_id)).await?;
        if client
            .as_ref()
            .is_none_or(|item| item.opt_uuid("org_id").ok().flatten() != Some(org_id))
        {
            return Ok(None);
        }
        in_live_org(&self.table, client).await
    }

    pub async fn client_scope_links(
        &self,
        org_id: Uuid,
        client_id: &str,
    ) -> Result<Vec<(Uuid, bool)>, Error> {
        for attempt in 0..MAX_RACES {
            let Some(client) = self.live_client(org_id, client_id).await? else {
                return Ok(Vec::new());
            };
            if !client.flag("client_scopes_initialized")? {
                let defaults = self.realm_default_scopes(org_id).await?;
                let oidc_ids: HashSet<Uuid> = self
                    .client_scopes(org_id)
                    .await?
                    .into_iter()
                    .filter(|s| {
                        hekatekey_identity::keycloak_representation::scope::protocol_of(s)
                            == hekatekey_identity::protocol_mapper::OPENID_CONNECT
                    })
                    .map(|s| s.scope_id)
                    .collect();
                let mut tx = Tx::new();
                let initialize =
                    Expr::new("SET v = v + :one, client_scopes_initialized = :initialized")
                        .value(":one", 1)
                        .value(":initialized", true);
                let changed = tx.update(
                    &self.table,
                    client_key(client_id),
                    initialize,
                    Some(Expr::at_revision(client.revision()?)),
                );
                for (scope_id, optional) in defaults {
                    if oidc_ids.contains(&scope_id) {
                        tx.put(
                            &self.table,
                            client_link_item(org_id, client_id, scope_id, optional),
                            Some(Expr::absent()),
                        );
                    }
                }
                match self.table.commit(tx).await {
                    Ok(()) => {}
                    Err(e) if e.failed_at(changed) => {
                        backoff(attempt).await;
                        continue;
                    }
                    Err(e) => return Err(e.unexpected("initialize Keycloak client scopes")),
                }
            }
            let items = query_org(&self.table, org_id, &client_link_prefix(client_id)).await?;
            let mut links = items
                .iter()
                .map(|item| Ok((item.uuid("scope_id")?, item.flag("optional")?)))
                .collect::<Result<Vec<_>, Error>>()?;
            links.sort_unstable();
            return Ok(links);
        }
        Err(lost_race("Keycloak client scope links"))
    }

    pub async fn set_client_scope_link(
        &self,
        client_id: &str,
        scope_id: Uuid,
        optional: bool,
    ) -> Result<(), Error> {
        for attempt in 0..MAX_RACES {
            let Some(client) = self.table.get(client_key(client_id)).await? else {
                return Err(no_client(client_id));
            };
            let org_id = client.uuid("org_id")?;
            if self.live_client(org_id, client_id).await?.is_none() {
                return Err(no_client(client_id));
            }
            let Some(scope) = in_live_org(
                &self.table,
                self.table.get(scope_key(org_id, scope_id)).await?,
            )
            .await?
            else {
                return Err(no_scope(scope_id));
            };
            let mut tx = Tx::new();
            tx.update(
                &self.table,
                client_key(client_id),
                bump(),
                Some(Expr::at_revision(client.revision()?)),
            );
            tx.update(
                &self.table,
                scope_key(org_id, scope_id),
                bump(),
                Some(Expr::at_revision(scope.revision()?)),
            );
            tx.put(
                &self.table,
                client_link_item(org_id, client_id, scope_id, optional),
                None,
            );
            match self.table.commit(tx).await {
                Ok(()) => return Ok(()),
                Err(crate::TxError::Condition(_)) => backoff(attempt).await,
                Err(e) => return Err(e.unexpected("set Keycloak client scope link")),
            }
        }
        Err(lost_race("Keycloak client scope link"))
    }

    pub async fn set_client_scope_links(
        &self,
        client_id: &str,
        links: &[(Uuid, bool)],
    ) -> Result<(), Error> {
        for attempt in 0..MAX_RACES {
            let Some(client) = self.table.get(client_key(client_id)).await? else {
                return Err(no_client(client_id));
            };
            let org_id = client.uuid("org_id")?;
            if self.live_client(org_id, client_id).await?.is_none() {
                return Err(no_client(client_id));
            }
            let old_items = query_org(&self.table, org_id, &client_link_prefix(client_id)).await?;
            let mut old = HashMap::new();
            for link in old_items {
                old.insert(
                    link.uuid("scope_id")?,
                    (link.key()?, link.flag("optional")?),
                );
            }
            let mut kept = HashMap::new();
            for &(scope_id, optional) in links {
                if in_live_org(
                    &self.table,
                    self.table.get(scope_key(org_id, scope_id)).await?,
                )
                .await?
                .is_some()
                {
                    kept.insert(scope_id, optional);
                }
            }
            if old.len() + kept.len() + 1 > MAX_ACTIONS {
                return Err(Error::Database(
                    "too many Keycloak client scope links for one replacement".into(),
                ));
            }
            let mut tx = Tx::new();
            let initialize =
                Expr::new("SET v = v + :one, client_scopes_initialized = :initialized")
                    .value(":one", 1)
                    .value(":initialized", true);
            let changed = tx.update(
                &self.table,
                client_key(client_id),
                initialize,
                Some(Expr::at_revision(client.revision()?)),
            );
            for (scope_id, optional) in kept {
                if old
                    .remove(&scope_id)
                    .is_some_and(|(_, previous)| previous == optional)
                {
                    continue;
                }
                tx.put(
                    &self.table,
                    client_link_item(org_id, client_id, scope_id, optional),
                    None,
                );
            }
            for (_, (key, _)) in old {
                tx.delete(&self.table, key, None);
            }
            match self.table.commit(tx).await {
                Ok(()) => return Ok(()),
                Err(e) if e.failed_at(changed) => backoff(attempt).await,
                Err(e) => return Err(e.unexpected("replace Keycloak client scope links")),
            }
        }
        Err(lost_race("Keycloak client scope links"))
    }

    pub async fn remove_client_scope_link(
        &self,
        client_id: &str,
        scope_id: Uuid,
        optional: bool,
    ) -> Result<(), Error> {
        let Some(client) = self.table.get(client_key(client_id)).await? else {
            return Ok(());
        };
        let org_id = client.uuid("org_id")?;
        let condition = Expr::new("optional = :optional").value(":optional", optional);
        let mut tx = Tx::new();
        tx.delete(
            &self.table,
            client_link_key(org_id, client_id, scope_id),
            Some(condition),
        );
        match self.table.commit(tx).await {
            Ok(()) | Err(crate::TxError::Condition(_)) => Ok(()),
            Err(e) => Err(e.unexpected("remove Keycloak client scope link")),
        }
    }

    pub(crate) async fn mark_client_scopes_seeded(&self, org_id: Uuid) -> Result<(), Error> {
        let mut tx = Tx::new();
        tx.check(&self.table, org_key(org_id), Expr::live());
        tx.put(
            &self.table,
            Item::new(seeded_key(org_id), "keycloak_scopes_seeded").with("done", true),
            None,
        );
        self.table
            .commit(tx)
            .await
            .map_err(|e| e.unexpected("mark Keycloak client scopes seeded"))
    }

    pub async fn seed_client_scopes(
        &self,
        org_id: Uuid,
        builtins: &[BuiltinScope],
    ) -> Result<(), Error> {
        for attempt in 0..MAX_RACES {
            if self
                .table
                .get(seeded_key(org_id))
                .await?
                .is_some_and(|item| item.flag("done").unwrap_or(false))
            {
                return Ok(());
            }
            let existing = self.client_scopes(org_id).await?;
            let mut tx = Tx::new();
            tx.check(&self.table, org_key(org_id), Expr::live());
            tx.put(
                &self.table,
                Item::new(seeded_key(org_id), "keycloak_scopes_seeded").with("done", true),
                None,
            );
            for builtin in builtins {
                let current = existing.iter().find(|scope| scope.name == builtin.name);
                let scope = current.cloned().unwrap_or_else(|| ClientScopeRow {
                    scope_id: Uuid::now_v7(),
                    name: builtin.name.to_string(),
                    representation: builtin.representation.clone(),
                });
                if current.is_none() {
                    let owner = scope.scope_id.to_string();
                    let org = org_id.to_string();
                    let value = [org.as_str(), scope.name.as_str()];
                    let unique = scope_name(&value);
                    tx.put(
                        &self.table,
                        scope_item(&scope, org_id)?,
                        Some(Expr::absent()),
                    );
                    unique.claim(&self.table, &mut tx, &owner);
                    tx.put(
                        &self.table,
                        Item::new(scope_pointer_key(scope.scope_id), "keycloak_scope_pointer")
                            .with("org_id", org_id),
                        Some(Expr::absent()),
                    );
                    if let Some(optional) = builtin.optional {
                        let item = Item::new(
                            default_scope_key(org_id, scope.scope_id),
                            "keycloak_realm_default_scope",
                        )
                        .with("org_id", org_id)
                        .with("scope_id", scope.scope_id)
                        .with("optional", optional);
                        tx.put(&self.table, item, None);
                    }
                }
                let container = MapperContainer::Scope(scope.scope_id);
                let generation = if current.is_some() {
                    let item = self
                        .table
                        .get(scope_key(org_id, scope.scope_id))
                        .await?
                        .ok_or_else(|| no_scope(scope.scope_id))?;
                    item.opt_int("mg")?.unwrap_or(0)
                } else {
                    1
                };
                let stored = query_org(&self.table, org_id, &mapper_prefix(&container)).await?;
                let names: HashSet<String> = stored
                    .iter()
                    .filter(|item| item.opt_int("mg").ok().flatten() == Some(generation))
                    .map(|item| Ok(mapper_from(item)?.name))
                    .collect::<Result<_, Error>>()?;
                let missing: Vec<_> = builtin
                    .mappers
                    .iter()
                    .filter(|mapper| !names.contains(&mapper.name))
                    .collect();
                validate_mappers(&missing.iter().map(|m| (*m).clone()).collect::<Vec<_>>())?;
                if current.is_some() && !missing.is_empty() {
                    tx.update(
                        &self.table,
                        scope_key(org_id, scope.scope_id),
                        bump(),
                        Some(Expr::live()),
                    );
                }
                for mapper in missing {
                    tx.put(
                        &self.table,
                        mapper_item(org_id, &container, mapper, generation)?,
                        Some(Expr::absent()),
                    );
                }
            }
            if tx.len() > MAX_ACTIONS {
                return Err(Error::Database(
                    "too many built-in Keycloak scopes for one transaction".into(),
                ));
            }
            match self.table.commit(tx).await {
                Ok(()) => return Ok(()),
                Err(crate::TxError::Condition(_)) => backoff(attempt).await,
                Err(e) => return Err(e.unexpected("seed Keycloak client scopes")),
            }
        }
        Err(lost_race("seed Keycloak client scopes"))
    }

    async fn container_item(
        &self,
        org_id: Uuid,
        container: &MapperContainer,
    ) -> Result<Option<Item>, Error> {
        match container {
            MapperContainer::Scope(scope_id) => {
                in_live_org(
                    &self.table,
                    self.table.get(scope_key(org_id, *scope_id)).await?,
                )
                .await
            }
            MapperContainer::Client(client_id) => self.live_client(org_id, client_id).await,
        }
    }

    pub async fn protocol_mappers(
        &self,
        org_id: Uuid,
        container: &MapperContainer,
    ) -> Result<Vec<ProtocolMapper>, Error> {
        let Some(item) = self.container_item(org_id, container).await? else {
            return Ok(Vec::new());
        };
        let generation = item.opt_int("mg")?.unwrap_or(0);
        let items = query_org(&self.table, org_id, &mapper_prefix(container)).await?;
        let mut mappers = Vec::new();
        for item in items {
            if item.int("mg")? == generation {
                mappers.push(mapper_from(&item)?);
            }
        }
        mappers.sort_by(|a, b| a.name.cmp(&b.name).then_with(|| a.id.cmp(&b.id)));
        Ok(mappers)
    }

    pub async fn all_protocol_mappers(
        &self,
        org_id: Uuid,
    ) -> Result<HashMap<MapperContainer, Vec<ProtocolMapper>>, Error> {
        let items = query_org(&self.table, org_id, "KC#MAP#").await?;
        let mut containers = HashSet::new();
        for item in items {
            let id = item.str("container_id")?;
            let container =
                match item.str("container_kind")? {
                    "scope" => MapperContainer::Scope(Uuid::parse_str(id).map_err(|_| {
                        Error::Database("malformed Keycloak mapper scope id".into())
                    })?),
                    "client" => MapperContainer::Client(id.to_string()),
                    _ => return Err(Error::Database("unknown Keycloak mapper container".into())),
                };
            containers.insert(container);
        }
        let mut all = HashMap::new();
        for container in containers {
            let mappers = self.protocol_mappers(org_id, &container).await?;
            if !mappers.is_empty() {
                all.insert(container, mappers);
            }
        }
        Ok(all)
    }
}

impl DynamoKeycloakStore {
    async fn mapper_state(
        &self,
        org_id: Uuid,
        container: &MapperContainer,
    ) -> Result<Option<(Item, i64, Vec<(Item, ProtocolMapper)>)>, Error> {
        let Some(container_item) = self.container_item(org_id, container).await? else {
            return Ok(None);
        };
        let generation = container_item.opt_int("mg")?.unwrap_or(0);
        let items = query_org(&self.table, org_id, &mapper_prefix(container)).await?;
        let mut mappers = Vec::new();
        for item in items {
            if item.int("mg")? == generation {
                let mapper = mapper_from(&item)?;
                mappers.push((item, mapper));
            }
        }
        Ok(Some((container_item, generation, mappers)))
    }

    pub async fn add_protocol_mappers(
        &self,
        org_id: Uuid,
        container: &MapperContainer,
        mappers: &[ProtocolMapper],
    ) -> Result<MapperWrite, Error> {
        validate_mappers(mappers)?;
        for attempt in 0..MAX_RACES {
            let Some((container_item, generation, existing)) =
                self.mapper_state(org_id, container).await?
            else {
                return Ok(MapperWrite::Missing);
            };
            let names: HashSet<_> = existing.iter().map(|(_, mapper)| &mapper.name).collect();
            if mappers.iter().any(|mapper| names.contains(&mapper.name)) {
                return Ok(MapperWrite::NameTaken);
            }
            if existing.len() + mappers.len() > MAX_MAPPERS {
                return Ok(MapperWrite::TooMany);
            }
            let mut tx = Tx::new();
            let changed = tx.update(
                &self.table,
                mapper_container_key(org_id, container),
                bump(),
                Some(Expr::at_revision(container_item.revision()?)),
            );
            for mapper in mappers {
                tx.put(
                    &self.table,
                    mapper_item(org_id, container, mapper, generation)?,
                    None,
                );
            }
            match self.table.commit(tx).await {
                Ok(()) => return Ok(MapperWrite::Written),
                Err(e) if e.failed_at(changed) => backoff(attempt).await,
                Err(crate::TxError::Condition(_)) => backoff(attempt).await,
                Err(e) => return Err(e.unexpected("add Keycloak protocol mappers")),
            }
        }
        Err(lost_race("add Keycloak protocol mappers"))
    }

    pub async fn update_protocol_mapper(
        &self,
        org_id: Uuid,
        container: &MapperContainer,
        mapper: &ProtocolMapper,
    ) -> Result<MapperWrite, Error> {
        validate_mappers(std::slice::from_ref(mapper))?;
        for attempt in 0..MAX_RACES {
            let Some((container_item, generation, existing)) =
                self.mapper_state(org_id, container).await?
            else {
                return Ok(MapperWrite::Missing);
            };
            let Some((old_item, old_mapper)) =
                existing.iter().find(|(_, current)| current.id == mapper.id)
            else {
                return Ok(MapperWrite::Missing);
            };
            if existing
                .iter()
                .any(|(_, current)| current.id != mapper.id && current.name == mapper.name)
            {
                return Ok(MapperWrite::NameTaken);
            }
            let mut tx = Tx::new();
            let changed = tx.update(
                &self.table,
                mapper_container_key(org_id, container),
                bump(),
                Some(Expr::at_revision(container_item.revision()?)),
            );
            if old_mapper.name != mapper.name {
                tx.delete(&self.table, old_item.key()?, None);
            }
            tx.put(
                &self.table,
                mapper_item(org_id, container, mapper, generation)?,
                None,
            );
            match self.table.commit(tx).await {
                Ok(()) => return Ok(MapperWrite::Written),
                Err(e) if e.failed_at(changed) => backoff(attempt).await,
                Err(crate::TxError::Condition(_)) => backoff(attempt).await,
                Err(e) => return Err(e.unexpected("update Keycloak protocol mapper")),
            }
        }
        Err(lost_race("update Keycloak protocol mapper"))
    }

    pub async fn delete_protocol_mapper(
        &self,
        org_id: Uuid,
        container: &MapperContainer,
        mapper_id: Uuid,
    ) -> Result<bool, Error> {
        for attempt in 0..MAX_RACES {
            let Some((container_item, _, existing)) = self.mapper_state(org_id, container).await?
            else {
                return Ok(false);
            };
            let Some((old_item, _)) = existing.iter().find(|(_, mapper)| mapper.id == mapper_id)
            else {
                return Ok(false);
            };
            let mut tx = Tx::new();
            let changed = tx.update(
                &self.table,
                mapper_container_key(org_id, container),
                bump(),
                Some(Expr::at_revision(container_item.revision()?)),
            );
            tx.delete(&self.table, old_item.key()?, None);
            match self.table.commit(tx).await {
                Ok(()) => return Ok(true),
                Err(e) if e.failed_at(changed) => backoff(attempt).await,
                Err(crate::TxError::Condition(_)) => backoff(attempt).await,
                Err(e) => return Err(e.unexpected("delete Keycloak protocol mapper")),
            }
        }
        Err(lost_race("delete Keycloak protocol mapper"))
    }

    pub async fn replace_protocol_mappers(
        &self,
        org_id: Uuid,
        container: &MapperContainer,
        mappers: &[ProtocolMapper],
    ) -> Result<(), Error> {
        validate_mappers(mappers)?;
        for attempt in 0..MAX_RACES {
            let Some((container_item, generation, existing)) =
                self.mapper_state(org_id, container).await?
            else {
                return Err(no_container(container));
            };
            let mut next = Vec::new();
            let mut ids = HashSet::new();
            for mapper in mappers {
                let mut mapper = mapper.clone();
                if let Some((_, old)) = existing
                    .iter()
                    .find(|(_, old)| old.name == mapper.name && old.protocol == mapper.protocol)
                {
                    mapper.id = old.id;
                }
                if !ids.insert(mapper.id) {
                    mapper.id = Uuid::now_v7();
                    ids.insert(mapper.id);
                }
                next.push(mapper);
            }
            let next_generation = generation + 1;
            let rotate = Expr::new("SET v = v + :one, mg = if_not_exists(mg, :zero) + :one")
                .value(":one", 1)
                .value(":zero", 0_i64);
            let mut tx = Tx::new();
            let changed = tx.update(
                &self.table,
                mapper_container_key(org_id, container),
                rotate,
                Some(Expr::at_revision(container_item.revision()?)),
            );
            for mapper in &next {
                tx.put(
                    &self.table,
                    mapper_item(org_id, container, mapper, next_generation)?,
                    None,
                );
            }
            match self.table.commit(tx).await {
                Ok(()) => {
                    let stored = query_org(&self.table, org_id, &mapper_prefix(container)).await?;
                    let stale: Vec<Key> = stored
                        .into_iter()
                        .filter(|item| {
                            item.opt_int("mg")
                                .ok()
                                .flatten()
                                .is_some_and(|mg| mg + 1 < next_generation)
                        })
                        .map(|item| item.key())
                        .collect::<Result<_, Error>>()?;
                    let _ = self.table.delete_many(&stale).await;
                    return Ok(());
                }
                Err(e) if e.failed_at(changed) => backoff(attempt).await,
                Err(crate::TxError::Condition(_)) => backoff(attempt).await,
                Err(e) => return Err(e.unexpected("replace Keycloak protocol mappers")),
            }
        }
        Err(lost_race("replace Keycloak protocol mappers"))
    }
}

impl DynamoKeycloakStore {
    async fn realm_client_items(&self, org_id: Uuid) -> Result<Vec<Item>, Error> {
        let pointers = query_org(&self.table, org_id, "CLIENT#").await?;
        let keys = pointers
            .iter()
            .map(|pointer| Ok(client_key(pointer.str("client_id")?)))
            .collect::<Result<Vec<_>, Error>>()?;
        Ok(self
            .table
            .get_many(&keys)
            .await?
            .into_iter()
            .flatten()
            .collect())
    }

    pub async fn hekatekey_client_id(
        &self,
        org_id: Uuid,
        keycloak_client_id: &str,
    ) -> Result<Option<String>, Error> {
        let org = org_id.to_string();
        let value = [org.as_str(), keycloak_client_id];
        let unique = keycloak_client_name(&value);
        if let Some(owner) = unique.owner(&self.table).await? {
            let client = self.live_client(org_id, &owner).await?;
            if client.as_ref().is_some_and(|item| {
                item.opt_str("keycloak_client_id").ok().flatten() == Some(keycloak_client_id)
            }) {
                return Ok(Some(owner));
            }
            return Ok(None);
        }
        let client = self.live_client(org_id, keycloak_client_id).await?;
        if client.is_some_and(|item| {
            item.opt_str("keycloak_client_id")
                .ok()
                .flatten()
                .unwrap_or(keycloak_client_id)
                == keycloak_client_id
        }) {
            return Ok(Some(keycloak_client_id.to_string()));
        }
        Ok(None)
    }

    pub async fn keycloak_client_ids(
        &self,
        org_id: Uuid,
    ) -> Result<HashMap<String, String>, Error> {
        let mut ids = HashMap::new();
        for item in self.realm_client_items(org_id).await? {
            if let Some(name) = item.opt_str("keycloak_client_id")? {
                ids.insert(item.str("client_id")?.to_string(), name.to_string());
            }
        }
        Ok(ids)
    }

    /// OAuth clients that exist and are enabled. An absent `disabled` flag is
    /// enabled. A role of anyone else is left out of the token
    /// (`RoleResolveUtil.addToToken`).
    pub async fn enabled_client_ids(&self, org_id: Uuid) -> Result<HashSet<String>, Error> {
        let mut ids = HashSet::new();
        for item in self.realm_client_items(org_id).await? {
            if !item.flag("disabled")? {
                ids.insert(item.str("client_id")?.to_string());
            }
        }
        Ok(ids)
    }

    pub async fn keycloak_client_id(
        &self,
        org_id: Uuid,
        client_id: &str,
    ) -> Result<Option<String>, Error> {
        let Some(client) = self.live_client(org_id, client_id).await? else {
            return Ok(None);
        };
        Ok(client.opt_str("keycloak_client_id")?.map(str::to_string))
    }

    pub async fn set_keycloak_client_id(
        &self,
        org_id: Uuid,
        keycloak_client_id: &str,
        client_id: &str,
    ) -> Result<bool, Error> {
        for attempt in 0..MAX_RACES {
            let Some(client) = self.live_client(org_id, client_id).await? else {
                return Err(no_client(client_id));
            };
            let previous = client.opt_str("keycloak_client_id")?;
            if previous == Some(keycloak_client_id) {
                return Ok(true);
            }
            let org = org_id.to_string();
            let new_value = [org.as_str(), keycloak_client_id];
            let new_name = keycloak_client_name(&new_value);
            let saml_entity = sp_entity_sentinel(&new_value);
            let old_value = [org.as_str(), previous.unwrap_or(client_id)];
            let old_name = keycloak_client_name(&old_value);
            let other_item = if keycloak_client_id != client_id {
                let item = self.table.get(client_key(keycloak_client_id)).await?;
                if let Some(other) = &item {
                    if other.opt_uuid("org_id")? == Some(org_id) {
                        let other_kc = other.opt_str("keycloak_client_id")?;
                        if other_kc.is_none() || other_kc == Some(keycloak_client_id) {
                            return Ok(false);
                        }
                    }
                }
                Some(item)
            } else {
                None
            };
            let update =
                Expr::new("SET v = v + :one, keycloak_client_id = :name, updated_at = :now")
                    .value(":one", 1)
                    .value(":name", keycloak_client_id)
                    .value(":now", now());
            let mut tx = Tx::new();
            let changed = tx.update(
                &self.table,
                client_key(client_id),
                update,
                Some(Expr::at_revision(client.revision()?)),
            );
            let claim = if keycloak_client_id != client_id {
                new_name.claim(&self.table, &mut tx, client_id)
            } else {
                // Even when renaming back to this client's own internal id,
                // refuse if another client currently holds the alias sentinel.
                new_name.check_absent(&self.table, &mut tx)
            };
            let saml_check = saml_entity.check_absent(&self.table, &mut tx);
            let other_check = match other_item {
                Some(None) => Some(tx.check(
                    &self.table,
                    client_key(keycloak_client_id),
                    Expr::absent(),
                )),
                Some(Some(other)) if other.opt_uuid("org_id")? != Some(org_id) => Some(tx.check(
                    &self.table,
                    client_key(keycloak_client_id),
                    Expr::new("attribute_not_exists(pk) OR org_id <> :org").value(":org", org_id),
                )),
                Some(Some(_)) => Some(tx.check(
                    &self.table,
                    client_key(keycloak_client_id),
                    Expr::new(
                        "attribute_not_exists(pk) OR (attribute_exists(keycloak_client_id) AND keycloak_client_id <> :target)",
                    )
                    .value(":target", keycloak_client_id),
                )),
                None => None,
            };
            if previous.is_some_and(|old| old != client_id) {
                old_name.release(&self.table, &mut tx, client_id);
            }
            match self.table.commit(tx).await {
                Ok(()) => return Ok(true),
                Err(e) if e.failed_at(claim) || e.failed_at(saml_check) => return Ok(false),
                Err(e)
                    if e.failed_at(changed) || other_check.is_some_and(|idx| e.failed_at(idx)) =>
                {
                    backoff(attempt).await
                }
                Err(e) => return Err(e.unexpected("set Keycloak client id")),
            }
        }
        Err(lost_race("Keycloak client id"))
    }

    pub async fn token_configuration(
        &self,
        org_id: Uuid,
        client_id: &str,
    ) -> Result<TokenConfiguration, Error> {
        let client = self.table.get(client_key(client_id)).await?;
        let client = in_live_org(&self.table, client).await?;
        let of_realm = client
            .as_ref()
            .is_some_and(|item| item.opt_uuid("org_id").ok().flatten() == Some(org_id));
        let links = match &client {
            Some(item) if of_realm && item.flag("client_scopes_initialized")? => {
                let items = query_org(&self.table, org_id, &client_link_prefix(client_id)).await?;
                items
                    .iter()
                    .map(|item| Ok((item.uuid("scope_id")?, item.flag("optional")?)))
                    .collect::<Result<BTreeMap<_, _>, Error>>()?
            }
            _ => self
                .realm_default_scopes(org_id)
                .await?
                .into_iter()
                .collect(),
        };

        let mut scopes = Vec::new();
        for (scope_id, optional) in links {
            let Some(item) = in_live_org(
                &self.table,
                self.table.get(scope_key(org_id, scope_id)).await?,
            )
            .await?
            else {
                continue;
            };
            let scope = scope_from(&item)?;
            if hekatekey_identity::keycloak_representation::scope::protocol_of(&scope)
                != hekatekey_identity::protocol_mapper::OPENID_CONNECT
            {
                continue;
            }
            let mut representation = scope.representation;
            let attributes = match representation["attributes"].take() {
                serde_json::Value::Object(attributes) => attributes,
                _ => serde_json::Map::new(),
            };
            let container = MapperContainer::Scope(scope_id);
            scopes.push(TokenScope {
                scope_id,
                name: scope.name,
                optional,
                attributes,
                mappers: self.protocol_mappers(org_id, &container).await?,
                roles: self
                    .role_names_for_container(org_id, &container, None)
                    .await?,
                api: false,
            });
        }
        scopes.sort_by(|a, b| a.name.cmp(&b.name));
        let own_container = MapperContainer::Client(client_id.to_string());
        let own_mappers = self.protocol_mappers(org_id, &own_container).await?;
        let named: BTreeSet<String> = scopes
            .iter()
            .flat_map(|scope| &scope.mappers)
            .chain(&own_mappers)
            .filter_map(|mapper| mapper.config.get("included.client.audience"))
            .cloned()
            .collect();
        let realm_clients = self.realm_client_items(org_id).await?;
        let mut known_audiences = Vec::new();
        for name in named {
            // `disabled` is absent until the client is turned off.
            if realm_clients.iter().any(|item| {
                let id = item.str("client_id").unwrap_or_default();
                let called = item
                    .opt_str("keycloak_client_id")
                    .ok()
                    .flatten()
                    .unwrap_or(id);
                called == name && !item.flag("disabled").unwrap_or(true)
            }) {
                known_audiences.push(name);
            }
        }

        let seeded = self
            .table
            .get(seeded_key(org_id))
            .await?
            .is_some_and(|item| item.flag("done").unwrap_or(false));
        let default_roles = in_live_org(
            &self.table,
            self.table
                .get(super::role_key(
                    org_id,
                    hekatekey_identity::keycloak_default_roles::default_role_id(org_id),
                ))
                .await?,
        )
        .await?
        .is_some();
        let extras = client
            .as_ref()
            .map(|item| item.opt_json("extras"))
            .transpose()?
            .flatten();
        let restricted = extras.is_some_and(|extras| match &extras["fullScopeAllowed"] {
            serde_json::Value::Bool(allowed) => !allowed,
            serde_json::Value::String(allowed) => allowed.eq_ignore_ascii_case("false"),
            _ => false,
        });
        let (
            stored_name,
            redirect_uris,
            use_lightweight_access_token,
            allow_userinfo_with_lightweight_access_token,
        ) = match &client {
            Some(item) => {
                let metadata: ClientMetadata = from_json(item, "metadata")?;
                (
                    item.opt_str("keycloak_client_id")?.filter(|_| of_realm),
                    metadata.redirect_uris,
                    metadata.use_lightweight_access_token.unwrap_or(false),
                    metadata
                        .allow_userinfo_with_lightweight_access_token
                        .unwrap_or(false),
                )
            }
            None => (None, Vec::new(), false, false),
        };
        let name = stored_name
            .filter(|name| !looks_like_client_id(name))
            .unwrap_or(client_id);
        let roles = if restricted {
            self.role_names_for_container(org_id, &own_container, Some(client_id))
                .await?
        } else {
            Vec::new()
        };
        let policy = self.table.get(policy_key(client_id)).await?;
        let web_origins: Vec<String> = policy
            .as_ref()
            .and_then(|item| opt_from_json(item, "web_origins").transpose())
            .transpose()?
            .unwrap_or_default();
        let first_party = policy
            .as_ref()
            .map(|item| item.opt_bool("first_party"))
            .transpose()?
            .flatten()
            .unwrap_or(false);
        Ok(TokenConfiguration {
            seeded,
            default_roles,
            client_id: name.to_string(),
            scopes,
            mappers: own_mappers,
            restricted,
            roles,
            redirect_uris,
            web_origins,
            asks_consent: !first_party,
            known_audiences,
            use_lightweight_access_token,
            allow_userinfo_with_lightweight_access_token,
        })
    }
}

impl DynamoKeycloakStore {
    pub async fn scope_mappings(
        &self,
        org_id: Uuid,
        container: &MapperContainer,
    ) -> Result<ScopeMappings, Error> {
        let items = query_org(&self.table, org_id, &scope_mapping_prefix(container)).await?;
        let mut mappings = ScopeMappings::default();
        for item in items {
            mappings.roles.extend(item.opt_uuid("role_id")?);
            if let Some(role) = item.opt_str("membership_role")? {
                mappings.membership.push(normalize_role(role));
            }
        }
        mappings.roles.sort_unstable();
        mappings.roles.dedup();
        mappings.membership.sort_by_key(|role| role.as_str());
        mappings.membership.dedup();
        Ok(mappings)
    }

    pub async fn change_scope_mappings(
        &self,
        org_id: Uuid,
        container: &MapperContainer,
        mappings: &ScopeMappings,
        add: bool,
    ) -> Result<(), Error> {
        if mappings.roles.is_empty() && mappings.membership.is_empty() {
            return Ok(());
        }
        for attempt in 0..MAX_RACES {
            let Some(container_item) = self.container_item(org_id, container).await? else {
                return if add {
                    Err(no_container(container))
                } else {
                    Ok(())
                };
            };
            let mut wanted = HashMap::new();
            for &role_id in &mappings.roles {
                if add
                    && in_live_org(
                        &self.table,
                        self.table.get(super::role_key(org_id, role_id)).await?,
                    )
                    .await?
                    .is_none()
                {
                    continue;
                }
                let key = role_scope_mapping_key(org_id, container, role_id);
                let item = Item::new(key.clone(), "keycloak_scope_mapping")
                    .with("org_id", org_id)
                    .with("role_id", role_id);
                wanted.insert(key, item);
            }
            for &role in &mappings.membership {
                let key = membership_scope_mapping_key(org_id, container, role);
                let item = Item::new(key.clone(), "keycloak_scope_mapping")
                    .with("org_id", org_id)
                    .with("membership_role", role.as_str());
                wanted.insert(key, item);
            }
            if wanted.len() + 1 > MAX_ACTIONS {
                return Err(Error::Database(
                    "too many Keycloak scope mappings for one transaction".into(),
                ));
            }
            let mut tx = Tx::new();
            let changed = tx.update(
                &self.table,
                mapper_container_key(org_id, container),
                bump(),
                Some(Expr::at_revision(container_item.revision()?)),
            );
            for (key, item) in wanted {
                if add {
                    tx.put(&self.table, item, None);
                } else {
                    tx.delete(&self.table, key, None);
                }
            }
            match self.table.commit(tx).await {
                Ok(()) => return Ok(()),
                Err(e) if e.failed_at(changed) => backoff(attempt).await,
                Err(crate::TxError::Condition(_)) => backoff(attempt).await,
                Err(e) => return Err(e.unexpected("change Keycloak scope mappings")),
            }
        }
        Err(lost_race("Keycloak scope mappings"))
    }

    async fn role_names_for_container(
        &self,
        org_id: Uuid,
        container: &MapperContainer,
        own_client: Option<&str>,
    ) -> Result<Vec<RoleName>, Error> {
        let mappings = self.scope_mappings(org_id, container).await?;
        let all = self.all_roles(org_id).await?;
        let edges = self.composite_edges(org_id).await?;
        let mut expanded: HashSet<Uuid> = mappings.roles.iter().copied().collect();
        if let Some(client_id) = own_client {
            expanded.extend(
                all.iter()
                    .filter(|role| role.client_id.as_deref() == Some(client_id))
                    .map(|role| role.role_id),
            );
        }
        let mut queue: Vec<Uuid> = expanded.iter().copied().collect();
        while let Some(parent) = queue.pop() {
            for (_, child) in edges.iter().filter(|(candidate, _)| *candidate == parent) {
                if expanded.insert(*child) {
                    queue.push(*child);
                }
            }
        }
        let mut client_names = self.keycloak_client_ids(org_id).await?;
        let has_saml_role = all.iter().any(|r| {
            expanded.contains(&r.role_id)
                && r.client_id
                    .as_deref()
                    .is_some_and(|c| c.starts_with("saml:"))
        });
        if has_saml_role {
            for item in query_org(&self.table, org_id, "SAMLSP#").await? {
                let sp_id = item.uuid("client_id")?;
                let entity_id = item.str("entity_id")?.to_string();
                client_names.insert(format!("saml:{sp_id}"), entity_id);
            }
        }
        let mut realm: Vec<String> = mappings
            .membership
            .iter()
            .map(|role| role.as_str().to_string())
            .collect();
        let mut clients: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for role in all.iter().filter(|role| expanded.contains(&role.role_id)) {
            match &role.client_id {
                None => realm.push(role.name.clone()),
                Some(client_id) => {
                    let name = client_names.get(client_id).unwrap_or(client_id);
                    clients
                        .entry(name.clone())
                        .or_default()
                        .push(role.name.clone());
                }
            }
        }
        realm.sort();
        realm.dedup();
        let mut named: Vec<RoleName> = realm
            .into_iter()
            .map(|name| RoleName { name, client: None })
            .collect();
        for (client, mut names) in clients {
            names.sort();
            names.dedup();
            named.extend(names.into_iter().map(|name| RoleName {
                name,
                client: Some(client.clone()),
            }));
        }
        Ok(named)
    }

    pub async fn client_extras(&self, client_id: &str) -> Result<Option<serde_json::Value>, Error> {
        let client = in_live_org(&self.table, self.table.get(client_key(client_id)).await?).await?;
        match client {
            Some(item) => item.opt_json("extras"),
            None => Ok(None),
        }
    }

    pub(crate) async fn snapshot_client_scope_links(
        &self,
        org_id: Uuid,
        client_id: &str,
    ) -> Result<Vec<Item>, Error> {
        query_org(&self.table, org_id, &client_link_prefix(client_id)).await
    }

    pub(crate) async fn restore_client_scope_links(
        &self,
        org_id: Uuid,
        client_id: &str,
        prior: Vec<Item>,
    ) -> Result<(), Error> {
        let current = query_org(&self.table, org_id, &client_link_prefix(client_id)).await?;
        let prior_keys: HashSet<Key> = prior
            .iter()
            .map(Item::key)
            .collect::<Result<HashSet<_>, _>>()?;
        let stale: Vec<Key> = current
            .iter()
            .map(Item::key)
            .collect::<Result<Vec<_>, _>>()?
            .into_iter()
            .filter(|key| !prior_keys.contains(key))
            .collect();
        if !stale.is_empty() {
            self.table.delete_many(&stale).await?;
        }
        for item in prior {
            self.table.put(item, None).await?;
        }
        Ok(())
    }

    pub(crate) async fn snapshot_client_mappers(
        &self,
        org_id: Uuid,
        client_id: &str,
    ) -> Result<Vec<Item>, Error> {
        query_org(
            &self.table,
            org_id,
            &mapper_prefix(&MapperContainer::Client(client_id.to_string())),
        )
        .await
    }

    pub(crate) async fn restore_client_mappers(
        &self,
        org_id: Uuid,
        client_id: &str,
        prior: Vec<Item>,
    ) -> Result<(), Error> {
        let container = MapperContainer::Client(client_id.to_string());
        let current = query_org(&self.table, org_id, &mapper_prefix(&container)).await?;
        let prior_keys: HashSet<Key> = prior
            .iter()
            .map(Item::key)
            .collect::<Result<HashSet<_>, _>>()?;
        let stale: Vec<Key> = current
            .iter()
            .map(Item::key)
            .collect::<Result<Vec<_>, _>>()?
            .into_iter()
            .filter(|key| !prior_keys.contains(key))
            .collect();
        if !stale.is_empty() {
            self.table.delete_many(&stale).await?;
        }
        for item in prior {
            self.table.put(item, None).await?;
        }
        Ok(())
    }

    pub async fn set_client_extras(
        &self,
        client_id: &str,
        extras: &serde_json::Value,
    ) -> Result<(), Error> {
        let update = Expr::new("SET extras = :extras, updated_at = :now, v = v + :one")
            .value(":extras", extras)
            .value(":now", now())
            .value(":one", 1);
        let mut tx = Tx::new();
        let changed = tx.update(
            &self.table,
            client_key(client_id),
            update,
            Some(Expr::live()),
        );
        match self.table.commit(tx).await {
            Ok(()) => Ok(()),
            Err(e) if e.failed_at(changed) => Err(no_client(client_id)),
            Err(e) => Err(e.unexpected("set Keycloak client extras")),
        }
    }
}
