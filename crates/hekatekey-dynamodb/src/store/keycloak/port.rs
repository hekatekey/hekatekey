use std::collections::{HashMap, HashSet};

use async_trait::async_trait;
use hekatekey_core::Error;
use hekatekey_identity::keycloak_storage::{
    BuiltinScope, ClientRefreshPolicy, ClientScopeRow, CredentialDates, KeycloakRealm,
    KeycloakRole, KeycloakSession, KeycloakStore, MapperContainer, MapperWrite,
    RealmDocumentMutator, RealmMailServer, RoleClaims, RoleHolder, ScopeMappings, ServiceAccount,
    SessionPage, SessionQuery, TokenConfiguration,
};
use hekatekey_identity::protocol_mapper::{ProtocolMapper, Subject};
use hekatekey_identity::session::SessionRule;
use hekatekey_identity::session_lifetimes::ClientLifetimes;
use serde_json::Value;
use uuid::Uuid;

use super::super::{org::normalized, user_key, user_pk, MAX_RACES};
use super::DynamoKeycloakStore;
use crate::key::Key;
use crate::tx::{backoff, Expr, Tx};
use crate::unique::Unique;
use crate::work::{self, Job};

#[async_trait]
impl KeycloakStore for DynamoKeycloakStore {
    async fn hekatekey_client_id(
        &self,
        org_id: Uuid,
        keycloak_client_id: &str,
    ) -> Result<Option<String>, Error> {
        DynamoKeycloakStore::hekatekey_client_id(self, org_id, keycloak_client_id).await
    }

    async fn keycloak_client_ids(&self, org_id: Uuid) -> Result<HashMap<String, String>, Error> {
        DynamoKeycloakStore::keycloak_client_ids(self, org_id).await
    }

    async fn set_keycloak_client_id(
        &self,
        org_id: Uuid,
        keycloak_client_id: &str,
        client_id: &str,
    ) -> Result<bool, Error> {
        DynamoKeycloakStore::set_keycloak_client_id(self, org_id, keycloak_client_id, client_id)
            .await
    }

    async fn role_claims(&self, org_id: Uuid, user_id: Uuid) -> Result<RoleClaims, Error> {
        DynamoKeycloakStore::role_claims(self, org_id, user_id).await
    }

    async fn effective_roles(&self, org_id: Uuid, user_id: Uuid) -> Result<HashSet<Uuid>, Error> {
        DynamoKeycloakStore::effective_roles(self, org_id, user_id).await
    }

    async fn keycloak_client_id(
        &self,
        org_id: Uuid,
        client_id: &str,
    ) -> Result<Option<String>, Error> {
        DynamoKeycloakStore::keycloak_client_id(self, org_id, client_id).await
    }

    async fn group_paths(&self, org_id: Uuid, user_id: Uuid) -> Result<Vec<String>, Error> {
        DynamoKeycloakStore::group_paths(self, org_id, user_id).await
    }

    async fn client_origin_sources(
        &self,
        client_id: &str,
    ) -> Result<(Vec<String>, Vec<String>), Error> {
        DynamoKeycloakStore::client_origin_sources(self, client_id).await
    }

    async fn realm_document(&self, org_id: Uuid) -> Result<Value, Error> {
        DynamoKeycloakStore::realm_document(self, org_id).await
    }

    async fn set_realm_document(&self, org_id: Uuid, document: &Value) -> Result<(), Error> {
        DynamoKeycloakStore::set_realm_document(self, org_id, document).await
    }

    async fn update_realm_document(
        &self,
        org_id: Uuid,
        mutate: RealmDocumentMutator<'_>,
    ) -> Result<(), Error> {
        DynamoKeycloakStore::update_realm_document(self, org_id, mutate).await
    }

    async fn realm_mail_server(&self, org_id: Uuid) -> Result<Option<RealmMailServer>, Error> {
        DynamoKeycloakStore::realm_mail_server(self, org_id).await
    }

    async fn set_realm_mail_server(
        &self,
        org_id: Uuid,
        server: Option<&RealmMailServer>,
    ) -> Result<(), Error> {
        DynamoKeycloakStore::set_realm_mail_server(self, org_id, server).await
    }

    async fn seed_client_scopes(
        &self,
        org_id: Uuid,
        builtins: &[BuiltinScope],
    ) -> Result<(), Error> {
        DynamoKeycloakStore::seed_client_scopes(self, org_id, builtins).await
    }

    async fn client_scopes(&self, org_id: Uuid) -> Result<Vec<ClientScopeRow>, Error> {
        DynamoKeycloakStore::client_scopes(self, org_id).await
    }

    async fn create_client_scope(
        &self,
        org_id: Uuid,
        scope: &ClientScopeRow,
        mappers: &[ProtocolMapper],
    ) -> Result<bool, Error> {
        DynamoKeycloakStore::create_client_scope(self, org_id, scope, mappers).await
    }

    async fn update_client_scope(
        &self,
        org_id: Uuid,
        scope: &ClientScopeRow,
    ) -> Result<bool, Error> {
        DynamoKeycloakStore::update_client_scope(self, org_id, scope).await
    }

    async fn client_scope_in_use(&self, scope_id: Uuid) -> Result<bool, Error> {
        DynamoKeycloakStore::client_scope_in_use(self, scope_id).await
    }

    async fn delete_client_scope(&self, org_id: Uuid, scope_id: Uuid) -> Result<(), Error> {
        DynamoKeycloakStore::delete_client_scope(self, org_id, scope_id).await
    }

    async fn realm_default_scopes(&self, org_id: Uuid) -> Result<Vec<(Uuid, bool)>, Error> {
        DynamoKeycloakStore::realm_default_scopes(self, org_id).await
    }

    async fn set_realm_default_scope(
        &self,
        org_id: Uuid,
        scope_id: Uuid,
        optional: bool,
    ) -> Result<(), Error> {
        DynamoKeycloakStore::set_realm_default_scope(self, org_id, scope_id, optional).await
    }

    async fn remove_realm_default_scope(
        &self,
        org_id: Uuid,
        scope_id: Uuid,
        optional: bool,
    ) -> Result<(), Error> {
        DynamoKeycloakStore::remove_realm_default_scope(self, org_id, scope_id, optional).await
    }

    async fn client_scope_links(
        &self,
        org_id: Uuid,
        client_id: &str,
    ) -> Result<Vec<(Uuid, bool)>, Error> {
        DynamoKeycloakStore::client_scope_links(self, org_id, client_id).await
    }

    async fn set_client_scope_link(
        &self,
        client_id: &str,
        scope_id: Uuid,
        optional: bool,
    ) -> Result<(), Error> {
        DynamoKeycloakStore::set_client_scope_link(self, client_id, scope_id, optional).await
    }

    async fn set_client_scope_links(
        &self,
        client_id: &str,
        links: &[(Uuid, bool)],
    ) -> Result<(), Error> {
        DynamoKeycloakStore::set_client_scope_links(self, client_id, links).await
    }

    async fn remove_client_scope_link(
        &self,
        client_id: &str,
        scope_id: Uuid,
        optional: bool,
    ) -> Result<(), Error> {
        DynamoKeycloakStore::remove_client_scope_link(self, client_id, scope_id, optional).await
    }

    async fn all_protocol_mappers(
        &self,
        org_id: Uuid,
    ) -> Result<HashMap<MapperContainer, Vec<ProtocolMapper>>, Error> {
        DynamoKeycloakStore::all_protocol_mappers(self, org_id).await
    }

    async fn protocol_mappers(
        &self,
        org_id: Uuid,
        container: &MapperContainer,
    ) -> Result<Vec<ProtocolMapper>, Error> {
        DynamoKeycloakStore::protocol_mappers(self, org_id, container).await
    }

    async fn add_protocol_mappers(
        &self,
        org_id: Uuid,
        container: &MapperContainer,
        mappers: &[ProtocolMapper],
    ) -> Result<MapperWrite, Error> {
        DynamoKeycloakStore::add_protocol_mappers(self, org_id, container, mappers).await
    }

    async fn update_protocol_mapper(
        &self,
        org_id: Uuid,
        container: &MapperContainer,
        mapper: &ProtocolMapper,
    ) -> Result<MapperWrite, Error> {
        DynamoKeycloakStore::update_protocol_mapper(self, org_id, container, mapper).await
    }

    async fn delete_protocol_mapper(
        &self,
        org_id: Uuid,
        container: &MapperContainer,
        mapper_id: Uuid,
    ) -> Result<bool, Error> {
        DynamoKeycloakStore::delete_protocol_mapper(self, org_id, container, mapper_id).await
    }

    async fn replace_protocol_mappers(
        &self,
        org_id: Uuid,
        container: &MapperContainer,
        mappers: &[ProtocolMapper],
    ) -> Result<(), Error> {
        DynamoKeycloakStore::replace_protocol_mappers(self, org_id, container, mappers).await
    }

    async fn scope_mappings(
        &self,
        org_id: Uuid,
        container: &MapperContainer,
    ) -> Result<ScopeMappings, Error> {
        DynamoKeycloakStore::scope_mappings(self, org_id, container).await
    }

    async fn change_scope_mappings(
        &self,
        org_id: Uuid,
        container: &MapperContainer,
        mappings: &ScopeMappings,
        add: bool,
    ) -> Result<(), Error> {
        DynamoKeycloakStore::change_scope_mappings(self, org_id, container, mappings, add).await
    }

    async fn token_configuration(
        &self,
        org_id: Uuid,
        client_id: &str,
    ) -> Result<TokenConfiguration, Error> {
        DynamoKeycloakStore::token_configuration(self, org_id, client_id).await
    }

    async fn token_subject(
        &self,
        org_id: Uuid,
        user_id: Uuid,
    ) -> Result<Option<(Subject, RoleClaims)>, Error> {
        DynamoKeycloakStore::token_subject(self, org_id, user_id).await
    }

    async fn user_profile_config(&self, org_id: Uuid) -> Result<Option<Value>, Error> {
        DynamoKeycloakStore::user_profile_config(self, org_id).await
    }

    async fn set_user_profile_config(&self, org_id: Uuid, config: &Value) -> Result<(), Error> {
        DynamoKeycloakStore::set_user_profile_config(self, org_id, config).await
    }

    async fn roles(
        &self,
        org_id: Uuid,
        client_id: Option<&str>,
    ) -> Result<Vec<KeycloakRole>, Error> {
        DynamoKeycloakStore::roles(self, org_id, client_id).await
    }

    async fn all_roles(&self, org_id: Uuid) -> Result<Vec<KeycloakRole>, Error> {
        DynamoKeycloakStore::all_roles(self, org_id).await
    }

    async fn create_role(&self, org_id: Uuid, role: &KeycloakRole) -> Result<bool, Error> {
        DynamoKeycloakStore::create_role(self, org_id, role).await
    }

    async fn update_role(&self, org_id: Uuid, role: &KeycloakRole) -> Result<bool, Error> {
        DynamoKeycloakStore::update_role(self, org_id, role).await
    }

    async fn delete_role(&self, org_id: Uuid, role_id: Uuid) -> Result<(), Error> {
        DynamoKeycloakStore::delete_role(self, org_id, role_id).await
    }

    async fn roles_with_composites(&self, role_ids: &[Uuid]) -> Result<HashSet<Uuid>, Error> {
        DynamoKeycloakStore::roles_with_composites(self, role_ids).await
    }

    async fn composite_children(&self, parent: Uuid) -> Result<Vec<KeycloakRole>, Error> {
        DynamoKeycloakStore::composite_children(self, parent).await
    }

    async fn composite_edges(&self, org_id: Uuid) -> Result<Vec<(Uuid, Uuid)>, Error> {
        DynamoKeycloakStore::composite_edges(self, org_id).await
    }

    async fn add_composite(&self, parent: Uuid, child: Uuid) -> Result<(), Error> {
        DynamoKeycloakStore::add_composite(self, parent, child).await
    }

    async fn remove_composite(&self, parent: Uuid, child: Uuid) -> Result<(), Error> {
        DynamoKeycloakStore::remove_composite(self, parent, child).await
    }

    async fn held_roles(
        &self,
        org_id: Uuid,
        holder: RoleHolder,
    ) -> Result<Vec<KeycloakRole>, Error> {
        DynamoKeycloakStore::held_roles(self, org_id, holder).await
    }

    async fn set_role_mapping(
        &self,
        org_id: Uuid,
        holder: RoleHolder,
        role_id: Uuid,
        mapped: bool,
    ) -> Result<(), Error> {
        DynamoKeycloakStore::set_role_mapping(self, org_id, holder, role_id, mapped).await
    }

    async fn role_members(&self, org_id: Uuid, role_id: Uuid) -> Result<Vec<Uuid>, Error> {
        DynamoKeycloakStore::role_members(self, org_id, role_id).await
    }

    async fn realm(&self, org_id: Uuid) -> Result<Option<KeycloakRealm>, Error> {
        DynamoKeycloakStore::realm(self, org_id).await
    }

    async fn realms(&self) -> Result<Vec<KeycloakRealm>, Error> {
        DynamoKeycloakStore::realms(self).await
    }

    async fn owned_accounts(&self, org_id: Uuid) -> Result<Vec<Uuid>, Error> {
        DynamoKeycloakStore::owned_accounts(self, org_id).await
    }

    async fn delete_orphaned_accounts(&self, user_ids: &[Uuid]) -> Result<(), Error> {
        let mut unique_ids = HashSet::new();
        for user_id in user_ids.iter().copied().filter(|id| unique_ids.insert(*id)) {
            for attempt in 0..MAX_RACES {
                let Some(user) = self.table.get(user_key(user_id)).await? else {
                    break;
                };
                let organizations = self.table.query(&user_pk(user_id), "ORG#").await?;
                if !organizations.is_empty()
                    || self
                        .table
                        .get(Key::new(user_pk(user_id), "PLATFORM"))
                        .await?
                        .is_some()
                {
                    break;
                }
                let mut tx = Tx::new();
                let deleted = tx.delete(
                    &self.table,
                    user_key(user_id),
                    Some(Expr::at_revision(user.revision()?)),
                );
                let platform = tx.check(
                    &self.table,
                    Key::new(user_pk(user_id), "PLATFORM"),
                    Expr::absent(),
                );
                if let Some(email) = user.opt_str("email")? {
                    let normalized = normalized(email);
                    let unique = Unique {
                        kind: "EMAIL",
                        value: &[normalized.as_str()],
                    };
                    unique.release(&self.table, &mut tx, &user_id.to_string());
                }
                if let Some(phone) = user.opt_str("verified_phone_number")? {
                    super::super::oidc::phone_sentinel(&[phone]).release(
                        &self.table,
                        &mut tx,
                        &user_id.to_string(),
                    );
                }
                let work = work::enqueue(&self.table, &mut tx, Job::DeleteUser(user_id));
                match self.table.commit(tx).await {
                    Ok(()) => {
                        work::finish_now(&self.table, &work).await;
                        break;
                    }
                    Err(e) if e.failed_at(platform) => break,
                    Err(e) if e.failed_at(deleted) => backoff(attempt).await,
                    Err(e) => return Err(e.unexpected("delete orphaned account")),
                }
            }
        }
        Ok(())
    }

    async fn emails_verified(&self, user_ids: &[Uuid]) -> Result<HashMap<Uuid, bool>, Error> {
        DynamoKeycloakStore::emails_verified(self, user_ids).await
    }

    async fn user_attributes(
        &self,
        org_id: Uuid,
        user_ids: &[Uuid],
    ) -> Result<HashMap<Uuid, Value>, Error> {
        DynamoKeycloakStore::user_attributes(self, org_id, user_ids).await
    }

    async fn set_user_attributes(
        &self,
        org_id: Uuid,
        user_id: Uuid,
        attributes: &Value,
    ) -> Result<(), Error> {
        DynamoKeycloakStore::set_user_attributes(self, org_id, user_id, attributes).await
    }

    async fn credential_dates(&self, user_id: Uuid) -> Result<CredentialDates, Error> {
        DynamoKeycloakStore::credential_dates(self, user_id).await
    }

    async fn rename_group(&self, org_id: Uuid, group_id: Uuid, name: &str) -> Result<(), Error> {
        DynamoKeycloakStore::rename_group(self, org_id, group_id, name).await
    }

    async fn move_group(
        &self,
        org_id: Uuid,
        group_id: Uuid,
        parent_group_id: Option<Uuid>,
    ) -> Result<(), Error> {
        DynamoKeycloakStore::move_group(self, org_id, group_id, parent_group_id).await
    }

    async fn group_attributes(&self, org_id: Uuid) -> Result<HashMap<Uuid, Value>, Error> {
        DynamoKeycloakStore::group_attributes(self, org_id).await
    }

    async fn set_group_attributes(
        &self,
        org_id: Uuid,
        group_id: Uuid,
        attributes: &Value,
    ) -> Result<(), Error> {
        DynamoKeycloakStore::set_group_attributes(self, org_id, group_id, attributes).await
    }

    async fn group_descriptions(&self, org_id: Uuid) -> Result<HashMap<Uuid, String>, Error> {
        DynamoKeycloakStore::group_descriptions(self, org_id).await
    }

    async fn set_group_description(
        &self,
        org_id: Uuid,
        group_id: Uuid,
        description: Option<&str>,
    ) -> Result<(), Error> {
        DynamoKeycloakStore::set_group_description(self, org_id, group_id, description).await
    }

    async fn client_extras(&self, client_id: &str) -> Result<Option<Value>, Error> {
        DynamoKeycloakStore::client_extras(self, client_id).await
    }

    async fn set_client_extras(&self, client_id: &str, extras: &Value) -> Result<(), Error> {
        DynamoKeycloakStore::set_client_extras(self, client_id, extras).await
    }

    async fn seed_realm_management(&self, org_id: Uuid) -> Result<(), Error> {
        DynamoKeycloakStore::seed_realm_management(self, org_id).await
    }

    async fn seed_broker(&self, org_id: Uuid) -> Result<Uuid, Error> {
        DynamoKeycloakStore::seed_broker(self, org_id).await
    }

    async fn seed_default_roles(&self, org_id: Uuid) -> Result<(), Error> {
        DynamoKeycloakStore::seed_default_roles(self, org_id).await
    }

    async fn service_accounts(&self, org_id: Uuid) -> Result<Vec<ServiceAccount>, Error> {
        DynamoKeycloakStore::service_accounts(self, org_id).await
    }

    async fn service_account(
        &self,
        org_id: Uuid,
        user_id: Uuid,
    ) -> Result<Option<ServiceAccount>, Error> {
        DynamoKeycloakStore::service_account(self, org_id, user_id).await
    }

    async fn client_service_account(
        &self,
        client_id: &str,
    ) -> Result<Option<ServiceAccount>, Error> {
        DynamoKeycloakStore::client_service_account(self, client_id).await
    }

    async fn create_service_account(
        &self,
        org_id: Uuid,
        account: &ServiceAccount,
    ) -> Result<bool, Error> {
        DynamoKeycloakStore::create_service_account(self, org_id, account).await
    }

    async fn update_service_account(&self, account: &ServiceAccount) -> Result<(), Error> {
        DynamoKeycloakStore::update_service_account(self, account).await
    }

    async fn delete_service_account(&self, org_id: Uuid, user_id: Uuid) -> Result<(), Error> {
        DynamoKeycloakStore::delete_service_account(self, org_id, user_id).await
    }

    async fn service_account_groups(&self, user_id: Uuid) -> Result<Vec<Uuid>, Error> {
        DynamoKeycloakStore::service_account_groups(self, user_id).await
    }

    async fn set_service_account_group(
        &self,
        user_id: Uuid,
        group_id: Uuid,
        member: bool,
    ) -> Result<(), Error> {
        DynamoKeycloakStore::set_service_account_group(self, user_id, group_id, member).await
    }

    async fn online_sessions(
        &self,
        query: &SessionQuery<'_>,
        rule: &SessionRule,
        page: SessionPage,
    ) -> Result<Vec<KeycloakSession>, Error> {
        DynamoKeycloakStore::online_sessions(self, query, rule, page).await
    }

    async fn online_session_counts(
        &self,
        query: &SessionQuery<'_>,
        rule: &SessionRule,
    ) -> Result<HashMap<String, u64>, Error> {
        DynamoKeycloakStore::online_session_counts(self, query, rule).await
    }

    async fn offline_clients(
        &self,
        query: &SessionQuery<'_>,
    ) -> Result<Vec<(String, ClientLifetimes)>, Error> {
        DynamoKeycloakStore::offline_clients(self, query).await
    }

    async fn offline_sessions(
        &self,
        query: &SessionQuery<'_>,
        policies: &[ClientRefreshPolicy],
        page: SessionPage,
    ) -> Result<Vec<KeycloakSession>, Error> {
        DynamoKeycloakStore::offline_sessions(self, query, policies, page).await
    }

    async fn offline_session_counts(
        &self,
        query: &SessionQuery<'_>,
        policies: &[ClientRefreshPolicy],
    ) -> Result<HashMap<String, u64>, Error> {
        DynamoKeycloakStore::offline_session_counts(self, query, policies).await
    }

    async fn revoke_client_offline_families(
        &self,
        org_id: Uuid,
        user_id: Uuid,
        client_id: &str,
    ) -> Result<u64, Error> {
        DynamoKeycloakStore::revoke_client_offline_families(self, org_id, user_id, client_id).await
    }

    async fn user_not_before(
        &self,
        org_id: Uuid,
        user_ids: &[Uuid],
    ) -> Result<HashMap<Uuid, i64>, Error> {
        DynamoKeycloakStore::user_not_before(self, org_id, user_ids).await
    }

    async fn set_user_not_before(
        &self,
        org_id: Uuid,
        user_id: Uuid,
        not_before: i64,
    ) -> Result<(), Error> {
        DynamoKeycloakStore::set_user_not_before(self, org_id, user_id, not_before).await
    }
}
