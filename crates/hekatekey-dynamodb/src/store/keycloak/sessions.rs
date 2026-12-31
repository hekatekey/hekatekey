use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use chrono::{DateTime, Utc};
use hekatekey_core::Error;
use hekatekey_identity::admin::session_ref;
use hekatekey_identity::keycloak_storage::{
    ClientRefreshPolicy, KeycloakSession, SessionPage, SessionQuery,
};
use hekatekey_identity::refresh::{
    is_refresh_token_active, FamilyRevocationReason, RefreshRule, RefreshTokenRecord,
    RefreshTokenStore,
};
use hekatekey_identity::session::{SessionLimits, SessionRule};
use hekatekey_identity::session_lifetimes::ClientLifetimes;
use uuid::Uuid;

use super::super::oauth_client::policy_key;
use super::super::refresh::{client_families_pk, family_key, SHARDS};
use super::super::session::{list_active, session_key, session_pk};
use super::super::{opt_from_json, org_pk, user_key, DynamoRefreshTokenStore};
use super::DynamoKeycloakStore;
use crate::item::Item;
use crate::key::{hashed, Key};

fn page<T>(items: Vec<T>, page: SessionPage) -> Vec<T> {
    let from = page.first as usize;
    let max = page.max.map_or(usize::MAX, |max| max as usize);
    items.into_iter().skip(from).take(max).collect()
}

struct OfflineFamily {
    family: hekatekey_identity::refresh::RefreshFamily,
    renewed_at: DateTime<Utc>,
    ip_address: Option<String>,
}

struct OfflineGroup {
    first: (DateTime<Utc>, Uuid),
    user_id: Uuid,
    ip_address: Option<String>,
    clients: BTreeSet<String>,
    last_access_at: Option<DateTime<Utc>>,
}

impl DynamoKeycloakStore {
    async fn username(&self, org_id: Uuid, user_id: Uuid) -> Result<String, Error> {
        if let Some(account) = self.service_account(org_id, user_id).await? {
            return Ok(account.username);
        }
        let scim_key = Key::new(org_pk(org_id), format!("SCIMUSER#{user_id}"));
        if let Some(scim) = self.table.get(scim_key).await? {
            if let Some(user_name) = scim.opt_str("user_name")? {
                return Ok(user_name.to_string());
            }
        }
        let user = self.table.get(user_key(user_id)).await?;
        Ok(user
            .and_then(|item| item.opt_str("email").ok().flatten().map(str::to_string))
            .unwrap_or_else(|| user_id.to_string()))
    }

    async fn clients_of_session(
        &self,
        org_id: Uuid,
        session_id: Uuid,
        rule: &SessionRule,
        now: DateTime<Utc>,
    ) -> Result<BTreeSet<String>, Error> {
        let pointers = self.table.query(&session_pk(session_id), "FAMILY#").await?;
        let keys: Vec<_> = pointers
            .iter()
            .map(|item| Ok(family_key(item.uuid("family_id")?)))
            .collect::<Result<_, Error>>()?;
        let refresh = DynamoRefreshTokenStore::new(self.table.clone());
        let mut clients = BTreeSet::new();
        for item in self.table.get_many(&keys).await?.into_iter().flatten() {
            let family_id = item.uuid("family_id")?;
            let Some(status) = refresh.family_status(family_id).await? else {
                continue;
            };
            let family = &status.family;
            if family.org_id != org_id
                || family.client_id == hekatekey_identity::token::FIRST_PARTY_CLIENT_ID
                || family.revoked_at.is_some()
                || family.absolute_expires_at <= now
            {
                continue;
            }
            if !family.offline && !hekatekey_identity::refresh::is_family_live(&status, rule, now) {
                continue;
            }
            clients.insert(family.client_id.clone());
        }
        Ok(clients)
    }

    pub async fn online_sessions(
        &self,
        query: &SessionQuery<'_>,
        rule: &SessionRule,
        page_request: SessionPage,
    ) -> Result<Vec<KeycloakSession>, Error> {
        let sessions = list_active(&self.table, &org_pk(query.org_id), "SESSION#").await?;
        let mut found = Vec::new();
        for session in sessions {
            if query.user_id.is_some_and(|id| id != session.user_id)
                || query
                    .reference
                    .is_some_and(|id| id != session_ref(session.session_id))
                || !session.life().is_active(rule, query.now)
            {
                continue;
            }
            let clients = self
                .clients_of_session(query.org_id, session.session_id, rule, query.now)
                .await?;
            if query.client_id.is_some_and(|id| !clients.contains(id)) {
                continue;
            }
            found.push(KeycloakSession {
                session_id: session.session_id,
                user_id: session.user_id,
                username: self.username(query.org_id, session.user_id).await?,
                ip_address: session.ip_address,
                started_at: session.created_at,
                last_access_at: session.last_seen_at,
                remember_me: session.remember_me,
                clients: clients.into_iter().collect(),
            });
        }
        Ok(page(found, page_request))
    }

    pub async fn online_session_counts(
        &self,
        query: &SessionQuery<'_>,
        rule: &SessionRule,
    ) -> Result<HashMap<String, u64>, Error> {
        let sessions = self
            .online_sessions(
                query,
                rule,
                SessionPage {
                    first: 0,
                    max: None,
                },
            )
            .await?;
        let mut counts = HashMap::new();
        for session in sessions {
            for client in session.clients {
                if query.client_id.is_none_or(|wanted| wanted == client) {
                    *counts.entry(client).or_default() += 1;
                }
            }
        }
        Ok(counts)
    }

    async fn client_pointers(&self, client_id: &str) -> Result<Vec<Item>, Error> {
        let hash = hashed(&[client_id]);
        let mut pointers = Vec::new();
        for shard in 0..SHARDS {
            pointers.extend(
                self.table
                    .query(&client_families_pk(&hash, shard), "FAMILY#")
                    .await?,
            );
        }
        Ok(pointers)
    }

    async fn usable_offline(
        &self,
        query: &SessionQuery<'_>,
        policies: &[ClientRefreshPolicy],
    ) -> Result<Vec<OfflineFamily>, Error> {
        let refresh = DynamoRefreshTokenStore::new(self.table.clone());
        let mut seen = HashSet::new();
        let mut found = Vec::new();
        for policy in policies {
            for pointer in self.client_pointers(&policy.client_id).await? {
                let family_id = pointer.uuid("family_id")?;
                if !seen.insert(family_id) {
                    continue;
                }
                let Some(raw) = self.table.get(family_key(family_id)).await? else {
                    continue;
                };
                let Some(status) = refresh.family_status(family_id).await? else {
                    continue;
                };
                let family = status.family;
                if !family.offline
                    || family.org_id != query.org_id
                    || family.client_id != policy.client_id
                    || query.user_id.is_some_and(|id| id != family.user_id)
                    || query
                        .reference
                        .is_some_and(|id| id != session_ref(family.session_id))
                {
                    continue;
                }
                let renewed_at = raw.opt_time("last_access_at")?.unwrap_or(family.created_at);
                let idle_expires_at = raw
                    .opt_time("latest_idle_expires_at")?
                    .unwrap_or(renewed_at + policy.policy.idle_timeout);
                let token = RefreshTokenRecord {
                    family_id,
                    generation: 0,
                    created_at: renewed_at,
                    renewed_at,
                    idle_expires_at,
                    used_at: None,
                };
                let rule = RefreshRule {
                    policy: policy.policy,
                    session: SessionRule::every(SessionLimits::lasting(
                        policy.policy.absolute_lifetime,
                    )),
                };
                if !is_refresh_token_active(&family, &token, None, &rule, query.now) {
                    continue;
                }
                let session = self.table.get(session_key(family.session_id)).await?;
                let ip_address = session
                    .as_ref()
                    .map(|item| item.opt_str("ip_address"))
                    .transpose()?
                    .flatten()
                    .map(str::to_string);
                found.push(OfflineFamily {
                    family,
                    renewed_at,
                    ip_address,
                });
            }
        }
        Ok(found)
    }

    pub async fn offline_sessions(
        &self,
        query: &SessionQuery<'_>,
        policies: &[ClientRefreshPolicy],
        page_request: SessionPage,
    ) -> Result<Vec<KeycloakSession>, Error> {
        let usable = self.usable_offline(query, policies).await?;
        let mut groups: BTreeMap<Uuid, OfflineGroup> = BTreeMap::new();
        for offline in usable {
            let family = offline.family;
            let wanted = query.client_id.is_none_or(|id| id == family.client_id);
            let group = groups
                .entry(family.session_id)
                .or_insert_with(|| OfflineGroup {
                    first: (family.created_at, family.family_id),
                    user_id: family.user_id,
                    ip_address: offline.ip_address.clone(),
                    clients: BTreeSet::new(),
                    last_access_at: None,
                });
            group.first = group.first.min((family.created_at, family.family_id));
            group.clients.insert(family.client_id);
            if wanted {
                group.last_access_at = group.last_access_at.max(Some(offline.renewed_at));
            }
        }
        let mut groups: Vec<_> = groups.into_iter().collect();
        groups.sort_by_key(|(session_id, group)| (std::cmp::Reverse(group.first), *session_id));
        let mut found = Vec::new();
        for (session_id, group) in groups {
            let Some(last_access_at) = group.last_access_at else {
                continue;
            };
            found.push(KeycloakSession {
                session_id,
                user_id: group.user_id,
                username: self.username(query.org_id, group.user_id).await?,
                ip_address: group.ip_address,
                started_at: group.first.0,
                last_access_at,
                remember_me: false,
                clients: group.clients.into_iter().collect(),
            });
        }
        Ok(page(found, page_request))
    }

    pub async fn offline_session_counts(
        &self,
        query: &SessionQuery<'_>,
        policies: &[ClientRefreshPolicy],
    ) -> Result<HashMap<String, u64>, Error> {
        let usable = self.usable_offline(query, policies).await?;
        let mut seen = HashSet::new();
        let mut counts = HashMap::new();
        for offline in usable {
            let family = offline.family;
            if query.client_id.is_some_and(|id| id != family.client_id) {
                continue;
            }
            if seen.insert((family.client_id.clone(), family.session_id)) {
                *counts.entry(family.client_id).or_default() += 1;
            }
        }
        Ok(counts)
    }

    pub async fn offline_clients(
        &self,
        query: &SessionQuery<'_>,
    ) -> Result<Vec<(String, ClientLifetimes)>, Error> {
        let candidate_ids: Vec<String> = match query.client_id {
            Some(client_id) => vec![client_id.to_string()],
            None => super::super::query_org(&self.table, query.org_id, "CLIENT#")
                .await?
                .iter()
                .map(|item| Ok(item.str("client_id")?.to_string()))
                .collect::<Result<_, Error>>()?,
        };
        let refresh = DynamoRefreshTokenStore::new(self.table.clone());
        let mut active_clients = BTreeSet::new();
        for client_id in candidate_ids {
            for pointer in self.client_pointers(&client_id).await? {
                let family_id = pointer.uuid("family_id")?;
                let Some(status) = refresh.family_status(family_id).await? else {
                    continue;
                };
                let family = status.family;
                if family.offline
                    && family.org_id == query.org_id
                    && family.client_id == client_id
                    && family.revoked_at.is_none()
                    && family.absolute_expires_at > query.now
                    && query.user_id.is_none_or(|id| id == family.user_id)
                    && query
                        .reference
                        .is_none_or(|id| id == session_ref(family.session_id))
                {
                    active_clients.insert(client_id.clone());
                    break;
                }
            }
        }
        let mut out = Vec::with_capacity(active_clients.len());
        for client_id in active_clients {
            let lifetimes = self
                .table
                .get(policy_key(&client_id))
                .await?
                .and_then(|item| opt_from_json(&item, "lifetimes").transpose())
                .transpose()?
                .unwrap_or_default();
            out.push((client_id, lifetimes));
        }
        Ok(out)
    }

    pub async fn revoke_client_offline_families(
        &self,
        org_id: Uuid,
        user_id: Uuid,
        client_id: &str,
    ) -> Result<u64, Error> {
        let refresh = DynamoRefreshTokenStore::new(self.table.clone());
        let mut revoked = 0;
        for pointer in self.client_pointers(client_id).await? {
            let family_id = pointer.uuid("family_id")?;
            let Some(raw) = self.table.get(family_key(family_id)).await? else {
                continue;
            };
            if raw.uuid("org_id")? != org_id
                || raw.uuid("user_id")? != user_id
                || !raw.flag("is_offline")?
            {
                continue;
            }
            if refresh
                .revoke_family(family_id, FamilyRevocationReason::Revoked)
                .await?
            {
                revoked += 1;
            }
        }
        Ok(revoked)
    }
}
