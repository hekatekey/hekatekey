//! The sessions of a realm as Keycloak lists them, by user and by client.
//!
//! Many sessions may be ended by one counter on their user, member, client or
//! organization (`docs/mongodb-design.md`, section 5), so no filter can tell
//! which still last. Each query reads what may last in the order of an index,
//! one batch at a time, and decides with the rules of the domain.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use chrono::{DateTime, Duration, Utc};
use futures_util::TryStreamExt;
use hekatekey_core::Error;
use hekatekey_identity::admin::session_ref;
use hekatekey_identity::keycloak_storage::{
    ClientRefreshPolicy, KeycloakSession, SessionPage, SessionQuery,
};
use hekatekey_identity::refresh::{
    is_refresh_token_active, RefreshFamily, RefreshPolicy, RefreshRule,
};
use hekatekey_identity::session::{Session, SessionLimits, SessionRule};
use hekatekey_identity::session_lifetimes::ClientLifetimes;
use mongodb::bson::{doc, Document};
use mongodb::Cursor;
use uuid::Uuid;

use super::oidc::policy_applies;
use super::org::member_id;
use super::refresh::{family_from, resolve_family, token_from};
use super::session::resolve_session;
use super::{
    CLIENT_FAMILY_EPOCHS, LOGOUT_PARTICIPANTS, OAUTH_CLIENTS, OAUTH_CLIENT_POLICIES, ORGANIZATIONS,
    REFRESH_FAMILIES, REFRESH_TOKENS, SCIM_USERS, SESSIONS, SESSION_ACTIVITY, USERS,
};
use crate::db::{db_error, micros, Db};
use crate::unique::hashed;
use crate::value::{uuid, uuids, Fields, IN};

/// The next documents of `cursor` whose session has the reference `wanted`,
/// when one is asked for. None are left when it returns none.
async fn next_batch(
    cursor: &mut Cursor<Document>,
    session: &str,
    wanted: Option<Uuid>,
) -> Result<Vec<Document>, Error> {
    let mut batch = Vec::with_capacity(IN);
    while batch.len() < IN {
        let Some(found) = cursor.try_next().await.map_err(db_error)? else {
            break;
        };
        if let Some(wanted) = wanted {
            if session_ref(found.uuid(session)?) != wanted {
                continue;
            }
        }
        batch.push(found);
    }
    Ok(batch)
}

async fn sorted(
    db: &Db,
    collection: &str,
    filter: Document,
    order: Document,
) -> Result<Cursor<Document>, Error> {
    let documents = db.collection::<Document>(collection);
    documents.find(filter).sort(order).await.map_err(db_error)
}

/// The documents of a batch's ids, by id.
async fn by_uuid(
    db: &Db,
    collection: &str,
    ids: BTreeSet<Uuid>,
) -> Result<HashMap<Uuid, Document>, Error> {
    let found = db.list(collection, doc! { "_id": { "$in": uuids(ids) } });
    let found = found.await?.into_iter();
    found.map(|doc| Ok((doc.uuid("_id")?, doc))).collect()
}

async fn by_text(
    db: &Db,
    collection: &str,
    ids: BTreeSet<String>,
) -> Result<HashMap<String, Document>, Error> {
    let ids: Vec<String> = ids.into_iter().collect();
    let found = db.list(collection, doc! { "_id": { "$in": ids } });
    let found = found.await?.into_iter();
    found.map(|doc| Ok((doc.text("_id")?, doc))).collect()
}

/// The accounts of a batch, with what ends all their sessions.
struct Users {
    accounts: HashMap<Uuid, Document>,
    activity: HashMap<String, Document>,
}

impl Users {
    async fn of(db: &Db, org_id: Uuid, batch: &[Document]) -> Result<Self, Error> {
        let ids = batch.iter().map(|doc| doc.uuid("user_id"));
        let ids: BTreeSet<Uuid> = ids.collect::<Result<_, _>>()?;
        let members = ids.iter().map(|id| member_id(org_id, *id)).collect();
        let (accounts, activity) = tokio::try_join!(
            by_uuid(db, USERS, ids),
            by_text(db, SESSION_ACTIVITY, members),
        )?;
        Ok(Self { accounts, activity })
    }

    fn activity(&self, org_id: Uuid, user_id: Uuid) -> Option<&Document> {
        self.activity.get(&member_id(org_id, user_id))
    }

    /// The email, or the id of an account without one.
    fn name(&self, user_id: Uuid) -> Result<String, Error> {
        let account = self.accounts.get(&user_id);
        let email = account.map(|user| user.opt_text("email")).transpose()?;
        Ok(email.flatten().unwrap_or_else(|| user_id.to_string()))
    }
}

async fn organization(db: &Db, org_id: Uuid) -> Result<Option<Document>, Error> {
    db.read(ORGANIZATIONS, doc! { "_id": uuid(org_id) }).await
}

/// Members with a user name of their own go by it.
async fn name_users(db: &Db, org_id: Uuid, page: &mut [KeycloakSession]) -> Result<(), Error> {
    for sessions in page.chunks_mut(IN) {
        let members = sessions.iter().map(|s| member_id(org_id, s.user_id));
        let named = by_text(db, SCIM_USERS, members.collect()).await?;
        for session in sessions {
            if let Some(member) = named.get(&member_id(org_id, session.user_id)) {
                session.username = member.text("user_name")?;
            }
        }
    }
    Ok(())
}

/// Which sessions of the list a page has.
struct Page {
    skip: u32,
    left: Option<u32>,
    sessions: Vec<KeycloakSession>,
}

impl Page {
    fn new(page: SessionPage) -> Self {
        Self {
            skip: page.first,
            left: page.max,
            sessions: Vec::new(),
        }
    }

    fn is_full(&self) -> bool {
        self.left == Some(0)
    }

    fn add(&mut self, session: KeycloakSession) {
        if self.skip > 0 {
            self.skip -= 1;
        } else if !self.is_full() {
            self.left = self.left.map(|left| left - 1);
            self.sessions.push(session);
        }
    }
}

// ── online ───────────────────────────────────────────────────────────────

/// The active sessions of a query, newest first.
struct Online<'a> {
    db: &'a Db,
    query: &'a SessionQuery<'a>,
    rule: &'a SessionRule,
    org: Document,
    cursor: Cursor<Document>,
}

impl<'a> Online<'a> {
    /// `None` when there is no such organization.
    async fn open(
        db: &'a Db,
        query: &'a SessionQuery<'a>,
        rule: &'a SessionRule,
    ) -> Result<Option<Self>, Error> {
        let Some(org) = organization(db, query.org_id).await? else {
            return Ok(None);
        };
        let longest = rule
            .remembered
            .map_or(rule.regular.max, |own| own.max.max(rule.regular.max));
        let mut filter = doc! {
            "org_id": uuid(query.org_id),
            "created_at": { "$gte": micros(query.now - longest) },
            "revoked_at": null,
            "expires_at": { "$gt": micros(query.now) },
        };
        if let Some(user_id) = query.user_id {
            filter.insert("user_id", uuid(user_id));
        }
        let newest = doc! { "created_at": -1, "_id": 1 };
        Ok(Some(Self {
            db,
            query,
            rule,
            org,
            cursor: sorted(db, SESSIONS, filter, newest).await?,
        }))
    }

    /// Some of the next ones, maybe none; `None` at the end.
    async fn next(&mut self) -> Result<Option<Vec<KeycloakSession>>, Error> {
        let (db, query, org_id) = (self.db, self.query, self.query.org_id);
        let batch = next_batch(&mut self.cursor, "_id", query.reference).await?;
        if batch.is_empty() {
            return Ok(None);
        }
        let users = Users::of(db, org_id, &batch).await?;
        let mut active: Vec<Session> = Vec::with_capacity(batch.len());
        for doc in &batch {
            let user_id = doc.uuid("user_id")?;
            let user = users.accounts.get(&user_id);
            let activity = users.activity(org_id, user_id);
            let session = resolve_session(doc, user, Some(&self.org), activity)?;
            active.extend(session.filter(|s| s.life().is_active(self.rule, query.now)));
        }
        let mut clients = clients_of(db, org_id, &active).await?;
        let mut listed = Vec::with_capacity(active.len());
        for session in active {
            let clients = clients.remove(&session.session_id).unwrap_or_default();
            if query.client_id.is_some_and(|id| !clients.contains(id)) {
                continue;
            }
            listed.push(KeycloakSession {
                session_id: session.session_id,
                user_id: session.user_id,
                username: users.name(session.user_id)?,
                ip_address: session.ip_address,
                started_at: session.created_at,
                last_access_at: session.last_seen_at,
                remember_me: session.remember_me,
                clients: clients.into_iter().collect(),
            });
        }
        Ok(Some(listed))
    }
}

/// The OpenID Connect clients still signed in to by each of `sessions`.
async fn clients_of(
    db: &Db,
    org_id: Uuid,
    sessions: &[Session],
) -> Result<HashMap<Uuid, BTreeSet<String>>, Error> {
    let mut clients: HashMap<Uuid, BTreeSet<String>> = HashMap::new();
    if sessions.is_empty() {
        return Ok(clients);
    }
    let filter = doc! {
        "session_id": { "$in": uuids(sessions.iter().map(|s| s.session_id)) },
        "protocol": "oidc",
        "org_id": uuid(org_id),
        "ended": false,
    };
    let only = doc! { "_id": 0, "session_id": 1, "client_id": 1 };
    let signed_in = db.list_projected(LOGOUT_PARTICIPANTS, filter, only);
    for client in signed_in.await? {
        let of_session = clients.entry(client.uuid("session_id")?).or_default();
        of_session.insert(client.text("client_id")?);
    }
    Ok(clients)
}

pub(super) async fn online_sessions(
    db: &Db,
    query: &SessionQuery<'_>,
    rule: &SessionRule,
    page: SessionPage,
) -> Result<Vec<KeycloakSession>, Error> {
    let mut page = Page::new(page);
    let Some(mut online) = Online::open(db, query, rule).await? else {
        return Ok(Vec::new());
    };
    while !page.is_full() {
        let Some(sessions) = online.next().await? else {
            break;
        };
        sessions.into_iter().for_each(|session| page.add(session));
    }
    name_users(db, query.org_id, &mut page.sessions).await?;
    Ok(page.sessions)
}

pub(super) async fn online_session_counts(
    db: &Db,
    query: &SessionQuery<'_>,
    rule: &SessionRule,
) -> Result<HashMap<String, u64>, Error> {
    let mut counts = HashMap::new();
    let Some(mut online) = Online::open(db, query, rule).await? else {
        return Ok(counts);
    };
    while let Some(sessions) = online.next().await? {
        for client in sessions.into_iter().flat_map(|session| session.clients) {
            if query.client_id.is_none_or(|wanted| wanted == client) {
                *counts.entry(client).or_default() += 1;
            }
        }
    }
    Ok(counts)
}

// ── offline ──────────────────────────────────────────────────────────────

/// A family of offline access nothing has revoked.
struct Offline {
    family: RefreshFamily,
    username: String,
    ip_address: Option<String>,
}

/// The offline access of a query, whichever client has it.
struct Families<'a> {
    db: &'a Db,
    query: &'a SessionQuery<'a>,
    org: Document,
}

impl<'a> Families<'a> {
    /// `None` when there is no such organization.
    async fn open(db: &'a Db, query: &'a SessionQuery<'a>) -> Result<Option<Self>, Error> {
        let org = organization(db, query.org_id).await?;
        Ok(org.map(|org| Self { db, query, org }))
    }

    /// What may still be usable.
    fn filter(&self) -> Document {
        let mut filter = doc! {
            "org_id": uuid(self.query.org_id),
            "offline": true,
            "revoked_at": null,
            "absolute_expires_at": { "$gt": micros(self.query.now) },
        };
        if let Some(user_id) = self.query.user_id {
            filter.insert("user_id", uuid(user_id));
        }
        filter
    }

    async fn next(&self, cursor: &mut Cursor<Document>) -> Result<Vec<Document>, Error> {
        next_batch(cursor, "session_id", self.query.reference).await
    }

    /// Those of `batch` that nothing has revoked, in the same order.
    async fn unrevoked(&self, batch: &[Document]) -> Result<Vec<Offline>, Error> {
        let (db, org_id) = (self.db, self.query.org_id);
        let sessions = batch.iter().map(|doc| doc.uuid("session_id"));
        let clients = batch
            .iter()
            .map(|doc| Ok::<_, Error>(hashed(&[&doc.text("client_id")?])));
        let (users, sessions, epochs) = tokio::try_join!(
            Users::of(db, org_id, batch),
            by_uuid(db, SESSIONS, sessions.collect::<Result<_, _>>()?),
            by_text(db, CLIENT_FAMILY_EPOCHS, clients.collect::<Result<_, _>>()?),
        )?;
        let mut unrevoked = Vec::with_capacity(batch.len());
        for doc in batch {
            let family = family_from(doc)?;
            let session = sessions.get(&family.session_id);
            let status = resolve_family(
                doc,
                session,
                users.accounts.get(&family.user_id),
                Some(&self.org),
                users.activity(org_id, family.user_id),
                epochs.get(&hashed(&[&family.client_id])),
            )?;
            let (Some(status), Some(session)) = (status, session) else {
                continue;
            };
            if status.family.revoked_at.is_none() {
                unrevoked.push(Offline {
                    username: users.name(family.user_id)?,
                    ip_address: session.opt_text("ip_address")?,
                    family: status.family,
                });
            }
        }
        Ok(unrevoked)
    }

    /// Those of `batch` whose token would be accepted under `policies`, in the
    /// same order, each with when it was last renewed.
    async fn usable(
        &self,
        batch: &[Document],
        policies: &HashMap<&str, RefreshPolicy>,
    ) -> Result<Vec<(Offline, DateTime<Utc>)>, Error> {
        let unrevoked = self.unrevoked(batch).await?;
        let ids = unrevoked.iter().map(|offline| offline.family.family_id);
        let current = doc! { "family_id": { "$in": uuids(ids) }, "used_at": null };
        let mut tokens = HashMap::with_capacity(unrevoked.len());
        for token in self.db.list(REFRESH_TOKENS, current).await? {
            let token = token_from(&token)?;
            tokens.insert(token.family_id, token);
        }
        let now = self.query.now;
        let renewed = |family: &RefreshFamily| {
            let policy = *policies.get(family.client_id.as_str())?;
            let rule = RefreshRule {
                policy,
                // Of no effect on offline access.
                session: SessionRule::every(SessionLimits::lasting(policy.absolute_lifetime)),
            };
            let token = tokens.get(&family.family_id)?;
            is_refresh_token_active(family, token, None, &rule, now).then_some(token.renewed_at)
        };
        let usable = unrevoked.into_iter().filter_map(|offline| {
            let renewed_at = renewed(&offline.family)?;
            Some((offline, renewed_at))
        });
        Ok(usable.collect())
    }

    /// The offline session of each of these sessions: what all its usable
    /// families say together.
    async fn sessions(
        &self,
        ids: BTreeSet<Uuid>,
        policies: &HashMap<&str, RefreshPolicy>,
    ) -> Result<HashMap<Uuid, OfflineSession>, Error> {
        let mut sessions: HashMap<Uuid, OfflineSession> = HashMap::new();
        if ids.is_empty() {
            return Ok(sessions);
        }
        let mut filter = self.filter();
        filter.insert("session_id", doc! { "$in": uuids(ids) });
        let families = self.db.collection::<Document>(REFRESH_FAMILIES);
        let mut cursor = families.find(filter).await.map_err(db_error)?;
        loop {
            let batch = self.next(&mut cursor).await?;
            if batch.is_empty() {
                return Ok(sessions);
            }
            for (Offline { family, .. }, renewed_at) in self.usable(&batch, policies).await? {
                let began = (family.created_at, family.family_id);
                let wanted = self.query.client_id.is_none_or(|id| id == family.client_id);
                let session = sessions
                    .entry(family.session_id)
                    .or_insert_with(|| OfflineSession {
                        first: began,
                        last_access_at: None,
                        clients: BTreeSet::new(),
                    });
                session.first = session.first.min(began);
                session.clients.insert(family.client_id);
                if wanted {
                    session.last_access_at = session.last_access_at.max(Some(renewed_at));
                }
            }
        }
    }
}

struct OfflineSession {
    /// When its oldest usable family was given, and that family.
    first: (DateTime<Utc>, Uuid),
    /// Of the client asked for; `None` when it has no access.
    last_access_at: Option<DateTime<Utc>>,
    clients: BTreeSet<String>,
}

fn by_client(policies: &[ClientRefreshPolicy]) -> HashMap<&str, RefreshPolicy> {
    let policies = policies.iter();
    policies.map(|p| (p.client_id.as_str(), p.policy)).collect()
}

pub(super) async fn offline_clients(
    db: &Db,
    query: &SessionQuery<'_>,
) -> Result<Vec<(String, ClientLifetimes)>, Error> {
    let Some(families) = Families::open(db, query).await? else {
        return Ok(Vec::new());
    };
    let mut found: BTreeMap<String, ClientLifetimes> = BTreeMap::new();
    let mut after: Option<String> = None;
    // One family is enough: the rest of its client's are passed over.
    'clients: loop {
        let mut filter = families.filter();
        match (query.client_id, &after) {
            (Some(_), Some(_)) => break,
            (Some(only), None) => {
                filter.insert("client_id", only);
            }
            (None, Some(after)) => {
                filter.insert("client_id", doc! { "$gt": after });
            }
            (None, None) => {}
        }
        let order = doc! { "client_id": 1, "session_id": 1 };
        let mut cursor = sorted(db, REFRESH_FAMILIES, filter, order).await?;
        loop {
            let batch = families.next(&mut cursor).await?;
            let Some(last) = batch.last() else {
                break 'clients;
            };
            let last = last.text("client_id")?;
            for offline in families.unrevoked(&batch).await? {
                found.entry(offline.family.client_id).or_default();
            }
            if found.contains_key(&last) {
                after = Some(last);
                continue 'clients;
            }
        }
    }
    let ids: Vec<String> = found.keys().cloned().collect();
    for ids in ids.chunks(IN) {
        let ids: BTreeSet<String> = ids.iter().cloned().collect();
        let (policies, clients) = tokio::try_join!(
            by_text(db, OAUTH_CLIENT_POLICIES, ids.clone()),
            by_text(db, OAUTH_CLIENTS, ids),
        )?;
        for (client_id, policy) in policies {
            if policy_applies(&client_id, &policy, clients.get(&client_id))? {
                let own = policy.opt_json("lifetimes")?.unwrap_or_default();
                found.insert(client_id, own);
            }
        }
    }
    Ok(found.into_iter().collect())
}

pub(super) async fn offline_sessions(
    db: &Db,
    query: &SessionQuery<'_>,
    policies: &[ClientRefreshPolicy],
    page: SessionPage,
) -> Result<Vec<KeycloakSession>, Error> {
    let policies = by_client(policies);
    let mut page = Page::new(page);
    let Some(families) = Families::open(db, query).await? else {
        return Ok(Vec::new());
    };
    let mut filter = families.filter();
    let longest = policies.values().map(|policy| policy.absolute_lifetime);
    let longest = longest.max().unwrap_or(Duration::zero());
    let given = doc! { "$gte": micros(query.now - longest) };
    filter.insert("created_at", given);
    let newest = doc! { "created_at": -1, "session_id": 1, "_id": 1 };
    let mut cursor = sorted(db, REFRESH_FAMILIES, filter, newest).await?;
    while !page.is_full() {
        let batch = families.next(&mut cursor).await?;
        if batch.is_empty() {
            break;
        }
        let usable = families.usable(&batch, &policies).await?;
        let ids = usable.iter().map(|(offline, _)| offline.family.session_id);
        let mut sessions = families.sessions(ids.collect(), &policies).await?;
        for (offline, _) in usable {
            let family = offline.family;
            // A session comes where its oldest family does.
            let is_first = |s: &OfflineSession| s.first.1 == family.family_id;
            if !sessions.get(&family.session_id).is_some_and(is_first) {
                continue;
            }
            let session = sessions.remove(&family.session_id);
            let Some((session, last_access_at)) =
                session.and_then(|session| Some((session.clients, session.last_access_at?)))
            else {
                continue;
            };
            page.add(KeycloakSession {
                session_id: family.session_id,
                user_id: family.user_id,
                username: offline.username,
                ip_address: offline.ip_address,
                started_at: family.created_at,
                last_access_at,
                remember_me: false,
                clients: session.into_iter().collect(),
            });
        }
    }
    name_users(db, query.org_id, &mut page.sessions).await?;
    Ok(page.sessions)
}

pub(super) async fn offline_session_counts(
    db: &Db,
    query: &SessionQuery<'_>,
    policies: &[ClientRefreshPolicy],
) -> Result<HashMap<String, u64>, Error> {
    let policies = by_client(policies);
    let mut counts: HashMap<String, u64> = HashMap::new();
    let Some(families) = Families::open(db, query).await? else {
        return Ok(counts);
    };
    let mut filter = families.filter();
    if let Some(client_id) = query.client_id {
        filter.insert("client_id", client_id);
    }
    // Those of one client and session come together, and count once.
    let order = doc! { "client_id": 1, "session_id": 1 };
    let mut cursor = sorted(db, REFRESH_FAMILIES, filter, order).await?;
    let mut last: Option<(String, Uuid)> = None;
    loop {
        let batch = families.next(&mut cursor).await?;
        if batch.is_empty() {
            return Ok(counts);
        }
        for (Offline { family, .. }, _) in families.usable(&batch, &policies).await? {
            let this = (family.client_id, family.session_id);
            if last.as_ref() != Some(&this) {
                *counts.entry(this.0.clone()).or_default() += 1;
                last = Some(this);
            }
        }
    }
}
