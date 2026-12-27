//! Partial import into an existing realm: deletes only what `PartialRun::replaced`
//! names, checks that nothing in the plan was created concurrently, and writes
//! the new items atomically.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use hekatekey_core::Error;
use hekatekey_identity::keycloak_admin_roles::{broker_client_id, realm_management_client_id};
use hekatekey_identity::keycloak_contents::partial::ResourceType;
use hekatekey_identity::keycloak_import::{
    ImportPlan, ImportRun, ImportSummary, PartialRun, PlannedUser, Severity,
};
use hekatekey_identity::keycloak_representation::client::client_uuid;
use hekatekey_identity::oauth_client::RegistrationPolicy;
use hekatekey_identity::role::Role;
use hekatekey_identity::scim::precis::user_name_key;
use mongodb::bson::doc;
use uuid::Uuid;

use super::{
    admin_grants_in_tx, finding, lock_import, relied_on_elsewhere_in_tx, secret_hashes,
    stands_in_the_way, write_client, write_groups, write_order, write_roles, write_saml_client,
    write_service_account, write_user, Ended, RoleIds, ServiceAccountCtx, UserWriteCtx, IN_BATCH,
};
use crate::db::{micros, Db};
use crate::store::org::{
    authorization_changed, email_value, member_id, no_org, normalized, user_name_value,
};
use crate::store::{
    broker, keycloak, oauth_client, saml, AGENTS, AUTHORIZATION_CODES, BACKCHANNEL_REQUESTS,
    BROKER_LINKS, CONSENTS, CREDENTIALS, DEVICE_AUTHORIZATIONS, DIRECTORY_USERS,
    FEDERATED_IDENTITIES, GROUPS, GROUP_MEMBERS, KEYCLOAK_ROLES, KEYCLOAK_ROLE_COMPOSITES,
    KEYCLOAK_ROLE_MAPPINGS, LOCKOUTS, LOGOUT_PARTICIPANTS, MEMBERSHIPS, MEMBER_REQUIRED_ACTIONS,
    MFA, MFA_CHALLENGES, OAUTH_CLIENTS, OAUTH_CLIENT_POLICIES, ORGANIZATIONS, PASSWORD_RESETS,
    PUSHED_REQUESTS, REFRESH_FAMILIES, REFRESH_TOKENS, SAML_LINKS, SAML_SERVICE_PROVIDERS,
    SCIM_USERS, SESSIONS, SESSION_ACTIVITY, USERS, USER_ATTRIBUTES, WEBAUTHN_CHALLENGES,
    WEBAUTHN_CREDENTIALS,
};
use crate::tx::{Attempts, Tx, TxError};
use crate::value::{now, uuid, uuids, Fields};
use crate::work::{Job, Pending};

/// Scopes that administer an organization.
const ADMINISTRATIVE_SCOPES: [&str; 4] = ["realm-admin", "scim", "ssf:manage", "ssf:read"];

pub(super) async fn import(
    db: &Db,
    plan: &ImportPlan,
    policy: &RegistrationPolicy,
    run: &ImportRun,
    partial: &PartialRun,
) -> Result<ImportSummary, Error> {
    let org_id = partial.org_id;
    let hashes = secret_hashes(plan).await?;

    let mut attempts = Attempts::new(db).await?;
    let outcome = loop {
        let tx: &mut Tx = attempts.begin().await?;
        let result: Result<Result<(ImportSummary, Vec<Pending>), ImportSummary>, TxError> = async {
            lock_import(tx, &plan.slug).await?;
            authorization_changed(tx, org_id).await?;
            let mut summary = ImportSummary {
                org_id,
                dry_run: run.dry_run,
                ..ImportSummary::default()
            };
            let before = admin_grants_in_tx(tx, org_id).await?;
            let mut ended = Ended::default();
            let mut jobs = Vec::new();
            delete(tx, org_id, partial, &mut ended, &mut jobs, &mut summary).await?;
            let there = There::load(tx, org_id).await?;
            if summary.findings.is_empty() {
                there.check(tx, org_id, plan, &mut summary).await?;
            }
            if !summary.findings.is_empty() {
                summary.refused = true;
                return Ok(Err(summary));
            }
            let mut wctx = PartialWriteCtx {
                plan,
                policy,
                run,
                there: &there,
                hashes: &hashes,
                ended: &mut ended,
                summary: &mut summary,
            };
            write(tx, &mut wctx).await?;

            let grants = admin_grants_in_tx(tx, org_id).await?.into_iter();
            summary.admin_grants = grants.filter(|g| !before.contains(g)).collect();
            summary.refused = stands_in_the_way(&summary);
            if run.dry_run || summary.refused {
                return Ok(Err(summary));
            }
            ended.record(tx, org_id).await?;
            Ok(Ok((summary, jobs)))
        }
        .await;

        if let Some(done) = attempts.end_with(result).await? {
            break done;
        }
    };

    match outcome {
        Ok((summary, jobs)) => {
            for job in jobs {
                job.start(db).await;
            }
            Ok(summary)
        }
        Err(summary) => Ok(summary),
    }
}

struct PartialWriteCtx<'a> {
    plan: &'a ImportPlan,
    policy: &'a RegistrationPolicy,
    run: &'a ImportRun,
    there: &'a There,
    hashes: &'a BTreeMap<String, String>,
    ended: &'a mut Ended,
    summary: &'a mut ImportSummary,
}

async fn write(tx: &mut Tx, ctx: &mut PartialWriteCtx<'_>) -> Result<(), TxError> {
    let org_id = ctx.summary.org_id;
    let written = |summary: &mut ImportSummary, kind: ResourceType, name: &str, id: Uuid| {
        summary.written.insert((kind, name.to_string()), id);
    };
    let mut clients: BTreeMap<&str, String> = ctx
        .there
        .clients
        .iter()
        .map(|(name, id)| (name.as_str(), id.clone()))
        .collect();
    for client in &ctx.plan.clients {
        let made = write_client(
            tx,
            org_id,
            client,
            ctx.policy,
            ctx.run,
            ctx.hashes,
            ctx.summary,
        )
        .await?;
        if let Some(id) = made {
            let name = client.keycloak_client_id.as_str();
            written(ctx.summary, ResourceType::Client, name, client_uuid(&id));
            clients.insert(name, id);
        }
    }
    for client in &ctx.plan.saml_clients {
        if let Some(id) = write_saml_client(tx, org_id, client, ctx.summary).await? {
            let name = client.keycloak_client_id.as_str();
            written(ctx.summary, ResourceType::Client, name, client_uuid(&id));
            clients.insert(name, id);
        }
    }
    for provider in &ctx.plan.identity_providers {
        let mut p = provider.clone();
        p.org_id = org_id;
        let made = broker::insert_provider_in_tx(tx, &p).await?;
        written(
            ctx.summary,
            ResourceType::IdentityProvider,
            &made.alias,
            made.id,
        );
    }
    for provider in &ctx.plan.saml_identity_providers {
        let mut p = provider.clone();
        p.org_id = org_id;
        let made = saml::insert_provider_in_tx(tx, &p).await?;
        written(
            ctx.summary,
            ResourceType::IdentityProvider,
            &made.alias,
            made.id,
        );
    }
    let known = RoleIds(ctx.there.roles.clone());
    let roles = write_roles(tx, org_id, ctx.plan, &clients, known, ctx.summary).await?;
    for role in &ctx.plan.roles {
        let client = role.client.as_deref().and_then(|c| clients.get(c));
        let id = roles.get(client.map(String::as_str), &role.name);
        let (kind, name) = match &role.client {
            None => (ResourceType::RealmRole, role.name.clone()),
            Some(client) => (
                ResourceType::ClientRole,
                format!("{client}-->{}", role.name),
            ),
        };
        if let Some(id) = id {
            written(ctx.summary, kind, &name, id);
        }
    }
    let mut groups: BTreeMap<&str, Uuid> = ctx
        .there
        .groups
        .iter()
        .map(|(path, id)| (path.as_str(), *id))
        .collect();
    let made = write_groups(tx, org_id, ctx.plan, &roles, &clients, ctx.summary).await?;
    for (path, id) in &made {
        written(ctx.summary, ResourceType::Group, path, *id);
    }
    groups.extend(made);

    let mut users: Vec<&PlannedUser> = ctx.plan.users.iter().collect();
    users.sort_by_cached_key(|user| write_order(user));
    for user in users {
        let made = {
            let mut uctx = UserWriteCtx {
                org_id,
                group_ids: &groups,
                roles: &roles,
                clients: &clients,
                ended: ctx.ended,
                run: ctx.run,
                summary: ctx.summary,
            };
            write_user(tx, user, &mut uctx).await?
        };
        if let Some(id) = made {
            written(ctx.summary, ResourceType::User, &user.username, id);
        }
    }

    for client in &ctx.plan.clients {
        let name = client.keycloak_client_id.as_str();
        let Some(client_id) = clients.get(name).cloned() else {
            continue;
        };
        let exported = ctx.plan.service_accounts.iter().find(|a| a.client == name);
        {
            let mut sctx = ServiceAccountCtx {
                org_id,
                group_ids: &groups,
                roles: &roles,
                clients: &clients,
                summary: ctx.summary,
            };
            write_service_account(tx, client, &client_id, exported, &mut sctx).await?;
        }
        if let Some(made) =
            keycloak::service_account_of_client_in_tx(tx, org_id, &client_id).await?
        {
            written(
                ctx.summary,
                ResourceType::User,
                &made.username,
                made.user_id,
            );
        }
    }
    Ok(())
}

struct There {
    clients: BTreeMap<String, String>,
    roles: BTreeMap<(Option<String>, String), Uuid>,
    groups: BTreeMap<String, Uuid>,
}

impl There {
    async fn load(tx: &mut Tx, org_id: Uuid) -> Result<Self, TxError> {
        let admin_roles = keycloak::seed_realm_management_in_tx(tx, org_id).await?;
        let org_b = uuid(org_id);
        let broker_id = broker_client_id(org_id);
        let mut clients: BTreeMap<String, String> = BTreeMap::new();
        for doc in tx.list(OAUTH_CLIENTS, doc! { "org_id": &org_b }).await? {
            let cid = doc.text("_id")?;
            if cid == broker_id {
                continue;
            }
            let kc_name = doc
                .opt_text("keycloak_client_id")?
                .unwrap_or_else(|| cid.clone());
            clients.insert(kc_name, cid);
        }
        for doc in tx
            .list(SAML_SERVICE_PROVIDERS, doc! { "org_id": &org_b })
            .await?
        {
            let id = doc.uuid("_id")?;
            clients.insert(doc.text("entity_id")?, format!("saml:{id}"));
        }

        let mut roles: BTreeMap<(Option<String>, String), Uuid> = BTreeMap::new();
        for doc in tx.list(KEYCLOAK_ROLES, doc! { "org_id": &org_b }).await? {
            roles.insert(
                (doc.opt_text("client_id")?, doc.text("name")?),
                doc.uuid("_id")?,
            );
        }
        roles.extend(RoleIds::of_client(&realm_management_client_id(org_id), admin_roles).0);

        let group_docs = tx.list(GROUPS, doc! { "org_id": &org_b }).await?;
        let mut by_id: HashMap<Uuid, (String, Option<Uuid>)> =
            HashMap::with_capacity(group_docs.len());
        for doc in &group_docs {
            by_id.insert(
                doc.uuid("_id")?,
                (doc.text("name")?, doc.opt_uuid("parent_group_id")?),
            );
        }
        let mut groups: BTreeMap<String, Uuid> = BTreeMap::new();
        for &id in by_id.keys() {
            let mut segments = Vec::new();
            let mut cur = Some(id);
            let mut seen = HashSet::new();
            let mut valid = true;
            while let Some(gid) = cur {
                if !seen.insert(gid) {
                    valid = false;
                    break;
                }
                let Some((name, parent)) = by_id.get(&gid) else {
                    valid = false;
                    break;
                };
                segments.push(name.as_str());
                cur = *parent;
            }
            if valid && !segments.is_empty() {
                segments.reverse();
                groups.insert(format!("/{}", segments.join("/")), id);
            }
        }

        Ok(There {
            clients,
            roles,
            groups,
        })
    }

    async fn check(
        &self,
        tx: &mut Tx,
        org_id: Uuid,
        plan: &ImportPlan,
        summary: &mut ImportSummary,
    ) -> Result<(), TxError> {
        let mut there = |subject: String| {
            finding(
                summary,
                Severity::Error,
                subject,
                "it is in the realm already".to_string(),
            );
        };
        for client in plan
            .clients
            .iter()
            .map(|c| &c.keycloak_client_id)
            .chain(plan.saml_clients.iter().map(|c| &c.keycloak_client_id))
        {
            if self.clients.contains_key(client) {
                there(format!("client:{client}"));
            }
        }
        for role in &plan.roles {
            let client = role
                .client
                .as_ref()
                .map(|c| self.clients.get(c).cloned().unwrap_or_default());
            if self.roles.contains_key(&(client, role.name.clone())) {
                there(format!("role:{}", role.name));
            }
        }
        for group in &plan.groups {
            if self.groups.contains_key(&group.path) {
                there(format!("group:{}", group.path));
            }
        }
        let ids: Vec<&str> = plan.clients.iter().map(|c| c.client_id.as_str()).collect();
        let mut taken_clients = HashSet::new();
        for batch in ids.chunks(IN_BATCH) {
            for doc in tx
                .list(OAUTH_CLIENTS, doc! { "_id": { "$in": batch } })
                .await?
            {
                taken_clients.insert(doc.text("_id")?);
            }
        }
        for client in plan
            .clients
            .iter()
            .filter(|c| taken_clients.contains(&c.client_id))
        {
            if !self.clients.contains_key(&client.keycloak_client_id) {
                there(format!("client:{}", client.keycloak_client_id));
            }
        }
        let keys: Vec<String> = plan
            .users
            .iter()
            .filter_map(|u| user_name_key(&u.username))
            .collect();
        for batch in keys.chunks(IN_BATCH) {
            for doc in tx
                .list(
                    SCIM_USERS,
                    doc! { "org_id": uuid(org_id), "user_name_key": { "$in": batch } },
                )
                .await?
            {
                there(format!("user:{}", doc.text("user_name")?));
            }
        }
        Ok(())
    }
}

fn conflict() -> TxError {
    Error::Conflict("the realm was changed at the same time: nothing was written".to_string())
        .into()
}

async fn delete(
    tx: &mut Tx,
    org_id: Uuid,
    partial: &PartialRun,
    ended: &mut Ended,
    jobs: &mut Vec<Pending>,
    summary: &mut ImportSummary,
) -> Result<(), TxError> {
    let replaced = &partial.replaced;
    let org_b = uuid(org_id);

    let mut deleted_client_ids: Vec<String> = replaced.clients.clone();
    deleted_client_ids.extend(replaced.saml_clients.iter().map(|id| format!("saml:{id}")));
    if !replaced.roles.is_empty() || !deleted_client_ids.is_empty() {
        let mut affected: HashSet<Uuid> = HashSet::new();
        for doc in tx.list(KEYCLOAK_ROLES, doc! { "org_id": &org_b }).await? {
            let rid = doc.uuid("_id")?;
            let cid = doc.opt_text("client_id")?;
            if replaced.roles.contains(&rid)
                || cid
                    .as_deref()
                    .is_some_and(|c| deleted_client_ids.iter().any(|d| d == c))
            {
                affected.insert(rid);
            }
        }
        // Expand upward through composite roles.
        let comps = tx
            .list(KEYCLOAK_ROLE_COMPOSITES, doc! { "org_id": &org_b })
            .await?;
        loop {
            let before = affected.len();
            for comp in &comps {
                let parent = comp.uuid("parent_id")?;
                let child = comp.uuid("child_id")?;
                if affected.contains(&child) {
                    affected.insert(parent);
                }
            }
            if affected.len() == before {
                break;
            }
        }
        if !affected.is_empty() {
            let mut affected_groups: HashSet<Uuid> = HashSet::new();
            for doc in tx
                .list(KEYCLOAK_ROLE_MAPPINGS, doc! { "org_id": &org_b })
                .await?
            {
                if affected.contains(&doc.uuid("role_id")?) {
                    match doc.text("holder_kind")?.as_str() {
                        "user" => ended.members.push(doc.uuid("holder_id")?),
                        "group" => {
                            affected_groups.insert(doc.uuid("holder_id")?);
                        }
                        _ => {}
                    }
                }
            }
            let group_vec: Vec<Uuid> = affected_groups.into_iter().collect();
            for batch in group_vec.chunks(IN_BATCH) {
                for gm in tx
                    .list(
                        GROUP_MEMBERS,
                        doc! {
                            "org_id": &org_b,
                            "group_id": { "$in": uuids(batch.iter().copied()) },
                        },
                    )
                    .await?
                {
                    ended.members.push(gm.uuid("user_id")?);
                }
            }
        }
    }

    delete_clients(
        tx,
        org_id,
        &replaced.clients,
        partial.limited,
        partial.operator,
        jobs,
        summary,
    )
    .await?;

    for &sp_id in &replaced.saml_clients {
        if !saml::delete_service_provider(tx, org_id, sp_id).await? {
            return Err(conflict());
        }
        jobs.push(Job::SamlParticipants(org_id, sp_id).leave(tx).await?);
    }

    let rm_client = realm_management_client_id(org_id);
    for &role_id in &replaced.roles {
        let Some(role_doc) = tx
            .find(
                KEYCLOAK_ROLES,
                doc! { "_id": uuid(role_id), "org_id": &org_b },
            )
            .await?
        else {
            return Err(conflict());
        };
        if role_doc.opt_text("client_id")?.as_deref() == Some(rm_client.as_str()) {
            return Err(conflict());
        }
        if !keycloak::delete_role_by_id_in_tx(tx, org_id, role_id).await? {
            return Err(conflict());
        }
    }

    if !replaced.providers.is_empty() {
        for batch in replaced.providers.chunks(IN_BATCH) {
            let p_ids = uuids(batch.iter().copied());
            for collection in [BROKER_LINKS, SAML_LINKS] {
                for doc in tx
                    .list(
                        collection,
                        doc! { "org_id": &org_b, "provider_id": { "$in": p_ids.clone() } },
                    )
                    .await?
                {
                    ended.members.push(doc.uuid("user_id")?);
                }
            }
        }
        for &provider_id in &replaced.providers {
            let epoch = match broker::delete_provider_by_id_in_tx(tx, org_id, provider_id).await? {
                Some(epoch) => epoch,
                None => match saml::delete_provider(tx, org_id, provider_id).await? {
                    Some(epoch) => epoch,
                    None => return Err(conflict()),
                },
            };
            jobs.push(Job::Links(epoch).leave(tx).await?);
        }
    }

    delete_groups(tx, org_id, &replaced.groups, ended, jobs).await?;
    for &user_id in &BTreeSet::from_iter(replaced.users.iter().copied()) {
        delete_user(tx, org_id, user_id, ended, summary).await?;
    }
    Ok(())
}

async fn delete_clients(
    tx: &mut Tx,
    org_id: Uuid,
    clients: &[String],
    limited: bool,
    operator: bool,
    jobs: &mut Vec<Pending>,
    summary: &mut ImportSummary,
) -> Result<(), TxError> {
    if clients.is_empty() {
        return Ok(());
    }
    let mut sorted: Vec<&str> = clients.iter().map(String::as_str).collect();
    sorted.sort_unstable();
    let mut loaded = Vec::with_capacity(sorted.len());
    for &cid in &sorted {
        let Some(doc) = tx
            .find(OAUTH_CLIENTS, doc! { "_id": cid, "org_id": uuid(org_id) })
            .await?
        else {
            return Err(conflict());
        };
        if !tx.touch(OAUTH_CLIENTS, cid).await? {
            return Err(conflict());
        }
        loaded.push((cid, doc));
    }
    if limited {
        for (_, doc) in &loaded {
            let meta: serde_json::Value = doc.json("metadata")?;
            let scope = meta.get("scope").and_then(serde_json::Value::as_str);
            if scope
                .unwrap_or_default()
                .split(' ')
                .any(|s| ADMINISTRATIVE_SCOPES.contains(&s))
            {
                return Err(Error::forbidden(
                    "this would reach administration rights you do not hold",
                )
                .into());
            }
        }
    }
    if !operator {
        for batch in sorted.chunks(IN_BATCH) {
            if tx
                .find(
                    OAUTH_CLIENT_POLICIES,
                    doc! { "_id": { "$in": batch }, "all_organizations": true },
                )
                .await?
                .is_some()
            {
                return Err(Error::forbidden("HTTP 403 Forbidden").into());
            }
        }
    }
    let mut agent_names = Vec::new();
    for (cid, doc) in &loaded {
        if tx.find(AGENTS, doc! { "_id": *cid }).await?.is_some() {
            let name = doc
                .opt_text("keycloak_client_id")?
                .unwrap_or_else(|| (*cid).to_string());
            agent_names.push(name);
        }
    }
    if !agent_names.is_empty() {
        if limited {
            return Err(
                Error::forbidden("this would reach administration rights you do not hold").into(),
            );
        }
        for name in agent_names {
            finding(
                summary,
                Severity::Error,
                format!("client:{name}"),
                "it belongs to an agent: disable the agent instead".to_string(),
            );
        }
        return Ok(());
    }

    let at = micros(now());
    for &cid in &sorted {
        let (deleted, authz_job) = oauth_client::delete_client(tx, cid, None).await?;
        if !deleted {
            return Err(conflict());
        }
        if let Some(job) = authz_job {
            jobs.push(job);
        }
        for collection in [
            CONSENTS,
            PUSHED_REQUESTS,
            DEVICE_AUTHORIZATIONS,
            BACKCHANNEL_REQUESTS,
            LOGOUT_PARTICIPANTS,
        ] {
            tx.delete(collection, doc! { "client_id": cid }).await?;
        }
        tx.delete(
            AUTHORIZATION_CODES,
            doc! { "client_id": cid, "consumed_at": mongodb::bson::Bson::Null },
        )
        .await?;
        tx.update_all(
            REFRESH_FAMILIES,
            doc! { "client_id": cid, "revoked_at": mongodb::bson::Bson::Null },
            doc! { "$set": { "revoked_at": at, "revoked_reason": "revoked" } },
        )
        .await?;
    }
    Ok(())
}

async fn delete_groups(
    tx: &mut Tx,
    org_id: Uuid,
    groups: &[Uuid],
    ended: &mut Ended,
    jobs: &mut Vec<Pending>,
) -> Result<(), TxError> {
    if groups.is_empty() {
        return Ok(());
    }
    let org_b = uuid(org_id);
    let all_docs = tx.list(GROUPS, doc! { "org_id": &org_b }).await?;
    let mut children_of: HashMap<Uuid, Vec<Uuid>> = HashMap::new();
    let mut present: HashSet<Uuid> = HashSet::new();
    for doc in &all_docs {
        let id = doc.uuid("_id")?;
        present.insert(id);
        if let Some(parent) = doc.opt_uuid("parent_group_id")? {
            children_of.entry(parent).or_default().push(id);
        }
    }
    if groups.iter().any(|g| !present.contains(g)) {
        return Err(conflict());
    }
    let mut under: Vec<Uuid> = Vec::new();
    let mut seen: HashSet<Uuid> = HashSet::new();
    let mut stack: Vec<Uuid> = groups.to_vec();
    while let Some(gid) = stack.pop() {
        if !seen.insert(gid) {
            continue;
        }
        under.push(gid);
        if let Some(kids) = children_of.get(&gid) {
            stack.extend(kids.iter().copied());
        }
    }
    for batch in under.chunks(IN_BATCH) {
        let ids = uuids(batch.iter().copied());
        for gm in tx
            .list(
                GROUP_MEMBERS,
                doc! { "org_id": &org_b, "group_id": { "$in": ids.clone() } },
            )
            .await?
        {
            ended.members.push(gm.uuid("user_id")?);
        }
        tx.delete(GROUPS, doc! { "org_id": &org_b, "_id": { "$in": ids } })
            .await?;
    }
    jobs.push(Job::Groups(under).leave(tx).await?);
    Ok(())
}

async fn delete_user(
    tx: &mut Tx,
    org_id: Uuid,
    user_id: Uuid,
    ended: &mut Ended,
    summary: &mut ImportSummary,
) -> Result<(), TxError> {
    if !tx.touch(USERS, uuid(user_id)).await? {
        return Err(conflict());
    }
    let Some(user_doc) = tx.find(USERS, doc! { "_id": uuid(user_id) }).await? else {
        return Err(conflict());
    };
    let mid = member_id(org_id, user_id);
    let Some(member_doc) = tx.find(MEMBERSHIPS, doc! { "_id": &mid }).await? else {
        return Err(conflict());
    };
    let scim_doc = tx.find(SCIM_USERS, doc! { "_id": &mid }).await?;
    let role = member_doc.text("role")?;
    let name = match scim_doc.as_ref().map(|d| d.text("user_name")).transpose()? {
        Some(n) => n,
        None => user_doc
            .opt_text("email")?
            .unwrap_or_else(|| user_id.to_string()),
    };
    let owned = scim_doc
        .as_ref()
        .map(|d| d.flag("owns_account"))
        .transpose()?
        .unwrap_or(false);
    let disabled = user_doc.opt_at("disabled_at")?.is_some();
    let directory = tx
        .find(DIRECTORY_USERS, doc! { "_id": uuid(user_id) })
        .await?
        .is_some();
    let sponsor = tx
        .find(AGENTS, doc! { "sponsor_user_id": uuid(user_id) })
        .await?
        .is_some();
    let prev_since = user_doc
        .opt_at("sign_ins_since")?
        .max(member_doc.opt_at("sign_ins_since")?);
    let elsewhere = relied_on_elsewhere_in_tx(tx, org_id, user_id).await?;

    let why = if role != Role::Member.as_str() {
        "its membership role is not that of a plain member: change the user instead"
    } else if elsewhere || !owned {
        "its account is not of this realm alone: change the user instead"
    } else if disabled {
        "a platform operator disabled its account"
    } else if directory {
        "it comes from a directory"
    } else if sponsor {
        "it answers for an agent: change the user instead"
    } else {
        ended.replaced.push((user_id, prev_since));
        if let Some(email) = user_doc.opt_text("email")? {
            let lower = normalized(&email);
            email_value(&[&lower])
                .release(tx, &user_id.to_string())
                .await?;
        }
        if let Some(scim) = &scim_doc {
            let org_str = org_id.to_string();
            let key = scim.text("user_name_key")?;
            user_name_value(&[&org_str, &key])
                .release(tx, &user_id.to_string())
                .await?;
            tx.delete(SCIM_USERS, doc! { "_id": &mid }).await?;
        }
        // Delete child documents synchronously so the replacement user may
        // immediately reuse the same `user_id` inside this transaction without
        // a deferred `Job::Account` deleting the newly written records.
        let of_user = doc! { "user_id": uuid(user_id) };
        for collection in [
            MEMBERSHIPS,
            GROUP_MEMBERS,
            LOCKOUTS,
            PASSWORD_RESETS,
            MFA_CHALLENGES,
            WEBAUTHN_CHALLENGES,
            WEBAUTHN_CREDENTIALS,
            AUTHORIZATION_CODES,
            CONSENTS,
            USER_ATTRIBUTES,
            BROKER_LINKS,
            SAML_LINKS,
            FEDERATED_IDENTITIES,
            BACKCHANNEL_REQUESTS,
            SESSIONS,
            SESSION_ACTIVITY,
            REFRESH_FAMILIES,
            REFRESH_TOKENS,
            MEMBER_REQUIRED_ACTIONS,
        ] {
            tx.delete(collection, of_user.clone()).await?;
        }
        tx.delete(
            KEYCLOAK_ROLE_MAPPINGS,
            doc! { "holder_id": uuid(user_id), "holder_kind": "user" },
        )
        .await?;
        tx.update_all(
            LOGOUT_PARTICIPANTS,
            doc! { "user_id": uuid(user_id), "ended": false },
            doc! { "$set": { "ended": true } },
        )
        .await?;
        for collection in [CREDENTIALS, MFA, USERS] {
            tx.delete(collection, doc! { "_id": uuid(user_id) }).await?;
        }
        return Ok(());
    };

    if tx
        .find(ORGANIZATIONS, doc! { "_id": uuid(org_id) })
        .await?
        .is_none()
    {
        return Err(no_org(org_id).into());
    }
    finding(
        summary,
        Severity::Error,
        format!("user:{name}"),
        format!("it cannot be replaced: {why}"),
    );
    Ok(())
}
