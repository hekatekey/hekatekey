//! Partial import into an existing realm: deletes only what `PartialRun::replaced`
//! names, checks that nothing in the plan was created concurrently, and writes
//! the new items. What does not fit in one transaction is written in several:
//! first all that is replaced but for users, whole, then each other item.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use bson::{doc, Bson, Document};
use hekatekey_core::Error;
use hekatekey_identity::client_scope;
use hekatekey_identity::keycloak_admin_roles::realm_management_client_id;
use hekatekey_identity::keycloak_contents::partial::ResourceType;
use hekatekey_identity::keycloak_import::{
    ImportPlan, ImportRun, ImportSummary, PartialRun, PlannedUser, Severity,
};
use hekatekey_identity::keycloak_representation::client::client_uuid;
use hekatekey_identity::oauth_client::RegistrationPolicy;
use hekatekey_identity::role::Role;
use hekatekey_identity::scim::precis::user_name_key;
use hekatekey_identity::ssf::{SCOPE_MANAGE, SCOPE_READ};
use uuid::Uuid;

use super::{
    admin_grants_in_tx, changed_meanwhile, clients_and_roles, finding, lock_import,
    planned_or_raced, relied_on_elsewhere_in_tx, secret_hashes, stands_in_the_way, too_large,
    write_client, write_client_claims, write_groups, write_order, write_role_composites,
    write_roles, write_saml_client, write_service_account, write_user, ClientsAndRoles, Ended,
    ImportedSecrets, RoleIds, ServiceAccountCtx, UserWriteCtx, IN_BATCH,
};
use crate::db::Db;
use crate::plan::Applied;
use crate::store::org::{
    authorization_changed, email_value, member_id, no_org, normalized, user_name_value,
};
use crate::store::{
    broker, keycloak, oauth_client, refresh, saml, webauthn, AGENTS, AUTHORIZATION_CODES,
    BACKCHANNEL_REQUESTS, BROKER_LINKS, CONSENTS, CREDENTIALS, DEVICE_AUTHORIZATIONS,
    DIRECTORY_USERS, FEDERATED_IDENTITIES, GROUPS, GROUP_MEMBERS, INVITATIONS, KEYCLOAK_ROLES,
    KEYCLOAK_ROLE_COMPOSITES, KEYCLOAK_ROLE_MAPPINGS, LOCKOUTS, LOGOUT_PARTICIPANTS, MEMBERSHIPS,
    MEMBER_REQUIRED_ACTIONS, MFA, MFA_CHALLENGES, OAUTH_CLIENTS, OAUTH_CLIENT_POLICIES,
    ORGANIZATIONS, PASSWORD_RESETS, PUSHED_REQUESTS, REFRESH_FAMILIES, REFRESH_TOKENS, SAML_LINKS,
    SCIM_USERS, SESSIONS, SESSION_ACTIVITY, USERS, USER_ATTRIBUTES, USER_NOT_BEFORE,
    WEBAUTHN_CHALLENGES,
};
use crate::transaction;
use crate::tx::{backoff, Tx, TxError, MAX_ATTEMPTS};
use crate::value::{uuid, uuids, Fields};
use crate::work::{Job, Pending};

/// Scopes that administer an organization.
const ADMINISTRATIVE_SCOPES: [&str; 4] = ["realm-admin", "scim", SCOPE_MANAGE, SCOPE_READ];

pub(super) async fn import(
    db: &Db,
    plan: &ImportPlan,
    policy: &RegistrationPolicy,
    run: &ImportRun,
    partial: &PartialRun,
) -> Result<ImportSummary, Error> {
    if partial.limited
        && (!partial.replaced.providers.is_empty()
            || plan
                .identity_providers
                .iter()
                .any(|p| p.link_by_verified_email)
            || plan
                .saml_identity_providers
                .iter()
                .any(|p| p.settings.link_by_email))
    {
        return Err(Error::forbidden(
            "this would reach administration rights you do not hold",
        ));
    }
    let hashes = secret_hashes(plan).await?;
    let mut purged = false;
    for attempt in 1..=MAX_ATTEMPTS {
        let mut tx = Tx::planning(db).await?;
        let mut replaced = Leftovers::default();
        let planned = plan_partial(&mut tx, plan, policy, run, partial, &hashes, &mut replaced);
        let Some(summary) = planned_or_raced(planned.await)? else {
            backoff(attempt).await;
            continue;
        };
        if summary.refused {
            return Ok(summary);
        }
        let applied = if run.dry_run {
            tx.check_size()?
        } else {
            tx.apply().await?
        };
        match applied {
            Applied::Done => {
                for job in replaced.jobs {
                    job.start(db).await;
                }
                return Ok(summary);
            }
            Applied::Stale => {}
            Applied::Interrupted => {
                return Err(Error::Conflict(
                    "the realm was changed at the same time: a part of the import was written, \
                     import the rest again"
                        .to_string(),
                ));
            }
            Applied::TooLarge(_) if run.dry_run && !replaced.expendable.is_empty() => {
                return Ok(summary);
            }
            Applied::TooLarge(_) if !purged && !replaced.expendable.is_empty() => {
                for (collection, filter) in &replaced.expendable {
                    purge(db, collection, filter).await?;
                }
                purged = true;
            }
            Applied::TooLarge(writes) => return Err(too_large(writes)),
        }
        backoff(attempt).await;
    }
    Err(changed_meanwhile())
}

/// What goes with the items that are replaced.
#[derive(Default)]
struct Leftovers {
    ended: Ended,
    jobs: Vec<Pending>,
    /// Sessions, tokens and consents, of which there may be any number. When
    /// they do not fit in the transaction they go before it: at worst someone
    /// signs in or consents again.
    expendable: Vec<(&'static str, Document)>,
}

impl Leftovers {
    async fn delete(
        &mut self,
        tx: &mut Tx,
        collection: &'static str,
        filter: Document,
    ) -> Result<(), TxError> {
        if tx.delete(collection, filter.clone()).await? > 0 {
            self.expendable.push((collection, filter));
        }
        Ok(())
    }
}

/// Delete what has `filter`, a few at a time.
async fn purge(db: &Db, collection: &str, filter: &Document) -> Result<(), Error> {
    const BATCH: i64 = 300;
    loop {
        let deleted = transaction!(db, |tx| {
            let found = tx.list_limited(collection, filter.clone(), BATCH).await?;
            let ids: Vec<&Bson> = found.iter().filter_map(|d| d.get("_id")).collect();
            for ids in ids.chunks(IN_BATCH) {
                tx.delete(collection, doc! { "_id": { "$in": ids } })
                    .await?;
            }
            Ok(ids.len())
        })?;
        if deleted == 0 {
            return Ok(());
        }
    }
}

/// Write `plan` to `tx`, a transaction that only plans.
async fn plan_partial(
    tx: &mut Tx,
    plan: &ImportPlan,
    policy: &RegistrationPolicy,
    run: &ImportRun,
    partial: &PartialRun,
    hashes: &ImportedSecrets,
    replaced: &mut Leftovers,
) -> Result<ImportSummary, TxError> {
    let org_id = partial.org_id;
    tx.changes_rights_in(org_id)?;
    lock_import(tx, &plan.slug).await?;
    authorization_changed(tx, org_id).await?;
    let mut summary = ImportSummary {
        org_id,
        dry_run: run.dry_run,
        ..ImportSummary::default()
    };
    let before = admin_grants_in_tx(tx, org_id).await?;
    delete(tx, org_id, partial, replaced, &mut summary).await?;
    let there = There::load(tx, org_id).await?;
    if summary.findings.is_empty() {
        there.check(tx, org_id, plan, &mut summary).await?;
    }
    if !summary.findings.is_empty() {
        summary.refused = true;
        return Ok(summary);
    }
    let mut ctx = PartialWriteCtx {
        plan,
        policy,
        run,
        there: &there,
        hashes,
        ended: &mut replaced.ended,
        jobs: &mut replaced.jobs,
        summary: &mut summary,
    };
    write(tx, &mut ctx).await?;

    let grants = admin_grants_in_tx(tx, org_id).await?.into_iter();
    summary.admin_grants = grants.filter(|g| !before.contains(g)).collect();
    summary.refused = stands_in_the_way(&summary);
    if !summary.refused {
        std::mem::take(&mut replaced.ended).record(tx).await?;
    }
    Ok(summary)
}

struct PartialWriteCtx<'a> {
    plan: &'a ImportPlan,
    policy: &'a RegistrationPolicy,
    run: &'a ImportRun,
    there: &'a There,
    hashes: &'a ImportedSecrets,
    ended: &'a mut Ended,
    jobs: &'a mut Vec<Pending>,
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
    // Also makes them where nobody has asked for them yet.
    keycloak::link_service_accounts_in_tx(tx, org_id).await?;
    tx.part();
    keycloak::seed_client_scopes_in_tx(tx, org_id, &client_scope::builtins()).await?;
    let scopes = super::oidc_scope_ids_in_tx(tx, org_id).await?;
    for client in &ctx.plan.clients {
        tx.part();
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
            let links = write_client_claims(tx, org_id, client, &id, &scopes, ctx.summary).await?;
            if let Some(links) = links {
                links.complete(tx).await?;
            }
            let name = client.keycloak_client_id.as_str();
            written(ctx.summary, ResourceType::Client, name, client_uuid(&id));
            clients.insert(name, id);
        }
    }
    for client in &ctx.plan.saml_clients {
        tx.part();
        if let Some(id) = write_saml_client(tx, org_id, client, ctx.summary).await? {
            let name = client.keycloak_client_id.as_str();
            written(ctx.summary, ResourceType::Client, name, client_uuid(&id));
            clients.insert(name, id);
        }
    }
    for provider in &ctx.plan.identity_providers {
        tx.part();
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
        tx.part();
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
    write_role_composites(tx, org_id, ctx.plan, &clients, &roles).await?;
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
        tx.part();
        let made = {
            let mut uctx = UserWriteCtx {
                org_id,
                group_ids: &groups,
                roles: &roles,
                clients: &clients,
                // Who can be replaced is not one, and nobody else is changed.
                owners: &[],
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
        tx.part();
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
    for client in &ctx.plan.clients {
        let written_id = clients.get(client.keycloak_client_id.as_str());
        if let (Some(client_id), Some(exported)) = (written_id, &client.authorization) {
            tx.part();
            let refused_why = crate::store::authorization_services::import_in_tx(
                tx,
                org_id,
                client_id,
                exported,
                ctx.run.dry_run,
                ctx.jobs,
            )
            .await?;
            if let Some(why) = refused_why {
                finding(
                    ctx.summary,
                    Severity::Error,
                    format!("client:{}", client.keycloak_client_id),
                    format!(
                        "none of its authorization settings are imported, so that no \
                         decision is made on part of them: {why}"
                    ),
                );
            }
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
        let ClientsAndRoles { clients, roles } = clients_and_roles(tx, org_id).await?;
        let mut roles = roles.0;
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
        let org = org_id.to_string();
        for key in plan.users.iter().filter_map(|u| user_name_key(&u.username)) {
            let owner = user_name_value(&[&org, &key]).owner_in(tx).await?;
            let Some(Ok(id)) = owner.map(|owner| Uuid::parse_str(&owner)) else {
                continue;
            };
            let member = doc! { "_id": member_id(org_id, id) };
            if let Some(member) = tx.find(SCIM_USERS, member).await? {
                there(format!("user:{}", member.text("user_name")?));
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
    left: &mut Leftovers,
    summary: &mut ImportSummary,
) -> Result<(), TxError> {
    let replaced = &partial.replaced;
    let org_b = uuid(org_id);

    tx.part();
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
                        "user" => left.ended.members.push(doc.uuid("holder_id")?),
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
                        doc! { "group_id": { "$in": uuids(batch.iter().copied()) } },
                    )
                    .await?
                {
                    left.ended.members.push(gm.uuid("user_id")?);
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
        left,
        summary,
    )
    .await?;

    for &sp_id in &replaced.saml_clients {
        if !saml::delete_service_provider(tx, org_id, sp_id).await? {
            return Err(conflict());
        }
        left.jobs
            .push(Job::SamlParticipants(org_id, sp_id).leave(tx).await?);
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
        for &provider_id in &replaced.providers {
            let epoch = match broker::delete_provider_by_id_in_tx(tx, org_id, provider_id).await? {
                Some(epoch) => epoch,
                None => match saml::delete_provider(tx, org_id, provider_id).await? {
                    Some(epoch) => epoch,
                    None => return Err(conflict()),
                },
            };
            // An earlier epoch of the same provider linked nobody any more.
            for collection in [BROKER_LINKS, SAML_LINKS] {
                for link in tx.list(collection, doc! { "epoch": uuid(epoch) }).await? {
                    left.ended.members.push(link.uuid("user_id")?);
                }
            }
            left.jobs.push(Job::Links(epoch).leave(tx).await?);
        }
    }

    delete_groups(tx, org_id, &replaced.groups, left).await?;
    left.ended.end_members(tx, org_id).await?;
    for &user_id in &BTreeSet::from_iter(replaced.users.iter().copied()) {
        tx.part();
        delete_user(tx, org_id, user_id, left, summary).await?;
    }
    Ok(())
}

async fn delete_clients(
    tx: &mut Tx,
    org_id: Uuid,
    clients: &[String],
    limited: bool,
    operator: bool,
    left: &mut Leftovers,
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
            let these = doc! { "_id": { "$in": batch } };
            for policy in tx.list(OAUTH_CLIENT_POLICIES, these).await? {
                if policy.flag("all_organizations")? {
                    return Err(Error::forbidden("HTTP 403 Forbidden").into());
                }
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

    for &cid in &sorted {
        let (deleted, authz_job) = oauth_client::delete_client(tx, cid, None).await?;
        if !deleted {
            return Err(conflict());
        }
        if let Some(job) = authz_job {
            left.jobs.push(job);
        }
        let of_client = doc! { "client_id": cid };
        for collection in [
            CONSENTS,
            PUSHED_REQUESTS,
            DEVICE_AUTHORIZATIONS,
            BACKCHANNEL_REQUESTS,
            LOGOUT_PARTICIPANTS,
        ] {
            left.delete(tx, collection, of_client.clone()).await?;
        }
        // A used one stays, to be known when it is used again.
        let unused = doc! { "client_id": cid, "consumed_at": Bson::Null };
        left.delete(tx, AUTHORIZATION_CODES, unused).await?;
        let families = refresh::revoke_client_families_in_tx(tx, cid).await?;
        left.jobs.push(families);
    }
    Ok(())
}

async fn delete_groups(
    tx: &mut Tx,
    org_id: Uuid,
    groups: &[Uuid],
    left: &mut Leftovers,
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
            .list(GROUP_MEMBERS, doc! { "group_id": { "$in": ids.clone() } })
            .await?
        {
            left.ended.members.push(gm.uuid("user_id")?);
        }
        tx.delete(GROUPS, doc! { "_id": { "$in": ids } }).await?;
    }
    left.jobs.push(Job::Groups(under).leave(tx).await?);
    Ok(())
}

async fn delete_user(
    tx: &mut Tx,
    org_id: Uuid,
    user_id: Uuid,
    left: &mut Leftovers,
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
        left.ended.replaced.push((user_id, prev_since));
        if let Some(email) = user_doc.opt_text("email")? {
            let lower = normalized(&email);
            email_value(&[&lower])
                .release(tx, &user_id.to_string())
                .await?;
        }
        if let Some(phone) = user_doc.opt_text("verified_phone_number")? {
            super::super::oidc::verified_phone_value(&[&phone])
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
            AUTHORIZATION_CODES,
            CONSENTS,
            USER_ATTRIBUTES,
            USER_NOT_BEFORE,
            BROKER_LINKS,
            SAML_LINKS,
            FEDERATED_IDENTITIES,
            BACKCHANNEL_REQUESTS,
            MEMBER_REQUIRED_ACTIONS,
        ] {
            tx.delete(collection, of_user.clone()).await?;
        }
        for collection in [SESSIONS, SESSION_ACTIVITY, REFRESH_FAMILIES, REFRESH_TOKENS] {
            left.delete(tx, collection, of_user.clone()).await?;
        }
        webauthn::delete_user_passkeys_in_tx(tx, user_id).await?;
        let invited = doc! { "invited_by": uuid(user_id) };
        tx.delete(INVITATIONS, invited).await?;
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
