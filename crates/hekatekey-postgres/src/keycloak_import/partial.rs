//! Writing into a realm that is there already: what the run replaces is
//! deleted, the rest of the plan is new, and nothing else is touched. What
//! the realm got since the plan was made stands in the way; it is never
//! changed in place.

use std::collections::BTreeSet;

use hekatekey_identity::keycloak_contents::partial::ResourceType;
use hekatekey_identity::keycloak_import::PartialRun;
use hekatekey_identity::keycloak_representation::client::client_uuid;
use hekatekey_identity::role::Role;
use hekatekey_identity::ssf::{SCOPE_MANAGE, SCOPE_READ};

use super::*;

pub(super) async fn import(
    pool: &PgPool,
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
    let org_id = partial.org_id;
    let hashes = secret_hashes(plan).await?;
    let mut tx = pool.begin().await.map_err(db_err)?;
    lock_import(&mut tx, &plan.slug).await?;
    lock_realm(&mut tx, org_id).await?;
    let mut summary = ImportSummary {
        org_id,
        dry_run: run.dry_run,
        ..ImportSummary::default()
    };
    let before = admin_grants(&mut tx, org_id).await?;
    let mut ended = Ended::default();
    delete(&mut tx, org_id, partial, &mut ended, &mut summary).await?;
    let there = There::load(&mut tx, org_id).await?;
    if summary.findings.is_empty() {
        there.check(&mut tx, org_id, plan, &mut summary).await?;
    }
    // Before anything is written: what is found then would be changed.
    if !summary.findings.is_empty() {
        tx.rollback().await.map_err(db_err)?;
        summary.refused = true;
        return Ok(summary);
    }
    write(
        &mut tx,
        plan,
        policy,
        run,
        &there,
        &hashes,
        &mut ended,
        &mut summary,
    )
    .await?;

    let grants = admin_grants(&mut tx, org_id).await?.into_iter();
    summary.admin_grants = grants.filter(|grant| !before.contains(grant)).collect();
    summary.refused = stands_in_the_way(&summary);
    if run.dry_run || summary.refused {
        tx.rollback().await.map_err(db_err)?;
    } else {
        ended.record(&mut tx, org_id).await?;
        tx.commit().await.map_err(db_err)?;
    }
    Ok(summary)
}

#[allow(clippy::too_many_arguments)]
async fn write(
    tx: &mut Transaction<'_, Postgres>,
    plan: &ImportPlan,
    policy: &RegistrationPolicy,
    run: &ImportRun,
    there: &There,
    hashes: &BTreeMap<String, String>,
    ended: &mut Ended,
    summary: &mut ImportSummary,
) -> Result<(), Error> {
    let org_id = summary.org_id;
    let written = |summary: &mut ImportSummary, kind: ResourceType, name: &str, id: Uuid| {
        summary.written.insert((kind, name.to_string()), id);
    };
    let known = there.clients.iter();
    let mut clients: BTreeMap<&str, String> = known
        .map(|(name, id)| (name.as_str(), id.clone()))
        .collect();
    // Also makes them where nobody has asked for them yet.
    keycloak_admin_store::seed_client_scopes_in(tx, org_id, &client_scope::builtins()).await?;
    let scopes = scope_ids(tx, org_id).await?;
    for client in &plan.clients {
        let made = write_client(tx, org_id, client, policy, run, hashes, summary).await?;
        if let Some(id) = made {
            write_client_claims(tx, org_id, client, &id, &scopes, summary).await?;
            let name = client.keycloak_client_id.as_str();
            written(summary, ResourceType::Client, name, client_uuid(&id));
            clients.insert(name, id);
        }
    }
    for client in &plan.saml_clients {
        if let Some(id) = write_saml_client(tx, org_id, client, summary).await? {
            let name = client.keycloak_client_id.as_str();
            written(summary, ResourceType::Client, name, client_uuid(&id));
            clients.insert(name, id);
        }
    }
    for provider in &plan.identity_providers {
        let made = broker_store::insert_provider(tx, provider).await?;
        let kind = ResourceType::IdentityProvider;
        written(summary, kind, &made.alias, made.id);
    }
    for provider in &plan.saml_identity_providers {
        let made = saml_store::insert_provider(tx, provider).await?;
        let kind = ResourceType::IdentityProvider;
        written(summary, kind, &made.alias, made.id);
    }
    let known = RoleIds(there.roles.clone());
    let roles = write_roles(tx, org_id, plan, &clients, known, summary).await?;
    for role in &plan.roles {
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
            written(summary, kind, &name, id);
        }
    }
    let known = there.groups.iter();
    let mut groups: BTreeMap<&str, Uuid> = known.map(|(path, id)| (path.as_str(), *id)).collect();
    let made = write_groups(tx, org_id, plan, &roles, &clients, summary).await?;
    for (path, id) in &made {
        written(summary, ResourceType::Group, path, *id);
    }
    groups.extend(made);
    let mut users: Vec<&PlannedUser> = plan.users.iter().collect();
    users.sort_by_cached_key(|user| write_order(user));
    for user in users {
        let made = write_user(
            tx, org_id, user, &groups, &roles, &clients, ended, run, summary,
        );
        if let Some(id) = made.await? {
            written(summary, ResourceType::User, &user.username, id);
        }
    }
    for client in &plan.clients {
        let name = client.keycloak_client_id.as_str();
        let Some(client_id) = clients.get(name).cloned() else {
            continue;
        };
        let mut accounts = plan.service_accounts.iter();
        let exported = accounts.find(|account| account.client == name);
        let account = (client, client_id.as_str());
        write_service_account(
            tx, org_id, account.0, account.1, exported, &groups, &roles, &clients, summary,
        )
        .await?;
        if let Some(made) = keycloak_service_account_store::of_client(&mut **tx, &client_id).await?
        {
            written(summary, ResourceType::User, &made.username, made.user_id);
        }
    }
    for client in &plan.clients {
        let written_id = clients.get(client.keycloak_client_id.as_str());
        if let (Some(client_id), Some(exported)) = (written_id, &client.authorization) {
            let refused =
                authorization_services_import::import(tx, org_id, client_id, exported).await?;
            if let Some(why) = refused {
                finding(
                    summary,
                    Severity::Error,
                    format!("client:{}", client.keycloak_client_id),
                    format!(
                        "none of its authorization settings are imported, so that no decision is \
                         made on part of them: {why}"
                    ),
                );
            }
        }
    }
    Ok(())
}

/// What the realm has once the replaced are gone.
struct There {
    /// Hekatekey's id by Keycloak's `clientId`.
    clients: BTreeMap<String, String>,
    roles: BTreeMap<(Option<String>, String), Uuid>,
    /// By path.
    groups: BTreeMap<String, Uuid>,
}

impl There {
    async fn load(tx: &mut Transaction<'_, Postgres>, org_id: Uuid) -> Result<Self, Error> {
        // Also creates them where nobody has asked for them yet.
        let admin_roles = keycloak_service_account_store::seed_realm_management(tx, org_id).await?;
        let clients: Vec<(String, String)> = sqlx::query_as(
            "SELECT coalesce(k.keycloak_client_id, c.client_id), c.client_id \
             FROM hekatekey_oauth_clients c \
             LEFT JOIN hekatekey_keycloak_clients k ON k.client_id = c.client_id \
             WHERE c.org_id = $1 AND c.client_id <> $2 \
             UNION ALL \
             SELECT entity_id, 'saml:' || id FROM hekatekey_saml_service_providers \
             WHERE org_id = $1",
        )
        .bind(org_id)
        .bind(broker_client_id(org_id))
        .fetch_all(&mut **tx)
        .await
        .map_err(db_err)?;
        let roles: Vec<(Option<String>, String, Uuid)> = sqlx::query_as(
            "SELECT client_id, name, role_id FROM hekatekey_keycloak_roles WHERE org_id = $1",
        )
        .bind(org_id)
        .fetch_all(&mut **tx)
        .await
        .map_err(db_err)?;
        let groups: Vec<(String, Uuid)> = sqlx::query_as(
            "WITH RECURSIVE paths (group_id, path) AS ( \
                 SELECT group_id, '/' || name FROM hekatekey_groups \
                 WHERE org_id = $1 AND parent_group_id IS NULL \
                 UNION ALL \
                 SELECT g.group_id, p.path || '/' || g.name FROM hekatekey_groups g \
                 JOIN paths p ON g.parent_group_id = p.group_id \
             ) SELECT path, group_id FROM paths",
        )
        .bind(org_id)
        .fetch_all(&mut **tx)
        .await
        .map_err(db_err)?;
        let mut roles: BTreeMap<_, _> = roles
            .into_iter()
            .map(|(client, name, id)| ((client, name), id))
            .collect();
        roles.extend(RoleIds::of_client(&realm_management_client_id(org_id), admin_roles).0);
        Ok(There {
            clients: clients.into_iter().collect(),
            roles,
            groups: groups.into_iter().collect(),
        })
    }

    /// Tell the items of `plan` that are there: made by someone else since
    /// it was read.
    async fn check(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        org_id: Uuid,
        plan: &ImportPlan,
        summary: &mut ImportSummary,
    ) -> Result<(), Error> {
        let mut there = |subject: String| {
            let message = "it is in the realm already";
            finding(summary, Severity::Error, subject, message.to_string());
        };
        let oidc = plan.clients.iter().map(|c| &c.keycloak_client_id);
        let saml = plan.saml_clients.iter().map(|c| &c.keycloak_client_id);
        for client in oidc.chain(saml) {
            if self.clients.contains_key(client) {
                there(format!("client:{client}"));
            }
        }
        for role in &plan.roles {
            let client = role.client.as_ref();
            // A client of the plan has none yet.
            let client = client.map(|c| self.clients.get(c).cloned().unwrap_or_default());
            if self.roles.contains_key(&(client, role.name.clone())) {
                there(format!("role:{}", role.name));
            }
        }
        for group in &plan.groups {
            if self.groups.contains_key(&group.path) {
                there(format!("group:{}", group.path));
            }
        }
        // One that had the clientId, and another name now, keeps its id.
        let ids: Vec<&str> = plan.clients.iter().map(|c| c.client_id.as_str()).collect();
        let taken: Vec<String> = sqlx::query_scalar(
            "SELECT client_id FROM hekatekey_oauth_clients WHERE client_id = ANY($1)",
        )
        .bind(&ids)
        .fetch_all(&mut **tx)
        .await
        .map_err(db_err)?;
        for client in plan.clients.iter().filter(|c| taken.contains(&c.client_id)) {
            if !self.clients.contains_key(&client.keycloak_client_id) {
                there(format!("client:{}", client.keycloak_client_id));
            }
        }
        let users = plan.users.iter();
        let keys: Vec<String> = users.filter_map(|u| user_name_key(&u.username)).collect();
        let taken: Vec<String> = sqlx::query_scalar(
            "SELECT user_name FROM hekatekey_scim_users \
             WHERE org_id = $1 AND user_name_key = ANY($2)",
        )
        .bind(org_id)
        .bind(&keys)
        .fetch_all(&mut **tx)
        .await
        .map_err(db_err)?;
        for name in taken {
            there(format!("user:{name}"));
        }
        Ok(())
    }
}

/// Scopes that administer an organization.
const ADMINISTRATIVE_SCOPES: [&str; 4] = ["realm-admin", "scim", SCOPE_MANAGE, SCOPE_READ];

/// Delete what is replaced, or say why it cannot be.
async fn delete(
    tx: &mut Transaction<'_, Postgres>,
    org_id: Uuid,
    partial: &PartialRun,
    ended: &mut Ended,
    summary: &mut ImportSummary,
) -> Result<(), Error> {
    let replaced = &partial.replaced;
    let gone = |deleted: u64, asked: usize| match usize::try_from(deleted) == Ok(asked) {
        true => Ok(()),
        // Someone else deleted one since the plan was made.
        false => Err(Error::Conflict(
            "the realm was changed at the same time: nothing was written".to_string(),
        )),
    };
    let mut deleted_client_ids: Vec<String> = replaced.clients.clone();
    deleted_client_ids.extend(replaced.saml_clients.iter().map(|id| format!("saml:{id}")));
    if !replaced.roles.is_empty() || !deleted_client_ids.is_empty() {
        let role_holders: Vec<Uuid> = sqlx::query_scalar(
            "WITH RECURSIVE affected (role_id) AS ( \
                 SELECT role_id FROM hekatekey_keycloak_roles \
                 WHERE org_id = $1 AND (role_id = ANY($2) OR client_id = ANY($3)) \
                 UNION \
                 SELECT c.parent_id FROM hekatekey_keycloak_role_composites c \
                 JOIN affected a ON a.role_id = c.child_id \
             ) \
             SELECT DISTINCT user_id FROM hekatekey_keycloak_user_roles \
             WHERE org_id = $1 AND role_id IN (SELECT role_id FROM affected) \
             UNION \
             SELECT DISTINCT gm.user_id FROM hekatekey_group_members gm \
             JOIN hekatekey_keycloak_group_roles gr ON gr.group_id = gm.group_id \
             WHERE gm.org_id = $1 AND gr.role_id IN (SELECT role_id FROM affected)",
        )
        .bind(org_id)
        .bind(&replaced.roles)
        .bind(&deleted_client_ids)
        .fetch_all(&mut **tx)
        .await
        .map_err(db_err)?;
        ended.members.extend(role_holders);
    }
    delete_clients(
        tx,
        org_id,
        &replaced.clients,
        partial.limited,
        partial.operator,
        summary,
    )
    .await?;
    let deleted = sqlx::query(
        "DELETE FROM hekatekey_saml_service_providers WHERE org_id = $1 AND id = ANY($2)",
    )
    .bind(org_id)
    .bind(&replaced.saml_clients)
    .execute(&mut **tx)
    .await
    .map_err(db_err)?;
    gone(deleted.rows_affected(), replaced.saml_clients.len())?;

    let deleted = sqlx::query(
        "DELETE FROM hekatekey_keycloak_roles \
         WHERE org_id = $1 AND role_id = ANY($2) AND client_id IS DISTINCT FROM $3",
    )
    .bind(org_id)
    .bind(&replaced.roles)
    .bind(realm_management_client_id(org_id))
    .execute(&mut **tx)
    .await
    .map_err(db_err)?;
    gone(deleted.rows_affected(), replaced.roles.len())?;

    if !replaced.providers.is_empty() {
        let linked: Vec<Uuid> = sqlx::query_scalar(
            "SELECT DISTINCT account_id FROM hekatekey_broker_federated_identities \
             WHERE org_id = $1 AND provider_id = ANY($2) \
             UNION \
             SELECT DISTINCT account_id FROM hekatekey_saml_federated_identities \
             WHERE org_id = $1 AND provider_id = ANY($2)",
        )
        .bind(org_id)
        .bind(&replaced.providers)
        .fetch_all(&mut **tx)
        .await
        .map_err(db_err)?;
        ended.members.extend(linked);
    }
    let mut deleted = 0;
    for table in ["identity_providers", "saml_identity_providers"] {
        let sql = format!("DELETE FROM hekatekey_{table} WHERE org_id = $1 AND id = ANY($2)");
        let result = sqlx::query(&sql)
            .bind(org_id)
            .bind(&replaced.providers)
            .execute(&mut **tx)
            .await
            .map_err(db_err)?;
        deleted += result.rows_affected();
    }
    gone(deleted, replaced.providers.len())?;

    delete_groups(tx, org_id, &replaced.groups, ended).await?;
    // In one order, as each is locked.
    for user in BTreeSet::from_iter(&replaced.users) {
        delete_user(tx, org_id, *user, ended, summary).await?;
    }
    Ok(())
}

/// Clients, with what is kept of them without a foreign key: the one in
/// their place may have the same id.
async fn delete_clients(
    tx: &mut Transaction<'_, Postgres>,
    org_id: Uuid,
    clients: &[String],
    limited: bool,
    operator: bool,
    summary: &mut ImportSummary,
) -> Result<(), Error> {
    if clients.is_empty() {
        return Ok(());
    }
    let locked: Vec<(String, Option<String>)> = sqlx::query_as(
        "SELECT client_id, metadata ->> 'scope' FROM hekatekey_oauth_clients \
         WHERE org_id = $1 AND client_id = ANY($2) ORDER BY client_id FOR UPDATE",
    )
    .bind(org_id)
    .bind(clients)
    .fetch_all(&mut **tx)
    .await
    .map_err(db_err)?;
    if locked.len() != clients.len() {
        return Err(Error::Conflict(
            "the realm was changed at the same time: nothing was written".to_string(),
        ));
    }
    if limited {
        let administrative = locked.iter().any(|(_, scope)| {
            scope
                .as_deref()
                .unwrap_or_default()
                .split(' ')
                .any(|s| ADMINISTRATIVE_SCOPES.contains(&s))
        });
        if administrative {
            return Err(Error::forbidden(
                "this would reach administration rights you do not hold",
            ));
        }
    }
    if !operator {
        let all_orgs: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM hekatekey_oauth_client_policies \
             WHERE client_id = ANY($1) AND all_organizations = true)",
        )
        .bind(clients)
        .fetch_one(&mut **tx)
        .await
        .map_err(db_err)?;
        if all_orgs {
            return Err(Error::forbidden("HTTP 403 Forbidden"));
        }
    }
    let agents: Vec<String> = sqlx::query_scalar(
        "SELECT coalesce(k.keycloak_client_id, a.client_id) FROM hekatekey_agents a \
         LEFT JOIN hekatekey_keycloak_clients k USING (client_id) WHERE a.client_id = ANY($1)",
    )
    .bind(clients)
    .fetch_all(&mut **tx)
    .await
    .map_err(db_err)?;
    if !agents.is_empty() {
        if limited {
            return Err(Error::forbidden(
                "this would reach administration rights you do not hold",
            ));
        }
        for client in agents {
            let message = "it belongs to an agent: disable the agent instead";
            let subject = format!("client:{client}");
            finding(summary, Severity::Error, subject, message.to_string());
        }
        return Ok(());
    }
    let deleted = sqlx::query(
        "DELETE FROM hekatekey_oauth_clients WHERE org_id = $1 AND client_id = ANY($2)",
    )
    .bind(org_id)
    .bind(clients)
    .execute(&mut **tx)
    .await
    .map_err(db_err)?;
    if usize::try_from(deleted.rows_affected()) != Ok(clients.len()) {
        return Err(Error::Conflict(
            "the realm was changed at the same time: nothing was written".to_string(),
        ));
    }
    for sql in [
        "DELETE FROM hekatekey_oauth_client_policies WHERE client_id = ANY($1)",
        "DELETE FROM hekatekey_consents WHERE client_id = ANY($1)",
        "DELETE FROM hekatekey_authorization_codes \
         WHERE client_id = ANY($1) AND consumed_at IS NULL",
        "DELETE FROM hekatekey_pushed_requests WHERE client_id = ANY($1)",
        "DELETE FROM hekatekey_device_authorizations WHERE client_id = ANY($1)",
        "DELETE FROM hekatekey_backchannel_requests WHERE client_id = ANY($1)",
        "DELETE FROM hekatekey_session_clients WHERE client_id = ANY($1)",
        "UPDATE hekatekey_refresh_families SET revoked_at = now(), revoked_reason = 'revoked' \
         WHERE client_id = ANY($1) AND revoked_at IS NULL",
    ] {
        sqlx::query(sql)
            .bind(clients)
            .execute(&mut **tx)
            .await
            .map_err(db_err)?;
    }
    Ok(())
}

/// Groups, each with those under it.
async fn delete_groups(
    tx: &mut Transaction<'_, Postgres>,
    org_id: Uuid,
    groups: &[Uuid],
    ended: &mut Ended,
) -> Result<(), Error> {
    let found: Vec<Uuid> = sqlx::query_scalar(
        "WITH RECURSIVE under (group_id) AS ( \
             SELECT group_id FROM hekatekey_groups WHERE org_id = $1 AND group_id = ANY($2) \
             UNION \
             SELECT g.group_id FROM hekatekey_groups g JOIN under u ON g.parent_group_id = u.group_id \
         ) SELECT group_id FROM under",
    )
    .bind(org_id)
    .bind(groups)
    .fetch_all(&mut **tx)
    .await
    .map_err(db_err)?;
    if groups.iter().any(|group| !found.contains(group)) {
        return Err(Error::Conflict(
            "the realm was changed at the same time: nothing was written".to_string(),
        ));
    }
    if !found.is_empty() {
        let group_members: Vec<Uuid> = sqlx::query_scalar(
            "SELECT DISTINCT user_id FROM hekatekey_group_members \
             WHERE org_id = $1 AND group_id = ANY($2)",
        )
        .bind(org_id)
        .bind(&found)
        .fetch_all(&mut **tx)
        .await
        .map_err(db_err)?;
        ended.members.extend(group_members);
    }
    sqlx::query("DELETE FROM hekatekey_groups WHERE org_id = $1 AND group_id = ANY($2)")
        .bind(org_id)
        .bind(&found)
        .execute(&mut **tx)
        .await
        .map_err(db_err)?;
    Ok(())
}

/// The account of a member, when it is nobody's but this realm's. Another
/// one is not reached: it signs in elsewhere, or answers for something.
async fn delete_user(
    tx: &mut Transaction<'_, Postgres>,
    org_id: Uuid,
    user_id: Uuid,
    ended: &mut Ended,
    summary: &mut ImportSummary,
) -> Result<(), Error> {
    // Lock the account FOR UPDATE before its membership, in the order sign-ins take.
    sqlx::query("SELECT 1 FROM hekatekey_users WHERE user_id = $1 FOR UPDATE")
        .bind(user_id)
        .execute(&mut **tx)
        .await
        .map_err(db_err)?;
    type ReplacedMember = (
        String,
        String,
        bool,
        bool,
        bool,
        bool,
        Option<chrono::DateTime<Utc>>,
    );
    let member: Option<ReplacedMember> = sqlx::query_as(
        "SELECT m.role, coalesce(s.user_name, u.email, u.user_id::text), \
                coalesce(s.owns_account, false), \
                u.disabled_at IS NOT NULL, \
                EXISTS (SELECT 1 FROM hekatekey_directory_users d WHERE d.user_id = u.user_id), \
                EXISTS (SELECT 1 FROM hekatekey_agents a WHERE a.sponsor_user_id = u.user_id), \
                GREATEST(u.sign_ins_since, m.sign_ins_since) \
         FROM hekatekey_memberships m \
         JOIN hekatekey_users u ON u.user_id = m.user_id \
         LEFT JOIN hekatekey_scim_users s ON s.org_id = m.org_id AND s.user_id = m.user_id \
         WHERE m.org_id = $1 AND m.user_id = $2 FOR UPDATE OF m",
    )
    .bind(org_id)
    .bind(user_id)
    .fetch_optional(&mut **tx)
    .await
    .map_err(db_err)?;
    let Some((role, name, owned, disabled, directory, sponsor, prev_since)) = member else {
        return Err(Error::Conflict(
            "the realm was changed at the same time: nothing was written".to_string(),
        ));
    };
    let elsewhere = member_names::relied_on_elsewhere(tx, org_id, user_id).await?;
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
        sqlx::query("DELETE FROM hekatekey_users WHERE user_id = $1")
            .bind(user_id)
            .execute(&mut **tx)
            .await
            .map_err(db_err)?;
        return Ok(());
    };
    let subject = format!("user:{}", name);
    let message = format!("it cannot be replaced: {why}");
    finding(summary, Severity::Error, subject, message);
    Ok(())
}
