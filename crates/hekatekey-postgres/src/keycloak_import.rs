//! Migration from Keycloak: the writing half. [`import`] applies a
//! [`hekatekey_identity::keycloak_import::ImportPlan`] in ONE transaction:
//! the organization (by slug), its settings, client scopes, roles, groups,
//! clients (with their scopes and protocol mappers) and users with their
//! password hashes and TOTP secrets, and the clients' service accounts. A dry run does
//! exactly the same work and rolls back, so its counts are the real ones.
//!
//! Re-running an import is idempotent: everything is found again through
//! the organization's slug, the `hekatekey_keycloak_*` tables of
//! [`crate::keycloak_store`] (Keycloak clientId → Hekatekey client id) and
//! the members' user names ([`crate::member_names`]), and updated in place. Roles, composites, role
//! mappings and attributes land in the same tables the Keycloak Admin REST
//! API manages, so imported roles show there and in tokens. Two things a re-run never undoes:
//!
//! - a password changed (or rehashed at sign-in) since the last import —
//!   the hash written last time is remembered by fingerprint, and only a
//!   credential still equal to it is replaced;
//! - an account the import did not create (one with the same email, or one
//!   SCIM or the Admin API gave the same user name): it joins the
//!   organization, but its password, MFA and profile are left alone.

mod partial;

use std::collections::{BTreeMap, BTreeSet, HashMap};

use chrono::Utc;
use hekatekey_core::Error;
use hekatekey_identity::authorization::union_scopes;
use hekatekey_identity::authorization_services::NEEDS_CONFIDENTIAL;
use hekatekey_identity::client::{hash_client_secret, verify_client_secret_hash};
use hekatekey_identity::client_scope;
use hekatekey_identity::idp_mapper;
use hekatekey_identity::keycloak_admin_roles::{
    broker_client_id, built_in_client_ids, realm_management_client_id, REALM_MANAGEMENT,
};
use hekatekey_identity::keycloak_contents::{NewScope, ScopeNames};
use hekatekey_identity::keycloak_default_roles::default_role_id;
use hekatekey_identity::keycloak_import::{
    keep_masked_rotated_secret, render_imported_organizations, seal_client_secret,
    seal_client_secret_jwt, AdminGrant, Finding, GeneratedSecret, ImportPlan, ImportRun,
    ImportSummary, ImportedClientSecret, NewRealm, PlannedClient, PlannedSamlClient,
    PlannedServiceAccount, PlannedUser, Severity, TotpSeeds,
};
use hekatekey_identity::keycloak_representation::scope_mapping::ScopeOwner;
use hekatekey_identity::keycloak_second_factors::{mfa_to_store, tell_left_out};
use hekatekey_identity::keycloak_storage::{
    service_account_username, MapperContainer, ScopeMappings, ServiceAccount,
    DEFAULT_GROUPS_DOC_FIELD, ORGANIZATIONS_DOC_FIELD,
};
use hekatekey_identity::ldap::store::Link;
use hekatekey_identity::oauth_client::{
    client_subject_uuid, validate_metadata, ClientMetadata, ClientSource, NewOAuthClient,
    RegistrationPolicy, TokenEndpointAuthMethod, GRANT_CLIENT_CREDENTIALS,
};
use hekatekey_identity::oidc::OPENID_SCOPES;
use hekatekey_identity::saml::keycloak_key::ExportedKey;
use hekatekey_identity::saml::keys::{seal_label, NewSamlSigningKey};
use hekatekey_identity::saml::NewSamlServiceProvider;
use hekatekey_identity::scim::precis::user_name_key;
use hekatekey_identity::signing_key::seal_private_key;
use hekatekey_identity::storage::SettingsScope;
use hekatekey_identity::totp_seed::{TotpSeedKeeper, SEALED_PREFIX};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use sqlx::types::Json;
use sqlx::{PgPool, Postgres, Transaction};
use uuid::Uuid;

use crate::authorization_services_import;
use crate::authorization_services_store::allows;
use crate::broker_store;
use crate::credential_store::NEXT_PASSWORD;
use crate::directory_store;
use crate::keycloak_admin_store::{
    self, set_realm_document, set_realm_mail_server, set_user_profile,
};
use crate::keycloak_default_role_store;
use crate::keycloak_mapper_store;
use crate::keycloak_scope_mapping_store;
use crate::keycloak_service_account_store;
use crate::keycloak_store;
use crate::member_names;
use crate::mfa_store;
use crate::oidc_store::put_client_policy;
use crate::owners;
use crate::password_reset_store::end_links_to_other_addresses;
use crate::required_action_store::{demand, write_realm_actions};
use crate::saml_store::{self, insert_service_provider, replace_service_provider, set_realm_key};
use crate::session_store::NEXT_EVENT;
use crate::settings_store::put_in;
use crate::webauthn_store;

/// Hekatekey's membership roles, realm roles of every realm already.
const MEMBERSHIP_ROLES: [&str; 4] = ["owner", "admin", "member", "viewer"];

fn db_err(e: sqlx::Error) -> Error {
    let code = e.as_database_error().and_then(|e| e.code());
    match code.as_deref() {
        // Something written meanwhile is in the way, or was locked in
        // another order.
        Some("23505" | "40P01") => Error::Conflict(
            "another request was changing the same at that time: nothing was written".to_string(),
        ),
        _ => Error::Internal(format!("keycloak import: {e}")),
    }
}

fn fingerprint(hash: &str) -> String {
    format!("{:x}", Sha256::digest(hash.as_bytes()))
}

fn finding(summary: &mut ImportSummary, severity: Severity, subject: String, message: String) {
    summary.findings.push(Finding {
        severity,
        subject,
        message,
    });
}

/// Take an organization for an import, or fail if it was deleted.
async fn lock_realm(tx: &mut Transaction<'_, Postgres>, org_id: Uuid) -> Result<(), Error> {
    // Before its row, as whoever deletes it.
    member_names::lock_org(tx, org_id).await?;
    sqlx::query("SELECT 1 FROM hekatekey_organizations WHERE org_id = $1 FOR NO KEY UPDATE")
        .bind(org_id)
        .fetch_optional(&mut **tx)
        .await
        .map_err(db_err)?
        .ok_or_else(|| Error::not_found("Organization", org_id.to_string()))?;
    Ok(())
}

/// Apply `plan`. Clients are validated with `policy` (the deployment's
/// registration policy, as the admin API validates them). Refuses a
/// blocked plan.
pub async fn import(
    pool: &PgPool,
    plan: &ImportPlan,
    policy: &RegistrationPolicy,
    run: &ImportRun,
) -> Result<ImportSummary, Error> {
    if plan.is_blocked() {
        return Err(Error::Validation {
            field: String::new(),
            message: "the import is blocked by the errors in its report".to_string(),
        });
    }
    if let Some(into) = &run.partial {
        return partial::import(pool, plan, policy, run, into).await;
    }
    // Before the transaction: a hash is slow on purpose.
    let hashes = secret_hashes(plan).await?;
    let mut tx = pool.begin().await.map_err(db_err)?;
    lock_import(&mut tx, &plan.slug).await?;
    let mut summary = ImportSummary {
        dry_run: run.dry_run,
        ..ImportSummary::default()
    };

    // The organization.
    let existing: Option<Uuid> = sqlx::query_scalar(
        "SELECT org_id FROM hekatekey_organizations WHERE lower(slug) = lower($1)",
    )
    .bind(&plan.slug)
    .fetch_optional(&mut *tx)
    .await
    .map_err(db_err)?;
    let org_id = match existing {
        Some(_) if run.new_realm.is_some() => {
            tx.rollback().await.map_err(db_err)?;
            return Ok(refused(summary, "realm", "a realm with this name exists"));
        }
        Some(org_id) => {
            lock_realm(&mut tx, org_id).await?;
            sqlx::query(
                "UPDATE hekatekey_organizations SET name = $2, updated_at = now() WHERE org_id = $1",
            )
            .bind(org_id)
            .bind(&plan.display_name)
            .execute(&mut *tx)
            .await
            .map_err(db_err)?;
            org_id
        }
        None => {
            let new = run.new_realm.as_ref();
            let org_id = new.map_or_else(Uuid::now_v7, |new| new.org_id);
            let written = sqlx::query(
                "INSERT INTO hekatekey_organizations \
                     (org_id, name, timezone, slug, tokens_not_before, suspended_at) \
                 VALUES ($1, $2, 'UTC', $3, $4, CASE WHEN $5 THEN NULL ELSE now() END) \
                 ON CONFLICT DO NOTHING",
            )
            .bind(org_id)
            .bind(&plan.display_name)
            .bind(&plan.slug)
            .bind(new.and_then(|new| new.tokens_not_before))
            .bind(new.is_none_or(|new| new.enabled))
            .execute(&mut *tx)
            .await
            .map_err(db_err)?
            .rows_affected();
            if written == 0 {
                // Another request took the name since.
                tx.rollback().await.map_err(db_err)?;
                return Ok(refused(summary, "realm", "a realm with this name exists"));
            }
            summary.organization_created = true;
            org_id
        }
    };
    summary.org_id = org_id;

    match &run.new_realm {
        Some(new) => write_new_realm(&mut tx, new).await?,
        None => write_settings(&mut tx, org_id, plan, run, &mut summary).await?,
    }
    write_realm_actions(&mut tx, org_id, &plan.required_actions)
        .await
        .map_err(db_err)?;
    if let Some(config) = &plan.user_profile {
        set_user_profile(&mut *tx, org_id, config).await?;
    }
    let scopes = match &plan.scopes {
        Some(scopes) => write_scopes(&mut tx, org_id, scopes).await?,
        None => write_client_scopes(&mut tx, org_id, plan, policy, &mut summary).await?,
    };
    let mut client_policy = policy.clone();
    if let Some(alg) = plan.organization_settings.signing_algorithm.as_deref() {
        if let Some(pos) = client_policy.id_token_algs.iter().position(|a| a == alg) {
            client_policy.id_token_algs[..=pos].rotate_right(1);
        }
    }

    let mut clients: BTreeMap<&str, String> = BTreeMap::new();
    for client in &plan.clients {
        if let Some(id) = write_client(
            &mut tx,
            org_id,
            client,
            &client_policy,
            run,
            &hashes,
            &mut summary,
        )
        .await?
        {
            write_client_claims(&mut tx, org_id, client, &id, &scopes, &mut summary).await?;
            clients.insert(client.keycloak_client_id.as_str(), id);
        }
    }
    for client in &plan.saml_clients {
        if let Some(id) = write_saml_client(&mut tx, org_id, client, &mut summary).await? {
            clients.insert(client.keycloak_client_id.as_str(), id);
        }
    }
    if let Some(key) = &plan.saml_key {
        write_saml_key(&mut tx, org_id, key, run, &mut summary).await?;
    }
    for provider in &plan.identity_providers {
        let mut p = provider.clone();
        p.org_id = org_id;
        broker_store::insert_provider(&mut tx, &p).await?;
    }
    for provider in &plan.saml_identity_providers {
        let mut p = provider.clone();
        p.org_id = org_id;
        saml_store::insert_provider(&mut tx, &p).await?;
    }
    let (could_act, could_not) = owners::active_owners(&mut tx, org_id).await?;
    // Every realm's own admin roles, for the mappings that name them.
    let admin_roles =
        keycloak_service_account_store::seed_realm_management(&mut tx, org_id).await?;
    clients.insert(REALM_MANAGEMENT, realm_management_client_id(org_id));
    let roles = write_roles(
        &mut tx,
        org_id,
        plan,
        &clients,
        RoleIds::of_client(&clients[REALM_MANAGEMENT], admin_roles),
        &mut summary,
    )
    .await?;
    write_default_role_composites(&mut tx, org_id, plan, &roles, &clients).await?;
    write_scope_mappings(
        &mut tx,
        org_id,
        plan,
        &scopes,
        &clients,
        &roles,
        &mut summary,
    )
    .await?;
    let group_ids = write_groups(&mut tx, org_id, plan, &roles, &clients, &mut summary).await?;
    for directory in &plan.directories {
        if directory_store::import_directory(&mut tx, org_id, directory)
            .await
            .map_err(db_err)?
        {
            summary.directories_created += 1;
        } else {
            finding(
                &mut summary,
                Severity::Info,
                format!("userFederation:{}", directory.component.name),
                "the organization has this directory already: it was left as it is".to_string(),
            );
        }
    }
    let mut users: Vec<&PlannedUser> = plan.users.iter().collect();
    users.sort_by_cached_key(|user| write_order(user));
    let mut ended = Ended::default();
    let mut written_users_by_id: BTreeSet<Uuid> = BTreeSet::new();
    let mut written_users_by_name: BTreeMap<String, Uuid> = BTreeMap::new();
    for user in users {
        if let Some(uid) = write_user(
            &mut tx,
            org_id,
            user,
            &group_ids,
            &roles,
            &clients,
            &mut ended,
            run,
            &mut summary,
        )
        .await?
        {
            written_users_by_id.insert(uid);
            if let Some(key) = user_name_key(&user.username) {
                written_users_by_name.insert(key, uid);
            }
        }
    }
    write_imported_realm_document_extras(
        &mut tx,
        org_id,
        plan,
        run,
        &group_ids,
        &written_users_by_id,
        &written_users_by_name,
    )
    .await?;
    for client in &plan.clients {
        if let Some(client_id) = clients.get(client.keycloak_client_id.as_str()) {
            write_service_account(
                &mut tx,
                org_id,
                client,
                client_id,
                plan.service_accounts
                    .iter()
                    .find(|a| a.client == client.keycloak_client_id),
                &group_ids,
                &roles,
                &clients,
                &mut summary,
            )
            .await?;
        }
    }
    // Last: policies name clients, roles, groups and users.
    for client in &plan.clients {
        let written = clients.get(client.keycloak_client_id.as_str());
        if let (Some(client_id), Some(exported)) = (written, &client.authorization) {
            let refused =
                authorization_services_import::import(&mut tx, org_id, client_id, exported).await?;
            if let Some(why) = refused {
                finding(
                    &mut summary,
                    Severity::Unmapped,
                    format!("client:{}", client.keycloak_client_id),
                    format!(
                        "none of its authorization settings are imported, so that no decision is \
                         made on part of them: {why}"
                    ),
                );
            }
        }
    }
    for account in &plan.service_accounts {
        if !plan
            .clients
            .iter()
            .any(|c| c.keycloak_client_id == account.client && uses_client_credentials(c))
        {
            finding(
                &mut summary,
                Severity::Skipped,
                format!("user:{}", service_account_username(&account.client)),
                format!(
                    "service account of {}, which is not imported with client_credentials",
                    account.client
                ),
            );
        }
    }

    let (mut left, _) = owners::active_owners(&mut tx, org_id).await?;
    // Nobody who can act is made an owner, so those there were stay, also
    // when none of them can.
    let had = match could_act.is_empty() {
        true => &could_not,
        false => &could_act,
    };
    if left.is_empty() && !had.is_empty() {
        let restored = sqlx::query(
            "UPDATE hekatekey_memberships SET role = 'owner' \
             WHERE org_id = $1 AND user_id = ANY($2) AND role <> 'owner'",
        )
        .bind(org_id)
        .bind(had)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?
        .rows_affected();
        (left, _) = owners::active_owners(&mut tx, org_id).await?;
        if left.is_empty() && !could_act.is_empty() {
            return Err(Error::bad_request(
                "the import would leave the organization without an owner who can act: the realm \
                 disables the ones it has",
            ));
        }
        if restored > 0 {
            finding(
                &mut summary,
                Severity::Changed,
                "organization".to_string(),
                "no role of the realm makes an owner, so the organization's owners stay owners"
                    .to_string(),
            );
        }
    }
    if left.is_empty() && !had.is_empty() {
        finding(
            &mut summary,
            Severity::Info,
            "organization".to_string(),
            "the organization's owners are suspended or disabled: none of them can act".to_string(),
        );
    } else if left.is_empty() && run.new_realm.is_none() {
        finding(
            &mut summary,
            Severity::Info,
            "organization".to_string(),
            "the organization has no owner: map a realm role to owner (--map-role) or have a \
             platform operator assign one"
                .to_string(),
        );
    }

    if run.new_realm.is_some() {
        summary.admin_grants = admin_grants(&mut tx, org_id).await?;
    }
    // A new realm is as it was asked for, or there is none.
    summary.refused = run.new_realm.is_some() && stands_in_the_way(&summary);
    if run.dry_run || summary.refused {
        tx.rollback().await.map_err(db_err)?;
    } else {
        ended.record(&mut tx, org_id).await?;
        // A factor's row after its account's, as whoever confirms one takes them.
        if let TotpSeeds::Sealed(seeds) = &run.totp_seeds {
            seal_seeds(&mut tx, org_id, seeds).await?;
        }
        tx.commit().await.map_err(db_err)?;
    }
    Ok(summary)
}

/// One import of a realm at a time.
async fn lock_import(tx: &mut Transaction<'_, Postgres>, slug: &str) -> Result<(), Error> {
    sqlx::query("SELECT pg_advisory_xact_lock(hashtext('hekatekey-keycloak-import:' || $1))")
        .bind(slug)
        .execute(&mut **tx)
        .await
        .map_err(db_err)?;
    Ok(())
}

/// Users in one order in every import, as each locks the accounts it finds;
/// and who has an email before who only goes by it.
fn write_order(user: &PlannedUser) -> (bool, Option<String>, String) {
    let email = user.email.as_deref().map(str::to_lowercase);
    (email.is_none(), email, user.username.clone())
}

/// Whether anything was not written as it was planned.
fn stands_in_the_way(summary: &ImportSummary) -> bool {
    let mut findings = summary.findings.iter();
    findings.any(|finding| finding.severity != Severity::Info)
}

/// Whose sign-ins in progress an import ends. It writes for as long as it
/// takes, and what it changes holds from its end: a sign-in made meanwhile saw
/// the account as it was before, so the times are of the last moment, and only
/// then do sign-ins wait. With the accounts' rows held, a session being started
/// is there before the event, or finds it.
#[derive(Default)]
struct Ended {
    disabled: Vec<Uuid>,
    passwords: Vec<Uuid>,
    /// Accounts replaced in place (keeping their `user_id`), with any prior
    /// `sign_ins_since` floor carried over before deletion.
    replaced: Vec<(Uuid, Option<chrono::DateTime<Utc>>)>,
    /// Members of the realm whose roles, groups or federated links were
    /// removed by an overwrite.
    members: Vec<Uuid>,
}

impl Ended {
    async fn record(self, tx: &mut Transaction<'_, Postgres>, org_id: Uuid) -> Result<(), Error> {
        let mut everyone: Vec<Uuid> = self
            .disabled
            .iter()
            .chain(&self.passwords)
            .copied()
            .chain(self.replaced.iter().map(|(id, _)| *id))
            .collect();
        everyone.sort();
        everyone.dedup();
        if !everyone.is_empty() {
            sqlx::query(
                "SELECT 1 FROM hekatekey_users WHERE user_id = ANY($1) ORDER BY user_id FOR UPDATE",
            )
            .bind(&everyone)
            .execute(&mut **tx)
            .await
            .map_err(db_err)?;
            for (update, accounts) in [
                (
                    format!("hekatekey_users SET sign_ins_since = {NEXT_EVENT}"),
                    self.disabled,
                ),
                (
                    format!("hekatekey_credentials SET updated_at = {NEXT_PASSWORD}"),
                    self.passwords,
                ),
            ] {
                if accounts.is_empty() {
                    continue;
                }
                sqlx::query(&format!("UPDATE {update} WHERE user_id = ANY($1)"))
                    .bind(accounts)
                    .execute(&mut **tx)
                    .await
                    .map_err(db_err)?;
            }
            for (user_id, floor) in self.replaced {
                sqlx::query(&format!(
                    "UPDATE hekatekey_users \
                     SET sign_ins_since = GREATEST({NEXT_EVENT}, $2 + interval '1 microsecond') \
                     WHERE user_id = $1"
                ))
                .bind(user_id)
                .bind(floor)
                .execute(&mut **tx)
                .await
                .map_err(db_err)?;
            }
        }
        let mut members = self.members;
        members.sort();
        members.dedup();
        if !members.is_empty() {
            sqlx::query(
                "SELECT 1 FROM hekatekey_memberships \
                 WHERE org_id = $1 AND user_id = ANY($2) ORDER BY user_id FOR UPDATE",
            )
            .bind(org_id)
            .bind(&members)
            .execute(&mut **tx)
            .await
            .map_err(db_err)?;
            sqlx::query(&format!(
                "UPDATE hekatekey_memberships SET sign_ins_since = {NEXT_EVENT} \
                 WHERE org_id = $1 AND user_id = ANY($2)"
            ))
            .bind(org_id)
            .bind(&members)
            .execute(&mut **tx)
            .await
            .map_err(db_err)?;
        }
        Ok(())
    }
}

/// Whoever a role of `realm-management` was mapped to in `org_id`, itself or
/// in a composite.
async fn admin_grants(
    tx: &mut Transaction<'_, Postgres>,
    org_id: Uuid,
) -> Result<Vec<AdminGrant>, Error> {
    let rows: Vec<(String, Uuid, Vec<String>)> = sqlx::query_as(
        "WITH RECURSIVE carries (role_id, name) AS ( \
             SELECT role_id, name FROM hekatekey_keycloak_roles WHERE org_id = $1 AND client_id = $2 \
             UNION \
             SELECT c.parent_id, a.name FROM hekatekey_keycloak_role_composites c \
             JOIN carries a ON a.role_id = c.child_id \
             JOIN hekatekey_keycloak_roles r ON r.role_id = c.parent_id \
             WHERE r.client_id IS DISTINCT FROM $2 \
         ), held (kind, id, role_id) AS ( \
             SELECT 'user', user_id, role_id FROM hekatekey_keycloak_user_roles WHERE org_id = $1 \
             UNION ALL \
             SELECT 'serviceAccount', r.user_id, r.role_id \
             FROM hekatekey_keycloak_service_account_roles r \
             JOIN hekatekey_keycloak_service_accounts a \
                 ON a.user_id = r.user_id AND a.org_id = $1 \
             UNION ALL \
             SELECT 'group', r.group_id, r.role_id FROM hekatekey_keycloak_group_roles r \
             JOIN hekatekey_groups g ON g.group_id = r.group_id AND g.org_id = $1 \
             UNION ALL \
             SELECT 'role', c.parent_id, c.child_id FROM hekatekey_keycloak_role_composites c \
             JOIN hekatekey_keycloak_roles r ON r.role_id = c.parent_id AND r.org_id = $1 \
             WHERE r.client_id IS DISTINCT FROM $2 \
         ) \
         SELECT h.kind, h.id, array_agg(DISTINCT c.name ORDER BY c.name) \
         FROM held h JOIN carries c ON c.role_id = h.role_id GROUP BY h.kind, h.id \
         ORDER BY h.kind, h.id",
    )
    .bind(org_id)
    .bind(realm_management_client_id(org_id))
    .fetch_all(&mut **tx)
    .await
    .map_err(db_err)?;
    let grants = rows.into_iter();
    Ok(grants
        .map(|(to, id, roles)| AdminGrant { to, id, roles })
        .collect())
}

/// Whether nobody has `id` as a subject: neither an account nor the service
/// account of a client, in any realm.
async fn is_free(tx: &mut Transaction<'_, Postgres>, id: Uuid) -> Result<bool, Error> {
    sqlx::query_scalar(
        "SELECT NOT EXISTS (SELECT 1 FROM hekatekey_users WHERE user_id = $1) \
         AND NOT EXISTS (SELECT 1 FROM hekatekey_keycloak_service_accounts WHERE user_id = $1)",
    )
    .bind(id)
    .fetch_one(&mut **tx)
    .await
    .map_err(db_err)
}

fn refused(mut summary: ImportSummary, subject: &str, message: &str) -> ImportSummary {
    summary.refused = true;
    let (subject, message) = (subject.to_string(), message.to_string());
    finding(&mut summary, Severity::Error, subject, message);
    summary
}

/// Hashes of secrets that still need one, by Keycloak `clientId`. A hash is
/// slow on purpose, so both are made before the transaction.
struct ImportedSecrets {
    current: BTreeMap<String, String>,
    rotated: BTreeMap<String, String>,
}

async fn secret_hashes(plan: &ImportPlan) -> Result<ImportedSecrets, Error> {
    let mut current = Vec::new();
    let mut rotated = Vec::new();
    for client in &plan.clients {
        if client.issued.is_none() {
            if let Some(secret) = client.secret.clone() {
                current.push((client.keycloak_client_id.clone(), secret));
            }
        }
        if let Some(secret) = client.rotated_secret.clone() {
            rotated.push((client.keycloak_client_id.clone(), secret));
        }
    }
    let hashed = tokio::task::spawn_blocking(move || {
        let current = current
            .into_iter()
            .map(|(client, secret)| Ok((client, hash_client_secret(&secret)?)))
            .collect::<Result<BTreeMap<_, _>, Error>>()?;
        let rotated = rotated
            .into_iter()
            .map(|(client, secret)| Ok((client, hash_client_secret(&secret)?)))
            .collect::<Result<BTreeMap<_, _>, Error>>()?;
        Ok(ImportedSecrets { current, rotated })
    });
    hashed.await.map_err(|e| Error::Internal(e.to_string()))?
}

/// What a realm that is being created has besides its contents.
async fn write_new_realm(tx: &mut Transaction<'_, Postgres>, new: &NewRealm) -> Result<(), Error> {
    if new.settings.as_object().is_some_and(|s| !s.is_empty()) {
        let scope = SettingsScope::Organization(new.org_id);
        put_in(tx, scope, &new.settings, new.created_by).await?;
    }
    if new.mail_server.is_some() {
        set_realm_mail_server(&mut **tx, new.org_id, new.mail_server.as_ref()).await?;
    }
    set_realm_document(&mut **tx, new.org_id, &new.document).await
}

/// The client scopes of a realm that has none, and its defaults; the id of
/// each by its name.
async fn write_scopes(
    tx: &mut Transaction<'_, Postgres>,
    org_id: Uuid,
    scopes: &[NewScope],
) -> Result<HashMap<String, Uuid>, Error> {
    sqlx::query(
        "INSERT INTO hekatekey_keycloak_client_scopes_seeded (org_id, mappers) VALUES ($1, TRUE)",
    )
    .bind(org_id)
    .execute(&mut **tx)
    .await
    .map_err(db_err)?;
    let mut ids = HashMap::new();
    for scope in scopes {
        let scope_id = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO hekatekey_keycloak_client_scopes (scope_id, org_id, name, representation) \
             VALUES ($1, $2, $3, $4)",
        )
        .bind(scope_id)
        .bind(org_id)
        .bind(&scope.name)
        .bind(&scope.representation)
        .execute(&mut **tx)
        .await
        .map_err(db_err)?;
        let container = MapperContainer::Scope(scope_id);
        keycloak_mapper_store::insert(tx, org_id, &container, &scope.mappers).await?;
        if let Some(optional) = scope.optional {
            sqlx::query(
                "INSERT INTO hekatekey_keycloak_realm_default_scopes (org_id, scope_id, optional) \
                 VALUES ($1, $2, $3)",
            )
            .bind(org_id)
            .bind(scope_id)
            .bind(optional)
            .execute(&mut **tx)
            .await
            .map_err(db_err)?;
        }
        ids.insert(scope.name.clone(), scope_id);
    }
    Ok(ids)
}

async fn write_settings(
    tx: &mut Transaction<'_, Postgres>,
    org_id: Uuid,
    plan: &ImportPlan,
    run: &ImportRun,
    summary: &mut ImportSummary,
) -> Result<(), Error> {
    let org_patch = serde_json::to_value(&plan.organization_settings)
        .map_err(|e| Error::Internal(e.to_string()))?;
    if org_patch.as_object().is_some_and(|o| !o.is_empty()) {
        // Merged over the organization's existing overrides.
        sqlx::query(
            "INSERT INTO hekatekey_settings (id, org_id, document) VALUES ($1, $2, $3) \
             ON CONFLICT (id) DO UPDATE SET document = hekatekey_settings.document || EXCLUDED.document, \
                 version = hekatekey_settings.version + 1, updated_at = now()",
        )
        .bind(format!("org:{org_id}"))
        .bind(org_id)
        .bind(&org_patch)
        .execute(&mut **tx)
        .await
        .map_err(db_err)?;
    }
    let global_patch =
        serde_json::to_value(&plan.global_settings).map_err(|e| Error::Internal(e.to_string()))?;
    let has_global = global_patch.as_object().is_some_and(|o| !o.is_empty());
    if has_global && run.apply_global_settings {
        let updated = sqlx::query(
            "UPDATE hekatekey_settings SET document = document || $1, version = version + 1, \
             updated_at = now() WHERE id = 'global'",
        )
        .bind(&global_patch)
        .execute(&mut **tx)
        .await
        .map_err(db_err)?
        .rows_affected();
        if updated == 0 {
            return Err(Error::Validation {
                field: String::new(),
                message: "--apply-global-settings needs an initialized database (hekatekey init)"
                    .to_string(),
            });
        }
        finding(
            summary,
            Severity::Info,
            "settings".to_string(),
            format!("deployment-wide settings written: {global_patch}"),
        );
    } else if has_global {
        finding(
            summary,
            Severity::Unmapped,
            "settings".to_string(),
            format!(
                "deployment-wide settings not written (they affect every organization; pass \
                 --apply-global-settings): {global_patch}"
            ),
        );
    }
    Ok(())
}

/// Write the realm's client scopes, their mappers and the scopes new
/// clients get; the id of every scope of the realm by its name.
async fn write_client_scopes(
    tx: &mut Transaction<'_, Postgres>,
    org_id: Uuid,
    plan: &ImportPlan,
    policy: &RegistrationPolicy,
    summary: &mut ImportSummary,
) -> Result<HashMap<String, Uuid>, Error> {
    keycloak_admin_store::seed_client_scopes_in(tx, org_id, &client_scope::builtins()).await?;
    for scope in &plan.client_scopes {
        let scope_id: Uuid = sqlx::query_scalar(
            "INSERT INTO hekatekey_keycloak_client_scopes (scope_id, org_id, name, representation) \
             VALUES ($1, $2, $3, $4) \
             ON CONFLICT (org_id, name) DO UPDATE SET representation = EXCLUDED.representation \
             RETURNING scope_id",
        )
        .bind(Uuid::now_v7())
        .bind(org_id)
        .bind(&scope.name)
        .bind(&scope.representation)
        .fetch_one(&mut **tx)
        .await
        .map_err(db_err)?;
        keycloak_mapper_store::replace_in(
            tx,
            org_id,
            &MapperContainer::Scope(scope_id),
            &scope.mappers,
        )
        .await?;
        if policy.known_scopes.contains(&scope.name) && !OPENID_SCOPES.contains(&&*scope.name) {
            finding(
                summary,
                Severity::Info,
                format!("client-scope:{}", scope.name),
                "is also an API scope of the deployment's catalog: its mappers are imported, \
                 but a client gets the name in its tokens only once registered for it"
                    .to_string(),
            );
        }
        summary.client_scopes += 1;
    }
    let ids = scope_ids(tx, org_id).await?;
    if let Some(names) = &plan.default_client_scopes {
        let links = scope_links(names, &ids, "client-scopes", summary);
        sqlx::query("DELETE FROM hekatekey_keycloak_realm_default_scopes WHERE org_id = $1")
            .bind(org_id)
            .execute(&mut **tx)
            .await
            .map_err(db_err)?;
        let (scopes, optional): (Vec<Uuid>, Vec<bool>) = links.into_iter().unzip();
        sqlx::query(
            "INSERT INTO hekatekey_keycloak_realm_default_scopes (org_id, scope_id, optional) \
             SELECT $1, scope_id, optional \
             FROM unnest($2::uuid[], $3::boolean[]) AS l (scope_id, optional)",
        )
        .bind(org_id)
        .bind(scopes)
        .bind(optional)
        .execute(&mut **tx)
        .await
        .map_err(db_err)?;
    }
    Ok(ids)
}

/// The id of every client scope of the realm by its name.
async fn scope_ids(
    tx: &mut Transaction<'_, Postgres>,
    org_id: Uuid,
) -> Result<HashMap<String, Uuid>, Error> {
    let ids: Vec<(String, Uuid)> = sqlx::query_as(
        "SELECT name, scope_id FROM hekatekey_keycloak_client_scopes WHERE org_id = $1",
    )
    .bind(org_id)
    .fetch_all(&mut **tx)
    .await
    .map_err(db_err)?;
    Ok(ids.into_iter().collect())
}

/// `names` as `(scope_id, optional)`; a name the realm has no scope for is
/// reported.
fn scope_links(
    names: &ScopeNames,
    ids: &HashMap<String, Uuid>,
    subject: &str,
    summary: &mut ImportSummary,
) -> Vec<(Uuid, bool)> {
    let mut links: Vec<(Uuid, bool)> = Vec::new();
    let named = names.default.iter().map(|name| (name, false));
    for (name, optional) in named.chain(names.optional.iter().map(|name| (name, true))) {
        match ids.get(name) {
            Some(id) if links.iter().any(|(linked, _)| linked == id) => {}
            Some(id) => links.push((*id, optional)),
            None => finding(
                summary,
                Severity::Unmapped,
                subject.to_string(),
                format!("client scope {name:?} is not in the realm"),
            ),
        }
    }
    links
}

/// Write the client scopes and protocol mappers of `client`.
async fn write_client_claims(
    tx: &mut Transaction<'_, Postgres>,
    org_id: Uuid,
    client: &PlannedClient,
    client_id: &str,
    _scopes: &HashMap<String, Uuid>,
    summary: &mut ImportSummary,
) -> Result<(), Error> {
    let subject = format!("client:{}", client.keycloak_client_id);
    if let Some(names) = &client.scopes {
        let oidc_rows: Vec<(String, Uuid)> = sqlx::query_as(
            "SELECT name, scope_id FROM hekatekey_keycloak_client_scopes \
             WHERE org_id = $1 \
               AND coalesce(representation ->> 'protocol', 'openid-connect') = 'openid-connect'",
        )
        .bind(org_id)
        .fetch_all(&mut **tx)
        .await
        .map_err(db_err)?;
        let oidc_scopes: HashMap<String, Uuid> = oidc_rows.into_iter().collect();
        let mut links = scope_links(names, &oidc_scopes, &subject, summary);
        if let Some(id) = oidc_scopes.get("service_account") {
            client_scope::reconcile_service_account_scope(
                &mut links,
                *id,
                uses_client_credentials(client),
            );
        }
        keycloak_admin_store::set_client_scope_links_in(tx, client_id, &links).await?;
    }
    keycloak_mapper_store::replace_in(
        tx,
        org_id,
        &MapperContainer::Client(client_id.to_string()),
        &client.protocol_mappers,
    )
    .await?;
    Ok(())
}

/// Make the export's role scope mappings the only ones of the clients and
/// client scopes it brings; a role the realm does not have is reported.
async fn write_scope_mappings(
    tx: &mut Transaction<'_, Postgres>,
    org_id: Uuid,
    plan: &ImportPlan,
    scopes: &HashMap<String, Uuid>,
    clients: &BTreeMap<&str, String>,
    roles: &RoleIds,
    summary: &mut ImportSummary,
) -> Result<(), Error> {
    let owners = plan
        .clients
        .iter()
        .map(|client| ScopeOwner::Client(client.keycloak_client_id.clone()))
        .chain(
            (plan.client_scopes.iter().map(|scope| &scope.name))
                .chain(plan.scopes.iter().flatten().map(|scope| &scope.name))
                .map(|name| ScopeOwner::ClientScope(name.clone())),
        );
    for owner in owners {
        let (container, subject) = match &owner {
            ScopeOwner::Client(name) => match clients.get(name.as_str()) {
                Some(id) => (
                    MapperContainer::Client(id.clone()),
                    format!("client:{name}"),
                ),
                None => continue,
            },
            ScopeOwner::ClientScope(name) => match scopes.get(name) {
                Some(id) => (MapperContainer::Scope(*id), format!("client-scope:{name}")),
                None => continue,
            },
        };
        let mut mappings = ScopeMappings::default();
        if let Some(planned) = plan.scope_mappings.iter().find(|m| m.scope.owner == owner) {
            let mut missing = Vec::new();
            for name in &planned.scope.realm_roles {
                match roles.get(None, name) {
                    Some(id) => mappings.roles.push(id),
                    // `--map-role admin=admin`: the membership role is all
                    // that is left of it.
                    None if planned.membership.iter().any(|r| r.as_str() == name) => {}
                    None => missing.push(format!("{name:?}")),
                }
            }
            for (client, names) in &planned.scope.client_roles {
                let id = clients.get(client.as_str());
                for name in names {
                    match id.and_then(|id| roles.get(Some(id), name)) {
                        Some(id) => mappings.roles.push(id),
                        None => missing.push(format!("{name:?} of {client}")),
                    }
                }
            }
            mappings.membership = planned.membership.clone();
            if !missing.is_empty() {
                let left = match mappings == ScopeMappings::default() {
                    true if matches!(owner, ScopeOwner::ClientScope(_)) => {
                        "; with no role left, the scope is for every user"
                    }
                    _ => "",
                };
                finding(
                    summary,
                    Severity::Unmapped,
                    subject,
                    format!(
                        "scope mapping of roles that are not imported left out: {}{left}",
                        missing.join(", ")
                    ),
                );
            }
        }
        keycloak_scope_mapping_store::replace_in(tx, org_id, &container, &mappings).await?;
    }
    Ok(())
}

async fn write_client(
    tx: &mut Transaction<'_, Postgres>,
    org_id: Uuid,
    client: &PlannedClient,
    policy: &RegistrationPolicy,
    run: &ImportRun,
    hashes: &ImportedSecrets,
    summary: &mut ImportSummary,
) -> Result<Option<String>, Error> {
    let created_by = run.new_realm.as_ref().and_then(|new| new.created_by);
    let secret_hash = hashes.current.get(&client.keycloak_client_id);
    // A client the realm already has under this clientId (created through
    // the Admin API, or by an earlier import) keeps its Hekatekey id.
    let client_id =
        keycloak_store::hekatekey_client_id(&mut **tx, org_id, &client.keycloak_client_id)
            .await?
            .unwrap_or_else(|| client.client_id.clone());
    let subject = format!("client:{}", client.keycloak_client_id);
    if saml_client_id(tx, org_id, &client.keycloak_client_id)
        .await?
        .is_some()
    {
        finding(
            summary,
            Severity::Skipped,
            subject,
            "the organization has a SAML client with this clientId".to_string(),
        );
        return Ok(None);
    }
    let sealed_now = match seal_client_secret_jwt(client, &client_id, run.kek.as_deref())? {
        ImportedClientSecret::NeedsPassphrase => {
            finding(
                summary,
                Severity::Skipped,
                subject,
                "client-secret-jwt needs the unseal passphrase: without the sealed secret \
                 the client cannot authenticate"
                    .to_string(),
            );
            return Ok(None);
        }
        ImportedClientSecret::Sealed(sealed) => Some(sealed),
        ImportedClientSecret::Ready => None,
    };
    let mut metadata = match validate_metadata(client.metadata.clone(), policy) {
        Ok(metadata) => metadata,
        Err(e) => {
            finding(
                summary,
                Severity::Skipped,
                subject,
                format!("refused by the registration policy: {}", e.description),
            );
            return Ok(None);
        }
    };
    if let Some(hash) = hashes.rotated.get(&client.keycloak_client_id) {
        metadata.secret_rotated_hash = Some(hash.clone());
    }
    let asked: Vec<&str> = client
        .metadata
        .scope
        .as_deref()
        .unwrap_or("")
        .split(' ')
        .collect();
    let kept: Vec<&str> = metadata.scope.as_deref().unwrap_or("").split(' ').collect();
    let dropped: Vec<&str> = asked
        .iter()
        .filter(|s| !s.is_empty() && !kept.contains(s))
        .copied()
        .collect();
    if !dropped.is_empty() {
        finding(
            summary,
            Severity::Changed,
            subject.clone(),
            format!(
                "scopes not in the deployment's scope catalog dropped: {}",
                dropped.join(", ")
            ),
        );
    }

    let current_owner: Option<Uuid> = sqlx::query_scalar(
        "SELECT org_id FROM hekatekey_oauth_clients WHERE client_id = $1 FOR NO KEY UPDATE",
    )
    .bind(&client_id)
    .fetch_optional(&mut **tx)
    .await
    .map_err(db_err)?;
    match current_owner {
        Some(owner) if owner != org_id => {
            finding(
                summary,
                Severity::Skipped,
                subject,
                format!("{client_id} belongs to another organization"),
            );
            return Ok(None);
        }
        Some(_) => {
            if !allows(tx, &client_id, &metadata).await.map_err(db_err)? {
                finding(
                    summary,
                    Severity::Skipped,
                    subject,
                    NEEDS_CONFIDENTIAL.to_string(),
                );
                return Ok(None);
            }
            if client.rotated_secret_masked {
                let stored: Option<Json<ClientMetadata>> = sqlx::query_scalar(
                    "SELECT metadata FROM hekatekey_oauth_clients WHERE client_id = $1",
                )
                .bind(&client_id)
                .fetch_optional(&mut **tx)
                .await
                .map_err(db_err)?;
                if let Some(Json(stored)) = stored {
                    keep_masked_rotated_secret(&mut metadata, &stored);
                }
            }
            sqlx::query(
                "UPDATE hekatekey_oauth_clients SET metadata = $2, updated_at = now() WHERE client_id = $1",
            )
            .bind(&client_id)
            .bind(Json(&metadata))
            .execute(&mut **tx)
            .await
            .map_err(db_err)?;
            if let Some(secret) = client
                .secret
                .as_deref()
                .filter(|_| !client.secret_generated)
            {
                let stored: Option<String> = sqlx::query_scalar(
                    "SELECT secret_hash FROM hekatekey_oauth_client_secrets WHERE client_id = $1",
                )
                .bind(&client_id)
                .fetch_optional(&mut **tx)
                .await
                .map_err(db_err)?;
                let has_seal: bool = sqlx::query_scalar(
                    "SELECT sealed_kek_id IS NOT NULL FROM hekatekey_oauth_client_secrets \
                     WHERE client_id = $1",
                )
                .bind(&client_id)
                .fetch_optional(&mut **tx)
                .await
                .map_err(db_err)?
                .unwrap_or(false);
                let same = stored.is_some_and(|h| verify_client_secret_hash(secret, &h));
                let seal = sealed_now.as_ref();
                if seal.is_some() && (!same || !has_seal) {
                    if let Some(hash) = secret_hash {
                        crate::oauth_client_store::upsert_secret_in(tx, &client_id, hash, seal)
                            .await?;
                    }
                } else if !same {
                    sqlx::query(
                        "INSERT INTO hekatekey_oauth_client_secrets (client_id, secret_hash) VALUES ($1, $2) \
                         ON CONFLICT (client_id) DO UPDATE SET secret_hash = EXCLUDED.secret_hash, \
                             rotated_at = now()",
                    )
                    .bind(&client_id)
                    .bind(secret_hash)
                    .execute(&mut **tx)
                    .await
                    .map_err(db_err)?;
                }
            } else if client.secret_generated {
                finding(
                    summary,
                    Severity::Info,
                    subject.clone(),
                    "already imported: its Hekatekey secret is kept".to_string(),
                );
                if sealed_now.is_some() {
                    let has_seal: bool = sqlx::query_scalar(
                        "SELECT sealed_kek_id IS NOT NULL FROM hekatekey_oauth_client_secrets \
                         WHERE client_id = $1",
                    )
                    .bind(&client_id)
                    .fetch_optional(&mut **tx)
                    .await
                    .map_err(db_err)?
                    .unwrap_or(false);
                    if !has_seal {
                        finding(
                            summary,
                            Severity::Info,
                            subject.clone(),
                            "client-secret-jwt keeps that secret, and the export has no readable \
                             secret to seal, so an assertion cannot be checked"
                                .to_string(),
                        );
                    }
                }
            }
            summary.clients_updated += 1;
        }
        None => {
            let issued = client.issued.as_ref();
            let sealed_secret = match issued {
                Some(issued) => issued.sealed.clone(),
                None if metadata.auth_method() == TokenEndpointAuthMethod::ClientSecretJwt => {
                    match (&run.kek, client.secret.as_deref()) {
                        (Some(kek), Some(plaintext)) => {
                            Some(seal_client_secret(kek, &client_id, plaintext)?)
                        }
                        _ => {
                            finding(
                                summary,
                                if run.new_realm.is_some() || run.partial.is_some() {
                                    Severity::Error
                                } else {
                                    Severity::Skipped
                                },
                                subject,
                                "client_secret_jwt needs a sealed secret: pass \
                                 --unseal-passphrase-file"
                                    .to_string(),
                            );
                            return Ok(None);
                        }
                    }
                }
                None => None,
            };
            crate::oauth_client_store::insert_in(
                tx,
                &NewOAuthClient {
                    client_id: client_id.clone(),
                    org_id,
                    metadata,
                    source: ClientSource::Admin,
                    secret_hash: issued.map(|issued| &issued.hash).or(secret_hash).cloned(),
                    sealed_secret: sealed_now.clone().or(sealed_secret),
                    secret_expires_at: issued.and_then(|issued| issued.expires_at),
                    registration_token_hash: None,
                    created_by,
                },
            )
            .await?;
            if client.secret_generated {
                if let Some(secret) = &client.secret {
                    summary.generated_secrets.push(GeneratedSecret {
                        keycloak_client_id: client.keycloak_client_id.clone(),
                        client_id: client_id.clone(),
                        secret: secret.clone(),
                    });
                }
            }
            summary.clients_created += 1;
        }
    }
    put_client_policy(&mut **tx, &client_id, &client.policy, created_by).await?;
    sqlx::query(
        "INSERT INTO hekatekey_keycloak_client_extras (client_id, extras) VALUES ($1, $2) \
         ON CONFLICT (client_id) DO UPDATE SET extras = EXCLUDED.extras",
    )
    .bind(&client_id)
    .bind(Json(&client.extras))
    .execute(&mut **tx)
    .await
    .map_err(db_err)?;
    sqlx::query("UPDATE hekatekey_oauth_clients SET enabled = $2 WHERE client_id = $1")
        .bind(&client_id)
        .bind(client.enabled)
        .execute(&mut **tx)
        .await
        .map_err(db_err)?;
    if !keycloak_store::set_keycloak_client_id(tx, org_id, &client.keycloak_client_id, &client_id)
        .await?
    {
        return Err(Error::Validation {
            field: String::new(),
            message: format!(
                "client {} already exists in the organization under another Hekatekey id",
                client.keycloak_client_id
            ),
        });
    }
    Ok(Some(client_id))
}

/// A SAML client, found again by its entity id, which is Keycloak's
/// `clientId`. Returns the id its roles are kept under.
async fn write_saml_client(
    tx: &mut Transaction<'_, Postgres>,
    org_id: Uuid,
    client: &PlannedSamlClient,
    summary: &mut ImportSummary,
) -> Result<Option<String>, Error> {
    let subject = format!("client:{}", client.keycloak_client_id);
    if keycloak_store::hekatekey_client_id(&mut **tx, org_id, &client.keycloak_client_id)
        .await?
        .is_some()
    {
        finding(
            summary,
            Severity::Skipped,
            subject,
            "the organization has an OpenID Connect client with this clientId".to_string(),
        );
        return Ok(None);
    }
    let known = saml_client_id(tx, org_id, &client.keycloak_client_id).await?;
    let mut wanted = client.client.clone();
    if let Some(name) = &wanted.settings.idp_initiated_url_name {
        let taken: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM hekatekey_saml_service_providers \
             WHERE org_id = $1 AND settings ->> 'idpInitiatedUrlName' = $2 AND entity_id <> $3)",
        )
        .bind(org_id)
        .bind(name)
        .bind(&client.keycloak_client_id)
        .fetch_one(&mut **tx)
        .await
        .map_err(db_err)?;
        if taken {
            finding(
                summary,
                Severity::Changed,
                subject,
                format!("another client has the IdP-initiated URL name {name:?}: left out"),
            );
            wanted.settings.idp_initiated_url_name = None;
        }
    }
    let id = match known {
        Some(id) => {
            replace_service_provider(tx, org_id, id, &wanted).await?;
            summary.clients_updated += 1;
            id
        }
        None => {
            summary.clients_created += 1;
            insert_service_provider(
                tx,
                &NewSamlServiceProvider {
                    org_id,
                    entity_id: wanted.entity_id,
                    acs_url: wanted.acs_url,
                    slo_url: wanted.slo_url,
                    sp_x509_cert_pem: wanted.sp_x509_cert_pem,
                    sign_response: wanted.sign_response,
                    sign_assertion: wanted.sign_assertion,
                    name_id_format: wanted.name_id_format,
                    enabled: wanted.enabled,
                    settings: wanted.settings,
                },
            )
            .await?
            .id
        }
    };
    Ok(Some(format!("saml:{id}")))
}

async fn saml_client_id(
    tx: &mut Transaction<'_, Postgres>,
    org_id: Uuid,
    entity_id: &str,
) -> Result<Option<Uuid>, Error> {
    sqlx::query_scalar(
        "SELECT id FROM hekatekey_saml_service_providers WHERE org_id = $1 AND entity_id = $2",
    )
    .bind(org_id)
    .bind(entity_id)
    .fetch_optional(&mut **tx)
    .await
    .map_err(db_err)
}

async fn write_saml_key(
    tx: &mut Transaction<'_, Postgres>,
    org_id: Uuid,
    key: &ExportedKey,
    run: &ImportRun,
    summary: &mut ImportSummary,
) -> Result<(), Error> {
    let subject = "realm.keys".to_string();
    let Some(kek) = &run.kek else {
        let kept: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM hekatekey_saml_realm_keys WHERE org_id = $1 AND kid = $2)",
        )
        .bind(org_id)
        .bind(&key.kid)
        .fetch_one(&mut **tx)
        .await
        .map_err(db_err)?;
        if kept {
            return Ok(());
        }
        finding(
            summary,
            Severity::Changed,
            subject,
            "the key the realm signs SAML with is not kept: pass --unseal-passphrase-file to \
             seal it. Without it every service provider needs the certificate of this server's \
             metadata"
                .to_string(),
        );
        return Ok(());
    };
    set_realm_key(
        &mut **tx,
        org_id,
        &NewSamlSigningKey {
            kid: key.kid.clone(),
            certificate_pem: key.certificate_pem.clone(),
            sealed_private: seal_private_key(kek, &seal_label(&key.kid), &key.private_pkcs8)?,
            created_at: chrono::Utc::now(),
        },
    )
    .await?;
    finding(
        summary,
        Severity::Info,
        subject,
        "the realm keeps the key and certificate it signs SAML with".to_string(),
    );
    Ok(())
}

/// Seal the TOTP seeds an earlier import stored as they came.
async fn seal_seeds(
    tx: &mut Transaction<'_, Postgres>,
    org_id: Uuid,
    seeds: &TotpSeedKeeper,
) -> Result<(), Error> {
    let stored: Vec<(Uuid, String)> = sqlx::query_as(
        "SELECT user_id, secret_base32 FROM hekatekey_mfa \
         WHERE org_id = $1 AND NOT starts_with(secret_base32, $2) \
         ORDER BY user_id FOR NO KEY UPDATE",
    )
    .bind(org_id)
    .bind(SEALED_PREFIX)
    .fetch_all(&mut **tx)
    .await
    .map_err(db_err)?;
    for (user_id, seed) in stored {
        sqlx::query("UPDATE hekatekey_mfa SET secret_base32 = $2 WHERE user_id = $1")
            .bind(user_id)
            .bind(seeds.seal(user_id, &seed)?)
            .execute(&mut **tx)
            .await
            .map_err(db_err)?;
    }
    Ok(())
}

/// Write one user; the account's id, unless they were passed over.
#[allow(clippy::too_many_arguments)]
async fn write_user(
    tx: &mut Transaction<'_, Postgres>,
    org_id: Uuid,
    user: &PlannedUser,
    group_ids: &BTreeMap<&str, Uuid>,
    roles: &RoleIds,
    clients: &BTreeMap<&str, String>,
    ended: &mut Ended,
    run: &ImportRun,
    summary: &mut ImportSummary,
) -> Result<Option<Uuid>, Error> {
    let seeds = &run.totp_seeds;
    let strict = run.new_realm.is_some() || run.partial.is_some();
    let subject = format!("user:{}", user.username);
    let key = user_name_key(&user.username)
        .ok_or_else(|| Error::bad_request(format!("{subject}: blank username")))?;
    // Who has the name: the account, whether this organization created it,
    // whether an earlier import wrote the member, and with what password.
    let known: Option<(Uuid, bool, bool, Option<String>)> = sqlx::query_as(
        "SELECT user_id, owns_account, imported_at IS NOT NULL, imported_hash_sha256 \
         FROM hekatekey_scim_users WHERE org_id = $1 AND user_name_key = $2",
    )
    .bind(org_id)
    .bind(&key)
    .fetch_optional(&mut **tx)
    .await
    .map_err(db_err)?;
    let by_email: Option<Uuid> = if let Some(email) = &user.email {
        let sql = if strict {
            // Strict imports refuse existing accounts rather than linking them,
            // so never lock another tenant's row.
            "SELECT user_id FROM hekatekey_users WHERE lower(email) = lower($1)"
        } else {
            "SELECT user_id FROM hekatekey_users WHERE lower(email) = lower($1) FOR NO KEY UPDATE"
        };
        sqlx::query_scalar(sql)
            .bind(email)
            .fetch_optional(&mut **tx)
            .await
            .map_err(db_err)?
    } else {
        None
    };
    if strict && by_email.is_some() && known.as_ref().map(|(id, ..)| *id) != by_email {
        finding(
            summary,
            Severity::Error,
            subject,
            "an account with this email already exists".to_string(),
        );
        return Ok(None);
    }
    let kept_email = match &known {
        Some((id, ..)) => member_names::lock_account(tx, *id).await?.flatten(),
        None => None,
    };
    if let Some((id, _, false, _)) = &known {
        if by_email != Some(*id) {
            finding(
                summary,
                Severity::Skipped,
                subject,
                "a member the import did not create has this user name and not this email: they \
                 may be two people, so nothing of the member was changed"
                    .into(),
            );
            return Ok(None);
        }
    }
    // The name and the email must be free, or this user's already.
    let known_member = known.as_ref().map(|(id, ..)| *id);
    let account = known_member.or(by_email);
    let email_key = user.email.as_deref().and_then(user_name_key);
    for value in [Some(&key), email_key.as_ref()].into_iter().flatten() {
        if member_names::taken(tx, org_id, value, account).await? {
            finding(
                summary,
                Severity::Skipped,
                subject,
                "another member has its user name or its email".to_string(),
            );
            return Ok(None);
        }
    }
    // What a directory says of an email holds in the organization, not for
    // the account.
    let account_email = user.email.as_ref().filter(|_| user.directory.is_none());
    let (user_id, owned, last_hash): (Uuid, bool, Option<String>) = match known {
        Some((user_id, owns_account, imported, last_hash)) => {
            summary.users_updated += 1;
            // As with SCIM: an account other organizations share is not this
            // realm's to change.
            let owned = owns_account
                && imported
                && !member_names::relied_on_elsewhere(tx, org_id, user_id).await?;
            if owned && user.email.is_none() && kept_email.is_some() {
                finding(
                    summary,
                    Severity::Changed,
                    subject.clone(),
                    "the export has no email for this user: the account keeps the one it has"
                        .into(),
                );
            }
            (user_id, owned, last_hash)
        }
        None => match by_email {
            Some(existing) => {
                summary.users_linked += 1;
                finding(
                    summary,
                    Severity::Changed,
                    subject.clone(),
                    "an account with its email already exists: it joins the organization, its \
                     password, MFA and profile are left as they are"
                        .to_string(),
                );
                (existing, false, None)
            }
            None => {
                // Keycloak's user id, unless an account already has it.
                let kept = match user.account_id() {
                    Some(id) => is_free(tx, id).await?.then_some(id),
                    None => None,
                };
                if kept.is_none() && user.account_id().is_some() {
                    let message = "another account has the user's id: a new one was given";
                    finding(summary, Severity::Changed, subject.clone(), message.into());
                }
                let id = kept.unwrap_or_else(Uuid::now_v7);
                sqlx::query(
                    "INSERT INTO hekatekey_users (user_id, email, display_name) VALUES ($1, $2, $3)",
                )
                .bind(id)
                .bind(account_email)
                .bind(&user.display_name)
                .execute(&mut **tx)
                .await
                .map_err(db_err)?;
                summary.users_created += 1;
                (id, true, None)
            }
        },
    };

    let created = owned && known_member.is_none();
    let mut new_fingerprint = last_hash.clone();
    if owned {
        // `disabled_at` is a platform operator's, not the export's.
        sqlx::query(
            "UPDATE hekatekey_users SET email = coalesce($2, email), display_name = $3, \
                 email_verified = CASE WHEN $2 IS NULL THEN email_verified ELSE $4 END, \
                 updated_at = now() \
             WHERE user_id = $1",
        )
        .bind(user_id)
        .bind(account_email)
        .bind(&user.display_name)
        .bind(user.email_verified)
        .execute(&mut **tx)
        .await
        .map_err(db_err)?;

        if !user.enabled {
            ended.disabled.push(user_id);
        }

        if let Some(hash) = &user.password_hash {
            let current: Option<String> = sqlx::query_scalar(
                "SELECT password_hash FROM hekatekey_credentials WHERE user_id = $1",
            )
            .bind(user_id)
            .fetch_optional(&mut **tx)
            .await
            .map_err(db_err)?;
            let replace = match &current {
                None => true,
                // Unchanged since the last import: safe to refresh.
                Some(current) => last_hash.as_deref() == Some(fingerprint(current).as_str()),
            };
            if replace {
                // The same one again is not a password set today.
                let set = sqlx::query(
                    "INSERT INTO hekatekey_credentials (user_id, password_hash) VALUES ($1, $2) \
                     ON CONFLICT (user_id) DO UPDATE SET password_hash = EXCLUDED.password_hash \
                     WHERE hekatekey_credentials.password_hash <> EXCLUDED.password_hash",
                )
                .bind(user_id)
                .bind(hash)
                .execute(&mut **tx)
                .await
                .map_err(db_err)?;
                if set.rows_affected() > 0 {
                    ended.passwords.push(user_id);
                }
                new_fingerprint = Some(fingerprint(hash));
                summary.passwords_imported += 1;
            } else {
                summary.passwords_kept += 1;
            }
        }
        let hashes = &user.recovery_code_hashes;
        let totp = user
            .totp_secret_base32
            .as_ref()
            .map(|secret| secret.as_str());
        // Only once: what an account that was there lacks may have been used
        // or removed here.
        let second_factor = mfa_to_store(totp, !hashes.is_empty())?;
        if let Some(own) = second_factor.as_ref().filter(|_| created) {
            let stored = match seeds {
                TotpSeeds::Sealed(seeds) => seeds.seal(user_id, &own.secret_base32)?,
                TotpSeeds::AsTheyCame => own.secret_base32.to_string(),
            };
            let secret = (stored.as_str(), own.confirmed);
            let imported = mfa_store::insert_imported(tx, (org_id, user_id), secret, hashes)
                .await
                .map_err(db_err)?;
            summary.totp_imported += usize::from(imported && own.confirmed);
            summary.recovery_codes_imported += usize::from(imported && !hashes.is_empty());
        } else if second_factor.is_some()
            && !mfa_store::is_enrolled(tx, user_id).await.map_err(db_err)?
        {
            tell_left_out(&subject, summary);
        }
        webauthn_store::insert_imported(tx, user_id, created, &user.passkeys)
            .await
            .map_err(db_err)?
            .tell(&subject, summary);
    }

    let (joined, suspended): (bool, bool) = sqlx::query_as(
        "INSERT INTO hekatekey_memberships (org_id, user_id, role, status, joined_at, suspended_at) \
         VALUES ($1, $2, $3, 'active', now(), CASE WHEN $4 THEN NULL ELSE now() END) \
         ON CONFLICT (org_id, user_id) DO UPDATE SET role = EXCLUDED.role, \
             suspended_at = coalesce(hekatekey_memberships.suspended_at, EXCLUDED.suspended_at) \
         RETURNING xmax = 0, suspended_at IS NOT NULL",
    )
    .bind(org_id)
    .bind(user_id)
    .bind(user.role.as_str())
    .bind(user.enabled)
    .fetch_one(&mut **tx)
    .await
    .map_err(db_err)?;
    if !user.enabled {
        ended.members.push(user_id);
    }
    // A member from before may have done them since.
    if joined {
        demand(tx, org_id, user_id, &user.required_actions)
            .await
            .map_err(db_err)?;
    }
    if suspended && user.enabled {
        let message = "disabled here: the member stays so until enabled at the Admin API";
        finding(summary, Severity::Changed, subject, message.into());
    }

    for path in &user.groups {
        if let Some(group_id) = group_ids.get(path.as_str()) {
            sqlx::query(
                "INSERT INTO hekatekey_group_members (org_id, group_id, user_id) VALUES ($1, $2, $3) \
                 ON CONFLICT (group_id, user_id) DO NOTHING",
            )
            .bind(org_id)
            .bind(group_id)
            .bind(user_id)
            .execute(&mut **tx)
            .await
            .map_err(db_err)?;
        }
    }

    // `imported_at` marks what a later import may update: never an account
    // SCIM or the Admin API created.
    sqlx::query(
        "INSERT INTO hekatekey_scim_users AS s (org_id, user_id, user_name, user_name_key, \
             document, owns_account, imported_hash_sha256, imported_at) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, now()) \
         ON CONFLICT (org_id, user_id) DO UPDATE SET user_name = EXCLUDED.user_name, \
             user_name_key = EXCLUDED.user_name_key, \
             document = (s.document - 'emails') || EXCLUDED.document, \
             imported_hash_sha256 = EXCLUDED.imported_hash_sha256, \
             imported_at = CASE WHEN s.owns_account AND s.imported_at IS NULL THEN NULL \
                 ELSE now() END, \
             updated_at = now(), revision = s.revision + 1",
    )
    .bind(org_id)
    .bind(user_id)
    .bind(&user.username)
    .bind(&key)
    .bind(Json(document(user)))
    .bind(owned)
    .bind(new_fingerprint)
    .execute(&mut **tx)
    .await
    .map_err(db_err)?;
    end_links_to_other_addresses(tx, user_id, user.email.as_deref())
        .await
        .map_err(db_err)?;
    sqlx::query(
        "INSERT INTO hekatekey_keycloak_user_attributes (org_id, user_id, attributes) \
         VALUES ($1, $2, $3) ON CONFLICT (org_id, user_id) DO UPDATE \
         SET attributes = hekatekey_keycloak_user_attributes.attributes || EXCLUDED.attributes",
    )
    .bind(org_id)
    .bind(user_id)
    .bind(Json(&user.attributes))
    .execute(&mut **tx)
    .await
    .map_err(db_err)?;
    // Absent leaves a clock from an earlier import. 0 clears it.
    if let Some(clock) = user.not_before {
        let Some(seconds) = i32::try_from(clock).ok().filter(|seconds| *seconds >= 0) else {
            return Err(Error::bad_request(
                "notBefore: seconds since the epoch, or 0 for no limit",
            ));
        };
        if seconds == 0 {
            sqlx::query(
                "DELETE FROM hekatekey_keycloak_user_not_before \
                 WHERE org_id = $1 AND user_id = $2",
            )
            .bind(org_id)
            .bind(user_id)
            .execute(&mut **tx)
            .await
            .map_err(db_err)?;
        } else {
            sqlx::query(
                "INSERT INTO hekatekey_keycloak_user_not_before (org_id, user_id, not_before) \
                 VALUES ($1, $2, $3) \
                 ON CONFLICT (org_id, user_id) DO UPDATE SET not_before = EXCLUDED.not_before",
            )
            .bind(org_id)
            .bind(user_id)
            .bind(seconds)
            .execute(&mut **tx)
            .await
            .map_err(db_err)?;
        }
    }
    let held = roles.mapped(&user.realm_roles, &user.client_roles, clients);
    sqlx::query(
        "INSERT INTO hekatekey_keycloak_user_roles (org_id, user_id, role_id) \
         SELECT $1, $2, unnest($3::uuid[]) ON CONFLICT DO NOTHING",
    )
    .bind(org_id)
    .bind(user_id)
    .bind(&held)
    .execute(&mut **tx)
    .await
    .map_err(db_err)?;
    for fed in &user.federated_identities {
        write_federated_identity(tx, org_id, user_id, &user.username, fed, strict, summary).await?;
    }
    for consent in &user.consents {
        let Some(client_id) = clients.get(consent.client_id.as_str()) else {
            continue;
        };
        let existing: Option<Vec<String>> = sqlx::query_scalar(
            "SELECT scopes FROM hekatekey_consents \
             WHERE user_id = $1 AND client_id = $2 AND org_id = $3 FOR UPDATE",
        )
        .bind(user_id)
        .bind(client_id)
        .bind(org_id)
        .fetch_optional(&mut **tx)
        .await
        .map_err(db_err)?;
        let union = union_scopes(&existing.unwrap_or_default(), &consent.scopes);
        sqlx::query(
            "INSERT INTO hekatekey_consents (user_id, client_id, org_id, scopes) \
             VALUES ($1, $2, $3, $4) \
             ON CONFLICT (user_id, client_id, org_id) \
             DO UPDATE SET scopes = $4, updated_at = now()",
        )
        .bind(user_id)
        .bind(client_id)
        .bind(org_id)
        .bind(&union)
        .execute(&mut **tx)
        .await
        .map_err(db_err)?;
    }
    // Only an account made for it now: a directory never gets one that was
    // there before.
    let Some(entry) = user.directory.as_ref().filter(|_| created) else {
        return Ok(Some(user_id));
    };
    let groups = entry.groups.iter();
    let link = Link {
        org_id,
        component_id: entry.component_id.clone(),
        external_id: entry.external_id.clone(),
        user_id,
        dn: entry.dn.clone(),
        suspended: false,
        gone_since: None,
        groups: groups
            .filter_map(|path| group_ids.get(path.as_str()).copied())
            .collect(),
        roles: roles.mapped(&entry.realm_roles, &entry.client_roles, clients),
        checked_at: Utc::now(),
        refreshed_at: Utc::now(),
        sign_out_due: false,
    };
    if !directory_store::insert_link(&mut **tx, &link)
        .await
        .map_err(db_err)?
    {
        finding(
            summary,
            Severity::Changed,
            format!("user:{}", user.username),
            "another user comes from the same directory entry: imported without a password".into(),
        );
    }
    Ok(Some(user_id))
}

async fn write_default_role_composites(
    tx: &mut Transaction<'_, Postgres>,
    org_id: Uuid,
    plan: &ImportPlan,
    roles: &RoleIds,
    clients: &BTreeMap<&str, String>,
) -> Result<(), Error> {
    if plan.default_role_composites.is_empty() {
        return Ok(());
    }
    keycloak_default_role_store::seed_in(&mut *tx, org_id).await?;
    let parent_id = default_role_id(org_id);
    for name in &plan.default_role_composites.realm {
        if let Some(child_id) = roles.get(None, name) {
            if child_id != parent_id {
                sqlx::query(
                    "INSERT INTO hekatekey_keycloak_role_composites (parent_id, child_id) \
                     VALUES ($1, $2) ON CONFLICT DO NOTHING",
                )
                .bind(parent_id)
                .bind(child_id)
                .execute(&mut **tx)
                .await
                .map_err(db_err)?;
            }
        }
    }
    for (kc_cid, names) in &plan.default_role_composites.client {
        let Some(cid) = clients.get(kc_cid.as_str()) else {
            continue;
        };
        for name in names {
            if let Some(child_id) = roles.get(Some(cid.as_str()), name) {
                sqlx::query(
                    "INSERT INTO hekatekey_keycloak_role_composites (parent_id, child_id) \
                     VALUES ($1, $2) ON CONFLICT DO NOTHING",
                )
                .bind(parent_id)
                .bind(child_id)
                .execute(&mut **tx)
                .await
                .map_err(db_err)?;
            }
        }
    }
    Ok(())
}

async fn write_imported_realm_document_extras(
    tx: &mut Transaction<'_, Postgres>,
    org_id: Uuid,
    plan: &ImportPlan,
    run: &ImportRun,
    group_ids: &BTreeMap<&str, Uuid>,
    written_users_by_id: &BTreeSet<Uuid>,
    written_users_by_name: &BTreeMap<String, Uuid>,
) -> Result<(), Error> {
    let is_cli = run.new_realm.is_none() && run.partial.is_none();
    let needs_cli_doc = is_cli
        && (plan.realm_document.is_some()
            || !plan.identity_provider_mappers.is_empty()
            || !plan.organizations.is_empty());
    if !needs_cli_doc && plan.default_groups.is_empty() {
        return Ok(());
    }
    let existing: Option<(Value,)> = sqlx::query_as(
        "SELECT representation FROM hekatekey_keycloak_realms WHERE org_id = $1 FOR UPDATE",
    )
    .bind(org_id)
    .fetch_optional(&mut **tx)
    .await
    .map_err(db_err)?;
    let mut doc = existing
        .map(|(v,)| v)
        .filter(|v| v.is_object())
        .unwrap_or_else(|| json!({}));

    if is_cli {
        if let Some(Value::Object(extra)) = &plan.realm_document {
            if let Some(obj) = doc.as_object_mut() {
                for (k, v) in extra {
                    obj.insert(k.clone(), v.clone());
                }
            }
        }
        if !plan.identity_provider_mappers.is_empty() {
            doc[idp_mapper::REALM_DOC_FIELD] = Value::Array(plan.identity_provider_mappers.clone());
        }
        if !plan.organizations.is_empty() {
            let rendered = render_imported_organizations(
                &plan.organizations,
                written_users_by_id,
                written_users_by_name,
            );
            doc[ORGANIZATIONS_DOC_FIELD] = Value::Array(rendered);
        }
    }
    if !plan.default_groups.is_empty() {
        let mut resolved: Vec<Value> = Vec::new();
        for path in &plan.default_groups {
            if let Some(&gid) = group_ids.get(path.as_str()) {
                let id_str = Value::String(gid.to_string());
                if !resolved.contains(&id_str) {
                    resolved.push(id_str);
                }
            }
        }
        if !resolved.is_empty() {
            doc[DEFAULT_GROUPS_DOC_FIELD] = Value::Array(resolved);
        }
    }
    set_realm_document(&mut **tx, org_id, &doc).await?;
    Ok(())
}

/// Link `user_id` to an OIDC or SAML identity provider in `org_id`.
async fn write_federated_identity(
    tx: &mut Transaction<'_, Postgres>,
    org_id: Uuid,
    user_id: Uuid,
    username: &str,
    fed: &hekatekey_identity::keycloak_import::PlannedFederatedIdentity,
    strict: bool,
    summary: &mut ImportSummary,
) -> Result<(), Error> {
    let subject = format!("user:{username}");
    let oidc: Option<Uuid> = sqlx::query_scalar(
        "SELECT id FROM hekatekey_identity_providers WHERE org_id = $1 AND lower(alias) = lower($2)",
    )
    .bind(org_id)
    .bind(&fed.identity_provider)
    .fetch_optional(&mut **tx)
    .await
    .map_err(db_err)?;
    let (table, provider_id) = match oidc {
        Some(id) => ("hekatekey_broker_federated_identities", id),
        None => {
            let saml: Option<Uuid> = sqlx::query_scalar(
                "SELECT id FROM hekatekey_saml_identity_providers \
                 WHERE org_id = $1 AND lower(alias) = lower($2)",
            )
            .bind(org_id)
            .bind(&fed.identity_provider)
            .fetch_optional(&mut **tx)
            .await
            .map_err(db_err)?;
            match saml {
                Some(id) => ("hekatekey_saml_federated_identities", id),
                None => {
                    let severity = if strict {
                        Severity::Error
                    } else {
                        Severity::Unmapped
                    };
                    finding(
                        summary,
                        severity,
                        subject,
                        format!(
                            "federated identity provider {:?} is not in the realm",
                            fed.identity_provider
                        ),
                    );
                    return Ok(());
                }
            }
        }
    };
    let existing: Option<Uuid> = sqlx::query_scalar(&format!(
        "SELECT account_id FROM {table} WHERE provider_id = $1 AND external_subject = $2"
    ))
    .bind(provider_id)
    .bind(&fed.user_id)
    .fetch_optional(&mut **tx)
    .await
    .map_err(db_err)?;
    if let Some(other) = existing {
        if other != user_id {
            finding(
                summary,
                if strict {
                    Severity::Error
                } else {
                    Severity::Skipped
                },
                subject,
                format!(
                    "federated identity on provider {:?} is already linked to another user",
                    fed.identity_provider
                ),
            );
        }
        return Ok(());
    }
    let already_linked: bool = sqlx::query_scalar(&format!(
        "SELECT EXISTS (SELECT 1 FROM {table} \
         WHERE org_id = $1 AND account_id = $2 AND provider_id = $3)"
    ))
    .bind(org_id)
    .bind(user_id)
    .bind(provider_id)
    .fetch_one(&mut **tx)
    .await
    .map_err(db_err)?;
    if already_linked {
        return Ok(());
    }
    sqlx::query(&format!(
        "INSERT INTO {table} \
             (id, account_id, org_id, provider_id, external_subject, external_email) \
         VALUES ($1, $2, $3, $4, $5, $6) \
         ON CONFLICT (provider_id, external_subject) DO NOTHING"
    ))
    .bind(Uuid::now_v7())
    .bind(user_id)
    .bind(org_id)
    .bind(provider_id)
    .bind(&fed.user_id)
    .bind(fed.user_name.as_deref())
    .execute(&mut **tx)
    .await
    .map_err(db_err)?;
    Ok(())
}

/// The user's SCIM attributes.
fn document(user: &PlannedUser) -> Map<String, Value> {
    let mut document = Map::new();
    let mut name = Map::new();
    for (key, value) in [
        ("givenName", &user.first_name),
        ("familyName", &user.last_name),
    ] {
        if let Some(value) = value {
            name.insert(key.into(), json!(value));
        }
    }
    if !name.is_empty() {
        document.insert("name".into(), Value::Object(name));
    }
    if let Some(display_name) = &user.display_name {
        document.insert("displayName".into(), json!(display_name));
    }
    if let Some(email) = &user.email {
        document.insert(
            "emails".into(),
            json!([{ "value": email, "type": "work", "primary": true }]),
        );
    }
    document
}

fn uses_client_credentials(client: &PlannedClient) -> bool {
    client
        .metadata
        .grant_types()
        .iter()
        .any(|g| g == GRANT_CLIENT_CREDENTIALS)
}

/// The service account of `client`, with what the export says of it
/// (`exported`); none for a client without `client_credentials`. A re-run
/// keeps its id.
#[allow(clippy::too_many_arguments)]
async fn write_service_account(
    tx: &mut Transaction<'_, Postgres>,
    org_id: Uuid,
    client: &PlannedClient,
    client_id: &str,
    exported: Option<&PlannedServiceAccount>,
    group_ids: &BTreeMap<&str, Uuid>,
    roles: &RoleIds,
    clients: &BTreeMap<&str, String>,
    summary: &mut ImportSummary,
) -> Result<(), Error> {
    let known = keycloak_service_account_store::of_client(&mut **tx, client_id).await?;
    if !uses_client_credentials(client) {
        if let Some(account) = known {
            keycloak_service_account_store::delete(&mut **tx, org_id, account.user_id).await?;
        }
        return Ok(());
    }
    let mut account = match known {
        Some(account) => account,
        None => {
            // Keycloak's id, unless another user has it.
            let kept = match exported.and_then(PlannedServiceAccount::account_id) {
                Some(id) => is_free(tx, id).await?.then_some(id),
                None => None,
            };
            let username = service_account_username(&client.keycloak_client_id);
            let taken: bool = sqlx::query_scalar(
                "SELECT EXISTS (SELECT 1 FROM hekatekey_keycloak_service_accounts \
                 WHERE org_id = $1 AND username = $2)",
            )
            .bind(org_id)
            .bind(&username)
            .fetch_one(&mut **tx)
            .await
            .map_err(db_err)?;
            if taken {
                finding(
                    summary,
                    Severity::Skipped,
                    format!("user:{username}"),
                    "another client's service account has this username".to_string(),
                );
                return Ok(());
            }
            if kept.is_none() && exported.is_some_and(|e| e.account_id().is_some()) {
                let message = "another account has the user's id: a new one was given";
                let subject = format!("user:{username}");
                finding(summary, Severity::Changed, subject, message.into());
            }
            let account = ServiceAccount {
                user_id: kept.unwrap_or_else(|| client_subject_uuid(client_id)),
                client_id: client_id.to_string(),
                username,
                enabled: true,
                first_name: None,
                last_name: None,
                attributes: serde_json::json!({}),
                created_at: chrono::Utc::now(),
            };
            keycloak_service_account_store::create(&mut **tx, org_id, &account).await?;
            account
        }
    };
    summary.service_accounts += 1;
    let Some(exported) = exported else {
        return Ok(());
    };
    account.enabled = exported.enabled;
    account.first_name = exported.first_name.clone();
    account.last_name = exported.last_name.clone();
    for (name, values) in &exported.attributes {
        account.attributes[name] = serde_json::json!(values);
    }
    keycloak_service_account_store::update(&mut **tx, &account).await?;
    for path in &exported.groups {
        if let Some(group_id) = group_ids.get(path.as_str()) {
            keycloak_service_account_store::set_group(&mut **tx, account.user_id, *group_id, true)
                .await?;
        }
    }
    let held = roles.mapped(&exported.realm_roles, &exported.client_roles, clients);
    sqlx::query(
        "INSERT INTO hekatekey_keycloak_service_account_roles (user_id, role_id) \
         SELECT $1, unnest($2::uuid[]) ON CONFLICT DO NOTHING",
    )
    .bind(account.user_id)
    .bind(&held)
    .execute(&mut **tx)
    .await
    .map_err(db_err)?;
    Ok(())
}

/// Role ids by (Hekatekey client id, or `None` for the realm, name).
#[derive(Default)]
struct RoleIds(BTreeMap<(Option<String>, String), Uuid>);

impl RoleIds {
    fn of_client(client_id: &str, roles: BTreeMap<&'static str, Uuid>) -> Self {
        RoleIds(
            roles
                .into_iter()
                .map(|(name, id)| ((Some(client_id.to_string()), name.to_string()), id))
                .collect(),
        )
    }

    fn get(&self, client: Option<&str>, name: &str) -> Option<Uuid> {
        self.0
            .get(&(client.map(str::to_string), name.to_string()))
            .copied()
    }

    /// The ids of Keycloak role mappings (realm role names, Keycloak
    /// clientId to role names); built-in and unknown roles are left out.
    fn mapped(
        &self,
        realm_roles: &[String],
        client_roles: &BTreeMap<String, Vec<String>>,
        clients: &BTreeMap<&str, String>,
    ) -> Vec<Uuid> {
        let mut ids: Vec<Uuid> = realm_roles
            .iter()
            .filter_map(|name| self.get(None, name))
            .collect();
        for (client, names) in client_roles {
            if let Some(client_id) = clients.get(client.as_str()) {
                ids.extend(names.iter().filter_map(|n| self.get(Some(client_id), n)));
            }
        }
        ids.sort();
        ids.dedup();
        ids
    }
}

/// Realm and client roles, then their composites, added to `ids`. A realm
/// role named like one of Hekatekey's membership roles is left out (those
/// are realm roles already; map it with --map-role); a client role of a
/// client not imported is too.
async fn write_roles(
    tx: &mut Transaction<'_, Postgres>,
    org_id: Uuid,
    plan: &ImportPlan,
    clients: &BTreeMap<&str, String>,
    mut ids: RoleIds,
    summary: &mut ImportSummary,
) -> Result<RoleIds, Error> {
    let built_in = built_in_client_ids(org_id);
    for role in &plan.roles {
        let client_id = match role.client.as_deref() {
            None => {
                if MEMBERSHIP_ROLES.contains(&role.name.as_str()) {
                    finding(
                        summary,
                        Severity::Skipped,
                        format!("role:{}", role.name),
                        "a Hekatekey membership role of the same name exists: map the realm role \
                         with --map-role instead"
                            .to_string(),
                    );
                    continue;
                }
                None
            }
            Some(client) => match clients.get(client) {
                Some(id) if built_in.contains(id) => {
                    finding(
                        summary,
                        Severity::Error,
                        format!("role:{client}/{}", role.name),
                        "a built-in client's roles cannot be changed".to_string(),
                    );
                    continue;
                }
                Some(id) => Some(id.clone()),
                None => continue,
            },
        };
        let role_id: Uuid = sqlx::query_scalar(
            "INSERT INTO hekatekey_keycloak_roles \
                 (role_id, org_id, client_id, name, description, attributes) \
             VALUES ($1, $2, $3, $4, $5, $6) \
             ON CONFLICT (org_id, coalesce(client_id, ''), name) DO UPDATE \
             SET description = EXCLUDED.description, attributes = EXCLUDED.attributes \
             RETURNING role_id",
        )
        .bind(Uuid::now_v7())
        .bind(org_id)
        .bind(&client_id)
        .bind(&role.name)
        .bind(&role.description)
        .bind(&role.attributes)
        .fetch_one(&mut **tx)
        .await
        .map_err(db_err)?;
        ids.0.insert((client_id, role.name.clone()), role_id);
        summary.roles += 1;
    }
    // Composites, now that every role has an id: Keycloak's
    // `{"realm": [names], "client": {clientId: [names]}}`.
    for role in &plan.roles {
        let Some(composites) = &role.composites else {
            continue;
        };
        let client_id = role.client.as_deref().and_then(|c| clients.get(c));
        let Some(parent) = ids.get(client_id.map(String::as_str), &role.name) else {
            continue;
        };
        let names = |v: Option<&Value>| -> Vec<String> {
            v.and_then(Value::as_array)
                .map(|a| {
                    a.iter()
                        .filter_map(Value::as_str)
                        .map(str::to_string)
                        .collect()
                })
                .unwrap_or_default()
        };
        let realm_names = names(composites.get("realm"));
        let mut client_names: BTreeMap<String, Vec<String>> = BTreeMap::new();
        if let Some(by_client) = composites.get("client").and_then(Value::as_object) {
            for (client, list) in by_client {
                client_names.insert(client.clone(), names(Some(list)));
            }
        }
        let children = ids.mapped(&realm_names, &client_names, clients);
        sqlx::query("DELETE FROM hekatekey_keycloak_role_composites WHERE parent_id = $1")
            .bind(parent)
            .execute(&mut **tx)
            .await
            .map_err(db_err)?;
        sqlx::query(
            "INSERT INTO hekatekey_keycloak_role_composites (parent_id, child_id) \
             SELECT $1, child FROM unnest($2::uuid[]) AS child WHERE child <> $1 \
             ON CONFLICT DO NOTHING",
        )
        .bind(parent)
        .bind(&children)
        .execute(&mut **tx)
        .await
        .map_err(db_err)?;
    }
    Ok(ids)
}

/// Groups, parents first (the plan lists them depth-first), with their
/// attributes and role mappings. A group is found again by its name under
/// its parent.
async fn write_groups<'p>(
    tx: &mut Transaction<'_, Postgres>,
    org_id: Uuid,
    plan: &'p ImportPlan,
    roles: &RoleIds,
    clients: &BTreeMap<&str, String>,
    summary: &mut ImportSummary,
) -> Result<BTreeMap<&'p str, Uuid>, Error> {
    let mut group_ids: BTreeMap<&str, Uuid> = BTreeMap::new();
    for group in &plan.groups {
        let parent = group
            .parent_path
            .as_deref()
            .and_then(|p| group_ids.get(p).copied());
        let known: Option<Uuid> = sqlx::query_scalar(
            "SELECT group_id FROM hekatekey_groups \
             WHERE org_id = $1 AND name = $2 AND parent_group_id IS NOT DISTINCT FROM $3",
        )
        .bind(org_id)
        .bind(&group.name)
        .bind(parent)
        .fetch_optional(&mut **tx)
        .await
        .map_err(db_err)?;
        let group_id = match known {
            Some(id) => id,
            None => {
                let id = Uuid::now_v7();
                sqlx::query(
                    "INSERT INTO hekatekey_groups (group_id, org_id, name, parent_group_id) \
                     VALUES ($1, $2, $3, $4)",
                )
                .bind(id)
                .bind(org_id)
                .bind(&group.name)
                .bind(parent)
                .execute(&mut **tx)
                .await
                .map_err(db_err)?;
                id
            }
        };
        let description = group.description.as_deref().filter(|d| !d.is_empty());
        sqlx::query(
            "INSERT INTO hekatekey_keycloak_group_attributes (group_id, attributes, description) \
             VALUES ($1, $2, $3) \
             ON CONFLICT (group_id) DO UPDATE \
             SET attributes = EXCLUDED.attributes, description = EXCLUDED.description",
        )
        .bind(group_id)
        .bind(Json(&group.attributes))
        .bind(description)
        .execute(&mut **tx)
        .await
        .map_err(db_err)?;
        let held = roles.mapped(&group.realm_roles, &group.client_roles, clients);
        sqlx::query(
            "INSERT INTO hekatekey_keycloak_group_roles (group_id, role_id) \
             SELECT $1, unnest($2::uuid[]) ON CONFLICT DO NOTHING",
        )
        .bind(group_id)
        .bind(&held)
        .execute(&mut **tx)
        .await
        .map_err(db_err)?;
        group_ids.insert(group.path.as_str(), group_id);
    }
    summary.groups = plan.groups.len();
    Ok(group_ids)
}
