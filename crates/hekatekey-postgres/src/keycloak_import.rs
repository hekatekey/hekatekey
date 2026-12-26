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

use std::collections::{BTreeMap, HashMap};

use chrono::Utc;
use hekatekey_core::Error;
use hekatekey_identity::client::{hash_client_secret, verify_client_secret_hash};
use hekatekey_identity::client_scope;
use hekatekey_identity::keycloak_admin_roles::{realm_management_client_id, REALM_MANAGEMENT};
use hekatekey_identity::keycloak_import::{
    Finding, GeneratedSecret, ImportPlan, ImportRun, ImportSummary, PlannedClient,
    PlannedSamlClient, PlannedServiceAccount, PlannedUser, ScopeNames, Severity,
};
use hekatekey_identity::keycloak_representation::scope_mapping::ScopeOwner;
use hekatekey_identity::keycloak_storage::{
    service_account_username, MapperContainer, ScopeMappings, ServiceAccount,
};
use hekatekey_identity::ldap::store::Link;
use hekatekey_identity::oauth_client::{
    client_subject_uuid, validate_metadata, ClientSource, NewOAuthClient, RegistrationPolicy,
    GRANT_CLIENT_CREDENTIALS,
};
use hekatekey_identity::oidc::OPENID_SCOPES;
use hekatekey_identity::saml::keycloak_key::ExportedKey;
use hekatekey_identity::saml::keys::{seal_label, NewSamlSigningKey};
use hekatekey_identity::saml::NewSamlServiceProvider;
use hekatekey_identity::scim::precis::user_name_key;
use hekatekey_identity::signing_key::seal_private_key;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use sqlx::types::Json;
use sqlx::{PgPool, Postgres, Transaction};
use uuid::Uuid;

use crate::directory_store;
use crate::keycloak_admin_store;
use crate::keycloak_mapper_store;
use crate::keycloak_scope_mapping_store;
use crate::keycloak_service_account_store;
use crate::keycloak_store;
use crate::member_names;
use crate::oidc_store::{put_client_policy, StoredClientPolicy};
use crate::saml_store::{insert_service_provider, replace_service_provider, set_realm_key};

/// Hekatekey's membership roles, realm roles of every realm already.
const MEMBERSHIP_ROLES: [&str; 4] = ["owner", "admin", "member", "viewer"];

fn db_err(e: sqlx::Error) -> Error {
    Error::Internal(format!("keycloak import: {e}"))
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
    let mut tx = pool.begin().await.map_err(db_err)?;
    // One import of a realm at a time.
    sqlx::query("SELECT pg_advisory_xact_lock(hashtext('hekatekey-keycloak-import:' || $1))")
        .bind(&plan.slug)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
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
        Some(org_id) => {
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
            let org_id = Uuid::now_v7();
            sqlx::query(
                "INSERT INTO hekatekey_organizations (org_id, name, timezone, slug) VALUES ($1, $2, 'UTC', $3)",
            )
            .bind(org_id)
            .bind(&plan.display_name)
            .bind(&plan.slug)
            .execute(&mut *tx)
            .await
            .map_err(db_err)?;
            summary.organization_created = true;
            org_id
        }
    };
    summary.org_id = org_id;

    write_settings(&mut tx, org_id, plan, run, &mut summary).await?;

    let scopes = write_client_scopes(&mut tx, org_id, plan, policy, &mut summary).await?;
    let mut client_policy = policy.clone();
    if let Some(alg) = plan.organization_settings.signing_algorithm.as_deref() {
        if let Some(pos) = client_policy.id_token_algs.iter().position(|a| a == alg) {
            client_policy.id_token_algs[..=pos].rotate_right(1);
        }
    }

    let mut clients: BTreeMap<&str, String> = BTreeMap::new();
    for client in &plan.clients {
        if let Some(id) =
            write_client(&mut tx, org_id, client, &client_policy, &mut summary).await?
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
    member_names::lock_org(&mut tx, org_id).await?;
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
    for user in &plan.users {
        write_user(
            &mut tx,
            org_id,
            user,
            &group_ids,
            &roles,
            &clients,
            &mut summary,
        )
        .await?;
    }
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

    let owners: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM hekatekey_memberships WHERE org_id = $1 AND role = 'owner' AND status = 'active'",
    )
    .bind(org_id)
    .fetch_one(&mut *tx)
    .await
    .map_err(db_err)?;
    if owners == 0 {
        finding(
            &mut summary,
            Severity::Info,
            "organization".to_string(),
            "the organization has no owner: map a realm role to owner (--map-role) or have a \
             platform operator assign one"
                .to_string(),
        );
    }

    if run.dry_run {
        tx.rollback().await.map_err(db_err)?;
    } else {
        tx.commit().await.map_err(db_err)?;
    }
    Ok(summary)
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
    let ids: HashMap<String, Uuid> = sqlx::query_as::<_, (String, Uuid)>(
        "SELECT name, scope_id FROM hekatekey_keycloak_client_scopes WHERE org_id = $1",
    )
    .bind(org_id)
    .fetch_all(&mut **tx)
    .await
    .map_err(db_err)?
    .into_iter()
    .collect();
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
    scopes: &HashMap<String, Uuid>,
    summary: &mut ImportSummary,
) -> Result<(), Error> {
    let subject = format!("client:{}", client.keycloak_client_id);
    if let Some(names) = &client.client_scopes {
        let mut links = scope_links(names, scopes, &subject, summary);
        // What its own tokens say of the request comes from this scope.
        if let Some(id) = scopes.get("service_account") {
            if uses_client_credentials(client) && !links.iter().any(|(linked, _)| linked == id) {
                links.push((*id, false));
            }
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
    sqlx::query(
        "INSERT INTO hekatekey_keycloak_client_extras (client_id, extras) \
         VALUES ($1, jsonb_build_object('fullScopeAllowed', $2::boolean)) \
         ON CONFLICT (client_id) DO UPDATE \
         SET extras = hekatekey_keycloak_client_extras.extras || EXCLUDED.extras",
    )
    .bind(client_id)
    .bind(client.full_scope)
    .execute(&mut **tx)
    .await
    .map_err(db_err)?;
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
            plan.client_scopes
                .iter()
                .map(|scope| ScopeOwner::ClientScope(scope.name.clone())),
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
    summary: &mut ImportSummary,
) -> Result<Option<String>, Error> {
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
    let metadata = match validate_metadata(client.metadata.clone(), policy) {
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

    let current_owner: Option<Uuid> =
        sqlx::query_scalar("SELECT org_id FROM hekatekey_oauth_clients WHERE client_id = $1")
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
                if !stored.is_some_and(|h| verify_client_secret_hash(secret, &h)) {
                    let hash = hash_client_secret(secret)?;
                    sqlx::query(
                        "INSERT INTO hekatekey_oauth_client_secrets (client_id, secret_hash) VALUES ($1, $2) \
                         ON CONFLICT (client_id) DO UPDATE SET secret_hash = EXCLUDED.secret_hash, \
                             rotated_at = now()",
                    )
                    .bind(&client_id)
                    .bind(hash)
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
            }
            summary.clients_updated += 1;
        }
        None => {
            let secret_hash = client
                .secret
                .as_deref()
                .map(hash_client_secret)
                .transpose()?;
            crate::oauth_client_store::insert_in(
                tx,
                &NewOAuthClient {
                    client_id: client_id.clone(),
                    org_id,
                    metadata,
                    source: ClientSource::Admin,
                    secret_hash,
                    sealed_secret: None,
                    secret_expires_at: None,
                    registration_token_hash: None,
                    created_by: None,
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
    put_client_policy(
        &mut **tx,
        &client_id,
        &StoredClientPolicy {
            first_party: client.first_party,
            require_pkce: client.require_pkce,
            web_origins: client.web_origins.clone(),
            lifetimes: client.lifetimes.clone(),
            ..StoredClientPolicy::default()
        },
        None,
    )
    .await?;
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

async fn write_user(
    tx: &mut Transaction<'_, Postgres>,
    org_id: Uuid,
    user: &PlannedUser,
    group_ids: &BTreeMap<&str, Uuid>,
    roles: &RoleIds,
    clients: &BTreeMap<&str, String>,
    summary: &mut ImportSummary,
) -> Result<(), Error> {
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
    let by_email: Option<Uuid> = sqlx::query_scalar(
        "SELECT user_id FROM hekatekey_users WHERE lower(email) = lower($1) FOR UPDATE",
    )
    .bind(&user.email)
    .fetch_optional(&mut **tx)
    .await
    .map_err(db_err)?;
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
            return Ok(());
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
                format!("{value} is the user name or the email of another member"),
            );
            return Ok(());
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
                    format!(
                        "an account with {} already exists: it joins the organization, its \
                         password, MFA and profile are left as they are",
                        user.email.as_deref().unwrap_or_default()
                    ),
                );
                (existing, false, None)
            }
            None => {
                // Keycloak's user id, unless an account already has it.
                let kept = match user.account_id() {
                    Some(id) => sqlx::query_scalar::<_, bool>(
                        "SELECT NOT EXISTS (SELECT 1 FROM hekatekey_users WHERE user_id = $1)",
                    )
                    .bind(id)
                    .fetch_one(&mut **tx)
                    .await
                    .map_err(db_err)?
                    .then_some(id),
                    None => None,
                };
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
        sqlx::query(
            "UPDATE hekatekey_users SET email = coalesce($2, email), display_name = $3, \
                 email_verified = CASE WHEN $2 IS NULL THEN email_verified ELSE $5 END, \
                 updated_at = now(), \
                 disabled_at = CASE WHEN $4 THEN NULL ELSE coalesce(disabled_at, now()) END \
             WHERE user_id = $1",
        )
        .bind(user_id)
        .bind(account_email)
        .bind(&user.display_name)
        .bind(user.enabled)
        .bind(user.email_verified)
        .execute(&mut **tx)
        .await
        .map_err(db_err)?;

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
                sqlx::query(
                    "INSERT INTO hekatekey_credentials (user_id, password_hash) VALUES ($1, $2) \
                     ON CONFLICT (user_id) DO UPDATE SET password_hash = EXCLUDED.password_hash, \
                         updated_at = now() \
                     WHERE hekatekey_credentials.password_hash <> EXCLUDED.password_hash",
                )
                .bind(user_id)
                .bind(hash)
                .execute(&mut **tx)
                .await
                .map_err(db_err)?;
                new_fingerprint = Some(fingerprint(hash));
                summary.passwords_imported += 1;
            } else {
                summary.passwords_kept += 1;
            }
        }
        if let Some(secret) = &user.totp_secret_base32 {
            let inserted = sqlx::query(
                "INSERT INTO hekatekey_mfa (user_id, org_id, secret_base32, confirmed_at) \
                 VALUES ($1, $2, $3, now()) ON CONFLICT (user_id) DO NOTHING",
            )
            .bind(user_id)
            .bind(org_id)
            .bind(secret)
            .execute(&mut **tx)
            .await
            .map_err(db_err)?
            .rows_affected();
            summary.totp_imported += inserted as usize;
        }
    }

    sqlx::query(
        "INSERT INTO hekatekey_memberships (org_id, user_id, role, status, joined_at) \
         VALUES ($1, $2, $3, 'active', now()) \
         ON CONFLICT (org_id, user_id) DO UPDATE SET role = EXCLUDED.role",
    )
    .bind(org_id)
    .bind(user_id)
    .bind(user.role.as_str())
    .execute(&mut **tx)
    .await
    .map_err(db_err)?;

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
    // Only an account made for it now: a directory never gets one that was
    // there before.
    let Some(entry) = user.directory.as_ref().filter(|_| created) else {
        return Ok(());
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
                Some(id) => sqlx::query_scalar::<_, bool>(
                    "SELECT NOT EXISTS (SELECT 1 FROM hekatekey_users WHERE user_id = $1) \
                     AND NOT EXISTS (SELECT 1 FROM hekatekey_keycloak_service_accounts WHERE user_id = $1)",
                )
                .bind(id)
                .fetch_one(&mut **tx)
                .await
                .map_err(db_err)?
                .then_some(id),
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
                Some(id) => Some(id.clone()),
                None => continue,
            },
        };
        let role_id: Uuid = sqlx::query_scalar(
            "INSERT INTO hekatekey_keycloak_roles (role_id, org_id, client_id, name, description) \
             VALUES ($1, $2, $3, $4, $5) \
             ON CONFLICT (org_id, coalesce(client_id, ''), name) DO UPDATE \
             SET description = EXCLUDED.description RETURNING role_id",
        )
        .bind(Uuid::now_v7())
        .bind(org_id)
        .bind(&client_id)
        .bind(&role.name)
        .bind(&role.description)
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
        sqlx::query(
            "INSERT INTO hekatekey_keycloak_group_attributes (group_id, attributes) VALUES ($1, $2) \
             ON CONFLICT (group_id) DO UPDATE SET attributes = EXCLUDED.attributes",
        )
        .bind(group_id)
        .bind(Json(&group.attributes))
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
