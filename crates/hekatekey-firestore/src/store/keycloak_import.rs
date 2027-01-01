//! Migration from Keycloak: Firestore/Firestore implementation of
//! [`hekatekey_identity::keycloak_import::KeycloakImporter`].
//!
//! An import is [planned](crate::plan) in memory, from what the realm has, and
//! then written. A dry run and an import that is refused end before the second
//! part, so they write nothing. One that fits in a transaction is atomic. Of a
//! larger one:
//!
//! - a new realm is built without its organization, so that nothing of it can
//!   be used, and gets it in the last transaction. Until then [`Job::Import`]
//!   is there to delete it, and its name is taken;
//! - into a realm that exists, each client, role, group, user or service
//!   account is written whole, with what ends the sign-ins it changes, and so
//!   are the authorization settings of a client. The realm always has an owner
//!   who can act, and what restricts a client is written before what it gets.
//!   If something fails, running the import again does the rest.

mod partial;

use std::borrow::Borrow;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use async_trait::async_trait;
use bson::{doc, Bson};
use chrono::{DateTime, Utc};
use hekatekey_core::Error;
use hekatekey_identity::admin::first_after;
use hekatekey_identity::authorization_services::NEEDS_CONFIDENTIAL;
use hekatekey_identity::client::{hash_client_secret, verify_client_secret_hash};
use hekatekey_identity::client_scope;
use hekatekey_identity::idp_mapper;
use hekatekey_identity::keycloak_admin_roles::{
    broker_client_id, built_in_client_ids, realm_management_client_id, REALM_MANAGEMENT,
};
use hekatekey_identity::keycloak_contents::ScopeNames;
use hekatekey_identity::keycloak_default_roles::default_role_id;
use hekatekey_identity::keycloak_import::{
    keep_masked_rotated_secret, render_imported_organizations, seal_client_secret,
    seal_client_secret_jwt, AdminGrant, Finding, GeneratedSecret, ImportPlan, ImportRun,
    ImportSummary, ImportedClientSecret, KeycloakImporter, NewRealm, PlannedClient,
    PlannedClientScope, PlannedSamlClient, PlannedServiceAccount, PlannedUser, Severity, TotpSeeds,
};
use hekatekey_identity::keycloak_representation::scope_mapping::ScopeOwner;
use hekatekey_identity::keycloak_second_factors::{mfa_to_store, tell_left_out};
use hekatekey_identity::keycloak_storage::{
    service_account_username, MapperContainer, RoleHolder, ScopeMappings, ServiceAccount,
    DEFAULT_GROUPS_DOC_FIELD, ORGANIZATIONS_DOC_FIELD,
};
use hekatekey_identity::ldap::store::Link;
use hekatekey_identity::oauth_client::{
    client_subject_uuid, validate_metadata, ClientMetadata, ClientSource, NewOAuthClient,
    RegistrationPolicy, TokenEndpointAuthMethod, GRANT_CLIENT_CREDENTIALS,
};
use hekatekey_identity::oidc::OPENID_SCOPES;
use hekatekey_identity::role::{MemberStatus, Role};
use hekatekey_identity::saml::keycloak_key::ExportedKey;
use hekatekey_identity::saml::keys::{seal_label, NewSamlSigningKey};
use hekatekey_identity::saml::NewSamlServiceProvider;
use hekatekey_identity::scim::precis::user_name_key;
use hekatekey_identity::signing_key::seal_private_key;
use hekatekey_identity::storage::SettingsScope;
use hekatekey_identity::totp_seed::{TotpSeedKeeper, SEALED_PREFIX};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use super::authorization;
use super::authorization_services;
use super::broker;
use super::directory;
use super::keycloak::{self, ScopeLinks};
use super::keycloak_tokens::{self, SERVICE_ACCOUNT_SCOPE};
use super::mfa;
use super::oauth_client;
use super::oidc::{self, org_slug_value, redirect_origins_of};
use super::org::{
    authorization_changed, email_value, lock_login, member_id, normalized, user_name_value,
};
use super::owners;
use super::password_reset::end_links_to_other_addresses;
use super::required_actions;
use super::saml;
use super::saml_key;
use super::scim::doc_email_lower;
use super::settings;
use super::webauthn;
use super::{
    AUTHZ_SERVERS, BROKER_LINKS, CREDENTIALS, GROUPS, GROUP_MEMBERS, IDENTITY_PROVIDERS,
    KEYCLOAK_ROLES, KEYCLOAK_ROLE_COMPOSITES, KEYCLOAK_ROLE_MAPPINGS, MEMBERSHIPS, MFA,
    OAUTH_CLIENTS, OAUTH_CLIENT_SECRETS, ORGANIZATIONS, PLATFORM_ADMINS, SAML_IDENTITY_PROVIDERS,
    SAML_LINKS, SAML_REALM_KEYS, SAML_SERVICE_PROVIDERS, SCIM_USERS, SCOPE_MAPPINGS,
    SERVICE_ACCOUNTS, SETTINGS, USERS, USER_ATTRIBUTES, USER_NOT_BEFORE,
};
use crate::db::{db_error, micros, Db};
use crate::plan::Applied;
use crate::tx::{backoff, Tx, TxError, MAX_ATTEMPTS};
use crate::unique::hashed;
use crate::value::{json, now, uuid, Fields};
use crate::work::{Job, Pending};

/// Hekatekey's membership roles, realm roles of every realm already.
const MEMBERSHIP_ROLES: [&str; 4] = ["owner", "admin", "member", "viewer"];

const IN_BATCH: usize = 30;

/// Scope mappings written in one part, which may have a client scope or a
/// client with its mappers too.
const MAPPINGS_AT_ONCE: usize = 200;

#[derive(Clone, Debug)]
pub struct FirestoreKeycloakImporter {
    db: Db,
}

impl FirestoreKeycloakImporter {
    pub fn new(db: Db) -> Self {
        Self { db }
    }
}

#[async_trait]
impl KeycloakImporter for FirestoreKeycloakImporter {
    #[tracing::instrument(skip_all, fields(realm = %plan.realm, dry_run = run.dry_run))]
    async fn import(
        &self,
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
            return partial::import(&self.db, plan, policy, run, into).await;
        }
        let hashes = secret_hashes(plan).await?;
        let mut told: Option<ImportSummary> = None;
        for attempt in 1..=MAX_ATTEMPTS {
            let mut tx = Tx::planning(&self.db).await?;
            let planned = plan_import(&mut tx, plan, policy, run, &hashes).await;
            let Some((summary, jobs)) = planned_or_raced(planned)? else {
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
                    for job in jobs {
                        job.start(&self.db).await;
                    }
                    // The first plan says what was new, the last only what was
                    // left of it.
                    return Ok(told.unwrap_or(summary));
                }
                Applied::Stale => {}
                Applied::Interrupted => {
                    told.get_or_insert(summary);
                }
                Applied::TooLarge(writes) => return Err(too_large(writes)),
            }
            backoff(attempt).await;
        }
        Err(changed_meanwhile())
    }
}

/// What was planned, or `None` to plan it again.
fn planned_or_raced<T>(planned: Result<T, TxError>) -> Result<Option<T>, Error> {
    match planned {
        Ok(planned) => Ok(Some(planned)),
        Err(TxError::Raced) => Ok(None),
        Err(TxError::Answer(error)) => Err(error),
        Err(TxError::Driver(error)) => Err(db_error(error)),
    }
}

fn too_large(writes: usize) -> Error {
    Error::bad_request(format!(
        "one of its items needs {writes} writes at once, more than a transaction can have: \
         import it in parts"
    ))
}

fn changed_meanwhile() -> Error {
    Error::Conflict("the realm was changed at the same time: import it again".to_string())
}

/// Write `plan` to `tx`, a transaction that only plans. Returns what is to be
/// started when it is written.
async fn plan_import(
    tx: &mut Tx,
    plan: &ImportPlan,
    policy: &RegistrationPolicy,
    run: &ImportRun,
    hashes: &ImportedSecrets,
) -> Result<(ImportSummary, Vec<Pending>), TxError> {
    lock_import(tx, &plan.slug).await?;
    let mut summary = ImportSummary {
        dry_run: run.dry_run,
        ..ImportSummary::default()
    };

    // Find or create the organization by slug.
    let slug_lower = plan.slug.to_lowercase();
    let slug_parts = [slug_lower.as_str()];
    let slug_unique = org_slug_value(&slug_parts);
    let existing = match slug_unique.owner_in(tx).await? {
        Some(owner) => match Uuid::parse_str(&owner) {
            Ok(id)
                if tx
                    .find(ORGANIZATIONS, doc! { "_id": uuid(id) })
                    .await?
                    .is_some() =>
            {
                Some(id)
            }
            _ => None,
        },
        None => None,
    };

    let org_id = match existing {
        Some(_) if run.new_realm.is_some() => {
            return Ok((
                refused(summary, "realm", "a realm with this name exists"),
                Vec::new(),
            ));
        }
        Some(org_id) => {
            tx.changes_rights_in(org_id)?;
            authorization_changed(tx, org_id).await?;
            keycloak::link_service_accounts_in_tx(tx, org_id).await?;
            tx.part();
            tx.update(
                ORGANIZATIONS,
                uuid(org_id),
                doc! {
                    "$set": {
                        "name": &plan.display_name,
                        "updated_at": micros(now()),
                    },
                    "$inc": { "rev": 1_i64 },
                },
            )
            .await?;
            org_id
        }
        None => {
            let new = run.new_realm.as_ref();
            let org_id = new.map_or_else(Uuid::now_v7, |n| n.org_id);
            let import = Job::Import(org_id, slug_lower.clone());
            if Job::Organization(org_id).is_pending(tx).await?
                || import.is_pending(tx).await?
                || tx
                    .find(ORGANIZATIONS, doc! { "_id": uuid(org_id) })
                    .await?
                    .is_some()
            {
                return Ok((
                    refused(summary, "realm", "a realm with this name exists"),
                    Vec::new(),
                ));
            }
            tx.begin_build(import);
            if !slug_unique.try_claim(tx, &org_id.to_string()).await? {
                return Ok((
                    refused(summary, "realm", "a realm with this name exists"),
                    Vec::new(),
                ));
            }
            let at = micros(now());
            let suspended_at = if new.is_none_or(|n| n.enabled) {
                Bson::Null
            } else {
                Bson::Int64(at)
            };
            let tnb = new
                .and_then(|n| n.tokens_not_before)
                .map(micros)
                .map(Bson::Int64)
                .unwrap_or(Bson::Null);
            tx.insert_missing(
                ORGANIZATIONS,
                doc! {
                    "_id": uuid(org_id),
                    "name": &plan.display_name,
                    "timezone": "UTC",
                    "slug": &plan.slug,
                    "tokens_not_before": tnb,
                    "suspended_at": suspended_at,
                    "created_at": at,
                    "updated_at": at,
                    "authz_rev": uuid(Uuid::new_v4()),
                },
            )
            .await?;
            summary.organization_created = true;
            org_id
        }
    };
    summary.org_id = org_id;

    match &run.new_realm {
        Some(new) => write_new_realm(tx, new).await?,
        None => write_settings(tx, org_id, plan, run, &mut summary).await?,
    }
    required_actions::write_realm_actions(tx, org_id, &plan.required_actions).await?;
    if let Some(config) = &plan.user_profile {
        let encoded = json(config)?;
        keycloak::update_realm_settings(tx, org_id, doc! { "user_profile_config": encoded }, None)
            .await?;
    }
    let scopes = match &plan.scopes {
        Some(scopes) => {
            let ids = keycloak::write_realm_scopes_in_tx(tx, org_id, scopes).await?;
            let oidc_ids = scopes
                .iter()
                .filter(|s| is_oidc_scope_repr(&s.representation))
                .filter_map(|s| ids.get(&s.name).map(|id| (s.name.clone(), *id)))
                .collect();
            RealmScopes {
                ids,
                oidc_ids,
                defaults: None,
            }
        }
        None => prepare_client_scopes(tx, org_id, plan, policy, &mut summary).await?,
    };

    let mut client_policy = policy.clone();
    if let Some(alg) = plan.organization_settings.signing_algorithm.as_deref() {
        if let Some(pos) = client_policy.id_token_algs.iter().position(|a| a == alg) {
            client_policy.id_token_algs[..=pos].rotate_right(1);
        }
    }

    // What clients and client scopes let into tokens is written in this order:
    // what is taken from the clients, the roles, the client scopes, and what
    // the clients get. So no client has, at any time, what neither the realm
    // nor the plan gives it.
    let before = clients_and_roles(tx, org_id).await?;
    let mut links = Vec::new();
    let mut clients: BTreeMap<&str, String> = BTreeMap::new();
    for client in &plan.clients {
        tx.part();
        if let Some(id) = write_client(
            tx,
            org_id,
            client,
            &client_policy,
            run,
            hashes,
            &mut summary,
        )
        .await?
        {
            let of_client =
                write_client_claims(tx, org_id, client, &id, &scopes.oidc_ids, &mut summary)
                    .await?;
            links.extend(of_client);
            let owner = ScopeOwner::Client(client.keycloak_client_id.clone());
            let (kept, _) = planned_mappings(plan, &owner, &before.clients, &before.roles);
            keep_scope_mappings(tx, org_id, &MapperContainer::Client(id.clone()), &kept).await?;
            clients.insert(client.keycloak_client_id.as_str(), id);
        }
    }
    for client in &plan.saml_clients {
        tx.part();
        if let Some(id) = write_saml_client(tx, org_id, client, &mut summary).await? {
            clients.insert(client.keycloak_client_id.as_str(), id);
        }
    }
    tx.part();
    if let Some(key) = &plan.saml_key {
        write_saml_key(tx, org_id, key, run, &mut summary).await?;
    }
    for provider in &plan.identity_providers {
        tx.part();
        let mut p = provider.clone();
        p.org_id = org_id;
        broker::insert_provider_in_tx(tx, &p).await?;
    }
    for provider in &plan.saml_identity_providers {
        tx.part();
        let mut p = provider.clone();
        p.org_id = org_id;
        saml::insert_provider_in_tx(tx, &p).await?;
    }

    tx.part();
    let (could_act, could_not) = owners::active_owners_in_tx(tx, org_id).await?;
    let admin_roles = keycloak::seed_realm_management_in_tx(tx, org_id).await?;
    clients.insert(REALM_MANAGEMENT, realm_management_client_id(org_id));

    let roles = write_roles(
        tx,
        org_id,
        plan,
        &clients,
        RoleIds::of_client(&clients[REALM_MANAGEMENT], admin_roles),
        &mut summary,
    )
    .await?;
    write_scope_mappings(tx, org_id, plan, &scopes, &clients, &roles, &mut summary).await?;
    for links in &links {
        tx.part();
        links.complete(tx).await?;
    }
    write_role_composites(tx, org_id, plan, &clients, &roles).await?;
    write_default_role_composites(tx, org_id, plan, &clients, &roles).await?;
    let group_ids = write_groups(tx, org_id, plan, &roles, &clients, &mut summary).await?;

    for directory in &plan.directories {
        tx.part();
        if directory::import_directory_in_tx(tx, org_id, directory).await? {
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
    {
        let mut ctx = UserWriteCtx {
            org_id,
            group_ids: &group_ids,
            roles: &roles,
            clients: &clients,
            owners: &could_act,
            ended: &mut ended,
            run,
            summary: &mut summary,
        };
        for user in users {
            tx.part();
            if let Some(uid) = write_user(tx, user, &mut ctx).await? {
                written_users_by_id.insert(uid);
                if let Some(key) = user_name_key(&user.username) {
                    written_users_by_name.insert(key, uid);
                }
            }
        }
    }
    write_imported_realm_document_extras(
        tx,
        org_id,
        plan,
        run,
        &group_ids,
        &written_users_by_id,
        &written_users_by_name,
    )
    .await?;

    for client in &plan.clients {
        tx.part();
        if let Some(client_id) = clients.get(client.keycloak_client_id.as_str()) {
            let exported = plan
                .service_accounts
                .iter()
                .find(|a| a.client == client.keycloak_client_id);
            let mut ctx = ServiceAccountCtx {
                org_id,
                group_ids: &group_ids,
                roles: &roles,
                clients: &clients,
                summary: &mut summary,
            };
            write_service_account(tx, client, client_id, exported, &mut ctx).await?;
        }
    }

    // Last: policies name clients, roles, groups, and users.
    let mut jobs = Vec::new();
    for client in &plan.clients {
        let written = clients.get(client.keycloak_client_id.as_str());
        if let (Some(client_id), Some(exported)) = (written, &client.authorization) {
            tx.part();
            let refused_why = authorization_services::import_in_tx(
                tx,
                org_id,
                client_id,
                exported,
                run.dry_run,
                &mut jobs,
            )
            .await?;
            if let Some(why) = refused_why {
                finding(
                    &mut summary,
                    Severity::Unmapped,
                    format!("client:{}", client.keycloak_client_id),
                    format!(
                        "none of its authorization settings are imported, so that no \
                         decision is made on part of them: {why}"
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
                    "service account of {}, which is not imported with \
                     client_credentials",
                    account.client
                ),
            );
        }
    }

    let (mut left, _) = owners::active_owners_in_tx(tx, org_id).await?;
    let had = if could_act.is_empty() {
        &could_not
    } else {
        &could_act
    };
    if left.is_empty() && !had.is_empty() {
        let mut restored = 0_u64;
        for &uid in had {
            tx.part();
            let mid = member_id(org_id, uid);
            if let Some(member) = tx.find(MEMBERSHIPS, doc! { "_id": &mid }).await? {
                if member.text("role")? != Role::Owner.as_str() {
                    tx.update(
                        MEMBERSHIPS,
                        &mid,
                        doc! {
                            "$set": { "role": Role::Owner.as_str() },
                            "$inc": { "rev": 1_i64 },
                        },
                    )
                    .await?;
                    restored += 1;
                }
            }
        }
        (left, _) = owners::active_owners_in_tx(tx, org_id).await?;
        if left.is_empty() && !could_act.is_empty() {
            return Err(Error::bad_request(
                "the import would leave the organization without an owner who can \
                 act: the realm disables the ones it has",
            )
            .into());
        }
        if restored > 0 {
            finding(
                &mut summary,
                Severity::Changed,
                "organization".to_string(),
                "no role of the realm makes an owner, so the organization's owners \
                 stay owners"
                    .to_string(),
            );
        }
    }
    if left.is_empty() && !had.is_empty() {
        finding(
            &mut summary,
            Severity::Info,
            "organization".to_string(),
            "the organization's owners are suspended or disabled: none of them can \
             act"
            .to_string(),
        );
    } else if left.is_empty() && run.new_realm.is_none() {
        finding(
            &mut summary,
            Severity::Info,
            "organization".to_string(),
            "the organization has no owner: map a realm role to owner (--map-role) \
             or have a platform operator assign one"
                .to_string(),
        );
    }

    if run.new_realm.is_some() {
        summary.admin_grants = admin_grants_in_tx(tx, org_id).await?;
    }
    summary.refused = run.new_realm.is_some() && stands_in_the_way(&summary);
    if summary.refused {
        return Ok((summary, jobs));
    }

    ended.record(tx).await?;
    if let TotpSeeds::Sealed(seeds) = &run.totp_seeds {
        seal_seeds_in_tx(tx, org_id, seeds).await?;
    }
    Ok((summary, jobs))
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

fn refused(mut summary: ImportSummary, subject: &str, message: &str) -> ImportSummary {
    summary.refused = true;
    finding(
        &mut summary,
        Severity::Error,
        subject.to_string(),
        message.to_string(),
    );
    summary
}

/// Serialize concurrent imports targeting the same realm slug.
async fn lock_import(tx: &mut Tx, slug: &str) -> Result<(), TxError> {
    let lower = slug.to_lowercase();
    tx.lock(&format!("keycloak_import:{}", hashed(&[&lower])))
        .await
}

fn write_order(user: &PlannedUser) -> (bool, Option<String>, String) {
    let email = user.email.as_deref().map(str::to_lowercase);
    (email.is_none(), email, user.username.clone())
}

fn stands_in_the_way(summary: &ImportSummary) -> bool {
    summary
        .findings
        .iter()
        .any(|finding| finding.severity != Severity::Info)
}

#[derive(Default)]
struct Ended {
    disabled: Vec<Uuid>,
    passwords: Vec<Uuid>,
    replaced: Vec<(Uuid, Option<DateTime<Utc>>)>,
    members: Vec<Uuid>,
}

impl Ended {
    async fn record(self, tx: &mut Tx) -> Result<(), TxError> {
        let mut disabled = self.disabled;
        disabled.sort();
        disabled.dedup();
        for uid in disabled {
            tx.part();
            if let Some(user) = tx.find(USERS, doc! { "_id": uuid(uid) }).await? {
                let at = first_after(now(), user.opt_at("sign_ins_since")?);
                tx.update(
                    USERS,
                    uuid(uid),
                    doc! {
                        "$set": { "sign_ins_since": micros(at) },
                        "$inc": { "rev": 1_i64 },
                    },
                )
                .await?;
            }
        }

        let mut passwords = self.passwords;
        passwords.sort();
        passwords.dedup();
        for uid in passwords {
            tx.part();
            if let Some(cred) = tx.find(CREDENTIALS, doc! { "_id": uuid(uid) }).await? {
                let at = first_after(now(), cred.opt_at("set_at")?);
                tx.update(
                    CREDENTIALS,
                    uuid(uid),
                    doc! { "$set": { "set_at": micros(at) } },
                )
                .await?;
            }
        }

        for (uid, floor) in self.replaced {
            tx.part();
            if let Some(user) = tx.find(USERS, doc! { "_id": uuid(uid) }).await? {
                let prev = user.opt_at("sign_ins_since")?.max(floor);
                let at = first_after(now(), prev);
                tx.update(
                    USERS,
                    uuid(uid),
                    doc! {
                        "$set": { "sign_ins_since": micros(at) },
                        "$inc": { "rev": 1_i64 },
                    },
                )
                .await?;
            }
        }

        Ok(())
    }

    /// End the sign-ins of members who lose what they had, with what they lose
    /// if so many can be written at once, else right after.
    async fn end_members(&mut self, tx: &mut Tx, org_id: Uuid) -> Result<(), TxError> {
        const AT_ONCE: usize = 200;
        let mut members = std::mem::take(&mut self.members);
        members.sort();
        members.dedup();
        let apart = members.len() > AT_ONCE;
        for uid in members {
            if apart {
                tx.part();
            }
            let mid = member_id(org_id, uid);
            if let Some(member) = tx.find(MEMBERSHIPS, doc! { "_id": &mid }).await? {
                let at = first_after(now(), member.opt_at("sign_ins_since")?);
                tx.update(
                    MEMBERSHIPS,
                    &mid,
                    doc! {
                        "$set": { "sign_ins_since": micros(at) },
                        "$inc": { "rev": 1_i64 },
                    },
                )
                .await?;
            }
        }
        Ok(())
    }
}

/// Compute everyone holding roles of `realm-management` in `org_id` (directly
/// or through composite roles).
async fn admin_grants_in_tx(tx: &mut Tx, org_id: Uuid) -> Result<Vec<AdminGrant>, TxError> {
    let rm_client = realm_management_client_id(org_id);
    let org_b = uuid(org_id);
    let role_docs = tx.list(KEYCLOAK_ROLES, doc! { "org_id": &org_b }).await?;
    let comp_docs = tx
        .list(KEYCLOAK_ROLE_COMPOSITES, doc! { "org_id": &org_b })
        .await?;
    let mapping_docs = tx
        .list(KEYCLOAK_ROLE_MAPPINGS, doc! { "org_id": &org_b })
        .await?;

    let mut is_rm_role: HashMap<Uuid, String> = HashMap::new();
    let mut non_rm_roles: HashSet<Uuid> = HashSet::new();
    for doc in &role_docs {
        let rid = doc.uuid("_id")?;
        let cid = doc.opt_text("client_id")?;
        if cid.as_deref() == Some(rm_client.as_str()) {
            is_rm_role.insert(rid, doc.text("name")?);
        } else {
            non_rm_roles.insert(rid);
        }
    }

    // Reverse edges: child_id -> Vec<parent_id> (only for parents outside realm-management).
    let mut parents_of: HashMap<Uuid, Vec<Uuid>> = HashMap::new();
    let mut non_rm_composites: Vec<(Uuid, Uuid)> = Vec::new();
    for doc in &comp_docs {
        let parent = doc.uuid("parent_id")?;
        let child = doc.uuid("child_id")?;
        if non_rm_roles.contains(&parent) {
            parents_of.entry(child).or_default().push(parent);
            non_rm_composites.push((parent, child));
        }
    }

    // Fixed-point propagation: role_id -> set of realm-management role names carried.
    let mut carries: HashMap<Uuid, BTreeSet<String>> = HashMap::new();
    let mut queue: Vec<Uuid> = Vec::new();
    for (&rid, name) in &is_rm_role {
        carries.entry(rid).or_default().insert(name.clone());
        queue.push(rid);
    }
    while let Some(child) = queue.pop() {
        let names: Vec<String> = carries
            .get(&child)
            .map(|s| s.iter().cloned().collect())
            .unwrap_or_default();
        if let Some(parents) = parents_of.get(&child) {
            for &parent in parents {
                let entry = carries.entry(parent).or_default();
                let before = entry.len();
                for name in &names {
                    entry.insert(name.clone());
                }
                if entry.len() > before {
                    queue.push(parent);
                }
            }
        }
    }

    // Collect live holders.
    let sa_ids: HashSet<Uuid> = tx
        .list(SERVICE_ACCOUNTS, doc! { "org_id": &org_b })
        .await?
        .iter()
        .map(|d| d.uuid("_id"))
        .collect::<Result<_, _>>()?;
    let group_ids: HashSet<Uuid> = tx
        .list(GROUPS, doc! { "org_id": &org_b })
        .await?
        .iter()
        .map(|d| d.uuid("_id"))
        .collect::<Result<_, _>>()?;

    let mut grants: BTreeMap<(String, Uuid), BTreeSet<String>> = BTreeMap::new();
    for doc in &mapping_docs {
        let role_id = doc.uuid("role_id")?;
        let Some(names) = carries.get(&role_id) else {
            continue;
        };
        let holder_id = doc.uuid("holder_id")?;
        let kind = match doc.text("holder_kind")?.as_str() {
            "user" => "user",
            "service_account" if sa_ids.contains(&holder_id) => "serviceAccount",
            "group" if group_ids.contains(&holder_id) => "group",
            _ => continue,
        };
        grants
            .entry((kind.to_string(), holder_id))
            .or_default()
            .extend(names.iter().cloned());
    }
    for (parent, child) in non_rm_composites {
        if let Some(names) = carries.get(&child) {
            grants
                .entry(("role".to_string(), parent))
                .or_default()
                .extend(names.iter().cloned());
        }
    }

    Ok(grants
        .into_iter()
        .map(|((to, id), roles)| AdminGrant {
            to,
            id,
            roles: roles.into_iter().collect(),
        })
        .collect())
}

/// Whether `id` is free globally (neither an account, a service account, nor a
/// pending deleted account job).
async fn is_free_in_tx(tx: &mut Tx, id: Uuid) -> Result<bool, TxError> {
    if Job::Account(id).is_pending(tx).await? {
        return Ok(false);
    }
    if tx.find(USERS, doc! { "_id": uuid(id) }).await?.is_some() {
        return Ok(false);
    }
    if tx
        .find(SERVICE_ACCOUNTS, doc! { "_id": uuid(id) })
        .await?
        .is_some()
    {
        return Ok(false);
    }
    Ok(true)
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

async fn is_secret_of(secret: &str, hash: Option<String>) -> Result<bool, Error> {
    let Some(hash) = hash else { return Ok(false) };
    let secret = secret.to_string();
    // Slow on purpose: off the async workers.
    let same = tokio::task::spawn_blocking(move || verify_client_secret_hash(&secret, &hash));
    same.await.map_err(|e| Error::Internal(e.to_string()))
}

async fn write_new_realm(tx: &mut Tx, new: &NewRealm) -> Result<(), TxError> {
    if new.settings.as_object().is_some_and(|s| !s.is_empty()) {
        settings::put(
            tx,
            SettingsScope::Organization(new.org_id),
            &new.settings,
            new.created_by,
        )
        .await?;
    }
    if new.mail_server.is_some() {
        keycloak::set_realm_mail_server_in_tx(tx, new.org_id, new.mail_server.as_ref()).await?;
    }
    let encoded_doc = json(&new.document)?;
    keycloak::update_realm_settings(tx, new.org_id, doc! { "realm_document": encoded_doc }, None)
        .await
}

fn merge_json_objects(base: Option<Value>, patch: &Value) -> Value {
    let mut merged = match base {
        Some(Value::Object(map)) => map,
        _ => Map::new(),
    };
    if let Some(patch_map) = patch.as_object() {
        for (k, v) in patch_map {
            merged.insert(k.clone(), v.clone());
        }
    }
    Value::Object(merged)
}

async fn write_settings(
    tx: &mut Tx,
    org_id: Uuid,
    plan: &ImportPlan,
    run: &ImportRun,
    summary: &mut ImportSummary,
) -> Result<(), TxError> {
    let org_patch = serde_json::to_value(&plan.organization_settings)
        .map_err(|e| Error::Internal(e.to_string()))?;
    if org_patch.as_object().is_some_and(|o| !o.is_empty()) {
        let scope = SettingsScope::Organization(org_id);
        let existing: Option<Value> = tx
            .find(SETTINGS, doc! { "_id": scope.id() })
            .await?
            .map(|d| d.json("document"))
            .transpose()?;
        let merged = merge_json_objects(existing, &org_patch);
        settings::put(tx, scope, &merged, None).await?;
    }
    let global_patch =
        serde_json::to_value(&plan.global_settings).map_err(|e| Error::Internal(e.to_string()))?;
    let has_global = global_patch.as_object().is_some_and(|o| !o.is_empty());
    if has_global && run.apply_global_settings {
        let scope = SettingsScope::Global;
        let Some(existing_doc) = tx.find(SETTINGS, doc! { "_id": scope.id() }).await? else {
            return Err(Error::Validation {
                field: String::new(),
                message: "--apply-global-settings needs an initialized database (hekatekey init)"
                    .to_string(),
            }
            .into());
        };
        let existing: Value = existing_doc.json("document")?;
        let merged = merge_json_objects(Some(existing), &global_patch);
        settings::put(tx, scope, &merged, None).await?;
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

async fn saml_client_id_in_tx(
    tx: &mut Tx,
    org_id: Uuid,
    entity_id: &str,
) -> Result<Option<Uuid>, TxError> {
    let org = org_id.to_string();
    let owner = oauth_client::name_value(&[&org, entity_id])
        .owner_in(tx)
        .await?;
    // That of an OAuth client is not an id of ours.
    let Some(Ok(id)) = owner.map(|owner| Uuid::parse_str(&owner)) else {
        return Ok(None);
    };
    let own = doc! { "_id": uuid(id), "org_id": uuid(org_id) };
    let Some(found) = tx.find(SAML_SERVICE_PROVIDERS, own).await? else {
        return Ok(None);
    };
    Ok((found.text("entity_id")? == entity_id).then_some(id))
}

fn is_oidc_scope_repr(repr: &Value) -> bool {
    repr.get("protocol")
        .and_then(Value::as_str)
        .unwrap_or(hekatekey_identity::protocol_mapper::OPENID_CONNECT)
        == hekatekey_identity::protocol_mapper::OPENID_CONNECT
}

pub(super) async fn oidc_scope_ids_in_tx(
    tx: &mut Tx,
    org_id: Uuid,
) -> Result<HashMap<String, Uuid>, TxError> {
    let mut oidc_scopes = HashMap::new();
    for scope in tx
        .list(crate::store::CLIENT_SCOPES, doc! { "org_id": uuid(org_id) })
        .await?
    {
        let repr: Value = scope.json("representation")?;
        if is_oidc_scope_repr(&repr) {
            oidc_scopes.insert(scope.text("name")?, scope.uuid("_id")?);
        }
    }
    Ok(oidc_scopes)
}

/// The realm's client scopes while an import runs.
struct RealmScopes {
    /// By name, with those the import is yet to create.
    ids: HashMap<String, Uuid>,
    /// OpenID Connect scopes only, by name (never SAML scopes), with those the
    /// import is yet to create.
    oidc_ids: HashMap<String, Uuid>,
    /// The scopes of new clients, when the plan says.
    defaults: Option<ScopeLinks>,
}

/// Seed the built-in client scopes, take from new clients those that are no
/// longer a default, and find the id of each. The planned ones are written
/// with their [scope mappings](write_scope_mappings).
async fn prepare_client_scopes(
    tx: &mut Tx,
    org_id: Uuid,
    plan: &ImportPlan,
    policy: &RegistrationPolicy,
    summary: &mut ImportSummary,
) -> Result<RealmScopes, TxError> {
    keycloak::seed_client_scopes_in_tx(tx, org_id, &client_scope::builtins()).await?;
    let mut ids = keycloak::scope_ids_in_tx(tx, org_id).await?;
    let mut oidc_ids = oidc_scope_ids_in_tx(tx, org_id).await?;
    for scope in &plan.client_scopes {
        let id = *ids.entry(scope.name.clone()).or_insert_with(Uuid::now_v7);
        if is_oidc_scope_repr(&scope.representation) {
            oidc_ids.insert(scope.name.clone(), id);
        } else {
            oidc_ids.remove(&scope.name);
        }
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
    let mut defaults = None;
    if let Some(names) = &plan.default_client_scopes {
        let links = scope_links(names, &oidc_ids, "client-scopes", summary);
        let links = ScopeLinks::of_realm(org_id, &links);
        tx.part();
        links.narrow(tx).await?;
        defaults = Some(links);
    }
    Ok(RealmScopes {
        ids,
        oidc_ids,
        defaults,
    })
}

/// The scopes `names`, each with whether it is optional: one named as both is
/// a default.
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

/// Write the client's protocol mappers and take from it the client scopes the
/// plan does not give it. Returns those it does, to complete.
async fn write_client_claims(
    tx: &mut Tx,
    org_id: Uuid,
    client: &PlannedClient,
    client_id: &str,
    oidc_scopes: &HashMap<String, Uuid>,
    summary: &mut ImportSummary,
) -> Result<Option<ScopeLinks>, TxError> {
    let subject = format!("client:{}", client.keycloak_client_id);
    let mut links = None;
    if let Some(names) = &client.scopes {
        let mut linked = scope_links(names, oidc_scopes, &subject, summary);
        if let Some(id) = oidc_scopes.get(SERVICE_ACCOUNT_SCOPE) {
            client_scope::reconcile_service_account_scope(
                &mut linked,
                *id,
                uses_client_credentials(client),
            );
        }
        let own = ScopeLinks::of_client(org_id, client_id, &linked);
        keycloak::has_own_scopes_in_tx(tx, client_id).await?;
        own.narrow(tx).await?;
        links = Some(own);
    }
    let container = MapperContainer::Client(client_id.to_string());
    keycloak_tokens::replace_mappers_in(tx, org_id, &container, &client.protocol_mappers).await?;
    Ok(links)
}

/// The clients and roles a realm has.
struct ClientsAndRoles {
    clients: BTreeMap<String, String>,
    roles: RoleIds,
}

async fn clients_and_roles(tx: &mut Tx, org_id: Uuid) -> Result<ClientsAndRoles, TxError> {
    let org_b = uuid(org_id);
    let broker_id = broker_client_id(org_id);
    let mut clients: BTreeMap<String, String> = BTreeMap::new();
    for doc in tx.list(OAUTH_CLIENTS, doc! { "org_id": &org_b }).await? {
        let cid = doc.text("_id")?;
        if cid == broker_id {
            continue;
        }
        let name = doc.opt_text("keycloak_client_id")?;
        clients.insert(name.unwrap_or_else(|| cid.clone()), cid);
    }
    let own = doc! { "org_id": &org_b };
    for doc in tx.list(SAML_SERVICE_PROVIDERS, own).await? {
        let id = doc.uuid("_id")?;
        clients.insert(doc.text("entity_id")?, format!("saml:{id}"));
    }
    let mut roles = BTreeMap::new();
    for doc in tx.list(KEYCLOAK_ROLES, doc! { "org_id": &org_b }).await? {
        roles.insert(
            (doc.opt_text("client_id")?, doc.text("name")?),
            doc.uuid("_id")?,
        );
    }
    Ok(ClientsAndRoles {
        clients,
        roles: RoleIds(roles),
    })
}

/// The roles the plan lets into the tokens of `owner`, and the names of those
/// not in `roles`.
fn planned_mappings<K: Borrow<str> + Ord>(
    plan: &ImportPlan,
    owner: &ScopeOwner,
    clients: &BTreeMap<K, String>,
    roles: &RoleIds,
) -> (ScopeMappings, Vec<String>) {
    let mut mappings = ScopeMappings::default();
    let mut missing = Vec::new();
    let Some(planned) = plan.scope_mappings.iter().find(|m| m.scope.owner == *owner) else {
        return (mappings, missing);
    };
    for name in &planned.scope.realm_roles {
        match roles.get(None, name) {
            Some(id) => mappings.roles.push(id),
            // `--map-role admin=admin`: the membership role is all that is
            // left of it.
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
    (mappings, missing)
}

/// Delete the scope mappings of `container` that are not in `kept`.
async fn keep_scope_mappings(
    tx: &mut Tx,
    org_id: Uuid,
    container: &MapperContainer,
    kept: &ScopeMappings,
) -> Result<(), TxError> {
    let kept = keycloak_tokens::scope_mapping_documents(org_id, container, kept);
    let present = keycloak_tokens::scope_mapping_ids(tx, org_id, container).await?;
    let stale: Vec<String> = present
        .into_iter()
        .filter(|id| !kept.contains_key(id))
        .collect();
    for (i, stale) in stale.chunks(MAPPINGS_AT_ONCE).enumerate() {
        if i > 0 {
            tx.part();
        }
        delete_scope_mappings(tx, stale).await?;
    }
    Ok(())
}

async fn delete_scope_mappings(tx: &mut Tx, ids: &[String]) -> Result<(), TxError> {
    for ids in ids.chunks(IN_BATCH) {
        tx.delete(SCOPE_MAPPINGS, doc! { "_id": { "$in": ids } })
            .await?;
    }
    Ok(())
}

/// Write the planned client scopes and, once they are there, what the clients
/// and new clients of the realm get.
async fn write_scope_mappings(
    tx: &mut Tx,
    org_id: Uuid,
    plan: &ImportPlan,
    scopes: &RealmScopes,
    clients: &BTreeMap<&str, String>,
    roles: &RoleIds,
    summary: &mut ImportSummary,
) -> Result<(), TxError> {
    let mut of_clients = Vec::new();
    for client in &plan.clients {
        let name = &client.keycloak_client_id;
        if let Some(id) = clients.get(name.as_str()) {
            let owner = ScopeOwner::Client(name.clone());
            let (mappings, missing) = planned_mappings(plan, &owner, clients, roles);
            left_out(summary, format!("client:{name}"), &missing, "");
            of_clients.push((MapperContainer::Client(id.clone()), mappings));
        }
    }
    let planned = plan.client_scopes.iter();
    let planned = planned.map(|scope| (&scope.name, Some(scope)));
    let of_realm = plan.scopes.iter().flatten();
    for (name, scope) in planned.chain(of_realm.map(|scope| (&scope.name, None))) {
        let Some(&id) = scopes.ids.get(name) else {
            continue;
        };
        let owner = ScopeOwner::ClientScope(name.clone());
        let (mappings, missing) = planned_mappings(plan, &owner, clients, roles);
        let left = match mappings == ScopeMappings::default() {
            true => "; with no role left, the scope is for every user",
            false => "",
        };
        left_out(summary, format!("client-scope:{name}"), &missing, left);
        write_client_scope(tx, org_id, id, scope, &mappings).await?;
    }
    if let Some(defaults) = &scopes.defaults {
        tx.part();
        defaults.complete(tx).await?;
    }
    for (container, mappings) in &of_clients {
        tx.part();
        keep_scope_mappings(tx, org_id, container, mappings).await?;
        add_scope_mappings(tx, org_id, container, mappings).await?;
    }
    Ok(())
}

fn left_out(summary: &mut ImportSummary, subject: String, missing: &[String], left: &str) {
    if !missing.is_empty() {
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

/// Write a client scope with its mappers and scope mappings. Without any
/// mapping it is for every user, so there is always one of before or of the
/// plan, unless either has none.
async fn write_client_scope(
    tx: &mut Tx,
    org_id: Uuid,
    scope_id: Uuid,
    scope: Option<&PlannedClientScope>,
    mappings: &ScopeMappings,
) -> Result<(), TxError> {
    let container = MapperContainer::Scope(scope_id);
    let wanted = keycloak_tokens::scope_mapping_documents(org_id, &container, mappings);
    let present = keycloak_tokens::scope_mapping_ids(tx, org_id, &container).await?;
    let (kept, mut stale): (Vec<String>, Vec<String>) =
        present.into_iter().partition(|id| wanted.contains_key(id));
    let last = match kept.is_empty() {
        true => stale.pop(),
        false => None,
    };
    for stale in stale.chunks(MAPPINGS_AT_ONCE) {
        tx.part();
        delete_scope_mappings(tx, stale).await?;
    }
    tx.part();
    if let Some(scope) = scope {
        keycloak::put_scope_in_tx(tx, org_id, scope_id, &scope.name, &scope.representation).await?;
        keycloak_tokens::replace_mappers_in(tx, org_id, &container, &scope.mappers).await?;
    }
    if let Some(last) = last {
        delete_scope_mappings(tx, &[last]).await?;
    }
    add_scope_mappings(tx, org_id, &container, mappings).await
}

/// Add those of `mappings` that are missing, the first ones with what is
/// written already.
async fn add_scope_mappings(
    tx: &mut Tx,
    org_id: Uuid,
    container: &MapperContainer,
    mappings: &ScopeMappings,
) -> Result<(), TxError> {
    let present = keycloak_tokens::scope_mapping_ids(tx, org_id, container).await?;
    let wanted = keycloak_tokens::scope_mapping_documents(org_id, container, mappings);
    let new = wanted.into_iter().filter(|(id, _)| !present.contains(id));
    for (i, (id, document)) in new.enumerate() {
        if i > 0 && i % MAPPINGS_AT_ONCE == 0 {
            tx.part();
        }
        tx.put(SCOPE_MAPPINGS, id, document).await?;
    }
    Ok(())
}

async fn write_client(
    tx: &mut Tx,
    org_id: Uuid,
    client: &PlannedClient,
    policy: &RegistrationPolicy,
    run: &ImportRun,
    hashes: &ImportedSecrets,
    summary: &mut ImportSummary,
) -> Result<Option<String>, TxError> {
    let created_by = run.new_realm.as_ref().and_then(|new| new.created_by);
    let secret_hash = hashes.current.get(&client.keycloak_client_id);
    let client_id = keycloak::hekatekey_client_id_in_tx(tx, org_id, &client.keycloak_client_id)
        .await?
        .unwrap_or_else(|| client.client_id.clone());
    let subject = format!("client:{}", client.keycloak_client_id);
    if saml_client_id_in_tx(tx, org_id, &client.keycloak_client_id)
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

    let existing = tx.find(OAUTH_CLIENTS, doc! { "_id": &client_id }).await?;
    match existing {
        Some(doc) if doc.uuid("org_id")? != org_id => {
            finding(
                summary,
                Severity::Skipped,
                subject,
                format!("{client_id} belongs to another organization"),
            );
            return Ok(None);
        }
        Some(doc) => {
            if !metadata.can_be_resource_server()
                && tx
                    .find(AUTHZ_SERVERS, doc! { "_id": &client_id })
                    .await?
                    .is_some()
            {
                finding(
                    summary,
                    Severity::Skipped,
                    subject,
                    NEEDS_CONFIDENTIAL.to_string(),
                );
                return Ok(None);
            }
            if client.rotated_secret_masked {
                let stored: ClientMetadata = doc.json("metadata")?;
                keep_masked_rotated_secret(&mut metadata, &stored);
            }
            let encoded_meta = json(&metadata)?;
            let origins = redirect_origins_of(&metadata.redirect_uris);
            tx.update(
                OAUTH_CLIENTS,
                client_id.as_str(),
                doc! {
                    "$set": {
                        "metadata": &encoded_meta,
                        "redirect_origins": &origins,
                        "updated_at": micros(now()),
                    }
                },
            )
            .await?;
            if let Some(secret) = client
                .secret
                .as_deref()
                .filter(|_| !client.secret_generated)
            {
                let stored = tx
                    .find(OAUTH_CLIENT_SECRETS, doc! { "_id": &client_id })
                    .await?;
                let has_seal = stored.as_ref().is_some_and(|stored| {
                    stored.get("sealed").and_then(Bson::as_document).is_some()
                });
                let stored_hash = stored.map(|s| s.text("secret_hash")).transpose()?;
                if !is_secret_of(secret, stored_hash).await? {
                    if let Some(hash) = secret_hash {
                        let next_rev = doc.opt("secret_rev", Bson::as_i64)?.unwrap_or(0) + 1;
                        tx.update(
                            OAUTH_CLIENTS,
                            client_id.as_str(),
                            doc! {
                                "$set": {
                                    "has_secret": true,
                                    "secret_rev": next_rev,
                                }
                            },
                        )
                        .await?;
                        let sdoc = oauth_client::secret_document(
                            &client_id,
                            hash,
                            sealed_now.as_ref(),
                            next_rev,
                        );
                        tx.put(OAUTH_CLIENT_SECRETS, client_id.as_str(), sdoc)
                            .await?;
                    }
                } else if let Some(sealed) = sealed_now.as_ref().filter(|_| !has_seal) {
                    tx.update(
                        OAUTH_CLIENT_SECRETS,
                        client_id.as_str(),
                        doc! { "$set": { "sealed": super::signing_key::sealed_document(sealed) } },
                    )
                    .await?;
                }
            } else if client.secret_generated {
                finding(
                    summary,
                    Severity::Info,
                    subject.clone(),
                    "already imported: its Hekatekey secret is kept".to_string(),
                );
                if sealed_now.is_some() {
                    let stored = tx
                        .find(OAUTH_CLIENT_SECRETS, doc! { "_id": &client_id })
                        .await?;
                    let has_seal = stored.as_ref().is_some_and(|stored| {
                        stored.get("sealed").and_then(Bson::as_document).is_some()
                    });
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
                Some(i) => i.sealed.clone(),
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
            oauth_client::create_client(
                tx,
                &NewOAuthClient {
                    client_id: client_id.clone(),
                    org_id,
                    metadata,
                    source: ClientSource::Admin,
                    secret_hash: issued.map(|i| &i.hash).or(secret_hash).cloned(),
                    sealed_secret: sealed_now.clone().or(sealed_secret),
                    secret_expires_at: issued.and_then(|i| i.expires_at),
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

    oidc::put_client_policy_in_tx(tx, org_id, &client_id, &client.policy, created_by).await?;
    let encoded_extras = json(&Value::Object(client.extras.clone()))?;
    tx.update(
        OAUTH_CLIENTS,
        client_id.as_str(),
        doc! {
            "$set": {
                "extras": &encoded_extras,
                "enabled": client.enabled,
            }
        },
    )
    .await?;
    if !keycloak::set_keycloak_client_id_in_tx(tx, org_id, &client.keycloak_client_id, &client_id)
        .await?
    {
        return Err(Error::Validation {
            field: String::new(),
            message: format!(
                "client {} already exists in the organization under another Hekatekey id",
                client.keycloak_client_id
            ),
        }
        .into());
    }
    Ok(Some(client_id))
}

async fn write_saml_client(
    tx: &mut Tx,
    org_id: Uuid,
    client: &PlannedSamlClient,
    summary: &mut ImportSummary,
) -> Result<Option<String>, TxError> {
    let subject = format!("client:{}", client.keycloak_client_id);
    if keycloak::hekatekey_client_id_in_tx(tx, org_id, &client.keycloak_client_id)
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
    let known = saml_client_id_in_tx(tx, org_id, &client.keycloak_client_id).await?;
    let mut wanted = client.client.clone();
    if let Some(name) = &wanted.settings.idp_initiated_url_name {
        let org_str = org_id.to_string();
        let owner = saml::url_name_value(&[&org_str, name]).owner_in(tx).await?;
        let taken = owner.is_some_and(|o| known.map(|id| id.to_string()).as_deref() != Some(&o));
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
            saml::replace_service_provider_in_tx(tx, org_id, id, &wanted).await?;
            summary.clients_updated += 1;
            id
        }
        None => {
            summary.clients_created += 1;
            saml::insert_service_provider_in_tx(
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

async fn write_saml_key(
    tx: &mut Tx,
    org_id: Uuid,
    key: &ExportedKey,
    run: &ImportRun,
    summary: &mut ImportSummary,
) -> Result<(), TxError> {
    let subject = "realm.keys".to_string();
    let Some(kek) = &run.kek else {
        let kept = tx
            .find(
                SAML_REALM_KEYS,
                doc! { "_id": uuid(org_id), "kid": &key.kid },
            )
            .await?
            .is_some();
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
    saml_key::set_realm_saml_key_in_tx(
        tx,
        org_id,
        &NewSamlSigningKey {
            kid: key.kid.clone(),
            certificate_pem: key.certificate_pem.clone(),
            sealed_private: seal_private_key(kek, &seal_label(&key.kid), &key.private_pkcs8)?,
            created_at: Utc::now(),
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

async fn seal_seeds_in_tx(
    tx: &mut Tx,
    org_id: Uuid,
    seeds: &TotpSeedKeeper,
) -> Result<(), TxError> {
    let stored = tx.list(MFA, doc! { "org_id": uuid(org_id) }).await?;
    for doc in stored {
        let secret = doc.text("secret_base32")?;
        if secret.starts_with(SEALED_PREFIX) {
            continue;
        }
        tx.part();
        let user_id = doc.uuid("_id")?;
        let sealed = seeds.seal(user_id, &secret)?;
        tx.update(
            MFA,
            uuid(user_id),
            doc! { "$set": { "secret_base32": sealed } },
        )
        .await?;
    }
    Ok(())
}

/// Whether `user_id` is depended on outside `org_id` (platform admin or member
/// of another live organization).
async fn relied_on_elsewhere_in_tx(
    tx: &mut Tx,
    org_id: Uuid,
    user_id: Uuid,
) -> Result<bool, TxError> {
    if tx
        .find(PLATFORM_ADMINS, doc! { "_id": uuid(user_id) })
        .await?
        .is_some()
    {
        return Ok(true);
    }
    let memberships = tx
        .list(MEMBERSHIPS, doc! { "user_id": uuid(user_id) })
        .await?;
    for m in memberships {
        let other = m.uuid("org_id")?;
        if other != org_id
            && tx
                .find(ORGANIZATIONS, doc! { "_id": uuid(other) })
                .await?
                .is_some()
        {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Whether `key` is taken as a `user_name` in `org_id` or as an account email
/// by anyone other than `except`.
async fn name_or_email_taken_in_tx(
    tx: &mut Tx,
    org_id: Uuid,
    key: &str,
    except: Option<Uuid>,
) -> Result<bool, TxError> {
    let org = org_id.to_string();
    let except_str = except.map(|id| id.to_string());
    if user_name_value(&[&org, key])
        .owner_in(tx)
        .await?
        .is_some_and(|owner| except_str.as_deref() != Some(owner.as_str()))
    {
        return Ok(true);
    }
    let lower = normalized(key);
    let owner = email_value(&[&lower]).owner_in(tx).await?;
    Ok(owner.is_some_and(|owner| except_str.as_deref() != Some(owner.as_str())))
}

struct UserWriteCtx<'a> {
    org_id: Uuid,
    group_ids: &'a BTreeMap<&'a str, Uuid>,
    roles: &'a RoleIds,
    clients: &'a BTreeMap<&'a str, String>,
    /// The owners who can act: what may take that from them is written last,
    /// when the new ones are there.
    owners: &'a [Uuid],
    ended: &'a mut Ended,
    run: &'a ImportRun,
    summary: &'a mut ImportSummary,
}

async fn write_user(
    tx: &mut Tx,
    user: &PlannedUser,
    ctx: &mut UserWriteCtx<'_>,
) -> Result<Option<Uuid>, TxError> {
    let org_id = ctx.org_id;
    let org_str = org_id.to_string();
    let seeds = &ctx.run.totp_seeds;
    let strict = ctx.run.new_realm.is_some() || ctx.run.partial.is_some();
    let subject = format!("user:{}", user.username);
    let key = user_name_key(&user.username)
        .ok_or_else(|| Error::bad_request(format!("{subject}: blank username")))?;

    // Lock login identifiers in deterministic order to avoid cross-org races.
    let mut locks: Vec<String> = vec![user.username.clone()];
    if let Some(email) = &user.email {
        if normalized(email) != normalized(&user.username) {
            locks.push(email.clone());
        }
    }
    locks.sort_by_key(|v| normalized(v));
    for item in &locks {
        lock_login(tx, item).await?;
    }

    // Look up existing member by username in this org.
    let known = match user_name_value(&[&org_str, &key]).owner_in(tx).await? {
        Some(owner) => match Uuid::parse_str(&owner) {
            Ok(uid) => tx
                .find(SCIM_USERS, doc! { "_id": member_id(org_id, uid) })
                .await?
                .map(|doc| -> Result<_, Error> {
                    Ok((
                        uid,
                        doc.flag("owns_account")?,
                        doc.opt_at("imported_at")?.is_some(),
                        doc.opt_text("imported_hash_sha256")?,
                    ))
                })
                .transpose()?,
            Err(_) => None,
        },
        None => None,
    };

    // Look up existing account by email.
    let by_email = match &user.email {
        Some(email) => {
            let lower = normalized(email);
            match email_value(&[&lower]).owner_in(tx).await? {
                Some(owner) => match Uuid::parse_str(&owner) {
                    Ok(uid) if tx.find(USERS, doc! { "_id": uuid(uid) }).await?.is_some() => {
                        Some(uid)
                    }
                    _ => None,
                },
                None => None,
            }
        }
        None => None,
    };

    if strict && by_email.is_some() && known.as_ref().map(|(id, ..)| *id) != by_email {
        finding(
            ctx.summary,
            Severity::Error,
            subject,
            "an account with this email already exists".to_string(),
        );
        return Ok(None);
    }

    let kept_email = match &known {
        Some((id, ..)) => match tx.find(USERS, doc! { "_id": uuid(*id) }).await? {
            Some(u) => u.opt_text("email")?,
            None => None,
        },
        None => None,
    };

    if let Some((id, _, false, _)) = &known {
        if by_email != Some(*id) {
            finding(
                ctx.summary,
                Severity::Skipped,
                subject,
                "a member the import did not create has this user name and not this email: they \
                 may be two people, so nothing of the member was changed"
                    .into(),
            );
            return Ok(None);
        }
    }

    let known_member = known.as_ref().map(|(id, ..)| *id);
    let account = known_member.or(by_email);
    let email_key = user.email.as_deref().and_then(user_name_key);
    for value in [Some(&key), email_key.as_ref()].into_iter().flatten() {
        if name_or_email_taken_in_tx(tx, org_id, value, account).await? {
            finding(
                ctx.summary,
                Severity::Skipped,
                subject,
                "another member has its user name or its email".to_string(),
            );
            return Ok(None);
        }
    }

    let account_email = user.email.as_ref().filter(|_| user.directory.is_none());
    let (user_id, owned, last_hash): (Uuid, bool, Option<String>) = match known {
        Some((user_id, owns_account, imported, last_hash)) => {
            ctx.summary.users_updated += 1;
            let owned =
                owns_account && imported && !relied_on_elsewhere_in_tx(tx, org_id, user_id).await?;
            if owned && user.email.is_none() && kept_email.is_some() {
                finding(
                    ctx.summary,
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
                ctx.summary.users_linked += 1;
                finding(
                    ctx.summary,
                    Severity::Changed,
                    subject.clone(),
                    "an account with its email already exists: it joins the organization, its \
                     password, MFA and profile are left as they are"
                        .to_string(),
                );
                (existing, false, None)
            }
            None => {
                let kept = match user.account_id() {
                    Some(id) => is_free_in_tx(tx, id).await?.then_some(id),
                    None => None,
                };
                if kept.is_none() && user.account_id().is_some() {
                    let message = "another account has the user's id: a new one was given";
                    finding(
                        ctx.summary,
                        Severity::Changed,
                        subject.clone(),
                        message.into(),
                    );
                }
                let id = kept.unwrap_or_else(Uuid::now_v7);
                if let Some(addr) = account_email {
                    let lower = normalized(addr);
                    let taken = || Error::Conflict("the email is taken".into());
                    email_value(&[&lower])
                        .claim(tx, &id.to_string(), taken)
                        .await?;
                }
                let at = micros(now());
                tx.insert_missing(
                    USERS,
                    doc! {
                        "_id": uuid(id),
                        "email": account_email.map(String::as_str),
                        "email_verified": account_email.is_some() && user.email_verified,
                        "display_name": user.display_name.as_deref(),
                        "created_at": at,
                        "updated_at": at,
                    },
                )
                .await?;
                ctx.summary.users_created += 1;
                (id, true, None)
            }
        },
    };

    if ctx.owners.contains(&user_id) {
        tx.write_late();
    }
    let created = owned && known_member.is_none();
    let mut new_fingerprint = last_hash.clone();
    if owned {
        // Update email unique claim if email changed on an existing owned user.
        if !created {
            let old_norm = kept_email.as_deref().map(normalized);
            let new_norm = account_email.map(|e| normalized(e));
            if let Some(new_addr) = account_email {
                if old_norm != new_norm {
                    if let Some(old) = &old_norm {
                        lock_login(tx, old).await?;
                        email_value(&[old])
                            .release(tx, &user_id.to_string())
                            .await?;
                    }
                    let lower = normalized(new_addr);
                    let taken = || Error::Conflict("the email is taken".into());
                    email_value(&[&lower])
                        .claim(tx, &user_id.to_string(), taken)
                        .await?;
                }
            }
            let mut set_doc = doc! {
                "display_name": user.display_name.as_deref(),
                "updated_at": micros(now()),
            };
            if let Some(addr) = account_email {
                set_doc.insert("email", addr.as_str());
                set_doc.insert("email_verified", user.email_verified);
            }
            tx.update(
                USERS,
                uuid(user_id),
                doc! { "$set": set_doc, "$inc": { "rev": 1_i64 } },
            )
            .await?;
        }

        if !user.enabled {
            ctx.ended.disabled.push(user_id);
        }

        if let Some(hash) = &user.password_hash {
            let current_doc = tx.find(CREDENTIALS, doc! { "_id": uuid(user_id) }).await?;
            let current_hash = current_doc
                .as_ref()
                .map(|d| d.opt_text("password_hash"))
                .transpose()?
                .flatten();
            let replace = match &current_hash {
                None => true,
                Some(current) => last_hash.as_deref() == Some(fingerprint(current).as_str()),
            };
            if replace {
                if current_hash.as_deref() != Some(hash.as_str()) {
                    let at = micros(now());
                    match current_doc {
                        None => {
                            tx.insert_missing(
                                CREDENTIALS,
                                doc! {
                                    "_id": uuid(user_id),
                                    "password_hash": hash,
                                    "set_at": at,
                                    "previous": [],
                                },
                            )
                            .await?;
                        }
                        Some(_) => {
                            tx.update(
                                CREDENTIALS,
                                uuid(user_id),
                                doc! { "$set": { "password_hash": hash } },
                            )
                            .await?;
                        }
                    }
                    ctx.ended.passwords.push(user_id);
                }
                new_fingerprint = Some(fingerprint(hash));
                ctx.summary.passwords_imported += 1;
            } else {
                ctx.summary.passwords_kept += 1;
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
                TotpSeeds::Sealed(keeper) => keeper.seal(user_id, &own.secret_base32)?,
                TotpSeeds::AsTheyCame => own.secret_base32.to_string(),
            };
            let secret = (stored.as_str(), own.confirmed);
            let imported = mfa::insert_imported(tx, (org_id, user_id), secret, hashes).await?;
            ctx.summary.totp_imported += usize::from(imported && own.confirmed);
            ctx.summary.recovery_codes_imported += usize::from(imported && !hashes.is_empty());
        } else if second_factor.is_some() && !mfa::is_enrolled(tx, user_id).await? {
            tell_left_out(&subject, ctx.summary);
        }
        webauthn::insert_imported(tx, user_id, created, &user.passkeys)
            .await?
            .tell(&subject, ctx.summary);
    }

    // Membership upsert.
    let mid = member_id(org_id, user_id);
    let existing_member = tx.find(MEMBERSHIPS, doc! { "_id": &mid }).await?;
    let at = micros(now());
    let (joined, suspended) = match existing_member {
        None => {
            let suspended_at = if user.enabled {
                Bson::Null
            } else {
                Bson::Int64(at)
            };
            tx.insert_missing(
                MEMBERSHIPS,
                doc! {
                    "_id": &mid,
                    "org_id": uuid(org_id),
                    "user_id": uuid(user_id),
                    "role": user.role.as_str(),
                    "status": MemberStatus::Active.as_str(),
                    "instance_id": uuid(Uuid::new_v4()),
                    "invited_at": at,
                    "joined_at": at,
                    "suspended_at": suspended_at,
                },
            )
            .await?;
            (true, !user.enabled)
        }
        Some(existing) => {
            let prev_suspended = existing.opt_at("suspended_at")?;
            let next_suspended = prev_suspended.or_else(|| (!user.enabled).then(now));
            tx.update(
                MEMBERSHIPS,
                &mid,
                doc! {
                    "$set": {
                        "role": user.role.as_str(),
                        "suspended_at": next_suspended.map(micros),
                    },
                    "$inc": { "rev": 1_i64 },
                },
            )
            .await?;
            (false, next_suspended.is_some())
        }
    };
    if joined {
        required_actions::demand(tx, org_id, user_id, &user.required_actions).await?;
    }
    if suspended && user.enabled {
        let message = "disabled here: the member stays so until enabled at the Admin API";
        finding(ctx.summary, Severity::Changed, subject, message.into());
    }

    // Group memberships.
    for path in &user.groups {
        if let Some(&group_id) = ctx.group_ids.get(path.as_str()) {
            let gm_id = format!("{group_id}:{user_id}");
            if tx
                .find(GROUP_MEMBERS, doc! { "_id": &gm_id })
                .await?
                .is_none()
            {
                tx.insert_missing(
                    GROUP_MEMBERS,
                    doc! {
                        "_id": &gm_id,
                        "org_id": uuid(org_id),
                        "group_id": uuid(group_id),
                        "user_id": uuid(user_id),
                        "added_at": at,
                    },
                )
                .await?;
            }
        }
    }

    // SCIM user record + user_name unique claim.
    let scim_doc_map = scim_document(user);
    let existing_scim = tx.find(SCIM_USERS, doc! { "_id": &mid }).await?;
    let owner_str = user_id.to_string();
    match existing_scim {
        None => {
            let taken = || Error::Conflict("the user name is taken".into());
            user_name_value(&[&org_str, &key])
                .claim(tx, &owner_str, taken)
                .await?;
            let doc_email = doc_email_lower(&scim_doc_map);
            let encoded = json(&scim_doc_map)?;
            let ext = json(&HashMap::<String, String>::new())?;
            tx.insert_missing(
                SCIM_USERS,
                doc! {
                    "_id": &mid,
                    "org_id": uuid(org_id),
                    "user_id": uuid(user_id),
                    "user_name": &user.username,
                    "user_name_key": &key,
                    "document": &encoded,
                    "doc_email_lower": doc_email.as_deref(),
                    "owns_account": owned,
                    "imported_hash_sha256": new_fingerprint.as_deref(),
                    "imported_at": at,
                    "revision": 1_i64,
                    "created_at": at,
                    "updated_at": at,
                    "external_ids": &ext,
                },
            )
            .await?;
        }
        Some(existing) => {
            let old_key = existing.text("user_name_key")?;
            if old_key != key {
                user_name_value(&[&org_str, &old_key])
                    .release(tx, &owner_str)
                    .await?;
                let taken = || Error::Conflict("the user name is taken".into());
                user_name_value(&[&org_str, &key])
                    .claim(tx, &owner_str, taken)
                    .await?;
            }
            let mut merged_doc: Map<String, Value> = existing.json("document")?;
            merged_doc.remove("emails");
            for (k, v) in scim_doc_map {
                merged_doc.insert(k, v);
            }
            let doc_email = doc_email_lower(&merged_doc);
            let encoded = json(&merged_doc)?;
            let prev_owns = existing.flag("owns_account")?;
            let prev_imported = existing.opt_at("imported_at")?;
            let next_imported = if prev_owns && prev_imported.is_none() {
                Bson::Null
            } else {
                Bson::Int64(at)
            };
            let next_rev = existing.opt("revision", Bson::as_i64)?.unwrap_or(1) + 1;
            tx.update(
                SCIM_USERS,
                &mid,
                doc! {
                    "$set": {
                        "user_name": &user.username,
                        "user_name_key": &key,
                        "document": &encoded,
                        "doc_email_lower": doc_email.as_deref(),
                        "imported_hash_sha256": new_fingerprint.as_deref(),
                        "imported_at": next_imported,
                        "updated_at": at,
                        "revision": next_rev,
                    }
                },
            )
            .await?;
        }
    }

    end_links_to_other_addresses(tx, user_id, user.email.as_deref()).await?;

    // User attributes (merged with existing attributes).
    let mut merged_attrs: Map<String, Value> =
        match tx.find(USER_ATTRIBUTES, doc! { "_id": &mid }).await? {
            Some(doc) => doc.json("attributes")?,
            None => Map::new(),
        };
    for (k, v) in &user.attributes {
        merged_attrs.insert(k.clone(), json!(v));
    }
    let encoded_attrs = json(&Value::Object(merged_attrs))?;
    tx.put(
        USER_ATTRIBUTES,
        &mid,
        doc! {
            "_id": &mid,
            "org_id": uuid(org_id),
            "user_id": uuid(user_id),
            "attributes": encoded_attrs,
        },
    )
    .await?;
    // Absent leaves a clock from an earlier import. 0 clears it.
    if let Some(clock) = user.not_before {
        let Some(seconds) = i32::try_from(clock).ok().filter(|seconds| *seconds >= 0) else {
            return Err(Error::bad_request(
                "notBefore: seconds since the epoch, or 0 for no limit",
            )
            .into());
        };
        if seconds == 0 {
            tx.delete(USER_NOT_BEFORE, doc! { "_id": &mid }).await?;
        } else {
            tx.put(
                USER_NOT_BEFORE,
                &mid,
                doc! {
                    "_id": &mid,
                    "org_id": uuid(org_id),
                    "user_id": uuid(user_id),
                    "not_before": Bson::Int64(i64::from(seconds)),
                },
            )
            .await?;
        }
    }

    // Role mappings.
    let held = ctx
        .roles
        .mapped(&user.realm_roles, &user.client_roles, ctx.clients);
    for role_id in held {
        keycloak::put_role_mapping_in_tx(tx, org_id, RoleHolder::User(user_id), role_id).await?;
    }

    // Federated identity links.
    let strict = ctx.run.new_realm.is_some() || ctx.run.partial.is_some();
    for fed in &user.federated_identities {
        write_federated_identity(
            tx,
            org_id,
            user_id,
            &user.username,
            fed,
            strict,
            ctx.summary,
        )
        .await?;
    }

    // OAuth consents granted before import.
    for consent in &user.consents {
        if let Some(cid) = ctx.clients.get(consent.client_id.as_str()) {
            authorization::grant_consent_in_tx(tx, user_id, cid, org_id, &consent.scopes).await?;
        }
    }

    // Directory link (only for freshly created accounts).
    let Some(entry) = user.directory.as_ref().filter(|_| created) else {
        return Ok(Some(user_id));
    };
    let link = Link {
        org_id,
        component_id: entry.component_id.clone(),
        external_id: entry.external_id.clone(),
        user_id,
        dn: entry.dn.clone(),
        suspended: false,
        gone_since: None,
        groups: entry
            .groups
            .iter()
            .filter_map(|path| ctx.group_ids.get(path.as_str()).copied())
            .collect(),
        roles: ctx
            .roles
            .mapped(&entry.realm_roles, &entry.client_roles, ctx.clients),
        checked_at: Utc::now(),
        refreshed_at: Utc::now(),
        sign_out_due: false,
    };
    if !directory::insert_link_in_tx(tx, &link).await? {
        finding(
            ctx.summary,
            Severity::Changed,
            format!("user:{}", user.username),
            "another user comes from the same directory entry: imported without a password".into(),
        );
    }
    Ok(Some(user_id))
}

async fn write_default_role_composites(
    tx: &mut Tx,
    org_id: Uuid,
    plan: &ImportPlan,
    clients: &BTreeMap<&str, String>,
    roles: &RoleIds,
) -> Result<(), TxError> {
    if plan.default_role_composites.is_empty() {
        return Ok(());
    }
    keycloak::seed_default_roles_in(tx, org_id).await?;
    let parent_id = default_role_id(org_id);
    for name in &plan.default_role_composites.realm {
        if let Some(child_id) = roles.get(None, name) {
            if child_id != parent_id {
                keycloak::add_composite_in_tx(tx, org_id, parent_id, child_id).await?;
            }
        }
    }
    for (kc_cid, names) in &plan.default_role_composites.client {
        let Some(cid) = clients.get(kc_cid.as_str()) else {
            continue;
        };
        for name in names {
            if let Some(child_id) = roles.get(Some(cid.as_str()), name) {
                keycloak::add_composite_in_tx(tx, org_id, parent_id, child_id).await?;
            }
        }
    }
    Ok(())
}

async fn write_imported_realm_document_extras(
    tx: &mut Tx,
    org_id: Uuid,
    plan: &ImportPlan,
    run: &ImportRun,
    group_ids: &BTreeMap<&str, Uuid>,
    written_users_by_id: &BTreeSet<Uuid>,
    written_users_by_name: &BTreeMap<String, Uuid>,
) -> Result<(), TxError> {
    let is_cli = run.new_realm.is_none() && run.partial.is_none();
    let needs_cli_doc = is_cli
        && (plan.realm_document.is_some()
            || !plan.identity_provider_mappers.is_empty()
            || !plan.organizations.is_empty());
    if !needs_cli_doc && plan.default_groups.is_empty() {
        return Ok(());
    }
    let existing = tx.find(ORGANIZATIONS, doc! { "_id": uuid(org_id) }).await?;
    let mut doc: Value = existing
        .as_ref()
        .and_then(|d| d.opt_json::<Value>("realm_document").ok().flatten())
        .filter(Value::is_object)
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
    let encoded_doc = json(&doc)?;
    keycloak::update_realm_settings(tx, org_id, doc! { "realm_document": encoded_doc }, None).await
}

fn scim_document(user: &PlannedUser) -> Map<String, Value> {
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

struct ServiceAccountCtx<'a> {
    org_id: Uuid,
    group_ids: &'a BTreeMap<&'a str, Uuid>,
    roles: &'a RoleIds,
    clients: &'a BTreeMap<&'a str, String>,
    summary: &'a mut ImportSummary,
}

async fn write_service_account(
    tx: &mut Tx,
    client: &PlannedClient,
    client_id: &str,
    exported: Option<&PlannedServiceAccount>,
    ctx: &mut ServiceAccountCtx<'_>,
) -> Result<(), TxError> {
    let org_id = ctx.org_id;
    let known = keycloak::service_account_of_client_in_tx(tx, org_id, client_id).await?;
    if !uses_client_credentials(client) {
        if known.is_some() {
            keycloak::delete_client_service_account(tx, org_id, client_id).await?;
        }
        return Ok(());
    }
    let mut account = match known {
        Some(account) => account,
        None => {
            let kept = match exported.and_then(PlannedServiceAccount::account_id) {
                Some(id) => is_free_in_tx(tx, id).await?.then_some(id),
                None => None,
            };
            let username = service_account_username(&client.keycloak_client_id);
            if keycloak::service_account_by_username_in_tx(tx, org_id, &username)
                .await?
                .is_some()
            {
                finding(
                    ctx.summary,
                    Severity::Skipped,
                    format!("user:{username}"),
                    "another client's service account has this username".to_string(),
                );
                return Ok(());
            }
            if kept.is_none() && exported.is_some_and(|e| e.account_id().is_some()) {
                let message = "another account has the user's id: a new one was given";
                finding(
                    ctx.summary,
                    Severity::Changed,
                    format!("user:{username}"),
                    message.into(),
                );
            }
            let account = ServiceAccount {
                user_id: kept.unwrap_or_else(|| client_subject_uuid(client_id)),
                client_id: client_id.to_string(),
                username,
                enabled: true,
                first_name: None,
                last_name: None,
                attributes: serde_json::json!({}),
                created_at: Utc::now(),
            };
            keycloak::create_service_account_in_tx(tx, org_id, &account).await?;
            account
        }
    };
    ctx.summary.service_accounts += 1;
    let Some(exported) = exported else {
        return Ok(());
    };
    account.enabled = exported.enabled;
    account.first_name = exported.first_name.clone();
    account.last_name = exported.last_name.clone();
    for (name, values) in &exported.attributes {
        account.attributes[name] = serde_json::json!(values);
    }
    keycloak::update_service_account_in_tx(tx, &account).await?;
    for path in &exported.groups {
        if let Some(&group_id) = ctx.group_ids.get(path.as_str()) {
            keycloak::add_service_account_group_in_tx(tx, org_id, account.user_id, group_id)
                .await?;
        }
    }
    let held = ctx
        .roles
        .mapped(&exported.realm_roles, &exported.client_roles, ctx.clients);
    for role_id in held {
        keycloak::put_role_mapping_in_tx(
            tx,
            org_id,
            RoleHolder::ServiceAccount(account.user_id),
            role_id,
        )
        .await?;
    }
    Ok(())
}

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

async fn write_roles(
    tx: &mut Tx,
    org_id: Uuid,
    plan: &ImportPlan,
    clients: &BTreeMap<&str, String>,
    mut ids: RoleIds,
    summary: &mut ImportSummary,
) -> Result<RoleIds, TxError> {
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
        tx.part();
        let role_id = keycloak::upsert_role_in_tx(
            tx,
            org_id,
            client_id.as_deref(),
            &role.name,
            role.description.as_deref(),
            &role.attributes,
        )
        .await?;
        ids.0.insert((client_id, role.name.clone()), role_id);
        summary.roles += 1;
    }

    // What they no longer contain, before anything may name them.
    for (parent, children) in planned_composites(plan, clients, &ids) {
        tx.part();
        keycloak::narrow_role_composites_in_tx(tx, org_id, parent, &children).await?;
    }
    Ok(ids)
}

/// The roles that contain others, with those.
fn planned_composites(
    plan: &ImportPlan,
    clients: &BTreeMap<&str, String>,
    ids: &RoleIds,
) -> Vec<(Uuid, Vec<Uuid>)> {
    let mut planned = Vec::new();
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
        planned.push((parent, ids.mapped(&realm_names, &client_names, clients)));
    }
    planned
}

async fn write_role_composites(
    tx: &mut Tx,
    org_id: Uuid,
    plan: &ImportPlan,
    clients: &BTreeMap<&str, String>,
    ids: &RoleIds,
) -> Result<(), TxError> {
    for (parent, children) in planned_composites(plan, clients, ids) {
        tx.part();
        keycloak::replace_role_composites_in_tx(tx, org_id, parent, &children).await?;
    }
    Ok(())
}

/// Link `user_id` to an OIDC or SAML identity provider in `org_id`.
async fn write_federated_identity(
    tx: &mut Tx,
    org_id: Uuid,
    user_id: Uuid,
    username: &str,
    fed: &hekatekey_identity::keycloak_import::PlannedFederatedIdentity,
    strict: bool,
    summary: &mut ImportSummary,
) -> Result<(), TxError> {
    let subject = format!("user:{username}");
    let alias_lower = fed.identity_provider.to_lowercase();
    let org_b = uuid(org_id);
    let oidc_providers = tx
        .list(IDENTITY_PROVIDERS, doc! { "org_id": &org_b })
        .await?;
    let found_oidc = oidc_providers.into_iter().find(|d| {
        d.opt_text("alias")
            .ok()
            .flatten()
            .is_some_and(|a| a.to_lowercase() == alias_lower)
    });
    let (collection, provider) = match found_oidc {
        Some(doc) => (BROKER_LINKS, doc),
        None => {
            let saml_providers = tx
                .list(SAML_IDENTITY_PROVIDERS, doc! { "org_id": &org_b })
                .await?;
            let found_saml = saml_providers.into_iter().find(|d| {
                d.opt_text("alias")
                    .ok()
                    .flatten()
                    .is_some_and(|a| a.to_lowercase() == alias_lower)
            });
            match found_saml {
                Some(doc) => (SAML_LINKS, doc),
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
    let provider_id = provider.uuid("_id")?;
    let epoch = provider.uuid("epoch")?;
    let name = broker::link_name(epoch, &fed.user_id);
    if let Some(existing) = tx.find(collection, doc! { "_id": &name }).await? {
        let existing_user = existing.uuid("user_id")?;
        if existing_user != user_id {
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
    let already = tx
        .find(
            collection,
            doc! {
                "org_id": &org_b,
                "user_id": uuid(user_id),
                "provider_id": uuid(provider_id),
            },
        )
        .await?;
    if already.is_some() {
        return Ok(());
    }
    let document = doc! {
        "_id": &name,
        "link_id": uuid(Uuid::now_v7()),
        "user_id": uuid(user_id),
        "org_id": &org_b,
        "provider_id": uuid(provider_id),
        "epoch": uuid(epoch),
        "external_subject": &fed.user_id,
        "external_email": fed.user_name.as_deref(),
        "linked_at": micros(now()),
    };
    tx.insert_missing(collection, document).await?;
    Ok(())
}

async fn write_groups<'p>(
    tx: &mut Tx,
    org_id: Uuid,
    plan: &'p ImportPlan,
    roles: &RoleIds,
    clients: &BTreeMap<&str, String>,
    summary: &mut ImportSummary,
) -> Result<BTreeMap<&'p str, Uuid>, TxError> {
    let mut group_ids: BTreeMap<&str, Uuid> = BTreeMap::new();
    for group in &plan.groups {
        tx.part();
        let parent = group
            .parent_path
            .as_deref()
            .and_then(|p| group_ids.get(p).copied());
        let filter = doc! {
            "org_id": uuid(org_id),
            "name": &group.name,
            "parent_group_id": parent.map(uuid),
        };
        let existing = tx.find(GROUPS, filter).await?;
        let encoded_attrs = json(&group.attributes)?;
        let description = group.description.as_deref().filter(|d| !d.is_empty());
        let group_id = match existing {
            Some(doc) => {
                let id = doc.uuid("_id")?;
                let update = match description {
                    Some(desc) => {
                        doc! { "$set": { "attributes": &encoded_attrs, "description": desc } }
                    }
                    None => {
                        doc! { "$set": { "attributes": &encoded_attrs }, "$unset": { "description": "" } }
                    }
                };
                tx.update(GROUPS, uuid(id), update).await?;
                id
            }
            None => {
                let id = Uuid::now_v7();
                let mut document = doc! {
                    "_id": uuid(id),
                    "org_id": uuid(org_id),
                    "name": &group.name,
                    "parent_group_id": parent.map(uuid),
                    "attributes": &encoded_attrs,
                    "instance_id": uuid(Uuid::new_v4()),
                    "created_at": micros(now()),
                };
                if let Some(desc) = description {
                    document.insert("description", desc);
                }
                tx.insert_missing(GROUPS, document).await?;
                id
            }
        };
        let held = roles.mapped(&group.realm_roles, &group.client_roles, clients);
        for role_id in held {
            keycloak::put_role_mapping_in_tx(tx, org_id, RoleHolder::Group(group_id), role_id)
                .await?;
        }
        group_ids.insert(group.path.as_str(), group_id);
    }
    summary.groups = plan.groups.len();
    Ok(group_ids)
}
