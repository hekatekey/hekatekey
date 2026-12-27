//! Migration from Keycloak: MongoDB/Firestore implementation of
//! [`hekatekey_identity::keycloak_import::KeycloakImporter`].
//!
//! Applies an [`ImportPlan`] atomically inside one transaction: organization
//! (by slug), settings, required actions, user profile, client scopes, OIDC
//! and SAML clients, identity providers, roles and composites, groups, LDAP
//! directories, users with passwords/TOTP/attributes/memberships, service
//! accounts, and Authorization Services settings. Dry runs and refused imports
//! abort the transaction cleanly via [`Attempts::end_with`] without persisting
//! any writes.

mod partial;

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use hekatekey_core::Error;
use hekatekey_identity::admin::first_after;
use hekatekey_identity::authorization_services::NEEDS_CONFIDENTIAL;
use hekatekey_identity::client::{hash_client_secret, verify_client_secret_hash};
use hekatekey_identity::keycloak_admin_roles::{
    built_in_client_ids, realm_management_client_id, REALM_MANAGEMENT,
};
use hekatekey_identity::keycloak_import::{
    AdminGrant, Finding, GeneratedSecret, ImportPlan, ImportRun, ImportSummary, KeycloakImporter,
    NewRealm, PlannedClient, PlannedSamlClient, PlannedServiceAccount, PlannedUser, Severity,
    TotpSeeds,
};
use hekatekey_identity::keycloak_storage::{service_account_username, RoleHolder, ServiceAccount};
use hekatekey_identity::ldap::store::Link;
use hekatekey_identity::oauth_client::{
    client_subject_uuid, validate_metadata, ClientSource, NewOAuthClient, RegistrationPolicy,
    GRANT_CLIENT_CREDENTIALS,
};
use hekatekey_identity::role::{MemberStatus, Role};
use hekatekey_identity::saml::keycloak_key::ExportedKey;
use hekatekey_identity::saml::keys::{seal_label, NewSamlSigningKey};
use hekatekey_identity::saml::NewSamlServiceProvider;
use hekatekey_identity::scim::precis::user_name_key;
use hekatekey_identity::signing_key::seal_private_key;
use hekatekey_identity::storage::SettingsScope;
use hekatekey_identity::totp_seed::{TotpSeedKeeper, SEALED_PREFIX};
use mongodb::bson::{doc, Bson};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use super::authorization_services;
use super::broker;
use super::directory;
use super::keycloak;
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
use super::{
    AUTHZ_SERVERS, CREDENTIALS, GROUPS, GROUP_MEMBERS, KEYCLOAK_ROLES, KEYCLOAK_ROLE_COMPOSITES,
    KEYCLOAK_ROLE_MAPPINGS, MEMBERSHIPS, MFA, OAUTH_CLIENTS, OAUTH_CLIENT_SECRETS, ORGANIZATIONS,
    PLATFORM_ADMINS, SAML_REALM_KEYS, SAML_SERVICE_PROVIDERS, SCIM_USERS, SERVICE_ACCOUNTS,
    SETTINGS, USERS, USER_ATTRIBUTES,
};
use crate::db::{micros, Db};
use crate::tx::{Attempts, Tx, TxError};
use crate::unique::hashed;
use crate::value::{json, now, uuid, Fields};
use crate::work::Job;

/// Hekatekey's membership roles, realm roles of every realm already.
const MEMBERSHIP_ROLES: [&str; 4] = ["owner", "admin", "member", "viewer"];

const IN_BATCH: usize = 30;

#[derive(Clone, Debug)]
pub struct MongoKeycloakImporter {
    db: Db,
}

impl MongoKeycloakImporter {
    pub fn new(db: Db) -> Self {
        Self { db }
    }
}

#[async_trait]
impl KeycloakImporter for MongoKeycloakImporter {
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
        // Hash client secrets outside the transaction (intentionally slow).
        let hashes = secret_hashes(plan).await?;
        let authz_clients = plan
            .clients
            .iter()
            .filter(|c| c.authorization.is_some())
            .count() as i64;
        let base_rev =
            authorization_services::reserve_revisions(&self.db, authz_clients * 2).await?;

        let mut attempts = Attempts::new(&self.db).await?;
        loop {
            let tx: &mut Tx = attempts.begin().await?;
            let mut next_rev = base_rev;
            let outcome: Result<Result<ImportSummary, ImportSummary>, TxError> = async {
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
                        return Ok(Err(refused(
                            summary,
                            "realm",
                            "a realm with this name exists",
                        )));
                    }
                    Some(org_id) => {
                        authorization_changed(tx, org_id).await?;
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
                        if Job::Organization(org_id).is_pending(tx).await?
                            || tx
                                .find(ORGANIZATIONS, doc! { "_id": uuid(org_id) })
                                .await?
                                .is_some()
                        {
                            return Ok(Err(refused(
                                summary,
                                "realm",
                                "a realm with this name exists",
                            )));
                        }
                        if !slug_unique.try_claim(tx, &org_id.to_string()).await? {
                            return Ok(Err(refused(
                                summary,
                                "realm",
                                "a realm with this name exists",
                            )));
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
                    keycloak::update_realm_settings(
                        tx,
                        org_id,
                        doc! { "user_profile_config": encoded },
                        None,
                    )
                    .await?;
                }
                if let Some(scopes) = &plan.scopes {
                    keycloak::write_realm_scopes_in_tx(tx, org_id, scopes).await?;
                }

                let mut client_policy = policy.clone();
                if let Some(alg) = plan.organization_settings.signing_algorithm.as_deref() {
                    if let Some(pos) = client_policy.id_token_algs.iter().position(|a| a == alg) {
                        client_policy.id_token_algs[..=pos].rotate_right(1);
                    }
                }

                let mut clients: BTreeMap<&str, String> = BTreeMap::new();
                for client in &plan.clients {
                    if let Some(id) = write_client(
                        tx,
                        org_id,
                        client,
                        &client_policy,
                        run,
                        &hashes,
                        &mut summary,
                    )
                    .await?
                    {
                        clients.insert(client.keycloak_client_id.as_str(), id);
                    }
                }
                for client in &plan.saml_clients {
                    if let Some(id) = write_saml_client(tx, org_id, client, &mut summary).await? {
                        clients.insert(client.keycloak_client_id.as_str(), id);
                    }
                }
                if let Some(key) = &plan.saml_key {
                    write_saml_key(tx, org_id, key, run, &mut summary).await?;
                }
                for provider in &plan.identity_providers {
                    let mut p = provider.clone();
                    p.org_id = org_id;
                    broker::insert_provider_in_tx(tx, &p).await?;
                }
                for provider in &plan.saml_identity_providers {
                    let mut p = provider.clone();
                    p.org_id = org_id;
                    saml::insert_provider_in_tx(tx, &p).await?;
                }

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
                let group_ids =
                    write_groups(tx, org_id, plan, &roles, &clients, &mut summary).await?;

                for directory in &plan.directories {
                    if directory::import_directory_in_tx(tx, org_id, directory).await? {
                        summary.directories_created += 1;
                    } else {
                        finding(
                            &mut summary,
                            Severity::Info,
                            format!("userFederation:{}", directory.component.name),
                            "the organization has this directory already: it was left as it is"
                                .to_string(),
                        );
                    }
                }

                let mut users: Vec<&PlannedUser> = plan.users.iter().collect();
                users.sort_by_cached_key(|user| write_order(user));
                let mut ended = Ended::default();
                {
                    let mut ctx = UserWriteCtx {
                        org_id,
                        group_ids: &group_ids,
                        roles: &roles,
                        clients: &clients,
                        ended: &mut ended,
                        run,
                        summary: &mut summary,
                    };
                    for user in users {
                        write_user(tx, user, &mut ctx).await?;
                    }
                }

                for client in &plan.clients {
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
                for client in &plan.clients {
                    let written = clients.get(client.keycloak_client_id.as_str());
                    if let (Some(client_id), Some(exported)) = (written, &client.authorization) {
                        let refused_why = authorization_services::import_in_tx(
                            tx,
                            org_id,
                            client_id,
                            exported,
                            &mut next_rev,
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
                    if !plan.clients.iter().any(|c| {
                        c.keycloak_client_id == account.client && uses_client_credentials(c)
                    }) {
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
                if run.dry_run || summary.refused {
                    return Ok(Err(summary));
                }

                ended.record(tx, org_id).await?;
                if let TotpSeeds::Sealed(seeds) = &run.totp_seeds {
                    seal_seeds_in_tx(tx, org_id, seeds).await?;
                }
                Ok(Ok(summary))
            }
            .await;

            if let Some(done) = attempts.end_with(outcome).await? {
                return Ok(match done {
                    Ok(summary) | Err(summary) => summary,
                });
            }
        }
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
    async fn record(self, tx: &mut Tx, org_id: Uuid) -> Result<(), TxError> {
        let mut disabled = self.disabled;
        disabled.sort();
        disabled.dedup();
        for uid in disabled {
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

        let mut members = self.members;
        members.sort();
        members.dedup();
        for uid in members {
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

async fn secret_hashes(plan: &ImportPlan) -> Result<BTreeMap<String, String>, Error> {
    let secrets: Vec<(String, String)> = plan
        .clients
        .iter()
        .filter(|client| client.issued.is_none())
        .filter_map(|client| Some((client.keycloak_client_id.clone(), client.secret.clone()?)))
        .collect();
    let hashed = tokio::task::spawn_blocking(move || {
        secrets
            .into_iter()
            .map(|(client, secret)| Ok((client, hash_client_secret(&secret)?)))
            .collect()
    });
    hashed.await.map_err(|e| Error::Internal(e.to_string()))?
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
    let found = tx
        .find(
            SAML_SERVICE_PROVIDERS,
            doc! { "org_id": uuid(org_id), "entity_id": entity_id },
        )
        .await?;
    Ok(found.map(|d| d.uuid("_id")).transpose()?)
}

async fn write_client(
    tx: &mut Tx,
    org_id: Uuid,
    client: &PlannedClient,
    policy: &RegistrationPolicy,
    run: &ImportRun,
    hashes: &BTreeMap<String, String>,
    summary: &mut ImportSummary,
) -> Result<Option<String>, TxError> {
    let created_by = run.new_realm.as_ref().and_then(|new| new.created_by);
    let secret_hash = hashes.get(&client.keycloak_client_id);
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
                let stored_hash = stored.map(|s| s.text("secret_hash")).transpose()?;
                if !stored_hash.is_some_and(|h| verify_client_secret_hash(secret, &h)) {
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
                        let sdoc = oauth_client::secret_document(&client_id, hash, None, next_rev);
                        tx.put(OAUTH_CLIENT_SECRETS, client_id.as_str(), sdoc)
                            .await?;
                    }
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
            let issued = client.issued.as_ref();
            oauth_client::create_client(
                tx,
                &NewOAuthClient {
                    client_id: client_id.clone(),
                    org_id,
                    metadata,
                    source: ClientSource::Admin,
                    secret_hash: issued.map(|i| &i.hash).or(secret_hash).cloned(),
                    sealed_secret: issued.and_then(|i| i.sealed.clone()),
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
    if let Some(scopes) = &client.scopes {
        keycloak::write_client_scopes_in_tx(tx, org_id, &client_id, scopes).await?;
    }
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
    if email_value(&[&lower])
        .owner_in(tx)
        .await?
        .is_some_and(|owner| except_str.as_deref() != Some(owner.as_str()))
    {
        return Ok(true);
    }
    Ok(false)
}

struct UserWriteCtx<'a> {
    org_id: Uuid,
    group_ids: &'a BTreeMap<&'a str, Uuid>,
    roles: &'a RoleIds,
    clients: &'a BTreeMap<&'a str, String>,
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
                    let taken = || Error::Database("the email is taken".into());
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
                        email_value(&[old])
                            .release(tx, &user_id.to_string())
                            .await?;
                    }
                    let lower = normalized(new_addr);
                    let taken = || Error::Database("the email is taken".into());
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

        if let Some(secret) = &user.totp_secret_base32 {
            if tx.find(MFA, doc! { "_id": uuid(user_id) }).await?.is_none() {
                let stored = match seeds {
                    TotpSeeds::Sealed(keeper) => keeper.seal(user_id, secret)?,
                    TotpSeeds::AsTheyCame => secret.to_string(),
                };
                let at = micros(now());
                tx.insert_missing(
                    MFA,
                    doc! {
                        "_id": uuid(user_id),
                        "org_id": uuid(org_id),
                        "secret_base32": stored,
                        "confirmed_at": at,
                        "last_accepted_counter": Bson::Null,
                        "backup_codes": [],
                    },
                )
                .await?;
                ctx.summary.totp_imported += 1;
            }
        }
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
            let taken = || Error::Database("the user name is taken".into());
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
                let taken = || Error::Database("the user name is taken".into());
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

    // Role mappings.
    let held = ctx
        .roles
        .mapped(&user.realm_roles, &user.client_roles, ctx.clients);
    for role_id in held {
        keycloak::put_role_mapping_in_tx(tx, org_id, RoleHolder::User(user_id), role_id).await?;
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
            if keycloak::service_account_username_taken_in_tx(tx, org_id, &username).await? {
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
        keycloak::replace_role_composites_in_tx(tx, org_id, parent, &children).await?;
    }
    Ok(ids)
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
        let group_id = match existing {
            Some(doc) => {
                let id = doc.uuid("_id")?;
                tx.update(
                    GROUPS,
                    uuid(id),
                    doc! { "$set": { "attributes": &encoded_attrs } },
                )
                .await?;
                id
            }
            None => {
                let id = Uuid::now_v7();
                tx.insert_missing(
                    GROUPS,
                    doc! {
                        "_id": uuid(id),
                        "org_id": uuid(org_id),
                        "name": &group.name,
                        "parent_group_id": parent.map(uuid),
                        "attributes": &encoded_attrs,
                        "instance_id": uuid(Uuid::new_v4()),
                        "created_at": micros(now()),
                    },
                )
                .await?;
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
