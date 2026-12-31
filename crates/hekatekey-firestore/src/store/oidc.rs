//! OpenID Provider storage (`OidcStore`): session authentication context
//! (`auth_time`, `amr`), user standard-claims profiles, organization slugs,
//! OAuth client policies, CORS origin registration checks, and hosted-page
//! interactions.
//!
//! Layout (see `docs/firestore-design.md`):
//! - User profile claims live on `users` (`profile` JSON string, `display_name`,
//!   `email_verified`, `updated_at`), updated via `$set` only.
//! - Organization slugs live on `organizations` (`slug`) with uniqueness in
//!   `unique` (`kind: "org_slug"`, lowercased).
//! - Client policies live in `oauth_client_policies` (`_id = client_id`,
//!   indexed by `web_origins`), and `oauth_clients` indexes precomputed
//!   lowercase `redirect_origins` for O(1) CORS preflight checks without
//!   `$regex` or collection scans.
//! - Hosted-page interactions live in `ephemeral` (`_id = "interaction:{id}"`,
//!   `kind = "interaction"`, always filtering on both `_id` and `kind`).

use std::collections::BTreeSet;

use async_trait::async_trait;
use bson::{doc, Bson, Document};
use chrono::{DateTime, Utc};
use futures_util::TryStreamExt;
use hekatekey_core::Error;
use hekatekey_identity::authorization::constant_time_eq;
use hekatekey_identity::cimd::is_metadata_document_client_id;
use hekatekey_identity::oauth_client::looks_like_client_id;
use hekatekey_identity::oidc::{Address, UserProfile};
use hekatekey_identity::otp_channel::{canonical_verified_phone, normalize_e164};
use hekatekey_identity::storage::{
    InteractionRow, OidcStore, SessionAuthentication, StoredClientPolicy,
};
use hekatekey_identity::token::FIRST_PARTY_CLIENT_ID;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::oauth_client::deleted_client_key;
use super::org::{no_org, no_user, normalized};
use super::{
    in_live_org, live, EPHEMERAL, OAUTH_CLIENTS, OAUTH_CLIENT_POLICIES, ORGANIZATIONS, SESSIONS,
    USERS,
};
use crate::db::{db_error, is_duplicate, micros, Db};
use crate::transaction;
use crate::tx::{Tx, TxError};
use crate::unique::Unique;
use crate::value::{date, json, now, stored, uuid, Fields};

const INTERACTION_KIND: &str = "interaction";

fn interaction_id_key(interaction_id: Uuid) -> String {
    format!("{INTERACTION_KIND}:{interaction_id}")
}

/// Unique claim for an organization's slug (lowercased).
pub(super) fn org_slug_value<'a>(slug_lower: &'a [&'a str]) -> Unique<'a> {
    Unique {
        kind: "org_slug",
        value: slug_lower,
    }
}

/// Unique claim for a user's verified canonical E.164 phone number.
pub(super) fn verified_phone_value<'a>(phone: &'a [&'a str]) -> Unique<'a> {
    Unique {
        kind: "verified_phone",
        value: phone,
    }
}

/// Extract deduplicated lowercase `scheme://host[:port]` origins from OAuth
/// client redirect URIs, matching PostgreSQL's `origin_is_registered` prefix
/// semantics (`=`, `/`, `?`).
pub(super) fn redirect_origins_of(redirect_uris: &[String]) -> Vec<String> {
    let mut origins = BTreeSet::new();
    for uri in redirect_uris {
        let lower = uri.to_lowercase();
        let Some(scheme_end) = lower.find("://") else {
            continue;
        };
        let rest = &lower[scheme_end + 3..];
        let end = rest
            .find(['/', '?', '#'])
            .map_or(lower.len(), |idx| scheme_end + 3 + idx);
        let origin = &lower[..end];
        if origin.len() > scheme_end + 3 {
            origins.insert(origin.to_string());
        }
    }
    origins.into_iter().collect()
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct StoredProfile {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    given_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    family_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    middle_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    nickname: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    preferred_username: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    profile: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    picture: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    website: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    gender: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    birthdate: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    zoneinfo: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    locale: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    phone_number: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    phone_number_verified: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    address: Option<Address>,
}

/// The claims of the account in `user`.
pub(super) fn profile_from(user: &Document) -> Result<UserProfile, Error> {
    let email = user.opt_text("email")?;
    let verified = user.flag("email_verified")?;
    let stored_profile: StoredProfile = user.opt_json("profile")?.unwrap_or_default();
    let updated_at = user.opt_at("updated_at")?.or(Some(user.at("created_at")?));
    Ok(UserProfile {
        name: user.opt_text("display_name")?,
        email_verified: email.is_some().then_some(verified),
        email,
        updated_at,
        given_name: stored_profile.given_name,
        family_name: stored_profile.family_name,
        middle_name: stored_profile.middle_name,
        nickname: stored_profile.nickname,
        preferred_username: stored_profile.preferred_username,
        profile: stored_profile.profile,
        picture: stored_profile.picture,
        website: stored_profile.website,
        gender: stored_profile.gender,
        birthdate: stored_profile.birthdate,
        zoneinfo: stored_profile.zoneinfo,
        locale: stored_profile.locale,
        phone_number: stored_profile.phone_number,
        phone_number_verified: stored_profile.phone_number_verified,
        address: stored_profile.address,
    })
}

/// Write a client's policy inside an existing transaction (used by the
/// Keycloak importer after creating or updating the OAuth client).
pub(super) async fn put_client_policy_in_tx(
    tx: &mut Tx,
    org_id: Uuid,
    client_id: &str,
    policy: &StoredClientPolicy,
    updated_by: Option<Uuid>,
) -> Result<(), TxError> {
    let lifetimes = json(&policy.lifetimes)?;
    let document = doc! {
        "_id": client_id,
        "org_id": uuid(org_id),
        "standalone": false,
        "first_party": policy.first_party,
        "require_pkce": policy.require_pkce,
        "all_organizations": policy.all_organizations,
        "headless_login_uri": &policy.headless_login_uri,
        "headless_origins": &policy.headless_origins,
        "fapi_profile": &policy.fapi_profile,
        "web_origins": &policy.web_origins,
        "lifetimes": &lifetimes,
        "updated_at": micros(now()),
        "updated_by": updated_by.map(uuid),
    };
    tx.put(OAUTH_CLIENT_POLICIES, client_id, document).await
}

#[derive(Clone, Debug)]
pub struct FirestoreOidcStore {
    db: Db,
}

impl FirestoreOidcStore {
    pub fn new(db: Db) -> Self {
        Self { db }
    }
}

#[async_trait]
impl OidcStore for FirestoreOidcStore {
    #[tracing::instrument(skip(self), fields(%session_id))]
    async fn set_session_authentication(
        &self,
        session_id: Uuid,
        auth_time: DateTime<Utc>,
        amr: &[String],
    ) -> Result<(), Error> {
        let update = doc! {
            "$set": {
                "auth_time": micros(stored(auth_time)),
                "amr": amr,
            }
        };
        self.db
            .collection::<Document>(SESSIONS)
            .update_one(doc! { "_id": uuid(session_id) }, update)
            .await
            .map_err(db_error)?;
        Ok(())
    }

    #[tracing::instrument(skip(self), fields(%session_id))]
    async fn session_authentication(
        &self,
        session_id: Uuid,
    ) -> Result<Option<SessionAuthentication>, Error> {
        let found: Option<Document> = self.db.authorizing_read(SESSIONS, uuid(session_id)).await?;
        let Some(session) = live(&self.db, found).await? else {
            return Ok(None);
        };
        let auth_time = match session.opt_at("auth_time")? {
            Some(at) => at,
            None => session.at("created_at")?,
        };
        let amr = match session.opt("amr", |value| {
            value
                .as_array()?
                .iter()
                .map(|item| item.as_str().map(str::to_string))
                .collect::<Option<Vec<_>>>()
        })? {
            Some(amr) => amr,
            None => vec!["pwd".to_string()],
        };
        Ok(Some(SessionAuthentication { auth_time, amr }))
    }

    #[tracing::instrument(skip(self), fields(%user_id))]
    async fn user_profile(&self, user_id: Uuid) -> Result<Option<UserProfile>, Error> {
        let Some(user): Option<Document> = self.db.authorizing_read(USERS, uuid(user_id)).await?
        else {
            return Ok(None);
        };
        profile_from(&user).map(Some)
    }

    #[tracing::instrument(skip(self, profile), fields(%user_id))]
    async fn set_user_profile(&self, user_id: Uuid, profile: &UserProfile) -> Result<(), Error> {
        let new_verified_phone = canonical_verified_phone(
            profile.phone_number.as_deref(),
            profile.phone_number_verified,
        )?;
        let stored_profile = StoredProfile {
            given_name: profile.given_name.clone(),
            family_name: profile.family_name.clone(),
            middle_name: profile.middle_name.clone(),
            nickname: profile.nickname.clone(),
            preferred_username: profile.preferred_username.clone(),
            profile: profile.profile.clone(),
            picture: profile.picture.clone(),
            website: profile.website.clone(),
            gender: profile.gender.clone(),
            birthdate: profile.birthdate.clone(),
            zoneinfo: profile.zoneinfo.clone(),
            locale: profile.locale.clone(),
            phone_number: new_verified_phone
                .clone()
                .or_else(|| profile.phone_number.clone()),
            phone_number_verified: profile.phone_number_verified,
            address: profile.address.clone(),
        };
        let profile_json = json(&stored_profile)?;
        let owner = user_id.to_string();
        transaction!(&self.db, |tx| {
            let Some(user) = tx.find(USERS, doc! { "_id": uuid(user_id) }).await? else {
                return Err(no_user(user_id).into());
            };
            let old_phone = user.opt_text("verified_phone_number")?;
            if old_phone != new_verified_phone {
                if let Some(old) = &old_phone {
                    verified_phone_value(&[old]).release(tx, &owner).await?;
                }
                if let Some(new) = &new_verified_phone {
                    let taken = || {
                        Error::Conflict(
                            "this phone number is already verified on another account".to_string(),
                        )
                    };
                    verified_phone_value(&[new])
                        .claim(tx, &owner, taken)
                        .await?;
                }
            }
            let update = doc! {
                "$set": {
                    "profile": &profile_json,
                    "display_name": &profile.name,
                    "verified_phone_number": &new_verified_phone,
                    "updated_at": micros(now()),
                },
                "$inc": { "rev": 1_i64 },
            };
            tx.update(USERS, uuid(user_id), update).await?;
            Ok(())
        })
    }

    #[tracing::instrument(skip(self, phone_number))]
    async fn user_by_verified_phone(&self, phone_number: &str) -> Result<Option<Uuid>, Error> {
        let Ok(canon) = normalize_e164(phone_number) else {
            return Ok(None);
        };
        let value = [canon.as_str()];
        let found = verified_phone_value(&value)
            .find(&self.db, USERS, |user| {
                Ok(user.opt_text("verified_phone_number")?.as_deref() == Some(canon.as_str()))
            })
            .await?;
        match found {
            Some(user) => user.uuid("_id").map(Some),
            None => Ok(None),
        }
    }

    #[tracing::instrument(skip(self), fields(%user_id, verified))]
    async fn set_email_verified(&self, user_id: Uuid, verified: bool) -> Result<(), Error> {
        // Without an email there is nothing to verify and nothing changes.
        let filter = if verified {
            doc! { "_id": uuid(user_id), "email": { "$ne": Bson::Null } }
        } else {
            doc! { "_id": uuid(user_id) }
        };
        let update = doc! {
            "$set": { "email_verified": verified },
            "$inc": { "rev": 1_i64 },
        };
        self.db
            .collection::<Document>(USERS)
            .update_one(filter, update)
            .await
            .map_err(db_error)?;
        Ok(())
    }

    #[tracing::instrument(skip(self, address), fields(%user_id))]
    async fn verify_email(&self, user_id: Uuid, address: &str) -> Result<bool, Error> {
        let wanted = normalized(address);
        transaction!(&self.db, |tx| {
            let Some(user) = tx.find(USERS, doc! { "_id": uuid(user_id) }).await? else {
                return Ok(false);
            };
            let current = user.opt_text("email")?.map(|email| normalized(&email));
            if current.as_deref() != Some(wanted.as_str()) {
                return Ok(false);
            }
            tx.update(
                USERS,
                uuid(user_id),
                doc! {
                    "$set": { "email_verified": true },
                    "$inc": { "rev": 1_i64 },
                },
            )
            .await
        })
    }

    #[tracing::instrument(skip(self))]
    async fn organization_by_slug(&self, slug: &str) -> Result<Option<(Uuid, String)>, Error> {
        let wanted = slug.to_lowercase();
        let value = [wanted.as_str()];
        let found = org_slug_value(&value)
            .find(&self.db, ORGANIZATIONS, |org| {
                Ok(org.opt_text("slug")?.as_deref().map(str::to_lowercase) == Some(wanted.clone()))
            })
            .await?;
        match found {
            Some(org) => Ok(Some((org.uuid("_id")?, org.text("slug")?))),
            None => Ok(None),
        }
    }

    #[tracing::instrument(skip(self), fields(%org_id))]
    async fn set_organization_slug(&self, org_id: Uuid, slug: Option<&str>) -> Result<(), Error> {
        let owner = org_id.to_string();
        let new_key = slug.map(str::to_lowercase);
        transaction!(&self.db, |tx| {
            let Some(org) = tx.find(ORGANIZATIONS, doc! { "_id": uuid(org_id) }).await? else {
                return Err(no_org(org_id).into());
            };
            let old_key = org.opt_text("slug")?.map(|s| s.to_lowercase());
            if old_key != new_key {
                if let Some(old) = &old_key {
                    org_slug_value(&[old]).release(tx, &owner).await?;
                }
                if let Some(new) = &new_key {
                    let taken =
                        || Error::invalid("slug", "another organization already uses this slug");
                    org_slug_value(&[new]).claim(tx, &owner, taken).await?;
                }
            }
            let update = doc! {
                "$set": { "slug": slug },
                "$inc": { "rev": 1_i64 },
            };
            tx.update(ORGANIZATIONS, uuid(org_id), update).await?;
            Ok(())
        })
    }

    #[tracing::instrument(skip(self), fields(%org_id))]
    async fn organization_slug(&self, org_id: Uuid) -> Result<Option<String>, Error> {
        let found: Option<Document> = self
            .db
            .authorizing_read(ORGANIZATIONS, uuid(org_id))
            .await?;
        found
            .map(|org| org.opt_text("slug"))
            .transpose()
            .map(Option::flatten)
    }

    #[tracing::instrument(skip(self))]
    async fn client_policy(&self, client_id: &str) -> Result<StoredClientPolicy, Error> {
        let Some(document): Option<Document> = self
            .db
            .authorizing_read(OAUTH_CLIENT_POLICIES, client_id)
            .await?
        else {
            return Ok(StoredClientPolicy::default());
        };
        let client: Option<Document> = self.db.authorizing_read(OAUTH_CLIENTS, client_id).await?;
        match client {
            Some(client) => {
                let Some(client) = in_live_org(&self.db, Some(client)).await? else {
                    return Ok(StoredClientPolicy::default());
                };
                if !policy_matches_live_client(&document, &client)? {
                    return Ok(StoredClientPolicy::default());
                }
            }
            None => {
                if !policy_is_valid_standalone(client_id, &document)? {
                    return Ok(StoredClientPolicy::default());
                }
            }
        }
        Ok(StoredClientPolicy {
            first_party: document.flag("first_party")?,
            require_pkce: document.flag("require_pkce")?,
            all_organizations: document.flag("all_organizations")?,
            headless_login_uri: document.opt_text("headless_login_uri")?,
            headless_origins: document.texts("headless_origins")?,
            fapi_profile: document.opt_text("fapi_profile")?,
            web_origins: document.texts("web_origins")?,
            lifetimes: document.opt_json("lifetimes")?.unwrap_or_default(),
        })
    }

    #[tracing::instrument(skip(self, policy))]
    async fn set_client_policy(
        &self,
        client_id: &str,
        policy: &StoredClientPolicy,
        updated_by: Option<Uuid>,
    ) -> Result<(), Error> {
        let lifetimes = json(&policy.lifetimes)?;
        transaction!(&self.db, |tx| {
            let client = tx.find(OAUTH_CLIENTS, doc! { "_id": client_id }).await?;
            let existing = tx
                .find(OAUTH_CLIENT_POLICIES, doc! { "_id": client_id })
                .await?;
            let (org_id, standalone) = match client {
                Some(client) => {
                    let org_id = client.uuid("org_id")?;
                    if !tx.touch(ORGANIZATIONS, uuid(org_id)).await?
                        || !tx.touch(OAUTH_CLIENTS, client_id).await?
                    {
                        return Err(Error::not_found("OAuth client", client_id).into());
                    }
                    (Some(org_id), false)
                }
                None => {
                    // Registered `wsc_...` client IDs and recently deleted clients
                    // must never become standalone policies when a write races with
                    // client or organization deletion.
                    let deleted = tx
                        .find(EPHEMERAL, doc! { "_id": deleted_client_key(client_id) })
                        .await?
                        .map(|marker| marker.text("kind"))
                        .transpose()?;
                    if looks_like_client_id(client_id)
                        || deleted.as_deref() == Some("deleted_client")
                    {
                        return Err(Error::not_found("OAuth client", client_id).into());
                    }
                    if let Some(existing) = &existing {
                        if !policy_is_valid_standalone(client_id, existing)? {
                            return Err(Error::not_found("OAuth client", client_id).into());
                        }
                    }
                    (None, true)
                }
            };
            let document = doc! {
                "_id": client_id,
                "org_id": org_id.map(uuid),
                "standalone": standalone,
                "first_party": policy.first_party,
                "require_pkce": policy.require_pkce,
                "all_organizations": policy.all_organizations,
                "headless_login_uri": &policy.headless_login_uri,
                "headless_origins": &policy.headless_origins,
                "fapi_profile": &policy.fapi_profile,
                "web_origins": &policy.web_origins,
                "lifetimes": &lifetimes,
                "updated_at": micros(now()),
                "updated_by": updated_by.map(uuid),
            };
            tx.put(OAUTH_CLIENT_POLICIES, client_id, document).await
        })
    }

    #[tracing::instrument(skip(self))]
    async fn origin_is_registered(&self, origin: &str) -> Result<bool, Error> {
        // 1. Check client policy web_origins (indexed exact match), verifying
        // policy + parent client/organization liveness with linearizable reads.
        let mut policies = self
            .db
            .collection::<Document>(OAUTH_CLIENT_POLICIES)
            .find(doc! { "web_origins": origin })
            .projection(doc! { "_id": 1 })
            .await
            .map_err(db_error)?;
        while let Some(found) = policies.try_next().await.map_err(db_error)? {
            let client_id = found.text("_id")?;
            let Some(policy): Option<Document> = self
                .db
                .authorizing_read(OAUTH_CLIENT_POLICIES, &client_id)
                .await?
            else {
                continue;
            };
            if !policy.texts("web_origins")?.iter().any(|o| o == origin) {
                continue;
            }
            let client: Option<Document> =
                self.db.authorizing_read(OAUTH_CLIENTS, &client_id).await?;
            match client {
                Some(client) => {
                    if let Some(client) = in_live_org(&self.db, Some(client)).await? {
                        if policy_matches_live_client(&policy, &client)? {
                            return Ok(true);
                        }
                    }
                }
                None => {
                    if policy_is_valid_standalone(&client_id, &policy)? {
                        return Ok(true);
                    }
                }
            }
        }
        // 2. Check OAuth client redirect_origins (indexed lowercase match),
        // skipping clients whose organization has already been deleted.
        let wanted = origin.to_lowercase();
        let mut cursor = self
            .db
            .collection::<Document>(OAUTH_CLIENTS)
            .find(doc! { "redirect_origins": &wanted })
            .projection(doc! { "_id": 1, "org_id": 1 })
            .await
            .map_err(db_error)?;
        while let Some(client) = cursor.try_next().await.map_err(db_error)? {
            if in_live_org(&self.db, Some(client)).await?.is_some() {
                return Ok(true);
            }
        }
        Ok(false)
    }

    #[tracing::instrument(skip(self))]
    async fn delete_client_policy(&self, client_id: &str) -> Result<(), Error> {
        self.db
            .collection::<Document>(OAUTH_CLIENT_POLICIES)
            .delete_one(doc! { "_id": client_id })
            .await
            .map_err(db_error)?;
        Ok(())
    }

    #[tracing::instrument(skip(self, browser_hash, state), fields(%interaction_id))]
    async fn create_interaction(
        &self,
        interaction_id: Uuid,
        browser_hash: &str,
        client_id: &str,
        state: &serde_json::Value,
        expires_at: DateTime<Utc>,
    ) -> Result<(), Error> {
        let created_at = now();
        let exp = stored(expires_at);
        let document = doc! {
            "_id": interaction_id_key(interaction_id),
            "kind": INTERACTION_KIND,
            "interaction_id": uuid(interaction_id),
            "browser_hash": browser_hash,
            "client_id": client_id,
            "state": json(state)?,
            "created_at": micros(created_at),
            "expires_at": micros(exp),
            "completed_at": Bson::Null,
            "ttl": date(exp),
        };
        match self
            .db
            .collection::<Document>(EPHEMERAL)
            .insert_one(document)
            .await
        {
            Ok(_) => Ok(()),
            Err(e) if is_duplicate(&e) => {
                Err(Error::Database("the interaction id is taken".into()))
            }
            Err(e) => Err(db_error(e)),
        }
    }

    #[tracing::instrument(skip(self, browser_hash), fields(%interaction_id))]
    async fn open_interaction(
        &self,
        interaction_id: Uuid,
        browser_hash: Option<&str>,
        now: DateTime<Utc>,
    ) -> Result<Option<InteractionRow>, Error> {
        let key = interaction_id_key(interaction_id);
        let Some(doc): Option<Document> = self.db.authorizing_read(EPHEMERAL, key).await? else {
            return Ok(None);
        };
        if doc.text("kind")? != INTERACTION_KIND {
            return Ok(None);
        }
        if doc.opt_at("completed_at")?.is_some() || doc.at("expires_at")? <= now {
            return Ok(None);
        }
        if let Some(expected) = browser_hash {
            if !constant_time_eq(doc.text("browser_hash")?.as_bytes(), expected.as_bytes()) {
                return Ok(None);
            }
        }
        Ok(Some(InteractionRow {
            interaction_id: doc.uuid("interaction_id")?,
            client_id: doc.text("client_id")?,
            state: doc.json("state")?,
            created_at: doc.at("created_at")?,
            expires_at: doc.at("expires_at")?,
            completed_at: None,
        }))
    }

    #[tracing::instrument(skip(self, state), fields(%interaction_id))]
    async fn update_interaction(
        &self,
        interaction_id: Uuid,
        state: &serde_json::Value,
    ) -> Result<bool, Error> {
        let filter = doc! {
            "_id": interaction_id_key(interaction_id),
            "kind": INTERACTION_KIND,
            "completed_at": Bson::Null,
        };
        let update = doc! { "$set": { "state": json(state)? } };
        let result = self
            .db
            .collection::<Document>(EPHEMERAL)
            .update_one(filter, update)
            .await
            .map_err(db_error)?;
        Ok(result.matched_count == 1)
    }

    #[tracing::instrument(skip(self), fields(%interaction_id))]
    async fn complete_interaction(
        &self,
        interaction_id: Uuid,
        now: DateTime<Utc>,
    ) -> Result<bool, Error> {
        let filter = doc! {
            "_id": interaction_id_key(interaction_id),
            "kind": INTERACTION_KIND,
            "completed_at": Bson::Null,
            "expires_at": { "$gt": micros(now) },
        };
        let update = doc! { "$set": { "completed_at": micros(now) } };
        let result = self
            .db
            .collection::<Document>(EPHEMERAL)
            .update_one(filter, update)
            .await
            .map_err(db_error)?;
        Ok(result.matched_count == 1)
    }

    #[tracing::instrument(skip(self))]
    async fn purge_interactions(&self, before: DateTime<Utc>) -> Result<u64, Error> {
        let expired = doc! {
            "kind": INTERACTION_KIND,
            "ttl": { "$lte": date(before) },
            "expires_at": { "$lt": micros(before) },
        };
        let deleted = self
            .db
            .collection::<Document>(EPHEMERAL)
            .delete_many(expired)
            .await
            .map_err(db_error)?;
        Ok(deleted.deleted_count)
    }
}

/// Whether `client_id` is an inherently standalone identifier (first-party
/// session client or metadata-document URL) so existing policies written
/// without the `standalone` field keep working.
fn is_legacy_standalone_id(client_id: &str) -> bool {
    client_id == FIRST_PARTY_CLIENT_ID || is_metadata_document_client_id(client_id)
}

/// Whether a policy document without a backing `oauth_clients` row is valid.
fn policy_is_valid_standalone(client_id: &str, policy: &Document) -> Result<bool, Error> {
    if looks_like_client_id(client_id) || policy.opt_uuid("org_id")?.is_some() {
        return Ok(false);
    }
    match policy.opt("standalone", Bson::as_bool)? {
        Some(true) => Ok(true),
        Some(false) => Ok(false),
        None => Ok(is_legacy_standalone_id(client_id)),
    }
}

/// Whether the policy of `client_id` is in force, given its `oauth_clients`
/// document, if it has one.
pub(super) fn policy_applies(
    client_id: &str,
    policy: &Document,
    client: Option<&Document>,
) -> Result<bool, Error> {
    match client {
        Some(client) => policy_matches_live_client(policy, client),
        None => policy_is_valid_standalone(client_id, policy),
    }
}

/// Whether a policy document applies to a live `oauth_clients` document.
/// Standalone policies never apply to organization-owned clients, and an
/// organization-scoped policy only applies to its own organization.
fn policy_matches_live_client(policy: &Document, client: &Document) -> Result<bool, Error> {
    if policy.opt("standalone", Bson::as_bool)? == Some(true) {
        return Ok(false);
    }
    if let Some(policy_org) = policy.opt_uuid("org_id")? {
        return Ok(client.uuid("org_id")? == policy_org);
    }
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redirect_origins_extracts_lowercase_origins_without_paths_or_queries() {
        let uris = vec![
            "HTTPS://App.Example.Test:8443/callback?x=1".into(),
            "https://app.example.test:8443/other".into(),
            "http://localhost:3000?code=1".into(),
            "https://bare.example.test".into(),
            "not-a-uri".into(),
        ];
        assert_eq!(
            redirect_origins_of(&uris),
            vec![
                "http://localhost:3000",
                "https://app.example.test:8443",
                "https://bare.example.test",
            ]
        );
    }
}
