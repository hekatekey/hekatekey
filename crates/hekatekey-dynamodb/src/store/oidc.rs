//! OpenID Provider storage (`OidcStore`): session authentication context,
//! user profiles, organization slugs, client policies, CORS origin lookups,
//! and hosted-page interactions.

use std::collections::BTreeSet;

use async_trait::async_trait;
use chrono::{DateTime, Duration, Utc};
use hekatekey_core::Error;
use hekatekey_identity::authorization::constant_time_eq;
use hekatekey_identity::oidc::{Address, UserProfile};
use hekatekey_identity::otp_channel::{canonical_verified_phone, normalize_e164};
use hekatekey_identity::storage::{
    InteractionRow, OidcStore, SessionAuthentication, StoredClientPolicy,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use uuid::Uuid;

use super::oauth_client::{client_key, policy_key};
use super::org::normalized;
use super::session::session_key;
use super::{
    change_once, in_live_org, live, lost_race, now, opt_from_json, org_key, put_once, to_json,
    user_key, MAX_RACES,
};
use crate::item::Item;
use crate::key::{hashed, Key};
use crate::tx::{backoff, Expr, Tx};
use crate::unique::Unique;

store! {
    /// OpenID Provider storage.
    DynamoOidcStore
}

fn interaction_key(interaction_id: Uuid) -> Key {
    Key::meta(format!("INTERACTION#{interaction_id}"))
}

fn slug_sentinel<'a>(lower: &'a [&'a str]) -> Unique<'a> {
    Unique {
        kind: "ORG_SLUG",
        value: lower,
    }
}

pub(crate) fn phone_sentinel<'a>(phone: &'a [&'a str]) -> Unique<'a> {
    Unique {
        kind: "VERIFIED_PHONE",
        value: phone,
    }
}

pub(crate) fn origin_key(origin_lower: &str, client_id: &str) -> Key {
    Key::new(
        format!("ORIGIN#{}", hashed(&[origin_lower])),
        format!("CLIENT#{}", hashed(&[client_id])),
    )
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

fn redirect_origins_of(redirect_uris: &[String]) -> BTreeSet<String> {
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
    origins
}

fn profile_from(user: &Item) -> Result<UserProfile, Error> {
    let email = user.opt_str("email")?.map(str::to_string);
    let verified = user.flag("email_verified")?;
    let stored: StoredProfile = opt_from_json(user, "profile")?.unwrap_or_default();
    let updated_at = user
        .opt_time("updated_at")?
        .or(Some(user.time("created_at")?));
    Ok(UserProfile {
        name: user.opt_str("display_name")?.map(str::to_string),
        email_verified: email.is_some().then_some(verified),
        email,
        updated_at,
        given_name: stored.given_name,
        family_name: stored.family_name,
        middle_name: stored.middle_name,
        nickname: stored.nickname,
        preferred_username: stored.preferred_username,
        profile: stored.profile,
        picture: stored.picture,
        website: stored.website,
        gender: stored.gender,
        birthdate: stored.birthdate,
        zoneinfo: stored.zoneinfo,
        locale: stored.locale,
        phone_number: stored.phone_number,
        phone_number_verified: stored.phone_number_verified,
        address: stored.address,
    })
}

fn policy_from(item: &Item) -> Result<StoredClientPolicy, Error> {
    let web_origins: Vec<String> = opt_from_json(item, "web_origins")?.unwrap_or_default();
    let headless_origins: Vec<String> =
        opt_from_json(item, "headless_origins")?.unwrap_or_default();
    let lifetimes = opt_from_json(item, "lifetimes")?.unwrap_or_default();
    Ok(StoredClientPolicy {
        first_party: item.flag("first_party")?,
        require_pkce: item.opt_bool("require_pkce")?.unwrap_or(true),
        all_organizations: item.flag("all_organizations")?,
        headless_login_uri: item.opt_str("headless_login_uri")?.map(str::to_string),
        headless_origins,
        fapi_profile: item.opt_str("fapi_profile")?.map(str::to_string),
        web_origins,
        lifetimes,
    })
}

fn interaction_from(item: &Item) -> Result<InteractionRow, Error> {
    Ok(InteractionRow {
        interaction_id: item.uuid("interaction_id")?,
        client_id: item.str("client_id")?.to_string(),
        state: item.json("state")?,
        created_at: item.time("created_at")?,
        expires_at: item.time("expires_at")?,
        completed_at: item.opt_time("completed_at")?,
    })
}

#[async_trait]
impl OidcStore for DynamoOidcStore {
    async fn set_session_authentication(
        &self,
        session_id: Uuid,
        auth_time: DateTime<Utc>,
        amr: &[String],
    ) -> Result<(), Error> {
        let update = Expr::new("SET auth_time = :at, amr = :amr")
            .value(":at", auth_time)
            .value(":amr", amr);
        self.table
            .update(session_key(session_id), update, Some(Expr::exists()))
            .await?;
        Ok(())
    }

    async fn session_authentication(
        &self,
        session_id: Uuid,
    ) -> Result<Option<SessionAuthentication>, Error> {
        let Some(item) = self.table.get(session_key(session_id)).await? else {
            return Ok(None);
        };
        let auth_time = match item.opt_time("auth_time")? {
            Some(at) => at,
            None => item.time("created_at")?,
        };
        let amr = item.strings("amr")?;
        let amr = if amr.is_empty() && item.opt_time("auth_time")?.is_none() {
            vec!["pwd".to_string()]
        } else {
            amr
        };
        Ok(Some(SessionAuthentication { auth_time, amr }))
    }

    async fn user_profile(&self, user_id: Uuid) -> Result<Option<UserProfile>, Error> {
        let Some(user) = self.table.get(user_key(user_id)).await? else {
            return Ok(None);
        };
        profile_from(&user).map(Some)
    }

    async fn set_user_profile(&self, user_id: Uuid, profile: &UserProfile) -> Result<(), Error> {
        let new_verified_phone = canonical_verified_phone(
            profile.phone_number.as_deref(),
            profile.phone_number_verified,
        )?;
        let stored = StoredProfile {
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
        let profile_json = to_json(&stored)?;
        let owner = user_id.to_string();

        for attempt in 0..MAX_RACES {
            let Some(user) = self.table.get(user_key(user_id)).await? else {
                return Err(Error::not_found("User", owner));
            };
            let old_verified_phone = user.opt_str("verified_phone_number")?.map(str::to_string);

            let mut set_parts = vec!["#profile = :profile", "updated_at = :now", "v = v + :one"];
            let mut remove_parts = Vec::new();
            if profile.name.is_some() {
                set_parts.push("display_name = :name");
            } else {
                remove_parts.push("display_name");
            }
            if new_verified_phone.is_some() {
                set_parts.push("verified_phone_number = :vphone");
            } else {
                remove_parts.push("verified_phone_number");
            }
            let expr_text = if remove_parts.is_empty() {
                format!("SET {}", set_parts.join(", "))
            } else {
                format!(
                    "SET {} REMOVE {}",
                    set_parts.join(", "),
                    remove_parts.join(", ")
                )
            };
            let mut update = Expr::new(&expr_text)
                .name("#profile", "profile")
                .value(":profile", &profile_json)
                .value(":now", now())
                .value(":one", 1);
            if let Some(name) = &profile.name {
                update = update.value(":name", name.as_str());
            }
            if let Some(phone) = new_verified_phone.as_deref() {
                update = update.value(":vphone", phone);
            }

            let mut tx = Tx::new();
            let mut claim = None;
            if old_verified_phone.as_deref() != new_verified_phone.as_deref() {
                if let Some(old) = old_verified_phone.as_deref() {
                    phone_sentinel(&[old]).release(&self.table, &mut tx, &owner);
                }
                if let Some(new) = new_verified_phone.as_deref() {
                    claim = Some(phone_sentinel(&[new]).claim(&self.table, &mut tx, &owner));
                }
            }
            let cond = Expr::at_revision(user.revision()?);
            let put = tx.update(&self.table, user_key(user_id), update, Some(cond));

            match self.table.commit(tx).await {
                Ok(()) => return Ok(()),
                Err(e) if claim.is_some_and(|idx| e.failed_at(idx)) => {
                    return Err(Error::Conflict(
                        "this phone number is already verified on another account".to_string(),
                    ));
                }
                Err(e) if e.failed_at(put) => backoff(attempt).await,
                Err(e) => return Err(e.unexpected("set user profile")),
            }
        }
        Err(lost_race("set_user_profile"))
    }

    async fn user_by_verified_phone(&self, phone_number: &str) -> Result<Option<Uuid>, Error> {
        let Ok(canon) = normalize_e164(phone_number) else {
            return Ok(None);
        };
        let Some(owner) = phone_sentinel(&[canon.as_str()]).owner(&self.table).await? else {
            return Ok(None);
        };
        let user_id = Uuid::parse_str(&owner)
            .map_err(|_| Error::Database("a verified phone owner is not a uuid".to_string()))?;
        if self.table.get(user_key(user_id)).await?.is_none() {
            return Ok(None);
        }
        Ok(Some(user_id))
    }

    async fn set_email_verified(&self, user_id: Uuid, verified: bool) -> Result<(), Error> {
        let cond = if verified {
            Expr::exists().and("attribute_exists(email)")
        } else {
            Expr::exists()
        };
        let update = Expr::new("SET email_verified = :verified, v = v + :one")
            .value(":verified", verified)
            .value(":one", 1);
        self.table
            .update(user_key(user_id), update, Some(cond))
            .await?;
        Ok(())
    }

    async fn verify_email(&self, user_id: Uuid, address: &str) -> Result<bool, Error> {
        let wanted = normalized(address);
        for attempt in 0..MAX_RACES {
            let Some(user) = self.table.get(user_key(user_id)).await? else {
                return Ok(false);
            };
            let current = user.opt_str("email")?.map(normalized);
            if current.as_deref() != Some(wanted.as_str()) {
                return Ok(false);
            }
            let update = Expr::new("SET email_verified = :yes, v = v + :one")
                .value(":yes", true)
                .value(":one", 1);
            let cond = Expr::at_revision(user.revision()?);
            if self
                .table
                .update(user_key(user_id), update, Some(cond))
                .await?
                .is_some()
            {
                return Ok(true);
            }
            backoff(attempt).await;
        }
        Err(lost_race("verify_email"))
    }

    async fn organization_by_slug(&self, slug: &str) -> Result<Option<(Uuid, String)>, Error> {
        let lower = slug.to_lowercase();
        let Some(owner) = slug_sentinel(&[&lower]).owner(&self.table).await? else {
            return Ok(None);
        };
        let org_id = Uuid::parse_str(&owner)
            .map_err(|_| Error::Database("an org slug owner is not a uuid".to_string()))?;
        let Some(org) = live(self.table.get(org_key(org_id)).await?)? else {
            return Ok(None);
        };
        let stored = org
            .opt_str("slug")?
            .map(str::to_string)
            .unwrap_or_else(|| slug.to_string());
        Ok(Some((org_id, stored)))
    }

    async fn set_organization_slug(&self, org_id: Uuid, slug: Option<&str>) -> Result<(), Error> {
        let owner = org_id.to_string();
        for attempt in 0..MAX_RACES {
            let Some(org) = live(self.table.get(org_key(org_id)).await?)? else {
                return Err(Error::not_found("Organization", owner));
            };
            let old_slug = org.opt_str("slug")?.map(str::to_string);
            let old_lower = old_slug.as_deref().map(str::to_lowercase);
            let new_lower = slug.map(str::to_lowercase);

            let mut tx = Tx::new();
            let mut claim = None;
            if old_lower != new_lower {
                if let Some(old) = &old_lower {
                    slug_sentinel(&[old]).release(&self.table, &mut tx, &owner);
                }
                if let Some(new) = &new_lower {
                    claim = Some(slug_sentinel(&[new]).claim(&self.table, &mut tx, &owner));
                }
            }
            let update = match slug {
                Some(slug) => Expr::new("SET slug = :slug, v = v + :one")
                    .value(":slug", slug)
                    .value(":one", 1),
                None => Expr::new("SET v = v + :one REMOVE slug").value(":one", 1),
            };
            let cond = Expr::live().and(&Expr::at_revision(org.revision()?).text);
            let cond = cond.value(":at_revision", org.revision()?);
            let put = tx.update(&self.table, org_key(org_id), update, Some(cond));

            match self.table.commit(tx).await {
                Ok(()) => return Ok(()),
                Err(e) if claim.is_some_and(|idx| e.failed_at(idx)) => {
                    return Err(Error::invalid(
                        "slug",
                        "this organization slug is already taken",
                    ));
                }
                Err(e) if e.failed_at(put) => backoff(attempt).await,
                Err(e) => return Err(e.unexpected("set organization slug")),
            }
        }
        Err(lost_race("set_organization_slug"))
    }

    async fn organization_slug(&self, org_id: Uuid) -> Result<Option<String>, Error> {
        let Some(org) = live(self.table.get(org_key(org_id)).await?)? else {
            return Ok(None);
        };
        Ok(org.opt_str("slug")?.map(str::to_string))
    }

    async fn client_policy(&self, client_id: &str) -> Result<StoredClientPolicy, Error> {
        match self.table.get(policy_key(client_id)).await? {
            Some(item) => policy_from(&item),
            None => Ok(StoredClientPolicy::default()),
        }
    }

    async fn set_client_policy(
        &self,
        client_id: &str,
        policy: &StoredClientPolicy,
        updated_by: Option<Uuid>,
    ) -> Result<(), Error> {
        let old = self.table.get(policy_key(client_id)).await?;
        let old_origins: BTreeSet<String> = old
            .as_ref()
            .and_then(|item| {
                opt_from_json::<Vec<String>>(item, "web_origins")
                    .ok()
                    .flatten()
            })
            .unwrap_or_default()
            .into_iter()
            .map(|o| o.to_lowercase())
            .collect();
        let new_origins: BTreeSet<String> = policy
            .web_origins
            .iter()
            .map(|o| o.to_lowercase())
            .collect();

        let item = Item::new(policy_key(client_id), "oauth_client_policy")
            .with("client_id", client_id)
            .with("first_party", policy.first_party)
            .with("require_pkce", policy.require_pkce)
            .with("all_organizations", policy.all_organizations)
            .with_opt("headless_login_uri", policy.headless_login_uri.as_deref())
            .with("headless_origins", &to_json(&policy.headless_origins)?)
            .with_opt("fapi_profile", policy.fapi_profile.as_deref())
            .with("web_origins", &to_json(&policy.web_origins)?)
            .with("lifetimes", &to_json(&policy.lifetimes)?)
            .with("updated_at", now())
            .with_opt("updated_by", updated_by);

        self.table.put(item, None).await?;

        let removed: Vec<Key> = old_origins
            .difference(&new_origins)
            .map(|o| origin_key(o, client_id))
            .collect();
        if !removed.is_empty() {
            self.table.delete_many(&removed).await?;
        }
        for origin in new_origins.difference(&old_origins) {
            let ptr = Item::new(origin_key(origin, client_id), "origin_pointer")
                .with("origin", origin.as_str())
                .with("client_id", client_id);
            self.table.put(ptr, None).await?;
        }
        Ok(())
    }

    async fn origin_is_registered(&self, origin: &str) -> Result<bool, Error> {
        let lower = origin.to_lowercase();
        let pointers = self
            .table
            .query(&format!("ORIGIN#{}", hashed(&[&lower])), "CLIENT#")
            .await?;
        if !pointers.is_empty() {
            return Ok(true);
        }
        // Also check redirect URIs of registered clients across live organizations.
        let orgs = self.table.query("ORGANIZATIONS", "").await?;
        for org_ptr in orgs {
            let org_id = org_ptr.uuid("org_id")?;
            let client_ptrs = self.table.query(&super::org_pk(org_id), "CLIENT#").await?;
            let keys: Vec<Key> = client_ptrs
                .iter()
                .map(|p| Ok(client_key(p.str("client_id")?)))
                .collect::<Result<_, Error>>()?;
            for item in self.table.get_many(&keys).await?.into_iter().flatten() {
                if in_live_org(&self.table, Some(item.clone()))
                    .await?
                    .is_none()
                {
                    continue;
                }
                let metadata: hekatekey_identity::oauth_client::ClientMetadata =
                    super::from_json(&item, "metadata")?;
                if redirect_origins_of(&metadata.redirect_uris).contains(&lower) {
                    return Ok(true);
                }
            }
        }
        Ok(false)
    }

    async fn delete_client_policy(&self, client_id: &str) -> Result<(), Error> {
        if let Some(existing) = self.table.get(policy_key(client_id)).await? {
            let origins: Vec<String> = opt_from_json(&existing, "web_origins")?.unwrap_or_default();
            let mut keys: Vec<Key> = origins
                .iter()
                .map(|o| origin_key(&o.to_lowercase(), client_id))
                .collect();
            keys.push(policy_key(client_id));
            self.table.delete_many(&keys).await?;
        }
        Ok(())
    }

    async fn create_interaction(
        &self,
        interaction_id: Uuid,
        browser_hash: &str,
        client_id: &str,
        state: &Value,
        expires_at: DateTime<Utc>,
    ) -> Result<(), Error> {
        let item = Item::new(interaction_key(interaction_id), "interaction")
            .with("interaction_id", interaction_id)
            .with("browser_hash", browser_hash)
            .with("client_id", client_id)
            .with("state", state)
            .with("created_at", now())
            .with("expires_at", expires_at)
            .with_ttl(expires_at + Duration::days(1));
        if !put_once(&self.table, item, Expr::absent()).await? {
            return Err(Error::Database("interaction already exists".to_string()));
        }
        Ok(())
    }

    async fn open_interaction(
        &self,
        interaction_id: Uuid,
        browser_hash: Option<&str>,
        now_ts: DateTime<Utc>,
    ) -> Result<Option<InteractionRow>, Error> {
        let Some(item) = self.table.get(interaction_key(interaction_id)).await? else {
            return Ok(None);
        };
        if item.opt_time("completed_at")?.is_some() || item.time("expires_at")? <= now_ts {
            return Ok(None);
        }
        if let Some(expected) = browser_hash {
            let stored = item.str("browser_hash")?;
            if !constant_time_eq(stored.as_bytes(), expected.as_bytes()) {
                return Ok(None);
            }
        }
        interaction_from(&item).map(Some)
    }

    async fn update_interaction(&self, interaction_id: Uuid, state: &Value) -> Result<bool, Error> {
        let update = Expr::new("SET #state = :state, v = v + :one")
            .name("#state", "state")
            .value(":state", state)
            .value(":one", 1);
        let cond = Expr::exists()
            .and("attribute_not_exists(completed_at)")
            .and("expires_at > :now")
            .value(":now", now());
        change_once(&self.table, interaction_key(interaction_id), update, cond).await
    }

    async fn complete_interaction(
        &self,
        interaction_id: Uuid,
        now_ts: DateTime<Utc>,
    ) -> Result<bool, Error> {
        let update = Expr::new("SET completed_at = :now, v = v + :one")
            .value(":now", now_ts)
            .value(":one", 1);
        let cond = Expr::exists()
            .and("attribute_not_exists(completed_at)")
            .and("expires_at > :now")
            .value(":now", now_ts);
        change_once(&self.table, interaction_key(interaction_id), update, cond).await
    }

    async fn purge_interactions(&self, _before: DateTime<Utc>) -> Result<u64, Error> {
        Ok(0)
    }
}
