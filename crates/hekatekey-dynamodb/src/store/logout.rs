//! OpenID Connect logout storage (`LogoutStore`): session-client grants,
//! back-channel logout delivery queue, and pending end-session requests.

use async_trait::async_trait;
use chrono::{DateTime, Duration, Utc};
use hekatekey_core::Error;
use hekatekey_identity::refresh::{FamilyRevocationReason, RefreshTokenStore};
use hekatekey_identity::storage::{BackchannelLogout, EndedGrant, LogoutRequestRow, LogoutStore};
use serde_json::Value;
use uuid::Uuid;

use super::refresh::{family_key, DynamoRefreshTokenStore};
use super::session::{session_key, session_pk};
use super::{change_once, now, put_once, time_key};
use crate::item::Item;
use crate::key::{hashed, Key};
use crate::schema::Index;
use crate::table::PageStart;
use crate::tx::{Expr, Tx};

store! {
    /// OpenID Connect logout storage.
    DynamoLogoutStore
}

const ENDED_GRANTS_PARTITION: &str = "LOGOUT_GRANT";
const BACKCHANNEL_WORK_PARTITION: &str = "LOGOUT_BC";

/// Place every unhandled OIDC client grant of `session_id` into the `Work`
/// index so [`DynamoLogoutStore::ended_grants`] discovers it in O(revoked)
/// without ever scanning live sessions.
pub(crate) async fn enqueue_ended_grants(
    table: &crate::table::Table,
    session_id: Uuid,
) -> Result<(), Error> {
    let items = table.query(&session_pk(session_id), "CLIENT#").await?;
    for item in items {
        if item.opt_time("handled_at")?.is_some() {
            continue;
        }
        let created_at = item.opt_time("created_at")?.unwrap_or_else(now);
        let update = Expr::new("SET wpk = :wpk, wsk = :wsk")
            .value(":wpk", ENDED_GRANTS_PARTITION)
            .value(":wsk", time_key(created_at));
        let cond = Expr::exists().and("attribute_not_exists(handled_at)");
        let _ = table.update(item.key()?, update, Some(cond)).await?;
    }
    Ok(())
}

fn session_client_key(session_id: Uuid, client_id: &str) -> Key {
    Key::new(
        session_pk(session_id),
        format!("CLIENT#{}", hashed(&[client_id])),
    )
}

fn backchannel_key(logout_id: Uuid) -> Key {
    Key::meta(format!("BCLOGOUT#{logout_id}"))
}

fn session_backchannel_key(session_id: Uuid, logout_id: Uuid) -> Key {
    Key::new(session_pk(session_id), format!("BCLOGOUT#{logout_id}"))
}

fn logout_request_key(request_id: Uuid) -> Key {
    Key::meta(format!("LOGOUTREQ#{request_id}"))
}

fn backchannel_from(item: &Item) -> Result<BackchannelLogout, Error> {
    Ok(BackchannelLogout {
        logout_id: item.uuid("logout_id")?,
        client_id: item.str("client_id")?.to_string(),
        user_id: item.uuid("user_id")?,
        org_id: item.uuid("org_id")?,
        session_id: item.uuid("session_id")?,
        realm: item.opt_str("realm")?.map(str::to_string),
        uri: item.str("uri")?.to_string(),
        attempts: item.int("attempts")? as i32,
        status: item.str("status")?.to_string(),
        last_error: item.opt_str("last_error")?.map(str::to_string),
    })
}

fn request_from(item: &Item) -> Result<LogoutRequestRow, Error> {
    Ok(LogoutRequestRow {
        request_id: item.uuid("request_id")?,
        browser_hash: item.opt_str("browser_hash")?.map(str::to_string),
        state: item.json("state")?,
        expires_at: item.time("expires_at")?,
    })
}

#[async_trait]
impl LogoutStore for DynamoLogoutStore {
    async fn record_session_client(
        &self,
        session_id: Uuid,
        client_id: &str,
        user_id: Uuid,
        org_id: Uuid,
        realm: Option<&str>,
    ) -> Result<(), Error> {
        let key = session_client_key(session_id, client_id);
        let ts = now();
        let existing = self.table.get(key.clone()).await?;
        let created_at = existing
            .as_ref()
            .and_then(|item| item.opt_time("created_at").ok().flatten())
            .unwrap_or(ts);
        let item = Item::new(key.clone(), "session_client")
            .with("session_id", session_id)
            .with("client_id", client_id)
            .with("user_id", user_id)
            .with("org_id", org_id)
            .with_opt("realm", realm)
            .with("created_at", created_at)
            .with_ttl(ts + Duration::days(30));
        self.table.put(item, None).await?;
        // Store-load check after persisting: only index in `Work` if the
        // session is already gone or revoked. Concurrent revocation observes
        // the `CLIENT#` item and calls `enqueue_ended_grants`.
        let ended = match self.table.get(session_key(session_id)).await? {
            None => true,
            Some(s) => s.opt_time("revoked_at")?.is_some(),
        };
        if ended {
            let update = Expr::new("SET wpk = :wpk, wsk = :wsk")
                .value(":wpk", ENDED_GRANTS_PARTITION)
                .value(":wsk", time_key(created_at));
            let cond = Expr::exists().and("attribute_not_exists(handled_at)");
            let _ = self.table.update(key, update, Some(cond)).await?;
        }
        Ok(())
    }

    async fn clients_of_session(&self, session_id: Uuid) -> Result<Vec<String>, Error> {
        let mut items = self.table.query(&session_pk(session_id), "CLIENT#").await?;
        items.sort_by_key(|item| item.opt_time("created_at").ok().flatten());
        items
            .iter()
            .map(|item| Ok(item.str("client_id")?.to_string()))
            .collect()
    }

    async fn ended_grants(&self, limit: u32) -> Result<Vec<EndedGrant>, Error> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let until = time_key(now() + Duration::days(3650));
        let page_size = (limit as i32).saturating_mul(4).clamp(64, 256);
        let mut cursor: Option<PageStart> = None;
        let mut out = Vec::new();

        loop {
            let (keys, next_cursor) = self
                .table
                .query_index_page(
                    Index::Work,
                    ENDED_GRANTS_PARTITION,
                    &until,
                    page_size,
                    cursor,
                )
                .await?;
            if keys.is_empty() {
                break;
            }
            let items = self.table.get_many(&keys).await?;
            let mut candidates: Vec<(Item, Uuid)> = Vec::new();
            let mut session_keys: Vec<Key> = Vec::new();
            for item in items.into_iter().flatten() {
                if item.opt_time("handled_at")?.is_some() {
                    continue;
                }
                let session_id = item.uuid("session_id")?;
                session_keys.push(session_key(session_id));
                candidates.push((item, session_id));
            }
            let sessions = if session_keys.is_empty() {
                Vec::new()
            } else {
                self.table.get_many(&session_keys).await?
            };
            for ((item, session_id), session) in candidates.into_iter().zip(sessions) {
                if out.len() >= limit as usize {
                    break;
                }
                let ended = match session {
                    None => true,
                    Some(s) => s.opt_time("revoked_at")?.is_some(),
                };
                if ended {
                    out.push(EndedGrant {
                        session_id,
                        client_id: item.str("client_id")?.to_string(),
                        user_id: item.uuid("user_id")?,
                        org_id: item.uuid("org_id")?,
                        realm: item.opt_str("realm")?.map(str::to_string),
                    });
                }
            }
            if out.len() >= limit as usize {
                break;
            }
            cursor = next_cursor;
            if cursor.is_none() {
                break;
            }
        }
        Ok(out)
    }

    async fn end_grant(
        &self,
        grant: &EndedGrant,
        backchannel_uri: Option<&str>,
    ) -> Result<bool, Error> {
        let ts = now();
        let key = session_client_key(grant.session_id, &grant.client_id);
        let mut tx = Tx::new();
        let update = Expr::new("SET handled_at = :now REMOVE wpk, wsk").value(":now", ts);
        let cond = Expr::exists().and("attribute_not_exists(handled_at)");
        let mark = tx.update(&self.table, key, update, Some(cond));
        if let Some(uri) = backchannel_uri {
            let logout_id = Uuid::now_v7();
            let item = Item::new(backchannel_key(logout_id), "backchannel_logout")
                .with("logout_id", logout_id)
                .with("client_id", grant.client_id.as_str())
                .with("user_id", grant.user_id)
                .with("org_id", grant.org_id)
                .with("session_id", grant.session_id)
                .with_opt("realm", grant.realm.as_deref())
                .with("uri", uri)
                .with("attempts", 0_i64)
                .with("status", "pending")
                .with("created_at", ts)
                .with("next_attempt_at", ts)
                .with("wpk", BACKCHANNEL_WORK_PARTITION)
                .with("wsk", time_key(ts))
                .with_ttl(ts + Duration::days(30));
            let ptr = Item::new(
                session_backchannel_key(grant.session_id, logout_id),
                "session_backchannel_pointer",
            )
            .with("logout_id", logout_id)
            .with_ttl(ts + Duration::days(30));
            tx.put(&self.table, item, Some(Expr::absent()));
            tx.put(&self.table, ptr, None);
        }
        match self.table.commit(tx).await {
            Ok(()) => Ok(true),
            Err(e) if e.failed_at(mark) => Ok(false),
            Err(e) => Err(e.unexpected("end logout grant")),
        }
    }

    async fn revoke_offline_families(&self, session_id: Uuid) -> Result<u64, Error> {
        let pointers = self.table.query(&session_pk(session_id), "FAMILY#").await?;
        let keys: Vec<Key> = pointers
            .iter()
            .map(|p| Ok(family_key(p.uuid("family_id")?)))
            .collect::<Result<_, Error>>()?;
        let refresh = DynamoRefreshTokenStore::new(self.table.clone());
        let mut count = 0_u64;
        for item in self.table.get_many(&keys).await?.into_iter().flatten() {
            if item.flag("is_offline")?
                && refresh
                    .revoke_family(item.uuid("family_id")?, FamilyRevocationReason::Revoked)
                    .await?
            {
                count += 1;
            }
        }
        Ok(count)
    }

    async fn claim_backchannel(
        &self,
        limit: u32,
        lease: Duration,
    ) -> Result<Vec<BackchannelLogout>, Error> {
        let ts = now();
        let until = time_key(ts);
        let keys = self
            .table
            .query_index(
                Index::Work,
                BACKCHANNEL_WORK_PARTITION,
                &until,
                (limit as i32).saturating_mul(2).max(8),
            )
            .await?;
        let lease_until = ts + lease;
        let mut claimed = Vec::new();
        for key in keys {
            if claimed.len() >= limit as usize {
                break;
            }
            let Some(item) = self.table.get(key.clone()).await? else {
                continue;
            };
            if item.str("status")? != "pending" {
                continue;
            }
            if item
                .opt_time("next_attempt_at")?
                .is_some_and(|next| next > ts)
            {
                continue;
            }
            let update = Expr::new("SET next_attempt_at = :lease, wsk = :wsk, v = v + :one")
                .value(":lease", lease_until)
                .value(":wsk", time_key(lease_until))
                .value(":one", 1);
            let cond = Expr::at_revision(item.revision()?).and("#status = :pending");
            let cond = cond.name("#status", "status").value(":pending", "pending");
            if let Some(updated) = self.table.update(key, update, Some(cond)).await? {
                claimed.push(backchannel_from(&updated)?);
            }
        }
        Ok(claimed)
    }

    async fn backchannel_delivered(&self, logout_id: Uuid) -> Result<(), Error> {
        let update =
            Expr::new("SET #status = :delivered, finished_at = :now, v = v + :one REMOVE wpk, wsk")
                .name("#status", "status")
                .value(":delivered", "delivered")
                .value(":now", now())
                .value(":one", 1);
        self.table
            .update(backchannel_key(logout_id), update, Some(Expr::exists()))
            .await?;
        Ok(())
    }

    async fn backchannel_failed(
        &self,
        logout_id: Uuid,
        retry_in: Option<Duration>,
        reason: &str,
    ) -> Result<(), Error> {
        let ts = now();
        let update = match retry_in {
            Some(delay) => {
                let next = ts + delay;
                Expr::new(
                    "SET attempts = attempts + :one, last_error = :reason, \
                     next_attempt_at = :next, wsk = :wsk, v = v + :one",
                )
                .value(":one", 1)
                .value(":reason", reason)
                .value(":next", next)
                .value(":wsk", time_key(next))
            }
            None => Expr::new(
                "SET #status = :failed, attempts = attempts + :one, \
                 last_error = :reason, finished_at = :now, v = v + :one REMOVE wpk, wsk",
            )
            .name("#status", "status")
            .value(":failed", "failed")
            .value(":one", 1)
            .value(":reason", reason)
            .value(":now", ts),
        };
        self.table
            .update(backchannel_key(logout_id), update, Some(Expr::exists()))
            .await?;
        Ok(())
    }

    async fn backchannel_for_session(
        &self,
        session_id: Uuid,
    ) -> Result<Vec<BackchannelLogout>, Error> {
        let ptrs = self
            .table
            .query(&session_pk(session_id), "BCLOGOUT#")
            .await?;
        let keys: Vec<Key> = ptrs
            .iter()
            .map(|p| Ok(backchannel_key(p.uuid("logout_id")?)))
            .collect::<Result<_, Error>>()?;
        let items = self.table.get_many(&keys).await?;
        items
            .into_iter()
            .flatten()
            .map(|item| backchannel_from(&item))
            .collect()
    }

    async fn prune(&self, _before: DateTime<Utc>) -> Result<u64, Error> {
        Ok(0)
    }

    async fn create_request(
        &self,
        request_id: Uuid,
        browser_hash: Option<&str>,
        state: &Value,
        expires_at: DateTime<Utc>,
    ) -> Result<(), Error> {
        let item = Item::new(logout_request_key(request_id), "logout_request")
            .with("request_id", request_id)
            .with_opt("browser_hash", browser_hash)
            .with("state", state)
            .with("created_at", now())
            .with("expires_at", expires_at)
            .with_ttl(expires_at + Duration::days(1));
        if !put_once(&self.table, item, Expr::absent()).await? {
            return Err(Error::Database("logout request already exists".to_string()));
        }
        Ok(())
    }

    async fn open_request(
        &self,
        request_id: Uuid,
        now_ts: DateTime<Utc>,
    ) -> Result<Option<LogoutRequestRow>, Error> {
        let Some(item) = self.table.get(logout_request_key(request_id)).await? else {
            return Ok(None);
        };
        if item.opt_time("completed_at")?.is_some() || item.time("expires_at")? <= now_ts {
            return Ok(None);
        }
        request_from(&item).map(Some)
    }

    async fn bind_request(
        &self,
        request_id: Uuid,
        browser_hash: &str,
        state: &Value,
    ) -> Result<bool, Error> {
        let update = Expr::new("SET browser_hash = :hash, #state = :state, v = v + :one")
            .name("#state", "state")
            .value(":hash", browser_hash)
            .value(":state", state)
            .value(":one", 1);
        let cond = Expr::exists()
            .and("attribute_not_exists(browser_hash)")
            .and("attribute_not_exists(completed_at)")
            .and("expires_at > :now")
            .value(":now", now());
        change_once(&self.table, logout_request_key(request_id), update, cond).await
    }

    async fn complete_request(
        &self,
        request_id: Uuid,
        now_ts: DateTime<Utc>,
    ) -> Result<bool, Error> {
        let update = Expr::new("SET completed_at = :now, v = v + :one")
            .value(":now", now_ts)
            .value(":one", 1);
        let cond = Expr::exists()
            .and("attribute_not_exists(completed_at)")
            .and("expires_at > :now")
            .value(":now", now_ts);
        change_once(&self.table, logout_request_key(request_id), update, cond).await
    }
}
