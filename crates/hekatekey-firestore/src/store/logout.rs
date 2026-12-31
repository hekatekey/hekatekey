//! OpenID Connect logout: session clients (`logout_participants` with
//! `protocol: "oidc"`), the back-channel outbox (`backchannel_logouts`), and
//! pending logout confirmation requests (`ephemeral` with
//! `kind: "logout_request"`).
//!
//! Layout (`docs/firestore-design.md` §2): OIDC and SAML logout participants
//! share [`LOGOUT_PARTICIPANTS`] so session revocation marks both ended in a
//! single collection update.

use std::collections::HashSet;

use crate::collection::ReturnDocument;
use async_trait::async_trait;
use bson::{doc, Document};
use chrono::{DateTime, Duration, Utc};
use futures_util::TryStreamExt;
use hekatekey_core::Error;
use hekatekey_identity::refresh::FamilyRevocationReason;
use hekatekey_identity::storage::{BackchannelLogout, EndedGrant, LogoutRequestRow, LogoutStore};
use serde_json::Value;
use uuid::Uuid;

use super::refresh::{revoke_families_in_scope, FamilyRevokeScope};
use super::session::load_session_in_tx;
use super::{in_live_org, BACKCHANNEL_LOGOUTS, EPHEMERAL, KEPT, LOGOUT_PARTICIPANTS, SESSIONS};
use crate::db::{db_error, micros, Db};
use crate::transaction;
use crate::unique::hashed;
use crate::value::{date, json, now, uuid, Fields};

const OIDC_PROTOCOL: &str = "oidc";
const REQUEST_KIND: &str = "logout_request";

#[derive(Clone, Debug)]
pub struct FirestoreLogoutStore {
    db: Db,
}

impl FirestoreLogoutStore {
    pub fn new(db: Db) -> Self {
        Self { db }
    }
}

fn oidc_participant_id(session_id: Uuid, client_id: &str) -> String {
    format!("{OIDC_PROTOCOL}:{session_id}:{}", hashed(&[client_id]))
}

fn request_doc_id(request_id: Uuid) -> String {
    format!("{REQUEST_KIND}:{request_id}")
}

fn ended_grant_from(doc: &Document) -> Result<EndedGrant, Error> {
    Ok(EndedGrant {
        session_id: doc.uuid("session_id")?,
        client_id: doc.text("client_id")?,
        user_id: doc.uuid("user_id")?,
        org_id: doc.uuid("org_id")?,
        realm: doc.opt_text("realm")?,
    })
}

fn backchannel_from(doc: &Document) -> Result<BackchannelLogout, Error> {
    Ok(BackchannelLogout {
        logout_id: doc.uuid("_id")?,
        client_id: doc.text("client_id")?,
        user_id: doc.uuid("user_id")?,
        org_id: doc.uuid("org_id")?,
        session_id: doc.uuid("session_id")?,
        realm: doc.opt_text("realm")?,
        uri: doc.text("uri")?,
        attempts: i32::try_from(doc.int("attempts")?).unwrap_or(i32::MAX),
        status: doc.text("status")?,
        last_error: doc.opt_text("last_error")?,
    })
}

#[async_trait]
impl LogoutStore for FirestoreLogoutStore {
    #[tracing::instrument(skip(self, session_id), fields(%org_id, %user_id, client_id))]
    async fn record_session_client(
        &self,
        session_id: Uuid,
        client_id: &str,
        user_id: Uuid,
        org_id: Uuid,
        realm: Option<&str>,
    ) -> Result<(), Error> {
        let doc_id = oidc_participant_id(session_id, client_id);
        transaction!(&self.db, |tx| {
            let Some(session) = load_session_in_tx(tx, session_id).await? else {
                return Err(Error::Database("the session does not exist".into()).into());
            };
            if session.org_id != org_id || session.user_id != user_id {
                return Err(
                    Error::Database("the session does not belong to that user".into()).into(),
                );
            }
            // Serialize with concurrent revoke_session so ended is never missed.
            tx.touch(SESSIONS, uuid(session_id)).await?;
            let existing = tx
                .find(LOGOUT_PARTICIPANTS, doc! { "_id": &doc_id })
                .await?;
            let (created_at, ended, handled, finished_at) = match &existing {
                Some(doc) => (
                    doc.at("created_at")?,
                    doc.flag("ended")? || session.revoked_at.is_some(),
                    doc.flag("handled")?,
                    doc.opt_at("finished_at")?,
                ),
                None => (now(), session.revoked_at.is_some(), false, None),
            };
            let document = doc! {
                "_id": &doc_id,
                "protocol": OIDC_PROTOCOL,
                "session_id": uuid(session_id),
                "client_id": client_id,
                "user_id": uuid(user_id),
                "org_id": uuid(org_id),
                "realm": realm,
                "created_at": micros(created_at),
                "session_expires_at": micros(session.expires_at),
                "ended": ended,
                "handled": handled,
                "finished_at": finished_at.map(micros),
                "next_attempt_at": 0_i64,
                "rev": 1_i64,
            };
            tx.put(LOGOUT_PARTICIPANTS, &doc_id, document).await?;
            Ok(())
        })
    }

    #[tracing::instrument(skip(self, session_id))]
    async fn clients_of_session(&self, session_id: Uuid) -> Result<Vec<String>, Error> {
        let mut docs = self
            .db
            .list(
                LOGOUT_PARTICIPANTS,
                doc! { "session_id": uuid(session_id), "protocol": OIDC_PROTOCOL },
            )
            .await?;
        docs.sort_by_key(|d| {
            (
                d.at("created_at").unwrap_or(DateTime::UNIX_EPOCH),
                d.text("client_id").unwrap_or_default(),
            )
        });
        let mut clients = Vec::with_capacity(docs.len());
        for doc in docs {
            if let Some(doc) = in_live_org(&self.db, Some(doc)).await? {
                clients.push(doc.text("client_id")?);
            }
        }
        Ok(clients)
    }

    #[tracing::instrument(skip(self))]
    async fn ended_grants(&self, limit: u32) -> Result<Vec<EndedGrant>, Error> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let target = limit as usize;
        let mut cursor = self
            .db
            .collection::<Document>(LOGOUT_PARTICIPANTS)
            .find(doc! {
                "protocol": OIDC_PROTOCOL,
                "ended": true,
                "handled": false,
            })
            .sort(doc! { "next_attempt_at": 1, "created_at": 1 })
            .await
            .map_err(db_error)?;
        let mut grants = Vec::with_capacity(target);
        while let Some(doc) = cursor.try_next().await.map_err(db_error)? {
            if let Some(doc) = in_live_org(&self.db, Some(doc)).await? {
                grants.push(ended_grant_from(&doc)?);
                if grants.len() >= target {
                    break;
                }
            }
        }
        Ok(grants)
    }

    #[tracing::instrument(skip(self, grant, backchannel_uri))]
    async fn end_grant(
        &self,
        grant: &EndedGrant,
        backchannel_uri: Option<&str>,
    ) -> Result<bool, Error> {
        let doc_id = oidc_participant_id(grant.session_id, &grant.client_id);
        let logout_id = Uuid::now_v7();
        transaction!(&self.db, |tx| {
            let Some(doc) = tx
                .find(LOGOUT_PARTICIPANTS, doc! { "_id": &doc_id })
                .await?
            else {
                return Ok(false);
            };
            if doc.flag("handled")? || !doc.flag("ended")? {
                return Ok(false);
            }
            let at = now();
            tx.update(
                LOGOUT_PARTICIPANTS,
                &doc_id,
                doc! {
                    "$set": {
                        "handled": true,
                        "finished_at": micros(at),
                    },
                    "$inc": { "rev": 1_i64 },
                },
            )
            .await?;
            if let Some(uri) = backchannel_uri {
                tx.insert_missing(
                    BACKCHANNEL_LOGOUTS,
                    doc! {
                        "_id": uuid(logout_id),
                        "session_id": uuid(grant.session_id),
                        "client_id": &grant.client_id,
                        "user_id": uuid(grant.user_id),
                        "org_id": uuid(grant.org_id),
                        "realm": &grant.realm,
                        "uri": uri,
                        "status": "pending",
                        "attempts": 0_i64,
                        "next_attempt_at": micros(at),
                        "last_error": null,
                        "created_at": micros(at),
                        "finished_at": null,
                    },
                )
                .await?;
            }
            Ok(true)
        })
    }

    #[tracing::instrument(skip(self, session_id))]
    async fn revoke_offline_families(&self, session_id: Uuid) -> Result<u64, Error> {
        revoke_families_in_scope(
            &self.db,
            FamilyRevokeScope::OfflineSession(session_id),
            FamilyRevocationReason::SessionEnded,
        )
        .await
    }

    #[tracing::instrument(skip(self))]
    async fn claim_backchannel(
        &self,
        limit: u32,
        lease: Duration,
    ) -> Result<Vec<BackchannelLogout>, Error> {
        let target = limit as usize;
        let max_attempts = target.saturating_mul(10).max(50);
        let cutoff = now();
        let mut claimed = Vec::with_capacity(target);
        let mut seen = HashSet::with_capacity(target);
        let mut attempts = 0;
        while claimed.len() < target && attempts < max_attempts {
            attempts += 1;
            // Later than `cutoff`, so that no lease is claimed twice here.
            let lease_until = now().max(cutoff) + lease.max(Duration::microseconds(1));
            let due = doc! {
                "status": "pending",
                "next_attempt_at": { "$lte": micros(cutoff) },
            };
            let leased = doc! {
                "$set": { "next_attempt_at": micros(lease_until) },
            };
            let found = self
                .db
                .collection::<Document>(BACKCHANNEL_LOGOUTS)
                .find_one_and_update(due, leased)
                .sort(doc! { "next_attempt_at": 1 })
                .return_document(ReturnDocument::After)
                .await
                .map_err(db_error)?;
            let Some(found) = found else { break };
            let doc_id = found.get("_id").cloned();
            if let Some(found) = in_live_org(&self.db, Some(found)).await? {
                let item = backchannel_from(&found)?;
                if !seen.insert(item.logout_id) {
                    break;
                }
                claimed.push(item);
            } else if let Some(doc_id) = doc_id {
                let _ = self
                    .db
                    .collection::<Document>(BACKCHANNEL_LOGOUTS)
                    .delete_one(doc! { "_id": doc_id })
                    .await;
            }
        }
        Ok(claimed)
    }

    #[tracing::instrument(skip(self), fields(%logout_id))]
    async fn backchannel_delivered(&self, logout_id: Uuid) -> Result<(), Error> {
        self.db
            .collection::<Document>(BACKCHANNEL_LOGOUTS)
            .update_one(
                doc! { "_id": uuid(logout_id), "status": "pending" },
                doc! {
                    "$inc": { "attempts": 1_i64 },
                    "$set": {
                        "status": "delivered",
                        "finished_at": micros(now()),
                        "last_error": null,
                    },
                },
            )
            .await
            .map_err(db_error)?;
        Ok(())
    }

    #[tracing::instrument(skip(self, reason), fields(%logout_id))]
    async fn backchannel_failed(
        &self,
        logout_id: Uuid,
        retry_in: Option<Duration>,
        reason: &str,
    ) -> Result<(), Error> {
        let at = now();
        let set = match retry_in {
            Some(delay) => doc! {
                "status": "pending",
                "next_attempt_at": micros(at + delay),
                "last_error": reason,
            },
            None => doc! {
                "status": "failed",
                "finished_at": micros(at),
                "last_error": reason,
            },
        };
        self.db
            .collection::<Document>(BACKCHANNEL_LOGOUTS)
            .update_one(
                doc! { "_id": uuid(logout_id), "status": "pending" },
                doc! {
                    "$inc": { "attempts": 1_i64 },
                    "$set": set,
                },
            )
            .await
            .map_err(db_error)?;
        Ok(())
    }

    #[tracing::instrument(skip(self, session_id))]
    async fn backchannel_for_session(
        &self,
        session_id: Uuid,
    ) -> Result<Vec<BackchannelLogout>, Error> {
        let mut docs = self
            .db
            .list(BACKCHANNEL_LOGOUTS, doc! { "session_id": uuid(session_id) })
            .await?;
        docs.sort_by_key(|d| {
            (
                d.at("created_at").unwrap_or(DateTime::UNIX_EPOCH),
                d.uuid("_id").unwrap_or_default(),
            )
        });
        let mut out = Vec::with_capacity(docs.len());
        for doc in docs {
            if let Some(doc) = in_live_org(&self.db, Some(doc)).await? {
                out.push(backchannel_from(&doc)?);
            }
        }
        Ok(out)
    }

    #[tracing::instrument(skip(self))]
    async fn prune(&self, before: DateTime<Utc>) -> Result<u64, Error> {
        let cutoff = micros(before);
        let deliveries = self
            .db
            .collection::<Document>(BACKCHANNEL_LOGOUTS)
            .delete_many(doc! {
                "status": { "$in": ["delivered", "failed"] },
                "finished_at": { "$lt": cutoff },
            })
            .await
            .map_err(db_error)?
            .deleted_count;
        let handled = self
            .db
            .collection::<Document>(LOGOUT_PARTICIPANTS)
            .delete_many(doc! {
                "protocol": OIDC_PROTOCOL,
                "handled": true,
                "finished_at": { "$lt": cutoff },
            })
            .await
            .map_err(db_error)?
            .deleted_count;
        let expired_sessions = self
            .db
            .collection::<Document>(LOGOUT_PARTICIPANTS)
            .delete_many(doc! {
                "protocol": OIDC_PROTOCOL,
                "ended": false,
                "session_expires_at": { "$lt": cutoff },
            })
            .await
            .map_err(db_error)?
            .deleted_count;
        let requests = self
            .db
            .collection::<Document>(EPHEMERAL)
            .delete_many(doc! {
                "kind": REQUEST_KIND,
                "ttl": { "$lte": date(before + KEPT) },
                "expires_at": { "$lt": cutoff },
            })
            .await
            .map_err(db_error)?
            .deleted_count;
        Ok(deliveries + handled + expired_sessions + requests)
    }

    #[tracing::instrument(skip(self, browser_hash, state), fields(%request_id))]
    async fn create_request(
        &self,
        request_id: Uuid,
        browser_hash: Option<&str>,
        state: &Value,
        expires_at: DateTime<Utc>,
    ) -> Result<(), Error> {
        let id = request_doc_id(request_id);
        let document = doc! {
            "_id": &id,
            "kind": REQUEST_KIND,
            "request_id": uuid(request_id),
            "browser_hash": browser_hash,
            "state": json(state)?,
            "expires_at": micros(expires_at),
            "completed_at": null,
            "ttl": date(expires_at + KEPT),
        };
        self.db
            .collection::<Document>(EPHEMERAL)
            .insert_one(document)
            .await
            .map_err(db_error)?;
        Ok(())
    }

    #[tracing::instrument(skip(self), fields(%request_id))]
    async fn open_request(
        &self,
        request_id: Uuid,
        at: DateTime<Utc>,
    ) -> Result<Option<LogoutRequestRow>, Error> {
        let id = request_doc_id(request_id);
        let Some(doc): Option<Document> = self.db.authorizing_read(EPHEMERAL, id.as_str()).await?
        else {
            return Ok(None);
        };
        if doc.opt_text("kind")?.as_deref() != Some(REQUEST_KIND) {
            return Ok(None);
        }
        if doc.opt_at("completed_at")?.is_some() {
            return Ok(None);
        }
        let expires_at = doc.at("expires_at")?;
        if expires_at <= at {
            return Ok(None);
        }
        Ok(Some(LogoutRequestRow {
            request_id,
            browser_hash: doc.opt_text("browser_hash")?,
            state: doc.json("state")?,
            expires_at,
        }))
    }

    #[tracing::instrument(skip(self, browser_hash, state), fields(%request_id))]
    async fn bind_request(
        &self,
        request_id: Uuid,
        browser_hash: &str,
        state: &Value,
    ) -> Result<bool, Error> {
        let id = request_doc_id(request_id);
        let updated = self
            .db
            .collection::<Document>(EPHEMERAL)
            .update_one(
                doc! {
                    "_id": &id,
                    "kind": REQUEST_KIND,
                    "browser_hash": null,
                    "completed_at": null,
                    "expires_at": { "$gt": micros(now()) },
                },
                doc! {
                    "$set": {
                        "browser_hash": browser_hash,
                        "state": json(state)?,
                    }
                },
            )
            .await
            .map_err(db_error)?;
        Ok(updated.matched_count == 1)
    }

    #[tracing::instrument(skip(self), fields(%request_id))]
    async fn complete_request(&self, request_id: Uuid, at: DateTime<Utc>) -> Result<bool, Error> {
        let id = request_doc_id(request_id);
        let updated = self
            .db
            .collection::<Document>(EPHEMERAL)
            .update_one(
                doc! {
                    "_id": &id,
                    "kind": REQUEST_KIND,
                    "completed_at": null,
                    "expires_at": { "$gt": micros(at) },
                },
                doc! {
                    "$set": {
                        "completed_at": micros(at),
                    }
                },
            )
            .await
            .map_err(db_error)?;
        Ok(updated.matched_count == 1)
    }
}
