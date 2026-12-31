//! Decoupled grants: device authorizations (RFC 8628) and CIBA requests. Both
//! are polled by a client while a user decides, so they share how a poll, a
//! decision and the one use of an approval are written: each is a transaction
//! that reads the request, with its organization and account, and writes to it.

use crate::collection::ReturnDocument;
use async_trait::async_trait;
use bson::{doc, Document};
use chrono::{DateTime, Duration, Utc};
use futures_util::TryStreamExt;
use hekatekey_core::Error;
use hekatekey_identity::backchannel::{
    BackchannelDelivery, BackchannelPoll, BackchannelRequest, BackchannelStatus, BackchannelStore,
    DeliveryMode, NewBackchannelRequest,
};
use hekatekey_identity::device::{
    poll_decision, ApprovedGrant, DeviceAuthorization, DeviceAuthorizationStore, DevicePoll,
    DeviceStatus, NewDeviceAuthorization, PollDecision,
};
use uuid::Uuid;

use super::{
    find_live, live, read_live, require_account, require_org, BACKCHANNEL_REQUESTS,
    DEVICE_AUTHORIZATIONS, KEPT,
};
use crate::db::{db_error, micros, Db};
use crate::transaction;
use crate::unique::Unique;
use crate::value::{date, json, now, uuid, Fields};

/// The most pending requests a user is shown.
const MAX_PENDING: usize = 100;

const PENDING: &str = "pending";

/// Record a poll at `now`. Returns the request as it was, and whether the poll
/// was on time.
async fn poll(
    db: &Db,
    collection: &str,
    id: &str,
    now: DateTime<Utc>,
) -> Result<Option<(Document, PollDecision)>, Error> {
    transaction!(db, |tx| {
        let Some(found) = find_live(tx, collection, id).await? else {
            return Ok(None);
        };
        let current = found.int("interval_seconds")?;
        let decision = poll_decision(found.opt_at("last_polled_at")?, current, now);
        let interval = match decision {
            PollDecision::SlowDown { interval } => interval,
            PollDecision::OnTime => current,
        };
        // `rev`: of two at the same instant, the second must conflict too.
        let polled = doc! {
            "$set": { "last_polled_at": micros(now), "interval_seconds": interval },
            "$inc": { "rev": 1_i64 },
        };
        tx.update(collection, id, polled).await?;
        Ok(Some((found, decision)))
    })
}

/// Approve (with a grant) or deny a pending request; `false` when it is not
/// pending, or has expired and `even_expired` is not set.
async fn decide(
    db: &Db,
    collection: &str,
    id: &str,
    grant: Option<&ApprovedGrant>,
    now: DateTime<Utc>,
    even_expired: bool,
) -> Result<bool, Error> {
    let status = grant.map_or("denied", |_| "approved");
    let grant = grant.map(json).transpose()?;
    transaction!(db, |tx| {
        let Some(found) = find_live(tx, collection, id).await? else {
            return Ok(false);
        };
        let open = even_expired || found.at("expires_at")? > now;
        if found.text("status")? != PENDING || !open {
            return Ok(false);
        }
        let mut decided = doc! {
            "status": status,
            "decided_at": micros(now),
            "grant_data": &grant,
        };
        let mode = found.opt_text("delivery_mode")?;
        let mode = mode.as_deref().and_then(DeliveryMode::parse);
        if mode.is_some_and(DeliveryMode::notifies) {
            decided.extend(doc! {
                "delivery_status": PENDING,
                "delivery_next_attempt_at": micros(now),
            });
        }
        tx.update(collection, id, doc! { "$set": decided }).await
    })
}

/// Use an approval, once.
async fn consume(
    db: &Db,
    collection: &str,
    id: &str,
    now: DateTime<Utc>,
) -> Result<Option<ApprovedGrant>, Error> {
    transaction!(db, |tx| {
        let Some(found) = find_live(tx, collection, id).await? else {
            return Ok(None);
        };
        if found.text("status")? != "approved" || found.at("expires_at")? <= now {
            return Ok(None);
        }
        let consumed = doc! { "status": "consumed", "consumed_at": micros(now) };
        tx.update(collection, id, doc! { "$set": consumed }).await?;
        Ok(found.opt_json("grant_data")?)
    })
}

/// Device authorizations. The hash of the device code is the `_id`.
#[derive(Clone, Debug)]
pub struct FirestoreDeviceAuthorizationStore {
    db: Db,
}

fn device_from(document: &Document) -> Result<DeviceAuthorization, Error> {
    let status = document.text("status")?;
    Ok(DeviceAuthorization {
        device_code_hash: document.text("_id")?,
        user_code: document.text("user_code")?,
        client_id: document.text("client_id")?,
        request: document.json("request")?,
        status: DeviceStatus::parse(&status)
            .ok_or_else(|| Error::Internal(format!("unknown device status {status}")))?,
        grant: document.opt_json("grant_data")?,
        interval_seconds: document.int("interval_seconds")?,
        last_polled_at: document.opt_at("last_polled_at")?,
        created_at: document.at("created_at")?,
        expires_at: document.at("expires_at")?,
    })
}

fn user_code_value<'a>(value: &'a [&'a str; 1]) -> Unique<'a> {
    Unique {
        kind: "user_code",
        value,
    }
}

fn code_taken() -> Error {
    Error::invalid("user_code", "this user code is taken")
}

impl FirestoreDeviceAuthorizationStore {
    pub fn new(db: Db) -> Self {
        Self { db }
    }
}

#[async_trait]
impl DeviceAuthorizationStore for FirestoreDeviceAuthorizationStore {
    /// A code is taken until its document is deleted, some time after it
    /// expired. The caller draws another one.
    #[tracing::instrument(skip_all, fields(client_id = %new.client_id))]
    async fn create(&self, new: NewDeviceAuthorization) -> Result<(), Error> {
        let id = new.device_code_hash.as_str();
        let ttl = new.expires_at + KEPT;
        let document = doc! {
            "_id": id,
            "user_code": &new.user_code,
            "client_id": &new.client_id,
            "org_id": new.org_id.map(uuid),
            "request": json(&new.request)?,
            "status": PENDING,
            "grant_data": null,
            "interval_seconds": new.interval_seconds,
            "last_polled_at": null,
            "created_at": micros(now()),
            "expires_at": micros(new.expires_at),
            "ttl": date(ttl),
        };
        let code = [new.user_code.as_str()];
        transaction!(&self.db, |tx| {
            if let Some(org_id) = new.org_id {
                require_org(tx, org_id).await?;
            }
            let code = user_code_value(&code);
            code.claim_until(tx, id, ttl, code_taken).await?;
            tx.insert_new(DEVICE_AUTHORIZATIONS, document.clone(), code_taken)
                .await
        })
    }

    #[tracing::instrument(skip_all)]
    async fn find_pending_by_user_code(
        &self,
        user_code: &str,
        now: DateTime<Utc>,
    ) -> Result<Option<DeviceAuthorization>, Error> {
        let value = [user_code];
        let value = user_code_value(&value);
        let has_it = |device: &Document| Ok(device.text("user_code")? == user_code);
        let found = value.find_named(&self.db, DEVICE_AUTHORIZATIONS, has_it);
        let found = live(&self.db, found.await?).await?;
        let found = found.as_ref().map(device_from).transpose()?;
        Ok(
            found
                .filter(|device| device.status == DeviceStatus::Pending && device.expires_at > now),
        )
    }

    #[tracing::instrument(skip_all)]
    async fn get(&self, device_code_hash: &str) -> Result<Option<DeviceAuthorization>, Error> {
        let found = read_live(&self.db, DEVICE_AUTHORIZATIONS, device_code_hash).await?;
        found.as_ref().map(device_from).transpose()
    }

    #[tracing::instrument(skip_all)]
    async fn poll(&self, device_code_hash: &str, now: DateTime<Utc>) -> Result<DevicePoll, Error> {
        let polled = poll(&self.db, DEVICE_AUTHORIZATIONS, device_code_hash, now);
        Ok(match polled.await? {
            Some((found, decision)) => DevicePoll::Found {
                authorization: Box::new(device_from(&found)?),
                decision,
            },
            None => DevicePoll::Unknown,
        })
    }

    #[tracing::instrument(skip_all)]
    async fn approve(
        &self,
        device_code_hash: &str,
        grant: &ApprovedGrant,
        now: DateTime<Utc>,
    ) -> Result<bool, Error> {
        let (id, grant) = (device_code_hash, Some(grant));
        decide(&self.db, DEVICE_AUTHORIZATIONS, id, grant, now, false).await
    }

    #[tracing::instrument(skip_all)]
    async fn deny(&self, device_code_hash: &str, now: DateTime<Utc>) -> Result<bool, Error> {
        let id = device_code_hash;
        decide(&self.db, DEVICE_AUTHORIZATIONS, id, None, now, true).await
    }

    #[tracing::instrument(skip_all)]
    async fn consume(
        &self,
        device_code_hash: &str,
        now: DateTime<Utc>,
    ) -> Result<Option<ApprovedGrant>, Error> {
        consume(&self.db, DEVICE_AUTHORIZATIONS, device_code_hash, now).await
    }
}

/// Backchannel authentication requests. The hash of the `auth_req_id` is the
/// `_id`.
#[derive(Clone, Debug)]
pub struct FirestoreBackchannelStore {
    db: Db,
}

fn request_from(document: &Document) -> Result<BackchannelRequest, Error> {
    let (status, mode) = (document.text("status")?, document.text("delivery_mode")?);
    Ok(BackchannelRequest {
        auth_req_id_hash: document.text("_id")?,
        approval_id: document.uuid("approval_id")?,
        client_id: document.text("client_id")?,
        org_id: document.uuid("org_id")?,
        user_id: document.uuid("user_id")?,
        agent_id: document.opt_uuid("agent_id")?,
        delivery_mode: DeliveryMode::parse(&mode)
            .ok_or_else(|| Error::Internal(format!("unknown delivery mode {mode}")))?,
        notification_endpoint: document.opt_text("notification_endpoint")?,
        notification_token_sealed: document.opt_json("notification_token")?,
        parameters: document.json("parameters")?,
        status: BackchannelStatus::parse(&status)
            .ok_or_else(|| Error::Internal(format!("unknown backchannel status {status}")))?,
        grant: document.opt_json("grant_data")?,
        csrf: document.text("csrf")?,
        interval_seconds: document.int("interval_seconds")?,
        last_polled_at: document.opt_at("last_polled_at")?,
        created_at: document.at("created_at")?,
        expires_at: document.at("expires_at")?,
        decided_at: document.opt_at("decided_at")?,
    })
}

fn approval_value<'a>(value: &'a [&'a str; 1]) -> Unique<'a> {
    Unique {
        kind: "ciba_approval",
        value,
    }
}

impl FirestoreBackchannelStore {
    pub fn new(db: Db) -> Self {
        Self { db }
    }

    /// The approval id of a request never changes.
    async fn decide(
        &self,
        approval_id: Uuid,
        grant: Option<&ApprovedGrant>,
        now: DateTime<Utc>,
    ) -> Result<bool, Error> {
        let approval = approval_id.to_string();
        match approval_value(&[&approval]).owner(&self.db).await? {
            Some(id) => decide(&self.db, BACKCHANNEL_REQUESTS, &id, grant, now, false).await,
            None => Ok(false),
        }
    }

    /// Change the delivery of a request, if it is still to be delivered.
    async fn set_delivery(&self, id: &str, fields: Document) -> Result<(), Error> {
        let pending = doc! { "_id": id, "delivery_status": PENDING };
        let requests = self.db.collection::<Document>(BACKCHANNEL_REQUESTS);
        let updated = requests.update_one(pending, doc! { "$set": fields }).await;
        updated.map_err(db_error)?;
        Ok(())
    }
}

#[async_trait]
impl BackchannelStore for FirestoreBackchannelStore {
    #[tracing::instrument(skip_all, fields(client_id = %new.client_id))]
    async fn create(&self, new: NewBackchannelRequest) -> Result<(), Error> {
        let id = new.auth_req_id_hash.as_str();
        let ttl = new.expires_at + KEPT;
        let token = new.notification_token_sealed.as_ref();
        let document = doc! {
            "_id": id,
            "approval_id": uuid(new.approval_id),
            "client_id": &new.client_id,
            "org_id": uuid(new.org_id),
            "user_id": uuid(new.user_id),
            "agent_id": new.agent_id.map(uuid),
            "delivery_mode": new.delivery_mode.as_str(),
            "notification_endpoint": &new.notification_endpoint,
            "notification_token": token.map(json).transpose()?,
            "parameters": json(&new.parameters)?,
            "status": PENDING,
            "grant_data": null,
            "csrf": &new.csrf,
            "interval_seconds": new.interval_seconds,
            "last_polled_at": null,
            "created_at": micros(now()),
            "expires_at": micros(new.expires_at),
            "decided_at": null,
            "delivery_status": null,
            "delivery_attempts": 0_i64,
            "delivery_next_attempt_at": null,
            "delivery_leased_until": null,
            "delivery_last_error": null,
            "ttl": date(ttl),
        };
        let approval = new.approval_id.to_string();
        let taken = || Error::Database("the request or approval id is taken".into());
        transaction!(&self.db, |tx| {
            require_account(tx, new.org_id, new.user_id).await?;
            let approval = [approval.as_str()];
            let approval = approval_value(&approval);
            approval.claim_until(tx, id, ttl, taken).await?;
            tx.insert_new(BACKCHANNEL_REQUESTS, document.clone(), taken)
                .await
        })
    }

    #[tracing::instrument(skip_all)]
    async fn get(&self, auth_req_id_hash: &str) -> Result<Option<BackchannelRequest>, Error> {
        let found = read_live(&self.db, BACKCHANNEL_REQUESTS, auth_req_id_hash).await?;
        found.as_ref().map(request_from).transpose()
    }

    #[tracing::instrument(skip(self))]
    async fn get_by_approval(
        &self,
        approval_id: Uuid,
    ) -> Result<Option<BackchannelRequest>, Error> {
        let approval = approval_id.to_string();
        let value = [approval.as_str()];
        let value = approval_value(&value);
        let has_it = |request: &Document| Ok(request.uuid("approval_id")? == approval_id);
        let found = value.find_named(&self.db, BACKCHANNEL_REQUESTS, has_it);
        let found = live(&self.db, found.await?).await?;
        found.as_ref().map(request_from).transpose()
    }

    #[tracing::instrument(skip(self))]
    async fn pending_for_user(
        &self,
        user_id: Uuid,
        now: DateTime<Utc>,
    ) -> Result<Vec<BackchannelRequest>, Error> {
        let open = doc! {
            "user_id": uuid(user_id),
            "status": PENDING,
            "expires_at": { "$gt": micros(now) },
        };
        let mut found = self
            .db
            .collection::<Document>(BACKCHANNEL_REQUESTS)
            .find(open)
            .sort(doc! { "created_at": -1, "approval_id": -1 })
            .await
            .map_err(db_error)?;
        let mut pending = Vec::new();
        while let Some(document) = found.try_next().await.map_err(db_error)? {
            let Some(document) = live(&self.db, Some(document)).await? else {
                continue;
            };
            pending.push(request_from(&document)?);
            if pending.len() >= MAX_PENDING {
                break;
            }
        }
        Ok(pending)
    }

    #[tracing::instrument(skip_all)]
    async fn poll(
        &self,
        auth_req_id_hash: &str,
        now: DateTime<Utc>,
    ) -> Result<BackchannelPoll, Error> {
        let polled = poll(&self.db, BACKCHANNEL_REQUESTS, auth_req_id_hash, now);
        Ok(match polled.await? {
            Some((found, decision)) => BackchannelPoll::Found {
                request: Box::new(request_from(&found)?),
                decision,
            },
            None => BackchannelPoll::Unknown,
        })
    }

    #[tracing::instrument(skip(self, grant))]
    async fn approve(
        &self,
        approval_id: Uuid,
        grant: &ApprovedGrant,
        now: DateTime<Utc>,
    ) -> Result<bool, Error> {
        self.decide(approval_id, Some(grant), now).await
    }

    #[tracing::instrument(skip(self))]
    async fn deny(&self, approval_id: Uuid, now: DateTime<Utc>) -> Result<bool, Error> {
        self.decide(approval_id, None, now).await
    }

    #[tracing::instrument(skip_all)]
    async fn consume(
        &self,
        auth_req_id_hash: &str,
        now: DateTime<Utc>,
    ) -> Result<Option<ApprovedGrant>, Error> {
        consume(&self.db, BACKCHANNEL_REQUESTS, auth_req_id_hash, now).await
    }

    /// Each is claimed by one conditional update, so by one caller. One whose
    /// organization or account is gone is deleted and skipped so stale heads
    /// cannot starve live deliveries.
    #[tracing::instrument(skip(self))]
    async fn claim_pending_deliveries(
        &self,
        limit: u32,
        now: DateTime<Utc>,
        lease: Duration,
        only_approval: Option<Uuid>,
    ) -> Result<Vec<BackchannelDelivery>, Error> {
        let target = limit as usize;
        if target == 0 {
            return Ok(Vec::new());
        }
        let max_attempts = target.saturating_mul(10).max(50);
        let at = micros(now);
        let mut due = doc! {
            "delivery_status": PENDING,
            "delivery_next_attempt_at": { "$lte": at },
            "status": { "$in": ["approved", "denied"] },
            "expires_at": { "$gt": at },
            "$or": [
                { "delivery_leased_until": null },
                { "delivery_leased_until": { "$lte": at } },
            ],
        };
        if let Some(approval_id) = only_approval {
            due.insert("approval_id", uuid(approval_id));
        }
        let lease_until = micros(now + lease.max(Duration::microseconds(1)));
        let leased = doc! { "$set": { "delivery_leased_until": lease_until } };
        let mut seen = std::collections::HashSet::with_capacity(target);
        let mut claimed = Vec::with_capacity(target);
        let mut attempts = 0;
        while claimed.len() < target && attempts < max_attempts {
            attempts += 1;
            let found = self
                .db
                .collection::<Document>(BACKCHANNEL_REQUESTS)
                .find_one_and_update(due.clone(), leased.clone())
                .sort(doc! { "delivery_next_attempt_at": 1 })
                .return_document(ReturnDocument::After)
                .await
                .map_err(db_error)?;
            let Some(found) = found else { break };
            let doc_id = found.get("_id").cloned();
            if let Some(found) = live(&self.db, Some(found)).await? {
                let request = request_from(&found)?;
                if !seen.insert(request.approval_id) {
                    break;
                }
                claimed.push(BackchannelDelivery {
                    request,
                    attempts: found.count("delivery_attempts")?,
                });
            } else if let Some(doc_id) = doc_id {
                let _ = self
                    .db
                    .collection::<Document>(BACKCHANNEL_REQUESTS)
                    .delete_one(doc! { "_id": doc_id })
                    .await;
            }
        }
        Ok(claimed)
    }

    #[tracing::instrument(skip_all)]
    async fn complete_delivery(
        &self,
        auth_req_id_hash: &str,
        now: DateTime<Utc>,
        consume: bool,
    ) -> Result<(), Error> {
        transaction!(&self.db, |tx| {
            let own = doc! { "_id": auth_req_id_hash };
            let Some(found) = tx.find(BACKCHANNEL_REQUESTS, own).await? else {
                return Ok(());
            };
            let mut done = doc! {
                "delivery_status": "delivered",
                "delivery_leased_until": null,
                "delivery_last_error": null,
            };
            if consume && found.text("status")? == "approved" {
                done.extend(doc! { "status": "consumed", "consumed_at": micros(now) });
            }
            let done = doc! { "$set": done };
            tx.update(BACKCHANNEL_REQUESTS, auth_req_id_hash, done)
                .await?;
            Ok(())
        })
    }

    #[tracing::instrument(skip_all, fields(attempts))]
    async fn retry_delivery(
        &self,
        auth_req_id_hash: &str,
        attempts: u32,
        next_attempt_at: DateTime<Utc>,
        error: &str,
    ) -> Result<(), Error> {
        let fields = doc! {
            "delivery_attempts": i64::from(attempts),
            "delivery_next_attempt_at": micros(next_attempt_at),
            "delivery_leased_until": null,
            "delivery_last_error": error,
        };
        self.set_delivery(auth_req_id_hash, fields).await
    }

    #[tracing::instrument(skip_all, fields(attempts))]
    async fn fail_delivery(
        &self,
        auth_req_id_hash: &str,
        attempts: u32,
        error: &str,
    ) -> Result<(), Error> {
        let fields = doc! {
            "delivery_status": "failed",
            "delivery_attempts": i64::from(attempts),
            "delivery_leased_until": null,
            "delivery_last_error": error,
        };
        self.set_delivery(auth_req_id_hash, fields).await
    }
}
