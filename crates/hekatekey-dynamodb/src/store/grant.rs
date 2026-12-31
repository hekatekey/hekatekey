//! Decoupled grants: device authorizations (RFC 8628) and CIBA requests.
//! Both are polled by a client while a user decides, so they share how a
//! poll, a decision and the one use of an approval are written.

use std::collections::HashSet;

use async_trait::async_trait;
use chrono::{DateTime, Duration, Utc};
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
    change_once, from_json, in_live_org, live, lost_race, now, opt_from_json, org_key,
    require_account, time_key, to_json, user_pk, MAX_RACES,
};
use crate::item::Item;
use crate::key::Key;
use crate::table::{Range, Table};
use crate::tx::{backoff, Expr, Tx, TxError};

/// How long a decided or expired request is kept, so that a late poll still
/// reads `expired_token` or `access_denied` rather than `invalid_grant`.
fn retention() -> Duration {
    Duration::days(1)
}

/// Record a poll at `now`. Returns the request as it was, and whether the
/// poll was on time: judged against the poll before it, never a concurrent
/// one.
async fn poll(
    table: &Table,
    key: Key,
    now: DateTime<Utc>,
) -> Result<Option<(Item, PollDecision)>, Error> {
    for attempt in 0..MAX_RACES {
        let Some(item) = in_live_org(table, table.get(key.clone()).await?).await? else {
            return Ok(None);
        };
        let last = item.opt_time("last_polled_at")?;
        let current = item.int("interval_seconds")?;
        let decision = poll_decision(last, current, now);
        let interval = match decision {
            PollDecision::SlowDown { interval } => interval,
            PollDecision::OnTime => current,
        };
        let polled = Expr::new("SET last_polled_at = :now, interval_seconds = :interval")
            .value(":now", now)
            .value(":interval", interval);
        let unchanged = match last {
            Some(last) => Expr::new("last_polled_at = :last AND interval_seconds = :current")
                .value(":last", last)
                .value(":current", current),
            None => Expr::new("attribute_exists(pk) AND attribute_not_exists(last_polled_at)"),
        };
        if change_once(table, key.clone(), polled, unchanged).await? {
            return Ok(Some((item, decision)));
        }
        backoff(attempt).await;
    }
    Err(lost_race("poll"))
}

/// Approve (with a grant) or deny a pending request; `false` when it is not
/// pending, or has expired and `even_expired` is not set.
async fn decide(
    table: &Table,
    key: Key,
    grant: Option<&ApprovedGrant>,
    now: DateTime<Utc>,
    even_expired: bool,
) -> Result<bool, Error> {
    if in_live_org(table, table.get(key.clone()).await?)
        .await?
        .is_none()
    {
        return Ok(false);
    }
    let decided = match grant {
        Some(grant) => {
            Expr::new("SET grant_status = :status, decided_at = :now, grant_data = :grant")
                .value(":status", "approved")
                .value(":grant", &to_json(grant)?)
        }
        None => {
            Expr::new("SET grant_status = :status, decided_at = :now").value(":status", "denied")
        }
    }
    .value(":now", now);
    let pending = Expr::new(match even_expired {
        true => "grant_status = :pending",
        false => "grant_status = :pending AND expires_at > :now",
    })
    .value(":pending", "pending");
    change_once(table, key, decided, pending).await
}

/// Use an approval, once.
async fn consume(
    table: &Table,
    key: Key,
    now: DateTime<Utc>,
) -> Result<Option<ApprovedGrant>, Error> {
    // An approved grant does not change, so what is read here is what the
    // condition below finds.
    let Some(item) = in_live_org(table, table.get(key.clone()).await?).await? else {
        return Ok(None);
    };
    if item.str("grant_status")? != "approved" || item.time("expires_at")? <= now {
        return Ok(None);
    }
    let consumed = Expr::new("SET grant_status = :consumed, consumed_at = :now")
        .value(":consumed", "consumed")
        .value(":now", now);
    let approved =
        Expr::new("grant_status = :approved AND expires_at > :now").value(":approved", "approved");
    if !change_once(table, key, consumed, approved).await? {
        return Ok(None);
    }
    opt_from_json(&item, "grant_data")
}

store! {
    /// Device authorizations (RFC 8628).
    DynamoDeviceAuthorizationStore
}

fn device_key(device_code_hash: &str) -> Key {
    Key::meta(format!("DEVICE#{device_code_hash}"))
}
fn user_code_key(user_code: &str) -> Key {
    Key::meta(format!("USERCODE#{user_code}"))
}

fn device_from(item: &Item) -> Result<DeviceAuthorization, Error> {
    let status = item.str("grant_status")?;
    Ok(DeviceAuthorization {
        device_code_hash: item.str("device_code_hash")?.to_string(),
        user_code: item.str("user_code")?.to_string(),
        client_id: item.str("client_id")?.to_string(),
        request: from_json(item, "request")?,
        status: DeviceStatus::parse(status)
            .ok_or_else(|| Error::Internal(format!("unknown device status {status}")))?,
        grant: opt_from_json(item, "grant_data")?,
        interval_seconds: item.int("interval_seconds")?,
        last_polled_at: item.opt_time("last_polled_at")?,
        created_at: item.time("created_at")?,
        expires_at: item.time("expires_at")?,
    })
}

#[async_trait]
impl DeviceAuthorizationStore for DynamoDeviceAuthorizationStore {
    async fn create(&self, new: NewDeviceAuthorization) -> Result<(), Error> {
        let at = now();
        let garbage_at = new.expires_at + retention();
        let item = Item::new(device_key(&new.device_code_hash), "device_authorization")
            .with("device_code_hash", new.device_code_hash.as_str())
            .with("user_code", new.user_code.as_str())
            .with("client_id", new.client_id)
            .with_opt("org_id", new.org_id)
            .with("request", &to_json(&new.request)?)
            .with("grant_status", "pending")
            .with("interval_seconds", new.interval_seconds)
            .with("created_at", at)
            .with("expires_at", new.expires_at)
            .with_ttl(garbage_at);
        let code = Item::new(user_code_key(&new.user_code), "user_code")
            .with("device_code_hash", new.device_code_hash.as_str())
            .with("expires_at", new.expires_at)
            .with_ttl(garbage_at);
        // One past its retention is garbage DynamoDB has not deleted yet.
        let free = || {
            Expr::new("attribute_not_exists(pk) OR expires_at < :garbage")
                .value(":garbage", at - retention())
        };
        let mut tx = Tx::new();
        let device = tx.put(&self.table, item, Some(free()));
        let code = tx.put(&self.table, code, Some(free()));
        if let Some(org_id) = new.org_id {
            tx.check(&self.table, org_key(org_id), Expr::live());
        }
        match self.table.commit(tx).await {
            Ok(()) => Ok(()),
            Err(e) if e.failed_at(device) || e.failed_at(code) => {
                Err(Error::invalid("user_code", "this user code is taken"))
            }
            Err(e) => Err(e.unexpected("the organization does not exist")),
        }
    }

    async fn find_pending_by_user_code(
        &self,
        user_code: &str,
        now: DateTime<Utc>,
    ) -> Result<Option<DeviceAuthorization>, Error> {
        let Some(code) = self.table.get(user_code_key(user_code)).await? else {
            return Ok(None);
        };
        let found = self.get(code.str("device_code_hash")?).await?;
        Ok(found.filter(|d| d.status == DeviceStatus::Pending && d.expires_at > now))
    }

    async fn get(&self, device_code_hash: &str) -> Result<Option<DeviceAuthorization>, Error> {
        let item = self.table.get(device_key(device_code_hash)).await?;
        let item = in_live_org(&self.table, item).await?;
        item.as_ref().map(device_from).transpose()
    }

    async fn poll(&self, device_code_hash: &str, now: DateTime<Utc>) -> Result<DevicePoll, Error> {
        Ok(
            match poll(&self.table, device_key(device_code_hash), now).await? {
                Some((item, decision)) => DevicePoll::Found {
                    authorization: Box::new(device_from(&item)?),
                    decision,
                },
                None => DevicePoll::Unknown,
            },
        )
    }

    async fn approve(
        &self,
        device_code_hash: &str,
        grant: &ApprovedGrant,
        now: DateTime<Utc>,
    ) -> Result<bool, Error> {
        let key = device_key(device_code_hash);
        decide(&self.table, key, Some(grant), now, false).await
    }

    async fn deny(&self, device_code_hash: &str, now: DateTime<Utc>) -> Result<bool, Error> {
        decide(&self.table, device_key(device_code_hash), None, now, true).await
    }

    async fn consume(
        &self,
        device_code_hash: &str,
        now: DateTime<Utc>,
    ) -> Result<Option<ApprovedGrant>, Error> {
        consume(&self.table, device_key(device_code_hash), now).await
    }
}

store! {
    /// Backchannel authentication requests (CIBA).
    DynamoBackchannelStore
}

/// The most pending requests a user is shown.
const MAX_PENDING: usize = 100;

/// Maximum pointer rows scanned per `pending_for_user` call.
const MAX_PENDING_SCAN: usize = 500;

/// Maximum delivery pointer rows scanned per `claim_pending_deliveries` call.
const MAX_DELIVERY_SCAN: usize = 500;

/// Page size for bounded partition scans.
const SCAN_PAGE: i32 = 100;

const CIBA_DELIVERY_PK: &str = "CIBADELIVERY#PENDING";
const CIBA_USER_END: &str = "CIBA#~";
const DELIVERY_START: &str = "!";
const DELIVERY_END: &str = "~";

/// Batch-check which organizations in `org_ids` are still live, deduplicating
/// repeated IDs into a single `BatchGetItem` round-trip.
async fn live_org_ids(
    table: &Table,
    org_ids: impl IntoIterator<Item = Uuid>,
) -> Result<HashSet<Uuid>, Error> {
    let unique: Vec<Uuid> = org_ids
        .into_iter()
        .collect::<HashSet<_>>()
        .into_iter()
        .collect();
    if unique.is_empty() {
        return Ok(HashSet::new());
    }
    let keys: Vec<Key> = unique.iter().map(|id| org_key(*id)).collect();
    let mut live_ids = HashSet::with_capacity(unique.len());
    for (id, org) in unique.into_iter().zip(table.get_many(&keys).await?) {
        if live(org)?.is_some() {
            live_ids.insert(id);
        }
    }
    Ok(live_ids)
}

fn ciba_key(auth_req_id_hash: &str) -> Key {
    Key::meta(format!("CIBA#{auth_req_id_hash}"))
}
fn approval_key(approval_id: Uuid) -> Key {
    Key::meta(format!("CIBAAPPROVAL#{approval_id}"))
}
fn delivery_pointer_key(auth_req_id_hash: &str) -> Key {
    Key::new(CIBA_DELIVERY_PK, auth_req_id_hash)
}

fn backchannel_from(item: &Item) -> Result<BackchannelRequest, Error> {
    let status = item.str("grant_status")?;
    let mode = item.str("delivery_mode")?;
    Ok(BackchannelRequest {
        auth_req_id_hash: item.str("auth_req_id_hash")?.to_string(),
        approval_id: item.uuid("approval_id")?,
        client_id: item.str("client_id")?.to_string(),
        org_id: item.uuid("org_id")?,
        user_id: item.uuid("user_id")?,
        agent_id: item.opt_uuid("agent_id")?,
        delivery_mode: DeliveryMode::parse(mode)
            .ok_or_else(|| Error::Internal(format!("unknown delivery mode {mode}")))?,
        notification_endpoint: item.opt_str("notification_endpoint")?.map(str::to_string),
        notification_token_sealed: item.opt_json("notification_token")?,
        parameters: from_json(item, "parameters")?,
        status: BackchannelStatus::parse(status)
            .ok_or_else(|| Error::Internal(format!("unknown backchannel status {status}")))?,
        grant: opt_from_json(item, "grant_data")?,
        csrf: item.str("csrf")?.to_string(),
        interval_seconds: item.int("interval_seconds")?,
        last_polled_at: item.opt_time("last_polled_at")?,
        created_at: item.time("created_at")?,
        expires_at: item.time("expires_at")?,
        decided_at: item.opt_time("decided_at")?,
    })
}

impl DynamoBackchannelStore {
    async fn key_of_approval(&self, approval_id: Uuid) -> Result<Option<Key>, Error> {
        let pointer = self.table.get(approval_key(approval_id)).await?;
        pointer
            .map(|p| Ok(ciba_key(p.str("auth_req_id_hash")?)))
            .transpose()
    }

    async fn decide(
        &self,
        approval_id: Uuid,
        grant: Option<&ApprovedGrant>,
        now: DateTime<Utc>,
    ) -> Result<bool, Error> {
        let Some(key) = self.key_of_approval(approval_id).await? else {
            return Ok(false);
        };
        let Some(item) = in_live_org(&self.table, self.table.get(key.clone()).await?).await? else {
            return Ok(false);
        };
        let mode = DeliveryMode::parse(item.str("delivery_mode")?);
        if !mode.is_some_and(DeliveryMode::notifies) {
            return decide(&self.table, key, grant, now, false).await;
        }
        let hash = item.str("auth_req_id_hash")?;
        let expires_at = item.time("expires_at")?;
        let update = match grant {
            Some(grant) => Expr::new(
                "SET grant_status = :status, decided_at = :now, grant_data = :grant, \
                     delivery_status = :d_pending, delivery_attempts = :zero, \
                     delivery_next_attempt_at = :now \
                 REMOVE delivery_leased_until, delivery_last_error",
            )
            .value(":status", "approved")
            .value(":grant", &to_json(grant)?),
            None => Expr::new(
                "SET grant_status = :status, decided_at = :now, \
                     delivery_status = :d_pending, delivery_attempts = :zero, \
                     delivery_next_attempt_at = :now \
                 REMOVE delivery_leased_until, delivery_last_error",
            )
            .value(":status", "denied"),
        }
        .value(":now", now)
        .value(":d_pending", "pending")
        .value(":zero", 0_i64);
        let pending = Expr::new("grant_status = :pending AND expires_at > :now")
            .value(":pending", "pending")
            .value(":now", now);
        let pointer = Item::new(delivery_pointer_key(hash), "ciba_delivery")
            .with("auth_req_id_hash", hash)
            .with("approval_id", approval_id)
            .with("expires_at", expires_at)
            .with_ttl(expires_at + retention());
        let mut tx = Tx::new();
        let req_idx = tx.update(&self.table, key, update, Some(pending));
        tx.put(&self.table, pointer, None);
        match self.table.commit(tx).await {
            Ok(()) => Ok(true),
            Err(e) if e.failed_at(req_idx) => Ok(false),
            Err(e) => Err(e.unexpected("deciding a backchannel request")),
        }
    }
}

#[async_trait]
impl BackchannelStore for DynamoBackchannelStore {
    async fn create(&self, new: NewBackchannelRequest) -> Result<(), Error> {
        require_account(&self.table, new.org_id, new.user_id).await?;
        let at = now();
        let garbage_at = new.expires_at + retention();
        let hash = new.auth_req_id_hash.as_str();
        let item = Item::new(ciba_key(hash), "backchannel_request")
            .with("auth_req_id_hash", hash)
            .with("approval_id", new.approval_id)
            .with("client_id", new.client_id)
            .with("org_id", new.org_id)
            .with("user_id", new.user_id)
            .with_opt("agent_id", new.agent_id)
            .with("delivery_mode", new.delivery_mode.as_str())
            .with_opt("notification_endpoint", new.notification_endpoint)
            .with_opt("notification_token", new.notification_token_sealed.as_ref())
            .with("parameters", &to_json(&new.parameters)?)
            .with("grant_status", "pending")
            .with("csrf", new.csrf)
            .with("interval_seconds", new.interval_seconds)
            .with("created_at", at)
            .with("expires_at", new.expires_at)
            .with_ttl(garbage_at);
        let of_user = format!("CIBA#{}#{}", time_key(at), new.approval_id);
        let mut tx = Tx::new();
        tx.put(&self.table, item, Some(Expr::absent()));
        for key in [
            approval_key(new.approval_id),
            Key::new(user_pk(new.user_id), of_user),
        ] {
            let pointer = Item::new(key, "backchannel_pointer")
                .with("auth_req_id_hash", hash)
                .with("expires_at", new.expires_at)
                .with_ttl(garbage_at);
            tx.put(&self.table, pointer, Some(Expr::absent()));
        }
        self.table
            .commit(tx)
            .await
            .map_err(|e| e.unexpected("the request or approval id is taken"))
    }

    async fn get(&self, auth_req_id_hash: &str) -> Result<Option<BackchannelRequest>, Error> {
        let item = self.table.get(ciba_key(auth_req_id_hash)).await?;
        let item = in_live_org(&self.table, item).await?;
        item.as_ref().map(backchannel_from).transpose()
    }

    async fn get_by_approval(
        &self,
        approval_id: Uuid,
    ) -> Result<Option<BackchannelRequest>, Error> {
        let Some(key) = self.key_of_approval(approval_id).await? else {
            return Ok(None);
        };
        let item = in_live_org(&self.table, self.table.get(key).await?).await?;
        item.as_ref().map(backchannel_from).transpose()
    }

    async fn pending_for_user(
        &self,
        user_id: Uuid,
        now: DateTime<Utc>,
    ) -> Result<Vec<BackchannelRequest>, Error> {
        let pk = user_pk(user_id);
        let range = Range {
            index: None,
            partition: &pk,
            from: "CIBA#",
            to: CIBA_USER_END,
            newest_first: true,
            page: SCAN_PAGE,
        };
        let mut keys = Vec::new();
        let mut scanned = 0usize;
        let mut start = None;
        loop {
            let (page, next) = self.table.range(&range, start).await?;
            for pointer in page {
                scanned += 1;
                if pointer.time("expires_at")? > now {
                    keys.push(ciba_key(pointer.str("auth_req_id_hash")?));
                }
                if scanned >= MAX_PENDING_SCAN || keys.len() >= MAX_PENDING_SCAN {
                    break;
                }
            }
            if next.is_none() || scanned >= MAX_PENDING_SCAN || keys.len() >= MAX_PENDING_SCAN {
                break;
            }
            start = next;
        }
        let mut pending = Vec::new();
        for item in self.table.get_many(&keys).await?.iter().flatten() {
            let request = backchannel_from(item)?;
            if request.status == BackchannelStatus::Pending && request.expires_at > now {
                pending.push(request);
            }
        }
        let live_orgs = live_org_ids(&self.table, pending.iter().map(|r| r.org_id)).await?;
        let mut current: Vec<BackchannelRequest> = pending
            .into_iter()
            .filter(|r| live_orgs.contains(&r.org_id))
            .collect();
        current.sort_by_key(|r| std::cmp::Reverse((r.created_at, r.approval_id)));
        current.truncate(MAX_PENDING);
        Ok(current)
    }

    async fn poll(
        &self,
        auth_req_id_hash: &str,
        now: DateTime<Utc>,
    ) -> Result<BackchannelPoll, Error> {
        Ok(
            match poll(&self.table, ciba_key(auth_req_id_hash), now).await? {
                Some((item, decision)) => BackchannelPoll::Found {
                    request: Box::new(backchannel_from(&item)?),
                    decision,
                },
                None => BackchannelPoll::Unknown,
            },
        )
    }

    async fn approve(
        &self,
        approval_id: Uuid,
        grant: &ApprovedGrant,
        now: DateTime<Utc>,
    ) -> Result<bool, Error> {
        self.decide(approval_id, Some(grant), now).await
    }

    async fn deny(&self, approval_id: Uuid, now: DateTime<Utc>) -> Result<bool, Error> {
        self.decide(approval_id, None, now).await
    }

    async fn consume(
        &self,
        auth_req_id_hash: &str,
        now: DateTime<Utc>,
    ) -> Result<Option<ApprovedGrant>, Error> {
        consume(&self.table, ciba_key(auth_req_id_hash), now).await
    }

    async fn claim_pending_deliveries(
        &self,
        limit: u32,
        now: DateTime<Utc>,
        lease: Duration,
        only_approval: Option<Uuid>,
    ) -> Result<Vec<BackchannelDelivery>, Error> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let effective_lease = lease.max(Duration::microseconds(1));
        let mut stale_pointers = Vec::new();
        let items: Vec<Option<Item>> = if let Some(approval_id) = only_approval {
            match self.key_of_approval(approval_id).await? {
                Some(key) => vec![self.table.get(key).await?],
                None => return Ok(Vec::new()),
            }
        } else {
            let scan_cap = (limit as usize)
                .saturating_mul(4)
                .clamp(SCAN_PAGE as usize, MAX_DELIVERY_SCAN);
            let range = Range {
                index: None,
                partition: CIBA_DELIVERY_PK,
                from: DELIVERY_START,
                to: DELIVERY_END,
                newest_first: false,
                page: SCAN_PAGE,
            };
            let mut keys = Vec::new();
            let mut scanned = 0usize;
            let mut start = None;
            loop {
                let (page, next) = self.table.range(&range, start).await?;
                for pointer in page {
                    scanned += 1;
                    let hash = pointer.str("auth_req_id_hash")?;
                    if pointer.time("expires_at")? <= now {
                        stale_pointers.push(delivery_pointer_key(hash));
                    } else {
                        keys.push(ciba_key(hash));
                    }
                    if scanned >= scan_cap {
                        break;
                    }
                }
                if next.is_none() || scanned >= scan_cap {
                    break;
                }
                start = next;
            }
            if keys.is_empty() {
                if !stale_pointers.is_empty() {
                    let _ = self.table.delete_many(&stale_pointers).await;
                }
                return Ok(Vec::new());
            }
            self.table.get_many(&keys).await?
        };

        let fetched: Vec<Item> = items.into_iter().flatten().collect();
        let mut org_ids = Vec::with_capacity(fetched.len());
        for item in &fetched {
            if let Some(org_id) = item.opt_uuid("org_id")? {
                org_ids.push(org_id);
            }
        }
        let live_orgs = live_org_ids(&self.table, org_ids).await?;

        let mut candidates: Vec<(DateTime<Utc>, BackchannelRequest, u32)> = Vec::new();
        for item in fetched {
            let hash = item.str("auth_req_id_hash")?.to_string();
            let org_live = item
                .opt_uuid("org_id")?
                .is_none_or(|id| live_orgs.contains(&id));
            if !org_live {
                stale_pointers.push(delivery_pointer_key(&hash));
                continue;
            }
            let request = backchannel_from(&item)?;
            let is_pending_delivery = item.opt_str("delivery_status")? == Some("pending");
            let eligible_status = matches!(
                request.status,
                BackchannelStatus::Approved | BackchannelStatus::Denied
            );
            if !is_pending_delivery || !eligible_status || request.expires_at <= now {
                stale_pointers.push(delivery_pointer_key(&hash));
                continue;
            }
            let next_at = item.opt_time("delivery_next_attempt_at")?.unwrap_or(now);
            let lease_clear = item
                .opt_time("delivery_leased_until")?
                .is_none_or(|until| until <= now);
            if next_at <= now && lease_clear {
                let attempts =
                    u32::try_from(item.opt_int("delivery_attempts")?.unwrap_or(0).max(0))
                        .unwrap_or(0);
                candidates.push((next_at, request, attempts));
            }
        }
        candidates.sort_by_key(|(next_at, req, _)| (*next_at, req.approval_id));

        let mut claimed = Vec::new();
        for (_, request, attempts) in candidates {
            if claimed.len() >= limit as usize {
                break;
            }
            let lease_update = Expr::new("SET delivery_leased_until = :lease")
                .value(":lease", now + effective_lease);
            let condition = Expr::new(
                "delivery_status = :pending AND expires_at > :now \
                 AND delivery_next_attempt_at <= :now \
                 AND (attribute_not_exists(delivery_leased_until) OR delivery_leased_until <= :now)",
            )
            .value(":pending", "pending")
            .value(":now", now);
            if change_once(
                &self.table,
                ciba_key(&request.auth_req_id_hash),
                lease_update,
                condition,
            )
            .await?
            {
                claimed.push(BackchannelDelivery { request, attempts });
            }
        }

        if !stale_pointers.is_empty() {
            let _ = self.table.delete_many(&stale_pointers).await;
        }
        Ok(claimed)
    }

    async fn complete_delivery(
        &self,
        auth_req_id_hash: &str,
        now: DateTime<Utc>,
        consume: bool,
    ) -> Result<(), Error> {
        let key = ciba_key(auth_req_id_hash);
        let Some(item) = self.table.get(key.clone()).await? else {
            let _ = self
                .table
                .delete_many(&[delivery_pointer_key(auth_req_id_hash)])
                .await;
            return Ok(());
        };
        let should_consume = consume && item.str("grant_status")? == "approved";
        let (update, cond) = if should_consume {
            (
                Expr::new(
                    "SET delivery_status = :delivered, grant_status = :consumed, \
                         consumed_at = :now \
                     REMOVE delivery_leased_until, delivery_last_error",
                )
                .value(":delivered", "delivered")
                .value(":consumed", "consumed")
                .value(":now", now),
                Expr::new("grant_status = :approved").value(":approved", "approved"),
            )
        } else {
            (
                Expr::new(
                    "SET delivery_status = :delivered \
                     REMOVE delivery_leased_until, delivery_last_error",
                )
                .value(":delivered", "delivered"),
                Expr::exists(),
            )
        };
        let mut tx = Tx::new();
        tx.update(&self.table, key.clone(), update, Some(cond));
        tx.delete(&self.table, delivery_pointer_key(auth_req_id_hash), None);
        match self.table.commit(tx).await {
            Ok(()) => Ok(()),
            Err(TxError::Condition(_)) if should_consume => {
                // Status changed concurrently; still mark delivered and drop pointer.
                let mut fallback = Tx::new();
                fallback.update(
                    &self.table,
                    key,
                    Expr::new(
                        "SET delivery_status = :delivered \
                         REMOVE delivery_leased_until, delivery_last_error",
                    )
                    .value(":delivered", "delivered"),
                    Some(Expr::exists()),
                );
                fallback.delete(&self.table, delivery_pointer_key(auth_req_id_hash), None);
                match self.table.commit(fallback).await {
                    Ok(()) | Err(TxError::Condition(_)) => Ok(()),
                    Err(TxError::Failed(e)) => Err(e),
                }
            }
            Err(TxError::Condition(_)) => Ok(()),
            Err(TxError::Failed(e)) => Err(e),
        }
    }

    async fn retry_delivery(
        &self,
        auth_req_id_hash: &str,
        attempts: u32,
        next_attempt_at: DateTime<Utc>,
        error: &str,
    ) -> Result<(), Error> {
        let update = Expr::new(
            "SET delivery_status = :pending, delivery_attempts = :attempts, \
                 delivery_next_attempt_at = :next, delivery_last_error = :err \
             REMOVE delivery_leased_until",
        )
        .value(":pending", "pending")
        .value(":attempts", i64::from(attempts))
        .value(":next", next_attempt_at)
        .value(":err", error);
        let cond = Expr::new("delivery_status = :pending").value(":pending", "pending");
        let _ = change_once(&self.table, ciba_key(auth_req_id_hash), update, cond).await?;
        Ok(())
    }

    async fn fail_delivery(
        &self,
        auth_req_id_hash: &str,
        attempts: u32,
        error: &str,
    ) -> Result<(), Error> {
        let update = Expr::new(
            "SET delivery_status = :failed, delivery_attempts = :attempts, \
                 delivery_last_error = :err \
             REMOVE delivery_leased_until",
        )
        .value(":failed", "failed")
        .value(":attempts", i64::from(attempts))
        .value(":err", error);
        let cond = Expr::new("delivery_status = :pending").value(":pending", "pending");
        let mut tx = Tx::new();
        tx.update(&self.table, ciba_key(auth_req_id_hash), update, Some(cond));
        tx.delete(&self.table, delivery_pointer_key(auth_req_id_hash), None);
        match self.table.commit(tx).await {
            Ok(()) | Err(TxError::Condition(_)) => Ok(()),
            Err(TxError::Failed(e)) => Err(e),
        }
    }
}
