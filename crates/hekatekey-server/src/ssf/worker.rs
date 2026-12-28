//! The delivery worker. One pass ([`run_once`]):
//!
//! 1. **Fan out** every unprocessed outbox event to the streams that want
//!    it (`hekatekey_identity::ssf::plan_delivery`), exactly once.
//! 2. **Sign** queued SETs (only while unsealed; a sealed process leaves
//!    them for an unsealed one).
//! 3. **Push** the head SET of each push stream that is due, in parallel
//!    across streams and in order within one; on failure retry with
//!    exponential backoff (`hekatekey_identity::ssf::delivery::retry_delay`)
//!    until `ssf.push.maxAttempts`, then give the SET up (kept as a failed
//!    record for a week) so the stream moves on.
//! 4. Once an hour, **prune** processed outbox rows and week-old failures,
//!    and SETs nobody collected within 30 days.
//!
//! [`spawn`] runs passes forever: after every emitted event in this process
//! (the service's `wake`), and at least every [`TICK`] — which is how
//! events emitted by another instance, and retries coming due, are picked
//! up. Several instances may run it at once (see `PgSsfStore`).

use std::sync::Arc;
use std::time::{Duration as StdDuration, Instant};

use chrono::{Duration, Utc};
use hekatekey_core::Error;
use hekatekey_identity::ssf::delivery::{retry_delay, PushOutcome};
use hekatekey_identity::ssf::plan_delivery;
use hekatekey_identity::ssf::set::sign_set;
use hekatekey_identity::ssf::store::{Delivery, Stream};
use hekatekey_identity::ssf::subject::StreamSubject;

use super::{push_authorization_label, transmitter};
use crate::state::HekatekeyState;

/// The longest a worker sleeps between passes.
pub const TICK: StdDuration = StdDuration::from_secs(2);
/// Outbox events and deliveries handled per batch.
const BATCH: u32 = 100;
/// Push streams served per pass.
const PUSH_BATCH: u32 = 50;
/// How often housekeeping runs, and what it drops.
const PRUNE_EVERY: StdDuration = StdDuration::from_secs(3600);
const KEEP_FOR: Duration = Duration::days(7);
/// A queued SET nobody collected (a poll stream nobody polls, a push
/// stream held paused) is dropped after this long.
const ABANDONED_AFTER: Duration = Duration::days(30);

/// What one pass did.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PassReport {
    pub fanned_out: u32,
    pub signed: u32,
    pub pushed: u32,
    pub push_failures: u32,
}

/// Sign every queued SET not signed yet, and wake the polls waiting for
/// one. No-op while sealed.
pub async fn sign_pending(state: &HekatekeyState) -> Result<u32, Error> {
    if state.tokens.is_sealed() {
        return Ok(0);
    }
    let service = &state.ssf;
    let _signing = service.signing.lock().await;
    let mut signed = 0;
    loop {
        let batch = service.store.unsigned_deliveries(BATCH).await?;
        if batch.is_empty() {
            return Ok(signed);
        }
        let signer = service.signer(state).await?;
        for delivery in &batch {
            let set = sign_set(&signer.key, &signer.kid, &delivery.claims)?;
            service.store.store_signed(delivery.seq, &set).await?;
            signed += 1;
        }
        service.signed.notify_waiters();
        if batch.len() < BATCH as usize {
            return Ok(signed);
        }
    }
}

/// One pass. See the module doc comment.
pub async fn run_once(state: &HekatekeyState) -> Result<PassReport, Error> {
    let settings = state
        .settings
        .snapshot()
        .await
        .map_err(|e| Error::Internal(format!("loading settings: {e}")))?
        .global();
    let Some(transmitter) = transmitter(&settings) else {
        return Ok(PassReport::default());
    };
    let service = &state.ssf;
    let mut report = PassReport::default();

    let planner = transmitter.clone();
    let plan = move |event: &hekatekey_identity::security_event::SecurityEvent,
                     stream: &Stream,
                     subjects: &[StreamSubject]| {
        plan_delivery(&planner, event, stream, subjects)
    };
    loop {
        let processed = service
            .store
            .fan_out(&transmitter.issuer, BATCH, &plan)
            .await?;
        report.fanned_out += processed;
        if processed < BATCH {
            break;
        }
    }

    if state.tokens.is_sealed() {
        return Ok(report);
    }
    report.signed = sign_pending(state).await?;

    let client = Arc::new(super::push::PushClient::new(
        state.outbound.clone(),
        settings.ssf.push_timeout,
    ));
    let lease = Duration::from_std(settings.ssf.push_timeout).unwrap_or(Duration::seconds(10))
        + Duration::seconds(30);
    let claimed = service
        .store
        .claim_push(PUSH_BATCH, Utc::now(), lease)
        .await?;
    let mut tasks = tokio::task::JoinSet::new();
    for (stream, delivery) in claimed {
        let state = state.clone();
        let client = client.clone();
        let max_attempts = settings.ssf.push_max_attempts;
        tasks
            .spawn(async move { push_one(&state, &client, &stream, delivery, max_attempts).await });
    }
    while let Some(result) = tasks.join_next().await {
        match result {
            Ok(Ok(true)) => report.pushed += 1,
            Ok(Ok(false)) => report.push_failures += 1,
            Ok(Err(e)) => tracing::error!(error = %e, "ssf push bookkeeping failed"),
            Err(e) => tracing::error!(error = %e, "ssf push task failed"),
        }
    }

    let prune_due = {
        let mut last = service.last_prune.lock().expect("prune lock");
        let due = last.is_none_or(|at| at.elapsed() >= PRUNE_EVERY);
        if due {
            *last = Some(Instant::now());
        }
        due
    };
    if prune_due {
        let now = Utc::now();
        let pruned = service
            .store
            .prune(now - KEEP_FOR, now - ABANDONED_AFTER)
            .await?;
        tracing::debug!(pruned, "ssf housekeeping");
    }
    Ok(report)
}

/// Push one SET. `Ok(true)` when delivered.
async fn push_one(
    state: &HekatekeyState,
    client: &super::push::PushClient,
    stream: &Stream,
    delivery: Delivery,
    max_attempts: u32,
) -> Result<bool, Error> {
    let store = &state.ssf.store;
    let (Some(url), Some(set)) = (&stream.endpoint_url, &delivery.set_jwt) else {
        store
            .push_failed(delivery.seq, None, "the stream has no push endpoint")
            .await?;
        return Ok(false);
    };
    let authorization = match &stream.push_authorization {
        Some(sealed) => {
            let opened = state
                .tokens
                .open_secret(&push_authorization_label(&stream.stream_id), sealed)?;
            Some(String::from_utf8_lossy(&opened).into_owned())
        }
        None => None,
    };
    let outcome = client.deliver(url, authorization.as_deref(), set).await;
    let attempt = u32::try_from(delivery.attempts).unwrap_or(0) + 1;
    match outcome {
        PushOutcome::Delivered => {
            store.push_succeeded(delivery.seq).await?;
            tracing::debug!(stream_id = %stream.stream_id, jti = %delivery.jti, "SET pushed");
            Ok(true)
        }
        PushOutcome::Retry {
            reason,
            retry_after,
        } if attempt < max_attempts => {
            let delay = retry_delay(attempt, retry_after, rand_fraction());
            tracing::info!(stream_id = %stream.stream_id, jti = %delivery.jti, attempt, %reason,
                "SET push failed; will retry");
            store
                .push_failed(delivery.seq, Some(Utc::now() + delay), &reason)
                .await?;
            Ok(false)
        }
        PushOutcome::Retry { reason, .. } | PushOutcome::Rejected { reason } => {
            tracing::warn!(stream_id = %stream.stream_id, jti = %delivery.jti, attempt, %reason,
                "SET push given up");
            store.push_failed(delivery.seq, None, &reason).await?;
            Ok(false)
        }
    }
}

/// A fraction in `[0, 1)` for retry jitter; needs no cryptographic quality.
fn rand_fraction() -> f64 {
    let nanos = Utc::now().timestamp_subsec_nanos();
    f64::from(nanos % 1000) / 1000.0
}

/// Run passes forever (see the module doc comment). Returns the task.
pub fn spawn(state: HekatekeyState) -> tokio::task::JoinHandle<()> {
    spawn_with_shutdown(state, std::future::pending())
}

/// Run SSF delivery passes until `shutdown` resolves.
pub fn spawn_with_shutdown<F>(state: HekatekeyState, shutdown: F) -> tokio::task::JoinHandle<()>
where
    F: std::future::Future<Output = ()> + Send + 'static,
{
    let state = Arc::new(state);
    tokio::spawn(async move {
        tokio::pin!(shutdown);
        loop {
            if let Err(e) = run_once(&state).await {
                tracing::error!(error = %e, "ssf delivery pass failed");
            }
            tokio::select! {
                _ = &mut shutdown => {
                    tracing::info!("ssf delivery worker shutting down");
                    break;
                }
                _ = state.ssf.wake.notified() => {}
                _ = tokio::time::sleep(TICK) => {}
            }
        }
    })
}
