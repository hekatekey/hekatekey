//! See the crate documentation.

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use chrono::{DateTime, Duration, TimeZone, Utc};
use hekatekey_core::Error;
use hekatekey_identity::audit::{AuditEventType, AuditQuery, NewAuditEvent};
use hekatekey_identity::keycloak_import::CredentialExport;
use hekatekey_identity::keycloak_second_factors::recovery_codes_from_keycloak;
use hekatekey_identity::lockout::{
    is_locked, Cleared, FailedFactor, GrowthStrategy, LockoutGrowth, LockoutKey, LockoutPolicy,
};
use hekatekey_identity::mfa::generate_current_totp_code;
use hekatekey_identity::mfa_challenge::{
    generate_challenge_token, hash_challenge_token, FirstFactor, FirstStep,
    MAX_MFA_CHALLENGE_ATTEMPTS,
};
use hekatekey_identity::otp::{
    ImportedOtp, NewOtp, OtpAlgorithm, OtpCheck, OtpChoice, OtpKind, OtpParameters,
};
use hekatekey_identity::rate_limit::{check_rate_limit, RateLimitPolicy};
use serde_json::json;
use sha2::{Digest, Sha512};
use uuid::Uuid;

use crate::Stores;

async fn user_in_org(stores: &Stores, email: &str) -> (Uuid, Uuid) {
    let orgs = stores.orgs.clone();
    let org = orgs.create_organization("Acme").await.unwrap();
    let user = orgs
        .upsert_user(Uuid::now_v7(), Some(email), None)
        .await
        .unwrap();
    (user.user_id, org.org_id)
}

pub async fn lockout_counts_locks_and_clears(stores: &Stores) {
    let (user_id, _) = user_in_org(stores, "lock@acme.test").await;
    let store = stores.lockouts.clone();
    let key = LockoutKey::deployment(user_id);
    let policy = LockoutPolicy::default();
    let now = Utc.with_ymd_and_hms(2026, 3, 21, 10, 0, 0).unwrap();

    // An unknown user reads as "no failures", never an error.
    let unknown = store
        .get_lockout_state(LockoutKey::deployment(Uuid::now_v7()))
        .await
        .unwrap();
    assert_eq!(unknown.failed_attempts, 0);

    for attempt in 1..=4 {
        let outcome = store
            .record_failed_attempt(key, &policy, FailedFactor::Password, now)
            .await
            .unwrap();
        assert_eq!(outcome.state.failed_attempts, attempt);
        assert!(!outcome.newly_locked);
    }
    let fifth = store
        .record_failed_attempt(key, &policy, FailedFactor::Password, now)
        .await
        .unwrap();
    assert!(fifth.newly_locked);
    let stored = store.get_lockout_state(key).await.unwrap();
    assert!(is_locked(&stored, now));
    assert_eq!(stored.locked_until, Some(now + Duration::minutes(15)));

    // Failing while locked does not extend the lock.
    let during = store
        .record_failed_attempt(
            key,
            &policy,
            FailedFactor::Password,
            now + Duration::minutes(10),
        )
        .await
        .unwrap();
    assert!(!during.newly_locked);
    assert_eq!(during.state.locked_until, stored.locked_until);

    store.clear(key, Cleared::Everything).await.unwrap();
    let cleared = store.get_lockout_state(key).await.unwrap();
    assert_eq!(cleared.failed_attempts, 0);
    assert!(!is_locked(&cleared, now));
    // Idempotent.
    store.clear(key, Cleared::Everything).await.unwrap();
}

pub async fn a_permanent_lock_ends_only_when_cleared(stores: &Stores) {
    let (user_id, _) = user_in_org(stores, "forever@acme.test").await;
    let store = stores.lockouts.clone();
    let key = LockoutKey::deployment(user_id);
    let policy = LockoutPolicy {
        max_failed_attempts: 2,
        growth: Some(LockoutGrowth {
            strategy: GrowthStrategy::Multiple,
            longest: Duration::minutes(15),
            quick_window: Duration::zero(),
            quick_lock: Duration::zero(),
            permanent: true,
            temporary_lockouts: 1,
            second_factor_failures: 0,
        }),
        ..LockoutPolicy::default()
    };
    let mut now = Utc.with_ymd_and_hms(2026, 3, 21, 10, 0, 0).unwrap();
    for factor in [FailedFactor::Password, FailedFactor::Second] {
        let failure = store.record_failed_attempt(key, &policy, factor, now);
        failure.await.unwrap();
    }
    let stored = store.get_lockout_state(key).await.unwrap();
    assert_eq!(stored.temporary_lockouts, 1);
    assert_eq!(stored.second_factor_failures, 1);
    assert!(!stored.permanent && is_locked(&stored, now));

    now += Duration::minutes(16);
    let last = store.record_failed_attempt(key, &policy, FailedFactor::Password, now);
    assert!(last.await.unwrap().newly_locked);
    let stored = store.get_lockout_state(key).await.unwrap();
    assert!(is_locked(&stored, now + Duration::days(3650)));

    store.clear(key, Cleared::Everything).await.unwrap();
    let cleared = store.get_lockout_state(key).await.unwrap();
    assert_eq!(cleared, Default::default());
}

pub async fn an_organizations_count_is_apart_from_the_deployments(stores: &Stores) {
    let (user_id, org_id) = user_in_org(stores, "apart@acme.test").await;
    let store = stores.lockouts.clone();
    let policy = LockoutPolicy {
        max_failed_attempts: 2,
        ..LockoutPolicy::default()
    };
    let now = Utc::now();
    let other = stores.orgs.create_organization("Other").await.unwrap();
    let keys = [
        LockoutKey::organization(user_id, org_id),
        LockoutKey::organization(user_id, other.org_id),
        LockoutKey::deployment(user_id),
    ];
    let counts = || async {
        let mut counts = Vec::new();
        for key in keys {
            let state = store.get_lockout_state(key).await.unwrap();
            counts.push((state.failed_attempts, state.second_factor_failures));
        }
        counts
    };
    let fail = |key, factor| {
        let store = store.clone();
        async move {
            let failure = store.record_failed_attempt(key, &policy, factor, now);
            failure.await.unwrap()
        }
    };
    assert!(!fail(keys[0], FailedFactor::Second).await.newly_locked);
    assert!(fail(keys[0], FailedFactor::Password).await.newly_locked);
    fail(keys[2], FailedFactor::Password).await;
    assert_eq!(counts().await, [(2, 1), (0, 0), (1, 0)]);

    // A password proven forgets the failures, not the wrong second factors.
    store.clear(keys[0], Cleared::Password).await.unwrap();
    let state = store.get_lockout_state(keys[0]).await.unwrap();
    assert!(!is_locked(&state, now));
    assert_eq!(counts().await, [(0, 1), (0, 0), (1, 0)]);
    fail(keys[1], FailedFactor::Second).await;
    store.clear(keys[2], Cleared::Everything).await.unwrap();
    assert_eq!(counts().await, [(0, 1), (1, 1), (0, 0)]);

    // A new password does so everywhere, but for a permanent lock.
    let forever = LockoutPolicy {
        growth: Some(LockoutGrowth {
            strategy: GrowthStrategy::Multiple,
            longest: Duration::minutes(15),
            quick_window: Duration::zero(),
            quick_lock: Duration::zero(),
            permanent: true,
            temporary_lockouts: 0,
            second_factor_failures: 0,
        }),
        max_failed_attempts: 1,
        ..policy
    };
    let locked = store.record_failed_attempt(keys[2], &forever, FailedFactor::Password, now);
    assert!(locked.await.unwrap().state.permanent);
    store.clear_password_failures(user_id).await.unwrap();
    assert_eq!(counts().await, [(0, 1), (0, 1), (1, 0)]);
    let state = store.get_lockout_state(keys[2]).await.unwrap();
    assert!(state.permanent);
    store.clear(keys[2], Cleared::Password).await.unwrap();
    let kept = store.get_lockout_state(keys[2]).await.unwrap();
    assert_eq!(kept, state);
    // Nothing to clear is no error.
    let unknown = Uuid::now_v7();
    store.clear_password_failures(unknown).await.unwrap();
    let unknown = LockoutKey::deployment(unknown);
    store.clear(unknown, Cleared::Password).await.unwrap();
}

pub async fn concurrent_failures_are_all_counted(stores: &Stores) {
    let (user_id, _) = user_in_org(stores, "race@acme.test").await;
    let store = stores.lockouts.clone();
    let key = LockoutKey::deployment(user_id);
    let policy = LockoutPolicy {
        max_failed_attempts: 1_000,
        ..LockoutPolicy::default()
    };
    let now = Utc::now();
    let tasks: Vec<_> = (0..12)
        .map(|_| {
            let store = store.clone();
            tokio::spawn(async move {
                store
                    .record_failed_attempt(key, &policy, FailedFactor::Password, now)
                    .await
            })
        })
        .collect();
    for task in tasks {
        task.await.unwrap().unwrap();
    }
    assert_eq!(
        store.get_lockout_state(key).await.unwrap().failed_attempts,
        12,
        "a lost update would let an attacker exceed the limit"
    );
}

pub async fn rate_limit_counts_exactly_under_concurrency(stores: &Stores) {
    let store = stores.rate_limits.clone();
    let policy = RateLimitPolicy {
        max_requests: 5,
        window: Duration::minutes(15),
    };
    let now = Utc::now();

    let tasks: Vec<_> = (0..8)
        .map(|_| {
            let store = store.clone();
            tokio::spawn(async move {
                check_rate_limit(store.as_ref(), "login:203.0.113.7", &policy, now)
                    .await
                    .unwrap()
                    .allowed
            })
        })
        .collect();
    let mut allowed = 0;
    for task in tasks {
        if task.await.unwrap() {
            allowed += 1;
        }
    }
    assert_eq!(allowed, 5, "exactly the limit passes, however it races");

    // Another key is independent.
    assert!(
        check_rate_limit(store.as_ref(), "login:203.0.113.8", &policy, now)
            .await
            .unwrap()
            .allowed
    );
}

fn by_password(began_at: DateTime<Utc>) -> FirstStep {
    FirstStep {
        factor: FirstFactor::Password,
        began_at,
        password_set_at: None,
    }
}

pub async fn mfa_challenges_are_single_use_expire_and_burn_after_too_many_wrong_codes(
    stores: &Stores,
) {
    let (user_id, org_id) = user_in_org(stores, "challenge@acme.test").await;
    let store = stores.mfa_challenges.clone();

    // Open, then consumed exactly once even when raced.
    let token = generate_challenge_token();
    let challenge = store
        .create_challenge(
            user_id,
            org_id,
            &hash_challenge_token(&token),
            Duration::minutes(5),
            by_password(crate::after_all()),
        )
        .await
        .unwrap();
    assert_eq!(challenge.user_id, user_id);
    assert_eq!(challenge.org_id, org_id);
    let found = store
        .find_open_challenge(&hash_challenge_token(&token), Utc::now())
        .await
        .unwrap()
        .expect("open");
    assert_eq!(found.challenge_id, challenge.challenge_id);
    // The raw token never matches: only its hash is stored.
    assert!(store
        .find_open_challenge(&token, Utc::now())
        .await
        .unwrap()
        .is_none());

    let now = Utc::now();
    let tasks: Vec<_> = (0..6)
        .map(|_| {
            let store = store.clone();
            let id = challenge.challenge_id;
            tokio::spawn(async move { store.consume_challenge(id, now).await.unwrap() })
        })
        .collect();
    let mut consumed = 0;
    for task in tasks {
        if task.await.unwrap() {
            consumed += 1;
        }
    }
    assert_eq!(consumed, 1, "one challenge, one session");
    assert!(store
        .find_open_challenge(&hash_challenge_token(&token), Utc::now())
        .await
        .unwrap()
        .is_none());

    // What the first step was is kept: it decides what the second may be.
    for factor in FirstFactor::ALL {
        let hash = hash_challenge_token(&generate_challenge_token());
        let first = FirstStep {
            factor,
            began_at: crate::after_all(),
            password_set_at: None,
        };
        let kept = store
            .create_challenge(user_id, org_id, &hash, Duration::minutes(5), first)
            .await
            .unwrap();
        assert_eq!(kept.first_factor, factor);
        let found = store.find_open_challenge(&hash, Utc::now()).await.unwrap();
        assert_eq!(found.unwrap().first_factor, factor);
    }

    // Expired: not found, not consumable.
    let expired_token = generate_challenge_token();
    let expired = store
        .create_challenge(
            user_id,
            org_id,
            &hash_challenge_token(&expired_token),
            Duration::minutes(5),
            by_password(crate::after_all()),
        )
        .await
        .unwrap();
    let later = Utc::now() + Duration::minutes(6);
    assert!(store
        .find_open_challenge(&hash_challenge_token(&expired_token), later)
        .await
        .unwrap()
        .is_none());
    assert!(!store
        .consume_challenge(expired.challenge_id, later)
        .await
        .unwrap());

    // Burned after the attempt limit.
    let burn_token = generate_challenge_token();
    let burn = store
        .create_challenge(
            user_id,
            org_id,
            &hash_challenge_token(&burn_token),
            Duration::minutes(5),
            by_password(crate::after_all()),
        )
        .await
        .unwrap();
    for expected in 1..MAX_MFA_CHALLENGE_ATTEMPTS {
        assert_eq!(
            store
                .record_failed_attempt(burn.challenge_id)
                .await
                .unwrap(),
            expected
        );
        assert!(store
            .find_open_challenge(&hash_challenge_token(&burn_token), Utc::now())
            .await
            .unwrap()
            .is_some());
    }
    assert_eq!(
        store
            .record_failed_attempt(burn.challenge_id)
            .await
            .unwrap(),
        MAX_MFA_CHALLENGE_ATTEMPTS
    );
    assert!(store
        .find_open_challenge(&hash_challenge_token(&burn_token), Utc::now())
        .await
        .unwrap()
        .is_none());
    assert!(!store
        .consume_challenge(burn.challenge_id, Utc::now())
        .await
        .unwrap());
}

pub async fn audit_events_are_recorded_sanitized_filtered_and_paginated(stores: &Stores) {
    let store = stores.audit.clone();
    let org_a = Uuid::now_v7();
    let org_b = Uuid::now_v7();
    let alice = Uuid::now_v7();
    let bob = Uuid::now_v7();
    let base = Utc.with_ymd_and_hms(2026, 3, 21, 10, 0, 0).unwrap();

    let first = store
        .record(
            NewAuditEvent::new(AuditEventType::LoginSucceeded)
                .org(org_a)
                .actor_user(alice)
                .ip(Some("203.0.113.7"))
                .user_agent(Some("test-agent"))
                .metadata(json!({ "method": "password", "password": "hunter2" }))
                .occurred_at(base),
        )
        .await
        .unwrap();
    assert_eq!(first.event_type, AuditEventType::LoginSucceeded);
    assert_eq!(first.created_at, base, "the event's own time is kept");
    assert_eq!(first.metadata["method"], "password");
    assert_eq!(first.metadata["password"], "[REDACTED]");
    assert_eq!(first.ip.as_deref(), Some("203.0.113.7"));

    for minute in 1..=4 {
        store
            .record(
                NewAuditEvent::new(AuditEventType::LoginFailed)
                    .org(org_a)
                    .target_user(bob)
                    .occurred_at(base + Duration::minutes(minute)),
            )
            .await
            .unwrap();
    }
    store
        .record(
            NewAuditEvent::new(AuditEventType::Logout)
                .org(org_b)
                .actor_user(alice)
                .occurred_at(base + Duration::minutes(5)),
        )
        .await
        .unwrap();
    // No org at all: never matches an org filter.
    store
        .record(
            NewAuditEvent::new(AuditEventType::LoginFailed)
                .occurred_at(base + Duration::minutes(6)),
        )
        .await
        .unwrap();

    // Org scoping is exact.
    let org_a_page = store
        .list(&AuditQuery {
            org_id: Some(org_a),
            ..AuditQuery::default()
        })
        .await
        .unwrap();
    assert_eq!(org_a_page.events.len(), 5);
    assert!(org_a_page.events.iter().all(|e| e.org_id == Some(org_a)));
    // Newest first.
    assert!(org_a_page
        .events
        .windows(2)
        .all(|pair| pair[0].created_at >= pair[1].created_at));
    assert!(org_a_page.next_cursor.is_none());

    // By user matches actor or target, still within the org.
    let alice_in_a = store
        .list(&AuditQuery {
            org_id: Some(org_a),
            user_id: Some(alice),
            ..AuditQuery::default()
        })
        .await
        .unwrap();
    assert_eq!(alice_in_a.events.len(), 1);
    let bob_everywhere = store
        .list(&AuditQuery {
            user_id: Some(bob),
            ..AuditQuery::default()
        })
        .await
        .unwrap();
    assert_eq!(bob_everywhere.events.len(), 4);

    // Type and time range.
    let failed_window = store
        .list(&AuditQuery {
            event_type: Some(AuditEventType::LoginFailed),
            since: Some(base + Duration::minutes(2)),
            until: Some(base + Duration::minutes(4)),
            ..AuditQuery::default()
        })
        .await
        .unwrap();
    assert_eq!(
        failed_window.events.len(),
        2,
        "since inclusive, until exclusive"
    );

    // Keyset pagination walks every row exactly once.
    let mut seen = Vec::new();
    let mut cursor = None;
    loop {
        let page = store
            .list(&AuditQuery {
                limit: Some(2),
                cursor,
                ..AuditQuery::default()
            })
            .await
            .unwrap();
        seen.extend(page.events.iter().map(|e| e.event_id));
        match page.next_cursor {
            Some(next) => cursor = Some(next),
            None => break,
        }
    }
    assert_eq!(seen.len(), 7);
    let mut unique = seen.clone();
    unique.sort();
    unique.dedup();
    assert_eq!(unique.len(), 7);
}

pub async fn unused_backup_codes_are_counted(stores: &Stores) {
    let (user_id, org_id) = user_in_org(stores, "codes@acme.test").await;
    let mfa = stores.mfa.clone();
    assert_eq!(mfa.count_unused_backup_codes(user_id).await.unwrap(), 0);
    let enrollment = mfa
        .enroll_totp(org_id, user_id, Default::default())
        .await
        .unwrap();
    let code = generate_current_totp_code(&enrollment.secret_base32, Utc::now()).unwrap();
    mfa.confirm_totp_enrollment(user_id, &code, "")
        .await
        .unwrap();
    // Few codes: each is an Argon2 hash, slow in a debug build.
    let codes = mfa.generate_backup_codes(user_id, 3).await.unwrap();
    assert_eq!(mfa.count_unused_backup_codes(user_id).await.unwrap(), 3);
    assert!(mfa.consume_backup_code(user_id, &codes[0]).await.unwrap());
    assert_eq!(mfa.count_unused_backup_codes(user_id).await.unwrap(), 2);
    mfa.disable_totp(user_id).await.unwrap();
    assert_eq!(mfa.count_unused_backup_codes(user_id).await.unwrap(), 0);
}

/// Keycloak's recovery codes `codes`, as they are stored.
pub(crate) fn recovery_code_hashes(codes: &[&str]) -> Vec<String> {
    recovery_codes_from_keycloak(&CredentialExport {
        secret_data: Some(recovery_secret(codes)),
        ..CredentialExport::default()
    })
    .unwrap()
}

/// The `secretData` Keycloak has for `codes`.
pub(crate) fn recovery_secret(codes: &[&str]) -> String {
    let codes: Vec<_> = codes
        .iter()
        .map(|code| STANDARD.encode(Sha512::digest(code.as_bytes())))
        .map(|hash| json!({ "encodedHashedValue": hash }))
        .collect();
    json!({ "codes": codes }).to_string()
}

/// Backup codes take a while to hash. If the enrollment they were asked for is
/// gone by then, they do not become those of the one that came after it.
pub async fn backup_codes_are_only_of_the_enrollment_they_were_asked_for(stores: &Stores) {
    let (user_id, org_id) = user_in_org(stores, "codes-race@acme.test").await;
    let mfa = &stores.mfa;
    let enroll = async || {
        let enrolled = mfa
            .enroll_totp(org_id, user_id, Default::default())
            .await
            .unwrap();
        let code = generate_current_totp_code(&enrolled.secret_base32, Utc::now()).unwrap();
        mfa.confirm_totp_enrollment(user_id, &code, "")
            .await
            .unwrap();
    };
    enroll().await;
    let asked = {
        let mfa = mfa.clone();
        tokio::spawn(async move { mfa.generate_backup_codes(user_id, 20).await })
    };
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    mfa.disable_totp(user_id).await.unwrap();
    enroll().await;
    let _ = asked.await.unwrap();
    assert_eq!(mfa.count_unused_backup_codes(user_id).await.unwrap(), 0);
}

pub async fn a_second_factor_of_another_server_is_stored_once(stores: &Stores) {
    let (ada, org_id) = user_in_org(stores, "imported@acme.test").await;
    let mfa = stores.mfa.clone();
    let secret = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP";
    let hashes = recovery_code_hashes(&["ABCDEFGH1234", "ZZZZYYYY9999"]);
    let own = [ImportedOtp::of_secret(secret)];
    let import = |user, own, hashes| mfa.import_second_factor(org_id, user, own, hashes);

    assert!(!import(ada, &[], &[]).await.unwrap());
    assert!(import(Uuid::now_v7(), &own, &hashes).await.is_err());
    assert!(import(ada, &own, &hashes).await.unwrap());
    assert!(mfa.is_totp_enabled(ada).await.unwrap());
    let code = generate_current_totp_code(secret, Utc::now()).unwrap();
    assert!(mfa
        .verify_totp_code(ada, &code, &Default::default())
        .await
        .unwrap());
    assert!(!mfa
        .verify_totp_code(ada, &code, &Default::default())
        .await
        .unwrap());
    assert!(!mfa
        .consume_backup_code(ada, "ABCD-EFGH-1235")
        .await
        .unwrap());
    assert!(mfa
        .consume_backup_code(ada, "ABCD-EFGH-1234")
        .await
        .unwrap());
    assert!(!mfa
        .consume_backup_code(ada, "ABCD-EFGH-1234")
        .await
        .unwrap());

    // Again: the used code does not come back.
    assert!(!import(ada, &own, &hashes).await.unwrap());
    assert_eq!(mfa.count_unused_backup_codes(ada).await.unwrap(), 1);

    assert!(mfa.delete_backup_codes(ada).await.unwrap());
    assert!(!mfa.delete_backup_codes(ada).await.unwrap());
    assert!(!mfa
        .consume_backup_code(ada, "ZZZZ-YYYY-9999")
        .await
        .unwrap());
    assert!(mfa.is_totp_enabled(ada).await.unwrap());
}

pub async fn recovery_codes_without_totp_outlive_enrolling_one(stores: &Stores) {
    let (bob, org_id) = user_in_org(stores, "codes-only@acme.test").await;
    let mfa = stores.mfa.clone();
    let hashes = recovery_code_hashes(&["ABCDEFGH1234", "ZZZZYYYY9999"]);
    let imported = mfa.import_second_factor(org_id, bob, &[], &hashes).await;
    assert!(imported.unwrap());
    assert!(!mfa.is_totp_enabled(bob).await.unwrap());
    assert!(mfa
        .consume_backup_code(bob, "ABCD-EFGH-1234")
        .await
        .unwrap());

    let enrollment = mfa
        .enroll_totp(org_id, bob, Default::default())
        .await
        .unwrap();
    assert_eq!(mfa.count_unused_backup_codes(bob).await.unwrap(), 1);
    let code = generate_current_totp_code(&enrollment.secret_base32, Utc::now()).unwrap();
    mfa.confirm_totp_enrollment(bob, &code, "").await.unwrap();
    assert!(mfa.is_totp_enabled(bob).await.unwrap());
    assert!(mfa
        .consume_backup_code(bob, "ZZZZ-YYYY-9999")
        .await
        .unwrap());
}

/// The codes of `parameters` a user's app shows.
fn code(parameters: OtpParameters, secret: &str, counter: u64) -> String {
    parameters.code_at(secret, counter).unwrap()
}

pub async fn each_authenticator_app_has_its_own_secret_and_parameters(stores: &Stores) {
    let (ada, org_id) = user_in_org(stores, "devices@acme.test").await;
    let (bob, _) = user_in_org(stores, "other-devices@acme.test").await;
    let mfa = &stores.mfa;
    let hotp = OtpParameters {
        kind: OtpKind::Hotp,
        algorithm: OtpAlgorithm::Sha512,
        digits: 8,
        initial_counter: 5,
        ..OtpParameters::default()
    };
    let add = |parameters: OtpParameters, additional, label| async move {
        let new = NewOtp {
            parameters,
            additional,
            ..NewOtp::default()
        };
        let secret = mfa
            .enroll_totp(org_id, ada, new)
            .await?
            .secret_base32
            .clone();
        let first = match parameters.kind {
            OtpKind::Totp => parameters.code_now(&secret, Utc::now())?,
            OtpKind::Hotp => code(parameters, &secret, 5),
        };
        let device = mfa.confirm_totp_enrollment(ada, &first, label).await?;
        Ok::<_, Error>((device, secret))
    };
    let (phone, _) = add(OtpParameters::default(), false, "").await.unwrap();
    // Beside it none is put by who did not say so, nor two with one name.
    let refused = add(hotp, false, "token").await.unwrap_err();
    assert_eq!(refused.status_code(), 400);
    let (token, secret) = add(hotp, true, "Token").await.unwrap();
    let same_name = add(hotp, true, "token").await.unwrap_err();
    assert_eq!(same_name.status_code(), 409);

    let devices = mfa.otp_devices(ada).await.unwrap();
    let shown: Vec<_> = devices
        .iter()
        .map(|one| (one.id, one.label.as_str(), one.parameters))
        .collect();
    let expected = [
        (phone, "", OtpParameters::default()),
        (token, "Token", hotp),
    ];
    assert_eq!(shown, expected);

    let of = |device| OtpCheck {
        device,
        ..OtpCheck::default()
    };
    let verify = |counter, check| {
        let code = code(hotp, &secret, counter);
        async move { mfa.verify_totp_code(ada, &code, &check).await.unwrap() }
    };
    assert!(!verify(6, of(OtpChoice::First)).await);
    assert!(!verify(6, of(OtpChoice::Device(phone))).await);
    assert!(!verify(5, of(OtpChoice::Device(token))).await, "used");
    assert!(verify(6, of(OtpChoice::Device(token))).await);
    assert!(!verify(6, of(OtpChoice::Any)).await, "used");

    // Nobody else's.
    assert!(mfa.otp_devices(bob).await.unwrap().is_empty());
    assert!(!mfa.remove_otp_device(bob, token).await.unwrap());
    assert!(!mfa.rename_otp_device(bob, token, "mine").await.unwrap());
    assert!(!mfa.move_otp_device(bob, token, None).await.unwrap());

    let taken = mfa.rename_otp_device(ada, phone, " TOKEN ").await;
    assert_eq!(taken.unwrap_err().status_code(), 409);
    assert!(mfa.rename_otp_device(ada, phone, "Phone").await.unwrap());
    assert!(mfa.move_otp_device(ada, token, None).await.unwrap());
    assert!(!mfa
        .move_otp_device(ada, token, Some(Uuid::now_v7()))
        .await
        .unwrap());
    let devices = mfa.otp_devices(ada).await.unwrap();
    let names: Vec<_> = devices.iter().map(|one| one.label.as_str()).collect();
    assert_eq!(names, ["Token", "Phone"]);
    assert!(verify(7, of(OtpChoice::First)).await);

    // The backup codes stay until the last one goes.
    mfa.generate_backup_codes(ada, 2).await.unwrap();
    assert!(mfa.remove_otp_device(ada, token).await.unwrap());
    assert!(!mfa.remove_otp_device(ada, token).await.unwrap());
    assert!(mfa.is_totp_enabled(ada).await.unwrap());
    assert_eq!(mfa.count_unused_backup_codes(ada).await.unwrap(), 2);
    assert!(mfa.remove_otp_device(ada, phone).await.unwrap());
    assert!(!mfa.is_totp_enabled(ada).await.unwrap());
    assert_eq!(mfa.count_unused_backup_codes(ada).await.unwrap(), 0);
}

pub async fn a_code_sent_many_times_at_once_counts_once(stores: &Stores) {
    let (ada, org_id) = user_in_org(stores, "at-once@acme.test").await;
    let parameters = OtpParameters {
        kind: OtpKind::Hotp,
        ..OtpParameters::default()
    };
    let secret = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP";
    let own = [ImportedOtp {
        parameters,
        ..ImportedOtp::of_secret(secret)
    }];
    let imported = stores.mfa.import_second_factor(org_id, ada, &own, &[]);
    assert!(imported.await.unwrap());
    for counter in 0..3 {
        let code = code(parameters, secret, counter);
        let check = OtpCheck::default();
        let all = (0..4).map(|_| stores.mfa.verify_totp_code(ada, &code, &check));
        let accepted = futures_util::future::join_all(all).await;
        let accepted = accepted.into_iter().filter(|one| *one.as_ref().unwrap());
        assert_eq!(accepted.count(), 1, "{counter}");
    }
}

/// Two that began when there was no device do not both become one: whoever
/// has only the password would add theirs beside the user's.
pub async fn a_removed_or_added_device_ends_the_enrollment_in_progress(stores: &Stores) {
    let (ada, org_id) = user_in_org(stores, "in-progress@acme.test").await;
    let mfa = &stores.mfa;
    let first = mfa
        .enroll_totp(org_id, ada, NewOtp::default())
        .await
        .unwrap();
    let code = generate_current_totp_code(&first.secret_base32, Utc::now()).unwrap();
    let both = futures_util::future::join_all([
        mfa.confirm_totp_enrollment(ada, &code, "a"),
        mfa.confirm_totp_enrollment(ada, &code, "b"),
    ])
    .await;
    assert_eq!(both.iter().filter(|one| one.is_ok()).count(), 1, "{both:?}");
    assert!(both
        .iter()
        .flat_map(|one| one.as_ref().err())
        .all(Error::is_not_found));
    let device = mfa.otp_devices(ada).await.unwrap()[0].id;

    let new = NewOtp {
        additional: true,
        ..NewOtp::default()
    };
    let second = mfa.enroll_totp(org_id, ada, new).await.unwrap();
    assert!(mfa.remove_otp_device(ada, device).await.unwrap());
    let code = generate_current_totp_code(&second.secret_base32, Utc::now()).unwrap();
    let late = mfa.confirm_totp_enrollment(ada, &code, "b").await;
    assert!(late.unwrap_err().is_not_found());
}
