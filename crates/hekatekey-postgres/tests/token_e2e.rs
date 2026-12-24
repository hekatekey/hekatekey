//! Real-Postgres proof of the token layer: refresh-token rotation, reuse
//! detection revoking the whole family (including under a concurrent
//! double-spend), sessions ending their families, the access-token
//! denylist, and signing-key rotation keeping tokens minted under the
//! previous key verifiable until its window closes. Same isolated
//! scratch-database pattern as `identity_e2e.rs`; skipped when
//! `HEKATEKEY_TEST_DATABASE_URL` isn't set.

use std::str::FromStr;
use std::sync::Arc;

use chrono::{Duration, Utc};
use hekatekey_identity::client::{ClientStore, ScopeSet};
use hekatekey_identity::org_store::OrganizationStore;
use hekatekey_identity::refresh::{
    family_absolute_expiry, generate_refresh_token, hash_refresh_token, next_idle_expiry,
    AccessTokenDenylist, FamilyRevocationReason, NewRefreshFamily, RefreshExchange, RefreshPolicy,
    RefreshRejection, RefreshTokenStore,
};
use hekatekey_identity::role::Role;
use hekatekey_identity::session::SessionStore;
use hekatekey_identity::signing_key::{
    generate_signing_key, publishable_jwks, KeyEncryptionKey, KeyEncryptionKeyRing,
    LocalEs256Signer, SigningAlgorithm, SigningKeyState, SigningKeyStore,
};
use hekatekey_identity::token::{
    mint_access_token, verify_access_token, AccessTokenClaims, AccessTokenGrant, TokenError,
    TokenSubjectKind, VerifyOptions, FIRST_PARTY_CLIENT_ID,
};
use hekatekey_postgres::{
    PgClientStore, PgOrganizationStore, PgRefreshTokenStore, PgSessionStore, PgSigningKeyStore,
};
use sqlx::postgres::PgConnectOptions;
use sqlx::ConnectOptions;
use uuid::Uuid;

struct TestDb {
    admin_opts: PgConnectOptions,
    db_name: String,
}

impl TestDb {
    async fn cleanup(self) {
        let Ok(mut admin_conn) = self.admin_opts.connect().await else {
            return;
        };
        let _ = sqlx::query(&format!(
            "DROP DATABASE IF EXISTS \"{}\" WITH (FORCE)",
            self.db_name
        ))
        .execute(&mut admin_conn)
        .await;
    }
}

async fn isolated_pool(label: &str) -> Option<(sqlx::PgPool, TestDb)> {
    let base_url = std::env::var("HEKATEKEY_TEST_DATABASE_URL").ok()?;
    let opts = PgConnectOptions::from_str(&base_url).expect("valid HEKATEKEY_TEST_DATABASE_URL");
    let admin_opts = opts.clone().database("postgres");
    let db_name = format!("hekatekey_test_{label}_{}", Uuid::new_v4().simple());
    let mut admin_conn = admin_opts
        .clone()
        .connect()
        .await
        .expect("connect to admin database");
    sqlx::query(&format!("CREATE DATABASE \"{db_name}\""))
        .execute(&mut admin_conn)
        .await
        .expect("create scratch database");
    let pool = hekatekey_postgres::connect_and_migrate_with_options(
        hekatekey_postgres::PgPoolOptions::new().max_connections(10),
        opts.database(&db_name),
    )
    .await
    .expect("connect + migrate scratch database");
    Some((
        pool,
        TestDb {
            admin_opts,
            db_name,
        },
    ))
}

const ISS: &str = "https://id.example.test";

struct Seeded {
    org_id: Uuid,
    user_id: Uuid,
    session_id: Uuid,
}

async fn seed(pool: &sqlx::PgPool) -> Seeded {
    let orgs = PgOrganizationStore::new(pool.clone());
    let org = orgs.create_organization("Acme").await.unwrap();
    let user = orgs
        .upsert_user(
            Uuid::now_v7(),
            &format!("{}@acme.test", Uuid::new_v4()),
            None,
        )
        .await
        .unwrap();
    let session = PgSessionStore::new(pool.clone())
        .create_session(user.user_id, org.org_id, Duration::days(7), None, None)
        .await
        .unwrap();
    Seeded {
        org_id: org.org_id,
        user_id: user.user_id,
        session_id: session.session_id,
    }
}

/// A family plus its first plaintext token.
async fn start_family(store: &PgRefreshTokenStore, seeded: &Seeded) -> (Uuid, String) {
    let now = Utc::now();
    let policy = RefreshPolicy::default();
    let absolute = family_absolute_expiry(now, policy, now + Duration::days(7));
    let token = generate_refresh_token();
    let family = store
        .create_family(
            NewRefreshFamily {
                org_id: seeded.org_id,
                user_id: seeded.user_id,
                session_id: seeded.session_id,
                scopes: ScopeSet::parse(&["author", "read", "run"]).unwrap(),
                absolute_expires_at: absolute,
                client_id: FIRST_PARTY_CLIENT_ID.to_string(),
                offline: false,
                context: None,
            },
            &hash_refresh_token(&token),
            next_idle_expiry(now, policy.idle_timeout, absolute),
        )
        .await
        .unwrap();
    (family.family_id, token)
}

async fn exchange(store: &PgRefreshTokenStore, presented: &str) -> (RefreshExchange, String) {
    let next = generate_refresh_token();
    let outcome = store
        .exchange(
            &hash_refresh_token(presented),
            &hash_refresh_token(&next),
            RefreshPolicy::default().idle_timeout,
        )
        .await
        .unwrap();
    (outcome, next)
}

#[tokio::test]
async fn rotation_chains_and_replaying_an_old_token_revokes_the_whole_family() {
    let Some((pool, db)) = isolated_pool("refresh_reuse").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let seeded = seed(&pool).await;
    let store = PgRefreshTokenStore::new(pool.clone());
    let (family_id, rt1) = start_family(&store, &seeded).await;

    let (outcome, rt2) = exchange(&store, &rt1).await;
    let RefreshExchange::Rotated {
        family, generation, ..
    } = outcome
    else {
        panic!("first use rotates: {outcome:?}");
    };
    assert_eq!(family.family_id, family_id);
    assert_eq!(family.org_id, seeded.org_id);
    assert_eq!(generation, 2);

    let (outcome, rt3) = exchange(&store, &rt2).await;
    assert!(matches!(
        outcome,
        RefreshExchange::Rotated { generation: 3, .. }
    ));

    // The attacker replays the first token.
    let (outcome, _) = exchange(&store, &rt1).await;
    let RefreshExchange::Rejected { family, rejection } = outcome else {
        panic!("a replay is rejected: {outcome:?}");
    };
    assert_eq!(rejection, RefreshRejection::ReuseDetected);
    assert_eq!(
        family.revoked_reason,
        Some(FamilyRevocationReason::ReuseDetected)
    );

    // ...which took the legitimate holder's current token down with it.
    let (outcome, _) = exchange(&store, &rt3).await;
    assert!(matches!(
        outcome,
        RefreshExchange::Rejected {
            rejection: RefreshRejection::FamilyRevoked,
            ..
        }
    ));
    let status = store.family_status(family_id).await.unwrap().unwrap();
    assert!(status.family.revoked_at.is_some());
    assert_eq!(
        status.family.revoked_reason,
        Some(FamilyRevocationReason::ReuseDetected),
        "the first revocation's reason sticks"
    );

    let (outcome, _) = exchange(&store, &generate_refresh_token()).await;
    assert_eq!(outcome, RefreshExchange::Unknown);

    db.cleanup().await;
}

#[tokio::test]
async fn two_concurrent_exchanges_of_one_token_rotate_once_and_burn_the_family() {
    let Some((pool, db)) = isolated_pool("refresh_race").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let seeded = seed(&pool).await;
    let store = Arc::new(PgRefreshTokenStore::new(pool.clone()));
    let (family_id, rt1) = start_family(&store, &seeded).await;

    let (a, b) = tokio::join!(exchange(&store, &rt1), exchange(&store, &rt1));
    let outcomes = [a.0, b.0];
    let rotated = outcomes
        .iter()
        .filter(|o| matches!(o, RefreshExchange::Rotated { .. }))
        .count();
    let reused = outcomes
        .iter()
        .filter(|o| {
            matches!(
                o,
                RefreshExchange::Rejected {
                    rejection: RefreshRejection::ReuseDetected,
                    ..
                }
            )
        })
        .count();
    assert_eq!((rotated, reused), (1, 1), "{outcomes:?}");
    assert!(store
        .family_status(family_id)
        .await
        .unwrap()
        .unwrap()
        .family
        .revoked_at
        .is_some());

    db.cleanup().await;
}

#[tokio::test]
async fn ending_the_session_ends_its_families() {
    let Some((pool, db)) = isolated_pool("refresh_session").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let seeded = seed(&pool).await;
    let store = PgRefreshTokenStore::new(pool.clone());
    let (family_id, rt1) = start_family(&store, &seeded).await;
    assert!(
        store
            .family_status(family_id)
            .await
            .unwrap()
            .unwrap()
            .session_active
    );

    PgSessionStore::new(pool.clone())
        .revoke_session(seeded.session_id)
        .await
        .unwrap();
    let status = store.family_status(family_id).await.unwrap().unwrap();
    assert!(!status.session_active);

    let (outcome, _) = exchange(&store, &rt1).await;
    let RefreshExchange::Rejected { family, rejection } = outcome else {
        panic!("{outcome:?}");
    };
    assert_eq!(rejection, RefreshRejection::SessionEnded);
    assert_eq!(
        family.revoked_reason,
        Some(FamilyRevocationReason::SessionEnded)
    );

    // The explicit hook is idempotent on an already-revoked family.
    assert_eq!(
        store
            .revoke_families_for_session(seeded.session_id, FamilyRevocationReason::Revoked)
            .await
            .unwrap(),
        0
    );

    db.cleanup().await;
}

#[tokio::test]
async fn revoked_access_tokens_are_denied_until_they_expire_and_clients_resolve_to_their_org() {
    let Some((pool, db)) = isolated_pool("denylist").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let seeded = seed(&pool).await;
    let store = PgRefreshTokenStore::new(pool.clone());
    let jti = Uuid::new_v4();
    assert!(!store.is_denied(jti).await.unwrap());
    let expires = Utc::now() + Duration::minutes(10);
    store.deny(jti, seeded.org_id, expires).await.unwrap();
    store.deny(jti, seeded.org_id, expires).await.unwrap();
    assert!(store.is_denied(jti).await.unwrap());
    assert_eq!(store.purge_expired(Utc::now()).await.unwrap(), 0);
    assert_eq!(
        store
            .purge_expired(expires + Duration::seconds(1))
            .await
            .unwrap(),
        1
    );
    assert!(!store.is_denied(jti).await.unwrap());

    let client = PgClientStore::new(pool.clone())
        .create_client(
            seeded.org_id,
            "svc",
            "not-a-real-hash",
            ScopeSet::parse(&["read", "run"]).unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        store.client_org(client.client_id).await.unwrap(),
        Some(seeded.org_id)
    );
    assert_eq!(store.client_org(Uuid::now_v7()).await.unwrap(), None);

    db.cleanup().await;
}

fn grant(seeded: &Seeded) -> AccessTokenGrant {
    AccessTokenGrant {
        issuer: ISS.to_string(),
        audience: ISS.to_string(),
        kind: TokenSubjectKind::User,
        subject: seeded.user_id,
        org_id: seeded.org_id,
        scopes: ScopeSet::parse(&["author", "read", "run"]).unwrap(),
        client_id: FIRST_PARTY_CLIENT_ID.to_string(),
        role: Some(Role::Owner),
        family_id: None,
        ttl: Duration::minutes(10),
        more_audiences: Vec::new(),
        auth_time: None,
        acr: None,
        amr: None,
    }
}

#[tokio::test]
async fn key_rotation_keeps_old_tokens_verifiable_while_retiring_and_not_after() {
    let Some((pool, db)) = isolated_pool("key_rotation").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let seeded = seed(&pool).await;
    let keys = PgSigningKeyStore::new(pool.clone());
    let kek = || KeyEncryptionKey::from_bytes(&[42u8; 32]).unwrap();
    let ring = KeyEncryptionKeyRing::new(kek());

    // Bootstrap is idempotent: a second candidate loses to the first.
    let first = keys
        .ensure_active(generate_signing_key(&kek()).unwrap())
        .await
        .unwrap();
    let again = keys
        .ensure_active(generate_signing_key(&kek()).unwrap())
        .await
        .unwrap();
    assert_eq!(first.kid, again.kid);
    assert_eq!(first.state, SigningKeyState::Active);

    let (active, sealed) = keys
        .active_key_material(SigningAlgorithm::Es256)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(active.kid, first.kid);
    let old_signer = LocalEs256Signer::open(&ring, &active.kid, &sealed).unwrap();
    let old_token = mint_access_token(
        &old_signer,
        &AccessTokenClaims::new(grant(&seeded), Utc::now()),
    )
    .await
    .unwrap();

    // Rotate with a ten-minute retirement window.
    let now = Utc::now();
    let second = keys
        .rotate(
            generate_signing_key(&kek()).unwrap(),
            now,
            Duration::minutes(10),
        )
        .await
        .unwrap();
    assert_ne!(second.kid, first.kid);
    let listed = keys.list_keys().await.unwrap();
    let old_row = listed.iter().find(|k| k.kid == first.kid).unwrap();
    assert_eq!(old_row.state, SigningKeyState::Retiring);
    // Postgres keeps microseconds; `now` has nanoseconds.
    let retire_after = old_row.retire_after.unwrap();
    assert!((retire_after - (now + Duration::minutes(10))).abs() < Duration::milliseconds(1));

    // The old key's private half is gone; the new one signs.
    let (active, sealed) = keys
        .active_key_material(SigningAlgorithm::Es256)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(active.kid, second.kid);
    let new_signer = LocalEs256Signer::open(&ring, &active.kid, &sealed).unwrap();
    let removed: Option<Vec<u8>> =
        sqlx::query_scalar("SELECT private_ciphertext FROM hekatekey_signing_keys WHERE kid = $1")
            .bind(&first.kid)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(
        removed.is_none(),
        "a retiring key keeps no private material"
    );

    // Both keys are published; both tokens verify.
    let jwks = publishable_jwks(&listed, Utc::now());
    assert_eq!(jwks.keys.len(), 2);
    assert_eq!(jwks.keys[0].kid, second.kid, "active key first");
    let new_token = mint_access_token(
        &new_signer,
        &AccessTokenClaims::new(grant(&seeded), Utc::now()),
    )
    .await
    .unwrap();
    let options = VerifyOptions::new(ISS, ISS);
    assert!(verify_access_token(&old_token, &jwks, &options).is_ok());
    assert!(verify_access_token(&new_token, &jwks, &options).is_ok());

    // Past retire_after the old key leaves the JWKS (even before
    // housekeeping marks it retired), and its tokens stop verifying.
    let later = now + Duration::minutes(10) + Duration::seconds(1);
    let jwks_later = publishable_jwks(&keys.list_keys().await.unwrap(), later);
    assert_eq!(jwks_later.keys.len(), 1);
    let mut options_later = VerifyOptions::new(ISS, ISS);
    options_later.now = Utc::now();
    assert!(matches!(
        verify_access_token(&old_token, &jwks_later, &options_later),
        Err(TokenError::UnknownKey(_))
    ));

    assert_eq!(keys.retire_expired(later).await.unwrap(), 1);
    let retired = keys
        .list_keys()
        .await
        .unwrap()
        .into_iter()
        .find(|k| k.kid == first.kid)
        .unwrap();
    assert_eq!(retired.state, SigningKeyState::Retired);

    // A third rotation leaves exactly one active key.
    keys.rotate(
        generate_signing_key(&kek()).unwrap(),
        Utc::now(),
        Duration::minutes(10),
    )
    .await
    .unwrap();
    let active_count = keys
        .list_keys()
        .await
        .unwrap()
        .iter()
        .filter(|k| k.state == SigningKeyState::Active)
        .count();
    assert_eq!(active_count, 1);

    db.cleanup().await;
}
