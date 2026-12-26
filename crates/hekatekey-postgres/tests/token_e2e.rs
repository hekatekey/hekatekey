//! What needs SQL, purged rows or real tokens to prove about the token layer:
//! the access-token denylist, and signing-key rotation keeping tokens minted
//! under the previous key verifiable until its window closes. Refresh
//! families are in the shared scenarios (`contract_e2e.rs`). Skipped when
//! `HEKATEKEY_TEST_DATABASE_URL` isn't set.

use std::str::FromStr;

use chrono::{Duration, Utc};
use hekatekey_identity::client::{ClientStore, ScopeSet};
use hekatekey_identity::org_store::OrganizationStore;
use hekatekey_identity::refresh::AccessTokenDenylist;
use hekatekey_identity::role::Role;
use hekatekey_identity::signing_key::{
    generate_signing_key, publishable_jwks, KeyEncryptionKey, KeyEncryptionKeyRing,
    LocalEs256Signer, SigningAlgorithm, SigningKeyState, SigningKeyStore,
};
use hekatekey_identity::token::{
    mint_access_token, verify_access_token, AccessTokenClaims, AccessTokenGrant, TokenError,
    TokenSubjectKind, VerifyOptions, FIRST_PARTY_CLIENT_ID,
};
use hekatekey_postgres::{
    PgClientStore, PgOrganizationStore, PgRefreshTokenStore, PgSigningKeyStore,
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
}

async fn seed(pool: &sqlx::PgPool) -> Seeded {
    let orgs = PgOrganizationStore::new(pool.clone());
    let org = orgs.create_organization("Acme").await.unwrap();
    let user = orgs
        .upsert_user(
            Uuid::now_v7(),
            Some(&format!("{}@acme.test", Uuid::new_v4())),
            None,
        )
        .await
        .unwrap();
    Seeded {
        org_id: org.org_id,
        user_id: user.user_id,
    }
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

/// What a user or a client has live is found without reading every family.
#[tokio::test]
async fn live_refresh_families_are_found_by_user_and_by_client() {
    let Some((pool, db)) = isolated_pool("families").await else {
        return;
    };
    let mut conn = pool.acquire().await.unwrap();
    // Families of made-up users, one in ten live, for the planner to choose
    // as it does with real ones.
    for statement in [
        "SET session_replication_role = replica",
        "INSERT INTO hekatekey_refresh_families \
             (family_id, org_id, user_id, session_id, scopes, absolute_expires_at, client_id, \
              revoked_at) \
         SELECT gen_random_uuid(), gen_random_uuid(), \
                lpad(to_hex(n / 10), 32, '0')::uuid, gen_random_uuid(), '{}', \
                now() + interval '1 day', 'app-' || (n / 10), \
                CASE WHEN n % 10 > 0 THEN now() END \
         FROM generate_series(1, 20000) AS n",
        "ANALYZE hekatekey_refresh_families",
    ] {
        sqlx::query(statement).execute(&mut *conn).await.unwrap();
    }
    for (condition, index) in [
        (
            "user_id = '00000000-0000-0000-0000-000000000001'",
            "hekatekey_refresh_families_live_user_idx",
        ),
        (
            "client_id = 'app-1'",
            "hekatekey_refresh_families_live_client_idx",
        ),
    ] {
        let plan: Vec<String> = sqlx::query_scalar(&format!(
            "EXPLAIN UPDATE hekatekey_refresh_families SET revoked_at = now() \
             WHERE {condition} AND revoked_at IS NULL"
        ))
        .fetch_all(&mut *conn)
        .await
        .unwrap();
        assert!(plan.iter().any(|line| line.contains(index)), "{plan:?}");
    }
    drop(conn);
    pool.close().await;
    db.cleanup().await;
}
