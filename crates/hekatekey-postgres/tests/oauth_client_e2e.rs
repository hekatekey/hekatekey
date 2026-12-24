//! Real-Postgres proof of OAuth client storage: clients scoped to their
//! organization, metadata replaced (not merged) on update, secrets and
//! their sealed copies, registration access token rotation, deletion
//! cascading to every credential, the abandoned-registration sweep,
//! single-use initial access tokens under concurrency, the JWT replay
//! cache, federated identity links and the pairwise salt. Skipped when
//! `HEKATEKEY_TEST_DATABASE_URL` isn't set.

use std::str::FromStr;

use chrono::{Duration, Utc};
use hekatekey_identity::oauth_client::{
    generate_client_id, ClientMetadata, ClientSource, NewOAuthClient, OAuthClientStore,
};
use hekatekey_identity::org_store::OrganizationStore;
use hekatekey_identity::role::{MemberStatus, Role};
use hekatekey_identity::signing_key::SealedPrivateKey;
use hekatekey_postgres::{
    PgFederatedIdentityStore, PgInitialAccessTokenStore, PgJwtReplayStore, PgOAuthClientStore,
    PgOrganizationStore, PgSubjectSaltStore,
};
use serde_json::json;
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
    let mut admin_conn = admin_opts.clone().connect().await.expect("admin connect");
    sqlx::query(&format!("CREATE DATABASE \"{db_name}\""))
        .execute(&mut admin_conn)
        .await
        .expect("create scratch database");
    let pool = hekatekey_postgres::connect_and_migrate_with_options(
        hekatekey_postgres::PgPoolOptions::new().max_connections(10),
        opts.database(&db_name),
    )
    .await
    .expect("connect + migrate");
    Some((
        pool,
        TestDb {
            admin_opts,
            db_name,
        },
    ))
}

fn metadata(uri: &str) -> ClientMetadata {
    ClientMetadata::from_json(&json!({
        "redirect_uris": [uri], "client_name": "App", "client_name#fr": "Appli"
    }))
    .unwrap()
}

fn new_client(org_id: Uuid, source: ClientSource, token_hash: Option<&str>) -> NewOAuthClient {
    NewOAuthClient {
        client_id: generate_client_id(),
        org_id,
        metadata: metadata("https://app.example.com/cb"),
        source,
        secret_hash: Some("argon2-hash".into()),
        sealed_secret: None,
        secret_expires_at: None,
        registration_token_hash: token_hash.map(str::to_string),
        created_by: None,
    }
}

// req: rfc7592-2.2-b, rfc7592-2.3-a, rfc7592-5-f, rfc7591-5-f
#[tokio::test]
async fn clients_round_trip_and_deletion_removes_every_credential() {
    let Some((pool, db)) = isolated_pool("oauth_clients").await else {
        return;
    };
    let orgs = PgOrganizationStore::new(pool.clone());
    let org = orgs.create_organization("Acme").await.unwrap();
    let other = orgs.create_organization("Other").await.unwrap();
    let store = PgOAuthClientStore::new(pool.clone());

    let created = store
        .create(new_client(
            org.org_id,
            ClientSource::Dynamic,
            Some("rat-hash-1"),
        ))
        .await
        .unwrap();
    assert!(created.has_secret);
    assert_eq!(created.org_id, Some(org.org_id));
    assert_eq!(created.metadata.localized["client_name#fr"], "Appli");
    // Another organization's client reads as missing.
    assert!(store
        .get_in_org(other.org_id, &created.client_id)
        .await
        .unwrap_err()
        .is_not_found());
    assert_eq!(store.list(org.org_id).await.unwrap().len(), 1);
    assert!(store.list(other.org_id).await.unwrap().is_empty());

    // Update replaces the whole document.
    let replaced = store
        .update_metadata(&created.client_id, &metadata("https://app.example.com/new"))
        .await
        .unwrap();
    assert_eq!(
        replaced.metadata.redirect_uris,
        vec!["https://app.example.com/new"]
    );

    // Registration token rotation: the old hash stops resolving.
    assert!(store
        .find_by_registration_token("rat-hash-1")
        .await
        .unwrap()
        .is_some());
    store
        .set_registration_token(&created.client_id, "rat-hash-2")
        .await
        .unwrap();
    assert!(store
        .find_by_registration_token("rat-hash-1")
        .await
        .unwrap()
        .is_none());
    assert_eq!(
        store
            .find_by_registration_token("rat-hash-2")
            .await
            .unwrap()
            .unwrap()
            .client_id,
        created.client_id
    );

    // Secrets, with a sealed copy.
    let sealed = SealedPrivateKey {
        kek_id: "kek".into(),
        wrapped_dek: vec![1],
        dek_nonce: vec![2; 12],
        ciphertext: vec![3],
        nonce: vec![4; 12],
    };
    let expiry = Utc::now() + Duration::days(1);
    store
        .set_secret(
            &created.client_id,
            Some(("hash-2", Some(&sealed))),
            Some(expiry),
        )
        .await
        .unwrap();
    assert_eq!(
        store
            .secret_hash(&created.client_id)
            .await
            .unwrap()
            .as_deref(),
        Some("hash-2")
    );
    assert_eq!(
        store.sealed_secret(&created.client_id).await.unwrap(),
        Some(sealed)
    );
    let reread = store.get(&created.client_id).await.unwrap().unwrap();
    assert!(reread.secret_expires_at.is_some());
    store
        .set_secret(&created.client_id, None, None)
        .await
        .unwrap();
    assert!(
        !store
            .get(&created.client_id)
            .await
            .unwrap()
            .unwrap()
            .has_secret
    );

    // Deletion: client, secret and registration token all gone.
    store
        .set_secret(&created.client_id, Some(("hash-3", None)), None)
        .await
        .unwrap();
    assert!(store.delete(&created.client_id).await.unwrap());
    assert!(store.get(&created.client_id).await.unwrap().is_none());
    assert!(store
        .secret_hash(&created.client_id)
        .await
        .unwrap()
        .is_none());
    assert!(store
        .find_by_registration_token("rat-hash-2")
        .await
        .unwrap()
        .is_none());
    assert!(!store.delete(&created.client_id).await.unwrap());

    // Abandoned dynamic registrations are swept; admin-created ones never.
    let stale = store
        .create(new_client(org.org_id, ClientSource::Dynamic, None))
        .await
        .unwrap();
    let used = store
        .create(new_client(org.org_id, ClientSource::Dynamic, None))
        .await
        .unwrap();
    let admin = store
        .create(new_client(org.org_id, ClientSource::Admin, None))
        .await
        .unwrap();
    sqlx::query("UPDATE hekatekey_oauth_clients SET created_at = now() - interval '40 days'")
        .execute(&pool)
        .await
        .unwrap();
    store.touch(&used.client_id).await.unwrap();
    let purged = store
        .purge_abandoned(Utc::now() - Duration::days(30))
        .await
        .unwrap();
    assert_eq!(purged, 1);
    assert!(store.get(&stale.client_id).await.unwrap().is_none());
    assert!(store.get(&used.client_id).await.unwrap().is_some());
    assert!(store.get(&admin.client_id).await.unwrap().is_some());

    pool.close().await;
    db.cleanup().await;
}

#[tokio::test]
async fn initial_access_tokens_are_counted_atomically() {
    let Some((pool, db)) = isolated_pool("oauth_iat").await else {
        return;
    };
    let org = PgOrganizationStore::new(pool.clone())
        .create_organization("Acme")
        .await
        .unwrap();
    let tokens = PgInitialAccessTokenStore::new(pool.clone());
    tokens
        .create(
            org.org_id,
            "single",
            Utc::now() + Duration::hours(1),
            Some(1),
            None,
        )
        .await
        .unwrap();
    let (a, b) = tokio::join!(tokens.consume("single"), tokens.consume("single"));
    let successes = [a.unwrap(), b.unwrap()]
        .into_iter()
        .filter(Option::is_some)
        .count();
    assert_eq!(successes, 1);
    tokens
        .create(
            org.org_id,
            "expired",
            Utc::now() - Duration::seconds(1),
            None,
            None,
        )
        .await
        .unwrap();
    assert_eq!(tokens.consume("expired").await.unwrap(), None);
    let many = tokens
        .create(
            org.org_id,
            "many",
            Utc::now() + Duration::hours(1),
            None,
            None,
        )
        .await
        .unwrap();
    assert_eq!(tokens.consume("many").await.unwrap(), Some(org.org_id));
    assert_eq!(tokens.consume("many").await.unwrap(), Some(org.org_id));
    assert!(tokens.revoke(org.org_id, many.token_id).await.unwrap());
    assert_eq!(tokens.consume("many").await.unwrap(), None);
    assert!(!tokens.revoke(Uuid::now_v7(), many.token_id).await.unwrap());
    assert_eq!(tokens.list(org.org_id).await.unwrap().len(), 3);
    assert_eq!(tokens.consume("unknown").await.unwrap(), None);
    pool.close().await;
    db.cleanup().await;
}

// req: rfc7523-3-m
#[tokio::test]
async fn a_jti_is_accepted_once_until_it_expires() {
    let Some((pool, db)) = isolated_pool("oauth_replay").await else {
        return;
    };
    let replay = PgJwtReplayStore::new(pool.clone());
    let exp = Utc::now() + Duration::minutes(5);
    assert!(replay.record("client:a", "j1", exp).await.unwrap());
    assert!(!replay.record("client:a", "j1", exp).await.unwrap());
    // Namespaces are separate.
    assert!(replay.record("client:b", "j1", exp).await.unwrap());
    // Concurrent double use: exactly one wins.
    let (x, y) = tokio::join!(
        replay.record("client:a", "j2", exp),
        replay.record("client:a", "j2", exp)
    );
    assert_eq!([x.unwrap(), y.unwrap()].iter().filter(|b| **b).count(), 1);
    // An expired record no longer blocks, and is purged.
    assert!(replay
        .record("client:a", "old", Utc::now() - Duration::seconds(1))
        .await
        .unwrap());
    assert!(replay.record("client:a", "old", exp).await.unwrap());
    assert!(replay
        .record("client:c", "gone", Utc::now() - Duration::seconds(1))
        .await
        .unwrap());
    assert_eq!(replay.purge_expired(Utc::now()).await.unwrap(), 1);
    pool.close().await;
    db.cleanup().await;
}

#[tokio::test]
async fn federated_links_and_the_pairwise_salt() {
    let Some((pool, db)) = isolated_pool("oauth_federation").await else {
        return;
    };
    let orgs = PgOrganizationStore::new(pool.clone());
    let org = orgs.create_organization("Acme").await.unwrap();
    let user = orgs
        .upsert_user(Uuid::now_v7(), "Ada@Example.com", None)
        .await
        .unwrap();
    orgs.add_member(org.org_id, user.user_id, Role::Member, MemberStatus::Active)
        .await
        .unwrap();
    let links = PgFederatedIdentityStore::new(pool.clone());
    assert_eq!(
        links
            .member_by_email(org.org_id, "ada@example.com")
            .await
            .unwrap(),
        Some(user.user_id)
    );
    assert_eq!(
        links
            .member_by_email(Uuid::now_v7(), "ada@example.com")
            .await
            .unwrap(),
        None
    );
    assert_eq!(
        links.find(org.org_id, "https://idp", "s1").await.unwrap(),
        None
    );
    assert_eq!(
        links
            .link(org.org_id, "https://idp", "s1", user.user_id)
            .await
            .unwrap(),
        user.user_id
    );
    assert_eq!(
        links.find(org.org_id, "https://idp", "s1").await.unwrap(),
        Some(user.user_id)
    );
    // A second link attempt keeps the first user.
    assert_eq!(
        links
            .link(org.org_id, "https://idp", "s1", Uuid::now_v7())
            .await
            .unwrap(),
        user.user_id
    );

    let salts = PgSubjectSaltStore::new(pool.clone());
    let first = salts.get_or_create(&[1u8; 32]).await.unwrap();
    let again = salts.get_or_create(&[2u8; 32]).await.unwrap();
    assert_eq!(first, vec![1u8; 32]);
    assert_eq!(again, first);
    pool.close().await;
    db.cleanup().await;
}
