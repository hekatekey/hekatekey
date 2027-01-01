//! Real-Postgres end-to-end tests for [`PgWebAuthnStore`]: migrations,
//! credential CRUD, duplicate credential rejection, account-scoped deletion,
//! atomic single-use challenge consumption under concurrency, atomic monotonic
//! `sign_count` rollback protection, and full virtual-authenticator
//! registration + assertion flows.
//!
//! Uses isolated scratch databases from `HEKATEKEY_TEST_DATABASE_URL`; skipped
//! when the environment variable is unset.

#![forbid(unsafe_code)]

use std::str::FromStr;
use std::sync::Arc;

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{EcdsaKeyPair, KeyPair as _, ECDSA_P256_SHA256_ASN1_SIGNING};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use chrono::{DateTime, Duration, Utc};
use hekatekey_identity::org_store::OrganizationStore;
use hekatekey_identity::webauthn::{
    cbor, encode_cose_public_key, generate_challenge, verify_authentication, verify_registration,
    AuthenticationResponse, CoseAlgorithm, CosePublicKey, NewWebAuthnCredential,
    RegistrationResponse, RelyingParty, WebAuthnChallengeKind, WebAuthnError, WebAuthnStore,
    FLAG_ATTESTED_CREDENTIAL_DATA, FLAG_BACKUP_ELIGIBLE, FLAG_BACKUP_STATE, FLAG_USER_PRESENT,
    FLAG_USER_VERIFIED,
};
use hekatekey_postgres::{PgOrganizationStore, PgWebAuthnStore};
use sha2::{Digest, Sha256};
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
        hekatekey_postgres::PgPoolOptions::new().max_connections(20),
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

async fn create_test_user(pool: &sqlx::PgPool, email: &str) -> Uuid {
    let orgs = PgOrganizationStore::new(pool.clone());
    let user_id = Uuid::now_v7();
    orgs.upsert_user(user_id, Some(email), Some("Test User"))
        .await
        .expect("upsert user");
    user_id
}

#[tokio::test]
async fn webauthn_migrations_are_idempotent() {
    let Some((pool, db)) = isolated_pool("webauthn_migrate").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    hekatekey_postgres::schema::migrate(&pool)
        .await
        .expect("second migrate must succeed");
    db.cleanup().await;
}

#[tokio::test]
async fn credential_crud_uniqueness_and_account_isolation() {
    let Some((pool, db)) = isolated_pool("webauthn_crud").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let store = PgWebAuthnStore::new(pool.clone());
    let alice = create_test_user(&pool, "alice@example.com").await;
    let bob = create_test_user(&pool, "bob@example.com").await;

    let cose = encode_cose_public_key(&CosePublicKey::Ed25519 { x: [0x42; 32] });
    let cred = store
        .create_credential(NewWebAuthnCredential {
            account_id: alice,
            credential_id: vec![1, 2, 3, 4],
            public_key_cose: cose.clone(),
            algorithm: CoseAlgorithm::EdDsa,
            sign_count: 0,
            transports: vec!["internal".into(), "hybrid".into()],
            label: "MacBook Pro".into(),
            passwordless: true,
            backup_eligible: true,
            backup_state: true,
        })
        .await
        .expect("create credential");

    assert_eq!(cred.account_id, alice);
    assert_eq!(cred.algorithm, CoseAlgorithm::EdDsa);
    assert_eq!(cred.label, "MacBook Pro");
    assert_eq!(cred.transports, vec!["internal", "hybrid"]);
    assert!(cred.backup_eligible);
    assert!(cred.backup_state);
    assert!(cred.last_used_at.is_none());

    // Duplicate credential_id is rejected even for another account.
    let dup = store
        .create_credential(NewWebAuthnCredential {
            account_id: bob,
            credential_id: vec![1, 2, 3, 4],
            public_key_cose: cose,
            algorithm: CoseAlgorithm::EdDsa,
            sign_count: 0,
            transports: vec![],
            label: "Stolen".into(),
            passwordless: true,
            backup_eligible: false,
            backup_state: false,
        })
        .await;
    assert!(dup.is_err(), "duplicate credential_id must fail");

    // Lookup by id and raw credential_id.
    assert_eq!(
        store.get_credential_by_id(cred.id).await.unwrap(),
        Some(cred.clone())
    );
    assert_eq!(
        store
            .get_credential_by_credential_id(&[1, 2, 3, 4])
            .await
            .unwrap(),
        Some(cred.clone())
    );
    assert_eq!(
        store
            .list_credentials_for_account(alice)
            .await
            .unwrap()
            .len(),
        1
    );
    assert!(store
        .list_credentials_for_account(bob)
        .await
        .unwrap()
        .is_empty());

    // Bob cannot delete Alice's credential.
    assert!(!store.delete_credential(bob, cred.id).await.unwrap());
    assert!(store.get_credential_by_id(cred.id).await.unwrap().is_some());

    // Alice deletes her credential, which ends her sign-ins in progress;
    // second delete returns false.
    let since = async |user: Uuid| {
        let since = "SELECT sign_ins_since FROM hekatekey_users WHERE user_id = $1";
        let since = sqlx::query_scalar::<_, Option<DateTime<Utc>>>(since);
        since.bind(user).fetch_one(&pool).await.unwrap()
    };
    assert_eq!(since(alice).await, None);
    assert!(store.delete_credential(alice, cred.id).await.unwrap());
    assert!(since(alice).await.is_some() && since(bob).await.is_none());
    assert!(!store.delete_credential(alice, cred.id).await.unwrap());
    assert!(store.get_credential_by_id(cred.id).await.unwrap().is_none());

    db.cleanup().await;
}

#[tokio::test]
async fn single_use_challenges_reject_replay_wrong_kind_expiry_and_races() {
    let Some((pool, db)) = isolated_pool("webauthn_challenges").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let store = Arc::new(PgWebAuthnStore::new(pool.clone()));
    let alice = create_test_user(&pool, "alice@example.com").await;

    // Wrong kind does not consume the challenge.
    let ch1 = store
        .create_challenge(
            &generate_challenge(),
            WebAuthnChallengeKind::Registration,
            Some(alice),
            None,
            true,
            Duration::minutes(5),
        )
        .await
        .unwrap();
    assert!(store
        .consume_challenge(ch1.id, WebAuthnChallengeKind::Authentication, Utc::now())
        .await
        .unwrap()
        .is_none());

    // Concurrent race of 16 consumers on the same challenge -> exactly 1 wins.
    let mut handles = Vec::new();
    for _ in 0..16 {
        let store = store.clone();
        let id = ch1.id;
        handles.push(tokio::spawn(async move {
            store
                .consume_challenge(id, WebAuthnChallengeKind::Registration, Utc::now())
                .await
                .unwrap()
                .is_some()
        }));
    }
    let mut winners = 0;
    for h in handles {
        if h.await.unwrap() {
            winners += 1;
        }
    }
    assert_eq!(winners, 1, "exactly one concurrent consumer may win");

    // Consume by value works once and rejects replay.
    let raw_val = generate_challenge();
    let _ch2 = store
        .create_challenge(
            &raw_val,
            WebAuthnChallengeKind::Authentication,
            None,
            None,
            false,
            Duration::minutes(5),
        )
        .await
        .unwrap();
    assert!(store
        .consume_challenge_by_value(&raw_val, WebAuthnChallengeKind::Authentication, Utc::now())
        .await
        .unwrap()
        .is_some());
    assert!(store
        .consume_challenge_by_value(&raw_val, WebAuthnChallengeKind::Authentication, Utc::now())
        .await
        .unwrap()
        .is_none());

    // Expired challenge cannot be consumed and is purged.
    let expired = store
        .create_challenge(
            &generate_challenge(),
            WebAuthnChallengeKind::Authentication,
            None,
            None,
            false,
            Duration::seconds(-10),
        )
        .await
        .unwrap();
    assert!(store
        .consume_challenge(
            expired.id,
            WebAuthnChallengeKind::Authentication,
            Utc::now()
        )
        .await
        .unwrap()
        .is_none());
    let purged = store.purge_expired_challenges(Utc::now()).await.unwrap();
    assert_eq!(purged, 1);

    db.cleanup().await;
}

#[tokio::test]
async fn atomic_sign_count_prevents_rollback_and_concurrent_reuse() {
    let Some((pool, db)) = isolated_pool("webauthn_sign_count").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let store = Arc::new(PgWebAuthnStore::new(pool.clone()));
    let alice = create_test_user(&pool, "alice@example.com").await;

    let cose = encode_cose_public_key(&CosePublicKey::Ed25519 { x: [0x99; 32] });
    let cred = store
        .create_credential(NewWebAuthnCredential {
            account_id: alice,
            credential_id: vec![9, 9, 9],
            public_key_cose: cose,
            algorithm: CoseAlgorithm::EdDsa,
            sign_count: 0,
            transports: vec!["usb".into()],
            label: "YubiKey".into(),
            passwordless: true,
            backup_eligible: false,
            backup_state: false,
        })
        .await
        .unwrap();

    // 0 -> 0 (synced passkey) succeeds.
    assert!(store
        .update_credential_usage(cred.id, 0, false, false, Utc::now())
        .await
        .unwrap());

    // 0 -> 5 succeeds.
    assert!(store
        .update_credential_usage(cred.id, 5, true, true, Utc::now())
        .await
        .unwrap());

    // Rollbacks (5 -> 5, 5 -> 3, 5 -> 0) all fail atomically.
    assert!(!store
        .update_credential_usage(cred.id, 5, true, true, Utc::now())
        .await
        .unwrap());
    assert!(!store
        .update_credential_usage(cred.id, 3, true, true, Utc::now())
        .await
        .unwrap());
    assert!(!store
        .update_credential_usage(cred.id, 0, true, true, Utc::now())
        .await
        .unwrap());

    // 16 concurrent updates trying to advance 5 -> 6: exactly 1 succeeds.
    let mut handles = Vec::new();
    for _ in 0..16 {
        let store = store.clone();
        let id = cred.id;
        handles.push(tokio::spawn(async move {
            store
                .update_credential_usage(id, 6, true, true, Utc::now())
                .await
                .unwrap()
        }));
    }
    let mut wins = 0;
    for h in handles {
        if h.await.unwrap() {
            wins += 1;
        }
    }
    assert_eq!(wins, 1);

    let updated = store.get_credential_by_id(cred.id).await.unwrap().unwrap();
    assert_eq!(updated.sign_count, 6);
    assert!(updated.last_used_at.is_some());
    assert!(updated.backup_eligible);
    assert!(updated.backup_state);

    db.cleanup().await;
}

#[tokio::test]
async fn full_virtual_authenticator_ceremony_with_postgres_store() {
    let Some((pool, db)) = isolated_pool("webauthn_ceremony").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let store = PgWebAuthnStore::new(pool.clone());
    let alice = create_test_user(&pool, "alice@example.com").await;
    let rp =
        RelyingParty::from_base_url("https://auth.example.com", None, "Hekatekey", &[]).unwrap();

    // Generate ES256 key in virtual authenticator.
    let rng = SystemRandom::new();
    let der = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
    let pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, der.as_ref()).unwrap();
    let pt = pair.public_key().as_ref();
    let cose_key = CosePublicKey::Es256 {
        x: pt[1..33].try_into().unwrap(),
        y: pt[33..65].try_into().unwrap(),
    };
    let raw_cred_id = b"pg-e2e-cred-id-01".to_vec();

    // 1. Registration challenge + attestation
    let reg_ch = store
        .create_challenge(
            &generate_challenge(),
            WebAuthnChallengeKind::Registration,
            Some(alice),
            None,
            true,
            Duration::minutes(5),
        )
        .await
        .unwrap();

    let reg_client_data = serde_json::to_vec(&serde_json::json!({
        "type": "webauthn.create",
        "challenge": reg_ch.challenge,
        "origin": "https://auth.example.com",
    }))
    .unwrap();

    let cose_bytes = encode_cose_public_key(&cose_key);
    let mut reg_auth_data = Vec::new();
    reg_auth_data.extend_from_slice(&Sha256::digest(b"auth.example.com"));
    reg_auth_data.push(
        FLAG_USER_PRESENT
            | FLAG_USER_VERIFIED
            | FLAG_BACKUP_ELIGIBLE
            | FLAG_BACKUP_STATE
            | FLAG_ATTESTED_CREDENTIAL_DATA,
    );
    reg_auth_data.extend_from_slice(&1u32.to_be_bytes());
    reg_auth_data.extend_from_slice(&[0u8; 16]);
    reg_auth_data.extend_from_slice(&(raw_cred_id.len() as u16).to_be_bytes());
    reg_auth_data.extend_from_slice(&raw_cred_id);
    reg_auth_data.extend_from_slice(&cose_bytes);

    let att_obj = cbor::encode(&cbor::CborValue::Map(vec![
        (
            cbor::CborValue::Text("fmt".into()),
            cbor::CborValue::Text("none".into()),
        ),
        (
            cbor::CborValue::Text("attStmt".into()),
            cbor::CborValue::Map(vec![]),
        ),
        (
            cbor::CborValue::Text("authData".into()),
            cbor::CborValue::Bytes(reg_auth_data),
        ),
    ]));

    let consumed_reg = store
        .consume_challenge(reg_ch.id, WebAuthnChallengeKind::Registration, Utc::now())
        .await
        .unwrap()
        .expect("consume registration challenge");

    let verified_reg = verify_registration(
        &rp,
        &consumed_reg.challenge,
        consumed_reg.require_user_verification,
        &RegistrationResponse {
            id: Some(URL_SAFE_NO_PAD.encode(&raw_cred_id)),
            client_data_json: URL_SAFE_NO_PAD.encode(&reg_client_data),
            attestation_object: URL_SAFE_NO_PAD.encode(&att_obj),
            transports: vec!["internal".into()],
        },
    )
    .expect("verify registration");

    let stored = store
        .create_credential(NewWebAuthnCredential {
            account_id: alice,
            credential_id: verified_reg.credential_id,
            public_key_cose: verified_reg.public_key_cose,
            algorithm: verified_reg.algorithm,
            sign_count: verified_reg.sign_count,
            transports: verified_reg.transports,
            label: "Touch ID".into(),
            passwordless: true,
            backup_eligible: verified_reg.backup_eligible,
            backup_state: verified_reg.backup_state,
        })
        .await
        .expect("store credential");

    // 2. Authentication challenge + assertion (signCount 1 -> 2)
    let auth_ch = store
        .create_challenge(
            &generate_challenge(),
            WebAuthnChallengeKind::Authentication,
            None,
            None,
            true,
            Duration::minutes(5),
        )
        .await
        .unwrap();

    let auth_client_data = serde_json::to_vec(&serde_json::json!({
        "type": "webauthn.get",
        "challenge": auth_ch.challenge,
        "origin": "https://auth.example.com",
    }))
    .unwrap();
    let mut auth_data = Vec::new();
    auth_data.extend_from_slice(&Sha256::digest(b"auth.example.com"));
    auth_data
        .push(FLAG_USER_PRESENT | FLAG_USER_VERIFIED | FLAG_BACKUP_ELIGIBLE | FLAG_BACKUP_STATE);
    auth_data.extend_from_slice(&2u32.to_be_bytes());
    let mut signed = Vec::with_capacity(auth_data.len() + 32);
    signed.extend_from_slice(&auth_data);
    signed.extend_from_slice(&Sha256::digest(&auth_client_data));
    let sig = pair.sign(&rng, &signed).unwrap();

    let consumed_auth = store
        .consume_challenge(
            auth_ch.id,
            WebAuthnChallengeKind::Authentication,
            Utc::now(),
        )
        .await
        .unwrap()
        .expect("consume auth challenge");

    let fetched = store
        .get_credential_by_credential_id(&raw_cred_id)
        .await
        .unwrap()
        .expect("lookup credential");

    let verified_auth = verify_authentication(
        &rp,
        &consumed_auth.challenge,
        consumed_auth.require_user_verification,
        &fetched,
        &AuthenticationResponse {
            id: URL_SAFE_NO_PAD.encode(&raw_cred_id),
            client_data_json: URL_SAFE_NO_PAD.encode(&auth_client_data),
            authenticator_data: URL_SAFE_NO_PAD.encode(&auth_data),
            signature: URL_SAFE_NO_PAD.encode(sig.as_ref()),
            user_handle: None,
        },
    )
    .expect("verify authentication");

    assert_eq!(verified_auth.new_sign_count, 2);
    assert!(store
        .update_credential_usage(
            stored.id,
            verified_auth.new_sign_count,
            verified_auth.backup_eligible,
            verified_auth.backup_state,
            Utc::now(),
        )
        .await
        .unwrap());

    // 3. Replaying signCount=2 against stored signCount=2 must fail clone check.
    let fetched2 = store
        .get_credential_by_id(stored.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(fetched2.sign_count, 2);
    let rollback = verify_authentication(
        &rp,
        &consumed_auth.challenge,
        consumed_auth.require_user_verification,
        &fetched2,
        &AuthenticationResponse {
            id: URL_SAFE_NO_PAD.encode(&raw_cred_id),
            client_data_json: URL_SAFE_NO_PAD.encode(&auth_client_data),
            authenticator_data: URL_SAFE_NO_PAD.encode(&auth_data),
            signature: URL_SAFE_NO_PAD.encode(sig.as_ref()),
            user_handle: None,
        },
    );
    assert_eq!(
        rollback,
        Err(WebAuthnError::SignCountRollback {
            stored: 2,
            received: 2,
        })
    );

    db.cleanup().await;
}
