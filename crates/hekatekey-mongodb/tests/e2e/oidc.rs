//! End-to-end tests for `MongoJwtReplayStore`, `MongoSubjectSaltStore`, and
//! `MongoOidcStore`: jti replay & expiry, pairwise salt concurrency, OIDC user
//! profiles, organization slugs & deletion cleanup, client policies & CORS
//! origin registration, hosted-page interactions in `ephemeral`, session
//! authentication context, and `linearizable` read verification.

use std::sync::Arc;

use chrono::{Duration, SubsecRound, Utc};
use hekatekey_identity::oauth_client::{
    ClientMetadata, ClientSource, NewOAuthClient, OAuthClientStore,
};
use hekatekey_identity::oidc::{Address, UserProfile};
use hekatekey_identity::org_store::OrganizationStore;
use hekatekey_identity::storage::{
    JwtReplayStore, OidcStore, StoredClientPolicy, SubjectSaltStore,
};
use hekatekey_mongodb::bson::{doc, Bson, Document, Uuid as BsonUuid};
use hekatekey_mongodb::store::{
    MongoJwtReplayStore, MongoOAuthClientStore, MongoOidcStore, MongoOrganizationStore,
    MongoSubjectSaltStore,
};
use serde_json::json;
use uuid::Uuid;

use crate::support::migrated;

fn bson_uuid(id: Uuid) -> Bson {
    Bson::from(BsonUuid::from_bytes(*id.as_bytes()))
}

#[tokio::test]
async fn jwt_replay_accepts_once_per_namespace_until_expiry_and_purges_via_ttl() {
    let Some(test) = migrated().await else {
        return;
    };
    let replay = Arc::new(MongoJwtReplayStore::new(test.db.clone()));
    let exp = Utc::now() + Duration::minutes(5);
    let past = Utc::now() - Duration::seconds(2);

    assert!(replay.record("client:a", "j1", exp).await.unwrap());
    assert!(!replay.record("client:a", "j1", exp).await.unwrap());
    // Namespaces are separate.
    assert!(replay.record("client:b", "j1", exp).await.unwrap());

    // Concurrent double use: exactly one wins.
    let (r1, r2) = (replay.clone(), replay.clone());
    let (x, y) = tokio::join!(
        tokio::spawn(async move { r1.record("client:a", "j2", exp).await.unwrap() }),
        tokio::spawn(async move { r2.record("client:a", "j2", exp).await.unwrap() }),
    );
    assert!(x.unwrap() ^ y.unwrap());

    // An expired record no longer blocks and is replaced atomically.
    assert!(replay.record("client:a", "old", past).await.unwrap());
    let (r1, r2) = (replay.clone(), replay.clone());
    let (x, y) = tokio::join!(
        tokio::spawn(async move { r1.record("client:a", "old", exp).await.unwrap() }),
        tokio::spawn(async move { r2.record("client:a", "old", exp).await.unwrap() }),
    );
    assert!(x.unwrap() ^ y.unwrap());
    assert!(!replay.record("client:a", "old", exp).await.unwrap());

    // Purging removes only expired entries.
    assert!(replay.record("client:a", "expired-1", past).await.unwrap());
    assert_eq!(replay.purge_expired(Utc::now()).await.unwrap(), 1);
    assert!(!replay.record("client:a", "j1", exp).await.unwrap());

    test.drop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn subject_salt_is_created_once_under_concurrency() {
    let Some(test) = migrated().await else {
        return;
    };
    let store = Arc::new(MongoSubjectSaltStore::new(test.db.clone()));

    let mut handles = Vec::new();
    for byte in 1_u8..=8 {
        let store = store.clone();
        handles.push(tokio::spawn(async move {
            store.get_or_create(&[byte; 32]).await.unwrap()
        }));
    }
    let mut results = Vec::new();
    for handle in handles {
        results.push(handle.await.unwrap());
    }
    let winner = results[0].clone();
    assert_eq!(winner.len(), 32);
    assert!(results.iter().all(|salt| salt == &winner));
    assert_eq!(store.get_or_create(&[99; 32]).await.unwrap(), winner);

    test.drop().await;
}

#[tokio::test]
async fn oidc_profiles_slugs_policies_and_origins_round_trip() {
    let Some(test) = migrated().await else {
        return;
    };
    let orgs = MongoOrganizationStore::new(test.db.clone());
    let clients = MongoOAuthClientStore::new(test.db.clone());
    let oidc = MongoOidcStore::new(test.db.clone());

    // User profiles and email verification.
    let ada = Uuid::now_v7();
    orgs.upsert_user(ada, Some("ada@acme.test"), Some("Ada"))
        .await
        .unwrap();
    let initial = oidc.user_profile(ada).await.unwrap().unwrap();
    assert_eq!(initial.email.as_deref(), Some("ada@acme.test"));
    assert_eq!(initial.email_verified, Some(false));
    assert_eq!(initial.name.as_deref(), Some("Ada"));
    assert!(initial.updated_at.is_some());

    let updated_profile = UserProfile {
        name: Some("Ada Lovelace".into()),
        given_name: Some("Ada".into()),
        family_name: Some("Lovelace".into()),
        locale: Some("en-GB".into()),
        address: Some(Address {
            locality: Some("London".into()),
            ..Address::default()
        }),
        // Email fields are ignored by set_user_profile.
        email: Some("ignored@other.test".into()),
        email_verified: Some(true),
        ..UserProfile::default()
    };
    oidc.set_user_profile(ada, &updated_profile).await.unwrap();
    let read = oidc.user_profile(ada).await.unwrap().unwrap();
    assert_eq!(read.name.as_deref(), Some("Ada Lovelace"));
    assert_eq!(read.given_name.as_deref(), Some("Ada"));
    assert_eq!(read.email.as_deref(), Some("ada@acme.test"));
    assert_eq!(read.email_verified, Some(false));
    assert_eq!(
        read.address.as_ref().and_then(|a| a.locality.as_deref()),
        Some("London")
    );

    oidc.set_email_verified(ada, true).await.unwrap();
    assert_eq!(
        oidc.user_profile(ada)
            .await
            .unwrap()
            .unwrap()
            .email_verified,
        Some(true)
    );
    oidc.set_email_verified(ada, false).await.unwrap();
    assert_eq!(
        oidc.user_profile(ada)
            .await
            .unwrap()
            .unwrap()
            .email_verified,
        Some(false)
    );

    // Email-less user stays unverified even after set_email_verified(true).
    let no_email = Uuid::now_v7();
    orgs.upsert_user(no_email, None, None).await.unwrap();
    oidc.set_email_verified(no_email, true).await.unwrap();
    assert_eq!(
        oidc.user_profile(no_email)
            .await
            .unwrap()
            .unwrap()
            .email_verified,
        None
    );

    // Unknown user returns None / 404.
    let missing = Uuid::now_v7();
    assert!(oidc.user_profile(missing).await.unwrap().is_none());
    assert!(oidc
        .set_user_profile(missing, &updated_profile)
        .await
        .unwrap_err()
        .is_not_found());

    // Organization slugs: case-insensitive uniqueness and release on deletion.
    let acme = orgs.create_organization("Acme").await.unwrap().org_id;
    let globex = orgs.create_organization("Globex").await.unwrap().org_id;
    assert_eq!(oidc.organization_slug(acme).await.unwrap(), None);
    oidc.set_organization_slug(acme, Some("Acme-HQ"))
        .await
        .unwrap();
    assert_eq!(
        oidc.organization_slug(acme).await.unwrap().as_deref(),
        Some("Acme-HQ")
    );
    assert_eq!(
        oidc.organization_by_slug("acme-hq").await.unwrap(),
        Some((acme, "Acme-HQ".into()))
    );
    let collision = oidc.set_organization_slug(globex, Some("ACME-hq")).await;
    assert_eq!(collision.unwrap_err().status_code(), 400);
    // Changing display case on the same org succeeds.
    oidc.set_organization_slug(acme, Some("acme-hq"))
        .await
        .unwrap();
    assert_eq!(
        oidc.organization_by_slug("ACME-HQ").await.unwrap(),
        Some((acme, "acme-hq".into()))
    );
    // Deleting the organization releases its slug immediately.
    orgs.delete_organization(acme).await.unwrap();
    assert_eq!(oidc.organization_by_slug("acme-hq").await.unwrap(), None);
    oidc.set_organization_slug(globex, Some("acme-hq"))
        .await
        .unwrap();
    assert_eq!(
        oidc.organization_by_slug("acme-hq").await.unwrap(),
        Some((globex, "acme-hq".into()))
    );

    // Client policies and CORS origin registration.
    assert!(!oidc
        .origin_is_registered("https://spa.globex.test")
        .await
        .unwrap());
    let mut metadata = ClientMetadata {
        redirect_uris: vec!["HTTPS://SPA.Globex.Test/callback?a=1".into()],
        ..ClientMetadata::default()
    };
    clients
        .create(NewOAuthClient {
            client_id: "cli-1".into(),
            org_id: globex,
            metadata: metadata.clone(),
            source: ClientSource::Admin,
            created_by: None,
            secret_hash: None,
            sealed_secret: None,
            secret_expires_at: None,
            registration_token_hash: None,
        })
        .await
        .unwrap();
    assert!(oidc
        .origin_is_registered("https://spa.globex.test")
        .await
        .unwrap());
    assert!(!oidc
        .origin_is_registered("https://evil.example")
        .await
        .unwrap());

    let policy = StoredClientPolicy {
        web_origins: vec!["https://web.globex.test".into()],
        ..StoredClientPolicy::default()
    };
    oidc.set_client_policy("cli-1", &policy, Some(ada))
        .await
        .unwrap();
    assert!(oidc
        .origin_is_registered("https://web.globex.test")
        .await
        .unwrap());

    // Updating redirect_uris updates registered origins; deleting the client
    // cleans its policy too.
    metadata.redirect_uris = vec!["https://new.globex.test/cb".into()];
    clients.update_metadata("cli-1", &metadata).await.unwrap();
    assert!(!oidc
        .origin_is_registered("https://spa.globex.test")
        .await
        .unwrap());
    assert!(oidc
        .origin_is_registered("https://new.globex.test")
        .await
        .unwrap());

    // Direct deletion of the organization document hides both its client's
    // redirect_origins and its web_origins policy before Job::Organization runs.
    let temp_org = orgs.create_organization("Temp").await.unwrap().org_id;
    let temp_meta = ClientMetadata {
        redirect_uris: vec!["https://temp.example/cb".into()],
        ..ClientMetadata::default()
    };
    clients
        .create(NewOAuthClient {
            client_id: "cli-temp".into(),
            org_id: temp_org,
            metadata: temp_meta,
            source: ClientSource::Admin,
            created_by: None,
            secret_hash: None,
            sealed_secret: None,
            secret_expires_at: None,
            registration_token_hash: None,
        })
        .await
        .unwrap();
    oidc.set_client_policy(
        "cli-temp",
        &StoredClientPolicy {
            web_origins: vec!["https://temp-web.example".into()],
            ..StoredClientPolicy::default()
        },
        None,
    )
    .await
    .unwrap();
    assert!(oidc
        .origin_is_registered("https://temp.example")
        .await
        .unwrap());
    assert!(oidc
        .origin_is_registered("https://temp-web.example")
        .await
        .unwrap());
    test.db
        .collection::<Document>("organizations")
        .delete_one(doc! { "_id": bson_uuid(temp_org) })
        .await
        .unwrap();
    assert!(!oidc
        .origin_is_registered("https://temp.example")
        .await
        .unwrap());
    assert!(!oidc
        .origin_is_registered("https://temp-web.example")
        .await
        .unwrap());

    assert!(clients.delete("cli-1").await.unwrap());
    assert_eq!(
        oidc.client_policy("cli-1").await.unwrap(),
        StoredClientPolicy::default()
    );
    assert!(!oidc
        .origin_is_registered("https://web.globex.test")
        .await
        .unwrap());

    test.drop().await;
}

#[tokio::test]
async fn interactions_are_browser_bound_single_use_and_kind_isolated_in_ephemeral() {
    let Some(test) = migrated().await else {
        return;
    };
    let oidc = Arc::new(MongoOidcStore::new(test.db.clone()));
    let now = Utc::now().trunc_subsecs(6);
    let exp = now + Duration::minutes(10);
    let id = Uuid::now_v7();

    oidc.create_interaction(id, "browser-a", "cli-1", &json!({ "step": 1 }), exp)
        .await
        .unwrap();

    // Wrong browser hash is rejected; matching hash and headless None succeed.
    assert!(oidc
        .open_interaction(id, Some("browser-b"), now)
        .await
        .unwrap()
        .is_none());
    let row = oidc
        .open_interaction(id, Some("browser-a"), now)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(row.client_id, "cli-1");
    assert_eq!(row.state, json!({ "step": 1 }));
    assert!(oidc
        .open_interaction(id, None, now)
        .await
        .unwrap()
        .is_some());

    // Update succeeds while open.
    assert!(oidc
        .update_interaction(id, &json!({ "step": 2 }))
        .await
        .unwrap());
    assert_eq!(
        oidc.open_interaction(id, Some("browser-a"), now)
            .await
            .unwrap()
            .unwrap()
            .state,
        json!({ "step": 2 })
    );

    // Concurrent completion: exactly one wins; updates/reads fail afterward.
    let (o1, o2) = (oidc.clone(), oidc.clone());
    let (a, b) = tokio::join!(
        tokio::spawn(async move { o1.complete_interaction(id, now).await.unwrap() }),
        tokio::spawn(async move { o2.complete_interaction(id, now).await.unwrap() }),
    );
    assert!(a.unwrap() ^ b.unwrap());
    assert!(!oidc
        .update_interaction(id, &json!({ "step": 3 }))
        .await
        .unwrap());
    assert!(oidc
        .open_interaction(id, Some("browser-a"), now)
        .await
        .unwrap()
        .is_none());

    // Expired interaction cannot be opened or completed, and purge_interactions
    // only deletes expired documents with kind == "interaction".
    let past = now - Duration::seconds(10);
    let expired_id = Uuid::now_v7();
    oidc.create_interaction(expired_id, "browser-a", "cli-1", &json!({}), past)
        .await
        .unwrap();
    assert!(oidc
        .open_interaction(expired_id, Some("browser-a"), now)
        .await
        .unwrap()
        .is_none());
    assert!(!oidc.complete_interaction(expired_id, now).await.unwrap());

    // Insert an expired document of another kind in `ephemeral` to prove kind isolation.
    test.db
        .collection::<Document>("ephemeral")
        .insert_one(doc! {
            "_id": "other_kind:1",
            "kind": "other_kind",
            "expires_at": past.timestamp_micros(),
            "ttl": hekatekey_mongodb::bson::DateTime::from_millis(past.timestamp_millis()),
        })
        .await
        .unwrap();
    assert_eq!(oidc.purge_interactions(now).await.unwrap(), 1);
    let other_still_there = test
        .db
        .collection::<Document>("ephemeral")
        .count_documents(doc! { "_id": "other_kind:1" })
        .await
        .unwrap();
    assert_eq!(other_still_there, 1);

    test.drop().await;
}

#[tokio::test]
async fn oidc_session_authentication_and_linearizable_reads() {
    let Some(test) = migrated().await else {
        return;
    };
    let orgs = MongoOrganizationStore::new(test.db.clone());
    let oidc = MongoOidcStore::new(test.db.clone());

    let org = orgs.create_organization("Acme").await.unwrap().org_id;
    oidc.set_organization_slug(org, Some("acme")).await.unwrap();
    let ada = Uuid::now_v7();
    orgs.upsert_user(ada, Some("ada@acme.test"), None)
        .await
        .unwrap();

    // Seed a session document to verify session_authentication defaults,
    // updates, and parent-liveness checks.
    let session_id = Uuid::now_v7();
    let created = Utc::now().trunc_subsecs(6);
    test.db
        .collection::<Document>("sessions")
        .insert_one(doc! {
            "_id": bson_uuid(session_id),
            "org_id": bson_uuid(org),
            "user_id": bson_uuid(ada),
            "created_at": created.timestamp_micros(),
        })
        .await
        .unwrap();
    let default_auth = oidc
        .session_authentication(session_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(default_auth.auth_time, created);
    assert_eq!(default_auth.amr, vec!["pwd"]);

    let auth_time = created + Duration::seconds(5);
    let amr = vec!["pwd".to_string(), "otp".to_string()];
    oidc.set_session_authentication(session_id, auth_time, &amr)
        .await
        .unwrap();
    let updated_auth = oidc
        .session_authentication(session_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(updated_auth.auth_time, auth_time);
    assert_eq!(updated_auth.amr, amr);

    let interaction_id = Uuid::now_v7();
    oidc.create_interaction(
        interaction_id,
        "b",
        "cli",
        &json!({}),
        Utc::now() + Duration::minutes(5),
    )
    .await
    .unwrap();

    test.sent.lock().unwrap().clear();
    assert!(oidc
        .session_authentication(session_id)
        .await
        .unwrap()
        .is_some());
    assert!(oidc.user_profile(ada).await.unwrap().is_some());
    assert!(oidc.organization_by_slug("acme").await.unwrap().is_some());
    let _ = oidc.client_policy("cli").await.unwrap();
    assert!(oidc
        .open_interaction(interaction_id, Some("b"), Utc::now())
        .await
        .unwrap()
        .is_some());

    let sent = test.sent.lock().unwrap().clone();
    let reads: Vec<(&str, &str)> = sent
        .iter()
        .filter(|event| event.command_name == "find")
        .map(|event| {
            let level = event
                .command
                .get_document("readConcern")
                .unwrap()
                .get_str("level")
                .unwrap();
            (event.command.get_str("find").unwrap(), level)
        })
        .filter(|(collection, _)| *collection != "unique")
        .collect();
    assert_eq!(reads.len(), 7, "{reads:?}");
    assert!(
        reads.iter().all(|(_, level)| *level == "linearizable"),
        "{reads:?}"
    );

    // Deleting the parent organization hides session_authentication immediately.
    test.db
        .collection::<Document>("organizations")
        .delete_one(doc! { "_id": bson_uuid(org) })
        .await
        .unwrap();
    assert!(oidc
        .session_authentication(session_id)
        .await
        .unwrap()
        .is_none());

    test.drop().await;
}

#[tokio::test]
async fn verify_email_matches_case_insensitively_and_is_idempotent() {
    let Some(test) = migrated().await else {
        return;
    };
    let orgs = MongoOrganizationStore::new(test.db.clone());
    let oidc = MongoOidcStore::new(test.db.clone());

    let ada = Uuid::now_v7();
    orgs.upsert_user(ada, Some("Ada@Acme.Test"), Some("Ada"))
        .await
        .unwrap();
    let nameless = Uuid::now_v7();
    orgs.upsert_user(nameless, None, Some("NoEmail"))
        .await
        .unwrap();

    // Missing user, user without email, and mismatched address all return false.
    assert!(!oidc
        .verify_email(Uuid::now_v7(), "ada@acme.test")
        .await
        .unwrap());
    assert!(!oidc.verify_email(nameless, "ada@acme.test").await.unwrap());
    assert!(!oidc.verify_email(ada, "other@acme.test").await.unwrap());
    assert_eq!(
        oidc.user_profile(ada)
            .await
            .unwrap()
            .unwrap()
            .email_verified,
        Some(false)
    );

    // Case-insensitive match verifies the email and stays true on repeat calls.
    assert!(oidc.verify_email(ada, "ada@acme.test").await.unwrap());
    assert_eq!(
        oidc.user_profile(ada)
            .await
            .unwrap()
            .unwrap()
            .email_verified,
        Some(true)
    );
    assert!(oidc.verify_email(ada, "ADA@ACME.TEST").await.unwrap());

    // Changing the email clears verification; verifying the old address fails.
    orgs.upsert_user(ada, Some("new@acme.test"), Some("Ada"))
        .await
        .unwrap();
    assert!(!oidc.verify_email(ada, "ada@acme.test").await.unwrap());
    assert_eq!(
        oidc.user_profile(ada)
            .await
            .unwrap()
            .unwrap()
            .email_verified,
        Some(false)
    );
    assert!(oidc.verify_email(ada, "new@acme.test").await.unwrap());
    assert_eq!(
        oidc.user_profile(ada)
            .await
            .unwrap()
            .unwrap()
            .email_verified,
        Some(true)
    );

    test.drop().await;
}

#[tokio::test]
async fn client_policy_and_cors_reject_orphaned_custom_id_clients() {
    let Some(test) = migrated().await else {
        return;
    };
    let orgs = MongoOrganizationStore::new(test.db.clone());
    let clients = MongoOAuthClientStore::new(test.db.clone());
    let oidc = MongoOidcStore::new(test.db.clone());

    let org = orgs
        .create_organization("CustomClients")
        .await
        .unwrap()
        .org_id;
    let custom_id = "my-keycloak-spa";
    clients
        .create(NewOAuthClient {
            client_id: custom_id.into(),
            org_id: org,
            metadata: ClientMetadata::default(),
            source: ClientSource::Admin,
            created_by: None,
            secret_hash: None,
            sealed_secret: None,
            secret_expires_at: None,
            registration_token_hash: None,
        })
        .await
        .unwrap();

    let policy = StoredClientPolicy {
        first_party: true,
        web_origins: vec!["https://spa.custom.test".into()],
        ..StoredClientPolicy::default()
    };
    oidc.set_client_policy(custom_id, &policy, None)
        .await
        .unwrap();
    assert_eq!(oidc.client_policy(custom_id).await.unwrap(), policy);
    assert!(oidc
        .origin_is_registered("https://spa.custom.test")
        .await
        .unwrap());

    // Simulate an orphaned policy whose oauth_clients document was removed
    // without removing oauth_client_policies: custom-ID clients must NOT pass
    // CORS or return stale policies, nor be resurrected as standalone.
    test.db
        .collection::<Document>("oauth_clients")
        .delete_one(doc! { "_id": custom_id })
        .await
        .unwrap();
    assert_eq!(
        oidc.client_policy(custom_id).await.unwrap(),
        StoredClientPolicy::default()
    );
    assert!(!oidc
        .origin_is_registered("https://spa.custom.test")
        .await
        .unwrap());
    assert!(oidc
        .set_client_policy(custom_id, &policy, None)
        .await
        .unwrap_err()
        .is_not_found());

    // A client whose organization document was removed must fail set_client_policy
    // and return default policy / false CORS.
    let dead_org = orgs.create_organization("DeadOrg").await.unwrap().org_id;
    clients
        .create(NewOAuthClient {
            client_id: "dead-org-spa".into(),
            org_id: dead_org,
            metadata: ClientMetadata::default(),
            source: ClientSource::Admin,
            created_by: None,
            secret_hash: None,
            sealed_secret: None,
            secret_expires_at: None,
            registration_token_hash: None,
        })
        .await
        .unwrap();
    let dead_policy = StoredClientPolicy {
        web_origins: vec!["https://dead.custom.test".into()],
        ..StoredClientPolicy::default()
    };
    oidc.set_client_policy("dead-org-spa", &dead_policy, None)
        .await
        .unwrap();
    test.db
        .collection::<Document>("organizations")
        .delete_one(doc! { "_id": bson_uuid(dead_org) })
        .await
        .unwrap();
    assert_eq!(
        oidc.client_policy("dead-org-spa").await.unwrap(),
        StoredClientPolicy::default()
    );
    assert!(!oidc
        .origin_is_registered("https://dead.custom.test")
        .await
        .unwrap());
    assert!(oidc
        .set_client_policy("dead-org-spa", &dead_policy, None)
        .await
        .unwrap_err()
        .is_not_found());

    // Genuine standalone/global policies (never backed by oauth_clients) still work.
    let standalone = StoredClientPolicy {
        first_party: true,
        web_origins: vec!["https://standalone.custom.test".into()],
        ..StoredClientPolicy::default()
    };
    oidc.set_client_policy("standalone-console", &standalone, None)
        .await
        .unwrap();
    assert_eq!(
        oidc.client_policy("standalone-console").await.unwrap(),
        standalone
    );
    assert!(oidc
        .origin_is_registered("https://standalone.custom.test")
        .await
        .unwrap());

    // A standalone policy must not apply to an organization-owned OAuth client
    // later created with the same client_id.
    let other_org = orgs.create_organization("Other").await.unwrap().org_id;
    clients
        .create(NewOAuthClient {
            client_id: "standalone-console".into(),
            org_id: other_org,
            metadata: ClientMetadata::default(),
            source: ClientSource::Admin,
            created_by: None,
            secret_hash: None,
            sealed_secret: None,
            secret_expires_at: None,
            registration_token_hash: None,
        })
        .await
        .unwrap();
    assert_eq!(
        oidc.client_policy("standalone-console").await.unwrap(),
        StoredClientPolicy::default()
    );
    assert!(!oidc
        .origin_is_registered("https://standalone.custom.test")
        .await
        .unwrap());

    // Deleting a client via OAuthClientStore::delete leaves a tombstone so a
    // late set_client_policy cannot store it as standalone: true.
    let raced_id = "raced-deleted-client";
    clients
        .create(NewOAuthClient {
            client_id: raced_id.into(),
            org_id: other_org,
            metadata: ClientMetadata::default(),
            source: ClientSource::Admin,
            created_by: None,
            secret_hash: None,
            sealed_secret: None,
            secret_expires_at: None,
            registration_token_hash: None,
        })
        .await
        .unwrap();
    assert!(clients.delete(raced_id).await.unwrap());
    assert!(oidc
        .set_client_policy(raced_id, &standalone, None)
        .await
        .unwrap_err()
        .is_not_found());
    assert!(!oidc
        .origin_is_registered("https://standalone.custom.test")
        .await
        .unwrap());

    // Generated wsc_... IDs without a live oauth_clients row are rejected even
    // without a tombstone and even if a standalone document exists in storage.
    let orphan_wsc = "wsc_AAAAAAAAAAAAAAAAAAAAAA";
    assert!(oidc
        .set_client_policy(orphan_wsc, &standalone, None)
        .await
        .unwrap_err()
        .is_not_found());
    test.db
        .collection::<Document>("oauth_client_policies")
        .insert_one(doc! {
            "_id": orphan_wsc,
            "org_id": null,
            "standalone": true,
            "first_party": true,
            "require_pkce": true,
            "all_organizations": false,
            "headless_login_uri": null,
            "headless_origins": [],
            "fapi_profile": null,
            "web_origins": ["https://orphan-wsc.example.test"],
            "updated_at": 1_i64,
            "updated_by": null,
        })
        .await
        .unwrap();
    assert_eq!(
        oidc.client_policy(orphan_wsc).await.unwrap(),
        StoredClientPolicy::default()
    );
    assert!(!oidc
        .origin_is_registered("https://orphan-wsc.example.test")
        .await
        .unwrap());

    // Existing standalone policies without `standalone`/`org_id` fields keep
    // working for metadata-document URLs and FIRST_PARTY_CLIENT_ID, while
    // orphaned policies for arbitrary client IDs fail closed.
    let cimd_id = "https://cimd.example.test/client.json";
    test.db
        .collection::<Document>("oauth_client_policies")
        .insert_one(doc! {
            "_id": cimd_id,
            "first_party": false,
            "require_pkce": true,
            "all_organizations": false,
            "headless_login_uri": null,
            "headless_origins": [],
            "fapi_profile": null,
            "web_origins": ["https://cimd.example.test"],
            "updated_at": 1_i64,
            "updated_by": null,
        })
        .await
        .unwrap();
    assert_eq!(
        oidc.client_policy(cimd_id).await.unwrap().web_origins,
        vec!["https://cimd.example.test".to_string()]
    );
    assert!(oidc
        .origin_is_registered("https://cimd.example.test")
        .await
        .unwrap());
    let updated_cimd = StoredClientPolicy {
        web_origins: vec!["https://cimd-v2.example.test".into()],
        ..StoredClientPolicy::default()
    };
    oidc.set_client_policy(cimd_id, &updated_cimd, None)
        .await
        .unwrap();
    assert_eq!(oidc.client_policy(cimd_id).await.unwrap(), updated_cimd);

    let first_party_id = hekatekey_identity::token::FIRST_PARTY_CLIENT_ID;
    test.db
        .collection::<Document>("oauth_client_policies")
        .insert_one(doc! {
            "_id": first_party_id,
            "first_party": true,
            "require_pkce": true,
            "all_organizations": false,
            "headless_login_uri": null,
            "headless_origins": [],
            "fapi_profile": null,
            "web_origins": ["https://first-party.example.test"],
            "updated_at": 1_i64,
            "updated_by": null,
        })
        .await
        .unwrap();
    assert_eq!(
        oidc.client_policy(first_party_id)
            .await
            .unwrap()
            .web_origins,
        vec!["https://first-party.example.test".to_string()]
    );
    assert!(oidc
        .origin_is_registered("https://first-party.example.test")
        .await
        .unwrap());

    let legacy_orphan = "legacy-deleted-spa";
    test.db
        .collection::<Document>("oauth_client_policies")
        .insert_one(doc! {
            "_id": legacy_orphan,
            "first_party": true,
            "require_pkce": true,
            "all_organizations": false,
            "headless_login_uri": null,
            "headless_origins": [],
            "fapi_profile": null,
            "web_origins": ["https://legacy-orphan.test"],
            "updated_at": 1_i64,
            "updated_by": null,
        })
        .await
        .unwrap();
    assert_eq!(
        oidc.client_policy(legacy_orphan).await.unwrap(),
        StoredClientPolicy::default()
    );
    assert!(!oidc
        .origin_is_registered("https://legacy-orphan.test")
        .await
        .unwrap());
    assert!(oidc
        .set_client_policy(legacy_orphan, &updated_cimd, None)
        .await
        .unwrap_err()
        .is_not_found());

    test.drop().await;
}
