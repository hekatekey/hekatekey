//! The second factors of an imported realm's users, on DynamoDB. See
//! `table_e2e.rs` for how to run it.

mod support;

use std::sync::Arc;

use base64::Engine as _;
use hekatekey_dynamodb::store::{
    DynamoAdminStore, DynamoGroupStore, DynamoKeycloakImporter, DynamoKeycloakStore,
    DynamoOAuthClientStore, DynamoOidcStore, DynamoOrganizationStore, DynamoSamlStore,
    DynamoScimStore, DynamoWebAuthnStore,
};
use hekatekey_identity::admin::UserAdminStore;
use hekatekey_identity::client::{hash_client_secret, verify_client_secret_hash};
use hekatekey_identity::group::GroupStore;
use hekatekey_identity::keycloak_contents::partial::ResourceType;
use hekatekey_identity::keycloak_import::{
    parse_realm_export, plan_import, ImportOptions, ImportRun, IssuedSecret, NewRealm, PartialRun,
    RealmExport, Replaced, TotpSeeds,
};
use hekatekey_identity::keycloak_storage::MapperContainer;
use hekatekey_identity::oauth_client::{
    ClientMetadata, ClientSource, NewOAuthClient, OAuthClientStore, RegistrationPolicy,
};
use hekatekey_identity::org_store::OrganizationStore;
use hekatekey_identity::role::{MemberStatus, Role};
use hekatekey_identity::saml::keys::{generate_saml_signing_key, seal_label};
use hekatekey_identity::saml::store::{
    SamlNameIdStore, SamlServiceProviderStore, SamlSigningKeyStore,
};
use hekatekey_identity::saml::NAMEID_FORMAT_PERSISTENT;
use hekatekey_identity::scim::store::ScimStore;
use hekatekey_identity::signing_key::{open_private_key, KeyEncryptionKey, KeyEncryptionKeyRing};
use hekatekey_identity::storage::{OidcStore, StoredClientPolicy};
use hekatekey_identity::totp_seed::TotpSeedKeeper;
use hekatekey_storage_contract::{contract_tests, ImportStores};
use serde_json::json;
use uuid::Uuid;

struct Guard(hekatekey_dynamodb::Table);

impl Guard {
    async fn cleanup(self) {
        support::drop_table(self.0).await;
    }
}

async fn open() -> Option<(ImportStores, Guard)> {
    let table = support::test_table().await?;
    let stores = ImportStores {
        importer: Arc::new(DynamoKeycloakImporter::new(table.clone())),
        keycloak: Arc::new(DynamoKeycloakStore::new(table.clone())),
        mfa: support::stores(&table).mfa,
        webauthn: Arc::new(DynamoWebAuthnStore::new(table.clone())),
    };
    Some((stores, Guard(table)))
}

#[tokio::test]
async fn a_sealed_server_imports_nothing_of_a_realm_with_second_factors() {
    let Some((stores, guard)) = open().await else {
        return;
    };
    let otp = json!({
        "type": "otp", "secretData": json!({ "value": "a secret of twenty b" }).to_string(),
        "credentialData": json!({ "subType": "totp" }).to_string(),
    });
    let user = json!({ "username": "ada", "enabled": true, "credentials": [otp] });
    let realm = json!({ "realm": "sealed", "enabled": true, "users": [user] });
    let realm: RealmExport = serde_json::from_value(realm).unwrap();
    let plan = plan_import(&realm, &ImportOptions::default(), &mut || "s".to_string());
    assert!(!plan.is_blocked());
    let without_key = TotpSeeds::Sealed(Arc::new(TotpSeedKeeper::default()));
    let (policy, run) = (RegistrationPolicy::default(), ImportRun::new(without_key));
    assert!(stores.importer.import(&plan, &policy, &run).await.is_err());
    let oidc = DynamoOidcStore::new(guard.0.clone());
    let left = oidc.organization_by_slug("sealed").await.unwrap();
    assert!(left.is_none());
    guard.cleanup().await;
}

#[tokio::test]
async fn disabled_imported_client_persists_disabled_with_alias_and_extras() {
    let Some((stores, guard)) = open().await else {
        return;
    };
    let realm = json!({
        "realm": "client-states",
        "enabled": true,
        "clients": [
            {
                "clientId": "disabled-worker",
                "enabled": false,
                "publicClient": false,
                "serviceAccountsEnabled": true,
                "standardFlowEnabled": false,
                "secret": "disabled-secret-value-123456",
            },
            {
                "clientId": "active-worker",
                "enabled": true,
                "publicClient": false,
                "serviceAccountsEnabled": true,
                "standardFlowEnabled": true,
                "redirectUris": ["https://app.example.test/cb"],
                "webOrigins": ["https://app.example.test", "https://extra.example.test"],
                "secret": "active-secret-value-123456",
            }
        ]
    });
    let realm: RealmExport = serde_json::from_value(realm).unwrap();
    let mut plan = plan_import(&realm, &ImportOptions::default(), &mut || {
        "generated-secret".to_string()
    });
    assert!(!plan.is_blocked());

    // Simulate `POST /admin/realms` pre-issuing the secret for `active-worker`
    // while leaving `disabled-worker` with a plaintext secret (CLI import path).
    let active = plan
        .clients
        .iter_mut()
        .find(|c| c.keycloak_client_id == "active-worker")
        .unwrap();
    let issued_hash = hash_client_secret("active-secret-value-123456").unwrap();
    active.secret = None;
    active.issued = Some(IssuedSecret {
        hash: issued_hash.clone(),
        sealed: None,
        expires_at: None,
    });

    let mut policy = RegistrationPolicy::default();
    policy
        .grant_types
        .push(hekatekey_identity::device::GRANT_DEVICE_CODE.to_string());
    policy
        .grant_types
        .push(hekatekey_identity::backchannel::GRANT_CIBA.to_string());
    let run = ImportRun::new(TotpSeeds::Sealed(Arc::new(TotpSeedKeeper::default())));
    let summary = stores.importer.import(&plan, &policy, &run).await.unwrap();
    assert!(!summary.refused, "{:?}", summary.findings);
    assert_eq!(summary.clients_created, 2);

    let oauth = DynamoOAuthClientStore::new(guard.0.clone());
    let kc = DynamoKeycloakStore::new(guard.0.clone());

    let disabled_id = kc
        .hekatekey_client_id(summary.org_id, "disabled-worker")
        .await
        .unwrap()
        .expect("disabled-worker alias must be mapped");
    let disabled = oauth
        .get(&disabled_id)
        .await
        .unwrap()
        .expect("disabled-worker must exist");
    assert!(
        !disabled.enabled,
        "imported client with enabled=false must remain disabled"
    );
    assert!(disabled.has_secret);

    let active_id = kc
        .hekatekey_client_id(summary.org_id, "active-worker")
        .await
        .unwrap()
        .expect("active-worker alias must be mapped");
    let active = oauth
        .get(&active_id)
        .await
        .unwrap()
        .expect("active-worker must exist");
    assert!(active.enabled);
    assert!(active.has_secret);
    assert_eq!(
        oauth.secret_hash(&active_id).await.unwrap().as_deref(),
        Some(issued_hash.as_str())
    );
    let extras = kc
        .client_extras(&active_id)
        .await
        .unwrap()
        .expect("extras must be persisted on DynamoDB import");
    assert_eq!(
        extras["webOrigins"],
        json!(["https://app.example.test", "https://extra.example.test"])
    );

    guard.cleanup().await;
}

#[tokio::test]
async fn deleting_a_client_removes_its_policy_and_cors_origin_pointers() {
    let Some((_, guard)) = open().await else {
        return;
    };
    let orgs = DynamoOrganizationStore::new(guard.0.clone());
    let oauth = DynamoOAuthClientStore::new(guard.0.clone());
    let oidc = DynamoOidcStore::new(guard.0.clone());

    let org = orgs.create_organization("Cors Org").await.unwrap();
    let meta = |redirect: &str| {
        ClientMetadata::from_json(&json!({
            "client_name": "Web",
            "grant_types": ["authorization_code"],
            "response_types": ["code"],
            "redirect_uris": [redirect],
            "token_endpoint_auth_method": "none",
        }))
        .unwrap()
    };

    oauth
        .create(NewOAuthClient {
            client_id: "c_delete_me".into(),
            org_id: org.org_id,
            metadata: meta("https://redirect-only.example.test/cb"),
            source: ClientSource::Admin,
            secret_hash: None,
            sealed_secret: None,
            secret_expires_at: None,
            registration_token_hash: None,
            created_by: None,
        })
        .await
        .unwrap();
    oauth
        .create(NewOAuthClient {
            client_id: "c_keep_me".into(),
            org_id: org.org_id,
            metadata: meta("https://keep.example.test/cb"),
            source: ClientSource::Admin,
            secret_hash: None,
            sealed_secret: None,
            secret_expires_at: None,
            registration_token_hash: None,
            created_by: None,
        })
        .await
        .unwrap();

    oidc.set_client_policy(
        "c_delete_me",
        &StoredClientPolicy {
            first_party: true,
            web_origins: vec![
                "https://exclusive.example.test".into(),
                "https://EXCLUSIVE.example.test".into(),
                "https://shared.example.test".into(),
            ],
            ..StoredClientPolicy::default()
        },
        None,
    )
    .await
    .unwrap();
    oidc.set_client_policy(
        "c_keep_me",
        &StoredClientPolicy {
            web_origins: vec!["https://shared.example.test".into()],
            ..StoredClientPolicy::default()
        },
        None,
    )
    .await
    .unwrap();

    assert!(oidc
        .origin_is_registered("https://exclusive.example.test")
        .await
        .unwrap());
    assert!(oidc
        .origin_is_registered("https://redirect-only.example.test")
        .await
        .unwrap());
    assert!(oidc
        .origin_is_registered("https://shared.example.test")
        .await
        .unwrap());

    assert!(oauth.delete("c_delete_me").await.unwrap());

    assert!(
        !oidc
            .origin_is_registered("https://exclusive.example.test")
            .await
            .unwrap(),
        "deleted client's exclusive web_origin pointer must be removed"
    );
    assert!(
        !oidc
            .origin_is_registered("https://redirect-only.example.test")
            .await
            .unwrap(),
        "deleted client's redirect URI origin must no longer be registered"
    );
    assert!(
        oidc.origin_is_registered("https://shared.example.test")
            .await
            .unwrap(),
        "another live client's shared origin pointer must remain registered"
    );
    let policy_after = oidc.client_policy("c_delete_me").await.unwrap();
    assert!(!policy_after.first_party);
    assert!(policy_after.web_origins.is_empty());

    guard.cleanup().await;
}

#[tokio::test]
async fn failed_new_realm_import_leaves_zero_state_and_allows_retry() {
    let Some((stores, guard)) = open().await else {
        return;
    };
    let oidc = DynamoOidcStore::new(guard.0.clone());
    let oauth = DynamoOAuthClientStore::new(guard.0.clone());
    let mut policy = RegistrationPolicy::default();
    policy
        .grant_types
        .push(hekatekey_identity::device::GRANT_DEVICE_CODE.to_string());
    policy
        .grant_types
        .push(hekatekey_identity::backchannel::GRANT_CIBA.to_string());
    let keeper = Arc::new(TotpSeedKeeper::default());

    let broken_realm = json!({
        "realm": "fresh",
        "enabled": true,
        "roles": { "realm": [{ "name": "viewer" }] },
        "clients": [{
            "clientId": "spa",
            "enabled": true,
            "publicClient": true,
            "standardFlowEnabled": true,
            "redirectUris": ["https://fresh-app.example.test/cb"],
            "webOrigins": ["https://fresh-origin.example.test"],
        }],
        "users": [
            { "username": "alice", "email": "alice1@fresh.test", "enabled": true },
            { "username": "ALICE", "email": "alice2@fresh.test", "enabled": true }
        ]
    });
    let broken_export: RealmExport = serde_json::from_value(broken_realm).unwrap();
    let broken_plan = plan_import(&broken_export, &ImportOptions::default(), &mut || {
        "s".to_string()
    });
    assert!(!broken_plan.is_blocked());
    let client_id = broken_plan.clients[0].client_id.clone();

    let mut run = ImportRun::new(TotpSeeds::Sealed(keeper.clone()));
    run.new_realm = Some(NewRealm {
        org_id: Uuid::now_v7(),
        created_by: None,
        settings: json!({}),
        mail_server: None,
        enabled: true,
        tokens_not_before: None,
        document: json!({}),
    });

    let refused = stores
        .importer
        .import(&broken_plan, &policy, &run)
        .await
        .unwrap();
    assert!(refused.refused, "duplicate username must be refused");
    assert!(
        oidc.organization_by_slug("fresh").await.unwrap().is_none(),
        "failed import must not create the organization"
    );
    assert!(
        oauth.get(&client_id).await.unwrap().is_none(),
        "failed import must not persist any client"
    );
    assert!(
        !oidc
            .origin_is_registered("https://fresh-origin.example.test")
            .await
            .unwrap(),
        "failed import must not leave CORS origins registered"
    );

    // Corrected retry with the exact same realm name `fresh` succeeds.
    let fixed_realm = json!({
        "realm": "fresh",
        "enabled": true,
        "roles": { "realm": [{ "name": "viewer" }] },
        "clients": [{
            "clientId": "spa",
            "enabled": true,
            "publicClient": true,
            "standardFlowEnabled": true,
            "redirectUris": ["https://fresh-app.example.test/cb"],
            "webOrigins": ["https://fresh-origin.example.test"],
        }],
        "users": [
            { "username": "alice", "email": "alice@fresh.test", "enabled": true },
            { "username": "bob", "email": "bob@fresh.test", "enabled": true }
        ]
    });
    let fixed_export: RealmExport = serde_json::from_value(fixed_realm).unwrap();
    let fixed_plan = plan_import(&fixed_export, &ImportOptions::default(), &mut || {
        "s".to_string()
    });
    let mut retry_run = ImportRun::new(TotpSeeds::Sealed(keeper));
    retry_run.new_realm = Some(NewRealm {
        org_id: Uuid::now_v7(),
        created_by: None,
        settings: json!({}),
        mail_server: None,
        enabled: true,
        tokens_not_before: None,
        document: json!({}),
    });
    let ok = stores
        .importer
        .import(&fixed_plan, &policy, &retry_run)
        .await
        .unwrap();
    assert!(!ok.refused, "{:?}", ok.findings);
    assert!(ok.organization_created);
    assert_eq!(ok.clients_created, 1);
    assert_eq!(ok.users_created, 2);
    assert!(oidc.organization_by_slug("fresh").await.unwrap().is_some());
    assert!(oidc
        .origin_is_registered("https://fresh-origin.example.test")
        .await
        .unwrap());

    guard.cleanup().await;
}

#[tokio::test]
async fn failed_import_into_existing_realm_and_mid_write_failure_roll_back_completely() {
    let Some((stores, guard)) = open().await else {
        return;
    };
    let oidc = DynamoOidcStore::new(guard.0.clone());
    let oauth = DynamoOAuthClientStore::new(guard.0.clone());
    let groups = DynamoGroupStore::new(guard.0.clone());
    let mut policy = RegistrationPolicy::default();
    policy
        .grant_types
        .push(hekatekey_identity::device::GRANT_DEVICE_CODE.to_string());
    policy
        .grant_types
        .push(hekatekey_identity::backchannel::GRANT_CIBA.to_string());
    let keeper = Arc::new(TotpSeedKeeper::default());

    // 1. Seed an existing realm with user `alice` and group `existing-group`.
    let seed_realm = json!({
        "realm": "existing",
        "enabled": true,
        "groups": [{ "name": "existing-group", "path": "/existing-group" }],
        "users": [{ "username": "alice", "email": "alice@existing.test", "enabled": true }]
    });
    let seed_export: RealmExport = serde_json::from_value(seed_realm).unwrap();
    let seed_plan = plan_import(&seed_export, &ImportOptions::default(), &mut || {
        "s".to_string()
    });
    let mut seed_run = ImportRun::new(TotpSeeds::Sealed(keeper.clone()));
    seed_run.new_realm = Some(NewRealm {
        org_id: Uuid::now_v7(),
        created_by: None,
        settings: json!({}),
        mail_server: None,
        enabled: true,
        tokens_not_before: None,
        document: json!({}),
    });
    let seeded = stores
        .importer
        .import(&seed_plan, &policy, &seed_run)
        .await
        .unwrap();
    assert!(!seeded.refused, "{:?}", seeded.findings);
    let org_id = seeded.org_id;

    // 2. Partial import into `existing` with a new client + colliding username
    //    `alice`: must be refused before adding any client or CORS origin.
    let colliding = json!({
        "realm": "existing",
        "enabled": true,
        "clients": [{
            "clientId": "should-not-exist",
            "enabled": true,
            "publicClient": false,
            "serviceAccountsEnabled": true,
            "standardFlowEnabled": true,
            "redirectUris": ["https://nope.example.test/cb"],
            "webOrigins": ["https://nope-cors.example.test"],
            "secret": "secret-value-123456",
        }],
        "users": [{ "username": "alice", "email": "other@existing.test", "enabled": true }]
    });
    let colliding_export: RealmExport = serde_json::from_value(colliding).unwrap();
    let colliding_plan = plan_import(&colliding_export, &ImportOptions::default(), &mut || {
        "s".to_string()
    });
    let colliding_client_id = colliding_plan.clients[0].client_id.clone();
    let mut partial_run = ImportRun::new(TotpSeeds::Sealed(keeper.clone()));
    partial_run.partial = Some(PartialRun {
        org_id,
        actor: None,
        limited: false,
        operator: true,
        replaced: Default::default(),
    });
    let refused = stores
        .importer
        .import(&colliding_plan, &policy, &partial_run)
        .await
        .unwrap();
    assert!(refused.refused);
    assert!(oauth.get(&colliding_client_id).await.unwrap().is_none());
    assert!(!oidc
        .origin_is_registered("https://nope-cors.example.test")
        .await
        .unwrap());

    // 3. Mid-write failure on a brand-new realm: org, role, group, client (with
    //    CORS web_origin), and user #1 are all written before user #2 fails
    //    validation inside `scim.create_user`. Full rollback must remove every
    //    written item (user #1, client, CORS origin, group, role, settings,
    //    org, and slug) so retrying with the same slug & email succeeds.
    let orgs = DynamoOrganizationStore::new(guard.0.clone());
    let mid_fail = json!({
        "realm": "rollback-mid",
        "enabled": true,
        "roles": { "realm": [{ "name": "temp-role" }] },
        "groups": [{ "name": "temp-group", "path": "/temp-group" }],
        "clients": [{
            "clientId": "temp-spa",
            "enabled": true,
            "publicClient": true,
            "standardFlowEnabled": true,
            "redirectUris": ["https://rollback-app.example.test/cb"],
            "webOrigins": ["https://rollback-mid.example.test"],
        }],
        "users": [
            { "username": "first-user", "email": "first@rollback-mid.test", "enabled": true },
            { "username": "second-user", "email": "second@rollback-mid.test", "enabled": true }
        ]
    });
    let mid_export: RealmExport = serde_json::from_value(mid_fail).unwrap();
    let mut mid_plan = plan_import(&mid_export, &ImportOptions::default(), &mut || {
        "s".to_string()
    });
    // Force user #2 to fail inside the write phase (exceeding DynamoDB's
    // 400 KiB item size limit) after org, role, group, client + CORS origin,
    // and user #1 have already been persisted.
    mid_plan.users[1].first_name = Some("x".repeat(450_000));
    let temp_client_id = mid_plan.clients[0].client_id.clone();
    let mid_org_id = Uuid::now_v7();
    let mut mid_run = ImportRun::new(TotpSeeds::Sealed(keeper.clone()));
    mid_run.new_realm = Some(NewRealm {
        org_id: mid_org_id,
        created_by: None,
        settings: json!({}),
        mail_server: None,
        enabled: true,
        tokens_not_before: None,
        document: json!({}),
    });
    let res = stores.importer.import(&mid_plan, &policy, &mid_run).await;
    assert!(
        res.is_err(),
        "mid-write DynamoDB failure must return Err and trigger full rollback: {res:?}"
    );
    assert!(
        oidc.organization_by_slug("rollback-mid")
            .await
            .unwrap()
            .is_none(),
        "mid-write rollback must delete the created org and release its slug"
    );
    assert!(
        oauth.get(&temp_client_id).await.unwrap().is_none(),
        "mid-write rollback must delete already-created clients"
    );
    assert!(
        !oidc
            .origin_is_registered("https://rollback-mid.example.test")
            .await
            .unwrap(),
        "mid-write rollback must remove CORS origin pointers of rolled-back clients"
    );
    assert!(
        orgs.get_user_by_email("first@rollback-mid.test")
            .await
            .is_err(),
        "mid-write rollback must delete user #1 and release its email sentinel"
    );
    assert!(
        groups
            .list_groups_for_org(mid_org_id)
            .await
            .map_or(true, |g| g.is_empty()),
        "mid-write rollback must leave no groups behind"
    );

    // Retry with the same slug, client, and email now succeeds cleanly.
    let ok_plan = plan_import(&mid_export, &ImportOptions::default(), &mut || {
        "s".to_string()
    });
    let mut retry_run = ImportRun::new(TotpSeeds::Sealed(keeper));
    retry_run.new_realm = Some(NewRealm {
        org_id: Uuid::now_v7(),
        created_by: None,
        settings: json!({}),
        mail_server: None,
        enabled: true,
        tokens_not_before: None,
        document: json!({}),
    });
    let ok = stores
        .importer
        .import(&ok_plan, &policy, &retry_run)
        .await
        .unwrap();
    assert!(!ok.refused, "{:?}", ok.findings);
    assert_eq!(ok.clients_created, 1);
    assert_eq!(ok.users_created, 2);
    assert!(oidc
        .organization_by_slug("rollback-mid")
        .await
        .unwrap()
        .is_some());
    assert!(oidc
        .origin_is_registered("https://rollback-mid.example.test")
        .await
        .unwrap());

    guard.cleanup().await;
}

#[tokio::test]
async fn rollback_restores_linked_member_role_and_active_state_and_refuses_overwrite() {
    let Some((stores, guard)) = open().await else {
        return;
    };
    let orgs = DynamoOrganizationStore::new(guard.0.clone());
    let oidc = DynamoOidcStore::new(guard.0.clone());
    let scim = DynamoScimStore::new(guard.0.clone());
    let admin = DynamoAdminStore::new(guard.0.clone());
    let mut policy = RegistrationPolicy::default();
    policy
        .grant_types
        .push(hekatekey_identity::device::GRANT_DEVICE_CODE.to_string());
    policy
        .grant_types
        .push(hekatekey_identity::backchannel::GRANT_CIBA.to_string());
    let keeper = Arc::new(TotpSeedKeeper::default());

    // Create an org with an active Admin member who has NO SCIM doc yet.
    let org = orgs.create_organization("Restore Org").await.unwrap();
    oidc.set_organization_slug(org.org_id, Some("restore-org"))
        .await
        .unwrap();
    let admin_user = orgs
        .upsert_user(
            Uuid::now_v7(),
            Some("ada@restore.test"),
            Some("Ada Lovelace"),
        )
        .await
        .unwrap();
    orgs.add_member(
        org.org_id,
        admin_user.user_id,
        Role::Admin,
        MemberStatus::Active,
    )
    .await
    .unwrap();

    // 1. A partial import declaring non-empty `replaced` entries is refused in
    //    Phase 1 before writing anything.
    let overwrite_realm = json!({
        "realm": "restore-org",
        "enabled": true,
        "users": [
            { "username": "new-user", "email": "new@restore.test", "enabled": true }
        ]
    });
    let overwrite_export: RealmExport = serde_json::from_value(overwrite_realm).unwrap();
    let overwrite_plan = plan_import(&overwrite_export, &ImportOptions::default(), &mut || {
        "s".to_string()
    });
    let mut overwrite_run = ImportRun::new(TotpSeeds::Sealed(keeper.clone()));
    overwrite_run.partial = Some(PartialRun {
        org_id: org.org_id,
        actor: None,
        limited: false,
        operator: true,
        replaced: Replaced {
            clients: vec!["existing_client".to_string()],
            ..Replaced::default()
        },
    });
    let overwrite_res = stores
        .importer
        .import(&overwrite_plan, &policy, &overwrite_run)
        .await
        .unwrap();
    assert!(overwrite_res.refused);
    assert!(orgs.get_user_by_email("new@restore.test").await.is_err());

    // 2. Partial import lists the active Admin `ada@restore.test` with
    //    `enabled: false` (Member role by default) alongside a second user that
    //    fails mid-write. Rollback must unlink SCIM AND restore `ada` to
    //    `Role::Admin` + active (unsuspended).
    let link_and_fail = json!({
        "realm": "restore-org",
        "enabled": true,
        "users": [
            { "username": "ada", "email": "ada@restore.test", "enabled": false },
            { "username": "boom", "email": "boom@restore.test", "enabled": true }
        ]
    });
    let link_export: RealmExport = serde_json::from_value(link_and_fail).unwrap();
    let mut link_plan = plan_import(&link_export, &ImportOptions::default(), &mut || {
        "s".to_string()
    });
    link_plan.users[0].role = Role::Member;
    link_plan.users[1].first_name = Some("x".repeat(450_000));

    let mut link_run = ImportRun::new(TotpSeeds::Sealed(keeper));
    link_run.partial = Some(PartialRun {
        org_id: org.org_id,
        actor: None,
        limited: false,
        operator: true,
        replaced: Replaced::default(),
    });
    let err = stores.importer.import(&link_plan, &policy, &link_run).await;
    assert!(
        err.is_err(),
        "second user mid-write must fail and roll back"
    );

    let membership = orgs
        .get_membership(org.org_id, admin_user.user_id)
        .await
        .unwrap();
    assert_eq!(
        membership.role,
        Role::Admin,
        "rollback must restore pre-existing member's Admin role"
    );
    let access = admin
        .access_state(Some(admin_user.user_id), org.org_id)
        .await
        .unwrap();
    assert!(
        access.membership_suspended_at.is_none(),
        "rollback must restore pre-existing member's active (unsuspended) state"
    );
    let scim_rec = scim
        .get_user(org.org_id, "default", admin_user.user_id)
        .await
        .unwrap()
        .expect("membership still exists");
    assert!(
        scim_rec.provisioned.is_none(),
        "rollback must remove the newly-created SCIM link"
    );

    // 3. Attempting to demote/suspend the organization's sole active Owner is
    //    refused in Phase 1 without writing a SCIM link.
    let owner_user = orgs
        .upsert_user(Uuid::now_v7(), Some("owner@restore.test"), Some("Owner"))
        .await
        .unwrap();
    orgs.add_member(
        org.org_id,
        owner_user.user_id,
        Role::Owner,
        MemberStatus::Active,
    )
    .await
    .unwrap();
    let demote_owner = json!({
        "realm": "restore-org",
        "enabled": true,
        "users": [
            { "username": "owner", "email": "owner@restore.test", "enabled": false }
        ]
    });
    let demote_export: RealmExport = serde_json::from_value(demote_owner).unwrap();
    let demote_plan = plan_import(&demote_export, &ImportOptions::default(), &mut || {
        "s".to_string()
    });
    let mut demote_run = ImportRun::new(TotpSeeds::Sealed(Arc::new(TotpSeedKeeper::default())));
    demote_run.partial = Some(PartialRun {
        org_id: org.org_id,
        actor: None,
        limited: false,
        operator: true,
        replaced: Replaced::default(),
    });
    let demote_res = stores
        .importer
        .import(&demote_plan, &policy, &demote_run)
        .await
        .unwrap();
    assert!(
        demote_res.refused,
        "last active owner demotion must be refused"
    );
    assert_eq!(
        orgs.get_membership(org.org_id, owner_user.user_id)
            .await
            .unwrap()
            .role,
        Role::Owner
    );
    assert!(
        scim.get_user(org.org_id, "default", owner_user.user_id)
            .await
            .unwrap()
            .unwrap()
            .provisioned
            .is_none(),
        "refused last-owner import must leave no SCIM link behind"
    );

    guard.cleanup().await;
}

#[tokio::test]
async fn saml_clients_mappers_scopes_roles_nameids_and_signing_key_import_on_dynamodb() {
    let Some((stores, guard)) = open().await else {
        return;
    };
    let saml_store = DynamoSamlStore::new(guard.0.clone());
    let kc = DynamoKeycloakStore::new(guard.0.clone());
    let key = generate_saml_signing_key(chrono::Utc::now()).expect("generated SAML key");
    let sp_cert_key = generate_saml_signing_key(chrono::Utc::now()).expect("SP cert key");
    let b64 = &base64::engine::general_purpose::STANDARD;
    let strip_pem = |pem: &str| {
        pem.lines()
            .filter(|line| !line.starts_with("---"))
            .collect::<String>()
    };
    let entity_id = "https://portal.dynamo.test/saml";
    let persistent_attr = format!("saml.persistent.name.id.for.{entity_id}");

    let export_json = json!({
        "realm": "dynamo-saml",
        "enabled": true,
        "components": {
            "org.keycloak.keys.KeyProvider": [{
                "id": "rsa-1",
                "providerId": "rsa-generated",
                "config": {
                    "priority": ["100"],
                    "privateKey": [b64.encode(key.private_pkcs8.as_slice())],
                    "certificate": [strip_pem(&key.certificate_pem)],
                }
            }]
        },
        "clientScopes": [
            {
                "name": "saml-profile",
                "description": "Shared SAML attributes",
                "protocol": "saml",
                "protocolMappers": [
                    {
                        "name": "scope-dept",
                        "protocol": "saml",
                        "protocolMapper": "saml-user-attribute-mapper",
                        "config": {
                            "user.attribute": "department",
                            "attribute.name": "urn:dynamo:dept",
                            "attribute.nameformat": "URI Reference"
                        }
                    }
                ]
            }
        ],
        "clients": [
            {
                "clientId": entity_id,
                "protocol": "saml",
                "name": "Dynamo Portal",
                "enabled": true,
                "frontchannelLogout": true,
                "defaultClientScopes": ["role_list", "saml-profile"],
                "optionalClientScopes": ["saml-optional"],
                "attributes": {
                    "saml.client.signature": "true",
                    "saml.signing.certificate": strip_pem(&sp_cert_key.certificate_pem),
                    "saml.server.signature": "true",
                    "saml.assertion.signature": "true",
                    "saml_name_id_format": "persistent",
                    "saml_idp_initiated_sso_url_name": "dynamo-portal",
                    "saml_assertion_consumer_url_post": "https://portal.dynamo.test/acs",
                    "saml_single_logout_service_url_post": "https://portal.dynamo.test/slo-post",
                    "saml_single_logout_service_url_redirect": "https://portal.dynamo.test/slo-redirect",
                    "saml_single_logout_service_url_soap": "https://portal.dynamo.test/slo-soap"
                },
                "protocolMappers": [
                    {
                        "name": "email-prop",
                        "protocol": "saml",
                        "protocolMapper": "saml-user-property-mapper",
                        "config": {
                            "user.attribute": "email",
                            "attribute.name": "mail",
                            "attribute.nameformat": "Basic"
                        }
                    },
                    {
                        "name": "hardcoded-env",
                        "protocol": "saml",
                        "protocolMapper": "saml-hardcode-attribute-mapper",
                        "config": {
                            "attribute.name": "env",
                            "attribute.value": "prod"
                        }
                    }
                ]
            }
        ],
        "roles": {
            "realm": [{ "name": "reviewer" }],
            "client": {
                entity_id: [{ "name": "sp-editor" }]
            }
        },
        "users": [
            {
                "username": "alice",
                "email": "alice@dynamo.test",
                "emailVerified": true,
                "enabled": true,
                "realmRoles": ["reviewer"],
                "clientRoles": { entity_id: ["sp-editor"] },
                "attributes": {
                    "department": ["Platform"],
                    persistent_attr: ["G-dynamo-alice"]
                }
            }
        ]
    });

    let parsed = parse_realm_export(export_json.to_string().as_bytes()).expect("parsed export");
    let plan = plan_import(&parsed, &ImportOptions::default(), &mut || {
        "secret".to_string()
    });
    assert!(!plan.is_blocked(), "{:?}", plan.findings);
    assert_eq!(plan.saml_clients.len(), 1);
    assert_eq!(
        plan.saml_clients[0].client.settings.protocol_mappers.len(),
        2
    );

    let kek = Arc::new(KeyEncryptionKey::from_bytes(&[9; 32]).unwrap());
    let mut run = ImportRun::new(TotpSeeds::AsTheyCame);
    run.kek = Some(kek.clone());
    let summary = stores
        .importer
        .import(&plan, &RegistrationPolicy::default(), &run)
        .await
        .expect("import succeeded");
    assert!(!summary.refused, "{:?}", summary.findings);
    assert_eq!(summary.clients_created, 1);
    assert_eq!(summary.users_created, 1);
    assert!(summary.client_scopes >= 1);

    let org_id = summary.org_id;
    let sp = saml_store
        .get_service_provider_by_entity_id(org_id, entity_id)
        .await
        .unwrap()
        .expect("imported SAML SP");
    assert_eq!(sp.acs_url, "https://portal.dynamo.test/acs");
    assert_eq!(
        sp.slo_url.as_deref(),
        Some("https://portal.dynamo.test/slo-post")
    );
    assert_eq!(
        sp.settings.slo_redirect_url.as_deref(),
        Some("https://portal.dynamo.test/slo-redirect")
    );
    assert_eq!(
        sp.settings.slo_soap_url.as_deref(),
        Some("https://portal.dynamo.test/slo-soap")
    );
    assert_eq!(sp.name_id_format, NAMEID_FORMAT_PERSISTENT);
    assert!(sp.sp_x509_cert_pem.is_some());
    assert!(sp.sign_response && sp.sign_assertion);
    assert_eq!(sp.settings.protocol_mappers.len(), 2);
    assert_eq!(sp.settings.default_client_scopes, vec!["saml-profile"]);
    assert_eq!(sp.settings.optional_client_scopes, vec!["saml-optional"]);

    let (stored_key, sealed) = saml_store
        .realm_saml_key(org_id)
        .await
        .unwrap()
        .expect("realm SAML key");
    assert_eq!(
        stored_key.certificate_pem.trim(),
        key.certificate_pem.trim()
    );
    let ring = KeyEncryptionKeyRing::new(KeyEncryptionKey::from_bytes(&[9; 32]).unwrap());
    let unsealed = open_private_key(&ring, &seal_label(&stored_key.kid), &sealed).unwrap();
    assert_eq!(unsealed.as_slice(), key.private_pkcs8.as_slice());

    let scopes = kc.client_scopes(org_id).await.unwrap();
    let saml_scope = scopes
        .iter()
        .find(|s| s.name == "saml-profile")
        .expect("saml-profile scope");
    assert_eq!(saml_scope.representation["protocol"], "saml");
    let scope_mappers = kc
        .protocol_mappers(org_id, &MapperContainer::Scope(saml_scope.scope_id))
        .await
        .unwrap();
    assert_eq!(scope_mappers.len(), 1);
    assert_eq!(scope_mappers[0].protocol, "saml");
    assert_eq!(scope_mappers[0].name, "scope-dept");

    let user_id = *summary
        .written
        .get(&(ResourceType::User, "alice".to_string()))
        .expect("alice user id");
    let claims = kc.role_claims(org_id, user_id).await.unwrap();
    assert!(claims.realm.contains(&"reviewer".to_string()));
    assert_eq!(
        claims.clients.get(entity_id).cloned().unwrap_or_default(),
        vec!["sp-editor".to_string()]
    );
    let resolved_name_id = saml_store
        .persistent_name_id(org_id, user_id, entity_id, "G-fallback")
        .await
        .unwrap();
    assert_eq!(resolved_name_id, "G-dynamo-alice");

    // Partial OVERWRITE replaces the SAML client cleanly.
    let mut partial_run = ImportRun::new(TotpSeeds::AsTheyCame);
    partial_run.partial = Some(PartialRun {
        org_id,
        actor: None,
        limited: false,
        operator: true,
        replaced: Replaced {
            saml_clients: vec![sp.id],
            ..Replaced::default()
        },
    });
    let mut replace_plan = plan.clone();
    replace_plan.users.clear();
    replace_plan.roles.clear();
    replace_plan.client_scopes.clear();
    replace_plan.saml_key = None;
    replace_plan.saml_clients[0].client.acs_url = "https://portal.dynamo.test/acs-v2".to_string();
    let partial_summary = stores
        .importer
        .import(&replace_plan, &RegistrationPolicy::default(), &partial_run)
        .await
        .expect("partial overwrite succeeded");
    assert!(!partial_summary.refused, "{:?}", partial_summary.findings);
    let replaced_sp = saml_store
        .get_service_provider_by_entity_id(org_id, entity_id)
        .await
        .unwrap()
        .expect("replaced SAML SP");
    assert_ne!(replaced_sp.id, sp.id);
    assert_eq!(replaced_sp.acs_url, "https://portal.dynamo.test/acs-v2");

    // Partial OVERWRITE with a colliding username refuses BEFORE deleting the SAML SP.
    let mut colliding_plan = plan.clone();
    colliding_plan.roles.clear();
    colliding_plan.client_scopes.clear();
    colliding_plan.saml_key = None;
    colliding_plan.saml_clients[0].client.acs_url =
        "https://portal.dynamo.test/acs-should-not-write".to_string();
    let colliding_partial = ImportRun {
        partial: Some(PartialRun {
            org_id,
            actor: None,
            limited: false,
            operator: true,
            replaced: Replaced {
                saml_clients: vec![replaced_sp.id],
                ..Replaced::default()
            },
        }),
        ..ImportRun::new(TotpSeeds::AsTheyCame)
    };
    let refused_partial = stores
        .importer
        .import(
            &colliding_plan,
            &RegistrationPolicy::default(),
            &colliding_partial,
        )
        .await
        .expect("refused partialImport returns Ok(refused: true)");
    assert!(refused_partial.refused, "{:?}", refused_partial.findings);
    let still_intact = saml_store
        .get_service_provider_by_entity_id(org_id, entity_id)
        .await
        .unwrap()
        .expect("original SAML SP must remain untouched after refused partialImport");
    assert_eq!(still_intact.id, replaced_sp.id);
    assert_eq!(still_intact.acs_url, "https://portal.dynamo.test/acs-v2");

    // New-realm import with a SAML signing key and NO `kek` refuses without leaving the realm behind,
    // and retry with `kek` succeeds while keeping SAML scopes isolated from OIDC clients.
    let new_realm_json = json!({
        "realm": "dynamo-unsealed-retry",
        "enabled": true,
        "components": {
            "org.keycloak.keys.KeyProvider": [{
                "id": "rsa-retry",
                "providerId": "rsa-generated",
                "config": {
                    "priority": ["100"],
                    "privateKey": [b64.encode(key.private_pkcs8.as_slice())],
                    "certificate": [strip_pem(&key.certificate_pem)],
                }
            }]
        },
        "clientScopes": [
            { "name": "saml-only-scope", "protocol": "saml" }
        ],
        "clients": [
            {
                "clientId": "https://retry-sp.dynamo.test/saml",
                "protocol": "saml",
                "enabled": true,
                "attributes": {
                    "saml.client.signature": "false",
                    "saml_assertion_consumer_url_post": "https://retry-sp.dynamo.test/acs"
                }
            },
            {
                "clientId": "oidc-client-dynamo",
                "protocol": "openid-connect",
                "publicClient": true,
                "enabled": true,
                "redirectUris": ["https://oidc.dynamo.test/cb"],
                "defaultClientScopes": ["profile", "saml-only-scope"]
            }
        ]
    });
    let retry_parsed =
        parse_realm_export(new_realm_json.to_string().as_bytes()).expect("parsed retry export");
    let retry_plan = plan_import(&retry_parsed, &ImportOptions::default(), &mut || {
        "secret".to_string()
    });
    let new_org_id = Uuid::now_v7();
    let new_realm_spec = NewRealm {
        org_id: new_org_id,
        created_by: None,
        settings: json!({}),
        mail_server: None,
        tokens_not_before: None,
        enabled: true,
        document: json!({}),
    };
    let mut no_kek_run = ImportRun::new(TotpSeeds::AsTheyCame);
    no_kek_run.new_realm = Some(new_realm_spec.clone());
    let refused_new = stores
        .importer
        .import(&retry_plan, &RegistrationPolicy::default(), &no_kek_run)
        .await
        .expect("refused new_realm without kek");
    assert!(refused_new.refused, "{:?}", refused_new.findings);
    let oidc_store = DynamoOidcStore::new(guard.0.clone());
    assert!(
        oidc_store
            .organization_by_slug("dynamo-unsealed-retry")
            .await
            .unwrap()
            .is_none(),
        "refused new_realm import must not leave the realm created"
    );

    let mut with_kek_run = ImportRun::new(TotpSeeds::AsTheyCame);
    with_kek_run.kek = Some(kek);
    with_kek_run.new_realm = Some(new_realm_spec);
    let retried = stores
        .importer
        .import(&retry_plan, &RegistrationPolicy::default(), &with_kek_run)
        .await
        .expect("retry with kek succeeded");
    assert!(!retried.refused, "{:?}", retried.findings);
    let oidc_cid = kc
        .hekatekey_client_id(new_org_id, "oidc-client-dynamo")
        .await
        .unwrap()
        .expect("imported OIDC client");
    let token_cfg = kc.token_configuration(new_org_id, &oidc_cid).await.unwrap();
    assert!(
        !token_cfg.scopes.iter().any(|s| s.name == "saml-only-scope"),
        "OIDC client must never link a SAML scope during DynamoDB import: {:?}",
        token_cfg.scopes
    );

    guard.cleanup().await;
}

#[tokio::test]
async fn partial_overwrite_oidc_client_same_and_new_id_and_cli_dup_refusal() {
    let Some((stores, guard)) = open().await else {
        return;
    };
    let kc = DynamoKeycloakStore::new(guard.0.clone());
    let oidc = DynamoOidcStore::new(guard.0.clone());
    let clients = DynamoOAuthClientStore::new(guard.0.clone());
    let mut policy = RegistrationPolicy::default();
    policy
        .grant_types
        .push(hekatekey_identity::device::GRANT_DEVICE_CODE.to_string());
    policy
        .grant_types
        .push(hekatekey_identity::backchannel::GRANT_CIBA.to_string());

    // 1. CLI import (`ImportRun::new`, not `new_realm`/`partial`) refuses
    //    intra-plan duplicate usernames/emails/clientIds BEFORE creating the org!
    let dup_cli_realm = json!({
        "realm": "cli-dup-refused",
        "enabled": true,
        "clients": [
            {
                "clientId": "shop",
                "publicClient": true,
                "redirectUris": ["https://shop.dynamo.test/cb"]
            }
        ],
        "users": [
            { "username": "dup", "email": "dup1@dynamo.test", "enabled": true },
            { "username": "dup", "email": "dup2@dynamo.test", "enabled": true }
        ]
    });
    let dup_export: RealmExport = serde_json::from_value(dup_cli_realm).unwrap();
    let dup_plan = plan_import(&dup_export, &ImportOptions::default(), &mut || {
        "secret".to_string()
    });
    let dup_summary = stores
        .importer
        .import(&dup_plan, &policy, &ImportRun::new(TotpSeeds::AsTheyCame))
        .await
        .unwrap();
    assert!(dup_summary.refused, "{:?}", dup_summary.findings);
    assert!(
        oidc.organization_by_slug("cli-dup-refused")
            .await
            .unwrap()
            .is_none(),
        "refused CLI import must not create the organization"
    );

    // 2. Import OIDC client `shop`, then OVERWRITE it via `partial.replaced`
    //    first with the SAME internal client_id and then with a NEW internal client_id,
    //    verifying `hekatekey_client_id(org, "shop")` resolves cleanly both times!
    let shop_json = json!({
        "realm": "overwrite-shop",
        "enabled": true,
        "clients": [{
            "clientId": "shop",
            "name": "Shop v1",
            "publicClient": true,
            "redirectUris": ["https://shop.dynamo.test/cb-v1"]
        }]
    });
    let shop_export: RealmExport = serde_json::from_value(shop_json).unwrap();
    let base_plan = plan_import(&shop_export, &ImportOptions::default(), &mut || {
        "secret".to_string()
    });
    let initial = stores
        .importer
        .import(&base_plan, &policy, &ImportRun::new(TotpSeeds::AsTheyCame))
        .await
        .unwrap();
    assert!(!initial.refused, "{:?}", initial.findings);
    let org_id = initial.org_id;
    let first_id = kc
        .hekatekey_client_id(org_id, "shop")
        .await
        .unwrap()
        .expect("initial shop alias");
    assert_eq!(first_id, base_plan.clients[0].client_id);

    // 2a. OVERWRITE with the SAME internal client_id.
    let mut same_id_plan = base_plan.clone();
    same_id_plan.clients[0].metadata.redirect_uris =
        vec!["https://shop.dynamo.test/cb-v2".to_string()];
    let mut same_id_run = ImportRun::new(TotpSeeds::AsTheyCame);
    same_id_run.partial = Some(PartialRun {
        org_id,
        actor: None,
        limited: false,
        operator: true,
        replaced: Replaced {
            clients: vec![first_id.clone()],
            ..Replaced::default()
        },
    });
    let same_res = stores
        .importer
        .import(&same_id_plan, &policy, &same_id_run)
        .await
        .unwrap();
    assert!(!same_res.refused, "{:?}", same_res.findings);
    assert_eq!(
        kc.hekatekey_client_id(org_id, "shop").await.unwrap(),
        Some(first_id.clone())
    );
    let updated_same = clients.get(&first_id).await.unwrap().expect("shop v2");
    assert_eq!(
        updated_same.metadata.redirect_uris,
        vec!["https://shop.dynamo.test/cb-v2"]
    );

    // 2b. OVERWRITE with a BRAND-NEW internal client_id.
    let new_internal_id = format!("hk_client_shop_{}", Uuid::now_v7().simple());
    let mut new_id_plan = base_plan.clone();
    new_id_plan.clients[0].client_id = new_internal_id.clone();
    new_id_plan.clients[0].metadata.redirect_uris =
        vec!["https://shop.dynamo.test/cb-v3".to_string()];
    let mut new_id_run = ImportRun::new(TotpSeeds::AsTheyCame);
    new_id_run.partial = Some(PartialRun {
        org_id,
        actor: None,
        limited: false,
        operator: true,
        replaced: Replaced {
            clients: vec![first_id.clone()],
            ..Replaced::default()
        },
    });
    let new_res = stores
        .importer
        .import(&new_id_plan, &policy, &new_id_run)
        .await
        .unwrap();
    assert!(!new_res.refused, "{:?}", new_res.findings);
    assert!(clients.get(&first_id).await.unwrap().is_none());
    assert_eq!(
        kc.hekatekey_client_id(org_id, "shop").await.unwrap(),
        Some(new_internal_id.clone())
    );
    let updated_new = clients
        .get(&new_internal_id)
        .await
        .unwrap()
        .expect("shop v3");
    assert_eq!(
        updated_new.metadata.redirect_uris,
        vec!["https://shop.dynamo.test/cb-v3"]
    );

    guard.cleanup().await;
}

#[tokio::test]
async fn partial_replaced_owner_refused_in_phase1_and_mid_write_failure_restores_replaced_items() {
    let Some((stores, guard)) = open().await else {
        return;
    };
    let orgs = DynamoOrganizationStore::new(guard.0.clone());
    let oidc = DynamoOidcStore::new(guard.0.clone());
    let kc = DynamoKeycloakStore::new(guard.0.clone());
    let clients = DynamoOAuthClientStore::new(guard.0.clone());
    let saml = DynamoSamlStore::new(guard.0.clone());
    let groups = DynamoGroupStore::new(guard.0.clone());
    let mut policy = RegistrationPolicy::default();
    policy
        .grant_types
        .push(hekatekey_identity::device::GRANT_DEVICE_CODE.to_string());
    policy
        .grant_types
        .push(hekatekey_identity::backchannel::GRANT_CIBA.to_string());

    let sp_entity = "https://sp.rollback.test/saml";
    let seed_json = json!({
        "realm": "replace-rollback",
        "enabled": true,
        "clients": [
            {
                "clientId": "shop",
                "publicClient": true,
                "redirectUris": ["https://shop.rollback.test/cb"],
                "webOrigins": ["https://extra.rollback.test"]
            },
            {
                "clientId": sp_entity,
                "protocol": "saml",
                "enabled": true,
                "attributes": {
                    "saml.client.signature": "false",
                    "saml_assertion_consumer_url_post": "https://sp.rollback.test/acs"
                }
            }
        ],
        "roles": { "realm": [{ "name": "editor" }] },
        "groups": [{ "name": "ops", "path": "/ops" }],
        "users": [{
            "username": "bob",
            "email": "bob@rollback.test",
            "enabled": true,
            "realmRoles": ["editor"],
            "groups": ["/ops"]
        }]
    });
    let seed_export: RealmExport = serde_json::from_value(seed_json).unwrap();
    let seed_plan = plan_import(&seed_export, &ImportOptions::default(), &mut || {
        "secret".to_string()
    });
    let seeded = stores
        .importer
        .import(&seed_plan, &policy, &ImportRun::new(TotpSeeds::AsTheyCame))
        .await
        .unwrap();
    assert!(!seeded.refused, "{:?}", seeded.findings);
    let org_id = seeded.org_id;

    // Add an Owner member to test Phase 1 OwnerProtected refusal.
    let owner_user = orgs
        .upsert_user(Uuid::now_v7(), Some("owner@rollback.test"), Some("Owner"))
        .await
        .unwrap();
    orgs.add_member(
        org_id,
        owner_user.user_id,
        Role::Owner,
        MemberStatus::Active,
    )
    .await
    .unwrap();

    let shop_cid = kc
        .hekatekey_client_id(org_id, "shop")
        .await
        .unwrap()
        .expect("shop client");
    let sp = saml
        .get_service_provider_by_entity_id(org_id, sp_entity)
        .await
        .unwrap()
        .expect("SAML SP");
    let editor_role = kc
        .roles(org_id, None)
        .await
        .unwrap()
        .into_iter()
        .find(|r| r.name == "editor")
        .expect("editor role");
    let ops_group = groups
        .list_groups_for_org(org_id)
        .await
        .unwrap()
        .into_iter()
        .find(|g| g.name == "ops")
        .expect("ops group");
    let bob_uid = *seeded
        .written
        .get(&(ResourceType::User, "bob".to_string()))
        .expect("bob uid");

    // 1. Phase 1 rejects replacing an Owner member BEFORE deleting `shop`!
    let owner_replace_run = ImportRun {
        partial: Some(PartialRun {
            org_id,
            actor: None,
            limited: false,
            operator: true,
            replaced: Replaced {
                clients: vec![shop_cid.clone()],
                users: vec![owner_user.user_id],
                ..Replaced::default()
            },
        }),
        ..ImportRun::new(TotpSeeds::AsTheyCame)
    };
    let empty_export: RealmExport =
        serde_json::from_value(json!({ "realm": "replace-rollback", "enabled": true })).unwrap();
    let empty_plan = plan_import(&empty_export, &ImportOptions::default(), &mut || {
        "secret".to_string()
    });
    let owner_res = stores
        .importer
        .import(&empty_plan, &policy, &owner_replace_run)
        .await
        .unwrap();
    assert!(
        owner_res.refused,
        "replacing an Owner must be refused in Phase 1"
    );
    assert!(
        clients.get(&shop_cid).await.unwrap().is_some(),
        "Phase 1 refusal must leave `shop` untouched"
    );
    assert_eq!(
        kc.hekatekey_client_id(org_id, "shop").await.unwrap(),
        Some(shop_cid.clone())
    );

    // 2. Replace `shop`, SAML SP, `editor` role, `/ops` group, and `bob`, then
    //    fail mid-write on an oversized user — rollback MUST restore every
    //    replaced item (including aliases, policy, SAML SP, role, group, and user)!
    let boom_json = json!({
        "realm": "replace-rollback",
        "enabled": true,
        "clients": [{
            "clientId": "shop",
            "publicClient": true,
            "redirectUris": ["https://shop.rollback.test/cb-v2"]
        }],
        "users": [{
            "username": "boom",
            "email": "boom@rollback.test",
            "enabled": true
        }]
    });
    let boom_export: RealmExport = serde_json::from_value(boom_json).unwrap();
    let mut boom_plan = plan_import(&boom_export, &ImportOptions::default(), &mut || {
        "secret".to_string()
    });
    boom_plan.users[0].first_name = Some("x".repeat(450_000));
    let boom_run = ImportRun {
        partial: Some(PartialRun {
            org_id,
            actor: None,
            limited: false,
            operator: true,
            replaced: Replaced {
                clients: vec![shop_cid.clone()],
                saml_clients: vec![sp.id],
                roles: vec![editor_role.role_id],
                groups: vec![ops_group.group_id],
                users: vec![bob_uid],
                ..Replaced::default()
            },
        }),
        ..ImportRun::new(TotpSeeds::AsTheyCame)
    };
    let err = stores.importer.import(&boom_plan, &policy, &boom_run).await;
    assert!(
        err.is_err(),
        "mid-write failure must return Err and roll back"
    );

    // Verify EVERY replaced item was restored verbatim!
    let restored_shop = clients
        .get(&shop_cid)
        .await
        .unwrap()
        .expect("restored shop client");
    assert_eq!(
        restored_shop.metadata.redirect_uris,
        vec!["https://shop.rollback.test/cb"]
    );
    assert_eq!(
        kc.hekatekey_client_id(org_id, "shop").await.unwrap(),
        Some(shop_cid.clone())
    );
    let restored_policy = oidc.client_policy(&shop_cid).await.unwrap();
    assert_eq!(
        restored_policy.web_origins,
        vec!["https://extra.rollback.test"]
    );
    let restored_sp = saml
        .get_service_provider_by_entity_id(org_id, sp_entity)
        .await
        .unwrap()
        .expect("restored SAML SP");
    assert_eq!(restored_sp.id, sp.id);
    assert!(
        kc.roles(org_id, None)
            .await
            .unwrap()
            .iter()
            .any(|r| r.role_id == editor_role.role_id && r.name == "editor"),
        "restored editor role"
    );
    assert!(
        groups
            .list_groups_for_org(org_id)
            .await
            .unwrap()
            .iter()
            .any(|g| g.group_id == ops_group.group_id && g.name == "ops"),
        "restored ops group"
    );
    let restored_bob = orgs
        .get_user_by_email("bob@rollback.test")
        .await
        .expect("restored bob user");
    assert_eq!(restored_bob.user_id, bob_uid);
    assert!(
        orgs.get_membership(org_id, bob_uid).await.is_ok(),
        "restored bob membership"
    );

    guard.cleanup().await;
}

#[tokio::test]
async fn linked_member_rollback_restores_attributes_roles_and_groups() {
    let Some((stores, guard)) = open().await else {
        return;
    };
    let orgs = DynamoOrganizationStore::new(guard.0.clone());
    let oidc = DynamoOidcStore::new(guard.0.clone());
    let kc = DynamoKeycloakStore::new(guard.0.clone());
    let groups = DynamoGroupStore::new(guard.0.clone());
    let scim = DynamoScimStore::new(guard.0.clone());
    let mut policy = RegistrationPolicy::default();
    policy
        .grant_types
        .push(hekatekey_identity::device::GRANT_DEVICE_CODE.to_string());
    policy
        .grant_types
        .push(hekatekey_identity::backchannel::GRANT_CIBA.to_string());

    let org = orgs.create_organization("Linked Authz Org").await.unwrap();
    oidc.set_organization_slug(org.org_id, Some("linked-authz"))
        .await
        .unwrap();
    let clara = orgs
        .upsert_user(
            Uuid::now_v7(),
            Some("clara@linked.test"),
            Some("Clara Preexisting"),
        )
        .await
        .unwrap();
    orgs.add_member(
        org.org_id,
        clara.user_id,
        Role::Member,
        MemberStatus::Active,
    )
    .await
    .unwrap();

    // Give Clara prior attributes, a prior realm role (`baseline`), and a prior group (`core`).
    kc.set_user_attributes(org.org_id, clara.user_id, &json!({ "tier": ["silver"] }))
        .await
        .unwrap();
    let baseline_role = hekatekey_identity::keycloak_storage::KeycloakRole {
        role_id: Uuid::now_v7(),
        client_id: None,
        name: "baseline".to_string(),
        description: None,
        attributes: json!({}),
    };
    assert!(kc.create_role(org.org_id, &baseline_role).await.unwrap());
    kc.set_role_mapping(
        org.org_id,
        hekatekey_identity::keycloak_storage::RoleHolder::User(clara.user_id),
        baseline_role.role_id,
        true,
    )
    .await
    .unwrap();
    let core_group = groups.create_group(org.org_id, "core", None).await.unwrap();
    groups
        .add_group_member(org.org_id, core_group.group_id, clara.user_id)
        .await
        .unwrap();

    // Partial import links Clara with new attributes, a new role (`elevated`),
    // and a new group (`/added-grp`), then fails mid-write on `boom`.
    let import_json = json!({
        "realm": "linked-authz",
        "enabled": true,
        "roles": { "realm": [{ "name": "elevated" }] },
        "groups": [{ "name": "added-grp", "path": "/added-grp" }],
        "users": [
            {
                "username": "clara",
                "email": "clara@linked.test",
                "enabled": true,
                "attributes": { "tier": ["gold"], "extra": ["yes"] },
                "realmRoles": ["baseline", "elevated"],
                "groups": ["/added-grp"]
            },
            {
                "username": "boom",
                "email": "boom@linked.test",
                "enabled": true
            }
        ]
    });
    let export: RealmExport = serde_json::from_value(import_json).unwrap();
    let mut plan = plan_import(&export, &ImportOptions::default(), &mut || {
        "secret".to_string()
    });
    plan.users[1].first_name = Some("x".repeat(450_000));
    let run = ImportRun {
        partial: Some(PartialRun {
            org_id: org.org_id,
            actor: None,
            limited: false,
            operator: true,
            replaced: Replaced::default(),
        }),
        ..ImportRun::new(TotpSeeds::AsTheyCame)
    };
    let err = stores.importer.import(&plan, &policy, &run).await;
    assert!(
        err.is_err(),
        "mid-write failure must roll back linked user changes"
    );

    // Verify Clara's attributes, roles, groups, and SCIM status are completely unchanged!
    assert!(
        scim.get_user(org.org_id, "default", clara.user_id)
            .await
            .unwrap()
            .unwrap()
            .provisioned
            .is_none(),
        "SCIM link must be rolled back"
    );
    let attrs = kc
        .user_attributes(org.org_id, &[clara.user_id])
        .await
        .unwrap();
    assert_eq!(
        attrs.get(&clara.user_id),
        Some(&json!({ "tier": ["silver"] })),
        "prior user attributes must be restored verbatim"
    );
    let held_roles: Vec<String> = kc
        .held_roles(
            org.org_id,
            hekatekey_identity::keycloak_storage::RoleHolder::User(clara.user_id),
        )
        .await
        .unwrap()
        .into_iter()
        .map(|r| r.name)
        .collect();
    assert_eq!(
        held_roles,
        vec!["baseline".to_string()],
        "only pre-existing role may remain"
    );
    let user_groups: Vec<String> = groups
        .list_groups_for_user(org.org_id, clara.user_id)
        .await
        .unwrap()
        .into_iter()
        .map(|g| g.name)
        .collect();
    assert_eq!(
        user_groups,
        vec!["core".to_string()],
        "only pre-existing group membership may remain"
    );

    guard.cleanup().await;
}

#[tokio::test]
async fn partial_replaced_mid_delete_error_restores_saml_sp_and_sentinels() {
    let Some((stores, guard)) = open().await else {
        return;
    };
    let kc = DynamoKeycloakStore::new(guard.0.clone());
    let saml = DynamoSamlStore::new(guard.0.clone());
    let mut policy = RegistrationPolicy::default();
    policy
        .grant_types
        .push(hekatekey_identity::device::GRANT_DEVICE_CODE.to_string());
    policy
        .grant_types
        .push(hekatekey_identity::backchannel::GRANT_CIBA.to_string());

    let sp_entity = "https://sp.middelete.test";
    let seed_json = json!({
        "realm": "mid-delete-rollback",
        "enabled": true,
        "clients": [
            {
                "clientId": sp_entity,
                "protocol": "saml",
                "enabled": true,
                "redirectUris": ["https://sp.middelete.test/acs"],
                "attributes": {
                    "saml_idp_initiated_sso_url_name": "mid-sp"
                }
            }
        ],
        "roles": {
            "client": {
                "https://sp.middelete.test": [
                    { "name": "sp-heavy-role" }
                ]
            }
        }
    });
    let seed_export: RealmExport = serde_json::from_value(seed_json).unwrap();
    let seed_plan = plan_import(&seed_export, &ImportOptions::default(), &mut || {
        "secret".to_string()
    });
    let org_id = Uuid::now_v7();
    let seeded = stores
        .importer
        .import(
            &seed_plan,
            &policy,
            &ImportRun {
                new_realm: Some(NewRealm {
                    org_id,
                    created_by: None,
                    settings: json!({}),
                    mail_server: None,
                    tokens_not_before: None,
                    enabled: true,
                    document: json!({}),
                }),
                ..ImportRun::new(TotpSeeds::AsTheyCame)
            },
        )
        .await
        .unwrap();
    assert!(!seeded.refused, "{:?}", seeded.findings);

    let sp = saml
        .get_service_provider_by_entity_id(org_id, sp_entity)
        .await
        .unwrap()
        .expect("seeded SAML SP");
    let saml_client_key = format!("saml:{}", sp.id);
    let sp_role = kc
        .roles(org_id, Some(&saml_client_key))
        .await
        .unwrap()
        .into_iter()
        .find(|r| r.name == "sp-heavy-role")
        .expect("seeded SAML client role");

    // Attach 91 composite child roles so `kc.delete_role` fails AFTER
    // `saml.delete_service_provider` has already committed the SP + sentinel
    // deletion transaction.
    for i in 0..91 {
        let child_id = Uuid::now_v7();
        kc.create_role(
            org_id,
            &hekatekey_identity::keycloak_storage::KeycloakRole {
                role_id: child_id,
                client_id: None,
                name: format!("child-role-{i}"),
                description: None,
                attributes: json!({}),
            },
        )
        .await
        .unwrap();
        kc.add_composite(sp_role.role_id, child_id).await.unwrap();
    }

    let overwrite_json = json!({
        "realm": "mid-delete-rollback",
        "enabled": true,
        "clients": [
            {
                "clientId": sp_entity,
                "protocol": "saml",
                "enabled": true,
                "redirectUris": ["https://sp.middelete.test/new-acs"]
            }
        ]
    });
    let overwrite_export: RealmExport = serde_json::from_value(overwrite_json).unwrap();
    let overwrite_plan = plan_import(&overwrite_export, &ImportOptions::default(), &mut || {
        "secret".to_string()
    });
    let run = ImportRun {
        partial: Some(PartialRun {
            org_id,
            actor: None,
            limited: false,
            operator: true,
            replaced: Replaced {
                saml_clients: vec![sp.id],
                ..Replaced::default()
            },
        }),
        ..ImportRun::new(TotpSeeds::AsTheyCame)
    };
    let err = stores.importer.import(&overwrite_plan, &policy, &run).await;
    assert!(
        err.is_err(),
        "mid-delete failure inside delete_service_provider must return Err"
    );

    // Rollback must have retained the snapshot taken before delete_service_provider
    // and restored the SAML SP, both uniqueness sentinels, and its client role.
    let restored_sp = saml
        .get_service_provider(org_id, sp.id)
        .await
        .unwrap()
        .expect("SAML SP must be restored after mid-delete failure");
    assert_eq!(restored_sp.entity_id, sp_entity);
    assert_eq!(restored_sp.acs_url, "https://sp.middelete.test/acs");
    assert_eq!(
        restored_sp.settings.idp_initiated_url_name.as_deref(),
        Some("mid-sp")
    );
    assert_eq!(
        saml.get_service_provider_by_entity_id(org_id, sp_entity)
            .await
            .unwrap()
            .map(|p| p.id),
        Some(sp.id),
        "SAML SP entity uniqueness sentinel must be restored"
    );
    assert_eq!(
        saml.get_service_provider_by_url_name(org_id, "mid-sp")
            .await
            .unwrap()
            .map(|p| p.id),
        Some(sp.id),
        "SAML SP URL-name uniqueness sentinel must be restored"
    );
    let restored_roles: Vec<String> = kc
        .roles(org_id, Some(&saml_client_key))
        .await
        .unwrap()
        .into_iter()
        .map(|r| r.name)
        .collect();
    assert_eq!(
        restored_roles,
        vec!["sp-heavy-role".to_string()],
        "SAML client role must remain intact after mid-delete rollback"
    );

    guard.cleanup().await;
}

#[tokio::test]
async fn dynamodb_cli_import_p0_entities_and_full_rollback_of_doc_composites_and_consents() {
    use hekatekey_dynamodb::store::DynamoAuthorizationStore;
    use hekatekey_identity::authorization::ConsentStore;
    use hekatekey_identity::keycloak_default_roles::default_role_id;
    use hekatekey_identity::keycloak_storage::{DEFAULT_GROUPS_DOC_FIELD, ORGANIZATIONS_DOC_FIELD};

    let Some((stores, guard)) = open().await else {
        return;
    };
    let kc = DynamoKeycloakStore::new(guard.0.clone());
    let clients = DynamoOAuthClientStore::new(guard.0.clone());
    let authz = DynamoAuthorizationStore::new(guard.0.clone());
    let mut policy = RegistrationPolicy::default();
    policy
        .grant_types
        .push(hekatekey_identity::device::GRANT_DEVICE_CODE.to_string());
    policy
        .grant_types
        .push(hekatekey_identity::backchannel::GRANT_CIBA.to_string());
    let kek = Arc::new(KeyEncryptionKey::from_bytes(&[0x42; 32]).unwrap());

    let export_json = json!({
        "realm": "dynamo-b1-p0",
        "displayName": "Dynamo B1 P0",
        "enabled": true,
        "loginTheme": "dynamo-theme",
        "eventsEnabled": true,
        "adminEventsEnabled": true,
        "localizationTexts": { "en": { "hello": "world" } },
        "browserFlow": "dynamo-browser",
        "authenticationFlows": [{
            "alias": "dynamo-browser",
            "providerId": "basic-flow",
            "topLevel": true,
            "authenticationExecutions": [{
                "authenticator": "auth-username-password-form",
                "requirement": "REQUIRED",
                "priority": 10
            }]
        }],
        "clients": [{
            "clientId": "jwt-device-ciba",
            "enabled": false,
            "publicClient": false,
            "clientAuthenticatorType": "client-secret-jwt",
            "secret": "test-jwt-secret-value",
            "standardFlowEnabled": true,
            "redirectUris": ["https://app.dynamo-b1.test/cb"],
            "attributes": {
                "oauth2.device.authorization.grant.enabled": "true",
                "oidc.ciba.grant.enabled": "true",
                "ciba.backchannel.token.delivery.mode": "poll"
            }
        }],
        "roles": {
            "realm": [{ "name": "default-extra" }]
        },
        "defaultRole": {
            "name": "default-roles-dynamo-b1-p0",
            "composites": {
                "realm": ["default-extra"]
            }
        },
        "groups": [{ "name": "engineers", "path": "/engineers" }],
        "defaultGroups": ["/engineers"],
        "identityProviderMappers": [{
            "name": "role-map",
            "identityProviderAlias": "ext-idp",
            "identityProviderMapper": "oidc-user-attribute-idp-mapper",
            "config": { "claim": "team", "user.attribute": "team" }
        }],
        "organizations": [{
            "name": "Dynamo Org",
            "alias": "dynamo-org",
            "enabled": true,
            "domains": [{ "name": "org.dynamo-b1.test", "verified": true }],
            "members": [{ "username": "alice" }]
        }],
        "users": [{
            "username": "alice",
            "email": "alice@dynamo-b1.test",
            "enabled": true,
            "emailVerified": true,
            "clientConsents": [{
                "clientId": "jwt-device-ciba",
                "grantedClientScopes": ["openid", "profile"]
            }]
        }]
    });
    let export: RealmExport = serde_json::from_value(export_json).unwrap();
    let plan = plan_import(&export, &ImportOptions::default(), &mut || {
        "secret".to_string()
    });
    assert!(!plan.is_blocked(), "{:?}", plan.findings);

    let mut run = ImportRun::new(TotpSeeds::AsTheyCame);
    run.kek = Some(kek.clone());
    let summary = stores.importer.import(&plan, &policy, &run).await.unwrap();
    assert!(!summary.refused, "{:?}", summary.findings);
    let org_id = summary.org_id;

    // 1. Verify disabled client + sealed secret + Device/CIBA grants.
    let cid = kc
        .hekatekey_client_id(org_id, "jwt-device-ciba")
        .await
        .unwrap()
        .expect("imported client");
    let stored_client = clients.get(&cid).await.unwrap().expect("oauth client");
    assert!(!stored_client.enabled, "disabled client must stay disabled");
    assert_eq!(
        stored_client.metadata.token_endpoint_auth_method.as_deref(),
        Some("client_secret_jwt")
    );
    assert!(
        clients.sealed_secret(&cid).await.unwrap().is_some(),
        "client_secret_jwt must have a sealed secret"
    );
    let grants = stored_client
        .metadata
        .grant_types
        .as_deref()
        .unwrap_or_default();
    assert!(grants.iter().any(|g| g.contains("device_code")));
    assert!(grants.iter().any(|g| g.contains("ciba")));

    // 2. Verify realm document, _hkDefaultGroups, _hkIdpMappers, _hkOrganizations,
    //    defaultRole composites, and user consents.
    let doc = kc.realm_document(org_id).await.unwrap();
    assert_eq!(doc["loginTheme"], "dynamo-theme");
    assert_eq!(doc["eventsEnabled"], true);
    assert_eq!(doc["browserFlow"], "dynamo-browser");
    assert_eq!(doc["localizationTexts"]["en"]["hello"], "world");
    assert_eq!(doc[DEFAULT_GROUPS_DOC_FIELD].as_array().unwrap().len(), 1);
    assert_eq!(
        doc[hekatekey_identity::idp_mapper::REALM_DOC_FIELD]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    assert_eq!(doc[ORGANIZATIONS_DOC_FIELD].as_array().unwrap().len(), 1);

    let comp_names: Vec<String> = kc
        .composite_children(default_role_id(org_id))
        .await
        .unwrap()
        .into_iter()
        .map(|r| r.name)
        .collect();
    assert!(
        comp_names.iter().any(|n| n == "default-extra"),
        "{comp_names:?}"
    );

    let alice_uid = *summary
        .written
        .get(&(ResourceType::User, "alice".to_string()))
        .expect("alice uid");
    let consent = authz
        .get_consent(alice_uid, &cid, org_id)
        .await
        .unwrap()
        .expect("imported consent");
    assert!(consent.scopes.iter().any(|s| s == "openid"));
    assert!(consent.scopes.iter().any(|s| s == "profile"));

    // 3. Mid-write failure on a follow-up import into the SAME org rolls back
    //    new defaultRole composites, new consents, and realm document changes!
    let mut bad_export: RealmExport = serde_json::from_value(json!({
        "realm": "dynamo-b1-p0",
        "enabled": true,
        "loginTheme": "should-roll-back",
        "roles": { "realm": [{ "name": "rolled-back-role" }] },
        "defaultRole": {
            "name": "default-roles-dynamo-b1-p0",
            "composites": { "realm": ["rolled-back-role"] }
        },
        "users": [{
            "username": "boom-b1",
            "email": "boom-b1@dynamo-b1.test",
            "enabled": true
        }]
    }))
    .unwrap();
    bad_export.users[0].first_name = Some("x".repeat(450_000));
    let bad_plan = plan_import(&bad_export, &ImportOptions::default(), &mut || {
        "secret".to_string()
    });
    let err = stores.importer.import(&bad_plan, &policy, &run).await;
    assert!(err.is_err(), "oversized user must trigger rollback");

    let doc_after = kc.realm_document(org_id).await.unwrap();
    assert_eq!(
        doc_after["loginTheme"], "dynamo-theme",
        "realm document must be restored after rollback"
    );
    let comp_after: Vec<String> = kc
        .composite_children(default_role_id(org_id))
        .await
        .unwrap()
        .into_iter()
        .map(|r| r.name)
        .collect();
    assert!(
        !comp_after.iter().any(|n| n == "rolled-back-role"),
        "defaultRole composite must be rolled back: {comp_after:?}"
    );

    guard.cleanup().await;
}

#[tokio::test]
async fn user_not_before_import_rollback_and_member_removal_cleanup() {
    let Some((stores, guard)) = open().await else {
        return;
    };
    let table = guard.0.clone();
    let kc = DynamoKeycloakStore::new(table.clone());
    let orgs = DynamoOrganizationStore::new(table.clone());
    let policy = RegistrationPolicy::default();
    let run = ImportRun::new(TotpSeeds::AsTheyCame);

    // 1. Import a user with a positive `notBefore` clock and attributes.
    let export: RealmExport = serde_json::from_value(json!({
        "realm": "dynamo-nb-parity",
        "enabled": true,
        "users": [{
            "username": "alice",
            "email": "alice@dynamo-nb.test",
            "enabled": true,
            "emailVerified": true,
            "notBefore": 1_700_000_000,
            "attributes": { "dept": ["sec"] }
        }]
    }))
    .unwrap();
    let plan = plan_import(&export, &ImportOptions::default(), &mut || {
        "secret".to_string()
    });
    assert!(!plan.is_blocked(), "{:?}", plan.findings);
    let summary = stores.importer.import(&plan, &policy, &run).await.unwrap();
    assert!(!summary.refused, "{:?}", summary.findings);
    let org_id = summary.org_id;
    let alice_id = *summary
        .written
        .get(&(ResourceType::User, "alice".to_string()))
        .expect("alice uid");
    assert_eq!(
        kc.user_not_before(org_id, &[alice_id])
            .await
            .unwrap()
            .get(&alice_id)
            .copied(),
        Some(1_700_000_000)
    );

    // 2. Link an existing org member with a prior `notBefore` clock, then trigger
    //    a mid-import failure via an invalid negative `notBefore` on a second user.
    //    Rollback must restore the linked member's exact prior `notBefore`.
    let bob = orgs
        .upsert_user(Uuid::now_v7(), Some("bob@dynamo-nb.test"), Some("Bob"))
        .await
        .unwrap();
    orgs.add_member(org_id, bob.user_id, Role::Member, MemberStatus::Active)
        .await
        .unwrap();
    kc.set_user_not_before(org_id, bob.user_id, 1_650_000_000)
        .await
        .unwrap();

    let bad_export: RealmExport = serde_json::from_value(json!({
        "realm": "dynamo-nb-parity",
        "enabled": true,
        "users": [
            {
                "username": "bob-linked",
                "email": "bob@dynamo-nb.test",
                "enabled": true,
                "notBefore": 1_800_000_000
            },
            {
                "username": "bad-clock",
                "email": "bad@dynamo-nb.test",
                "enabled": true,
                "notBefore": 1_750_000_000
            }
        ]
    }))
    .unwrap();
    let mut bad_plan = plan_import(&bad_export, &ImportOptions::default(), &mut || {
        "secret".to_string()
    });
    bad_plan.users[1].not_before = Some(-1);
    let err = stores.importer.import(&bad_plan, &policy, &run).await;
    assert!(err.is_err(), "negative notBefore must fail and roll back");
    assert_eq!(
        kc.user_not_before(org_id, &[bob.user_id])
            .await
            .unwrap()
            .get(&bob.user_id)
            .copied(),
        Some(1_650_000_000),
        "rollback must restore prior notBefore on linked user"
    );

    // 3. Importing `notBefore: 0` on a linked member clears the clock.
    let clear_export: RealmExport = serde_json::from_value(json!({
        "realm": "dynamo-nb-parity",
        "enabled": true,
        "users": [{
            "username": "bob-linked",
            "email": "bob@dynamo-nb.test",
            "enabled": true,
            "notBefore": 0
        }]
    }))
    .unwrap();
    let clear_plan = plan_import(&clear_export, &ImportOptions::default(), &mut || {
        "secret".to_string()
    });
    let cleared = stores
        .importer
        .import(&clear_plan, &policy, &run)
        .await
        .unwrap();
    assert!(!cleared.refused, "{:?}", cleared.findings);
    assert!(
        kc.user_not_before(org_id, &[bob.user_id])
            .await
            .unwrap()
            .is_empty(),
        "notBefore: 0 must clear existing clock"
    );

    // 4. Removing a member clears `KC#USER_NOT_BEFORE` and `KC#USER_ATTR`, so
    //    re-adding the same user to the org does not inherit stale state.
    orgs.remove_member(org_id, alice_id).await.unwrap();
    orgs.add_member(org_id, alice_id, Role::Member, MemberStatus::Active)
        .await
        .unwrap();
    assert!(
        kc.user_not_before(org_id, &[alice_id])
            .await
            .unwrap()
            .is_empty(),
        "remove_member must clear user notBefore"
    );
    assert!(
        kc.user_attributes(org_id, &[alice_id])
            .await
            .unwrap()
            .is_empty(),
        "remove_member must clear user attributes"
    );

    guard.cleanup().await;
}

#[tokio::test]
async fn client_rotated_secret_masked_seal_jwt_update_and_service_account_scope() {
    let Some((stores, guard)) = open().await else {
        return;
    };
    let table = guard.0.clone();
    let kc = DynamoKeycloakStore::new(table.clone());
    let clients = DynamoOAuthClientStore::new(table.clone());
    let policy = RegistrationPolicy::default();
    let kek = Arc::new(KeyEncryptionKey::from_bytes(&[0x66; 32]).unwrap());

    // 1. Initial import: confidential client with plaintext `client.secret.rotated`,
    //    `serviceAccountsEnabled: true`, and `defaultClientScopes: ["profile"]`.
    //    Also include a `client-secret-jwt` client imported without KEK to confirm
    //    fail-closed skip.
    let initial_export: RealmExport = serde_json::from_value(json!({
        "realm": "dynamo-client-parity",
        "enabled": true,
        "clients": [
            {
                "clientId": "svc-app",
                "enabled": true,
                "publicClient": false,
                "secret": "initial-secret-1",
                "serviceAccountsEnabled": true,
                "standardFlowEnabled": true,
                "redirectUris": ["https://svc.dynamo-client.test/cb"],
                "defaultClientScopes": ["profile"],
                "attributes": {
                    "client.secret.rotated": "prior-rotated-secret",
                    "client.secret.rotated.expiration.time": "1900000000"
                }
            },
            {
                "clientId": "no-kek-jwt",
                "enabled": true,
                "publicClient": false,
                "clientAuthenticatorType": "client-secret-jwt",
                "secret": "jwt-secret-without-kek",
                "standardFlowEnabled": true,
                "redirectUris": ["https://nokek.dynamo-client.test/cb"]
            }
        ]
    }))
    .unwrap();
    let initial_plan = plan_import(&initial_export, &ImportOptions::default(), &mut || {
        "generated".to_string()
    });
    assert!(!initial_plan.is_blocked(), "{:?}", initial_plan.findings);

    let no_kek_run = ImportRun::new(TotpSeeds::AsTheyCame);
    let summary1 = stores
        .importer
        .import(&initial_plan, &policy, &no_kek_run)
        .await
        .unwrap();
    assert!(!summary1.refused, "{:?}", summary1.findings);
    assert_eq!(summary1.clients_created, 1);
    assert!(
        summary1.findings.iter().any(|f| f
            .message
            .contains("client-secret-jwt needs the unseal passphrase")),
        "{:?}",
        summary1.findings
    );
    let org_id = summary1.org_id;
    assert!(
        kc.hekatekey_client_id(org_id, "no-kek-jwt")
            .await
            .unwrap()
            .is_none(),
        "client-secret-jwt without KEK must not be stored"
    );

    let cid = kc
        .hekatekey_client_id(org_id, "svc-app")
        .await
        .unwrap()
        .expect("svc-app created");
    let stored1 = clients.get(&cid).await.unwrap().expect("stored client");
    let rot_hash1 = stored1
        .metadata
        .secret_rotated_hash
        .as_deref()
        .expect("rotated secret hash persisted");
    assert!(verify_client_secret_hash("prior-rotated-secret", rot_hash1));
    assert_eq!(
        stored1.metadata.secret_rotated_expiration_time,
        Some(1_900_000_000)
    );

    let sa_scope_id = kc
        .client_scopes(org_id)
        .await
        .unwrap()
        .into_iter()
        .find(|s| s.name == "service_account")
        .expect("service_account builtin scope seeded")
        .scope_id;
    let links1 = kc.client_scope_links(org_id, &cid).await.unwrap();
    assert!(
        links1.contains(&(sa_scope_id, false)),
        "serviceAccountsEnabled=true must reconcile service_account as default scope: {links1:?}"
    );

    // 2. Re-import the same client with masked `client.secret.rotated: "**********"`,
    //    upgrading to `client-secret-jwt` with KEK and disabling service accounts.
    let update_export: RealmExport = serde_json::from_value(json!({
        "realm": "dynamo-client-parity",
        "enabled": true,
        "clients": [{
            "clientId": "svc-app",
            "enabled": true,
            "publicClient": false,
            "clientAuthenticatorType": "client-secret-jwt",
            "secret": "updated-jwt-secret-2",
            "serviceAccountsEnabled": false,
            "standardFlowEnabled": true,
            "redirectUris": ["https://svc.dynamo-client.test/cb"],
            "defaultClientScopes": ["profile", "service_account"],
            "attributes": {
                "client.secret.rotated": "**********"
            }
        }]
    }))
    .unwrap();
    let update_plan = plan_import(&update_export, &ImportOptions::default(), &mut || {
        "generated".to_string()
    });
    assert!(!update_plan.is_blocked(), "{:?}", update_plan.findings);

    let mut kek_run = ImportRun::new(TotpSeeds::AsTheyCame);
    kek_run.kek = Some(kek.clone());
    let summary2 = stores
        .importer
        .import(&update_plan, &policy, &kek_run)
        .await
        .unwrap();
    assert!(!summary2.refused, "{:?}", summary2.findings);
    assert_eq!(summary2.clients_updated, 1);

    let stored2 = clients.get(&cid).await.unwrap().expect("updated client");
    assert_eq!(
        stored2.metadata.secret_rotated_hash.as_deref(),
        Some(rot_hash1),
        "masked rotated secret must preserve stored rotated secret hash"
    );
    assert_eq!(
        stored2.metadata.secret_rotated_expiration_time,
        Some(1_900_000_000),
        "masked rotated secret must preserve expiration time"
    );
    let updated_hash = clients
        .secret_hash(&cid)
        .await
        .unwrap()
        .expect("updated secret hash");
    assert!(verify_client_secret_hash(
        "updated-jwt-secret-2",
        &updated_hash
    ));
    let sealed = clients
        .sealed_secret(&cid)
        .await
        .unwrap()
        .expect("re-imported client-secret-jwt must seal its secret under KEK");
    let opened = open_private_key(
        &KeyEncryptionKeyRing::new(KeyEncryptionKey::from_bytes(&[0x66; 32]).unwrap()),
        &hekatekey_identity::oauth_client::client_secret_seal_label(&cid),
        &sealed,
    )
    .unwrap();
    assert_eq!(opened.as_slice(), b"updated-jwt-secret-2");

    let links2 = kc.client_scope_links(org_id, &cid).await.unwrap();
    assert!(
        !links2.iter().any(|(sid, _)| *sid == sa_scope_id),
        "serviceAccountsEnabled=false must remove service_account scope: {links2:?}"
    );

    guard.cleanup().await;
}

#[tokio::test]
async fn failed_reimport_rolls_back_existing_client_secret_enabled_redirects_and_scopes() {
    let Some((stores, guard)) = open().await else {
        return;
    };
    let table = guard.0.clone();
    let kc = DynamoKeycloakStore::new(table.clone());
    let clients = DynamoOAuthClientStore::new(table.clone());
    let oidc = DynamoOidcStore::new(table.clone());
    let policy = RegistrationPolicy::default();
    let kek = Arc::new(KeyEncryptionKey::from_bytes(&[0x77; 32]).unwrap());

    // 1. Seed a realm with one existing confidential client (`portal`),
    //    `enabled: true`, initial secret, initial redirect URI & CORS origin,
    //    and explicit client scopes (`profile` default, `email` optional).
    let seed_export: RealmExport = serde_json::from_value(json!({
        "realm": "rollback-existing-client",
        "enabled": true,
        "clients": [{
            "clientId": "portal",
            "enabled": true,
            "publicClient": false,
            "secret": "old-portal-secret-123456",
            "serviceAccountsEnabled": true,
            "standardFlowEnabled": true,
            "redirectUris": ["https://old.portal.example.test/cb"],
            "webOrigins": ["https://old.portal.example.test"],
            "defaultClientScopes": ["profile"],
            "optionalClientScopes": ["email"]
        }]
    }))
    .unwrap();
    let seed_plan = plan_import(&seed_export, &ImportOptions::default(), &mut || {
        "generated".to_string()
    });
    assert!(!seed_plan.is_blocked(), "{:?}", seed_plan.findings);

    let mut seed_run = ImportRun::new(TotpSeeds::AsTheyCame);
    seed_run.kek = Some(kek.clone());
    let summary1 = stores
        .importer
        .import(&seed_plan, &policy, &seed_run)
        .await
        .unwrap();
    assert!(!summary1.refused, "{:?}", summary1.findings);
    let org_id = summary1.org_id;
    let cid = kc
        .hekatekey_client_id(org_id, "portal")
        .await
        .unwrap()
        .expect("portal created");

    let before_client = clients.get(&cid).await.unwrap().expect("before client");
    assert!(before_client.enabled);
    assert_eq!(
        before_client.metadata.redirect_uris,
        vec!["https://old.portal.example.test/cb"]
    );
    let before_hash = clients
        .secret_hash(&cid)
        .await
        .unwrap()
        .expect("old secret hash");
    assert!(verify_client_secret_hash(
        "old-portal-secret-123456",
        &before_hash
    ));
    assert!(clients.sealed_secret(&cid).await.unwrap().is_none());
    let before_links = kc.client_scope_links(org_id, &cid).await.unwrap();
    assert!(oidc
        .origin_is_registered("https://old.portal.example.test")
        .await
        .unwrap());

    // 2. Re-import updates `portal` (new secret + sealed client-secret-jwt,
    //    `enabled: false`, new redirect URI & webOrigin, new custom client
    //    scope linked, `serviceAccountsEnabled: false`) and then fails during
    //    the user phase via `notBefore: -1`.
    let failing_export: RealmExport = serde_json::from_value(json!({
        "realm": "rollback-existing-client",
        "enabled": true,
        "clientScopes": [{
            "name": "ephemeral-scope",
            "protocol": "openid-connect"
        }],
        "clients": [{
            "clientId": "portal",
            "enabled": false,
            "publicClient": false,
            "clientAuthenticatorType": "client-secret-jwt",
            "secret": "new-portal-secret-999999",
            "serviceAccountsEnabled": false,
            "standardFlowEnabled": true,
            "redirectUris": ["https://new.portal.example.test/cb"],
            "webOrigins": ["https://new.portal.example.test"],
            "defaultClientScopes": ["ephemeral-scope"],
            "optionalClientScopes": ["profile"]
        }],
        "users": [{
            "username": "bad-not-before",
            "email": "bad-nb@rollback-existing-client.test",
            "enabled": true
        }]
    }))
    .unwrap();
    let mut failing_plan = plan_import(&failing_export, &ImportOptions::default(), &mut || {
        "generated".to_string()
    });
    assert!(!failing_plan.is_blocked(), "{:?}", failing_plan.findings);
    failing_plan.users[0].not_before = Some(-1);

    let mut failing_run = ImportRun::new(TotpSeeds::AsTheyCame);
    failing_run.kek = Some(kek);
    let err = stores
        .importer
        .import(&failing_plan, &policy, &failing_run)
        .await
        .expect_err("notBefore = -1 must fail the re-import and trigger rollback");
    assert!(
        err.to_string().contains("notBefore"),
        "unexpected error: {err}"
    );

    // 3. Assert rollback restored old secret, old enabled state, old
    //    redirectUris, old webOrigins, old scope links, and removed the newly
    //    created scope.
    let after_client = clients.get(&cid).await.unwrap().expect("after client");
    assert!(
        after_client.enabled,
        "rollback must restore enabled = true on existing client"
    );
    assert_eq!(
        after_client.metadata.redirect_uris,
        vec!["https://old.portal.example.test/cb"],
        "rollback must restore prior redirectUris"
    );
    let after_hash = clients
        .secret_hash(&cid)
        .await
        .unwrap()
        .expect("old secret hash restored");
    assert_eq!(
        after_hash, before_hash,
        "rollback must restore exact prior secret hash"
    );
    assert!(
        verify_client_secret_hash("old-portal-secret-123456", &after_hash),
        "old secret must still validate after rollback"
    );
    assert!(
        !verify_client_secret_hash("new-portal-secret-999999", &after_hash),
        "failed re-import's new secret must not validate after rollback"
    );
    assert!(
        clients.sealed_secret(&cid).await.unwrap().is_none(),
        "rollback must remove sealed client-secret-jwt written by failed re-import"
    );
    let after_links = kc.client_scope_links(org_id, &cid).await.unwrap();
    assert_eq!(
        after_links, before_links,
        "rollback must restore exact prior client scope links"
    );
    assert!(
        oidc.origin_is_registered("https://old.portal.example.test")
            .await
            .unwrap(),
        "rollback must restore prior CORS origin"
    );
    assert!(
        !oidc
            .origin_is_registered("https://new.portal.example.test")
            .await
            .unwrap(),
        "rollback must remove CORS origin added by failed re-import"
    );
    assert!(
        !kc.client_scopes(org_id)
            .await
            .unwrap()
            .iter()
            .any(|s| s.name == "ephemeral-scope"),
        "rollback must remove newly created client scope"
    );

    guard.cleanup().await;
}

#[tokio::test]
async fn failed_reimport_rolls_back_existing_saml_sp_and_realm_saml_key() {
    let Some((stores, guard)) = open().await else {
        return;
    };
    let saml_store = DynamoSamlStore::new(guard.0.clone());
    let old_key = generate_saml_signing_key(chrono::Utc::now()).expect("old SAML key");
    let new_key = generate_saml_signing_key(chrono::Utc::now()).expect("new SAML key");
    let b64 = &base64::engine::general_purpose::STANDARD;
    let strip_pem = |pem: &str| {
        pem.lines()
            .filter(|line| !line.starts_with("---"))
            .collect::<String>()
    };
    let entity_id = "https://sp-rollback.dynamo.test/saml";
    let kek = Arc::new(KeyEncryptionKey::from_bytes(&[11; 32]).unwrap());
    let ring = KeyEncryptionKeyRing::new(KeyEncryptionKey::from_bytes(&[11; 32]).unwrap());
    let policy = RegistrationPolicy::default();

    // 1. Seed realm with an existing enabled SAML SP + realm SAML signing key.
    let initial_json = json!({
        "realm": "dynamo-saml-rollback",
        "enabled": true,
        "components": {
            "org.keycloak.keys.KeyProvider": [{
                "id": "rsa-old",
                "providerId": "rsa-generated",
                "config": {
                    "priority": ["100"],
                    "privateKey": [b64.encode(old_key.private_pkcs8.as_slice())],
                    "certificate": [strip_pem(&old_key.certificate_pem)],
                }
            }]
        },
        "clients": [{
            "clientId": entity_id,
            "protocol": "saml",
            "name": "Old SAML Portal",
            "enabled": true,
            "attributes": {
                "saml_assertion_consumer_url_post": "https://old.sp.example.test/acs"
            }
        }]
    });
    let initial_parsed = parse_realm_export(initial_json.to_string().as_bytes()).unwrap();
    let initial_plan = plan_import(&initial_parsed, &ImportOptions::default(), &mut || {
        "secret".to_string()
    });
    let mut initial_run = ImportRun::new(TotpSeeds::AsTheyCame);
    initial_run.kek = Some(kek.clone());
    let initial = stores
        .importer
        .import(&initial_plan, &policy, &initial_run)
        .await
        .expect("initial SAML import succeeded");
    assert!(!initial.refused, "{:?}", initial.findings);
    let org_id = initial.org_id;

    let (before_key, _) = saml_store
        .realm_saml_key(org_id)
        .await
        .unwrap()
        .expect("initial SAML key");

    // 2. Re-import updates the existing SAML SP (new ACS, disabled) and replaces
    //    the realm SAML key, then fails on a later invalid user `not_before = -1`.
    let failing_json = json!({
        "realm": "dynamo-saml-rollback",
        "enabled": true,
        "components": {
            "org.keycloak.keys.KeyProvider": [{
                "id": "rsa-new",
                "providerId": "rsa-generated",
                "config": {
                    "priority": ["100"],
                    "privateKey": [b64.encode(new_key.private_pkcs8.as_slice())],
                    "certificate": [strip_pem(&new_key.certificate_pem)],
                }
            }]
        },
        "clients": [{
            "clientId": entity_id,
            "protocol": "saml",
            "name": "New SAML Portal",
            "enabled": false,
            "attributes": {
                "saml_assertion_consumer_url_post": "https://new.sp.example.test/acs"
            }
        }],
        "users": [{
            "username": "bad-saml-user",
            "email": "bad-saml@example.test",
            "enabled": true,
            "notBefore": 1_700_000_000
        }]
    });
    let failing_parsed = parse_realm_export(failing_json.to_string().as_bytes()).unwrap();
    let mut failing_plan = plan_import(&failing_parsed, &ImportOptions::default(), &mut || {
        "secret".to_string()
    });
    failing_plan.users[0].not_before = Some(-1);
    let mut failing_run = ImportRun::new(TotpSeeds::AsTheyCame);
    failing_run.kek = Some(kek.clone());
    let err = stores
        .importer
        .import(&failing_plan, &policy, &failing_run)
        .await
        .expect_err("notBefore = -1 must fail the SAML re-import and trigger rollback");
    assert!(
        err.to_string().contains("notBefore"),
        "unexpected error: {err}"
    );

    // 3. Assert rollback restored prior SAML SP (ACS + enabled) AND prior realm SAML key.
    let after_sp = saml_store
        .get_service_provider_by_entity_id(org_id, entity_id)
        .await
        .unwrap()
        .expect("SAML SP restored");
    assert_eq!(after_sp.acs_url, "https://old.sp.example.test/acs");
    assert!(
        after_sp.enabled,
        "rollback must restore SAML SP enabled=true"
    );

    let (after_key, after_sealed) = saml_store
        .realm_saml_key(org_id)
        .await
        .unwrap()
        .expect("prior realm SAML key restored");
    assert_eq!(after_key.kid, before_key.kid);
    assert_eq!(
        after_key.certificate_pem.trim(),
        old_key.certificate_pem.trim()
    );
    let unsealed = open_private_key(&ring, &seal_label(&after_key.kid), &after_sealed).unwrap();
    assert_eq!(unsealed.as_slice(), old_key.private_pkcs8.as_slice());

    guard.cleanup().await;
}

#[tokio::test]
async fn failed_reimport_rolls_back_saml_sp_when_idp_initiated_url_name_moves_to_new_sp() {
    let Some((stores, guard)) = open().await else {
        return;
    };
    let saml_store = DynamoSamlStore::new(guard.0.clone());
    let policy = RegistrationPolicy::default();
    let run = ImportRun::new(TotpSeeds::AsTheyCame);
    let sp_a = "https://sp-a.dynamo.test/saml";
    let sp_b = "https://sp-b.dynamo.test/saml";

    // 1. Seed realm with existing SP `a` owning IdP-initiated URL name `portal`.
    let initial_json = json!({
        "realm": "dynamo-saml-url-rollback",
        "enabled": true,
        "clients": [{
            "clientId": sp_a,
            "protocol": "saml",
            "name": "SP A",
            "enabled": true,
            "attributes": {
                "saml_assertion_consumer_url_post": "https://a-old.example.test/acs",
                "saml_idp_initiated_sso_url_name": "portal"
            }
        }]
    });
    let initial_parsed = parse_realm_export(initial_json.to_string().as_bytes()).unwrap();
    let initial_plan = plan_import(&initial_parsed, &ImportOptions::default(), &mut || {
        "secret".to_string()
    });
    let initial = stores
        .importer
        .import(&initial_plan, &policy, &run)
        .await
        .expect("initial SAML URL-name import succeeded");
    assert!(!initial.refused, "{:?}", initial.findings);
    let org_id = initial.org_id;

    // 2. Re-import moves `portal` from `a` to a newly created SP `b`, changes
    //    `a` to `portal-2` / new ACS / disabled, and then fails on users.
    let failing_json = json!({
        "realm": "dynamo-saml-url-rollback",
        "enabled": true,
        "clients": [
            {
                "clientId": sp_a,
                "protocol": "saml",
                "name": "SP A updated",
                "enabled": false,
                "attributes": {
                    "saml_assertion_consumer_url_post": "https://a-new.example.test/acs",
                    "saml_idp_initiated_sso_url_name": "portal-2"
                }
            },
            {
                "clientId": sp_b,
                "protocol": "saml",
                "name": "SP B new",
                "enabled": true,
                "attributes": {
                    "saml_assertion_consumer_url_post": "https://b.example.test/acs",
                    "saml_idp_initiated_sso_url_name": "portal"
                }
            }
        ],
        "users": [{
            "username": "bad-url-user",
            "email": "bad-url@example.test",
            "enabled": true,
            "notBefore": 1_700_000_000
        }]
    });
    let failing_parsed = parse_realm_export(failing_json.to_string().as_bytes()).unwrap();
    let mut failing_plan = plan_import(&failing_parsed, &ImportOptions::default(), &mut || {
        "secret".to_string()
    });
    failing_plan.users[0].not_before = Some(-1);
    let err = stores
        .importer
        .import(&failing_plan, &policy, &run)
        .await
        .expect_err("notBefore = -1 must fail and trigger ordered rollback");
    assert!(
        err.to_string().contains("notBefore"),
        "rollback must preserve the original failure reason, got: {err}"
    );

    // 3. Assert newly created `b` was deleted first so `a` restored cleanly
    //    with its original ACS, enabled=true, and `portal` URL name.
    assert!(
        saml_store
            .get_service_provider_by_entity_id(org_id, sp_b)
            .await
            .unwrap()
            .is_none(),
        "newly created SP B must be deleted on rollback"
    );
    let after_a = saml_store
        .get_service_provider_by_entity_id(org_id, sp_a)
        .await
        .unwrap()
        .expect("existing SP A must remain");
    assert_eq!(after_a.acs_url, "https://a-old.example.test/acs");
    assert!(after_a.enabled, "SP A must be restored to enabled=true");
    assert_eq!(
        after_a.settings.idp_initiated_url_name.as_deref(),
        Some("portal"),
        "SP A must reclaim its original IdP-initiated URL name"
    );
    assert!(
        saml_store
            .get_service_provider_by_url_name(org_id, "portal-2")
            .await
            .unwrap()
            .is_none(),
        "temporary URL name portal-2 must not remain registered"
    );

    guard.cleanup().await;
}

#[tokio::test]
async fn linked_member_rollback_restores_and_removes_required_actions() {
    use hekatekey_dynamodb::store::DynamoRequiredActionStore;
    use hekatekey_identity::required_actions::{RequiredAction, RequiredActionStore};

    let Some((stores, guard)) = open().await else {
        return;
    };
    let table = guard.0.clone();
    let orgs = DynamoOrganizationStore::new(table.clone());
    let oidc = DynamoOidcStore::new(table.clone());
    let req_actions = DynamoRequiredActionStore::new(table.clone());
    let policy = RegistrationPolicy::default();

    let org = orgs
        .create_organization("ReqActionRollback")
        .await
        .unwrap()
        .org_id;
    oidc.set_organization_slug(org, Some("req-action-rollback"))
        .await
        .unwrap();

    // Member A has no prior required actions; Member B has VERIFY_EMAIL already demanded.
    let user_a = Uuid::now_v7();
    let user_b = Uuid::now_v7();
    orgs.upsert_user(user_a, Some("a@rollback.test"), None)
        .await
        .unwrap();
    orgs.upsert_user(user_b, Some("b@rollback.test"), None)
        .await
        .unwrap();
    orgs.add_member(org, user_a, Role::Member, MemberStatus::Active)
        .await
        .unwrap();
    orgs.add_member(org, user_b, Role::Member, MemberStatus::Active)
        .await
        .unwrap();
    req_actions
        .change_demanded(org, user_b, &[RequiredAction::VerifyEmail], &[])
        .await
        .unwrap();

    // Import into the existing realm, linking both users with UPDATE_PASSWORD
    // and failing on user B's invalid `notBefore = -1` to trigger rollback.
    let failing_json = json!({
        "realm": "req-action-rollback",
        "enabled": true,
        "users": [
            {
                "username": "member-a",
                "email": "a@rollback.test",
                "enabled": true,
                "requiredActions": ["UPDATE_PASSWORD"]
            },
            {
                "username": "member-b",
                "email": "b@rollback.test",
                "enabled": true,
                "requiredActions": ["UPDATE_PASSWORD"],
                "notBefore": 1_700_000_000
            }
        ]
    });
    let parsed = parse_realm_export(failing_json.to_string().as_bytes()).unwrap();
    let mut plan = plan_import(&parsed, &ImportOptions::default(), &mut || {
        "secret".to_string()
    });
    plan.users[1].not_before = Some(-1);
    let err = stores
        .importer
        .import(&plan, &policy, &ImportRun::new(TotpSeeds::AsTheyCame))
        .await
        .expect_err("invalid notBefore must fail and roll back linked required actions");
    assert!(err.to_string().contains("notBefore"), "unexpected: {err}");

    // Member A must have zero required actions and zero user demand pointers.
    assert!(req_actions
        .demanded(org, &[user_a])
        .await
        .unwrap()
        .is_empty());
    assert!(req_actions
        .demanded_by_someone(user_a)
        .await
        .unwrap()
        .is_empty());

    // Member B must still have ONLY their original VERIFY_EMAIL action.
    assert_eq!(
        req_actions
            .demanded(org, &[user_b])
            .await
            .unwrap()
            .get(&user_b),
        Some(&vec![RequiredAction::VerifyEmail])
    );
    assert_eq!(
        req_actions.demanded_by_someone(user_b).await.unwrap(),
        vec![(org, RequiredAction::VerifyEmail)]
    );

    guard.cleanup().await;
}

contract_tests! { open;
    keycloak_import::second_factors_come_with_their_user,
}
