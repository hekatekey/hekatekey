//! The second factors of an imported realm's users, on DynamoDB. See
//! `table_e2e.rs` for how to run it.

mod support;

use std::sync::Arc;

use hekatekey_dynamodb::store::{
    DynamoAdminStore, DynamoGroupStore, DynamoKeycloakImporter, DynamoKeycloakStore,
    DynamoOAuthClientStore, DynamoOidcStore, DynamoOrganizationStore, DynamoScimStore,
    DynamoWebAuthnStore,
};
use hekatekey_identity::admin::UserAdminStore;
use hekatekey_identity::client::hash_client_secret;
use hekatekey_identity::group::GroupStore;
use hekatekey_identity::keycloak_import::{
    plan_import, ImportOptions, ImportRun, IssuedSecret, NewRealm, PartialRun, RealmExport,
    Replaced, TotpSeeds,
};
use hekatekey_identity::oauth_client::{
    ClientMetadata, ClientSource, NewOAuthClient, OAuthClientStore, RegistrationPolicy,
};
use hekatekey_identity::org_store::OrganizationStore;
use hekatekey_identity::role::{MemberStatus, Role};
use hekatekey_identity::scim::store::ScimStore;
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

    let policy = RegistrationPolicy::default();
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
    let policy = RegistrationPolicy::default();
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
    let policy = RegistrationPolicy::default();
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
    let policy = RegistrationPolicy::default();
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

contract_tests! { open;
    keycloak_import::second_factors_come_with_their_user,
}
