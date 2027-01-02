//! End-to-end tests for [`MongoKeycloakImporter`] using the real Keycloak 26.8.4
//! `acme-realm.json` fixture, dry-run rollback, idempotent re-import with
//! password preservation, TOTP seed sealing, new-realm refusal, partial import
//! replacement, and Authorization Services import.

use std::collections::BTreeMap;
use std::sync::Arc;

use hekatekey_identity::authorization_services::AuthorizationServicesStore;
use hekatekey_identity::credential::{
    hash_password, Authenticator, CredentialStore, PasswordAuthenticator,
};
use hekatekey_identity::keycloak_contents::partial::ResourceType;
use hekatekey_identity::keycloak_import::{
    parse_realm_export, plan_import, ImportOptions, ImportPlan, ImportRun, KeycloakImporter,
    NewRealm, PartialRun, Replaced, Severity, TotpSeeds,
};
use hekatekey_identity::keycloak_storage::KeycloakStore;
use hekatekey_identity::mfa::MfaStore;
use hekatekey_identity::oauth_client::{RegistrationPolicy, GRANT_PASSWORD};
use hekatekey_identity::org_store::OrganizationStore;
use hekatekey_identity::otp::OtpAccount;
use hekatekey_identity::role::Role;
use hekatekey_identity::totp_seed::{TotpSeedKeeper, SEALED_PREFIX};
use hekatekey_mongodb::bson::{doc, Document};
use hekatekey_mongodb::store::{
    MongoAuthorizationServicesStore, MongoCredentialStore, MongoKeycloakImporter,
    MongoKeycloakStore, MongoMfaStore, MongoOrganizationStore,
};
use serde_json::json;
use uuid::Uuid;

use crate::support::migrated;

const FIXTURE: &[u8] =
    include_bytes!("../../../hekatekey-postgres/tests/fixtures/keycloak/acme-realm.json");

const TEST_TOTP_SEED: &str = "JBSWY3DPEHPK3PXP";

const PASSWORDS: [(&str, &str); 4] = [
    ("alice@acme.example.test", "Alice-Argon2-Passw0rd!"),
    ("bob@acme.example.test", "Bob-Pbkdf2-256-Passw0rd!"),
    ("carol@acme.example.test", "Carol-Pbkdf2-512-Passw0rd!"),
    ("dave@acme.example.test", "Dave-Totp-Passw0rd!"),
];

fn administrator_policy() -> RegistrationPolicy {
    let mut policy = RegistrationPolicy::default();
    policy.grant_types.push(GRANT_PASSWORD.to_string());
    policy.known_scopes.push("openid".to_string());
    policy
}

fn plan(options: ImportOptions) -> ImportPlan {
    let export = parse_realm_export(FIXTURE).expect("the fixture parses");
    plan_import(&export, &options, &mut || "generated-secret".to_string())
}

fn options() -> ImportOptions {
    let mut role_map = BTreeMap::new();
    role_map.insert("app-admin".to_string(), Role::Admin);
    ImportOptions {
        drop_wildcard_redirects: true,
        role_map,
        slug: None,
    }
}

#[tokio::test]
async fn keycloak_import_refuses_blocked_plan_and_dry_run_leaves_no_writes() {
    let Some(test) = migrated().await else {
        return;
    };
    let importer = MongoKeycloakImporter::new(test.db.clone());

    // Blocked plan (wildcard redirect without drop_wildcard_redirects) fails cleanly.
    let blocked = plan(ImportOptions::default());
    assert!(blocked.is_blocked());
    assert!(importer
        .import(
            &blocked,
            &administrator_policy(),
            &ImportRun::new(TotpSeeds::AsTheyCame),
        )
        .await
        .is_err());
    assert_eq!(
        test.db
            .collection::<Document>("organizations")
            .count_documents(doc! {})
            .await
            .unwrap(),
        0
    );

    // Dry run reports real counts and rolls back every write.
    let valid = plan(options());
    let mut dry = ImportRun::new(TotpSeeds::AsTheyCame);
    dry.dry_run = true;
    let summary = importer
        .import(&valid, &administrator_policy(), &dry)
        .await
        .unwrap();
    assert!(summary.dry_run);
    assert!(summary.organization_created);
    assert_eq!(summary.clients_created, 2);
    assert_eq!(summary.users_created, 6);
    assert_eq!(summary.passwords_imported, 4);
    assert_eq!(summary.totp_imported, 1);
    assert_eq!(summary.service_accounts, 1);

    for collection in [
        "organizations",
        "users",
        "oauth_clients",
        "scim_users",
        "unique",
    ] {
        assert_eq!(
            test.db
                .collection::<Document>(collection)
                .count_documents(doc! {})
                .await
                .unwrap(),
            0,
            "{collection} must remain empty after dry_run"
        );
    }

    test.drop().await;
}

#[tokio::test]
async fn keycloak_import_acme_fixture_sign_in_idempotent_rerun_and_totp_sealing() {
    let Some(test) = migrated().await else {
        return;
    };
    let importer = MongoKeycloakImporter::new(test.db.clone());
    let orgs = MongoOrganizationStore::new(test.db.clone());
    let creds = MongoCredentialStore::new(test.db.clone());
    let kc = MongoKeycloakStore::new(test.db.clone());
    let mfa = MongoMfaStore::new(test.db.clone());

    let p = plan(options());
    assert!(!p.is_blocked(), "{:#?}", p.findings);

    // First import (offline mode: TOTP seed stored unsealed until server unseals).
    let summary = importer
        .import(
            &p,
            &administrator_policy(),
            &ImportRun::new(TotpSeeds::AsTheyCame),
        )
        .await
        .unwrap();
    assert!(summary.organization_created);
    assert_eq!(summary.clients_created, 2);
    assert_eq!(summary.users_created, 6);
    assert_eq!(summary.passwords_imported, 4);
    assert_eq!(summary.totp_imported, 1);
    assert_eq!(summary.service_accounts, 1);

    let sas = kc.service_accounts(summary.org_id).await.unwrap();
    assert_eq!(sas.len(), 1);
    assert_eq!(sas[0].username, "service-account-webapp");
    assert_eq!(
        sas[0].user_id.to_string(),
        "78838b69-e5d4-4735-9528-070f357715ad"
    );

    // Every imported user can authenticate with their original Keycloak password,
    // and PBKDF2 hashes are transparently rehashed to Argon2id on sign-in.
    let auth = PasswordAuthenticator::new(Arc::new(orgs.clone()), Arc::new(creds.clone()));
    for (email, password) in PASSWORDS {
        let user = auth
            .authenticate(email, password)
            .await
            .unwrap_or_else(|e| panic!("sign-in failed for {email}: {e}"));
        let roles = kc.role_claims(summary.org_id, user.user_id).await.unwrap();
        if email == "alice@acme.example.test" {
            assert!(roles.realm.contains(&"app-admin".to_string()));
        }
    }

    // Change Alice's password and verify an idempotent re-run preserves it
    // while sealing Dave's unsealed TOTP seed when TotpSeeds::Sealed is passed.
    let alice = orgs
        .get_user_by_email("alice@acme.example.test")
        .await
        .unwrap();
    let new_hash = hash_password("Alice-New-Password-123!").unwrap();
    assert!(creds
        .set_password_hash(alice.user_id, &new_hash, 0, None)
        .await
        .unwrap());

    let keeper = Arc::new(TotpSeedKeeper::default());
    keeper.install_key(&[0x42; 32]);
    mfa.install_seed_key(&[0x42; 32]);

    let rerun = importer
        .import(
            &p,
            &administrator_policy(),
            &ImportRun::new(TotpSeeds::Sealed(keeper)),
        )
        .await
        .unwrap();
    assert!(!rerun.organization_created);
    assert_eq!(rerun.org_id, summary.org_id);
    assert_eq!(rerun.clients_updated, 2);
    assert_eq!(rerun.users_updated, 6);
    assert!(rerun.passwords_kept >= 1);

    // Alice's updated password still works.
    assert_eq!(
        auth.authenticate("alice@acme.example.test", "Alice-New-Password-123!")
            .await
            .unwrap()
            .user_id,
        alice.user_id
    );

    // Dave's TOTP seed is now sealed at rest.
    let dave = orgs
        .get_user_by_email("dave@acme.example.test")
        .await
        .unwrap();
    let mfa_doc = test
        .db
        .collection::<Document>("mfa")
        .find_one(
            doc! { "_id": hekatekey_mongodb::bson::Uuid::from_bytes(*dave.user_id.as_bytes()) },
        )
        .await
        .unwrap()
        .unwrap();
    assert!(mfa_doc.get_str("otp").unwrap().contains(SEALED_PREFIX));
    assert!(!mfa_doc.get_str("otp").unwrap().contains(TEST_TOTP_SEED));

    // Also test MongoMfaStore::seal_stored_seeds on an unsealed seed.
    let plain = OtpAccount::of_one(TEST_TOTP_SEED, 0, chrono::Utc::now());
    test.db
        .collection::<Document>("mfa")
        .update_one(
            doc! { "_id": hekatekey_mongodb::bson::Uuid::from_bytes(*dave.user_id.as_bytes()) },
            doc! { "$set": { "otp": plain.to_json().unwrap() } },
        )
        .await
        .unwrap();
    assert_eq!(mfa.seal_stored_seeds().await.unwrap(), 1);
    assert_eq!(mfa.seal_stored_seeds().await.unwrap(), 0);

    test.drop().await;
}

#[tokio::test]
async fn keycloak_import_new_realm_partial_replace_and_authorization_services() {
    let Some(test) = migrated().await else {
        return;
    };
    let importer = MongoKeycloakImporter::new(test.db.clone());
    let authz = MongoAuthorizationServicesStore::new(test.db.clone());

    let raw = json!({
        "realm": "authz-demo",
        "enabled": true,
        "clients": [
            {
                "clientId": "api",
                "enabled": true,
                "protocol": "openid-connect",
                "publicClient": false,
                "secret": "keycloak-import-fixture-secret-value",
                "serviceAccountsEnabled": true,
                "standardFlowEnabled": true,
                "redirectUris": ["https://api.example.test/cb"],
                "authorizationServicesEnabled": true,
                "authorizationSettings": {
                    "allowRemoteResourceManagement": true,
                    "policyEnforcementMode": "ENFORCING",
                    "decisionStrategy": "UNANIMOUS",
                    "scopes": [{"name": "read"}],
                    "resources": [
                        {
                            "name": "Invoices",
                            "uris": ["/invoices/*"],
                            "scopes": [{"name": "read"}]
                        }
                    ],
                    "policies": []
                }
            }
        ],
        "users": [
            {
                "id": "11111111-1111-4111-8111-111111111111",
                "username": "eva",
                "email": "eva@authz-demo.test",
                "emailVerified": true,
                "enabled": true
            }
        ]
    });
    let export = parse_realm_export(raw.to_string().as_bytes()).unwrap();
    let p = plan_import(&export, &ImportOptions::default(), &mut || {
        "gen-secret".into()
    });
    assert!(!p.is_blocked(), "{:#?}", p.findings);

    let org_id = Uuid::now_v7();
    let mut run = ImportRun::new(TotpSeeds::AsTheyCame);
    run.new_realm = Some(NewRealm {
        org_id,
        created_by: None,
        settings: json!({}),
        mail_server: None,
        tokens_not_before: None,
        enabled: true,
        document: json!({}),
    });
    let created = importer
        .import(&p, &administrator_policy(), &run)
        .await
        .unwrap();
    assert!(!created.refused, "{:#?}", created.findings);
    assert!(created.organization_created);
    assert_eq!(created.org_id, org_id);

    // Authorization settings were imported atomically on the new client.
    let api_cid = &p.clients[0].client_id;
    let settings = authz.settings(api_cid).await.unwrap().unwrap();
    assert_eq!(settings.scopes.len(), 1);
    assert_eq!(settings.scopes[0].name, "read");

    // Creating a second new_realm with the same slug is refused without writes.
    let mut dup_run = run.clone();
    dup_run.new_realm.as_mut().unwrap().org_id = Uuid::now_v7();
    let dup = importer
        .import(&p, &administrator_policy(), &dup_run)
        .await
        .unwrap();
    assert!(dup.refused);
    assert!(dup
        .findings
        .iter()
        .any(|f| f.severity == Severity::Error && f.subject == "realm"));

    // Partial import replacing Eva in place (keeping the same user_id!).
    let eva_id = Uuid::parse_str("11111111-1111-4111-8111-111111111111").unwrap();
    let partial_raw = json!({
        "realm": "authz-demo",
        "users": [
            {
                "id": "11111111-1111-4111-8111-111111111111",
                "username": "eva",
                "email": "eva@authz-demo.test",
                "emailVerified": true,
                "enabled": true,
                "firstName": "Eva",
                "lastName": "Replaced"
            }
        ]
    });
    let partial_export = parse_realm_export(partial_raw.to_string().as_bytes()).unwrap();
    let partial_plan = plan_import(&partial_export, &ImportOptions::default(), &mut || {
        "gen".into()
    });
    let mut partial_run = ImportRun::new(TotpSeeds::AsTheyCame);
    partial_run.partial = Some(PartialRun {
        org_id,
        actor: None,
        limited: false,
        operator: true,
        replaced: Replaced {
            users: vec![eva_id],
            ..Replaced::default()
        },
    });
    let partial_summary = importer
        .import(&partial_plan, &administrator_policy(), &partial_run)
        .await
        .unwrap();
    assert!(!partial_summary.refused, "{:#?}", partial_summary.findings);
    assert_eq!(
        partial_summary
            .written
            .get(&(ResourceType::User, "eva".to_string())),
        Some(&eva_id)
    );

    // A second replace, after a clock was stored, omits notBefore. Postgres
    // drops the row with the membership. The clock must not survive.
    let keycloak = MongoKeycloakStore::new(test.db.clone());
    keycloak
        .set_user_not_before(org_id, eva_id, 1)
        .await
        .unwrap();
    let again = importer
        .import(&partial_plan, &administrator_policy(), &partial_run)
        .await
        .unwrap();
    assert!(!again.refused, "{:#?}", again.findings);
    assert!(
        keycloak
            .user_not_before(org_id, &[eva_id])
            .await
            .unwrap()
            .is_empty(),
        "partial overwrite without notBefore keeps the previous clock"
    );

    test.drop().await;
}
