//! Imports that do not fit in one transaction, and what a partial import does
//! with what it replaces.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::Arc;

use chrono::{Duration, Utc};
use hekatekey_identity::admin::UserAdminStore;
use hekatekey_identity::authorization::{
    AuthorizationCode, AuthorizationCodeStore, CodeRedemption,
};
use hekatekey_identity::authorization_services::AuthorizationServicesStore;
use hekatekey_identity::client::ScopeSet;
use hekatekey_identity::invitation::InvitationStore;
use hekatekey_identity::keycloak_import::{
    parse_realm_export, plan_import, ImportOptions, ImportPlan, ImportRun, ImportSummary,
    KeycloakImporter, NewRealm, PartialRun, Replaced, Severity, TotpSeeds,
};
use hekatekey_identity::keycloak_storage::{KeycloakStore, RoleName};
use hekatekey_identity::mfa::{generate_current_totp_code, MfaStore};
use hekatekey_identity::oauth_client::{
    ClientSource, NewOAuthClient, OAuthClientStore, RegistrationPolicy,
};
use hekatekey_identity::org_store::OrganizationStore;
use hekatekey_identity::refresh::{hash_refresh_token, NewRefreshFamily, RefreshTokenStore};
use hekatekey_identity::role::{MemberStatus, Role};
use hekatekey_identity::session::{NewSession, Proof, SessionLimits, SessionStore};
use hekatekey_identity::storage::OidcStore;
use hekatekey_identity::totp_seed::TotpSeedKeeper;
use hekatekey_identity::webauthn::{CoseAlgorithm, NewWebAuthnCredential, WebAuthnStore};
use hekatekey_mongodb::bson::{self, doc, Bson, Document};
use hekatekey_mongodb::store::{
    MongoAdminStore, MongoAuthorizationServicesStore, MongoAuthorizationStore,
    MongoInvitationStore, MongoKeycloakImporter, MongoKeycloakStore, MongoMfaStore,
    MongoOAuthClientStore, MongoOidcStore, MongoOrganizationStore, MongoRefreshTokenStore,
    MongoSessionStore, MongoWebAuthnStore,
};
use hekatekey_mongodb::{work, Db};
use serde_json::{json, Value};
use tokio::task::JoinHandle;
use uuid::Uuid;

use crate::broker::oidc;
use crate::support::{migrated, Sent, TestDb};

const TEST_TOTP_SEED: &str = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP";

fn plan_with(realm: &Value, options: &ImportOptions) -> ImportPlan {
    let export = parse_realm_export(realm.to_string().as_bytes()).unwrap();
    let plan = plan_import(&export, options, &mut || "generated-secret".to_string());
    assert!(!plan.is_blocked(), "{:#?}", plan.findings);
    plan
}

fn plan_of(realm: &Value) -> ImportPlan {
    plan_with(realm, &ImportOptions::default())
}

fn policy() -> RegistrationPolicy {
    let mut policy = RegistrationPolicy::default();
    policy.known_scopes.push("openid".to_string());
    policy
}

fn plain() -> ImportRun {
    ImportRun::new(TotpSeeds::AsTheyCame)
}

fn new_realm(org_id: Uuid) -> ImportRun {
    let mut run = plain();
    run.new_realm = Some(NewRealm {
        org_id,
        created_by: None,
        settings: json!({}),
        mail_server: None,
        tokens_not_before: None,
        enabled: true,
        document: json!({}),
    });
    run
}

fn partial(org_id: Uuid, replaced: Replaced) -> ImportRun {
    let mut run = plain();
    run.partial = Some(PartialRun {
        org_id,
        actor: None,
        limited: false,
        operator: true,
        replaced,
    });
    run
}

async fn import(db: &Db, plan: &ImportPlan, run: &ImportRun) -> ImportSummary {
    let policy = policy();
    let importer = MongoKeycloakImporter::new(db.clone());
    let summary = importer.import(plan, &policy, run).await.unwrap();
    assert!(!summary.refused, "{:#?}", summary.findings);
    summary
}

/// A realm whose users are `users`, with a role and a group that each has.
fn realm(name: &str, users: std::ops::Range<usize>) -> Value {
    let users: Vec<Value> = users
        .map(|n| {
            json!({
                "id": format!("00000000-0000-4000-8000-{n:012}"),
                "username": format!("user{n}"),
                "email": format!("user{n}@{name}.test"),
                "enabled": true,
                "realmRoles": ["reader"],
                "groups": ["/staff"],
            })
        })
        .collect();
    json!({
        "realm": name,
        "enabled": true,
        "roles": { "realm": [{ "name": "reader" }] },
        "groups": [{ "name": "staff", "path": "/staff" }],
        "clients": [{
            "clientId": "web",
            "enabled": true,
            "protocol": "openid-connect",
            "publicClient": false,
            "secret": "web-secret-123",
            "redirectUris": [format!("https://{name}.test/cb")],
        }],
        "users": users,
    })
}

fn bson_uuid(id: Uuid) -> Bson {
    bson::Uuid::from_bytes(*id.as_bytes()).into()
}

async fn count(db: &Db, collection: &str, filter: Document) -> u64 {
    let documents = db.collection::<Document>(collection);
    documents.count_documents(filter).await.unwrap()
}

/// How many documents each transaction wrote at most.
fn writes_by_transaction(sent: &Sent) -> Vec<usize> {
    let mut writes: HashMap<String, usize> = HashMap::new();
    for event in sent.lock().unwrap().iter() {
        let Ok(number) = event.command.get_i64("txnNumber") else {
            continue;
        };
        let session = event.command.get_document("lsid").unwrap();
        let of = |name: &str| event.command.get_array(name).unwrap();
        let count = match event.command_name.as_str() {
            "insert" => of("documents").len(),
            "update" => of("updates").len(),
            "delete" => {
                let filter = of("deletes")[0].as_document().unwrap();
                let filter = filter.get_document("q").unwrap();
                let ids = filter.get_document("_id").ok();
                ids.map_or(1, |ids| ids.get_array("$in").unwrap().len())
            }
            _ => continue,
        };
        *writes.entry(format!("{session}{number}")).or_default() += count;
    }
    writes.into_values().collect()
}

fn commits(sent: &Sent) -> usize {
    let sent = sent.lock().unwrap();
    let commits = sent
        .iter()
        .filter(|e| e.command_name == "commitTransaction");
    commits.count()
}

/// Until `importing` has sent `wanted` commits, which is before it ends.
async fn wait_for_commits(sent: &Sent, wanted: usize, importing: &JoinHandle<ImportSummary>) {
    while commits(sent) < wanted {
        assert!(!importing.is_finished(), "it ended in fewer transactions");
        tokio::time::sleep(std::time::Duration::from_millis(1)).await;
    }
}

fn assert_bounded(sent: &Sent, at_least: usize) {
    let writes = writes_by_transaction(sent);
    let total: usize = writes.iter().sum();
    let largest = writes.iter().max().copied().unwrap_or_default();
    assert!(total >= at_least, "{total} writes");
    assert!(largest <= 400, "{largest} writes in a transaction");
}

/// Nothing is left but what every database has, locks, and what says for a
/// while that a client was deleted.
async fn assert_nothing_left(db: &Db) {
    for collection in db.database().list_collection_names().await.unwrap() {
        if [
            "locks",
            "schema",
            "leases",
            "deployment",
            "settings",
            "ephemeral",
        ]
        .contains(&&*collection)
        {
            continue;
        }
        let left = db.collection::<Document>(&collection);
        let left = left.find_one(doc! {}).await.unwrap();
        assert!(left.is_none(), "{collection}: {left:?}");
    }
}

#[tokio::test]
async fn a_realm_larger_than_a_transaction_is_imported_whole() {
    let Some(test) = migrated().await else { return };
    let org_id = Uuid::now_v7();
    let plan = plan_of(&realm("large", 0..150));

    // A dry run counts the same, and writes nothing.
    let mut dry = new_realm(org_id);
    dry.dry_run = true;
    test.sent.lock().unwrap().clear();
    let told = import(&test.db, &plan, &dry).await;
    assert_eq!(told.users_created, 150);
    let writes = ["insert", "update", "delete", "findAndModify"];
    let sent = std::mem::take(&mut *test.sent.lock().unwrap());
    assert!(sent.iter().all(|e| !writes.contains(&&*e.command_name)));

    let summary = import(&test.db, &plan, &new_realm(org_id)).await;
    assert_bounded(&test.sent, 1000);
    assert_eq!(summary.users_created, 150);
    let of_org = doc! { "org_id": bson_uuid(org_id) };
    for collection in ["memberships", "scim_users", "group_members"] {
        assert_eq!(count(&test.db, collection, of_org.clone()).await, 150);
    }
    assert_eq!(count(&test.db, "work", doc! {}).await, 0);
    let last = Uuid::parse_str("00000000-0000-4000-8000-000000000149").unwrap();
    let kc = MongoKeycloakStore::new(test.db.clone());
    let roles = kc.role_claims(org_id, last).await.unwrap();
    assert_eq!(roles.realm, ["reader"]);
    test.drop().await;
}

#[tokio::test]
async fn an_import_that_fails_midway_leaves_nothing() {
    let Some(test) = migrated().await else { return };
    let org_id = Uuid::now_v7();
    let plan = plan_of(&realm("midway", 0..150));
    let policy = policy();
    let importer = MongoKeycloakImporter::new(test.db.clone());

    // In the second transaction: the first inserts into a dozen collections.
    let broken = doc! { "failCommands": ["insert"], "errorCode": 8000 };
    for skipped in [20, 25] {
        let fault = test.fail_after(skipped, broken.clone()).await;
        test.sent.lock().unwrap().clear();
        let failed = importer.import(&plan, &policy, &new_realm(org_id)).await;
        assert!(failed.is_err());
        assert!(
            commits(&test.sent) > 0,
            "the first transaction was committed"
        );
        fault.clear().await;
        assert_nothing_left(&test.db).await;
    }

    // Its name, its emails and its ids are free at once.
    let summary = import(&test.db, &plan, &new_realm(org_id)).await;
    assert_eq!(summary.users_created, 150);
    assert!(summary
        .findings
        .iter()
        .all(|f| f.severity == Severity::Info));
    test.drop().await;
}

/// An instance that ends in the middle deletes nothing: what it left cannot be
/// used, and another instance deletes it.
#[tokio::test]
async fn an_import_that_is_cut_off_is_never_seen_and_is_deleted_later() {
    let Some(test) = migrated().await else { return };
    let orgs = MongoOrganizationStore::new(test.db.clone());
    let oidc = MongoOidcStore::new(test.db.clone());
    // She was there before, and only joined.
    let known = Uuid::now_v7();
    let email = "user1@cut.test";
    orgs.upsert_user(known, Some(email), None).await.unwrap();

    let mut wanted = realm("cut", 0..400);
    wanted["clients"][0]["fullScopeAllowed"] = false.into();
    wanted["scopeMappings"] = json!([{ "client": "web", "roles": ["reader"] }]);
    let plan = plan_of(&wanted);
    let (db, sent) = test.instance_named("cut-off").await;
    let of_import = plan.clone();
    let importing = tokio::spawn(async move { import(&db, &of_import, &plain()).await });
    wait_for_commits(&sent, 3, &importing).await;
    importing.abort();
    assert!(importing.await.unwrap_err().is_cancelled());

    for collection in ["users", "protocol_mappers"] {
        assert!(count(&test.db, collection, doc! {}).await > 1);
    }
    assert_eq!(count(&test.db, "scope_mappings", doc! {}).await, 1);
    assert_eq!(count(&test.db, "organizations", doc! {}).await, 0);
    assert!(oidc.organization_by_slug("cut").await.unwrap().is_none());
    assert_eq!(count(&test.db, "work", doc! { "kind": "import" }).await, 1);

    let later = Utc::now() + Duration::minutes(15);
    assert_eq!(work::finish_due(&test.db, later).await.unwrap(), 1);
    assert_eq!(orgs.get_user_by_email(email).await.unwrap().user_id, known);
    // Only she is left, and her email.
    for collection in ["users", "unique"] {
        let left = test.db.collection::<Document>(collection);
        assert_eq!(left.delete_many(doc! {}).await.unwrap().deleted_count, 1);
    }
    assert_nothing_left(&test.db).await;
    assert_eq!(import(&test.db, &plan, &plain()).await.users_created, 400);
    test.drop().await;
}

#[tokio::test]
async fn a_large_realm_is_imported_again_in_place() {
    let Some(test) = migrated().await else { return };
    let mut wanted = realm("again", 0..150);
    let first = import(&test.db, &plan_of(&wanted), &plain()).await;
    let id_of = |n: usize| Uuid::parse_str(&format!("00000000-0000-4000-8000-{n:012}")).unwrap();
    let admin = MongoAdminStore::new(test.db.clone());

    for user in wanted["users"].as_array_mut().unwrap() {
        user["firstName"] = "Renamed".into();
    }
    wanted["users"][7]["enabled"] = false.into();
    test.sent.lock().unwrap().clear();
    let before = Utc::now();
    let again = import(&test.db, &plan_of(&wanted), &plain()).await;
    assert_bounded(&test.sent, 600);
    assert_eq!((again.org_id, again.users_updated), (first.org_id, 150));
    let renamed = doc! { "document": { "$regex": "Renamed" } };
    assert_eq!(count(&test.db, "scim_users", renamed).await, 150);

    // Whom it disables is signed out from when it was written.
    let state = admin.access_state(Some(id_of(7)), first.org_id).await;
    let state = state.unwrap();
    assert!(state.membership_suspended_at.is_some());
    assert!(state.account_sign_ins_since.is_some_and(|at| at >= before));
    let state = admin.access_state(Some(id_of(8)), first.org_id).await;
    assert!(state.unwrap().account_sign_ins_since.is_none());
    test.drop().await;
}

/// Each change of the organization makes the rest of the import be planned
/// again.
#[tokio::test]
async fn an_import_goes_on_when_the_realm_changes_meanwhile() {
    let Some(test) = migrated().await else { return };
    let wanted = realm("busy", 0..150);
    let first = import(&test.db, &plan_of(&wanted), &plain()).await;
    let more = plan_of(&realm("busy", 0..300));
    let (db, sent) = test.instance_named("busy-import").await;
    let importing = tokio::spawn(async move { import(&db, &more, &plain()).await });
    wait_for_commits(&sent, 1, &importing).await;
    let orgs = MongoOrganizationStore::new(test.db.clone());
    let guest = Uuid::now_v7();
    orgs.upsert_user(guest, Some("guest@else.test"), None)
        .await
        .unwrap();
    let joined = orgs.add_member(first.org_id, guest, Role::Member, MemberStatus::Active);
    joined.await.unwrap();
    let summary = importing.await.unwrap();
    assert_eq!((summary.users_created, summary.users_updated), (150, 150));
    let of_org = doc! { "org_id": bson_uuid(first.org_id) };
    assert_eq!(count(&test.db, "memberships", of_org).await, 301);
    test.drop().await;
}

fn with_owner_role(role: Role) -> ImportOptions {
    ImportOptions {
        role_map: BTreeMap::from([("reader".to_string(), role)]),
        ..ImportOptions::default()
    }
}

#[tokio::test]
async fn an_import_never_takes_the_last_owner() {
    let Some(test) = migrated().await else { return };
    let mut wanted = realm("owned", 0..2);
    let owned = plan_with(&wanted, &with_owner_role(Role::Owner));
    let org_id = import(&test.db, &owned, &plain()).await.org_id;
    let owners = doc! { "org_id": bson_uuid(org_id), "role": "owner" };
    assert_eq!(count(&test.db, "memberships", owners.clone()).await, 2);

    let kept = import(&test.db, &plan_of(&wanted), &plain()).await;
    let said = |f: &str| f.contains("owners stay owners");
    assert!(kept.findings.iter().any(|f| said(&f.message)));
    assert_eq!(count(&test.db, "memberships", owners.clone()).await, 2);

    // All of them disabled: refused, and nothing is written.
    for user in wanted["users"].as_array_mut().unwrap() {
        user["enabled"] = false.into();
        user["firstName"] = "Renamed".into();
    }
    let policy = policy();
    let importer = MongoKeycloakImporter::new(test.db.clone());
    let refused = importer.import(&plan_of(&wanted), &policy, &plain()).await;
    assert_eq!(refused.unwrap_err().status_code(), 400);
    let renamed = doc! { "document": { "$regex": "Renamed" } };
    assert_eq!(count(&test.db, "scim_users", renamed).await, 0);

    // With another owner, it does as its map says.
    let orgs = MongoOrganizationStore::new(test.db.clone());
    let another = Uuid::now_v7();
    orgs.upsert_user(another, Some("another@else.test"), None)
        .await
        .unwrap();
    let added = orgs.add_member(org_id, another, Role::Owner, MemberStatus::Active);
    added.await.unwrap();
    import(&test.db, &plan_of(&realm("owned", 0..2)), &plain()).await;
    assert_eq!(count(&test.db, "memberships", owners).await, 1);
    test.drop().await;
}

#[tokio::test]
async fn an_imported_totp_user_signs_in_with_a_code() {
    let Some(test) = migrated().await else { return };
    let wanted = realm("codes", 0..1);
    let id = Uuid::parse_str(wanted["users"][0]["id"].as_str().unwrap()).unwrap();
    let mut plan = plan_of(&wanted);
    plan.users[0].totp_secret_base32 = Some(TEST_TOTP_SEED.to_string().into());
    let keeper = Arc::new(TotpSeedKeeper::default());
    keeper.install_key(&[0x42; 32]);
    let sealed = ImportRun::new(TotpSeeds::Sealed(keeper));
    import(&test.db, &plan, &sealed).await;

    let mfa = MongoMfaStore::new(test.db.clone());
    mfa.install_seed_key(&[0x42; 32]);
    let code = generate_current_totp_code(TEST_TOTP_SEED, Utc::now()).unwrap();
    assert!(mfa.verify_totp_code(id, &code).await.unwrap());
    assert!(!mfa.verify_totp_code(id, &code).await.unwrap(), "only once");

    // As an earlier version stored it.
    let unset = doc! { "$set": { "last_accepted_counter": null } };
    let stored = test.db.collection::<Document>("mfa");
    stored.update_one(doc! {}, unset).await.unwrap();
    assert!(mfa.verify_totp_code(id, &code).await.unwrap());
    assert!(!mfa.verify_totp_code(id, &code).await.unwrap(), "only once");
    test.drop().await;
}

/// A document of `collection` for each of `n`, as if they had come one by one.
async fn fill(test: &TestDb, collection: &str, n: usize, fields: Document) {
    let documents = (0..n).map(|at| {
        let mut document = doc! { "_id": format!("{collection}-{at}") };
        document.extend(fields.clone());
        document
    });
    let into = test.db.collection::<Document>(collection);
    into.insert_many(documents).await.unwrap();
}

#[tokio::test]
async fn a_replaced_client_keeps_nothing_of_the_old_one() {
    let Some(test) = migrated().await else { return };
    let org_id = Uuid::now_v7();
    let wanted = realm("replace", 0..1);
    let plan = plan_of(&wanted);
    import(&test.db, &plan, &new_realm(org_id)).await;
    let client_id = plan.clients[0].client_id.clone();
    let user_id = Uuid::parse_str(wanted["users"][0]["id"].as_str().unwrap()).unwrap();

    let of_client = doc! {
        "client_id": &client_id,
        "org_id": bson_uuid(org_id),
        "consumed_at": null,
    };
    // More than a transaction can delete.
    fill(&test, "consents", 450, of_client.clone()).await;
    fill(&test, "authorization_codes", 2, of_client.clone()).await;
    fill(&test, "pushed_requests", 2, of_client.clone()).await;
    let access = MongoAdminStore::new(test.db.clone());
    let access = access.access_state(Some(user_id), org_id).await.unwrap();
    let sessions = MongoSessionStore::new(test.db.clone());
    let session = NewSession {
        session_id: Uuid::new_v4(),
        user_id,
        org_id,
        limits: SessionLimits::lasting(Duration::hours(1)),
        ip_address: None,
        user_agent: None,
        proof: Proof {
            began_at: access.read_at,
            password: None,
            own_event: None,
        },
    };
    let session = sessions.create_session(session).await.unwrap().unwrap();
    let refresh = MongoRefreshTokenStore::new(test.db.clone());
    let family = NewRefreshFamily {
        org_id,
        user_id,
        session_id: session.session_id,
        scopes: ScopeSet::parse(&["read"]).unwrap(),
        absolute_expires_at: Utc::now() + Duration::days(7),
        client_id: client_id.clone(),
        offline: true,
        context: None,
    };
    let expires = Utc::now() + Duration::days(1);
    let hash = hash_refresh_token("old");
    let family = refresh.create_family(family, &hash, expires).await.unwrap();

    // Issued as one is, not only as this test would store it.
    let authorization = MongoAuthorizationStore::new(test.db.clone());
    let at = Utc::now();
    let code = AuthorizationCode {
        code_hash: "in-flight".to_string(),
        client_id: client_id.clone(),
        redirect_uri: None,
        effective_redirect_uri: "https://replace.test/cb".to_string(),
        user_id,
        org_id,
        session_id: session.session_id,
        scopes: Vec::new(),
        resources: Vec::new(),
        code_challenge: None,
        code_challenge_method: None,
        nonce: None,
        auth_time: at,
        acr: None,
        amr: Vec::new(),
        claims: None,
        openid: true,
        offline_access: false,
        dpop_jkt: None,
        authorization_details: None,
        additional_params: Default::default(),
        created_at: at,
        expires_at: at + Duration::minutes(5),
        consumed_at: None,
    };
    authorization.create_code(&code).await.unwrap();

    let replaced = Replaced {
        clients: vec![client_id.clone()],
        ..Replaced::default()
    };
    let only_client = json!({ "realm": "replace", "clients": wanted["clients"] });
    let again = plan_of(&only_client);
    test.sent.lock().unwrap().clear();
    let summary = import(&test.db, &again, &partial(org_id, replaced)).await;
    assert_bounded(&test.sent, 1);
    assert_eq!(summary.clients_created, 1);
    for collection in ["consents", "authorization_codes", "pushed_requests"] {
        assert_eq!(
            count(&test.db, collection, doc! {}).await,
            0,
            "{collection}"
        );
    }
    let redeemed = authorization.redeem_code("in-flight", Utc::now()).await;
    assert!(matches!(redeemed.unwrap(), CodeRedemption::Unknown));
    let status = refresh.family_status(family.family_id).await.unwrap();
    assert!(status.unwrap().family.revoked_at.is_some());
    assert_eq!(
        count(&test.db, "oauth_clients", doc! { "_id": &client_id }).await,
        1
    );
    test.drop().await;
}

#[tokio::test]
async fn a_replaced_user_keeps_nothing_of_the_old_one() {
    let Some(test) = migrated().await else { return };
    let org_id = Uuid::now_v7();
    let wanted = realm("person", 0..2);
    import(&test.db, &plan_of(&wanted), &new_realm(org_id)).await;
    let user_id = Uuid::parse_str(wanted["users"][0]["id"].as_str().unwrap()).unwrap();
    let webauthn = MongoWebAuthnStore::new(test.db.clone());
    let passkey = NewWebAuthnCredential {
        account_id: user_id,
        credential_id: vec![1, 2, 3],
        public_key_cose: vec![4],
        algorithm: CoseAlgorithm::EdDsa,
        sign_count: 0,
        transports: Vec::new(),
        label: String::new(),
        passwordless: true,
        backup_eligible: false,
        backup_state: false,
    };
    webauthn.create_credential(passkey.clone()).await.unwrap();
    let invitations = MongoInvitationStore::new(test.db.clone());
    let ttl = Duration::days(1);
    let invited = invitations.create_invitation(
        org_id,
        "new@person.test",
        Role::Member,
        user_id,
        "token",
        ttl,
    );
    invited.await.unwrap();
    let of_user = doc! { "user_id": bson_uuid(user_id), "org_id": bson_uuid(org_id) };
    fill(&test, "refresh_tokens", 450, of_user).await;

    let replaced = Replaced {
        users: vec![user_id],
        ..Replaced::default()
    };
    let only_user = json!({ "realm": "person", "users": [wanted["users"][0]] });
    test.sent.lock().unwrap().clear();
    import(&test.db, &plan_of(&only_user), &partial(org_id, replaced)).await;
    assert_bounded(&test.sent, 1);
    for collection in ["webauthn_credentials", "invitations", "refresh_tokens"] {
        assert_eq!(
            count(&test.db, collection, doc! {}).await,
            0,
            "{collection}"
        );
    }
    // The key can be registered again.
    webauthn.create_credential(passkey).await.unwrap();
    // Nothing was done to the other one.
    let other = Uuid::parse_str(wanted["users"][1]["id"].as_str().unwrap()).unwrap();
    let admin = MongoAdminStore::new(test.db.clone());
    let state = admin.access_state(Some(user_id), org_id).await.unwrap();
    assert!(state.account_sign_ins_since.is_some());
    let state = admin.access_state(Some(other), org_id).await.unwrap();
    assert!(state.account_sign_ins_since.is_none());
    test.drop().await;
}

#[tokio::test]
async fn replaced_saml_clients_providers_roles_and_groups_end_the_sign_ins_they_gave() {
    let Some(test) = migrated().await else { return };
    let org_id = Uuid::now_v7();
    let mut wanted = realm("parts", 0..3);
    wanted["users"][1]["realmRoles"] = json!([]);
    wanted["users"][1]["groups"] = json!([]);
    wanted["users"][2]["realmRoles"] = json!([]);
    wanted["users"][2]["groups"] = json!([]);
    wanted["clients"].as_array_mut().unwrap().push(json!({
        "clientId": "https://sp.parts.test",
        "protocol": "saml",
        "enabled": true,
        "adminUrl": "https://sp.parts.test/saml",
        "redirectUris": ["https://sp.parts.test/saml"],
        "attributes": {
            "saml_assertion_consumer_url_post": "https://sp.parts.test/saml",
            "saml.client.signature": "false",
        },
    }));
    let mut plan = plan_of(&wanted);
    assert_eq!(plan.saml_clients.len(), 1);
    plan.identity_providers.push(oidc(org_id, "hub"));
    import(&test.db, &plan, &new_realm(org_id)).await;
    let only = |collection: &'static str, filter: Document| {
        let documents = test.db.collection::<Document>(collection);
        async move { documents.find_one(filter).await.unwrap().unwrap() }
    };
    let id_in = |document: &Document| {
        let Some(Bson::Binary(id)) = document.get("_id") else {
            panic!("{document}");
        };
        Uuid::from_slice(&id.bytes).unwrap()
    };
    let provider = only("identity_providers", doc! {}).await;
    let user = |n: usize| Uuid::parse_str(wanted["users"][n]["id"].as_str().unwrap()).unwrap();
    let link = doc! {
        "org_id": bson_uuid(org_id),
        "user_id": bson_uuid(user(1)),
        "provider_id": bson_uuid(id_in(&provider)),
        "epoch": provider.get("epoch"),
    };
    fill(&test, "broker_federated_identities", 1, link).await;

    let replaced = Replaced {
        saml_clients: vec![id_in(&only("saml_service_providers", doc! {}).await)],
        roles: vec![id_in(
            &only("keycloak_roles", doc! { "name": "reader" }).await,
        )],
        groups: vec![id_in(&only("groups", doc! {}).await)],
        providers: vec![id_in(&provider)],
        ..Replaced::default()
    };
    let mut again = wanted.clone();
    again["users"] = json!([]);
    again["clients"].as_array_mut().unwrap().remove(0);
    let mut again = plan_of(&again);
    again.identity_providers.push(oidc(org_id, "hub"));
    import(&test.db, &again, &partial(org_id, replaced)).await;
    for collection in ["saml_service_providers", "groups", "identity_providers"] {
        assert_eq!(
            count(&test.db, collection, doc! {}).await,
            1,
            "{collection}"
        );
    }
    assert_eq!(
        count(&test.db, "broker_federated_identities", doc! {}).await,
        0
    );
    let admin = MongoAdminStore::new(test.db.clone());
    for (n, ended) in [(0, true), (1, true), (2, false)] {
        let state = admin.access_state(Some(user(n)), org_id).await.unwrap();
        assert_eq!(state.sign_ins_since.is_some(), ended, "user {n}");
    }
    test.drop().await;
}

#[tokio::test]
async fn a_client_called_like_the_id_of_another_does_not_replace_it() {
    let Some(test) = migrated().await else { return };
    let orgs = MongoOrganizationStore::new(test.db.clone());
    let oidc = MongoOidcStore::new(test.db.clone());
    let clients = MongoOAuthClientStore::new(test.db.clone());
    let org_id = orgs.create_organization("Names").await.unwrap().org_id;
    oidc.set_organization_slug(org_id, Some("names"))
        .await
        .unwrap();
    let plan = plan_of(&realm("names", 0..0));
    let theirs = NewOAuthClient {
        client_id: "web".to_string(),
        org_id,
        metadata: plan.clients[0].metadata.clone(),
        source: ClientSource::Admin,
        secret_hash: None,
        sealed_secret: None,
        secret_expires_at: None,
        registration_token_hash: None,
        created_by: None,
    };
    clients.create(theirs).await.unwrap();
    let read = || async {
        let stored = test.db.collection::<Document>("oauth_clients");
        stored
            .find_one(doc! { "_id": "web" })
            .await
            .unwrap()
            .unwrap()
    };
    let before = read().await;
    let policy = policy();
    let importer = MongoKeycloakImporter::new(test.db.clone());
    // The name is taken, and it says so.
    let refused = importer.import(&plan, &policy, &plain()).await.unwrap_err();
    assert!((400..500).contains(&refused.status_code()), "{refused}");
    assert_eq!(read().await, before);
    test.drop().await;
}

#[tokio::test]
async fn two_realms_with_the_same_names_do_not_meet() {
    let Some(test) = migrated().await else { return };
    let mut one = realm("one", 0..2);
    let mut two = realm("two", 0..2);
    for (realm, first_name) in [(&mut one, "Of one"), (&mut two, "Of two")] {
        for user in realm["users"].as_array_mut().unwrap() {
            user["firstName"] = first_name.into();
        }
    }
    let first = import(&test.db, &plan_of(&one), &plain()).await;
    let second = import(&test.db, &plan_of(&two), &plain()).await;
    assert_ne!(first.org_id, second.org_id);
    assert_eq!((second.users_created, second.clients_created), (2, 1));
    // The ids were taken by the first realm.
    let renumbered = second
        .findings
        .iter()
        .filter(|f| f.message.contains("new one was given"));
    assert_eq!(renumbered.count(), 2);

    two["clients"][0]["redirectUris"] = json!(["https://moved.test/cb"]);
    import(&test.db, &plan_of(&two), &plain()).await;
    let of = |org_id: Uuid| doc! { "org_id": bson_uuid(org_id) };
    for (org_id, theirs) in [(first.org_id, "Of one"), (second.org_id, "Of two")] {
        let mut named = of(org_id);
        named.insert("document", doc! { "$regex": theirs });
        assert_eq!(count(&test.db, "scim_users", named).await, 2);
    }
    let mut moved = of(first.org_id);
    moved.insert("metadata", doc! { "$regex": "moved" });
    assert_eq!(count(&test.db, "oauth_clients", moved).await, 0);

    // One that joins from another realm keeps its account as it is.
    let mut joins = realm("two", 0..0);
    joins["users"] = json!([{ "username": "guest", "email": "user0@one.test", "enabled": false }]);
    let joined = import(&test.db, &plan_of(&joins), &plain()).await;
    assert_eq!(joined.users_linked, 1);
    let admin = MongoAdminStore::new(test.db.clone());
    let guest = Uuid::parse_str(one["users"][0]["id"].as_str().unwrap()).unwrap();
    let state = admin.access_state(Some(guest), first.org_id).await.unwrap();
    assert!(state.membership_suspended_at.is_none());
    assert!(state.account_sign_ins_since.is_none());
    test.drop().await;
}

fn with_authorization(name: &str, resources: usize, users: Value) -> Value {
    let mut realm = realm(name, 0..2);
    let resources: Vec<Value> = (0..resources)
        .map(|n| json!({ "name": format!("Book {n}"), "scopes": [{ "name": "read" }] }))
        .collect();
    let client = &mut realm["clients"][0];
    client["serviceAccountsEnabled"] = true.into();
    client["authorizationServicesEnabled"] = true.into();
    client["authorizationSettings"] = json!({
        "policyEnforcementMode": "ENFORCING",
        "decisionStrategy": "UNANIMOUS",
        "scopes": [{ "name": "read" }],
        "resources": resources,
        "policies": [{ "name": "who", "type": "user", "config": { "users": users.to_string() } }],
    });
    realm
}

#[tokio::test]
async fn large_authorization_settings_are_replaced_at_once() {
    let Some(test) = migrated().await else { return };
    let store = MongoAuthorizationServicesStore::new(test.db.clone());
    let small = plan_of(&with_authorization("books", 2, json!(["user0"])));
    import(&test.db, &small, &plain()).await;
    let client_id = small.clients[0].client_id.clone();
    let revision = || async { store.settings(&client_id).await.unwrap().unwrap().revision };
    let first = revision().await;

    // A dry run takes no revision.
    let counter = || {
        count(
            &test.db,
            "deployment",
            doc! { "_id": "authz_revisions", "seq": first },
        )
    };
    let large = plan_of(&with_authorization("books", 900, json!(["user0", "user1"])));
    let mut dry = plain();
    dry.dry_run = true;
    import(&test.db, &large, &dry).await;
    assert_eq!(counter().await, 1);

    test.sent.lock().unwrap().clear();
    import(&test.db, &large, &plain()).await;
    assert_bounded(&test.sent, 900);
    let second = revision().await;
    assert!(second > first);
    let snapshot = store.settings(&client_id).await.unwrap().unwrap();
    assert_eq!((snapshot.scopes.len(), snapshot.policies.len()), (1, 1));
    // Nothing of the old generation is left, nor of the new one twice.
    assert_eq!(count(&test.db, "authz_resources", doc! {}).await, 900);

    // Whom nobody knows: none of them, and those there stay.
    let unknown = plan_of(&with_authorization("books", 3, json!(["nobody"])));
    let told = import(&test.db, &unknown, &plain()).await;
    let said = |f: &str| f.contains("none of its authorization settings");
    assert!(
        told.findings.iter().any(|f| said(&f.message)),
        "{:?}",
        told.findings
    );
    assert_eq!(revision().await, second);
    assert_eq!(count(&test.db, "authz_resources", doc! {}).await, 900);
    test.drop().await;
}

/// The server and its settings are seen together or not at all.
#[tokio::test]
async fn large_authorization_settings_that_fail_midway_change_nothing() {
    let Some(test) = migrated().await else { return };
    let store = MongoAuthorizationServicesStore::new(test.db.clone());
    let small = plan_of(&with_authorization("shelf", 2, json!(["user0"])));
    import(&test.db, &small, &plain()).await;
    let client_id = small.clients[0].client_id.clone();
    let before = store.settings(&client_id).await.unwrap().unwrap();

    let large = plan_of(&with_authorization("shelf", 900, json!(["user0"])));
    let importer = MongoKeycloakImporter::new(test.db.clone());
    let policy = policy();
    let fault = test.fail_after(4, doc! { "failCommands": ["insert"], "errorCode": 8000 });
    let fault = fault.await;
    let failed = importer.import(&large, &policy, &plain()).await;
    fault.clear().await;
    assert!(failed.is_err());
    let after = store.settings(&client_id).await.unwrap().unwrap();
    assert_eq!(after.revision, before.revision);
    let later = Utc::now() + Duration::minutes(15);
    work::finish_due(&test.db, later).await.unwrap();
    assert_eq!(count(&test.db, "authz_resources", doc! {}).await, 2);
    test.drop().await;
}

/// Two clients and two client scopes, as a realm has them `before` an import
/// and after it, and so much besides that no two of the steps in which they
/// are written share a transaction.
fn restricting(name: &str, before: bool) -> Value {
    let mapper = |name: &str| {
        json!({
            "name": name, "protocol": "openid-connect",
            "protocolMapper": "oidc-hardcoded-claim-mapper",
            "config": { "claim.name": name, "claim.value": "x", "jsonType.label": "String" }
        })
    };
    let scope = |name: String, mappers: Vec<Value>| json!({ "name": name, "protocol": "openid-connect", "protocolMappers": mappers });
    let client = |name: String, full: bool, scopes: Value, mappers: Vec<Value>| {
        json!({
            "clientId": name, "enabled": true, "publicClient": true,
            "protocol": "openid-connect", "redirectUris": ["https://app.example.com/cb"],
            "fullScopeAllowed": full, "defaultClientScopes": scopes,
            "optionalClientScopes": [], "protocolMappers": mappers,
        })
    };
    let age = if before { "old" } else { "new" };
    // Both roles are there before; only who may show them changes.
    let mut roles = vec![
        json!({ "name": "old" }),
        json!({ "name": "new" }),
        json!({ "name": "both" }),
        json!({ "name": "wide", "composite": true, "composites": { "realm": [age] } }),
    ];
    let mut scopes = vec![
        scope("gate".into(), vec![mapper(age)]),
        scope("side".into(), vec![mapper(age)]),
    ];
    let linked = if before { "side" } else { "gate" };
    let mut clients = vec![
        client("web".into(), before, json!([linked]), vec![mapper(age)]),
        client("narrow".into(), false, json!([linked]), vec![mapper(age)]),
    ];
    if !before {
        roles.extend((0..200).map(|n| json!({ "name": format!("role{n}") })));
        let mappers = || (0..5).map(|n| mapper(&format!("m{n}"))).collect::<Vec<_>>();
        scopes.extend((0..70).map(|n| scope(format!("scope{n}"), mappers())));
        clients.extend((0..100).map(|n| client(format!("client{n}"), true, json!([]), mappers())));
    }
    json!({
        "realm": name,
        "enabled": true,
        "roles": { "realm": roles },
        "clientScopes": scopes,
        "clients": clients,
        "scopeMappings": [
            { "client": "web", "roles": [age, "both"] },
            { "client": "narrow", "roles": [age, "both"] },
            { "clientScope": "gate", "roles": [age] },
            // What only the clients that lose it are not to have.
            { "clientScope": "side", "roles": if before { json!(["both"]) } else { json!(["wide", "both"]) } },
        ],
    })
}

/// What the tokens of a client may show: each role, and each mapper with who
/// it is for. `None` is every role.
#[derive(Clone, Debug, PartialEq)]
struct Shown {
    roles: Option<BTreeSet<String>>,
    mappers: BTreeSet<String>,
}

impl Shown {
    async fn by(kc: &MongoKeycloakStore, org_id: Uuid, name: &str) -> Self {
        let id = kc.hekatekey_client_id(org_id, name).await.unwrap().unwrap();
        let found = kc.token_configuration(org_id, &id).await.unwrap();
        let names = |roles: &[RoleName]| -> BTreeSet<String> {
            roles.iter().map(|role| role.name.clone()).collect()
        };
        let mut roles = names(&found.roles);
        let mut mappers: BTreeSet<String> = found.mappers.iter().map(|m| m.name.clone()).collect();
        for scope in &found.scopes {
            let of_scope = names(&scope.roles);
            let for_whom = format!("{of_scope:?}");
            let named = scope.mappers.iter();
            mappers.extend(named.map(|m| format!("{}/{} for {for_whom}", scope.name, m.name)));
            roles.extend(of_scope);
        }
        Shown {
            roles: found.restricted.then_some(roles),
            mappers,
        }
    }

    fn is_within(&self, other: &Shown) -> bool {
        let roles = match (&self.roles, &other.roles) {
            (_, None) => true,
            (None, Some(_)) => false,
            (Some(own), Some(other)) => own.is_subset(other),
        };
        roles && self.mappers.is_subset(&other.mappers)
    }
}

/// Wherever an import stops, a client shows no more than it did before or than
/// the export lets it; and the next import does the rest.
#[tokio::test]
async fn an_import_cut_off_anywhere_leaves_no_client_with_more() {
    let Some(test) = migrated().await else { return };
    let kc = MongoKeycloakStore::new(test.db.clone());
    let importer = MongoKeycloakImporter::new(test.db.clone());
    let policy = policy();
    let mut cuts = 0;
    loop {
        let name = format!("cut{cuts}");
        let first = import(&test.db, &plan_of(&restricting(&name, true)), &plain()).await;
        let org_id = first.org_id;
        let clients = ["web", "narrow"];
        let mut before = Vec::new();
        for client in clients {
            before.push(Shown::by(&kc, org_id, client).await);
        }
        assert_eq!(before[0].roles, None);

        let plan = plan_of(&restricting(&name, false));
        let broken = doc! { "failCommands": ["commitTransaction"], "errorCode": 8000 };
        let fault = test.fail_after(cuts, broken).await;
        let cut_off = importer.import(&plan, &policy, &plain()).await.is_err();
        fault.clear().await;
        let mut left = Vec::new();
        for client in clients {
            left.push(Shown::by(&kc, org_id, client).await);
        }
        import(&test.db, &plan, &plain()).await;
        for ((client, before), left) in clients.iter().zip(before).zip(left) {
            let after = Shown::by(&kc, org_id, client).await;
            let roles = ["both", "new"].map(str::to_string);
            assert_eq!(after.roles, Some(BTreeSet::from(roles)), "{client}");
            assert!(
                left.is_within(&before) || left.is_within(&after),
                "{client} after {cuts} commits: {left:#?}\nbefore: {before:#?}\nafter: {after:#?}"
            );
        }
        if !cut_off {
            break;
        }
        cuts += 1;
    }
    assert!(cuts >= 5, "{cuts} transactions");
    test.drop().await;
}
