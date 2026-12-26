//! SAML without sessions. The storage contract takes a whole `SamlStorage`,
//! which comes with them; these are also what it cannot see.

use chrono::{DateTime, Duration, SubsecRound, Utc};
use futures_util::future::join_all;
use hekatekey_identity::keycloak_admin_roles::{BROKER, REALM_MANAGEMENT};
use hekatekey_identity::oauth_client::{
    ClientMetadata, ClientSource, NewOAuthClient, OAuthClientStore,
};
use hekatekey_identity::org_store::OrganizationStore;
use hekatekey_identity::role::{MemberStatus, Role};
use hekatekey_identity::saml::keys::NewSamlSigningKey;
use hekatekey_identity::saml::models::{
    MetadataUpdate, NewSamlIdentityProvider, NewSamlServiceProvider, SamlAuthRequestRecord,
    SamlClientSettings, SamlProviderSettings, SamlServiceProvider, UpdateSamlIdentityProvider,
    UpdateSamlServiceProvider,
};
use hekatekey_identity::saml::store::{
    KeyStepOutcome, SamlNameIdStore, SamlProviderStore, SamlRequestStore, SamlServiceProviderStore,
    SamlSigningKeyStore,
};
use hekatekey_identity::saml::{NAMEID_FORMAT_EMAIL, NAMEID_FORMAT_PERSISTENT};
use hekatekey_identity::signing_key::SealedPrivateKey;
use hekatekey_mongodb::bson::{doc, Document};
use hekatekey_mongodb::store::*;
use hekatekey_mongodb::{work, Db};
use serde_json::json;
use uuid::Uuid;

use crate::support::{migrated, TestDb};

struct World {
    test: TestDb,
    orgs: MongoOrganizationStore,
    clients: MongoOAuthClientStore,
    saml: MongoSamlStore,
}

async fn world() -> Option<World> {
    let test = migrated().await?;
    let db = || test.db.clone();
    Some(World {
        orgs: MongoOrganizationStore::new(db()),
        clients: MongoOAuthClientStore::new(db()),
        saml: MongoSamlStore::new(db()),
        test,
    })
}

impl World {
    async fn org(&self) -> Uuid {
        let org = self.orgs.create_organization("Acme").await.expect("org");
        org.org_id
    }

    async fn member(&self, org_id: Uuid, email: &str) -> Uuid {
        let id = Uuid::now_v7();
        let user = self.orgs.upsert_user(id, Some(email), None);
        user.await.expect("user");
        self.orgs
            .add_member(org_id, id, Role::Member, MemberStatus::Active)
            .await
            .expect("member");
        id
    }
}

fn now() -> DateTime<Utc> {
    Utc::now().trunc_subsecs(6)
}

fn oauth(org_id: Uuid, client_id: &str) -> NewOAuthClient {
    let metadata = json!({ "redirect_uris": ["https://app.test/cb"] });
    NewOAuthClient {
        client_id: client_id.into(),
        org_id,
        metadata: ClientMetadata::from_json(&metadata).expect("metadata"),
        source: ClientSource::Admin,
        secret_hash: None,
        sealed_secret: None,
        secret_expires_at: None,
        registration_token_hash: None,
        created_by: None,
    }
}

fn provider(org_id: Uuid, alias: &str) -> NewSamlIdentityProvider {
    NewSamlIdentityProvider {
        org_id,
        alias: alias.into(),
        display_name: "Acme SSO".into(),
        entity_id: "https://idp.test".into(),
        sso_url: "https://idp.test/sso".into(),
        x509_certs_pem: vec!["one".into()],
        name_id_format: NAMEID_FORMAT_EMAIL.into(),
        want_assertions_signed: true,
        enabled: true,
        jit_provisioning: false,
        settings: SamlProviderSettings::default(),
        metadata_valid_until: None,
        metadata_refresh_at: None,
        metadata_signed: false,
    }
}

fn service_provider(org_id: Uuid, entity_id: &str) -> NewSamlServiceProvider {
    NewSamlServiceProvider {
        org_id,
        entity_id: entity_id.into(),
        acs_url: "https://sp.test/acs".into(),
        slo_url: None,
        sp_x509_cert_pem: None,
        sign_response: true,
        sign_assertion: false,
        name_id_format: NAMEID_FORMAT_PERSISTENT.into(),
        enabled: true,
        settings: SamlClientSettings {
            idp_initiated_url_name: Some(format!("url-{entity_id}")),
            ..SamlClientSettings::default()
        },
    }
}

fn renamed(sp: &SamlServiceProvider, entity_id: &str) -> UpdateSamlServiceProvider {
    UpdateSamlServiceProvider {
        entity_id: entity_id.into(),
        acs_url: sp.acs_url.clone(),
        slo_url: None,
        sp_x509_cert_pem: None,
        sign_response: true,
        sign_assertion: false,
        name_id_format: sp.name_id_format.clone(),
        enabled: true,
        settings: sp.settings.clone(),
    }
}

fn key(kid: &str) -> NewSamlSigningKey {
    NewSamlSigningKey {
        kid: kid.into(),
        certificate_pem: format!("certificate of {kid}"),
        sealed_private: SealedPrivateKey {
            kek_id: "kek".into(),
            wrapped_dek: vec![1],
            dek_nonce: vec![2],
            ciphertext: kid.as_bytes().to_vec(),
            nonce: vec![3],
        },
        created_at: now(),
    }
}

async fn count(db: &Db, collection: &str) -> u64 {
    let documents = db.collection::<Document>(collection);
    documents.count_documents(doc! {}).await.expect("count")
}

#[tokio::test]
async fn a_name_is_one_clients_whatever_its_protocol() {
    let Some(w) = world().await else { return };
    let (org, other) = (w.org().await, w.org().await);
    let create = async |org, name: &str| {
        let new = service_provider(org, name);
        w.saml.create_service_provider(&new).await
    };
    w.clients.create(oauth(org, "web")).await.unwrap();
    for taken in ["web", BROKER, REALM_MANAGEMENT] {
        let refused = create(org, taken).await.unwrap_err();
        assert_eq!(refused.status_code(), 400, "{taken}");
    }
    create(other, "web").await.unwrap();
    // The name of an OAuth client finds no service provider.
    let find = async |name: &str| {
        let found = w.saml.get_service_provider_by_entity_id(org, name).await;
        found.unwrap().map(|sp| sp.id)
    };
    assert_eq!(find("web").await, None);

    let portal = create(org, "portal").await.unwrap();
    assert_eq!(find("portal").await, Some(portal.id));
    assert!(w.clients.create(oauth(org, "portal")).await.is_err());
    let update = async |name: &str| {
        let update = renamed(&portal, name);
        let updated = w.saml.update_service_provider(org, portal.id, &update);
        updated.await
    };
    assert_eq!(update("web").await.unwrap_err().status_code(), 400);
    assert_eq!(find("portal").await, Some(portal.id));

    // Renamed, it leaves its name to another, and so when it is deleted.
    update("renamed").await.unwrap().unwrap();
    assert_eq!(find("portal").await, None);
    assert_eq!(find("renamed").await, Some(portal.id));
    w.clients.create(oauth(org, "portal")).await.unwrap();
    let theirs = w.saml.delete_service_provider(other, portal.id);
    assert!(!theirs.await.unwrap());
    let deleted = w.saml.delete_service_provider(org, portal.id);
    assert!(deleted.await.unwrap());
    create(org, "renamed").await.unwrap();

    for n in 0..4 {
        let name = format!("race-{n}");
        let (one, two) = tokio::join!(create(org, &name), w.clients.create(oauth(org, &name)));
        assert!(one.is_ok() ^ two.is_ok(), "{name}");
    }
    w.test.drop().await;
}

#[tokio::test]
async fn an_alias_is_one_providers_whatever_its_case() {
    let Some(w) = world().await else { return };
    let (org, other) = (w.org().await, w.org().await);
    let new = provider(org, "Corp");
    let made = join_all((0..5).map(|_| w.saml.create_provider(&new))).await;
    let made: Vec<_> = made.into_iter().flatten().collect();
    assert_eq!(made.len(), 1);
    let taken = w.saml.create_provider(&provider(org, "cORP")).await;
    assert_eq!(taken.unwrap_err().status_code(), 400);
    w.saml
        .create_provider(&provider(other, "corp"))
        .await
        .unwrap();
    let nowhere = w
        .saml
        .create_provider(&provider(Uuid::now_v7(), "corp"))
        .await;
    assert!(nowhere.unwrap_err().is_not_found());

    // Another organization neither reads nor deletes it.
    let id = made[0].id;
    assert!(w.saml.get_provider(other, id).await.unwrap().is_none());
    assert!(!w.saml.delete_provider(other, id).await.unwrap());
    assert!(w.saml.delete_provider(org, id).await.unwrap());
    let found = w.saml.get_provider_by_alias(org, "corp").await.unwrap();
    assert!(found.is_none());
    w.saml
        .create_provider(&provider(org, "corp"))
        .await
        .unwrap();
    w.test.drop().await;
}

#[tokio::test]
async fn a_change_to_a_provider_is_not_written_over_another() {
    let Some(w) = world().await else { return };
    let (org, start) = (w.org().await, now());
    let at = |minutes| start + Duration::minutes(minutes);
    let mut new = provider(org, "corp");
    new.metadata_refresh_at = Some(at(10));
    let read = w.saml.create_provider(&new).await.unwrap();

    // Of several instances, one reads the metadata, and only when it is time.
    let claim = |when, next| w.saml.claim_metadata_refresh(read.id, when, next);
    assert!(!claim(at(9), at(15)).await.unwrap());
    let claimed = join_all((0..5).map(|_| claim(at(10), at(15)))).await;
    let claimed = claimed.into_iter().filter(|one| *one.as_ref().unwrap());
    assert_eq!(claimed.count(), 1);

    let metadata = |url: &str| MetadataUpdate {
        sso_url: url.into(),
        x509_certs_pem: vec!["two".into(), "three".into()],
        valid_until: Some(at(60)),
        refresh_at: at(30),
        signed: true,
    };
    let by_admin = UpdateSamlIdentityProvider {
        display_name: "Renamed".into(),
        entity_id: read.entity_id.clone(),
        sso_url: "https://idp.test/admin".into(),
        x509_certs_pem: read.x509_certs_pem.clone(),
        name_id_format: read.name_id_format.clone(),
        want_assertions_signed: true,
        enabled: false,
        jit_provisioning: false,
        settings: SamlProviderSettings::default(),
        metadata_valid_until: None,
        metadata_refresh_at: None,
        metadata_signed: false,
    };
    // Both read the same: one is written, and the other is told.
    let by_worker = metadata("https://idp.test/worker");
    let (admin, worker) = tokio::join!(
        w.saml.update_provider(&read, &by_admin),
        w.saml.update_metadata(&read, &by_worker),
    );
    let (admin, worker) = (admin.unwrap(), worker.unwrap());
    assert!(admin.is_some() ^ worker.is_some());
    let written = admin.or(worker).unwrap();
    assert!(written.updated_at > read.updated_at);
    let stored = w.saml.get_provider(org, read.id).await.unwrap();
    assert_eq!(stored.as_ref(), Some(&written));

    let last = metadata("https://idp.test/last");
    let last = w.saml.update_metadata(&written, &last).await;
    let last = last.unwrap().unwrap();
    assert_eq!(last.x509_certs_pem, ["two", "three"]);
    assert_eq!(last.metadata_valid_until, Some(at(60)));
    assert!(last.metadata_signed);
    assert_eq!(last.display_name, written.display_name);
    assert!(!claim(at(29), at(40)).await.unwrap());
    assert!(claim(at(30), at(40)).await.unwrap());
    w.test.drop().await;
}

#[tokio::test]
async fn a_name_in_the_url_is_one_clients() {
    let Some(w) = world().await else { return };
    let (org, other) = (w.org().await, w.org().await);
    let named = |org, entity_id: &str, url_name: Option<&str>| {
        let mut new = service_provider(org, entity_id);
        new.settings.idp_initiated_url_name = url_name.map(str::to_string);
        new
    };
    let new = named(org, "one", Some("sign-in"));
    let one = w.saml.create_service_provider(&new).await.unwrap();
    assert_eq!(one.settings, new.settings);
    let taken = named(org, "two", Some("sign-in"));
    let refused = w.saml.create_service_provider(&taken).await;
    assert_eq!(refused.unwrap_err().status_code(), 400);
    // Refused, it did not take its entity id either.
    for (org, entity_id, url_name) in [
        (org, "two", None),
        (org, "three", None),
        (other, "one", Some("sign-in")),
    ] {
        let new = named(org, entity_id, url_name);
        w.saml.create_service_provider(&new).await.unwrap();
    }

    let mut update = renamed(&one, "one");
    update.settings.idp_initiated_url_name = Some("entry".into());
    let updated = w.saml.update_service_provider(org, one.id, &update).await;
    let updated = updated.unwrap().unwrap();
    assert_eq!(updated.settings, update.settings);
    let find = async |name: &str| {
        let found = w.saml.get_service_provider_by_url_name(org, name).await;
        found.unwrap()
    };
    assert_eq!(find("sign-in").await, None);
    assert_eq!(find("entry").await, Some(updated));
    w.test.drop().await;
}

#[tokio::test]
async fn instances_that_change_the_saml_key_at_once_agree() {
    let Some(w) = world().await else { return };
    let keys = |name: &str| {
        (0..5)
            .map(|n| key(&format!("{name}-{n}")))
            .collect::<Vec<_>>()
    };
    let first = keys("first");
    let made = join_all(first.iter().map(|key| w.saml.ensure_active_saml_key(key))).await;
    made.into_iter().for_each(|made| made.unwrap());
    assert_eq!(w.saml.list_saml_keys().await.unwrap().len(), 1);

    let next = keys("next");
    let prepared = join_all(next.iter().map(|key| w.saml.prepare_saml_key(key))).await;
    let prepared: Vec<_> = prepared.into_iter().map(Result::unwrap).collect();
    assert!(prepared.iter().all(|(key, _)| *key == prepared[0].0));
    assert_eq!(prepared.iter().filter(|(_, new)| *new).count(), 1);

    let (kid, at) = (&prepared[0].0.kid, now());
    let activated = join_all((0..5).map(|_| w.saml.activate_saml_key(kid, at))).await;
    let changed = activated
        .into_iter()
        .filter(|outcome| matches!(outcome.as_ref().unwrap(), KeyStepOutcome::Changed(_)));
    assert_eq!(changed.count(), 1);
    let (active, _) = w.saml.active_saml_key().await.unwrap().unwrap();
    assert_eq!(active.kid, *kid);
    // The one that signs is not retired, and no key comes back.
    let refused = w.saml.retire_saml_key(kid, at).await.unwrap();
    assert!(matches!(refused, KeyStepOutcome::Refused(_)));
    let keys = w.saml.list_saml_keys().await.unwrap();
    let previous = keys.iter().find(|key| key.kid != *kid).unwrap();
    let refused = w.saml.activate_saml_key(&previous.kid, at).await.unwrap();
    assert!(matches!(refused, KeyStepOutcome::Refused(_)));
    w.test.drop().await;
}

#[tokio::test]
async fn requests_and_assertions_are_used_once() {
    let Some(w) = world().await else { return };
    let org = w.org().await;
    let corp = w
        .saml
        .create_provider(&provider(org, "corp"))
        .await
        .unwrap();
    let start = now();
    let request = |id: &str, provider_id, minutes| SamlAuthRequestRecord {
        request_id: id.into(),
        org_id: org,
        provider_id,
        relay_state: None,
        interaction_id: None,
        authenticated_since: None,
        created_at: start,
        expires_at: start + Duration::minutes(minutes),
        consumed_at: None,
    };
    let store = async |request: SamlAuthRequestRecord| w.saml.store_auth_request(&request).await;
    let consume = |id| w.saml.consume_auth_request(org, corp.id, id, start);
    store(request("_a", corp.id, 10)).await.unwrap();
    assert!(store(request("_a", corp.id, 10)).await.is_err());
    store(request("_late", corp.id, -1)).await.unwrap();
    store(request("_left", corp.id, 10)).await.unwrap();
    let unknown = store(request("_b", Uuid::now_v7(), 10)).await;
    assert!(unknown.unwrap_err().is_not_found());
    let used = join_all((0..5).map(|_| consume("_a"))).await;
    let used: Vec<_> = used.into_iter().filter_map(Result::unwrap).collect();
    assert_eq!(used.len(), 1);
    assert_eq!(used[0].consumed_at, Some(start));
    assert!(consume("_late").await.unwrap().is_none());

    let seen = |id, until| w.saml.record_assertion_id(org, corp.id, id, until);
    let later = start + Duration::minutes(10);
    let first = join_all((0..5).map(|_| seen("_x", later))).await;
    let first = first.into_iter().filter(|first| *first.as_ref().unwrap());
    assert_eq!(first.count(), 1);
    // One that expired cannot be used for its age, so its id is free again.
    let past = start - Duration::minutes(1);
    assert!(seen("_y", past).await.unwrap());
    assert!(seen("_y", later).await.unwrap());
    assert!(!seen("_y", later).await.unwrap());

    // Those that expired go: `_late`, and not what may still be sent again.
    assert_eq!(w.saml.purge_expired_requests(start).await.unwrap(), 1);
    assert_eq!(count(&w.test.db, "saml_assertions").await, 2);
    assert!(w.saml.delete_provider(org, corp.id).await.unwrap());
    assert!(consume("_left").await.unwrap().is_none());
    assert!(seen("_z", later).await.unwrap_err().is_not_found());
    w.test.drop().await;
}

#[tokio::test]
async fn a_persistent_name_id_lasts_as_long_as_the_membership() {
    let Some(w) = world().await else { return };
    let org = w.org().await;
    let ada = w.member(org, "ada@acme.test").await;
    let name = async |user, client: &str, candidate: &str| {
        let name = w.saml.persistent_name_id(org, user, client, candidate);
        name.await
    };
    let candidates: Vec<_> = (0..5).map(|n| format!("G-{n}")).collect();
    let given = join_all(candidates.iter().map(|c| name(ada, "one", c))).await;
    let given: Vec<_> = given.into_iter().map(Result::unwrap).collect();
    assert!(given.iter().all(|name| *name == given[0]));
    assert_eq!(name(ada, "two", "G-two").await.unwrap(), "G-two");
    assert_eq!(name(ada, "one", "G-new").await.unwrap(), given[0]);

    // The one for every client is for those that have none.
    let attributes = w.test.db.collection::<Document>("user_attributes");
    let every = json!({
        "saml.persistent.name.id.for.*": ["G-every"],
        "saml.persistent.name.id.for.one": ["G-one"],
    });
    let every = doc! { "$set": { "attributes": every.to_string() } };
    attributes.update_one(doc! {}, every).await.unwrap();
    assert_eq!(name(ada, "one", "G-new").await.unwrap(), "G-one");
    assert_eq!(name(ada, "two", "G-new").await.unwrap(), "G-every");

    w.orgs.remove_member(org, ada).await.unwrap();
    assert_eq!(count(&w.test.db, "user_attributes").await, 0);
    let refused = name(ada, "one", "G-new").await.unwrap_err();
    assert!(refused.is_not_found());
    w.test.drop().await;
}

/// The private half of a key that no longer signs is nowhere.
#[tokio::test]
async fn a_saml_key_that_stops_signing_loses_its_private_half() {
    let Some(w) = world().await else { return };
    let at = now();
    let private = async || {
        let secrets = w.test.db.collection::<Document>("signing_key_secrets");
        let mut kids = secrets.distinct("kid", doc! {}).await.unwrap();
        kids.sort_by_key(|kid| kid.to_string());
        let kids = kids.iter().map(|kid| kid.as_str().unwrap().to_string());
        kids.collect::<Vec<_>>()
    };
    w.saml.ensure_active_saml_key(&key("one")).await.unwrap();
    w.saml.prepare_saml_key(&key("two")).await.unwrap();
    assert_eq!(private().await, ["one", "two"]);
    let changed = w.saml.activate_saml_key("two", at).await.unwrap();
    assert!(matches!(changed, KeyStepOutcome::Changed(_)));
    assert_eq!(private().await, ["two"]);
    w.saml.prepare_saml_key(&key("three")).await.unwrap();
    w.saml.retire_saml_key("three", at).await.unwrap();
    assert_eq!(private().await, ["two"]);
    let (active, sealed) = w.saml.active_saml_key().await.unwrap().unwrap();
    assert_eq!(
        (active.kid.as_str(), sealed.ciphertext),
        ("two", b"two".to_vec())
    );
    w.test.drop().await;
}

#[tokio::test]
async fn a_deleted_organization_leaves_no_saml() {
    let Some(w) = world().await else { return };
    let org = w.org().await;
    let ada = w.member(org, "ada@acme.test").await;
    let corp = w.saml.create_provider(&provider(org, "corp")).await;
    let corp = corp.unwrap();
    let portal = service_provider(org, "portal");
    let portal = w.saml.create_service_provider(&portal).await.unwrap();
    w.saml.set_realm_saml_key(org, &key("own")).await.unwrap();
    let name = w.saml.persistent_name_id(org, ada, "portal", "G-1");
    name.await.unwrap();

    w.orgs.delete_organization(org).await.unwrap();
    assert!(w.saml.get_provider(org, corp.id).await.unwrap().is_none());
    let found = w.saml.get_service_provider(org, portal.id).await;
    assert!(found.unwrap().is_none());
    assert!(w.saml.realm_saml_key(org).await.unwrap().is_none());
    let refused = w.saml.set_realm_saml_key(org, &key("late")).await;
    assert!(refused.unwrap_err().is_not_found());
    work::finish_due(&w.test.db, Utc::now()).await.unwrap();
    for collection in [
        "saml_identity_providers",
        "saml_service_providers",
        "saml_realm_keys",
        "user_attributes",
    ] {
        assert_eq!(count(&w.test.db, collection).await, 0, "{collection}");
    }
    // Only the email of the account is still taken.
    assert_eq!(count(&w.test.db, "unique").await, 1);
    w.test.drop().await;
}

#[tokio::test]
async fn providers_and_clients_are_read_linearizable() {
    let Some(w) = world().await else { return };
    let org = w.org().await;
    let corp = w.saml.create_provider(&provider(org, "corp")).await;
    let corp = corp.unwrap();
    let portal = service_provider(org, "portal");
    let portal = w.saml.create_service_provider(&portal).await.unwrap();
    w.test.sent.lock().unwrap().clear();

    let found = w.saml.get_provider(org, corp.id).await.unwrap();
    assert!(found.is_some());
    let found = w.saml.get_provider_by_alias(org, "corp").await.unwrap();
    assert!(found.is_some());
    let found = w.saml.get_service_provider(org, portal.id).await;
    assert!(found.unwrap().is_some());
    let found = w.saml.get_service_provider_by_entity_id(org, "portal");
    assert!(found.await.unwrap().is_some());
    let found = w
        .saml
        .get_service_provider_by_url_name(org, "url-portal")
        .await;
    assert!(found.unwrap().is_some());

    // The `unique` document only says which document to read.
    let sent = w.test.sent.lock().unwrap().clone();
    let reads = sent.iter().filter(|event| event.command_name == "find");
    let reads: Vec<_> = reads
        .map(|event| {
            let level = event.command.get_document("readConcern").unwrap();
            let level = level.get_str("level").unwrap();
            (event.command.get_str("find").unwrap(), level)
        })
        .filter(|(collection, _)| *collection != "unique")
        .collect();
    assert_eq!(reads.len(), 10, "{reads:?}");
    assert!(
        reads.iter().all(|(_, level)| *level == "linearizable"),
        "{reads:?}"
    );
    w.test.drop().await;
}
