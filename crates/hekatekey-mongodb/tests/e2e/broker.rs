//! What the storage contract does not see of external sign-ins: sign-ins under
//! way, and what is left in the database.

use chrono::{Duration, SubsecRound, Utc};
use futures_util::future::join_all;
use hekatekey_identity::broker::{
    BrokerStateStore, BrokerTokenStore, FederatedIdentityStore as BrokerLinks,
    IdentityProviderStore, NewBrokerAuthState, NewIdentityProvider, ProviderPreset,
    ProviderSettings, ProviderVersion, UpdateIdentityProvider,
};
use hekatekey_identity::org_store::OrganizationStore;
use hekatekey_identity::role::{MemberStatus, Role};
use hekatekey_identity::saml::models::{
    NewSamlIdentityProvider, SamlIdentityProvider, SamlProviderSettings, UpdateSamlIdentityProvider,
};
use hekatekey_identity::saml::store::SamlProviderStore;
use hekatekey_identity::saml::NAMEID_FORMAT_EMAIL;
use hekatekey_identity::signing_key::SealedPrivateKey;
use hekatekey_identity::storage::FederatedIdentityStore;
use hekatekey_mongodb::bson::spec::BinarySubtype;
use hekatekey_mongodb::bson::{doc, Binary, Bson, Document};
use hekatekey_mongodb::store::*;
use hekatekey_mongodb::work;
use uuid::Uuid;

use crate::support::{migrated, Sent, TestDb};

fn bson_uuid(id: Uuid) -> Bson {
    Bson::Binary(Binary {
        subtype: BinarySubtype::Uuid,
        bytes: id.as_bytes().to_vec(),
    })
}

async fn wait_for_command(sent: &Sent, name: &str) {
    loop {
        if sent.lock().unwrap().iter().any(|e| e.command_name == name) {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }
}

struct World {
    test: TestDb,
    orgs: MongoOrganizationStore,
    providers: MongoIdentityProviderStore,
    states: MongoBrokerStateStore,
    links: MongoBrokerIdentityStore,
    tokens: MongoBrokerTokenStore,
    saml: MongoSamlStore,
    saml_links: MongoBrokerIdentityStore,
    federated: MongoFederatedIdentityStore,
}

async fn world() -> Option<World> {
    let test = migrated().await?;
    let db = || test.db.clone();
    Some(World {
        orgs: MongoOrganizationStore::new(db()),
        providers: MongoIdentityProviderStore::new(db()),
        states: MongoBrokerStateStore::new(db()),
        links: MongoBrokerIdentityStore::new(db()),
        tokens: MongoBrokerTokenStore::new(db()),
        saml: MongoSamlStore::new(db()),
        saml_links: MongoBrokerIdentityStore::saml(db()),
        federated: MongoFederatedIdentityStore::new(db()),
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
        self.join(org_id, id).await;
        id
    }

    async fn join(&self, org_id: Uuid, user_id: Uuid) {
        let member = (Role::Member, MemberStatus::Active);
        let joined = self.orgs.add_member(org_id, user_id, member.0, member.1);
        joined.await.expect("member");
    }

    async fn count(&self, collection: &str, filter: Document) -> u64 {
        let documents = self.test.db.collection::<Document>(collection);
        documents.count_documents(filter).await.expect("count")
    }
}

pub(crate) fn oidc(org_id: Uuid, alias: &str) -> NewIdentityProvider {
    NewIdentityProvider {
        id: Uuid::now_v7(),
        org_id,
        alias: alias.into(),
        display_name: "Upstream".into(),
        provider_preset: ProviderPreset::GenericOidc,
        issuer_url: "https://op.test".into(),
        authorization_endpoint: "https://op.test/authorize".into(),
        token_endpoint: "https://op.test/token".into(),
        jwks_uri: Some("https://op.test/keys".into()),
        userinfo_endpoint: None,
        client_id: "hekatekey".into(),
        encrypted_client_secret: Some(sealed(7)),
        scopes: vec!["openid".into()],
        enabled: true,
        jit_provisioning: true,
        link_by_verified_email: false,
        settings: ProviderSettings {
            store_tokens: true,
            ..ProviderSettings::default()
        },
    }
}

fn sealed(byte: u8) -> SealedPrivateKey {
    SealedPrivateKey {
        kek_id: "kek".into(),
        wrapped_dek: vec![byte; 48],
        dek_nonce: vec![byte; 12],
        ciphertext: vec![byte; 40],
        nonce: vec![byte; 12],
    }
}

fn saml(org_id: Uuid, alias: &str) -> NewSamlIdentityProvider {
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

fn with_entity_id(provider: &SamlIdentityProvider, entity_id: &str) -> UpdateSamlIdentityProvider {
    UpdateSamlIdentityProvider {
        display_name: provider.display_name.clone(),
        entity_id: entity_id.into(),
        sso_url: provider.sso_url.clone(),
        x509_certs_pem: provider.x509_certs_pem.clone(),
        name_id_format: provider.name_id_format.clone(),
        want_assertions_signed: provider.want_assertions_signed,
        enabled: provider.enabled,
        jit_provisioning: provider.jit_provisioning,
        settings: provider.settings.clone(),
        metadata_valid_until: None,
        metadata_refresh_at: None,
        metadata_signed: false,
    }
}

fn version(provider: &SamlIdentityProvider) -> ProviderVersion {
    ProviderVersion {
        id: provider.id,
        updated_at: provider.updated_at,
    }
}

#[tokio::test]
async fn an_alias_is_one_providers_of_either_protocol() {
    let Some(w) = world().await else { return };
    let org = w.org().await;
    w.saml.create_provider(&saml(org, "corp")).await.unwrap();
    let taken = w.providers.create(oidc(org, "CORP")).await.unwrap_err();
    assert_eq!(taken.status_code(), 400);
    let made = w.providers.create(oidc(org, "Up")).await.unwrap();
    let taken = w.saml.create_provider(&saml(org, "uP")).await.unwrap_err();
    assert_eq!(taken.status_code(), 400);
    let found = w.providers.get_by_alias(org, "UP").await.unwrap();
    assert_eq!(found, Some(made));
    // One of the other protocol is not found under its alias here.
    let other = w.providers.get_by_alias(org, "corp").await.unwrap();
    assert_eq!(other, None);
    assert!(!w.providers.delete(org, "corp").await.unwrap());
    assert!(w.providers.delete(org, "up").await.unwrap());
    w.saml.create_provider(&saml(org, "up")).await.unwrap();
    w.test.drop().await;
}

#[tokio::test]
async fn a_saml_link_goes_with_its_provider() {
    let Some(w) = world().await else { return };
    let org = w.org().await;
    let ada = w.member(org, "ada@acme.test").await;
    let eve = w.member(org, "eve@acme.test").await;
    let one = w.saml.create_provider(&saml(org, "one")).await.unwrap();
    let two = w.saml.create_provider(&saml(org, "two")).await.unwrap();
    let link = |user, provider| {
        let version = version(provider);
        w.saml_links.link(user, org, version, "s", None)
    };
    let holder = |provider: Uuid| {
        let found = w.saml_links.find_by_subject(provider, "s");
        async move { found.await.unwrap().map(|link| link.account_id) }
    };
    let links = |filter| w.count("saml_federated_identities", filter);
    link(ada, &one).await.unwrap().unwrap();
    link(eve, &two).await.unwrap().unwrap();
    // Who has it keeps it.
    let kept = link(eve, &one).await.unwrap().unwrap();
    assert_eq!(kept.account_id, ada);
    let of_ada = w.saml_links.list_for_account(org, ada).await.unwrap();
    assert_eq!(of_ada, [kept]);

    let same = with_entity_id(&one, "https://idp.test");
    let same = w.saml.update_provider(&one, &same).await.unwrap().unwrap();
    assert_eq!(holder(one.id).await, Some(ada));
    assert!(link(ada, &one).await.unwrap().is_none(), "it changed since");
    let other = with_entity_id(&same, "https://other.test");
    let other = w.saml.update_provider(&same, &other).await.unwrap();
    let other = other.unwrap();
    assert_eq!(holder(one.id).await, None);
    assert!(w
        .saml_links
        .list_for_account(org, ada)
        .await
        .unwrap()
        .is_empty());
    assert_eq!(links(doc! {}).await, 1, "deleted, and not only ended");
    link(eve, &other).await.unwrap().unwrap();
    assert_eq!(holder(one.id).await, Some(eve));

    assert!(w.saml.delete_provider(org, one.id).await.unwrap());
    assert_eq!(holder(one.id).await, None);
    assert_eq!(holder(two.id).await, Some(eve));
    assert_eq!(links(doc! {}).await, 1);
    w.test.drop().await;
}

#[tokio::test]
async fn a_state_is_used_once_and_only_with_its_provider() {
    let Some(w) = world().await else { return };
    let org = w.org().await;
    let provider = w.providers.create(oidc(org, "up")).await.unwrap();
    let now = Utc::now().trunc_subsecs(6);
    let new = |hash: &str, provider_id| NewBrokerAuthState {
        state_hash: hash.into(),
        org_id: org,
        provider_id,
        provider_alias: "up".into(),
        nonce: "nonce".into(),
        code_verifier: "verifier".into(),
        redirect_uri: "https://id.test/callback".into(),
        interaction_id: None,
        return_to: Some("/account".into()),
        expires_at: now + Duration::minutes(5),
    };
    let nowhere = w.states.create(new("lost", Uuid::now_v7())).await;
    assert!(nowhere.unwrap_err().is_not_found());
    let made = w.states.create(new("one", provider.id)).await.unwrap();
    assert!(w.states.create(new("one", provider.id)).await.is_err());

    let used = join_all((0..5).map(|_| w.states.consume("one", now))).await;
    let used: Vec<_> = used.into_iter().filter_map(Result::unwrap).collect();
    assert_eq!(used.len(), 1);
    assert_eq!(used[0].consumed_at, Some(now));
    assert_eq!(used[0].code_verifier, made.code_verifier);
    assert_eq!(used[0].return_to, made.return_to);

    w.states.create(new("late", provider.id)).await.unwrap();
    let late = w.states.consume("late", now + Duration::minutes(5)).await;
    assert!(late.unwrap().is_none());
    assert!(w.states.consume("unknown", now).await.unwrap().is_none());
    assert!(w.providers.delete(org, "up").await.unwrap());
    assert!(w.states.consume("late", now).await.unwrap().is_none());
    w.test.drop().await;
}

#[tokio::test]
async fn nothing_is_left_of_an_ended_token_or_link() {
    let Some(w) = world().await else { return };
    let org = w.org().await;
    let ada = w.member(org, "ada@acme.test").await;
    let made = w.providers.create(oidc(org, "up")).await.unwrap();
    let link = w.links.link(ada, org, made.version(), "1", None).await;
    let link = link.unwrap().unwrap();
    let put = |version| w.tokens.put(version, link.id, &TOKEN);
    static TOKEN: std::sync::LazyLock<SealedPrivateKey> = std::sync::LazyLock::new(|| sealed(9));
    assert!(put(made.version()).await.unwrap());
    let kept = doc! { "token.sealed": { "$exists": true } };
    let links = |filter| w.count("broker_federated_identities", filter);
    assert_eq!(links(kept.clone()).await, 1);

    let mut update = UpdateIdentityProvider::from(oidc(org, "up"));
    update.client_id = "another".into();
    let updated = w.providers.update(org, "up", update.clone()).await.unwrap();
    assert_eq!(updated.links_dropped, 0);
    assert_eq!(links(kept.clone()).await, 0);
    assert_eq!(links(doc! {}).await, 1);

    assert!(put(updated.provider.version()).await.unwrap());
    // A renamed link has the same id, and keeps its token.
    let version = updated.provider.version();
    let renamed = w.links.rename_subject(version, "1", "2").await.unwrap();
    assert_eq!(renamed.unwrap().account_id, ada);
    let token = w.tokens.get(org, ada, made.id).await.unwrap().unwrap();
    assert_eq!((token.link_id, token.sealed), (link.id, TOKEN.clone()));

    update.issuer_url = "https://other.test".into();
    let updated = w.providers.update(org, "up", update).await.unwrap();
    assert_eq!(updated.links_dropped, 1);
    assert_eq!(links(doc! {}).await, 0);
    assert!(w.tokens.get(org, ada, made.id).await.unwrap().is_none());
    w.test.drop().await;
}

#[tokio::test]
async fn links_end_with_the_membership_and_the_organization() {
    let Some(w) = world().await else { return };
    let org = w.org().await;
    let ada = w.member(org, "ada@acme.test").await;
    let bob = w.member(org, "bob@acme.test").await;
    let up = w.providers.create(oidc(org, "up")).await.unwrap().version();
    let corp = w.saml.create_provider(&saml(org, "corp")).await.unwrap();
    let link_all = |user, subject: &'static str| {
        let w = &w;
        let corp = version(&corp);
        async move {
            let made = w.links.link(user, org, up, subject, None).await;
            assert_eq!(made.unwrap().unwrap().account_id, user);
            let made = w.saml_links.link(user, org, corp, subject, None).await;
            assert_eq!(made.unwrap().unwrap().account_id, user);
            let made = w.federated.link(org, "https://idp", subject, user).await;
            assert_eq!(made.unwrap(), user);
        }
    };
    link_all(ada, "a").await;
    link_all(bob, "b").await;
    w.orgs.remove_member(org, ada).await.unwrap();
    w.join(org, ada).await;
    assert!(w.links.find_by_subject(up.id, "a").await.unwrap().is_none());
    let found = w.saml_links.find_by_subject(corp.id, "a").await.unwrap();
    assert!(found.is_none());
    let found = w.federated.find(org, "https://idp", "a").await.unwrap();
    assert_eq!(found, None);
    // The subject is free.
    link_all(ada, "a").await;

    w.orgs.delete_organization(org).await.unwrap();
    assert!(w.links.find_by_subject(up.id, "b").await.unwrap().is_none());
    assert!(w.providers.get_by_id(up.id).await.unwrap().is_none());
    let found = w.federated.find(org, "https://idp", "b").await.unwrap();
    assert_eq!(found, None);
    let later = Utc::now() + Duration::hours(1);
    work::finish_due(&w.test.db, later).await.unwrap();
    for collection in [
        "identity_providers",
        "broker_federated_identities",
        "saml_federated_identities",
        "federated_identities",
        "work",
    ] {
        assert_eq!(w.count(collection, doc! {}).await, 0, "{collection}");
    }
    let names = doc! { "_id": { "$regex": "^(provider_alias|default_provider):" } };
    assert_eq!(w.count("unique", names).await, 0);
    w.test.drop().await;
}

#[tokio::test]
async fn a_subject_is_linked_to_the_first_and_only_active_members_are_found() {
    let Some(w) = world().await else { return };
    let (org, other) = (w.org().await, w.org().await);
    let ada = w.member(org, "Ada@acme.test").await;
    let bob = w.member(org, "bob@acme.test").await;
    let link = |user| w.federated.link(org, "https://idp", "s", user);
    assert!(link(Uuid::now_v7()).await.unwrap_err().is_not_found());
    let (one, two) = tokio::join!(link(ada), link(bob));
    let first = one.unwrap();
    assert_eq!(two.unwrap(), first);
    let found = w.federated.find(org, "https://idp", "s").await.unwrap();
    assert_eq!(found, Some(first));
    let found = w.federated.find(other, "https://idp", "s").await.unwrap();
    assert_eq!(found, None);

    let by_email = |org, email| w.federated.member_by_email(org, email);
    let found = by_email(org, "ada@ACME.test").await.unwrap();
    assert_eq!(found, Some(ada));
    assert_eq!(by_email(other, "ada@acme.test").await.unwrap(), None);
    assert_eq!(by_email(org, "eve@acme.test").await.unwrap(), None);
    let pending = (Role::Member, MemberStatus::Pending);
    let member = w.orgs.add_member(other, ada, pending.0, pending.1);
    member.await.unwrap();
    assert_eq!(by_email(other, "ada@acme.test").await.unwrap(), None);
    w.test.drop().await;
}

#[tokio::test]
async fn disabled_accounts_and_suspended_members_are_not_found_by_email() {
    let Some(w) = world().await else { return };
    let org = w.org().await;
    let ada = w.member(org, "ada@acme.test").await;
    let bob = w.member(org, "bob@acme.test").await;
    let carol = w.member(org, "carol@acme.test").await;
    let at = Utc::now().timestamp_micros();

    assert_eq!(
        w.federated
            .member_by_email(org, "ada@acme.test")
            .await
            .unwrap(),
        Some(ada)
    );
    assert_eq!(
        w.federated
            .member_by_email(org, "bob@acme.test")
            .await
            .unwrap(),
        Some(bob)
    );
    assert_eq!(
        w.federated
            .member_by_email(org, "carol@acme.test")
            .await
            .unwrap(),
        Some(carol)
    );

    // Suspended membership is refused.
    w.test
        .db
        .collection::<Document>("memberships")
        .update_one(
            doc! { "_id": format!("{org}:{ada}") },
            doc! { "$set": { "suspended_at": at } },
        )
        .await
        .unwrap();
    assert_eq!(
        w.federated
            .member_by_email(org, "ada@acme.test")
            .await
            .unwrap(),
        None
    );

    // Disabled account is refused.
    w.test
        .db
        .collection::<Document>("users")
        .update_one(
            doc! { "_id": bson_uuid(bob) },
            doc! { "$set": { "disabled_at": at } },
        )
        .await
        .unwrap();
    assert_eq!(
        w.federated
            .member_by_email(org, "bob@acme.test")
            .await
            .unwrap(),
        None
    );

    // Deleted organization (before its job finishes) is refused.
    w.test
        .db
        .collection::<Document>("organizations")
        .delete_one(doc! { "_id": bson_uuid(org) })
        .await
        .unwrap();
    assert_eq!(
        w.federated
            .member_by_email(org, "carol@acme.test")
            .await
            .unwrap(),
        None
    );
    w.test.drop().await;
}

/// While an account deletion job is paused between reading link ids and
/// deleting them in a transaction, a new user claims the same subject. The
/// deletion job must not remove the new user's link or token.
#[tokio::test]
async fn account_deletion_job_spares_a_link_replaced_by_another_user() {
    let Some(w) = world().await else { return };
    let org = w.org().await;
    let old_user = w.member(org, "old@acme.test").await;
    let new_user = w.member(org, "new@acme.test").await;
    let up = w.providers.create(oidc(org, "up")).await.unwrap();
    let old_link = w
        .links
        .link(old_user, org, up.version(), "shared", None)
        .await
        .unwrap()
        .unwrap();
    assert!(w
        .tokens
        .put(up.version(), old_link.id, &sealed(1))
        .await
        .unwrap());

    // Simulate old_user deleted (and its membership already gone) with a
    // pending Job::Account still to clean up broker_federated_identities.
    w.test
        .db
        .collection::<Document>("users")
        .delete_one(doc! { "_id": bson_uuid(old_user) })
        .await
        .unwrap();
    w.test
        .db
        .collection::<Document>("memberships")
        .delete_one(doc! { "_id": format!("{org}:{old_user}") })
        .await
        .unwrap();
    let due = Utc::now() - Duration::minutes(1);
    w.test
        .db
        .collection::<Document>("work")
        .insert_one(doc! {
            "_id": format!("account:{old_user}"),
            "nonce": bson_uuid(Uuid::new_v4()),
            "kind": "account",
            "ids": [bson_uuid(old_user)],
            "due": due.timestamp_micros(),
        })
        .await
        .unwrap();

    let app = format!("reaper-{old_user}");
    let (reaper, sent) = w.test.instance_named(&app).await;
    // Pause reaper's first `update` (`require(tx)` on `work`), right after
    // `ids()` has already collected the `_id` of old_user's broker link.
    let fault = w
        .test
        .fail(
            1,
            doc! {
                "failCommands": ["update"], "blockConnection": true,
                "blockTimeMS": 1500, "appName": &app,
            },
        )
        .await;

    let run = work::finish_due(&reaper, Utc::now());
    let meanwhile = async {
        wait_for_command(&sent, "update").await;
        let new_link = w
            .links
            .link(new_user, org, up.version(), "shared", None)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(new_link.account_id, new_user);
        assert!(w
            .tokens
            .put(up.version(), new_link.id, &sealed(2))
            .await
            .unwrap());
        fault.clear().await;
    };
    let (finished, ()) = tokio::join!(run, meanwhile);
    assert_eq!(finished.unwrap(), 1);

    let kept = w
        .links
        .find_by_subject(up.id, "shared")
        .await
        .unwrap()
        .expect("new user's link must survive");
    assert_eq!(kept.account_id, new_user);
    let token = w
        .tokens
        .get(org, new_user, up.id)
        .await
        .unwrap()
        .expect("new user's token must survive");
    assert_eq!(token.sealed, sealed(2));
    w.test.drop().await;
}

/// A sign-in under way that read a provider before a concurrent update must
/// conflict with that update even when `epoch` does not change (e.g. disabling
/// the provider or rotating SAML certificates), and must return `None` when
/// `epoch` does change so callers can roll back JIT accounts.
#[tokio::test]
async fn concurrent_provider_updates_conflict_with_as_read() {
    let Some(w) = world().await else { return };
    let org = w.org().await;
    let ada = w.member(org, "ada@acme.test").await;

    // 1. OIDC link vs update that keeps `epoch` (`enabled = false`).
    let up = w.providers.create(oidc(org, "up")).await.unwrap();
    let app = format!("linker-oidc-{}", up.id);
    let (other, sent) = w.test.instance_named(&app).await;
    let other_links = MongoBrokerIdentityStore::new(other);
    let fault = w
        .test
        .fail(
            1,
            doc! {
                "failCommands": ["update"], "blockConnection": true,
                "blockTimeMS": 1500, "appName": &app,
            },
        )
        .await;
    let linking = other_links.link(ada, org, up.version(), "s1", None);
    let updating = async {
        wait_for_command(&sent, "update").await;
        let mut disabled = UpdateIdentityProvider::from(oidc(org, "up"));
        disabled.enabled = false;
        let updated = w.providers.update(org, "up", disabled).await.unwrap();
        assert_eq!(updated.links_dropped, 0);
        fault.clear().await;
    };
    let (linked, ()) = tokio::join!(linking, updating);
    assert!(linked.unwrap().is_none(), "stale sign-in must not link");
    assert!(w
        .links
        .find_by_subject(up.id, "s1")
        .await
        .unwrap()
        .is_none());

    // 2. SAML link vs update that keeps `epoch` (certificate rotation).
    let corp = w.saml.create_provider(&saml(org, "corp")).await.unwrap();
    let app = format!("linker-saml-{}", corp.id);
    let (other, sent) = w.test.instance_named(&app).await;
    let other_saml_links = MongoBrokerIdentityStore::saml(other);
    let fault = w
        .test
        .fail(
            1,
            doc! {
                "failCommands": ["update"], "blockConnection": true,
                "blockTimeMS": 1500, "appName": &app,
            },
        )
        .await;
    let linking = other_saml_links.link(ada, org, version(&corp), "s2", None);
    let updating = async {
        wait_for_command(&sent, "update").await;
        let mut rotated = with_entity_id(&corp, &corp.entity_id);
        rotated.x509_certs_pem = vec!["new-cert".into()];
        assert!(w
            .saml
            .update_provider(&corp, &rotated)
            .await
            .unwrap()
            .is_some());
        fault.clear().await;
    };
    let (linked, ()) = tokio::join!(linking, updating);
    assert!(
        linked.unwrap().is_none(),
        "stale SAML sign-in must not link"
    );
    assert!(w
        .saml_links
        .find_by_subject(corp.id, "s2")
        .await
        .unwrap()
        .is_none());

    // 3. OIDC link vs update that changes `epoch` (`issuer_url`): link must
    // return None rather than committing a dead link and skipping JIT rollback.
    let up2 = w.providers.create(oidc(org, "up2")).await.unwrap();
    let app = format!("linker-epoch-{}", up2.id);
    let (other, sent) = w.test.instance_named(&app).await;
    let other_links = MongoBrokerIdentityStore::new(other);
    let fault = w
        .test
        .fail(
            1,
            doc! {
                "failCommands": ["update"], "blockConnection": true,
                "blockTimeMS": 1500, "appName": &app,
            },
        )
        .await;
    let linking = other_links.link(ada, org, up2.version(), "s3", None);
    let updating = async {
        wait_for_command(&sent, "update").await;
        let mut changed = UpdateIdentityProvider::from(oidc(org, "up2"));
        changed.issuer_url = "https://other.test".into();
        let updated = w.providers.update(org, "up2", changed).await.unwrap();
        assert_eq!(updated.links_dropped, 0);
        fault.clear().await;
    };
    let (linked, ()) = tokio::join!(linking, updating);
    assert!(linked.unwrap().is_none());
    assert!(w
        .links
        .find_by_subject(up2.id, "s3")
        .await
        .unwrap()
        .is_none());

    // 4. Token put vs update that keeps `token_epoch` (`enabled = false`).
    let up3 = w.providers.create(oidc(org, "up3")).await.unwrap();
    let link = w
        .links
        .link(ada, org, up3.version(), "s4", None)
        .await
        .unwrap()
        .unwrap();
    let app = format!("linker-tok-{}", up3.id);
    let (other, sent) = w.test.instance_named(&app).await;
    let other_tokens = MongoBrokerTokenStore::new(other);
    let fault = w
        .test
        .fail(
            1,
            doc! {
                "failCommands": ["update"], "blockConnection": true,
                "blockTimeMS": 1500, "appName": &app,
            },
        )
        .await;
    let token = sealed(9);
    let putting = other_tokens.put(up3.version(), link.id, &token);
    let updating = async {
        wait_for_command(&sent, "update").await;
        let mut disabled = UpdateIdentityProvider::from(oidc(org, "up3"));
        disabled.enabled = false;
        w.providers.update(org, "up3", disabled).await.unwrap();
        fault.clear().await;
    };
    let (stored, ()) = tokio::join!(putting, updating);
    assert!(!stored.unwrap(), "stale sign-in must not store a token");
    assert!(w.tokens.get(org, ada, up3.id).await.unwrap().is_none());
    w.test.drop().await;
}

#[tokio::test]
async fn broker_ignores_deleted_accounts_and_organizations_before_jobs_finish() {
    let Some(w) = world().await else { return };
    let (org, other) = (w.org().await, w.org().await);
    let ada = w.member(org, "ada@acme.test").await;
    let bob = w.member(org, "bob@acme.test").await;
    let up = w.providers.create(oidc(org, "up")).await.unwrap();
    assert!(w.links.list_for_account(org, bob).await.unwrap().is_empty());

    let link = w
        .links
        .link(ada, org, up.version(), "s", None)
        .await
        .unwrap()
        .unwrap();
    assert!(w
        .tokens
        .put(up.version(), link.id, &sealed(5))
        .await
        .unwrap());
    let kept = w.tokens.get(org, ada, up.id).await.unwrap().unwrap();
    // Provider belongs to `org`, not `other`.
    assert!(w.tokens.get(other, ada, up.id).await.unwrap().is_none());

    // Delete `ada` without running Job::Account.
    w.test
        .db
        .collection::<Document>("users")
        .delete_one(doc! { "_id": bson_uuid(ada) })
        .await
        .unwrap();
    assert!(w.links.list_for_account(org, ada).await.unwrap().is_empty());
    assert!(w.tokens.get(org, ada, up.id).await.unwrap().is_none());
    assert!(!w
        .tokens
        .put(up.version(), link.id, &sealed(6))
        .await
        .unwrap());
    let now = Utc::now().trunc_subsecs(6);
    assert!(!w
        .tokens
        .claim_refresh(link.id, kept.revision, now, now + Duration::seconds(30))
        .await
        .unwrap());
    assert!(w
        .federated
        .link(org, "https://idp", "sub-deleted-user", ada)
        .await
        .unwrap_err()
        .is_not_found());

    // Delete `org` without running Job::Organization.
    w.test
        .db
        .collection::<Document>("organizations")
        .delete_one(doc! { "_id": bson_uuid(org) })
        .await
        .unwrap();
    assert!(w
        .federated
        .link(org, "https://idp", "sub-deleted-org", bob)
        .await
        .unwrap_err()
        .is_not_found());
    let update = UpdateIdentityProvider::from(oidc(org, "up"));
    assert!(w
        .providers
        .update(org, "up", update)
        .await
        .unwrap_err()
        .is_not_found());
    w.test.drop().await;
}

/// Between `list(BROKER_LINKS)` and the linearizable `authorizing_read` by
/// `_id` in `MongoBrokerTokenStore::get`, another account claims the same
/// external subject (same `_id`) and stores its own token. The caller for the
/// first account must receive `None`, never the second account's token.
#[tokio::test]
async fn token_get_does_not_return_another_accounts_token_after_relink() {
    let Some(w) = world().await else { return };
    let org = w.org().await;
    let ada = w.member(org, "ada@acme.test").await;
    let bob = w.member(org, "bob@acme.test").await;
    let up = w.providers.create(oidc(org, "up")).await.unwrap();
    let ada_link = w
        .links
        .link(ada, org, up.version(), "shared-sub", None)
        .await
        .unwrap()
        .unwrap();
    assert!(w
        .tokens
        .put(up.version(), ada_link.id, &sealed(1))
        .await
        .unwrap());

    let app = format!("tok-toctou-{}", up.id);
    let (other, sent) = w.test.instance_named(&app).await;
    let other_tokens = MongoBrokerTokenStore::new(other);
    // Finds #1..#3 are provider, organization, and `list(BROKER_LINKS)`.
    // Pause find #4: the linearizable `authorizing_read` on `BROKER_LINKS`.
    let fault = w
        .test
        .fail_after(
            3,
            doc! {
                "failCommands": ["find"], "blockConnection": true,
                "blockTimeMS": 1500, "appName": &app,
            },
        )
        .await;

    let reading = other_tokens.get(org, ada, up.id);
    let relinking = async {
        loop {
            let finds = sent
                .lock()
                .unwrap()
                .iter()
                .filter(|e| e.command_name == "find")
                .count();
            if finds >= 4 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        assert!(w.links.unlink(org, ada, up.id).await.unwrap());
        let bob_link = w
            .links
            .link(bob, org, up.version(), "shared-sub", None)
            .await
            .unwrap()
            .unwrap();
        assert!(w
            .tokens
            .put(up.version(), bob_link.id, &sealed(2))
            .await
            .unwrap());
        fault.clear().await;
    };
    let (read, ()) = tokio::join!(reading, relinking);
    assert!(
        read.unwrap().is_none(),
        "tokens.get for ada must never return bob's token"
    );
    let bob_token = w.tokens.get(org, bob, up.id).await.unwrap().unwrap();
    assert_eq!(bob_token.sealed, sealed(2));
    w.test.drop().await;
}
