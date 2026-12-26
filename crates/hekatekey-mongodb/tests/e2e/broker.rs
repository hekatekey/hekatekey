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
use hekatekey_mongodb::bson::{doc, Document};
use hekatekey_mongodb::store::*;
use hekatekey_mongodb::work;
use uuid::Uuid;

use crate::support::{migrated, TestDb};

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

fn oidc(org_id: Uuid, alias: &str) -> NewIdentityProvider {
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
