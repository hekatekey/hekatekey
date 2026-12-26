//! OpenID Connect and OAuth 2.0 identity providers, the accounts linked to
//! them, and the tokens kept for those. Run with [`crate::broker_contract!`].

use std::sync::Arc;

use chrono::{Duration, Utc};
use hekatekey_identity::broker::{
    BrokerTokenStore, ClaimFilter, ClaimNames, FederatedIdentityStore, IdentityProvider,
    IdentityProviderStore, NewIdentityProvider, ProviderPreset, ProviderSettings,
    UpdateIdentityProvider,
};
use hekatekey_identity::role::{MemberStatus, Role};
use hekatekey_identity::signing_key::{seal_private_key, KeyEncryptionKey, SealedPrivateKey};
use hekatekey_identity::storage::Storage;
use uuid::Uuid;

use crate::Stores;

/// The broker stores and the others of the same backend.
pub struct BrokerStores {
    pub providers: Arc<dyn IdentityProviderStore>,
    pub links: Arc<dyn FederatedIdentityStore>,
    pub tokens: Arc<dyn BrokerTokenStore>,
    pub stores: Stores,
}

impl From<Storage> for BrokerStores {
    fn from(storage: Storage) -> Self {
        BrokerStores {
            providers: storage.identity_providers.clone(),
            links: storage.broker_identities.clone(),
            tokens: storage.broker_tokens.clone(),
            stores: storage.into(),
        }
    }
}

fn provider(org_id: Uuid, alias: &str, settings: ProviderSettings) -> NewIdentityProvider {
    NewIdentityProvider {
        id: Uuid::now_v7(),
        org_id,
        alias: alias.into(),
        display_name: alias.to_uppercase(),
        provider_preset: ProviderPreset::GenericOauth2,
        issuer_url: "https://op.test".into(),
        authorization_endpoint: "https://op.test/authorize".into(),
        token_endpoint: "https://op.test/token".into(),
        jwks_uri: None,
        userinfo_endpoint: Some("https://op.test/user".into()),
        client_id: "hekatekey".into(),
        encrypted_client_secret: None,
        scopes: Vec::new(),
        enabled: true,
        jit_provisioning: true,
        link_by_verified_email: false,
        settings,
    }
}

/// `provider` as an update would leave it unchanged.
fn same(provider: &IdentityProvider) -> UpdateIdentityProvider {
    let provider = provider.clone();
    UpdateIdentityProvider {
        display_name: provider.display_name,
        provider_preset: provider.provider_preset,
        issuer_url: provider.issuer_url,
        authorization_endpoint: provider.authorization_endpoint,
        token_endpoint: provider.token_endpoint,
        jwks_uri: provider.jwks_uri,
        userinfo_endpoint: provider.userinfo_endpoint,
        client_id: provider.client_id,
        encrypted_client_secret: provider.encrypted_client_secret,
        scopes: provider.scopes,
        enabled: provider.enabled,
        jit_provisioning: provider.jit_provisioning,
        link_by_verified_email: provider.link_by_verified_email,
        settings: provider.settings,
    }
}

async fn org(stores: &Stores, name: &str) -> Uuid {
    let org = stores.orgs.create_organization(name).await.unwrap();
    org.org_id
}

async fn member(stores: &Stores, org: Uuid, email: &str) -> Uuid {
    let orgs = &stores.orgs;
    let user = orgs.upsert_user(Uuid::now_v7(), Some(email), None);
    let user_id = user.await.unwrap().user_id;
    let added = orgs.add_member(org, user_id, Role::Member, MemberStatus::Active);
    added.await.unwrap();
    user_id
}

fn sealed(text: &str) -> SealedPrivateKey {
    let kek = KeyEncryptionKey::from_bytes(&[42; 32]).unwrap();
    seal_private_key(&kek, "label", text.as_bytes()).unwrap()
}

fn keeps_tokens() -> ProviderSettings {
    ProviderSettings {
        store_tokens: true,
        ..ProviderSettings::default()
    }
}

fn default_provider() -> ProviderSettings {
    ProviderSettings {
        default_provider: true,
        ..ProviderSettings::default()
    }
}

pub async fn a_provider_keeps_its_settings(
    BrokerStores {
        providers, stores, ..
    }: &BrokerStores,
) {
    let org = org(stores, "Acme").await;
    let settings = ProviderSettings {
        claims: ClaimNames {
            email: Some("user.mail".into()),
            ..ClaimNames::default()
        },
        claim_filter: Some(ClaimFilter {
            name: "groups".into(),
            value: "staff".into(),
        }),
        store_tokens: true,
        ..default_provider()
    };
    let new = provider(org, "one", settings.clone());
    let created = providers.create(new).await.unwrap();
    assert_eq!(created.settings, settings);
    let read = providers.get_by_id(created.id).await.unwrap();
    assert_eq!(read.as_ref(), Some(&created));

    let mut update = same(&created);
    update.settings = ProviderSettings::default();
    let updated = providers.update(org, "one", update).await.unwrap();
    assert_eq!(updated.settings, ProviderSettings::default());
    assert_eq!(providers.list(org).await.unwrap(), [updated]);
    let missing = providers.update(org, "two", same(&created)).await;
    assert_eq!(missing.unwrap_err().status_code(), 404);
}

pub async fn an_organization_has_one_default_provider(
    BrokerStores {
        providers, stores, ..
    }: &BrokerStores,
) {
    let (acme, globex) = (org(stores, "Acme").await, org(stores, "Globex").await);
    let create = |org, alias, settings| providers.create(provider(org, alias, settings));
    let one = create(acme, "one", default_provider()).await.unwrap();
    let refused = create(acme, "two", default_provider()).await.unwrap_err();
    assert_eq!(refused.status_code(), 400, "{refused}");
    create(globex, "one", default_provider()).await.unwrap();

    let two = create(acme, "two", ProviderSettings::default());
    let two = two.await.unwrap();
    let mut chosen = same(&two);
    chosen.settings = default_provider();
    let refused = providers.update(acme, "two", chosen.clone()).await;
    assert_eq!(refused.unwrap_err().status_code(), 400);
    let mut left = same(&one);
    left.settings = ProviderSettings::default();
    providers.update(acme, "one", left).await.unwrap();
    providers.update(acme, "two", chosen).await.unwrap();
}

/// A link follows its user to another name for them, and nobody gets two.
pub async fn a_link_takes_a_new_subject_once(
    BrokerStores {
        providers,
        links,
        stores,
        ..
    }: &BrokerStores,
) {
    let org = org(stores, "Acme").await;
    let ada = member(stores, org, "ada@acme.test").await;
    let eve = member(stores, org, "eve@acme.test").await;
    let create = |alias| providers.create(provider(org, alias, ProviderSettings::default()));
    let one = create("one").await.unwrap().id;
    let two = create("two").await.unwrap().id;
    let link = |account, provider, subject| links.link(account, org, provider, subject, None);
    let old = link(ada, one, "old").await.unwrap();
    link(eve, two, "old").await.unwrap();

    let rename = |from, to| links.rename_subject(one, from, to);
    let (left, right) = tokio::join!(rename("old", "new"), rename("old", "new"));
    assert!(left.unwrap() ^ right.unwrap());
    let found = links.find_by_subject(one, "new").await.unwrap().unwrap();
    assert_eq!((found.id, found.account_id), (old.id, ada));
    assert!(links.find_by_subject(one, "old").await.unwrap().is_none());
    // Another provider's link of the same subject is another person's.
    assert!(links.find_by_subject(two, "old").await.unwrap().is_some());

    // A subject that has a link keeps it.
    link(eve, one, "older").await.unwrap();
    assert!(!rename("older", "new").await.unwrap());
    let kept = links.find_by_subject(one, "new").await.unwrap().unwrap();
    assert_eq!(kept.account_id, ada);
    assert!(links.find_by_subject(one, "older").await.unwrap().is_some());
    assert!(!rename("nobody", "x").await.unwrap());
}

/// Its subjects are other people then.
pub async fn links_go_when_the_provider_becomes_another(
    BrokerStores {
        providers,
        links,
        stores,
        ..
    }: &BrokerStores,
) {
    let org = org(stores, "Acme").await;
    let ada = member(stores, org, "ada@acme.test").await;
    let created = provider(org, "one", ProviderSettings::default());
    let before = providers.create(created).await.unwrap();
    type Change = fn(&mut UpdateIdentityProvider);
    let changes: [(Change, bool); 7] = [
        (|p| p.token_endpoint = "https://op.test/new".into(), true),
        (|p| p.settings.store_tokens = true, true),
        (|p| p.issuer_url = "https://other.test".into(), false),
        (
            |p| p.userinfo_endpoint = Some("https://other.test/user".into()),
            false,
        ),
        (
            |p| p.settings.api_url = Some("https://other.test/api".into()),
            false,
        ),
        (|p| p.provider_preset = ProviderPreset::Github, false),
        (|p| p.settings.claims.subject = Some("email".into()), false),
    ];
    for (index, (change, kept)) in changes.into_iter().enumerate() {
        let back = same(&before);
        providers.update(org, "one", back).await.unwrap();
        let link = links.link(ada, org, before.id, "5", None);
        link.await.unwrap();
        let mut update = same(&before);
        change(&mut update);
        providers.update(org, "one", update).await.unwrap();
        let found = links.find_by_subject(before.id, "5").await.unwrap();
        assert_eq!(found.is_some(), kept, "change {index}");
    }
}

pub async fn a_token_is_kept_with_its_link(
    BrokerStores {
        providers,
        links,
        tokens,
        stores,
    }: &BrokerStores,
) {
    let (acme, globex) = (org(stores, "Acme").await, org(stores, "Globex").await);
    let ada = member(stores, acme, "ada@acme.test").await;
    let eve = member(stores, acme, "eve@acme.test").await;
    let created = provider(acme, "one", keeps_tokens());
    let one = providers.create(created).await.unwrap().id;
    let created = provider(acme, "two", keeps_tokens());
    let two = providers.create(created).await.unwrap().id;
    let link = |account, subject: &'static str| links.link(account, acme, one, subject, None);
    let (adas, eves) = (link(ada, "1").await.unwrap(), link(eve, "2").await.unwrap());

    assert!(!tokens.put(Uuid::now_v7(), &sealed("x")).await.unwrap());
    assert!(tokens.get(acme, ada, one).await.unwrap().is_none());
    assert!(tokens.put(adas.id, &sealed("old")).await.unwrap());
    let old = tokens.get(acme, ada, one).await.unwrap().unwrap();
    let kept = sealed("ada");
    assert!(tokens.put(adas.id, &kept).await.unwrap());
    let stored = tokens.get(acme, ada, one).await.unwrap().unwrap();
    assert_eq!((stored.link_id, &stored.sealed), (adas.id, &kept));
    assert_ne!(stored.revision, old.revision);
    for (org, account, provider) in [(acme, eve, one), (acme, ada, two), (globex, ada, one)] {
        let other = tokens.get(org, account, provider).await.unwrap();
        assert!(other.is_none());
    }

    assert!(tokens.put(eves.id, &sealed("eve")).await.unwrap());
    assert!(links.unlink(acme, ada, one).await.unwrap());
    assert!(tokens.get(acme, ada, one).await.unwrap().is_none());
    assert_eq!(tokens.forget(globex, one).await.unwrap(), 0);
    assert_eq!(tokens.forget(acme, one).await.unwrap(), 1);
    assert!(tokens.get(acme, eve, one).await.unwrap().is_none());

    // A sign-in that ends after the provider stopped keeping them.
    let provider = providers.get_by_id(one).await.unwrap().unwrap();
    let mut update = same(&provider);
    update.settings = ProviderSettings::default();
    providers.update(acme, "one", update).await.unwrap();
    assert!(!tokens.put(eves.id, &sealed("late")).await.unwrap());
    assert!(tokens.get(acme, eve, one).await.unwrap().is_none());
}

/// A refresh token may be good for one use.
pub async fn one_refreshes_a_token_at_a_time(
    BrokerStores {
        providers,
        links,
        tokens,
        stores,
    }: &BrokerStores,
) {
    let org = org(stores, "Acme").await;
    let ada = member(stores, org, "ada@acme.test").await;
    let created = provider(org, "one", keeps_tokens());
    let one = providers.create(created).await.unwrap().id;
    let link = links.link(ada, org, one, "1", None).await.unwrap().id;
    tokens.put(link, &sealed("first")).await.unwrap();
    let revision = || async {
        let kept = tokens.get(org, ada, one).await.unwrap();
        kept.unwrap().revision
    };
    let first = revision().await;
    let now = Utc::now();
    let claim = |revision, seconds| {
        let now = now + Duration::seconds(seconds);
        tokens.claim_refresh(link, revision, now, now + Duration::seconds(30))
    };
    let (left, right) = tokio::join!(claim(first, 0), claim(first, 0));
    assert!(left.unwrap() ^ right.unwrap());
    assert!(!claim(first, 29).await.unwrap());
    assert!(claim(first, 30).await.unwrap(), "whoever had it is gone");
    tokens.release_refresh(link, first).await.unwrap();
    assert!(claim(first, 0).await.unwrap());

    assert!(tokens
        .replace(link, first, &sealed("second"))
        .await
        .unwrap());
    let second = revision().await;
    assert!(!claim(first, 60).await.unwrap(), "it was refreshed");
    assert!(claim(second, 0).await.unwrap());
}

/// Of two that refresh one token, the second to write does not undo the
/// first.
pub async fn a_token_is_replaced_by_who_read_it(
    BrokerStores {
        providers,
        links,
        tokens,
        stores,
    }: &BrokerStores,
) {
    let org = org(stores, "Acme").await;
    let ada = member(stores, org, "ada@acme.test").await;
    let created = provider(org, "one", keeps_tokens());
    let one = providers.create(created).await.unwrap().id;
    let link = links.link(ada, org, one, "1", None).await.unwrap().id;
    tokens.put(link, &sealed("first")).await.unwrap();
    let read = tokens.get(org, ada, one).await.unwrap().unwrap();
    let (a, b) = (sealed("a"), sealed("b"));
    let (left, right) = tokio::join!(
        tokens.replace(link, read.revision, &a),
        tokens.replace(link, read.revision, &b)
    );
    let left = left.unwrap();
    assert!(left ^ right.unwrap());
    let stored = tokens.get(org, ada, one).await.unwrap().unwrap();
    assert_eq!(stored.sealed, if left { a } else { b });
}
