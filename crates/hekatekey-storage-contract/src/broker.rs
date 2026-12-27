//! OpenID Connect and OAuth 2.0 identity providers, the accounts linked to
//! them, and the tokens kept for those. Run with [`crate::broker_contract!`].

use std::sync::Arc;

use chrono::{Duration, SubsecRound, Utc};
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
    let updated = providers.update(org, "one", update).await.unwrap().provider;
    assert_eq!(updated.settings, ProviderSettings::default());
    assert!(updated.updated_at > created.updated_at);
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

/// Only a member is linked, and the link ends with the membership.
pub async fn a_broker_link_goes_with_the_membership(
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
    let one = providers.create(created).await.unwrap().version();
    let link = |account| links.link(account, org, one, "1", None);
    let nobody = link(Uuid::now_v7()).await;
    assert!(nobody.unwrap_err().is_not_found());
    link(ada).await.unwrap().unwrap();
    stores.orgs.remove_member(org, ada).await.unwrap();
    assert!(links.find_by_subject(one.id, "1").await.unwrap().is_none());
    assert!(link(ada).await.unwrap_err().is_not_found());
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
    let first = create("one").await.unwrap().version();
    let second = create("two").await.unwrap().version();
    let (one, two) = (first.id, second.id);
    let link = |account, provider, subject| links.link(account, org, provider, subject, None);
    let old = link(ada, first, "old").await.unwrap().unwrap();
    link(eve, second, "old").await.unwrap().unwrap();

    let rename = |from, to| links.rename_subject(first, from, to);
    let (left, right) = tokio::join!(rename("old", "new"), rename("old", "new"));
    let (left, right) = (left.unwrap(), right.unwrap());
    assert!(left.is_some() ^ right.is_some());
    let renamed = left.or(right).unwrap();
    assert_eq!((renamed.account_id, renamed.removed), (ada, false));
    let found = links.find_by_subject(one, "new").await.unwrap().unwrap();
    assert_eq!((found.id, found.account_id), (old.id, ada));
    assert!(links.find_by_subject(one, "old").await.unwrap().is_none());
    // Another provider's link of the same subject is another person's.
    assert!(links.find_by_subject(two, "old").await.unwrap().is_some());

    // A subject that has a link keeps it, and the other goes: it would sign
    // the same person in again once this one is unlinked.
    link(eve, first, "older").await.unwrap().unwrap();
    let gone = rename("older", "new").await.unwrap().unwrap();
    assert_eq!((gone.account_id, gone.removed), (eve, true));
    let kept = links.find_by_subject(one, "new").await.unwrap().unwrap();
    assert_eq!(kept.account_id, ada);
    assert!(links.find_by_subject(one, "older").await.unwrap().is_none());
    assert!(rename("nobody", "x").await.unwrap().is_none());
    assert!(rename("nobody", "new").await.unwrap().is_none());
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
    let eve = member(stores, org, "eve@acme.test").await;
    type Change = fn(&mut UpdateIdentityProvider);
    let oauth2: [(Change, bool); 8] = [
        (|p| p.issuer_url = "https://op.test/".into(), true),
        (|p| p.token_endpoint = "https://op.test/new".into(), false),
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
    // The issuer of the ID token says whose subjects they are, by the keys
    // and at the endpoint it is asked at.
    let oidc: [(Change, bool); 6] = [
        (|p| p.issuer_url = "https://op.test/".into(), true),
        (|p| p.jwks_uri = Some("https://op.test/new".into()), false),
        (|p| p.token_endpoint = "https://op.test/new".into(), false),
        (|p| p.userinfo_endpoint = None, true),
        (|p| p.issuer_url = "https://other.test".into(), false),
        (|p| p.issuer_url = "https://op.test/a".into(), false),
    ];
    // A user has one id in every tenant of one cloud.
    let microsoft: [(Change, bool); 4] = [
        (|p| p.jwks_uri = Some("https://op.test/new".into()), false),
        (|p| p.issuer_url = tenant("contoso"), true),
        (|p| p.issuer_url = tenant("organizations"), true),
        (
            |p| p.issuer_url = "https://login.other.test/common/v2.0".into(),
            false,
        ),
    ];
    for (preset, issuer, changes) in [
        (
            ProviderPreset::GenericOauth2,
            "https://op.test".into(),
            &oauth2[..],
        ),
        (
            ProviderPreset::GenericOidc,
            "https://op.test".into(),
            &oidc[..],
        ),
        (ProviderPreset::Microsoft, tenant("common"), &microsoft[..]),
    ] {
        let alias = preset.as_str();
        let mut new = provider(org, alias, ProviderSettings::default());
        new.provider_preset = preset;
        new.issuer_url = issuer;
        let before = providers.create(new).await.unwrap();
        for (index, (change, kept)) in changes.iter().enumerate() {
            let back = providers.update(org, alias, same(&before)).await.unwrap();
            let version = back.provider.version();
            for (account, subject) in [(ada, "5"), (eve, "6")] {
                let link = links.link(account, org, version, subject, None);
                assert!(link.await.unwrap().is_some());
            }
            let mut update = same(&before);
            change(&mut update);
            let updated = providers.update(org, alias, update).await.unwrap();
            let dropped = if *kept { 0 } else { 2 };
            assert_eq!(updated.links_dropped, dropped, "{alias} {index}");
            let found = links.find_by_subject(before.id, "5").await.unwrap();
            assert_eq!(found.is_some(), *kept, "{alias} {index}");
        }
    }
}

fn tenant(name: &str) -> String {
    format!("https://login.microsoftonline.com/{name}/v2.0")
}

/// A sign-in that read the provider before a change links nobody and keeps
/// no token by what it learned.
pub async fn a_sign_in_under_way_writes_nothing_to_a_changed_provider(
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
    let read = providers.create(created).await.unwrap();
    let link = |version, subject| links.link(ada, org, version, subject, None);
    let before = link(read.version(), "1").await.unwrap().unwrap().id;
    let mut update = same(&read);
    update.authorization_endpoint = "https://op.test/new".into();
    let now = providers.update(org, "one", update).await.unwrap().provider;
    assert!(link(read.version(), "2").await.unwrap().is_none());
    // Nor does it rename a link, or remove one.
    link(now.version(), "newer").await.unwrap().unwrap();
    for to in ["renamed", "newer"] {
        let renamed = links.rename_subject(read.version(), "1", to).await;
        assert!(renamed.unwrap().is_none(), "{to}");
        let still = links.find_by_subject(read.id, "1").await.unwrap();
        assert_eq!(still.unwrap().id, before);
    }
    assert!(links.find_by_subject(read.id, "2").await.unwrap().is_none());
    let kept = sealed("token");
    assert!(!tokens.put(read.version(), before, &kept).await.unwrap());
    assert!(tokens.get(org, ada, read.id).await.unwrap().is_none());
    assert!(tokens.put(now.version(), before, &kept).await.unwrap());

    // At once with the change: never one of the old provider after it.
    for round in 0..5 {
        let read = providers.get_by_id(read.id).await.unwrap().unwrap();
        let mut update = same(&read);
        update.userinfo_endpoint = Some(format!("https://{round}.test/user"));
        let (updated, linked) = tokio::join!(
            providers.update(org, "one", update),
            link(read.version(), "3")
        );
        updated.unwrap();
        linked.unwrap();
        assert!(links.find_by_subject(read.id, "3").await.unwrap().is_none());
    }
    assert!(providers.delete(org, "one").await.unwrap());
    assert!(link(now.version(), "4").await.unwrap().is_none());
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
    let first = providers.create(created).await.unwrap().version();
    let one = first.id;
    let created = provider(acme, "two", keeps_tokens());
    let two = providers.create(created).await.unwrap().id;
    let link = |account, subject: &'static str| links.link(account, acme, first, subject, None);
    let adas = link(ada, "1").await.unwrap().unwrap();
    let eves = link(eve, "2").await.unwrap().unwrap();

    let x = sealed("x");
    assert!(!tokens.put(first, Uuid::now_v7(), &x).await.unwrap());
    assert!(tokens.get(acme, ada, one).await.unwrap().is_none());
    assert!(tokens.put(first, adas.id, &sealed("old")).await.unwrap());
    let old = tokens.get(acme, ada, one).await.unwrap().unwrap();
    let kept = sealed("ada");
    assert!(tokens.put(first, adas.id, &kept).await.unwrap());
    let stored = tokens.get(acme, ada, one).await.unwrap().unwrap();
    assert_eq!((stored.link_id, &stored.sealed), (adas.id, &kept));
    assert_ne!(stored.revision, old.revision);
    for (org, account, provider) in [(acme, eve, one), (acme, ada, two), (globex, ada, one)] {
        let other = tokens.get(org, account, provider).await.unwrap();
        assert!(other.is_none());
    }

    assert!(tokens.put(first, eves.id, &sealed("eve")).await.unwrap());
    assert!(links.unlink(acme, ada, one).await.unwrap());
    assert!(tokens.get(acme, ada, one).await.unwrap().is_none());

    // They go when they are no longer to be kept, or refreshed by another
    // client.
    let provider = providers.get_by_id(one).await.unwrap().unwrap();
    type Change = fn(&mut UpdateIdentityProvider);
    let changes: [(Change, bool); 3] = [
        (|p| p.display_name = "Up".into(), true),
        (|p| p.client_id = "other".into(), false),
        (|p| p.settings.store_tokens = false, false),
    ];
    for (index, (change, kept)) in changes.into_iter().enumerate() {
        let back = providers.update(acme, "one", same(&provider)).await;
        let version = back.unwrap().provider.version();
        assert!(tokens.put(version, eves.id, &sealed("eve")).await.unwrap());
        let mut update = same(&provider);
        change(&mut update);
        let updated = providers.update(acme, "one", update).await.unwrap();
        assert_eq!(updated.links_dropped, 0);
        let found = tokens.get(acme, eve, one).await.unwrap();
        assert_eq!(found.is_some(), kept, "change {index}");
    }
    let off = providers.get_by_id(one).await.unwrap().unwrap().version();
    assert!(!tokens.put(off, eves.id, &sealed("late")).await.unwrap());

    // Refreshed elsewhere, they go with the links.
    let back = providers.update(acme, "one", same(&provider)).await;
    let version = back.unwrap().provider.version();
    assert!(tokens.put(version, eves.id, &sealed("eve")).await.unwrap());
    let mut update = same(&provider);
    update.token_endpoint = "https://op.test/new".into();
    let updated = providers.update(acme, "one", update).await.unwrap();
    assert_eq!(updated.links_dropped, 1);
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
    let version = providers.create(created).await.unwrap().version();
    let one = version.id;
    let link = links.link(ada, org, version, "1", None).await.unwrap();
    let link = link.unwrap().id;
    tokens.put(version, link, &sealed("first")).await.unwrap();
    let revision = || async {
        let kept = tokens.get(org, ada, one).await.unwrap();
        kept.unwrap().revision
    };
    let first = revision().await;
    let now = Utc::now().trunc_subsecs(6);
    let claim = |revision, seconds| {
        let now = now + Duration::seconds(seconds);
        tokens.claim_refresh(link, revision, now, now + Duration::seconds(30))
    };
    let (left, right) = tokio::join!(claim(first, 0), claim(first, 0));
    assert!(left.unwrap() ^ right.unwrap());
    assert!(!claim(first, 29).await.unwrap());
    assert!(claim(first, 30).await.unwrap(), "whoever had it is gone");
    // Its failure is everybody's for a while.
    let until = now + Duration::seconds(40);
    tokens.fail_refresh(link, first, until).await.unwrap();
    let kept = tokens.get(org, ada, one).await.unwrap().unwrap();
    assert_eq!(kept.refresh_failed_until, Some(until));
    assert!(!claim(first, 39).await.unwrap());
    assert!(claim(first, 40).await.unwrap());

    assert!(tokens
        .replace(link, first, &sealed("second"))
        .await
        .unwrap());
    let kept = tokens.get(org, ada, one).await.unwrap().unwrap();
    assert_eq!(kept.refresh_failed_until, None);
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
    let version = providers.create(created).await.unwrap().version();
    let one = version.id;
    let link = links.link(ada, org, version, "1", None).await.unwrap();
    let link = link.unwrap().id;
    tokens.put(version, link, &sealed("first")).await.unwrap();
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
