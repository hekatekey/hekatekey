//! Customization of the hosted pages: assets, stylesheets and templates.
//! Run with [`crate::pages_contract!`].

use std::collections::BTreeSet;
use std::sync::Arc;

use hekatekey_identity::storage::UiStore;
use uuid::Uuid;

/// What these scenarios use, which a backend may not have yet.
#[derive(Clone)]
pub struct PagesStores {
    pub ui: Arc<dyn UiStore>,
}

pub async fn an_asset_is_of_one_scope(stores: &PagesStores) {
    let ui = &stores.ui;
    let by = Some(Uuid::now_v7());
    let bytes = [0u8, 159, 146, 150];
    let create = ui.create_asset("global", "logo", "image/png", "abc", &bytes, by);
    let logo = create.await.unwrap();
    assert_eq!(
        (logo.scope.as_str(), logo.kind.as_str()),
        ("global", "logo")
    );
    assert_eq!(
        (logo.content_type.as_str(), logo.sha256.as_str(), logo.size),
        ("image/png", "abc", 4)
    );
    let (read, content) = ui.asset(logo.asset_id).await.unwrap().unwrap();
    assert_eq!((read.asset_id, content), (logo.asset_id, bytes.to_vec()));
    let create = ui.create_asset("global", "icon", "image/png", "def", b"", None);
    let icon = create.await.unwrap();

    let listed = ui.list_assets("global").await.unwrap();
    let ids: BTreeSet<_> = listed.iter().map(|asset| asset.asset_id).collect();
    assert_eq!(ids, BTreeSet::from([logo.asset_id, icon.asset_id]));
    assert_eq!(listed.len(), 2);
    assert!(ui.list_assets("org:other").await.unwrap().is_empty());

    let elsewhere = ui.delete_asset("org:other", logo.asset_id).await;
    assert_eq!(elsewhere.unwrap_err().status_code(), 404);
    ui.delete_asset("global", logo.asset_id).await.unwrap();
    assert!(ui.asset(logo.asset_id).await.unwrap().is_none());
    let again = ui.delete_asset("global", logo.asset_id).await;
    assert_eq!(again.unwrap_err().status_code(), 404);
}

pub async fn one_stylesheet_of_a_scope_is_active(stores: &PagesStores) {
    let ui = &stores.ui;
    assert!(ui.active_stylesheet("global").await.unwrap().is_none());
    let by = Some(Uuid::now_v7());
    let first = ui.put_stylesheet("global", "a{}", by).await.unwrap();
    assert_eq!((first.version, first.active), (1, true));
    assert_eq!((first.source.as_str(), first.created_by), ("a{}", by));
    let other = ui.put_stylesheet("org:x", "x{}", None).await.unwrap();
    assert_eq!(other.version, 1, "each scope counts its own");

    // At once: every one is kept, under a number of its own.
    let (b, c, d) = tokio::join!(
        ui.put_stylesheet("global", "b{}", None),
        ui.put_stylesheet("global", "c{}", None),
        ui.put_stylesheet("global", "d{}", None),
    );
    let mut numbers = [b, c, d].map(|put| put.unwrap().version);
    numbers.sort_unstable();
    assert_eq!(numbers, [2, 3, 4]);
    let state = async || {
        let versions = ui.stylesheet_versions("global").await.unwrap();
        let numbers: Vec<_> = versions.iter().map(|v| v.version).collect();
        assert_eq!(numbers, [4, 3, 2, 1], "newest first");
        let active: Vec<_> = versions.iter().filter(|v| v.active).collect();
        let current = ui.active_stylesheet("global").await.unwrap();
        assert_eq!(
            active.iter().map(|v| v.version).collect::<Vec<_>>(),
            Vec::from_iter(current.as_ref().map(|v| v.version))
        );
        current.map(|v| (v.version, v.source))
    };
    assert_eq!(state().await.unwrap().0, 4);

    ui.activate_stylesheet("global", Some(1)).await.unwrap();
    assert_eq!(state().await, Some((1, "a{}".into())));
    let unknown = ui.activate_stylesheet("global", Some(9)).await;
    assert_eq!(unknown.unwrap_err().status_code(), 404);
    assert_eq!(state().await.unwrap().0, 1, "it stays");
    ui.activate_stylesheet("global", None).await.unwrap();
    assert_eq!(state().await, None);
    let other = ui.active_stylesheet("org:x").await.unwrap();
    assert_eq!(other.unwrap().source, "x{}");
}

pub async fn one_template_of_a_page_is_active(stores: &PagesStores) {
    let ui = &stores.ui;
    let put = async |scope: &str, page: &str, source: &str| {
        let put = ui.put_template(scope, page, source, None).await.unwrap();
        assert!(put.active);
        put.version
    };
    assert_eq!(put("global", "login", "one").await, 1);
    assert_eq!(put("global", "login", "two").await, 2);
    assert_eq!(put("global", "consent", "ask").await, 1);
    assert_eq!(put("org:x", "login", "x").await, 1);
    let active = async || {
        let mut active = ui.active_templates("global").await.unwrap();
        active.sort();
        active
    };
    let consent = ("consent".to_string(), 1, "ask".to_string());
    let login = |version, source: &str| ("login".to_string(), version, source.to_string());
    assert_eq!(active().await, [consent.clone(), login(2, "two")]);

    let activate = ui.activate_template("global", "login", Some(1));
    activate.await.unwrap();
    assert_eq!(active().await, [consent.clone(), login(1, "one")]);
    let versions = ui.template_versions("global", "login").await.unwrap();
    let versions: Vec<_> = versions.iter().map(|v| (v.version, v.active)).collect();
    assert_eq!(versions, [(2, false), (1, true)], "newest first");
    let unknown = ui.activate_template("global", "login", Some(9)).await;
    assert_eq!(unknown.unwrap_err().status_code(), 404);
    assert_eq!(active().await, [consent.clone(), login(1, "one")]);
    let deactivate = ui.activate_template("global", "login", None);
    deactivate.await.unwrap();
    assert_eq!(active().await, [consent]);
    assert_eq!(ui.active_templates("org:x").await.unwrap(), [login(1, "x")]);
}

pub async fn the_fingerprint_follows_what_is_active(stores: &PagesStores) {
    let ui = &stores.ui;
    let fingerprint = async || ui.customization_fingerprint("global").await.unwrap();
    let nothing = fingerprint().await;
    ui.put_stylesheet("global", "a{}", None).await.unwrap();
    let styled = fingerprint().await;
    let put = ui.put_template("global", "login", "one", None);
    put.await.unwrap();
    let both = fingerprint().await;
    let put = ui.put_template("global", "login", "two", None);
    put.await.unwrap();
    let newer = fingerprint().await;
    let all = [&nothing, &styled, &both, &newer];
    for (i, one) in all.iter().enumerate() {
        assert!(!all[..i].contains(one), "{all:?}");
    }
    // Another scope changes nothing here, and going back is going back.
    ui.put_stylesheet("org:x", "x{}", None).await.unwrap();
    assert_eq!(fingerprint().await, newer);
    let back = ui.activate_template("global", "login", Some(1));
    back.await.unwrap();
    assert_eq!(fingerprint().await, both);
    let off = ui.activate_template("global", "login", None);
    off.await.unwrap();
    assert_eq!(fingerprint().await, styled);
    ui.activate_stylesheet("global", None).await.unwrap();
    assert_eq!(fingerprint().await, nothing);
}
