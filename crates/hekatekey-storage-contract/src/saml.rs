//! SAML: signing keys, Service Providers, who is signed in to them and how
//! they know a user. Run with [`crate::saml_contract!`],
//! [`crate::saml_keycloak_contract!`] and [`crate::saml_session_contract!`].

use std::sync::Arc;

use chrono::{DateTime, Duration, SubsecRound, Utc};
use hekatekey_identity::broker::{
    FederatedIdentityStore, IdentityProviderStore, NewIdentityProvider, ProviderPreset,
    ProviderSettings, ProviderVersion,
};
use hekatekey_identity::keycloak_storage::KeycloakRole;
use hekatekey_identity::role::{MemberStatus, Role};
use hekatekey_identity::saml::keys::{generate_saml_signing_key, NewSamlSigningKey};
use hekatekey_identity::saml::models::{
    GroupMapping, MetadataSource, MetadataUpdate, NewSamlIdentityProvider, NewSamlServiceProvider,
    SamlAuthRequestRecord, SamlClientSettings, SamlIdentityProvider, SamlPrincipal,
    SamlProviderSettings, SamlServiceProvider, UpdateSamlIdentityProvider,
    UpdateSamlServiceProvider,
};
use hekatekey_identity::saml::store::{
    KeyStepOutcome, NewSamlParticipant, SamlConfigurationStorage, SamlStorage,
};
use hekatekey_identity::saml::{NAMEID_FORMAT_PERSISTENT, NAMEID_FORMAT_TRANSIENT};
use hekatekey_identity::session::SessionLimits;
use hekatekey_identity::signing_key::{
    open_private_key, seal_private_key, KeyEncryptionKey, KeyEncryptionKeyRing, SigningKeyState,
};
use hekatekey_identity::storage::Storage;
use serde_json::json;
use uuid::Uuid;

use crate::Stores;

fn kek() -> KeyEncryptionKey {
    KeyEncryptionKey::from_bytes(&[42; 32]).unwrap()
}

fn candidate(now: DateTime<Utc>) -> NewSamlSigningKey {
    let key = generate_saml_signing_key(now).unwrap();
    NewSamlSigningKey {
        sealed_private: seal_private_key(&kek(), &key.kid, &key.private_pkcs8).unwrap(),
        kid: key.kid,
        certificate_pem: key.certificate_pem,
        created_at: key.created_at,
    }
}

/// Every key's id and state, newest first.
async fn states(saml: &Arc<dyn SamlConfigurationStorage>) -> Vec<(String, SigningKeyState)> {
    let keys = saml.list_saml_keys().await.unwrap();
    keys.into_iter().map(|key| (key.kid, key.state)).collect()
}

/// The SAML stores and the others of the same backend.
pub struct SamlStores {
    pub saml: Arc<dyn SamlConfigurationStorage>,
    pub identity_providers: Arc<dyn IdentityProviderStore>,
    /// Accounts linked to SAML providers.
    pub links: Arc<dyn FederatedIdentityStore>,
    pub stores: Stores,
}

impl From<Storage> for SamlStores {
    fn from(storage: Storage) -> Self {
        SamlStores {
            saml: storage.saml.clone(),
            identity_providers: storage.identity_providers.clone(),
            links: storage.saml_identities.clone(),
            stores: storage.into(),
        }
    }
}

/// The SAML stores with who is signed in, and the others of the same backend.
pub struct SamlSessionStores {
    pub saml: Arc<dyn SamlStorage>,
    pub stores: Stores,
}

impl From<Storage> for SamlSessionStores {
    fn from(storage: Storage) -> Self {
        SamlSessionStores {
            saml: storage.saml.clone(),
            stores: storage.into(),
        }
    }
}

pub async fn a_saml_key_is_rolled_over_one_step_at_a_time(SamlStores { saml, .. }: &SamlStores) {
    use SigningKeyState::{Active, Next, Retired, Retiring};
    let start = Utc::now().trunc_subsecs(6);
    let at = |minutes| start + Duration::minutes(minutes);
    assert!(saml.active_saml_key().await.unwrap().is_none());
    assert!(states(saml).await.is_empty());

    // The first key signs at once, and a second candidate changes nothing.
    let (first, late) = (candidate(at(0)), candidate(at(1)));
    saml.ensure_active_saml_key(&first).await.unwrap();
    saml.ensure_active_saml_key(&late).await.unwrap();
    let (active, sealed) = saml.active_saml_key().await.unwrap().unwrap();
    assert_eq!((&active.kid, active.state), (&first.kid, Active));
    assert_eq!(active.certificate_pem, first.certificate_pem);
    assert_eq!(active.created_at, at(0));
    assert_eq!(sealed, first.sealed_private);
    let ring = KeyEncryptionKeyRing::new(kek());
    assert!(open_private_key(&ring, &active.kid, &sealed).is_ok());

    // The next key waits. There is one, whoever asks.
    let second = candidate(at(2));
    let (next, new) = saml.prepare_saml_key(&second).await.unwrap();
    assert_eq!((&next.kid, next.state, new), (&second.kid, Next, true));
    assert_eq!((next.activated_at, next.retired_at), (None, None));
    let again = saml.prepare_saml_key(&late).await.unwrap();
    assert_eq!(again, (next.clone(), false));
    let (active, _) = saml.active_saml_key().await.unwrap().unwrap();
    assert_eq!(active.kid, first.kid);

    // The key that signs stays, and so does everything about an unknown one.
    let refused = saml.retire_saml_key(&first.kid, at(3)).await.unwrap();
    assert_eq!(refused, KeyStepOutcome::Refused(active));
    let unknown = [
        saml.activate_saml_key("unknown", at(3)).await.unwrap(),
        saml.retire_saml_key("unknown", at(3)).await.unwrap(),
    ];
    assert_eq!(unknown, [KeyStepOutcome::Unknown, KeyStepOutcome::Unknown]);

    let KeyStepOutcome::Changed(active) = saml.activate_saml_key(&second.kid, at(4)).await.unwrap()
    else {
        panic!("the prepared key is activated");
    };
    assert_eq!((active.state, active.activated_at), (Active, Some(at(4))));
    // Asked again later, it keeps the time it was activated.
    let again = saml.activate_saml_key(&second.kid, at(5)).await.unwrap();
    assert_eq!(again, KeyStepOutcome::Unchanged(active.clone()));
    let (signs, sealed) = saml.active_saml_key().await.unwrap().unwrap();
    assert_eq!((signs, sealed), (active, second.sealed_private));
    let expected = [(second.kid.clone(), Active), (first.kid.clone(), Retiring)];
    assert_eq!(states(saml).await, expected);

    // There is no way back to a key that stopped signing.
    let back = saml.activate_saml_key(&first.kid, at(6)).await.unwrap();
    assert!(matches!(back, KeyStepOutcome::Refused(key) if key.state == Retiring));
    let KeyStepOutcome::Changed(retired) = saml.retire_saml_key(&first.kid, at(7)).await.unwrap()
    else {
        panic!("the previous key is retired");
    };
    assert_eq!((retired.state, retired.retired_at), (Retired, Some(at(7))));
    let again = saml.retire_saml_key(&first.kid, at(8)).await.unwrap();
    assert_eq!(again, KeyStepOutcome::Unchanged(retired));

    // A prepared key can be withdrawn, which makes room for another.
    let (unwanted, wanted) = (candidate(at(9)), candidate(at(10)));
    saml.prepare_saml_key(&unwanted).await.unwrap();
    let withdrawn = saml.retire_saml_key(&unwanted.kid, at(9)).await.unwrap();
    assert!(matches!(withdrawn, KeyStepOutcome::Changed(key) if key.state == Retired));
    assert!(saml.prepare_saml_key(&wanted).await.unwrap().1);
    let expected = [
        (wanted.kid, Next),
        (unwanted.kid, Retired),
        (second.kid, Active),
        (first.kid, Retired),
    ];
    assert_eq!(states(saml).await, expected);
}

pub async fn instances_agree_on_one_saml_key(SamlStores { saml, .. }: &SamlStores) {
    let now = Utc::now().trunc_subsecs(6);
    let instances = || {
        (0..6).map(|_| {
            let (saml, candidate) = (saml.clone(), candidate(now));
            (saml, candidate)
        })
    };
    let first: Vec<_> = instances()
        .map(|(saml, key)| tokio::spawn(async move { saml.ensure_active_saml_key(&key).await }))
        .collect();
    for instance in first {
        instance.await.unwrap().unwrap();
    }
    assert_eq!(states(saml).await.len(), 1);

    let prepared: Vec<_> = instances()
        .map(|(saml, key)| tokio::spawn(async move { saml.prepare_saml_key(&key).await }))
        .collect();
    let mut answers = Vec::new();
    for instance in prepared {
        answers.push(instance.await.unwrap().unwrap());
    }
    assert!(answers.iter().all(|(key, _)| *key == answers[0].0));
    assert_eq!(answers.iter().filter(|(_, new)| *new).count(), 1);

    // One of the simultaneous activations changes the key.
    let next = answers.remove(0).0.kid;
    let activated: Vec<_> = (0..6)
        .map(|_| {
            let (saml, next) = (saml.clone(), next.clone());
            tokio::spawn(async move { saml.activate_saml_key(&next, now).await })
        })
        .collect();
    let mut changed = 0;
    for instance in activated {
        match instance.await.unwrap().unwrap() {
            KeyStepOutcome::Changed(_) => changed += 1,
            KeyStepOutcome::Unchanged(_) => {}
            other => panic!("{other:?}"),
        }
    }
    assert_eq!(changed, 1);
    let (active, _) = saml.active_saml_key().await.unwrap().unwrap();
    assert_eq!(active.kid, next);
    assert_eq!(states(saml).await.len(), 2);
}

async fn org(stores: &Stores, name: &str) -> Uuid {
    let org = stores.orgs.create_organization(name).await.unwrap();
    org.org_id
}

async fn member(stores: &Stores, org_id: Uuid, email: &str) -> Uuid {
    let user = stores
        .orgs
        .upsert_user(Uuid::now_v7(), Some(email), None)
        .await
        .unwrap();
    stores
        .orgs
        .add_member(org_id, user.user_id, Role::Member, MemberStatus::Active)
        .await
        .unwrap();
    user.user_id
}

async fn session(stores: &Stores, org_id: Uuid, user_id: Uuid) -> Uuid {
    let limits = SessionLimits::lasting(Duration::hours(1));
    session_with(stores, org_id, user_id, limits).await
}

async fn session_with(stores: &Stores, org_id: Uuid, user_id: Uuid, limits: SessionLimits) -> Uuid {
    stores
        .sessions
        .create_session(crate::started(
            Uuid::new_v4(),
            user_id,
            org_id,
            limits,
            None,
            None,
        ))
        .await
        .unwrap()
        .unwrap()
        .session_id
}

pub(crate) fn new_sp(
    org_id: Uuid,
    entity_id: &str,
    url_name: Option<&str>,
) -> NewSamlServiceProvider {
    NewSamlServiceProvider {
        org_id,
        entity_id: entity_id.into(),
        acs_url: format!("https://{entity_id}/acs"),
        slo_url: Some(format!("https://{entity_id}/slo")),
        sp_x509_cert_pem: None,
        sign_response: true,
        sign_assertion: false,
        name_id_format: NAMEID_FORMAT_PERSISTENT.into(),
        enabled: true,
        settings: SamlClientSettings {
            idp_initiated_url_name: url_name.map(str::to_string),
            assertion_lifespan: Some(90),
            redirect_uris: vec!["https://other.test/acs".into()],
            ..SamlClientSettings::default()
        },
    }
}

fn update_of(sp: &SamlServiceProvider) -> UpdateSamlServiceProvider {
    UpdateSamlServiceProvider {
        entity_id: sp.entity_id.clone(),
        acs_url: sp.acs_url.clone(),
        slo_url: sp.slo_url.clone(),
        sp_x509_cert_pem: sp.sp_x509_cert_pem.clone(),
        sign_response: sp.sign_response,
        sign_assertion: sp.sign_assertion,
        name_id_format: sp.name_id_format.clone(),
        enabled: sp.enabled,
        settings: sp.settings.clone(),
    }
}

pub async fn a_service_provider_keeps_its_settings(SamlStores { saml, stores, .. }: &SamlStores) {
    let (acme, other) = (org(stores, "Acme").await, org(stores, "Other").await);
    let input = new_sp(acme, "one.test", Some("one"));
    let one = saml.create_service_provider(&input).await.unwrap();
    assert_eq!(one.settings, input.settings);
    let found = saml.get_service_provider_by_url_name(acme, "one").await;
    assert_eq!(found.unwrap().as_ref(), Some(&one));

    // The name is one client's, in its own organization.
    let found = saml.get_service_provider_by_url_name(other, "one").await;
    assert!(found.unwrap().is_none());
    let taken = new_sp(acme, "two.test", Some("one"));
    assert!(saml.create_service_provider(&taken).await.is_err());
    let elsewhere = new_sp(other, "one.test", Some("one"));
    saml.create_service_provider(&elsewhere).await.unwrap();
    // Having none is not a name.
    for entity_id in ["three.test", "four.test"] {
        let unnamed = new_sp(acme, entity_id, None);
        saml.create_service_provider(&unnamed).await.unwrap();
    }

    let mut update = update_of(&one);
    update.settings.idp_initiated_url_name = Some("renamed".into());
    update.settings.force_post_binding = false;
    let updated = saml.update_service_provider(acme, one.id, &update).await;
    assert_eq!(updated.unwrap().unwrap().settings, update.settings);
    let found = saml.get_service_provider_by_url_name(acme, "one").await;
    assert!(found.unwrap().is_none());
}

pub(crate) fn participant(
    sp: &SamlServiceProvider,
    user_id: Uuid,
    session_id: Uuid,
) -> NewSamlParticipant {
    NewSamlParticipant {
        session_id,
        org_id: sp.org_id,
        user_id,
        sp_id: sp.id,
        idp_entity_id: "https://idp.test".into(),
        session_index: format!("_{}", session_id.simple()),
        name_id: "G-1".into(),
        name_id_format: NAMEID_FORMAT_TRANSIENT.into(),
    }
}

pub async fn an_ended_session_leaves_its_service_providers_to_be_told(
    SamlSessionStores { saml, stores }: &SamlSessionStores,
) {
    let (hour, none) = (Duration::hours(1), Duration::zero());
    let acme = org(stores, "Acme").await;
    let user = member(stores, acme, "a@acme.test").await;
    let (ended, open) = (
        session(stores, acme, user).await,
        session(stores, acme, user).await,
    );
    let mut sps = Vec::new();
    for name in ["one.test", "two.test", "three.test"] {
        let sp = saml
            .create_service_provider(&new_sp(acme, name, None))
            .await;
        sps.push(sp.unwrap());
    }
    for sp in &sps {
        for session_id in [ended, open] {
            let first = participant(sp, user, session_id);
            saml.record_participant(&first).await.unwrap();
        }
    }
    // The latest sign-in to a Service Provider is the one it remembers.
    let again = NewSamlParticipant {
        name_id: "G-2".into(),
        ..participant(&sps[0], user, ended)
    };
    saml.record_participant(&again).await.unwrap();
    let recorded = saml.participants_of_session(ended).await.unwrap();
    assert_eq!(recorded.len(), 3);
    assert_eq!(recorded[0].participant, again);

    let index = |sp: &SamlServiceProvider, index: &str| {
        let (saml, sp_id, index) = (saml.clone(), sp.id, index.to_string());
        async move {
            saml.participant_by_index(acme, sp_id, &index)
                .await
                .unwrap()
        }
    };
    let found = index(&sps[0], &again.session_index).await;
    assert_eq!(found.as_ref(), Some(&recorded[0]));
    assert!(index(&sps[0], "_other").await.is_none());

    // Nobody is told while the session lasts.
    assert!(saml
        .claim_ended_participants(9, hour)
        .await
        .unwrap()
        .is_empty());
    let [first, second, third] = [recorded[0].id, recorded[1].id, recorded[2].id];
    let waiting = saml.defer_participants(&[first], hour).await.unwrap();
    assert_eq!(waiting, [first]);
    stores.sessions.revoke_session(ended).await.unwrap();

    // The browser is on its way to the first; the others are leased once.
    let claimed = saml.claim_ended_participants(9, hour).await.unwrap();
    let mut ids: Vec<Uuid> = claimed.iter().map(|p| p.id).collect();
    ids.sort();
    let mut expected = vec![second, third];
    expected.sort();
    assert_eq!(ids, expected);
    assert!(saml
        .claim_ended_participants(9, hour)
        .await
        .unwrap()
        .is_empty());

    // Those the worker is telling are not the browser's any more.
    let all = [first, second, third];
    let waiting = saml.defer_participants(&all, hour).await.unwrap();
    assert_eq!(waiting, [first]);

    // One attempt may come again, the other was the last.
    saml.participant_failed(second, Some(none), "503")
        .await
        .unwrap();
    saml.participant_failed(third, None, "400").await.unwrap();
    let claimed = saml.claim_ended_participants(9, hour).await.unwrap();
    assert_eq!(claimed.len(), 1);
    assert_eq!((claimed[0].id, claimed[0].attempts), (second, 1));

    // Whoever finishes a participant does it alone, and it is then gone.
    assert!(saml.finish_participant(first).await.unwrap());
    assert!(!saml.finish_participant(first).await.unwrap());
    assert!(saml.finish_participant(second).await.unwrap());
    assert!(!saml.finish_participant(third).await.unwrap());
    assert!(saml
        .participants_of_session(ended)
        .await
        .unwrap()
        .is_empty());
    assert!(index(&sps[0], &again.session_index).await.is_none());

    let later = Utc::now() + Duration::minutes(1);
    assert_eq!(saml.prune_participants(later).await.unwrap(), 3);
    let left = saml.participants_of_session(open).await.unwrap();
    assert_eq!(left.len(), 3);

    // Signed in to again, one that was given up on is to be told anew.
    saml.participant_failed(left[0].id, None, "400")
        .await
        .unwrap();
    assert_eq!(saml.participants_of_session(open).await.unwrap().len(), 2);
    let once_more = participant(&sps[0], user, open);
    saml.record_participant(&once_more).await.unwrap();
    let recorded = saml.participants_of_session(open).await.unwrap();
    assert_eq!(recorded.len(), 3);
    assert!(recorded.iter().all(|p| p.attempts == 0));
    stores.sessions.revoke_session(open).await.unwrap();
    assert_eq!(
        saml.claim_ended_participants(9, hour).await.unwrap().len(),
        3
    );
}

pub async fn a_replaced_session_is_no_logout(
    SamlSessionStores { saml, stores }: &SamlSessionStores,
) {
    let hour = Duration::hours(1);
    let acme = org(stores, "Acme").await;
    let user = member(stores, acme, "a@acme.test").await;
    let one = saml
        .create_service_provider(&new_sp(acme, "one.test", None))
        .await
        .unwrap();
    let two = saml
        .create_service_provider(&new_sp(acme, "two.test", None))
        .await
        .unwrap();
    let signed_in = async |sp: &SamlServiceProvider, name: &str| {
        let found = saml.participants_by_name_id(acme, sp.id, name).await;
        let mut sessions: Vec<Uuid> = found
            .unwrap()
            .iter()
            .map(|found| found.participant.session_id)
            .collect();
        sessions.sort();
        sessions
    };
    let old = session(stores, acme, user).await;
    for sp in [&one, &two] {
        let first = participant(sp, user, old);
        saml.record_participant(&first).await.unwrap();
    }
    assert_eq!(signed_in(&one, "G-1").await, [old]);
    assert!(signed_in(&one, "G-2").await.is_empty());

    // The new session has them, under the index they know; the one that
    // signed in to it already stays as it is.
    let new = session(stores, acme, user).await;
    saml.record_participant(&participant(&two, user, new))
        .await
        .unwrap();
    saml.move_participants(old, new).await.unwrap();
    let index = participant(&one, user, old).session_index;
    let moved = saml.participant_by_index(acme, one.id, &index).await;
    assert_eq!(moved.unwrap().unwrap().participant.session_id, new);
    let kept = saml.participants_of_session(new).await.unwrap();
    assert_eq!(kept.len(), 2);
    let left = saml.participants_of_session(old).await.unwrap();
    assert_eq!(left.len(), 1);
    assert_eq!(left[0].participant.sp_id, two.id);

    // Forgotten, nobody is told.
    saml.forget_participants(old).await.unwrap();
    stores.sessions.revoke_session(old).await.unwrap();
    let due = saml.claim_ended_participants(9, hour).await.unwrap();
    assert!(due.is_empty());
    assert_eq!(signed_in(&one, "G-1").await, [new]);
    stores.sessions.revoke_session(new).await.unwrap();
    assert!(signed_in(&one, "G-1").await.is_empty());
    let due = saml.claim_ended_participants(9, hour).await.unwrap();
    assert_eq!(due.len(), 2);

    // Past its idle limit, a session is over and nobody signed out of it.
    let limits = SessionLimits {
        idle: Some(-hour),
        ..SessionLimits::lasting(hour)
    };
    let idle = session_with(stores, acme, user, limits).await;
    let left = participant(&one, user, idle);
    saml.record_participant(&left).await.unwrap();
    assert_eq!(signed_in(&one, "G-1").await, [idle]);
    let due = saml.claim_ended_participants(9, hour).await.unwrap();
    assert!(due.is_empty());
    assert_eq!(saml.participants_of_session(idle).await.unwrap().len(), 1);
}

/// An OAuth client and a SAML one never have the same name in an
/// organization, whoever comes first.
pub async fn a_client_name_is_one_clients(SamlStores { saml, stores, .. }: &SamlStores) {
    let keycloak = stores.keycloak.clone();
    let keycloak = keycloak.expect("a backend with SAML has a KeycloakStore");
    let (acme, other) = (org(stores, "Acme").await, org(stores, "Other").await);
    let client = crate::keycloak::client(stores, acme).await;
    let set = keycloak.set_keycloak_client_id(acme, "web", &client).await;
    assert!(set.unwrap());

    let taken = saml
        .create_service_provider(&new_sp(acme, "web", None))
        .await;
    assert_eq!(taken.unwrap_err().status_code(), 400);
    let elsewhere = new_sp(other, "web", None);
    saml.create_service_provider(&elsewhere).await.unwrap();
    let portal = saml
        .create_service_provider(&new_sp(acme, "portal", None))
        .await
        .unwrap();
    let mut renamed = update_of(&portal);
    renamed.entity_id = "web".into();
    let renamed = saml.update_service_provider(acme, portal.id, &renamed);
    assert_eq!(renamed.await.unwrap_err().status_code(), 400);
    let set = keycloak.set_keycloak_client_id(acme, "portal", &client);
    assert!(!set.await.unwrap());
    // Client's existing alias stays intact after the rejected SAML conflict.
    assert_eq!(
        keycloak
            .keycloak_client_id(acme, &client)
            .await
            .unwrap()
            .as_deref(),
        Some("web")
    );

    // Renaming back to a client's own internal `client_id` must also fail if a
    // SAML SP claimed that entity_id while the OAuth client was aliased away.
    let self_clash = crate::keycloak::client_with_id(stores, acme, "sp-self-clash".into()).await;
    assert!(keycloak
        .set_keycloak_client_id(acme, "sp-self-clash-moved", &self_clash)
        .await
        .unwrap());
    saml.create_service_provider(&new_sp(acme, "sp-self-clash", None))
        .await
        .unwrap();
    assert!(!keycloak
        .set_keycloak_client_id(acme, "sp-self-clash", &self_clash)
        .await
        .unwrap());
    assert_eq!(
        keycloak
            .keycloak_client_id(acme, &self_clash)
            .await
            .unwrap()
            .as_deref(),
        Some("sp-self-clash-moved")
    );

    // At the same time, one of the two gets it.
    for n in 0..8 {
        let name = format!("race-{n}");
        let client = crate::keycloak::client(stores, acme).await;
        let sp = new_sp(acme, &name, None);
        let (created, set) = tokio::join!(
            saml.create_service_provider(&sp),
            keycloak.set_keycloak_client_id(acme, &name, &client),
        );
        assert_ne!(created.is_ok(), set.unwrap(), "{name}");
    }
}

/// A SAML client's roles are of its own realm.
pub async fn a_saml_clients_roles_are_of_its_realm(SamlStores { saml, stores, .. }: &SamlStores) {
    let keycloak = stores.keycloak.clone();
    let keycloak = keycloak.expect("a backend with SAML has a KeycloakStore");
    let (acme, other) = (org(stores, "Acme").await, org(stores, "Other").await);
    let portal = saml
        .create_service_provider(&new_sp(acme, "portal", None))
        .await
        .unwrap();
    let role = |client_id: String| KeycloakRole {
        role_id: Uuid::now_v7(),
        client_id: Some(client_id),
        name: "reader".into(),
        description: None,
        attributes: serde_json::json!({}),
    };
    let reader = role(format!("saml:{}", portal.id));
    let refused = keycloak.create_role(other, &reader).await.unwrap_err();
    assert!(refused.is_not_found());
    let nobodys = role(format!("saml:{}", Uuid::now_v7()));
    let refused = keycloak.create_role(acme, &nobodys).await.unwrap_err();
    assert!(refused.is_not_found());
    assert!(keycloak.create_role(acme, &reader).await.unwrap());
    assert!(!keycloak.create_role(acme, &reader).await.unwrap());
}

pub async fn a_persistent_name_id_is_given_once(SamlStores { saml, stores, .. }: &SamlStores) {
    let acme = org(stores, "Acme").await;
    let user = member(stores, acme, "a@acme.test").await;
    let asked: Vec<_> = (0..6)
        .map(|n| {
            let saml = saml.clone();
            tokio::spawn(async move {
                let candidate = format!("G-{n}");
                saml.persistent_name_id(acme, user, "one.test", &candidate)
                    .await
            })
        })
        .collect();
    let mut answers = Vec::new();
    for answer in asked {
        answers.push(answer.await.unwrap().unwrap());
    }
    assert!(answers.iter().all(|answer| *answer == answers[0]));
    // Another client, and another user, get their own.
    let other = saml
        .persistent_name_id(acme, user, "two.test", "G-other")
        .await;
    assert_eq!(other.unwrap(), "G-other");
    let someone = member(stores, acme, "b@acme.test").await;
    let theirs = saml
        .persistent_name_id(acme, someone, "one.test", "G-b")
        .await;
    assert_eq!(theirs.unwrap(), "G-b");
    let again = saml
        .persistent_name_id(acme, user, "one.test", "G-new")
        .await;
    assert_eq!(again.unwrap(), answers[0]);

    // Other attributes come and go around it, and it changes when named.
    let keycloak = stores.keycloak.clone();
    let keycloak = keycloak.expect("a backend with SAML has a KeycloakStore");
    let known = async || {
        let asked = saml.persistent_name_id(acme, user, "one.test", "G-new");
        asked.await.unwrap()
    };
    for team in ["blue", "red"] {
        let attributes = json!({ "team": [team] });
        let set = keycloak.set_user_attributes(acme, user, &attributes);
        set.await.unwrap();
        assert_eq!(known().await, answers[0]);
    }
    let stored = keycloak.user_attributes(acme, &[user]).await.unwrap();
    assert_eq!(stored[&user]["team"], json!(["red"]));
    let named = json!({ "saml.persistent.name.id.for.one.test": ["G-given"] });
    keycloak
        .set_user_attributes(acme, user, &named)
        .await
        .unwrap();
    assert_eq!(known().await, "G-given");
    let stored = keycloak.user_attributes(acme, &[user]).await.unwrap();
    assert!(stored[&user].get("team").is_none());
}

pub async fn a_realm_may_have_its_own_saml_key(SamlStores { saml, stores, .. }: &SamlStores) {
    let now = Utc::now().trunc_subsecs(6);
    let (acme, other) = (org(stores, "Acme").await, org(stores, "Other").await);
    assert!(saml.realm_saml_key(acme).await.unwrap().is_none());
    for key in [candidate(now), candidate(now)] {
        saml.set_realm_saml_key(acme, &key).await.unwrap();
        let (stored, sealed) = saml.realm_saml_key(acme).await.unwrap().unwrap();
        assert_eq!((stored.kid, stored.created_at), (key.kid, now));
        assert_eq!(stored.certificate_pem, key.certificate_pem);
        assert_eq!(sealed, key.sealed_private);
    }
    assert!(saml.realm_saml_key(other).await.unwrap().is_none());
    // It is not one of the deployment's.
    assert!(saml.list_saml_keys().await.unwrap().is_empty());
    assert!(saml.delete_realm_saml_key(acme).await.unwrap());
    assert!(!saml.delete_realm_saml_key(acme).await.unwrap());
}

fn provider(org_id: Uuid, alias: &str) -> NewSamlIdentityProvider {
    NewSamlIdentityProvider {
        org_id,
        alias: alias.into(),
        display_name: "Acme SSO".into(),
        entity_id: "https://idp.test".into(),
        sso_url: "https://idp.test/sso".into(),
        x509_certs_pem: vec!["one".into(), "two".into()],
        name_id_format: NAMEID_FORMAT_PERSISTENT.into(),
        want_assertions_signed: true,
        enabled: true,
        jit_provisioning: false,
        settings: SamlProviderSettings::default(),
        metadata_valid_until: None,
        metadata_refresh_at: None,
        metadata_signed: false,
    }
}

pub async fn an_identity_provider_keeps_its_settings(SamlStores { saml, stores, .. }: &SamlStores) {
    let org = org(stores, "Acme").await;
    let now = Utc::now().trunc_subsecs(6);
    let plain = saml.create_provider(&provider(org, "plain")).await.unwrap();
    assert_eq!(plain.settings, SamlProviderSettings::default());
    assert_eq!(plain.metadata_valid_until, None);

    let settings = SamlProviderSettings {
        link_by_email: true,
        allow_idp_initiated: true,
        group_mappings: vec![GroupMapping {
            value: "engineering".into(),
            group_id: Uuid::now_v7(),
        }],
        metadata: Some(MetadataSource {
            url: "https://idp.test/metadata".into(),
            certificate_pem: Some("pinned".into()),
        }),
        principal: SamlPrincipal::Attribute("employeeNumber".into()),
        sync_mode: hekatekey_identity::idp_mapper::SyncMode::Force,
    };
    let update = UpdateSamlIdentityProvider {
        display_name: plain.display_name.clone(),
        entity_id: plain.entity_id.clone(),
        sso_url: plain.sso_url.clone(),
        x509_certs_pem: plain.x509_certs_pem.clone(),
        name_id_format: plain.name_id_format.clone(),
        want_assertions_signed: true,
        enabled: true,
        jit_provisioning: false,
        settings: settings.clone(),
        metadata_valid_until: Some(now),
        metadata_refresh_at: Some(now),
        metadata_signed: true,
    };
    let updated = saml.update_provider(&plain, &update).await.unwrap();
    assert!(updated.unwrap().updated_at > plain.updated_at);
    // `plain` is no longer what is stored.
    assert!(saml
        .update_provider(&plain, &update)
        .await
        .unwrap()
        .is_none());
    // Found whatever the case of the alias.
    let found = saml.get_provider_by_alias(org, "PLAIN").await.unwrap();
    let found = found.unwrap();
    assert_eq!(found.settings, settings);
    assert_eq!(found.metadata_valid_until, Some(now));
    assert!(found.metadata_signed && !plain.metadata_signed);
    assert_eq!(found.x509_certs_pem, ["one", "two"]);
}

pub async fn provider_metadata_is_refreshed_once_and_not_over_a_change(
    SamlStores { saml, stores, .. }: &SamlStores,
) {
    let org = org(stores, "Acme").await;
    let now = Utc::now().trunc_subsecs(6);
    let at = |minutes| now + Duration::minutes(minutes);
    let claim = |id, when, next| saml.claim_metadata_refresh(id, when, next);

    let without = saml
        .create_provider(&provider(org, "manual"))
        .await
        .unwrap();
    assert!(!claim(without.id, at(1), at(2)).await.unwrap());

    let mut new = provider(org, "by-url");
    new.metadata_refresh_at = Some(at(10));
    let read = saml.create_provider(&new).await.unwrap();
    assert!(!claim(read.id, at(9), at(14)).await.unwrap());
    let (one, other) = tokio::join!(
        claim(read.id, at(10), at(15)),
        claim(read.id, at(10), at(15))
    );
    assert!(one.unwrap() ^ other.unwrap());
    assert!(!claim(read.id, at(14), at(20)).await.unwrap());

    let update = MetadataUpdate {
        sso_url: "https://idp.test/new".into(),
        x509_certs_pem: vec!["three".into()],
        valid_until: Some(at(60)),
        refresh_at: at(30),
        signed: true,
    };
    let stored = saml.update_metadata(&read, &update).await.unwrap().unwrap();
    assert_eq!(stored.sso_url, update.sso_url);
    assert_eq!(stored.x509_certs_pem, update.x509_certs_pem);
    assert_eq!(stored.metadata_valid_until, update.valid_until);
    assert_eq!(stored.settings, read.settings);
    assert!(stored.metadata_signed);
    assert!(!claim(read.id, at(29), at(40)).await.unwrap());
    assert!(claim(read.id, at(30), at(40)).await.unwrap());

    // `read` is no longer what is stored.
    assert!(saml
        .update_metadata(&read, &update)
        .await
        .unwrap()
        .is_none());
    assert!(saml
        .update_metadata(&stored, &update)
        .await
        .unwrap()
        .is_some());
}

pub async fn a_link_goes_with_its_provider(
    SamlStores {
        saml,
        links,
        stores,
        ..
    }: &SamlStores,
) {
    let org = org(stores, "Acme").await;
    let mut users = Vec::new();
    for email in ["ada@acme.test", "eve@acme.test"] {
        let user = stores
            .orgs
            .upsert_user(Uuid::now_v7(), Some(email), None)
            .await;
        let user = user.unwrap().user_id;
        let member = (Role::Member, MemberStatus::Active);
        let joined = stores.orgs.add_member(org, user, member.0, member.1).await;
        joined.unwrap();
        users.push(user);
    }
    let [ada, eve] = users[..] else { panic!() };
    // The same entity id: only the provider tells their subjects apart.
    let one = saml.create_provider(&provider(org, "one")).await.unwrap();
    let two = saml.create_provider(&provider(org, "two")).await.unwrap();
    let version = |provider: &SamlIdentityProvider| ProviderVersion {
        id: provider.id,
        updated_at: provider.updated_at,
    };
    let link = |user, provider: &SamlIdentityProvider| {
        links.link(user, org, version(provider), "subject", None)
    };
    let holder = |provider| async move {
        let found = links.find_by_subject(provider, "subject").await.unwrap();
        found.map(|link| link.account_id)
    };
    link(ada, &one).await.unwrap().unwrap();
    assert_eq!(holder(one.id).await, Some(ada));
    assert_eq!(holder(two.id).await, None);
    link(eve, &two).await.unwrap().unwrap();
    // Who has it keeps it.
    assert_eq!(link(eve, &one).await.unwrap().unwrap().account_id, ada);
    let of_ada = links.list_for_account(org, ada).await.unwrap();
    assert_eq!(of_ada.len(), 1);
    assert_eq!(of_ada[0].provider_id, one.id);

    assert!(links.unlink(org, ada, one.id).await.unwrap());
    assert!(!links.unlink(org, ada, one.id).await.unwrap());
    assert_eq!(holder(one.id).await, None);

    // Another entity id is another provider's subjects.
    link(ada, &one).await.unwrap().unwrap();
    let mut update = UpdateSamlIdentityProvider {
        display_name: "Renamed".into(),
        entity_id: one.entity_id.clone(),
        sso_url: one.sso_url.clone(),
        x509_certs_pem: one.x509_certs_pem.clone(),
        name_id_format: one.name_id_format.clone(),
        want_assertions_signed: true,
        enabled: true,
        jit_provisioning: false,
        settings: SamlProviderSettings::default(),
        metadata_valid_until: None,
        metadata_refresh_at: None,
        metadata_signed: false,
    };
    let one = saml.update_provider(&one, &update).await.unwrap().unwrap();
    assert_eq!(holder(one.id).await, Some(ada));
    update.entity_id = "https://other.test".into();
    let before = one;
    let one = saml.update_provider(&before, &update).await.unwrap();
    let one = one.unwrap();
    assert_eq!(holder(one.id).await, None);
    // A sign-in that read it before the change links nobody.
    assert!(link(ada, &before).await.unwrap().is_none());

    // And so is what tells its users apart.
    let mut one = one;
    for principal in [
        SamlPrincipal::Attribute("number".into()),
        SamlPrincipal::Attribute("badge".into()),
        SamlPrincipal::FriendlyAttribute("badge".into()),
        SamlPrincipal::Subject,
    ] {
        link(ada, &one).await.unwrap().unwrap();
        update.settings.principal = principal;
        one = saml.update_provider(&one, &update).await.unwrap().unwrap();
        assert_eq!(holder(one.id).await, None);
    }

    link(ada, &one).await.unwrap().unwrap();
    assert!(saml.delete_provider(org, one.id).await.unwrap());
    assert_eq!(holder(one.id).await, None);
    assert!(links.list_for_account(org, ada).await.unwrap().is_empty());
    assert_eq!(holder(two.id).await, Some(eve));

    // And with the membership.
    stores.orgs.remove_member(org, eve).await.unwrap();
    assert_eq!(holder(two.id).await, None);
    assert!(link(eve, &two).await.unwrap_err().is_not_found());
    let nobody = link(Uuid::now_v7(), &two).await;
    assert!(nobody.unwrap_err().is_not_found());
}

pub async fn an_alias_is_one_providers(stores: &SamlStores) {
    let SamlStores {
        saml,
        identity_providers,
        stores,
        ..
    } = stores;
    let (acme, globex) = (org(stores, "Acme").await, org(stores, "Globex").await);
    let oidc = |org_id, alias: &str| NewIdentityProvider {
        id: Uuid::now_v7(),
        org_id,
        alias: alias.into(),
        display_name: "OIDC".into(),
        provider_preset: ProviderPreset::GenericOidc,
        issuer_url: "https://op.test".into(),
        authorization_endpoint: "https://op.test/authorize".into(),
        token_endpoint: "https://op.test/token".into(),
        jwks_uri: Some("https://op.test/jwks".into()),
        userinfo_endpoint: None,
        client_id: "hekatekey".into(),
        encrypted_client_secret: None,
        scopes: vec!["openid".into()],
        enabled: true,
        jit_provisioning: false,
        link_by_verified_email: false,
        settings: ProviderSettings::default(),
    };
    saml.create_provider(&provider(acme, "corp")).await.unwrap();
    identity_providers.create(oidc(acme, "op")).await.unwrap();
    let refused = [
        identity_providers
            .create(oidc(acme, "corp"))
            .await
            .unwrap_err(),
        identity_providers
            .create(oidc(acme, "op"))
            .await
            .unwrap_err(),
        saml.create_provider(&provider(acme, "op"))
            .await
            .unwrap_err(),
        saml.create_provider(&provider(acme, "corp"))
            .await
            .unwrap_err(),
    ];
    for error in refused {
        assert_eq!(error.status_code(), 400, "{error}");
    }
    // Another organization's aliases are its own.
    saml.create_provider(&provider(globex, "op")).await.unwrap();
    identity_providers
        .create(oidc(globex, "corp"))
        .await
        .unwrap();

    // Whichever comes first, one of the two has it.
    let raced = provider(acme, "raced");
    let (one, other) = tokio::join!(
        saml.create_provider(&raced),
        identity_providers.create(oidc(acme, "raced"))
    );
    assert!(one.is_ok() ^ other.is_ok());
}

pub async fn a_saml_request_is_answered_once_for_its_interaction(
    SamlStores { saml, stores, .. }: &SamlStores,
) {
    let org = org(stores, "Acme").await;
    let corp = saml.create_provider(&provider(org, "corp")).await.unwrap();
    let now = Utc::now().trunc_subsecs(6);
    let record = SamlAuthRequestRecord {
        request_id: "_request".into(),
        org_id: org,
        provider_id: corp.id,
        relay_state: Some("/next".into()),
        interaction_id: Some(Uuid::now_v7()),
        authenticated_since: Some(now - Duration::hours(1)),
        created_at: now,
        expires_at: now + Duration::minutes(10),
        consumed_at: None,
    };
    saml.store_auth_request(&record).await.unwrap();
    let consume = |provider| saml.consume_auth_request(org, provider, "_request", now);
    assert!(consume(Uuid::now_v7()).await.unwrap().is_none());
    let taken = consume(corp.id).await.unwrap().unwrap();
    assert_eq!(taken.interaction_id, record.interaction_id);
    assert_eq!(taken.relay_state, record.relay_state);
    assert_eq!(taken.authenticated_since, record.authenticated_since);
    assert!(consume(corp.id).await.unwrap().is_none());
}
