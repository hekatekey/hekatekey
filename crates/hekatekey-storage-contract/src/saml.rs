//! SAML: the deployment's signing keys. Run with [`crate::saml_contract!`].

use std::sync::Arc;

use chrono::{DateTime, Duration, SubsecRound, Utc};
use hekatekey_identity::saml::keys::{generate_saml_signing_key, NewSamlSigningKey};
use hekatekey_identity::saml::store::{KeyStepOutcome, SamlStorage};
use hekatekey_identity::signing_key::{
    open_private_key, seal_private_key, KeyEncryptionKey, KeyEncryptionKeyRing, SigningKeyState,
};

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
async fn states(saml: &Arc<dyn SamlStorage>) -> Vec<(String, SigningKeyState)> {
    let keys = saml.list_saml_keys().await.unwrap();
    keys.into_iter().map(|key| (key.kid, key.state)).collect()
}

pub async fn a_saml_key_is_rolled_over_one_step_at_a_time(saml: &Arc<dyn SamlStorage>) {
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

pub async fn instances_agree_on_one_saml_key(saml: &Arc<dyn SamlStorage>) {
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
