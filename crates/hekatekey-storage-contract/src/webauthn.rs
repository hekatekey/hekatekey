//! Passkeys and the challenges of their ceremonies. Run with
//! [`crate::webauthn_contract!`].

use std::sync::Arc;

use chrono::{DateTime, Duration, SubsecRound, Utc};
use futures_util::future::join_all;
use hekatekey_identity::org_store::OrganizationStore;
use hekatekey_identity::webauthn::{
    generate_challenge, CoseAlgorithm, NewWebAuthnCredential, WebAuthnChallengeKind, WebAuthnStore,
};
use uuid::Uuid;

/// What these scenarios use, which a backend may not have yet.
#[derive(Clone)]
pub struct WebAuthnStores {
    pub orgs: Arc<dyn OrganizationStore>,
    pub webauthn: Arc<dyn WebAuthnStore>,
}

impl WebAuthnStores {
    async fn user(&self, email: &str) -> Uuid {
        let user = self.orgs.upsert_user(Uuid::now_v7(), Some(email), None);
        user.await.unwrap().user_id
    }
}

fn now() -> DateTime<Utc> {
    Utc::now().trunc_subsecs(6)
}

fn passkey(account_id: Uuid, credential_id: &[u8]) -> NewWebAuthnCredential {
    NewWebAuthnCredential {
        account_id,
        credential_id: credential_id.to_vec(),
        public_key_cose: vec![0xa1, 0, 255],
        algorithm: CoseAlgorithm::EdDsa,
        sign_count: 0,
        transports: vec!["internal".into(), "hybrid".into()],
        label: "Laptop".into(),
        passwordless: true,
        backup_eligible: true,
        backup_state: false,
    }
}

pub async fn a_passkey_is_one_accounts(stores: &WebAuthnStores) {
    let webauthn = &stores.webauthn;
    let ada = stores.user("ada@acme.test").await;
    let bob = stores.user("bob@acme.test").await;
    let create = |account, id: &'static [u8]| webauthn.create_credential(passkey(account, id));
    assert!(create(Uuid::now_v7(), &[9]).await.is_err());
    let one = create(ada, &[1, 0, 255]).await.unwrap();
    let new = passkey(ada, &[1, 0, 255]);
    assert_eq!(
        (one.account_id, &one.credential_id, &one.public_key_cose),
        (ada, &new.credential_id, &new.public_key_cose)
    );
    assert_eq!(
        (one.algorithm, one.sign_count, &one.transports, &one.label),
        (new.algorithm, 0, &new.transports, &new.label)
    );
    assert_eq!((one.backup_eligible, one.backup_state), (true, false));
    assert_eq!(one.last_used_at, None);
    let taken = create(bob, &[1, 0, 255]).await.unwrap_err();
    assert_eq!(taken.status_code(), 400, "{taken}");
    let two = create(ada, &[2]).await.unwrap();

    let by_id = webauthn.get_credential_by_id(one.id).await.unwrap();
    assert_eq!(by_id.as_ref(), Some(&one));
    let by_raw = |id: &'static [u8]| webauthn.get_credential_by_credential_id(id);
    assert_eq!(by_raw(&[1, 0, 255]).await.unwrap().as_ref(), Some(&one));
    assert_eq!(by_raw(&[1, 0]).await.unwrap(), None);
    let list = |account| webauthn.list_credentials_for_account(account);
    assert_eq!(list(ada).await.unwrap(), [one.clone(), two.clone()]);
    assert!(list(bob).await.unwrap().is_empty());

    assert!(!webauthn.delete_credential(bob, one.id).await.unwrap());
    let gone = join_all((0..3).map(|_| webauthn.delete_credential(ada, one.id))).await;
    let gone: Vec<_> = gone.into_iter().map(Result::unwrap).collect();
    assert_eq!(gone.iter().filter(|gone| **gone).count(), 1);
    assert_eq!(by_raw(&[1, 0, 255]).await.unwrap(), None);
    assert_eq!(webauthn.get_credential_by_id(one.id).await.unwrap(), None);
    assert_eq!(list(ada).await.unwrap(), [two]);
    // It may be registered again, by whoever has it.
    create(bob, &[1, 0, 255]).await.unwrap();
}

pub async fn of_registrations_at_once_one_has_the_passkey(stores: &WebAuthnStores) {
    let webauthn = &stores.webauthn;
    let ada = stores.user("ada@acme.test").await;
    let bob = stores.user("bob@acme.test").await;
    let create = |account| webauthn.create_credential(passkey(account, &[7]));
    let made = join_all([create(ada), create(bob), create(ada), create(bob)]).await;
    let made: Vec<_> = made.into_iter().filter_map(Result::ok).collect();
    assert_eq!(made.len(), 1);
    let found = webauthn.get_credential_by_credential_id(&[7]).await;
    assert_eq!(found.unwrap().as_ref(), Some(&made[0]));
}

/// A counter that does not advance is a copy of the authenticator.
pub async fn a_passkeys_counter_only_advances(stores: &WebAuthnStores) {
    let webauthn = &stores.webauthn;
    let ada = stores.user("ada@acme.test").await;
    let new = webauthn.create_credential(passkey(ada, &[1])).await;
    let id = new.unwrap().id;
    let at = now();
    let used = |count| webauthn.update_credential_usage(id, count, false, true, at);
    // One that does not count always says 0.
    assert!(used(0).await.unwrap());
    assert!(used(0).await.unwrap());
    assert!(used(5).await.unwrap());
    for count in [5, 3, 0] {
        assert!(!used(count).await.unwrap(), "{count}");
    }
    let advanced = join_all((0..8).map(|_| used(6))).await;
    let advanced = advanced.into_iter().map(Result::unwrap);
    assert_eq!(advanced.filter(|advanced| *advanced).count(), 1);
    assert!(used(u32::MAX).await.unwrap());
    let found = webauthn.get_credential_by_id(id).await.unwrap().unwrap();
    assert_eq!((found.sign_count, found.last_used_at), (u32::MAX, Some(at)));
    assert_eq!((found.backup_eligible, found.backup_state), (false, true));
    let unknown = webauthn.update_credential_usage(Uuid::now_v7(), 9, true, true, at);
    assert!(!unknown.await.unwrap());
}

pub async fn a_webauthn_challenge_is_answered_once(stores: &WebAuthnStores) {
    use WebAuthnChallengeKind::{Authentication, Registration};
    let webauthn = &stores.webauthn;
    let ada = stores.user("ada@acme.test").await;
    let org = stores.orgs.create_organization("Acme").await.unwrap();
    let org = org.org_id;
    let minutes = Duration::minutes;
    let value = generate_challenge();
    let new =
        webauthn.create_challenge(&value, Registration, Some(ada), Some(org), true, minutes(5));
    let new = new.await.unwrap();
    assert_eq!((&new.challenge, new.kind), (&value, Registration));
    assert_eq!((new.account_id, new.org_id), (Some(ada), Some(org)));
    assert!(new.require_user_verification && new.consumed_at.is_none());
    assert_eq!(new.expires_at - new.created_at, minutes(5));

    let at = now();
    let by_id = |kind, at| webauthn.consume_challenge(new.id, kind, at);
    assert!(by_id(Authentication, at).await.unwrap().is_none());
    assert!(by_id(Registration, new.expires_at).await.unwrap().is_none());
    let used = join_all((0..8).map(|_| by_id(Registration, at))).await;
    let used: Vec<_> = used.into_iter().filter_map(Result::unwrap).collect();
    assert_eq!(used.len(), 1);
    assert_eq!((used[0].id, used[0].consumed_at), (new.id, Some(at)));
    let again = webauthn.consume_challenge_by_value(&value, Registration, at);
    assert!(again.await.unwrap().is_none());

    let value = generate_challenge();
    let create = |value, ttl| {
        let webauthn = webauthn.clone();
        async move {
            let new = webauthn.create_challenge(value, Authentication, None, None, false, ttl);
            new.await.unwrap()
        }
    };
    create(&value, minutes(5)).await;
    let by_value = |kind| webauthn.consume_challenge_by_value(&value, kind, at);
    assert!(by_value(Registration).await.unwrap().is_none());
    assert!(by_value(Authentication).await.unwrap().is_some());
    assert!(by_value(Authentication).await.unwrap().is_none());

    let late = generate_challenge();
    let late = create(&late, minutes(-1)).await;
    let late = webauthn.consume_challenge(late.id, Authentication, now());
    assert!(late.await.unwrap().is_none());
    let purged = webauthn.purge_expired_challenges(now()).await.unwrap();
    assert_eq!(purged, 1);
}
