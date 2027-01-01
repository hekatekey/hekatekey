//! What removing a passkey means for the account's sign-ins. Run with
//! [`crate::passkey_contract!`].

use std::sync::Arc;

use chrono::Duration;
use hekatekey_identity::org_store::OrganizationStore;
use hekatekey_identity::role::{MemberStatus, Role};
use hekatekey_identity::session::{NewSession, Proof, SessionLimits, SessionStore};
use hekatekey_identity::storage::AdminStorage;
use hekatekey_identity::webauthn::{CoseAlgorithm, NewWebAuthnCredential, WebAuthnStore};
use uuid::Uuid;

/// What these scenarios use, which a backend may not have yet.
#[derive(Clone)]
pub struct PasskeyStores {
    pub orgs: Arc<dyn OrganizationStore>,
    pub sessions: Arc<dyn SessionStore>,
    pub admin: Arc<dyn AdminStorage>,
    pub passkeys: Arc<dyn WebAuthnStore>,
}

/// Removing a passkey ends the sign-ins its account has begun, in the same
/// step, and no session. One that is not removed ends nothing.
pub async fn removing_a_passkey_ends_the_sign_ins_begun(stores: &PasskeyStores) {
    let org = stores.orgs.create_organization("Acme").await.unwrap();
    let org = org.org_id;
    let mut users = [Uuid::now_v7(), Uuid::now_v7()];
    for (user, email) in users.iter_mut().zip(["ada@acme.test", "eve@acme.test"]) {
        let found = stores.orgs.upsert_user(*user, Some(email), None).await;
        *user = found.unwrap().user_id;
        let joined = (stores.orgs).add_member(org, *user, Role::Member, MemberStatus::Active);
        joined.await.unwrap();
    }
    let [ada, eve] = users;
    let passkey = NewWebAuthnCredential {
        account_id: ada,
        credential_id: vec![1, 2, 3, 4],
        public_key_cose: vec![0xa0],
        algorithm: CoseAlgorithm::EdDsa,
        sign_count: 0,
        transports: Vec::new(),
        label: "Laptop".to_string(),
        passwordless: true,
        backup_eligible: false,
        backup_state: false,
    };
    let passkey = stores.passkeys.create_credential(passkey).await.unwrap().id;

    let begin = async || {
        let access = stores.admin.access_state(Some(ada), org).await.unwrap();
        Proof {
            began_at: access.read_at,
            password: None,
            own_event: None,
        }
    };
    let finish = async |proof: Proof| {
        let limits = SessionLimits::lasting(Duration::hours(1));
        let new = NewSession {
            proof,
            ..crate::started(Uuid::new_v4(), ada, org, limits, None, None)
        };
        stores.sessions.create_session(new).await.unwrap()
    };
    let signing_in = begin().await;
    let removed = stores.passkeys.delete_credential(eve, passkey).await;
    assert!(!removed.unwrap());
    let session = finish(signing_in).await.expect("nothing was removed");

    let removed = stores.passkeys.delete_credential(ada, passkey).await;
    assert!(removed.unwrap());
    assert!(finish(signing_in).await.is_none());
    let open = stores.sessions.get_session(session.session_id).await;
    assert!(open.unwrap().revoked_at.is_none());
    assert!(finish(begin().await).await.is_some());

    let signing_in = begin().await;
    let removed = stores.passkeys.delete_credential(ada, passkey).await;
    assert!(!removed.unwrap());
    assert!(finish(signing_in).await.is_some());
}
