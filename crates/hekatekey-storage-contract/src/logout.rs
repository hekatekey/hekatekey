//! OpenID Connect logout: the clients of a session, the back-channel outbox
//! and pending confirmations. Run with [`crate::logout_contract!`].

use std::sync::Arc;

use chrono::{Duration, SubsecRound, Utc};
use hekatekey_identity::client::ScopeSet;
use hekatekey_identity::org_store::OrganizationStore;
use hekatekey_identity::refresh::{
    generate_refresh_token, hash_refresh_token, FamilyRevocationReason, NewRefreshFamily,
};
use hekatekey_identity::session::{SessionLimits, SessionStore};
use hekatekey_identity::storage::{EndedGrant, LogoutStore, RefreshTokenStorage};
use serde_json::json;
use uuid::Uuid;

/// What these scenarios use, which a backend may not have yet.
#[derive(Clone)]
pub struct LogoutStores {
    pub orgs: Arc<dyn OrganizationStore>,
    pub sessions: Arc<dyn SessionStore>,
    pub refresh_tokens: Arc<dyn RefreshTokenStorage>,
    pub logout: Arc<dyn LogoutStore>,
}

const URI: &str = "https://rp.test/logout";

pub(crate) struct Member {
    pub org: Uuid,
    pub user: Uuid,
    pub email: String,
}

pub(crate) async fn member(stores: &LogoutStores) -> Member {
    let org = stores.orgs.create_organization("Acme").await.unwrap();
    let id = Uuid::now_v7();
    let email = format!("{id}@acme.test");
    let user = stores.orgs.upsert_user(id, Some(&email), None);
    let user = user.await.unwrap().user_id;
    Member {
        org: org.org_id,
        user,
        email,
    }
}

async fn sign_in(stores: &LogoutStores, member: &Member, lasting: Duration) -> Uuid {
    sign_in_with(stores, member, SessionLimits::lasting(lasting)).await
}

pub(crate) async fn sign_in_with(
    stores: &LogoutStores,
    member: &Member,
    limits: SessionLimits,
) -> Uuid {
    let (id, from) = (Uuid::new_v4(), Some("192.0.2.7"));
    let new = crate::started(id, member.user, member.org, limits, from, None);
    let session = stores.sessions.create_session(new).await.unwrap();
    session.expect("nothing ended it").session_id
}

pub(crate) async fn grant(stores: &LogoutStores, member: &Member, session: Uuid, client: &str) {
    let (user, org) = (member.user, member.org);
    let recorded = stores
        .logout
        .record_session_client(session, client, user, org, None);
    recorded.await.unwrap();
}

/// A session that `client` was signed in to and that was revoked: its grant.
async fn ended(stores: &LogoutStores, member: &Member, client: &str) -> EndedGrant {
    let session = sign_in(stores, member, Duration::days(1)).await;
    grant(stores, member, session, client).await;
    stores.sessions.revoke_session(session).await.unwrap();
    let grants = stores.logout.ended_grants(10).await.unwrap();
    grants
        .into_iter()
        .find(|g| g.session_id == session)
        .unwrap()
}

pub async fn a_grant_ends_with_its_session_and_is_handled_once(stores: &LogoutStores) {
    let logout = &stores.logout;
    let member = member(stores).await;
    let session = sign_in(stores, &member, Duration::days(1)).await;
    grant(stores, &member, session, "app-b").await;
    grant(stores, &member, session, "app-a").await;
    // Again, now through a realm: one record, of the latest sign-in.
    let (user, org) = (member.user, member.org);
    let again = logout.record_session_client(session, "app-a", user, org, Some("acme"));
    again.await.unwrap();
    let clients = logout.clients_of_session(session).await.unwrap();
    assert_eq!(clients, ["app-b", "app-a"], "oldest first");
    let other = logout.clients_of_session(Uuid::new_v4()).await.unwrap();
    assert!(other.is_empty());
    assert_eq!(logout.ended_grants(10).await.unwrap(), []);

    stores.sessions.revoke_session(session).await.unwrap();
    assert_eq!(logout.ended_grants(1).await.unwrap().len(), 1);
    let mut grants = logout.ended_grants(10).await.unwrap();
    grants.sort_by(|a, b| a.client_id.cmp(&b.client_id));
    let expected = |client: &str, realm: Option<&str>| EndedGrant {
        session_id: session,
        client_id: client.into(),
        user_id: user,
        org_id: org,
        realm: realm.map(Into::into),
    };
    assert_eq!(
        grants,
        [expected("app-a", Some("acme")), expected("app-b", None)]
    );

    // Several workers at once: one handles it, and one request is queued.
    let (a, b, c) = tokio::join!(
        logout.end_grant(&grants[0], Some(URI)),
        logout.end_grant(&grants[0], Some(URI)),
        logout.end_grant(&grants[0], Some(URI)),
    );
    let handled = [a, b, c].map(Result::unwrap);
    assert_eq!(handled.iter().filter(|won| **won).count(), 1);
    // A client without a back-channel address: handled, nothing queued.
    assert!(logout.end_grant(&grants[1], None).await.unwrap());
    assert_eq!(logout.ended_grants(10).await.unwrap(), []);
    let queued = logout.backchannel_for_session(session).await.unwrap();
    assert_eq!(queued.len(), 1);
    let request = &queued[0];
    assert_eq!(
        (request.client_id.as_str(), request.uri.as_str()),
        ("app-a", URI)
    );
    assert_eq!((request.user_id, request.org_id), (user, org));
    assert_eq!(request.realm.as_deref(), Some("acme"));
    assert_eq!((request.status.as_str(), request.attempts), ("pending", 0));
}

pub async fn a_logout_request_is_leased_and_retried_until_it_is_finished(stores: &LogoutStores) {
    let logout = &stores.logout;
    let member = member(stores).await;
    let mut sessions = Vec::new();
    for client in ["app-a", "app-b"] {
        let grant = ended(stores, &member, client).await;
        assert!(logout.end_grant(&grant, Some(URI)).await.unwrap());
        sessions.push(grant.session_id);
    }
    // Of workers that ask at once, each request goes to one.
    let lease = Duration::minutes(5);
    let (a, b) = tokio::join!(
        logout.claim_backchannel(10, lease),
        logout.claim_backchannel(10, lease),
    );
    let mut claimed = [a.unwrap(), b.unwrap()].concat();
    claimed.sort_by(|a, b| a.client_id.cmp(&b.client_id));
    let clients: Vec<_> = claimed.iter().map(|c| c.client_id.as_str()).collect();
    assert_eq!(clients, ["app-a", "app-b"]);
    let none = logout.claim_backchannel(10, lease).await.unwrap();
    assert_eq!(none, []);

    let row = async |session: Uuid| {
        let rows = logout.backchannel_for_session(session).await.unwrap();
        let [row] = <[_; 1]>::try_from(rows).unwrap();
        (row.status, row.attempts, row.last_error)
    };
    logout
        .backchannel_delivered(claimed[0].logout_id)
        .await
        .unwrap();
    assert_eq!(row(sessions[0]).await, ("delivered".into(), 1, None));

    // Retried later: not before then. Due again: claimed again.
    let failing = claimed[1].logout_id;
    let retry = async |after: Duration| {
        let failed = logout.backchannel_failed(failing, Some(after), "503");
        failed.await.unwrap();
        logout.claim_backchannel(10, lease).await.unwrap().len()
    };
    assert_eq!(retry(Duration::hours(1)).await, 0);
    assert_eq!(retry(Duration::zero()).await, 1);
    let pending = ("pending".into(), 2, Some("503".into()));
    assert_eq!(row(sessions[1]).await, pending);
    let gave_up = logout.backchannel_failed(failing, None, "gone");
    gave_up.await.unwrap();
    let failed = ("failed".into(), 3, Some("gone".into()));
    assert_eq!(row(sessions[1]).await, failed);
    let none = logout.claim_backchannel(10, lease).await.unwrap();
    assert_eq!(none, []);
}

pub async fn a_lease_that_ran_out_is_given_again(stores: &LogoutStores) {
    let logout = &stores.logout;
    let member = member(stores).await;
    let grant = ended(stores, &member, "app").await;
    assert!(logout.end_grant(&grant, Some(URI)).await.unwrap());
    let brief = Duration::milliseconds(50);
    let first = logout.claim_backchannel(10, brief).await.unwrap();
    assert_eq!(first.len(), 1);
    tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
    let second = logout.claim_backchannel(10, brief).await.unwrap();
    assert_eq!(second, first);
}

pub async fn ending_offline_access_ends_the_sessions_offline_families_only(stores: &LogoutStores) {
    let member = member(stores).await;
    let session = sign_in(stores, &member, Duration::days(1)).await;
    let elsewhere = sign_in(stores, &member, Duration::days(1)).await;
    let start = async |session_id: Uuid, offline: bool| {
        let new = NewRefreshFamily {
            org_id: member.org,
            user_id: member.user,
            session_id,
            scopes: ScopeSet::parse(&["read"]).unwrap(),
            absolute_expires_at: Utc::now() + Duration::days(7),
            client_id: "app".into(),
            offline,
            context: None,
        };
        let hash = hash_refresh_token(&generate_refresh_token());
        let idle = Utc::now() + Duration::days(1);
        let family = stores.refresh_tokens.create_family(new, &hash, idle).await;
        family.unwrap().family_id
    };
    let offline = start(session, true).await;
    let online = start(session, false).await;
    let other = start(elsewhere, true).await;
    let logout = &stores.logout;
    assert_eq!(logout.revoke_offline_families(session).await.unwrap(), 1);
    assert_eq!(logout.revoke_offline_families(session).await.unwrap(), 0);
    let ended = Some(FamilyRevocationReason::SessionEnded);
    for (family, reason) in [(offline, ended), (online, None), (other, None)] {
        let status = stores.refresh_tokens.family_status(family).await.unwrap();
        assert_eq!(status.unwrap().family.revoked_reason, reason);
    }
}

pub async fn a_confirmation_is_of_one_browser_and_answered_once(stores: &LogoutStores) {
    let logout = &stores.logout;
    let now = Utc::now().trunc_subsecs(3);
    let later = now + Duration::minutes(10);
    let id = Uuid::new_v4();
    let asked = json!({"client_id": "app"});
    let create = logout.create_request(id, None, &asked, later);
    create.await.unwrap();
    let open = logout.open_request(id, now).await.unwrap().unwrap();
    assert_eq!((open.request_id, open.browser_hash), (id, None));
    assert_eq!((open.state, open.expires_at), (asked.clone(), later));

    // The first browser has it, and stays.
    let seen = json!({"client_id": "app", "session": "s"});
    assert!(logout.bind_request(id, "one", &seen).await.unwrap());
    assert!(!logout.bind_request(id, "two", &asked).await.unwrap());
    let open = logout.open_request(id, now).await.unwrap().unwrap();
    assert_eq!(open.browser_hash.as_deref(), Some("one"));
    assert_eq!(open.state, seen);

    let (a, b) = tokio::join!(
        logout.complete_request(id, now),
        logout.complete_request(id, now),
    );
    assert_ne!(a.unwrap(), b.unwrap(), "one answer counts");
    assert!(logout.open_request(id, now).await.unwrap().is_none());
    let unbound = Uuid::new_v4();
    let create = logout.create_request(unbound, None, &asked, later);
    create.await.unwrap();
    assert!(logout.complete_request(unbound, now).await.unwrap());
    let bound = logout.bind_request(unbound, "one", &seen).await;
    assert!(!bound.unwrap(), "it was answered");

    let late = Uuid::new_v4();
    let create = logout.create_request(late, Some("one"), &asked, later);
    create.await.unwrap();
    assert!(logout.open_request(late, later).await.unwrap().is_none());
    assert!(!logout.complete_request(late, later).await.unwrap());
    assert!(!logout.bind_request(late, "two", &asked).await.unwrap());
    let unknown = Uuid::new_v4();
    assert!(logout.open_request(unknown, now).await.unwrap().is_none());
    assert!(!logout.complete_request(unknown, now).await.unwrap());
}

pub async fn housekeeping_drops_only_what_is_finished(stores: &LogoutStores) {
    let logout = &stores.logout;
    let member = member(stores).await;
    let mut finished = Vec::new();
    for (client, delivered) in [("done", true), ("gone", false)] {
        let grant = ended(stores, &member, client).await;
        assert!(logout.end_grant(&grant, Some(URI)).await.unwrap());
        let claimed = logout.claim_backchannel(1, Duration::minutes(5)).await;
        let id = claimed.unwrap()[0].logout_id;
        let settled = if delivered {
            logout.backchannel_delivered(id).await
        } else {
            logout.backchannel_failed(id, None, "gone").await
        };
        settled.unwrap();
        finished.push(grant.session_id);
    }
    let queued = ended(stores, &member, "queued").await;
    assert!(logout.end_grant(&queued, Some(URI)).await.unwrap());
    let unhandled = ended(stores, &member, "unhandled").await;
    let active = sign_in(stores, &member, Duration::days(1)).await;
    grant(stores, &member, active, "active").await;
    let request = Uuid::new_v4();
    let created = Utc::now();
    let state = json!({});
    let create = logout.create_request(request, None, &state, created + Duration::minutes(1));
    create.await.unwrap();

    let deliveries = async |session: Uuid| {
        let rows = logout.backchannel_for_session(session).await.unwrap();
        rows.len()
    };
    // All of it is recent.
    let before = created - Duration::hours(1);
    assert_eq!(logout.prune(before).await.unwrap(), 0);
    for session in &finished {
        assert_eq!(deliveries(*session).await, 1);
    }
    let open = logout.open_request(request, created).await.unwrap();
    assert!(open.is_some());

    logout.prune(created + Duration::hours(1)).await.unwrap();
    for session in &finished {
        assert_eq!(deliveries(*session).await, 0);
    }
    let open = logout.open_request(request, created).await.unwrap();
    assert!(open.is_none());
    assert_eq!(deliveries(queued.session_id).await, 1);
    let ended = logout.ended_grants(10).await.unwrap();
    assert_eq!(ended, std::slice::from_ref(&unhandled));
    let clients = logout.clients_of_session(active).await.unwrap();
    assert_eq!(clients, ["active"]);

    // A session that simply expired notifies nobody.
    logout.prune(created + Duration::days(2)).await.unwrap();
    let clients = logout.clients_of_session(active).await.unwrap();
    assert!(clients.is_empty());
    assert_eq!(logout.ended_grants(10).await.unwrap(), [unhandled]);
}
