//! The sessions of a realm as Keycloak lists them, by user and by client:
//! the same ones the domain's rules say are active. Run with
//! [`crate::keycloak_session_contract!`].

use std::collections::{BTreeSet, HashMap};
use std::sync::Arc;

use chrono::{DateTime, Duration, Utc};
use hekatekey_identity::client::ScopeSet;
use hekatekey_identity::keycloak_storage::{
    ClientRefreshPolicy, KeycloakSession, KeycloakStore, SessionPage, SessionQuery,
};
use hekatekey_identity::refresh::{
    generate_refresh_token, hash_refresh_token, is_refresh_token_active, FamilyRevocationReason,
    NewRefreshFamily, RefreshExchange, RefreshPolicy, RefreshRule,
};
use hekatekey_identity::session::{is_session_active, SessionLimits, SessionRule};
use uuid::Uuid;

use crate::logout::{grant, member, sign_in_with, LogoutStores, Member};

/// What these scenarios use, which a backend may not have yet.
#[derive(Clone)]
pub struct KeycloakSessionStores {
    pub logout: LogoutStores,
    pub keycloak: Arc<dyn KeycloakStore>,
}

const EVERY: SessionPage = SessionPage {
    first: 0,
    max: None,
};

fn query(org_id: Uuid, now: DateTime<Utc>) -> SessionQuery<'static> {
    SessionQuery {
        org_id,
        user_id: None,
        client_id: None,
        now,
    }
}

fn ids(sessions: &[KeycloakSession]) -> BTreeSet<Uuid> {
    sessions.iter().map(|session| session.session_id).collect()
}

fn limits(max: Duration, idle: Option<Duration>, remember_me: bool) -> SessionLimits {
    SessionLimits {
        max,
        idle,
        remember_me,
    }
}

pub async fn the_sessions_listed_are_the_active_ones(stores: &KeycloakSessionStores) {
    let KeycloakSessionStores { logout, keycloak } = stores;
    let (ada, eve) = (member(logout).await, member(logout).await);
    let hours = Duration::hours;
    let mut made = Vec::new();
    for limits in [
        limits(hours(48), None, false),
        limits(hours(3), None, false),
        limits(hours(48), Some(hours(1)), false),
        limits(hours(48), None, true),
        limits(hours(48), Some(hours(5)), true),
    ] {
        made.push(sign_in_with(logout, &ada, limits).await);
    }
    let gone = sign_in_with(logout, &ada, limits(hours(48), None, false)).await;
    logout.sessions.revoke_session(gone).await.unwrap();
    made.push(gone);
    let elsewhere = sign_in_with(logout, &eve, limits(hours(48), None, false)).await;
    for session in &made {
        grant(logout, &ada, *session, "app-a").await;
    }
    grant(logout, &ada, made[0], "app-b").await;
    grant(logout, &eve, elsewhere, "app-a").await;

    let rules = [
        SessionRule::every(SessionLimits::lasting(hours(100))),
        SessionRule::every(limits(hours(100), Some(hours(2)), false)),
        SessionRule {
            regular: limits(hours(4), None, false),
            remembered: None,
        },
        SessionRule {
            regular: limits(hours(2), None, false),
            remembered: Some(limits(hours(30), Some(hours(20)), true)),
        },
    ];
    let start = Utc::now();
    for rule in &rules {
        for minutes in [0, 90, 150, 270, 390, 1230, 1830, 3000] {
            let now = start + Duration::minutes(minutes);
            let mut active = BTreeSet::new();
            for id in &made {
                let session = logout.sessions.get_session(*id).await.unwrap();
                if is_session_active(&session, rule, now) {
                    active.insert(*id);
                }
            }
            let label = format!("{rule:?} after {minutes} minutes");
            let all = query(ada.org, now);
            let listed = keycloak.online_sessions(&all, rule, EVERY).await.unwrap();
            assert_eq!(ids(&listed), active, "{label}");
            let mut wanted = HashMap::new();
            if !active.is_empty() {
                wanted.insert("app-a".to_string(), active.len() as u64);
            }
            if active.contains(&made[0]) {
                wanted.insert("app-b".to_string(), 1);
            }
            let counts = keycloak.online_session_counts(&all, rule).await.unwrap();
            assert_eq!(counts, wanted, "{label}");
        }
    }

    let (rule, all) = (&rules[0], query(ada.org, start));
    let listed = keycloak.online_sessions(&all, rule, EVERY).await.unwrap();
    // Newest first, a page at a time.
    let mut newest = made[..5].to_vec();
    newest.reverse();
    let order: Vec<Uuid> = listed.iter().map(|session| session.session_id).collect();
    assert_eq!(order, newest);
    let page = SessionPage {
        first: 1,
        max: Some(2),
    };
    let some = keycloak.online_sessions(&all, rule, page).await.unwrap();
    assert_eq!(some, listed[1..3]);
    let first = listed.last().unwrap();
    let stored = logout.sessions.get_session(made[0]).await.unwrap();
    assert_eq!(
        *first,
        KeycloakSession {
            session_id: made[0],
            user_id: ada.user,
            username: ada.email.clone(),
            ip_address: Some("192.0.2.7".to_string()),
            started_at: stored.created_at,
            last_access_at: stored.last_seen_at,
            remember_me: false,
            clients: vec!["app-a".to_string(), "app-b".to_string()],
        }
    );

    let of_client = SessionQuery {
        client_id: Some("app-b"),
        ..all
    };
    let found = keycloak.online_sessions(&of_client, rule, EVERY).await;
    assert_eq!(found.unwrap(), std::slice::from_ref(first));
    let counts = keycloak.online_session_counts(&of_client, rule).await;
    assert_eq!(counts.unwrap(), HashMap::from([("app-b".to_string(), 1)]));
    let of_eve = SessionQuery {
        user_id: Some(eve.user),
        ..all
    };
    let found = keycloak.online_sessions(&of_eve, rule, EVERY).await;
    assert_eq!(found.unwrap(), []);
}

/// Offline access of `client` from `session`; the hash of its token.
async fn offline(
    stores: &LogoutStores,
    member: &Member,
    session: Uuid,
    client: &str,
    (lasting, idle): (Duration, Duration),
) -> (Uuid, String) {
    let hash = hash_refresh_token(&generate_refresh_token());
    let now = Utc::now();
    let new = NewRefreshFamily {
        org_id: member.org,
        user_id: member.user,
        session_id: session,
        scopes: ScopeSet::parse(&["read"]).unwrap(),
        absolute_expires_at: now + lasting,
        client_id: client.to_string(),
        offline: true,
        context: None,
    };
    let family = stores.refresh_tokens.create_family(new, &hash, now + idle);
    (family.await.unwrap().family_id, hash)
}

pub async fn the_offline_sessions_listed_are_the_usable_ones(stores: &KeycloakSessionStores) {
    let KeycloakSessionStores { logout, keycloak } = stores;
    let (ada, eve) = (member(logout).await, member(logout).await);
    let (hours, days) = (Duration::hours, Duration::days);
    let regular = SessionLimits::lasting(days(30));
    let (one, two) = (
        sign_in_with(logout, &ada, regular).await,
        sign_in_with(logout, &ada, regular).await,
    );
    let long = (days(20), days(20));
    let (_, a_one) = offline(logout, &ada, one, "app-a", long).await;
    let (_, b_one) = offline(logout, &ada, one, "app-b", (days(3), days(3))).await;
    let (_, a_two) = offline(logout, &ada, two, "app-a", (days(20), days(1))).await;
    // Twice from one session is one session.
    let (_, again) = offline(logout, &ada, two, "app-a", (days(20), hours(12))).await;
    let (revoked, r_two) = offline(logout, &ada, two, "app-b", long).await;
    let reason = FamilyRevocationReason::SessionEnded;
    let done = logout.refresh_tokens.revoke_family(revoked, reason).await;
    done.unwrap();
    let elsewhere = sign_in_with(logout, &eve, regular).await;
    offline(logout, &eve, elsewhere, "app-a", long).await;

    // A used token leaves the one that replaced it.
    let next = hash_refresh_token(&generate_refresh_token());
    let rule = RefreshRule {
        policy: RefreshPolicy {
            idle_timeout: days(20),
            absolute_lifetime: days(20),
        },
        session: SessionRule::every(regular),
    };
    let exchanged = logout.refresh_tokens.exchange(&a_one, &next, &rule).await;
    assert!(matches!(
        exchanged.unwrap(),
        RefreshExchange::Rotated { .. }
    ));
    // Offline access does not need its session.
    logout.sessions.revoke_session(one).await.unwrap();

    let tokens = [
        (one, "app-a", next),
        (one, "app-b", b_one),
        (two, "app-a", a_two),
        (two, "app-a", again),
        (two, "app-b", r_two),
    ];
    let policy = |client: &str, idle: Duration, max: Duration| ClientRefreshPolicy {
        client_id: client.to_string(),
        policy: RefreshPolicy {
            idle_timeout: idle,
            absolute_lifetime: max,
        },
    };
    let clients = keycloak.offline_clients(ada.org).await.unwrap();
    assert_eq!(clients, ["app-a", "app-b"]);
    let start = Utc::now();
    let loose = [
        policy("app-a", days(60), days(60)),
        policy("app-b", days(60), days(60)),
    ];
    let strict = [
        policy("app-a", hours(6), days(60)),
        policy("app-b", days(60), hours(30)),
    ];
    for policies in [&loose, &strict] {
        for hour in [0, 5, 7, 13, 25, 31, 73, 500] {
            let now = start + hours(hour);
            let mut usable: HashMap<Uuid, BTreeSet<String>> = HashMap::new();
            for (session, client, hash) in &tokens {
                let stored = logout.refresh_tokens.inspect_bound(hash).await;
                let stored = stored.unwrap().unwrap();
                let of_client = policies.iter().find(|p| p.client_id == *client).unwrap();
                let rule = RefreshRule {
                    policy: of_client.policy,
                    ..rule
                };
                let family = &stored.status.family;
                if is_refresh_token_active(family, &stored.token, None, &rule, now) {
                    let clients = usable.entry(*session).or_default();
                    clients.insert(client.to_string());
                }
            }
            let label = format!("{policies:?} after {hour} hours");
            let all = query(ada.org, now);
            let listed = keycloak.offline_sessions(&all, policies, EVERY).await;
            let listed: HashMap<Uuid, BTreeSet<String>> = listed
                .unwrap()
                .into_iter()
                .map(|session| (session.session_id, session.clients.into_iter().collect()))
                .collect();
            assert_eq!(listed, usable, "{label}");
            let mut wanted: HashMap<String, u64> = HashMap::new();
            for client in usable.values().flatten() {
                *wanted.entry(client.clone()).or_default() += 1;
            }
            let counts = keycloak.offline_session_counts(&all, policies).await;
            assert_eq!(counts.unwrap(), wanted, "{label}");
        }
    }

    let all = query(ada.org, start);
    let listed = keycloak.offline_sessions(&all, &loose, EVERY).await;
    let listed = listed.unwrap();
    let order: Vec<Uuid> = listed.iter().map(|session| session.session_id).collect();
    assert_eq!(order, [two, one], "newest first");
    let second = SessionPage {
        first: 1,
        max: Some(1),
    };
    let some = keycloak.offline_sessions(&all, &loose, second).await;
    assert_eq!(some.unwrap(), listed[1..]);
    assert_eq!(listed[1].username, ada.email);
    assert_eq!(listed[1].ip_address.as_deref(), Some("192.0.2.7"));
    let of_client = SessionQuery {
        client_id: Some("app-b"),
        user_id: Some(ada.user),
        ..all
    };
    let found = keycloak.offline_sessions(&of_client, &loose, EVERY).await;
    let found = found.unwrap();
    assert_eq!(ids(&found), BTreeSet::from([one]));
    // Every client of the session, and when this one last used it.
    assert_eq!(found[0].clients, ["app-a", "app-b"]);
    assert!(found[0].last_access_at < listed[1].last_access_at);
    let counts = keycloak.offline_session_counts(&of_client, &loose).await;
    assert_eq!(counts.unwrap(), HashMap::from([("app-b".to_string(), 1)]));
}
