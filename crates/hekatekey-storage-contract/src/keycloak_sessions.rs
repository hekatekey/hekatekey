//! The sessions of a realm as Keycloak lists them, by user and by client:
//! the same ones the domain's rules say are active. Run with
//! [`crate::keycloak_session_contract!`].

use std::collections::{BTreeSet, HashMap};
use std::sync::Arc;

use chrono::{DateTime, Duration, Utc};
use hekatekey_identity::admin::session_ref;
use hekatekey_identity::client::ScopeSet;
use hekatekey_identity::keycloak_storage::{
    ClientRefreshPolicy, KeycloakSession, KeycloakStore, SessionPage, SessionQuery,
};
use hekatekey_identity::refresh::{
    generate_refresh_token, hash_refresh_token, is_refresh_token_active, FamilyRevocationReason,
    NewRefreshFamily, RefreshExchange, RefreshPolicy, RefreshRule,
};
use hekatekey_identity::session::{is_session_active, SessionLimits, SessionRule};
use hekatekey_identity::session_lifetimes::ClientLifetimes;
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
        reference: None,
        client_id: None,
        now,
    }
}

fn ids(sessions: &[KeycloakSession]) -> BTreeSet<Uuid> {
    sessions.iter().map(|session| session.session_id).collect()
}

/// Just before, at and just after each of `ends`.
fn around(ends: impl IntoIterator<Item = DateTime<Utc>>) -> Vec<DateTime<Utc>> {
    let tick = Duration::microseconds(1);
    ends.into_iter()
        .flat_map(|end| [end - tick, end, end + tick])
        .collect()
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
    // Used after it started, so that the two times differ.
    let touched = logout.sessions.touch_session(made[2], Some(hours(1))).await;
    touched.unwrap();
    let mut stored = Vec::new();
    for id in &made {
        stored.push(logout.sessions.get_session(*id).await.unwrap());
    }
    assert!(stored[2].last_seen_at > stored[2].created_at);
    let start = Utc::now();
    for rule in &rules {
        let mut times = [0, 90, 150, 270, 390, 1230, 1830, 3000]
            .map(|minutes| start + Duration::minutes(minutes))
            .to_vec();
        for session in &stored {
            times.extend(around([session.expires_at]));
            times.extend(around(session.idle_expires_at));
            for limits in [Some(rule.regular), rule.remembered].into_iter().flatten() {
                times.extend(around([session.created_at + limits.max]));
                times.extend(around(limits.idle.map(|idle| session.last_seen_at + idle)));
            }
        }
        for now in times {
            let mut active = BTreeSet::new();
            for session in &stored {
                if is_session_active(session, rule, now) {
                    active.insert(session.session_id);
                }
            }
            let label = format!("{rule:?} after {}", now - start);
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
    assert_eq!(
        *first,
        KeycloakSession {
            session_id: made[0],
            user_id: ada.user,
            username: ada.email.clone(),
            ip_address: Some("192.0.2.7".to_string()),
            started_at: stored[0].created_at,
            last_access_at: stored[0].last_seen_at,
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
    // By the reference the domain gives it, in its organization only.
    let named = |id: Uuid| SessionQuery {
        reference: Some(session_ref(id)),
        ..all
    };
    for session in &listed {
        let found = keycloak
            .online_sessions(&named(session.session_id), rule, EVERY)
            .await;
        assert_eq!(found.unwrap(), std::slice::from_ref(session));
    }
    let counts = keycloak.online_session_counts(&named(made[0]), rule).await;
    let one_each = ["app-a", "app-b"].map(|client| (client.to_string(), 1));
    assert_eq!(counts.unwrap(), HashMap::from(one_each));
    for absent in [gone, elsewhere, Uuid::now_v7()] {
        let found = keycloak.online_sessions(&named(absent), rule, EVERY).await;
        assert_eq!(found.unwrap(), []);
    }
    let bare = SessionQuery {
        reference: Some(made[0]),
        ..all
    };
    let found = keycloak.online_sessions(&bare, rule, EVERY).await;
    assert_eq!(found.unwrap(), [], "a session id is not its reference");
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
    lasting: (Duration, Duration),
) -> (Uuid, String) {
    refresh(stores, member, session, client, lasting, true).await
}

async fn refresh(
    stores: &LogoutStores,
    member: &Member,
    session: Uuid,
    client: &str,
    (lasting, idle): (Duration, Duration),
    offline: bool,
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
        offline,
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
    // Renewing without a new token moves its idle limit.
    let renewed = logout.refresh_tokens.renew(&again, &rule).await;
    assert!(matches!(renewed.unwrap(), RefreshExchange::Rotated { .. }));
    // What ends with the session is not offline access.
    refresh(logout, &ada, two, "app-c", long, false).await;
    refresh(logout, &ada, two, "app-b", long, false).await;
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
    let start = Utc::now();
    let all = query(ada.org, start);
    let own = |client: &str| (client.to_string(), ClientLifetimes::default());
    let clients = keycloak.offline_clients(&all).await.unwrap();
    assert_eq!(clients, [own("app-a"), own("app-b")]);
    for (query, wanted) in [
        (
            SessionQuery {
                client_id: Some("app-b"),
                ..all
            },
            vec![own("app-b")],
        ),
        (
            SessionQuery {
                reference: Some(session_ref(two)),
                ..all
            },
            vec![own("app-a")],
        ),
        (
            SessionQuery {
                user_id: Some(eve.user),
                ..all
            },
            vec![],
        ),
        (query(ada.org, start + days(21)), vec![]),
    ] {
        let clients = keycloak.offline_clients(&query).await.unwrap();
        assert_eq!(clients, wanted, "{query:?}");
    }
    let mut stored = Vec::new();
    for (session, client, hash) in &tokens {
        let found = logout.refresh_tokens.inspect_bound(hash).await;
        stored.push((*session, *client, found.unwrap().unwrap()));
    }
    let (family, token) = (&stored[3].2.status.family, &stored[3].2.token);
    assert!(token.renewed_at > token.created_at && token.created_at >= family.created_at);
    let loose = [
        policy("app-a", days(60), days(60)),
        policy("app-b", days(60), days(60)),
    ];
    let strict = [
        policy("app-a", hours(6), days(60)),
        policy("app-b", days(60), hours(30)),
    ];
    for policies in [&loose, &strict] {
        let of_client = |client: &str| {
            let mut policies = policies.iter();
            policies.find(|p| p.client_id == client).unwrap().policy
        };
        let mut times = [0, 5, 7, 13, 25, 31, 73, 500]
            .map(|hour| start + hours(hour))
            .to_vec();
        for (_, client, found) in &stored {
            let (family, token, policy) = (&found.status.family, &found.token, of_client(client));
            times.extend(around([
                family.absolute_expires_at,
                token.idle_expires_at,
                family.created_at + policy.absolute_lifetime,
                token.renewed_at + policy.idle_timeout,
            ]));
        }
        for now in times {
            let mut usable: HashMap<Uuid, BTreeSet<String>> = HashMap::new();
            for (session, client, found) in &stored {
                let rule = RefreshRule {
                    policy: of_client(client),
                    ..rule
                };
                if is_refresh_token_active(&found.status.family, &found.token, None, &rule, now) {
                    let clients = usable.entry(*session).or_default();
                    clients.insert(client.to_string());
                }
            }
            let label = format!("{policies:?} after {}", now - start);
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
    for (id, wanted) in [(one, &listed[1..]), (two, &listed[..1]), (elsewhere, &[])] {
        let named = SessionQuery {
            reference: Some(session_ref(id)),
            ..all
        };
        let found = keycloak.offline_sessions(&named, &loose, EVERY).await;
        assert_eq!(found.unwrap(), wanted);
    }

    // Revoking offline families for one client leaves other clients on the same
    // session, other organizations, and online sessions intact.
    let revoked = keycloak
        .revoke_client_offline_families(ada.org, ada.user, "app-a")
        .await
        .unwrap();
    assert!(revoked >= 2, "revoked {revoked}");
    assert_eq!(
        keycloak
            .revoke_client_offline_families(ada.org, ada.user, "app-a")
            .await
            .unwrap(),
        0
    );
    let remaining = keycloak.offline_session_counts(&all, &loose).await.unwrap();
    assert_eq!(remaining, HashMap::from([("app-b".to_string(), 1)]));
    let other_org = query(eve.org, start);
    let other_counts = keycloak
        .offline_session_counts(&other_org, &loose)
        .await
        .unwrap();
    assert_eq!(other_counts, HashMap::from([("app-a".to_string(), 1)]));
}
