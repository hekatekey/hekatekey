//! Tokens: refresh families, revoked access tokens, sender constraints,
//! lineage and signing keys.

use chrono::{Duration, Utc};
use hekatekey_identity::audit::{AuditEventType, AuditQuery, NewAuditEvent};
use hekatekey_identity::client::ScopeSet;
use hekatekey_identity::refresh::{
    generate_refresh_token, hash_refresh_token, FamilyRevocationReason, NewRefreshFamily,
    RefreshExchange, RefreshPolicy, RefreshRejection, RefreshRule,
};
use hekatekey_identity::session::{SessionLimits, SessionRule};
use hekatekey_identity::signing_key::{
    generate_signing_key, generate_signing_key_for, publishable_jwks, KeyEncryptionKey,
    SigningAlgorithm, SigningKeyState,
};
use uuid::Uuid;

use crate::Stores;

struct Account {
    org: Uuid,
    user: Uuid,
    session: Uuid,
}

async fn sign_in(stores: &Stores, org: Uuid, user: Uuid) -> Uuid {
    let ttl = Duration::days(7);
    let session = stores.sessions.create_session(crate::started(
        Uuid::new_v4(),
        user,
        org,
        SessionLimits::lasting(ttl),
        None,
        None,
    ));
    session.await.unwrap().unwrap().session_id
}

async fn account(stores: &Stores) -> Account {
    let org = stores.orgs.create_organization("Acme").await.unwrap();
    let org = org.org_id;
    let email = format!("{}@acme.test", Uuid::new_v4());
    let user = stores
        .orgs
        .upsert_user(Uuid::now_v7(), Some(&email), None)
        .await;
    let user = user.unwrap().user_id;
    let session = sign_in(stores, org, user).await;
    Account { org, user, session }
}

fn family(account: &Account, client: &str, offline: bool) -> NewRefreshFamily {
    NewRefreshFamily {
        org_id: account.org,
        user_id: account.user,
        session_id: account.session,
        scopes: ScopeSet::parse(&["author", "read", "run"]).unwrap(),
        absolute_expires_at: Utc::now() + Duration::days(7),
        client_id: client.to_string(),
        offline,
        context: None,
    }
}

/// Limits longer than any here, with this idle timeout.
fn rule(idle_timeout: Duration) -> RefreshRule {
    RefreshRule {
        policy: RefreshPolicy {
            idle_timeout,
            absolute_lifetime: Duration::days(30),
        },
        session: SessionRule::every(SessionLimits::lasting(Duration::days(30))),
    }
}

/// A family and its first token.
async fn start(stores: &Stores, account: &Account, client: &str, offline: bool) -> (Uuid, String) {
    let token = generate_refresh_token();
    let idle = Utc::now() + Duration::days(1);
    let new = family(account, client, offline);
    let family = stores
        .refresh_tokens
        .create_family(new, &hash_refresh_token(&token), idle)
        .await
        .unwrap();
    (family.family_id, token)
}

/// The refresh token of a new family on `session`.
pub(crate) async fn family_of(stores: &Stores, org: Uuid, user: Uuid, session: Uuid) -> String {
    let account = Account { org, user, session };
    start(stores, &account, "app", false).await.1
}

pub(crate) async fn refreshes(stores: &Stores, token: &str) -> bool {
    matches!(
        exchange(stores, token).await.0,
        RefreshExchange::Rotated { .. }
    )
}

async fn exchange(stores: &Stores, presented: &str) -> (RefreshExchange, String) {
    let next = generate_refresh_token();
    let (from, to) = (hash_refresh_token(presented), hash_refresh_token(&next));
    let rule = rule(Duration::days(14));
    let outcome = stores.refresh_tokens.exchange(&from, &to, &rule).await;
    (outcome.unwrap(), next)
}

fn rejection(outcome: &RefreshExchange) -> Option<RefreshRejection> {
    match outcome {
        RefreshExchange::Rejected { rejection, .. } => Some(*rejection),
        _ => None,
    }
}

async fn revoked_for(stores: &Stores, family: Uuid) -> Option<FamilyRevocationReason> {
    let status = stores.refresh_tokens.family_status(family).await;
    let family = status.unwrap().unwrap().family;
    assert_eq!(family.revoked_at.is_some(), family.revoked_reason.is_some());
    family.revoked_reason
}

pub async fn replaying_an_old_refresh_token_revokes_the_whole_family(stores: &Stores) {
    let account = account(stores).await;
    let (id, first) = start(stores, &account, "app", false).await;
    let (outcome, second) = exchange(stores, &first).await;
    let RefreshExchange::Rotated {
        family, generation, ..
    } = outcome
    else {
        panic!("first use rotates: {outcome:?}");
    };
    assert_eq!((family.family_id, family.org_id), (id, account.org));
    assert_eq!(generation, 2);
    let (outcome, third) = exchange(stores, &second).await;
    assert!(matches!(
        outcome,
        RefreshExchange::Rotated { generation: 3, .. }
    ));

    // The attacker replays the first token.
    let (outcome, _) = exchange(stores, &first).await;
    let RefreshExchange::Rejected { family, rejection } = outcome else {
        panic!("a replay is rejected: {outcome:?}");
    };
    assert_eq!(rejection, RefreshRejection::ReuseDetected);
    let reused = Some(FamilyRevocationReason::ReuseDetected);
    assert_eq!(family.revoked_reason, reused);

    // ...which took the legitimate holder's current token down with it.
    let (outcome, _) = exchange(stores, &third).await;
    let revoked = Some(RefreshRejection::FamilyRevoked);
    assert_eq!(self::rejection(&outcome), revoked);
    let again = stores
        .refresh_tokens
        .revoke_family(id, FamilyRevocationReason::Revoked);
    assert!(!again.await.unwrap());
    assert_eq!(revoked_for(stores, id).await, reused, "the first sticks");
    let (outcome, _) = exchange(stores, &generate_refresh_token()).await;
    assert_eq!(outcome, RefreshExchange::Unknown);
    let status = stores.refresh_tokens.family_status(Uuid::now_v7()).await;
    assert!(status.unwrap().is_none());
}

pub async fn concurrent_exchanges_rotate_once_and_burn_the_family(stores: &Stores) {
    let account = account(stores).await;
    let (id, token) = start(stores, &account, "app", false).await;
    let (a, b) = tokio::join!(exchange(stores, &token), exchange(stores, &token));
    let outcomes = [a.0, b.0];
    let rotated = |o: &&RefreshExchange| matches!(o, RefreshExchange::Rotated { .. });
    assert_eq!(outcomes.iter().filter(rotated).count(), 1, "{outcomes:?}");
    let reused = outcomes.iter().filter_map(rejection).collect::<Vec<_>>();
    assert_eq!(reused, [RefreshRejection::ReuseDetected]);
    assert!(revoked_for(stores, id).await.is_some());
}

pub async fn renewing_keeps_the_refresh_token(stores: &Stores) {
    let account = account(stores).await;
    let (_, token) = start(stores, &account, "app", false).await;
    let tokens = &stores.refresh_tokens;
    let hash = hash_refresh_token(&token);
    let (_, before) = tokens.inspect(&hash).await.unwrap().unwrap();
    for _ in 0..2 {
        let renewed = tokens.renew(&hash, &rule(Duration::days(3))).await.unwrap();
        assert!(matches!(
            renewed,
            RefreshExchange::Rotated { generation: 1, .. }
        ));
    }
    let (status, after) = tokens.inspect(&hash).await.unwrap().unwrap();
    assert!(status.session.unwrap().is_open(Utc::now()));
    assert!(after.renewed_at > before.renewed_at);
    assert_eq!(after.created_at, before.created_at);
    assert!(after.idle_expires_at > before.idle_expires_at);
    assert_eq!(after.used_at, None);
    assert_eq!(after.generation, 1);
    assert!(tokens.inspect("unknown").await.unwrap().is_none());

    // Unused for too long.
    let renewed = tokens.renew(&hash, &rule(Duration::zero())).await.unwrap();
    assert_eq!(rejection(&renewed), Some(RefreshRejection::IdleExpired));
}

/// What a family and its session were given is judged again by the limits in
/// force when a token is used.
pub async fn a_limit_shortened_since_ends_what_was_issued_before(stores: &Stores) {
    let account = account(stores).await;
    let tokens = &stores.refresh_tokens;
    let long = rule(Duration::days(14));
    let none = SessionLimits::lasting(Duration::zero());
    let (offline, token) = start(stores, &account, "app", true).await;
    let hash = hash_refresh_token(&token);
    let mut short = long;
    short.policy.absolute_lifetime = Duration::zero();
    // The session does not matter to offline access.
    short.session = SessionRule::every(none);
    let refused = tokens.exchange(&hash, "next", &short).await.unwrap();
    let expired = Some(RefreshRejection::FamilyExpired);
    assert_eq!(rejection(&refused), expired);
    short.policy = rule(Duration::zero()).policy;
    let refused = tokens.renew(&hash, &short).await.unwrap();
    let idle = Some(RefreshRejection::IdleExpired);
    assert_eq!(rejection(&refused), idle);
    assert_eq!(revoked_for(stores, offline).await, None);
    let kept = tokens.renew(&hash, &long).await.unwrap();
    assert!(matches!(kept, RefreshExchange::Rotated { .. }));

    // The session's: its longest, and its idle limit.
    let ended = Some(RefreshRejection::SessionEnded);
    let idle = SessionLimits {
        idle: Some(Duration::zero()),
        ..long.session.regular
    };
    for limits in [none, idle] {
        let (online, token) = start(stores, &account, "app", false).await;
        let mut short = long;
        short.session.regular = limits;
        let hash = hash_refresh_token(&token);
        let refused = tokens.exchange(&hash, "next", &short).await.unwrap();
        assert_eq!(rejection(&refused), ended);
        let revoked = revoked_for(stores, online).await;
        assert_eq!(revoked, Some(FamilyRevocationReason::SessionEnded));
    }
    // A remembered session lasts only where people are remembered.
    let limits = SessionLimits {
        remember_me: true,
        ..long.session.regular
    };
    let session = Uuid::new_v4();
    let remembered = stores.sessions.create_session(crate::started(
        session,
        account.user,
        account.org,
        limits,
        None,
        None,
    ));
    remembered.await.unwrap();
    let account = Account { session, ..account };
    let (_, token) = start(stores, &account, "app", false).await;
    let hash = hash_refresh_token(&token);
    let kept = tokens.renew(&hash, &long).await.unwrap();
    assert!(matches!(kept, RefreshExchange::Rotated { .. }));
    let mut forgotten = long;
    forgotten.session.remembered = None;
    let refused = tokens.renew(&hash, &forgotten).await.unwrap();
    assert_eq!(rejection(&refused), ended);
}

pub async fn rotation_is_audited_with_the_rotation(stores: &Stores) {
    let account = account(stores).await;
    let (_, token) = start(stores, &account, "app", false).await;
    let tokens = &stores.refresh_tokens;
    let event = || Some(NewAuditEvent::new(AuditEventType::TokenIssued).org(account.org));
    let (first, second) = (hash_refresh_token(&token), "second");
    let day = &rule(Duration::days(1));
    let recorded = || async {
        let query = AuditQuery {
            org_id: Some(account.org),
            ..AuditQuery::default()
        };
        stores.audit.list(&query).await.unwrap().events.len()
    };
    let renew = tokens.renew_recording(&first, day, event()).await;
    assert!(matches!(renew.unwrap(), RefreshExchange::Rotated { .. }));
    assert_eq!(recorded().await, 1);
    let rotate = || tokens.exchange_recording(&first, second, day, event());
    let rotated = rotate().await.unwrap();
    assert!(matches!(rotated, RefreshExchange::Rotated { .. }));
    assert_eq!(recorded().await, 2);
    let reused = rotate().await.unwrap();
    assert!(rejection(&reused).is_some());
    assert_eq!(recorded().await, 2, "a rejection is not a rotation");
}

pub async fn ending_a_session_ends_its_families(stores: &Stores) {
    let account = account(stores).await;
    let tokens = &stores.refresh_tokens;
    let (online, token) = start(stores, &account, "app", false).await;
    let (offline, offline_token) = start(stores, &account, "app", true).await;
    let (stopped, _) = start(stores, &account, "app", false).await;
    let end = |reason| tokens.revoke_families_for_session(account.session, reason);

    stores
        .sessions
        .revoke_session(account.session)
        .await
        .unwrap();
    let status = tokens.family_status(online).await.unwrap().unwrap();
    assert!(status.session.unwrap().revoked_at.is_some() && status.family.revoked_at.is_none());
    let (outcome, _) = exchange(stores, &token).await;
    let ended = Some(FamilyRevocationReason::SessionEnded);
    assert_eq!(rejection(&outcome), Some(RefreshRejection::SessionEnded));
    assert_eq!(revoked_for(stores, online).await, ended);

    // The rest of them, once; offline access outlives the session.
    let revoked = FamilyRevocationReason::Revoked;
    assert_eq!(end(revoked).await.unwrap(), 1);
    assert_eq!(end(revoked).await.unwrap(), 0);
    assert_eq!(revoked_for(stores, stopped).await, Some(revoked));
    assert_eq!(revoked_for(stores, online).await, ended);
    assert_eq!(revoked_for(stores, offline).await, None);
    let (outcome, _) = exchange(stores, &offline_token).await;
    assert!(matches!(outcome, RefreshExchange::Rotated { .. }));
    let unknown = tokens.revoke_families_for_session(Uuid::now_v7(), revoked);
    assert_eq!(unknown.await.unwrap(), 0);
}

pub async fn a_clients_families_are_revoked_together(stores: &Stores) {
    let account = account(stores).await;
    let tokens = &stores.refresh_tokens;
    let mut families = Vec::new();
    for offline in [false, true, false] {
        families.push(start(stores, &account, "app", offline).await.0);
    }
    let (other, _) = start(stores, &account, "other", false).await;
    let revoke = |id| tokens.revoke_family(id, FamilyRevocationReason::Revoked);
    assert!(revoke(families[0]).await.unwrap());
    assert_eq!(tokens.revoke_families_for_client("app").await.unwrap(), 2);
    assert_eq!(tokens.revoke_families_for_client("app").await.unwrap(), 0);
    let revoked = Some(FamilyRevocationReason::Revoked);
    for id in families {
        assert_eq!(revoked_for(stores, id).await, revoked);
    }
    assert_eq!(revoked_for(stores, other).await, None);
    // One started afterwards is not affected.
    let (later, _) = start(stores, &account, "app", false).await;
    assert_eq!(revoked_for(stores, later).await, None);
}

pub async fn a_users_families_are_revoked_together(stores: &Stores) {
    let mine = account(stores).await;
    let theirs = account(stores).await;
    let tokens = &stores.refresh_tokens;
    let (online, _) = start(stores, &mine, "app", false).await;
    let (offline, _) = start(stores, &mine, "other", true).await;
    let (unrelated, _) = start(stores, &theirs, "app", true).await;

    let elsewhere = Account {
        session: sign_in(stores, mine.org, mine.user).await,
        ..mine
    };
    let (other_session, _) = start(stores, &elsewhere, "app", true).await;

    // Those of the session that is kept stay, however often it is kept.
    for _ in 0..2 {
        let keep = tokens.revoke_families_for_user(mine.user, Some(mine.session));
        keep.await.unwrap();
        assert_eq!(revoked_for(stores, online).await, None);
        assert_eq!(revoked_for(stores, offline).await, None);
        assert!(revoked_for(stores, other_session).await.is_some());
    }
    // Keeping a session does not bring back what was revoked before.
    let keep = tokens.revoke_families_for_user(mine.user, Some(elsewhere.session));
    keep.await.unwrap();
    assert!(revoked_for(stores, other_session).await.is_some());
    assert!(revoked_for(stores, online).await.is_some());
    let (online, _) = start(stores, &mine, "app", false).await;
    let (offline, _) = start(stores, &mine, "other", true).await;

    let all = tokens.revoke_families_for_user(mine.user, None);
    all.await.unwrap();
    let revoked = Some(FamilyRevocationReason::Revoked);
    assert_eq!(revoked_for(stores, online).await, revoked);
    assert_eq!(revoked_for(stores, offline).await, revoked);
    assert_eq!(revoked_for(stores, unrelated).await, None);
    // One started afterwards is not affected.
    let (later, _) = start(stores, &mine, "app", true).await;
    assert_eq!(revoked_for(stores, later).await, None);
}

pub async fn a_kept_session_is_kept_by_each_of_several_calls(stores: &Stores) {
    let tokens = &stores.refresh_tokens;
    for _ in 0..5 {
        let mine = account(stores).await;
        let (family, _) = start(stores, &mine, "app", false).await;
        let keep = || tokens.revoke_families_for_user(mine.user, Some(mine.session));
        let (a, b, c, d) = tokio::join!(keep(), keep(), keep(), keep());
        for kept in [a, b, c, d] {
            kept.unwrap();
        }
        assert_eq!(revoked_for(stores, family).await, None);
    }
}

pub async fn an_organizations_families_are_revoked_together(stores: &Stores) {
    let mine = account(stores).await;
    let tokens = &stores.refresh_tokens;
    // The same account in another organization, and another member of this
    // one.
    let away = account(stores).await;
    let elsewhere = Account {
        org: away.org,
        session: sign_in(stores, away.org, mine.user).await,
        ..mine
    };
    let colleague = Account {
        org: mine.org,
        session: sign_in(stores, mine.org, away.user).await,
        ..away
    };
    let (online, _) = start(stores, &mine, "app", false).await;
    let (offline, token) = start(stores, &mine, "app", true).await;
    let (other_org, _) = start(stores, &elsewhere, "app", true).await;
    let (other_member, _) = start(stores, &colleague, "app", true).await;

    let ended = FamilyRevocationReason::MembershipEnded;
    let member = tokens.revoke_families_in_org(mine.org, Some(mine.user), ended);
    member.await.unwrap();
    assert_eq!(revoked_for(stores, online).await, Some(ended));
    assert_eq!(revoked_for(stores, offline).await, Some(ended));
    let (outcome, _) = exchange(stores, &token).await;
    assert_eq!(rejection(&outcome), Some(RefreshRejection::FamilyRevoked));
    assert_eq!(revoked_for(stores, other_org).await, None);
    assert_eq!(revoked_for(stores, other_member).await, None);
    // One started afterwards is not affected.
    let (later, _) = start(stores, &mine, "app", true).await;
    assert_eq!(revoked_for(stores, later).await, None);

    let revoked = FamilyRevocationReason::Revoked;
    let everyone = tokens.revoke_families_in_org(mine.org, None, revoked);
    everyone.await.unwrap();
    assert_eq!(revoked_for(stores, later).await, Some(revoked));
    assert_eq!(revoked_for(stores, other_member).await, Some(revoked));
    assert_eq!(revoked_for(stores, other_org).await, None);
    // What was revoked before keeps its reason.
    assert_eq!(revoked_for(stores, offline).await, Some(ended));
    let (later, _) = start(stores, &colleague, "app", true).await;
    assert_eq!(revoked_for(stores, later).await, None);
}

pub async fn a_family_goes_with_its_organization(stores: &Stores) {
    let account = account(stores).await;
    let (id, token) = start(stores, &account, "app", true).await;
    let tokens = &stores.refresh_tokens;
    stores.orgs.delete_organization(account.org).await.unwrap();
    assert!(tokens.family_status(id).await.unwrap().is_none());
    let (outcome, _) = exchange(stores, &token).await;
    assert_eq!(outcome, RefreshExchange::Unknown);
    let orphan = tokens.create_family(family(&account, "app", false), "hash", Utc::now());
    assert!(orphan.await.is_err());
}

pub async fn a_family_is_bound_to_one_key_and_certificate(stores: &Stores) {
    let account = account(stores).await;
    let (id, token) = start(stores, &account, "app", false).await;
    let bindings = &stores.token_bindings;
    let some = |s: &str| Some(s.to_string());
    assert_eq!(bindings.family_jkt(id).await.unwrap(), None);
    assert_eq!(bindings.bind_family(id, "k1").await.unwrap(), some("k1"));
    assert_eq!(bindings.bind_family(id, "k2").await.unwrap(), some("k1"));
    assert_eq!(bindings.family_jkt(id).await.unwrap(), some("k1"));
    let bind = |x5t| bindings.bind_family_certificate(id, x5t);
    assert_eq!(bind("c1").await.unwrap(), some("c1"));
    assert_eq!(bind("c2").await.unwrap(), some("c1"));
    assert_eq!(bindings.family_x5t(id).await.unwrap(), some("c1"));
    let unknown = bindings.bind_family(Uuid::now_v7(), "k").await;
    assert_eq!(unknown.unwrap(), None);
    let hash = hash_refresh_token(&token);
    let bound = stores.refresh_tokens.inspect_bound(&hash).await;
    let bound = bound.unwrap().unwrap();
    assert_eq!(bound.status.family.family_id, id);
    assert_eq!(
        (bound.dpop_jkt, bound.tls_x5t_s256),
        (some("k1"), some("c1"))
    );
}

pub async fn revoking_a_token_revokes_all_exchanged_from_it(stores: &Stores) {
    let org = account(stores).await.org;
    let tokens = &stores.refresh_tokens;
    let bindings = &stores.token_bindings;
    let expires = Utc::now() + Duration::minutes(10);
    let ids: Vec<Uuid> = (0..6).map(|_| Uuid::new_v4()).collect();
    // 0 → 1 → 2 → 3, 0 → 4; 5 on its own.
    for (child, parent) in [(1, 0), (2, 1), (3, 2), (4, 0)] {
        for _ in 0..2 {
            let parent = Some(ids[parent]);
            let record = bindings.record_lineage(ids[child], org, parent, None, expires);
            record.await.unwrap();
        }
    }
    let alone = bindings.record_lineage(ids[5], org, None, None, expires);
    alone.await.unwrap();
    // Denied already: not counted, and its descendants still found.
    tokens.deny(ids[2], org, expires).await.unwrap();
    tokens.deny(ids[2], org, expires).await.unwrap();

    assert_eq!(bindings.revoke_descendants(ids[0]).await.unwrap(), 3);
    assert_eq!(bindings.revoke_descendants(ids[0]).await.unwrap(), 0);
    let mut denied = Vec::new();
    for id in &ids {
        denied.push(tokens.is_denied(*id).await.unwrap());
    }
    // The token itself is the caller's to deny.
    assert_eq!(denied, [false, true, true, true, true, false]);
}

pub async fn signing_keys_rotate_and_retire(stores: &Stores) {
    let keys = &stores.signing_keys;
    let kek = KeyEncryptionKey::from_bytes(&[42u8; 32]).unwrap();
    let fresh = || generate_signing_key(&kek).unwrap();
    let alg = SigningAlgorithm::Es256;
    assert!(keys.active_key_material(alg).await.unwrap().is_none());

    // Bootstrap is idempotent, also when instances start together.
    let (a, b) = tokio::join!(keys.ensure_active(fresh()), keys.ensure_active(fresh()));
    let first = a.unwrap();
    assert_eq!(first.kid, b.unwrap().kid);
    assert_eq!(first.state, SigningKeyState::Active);

    let now = Utc::now();
    let delay = Duration::minutes(10);
    let candidate = fresh();
    let sealed = candidate.sealed_private.clone();
    let second = keys.rotate(candidate, now, delay).await.unwrap();
    let (active, material) = keys.active_key_material(alg).await.unwrap().unwrap();
    assert_eq!(
        (active.kid.as_str(), material),
        (second.kid.as_str(), sealed)
    );
    let listed = keys.list_keys().await.unwrap();
    assert_eq!(listed[0].kid, second.kid, "newest first");
    assert_eq!(listed[1].state, SigningKeyState::Retiring);
    let retire_after = listed[1].retire_after.unwrap();
    assert!((retire_after - (now + delay)).abs() < Duration::milliseconds(1));

    // Both are published until the old one's time is up.
    let later = now + delay + Duration::seconds(1);
    assert_eq!(publishable_jwks(&listed, now).keys.len(), 2);
    assert_eq!(publishable_jwks(&listed, later).keys.len(), 1);
    assert_eq!(keys.retire_expired(now).await.unwrap(), 0);
    assert_eq!(keys.retire_expired(later).await.unwrap(), 1);
    assert_eq!(keys.retire_expired(later).await.unwrap(), 0);
    let listed = keys.list_keys().await.unwrap();
    assert_eq!(listed[1].state, SigningKeyState::Retired);

    // Rotations at the same time leave exactly one active key.
    let (a, b) = tokio::join!(
        keys.rotate(fresh(), Utc::now(), delay),
        keys.rotate(fresh(), Utc::now(), delay)
    );
    let rotated = [a.unwrap().kid, b.unwrap().kid];
    let listed = keys.list_keys().await.unwrap();
    assert_eq!(listed.len(), 4);
    let active = listed.iter().filter(|k| k.state == SigningKeyState::Active);
    let active: Vec<_> = active.map(|k| k.kid.clone()).collect();
    assert_eq!(active.len(), 1);
    assert!(rotated.contains(&active[0]));
    let (material, _) = keys.active_key_material(alg).await.unwrap().unwrap();
    assert_eq!(material.kid, active[0]);
}

pub async fn a_signing_key_is_published_before_it_signs(stores: &Stores) {
    let keys = &stores.signing_keys;
    let kek = KeyEncryptionKey::from_bytes(&[42u8; 32]).unwrap();
    let alg = SigningAlgorithm::Rs256;
    let fresh = || generate_signing_key_for(alg, &kek).unwrap();
    let now = Utc::now();
    let due = now + Duration::minutes(6);
    let delay = Duration::minutes(10);
    let signing = || async { keys.active_key_material(alg).await.unwrap().unwrap() };
    let state_of = |kid: String| async move {
        let listed = keys.list_keys().await.unwrap();
        listed.into_iter().find(|k| k.kid == kid).unwrap()
    };

    // Nothing signs yet, so there is nothing to wait for.
    let first = keys.publish_next(fresh(), now, due).await.unwrap();
    assert_eq!(first.state, SigningKeyState::Active);
    assert_eq!(signing().await.0.kid, first.kid);
    assert!(keys.activate_next(alg, due, delay).await.unwrap().is_none());

    // The next key is published while the first one signs. Asking again, also
    // at the same time, keeps the key and its date.
    let candidate = fresh();
    let sealed = candidate.sealed_private.clone();
    let next = keys.publish_next(candidate, now, due).await.unwrap();
    assert_eq!(next.state, SigningKeyState::Next);
    assert_eq!(next.activated_at, None);
    let later = due + Duration::hours(1);
    let (a, b) = tokio::join!(
        keys.publish_next(fresh(), now, later),
        keys.publish_next(fresh(), now, later)
    );
    assert_eq!([&a.unwrap(), &b.unwrap()], [&next, &next]);
    assert_eq!(signing().await.0.kid, first.kid);
    let published = publishable_jwks(&keys.list_keys().await.unwrap(), now);
    assert!(published.find(&first.kid).is_some() && published.find(&next.kid).is_some());

    // It takes over when its time comes, once.
    let early = due - Duration::seconds(1);
    let activated = keys.activate_next(alg, early, delay).await.unwrap();
    assert!(activated.is_none());
    let (a, b) = tokio::join!(
        keys.activate_next(alg, due, delay),
        keys.activate_next(alg, due, delay)
    );
    let activated: Vec<_> = [a.unwrap(), b.unwrap()].into_iter().flatten().collect();
    assert_eq!(activated.len(), 1);
    assert_eq!(activated[0].kid, next.kid);
    assert_eq!(activated[0].state, SigningKeyState::Active);
    let (active, material) = signing().await;
    assert_eq!((active.kid, material), (next.kid.clone(), sealed));
    let demoted = state_of(first.kid).await;
    assert_eq!(demoted.state, SigningKeyState::Retiring);
    let retire_after = demoted.retire_after.unwrap();
    assert!((retire_after - (due + delay)).abs() < Duration::milliseconds(1));

    // An immediate rotation also drops a key still waiting to sign.
    let waiting = keys.publish_next(fresh(), now, due).await.unwrap();
    let urgent = keys.rotate(fresh(), now, delay).await.unwrap();
    assert_eq!(signing().await.0.kid, urgent.kid);
    assert_eq!(state_of(waiting.kid).await.state, SigningKeyState::Retired);
    assert!(keys.activate_next(alg, due, delay).await.unwrap().is_none());
    let replacement = keys.publish_next(fresh(), now, due).await.unwrap();
    assert_eq!(replacement.state, SigningKeyState::Next);
}
