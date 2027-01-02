//! See the crate documentation.

use chrono::{DateTime, Duration, DurationRound, TimeZone, Utc};
use hekatekey_core::Error;
use hekatekey_identity::admin::{session_ref, AccessState, MemberQuery};
use hekatekey_identity::mfa::generate_current_totp_code;
use hekatekey_identity::org_store::{Organization, OrganizationStore, User};
use hekatekey_identity::role::{MemberStatus, Role};
use hekatekey_identity::session::{NewSession, PasswordSeen, Proof, Session, SessionLimits};
use uuid::Uuid;

use crate::{last_owner, Stores};

async fn user(
    orgs: &std::sync::Arc<dyn OrganizationStore>,
    email: &str,
    name: Option<&str>,
) -> User {
    orgs.upsert_user(Uuid::now_v7(), Some(email), name)
        .await
        .unwrap()
}

/// An organization with an active owner, an active admin, an active member
/// and a pending viewer.
async fn seeded_org(
    orgs: &std::sync::Arc<dyn OrganizationStore>,
    name: &str,
) -> (Organization, [User; 4]) {
    let org = orgs.create_organization(name).await.unwrap();
    let slug = name.to_ascii_lowercase().replace(' ', "");
    let owner = user(orgs, &format!("owner@{slug}.test"), Some("Olga Owner")).await;
    let admin = user(orgs, &format!("admin@{slug}.test"), Some("Adam Admin")).await;
    let member = user(
        orgs,
        &format!("member@{slug}.test"),
        Some("Mia 100%_Member"),
    )
    .await;
    let viewer = user(orgs, &format!("viewer@{slug}.test"), None).await;
    for (who, role, status) in [
        (&owner, Role::Owner, MemberStatus::Active),
        (&admin, Role::Admin, MemberStatus::Active),
        (&member, Role::Member, MemberStatus::Active),
        (&viewer, Role::Viewer, MemberStatus::Pending),
    ] {
        orgs.add_member(org.org_id, who.user_id, role, status)
            .await
            .unwrap();
    }
    (org, [owner, admin, member, viewer])
}

fn page(limit: u32) -> MemberQuery {
    MemberQuery {
        limit,
        ..Default::default()
    }
}

pub async fn member_directory_searches_filters_pages_and_reports_activity(stores: &Stores) {
    let orgs = stores.orgs.clone();
    let sessions = stores.sessions.clone();
    let admin_store = stores.admin.clone();
    let (org, [owner, admin, member, viewer]) = seeded_org(&orgs, "Acme").await;
    let (other, _) = seeded_org(&orgs, "Other Co").await;

    let (all, total) = admin_store
        .list_member_records(org.org_id, &page(50))
        .await
        .unwrap();
    assert_eq!(total, 4);
    assert_eq!(
        all.iter().map(|r| r.user.user_id).collect::<Vec<_>>(),
        vec![owner.user_id, admin.user_id, member.user_id, viewer.user_id],
        "oldest membership first, and never another organization's members"
    );
    assert!(all.iter().all(|r| r.last_sign_in_at.is_none()));

    // Pagination: total ignores limit/offset.
    let (second, total) = admin_store
        .list_member_records(
            org.org_id,
            &MemberQuery {
                limit: 2,
                offset: 2,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(total, 4);
    assert_eq!(second.len(), 2);
    assert_eq!(second[0].user.user_id, member.user_id);

    // Search matches email or display name, case-insensitively, and
    // treats % and _ literally.
    let search = |q: &str| MemberQuery {
        search: Some(q.to_string()),
        limit: 50,
        ..Default::default()
    };
    let (hits, _) = admin_store
        .list_member_records(org.org_id, &search("ADAM"))
        .await
        .unwrap();
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].user.user_id, admin.user_id);
    let (hits, _) = admin_store
        .list_member_records(org.org_id, &search("100%_"))
        .await
        .unwrap();
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].user.user_id, member.user_id);
    let (hits, _) = admin_store
        .list_member_records(org.org_id, &search("%"))
        .await
        .unwrap();
    assert_eq!(hits.len(), 1, "a lone % is not a wildcard");
    let (hits, _) = admin_store
        .list_member_records(org.org_id, &search("viewer@acme"))
        .await
        .unwrap();
    assert_eq!(hits[0].user.user_id, viewer.user_id);

    // Status and suspension filters.
    let (pending, _) = admin_store
        .list_member_records(
            org.org_id,
            &MemberQuery {
                status: Some(MemberStatus::Pending),
                limit: 50,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(pending.len(), 1);
    admin_store
        .set_member_suspended(org.org_id, member.user_id, true)
        .await
        .unwrap();
    let (suspended, total) = admin_store
        .list_member_records(
            org.org_id,
            &MemberQuery {
                suspended: Some(true),
                limit: 50,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!((suspended.len(), total), (1, 1));
    assert_eq!(suspended[0].user.user_id, member.user_id);
    assert!(suspended[0].suspended_at.is_some());

    // Activity comes from this organization's sessions only.
    let s = sessions
        .create_session(crate::started(
            Uuid::new_v4(),
            owner.user_id,
            org.org_id,
            SessionLimits::lasting(Duration::hours(1)),
            None,
            None,
        ))
        .await
        .unwrap()
        .unwrap();
    orgs.add_member(
        other.org_id,
        owner.user_id,
        Role::Member,
        MemberStatus::Active,
    )
    .await
    .unwrap();
    let record = admin_store
        .get_member_record(org.org_id, owner.user_id)
        .await
        .unwrap();
    assert_eq!(record.last_sign_in_at, Some(s.created_at));
    assert!(record.last_seen_at.is_some());
    assert!(record.standing().is_usable_owner());
    let elsewhere = admin_store
        .get_member_record(other.org_id, owner.user_id)
        .await
        .unwrap();
    assert_eq!(elsewhere.last_sign_in_at, None);

    // A member of another organization is not found here.
    let outsider = user(&orgs, "outsider@else.test", None).await;
    orgs.add_member(
        other.org_id,
        outsider.user_id,
        Role::Admin,
        MemberStatus::Active,
    )
    .await
    .unwrap();
    let err = admin_store
        .get_member_record(org.org_id, outsider.user_id)
        .await
        .unwrap_err();
    assert_eq!(err.status_code(), 404);
}

/// What ends an account's sign-ins in progress ends them in each of its
/// organizations; what an organization does, only there.
pub async fn sign_ins_in_progress_end_where_the_event_was(stores: &Stores) {
    let (orgs, admin) = (&stores.orgs, &stores.admin);
    let (here, [_, _, member, _]) = seeded_org(orgs, "Here").await;
    let (there, _) = seeded_org(orgs, "There").await;
    let (user, here, there) = (member.user_id, here.org_id, there.org_id);
    orgs.add_member(there, user, Role::Member, MemberStatus::Active)
        .await
        .unwrap();
    let other = self::user(orgs, "bystander@here.test", None).await.user_id;
    orgs.add_member(here, other, Role::Member, MemberStatus::Active)
        .await
        .unwrap();

    let enrolled = stores
        .mfa
        .enroll_totp(here, user, Default::default())
        .await
        .unwrap();
    let code = generate_current_totp_code(&enrolled.secret_base32, Utc::now()).unwrap();
    let confirmed = stores.mfa.confirm_totp_enrollment(user, &code, "").await;
    confirmed.unwrap();

    // Whether a sign-in begun before `event` ends: here, there, and of
    // somebody else here.
    let ends = async |event: &str| {
        let state = async |user, org| admin.access_state(Some(user), org).await.unwrap();
        let began = state(user, here).await.read_at;
        assert!(
            !has_ended(&state(user, here).await, began),
            "before {event}"
        );
        match event {
            "signed out everywhere" => {
                stores
                    .sessions
                    .revoke_all_sessions_for_user(user)
                    .await
                    .unwrap();
            }
            "ended everywhere" => {
                let before = state(user, here).await.account_sign_ins_since;
                let ended = stores.sessions.end_sign_ins(user, None).await;
                let ended = ended.unwrap();
                assert_eq!(ended.before, before);
                let now = state(user, here).await.account_sign_ins_since;
                assert_eq!(now, Some(ended.at));
            }
            "ended here" => {
                let ended = stores.sessions.end_sign_ins(user, Some(here)).await;
                assert_eq!(
                    state(user, here).await.sign_ins_since,
                    Some(ended.unwrap().at)
                );
            }
            "signed out here" => {
                admin
                    .revoke_sessions_for_user_in_org(here, user)
                    .await
                    .unwrap();
            }
            "all signed out here" => {
                admin.revoke_all_sessions_for_org(here).await.unwrap();
            }
            "disabled" => {
                admin.set_user_disabled(user, true).await.unwrap();
                admin.set_user_disabled(user, false).await.unwrap();
            }
            "suspended here" => {
                admin.set_member_suspended(here, user, true).await.unwrap();
                admin.set_member_suspended(here, user, false).await.unwrap();
            }
            "organization suspended" => {
                admin.set_organization_suspended(here, true).await.unwrap();
                admin.set_organization_suspended(here, false).await.unwrap();
            }
            "second factor removed" => stores.mfa.disable_totp(user).await.unwrap(),
            "backup codes replaced" => {
                stores.mfa.generate_backup_codes(user, 1).await.unwrap();
            }
            "password removed" => {
                stores.credentials.delete_password_hash(user).await.unwrap();
            }
            "password changed" => {
                // Told by the password's own date.
                stores
                    .credentials
                    .set_password_hash(user, "new", 0, None)
                    .await
                    .unwrap();
                let set_at = stores.credentials.password_set_at(user).await.unwrap();
                assert!(set_at.unwrap() > began);
            }
            _ => unreachable!("{event}"),
        }
        let ended = [
            state(user, here).await,
            state(user, there).await,
            state(other, here).await,
        ];
        // A sign-in begun after it goes on.
        assert!(!has_ended(&ended[0], ended[0].read_at), "after {event}");
        ended.map(|state| has_ended(&state, began))
    };
    for (event, expected) in [
        ("signed out everywhere", [true, true, false]),
        ("ended everywhere", [true, true, false]),
        ("ended here", [true, false, false]),
        ("signed out here", [true, false, false]),
        ("all signed out here", [true, false, true]),
        ("disabled", [true, true, false]),
        ("suspended here", [true, false, false]),
        ("organization suspended", [true, false, true]),
        ("backup codes replaced", [true, true, false]),
        ("second factor removed", [true, true, false]),
        ("password changed", [false, false, false]),
        ("password removed", [true, true, false]),
    ] {
        assert_eq!(ends(event).await, expected, "{event}");
    }

    // At the very instant of the event it has ended.
    let state = admin.access_state(Some(user), here).await.unwrap();
    assert!(has_ended(&state, state.sign_ins_since.unwrap()));
    assert!(has_ended(&state, state.account_sign_ins_since.unwrap()));
    // Who is not known has nothing to end.
    let nobody = Uuid::now_v7();
    stores.sessions.end_sign_ins(nobody, None).await.unwrap();
    stores
        .sessions
        .end_sign_ins(nobody, Some(here))
        .await
        .unwrap();
}

/// Of an enrollment that began before the account's sign-ins were ended only
/// its secret is left: whoever has it cannot confirm it any more.
pub async fn a_second_factor_is_confirmed_by_the_sign_in_that_began_it(stores: &Stores) {
    let (org, [_, _, member, _]) = seeded_org(&stores.orgs, "Acme").await;
    let user = member.user_id;
    let mfa = &stores.mfa;
    let begin = async || {
        let enrolled = mfa
            .enroll_totp(org.org_id, user, Default::default())
            .await
            .unwrap();
        generate_current_totp_code(&enrolled.secret_base32, Utc::now()).unwrap()
    };
    for event in 0..2 {
        let code = begin().await;
        let ended = stores.sessions.end_sign_ins(user, None).await;
        ended.unwrap();
        let refused = mfa.confirm_totp_enrollment(user, &code, "").await;
        assert!(refused.unwrap_err().is_not_found(), "{event}");
        assert!(!mfa.is_totp_enabled(user).await.unwrap(), "{event}");
    }
    // Nor can a new sign-in confirm what an ended one began.
    let code = begin().await;
    stores.sessions.end_sign_ins(user, None).await.unwrap();
    let proof = proof_now(stores, user).await;
    let refused = mfa.confirm_totp_enrollment_with_proof(org.org_id, user, (&code, ""), proof);
    assert!(refused.await.unwrap_err().is_not_found());
    assert!(!mfa.is_totp_enabled(user).await.unwrap());
    // One begun after it counts, and what ends elsewhere leaves it alone.
    let code = begin().await;
    let ended = stores.sessions.end_sign_ins(user, Some(org.org_id)).await;
    ended.unwrap();
    mfa.confirm_totp_enrollment(user, &code, "").await.unwrap();
    assert!(mfa.is_totp_enabled(user).await.unwrap());
}

/// A sign-in that had to add a second factor confirms it on what it proved: if
/// that ended, in the account or in this organization alone, nothing changes.
pub async fn a_second_factor_is_not_confirmed_by_a_proof_that_ended(stores: &Stores) {
    let (org, [_, _, member, _]) = seeded_org(&stores.orgs, "Acme").await;
    let (user, org) = (member.user_id, org.org_id);
    let (other, _) = seeded_org(&stores.orgs, "Other").await;
    let mfa = &stores.mfa;
    let begin = async || {
        let enrolled = mfa
            .enroll_totp(org, user, Default::default())
            .await
            .unwrap();
        generate_current_totp_code(&enrolled.secret_base32, Utc::now()).unwrap()
    };
    for event in ["signed out here", "suspended", "password changed"] {
        let proof = proof_now(stores, user).await;
        match event {
            "signed out here" => {
                let ended = stores.sessions.end_sign_ins(user, Some(org)).await;
                ended.unwrap();
            }
            "suspended" => {
                let suspended = stores.admin.set_member_suspended(org, user, true);
                suspended.await.unwrap();
            }
            _ => {
                let set = stores.credentials.set_password_hash(user, "new", 0, None);
                set.await.unwrap();
            }
        }
        let code = begin().await;
        let confirmed = mfa.confirm_totp_enrollment_with_proof(org, user, (&code, ""), proof);
        assert!(confirmed.await.unwrap().is_none(), "{event}");
        assert!(!mfa.is_totp_enabled(user).await.unwrap(), "{event}");
        if event == "suspended" {
            let restored = stores.admin.set_member_suspended(org, user, false);
            restored.await.unwrap();
        }
    }
    let proof = proof_now(stores, user).await;
    let code = begin().await;
    // Not of an organization the account is no member of.
    let elsewhere = mfa.confirm_totp_enrollment_with_proof(other.org_id, user, (&code, ""), proof);
    assert!(elsewhere.await.unwrap().is_none());
    let wrong = mfa.confirm_totp_enrollment_with_proof(org, user, ("000000", ""), proof);
    assert!(matches!(wrong.await, Err(Error::Forbidden(_))));
    let confirmed = mfa.confirm_totp_enrollment_with_proof(org, user, (&code, ""), proof);
    assert!(confirmed.await.unwrap().is_some());
    assert!(mfa.is_totp_enabled(user).await.unwrap());
}

/// Whether a sign-in that began at `began` was ended by what `access` tells.
fn has_ended(access: &AccessState, began: DateTime<Utc>) -> bool {
    let last = access.account_sign_ins_since.max(access.sign_ins_since);
    last.is_some_and(|last| began <= last)
}

/// Start a session of `user` in `org`, on `proof`.
async fn start(stores: &Stores, user: Uuid, org: Uuid, proof: Proof) -> Option<Session> {
    let limits = SessionLimits::lasting(Duration::hours(1));
    let new = NewSession {
        proof,
        ..crate::started(Uuid::new_v4(), user, org, limits, None, None)
    };
    stores.sessions.create_session(new).await.unwrap()
}

/// What a sign-in of `user` that begins now proves.
async fn proof_now(stores: &Stores, user: Uuid) -> Proof {
    let access = stores.admin.access_state(Some(user), Uuid::nil()).await;
    let set_at = stores.credentials.password_set_at(user).await.unwrap();
    Proof {
        began_at: access.unwrap().read_at,
        password: Some(PasswordSeen(set_at)),
        own_event: None,
    }
}

async fn is_open(stores: &Stores, session: &Session) -> bool {
    let session = stores.sessions.get_session(session.session_id).await;
    session.unwrap().revoked_at.is_none()
}

/// Whoever creates a session after an event does not have to ask whether
/// there was one.
pub async fn no_session_starts_from_a_sign_in_that_ended(stores: &Stores) {
    let (orgs, admin) = (&stores.orgs, &stores.admin);
    let (here, [_, _, member, _]) = seeded_org(orgs, "Here").await;
    let (there, _) = seeded_org(orgs, "There").await;
    let (user, here, there) = (member.user_id, here.org_id, there.org_id);
    let joined = orgs.add_member(there, user, Role::Member, MemberStatus::Active);
    joined.await.unwrap();
    let set = |hash| stores.credentials.set_password_hash(user, hash, 0, None);
    set("first").await.unwrap();

    // Ended everywhere, or only here.
    for (event, starts_there) in [
        ("signed out everywhere", false),
        ("password changed", false),
        ("password removed", false),
        ("signed out here", true),
        ("suspended here", true),
        ("organization suspended", true),
    ] {
        let before = proof_now(stores, user).await;
        let earlier = start(stores, user, here, before).await.expect(event);
        // An open session proves who its user is as well.
        let by_session = Proof::by_session(&earlier);
        assert!(start(stores, user, there, by_session).await.is_some());
        match event {
            "signed out everywhere" => {
                let all = stores.sessions.revoke_all_sessions_for_user(user).await;
                all.unwrap();
            }
            "password changed" => assert!(set("second").await.unwrap()),
            "password removed" => {
                stores.credentials.delete_password_hash(user).await.unwrap();
            }
            "signed out here" => {
                let here = admin.revoke_sessions_for_user_in_org(here, user).await;
                here.unwrap();
            }
            "suspended here" => {
                admin.set_member_suspended(here, user, true).await.unwrap();
                let now = proof_now(stores, user).await;
                assert!(start(stores, user, here, now).await.is_none());
                admin.set_member_suspended(here, user, false).await.unwrap();
            }
            "organization suspended" => {
                admin.set_organization_suspended(here, true).await.unwrap();
                let now = proof_now(stores, user).await;
                assert!(start(stores, user, here, now).await.is_none());
                admin.set_organization_suspended(here, false).await.unwrap();
            }
            _ => unreachable!("{event}"),
        }
        for proof in [before, by_session] {
            assert!(start(stores, user, here, proof).await.is_none(), "{event}");
            let there = start(stores, user, there, proof).await;
            assert_eq!(there.is_some(), starts_there, "{event}");
        }
        // Signing in again does.
        let now = proof_now(stores, user).await;
        assert!(start(stores, user, here, now).await.is_some(), "{event}");
    }
}

/// The session from which its user ends their sign-ins goes on, but proves no
/// more than the others who they are: signing in again does.
pub async fn the_session_its_user_acts_in_stays_open_and_proves_no_more(stores: &Stores) {
    let (org, [_, _, member, _]) = seeded_org(&stores.orgs, "Acting").await;
    let (user, org) = (member.user_id, org.org_id);
    for only in [None, Some(org)] {
        let signed_in = proof_now(stores, user).await;
        let session = start(stores, user, org, signed_in).await.unwrap();
        let ended = stores.sessions.end_sign_ins(user, only).await;
        ended.unwrap();
        assert!(is_open(stores, &session).await);
        let read = stores.sessions.get_session(session.session_id).await;
        for proof in [Proof::by_session(&read.unwrap()), signed_in] {
            assert!(start(stores, user, org, proof).await.is_none());
        }
        let again = proof_now(stores, user).await;
        assert!(start(stores, user, org, again).await.is_some());
    }
}

/// What its user does from a sign-in does not make it count again where an
/// organization had ended it, or ends it since, nor after an event of the
/// account that was first or comes later.
pub async fn an_event_of_its_own_hides_no_other(stores: &Stores) {
    let (orgs, admin) = (&stores.orgs, &stores.admin);
    let (here, [_, _, member, _]) = seeded_org(orgs, "Here").await;
    let (there, _) = seeded_org(orgs, "There").await;
    let (user, here, there) = (member.user_id, here.org_id, there.org_id);
    let joined = orgs.add_member(there, user, Role::Member, MemberStatus::Active);
    joined.await.unwrap();

    let signing_in = proof_now(stores, user).await;
    let signed_out = admin.revoke_sessions_for_user_in_org(there, user).await;
    signed_out.unwrap();
    // A session of here, started since, goes no further than the sign-in.
    let later = start(stores, user, here, signing_in).await.unwrap();
    let later = Proof::by_session(&later);
    assert!(start(stores, user, there, later).await.is_none());

    let ended = stores.sessions.end_sign_ins(user, None).await.unwrap();
    assert!(signing_in.outlives(ended.before));
    let goes_on = Proof {
        own_event: Some(ended.at),
        ..signing_in
    };
    let session = start(stores, user, here, goes_on).await.unwrap();
    assert!(start(stores, user, there, goes_on).await.is_none());
    // The exception is the sign-in's, and not of the session it ends in.
    let by_session = Proof::by_session(&session);
    assert!(start(stores, user, here, by_session).await.is_none());
    let signed_out = admin.revoke_sessions_for_user_in_org(here, user).await;
    signed_out.unwrap();
    assert!(start(stores, user, here, goes_on).await.is_none());

    // Two at once: the second is told of the first.
    let end = || stores.sessions.end_sign_ins(user, None);
    let (one, other) = tokio::join!(end(), end());
    let (one, other) = (one.unwrap(), other.unwrap());
    let (first, second) = if one.at < other.at {
        (one, other)
    } else {
        (other, one)
    };
    assert_eq!(second.before, Some(first.at));
    let goes_on = Proof {
        own_event: Some(first.at),
        ..signing_in
    };
    assert!(!goes_on.outlives(Some(second.at)));
}

/// Every event is after the last one, and what begins after it goes on, also
/// where the clock is behind them. `ahead` moves the events there were of a
/// user, in an organization and everywhere, to the time given; not one of
/// [`crate::contract_tests`], since no port does that.
pub async fn events_are_in_order_whatever_the_clock_says(
    stores: &Stores,
    ahead: impl AsyncFn(Uuid, Uuid, DateTime<Utc>),
) {
    let (orgs, admin, sessions) = (&stores.orgs, &stores.admin, &stores.sessions);
    for event in [
        "signed out everywhere",
        "ended everywhere",
        "ended here",
        "signed out here",
        "all signed out here",
        "disabled",
        "suspended here",
        "organization suspended",
        "removed",
    ] {
        let (org, [_, _, member, _]) = seeded_org(orgs, event).await;
        let (user, org) = (member.user_id, org.org_id);
        // There is one of each kind.
        sessions.end_sign_ins(user, None).await.unwrap();
        admin
            .revoke_sessions_for_user_in_org(org, user)
            .await
            .unwrap();
        admin.revoke_all_sessions_for_org(org).await.unwrap();
        let future = Utc::now() + Duration::hours(1);
        ahead(user, org, future).await;

        let read = async || admin.access_state(Some(user), org).await.unwrap();
        let begun = |access: &AccessState| Proof {
            began_at: access.read_at,
            password: Some(PasswordSeen(None)),
            own_event: None,
        };
        let before = read().await;
        assert!(before.read_at > future, "{event}");
        let signing_in = begun(&before);
        assert!(start(stores, user, org, signing_in).await.is_some());
        match event {
            "signed out everywhere" => {
                sessions.revoke_all_sessions_for_user(user).await.unwrap();
            }
            "ended everywhere" => {
                sessions.end_sign_ins(user, None).await.unwrap();
            }
            "ended here" => {
                sessions.end_sign_ins(user, Some(org)).await.unwrap();
            }
            "signed out here" => {
                let here = admin.revoke_sessions_for_user_in_org(org, user);
                here.await.unwrap();
            }
            "all signed out here" => {
                admin.revoke_all_sessions_for_org(org).await.unwrap();
            }
            "disabled" => {
                admin.set_user_disabled(user, true).await.unwrap();
                admin.set_user_disabled(user, false).await.unwrap();
            }
            "suspended here" => {
                admin.set_member_suspended(org, user, true).await.unwrap();
                admin.set_member_suspended(org, user, false).await.unwrap();
            }
            "organization suspended" => {
                admin.set_organization_suspended(org, true).await.unwrap();
                admin.set_organization_suspended(org, false).await.unwrap();
            }
            "removed" => {
                orgs.remove_member(org, user).await.unwrap();
                let again = orgs.add_member(org, user, Role::Member, MemberStatus::Active);
                again.await.unwrap();
            }
            _ => unreachable!("{event}"),
        }
        let since = |access: &AccessState| (access.account_sign_ins_since, access.sign_ins_since);
        let after = read().await;
        let ((account, here), (account_now, here_now)) = (since(&before), since(&after));
        assert!(account_now >= account && here_now >= here, "{event}");
        assert!(since(&after) != since(&before), "{event}");
        let started = start(stores, user, org, begun(&after)).await;
        assert!(started.is_some(), "{event}");
    }
}

/// A password is later than the one it replaces, and a reset link than what
/// ended its account's sign-ins, also where the clock is behind them. `ahead`
/// moves both times of an account; not one of [`crate::contract_tests`] either.
pub async fn passwords_are_in_order_whatever_the_clock_says(
    stores: &Stores,
    ahead: impl AsyncFn(Uuid, DateTime<Utc>),
) {
    let (credentials, resets) = (&stores.credentials, &stores.password_resets);
    let (user, email) = (Uuid::now_v7(), "ahead@example.test");
    let created = stores.orgs.upsert_user(user, Some(email), None).await;
    created.unwrap();
    let set = async |hash| {
        let set = credentials.set_password_hash(user, hash, 1, None).await;
        assert!(set.unwrap());
        credentials.password_set_at(user).await.unwrap().unwrap()
    };
    set("first").await;
    stores.credentials.delete_password_hash(user).await.unwrap();
    set("second").await;
    let future = Utc::now() + Duration::hours(1);
    let future = future.duration_trunc(Duration::seconds(1)).unwrap();
    ahead(user, future).await;
    let link = async |token| {
        let made = resets.create_password_reset(user, email, token, Duration::hours(1), None);
        let link = made.await.unwrap();
        assert_eq!(link.expires_at - link.created_at, Duration::hours(1));
        link
    };
    let before = link("one").await;
    assert!(before.created_at > future);
    assert_eq!(before.password_set_at, Some(future));
    let third = set("third").await;
    assert!(third > future);
    let fourth = set("fourth").await;
    assert!(fourth > third);
    let after = link("two").await;
    assert!(after.created_at > fourth);
    assert_eq!(after.password_set_at, Some(fourth));
}

/// Of signing out everywhere and starting a session from an earlier sign-in,
/// or from an open session, whichever is first: there is no session, or one
/// that no read takes for valid once the event is done. The same where the
/// event is two steps, ending the sign-ins and then revoking what is listed.
pub async fn an_event_and_a_session_at_once_leave_none_open(stores: &Stores) {
    let (org, [_, _, member, _]) = seeded_org(&stores.orgs, "Raced").await;
    let (user, org) = (member.user_id, org.org_id);
    let sessions = &stores.sessions;
    for round in 0..12 {
        let signing_in = proof_now(stores, user).await;
        let open = start(stores, user, org, signing_in).await.unwrap();
        let by_session = Proof::by_session(&open);
        let event = async {
            match round % 3 {
                0 => {
                    let all = sessions.revoke_all_sessions_for_user(user).await;
                    all.unwrap();
                }
                1 => {
                    let here = stores.admin.revoke_sessions_for_user_in_org(org, user);
                    here.await.unwrap();
                }
                _ => {
                    sessions.end_sign_ins(user, None).await.unwrap();
                    let listed = sessions.list_active_sessions_for_user(user).await;
                    for session in listed.unwrap() {
                        let revoked = sessions.revoke_session(session.session_id).await;
                        revoked.unwrap();
                    }
                }
            }
        };
        let used = async |proof| {
            let session = start(stores, user, org, proof).await?;
            let token = crate::tokens::family_of(stores, org, user, session.session_id).await;
            Some((session, token))
        };
        let (first, (), second, third) =
            tokio::join!(used(signing_in), event, used(by_session), used(signing_in),);
        for (session, token) in [first, second, third].into_iter().flatten() {
            let read = sessions.get_session(session.session_id).await.unwrap();
            assert!(read.revoked_at.is_some(), "round {round}");
            let next = start(stores, user, org, Proof::by_session(&session)).await;
            assert!(next.is_none(), "round {round}");
            assert!(
                !crate::tokens::refreshes(stores, &token).await,
                "round {round}"
            );
        }
        let left = sessions.list_active_sessions_for_user(user).await;
        assert!(left.unwrap().is_empty(), "round {round}");
        let left = stores.admin.list_active_sessions_for_org(org, Some(user));
        assert!(left.await.unwrap().is_empty(), "round {round}");
    }
}

/// Somebody removed from an organization and added again signs in again; who
/// is new there does not, whenever they were added.
pub async fn a_former_member_starts_over(stores: &Stores) {
    let orgs = &stores.orgs;
    let (org, _) = seeded_org(orgs, "Again").await;
    let org = org.org_id;
    let user = self::user(orgs, "again@again.test", None).await.user_id;
    let join = || orgs.add_member(org, user, Role::Member, MemberStatus::Active);

    let before = proof_now(stores, user).await;
    let access = stores.admin.access_state(Some(user), org).await;
    assert!(!has_ended(&access.unwrap(), before.began_at));
    join().await.unwrap();
    assert!(start(stores, user, org, before).await.is_some());

    orgs.remove_member(org, user).await.unwrap();
    join().await.unwrap();
    assert!(start(stores, user, org, before).await.is_none());
    let now = proof_now(stores, user).await;
    assert!(start(stores, user, org, now).await.is_some());
}

pub async fn suspension_disable_and_org_suspension_drive_access_state_and_the_last_owner(
    stores: &Stores,
) {
    let orgs = stores.orgs.clone();
    let admin_store = stores.admin.clone();
    let (org, [owner, admin, member, _]) = seeded_org(&orgs, "Blocky").await;

    assert!(!admin_store
        .access_state(Some(member.user_id), org.org_id)
        .await
        .unwrap()
        .is_blocked());

    // Member suspension: timestamp is sticky, then cleared.
    admin_store
        .set_member_suspended(org.org_id, member.user_id, true)
        .await
        .unwrap();
    let first = admin_store
        .access_state(Some(member.user_id), org.org_id)
        .await
        .unwrap();
    assert!(first.membership_suspended_at.is_some() && first.is_blocked());
    admin_store
        .set_member_suspended(org.org_id, member.user_id, true)
        .await
        .unwrap();
    let again = admin_store
        .access_state(Some(member.user_id), org.org_id)
        .await
        .unwrap();
    assert_eq!(first.membership_suspended_at, again.membership_suspended_at);
    admin_store
        .set_member_suspended(org.org_id, member.user_id, false)
        .await
        .unwrap();
    assert!(!admin_store
        .access_state(Some(member.user_id), org.org_id)
        .await
        .unwrap()
        .is_blocked());
    // Suspending a non-member is a 404.
    assert_eq!(
        admin_store
            .set_member_suspended(org.org_id, Uuid::now_v7(), true)
            .await
            .unwrap_err()
            .status_code(),
        404
    );

    // An owner suspended, or whose account is disabled, does not stand in
    // for the last who can act.
    let second = user(&orgs, "second@blocky.test", None).await.user_id;
    orgs.add_member(org.org_id, second, Role::Owner, MemberStatus::Active)
        .await
        .unwrap();
    let suspend = |id, on| admin_store.set_member_suspended(org.org_id, id, on);
    suspend(second, true).await.unwrap();
    last_owner(suspend(owner.user_id, true).await);
    suspend(second, false).await.unwrap();
    admin_store.set_user_disabled(second, true).await.unwrap();
    last_owner(suspend(owner.user_id, true).await);
    last_owner(orgs.remove_member(org.org_id, owner.user_id).await);
    // An operator may disable the account all the same.
    admin_store
        .set_user_disabled(owner.user_id, true)
        .await
        .unwrap();

    // Account disable blocks the user in every organization.
    let state = admin_store
        .access_state(Some(owner.user_id), org.org_id)
        .await
        .unwrap();
    assert!(state.user_disabled_at.is_some() && state.is_blocked());
    admin_store
        .set_user_disabled(owner.user_id, false)
        .await
        .unwrap();
    assert!(!admin_store
        .access_state(Some(owner.user_id), org.org_id)
        .await
        .unwrap()
        .is_blocked());
    assert_eq!(
        admin_store
            .set_user_disabled(Uuid::now_v7(), true)
            .await
            .unwrap_err()
            .status_code(),
        404
    );

    // Organization suspension blocks members and API keys (no user).
    admin_store
        .set_organization_suspended(org.org_id, true)
        .await
        .unwrap();
    assert!(admin_store
        .access_state(Some(admin.user_id), org.org_id)
        .await
        .unwrap()
        .is_blocked());
    assert!(admin_store
        .access_state(None, org.org_id)
        .await
        .unwrap()
        .is_blocked());
    admin_store
        .set_organization_suspended(org.org_id, false)
        .await
        .unwrap();
    assert!(!admin_store
        .access_state(None, org.org_id)
        .await
        .unwrap()
        .is_blocked());
    assert_eq!(
        admin_store
            .set_organization_suspended(Uuid::now_v7(), true)
            .await
            .unwrap_err()
            .status_code(),
        404
    );
}

pub async fn tokens_are_refused_by_age(stores: &Stores) {
    let admin_store = stores.admin.clone();
    let (org, [_, _, member, _]) = seeded_org(&stores.orgs, "Fresh").await;
    let (other, _) = seeded_org(&stores.orgs, "Untouched").await;
    let at = Utc.timestamp_opt(1_766_700_000, 0).unwrap();
    let set = |org_id, at| admin_store.set_tokens_not_before(org_id, at);

    set(org.org_id, Some(at)).await.unwrap();
    for user in [Some(member.user_id), None] {
        let state = admin_store.access_state(user, org.org_id).await.unwrap();
        assert_eq!(state.tokens_not_before, Some(at));
        assert!(!state.is_blocked());
        assert!(state.is_stale(at - Duration::seconds(1)));
        assert!(!state.is_stale(at) && !state.is_stale(at + Duration::seconds(1)));
    }
    let (_, standing) = admin_store
        .member_standing(org.org_id, member.user_id)
        .await
        .unwrap();
    assert_eq!(standing.tokens_not_before, Some(at));
    let state = admin_store.access_state(None, other.org_id).await.unwrap();
    assert_eq!(state.tokens_not_before, None);

    set(org.org_id, None).await.unwrap();
    let state = admin_store.access_state(None, org.org_id).await.unwrap();
    assert!(!state.is_stale(at - Duration::days(365)));
    let missing = set(Uuid::now_v7(), Some(at)).await.unwrap_err();
    assert_eq!(missing.status_code(), 404);
}

pub async fn platform_admin_registry_grants_and_revokes_idempotently(stores: &Stores) {
    let orgs = stores.orgs.clone();
    let admin_store = stores.admin.clone();
    let operator = user(&orgs, "ops@platform.test", None).await;

    assert!(!admin_store
        .is_platform_admin(operator.user_id)
        .await
        .unwrap());
    admin_store
        .grant_platform_admin(operator.user_id)
        .await
        .unwrap();
    admin_store
        .grant_platform_admin(operator.user_id)
        .await
        .unwrap();
    assert!(admin_store
        .is_platform_admin(operator.user_id)
        .await
        .unwrap());
    admin_store
        .revoke_platform_admin(operator.user_id)
        .await
        .unwrap();
    admin_store
        .revoke_platform_admin(operator.user_id)
        .await
        .unwrap();
    assert!(!admin_store
        .is_platform_admin(operator.user_id)
        .await
        .unwrap());
}

pub async fn session_administration_never_crosses_the_organization_boundary(stores: &Stores) {
    let orgs = stores.orgs.clone();
    let sessions = stores.sessions.clone();
    let admin_store = stores.admin.clone();
    let (org, [owner, _, member, _]) = seeded_org(&orgs, "Home").await;
    let (other, _) = seeded_org(&orgs, "Away").await;
    orgs.add_member(
        other.org_id,
        member.user_id,
        Role::Member,
        MemberStatus::Active,
    )
    .await
    .unwrap();

    let ttl = Duration::hours(1);
    let m1 = sessions
        .create_session(crate::started(
            Uuid::new_v4(),
            member.user_id,
            org.org_id,
            SessionLimits::lasting(ttl),
            Some("10.0.0.1"),
            Some("ua-1"),
        ))
        .await
        .unwrap()
        .unwrap();
    let m2 = sessions
        .create_session(crate::started(
            Uuid::new_v4(),
            member.user_id,
            org.org_id,
            SessionLimits::lasting(ttl),
            None,
            None,
        ))
        .await
        .unwrap()
        .unwrap();
    let m_away = sessions
        .create_session(crate::started(
            Uuid::new_v4(),
            member.user_id,
            other.org_id,
            SessionLimits::lasting(ttl),
            None,
            None,
        ))
        .await
        .unwrap()
        .unwrap();
    let o1 = sessions
        .create_session(crate::started(
            Uuid::new_v4(),
            owner.user_id,
            org.org_id,
            SessionLimits::lasting(ttl),
            None,
            None,
        ))
        .await
        .unwrap()
        .unwrap();
    let expired = sessions
        .create_session(crate::started(
            Uuid::new_v4(),
            member.user_id,
            org.org_id,
            SessionLimits::lasting(Duration::seconds(-1)),
            None,
            None,
        ))
        .await
        .unwrap()
        .unwrap();

    let listed = admin_store
        .list_active_sessions_for_org(org.org_id, None)
        .await
        .unwrap();
    let ids: Vec<Uuid> = listed.iter().map(|s| s.session_id).collect();
    assert_eq!(ids, vec![o1.session_id, m2.session_id, m1.session_id]);
    assert!(!ids.contains(&m_away.session_id) && !ids.contains(&expired.session_id));
    assert_eq!(listed[2].ip_address.as_deref(), Some("10.0.0.1"));
    assert_eq!(listed[2].user_agent.as_deref(), Some("ua-1"));

    let only_member = admin_store
        .list_active_sessions_for_org(org.org_id, Some(member.user_id))
        .await
        .unwrap();
    assert_eq!(only_member.len(), 2);
    assert_ne!(session_ref(m1.session_id), session_ref(m2.session_id));

    // Signing the member out of Home leaves their Away session alone.
    assert_eq!(
        admin_store
            .revoke_sessions_for_user_in_org(org.org_id, member.user_id)
            .await
            .unwrap(),
        2
    );
    assert!(sessions
        .get_session(m1.session_id)
        .await
        .unwrap()
        .revoked_at
        .is_some());
    assert!(sessions
        .get_session(m_away.session_id)
        .await
        .unwrap()
        .revoked_at
        .is_none());
    assert!(sessions
        .get_session(o1.session_id)
        .await
        .unwrap()
        .revoked_at
        .is_none());
    // Already revoked: nothing more to count.
    assert_eq!(
        admin_store
            .revoke_sessions_for_user_in_org(org.org_id, member.user_id)
            .await
            .unwrap(),
        0
    );

    // Revoking a whole organization's sessions leaves others alone.
    assert_eq!(
        admin_store
            .revoke_all_sessions_for_org(org.org_id)
            .await
            .unwrap(),
        1
    );
    assert!(admin_store
        .list_active_sessions_for_org(org.org_id, None)
        .await
        .unwrap()
        .is_empty());
    assert_eq!(
        admin_store
            .list_active_sessions_for_org(other.org_id, None)
            .await
            .unwrap()
            .len(),
        1
    );
}
