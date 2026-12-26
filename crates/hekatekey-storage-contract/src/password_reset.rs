//! See the crate documentation.

use chrono::{Duration, Utc};
use hekatekey_identity::password_reset::{
    generate_password_reset_token, hash_password_reset_token, password_reset_state,
    password_reset_token_matches, PasswordResetState,
};
use uuid::Uuid;

use crate::Stores;

async fn seed_user(stores: &Stores, email: &str) -> Uuid {
    let user_id = Uuid::now_v7();
    stores
        .orgs
        .clone()
        .upsert_user(user_id, Some(email), None)
        .await
        .expect("seed user");
    user_id
}

pub async fn a_reset_is_found_by_hash_and_redeemed_exactly_once(stores: &Stores) {
    let store = stores.password_resets.clone();
    let user_id = seed_user(stores, "ada@example.com").await;

    let token = generate_password_reset_token();
    let created = store
        .create_password_reset(
            user_id,
            "ada@example.com",
            &hash_password_reset_token(&token),
            Duration::minutes(60),
            None,
        )
        .await
        .unwrap();
    assert_eq!(created.user_id, user_id);
    assert_eq!(
        password_reset_state(&created, Utc::now()),
        PasswordResetState::Pending
    );

    let found = store
        .get_password_reset_by_token_hash(&hash_password_reset_token(&token))
        .await
        .unwrap();
    assert_eq!(found.reset_id, created.reset_id);
    assert!(password_reset_token_matches(&token, &found.token_hash));
    // The plaintext token is nowhere in the row.
    assert_ne!(found.token_hash, token);

    assert!(store
        .mark_password_reset_used(found.reset_id)
        .await
        .unwrap());
    assert!(
        !store
            .mark_password_reset_used(found.reset_id)
            .await
            .unwrap(),
        "a used reset cannot be used again"
    );
    let after = store
        .get_password_reset_by_token_hash(&hash_password_reset_token(&token))
        .await
        .unwrap();
    assert_eq!(
        password_reset_state(&after, Utc::now()),
        PasswordResetState::Used
    );

    let missing = store
        .get_password_reset_by_token_hash(&hash_password_reset_token("nope"))
        .await
        .unwrap_err();
    assert_eq!(missing.status_code(), 404);
}

pub async fn a_new_reset_supersedes_the_previous_pending_one(stores: &Stores) {
    let store = stores.password_resets.clone();
    let user_id = seed_user(stores, "ada@example.com").await;
    let other_user = seed_user(stores, "bob@example.com").await;

    let first = store
        .create_password_reset(
            user_id,
            "ada@example.com",
            &hash_password_reset_token("first"),
            Duration::minutes(60),
            None,
        )
        .await
        .unwrap();
    let others = store
        .create_password_reset(
            other_user,
            "bob@example.com",
            &hash_password_reset_token("bob"),
            Duration::minutes(60),
            None,
        )
        .await
        .unwrap();
    let second = store
        .create_password_reset(
            user_id,
            "ada@example.com",
            &hash_password_reset_token("second"),
            Duration::minutes(60),
            None,
        )
        .await
        .unwrap();

    let first_now = store
        .get_password_reset_by_token_hash(&first.token_hash)
        .await
        .unwrap();
    assert_eq!(
        password_reset_state(&first_now, Utc::now()),
        PasswordResetState::Superseded
    );
    assert!(!store
        .mark_password_reset_used(first.reset_id)
        .await
        .unwrap());

    // Another user's pending reset is untouched.
    let others_now = store
        .get_password_reset_by_token_hash(&others.token_hash)
        .await
        .unwrap();
    assert_eq!(
        password_reset_state(&others_now, Utc::now()),
        PasswordResetState::Pending
    );

    assert!(store
        .mark_password_reset_used(second.reset_id)
        .await
        .unwrap());
}

pub async fn an_expired_reset_cannot_be_redeemed(stores: &Stores) {
    let store = stores.password_resets.clone();
    let user_id = seed_user(stores, "ada@example.com").await;

    let expired = store
        .create_password_reset(
            user_id,
            "ada@example.com",
            &hash_password_reset_token("old"),
            Duration::seconds(-1),
            None,
        )
        .await
        .unwrap();
    assert_eq!(
        password_reset_state(&expired, Utc::now()),
        PasswordResetState::Expired
    );
    assert!(!store
        .mark_password_reset_used(expired.reset_id)
        .await
        .unwrap());
}

pub async fn requests_are_counted_per_user_within_the_window(stores: &Stores) {
    let store = stores.password_resets.clone();
    let user_id = seed_user(stores, "ada@example.com").await;
    let other_user = seed_user(stores, "bob@example.com").await;

    let since = Utc::now() - Duration::minutes(60);
    assert_eq!(
        store
            .count_password_resets_since(user_id, since)
            .await
            .unwrap(),
        0
    );
    for i in 0..3 {
        store
            .create_password_reset(
                user_id,
                "ada@example.com",
                &hash_password_reset_token(&format!("t{i}")),
                Duration::minutes(60),
                None,
            )
            .await
            .unwrap();
    }
    // Superseded and pending alike count toward the cap.
    assert_eq!(
        store
            .count_password_resets_since(user_id, since)
            .await
            .unwrap(),
        3
    );
    assert_eq!(
        store
            .count_password_resets_since(other_user, since)
            .await
            .unwrap(),
        0
    );
    // Nothing was created after a point in the future.
    assert_eq!(
        store
            .count_password_resets_since(user_id, Utc::now() + Duration::minutes(1))
            .await
            .unwrap(),
        0
    );
}

pub async fn a_reset_for_an_unknown_user_is_not_found(stores: &Stores) {
    let store = stores.password_resets.clone();
    let err = store
        .create_password_reset(
            Uuid::now_v7(),
            "ada@example.com",
            &hash_password_reset_token("x"),
            Duration::minutes(60),
            None,
        )
        .await
        .unwrap_err();
    assert_eq!(err.status_code(), 404);
}

/// Many concurrent requests for one user still leave exactly one usable
/// reset: the per-user row lock serializes supersede-then-insert.
pub async fn concurrent_requests_leave_exactly_one_pending_reset(stores: &Stores) {
    let store = stores.password_resets.clone();
    let user_id = seed_user(stores, "ada@example.com").await;

    let mut handles = Vec::new();
    for i in 0..8 {
        let store = store.clone();
        handles.push(tokio::spawn(async move {
            store
                .create_password_reset(
                    user_id,
                    "ada@example.com",
                    &hash_password_reset_token(&format!("c{i}")),
                    Duration::minutes(60),
                    None,
                )
                .await
        }));
    }
    for handle in handles {
        handle.await.unwrap().expect("every request succeeds");
    }
    let mut pending = 0;
    for i in 0..8 {
        let reset = stores
            .password_resets
            .get_password_reset_by_token_hash(&hash_password_reset_token(&format!("c{i}")))
            .await
            .unwrap();
        pending += usize::from(reset.used_at.is_none() && reset.superseded_at.is_none());
    }
    assert_eq!(pending, 1);
}

/// What it was used for did not happen, so it can be used again.
pub async fn a_reset_is_given_back_unless_there_is_a_newer_one(stores: &Stores) {
    let store = stores.password_resets.clone();
    let user_id = seed_user(stores, "ada@example.com").await;
    let create = |token: &'static str| {
        let hash = hash_password_reset_token(token);
        let store = store.clone();
        async move {
            let ttl = Duration::minutes(60);
            let reset = store
                .create_password_reset(user_id, "ada@example.com", &hash, ttl, None)
                .await;
            reset.unwrap().reset_id
        }
    };
    let first = create("first").await;
    assert!(!store.unmark_password_reset_used(first).await.unwrap());
    assert!(store.mark_password_reset_used(first).await.unwrap());
    assert!(store.unmark_password_reset_used(first).await.unwrap());
    assert!(store.mark_password_reset_used(first).await.unwrap());
    assert!(!store.mark_password_reset_used(first).await.unwrap());
    let second = create("second").await;
    assert!(!store.unmark_password_reset_used(first).await.unwrap());
    assert!(!store.mark_password_reset_used(first).await.unwrap());
    assert!(store.mark_password_reset_used(second).await.unwrap());
    let unknown = store.unmark_password_reset_used(Uuid::now_v7()).await;
    assert!(!unknown.unwrap());
}

/// A link is for the address it was mailed to.
pub async fn a_reset_ends_when_the_account_gets_another_email(stores: &Stores) {
    let store = stores.password_resets.clone();
    let user_id = seed_user(stores, "ada@example.com").await;
    let hour = Duration::minutes(60);
    let create = async |email: &str, token: &str| {
        let hash = hash_password_reset_token(token);
        store
            .create_password_reset(user_id, email, &hash, hour, None)
            .await
    };
    let becomes = async |email: Option<&str>| {
        let written = stores.orgs.upsert_user(user_id, email, Some("Ada")).await;
        written.unwrap();
    };
    let other = create("bob@example.com", "other").await.unwrap_err();
    assert_eq!(other.status_code(), 404, "not the account's address");
    let made = create("Ada@Example.com", "one").await.unwrap();
    assert_eq!(made.email, "Ada@Example.com");

    // Another name, or another case, is no other address.
    becomes(Some("ada@example.com")).await;
    becomes(Some("ADA@example.com")).await;
    assert!(store.mark_password_reset_used(made.reset_id).await.unwrap());
    becomes(Some("lovelace@example.com")).await;
    // Neither the new address nor the old one again brings it back.
    becomes(Some("ada@example.com")).await;
    let given_back = store.unmark_password_reset_used(made.reset_id).await;
    assert!(!given_back.unwrap());

    let made = create("ada@example.com", "two").await.unwrap();
    becomes(Some("lovelace@example.com")).await;
    assert!(!store.mark_password_reset_used(made.reset_id).await.unwrap());
    let found = store
        .get_password_reset_by_token_hash(&made.token_hash)
        .await;
    let state = password_reset_state(&found.unwrap(), Utc::now());
    assert_eq!(state, PasswordResetState::Superseded);
    let made = create("lovelace@example.com", "three").await.unwrap();
    becomes(None).await;
    assert!(!store.mark_password_reset_used(made.reset_id).await.unwrap());
    let made = create("ada@example.com", "four").await.unwrap();
    assert!(store.mark_password_reset_used(made.reset_id).await.unwrap());
}

/// Whichever is first, no link to the old address is left.
pub async fn a_reset_and_another_email_at_once_leave_no_link(stores: &Stores) {
    for round in 0..8 {
        let user_id = seed_user(stores, &format!("old{round}@example.com")).await;
        let (old, new) = (
            format!("old{round}@example.com"),
            format!("new{round}@example.com"),
        );
        let hash = hash_password_reset_token(&format!("race{round}"));
        let made = stores.password_resets.create_password_reset(
            user_id,
            &old,
            &hash,
            Duration::minutes(60),
            None,
        );
        let changed = stores.orgs.upsert_user(user_id, Some(&new), None);
        let (made, changed) = tokio::join!(made, changed);
        changed.unwrap();
        if let Ok(made) = made {
            let used = stores
                .password_resets
                .mark_password_reset_used(made.reset_id);
            assert!(!used.await.unwrap(), "round {round}");
        }
    }
}

/// Who sent the link for a first password is kept with it.
pub async fn a_link_for_a_first_password_says_whose_it_is(stores: &Stores) {
    let store = stores.password_resets.clone();
    let user_id = seed_user(stores, "ada@example.com").await;
    for (token, organization) in [("one", Some(Uuid::now_v7())), ("two", None)] {
        let hash = hash_password_reset_token(token);
        let hour = Duration::minutes(60);
        let made =
            store.create_password_reset(user_id, "ada@example.com", &hash, hour, organization);
        assert_eq!(made.await.unwrap().first_password_of, organization);
        let found = store.get_password_reset_by_token_hash(&hash).await.unwrap();
        assert_eq!(found.first_password_of, organization);
    }
}
