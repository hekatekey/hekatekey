use super::*;
use hekatekey_identity::signing_key::KeyEncryptionKey;

fn config() -> TokenConfig {
    TokenConfig::new("https://id.example.test/")
}

#[test]
fn an_algorithm_has_a_bounded_number_of_replaced_keys() {
    let now = Utc::now();
    let ring = KeyEncryptionKey::from_bytes(&[7; 32]).unwrap();
    let made = generate_signing_key_for(SigningAlgorithm::Es256, &ring).unwrap();
    let key = |alg, state, retire_after| SigningKey {
        kid: made.kid.clone(),
        alg,
        state,
        public_jwk: made.public_jwk.clone(),
        created_at: now,
        activate_after: None,
        activated_at: Some(now),
        retire_after: Some(retire_after),
        retired_at: None,
    };
    let later = now + Duration::hours(1);
    let retiring = |alg| key(alg, SigningKeyState::Retiring, later);
    let mut keys = vec![retiring(SigningAlgorithm::Es256); MAX_RETIRING_KEYS - 1];
    // None of these counts: another algorithm's, one in use, one expired.
    keys.push(retiring(SigningAlgorithm::Rs256));
    keys.push(key(SigningAlgorithm::Es256, SigningKeyState::Active, later));
    keys.push(key(SigningAlgorithm::Es256, SigningKeyState::Retiring, now));
    assert!(!replaced_too_often(&keys, now));
    keys.push(retiring(SigningAlgorithm::Es256));
    assert!(replaced_too_often(&keys, now));
}

#[test]
fn the_issuer_path_is_what_follows_the_authority() {
    assert_eq!(issuer_path("https://id.example.com"), "");
    assert_eq!(issuer_path("https://id.example.com/"), "");
    assert_eq!(issuer_path("https://id.example.com/tenant"), "/tenant");
    assert_eq!(issuer_path("https://id.example.com/a/b/"), "/a/b");
}

// req: rfc6750-5.2-f, rfc6750-5.3-a
#[test]
fn settings_default_sensibly_and_are_clamped_when_used() {
    let defaults = config();
    assert_eq!(defaults.audience(), "https://id.example.test");
    assert_eq!(defaults.access_token_ttl(), Duration::minutes(10));
    let refresh = defaults
        .settings
        .sessions
        .refresh(false, false, &ClientLifetimes::default());
    assert_eq!(refresh, RefreshPolicy::default());
    assert_eq!(defaults.clock_leeway(), Duration::seconds(30));
    assert_eq!(defaults.settings.key_admin_org, None);

    let long = config().with_settings(TokenSettings {
        access_token_ttl: Duration::hours(24),
        clock_leeway: Duration::hours(1),
        audience: Some("api://reports".to_string()),
        ..TokenSettings::default()
    });
    assert_eq!(long.access_token_ttl(), Duration::hours(1));
    assert_eq!(long.clock_leeway(), Duration::minutes(5));
    assert_eq!(long.audience(), "api://reports");
    let short = config().with_settings(TokenSettings {
        access_token_ttl: Duration::seconds(1),
        ..TokenSettings::default()
    });
    assert_eq!(short.access_token_ttl(), Duration::minutes(1));
}

#[test]
fn a_retire_grace_below_the_safe_floor_is_raised_to_it() {
    let zero_grace = config().with_settings(TokenSettings {
        key_retire_grace: Duration::zero(),
        ..TokenSettings::default()
    });
    // The longest JWT the keys sign is the 1-hour ID token, not the
    // 10-minute access token.
    assert_eq!(
        zero_grace.retire_delay(),
        Duration::hours(1) + Duration::seconds(KEY_CACHE_SECONDS) + Duration::seconds(30)
    );
    let generous = config().with_settings(TokenSettings {
        key_retire_grace: Duration::hours(1),
        ..TokenSettings::default()
    });
    assert_eq!(generous.retire_delay(), Duration::hours(2));
    assert!(config().retire_delay() > config().access_token_ttl());
}

#[test]
fn a_new_key_waits_for_every_cached_key_set_to_expire() {
    // One instance's cache, then a client's, then the clock leeway.
    assert_eq!(
        config().activation_delay(),
        Duration::seconds(60 + 300 + 30)
    );
}

#[test]
fn a_demoted_key_outlives_every_id_token_it_signed() {
    // Regression: a retired key used to leave the JWKS after the access-token
    // TTL plus grace (~11 minutes) though it had signed 1-hour ID tokens.
    for id_token_ttl in [
        Duration::minutes(5),
        Duration::hours(1),
        Duration::hours(24),
    ] {
        let config = config().with_settings(TokenSettings {
            max_response_jwt_ttl: id_token_ttl,
            ..TokenSettings::default()
        });
        assert!(config.retire_delay() >= id_token_ttl + config.clock_leeway());
        assert!(config.retire_delay() >= config.access_token_ttl() + config.clock_leeway());
    }
}

#[tokio::test]
async fn a_new_service_is_sealed_until_keys_are_installed() {
    let pool = sqlx::postgres::PgPoolOptions::new()
        .connect_lazy("postgres://localhost/unused")
        .unwrap();
    let service = TokenService::with_storage(&hekatekey_postgres::storage(pool));
    assert!(service.is_sealed());
    assert!(service.keks().is_err());
    service.install_keys(KeyEncryptionKeyRing::new(
        KeyEncryptionKey::from_bytes(&[1u8; 32]).unwrap(),
    ));
    assert!(!service.is_sealed());
}

#[test]
fn basic_credentials_are_form_decoded() {
    let mut headers = HeaderMap::new();
    let encoded = base64::engine::general_purpose::STANDARD.encode("my%20id:s%3Acret+x");
    headers.insert(
        header::AUTHORIZATION,
        HeaderValue::from_str(&format!("Basic {encoded}")).unwrap(),
    );
    let presented = basic_credentials(&headers).unwrap().unwrap();
    assert_eq!(presented.client_id, "my id");
    assert_eq!(presented.secret, "s:cret x");
    assert!(presented.via_basic);
    assert!(form_decode("%zz").is_none());
    assert!(form_decode("%4").is_none());
}

#[test]
fn two_client_authentication_methods_at_once_are_refused() {
    let mut headers = HeaderMap::new();
    let encoded = base64::engine::general_purpose::STANDARD.encode("a:b");
    headers.insert(
        header::AUTHORIZATION,
        HeaderValue::from_str(&format!("Basic {encoded}")).unwrap(),
    );
    assert!(presented_client(&headers, Some("a"), Some("b")).is_err());
    assert!(presented_client(&HeaderMap::new(), Some("a"), None).is_err());
    assert!(presented_client(&HeaderMap::new(), None, None)
        .unwrap()
        .is_none());
}

#[test]
fn only_the_client_a_token_was_issued_to_may_revoke_it() {
    let org = Uuid::now_v7();
    let client = Uuid::now_v7();
    let public = Revoker::Public;
    let confidential = Revoker::Confidential {
        client_id: client,
        org_id: org,
    };
    assert!(public.may_revoke(FIRST_PARTY_CLIENT_ID, org));
    assert!(!public.may_revoke(&client.to_string(), org));
    assert!(confidential.may_revoke(&client.to_string(), org));
    assert!(!confidential.may_revoke(FIRST_PARTY_CLIENT_ID, org));
    assert!(!confidential.may_revoke(&Uuid::now_v7().to_string(), org));
    assert!(!confidential.may_revoke(&client.to_string(), Uuid::now_v7()));
}

#[test]
fn oauth_errors_are_not_cacheable_and_challenge_basic() {
    let response = OAuthError::invalid_client(true).into_response();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
    assert!(response.headers().contains_key(header::WWW_AUTHENTICATE));
    let response = OAuthError::invalid_client(false).into_response();
    assert!(!response.headers().contains_key(header::WWW_AUTHENTICATE));
}
