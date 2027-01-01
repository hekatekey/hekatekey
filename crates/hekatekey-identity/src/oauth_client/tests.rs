use super::*;
use serde_json::json;

fn policy() -> RegistrationPolicy {
    RegistrationPolicy {
        known_scopes: vec!["openid".into(), "reports:read".into()],
        ..RegistrationPolicy::default()
    }
}

fn validate(value: Value) -> Result<ClientMetadata, RegistrationError> {
    validate_metadata(ClientMetadata::from_json(&value)?, &policy())
}

fn code(value: Value) -> RegistrationErrorCode {
    validate(value).unwrap_err().code
}

fn web() -> Value {
    json!({ "redirect_uris": ["https://app.example.com/cb"] })
}

fn client(metadata: ClientMetadata) -> OAuthClient {
    OAuthClient {
        client_id: generate_client_id(),
        org_id: Some(Uuid::now_v7()),
        metadata,
        source: ClientSource::Dynamic,
        enabled: true,
        created_at: Utc::now(),
        updated_at: Utc::now(),
        has_secret: true,
        secret_expires_at: None,
        last_used_at: None,
    }
}

// req: rfc7591-2-b, rfc7591-2-c, rfc7591-2-d, oidc-registration-2-c, oidc-registration-2-e, oidc-registration-2-t, oidc-registration-2-ac, rfc7591-3.1-a, oidc-registration-3.1-a
#[test]
fn omitted_metadata_takes_the_specified_defaults() {
    let meta = validate(web()).unwrap();
    assert_eq!(
        meta.token_endpoint_auth_method.as_deref(),
        Some("client_secret_basic")
    );
    assert_eq!(meta.grant_types, Some(vec!["authorization_code".into()]));
    assert_eq!(meta.response_types, Some(vec!["code".into()]));
    assert_eq!(meta.application_type.as_deref(), Some("web"));
    assert_eq!(meta.id_token_signed_response_alg.as_deref(), Some("RS256"));
    assert_eq!(meta.subject_type.as_deref(), Some("public"));
    // The defaults are part of what is echoed.
    let echoed = meta.to_json();
    assert_eq!(echoed["token_endpoint_auth_method"], "client_secret_basic");
    assert_eq!(echoed["grant_types"], json!(["authorization_code"]));
}

// req: rfc7591-2-o, oidc-registration-3.2-c, oidc-registration-2-al
#[test]
fn unknown_members_are_ignored_not_refused() {
    let mut body = web();
    body["x_vendor_extension"] = json!({"nested": true});
    body["another_unknown"] = json!(42);
    let meta = validate(body).unwrap();
    let echoed = meta.to_json();
    assert!(echoed.get("x_vendor_extension").is_none());
    assert!(echoed.get("another_unknown").is_none());
}

#[test]
fn known_members_with_the_wrong_type_are_invalid_client_metadata() {
    let mut body = web();
    body["redirect_uris"] = json!("https://app.example.com/cb");
    assert_eq!(code(body), RegistrationErrorCode::InvalidClientMetadata);
    assert_eq!(
        ClientMetadata::from_json(&json!([])).unwrap_err().code,
        RegistrationErrorCode::InvalidClientMetadata
    );
}

// req: rfc7591-2-a, rfc7591-5-c, oidc-registration-2-a
#[test]
fn redirect_based_clients_must_register_redirect_uris() {
    assert_eq!(code(json!({})), RegistrationErrorCode::InvalidRedirectUri);
    assert_eq!(
        code(json!({ "grant_types": ["authorization_code"], "response_types": ["code"] })),
        RegistrationErrorCode::InvalidRedirectUri
    );
    // A client-credentials-only client needs none.
    let meta = validate(json!({
        "grant_types": ["client_credentials"], "response_types": []
    }))
    .unwrap();
    assert!(meta.redirect_uris.is_empty());
}

// req: rfc7591-5-d, oidc-registration-2-i, rfc9700-2.6-e

#[test]
fn web_redirect_uris_are_https_or_loopback_http_without_fragments() {
    for good in [
        "https://app.example.com/cb",
        "https://app.example.com:8443/cb?x=1",
        "http://localhost:3000/cb",
        "http://127.0.0.1:8080/cb",
        "http://[::1]/cb",
    ] {
        assert!(
            validate(json!({ "redirect_uris": [good] })).is_ok(),
            "{good}"
        );
    }
    for bad in [
        "http://app.example.com/cb",
        "https://app.example.com/cb#frag",
        "/relative/cb",
        "com.example.app:/cb",
        "javascript:alert(1)",
        "data:text/html,hi",
        "https:///nohost",
        " https://app.example.com/cb",
    ] {
        assert_eq!(
            code(json!({ "redirect_uris": [bad] })),
            RegistrationErrorCode::InvalidRedirectUri,
            "{bad}"
        );
    }
}

// req: oidc-registration-2-g, oidc-registration-2-h, oidc-registration-2-i, rfc7591-5-d
#[test]
fn native_redirect_uris_are_reverse_domain_schemes_or_loopback() {
    let native = |uri: &str| {
        validate(
            json!({ "application_type": "native", "redirect_uris": [uri],
                         "token_endpoint_auth_method": "none" }),
        )
    };
    assert!(native("com.example.app:/oauth2redirect").is_ok());
    assert!(native("http://127.0.0.1/cb").is_ok());
    assert!(native("http://[::1]:5000/cb").is_ok());
    assert!(native("http://localhost/cb").is_ok());
    for bad in [
        "http://app.example.com/cb",
        "https://app.example.com/cb",
        "myapp:/cb",
        "javascript:alert(1)",
    ] {
        assert_eq!(
            native(bad).unwrap_err().code,
            RegistrationErrorCode::InvalidRedirectUri,
            "{bad}"
        );
    }
}

// req: oidc-registration-2-f
#[test]
fn implicit_is_not_offered_and_would_need_https_non_localhost() {
    assert_eq!(
        code(json!({ "redirect_uris": ["https://app.example.com/cb"],
                     "grant_types": ["implicit"], "response_types": ["id_token"] })),
        RegistrationErrorCode::InvalidClientMetadata
    );
    // With a policy that offers implicit, localhost is still refused.
    let mut open = policy();
    open.grant_types.push(GRANT_IMPLICIT.into());
    open.response_types.push("id_token".into());
    let meta = ClientMetadata::from_json(&json!({
        "redirect_uris": ["http://localhost/cb"],
        "grant_types": ["implicit"], "response_types": ["id_token"]
    }))
    .unwrap();
    assert_eq!(
        validate_metadata(meta, &open).unwrap_err().code,
        RegistrationErrorCode::InvalidRedirectUri
    );
}

// req: oidc-registration-2-d, rfc7591-2.1-a, rfc7591-5-g
#[test]
fn grant_and_response_types_must_be_consistent() {
    let mut body = web();
    body["response_types"] = json!(["code"]);
    body["grant_types"] = json!(["refresh_token"]);
    assert_eq!(code(body), RegistrationErrorCode::InvalidClientMetadata);
    let mut body = web();
    body["grant_types"] = json!(["authorization_code"]);
    body["response_types"] = json!([]);
    assert_eq!(code(body), RegistrationErrorCode::InvalidClientMetadata);
    let mut body = web();
    body["grant_types"] = json!(["authorization_code", "refresh_token"]);
    assert!(validate(body).is_ok());
    // A public client cannot hold client credentials.
    assert_eq!(
        code(
            json!({"grant_types": ["client_credentials"], "response_types": [],
                    "token_endpoint_auth_method": "none"})
        ),
        RegistrationErrorCode::InvalidClientMetadata
    );
}

#[test]
fn unsupported_grant_types_are_refused() {
    let mut body = web();
    body["grant_types"] = json!(["authorization_code", "password"]);
    assert_eq!(code(body), RegistrationErrorCode::InvalidClientMetadata);
    let mut body = web();
    body["grant_types"] = json!(["authorization_code", GRANT_JWT_BEARER]);
    assert!(validate(body).is_ok());
}

// req: rfc7591-2-n, oidc-registration-2-p, oidc-registration-2-m, rfc7591-2-m
#[test]
fn keys_are_registered_by_value_or_https_reference_never_both() {
    let jwks = json!({ "keys": [] });
    let mut both = web();
    both["jwks"] = jwks.clone();
    both["jwks_uri"] = json!("https://app.example.com/jwks");
    assert_eq!(code(both), RegistrationErrorCode::InvalidClientMetadata);
    let mut http = web();
    http["jwks_uri"] = json!("http://app.example.com/jwks");
    assert_eq!(code(http), RegistrationErrorCode::InvalidClientMetadata);
    let mut bad = web();
    bad["jwks"] = json!({"keys": "nope"});
    assert_eq!(code(bad), RegistrationErrorCode::InvalidClientMetadata);
    let mut ok = web();
    ok["jwks_uri"] = json!("https://app.example.com/jwks");
    ok["token_endpoint_auth_method"] = json!("private_key_jwt");
    let meta = validate(ok).unwrap();
    assert!(meta.jwks.is_none());
    let mut no_keys = web();
    no_keys["token_endpoint_auth_method"] = json!("private_key_jwt");
    assert_eq!(code(no_keys), RegistrationErrorCode::InvalidClientMetadata);
}

// req: oidc-registration-2-af
#[test]
fn the_auth_signing_alg_is_never_none_and_fits_the_method() {
    let mut body = web();
    body["token_endpoint_auth_method"] = json!("client_secret_jwt");
    body["token_endpoint_auth_signing_alg"] = json!("none");
    assert_eq!(
        code(body.clone()),
        RegistrationErrorCode::InvalidClientMetadata
    );
    body["token_endpoint_auth_signing_alg"] = json!("RS256");
    assert_eq!(
        code(body.clone()),
        RegistrationErrorCode::InvalidClientMetadata
    );
    body["token_endpoint_auth_signing_alg"] = json!("HS256");
    assert!(validate(body).is_ok());
}

// req: oidc-registration-2-s
#[test]
fn unsigned_id_tokens_are_refused() {
    let mut body = web();
    body["id_token_signed_response_alg"] = json!("none");
    assert_eq!(code(body), RegistrationErrorCode::InvalidClientMetadata);
    let mut body = web();
    body["id_token_signed_response_alg"] = json!("ES256");
    assert!(validate(body).is_ok());
    let mut body = web();
    body["id_token_signed_response_alg"] = json!("HS999");
    assert_eq!(code(body), RegistrationErrorCode::InvalidClientMetadata);
}

// req: oidc-registration-2-v, oidc-registration-2-y, oidc-registration-2-ab
#[test]
fn an_encryption_enc_without_its_alg_is_refused() {
    for (enc, alg) in [
        (
            "id_token_encrypted_response_enc",
            "id_token_encrypted_response_alg",
        ),
        (
            "userinfo_encrypted_response_enc",
            "userinfo_encrypted_response_alg",
        ),
        (
            "request_object_encryption_enc",
            "request_object_encryption_alg",
        ),
    ] {
        let mut body = web();
        body[enc] = json!("A128CBC-HS256");
        let error = validate(body).unwrap_err();
        assert_eq!(error.code, RegistrationErrorCode::InvalidClientMetadata);
        assert!(error.description.contains(alg), "{}", error.description);
        // Encryption itself is not offered either.
        let mut body = web();
        body[alg] = json!("RSA-OAEP");
        assert_eq!(code(body), RegistrationErrorCode::InvalidClientMetadata);
    }
}

// req: oidc-registration-2-z, rfc9101-5-d
#[test]
fn request_objects_must_be_registered_as_signed() {
    let mut body = web();
    body["request_object_signing_alg"] = json!("none");
    assert_eq!(code(body), RegistrationErrorCode::InvalidClientMetadata);
    let mut body = web();
    body["request_object_signing_alg"] = json!("RS256");
    assert!(validate(body).is_ok());
}

// req: oidc-registration-2-aj, rfc9101-5.2-a
#[test]
fn request_uris_must_be_https() {
    let mut body = web();
    body["request_uris"] = json!(["http://app.example.com/ro"]);
    assert_eq!(code(body), RegistrationErrorCode::InvalidClientMetadata);
    let mut body = web();
    body["request_uris"] = json!(["https://app.example.com/ro#v1"]);
    let meta = validate(body).unwrap();
    let client = client(meta);
    assert!(client.request_uri_allowed("https://app.example.com/ro#v2"));
    assert!(client.request_uri_allowed("https://app.example.com/ro"));
    assert!(!client.request_uri_allowed("https://app.example.com/other"));
    assert!(!client.request_uri_allowed("https://app.example.com/ro/x"));
}

// req: oidc-registration-5-a, oidc-core-8.1-d, oidc-core-8.1-e
#[test]
fn a_sector_identifier_must_be_https_and_pairwise_across_hosts_needs_one() {
    let mut body = web();
    body["sector_identifier_uri"] = json!("http://app.example.com/sector");
    assert_eq!(code(body), RegistrationErrorCode::InvalidClientMetadata);
    let spread = json!({
        "redirect_uris": ["https://a.example.com/cb", "https://b.example.com/cb"],
        "subject_type": "pairwise"
    });
    assert_eq!(
        code(spread.clone()),
        RegistrationErrorCode::InvalidClientMetadata
    );
    let mut with_sector = spread;
    with_sector["sector_identifier_uri"] = json!("https://example.com/sector.json");
    with_sector["policy_uri"] = json!("https://a.example.com/policy");
    assert!(validate(with_sector).is_ok());
}

// req: oidc-registration-5-b, oidc-core-8.1-f
#[test]
fn the_sector_identifier_document_must_list_every_redirect_uri() {
    let uris = vec![
        "https://a.example.com/cb".to_string(),
        "https://b.example.com/cb".to_string(),
    ];
    assert!(check_sector_identifier(
        &uris,
        &json!(["https://a.example.com/cb", "https://b.example.com/cb", "x"])
    )
    .is_ok());
    assert_eq!(
        check_sector_identifier(&uris, &json!(["https://a.example.com/cb"]))
            .unwrap_err()
            .code,
        RegistrationErrorCode::InvalidRedirectUri
    );
    assert!(check_sector_identifier(&uris, &json!({"a": 1})).is_err());
}

// req: rfc7591-5-j, oidc-registration-9.1-a
#[test]
fn display_uris_must_share_a_redirect_host() {
    let mut body = web();
    body["logo_uri"] = json!("https://cdn.elsewhere.example/logo.png");
    assert_eq!(code(body), RegistrationErrorCode::InvalidClientMetadata);
    let mut body = web();
    body["policy_uri#fr"] = json!("https://evil.example/politique");
    assert_eq!(code(body), RegistrationErrorCode::InvalidClientMetadata);
    let mut body = web();
    body["logo_uri"] = json!("https://app.example.com/logo.png");
    body["tos_uri"] = json!("https://app.example.com/tos");
    body["client_uri"] = json!("https://app.example.com/");
    body["policy_uri"] = json!("https://app.example.com/policy");
    assert!(validate(body).is_ok());
    let mut body = web();
    body["logo_uri"] = json!("javascript:alert(1)");
    assert_eq!(code(body), RegistrationErrorCode::InvalidClientMetadata);
}

// req: rfc7591-2.2-a, rfc7591-2.2-b, rfc7591-2.2-c, oidc-registration-2.1-b, rfc7591-2-f
#[test]
fn localized_names_are_kept_and_matched_case_insensitively() {
    let mut body = web();
    body["client_name"] = json!("My App");
    body["client_name#ja-Jpan-JP"] = json!("マイアプリ");
    body["client_name#fr"] = json!("Mon appli");
    let meta = validate(body).unwrap();
    assert_eq!(meta.to_json()["client_name#ja-Jpan-JP"], "マイアプリ");
    let c = client(meta);
    assert_eq!(c.display_name(Some("JA-JPAN-jp")), "マイアプリ");
    assert_eq!(c.display_name(Some("FR")), "Mon appli");
    assert_eq!(c.display_name(Some("de")), "My App");
    assert_eq!(c.display_name(None), "My App");
    // Without client_name the raw client id is shown.
    let bare = client(validate(web()).unwrap());
    assert_eq!(bare.display_name(None), bare.client_id);
}

// req: rfc7591-2.2-d, oidc-registration-2.1-a, oidc-registration-6-a, oidc-registration-6-b
#[test]
fn values_are_kept_and_compared_code_point_by_code_point() {
    // "é" precomposed vs decomposed: never normalized into each other.
    let precomposed = "https://app.example.com/caf\u{e9}";
    let decomposed = "https://app.example.com/cafe\u{301}";
    let mut body = json!({ "redirect_uris": [precomposed] });
    body["client_name"] = json!("Cafe\u{301}");
    let meta = validate(body).unwrap();
    assert_eq!(meta.client_name.as_deref(), Some("Cafe\u{301}"));
    assert_eq!(meta.redirect_uris, vec![precomposed.to_string()]);
    let c = client(meta);
    assert!(c.redirect_uri_matches(precomposed));
    assert!(!c.redirect_uri_matches(decomposed));
}

// req: oidc-registration-2-b, cimd-4.2-a, rfc8252-8.4-c, rfc9700-2.1-a, rfc9700-4.1.3-a

#[test]
fn redirect_uris_match_exactly() {
    let c = client(validate(web()).unwrap());
    assert!(c.redirect_uri_matches("https://app.example.com/cb"));
    for other in [
        "https://app.example.com/cb/",
        "https://app.example.com/cb?x=1",
        "https://APP.example.com/cb",
        "https://app.example.com:443/cb",
        "https://app.example.com/CB",
    ] {
        assert!(!c.redirect_uri_matches(other), "{other}");
    }
}

// req: keycloak-redirect-oidc-params

#[test]
fn a_redirect_uri_that_already_carries_an_oidc_response_parameter_is_refused() {
    for uri in [
        "https://app.example.com/cb?state=1",
        "https://app.example.com/cb?STATE=1",
        "https://app.example.com/cb?%73tate=1",
        "https://app.example.com/cb?from=1&code=2",
        "https://app.example.com/cb?session_state=s",
        "https://app.example.com/cb?kc_action=UPDATE_PASSWORD",
        "https://app.example.com/cb?kc_action_status=success",
        "https://app.example.com/bye?iss=https://idp.example",
    ] {
        let err = validate(json!({ "redirect_uris": [uri] })).unwrap_err();
        assert_eq!(err.code, RegistrationErrorCode::InvalidRedirectUri, "{uri}");
        assert!(
            err.description.contains("OIDC response parameter"),
            "{uri}: {}",
            err.description
        );
    }
    let logout = validate(json!({
        "redirect_uris": ["https://app.example.com/cb"],
        "post_logout_redirect_uris": ["https://app.example.com/bye?session_state=s"]
    }))
    .unwrap_err();
    assert!(
        logout.description.contains("OIDC response parameter"),
        "{}",
        logout.description
    );
    let kept = "https://app.example.com/cb?from=desk";
    let meta = validate(json!({
        "redirect_uris": [kept],
        "post_logout_redirect_uris": ["https://app.example.com/bye?from=desk"]
    }))
    .unwrap();
    let c = client(meta);
    assert!(c.redirect_uri_matches(kept));
    assert!(!c.redirect_uri_matches("https://app.example.com/cb?from=desk&state=1"));
    assert!(c.post_logout_redirect_uri_matches("https://app.example.com/bye?from=desk"));
    // A URI stored before this check still does not match.
    let stored = ClientMetadata::from_json(&json!({
        "redirect_uris": ["https://app.example.com/cb?state=1"],
        "post_logout_redirect_uris": ["https://app.example.com/bye?iss=1"]
    }))
    .unwrap();
    let stored = client(stored);
    assert!(!stored.redirect_uri_matches("https://app.example.com/cb?state=1"));
    assert!(!stored.post_logout_redirect_uri_matches("https://app.example.com/bye?iss=1"));
    assert!(redirect_uri_carries_oidc_response_param(
        "https://app.example.com/cb#error=access_denied"
    ));
    assert!(!redirect_uri_carries_oidc_response_param(
        "https://app.example.com/cb#from=desk"
    ));
    assert!(!redirect_uri_carries_oidc_response_param(
        "https://app.example.com/cb?code_challenge=abc"
    ));
}

// req: rfc8252-7.3-a, rfc9700-4.1.3-b

#[test]
fn a_native_loopback_ip_redirect_accepts_any_port() {
    let c = client(
        validate(
            json!({ "application_type": "native", "token_endpoint_auth_method": "none",
                         "redirect_uris": ["http://127.0.0.1/cb", "http://[::1]:1/cb"] }),
        )
        .unwrap(),
    );
    assert!(c.redirect_uri_matches("http://127.0.0.1:51004/cb"));
    assert!(c.redirect_uri_matches("http://127.0.0.1/cb"));
    assert!(c.redirect_uri_matches("http://[::1]:6000/cb"));
    assert!(!c.redirect_uri_matches("http://127.0.0.1:51004/other"));
    assert!(!c.redirect_uri_matches("http://localhost:51004/cb"));
    // A web client gets no such latitude.
    let w = client(validate(json!({ "redirect_uris": ["http://127.0.0.1/cb"] })).unwrap());
    assert!(!w.redirect_uri_matches("http://127.0.0.1:9/cb"));
}

// req: oidc-registration-2-ag, oidc-registration-2-ah, oidc-registration-2-ai
#[test]
fn default_max_age_auth_time_and_acr_defaults_apply() {
    let mut body = web();
    body["default_max_age"] = json!(300);
    body["default_acr_values"] = json!(["urn:acr:mfa"]);
    let c = client(validate(body).unwrap());
    let now = Utc::now();
    assert!(c.needs_reauthentication(now - Duration::seconds(301), None, now));
    assert!(!c.needs_reauthentication(now - Duration::seconds(299), None, now));
    // A request's own max_age overrides the default.
    assert!(!c.needs_reauthentication(now - Duration::seconds(301), Some(3600), now));
    assert!(c.needs_reauthentication(now - Duration::seconds(10), Some(5), now));
    assert!(c.id_token_needs_auth_time(None));
    assert_eq!(
        c.effective_acr_values(None),
        vec!["urn:acr:mfa".to_string()]
    );
    assert_eq!(
        c.effective_acr_values(Some(&["x".to_string()])),
        vec!["x".to_string()]
    );
    let mut body = web();
    body["require_auth_time"] = json!(true);
    let c = client(validate(body).unwrap());
    assert!(c.id_token_needs_auth_time(None));
    let plain = client(validate(web()).unwrap());
    assert!(!plain.id_token_needs_auth_time(None));
    assert!(!plain.needs_reauthentication(now - Duration::days(30), None, now));
}

// req: rfc7591-2-p, rfc7591-3.2.1-h, rfc7591-2-i, oidc-registration-3.2-a
#[test]
fn unknown_scopes_are_substituted_away() {
    let mut body = web();
    body["scope"] = json!("openid reports:read admin:everything");
    let meta = validate(body).unwrap();
    assert_eq!(meta.scope.as_deref(), Some("openid reports:read"));
    let mut body = web();
    body["scope"] = json!("nothing:known");
    assert_eq!(validate(body).unwrap().scope, None);
}

// req: rfc7591-5-e
#[test]
fn public_clients_register_only_when_allowed() {
    let body = json!({ "redirect_uris": ["https://app.example.com/cb"],
                       "token_endpoint_auth_method": "none" });
    let meta = validate(body.clone()).unwrap();
    assert_eq!(client(meta).client_type(), ClientType::Public);
    let strict = RegistrationPolicy {
        allow_public_clients: false,
        ..policy()
    };
    assert_eq!(
        validate_metadata(ClientMetadata::from_json(&body).unwrap(), &strict)
            .unwrap_err()
            .code,
        RegistrationErrorCode::InvalidClientMetadata
    );
}

#[test]
fn other_uris_are_validated() {
    for (field, value) in [
        ("initiate_login_uri", "http://app.example.com/login"),
        ("backchannel_logout_uri", "https://app.example.com/bc#x"),
        ("frontchannel_logout_uri", "ftp://app.example.com/fc"),
    ] {
        let mut body = web();
        body[field] = json!(value);
        assert_eq!(
            code(body),
            RegistrationErrorCode::InvalidClientMetadata,
            "{field}"
        );
    }
    let mut body = web();
    body["post_logout_redirect_uris"] = json!(["http://evil.example/bye"]);
    assert_eq!(code(body), RegistrationErrorCode::InvalidClientMetadata);
    let mut body = web();
    body["post_logout_redirect_uris"] = json!(["https://app.example.com/bye"]);
    body["backchannel_logout_uri"] = json!("https://app.example.com/bc");
    body["backchannel_logout_session_required"] = json!(true);
    let c = client(validate(body).unwrap());
    assert!(c.post_logout_redirect_uri_matches("https://app.example.com/bye"));
    assert!(!c.post_logout_redirect_uri_matches("https://app.example.com/bye2"));
    let mut body = web();
    body["default_max_age"] = json!(-1);
    assert_eq!(code(body), RegistrationErrorCode::InvalidClientMetadata);
}

// req: cimd-7.1-a
#[test]
fn generated_client_ids_are_random_and_never_urls() {
    let a = generate_client_id();
    let b = generate_client_id();
    assert_ne!(a, b);
    assert!(looks_like_client_id(&a));
    assert!(!a.starts_with("https://"));
    assert!(Uuid::parse_str(&a).is_err());
    assert!(!looks_like_client_id("wsc_short"));
    assert!(!looks_like_client_id(&Uuid::now_v7().to_string()));
    assert_eq!(generate_client_secret().len(), 43);
    assert_ne!(generate_client_secret(), generate_client_secret());
}

fn mtls_service(method: &str) -> Value {
    json!({
        "grant_types": ["client_credentials"], "response_types": [],
        "token_endpoint_auth_method": method
    })
}

// req: rfc8705-2.1.2-a
#[test]
fn tls_client_auth_registers_exactly_one_subject_value() {
    let mut none = mtls_service("tls_client_auth");
    assert_eq!(
        code(none.clone()),
        RegistrationErrorCode::InvalidClientMetadata
    );
    none["tls_client_auth_subject_dn"] = json!("CN=client,O=Example,C=US");
    let metadata = validate(none.clone()).unwrap();
    assert_eq!(
        metadata.auth_method(),
        TokenEndpointAuthMethod::TlsClientAuth
    );
    assert!(matches!(
        metadata.tls_client_auth_subject(),
        Some(crate::mtls::TlsClientAuthSubject::SubjectDn(_))
    ));
    assert!(!metadata.auth_method().uses_secret());
    assert!(metadata.auth_method().uses_mtls());
    let mut two = none.clone();
    two["tls_client_auth_san_dns"] = json!("client.example.com");
    assert_eq!(code(two), RegistrationErrorCode::InvalidClientMetadata);
    for (name, value) in [
        ("tls_client_auth_san_dns", "client.example.com"),
        ("tls_client_auth_san_uri", "spiffe://example.com/client"),
        ("tls_client_auth_san_ip", "2001:db8::1"),
        ("tls_client_auth_san_email", "client@example.com"),
    ] {
        let mut body = mtls_service("tls_client_auth");
        body[name] = json!(value);
        let metadata = validate(body).unwrap();
        assert_eq!(
            metadata.tls_client_auth_subject().unwrap().metadata_name(),
            name
        );
    }
    for (name, bad) in [
        ("tls_client_auth_subject_dn", "not a dn"),
        ("tls_client_auth_san_ip", "localhost"),
        ("tls_client_auth_san_uri", "relative"),
    ] {
        let mut body = mtls_service("tls_client_auth");
        body[name] = json!(bad);
        assert_eq!(
            code(body),
            RegistrationErrorCode::InvalidClientMetadata,
            "{name}"
        );
    }
    // Meaningless with any other method.
    let mut other = mtls_service("private_key_jwt");
    other["jwks_uri"] = json!("https://app.example.com/jwks");
    other["tls_client_auth_san_dns"] = json!("client.example.com");
    assert_eq!(code(other), RegistrationErrorCode::InvalidClientMetadata);
}

#[test]
fn self_signed_tls_client_auth_registers_its_certificates() {
    let body = mtls_service("self_signed_tls_client_auth");
    assert_eq!(
        code(body.clone()),
        RegistrationErrorCode::InvalidClientMetadata
    );
    let mut by_uri = body.clone();
    by_uri["jwks_uri"] = json!("https://app.example.com/jwks");
    assert_eq!(
        validate(by_uri).unwrap().auth_method(),
        TokenEndpointAuthMethod::SelfSignedTlsClientAuth
    );
    let mut without_x5c = body.clone();
    without_x5c["jwks"] = json!({"keys": [{
        "kty": "EC", "crv": "P-256",
        "x": "f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU",
        "y": "x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0"
    }]});
    assert_eq!(
        code(without_x5c),
        RegistrationErrorCode::InvalidClientMetadata
    );
    let mut bad_x5c = body;
    bad_x5c["jwks"] = json!({"keys": [{
        "kty": "EC", "crv": "P-256",
        "x": "f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU",
        "y": "x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0",
        "x5c": ["AAAA"]
    }]});
    assert_eq!(code(bad_x5c), RegistrationErrorCode::InvalidClientMetadata);
}

// req: rfc8705-3.4-a
#[test]
fn certificate_bound_tokens_are_client_metadata_defaulting_to_false() {
    let metadata = validate(mtls_service("client_secret_basic")).unwrap();
    assert!(!metadata.requires_certificate_bound_tokens());
    let mut body = mtls_service("client_secret_basic");
    body["tls_client_certificate_bound_access_tokens"] = json!(true);
    let metadata = validate(body).unwrap();
    assert!(metadata.requires_certificate_bound_tokens());
    assert_eq!(
        metadata.to_json()["tls_client_certificate_bound_access_tokens"],
        json!(true)
    );
    let mut wrong = mtls_service("client_secret_basic");
    wrong["tls_client_certificate_bound_access_tokens"] = json!("yes");
    assert_eq!(code(wrong), RegistrationErrorCode::InvalidClientMetadata);
}

#[test]
fn error_descriptions_are_ascii() {
    let e = RegistrationError::metadata("naïve \"quote\"");
    assert!(e.description.is_ascii());
    assert!(!e.description.contains('"'));
}

#[cfg(test)]
mod grant_extension_tests {
    use super::*;
    use crate::backchannel::GRANT_CIBA;
    use serde_json::json;

    fn validate(body: Value) -> Result<ClientMetadata, RegistrationError> {
        let mut policy = RegistrationPolicy::default();
        policy.grant_types.push(GRANT_CIBA.to_string());
        policy
            .grant_types
            .push(crate::device::GRANT_DEVICE_CODE.to_string());
        validate_metadata(ClientMetadata::from_json(&body).unwrap(), &policy)
    }

    fn ciba(extra: Value) -> Value {
        let mut body = json!({
            "grant_types": [GRANT_CIBA],
            "response_types": [],
            "token_endpoint_auth_method": "client_secret_basic",
        });
        for (k, v) in extra.as_object().unwrap() {
            body[k] = v.clone();
        }
        body
    }

    // req: oidc-ciba-4-g, oidc-ciba-4-h
    #[test]
    fn ciba_clients_name_a_delivery_mode_and_hold_the_grant() {
        let missing = validate(ciba(json!({}))).unwrap_err();
        assert!(missing
            .description
            .contains("backchannel_token_delivery_mode"));
        validate(ciba(json!({"backchannel_token_delivery_mode": "poll"}))).unwrap();
        assert!(validate(ciba(
            json!({"backchannel_token_delivery_mode": "carrier-pigeon"})
        ))
        .is_err());
        // poll without the grant.
        let no_grant = validate(json!({
            "grant_types": ["client_credentials"], "response_types": [],
            "backchannel_token_delivery_mode": "poll",
        }))
        .unwrap_err();
        assert!(no_grant.description.contains(GRANT_CIBA));
        let public = validate(ciba(json!({
            "backchannel_token_delivery_mode": "poll",
            "token_endpoint_auth_method": "none",
        })))
        .unwrap_err();
        assert!(public.description.contains("public client"));
        // Metadata survives a round trip (registration responses echo it).
        let metadata = validate(ciba(json!({
            "backchannel_token_delivery_mode": "poll",
            "authorization_details_types": ["urn:x"],
        })))
        .unwrap();
        let echoed = metadata.to_json();
        assert_eq!(echoed["backchannel_token_delivery_mode"], "poll");
        assert_eq!(echoed["authorization_details_types"], json!(["urn:x"]));
    }

    // req: oidc-ciba-4-i, oidc-ciba-4-k
    #[test]
    fn ping_and_push_clients_need_an_https_notification_endpoint() {
        for mode in ["ping", "push"] {
            let missing = validate(ciba(json!({"backchannel_token_delivery_mode": mode})));
            assert!(missing.is_err(), "{mode}");
            let plain = validate(ciba(json!({
                "backchannel_token_delivery_mode": mode,
                "backchannel_client_notification_endpoint": "http://client.example.com/cb",
            })));
            assert!(plain.is_err(), "{mode} over http");
            validate(ciba(json!({
                "backchannel_token_delivery_mode": mode,
                "backchannel_client_notification_endpoint": "https://client.example.com/cb",
            })))
            .unwrap();
        }
    }

    // req: oidc-ciba-4-j, oidc-ciba-7.1.1-b
    #[test]
    fn signed_request_algorithms_must_be_asymmetric() {
        for alg in ["none", "HS256", "nonsense"] {
            assert!(
                validate(ciba(json!({
                    "backchannel_token_delivery_mode": "poll",
                    "backchannel_authentication_request_signing_alg": alg,
                })))
                .is_err(),
                "{alg}"
            );
        }
        validate(ciba(json!({
            "backchannel_token_delivery_mode": "poll",
            "backchannel_authentication_request_signing_alg": "PS256",
        })))
        .unwrap();
        assert!(validate(ciba(json!({
            "backchannel_token_delivery_mode": "poll",
            "backchannel_user_code_parameter": true,
        })))
        .is_err());
    }

    // req: oidc-ciba-4-l, oidc-ciba-4-m
    #[test]
    fn pairwise_ciba_clients_have_a_sector() {
        let without = validate(ciba(json!({
            "backchannel_token_delivery_mode": "poll",
            "subject_type": "pairwise",
        })));
        assert!(without.unwrap_err().description.contains("jwks_uri"));
        let with = validate(ciba(json!({
            "backchannel_token_delivery_mode": "poll",
            "subject_type": "pairwise",
            "jwks_uri": "https://keys.client.example.com/jwks.json",
        })))
        .unwrap();
        assert_eq!(
            ciba_sector_uri(&with),
            Some("https://keys.client.example.com/jwks.json")
        );
        assert!(sector_identifier_uris(&with)
            .contains(&"https://keys.client.example.com/jwks.json".to_string()));
        let push = validate(ciba(json!({
            "backchannel_token_delivery_mode": "push",
            "backchannel_client_notification_endpoint": "https://push.client.example.com/cb",
            "subject_type": "pairwise",
        })))
        .unwrap();
        assert_eq!(
            ciba_sector_uri(&push),
            Some("https://push.client.example.com/cb")
        );
        // The subject resolver uses those hosts.
        let client = |metadata: ClientMetadata| OAuthClient {
            client_id: generate_client_id(),
            org_id: None,
            metadata,
            source: ClientSource::Dynamic,
            enabled: true,
            created_at: chrono::Utc::now(),
            updated_at: chrono::Utc::now(),
            has_secret: true,
            secret_expires_at: None,
            last_used_at: None,
        };
        assert_eq!(
            crate::subject::sector_identifier(&client(with)).as_deref(),
            Some("keys.client.example.com")
        );
        assert_eq!(
            crate::subject::sector_identifier(&client(push)).as_deref(),
            Some("push.client.example.com")
        );
        // A sector_identifier_uri document must list the jwks_uri too.
        let listed = validate(ciba(json!({
            "backchannel_token_delivery_mode": "poll",
            "subject_type": "pairwise",
            "jwks_uri": "https://keys.client.example.com/jwks.json",
            "sector_identifier_uri": "https://client.example.com/sector.json",
        })))
        .unwrap();
        let uris = sector_identifier_uris(&listed);
        assert!(check_sector_identifier(&uris, &json!([])).is_err());
        check_sector_identifier(&uris, &json!(["https://keys.client.example.com/jwks.json"]))
            .unwrap();
    }

    #[test]
    fn device_clients_need_no_redirect_uri() {
        let metadata = validate(json!({
            "grant_types": [crate::device::GRANT_DEVICE_CODE, "refresh_token"],
            "response_types": [],
            "token_endpoint_auth_method": "none",
        }))
        .unwrap();
        assert!(metadata.redirect_uris.is_empty());
        assert!(validate(json!({
            "grant_types": [crate::device::GRANT_DEVICE_CODE],
            "response_types": [],
            "authorization_details_types": [""],
        }))
        .is_err());
    }
}
