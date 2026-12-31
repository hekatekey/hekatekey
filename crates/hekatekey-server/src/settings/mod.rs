//! Every runtime setting, stored in the database — never read from the
//! environment.
//!
//! Two documents shapes, both JSON in `hekatekey_settings` (see
//! `hekatekey_identity::storage::SettingsStore`):
//!
//! - [`GlobalSettings`] — one per deployment. Every field has a safe
//!   [`Default`]; a stored document may omit any of them.
//! - [`OrganizationSettings`] — optional, one per organization, overriding
//!   the few settings that make sense per organization. An absent field
//!   follows the global value.
//!
//! Both are validated before every write ([`GlobalSettings::validate`],
//! [`OrganizationSettings::validate`]) and turned into the typed runtime
//! structures the rest of the crate uses ([`EffectiveSettings`]: the
//! existing [`crate::auth::AuthConfig`],
//! [`crate::auth::login_hardening::LoginHardeningConfig`] and
//! [`crate::auth::token_routes::TokenSettings`]).
//!
//! [`SettingsCache`] keeps the parsed documents in memory and re-reads them
//! at most every [`SETTINGS_REFRESH`], and immediately after a write through
//! this process; another instance picks a write up within that interval.
//!
//! A stored document may come from another version of the server: a field
//! this one does not know is ignored with a warning, while a submitted
//! document with one is refused.
//!
//! `docs/configuration.md` documents every field.

mod cache;
mod stored;
mod types;
mod validate;

pub use cache::{EffectiveSettings, SettingsCache, SettingsSnapshot, SETTINGS_REFRESH};
pub(crate) use stored::load_stored;
pub use types::{
    DpopSettings, GlobalSettings, LockoutSettings, MfaSettings, OAuthRateLimitSettings,
    OAuthSettings, OrganizationSettings, PasswordGrantRateLimitSettings, PasswordPolicySettings,
    RateLimitSettings, TokenExchangeSettings, TokenSettingsDocument, WebAuthnConfig,
    WebAuthnSettings,
};
#[allow(unused_imports)]
pub(crate) use validate::is_secure_issuer;
pub use validate::{
    is_valid_host_name, parse_global, parse_organization, SettingsErrors, SettingsViolation,
};

#[cfg(test)]
mod tests {
    use chrono::Duration;
    use hekatekey_core::Error;
    use hekatekey_identity::client::ScopeSet;
    use hekatekey_identity::lockout::LockoutPolicy;
    use hekatekey_identity::role::Role;
    use serde_json::json;
    use uuid::Uuid;

    use super::*;
    use crate::auth::login_hardening::LoginHardeningConfig;
    use crate::auth::token_routes::TokenSettings;
    use crate::auth::{AuthConfig, SignupPolicy};

    #[test]
    fn defaults_are_valid_and_match_the_typed_defaults() {
        let defaults = GlobalSettings::default();
        defaults.validate().unwrap();
        let effective = defaults.to_effective();
        let auth = AuthConfig::default();
        assert_eq!(effective.tokens.sessions.max, chrono::Duration::hours(168));
        assert_eq!(effective.auth.signup, auth.signup);
        assert_eq!(effective.auth.mailer, auth.mailer);
        assert!(!effective.auth.secure_cookies);
        assert_eq!(effective.hardening.lockout, Some(LockoutPolicy::default()));
        assert_eq!(
            effective.hardening.rate_limit,
            LoginHardeningConfig::default().rate_limit
        );
        assert!(effective.hardening.trusted_proxies.is_empty());
        assert_eq!(effective.tokens, TokenSettings::default());
        assert_eq!(effective.issuer, None);
        assert!(effective.scope_catalog.scopes().is_empty());
        assert!(effective.scopes_for_role(Role::Owner).is_empty());
    }

    #[test]
    fn an_empty_document_is_all_defaults() {
        let parsed = parse_global(&json!({})).unwrap();
        assert_eq!(parsed, GlobalSettings::default());
    }

    #[test]
    fn unknown_fields_are_refused() {
        assert!(parse_global(&json!({ "sesionTtlHours": 1 })).is_err());
        assert!(parse_global(&json!({ "lockout": { "max": 1 } })).is_err());
        assert!(parse_organization(&json!({ "signup": "open" })).is_err());
    }

    #[test]
    fn every_violation_is_reported() {
        let settings = GlobalSettings {
            public_url: Some("not a url".to_string()),
            signup: "sometimes".to_string(),
            mailer: "smtp".to_string(),
            session_ttl_hours: 0,
            trusted_proxies: vec!["10.0.0.0/8".to_string(), "nope".to_string()],
            ..GlobalSettings::default()
        };
        let errors = settings.validate().unwrap_err();
        let fields: Vec<&str> = errors.0.iter().map(|v| v.field.as_str()).collect();
        assert_eq!(
            fields,
            vec![
                "publicUrl",
                "signup",
                "mailer",
                "sessionTtlHours",
                "trustedProxies[1]"
            ]
        );
        let error: Error = errors.into();
        assert_eq!(error.status_code(), 400);
    }

    #[test]
    fn token_bounds_are_enforced() {
        let mut settings = GlobalSettings::default();
        settings.tokens.access_token_ttl_seconds = 86_400;
        settings.tokens.refresh_idle_timeout_seconds = 10 * 86_400;
        settings.tokens.refresh_absolute_lifetime_seconds = 86_400;
        settings.tokens.signing_algorithm = "HS256".to_string();
        let errors = settings.validate().unwrap_err();
        let fields: Vec<&str> = errors.0.iter().map(|v| v.field.as_str()).collect();
        assert!(fields.contains(&"tokens.accessTokenTtlSeconds"));
        assert!(fields.contains(&"tokens.refreshAbsoluteLifetimeSeconds"));
        assert!(fields.contains(&"tokens.signingAlgorithm"));
    }

    #[test]
    fn the_scope_catalog_and_role_scopes_are_validated() {
        let bad = parse_global(&json!({
            "scopeCatalog": ["reports:read", "Bad Scope"],
            "roleScopes": { "viewer": ["reports:read", "reports:write"], "boss": [] }
        }));
        let message = bad.unwrap_err().to_string();
        assert!(message.contains("scopeCatalog[1]"), "{message}");
        assert!(
            message.contains("`reports:write` is not in scopeCatalog"),
            "{message}"
        );
        assert!(message.contains("roleScopes.boss"), "{message}");

        let good = parse_global(&json!({
            "scopeCatalog": ["reports:read", "reports:write"],
            "roleScopes": { "viewer": ["reports:read"], "member": ["reports:read", "reports:write"] }
        }))
        .unwrap()
        .to_effective();
        assert_eq!(
            good.scopes_for_role(Role::Viewer),
            ScopeSet::parse(&["reports:read"]).unwrap()
        );
        assert_eq!(good.scopes_for_role(Role::Member).len(), 2);
        assert!(good.scopes_for_role(Role::Owner).is_empty());
        assert!(good.scope_catalog.contains("reports:write"));
    }

    // req: rfc8414-2-a, rfc9207-2-b, oidc-discovery-3-a, oauth-2.1-1.5-b, oidc-core-2-a, oidc-core-1.2-b, rfc8414-3-b, rfc6749-3.1-b, rfc6749-3.2-a, oauth-2.1-3.1-b, oauth-2.1-3.2-a
    #[test]
    fn the_issuer_must_be_https_except_on_loopback() {
        assert!(parse_global(&json!({ "issuer": "http://id.example.com" })).is_err());
        assert!(parse_global(&json!({ "issuer": "https://id.example.com?x=1" })).is_err());
        assert!(parse_global(&json!({ "issuer": "https://id.example.com" })).is_ok());
        assert!(parse_global(&json!({ "issuer": "http://127.0.0.1:8080" })).is_ok());
        assert!(parse_global(&json!({ "issuer": "http://localhost:8080/t" })).is_ok());
    }

    #[test]
    fn identity_servers_default_to_invite_only_signup() {
        assert_eq!(GlobalSettings::default().signup, "invite-only");
        assert_eq!(
            GlobalSettings::default().to_effective().auth.signup,
            SignupPolicy::InviteOnly
        );
    }

    #[test]
    fn oauth_settings_and_themes_are_validated() {
        let errors = parse_global(&json!({
            "oauth": { "authorizationCodeTtlSeconds": 3600, "idTokenTtlSeconds": 10 },
            "theme": { "colors": { "primary": "blue" }, "layout": "diagonal" }
        }))
        .unwrap_err()
        .to_string();
        for field in [
            "oauth.authorizationCodeTtlSeconds",
            "oauth.idTokenTtlSeconds",
            "theme.colors.primary",
            "theme.layout",
        ] {
            assert!(errors.contains(field), "{field}: {errors}");
        }
        let effective = parse_global(&json!({ "oauth": { "authorizationCodeTtlSeconds": 30 } }))
            .unwrap()
            .to_effective();
        assert_eq!(effective.oauth.code_ttl, Duration::seconds(30));
        assert!(parse_organization(&json!({ "customDomain": "Login.Acme.com" })).is_err());
        assert!(parse_organization(&json!({ "customDomain": "login.acme.com" })).is_ok());
        assert!(parse_organization(&json!({ "theme": { "font": "comic" } })).is_err());
    }

    #[test]
    fn organizations_are_found_by_custom_domain_and_themes_layer() {
        let org = Uuid::now_v7();
        let snapshot = SettingsSnapshot::from_documents(
            Some(&json!({ "theme": { "displayName": "Platform", "colors": { "primary": "#111111" } } })),
            &[(
                org,
                json!({ "customDomain": "login.acme.com", "theme": { "displayName": "Acme" } }),
            )],
        )
        .unwrap();
        assert_eq!(snapshot.org_for_host("login.acme.com"), Some(org));
        assert_eq!(snapshot.org_for_host("LOGIN.acme.com:443"), Some(org));
        assert_eq!(snapshot.org_for_host("login.acme.com.:443"), Some(org));
        assert_eq!(snapshot.org_for_host("other.example"), None);
        let theme = &snapshot.for_org(org).theme;
        assert_eq!(theme.display_name.as_deref(), Some("Acme"));
        assert_eq!(theme.colors.primary.as_deref(), Some("#111111"));
        assert_eq!(
            snapshot.global().theme.display_name.as_deref(),
            Some("Platform")
        );
    }

    #[test]
    fn a_domain_of_several_organizations_is_nobodys() {
        let orgs = [Uuid::now_v7(), Uuid::now_v7(), Uuid::now_v7()];
        let domains = ["login.acme.com", "Login.acme.com.", "other.example"];
        let documents: Vec<_> = orgs
            .iter()
            .zip(domains)
            .map(|(org, domain)| (*org, json!({ "customDomain": domain })))
            .collect();
        let snapshot = SettingsSnapshot::from_documents(None, &documents).unwrap();
        assert_eq!(snapshot.org_for_host("login.acme.com"), None);
        assert_eq!(snapshot.org_for_host("other.example"), Some(orgs[2]));
        let snapshot = SettingsSnapshot::from_documents(None, &documents[1..]).unwrap();
        assert_eq!(snapshot.org_for_host("login.acme.com"), Some(orgs[1]));
    }

    #[test]
    fn urls_are_stored_normalized() {
        let parsed = parse_global(&json!({
            "publicUrl": " https://app.example.com/ ",
            "issuer": "https://id.example.com/tenant/"
        }))
        .unwrap();
        assert_eq!(
            parsed.public_url.as_deref(),
            Some("https://app.example.com")
        );
        assert_eq!(
            parsed.issuer.as_deref(),
            Some("https://id.example.com/tenant")
        );
    }

    #[test]
    fn the_issuer_defaults_to_the_public_url() {
        let effective = parse_global(&json!({ "publicUrl": "https://id.example.com/" }))
            .unwrap()
            .to_effective();
        assert_eq!(effective.issuer.as_deref(), Some("https://id.example.com"));
        let effective = parse_global(&json!({
            "publicUrl": "https://app.example.com",
            "issuer": "https://id.example.com/api"
        }))
        .unwrap()
        .to_effective();
        assert_eq!(
            effective.issuer.as_deref(),
            Some("https://id.example.com/api")
        );
        assert_eq!(
            effective.auth.public_url.as_deref(),
            Some("https://app.example.com")
        );
    }

    #[test]
    fn organization_overrides_take_precedence_and_cannot_lengthen_tokens() {
        let org = Uuid::now_v7();
        let other = Uuid::now_v7();
        let snapshot = SettingsSnapshot::from_documents(
            Some(&json!({ "sessionTtlHours": 24, "tokens": { "accessTokenTtlSeconds": 600 } })),
            &[(
                org,
                json!({
                    "sessions": { "maxSeconds": 7200 },
                    "mfaChallengeTtlSeconds": 60,
                    "accessTokenTtlSeconds": 3600
                }),
            )],
        )
        .unwrap();
        let global = snapshot.global();
        assert_eq!(global.tokens.sessions.max, Duration::hours(24));
        let overridden = snapshot.for_org(org);
        assert_eq!(overridden.tokens.sessions.max, Duration::hours(2));
        assert_eq!(
            overridden.hardening.mfa_challenge_ttl,
            Duration::seconds(60)
        );
        assert_eq!(
            overridden.tokens.access_token_ttl,
            Duration::seconds(600),
            "an organization can shorten the token lifetime, never lengthen it"
        );
        // Everything not overridden follows the global settings.
        assert_eq!(overridden.hardening.lockout, global.hardening.lockout);
        // An organization without overrides gets the global settings.
        assert_eq!(
            snapshot.for_org(other).tokens.sessions.max,
            Duration::hours(24)
        );

        let shorter = SettingsSnapshot::from_documents(
            None,
            &[(org, json!({ "accessTokenTtlSeconds": 120 }))],
        )
        .unwrap();
        assert_eq!(
            shorter.for_org(org).tokens.access_token_ttl,
            Duration::seconds(120)
        );
    }

    #[test]
    fn organization_documents_are_validated() {
        assert!(parse_organization(&json!({})).is_ok());
        assert!(parse_organization(&json!({ "sessions": { "maxSeconds": 0 } })).is_err());
        assert!(parse_organization(&json!({ "mfaChallengeTtlSeconds": 5 })).is_err());
        assert!(parse_organization(&json!({ "accessTokenTtlSeconds": 7200 })).is_err());
    }

    #[test]
    fn a_stored_document_that_does_not_parse_is_an_error_not_defaults() {
        assert!(SettingsSnapshot::from_documents(Some(&json!({ "signup": 3 })), &[]).is_err());
    }

    // req: fapi2-sp-5.4.2-a
    // req: rfc7009-2-d, rfc7009-2-h, rfc7009-2-c
    #[test]
    fn the_issuer_every_endpoint_url_is_built_from_must_be_https() {
        for bad in [
            json!({ "issuer": "http://id.example.com" }),
            json!({ "publicUrl": "http://app.example.com" }),
            json!({ "issuer": "http://10.0.0.1:8080" }),
        ] {
            assert!(parse_global(&bad).is_err(), "{bad}");
        }
        for good in [
            json!({ "issuer": "https://id.example.com" }),
            json!({ "publicUrl": "http://app.example.com", "issuer": "https://id.example.com" }),
            json!({ "issuer": "http://127.0.0.1:8080" }),
            json!({ "issuer": "http://localhost:8080/tenant" }),
        ] {
            assert!(parse_global(&good).is_ok(), "{good}");
        }
        // The metadata document's endpoints are absolute URLs without a
        // fragment: an issuer with a query or fragment is refused.
        assert!(parse_global(&json!({ "issuer": "https://id.example.com/#x" })).is_err());
        for (url, secure) in [
            ("https://id.example.com", true),
            ("http://LOCALHOST:8080", true),
            ("http://127.8.0.1", true),
            ("http://[::1]:8080", true),
            ("http://127.example.com", false),
            ("http://localhost.example.com", false),
            ("http://[::2]", false),
            ("https://id@example.com", false),
            ("http://localhost:80@example.com", false),
            ("ftp://x", false),
        ] {
            assert_eq!(is_secure_issuer(url), secure, "{url}");
        }
    }

    #[test]
    fn dpop_exchange_and_oauth_limit_settings_are_validated() {
        let bad = parse_global(&json!({
            "dpop": { "signingAlgValues": ["ES256", "HS256", "none"], "nonceRotationSeconds": 1, "proofMaxAgeSeconds": 9999 },
            "tokenExchange": { "maxDelegationDepth": 0 },
            "oauthRateLimit": { "maxRequests": 0 }
        }));
        let message = bad.unwrap_err().to_string();
        for field in [
            "dpop.signingAlgValues[1]",
            "dpop.signingAlgValues[2]",
            "dpop.nonceRotationSeconds",
            "dpop.proofMaxAgeSeconds",
            "tokenExchange.maxDelegationDepth",
            "oauthRateLimit.maxRequests",
        ] {
            assert!(message.contains(field), "{field}: {message}");
        }
        assert!(parse_global(&json!({ "dpop": { "signingAlgValues": [] } })).is_err());

        let good = parse_global(&json!({
            "dpop": { "signingAlgValues": ["EdDSA"], "requireNonce": true },
            "tokenExchange": { "allowImpersonation": true, "acceptRefreshTokens": true }
        }))
        .unwrap()
        .to_effective();
        // Resources live in the registry (`/admin/resources`), no longer
        // in the settings: the old list is refused.
        assert!(
            parse_global(&json!({ "tokens": { "resources": ["https://mcp.example.com"] } }))
                .unwrap_err()
                .to_string()
                .contains("resources")
        );
        assert_eq!(
            good.tokens.dpop.algorithms,
            vec![hekatekey_resource::JwsAlgorithm::EdDsa]
        );
        assert!(good.tokens.dpop.require_nonce);
        assert!(good.tokens.exchange.allow_impersonation);
        assert!(good.tokens.exchange.accept_refresh_tokens);

        let org = Uuid::now_v7();
        let snapshot = SettingsSnapshot::from_documents(
            None,
            &[(
                org,
                json!({ "allowImpersonation": true, "tokenExchangeEnabled": false }),
            )],
        )
        .unwrap();
        assert!(!snapshot.global().tokens.exchange.allow_impersonation);
        assert!(snapshot.for_org(org).tokens.exchange.allow_impersonation);
        assert!(!snapshot.for_org(org).tokens.exchange.enabled);
    }

    #[test]
    fn documents_round_trip_as_camel_case_json() {
        let json = serde_json::to_value(GlobalSettings::default()).unwrap();
        assert!(json.get("sessionTtlHours").is_some());
        assert!(json["tokens"].get("accessTokenTtlSeconds").is_some());
        assert!(json["passwordPolicy"].get("minLength").is_some());
        let back: GlobalSettings = serde_json::from_value(json).unwrap();
        assert_eq!(back, GlobalSettings::default());
    }

    #[test]
    fn password_policy_settings_are_validated_and_applied() {
        let bad = parse_global(&json!({
            "passwordPolicy": {
                "minLength": 4,
                "minLengthWithoutMfa": 200,
                "maxLength": 32
            }
        }))
        .unwrap_err()
        .to_string();
        for field in [
            "passwordPolicy.minLength",
            "passwordPolicy.minLengthWithoutMfa",
            "passwordPolicy.maxLength",
        ] {
            assert!(bad.contains(field), "{field}: {bad}");
        }

        let good = parse_global(&json!({
            "passwordPolicy": {
                "minLength": 8,
                "minLengthWithoutMfa": 15,
                "maxLength": 128,
                "blockCommonPasswords": true,
                "hibpCheckEnabled": true
            }
        }))
        .unwrap()
        .to_effective();
        assert_eq!(good.password_policy.min_length, 8);
        assert_eq!(good.password_policy.min_length_without_mfa, Some(15));
        assert_eq!(good.password_policy.max_length, 128);
        assert!(good.password_policy.block_common_passwords);
        assert!(good.password_policy.hibp_check_enabled);
    }

    #[test]
    fn organization_signing_algorithms_are_validated_and_applied() {
        use hekatekey_identity::signing_key::SigningAlgorithm;

        let bad = parse_organization(&json!({
            "signingAlgorithm": "HS256",
            "responseSigningAlgorithm": "none"
        }))
        .unwrap_err()
        .to_string();
        assert!(bad.contains("signingAlgorithm"), "{bad}");
        assert!(bad.contains("responseSigningAlgorithm"), "{bad}");
        assert!(parse_organization(&json!({ "signingAlgorithm": "rs256" })).is_err());

        let rsa_org = Uuid::now_v7();
        let split_org = Uuid::now_v7();
        let resp_only_org = Uuid::now_v7();
        let default_org = Uuid::now_v7();
        let snapshot = SettingsSnapshot::from_documents(
            None,
            &[
                (rsa_org, json!({ "signingAlgorithm": "RS256" })),
                (
                    split_org,
                    json!({ "signingAlgorithm": "ES256", "responseSigningAlgorithm": "PS256" }),
                ),
                (
                    resp_only_org,
                    json!({ "responseSigningAlgorithm": "ES256" }),
                ),
            ],
        )
        .unwrap();

        // Global and other organizations keep ML-DSA-65.
        assert_eq!(
            snapshot.global().tokens.signing_algorithm,
            SigningAlgorithm::MlDsa65
        );
        assert_eq!(
            snapshot.for_org(default_org).tokens.signing_algorithm,
            SigningAlgorithm::MlDsa65
        );
        assert_eq!(
            snapshot
                .for_org(default_org)
                .tokens
                .response_signing_algorithm,
            SigningAlgorithm::MlDsa65
        );
        // Setting signingAlgorithm alone switches both access tokens and default responses.
        assert_eq!(
            snapshot.for_org(rsa_org).tokens.signing_algorithm,
            SigningAlgorithm::Rs256
        );
        assert_eq!(
            snapshot.for_org(rsa_org).tokens.response_signing_algorithm,
            SigningAlgorithm::Rs256
        );
        // Both can be chosen independently.
        assert_eq!(
            snapshot.for_org(split_org).tokens.signing_algorithm,
            SigningAlgorithm::Es256
        );
        assert_eq!(
            snapshot
                .for_org(split_org)
                .tokens
                .response_signing_algorithm,
            SigningAlgorithm::Ps256
        );
        // Setting only responseSigningAlgorithm keeps global access-token signing.
        assert_eq!(
            snapshot.for_org(resp_only_org).tokens.signing_algorithm,
            SigningAlgorithm::MlDsa65
        );
        assert_eq!(
            snapshot
                .for_org(resp_only_org)
                .tokens
                .response_signing_algorithm,
            SigningAlgorithm::Es256
        );
    }

    #[test]
    fn tokens_pqc_only_validation_and_fapi_incompatibility() {
        use hekatekey_identity::signing_key::SigningAlgorithm;

        // Default is false.
        assert!(!GlobalSettings::default().tokens.pqc_only);

        // Valid with default ML-DSA-65 or ML-DSA-87.
        let pqc_default = parse_global(&json!({ "tokens": { "pqcOnly": true } }))
            .unwrap()
            .to_effective();
        assert!(pqc_default.tokens.pqc_only);
        assert_eq!(
            pqc_default.tokens.signing_algorithm,
            SigningAlgorithm::MlDsa65
        );
        assert_eq!(
            pqc_default.tokens.dpop.algorithms,
            vec![
                hekatekey_resource::JwsAlgorithm::MlDsa65,
                hekatekey_resource::JwsAlgorithm::MlDsa87,
            ]
        );
        assert!(parse_global(&json!({
            "tokens": {
                "pqcOnly": true,
                "signingAlgorithm": "ML-DSA-87",
                "responseSigningAlgorithm": "ML-DSA-87"
            }
        }))
        .is_ok());

        // Rejects classical signing algorithms when pqcOnly is true.
        for bad_alg in ["ES256", "RS256", "PS256"] {
            let err = parse_global(&json!({
                "tokens": { "pqcOnly": true, "signingAlgorithm": bad_alg }
            }))
            .unwrap_err()
            .to_string();
            assert!(err.contains("tokens.signingAlgorithm"), "{bad_alg}: {err}");

            let err = parse_global(&json!({
                "tokens": { "pqcOnly": true, "responseSigningAlgorithm": bad_alg }
            }))
            .unwrap_err()
            .to_string();
            assert!(
                err.contains("tokens.responseSigningAlgorithm"),
                "{bad_alg}: {err}"
            );
        }

        // Rejects FAPI 2.0 + pqcOnly combination.
        let err = parse_global(&json!({
            "tokens": { "pqcOnly": true },
            "fapiProfile": "fapi2-security"
        }))
        .unwrap_err()
        .to_string();
        assert!(err.contains("tokens.pqcOnly"), "{err}");

        // Rejects DPoP config with zero PQC algorithms when pqcOnly is true.
        let err = parse_global(&json!({
            "tokens": { "pqcOnly": true },
            "dpop": { "signingAlgValues": ["ES256", "PS256"] }
        }))
        .unwrap_err()
        .to_string();
        assert!(err.contains("dpop.signingAlgValues"), "{err}");

        // Organization overrides cannot introduce classical signing or FAPI under global pqcOnly.
        let bad_org = parse_organization(&json!({
            "signingAlgorithm": "ES256",
            "responseSigningAlgorithm": "RS256",
            "fapiProfile": "fapi2-security"
        }))
        .unwrap();
        let err = bad_org
            .validate_against_global(&pqc_default)
            .unwrap_err()
            .to_string();
        assert!(err.contains("signingAlgorithm"), "{err}");
        assert!(err.contains("responseSigningAlgorithm"), "{err}");
        assert!(err.contains("fapiProfile"), "{err}");
    }
}
