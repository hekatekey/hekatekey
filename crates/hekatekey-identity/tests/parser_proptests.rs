//! Property-based fuzzing for untrusted-input parsers and security invariants
//! in `hekatekey-identity`.
//!
//! Proves zero panics across thousands of randomized and adversarial inputs for:
//! - Compact JWS / JWT & JWK parsing and RFC 7638 thumbprint computation (`jose`)
//! - SCIM 2.0 filter parsing, validation, and evaluation (`scim::filter`)
//! - SCIM 2.0 PATCH request parsing, path parsing, and application (`scim::patch`, `scim::path`)
//! - RFC 8693 token-exchange scope and audience narrowing invariants (`delegation`)

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use hekatekey_identity::client::{Scope, ScopeSet};
use hekatekey_identity::delegation::{
    is_absolute_uri_without_fragment, narrow_audience, narrow_scopes, DelegationChain,
    NarrowingError,
};
use hekatekey_identity::jose::{
    looks_like_jwe, parse_public_jwk, parse_public_jwk_set, CompactJws, JwsAlgorithm,
};
use hekatekey_identity::scim::filter::{parse as parse_scim_filter, parse_value_filter};
use hekatekey_identity::scim::patch::{
    apply as apply_scim_patch, parse_request as parse_scim_patch,
};
use hekatekey_identity::scim::path::{AttrPath, PatchPath};
use hekatekey_identity::scim::schema::ResourceKind;
use hekatekey_identity::scim::{GROUP_SCHEMA, PATCH_OP_SCHEMA, USER_SCHEMA};
use hekatekey_identity::token::{Audience, TokenSubjectKind};
use proptest::prelude::*;
use serde_json::{json, Map, Value};

// ── Strategies ───────────────────────────────────────────────────────────

/// Recursive arbitrary JSON value (bounded depth/width) for fuzzing JWK and SCIM PATCH parsers.
fn arb_json_value() -> impl Strategy<Value = Value> {
    let leaf = prop_oneof![
        Just(Value::Null),
        any::<bool>().prop_map(Value::Bool),
        any::<i64>().prop_map(|n| Value::Number(n.into())),
        ".{0,48}".prop_map(Value::String),
    ];
    leaf.prop_recursive(4, 32, 6, |inner| {
        prop_oneof![
            prop::collection::vec(inner.clone(), 0..6).prop_map(Value::Array),
            prop::collection::btree_map("[a-zA-Z0-9_.:-]{0,24}", inner, 0..6)
                .prop_map(|m| Value::Object(m.into_iter().collect())),
        ]
    })
}

/// Adversarial SCIM filter token stream combining operators, parens, brackets, quotes, and escapes.
fn arb_scim_filter_expr() -> impl Strategy<Value = String> {
    let token = prop_oneof![
        Just("(".to_string()),
        Just(")".to_string()),
        Just("[".to_string()),
        Just("]".to_string()),
        Just(" and ".to_string()),
        Just(" or ".to_string()),
        Just(" not ".to_string()),
        Just(" eq ".to_string()),
        Just(" ne ".to_string()),
        Just(" co ".to_string()),
        Just(" sw ".to_string()),
        Just(" ew ".to_string()),
        Just(" gt ".to_string()),
        Just(" ge ".to_string()),
        Just(" lt ".to_string()),
        Just(" le ".to_string()),
        Just(" pr ".to_string()),
        Just("userName".to_string()),
        Just("emails".to_string()),
        Just("name.givenName".to_string()),
        Just("active".to_string()),
        Just("true".to_string()),
        Just("false".to_string()),
        Just("null".to_string()),
        Just("42".to_string()),
        Just("\"work\"".to_string()),
        Just("\"unterminated\\".to_string()),
        Just("\"escaped\\\"quote\"".to_string()),
        Just("urn:ietf:params:scim:schemas:extension:enterprise:2.0:User:department".to_string()),
        "[^\\x00]{0,12}",
    ];
    prop::collection::vec(token, 0..48).prop_map(|parts| parts.concat())
}

const SCOPE_UNIVERSE: &[&str] = &[
    "read",
    "write",
    "admin",
    "invoices:read",
    "invoices:write",
    "users.list",
    "users.delete",
    "mcp:tools",
    "billing-v2",
    "audit_log",
];

fn arb_scope_set() -> impl Strategy<Value = ScopeSet> {
    prop::collection::vec(0usize..SCOPE_UNIVERSE.len(), 0..=SCOPE_UNIVERSE.len()).prop_map(|idxs| {
        let mut set = ScopeSet::empty();
        for idx in idxs {
            if let Ok(scope) = Scope::parse(SCOPE_UNIVERSE[idx]) {
                set.insert(scope);
            }
        }
        set
    })
}

const RESOURCE_UNIVERSE: &[&str] = &[
    "https://api.example.com/v1",
    "https://mcp.example.com/mcp",
    "https://docs.example.com/api",
    "https://billing.example.com",
    "https://evil.example.net/steal",
];

fn arb_resource_list() -> impl Strategy<Value = Vec<String>> {
    prop::collection::vec(0usize..RESOURCE_UNIVERSE.len(), 0..=5).prop_map(|idxs| {
        idxs.into_iter()
            .map(|i| RESOURCE_UNIVERSE[i].to_string())
            .collect()
    })
}

// ── 1. JOSE / JWT / JWK Parser Fuzzing ──────────────────────────────────

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    #[test]
    fn compact_jws_parse_never_panics_on_arbitrary_strings(input in "\\PC{0,512}") {
        let _ = looks_like_jwe(&input);
        let _ = JwsAlgorithm::parse(&input);
        if let Ok(jws) = CompactJws::parse(&input) {
            let _ = jws.algorithm();
            let _ = jws.claims();
            let _ = jws.unverified_claims();
        }
    }

    #[test]
    fn compact_jws_parse_never_panics_on_structured_dot_segments(
        hdr_bytes in prop::collection::vec(any::<u8>(), 0..256),
        payload_bytes in prop::collection::vec(any::<u8>(), 0..256),
        sig_bytes in prop::collection::vec(any::<u8>(), 0..128),
        extra_dots in 0usize..4,
    ) {
        let mut token = format!(
            "{}.{}.{}",
            URL_SAFE_NO_PAD.encode(&hdr_bytes),
            URL_SAFE_NO_PAD.encode(&payload_bytes),
            URL_SAFE_NO_PAD.encode(&sig_bytes),
        );
        for _ in 0..extra_dots {
            token.push_str(".extra");
        }
        let _ = looks_like_jwe(&token);
        if let Ok(jws) = CompactJws::parse(&token) {
            // If parsing succeeded, header must never accept `alg: none` as a valid algorithm.
            if jws.header.alg.eq_ignore_ascii_case("none") {
                prop_assert!(jws.algorithm().is_none());
            }
            let _ = jws.claims();
        }
    }

    #[test]
    fn compact_jws_with_arbitrary_json_header_and_payload_never_panics(
        header in arb_json_value(),
        payload in arb_json_value(),
        sig in prop::collection::vec(any::<u8>(), 0..96),
    ) {
        let hdr_json = serde_json::to_vec(&header).unwrap_or_default();
        let pay_json = serde_json::to_vec(&payload).unwrap_or_default();
        let token = format!(
            "{}.{}.{}",
            URL_SAFE_NO_PAD.encode(&hdr_json),
            URL_SAFE_NO_PAD.encode(&pay_json),
            URL_SAFE_NO_PAD.encode(&sig),
        );
        if let Ok(jws) = CompactJws::parse(&token) {
            let _ = jws.algorithm();
            let _ = jws.claims();
            let _ = jws.unverified_claims();
        }
    }

    #[test]
    fn jwk_parsing_and_thumbprint_never_panic_and_reject_private_keys(
        val in arb_json_value(),
        private_member in prop::sample::select(vec!["d", "p", "q", "dp", "dq", "qi", "oth", "k", "priv"]),
    ) {
        let _ = parse_public_jwk(&val);
        let _ = parse_public_jwk_set(&val);

        if let Ok(jwk) = parse_public_jwk(&val) {
            if let Some(tp) = jwk.thumbprint() {
                // RFC 7638 SHA-256 thumbprint is always 43 unpadded base64url chars and deterministic.
                prop_assert_eq!(tp.len(), 43);
                let second = jwk.thumbprint();
                prop_assert_eq!(second.as_deref(), Some(tp.as_str()));
            }
        }

        // Injecting ANY private/symmetric member into an object must ALWAYS fail parse_public_jwk.
        let mut obj = Map::new();
        obj.insert("kty".to_string(), Value::String("EC".to_string()));
        obj.insert("crv".to_string(), Value::String("P-256".to_string()));
        obj.insert("x".to_string(), Value::String(URL_SAFE_NO_PAD.encode([1u8; 32])));
        obj.insert("y".to_string(), Value::String(URL_SAFE_NO_PAD.encode([2u8; 32])));
        obj.insert(private_member.to_string(), Value::String("secret".to_string()));
        prop_assert!(parse_public_jwk(&Value::Object(obj)).is_err());
    }
}

// ── 2. SCIM 2.0 Filter Parser Fuzzing ───────────────────────────────────

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    #[test]
    fn scim_filter_parse_never_panics_on_arbitrary_strings(input in "\\PC{0,300}") {
        let sample_user = json!({
            "schemas": [USER_SCHEMA],
            "id": "u-1",
            "userName": "ada@example.com",
            "active": true,
            "name": { "givenName": "Ada", "familyName": "Lovelace" },
            "emails": [{ "value": "ada@example.com", "type": "work", "primary": true }]
        });
        if let Ok(filter) = parse_scim_filter(&input) {
            let _ = filter.validate(&[ResourceKind::User, ResourceKind::Group]);
            let _ = filter.matches(ResourceKind::User, &sample_user);
            // Display -> re-parse must also never panic.
            let rendered = filter.to_string();
            let _ = parse_scim_filter(&rendered);
        }
        let _ = parse_value_filter(&input);
    }

    #[test]
    fn scim_filter_parse_never_panics_on_adversarial_grammar_streams(expr in arb_scim_filter_expr()) {
        let sample_user = json!({
            "schemas": [USER_SCHEMA],
            "id": "u-1",
            "userName": "ada@example.com",
            "active": true,
            "emails": [{ "value": "ada@example.com", "type": "work" }]
        });
        if let Ok(filter) = parse_scim_filter(&expr) {
            let _ = filter.validate(&[ResourceKind::User]);
            let _ = filter.matches(ResourceKind::User, &sample_user);
            let rendered = filter.to_string();
            // Any validly parsed filter must round-trip cleanly without panicking.
            let reparsed = parse_scim_filter(&rendered);
            prop_assert!(reparsed.is_ok(), "failed to reparse rendered filter: {rendered:?}");
        }
        let _ = parse_value_filter(&expr);
    }
}

// ── 3. SCIM 2.0 PATCH Parser & Applier Fuzzing ──────────────────────────

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    #[test]
    fn scim_path_parsers_never_panic_on_arbitrary_strings(input in "\\PC{0,256}") {
        let _ = AttrPath::parse(&input);
        let _ = PatchPath::parse(&input);
    }

    #[test]
    fn scim_patch_parse_and_apply_never_panic_on_arbitrary_json(body in arb_json_value()) {
        if let Ok(ops) = parse_scim_patch(&body) {
            let mut user = json!({
                "schemas": [USER_SCHEMA],
                "id": "u-1",
                "userName": "ada@example.com",
                "active": true,
                "emails": [{ "value": "ada@example.com", "type": "work", "primary": true }]
            });
            let _ = apply_scim_patch(ResourceKind::User, &mut user, &ops);
        }
    }

    #[test]
    fn scim_patch_structured_operations_never_panic(
        op in prop_oneof![
            Just("add"), Just("replace"), Just("remove"),
            Just("ADD"), Just("Replace"), Just("invalid"),
        ],
        path in prop_oneof![
            Just(Value::Null),
            Just(Value::String("userName".to_string())),
            Just(Value::String("active".to_string())),
            Just(Value::String("name.givenName".to_string())),
            Just(Value::String("emails[type eq \"work\"].value".to_string())),
            Just(Value::String("members[value eq \"u-1\"]".to_string())),
            "\\PC{0,64}".prop_map(Value::String),
        ],
        value in arb_json_value(),
        is_group in any::<bool>(),
    ) {
        let body = json!({
            "schemas": [PATCH_OP_SCHEMA],
            "Operations": [{
                "op": op,
                "path": path,
                "value": value,
            }]
        });
        if let Ok(ops) = parse_scim_patch(&body) {
            let (kind, mut doc) = if is_group {
                (
                    ResourceKind::Group,
                    json!({
                        "schemas": [GROUP_SCHEMA],
                        "id": "g-1",
                        "displayName": "Engineering",
                        "members": [{ "value": "u-1", "display": "Ada" }]
                    }),
                )
            } else {
                (
                    ResourceKind::User,
                    json!({
                        "schemas": [USER_SCHEMA],
                        "id": "u-1",
                        "userName": "ada@example.com",
                        "active": true,
                        "name": { "givenName": "Ada" },
                        "emails": [{ "value": "ada@example.com", "type": "work", "primary": true }]
                    }),
                )
            };
            let _ = apply_scim_patch(kind, &mut doc, &ops);
        }
    }
}

// ── 4. RFC 8693 Delegation Narrowing Invariants ─────────────────────────

proptest! {
    #![proptest_config(ProptestConfig::with_cases(1024))]

    #[test]
    fn delegation_narrow_scopes_never_widens_past_subject_or_ceilings(
        requested in proptest::option::of(arb_scope_set()),
        subject in arb_scope_set(),
        ceilings in prop::collection::vec(arb_scope_set(), 0..=4),
    ) {
        let ceiling_refs: Vec<&ScopeSet> = ceilings.iter().collect();
        let outcome = narrow_scopes(requested.as_ref(), &subject, &ceiling_refs);

        match (&requested, &outcome) {
            (_, Ok(granted)) => {
                // Core RFC 8693 / least-privilege invariant: granted scopes MUST ALWAYS
                // be a subset of the parent subject token's scopes AND every actor ceiling.
                prop_assert!(
                    granted.is_subset_of(&subject),
                    "granted {granted:?} widened past subject {subject:?}"
                );
                for ceiling in &ceilings {
                    prop_assert!(
                        granted.is_subset_of(ceiling),
                        "granted {granted:?} exceeded actor ceiling {ceiling:?}"
                    );
                }
                if let Some(req) = &requested {
                    prop_assert_eq!(granted, req);
                }
            }
            (Some(req), Err(NarrowingError::ScopeWidened)) => {
                prop_assert!(!req.is_subset_of(&subject));
            }
            (Some(req), Err(NarrowingError::ScopeOverActorCeiling)) => {
                prop_assert!(req.is_subset_of(&subject));
                prop_assert!(ceilings.iter().any(|c| !req.is_subset_of(c)));
            }
            (None, Err(e)) => {
                prop_assert!(false, "default (None) scope narrowing must never error, got {e:?}");
            }
            (_, Err(other)) => {
                prop_assert!(false, "unexpected error from narrow_scopes: {other:?}");
            }
        }
    }

    #[test]
    fn delegation_narrow_audience_never_widens_or_admits_unregistered_targets(
        requested in arb_resource_list(),
        subject_resources in prop::collection::vec(0usize..RESOURCE_UNIVERSE.len(), 1..=3),
        subject_is_default in any::<bool>(),
        registered_idxs in prop::collection::vec(0usize..4, 0..=4),
    ) {
        let default_aud = "https://id.example.com";
        let registered: Vec<String> = registered_idxs
            .into_iter()
            .map(|i| RESOURCE_UNIVERSE[i].to_string())
            .collect();
        let subject_list: Vec<String> = if subject_is_default {
            vec![default_aud.to_string()]
        } else {
            subject_resources
                .into_iter()
                .map(|i| RESOURCE_UNIVERSE[i].to_string())
                .collect()
        };
        let subject = if subject_list.len() == 1 {
            Audience::One(subject_list[0].clone())
        } else {
            Audience::Many(subject_list.clone())
        };

        if let Ok(out) = narrow_audience(&requested, &subject, default_aud, &registered) {
            if !requested.is_empty() {
                // Every returned audience must be known (registered or default) and unique.
                let mut seen = std::collections::BTreeSet::new();
                for aud in &out {
                    prop_assert!(seen.insert(aud.clone()), "duplicate audience {aud}");
                    prop_assert!(
                        aud == default_aud || registered.contains(aud),
                        "unregistered target {aud} admitted"
                    );
                    if !subject_is_default {
                        prop_assert!(
                            subject_list.contains(aud),
                            "audience {aud} widened outside subject {subject_list:?}"
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn delegation_chain_depth_and_uri_check_invariants(
        actors in prop::collection::vec("[a-z0-9_-]{1,16}", 1..=10),
        candidate_uri in "\\PC{0,128}",
    ) {
        let mut chain: Option<DelegationChain> = None;
        for (i, actor) in actors.iter().enumerate() {
            let next = DelegationChain::extend(
                actor,
                TokenSubjectKind::Agent,
                chain.as_ref().map(|c| &c.act),
            );
            prop_assert_eq!(next.depth(), i + 1);
            prop_assert_eq!(&next.current().sub, actor);
            prop_assert_eq!(next.history().len(), i);
            chain = Some(next);
        }

        // Fragments and whitespace are never valid RFC 8707 resource URIs.
        if is_absolute_uri_without_fragment(&candidate_uri) {
            prop_assert!(!candidate_uri.contains('#'));
            prop_assert!(!candidate_uri.chars().any(char::is_whitespace));
            prop_assert!(candidate_uri.contains(':'));
        }
    }
}
