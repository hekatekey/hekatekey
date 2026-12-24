use super::*;

// req: rfc6749-4.1.2.1-d, rfc6749-4.1.2.1-f, oauth-2.1-4.1.2.1-j, rfc6749-5.2-e, rfc6749-5.2-g, oauth-2.1-3.2.4-d
#[test]
fn error_descriptions_are_restricted_to_the_allowed_characters() {
    let cleaned = sanitize_description("bad \"quote\" \\ back\u{e9}\n\ttab");
    assert!(cleaned
        .chars()
        .all(|c| matches!(c as u32, 0x20..=0x21 | 0x23..=0x5B | 0x5D..=0x7E)));
    assert_eq!(cleaned, "bad quote  backtab");
    for code in [
        "invalid_request",
        "unauthorized_client",
        "access_denied",
        "unsupported_response_type",
        "invalid_scope",
        "server_error",
        "login_required",
        "invalid_target",
    ] {
        assert_eq!(sanitize_description(code), code);
    }
}

#[test]
fn scope_tokens_follow_rfc_6749_grammar() {
    assert!(is_scope_token("openid"));
    assert!(is_scope_token("reports:read"));
    assert!(!is_scope_token("a\"b"));
    assert!(!is_scope_token("a\\b"));
    assert!(!is_scope_token("é"));
    assert!(!is_scope_token(""));
}
