//! Extra authorization parameters, as Keycloak keeps them
//! (`AuthzEndpointRequestParser.extractAdditionalReqParams`) at the
//! defaults: five parameters, a name and a value of at most 2000
//! characters, a blank value ignored, and control characters stripped.
//! The browser authorize path drops anything past the limit. PAR rejects
//! it, because its parser is fail-fast: a sixth parameter, a long name, or
//! a long sanitized value is `invalid_request`. The limits are not
//! deployment settings.
//!
//! Known protocol parameters are not stored. `display` is one of them, so
//! it is not also `client_request_param_display`.

use std::collections::BTreeMap;
use std::sync::LazyLock;

use regex::Regex;

use super::super::params::Params;

const MAX_NUMBER: usize = 5;
const MAX_LEN: usize = 2000;

/// `AuthzEndpointRequestParser.KNOWN_REQ_PARAMS`.
const KNOWN: &[&str] = &[
    "client_id",
    "response_type",
    "response_mode",
    "redirect_uri",
    "state",
    "scope",
    "resource",
    "login_hint",
    "prompt",
    "kc_idp_hint",
    "kc_action",
    "nonce",
    "max_age",
    "display",
    "ui_locales",
    "claims_locales",
    "id_token_hint",
    "idp_hint",
    "organization",
    "authorization_details",
    "request",
    "request_uri",
    "claims",
    "acr_values",
    "code_challenge",
    "code_challenge_method",
    "dpop_jkt",
    "client_assertion_type",
    "client_assertion",
    "client_secret",
];

static ANSI: LazyLock<Regex> =
    LazyLock::new(|| Regex::new("\u{001B}\\[([0-9;]*)[a-zA-Z]").expect("ansi"));
static ANSI_ENCODED: LazyLock<Regex> =
    LazyLock::new(|| Regex::new("(?i)%1B\\[([0-9;]*)[a-zA-Z]").expect("ansi encoded"));
static ENCODED_CONTROL: LazyLock<Regex> =
    LazyLock::new(|| Regex::new("(?i)%0[0-9A-F]|(?i)%1[0-9A-F]|(?i)%7F").expect("encoded control"));
static LITERAL_CONTROL: LazyLock<Regex> =
    LazyLock::new(|| Regex::new("[\u{0000}-\u{001F}\u{007F}]+").expect("literal control"));
static SGR: LazyLock<Regex> = LazyLock::new(|| Regex::new("\\[([0-9;]*)m").expect("sgr"));

/// Parameters to keep, in the order they were sent. A repeated name replaces
/// its value and does not take another slot. Past the limit, the parameter
/// is dropped.
pub(super) fn kept_additional_params(params: &Params) -> BTreeMap<String, String> {
    match collect_additional_params(params, false) {
        Ok(kept) => kept,
        Err(_) => unreachable!("the authorize path drops a parameter instead of rejecting it"),
    }
}

/// PAR's parser (`ParEndpointRequestParserProcessor`, `forceFailFast`).
/// The same limits, but an excess or oversized parameter is
/// `invalid_request` with Keycloak's message.
pub(super) fn require_additional_params(
    params: &Params,
) -> Result<BTreeMap<String, String>, String> {
    collect_additional_params(params, true)
}

fn collect_additional_params(
    params: &Params,
    fail_fast: bool,
) -> Result<BTreeMap<String, String>, String> {
    let mut kept: Vec<(String, String)> = Vec::new();
    for (name, value) in params.pairs() {
        if KNOWN.contains(&name.as_str()) || java_blank(value) {
            continue;
        }
        let replacing = kept.iter().position(|(stored, _)| stored == name);
        if replacing.is_none() && kept.len() >= MAX_NUMBER {
            if fail_fast {
                return Err(format!(
                    "The maximum number of allowed parameters ({MAX_NUMBER}) is exceeded."
                ));
            }
            continue;
        }
        let name_len = name.chars().count();
        if name_len > MAX_LEN {
            if fail_fast {
                return Err(format!(
                    "The OIDC additional parameter name is longer ({name_len}) than allowed ({MAX_LEN})."
                ));
            }
            continue;
        }
        let sanitized = remove_control_characters(value);
        let value_len = sanitized.chars().count();
        if value_len > MAX_LEN {
            if fail_fast {
                return Err(format!(
                    "The OIDC additional parameter '{name}'s size is longer ({value_len}) than allowed ({MAX_LEN})."
                ));
            }
            continue;
        }
        if let Some(index) = replacing {
            kept[index].1 = sanitized;
        } else {
            kept.push((name.clone(), sanitized));
        }
    }
    Ok(kept.into_iter().collect())
}

/// `StringUtil.removeControlCharacters`. `%20` and `%2F` stay encoded.
fn remove_control_characters(value: &str) -> String {
    if value.is_empty() {
        return String::new();
    }
    let value = ANSI.replace_all(value, "");
    let value = ANSI_ENCODED.replace_all(&value, "");
    let value = ENCODED_CONTROL.replace_all(&value, "");
    let value = LITERAL_CONTROL.replace_all(&value, "");
    SGR.replace_all(&value, "").into_owned()
}

/// Java `String.trim`: leading and trailing code points at or below U+0020.
fn java_blank(value: &str) -> bool {
    value.trim_matches(|c: char| (c as u32) <= 0x20).is_empty()
}

#[cfg(test)]
mod tests {
    use super::*;

    use super::super::super::params::Params;

    #[test]
    fn control_characters_match_keycloak() {
        assert_eq!(
            remove_control_characters("%1B[31mTHIS_IS_RED%1B[0m"),
            "THIS_IS_RED"
        );
        assert_eq!(
            remove_control_characters(
                "fake_client%0D%0A%1b[32m[FORGED+INFO]+User+admin+logged+in+successfully%1b[0m"
            ),
            "fake_client[FORGED+INFO]+User+admin+logged+in+successfully"
        );
        assert_eq!(
            remove_control_characters("fake_client\r\n\u{001b}[32m[FORGED INFO]\u{001b}[0m"),
            "fake_client[FORGED INFO]"
        );
        assert_eq!(remove_control_characters("te\u{0001}st"), "test");
        assert_eq!(remove_control_characters("te\u{007F}st"), "test");
        assert_eq!(remove_control_characters(""), "");
        assert_eq!(remove_control_characters("normal text"), "normal text");
        assert_eq!(remove_control_characters("foo%20bar"), "foo%20bar");
        assert_eq!(remove_control_characters("foo%2Fbar"), "foo%2Fbar");
        assert_eq!(remove_control_characters("test%2092"), "test%2092");
        assert_eq!(remove_control_characters("pre[31m post"), "pre post");
    }

    #[test]
    fn five_are_kept_and_known_or_blank_values_are_not() {
        let long = "n".repeat(2001);
        let mut pairs = vec![(long.clone(), "no".to_string())];
        for (name, value) in [
            ("custom", "hel\u{0001}lo"),
            ("display", "page"),
            ("state", "st"),
            ("blank", "   "),
            ("empty", ""),
            ("one", "1"),
            ("two", "2"),
            ("three", "3"),
            ("four", "4"),
            ("five", "5"),
            ("six", "6"),
        ] {
            pairs.push((name.to_string(), value.to_string()));
        }
        let kept = kept_additional_params(&Params::from_pairs(pairs));
        assert_eq!(kept.get("custom").map(String::as_str), Some("hello"));
        assert_eq!(kept.get("one").map(String::as_str), Some("1"));
        assert_eq!(kept.get("four").map(String::as_str), Some("4"));
        assert_eq!(kept.len(), 5);
        assert!(!kept.contains_key("five"));
        assert!(!kept.contains_key("six"));
        assert!(!kept.contains_key("display"));
        assert!(!kept.contains_key("state"));
        assert!(!kept.contains_key("blank"));
        assert!(!kept.contains_key("empty"));
        assert!(!kept.contains_key(&long));
    }

    #[test]
    fn par_rejects_the_sixth_and_an_oversized_name_or_value() {
        let six: Vec<(String, String)> =
            (1..=6).map(|n| (format!("p{n}"), n.to_string())).collect();
        let rejected = require_additional_params(&Params::from_pairs(six)).unwrap_err();
        assert_eq!(
            rejected,
            "The maximum number of allowed parameters (5) is exceeded."
        );

        let long_name = "n".repeat(2001);
        let rejected =
            require_additional_params(&Params::from_pairs(vec![(long_name, "x".into())]))
                .unwrap_err();
        assert_eq!(
            rejected,
            "The OIDC additional parameter name is longer (2001) than allowed (2000)."
        );

        let rejected =
            require_additional_params(&Params::from_pairs(vec![("big".into(), "v".repeat(2001))]))
                .unwrap_err();
        assert_eq!(
            rejected,
            "The OIDC additional parameter 'big's size is longer (2001) than allowed (2000)."
        );
    }
}
