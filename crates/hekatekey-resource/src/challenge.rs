//! `WWW-Authenticate` challenges for the `Bearer` (RFC 6750 §3) and `DPoP`
//! (RFC 9449 §7.1) schemes, with the `resource_metadata` parameter of RFC
//! 9728 §5.1 and the step-up parameters of RFC 9470 §3.
//!
//! Every value is reduced to the characters its grammar allows before it is
//! written — RFC 6750 §3 restricts `error_description` to
//! `%x20-21 / %x23-5B / %x5D-7E`, `scope` tokens and `error_uri` to
//! `%x21 / %x23-5B / %x5D-7E` — so nothing a caller passes in can break out of
//! a quoted string or inject another parameter. Every attribute appears at
//! most once by construction (one field each), and a challenge always has
//! at least one auth-param (the realm).

/// The two authentication schemes a hekatekey resource speaks.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum AuthScheme {
    Bearer,
    Dpop,
}

impl AuthScheme {
    pub fn as_str(self) -> &'static str {
        match self {
            AuthScheme::Bearer => "Bearer",
            AuthScheme::Dpop => "DPoP",
        }
    }
}

/// The error codes a protected resource answers with.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ErrorCode {
    /// RFC 6750 §3.1 — malformed request, several token methods at once.
    InvalidRequest,
    /// RFC 6750 §3.1 — expired, revoked, malformed or otherwise invalid.
    InvalidToken,
    /// RFC 6750 §3.1 — the token lacks the scope the request needs.
    InsufficientScope,
    /// RFC 9449 §7.1 — the DPoP proof is invalid.
    InvalidDpopProof,
    /// RFC 9449 §9 — retry with the nonce in `DPoP-Nonce`.
    UseDpopNonce,
    /// RFC 9470 §3 — the authentication behind the token is not enough.
    InsufficientUserAuthentication,
}

impl ErrorCode {
    pub fn as_str(self) -> &'static str {
        match self {
            ErrorCode::InvalidRequest => "invalid_request",
            ErrorCode::InvalidToken => "invalid_token",
            ErrorCode::InsufficientScope => "insufficient_scope",
            ErrorCode::InvalidDpopProof => "invalid_dpop_proof",
            ErrorCode::UseDpopNonce => "use_dpop_nonce",
            ErrorCode::InsufficientUserAuthentication => "insufficient_user_authentication",
        }
    }

    /// The HTTP status RFC 6750 §3.1 / RFC 9449 / RFC 9470 recommend.
    pub fn status(self) -> u16 {
        match self {
            ErrorCode::InvalidRequest => 400,
            ErrorCode::InsufficientScope => 403,
            _ => 401,
        }
    }
}

/// One challenge.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Challenge {
    pub scheme: AuthScheme,
    pub realm: String,
    pub error: Option<ErrorCode>,
    pub error_description: Option<String>,
    pub error_uri: Option<String>,
    /// Scopes needed (the whole set for the operation, per the MCP scope
    /// challenge rules).
    pub scope: Vec<String>,
    /// RFC 9728 §5.1: the URL of this resource's metadata document.
    pub resource_metadata: Option<String>,
    /// RFC 9449 §7.1: acceptable DPoP algorithms (DPoP scheme only).
    pub algs: Vec<String>,
    /// RFC 9470 §3.
    pub acr_values: Vec<String>,
    /// RFC 9470 §3, seconds.
    pub max_age: Option<u64>,
}

/// `%x21 / %x23-5B / %x5D-7E`: visible ASCII but `"` and `\`.
fn token_char(c: char) -> bool {
    matches!(c, '\x21' | '\x23'..='\x5B' | '\x5D'..='\x7E')
}

/// `%x20-21 / %x23-5B / %x5D-7E`: the same plus space.
fn description_char(c: char) -> bool {
    c == ' ' || token_char(c)
}

fn filtered(value: &str, allowed: fn(char) -> bool) -> String {
    value.chars().filter(|c| allowed(*c)).collect()
}

/// Space-separated tokens, each reduced to [`token_char`]s; empty ones and
/// duplicates dropped.
fn token_list(values: &[String]) -> String {
    let mut out: Vec<String> = Vec::new();
    for value in values {
        for part in value.split(' ') {
            let token = filtered(part, token_char);
            if !token.is_empty() && !out.contains(&token) {
                out.push(token);
            }
        }
    }
    out.join(" ")
}

impl Challenge {
    pub fn new(scheme: AuthScheme, realm: impl Into<String>) -> Self {
        Challenge {
            scheme,
            realm: realm.into(),
            error: None,
            error_description: None,
            error_uri: None,
            scope: Vec::new(),
            resource_metadata: None,
            algs: Vec::new(),
            acr_values: Vec::new(),
            max_age: None,
        }
    }

    pub fn error(mut self, error: ErrorCode, description: impl Into<String>) -> Self {
        self.error = Some(error);
        self.error_description = Some(description.into());
        self
    }

    pub fn scope<S: AsRef<str>>(mut self, scopes: &[S]) -> Self {
        self.scope = scopes.iter().map(|s| s.as_ref().to_string()).collect();
        self
    }

    pub fn resource_metadata(mut self, url: impl Into<String>) -> Self {
        self.resource_metadata = Some(url.into());
        self
    }

    pub fn algs<S: AsRef<str>>(mut self, algs: &[S]) -> Self {
        self.algs = algs.iter().map(|s| s.as_ref().to_string()).collect();
        self
    }

    /// RFC 9470 §3: ask for re-authentication meeting `acr_values` and/or
    /// no older than `max_age` seconds.
    pub fn step_up<S: AsRef<str>>(mut self, acr_values: &[S], max_age: Option<u64>) -> Self {
        self.acr_values = acr_values.iter().map(|s| s.as_ref().to_string()).collect();
        self.max_age = max_age;
        self
    }

    /// The header value, e.g.
    /// `Bearer realm="api", error="invalid_token", error_description="..."`.
    pub fn to_header_value(&self) -> String {
        let mut params: Vec<String> = Vec::new();
        let realm = filtered(&self.realm, description_char);
        params.push(format!(
            "realm=\"{}\"",
            if realm.is_empty() {
                "hekatekey"
            } else {
                &realm
            }
        ));
        if let Some(error) = self.error {
            params.push(format!("error=\"{}\"", error.as_str()));
            if let Some(description) = &self.error_description {
                let description = filtered(description, description_char);
                if !description.is_empty() {
                    params.push(format!("error_description=\"{description}\""));
                }
            }
            if let Some(uri) = &self.error_uri {
                let uri = filtered(uri, token_char);
                if !uri.is_empty() {
                    params.push(format!("error_uri=\"{uri}\""));
                }
            }
        }
        let scope = token_list(&self.scope);
        if !scope.is_empty() {
            params.push(format!("scope=\"{scope}\""));
        }
        if let Some(url) = &self.resource_metadata {
            let url = filtered(url, token_char);
            if !url.is_empty() {
                params.push(format!("resource_metadata=\"{url}\""));
            }
        }
        if self.scheme == AuthScheme::Dpop {
            let algs = token_list(&self.algs);
            if !algs.is_empty() {
                params.push(format!("algs=\"{algs}\""));
            }
        }
        let acr = token_list(&self.acr_values);
        if !acr.is_empty() {
            params.push(format!("acr_values=\"{acr}\""));
        }
        if let Some(max_age) = self.max_age {
            params.push(format!("max_age=\"{max_age}\""));
        }
        format!("{} {}", self.scheme.as_str(), params.join(", "))
    }
}

/// Parse a challenge back into `(scheme, [(name, value)])`, for tests and
/// for clients: one challenge per call, quoted values unescaped.
pub fn parse_challenge(value: &str) -> Option<(String, Vec<(String, String)>)> {
    let (scheme, rest) = value.trim().split_once(' ')?;
    let mut params = Vec::new();
    let mut chars = rest.trim().chars().peekable();
    loop {
        while chars.peek().is_some_and(|c| *c == ' ' || *c == ',') {
            chars.next();
        }
        let name: String = std::iter::from_fn(|| chars.next_if(|c| *c != '=')).collect();
        if name.is_empty() {
            break;
        }
        chars.next()?; // '='
        let mut value = String::new();
        if chars.peek() == Some(&'"') {
            chars.next();
            while let Some(c) = chars.next() {
                match c {
                    '\\' => value.push(chars.next()?),
                    '"' => break,
                    c => value.push(c),
                }
            }
        } else {
            value = std::iter::from_fn(|| chars.next_if(|c| *c != ',')).collect();
        }
        params.push((name.trim().to_string(), value));
    }
    Some((scheme.to_string(), params))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn params(challenge: &Challenge) -> Vec<(String, String)> {
        parse_challenge(&challenge.to_header_value()).unwrap().1
    }

    // req: rfc6750-3-c, rfc6750-3-d, rfc6750-3-e
    #[test]
    fn a_bare_challenge_names_the_scheme_and_a_realm() {
        let challenge = Challenge::new(AuthScheme::Bearer, "api");
        assert_eq!(challenge.to_header_value(), r#"Bearer realm="api""#);
        let dpop = Challenge::new(AuthScheme::Dpop, "api").algs(&["ES256", "EdDSA"]);
        assert_eq!(
            dpop.to_header_value(),
            r#"DPoP realm="api", algs="ES256 EdDSA""#
        );
    }

    // req: rfc6750-3-f, rfc6750-3-h, rfc6750-3-k, rfc6750-3-g, rfc6750-3-j
    #[test]
    fn every_attribute_appears_at_most_once() {
        let challenge = Challenge::new(AuthScheme::Bearer, "api")
            .error(ErrorCode::InsufficientScope, "needs more")
            .scope(&["a b", "b", "c"])
            .resource_metadata("https://api.example.com/.well-known/oauth-protected-resource");
        let mut challenge = challenge;
        challenge.error_uri = Some("https://docs.example.com/errors#scope".to_string());
        let params = params(&challenge);
        let names: Vec<&str> = params.iter().map(|(n, _)| n.as_str()).collect();
        assert_eq!(
            names,
            vec![
                "realm",
                "error",
                "error_description",
                "error_uri",
                "scope",
                "resource_metadata"
            ]
        );
        assert_eq!(params[4].1, "a b c", "duplicates collapse");
    }

    // req: rfc6750-3-l, rfc6750-3-m, rfc6750-3-n
    #[test]
    fn values_are_reduced_to_their_grammar() {
        let challenge = Challenge::new(AuthScheme::Bearer, "a\"pi\\")
            .error(
                ErrorCode::InvalidToken,
                "bad \"token\" \\ with\nnewline and é",
            )
            .scope(&["ok:scope", "bad\"scope", "ünicode"]);
        let mut challenge = challenge;
        challenge.error_uri = Some("https://x.example/\"<a b>".to_string());
        let value = challenge.to_header_value();
        assert!(!value.contains('\n'));
        assert!(value.is_ascii());
        let params = params(&challenge);
        let get = |name: &str| params.iter().find(|(n, _)| n == name).unwrap().1.clone();
        assert_eq!(get("realm"), "api");
        assert_eq!(get("error_description"), "bad token  withnewline and ");
        assert_eq!(get("scope"), "ok:scope badscope nicode");
        assert_eq!(get("error_uri"), "https://x.example/<ab>");
        for (name, value) in &params {
            let allowed: fn(char) -> bool = if name == "error_description" || name == "realm" {
                description_char
            } else {
                token_char
            };
            assert!(
                value.chars().all(|c| allowed(c) || c == ' '),
                "{name}={value}"
            );
        }
    }

    // req: rfc9470-3-a, rfc9470-3-b, rfc9728-5.1-a
    #[test]
    fn step_up_challenges_carry_acr_values_max_age_and_scope() {
        let challenge = Challenge::new(AuthScheme::Dpop, "api")
            .error(
                ErrorCode::InsufficientUserAuthentication,
                "a stronger sign-in is required",
            )
            .step_up(&["urn:example:mfa"], Some(300))
            .scope(&["payments:write"])
            .resource_metadata("https://api.example.com/.well-known/oauth-protected-resource");
        let value = challenge.to_header_value();
        assert!(value.starts_with("DPoP "));
        assert!(value.contains(r#"error="insufficient_user_authentication""#));
        assert!(value.contains(r#"acr_values="urn:example:mfa""#));
        assert!(value.contains(r#"max_age="300""#));
        assert!(value.contains(r#"scope="payments:write""#));
        assert!(value.contains("resource_metadata="));
        assert_eq!(ErrorCode::InsufficientUserAuthentication.status(), 401);
    }

    #[test]
    fn statuses_follow_the_error_codes() {
        assert_eq!(ErrorCode::InvalidRequest.status(), 400);
        assert_eq!(ErrorCode::InvalidToken.status(), 401);
        assert_eq!(ErrorCode::InsufficientScope.status(), 403);
        assert_eq!(ErrorCode::InvalidDpopProof.status(), 401);
        assert_eq!(ErrorCode::UseDpopNonce.status(), 401);
    }
}
