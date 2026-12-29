//! The rules of token exchange (RFC 8693) and delegation, as pure
//! functions: which token types exist, how scopes and audiences may only
//! narrow, how an actor is added to a delegation chain, and what `may_act`
//! permits. The HTTP grant lives in the server; everything it decides is
//! decided here.
//!
//! # Delegation vs. impersonation
//!
//! A token exchange yields a token whose `sub` is the subject token's
//! subject. When a party other than the subject obtains it and the new
//! token records that party in `act`, that is **delegation**: a resource
//! sees both who the token is for and who is acting. When the new token
//! does not record the party, that is **impersonation** (RFC 8693 §1.1) —
//! the resource cannot tell the subject from whoever obtained the token.
//! Hekatekey refuses impersonation unless a deployment or organization turns
//! it on.
//!
//! # Only the current actor counts
//!
//! A chain `act: {sub: B, act: {sub: A}}` says B acts now and A acted
//! before. Access decisions consider the subject and B only (RFC 8693
//! §4.1); A is kept for audit. [`DelegationChain`] exposes the current
//! actor separately from the history for that reason.

use crate::client::ScopeSet;
use crate::token::{ActorClaim, Audience, MayAct, TokenSubjectKind};

/// `grant_type` of token exchange.
pub const TOKEN_EXCHANGE_GRANT: &str = "urn:ietf:params:oauth:grant-type:token-exchange";

/// Token type identifiers (RFC 8693 §3), plus the Identity Assertion
/// Authorization Grant type (draft-ietf-oauth-identity-assertion-authz-grant).
pub mod token_type {
    pub const ACCESS_TOKEN: &str = "urn:ietf:params:oauth:token-type:access_token";
    pub const REFRESH_TOKEN: &str = "urn:ietf:params:oauth:token-type:refresh_token";
    pub const ID_TOKEN: &str = "urn:ietf:params:oauth:token-type:id_token";
    pub const JWT: &str = "urn:ietf:params:oauth:token-type:jwt";
    pub const SAML1: &str = "urn:ietf:params:oauth:token-type:saml1";
    pub const SAML2: &str = "urn:ietf:params:oauth:token-type:saml2";
    /// An ID-JAG, issued to hand a user's identity to another
    /// authorization server (the MCP Enterprise-Managed Authorization
    /// extension). Recognized; issuing one is not implemented yet.
    pub const ID_JAG: &str = "urn:ietf:params:oauth:token-type:id-jag";
}

/// The kinds of subject/actor token this server accepts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InputTokenType {
    AccessToken,
    RefreshToken,
    IdToken,
    Jwt,
}

impl InputTokenType {
    /// `None` for an unknown or unsupported (SAML) type.
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            token_type::ACCESS_TOKEN => Some(InputTokenType::AccessToken),
            token_type::REFRESH_TOKEN => Some(InputTokenType::RefreshToken),
            token_type::ID_TOKEN => Some(InputTokenType::IdToken),
            token_type::JWT => Some(InputTokenType::Jwt),
            _ => None,
        }
    }
}

/// What a client may ask to be issued.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RequestedTokenType {
    AccessToken,
    /// A refresh token. Issued only for a realm client's own live online
    /// session, and only when that client asks with
    /// `standard.token.exchange.enableRefreshRequestedTokenType=SAME_SESSION`.
    RefreshToken,
    /// An ID token. On a realm, standard token exchange puts it in
    /// `access_token` with `token_type` `N_A`. It does not outlive the
    /// subject token.
    IdToken,
    IdJag,
}

impl RequestedTokenType {
    /// Absent means an access token.
    pub fn parse(raw: Option<&str>) -> Option<Self> {
        match raw {
            None | Some(token_type::ACCESS_TOKEN) => Some(RequestedTokenType::AccessToken),
            Some(token_type::REFRESH_TOKEN) => Some(RequestedTokenType::RefreshToken),
            Some(token_type::ID_TOKEN) => Some(RequestedTokenType::IdToken),
            Some(token_type::ID_JAG) => Some(RequestedTokenType::IdJag),
            Some(_) => None,
        }
    }

    pub fn uri(self) -> &'static str {
        match self {
            RequestedTokenType::AccessToken => token_type::ACCESS_TOKEN,
            RequestedTokenType::RefreshToken => token_type::REFRESH_TOKEN,
            RequestedTokenType::IdToken => token_type::ID_TOKEN,
            RequestedTokenType::IdJag => token_type::ID_JAG,
        }
    }
}

/// Why a requested scope or audience was refused.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum NarrowingError {
    #[error("the requested scope exceeds what the subject token grants")]
    ScopeWidened,
    #[error("the requested scope exceeds what the acting party may hold")]
    ScopeOverActorCeiling,
    #[error("`{0}` is not a resource tokens can be issued for")]
    UnknownTarget(String),
    #[error("`{0}` is outside the subject token's audience")]
    TargetWidened(String),
}

/// The scope of an exchanged token: `requested` (or, absent, everything the
/// subject token has) — never more than the subject token grants, and
/// never more than any `ceilings` (the acting party's own maximum). The
/// ceilings cap a default silently; an explicit request over a ceiling is
/// an error, like one over the subject's scope.
#[tracing::instrument(skip_all, name = "identity.delegation.narrow_scopes")]
pub fn narrow_scopes(
    requested: Option<&ScopeSet>,
    subject: &ScopeSet,
    ceilings: &[&ScopeSet],
) -> Result<ScopeSet, NarrowingError> {
    match requested {
        Some(requested) => {
            if !requested.is_subset_of(subject) {
                return Err(NarrowingError::ScopeWidened);
            }
            if ceilings
                .iter()
                .any(|ceiling| !requested.is_subset_of(ceiling))
            {
                return Err(NarrowingError::ScopeOverActorCeiling);
            }
            Ok(requested.clone())
        }
        None => Ok(ceilings
            .iter()
            .fold(subject.clone(), |scopes, ceiling| scopes.intersect(ceiling))),
    }
}

/// The audience of an exchanged token.
///
/// `requested` are the `resource` and `audience` values of the request.
/// Each must be a registered resource or the default audience (else
/// [`NarrowingError::UnknownTarget`], answered `invalid_target`). The
/// subject token's audience bounds them: a token for the default audience alone
/// (this deployment as a whole) may be narrowed to any registered resource;
/// a token for specific resources may only keep a subset of them. With
/// nothing requested the subject token's audience is kept.
#[tracing::instrument(skip_all, name = "identity.delegation.narrow_audience")]
pub fn narrow_audience(
    requested: &[String],
    subject: &Audience,
    default_audience: &str,
    registered: &[String],
) -> Result<Vec<String>, NarrowingError> {
    let subject_auds: Vec<&str> = match subject {
        Audience::One(one) => vec![one.as_str()],
        Audience::Many(many) => many.iter().map(String::as_str).collect(),
    };
    if requested.is_empty() {
        return Ok(subject_auds.into_iter().map(str::to_string).collect());
    }
    let general = subject.is_only(default_audience);
    let mut out: Vec<String> = Vec::new();
    for target in requested {
        let known = target == default_audience || registered.iter().any(|r| r == target);
        if !known {
            return Err(NarrowingError::UnknownTarget(target.clone()));
        }
        if !general && !subject_auds.contains(&target.as_str()) {
            return Err(NarrowingError::TargetWidened(target.clone()));
        }
        if !out.contains(target) {
            out.push(target.clone());
        }
    }
    Ok(out)
}

/// A delegation chain seen from the new token's point of view.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DelegationChain {
    pub act: ActorClaim,
}

impl DelegationChain {
    /// `new_actor` acting now; whatever chain the subject token already had
    /// becomes its history (RFC 8693 §4.1 nesting).
    pub fn extend(
        new_actor_sub: &str,
        new_actor_kind: TokenSubjectKind,
        existing: Option<&ActorClaim>,
    ) -> Self {
        DelegationChain {
            act: ActorClaim {
                sub: new_actor_sub.to_string(),
                kind: Some(new_actor_kind),
                act: existing.cloned().map(Box::new),
            },
        }
    }

    /// The party acting now — the only actor an access decision uses.
    pub fn current(&self) -> &ActorClaim {
        &self.act
    }

    /// Prior actors, most recent first — audit only.
    pub fn history(&self) -> Vec<&ActorClaim> {
        self.act.chain().into_iter().skip(1).collect()
    }

    pub fn depth(&self) -> usize {
        self.act.depth()
    }
}

/// What a subject token's `may_act` says about `actor_sub`: `None` when
/// the token has no `may_act` (the organization's policy decides), else
/// whether it names exactly this actor.
pub fn may_act_permits(
    may_act: Option<&MayAct>,
    actor_sub: &str,
    actor_kind: TokenSubjectKind,
) -> Option<bool> {
    may_act.map(|claim| claim.sub == actor_sub && claim.kind.is_none_or(|kind| kind == actor_kind))
}

/// Whether `target` is an acceptable `resource` parameter (RFC 8707 §2 /
/// RFC 8693 §2.1): an absolute URI without a fragment.
pub fn is_absolute_uri_without_fragment(target: &str) -> bool {
    let Some((scheme, rest)) = target.split_once(':') else {
        return false;
    };
    let scheme_ok = scheme
        .chars()
        .next()
        .is_some_and(|c| c.is_ascii_alphabetic())
        && scheme
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'));
    scheme_ok
        && !rest.is_empty()
        && !target.contains('#')
        && !target.chars().any(char::is_whitespace)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scopes(names: &[&str]) -> ScopeSet {
        ScopeSet::parse(names).unwrap()
    }

    const DEFAULT: &str = "https://id.example.com";
    const MCP: &str = "https://mcp.example.com/mcp";
    const DOCS: &str = "https://docs.example.com/api";

    #[test]
    fn scopes_only_narrow() {
        let subject = scopes(&["a", "b", "c"]);
        let ceiling = scopes(&["a", "b"]);
        assert_eq!(
            narrow_scopes(Some(&scopes(&["a"])), &subject, &[&ceiling]),
            Ok(scopes(&["a"]))
        );
        assert_eq!(
            narrow_scopes(None, &subject, &[&ceiling]),
            Ok(scopes(&["a", "b"])),
            "a default is capped by the actor's ceiling"
        );
        assert_eq!(
            narrow_scopes(Some(&scopes(&["a", "d"])), &subject, &[]),
            Err(NarrowingError::ScopeWidened)
        );
        assert_eq!(
            narrow_scopes(Some(&scopes(&["c"])), &subject, &[&ceiling]),
            Err(NarrowingError::ScopeOverActorCeiling)
        );
    }

    #[test]
    fn audiences_only_narrow_and_must_be_registered() {
        let registered = vec![MCP.to_string(), DOCS.to_string()];
        let general = Audience::One(DEFAULT.to_string());
        assert_eq!(
            narrow_audience(&[], &general, DEFAULT, &registered),
            Ok(vec![DEFAULT.to_string()])
        );
        assert_eq!(
            narrow_audience(&[MCP.to_string()], &general, DEFAULT, &registered),
            Ok(vec![MCP.to_string()])
        );
        // The default audience next to a resource is one more it is for.
        let two = Audience::Many(vec![MCP.to_string(), DEFAULT.to_string()]);
        assert_eq!(
            narrow_audience(&[DOCS.to_string()], &two, DEFAULT, &registered),
            Err(NarrowingError::TargetWidened(DOCS.to_string()))
        );
        assert_eq!(
            narrow_audience(
                &["https://evil.example".to_string()],
                &general,
                DEFAULT,
                &registered
            ),
            Err(NarrowingError::UnknownTarget(
                "https://evil.example".to_string()
            ))
        );
        let for_mcp = Audience::One(MCP.to_string());
        assert_eq!(
            narrow_audience(&[DOCS.to_string()], &for_mcp, DEFAULT, &registered),
            Err(NarrowingError::TargetWidened(DOCS.to_string())),
            "a token for one resource cannot be moved to another"
        );
        assert_eq!(
            narrow_audience(&[DEFAULT.to_string()], &for_mcp, DEFAULT, &registered),
            Err(NarrowingError::TargetWidened(DEFAULT.to_string()))
        );
        let both = Audience::Many(vec![MCP.to_string(), DOCS.to_string()]);
        assert_eq!(
            narrow_audience(
                &[DOCS.to_string(), DOCS.to_string()],
                &both,
                DEFAULT,
                &registered
            ),
            Ok(vec![DOCS.to_string()])
        );
    }

    // req: rfc8693-4.1-a
    #[test]
    fn a_new_actor_nests_the_previous_chain_and_only_it_is_current() {
        let first = DelegationChain::extend("agent-a", TokenSubjectKind::Agent, None);
        assert_eq!(first.depth(), 1);
        assert!(first.history().is_empty());
        let second = DelegationChain::extend("agent-b", TokenSubjectKind::Agent, Some(&first.act));
        assert_eq!(second.current().sub, "agent-b");
        assert_eq!(second.depth(), 2);
        let history: Vec<&str> = second.history().iter().map(|a| a.sub.as_str()).collect();
        assert_eq!(history, vec!["agent-a"]);
        let json = serde_json::to_value(&second.act).unwrap();
        assert_eq!(
            json,
            serde_json::json!({
                "sub": "agent-b", "kind": "agent",
                "act": { "sub": "agent-a", "kind": "agent" }
            })
        );
    }

    #[test]
    fn may_act_names_exactly_one_party() {
        let claim = MayAct {
            sub: "agent-a".to_string(),
            kind: Some(TokenSubjectKind::Agent),
            aud: None,
        };
        assert_eq!(may_act_permits(None, "x", TokenSubjectKind::Agent), None);
        assert_eq!(
            may_act_permits(Some(&claim), "agent-a", TokenSubjectKind::Agent),
            Some(true)
        );
        assert_eq!(
            may_act_permits(Some(&claim), "agent-b", TokenSubjectKind::Agent),
            Some(false)
        );
        assert_eq!(
            may_act_permits(Some(&claim), "agent-a", TokenSubjectKind::Client),
            Some(false)
        );
    }

    #[test]
    fn token_types_parse() {
        assert_eq!(
            InputTokenType::parse(token_type::ACCESS_TOKEN),
            Some(InputTokenType::AccessToken)
        );
        assert_eq!(InputTokenType::parse(token_type::SAML2), None);
        assert_eq!(
            RequestedTokenType::parse(None),
            Some(RequestedTokenType::AccessToken)
        );
        assert_eq!(
            RequestedTokenType::parse(Some(token_type::ID_JAG)),
            Some(RequestedTokenType::IdJag)
        );
        assert_eq!(
            RequestedTokenType::parse(Some(token_type::REFRESH_TOKEN)),
            Some(RequestedTokenType::RefreshToken)
        );
        assert_eq!(
            RequestedTokenType::parse(Some(token_type::ID_TOKEN)),
            Some(RequestedTokenType::IdToken)
        );
        assert_eq!(RequestedTokenType::IdToken.uri(), token_type::ID_TOKEN);
        assert_eq!(
            RequestedTokenType::RefreshToken.uri(),
            token_type::REFRESH_TOKEN
        );
        assert_eq!(RequestedTokenType::parse(Some(token_type::JWT)), None);
    }

    #[test]
    fn resource_parameters_are_absolute_uris_without_fragments() {
        assert!(is_absolute_uri_without_fragment(
            "https://api.example.com/x"
        ));
        assert!(is_absolute_uri_without_fragment("urn:example:resource"));
        assert!(!is_absolute_uri_without_fragment("/relative"));
        assert!(!is_absolute_uri_without_fragment(
            "https://api.example.com/x#frag"
        ));
        assert!(!is_absolute_uri_without_fragment("api.example.com"));
        assert!(!is_absolute_uri_without_fragment("1http://x"));
    }
}
