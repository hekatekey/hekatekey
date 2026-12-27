//! How a user signed in, as SAML names it (`AuthnContextClassRef`), and what a
//! Service Provider asks for in a `<samlp:RequestedAuthnContext>` (SAML Core
//! §3.3.2.2.1).

use roxmltree::Node;
use serde::{Deserialize, Serialize};

use super::c14n::element_text;
use super::{
    SamlError, AUTHN_CONTEXT_MFA, AUTHN_CONTEXT_PASSWORD, AUTHN_CONTEXT_PASSWORD_PROTECTED,
    AUTHN_CONTEXT_UNSPECIFIED, NS_SAML,
};
use crate::oidc::{ACR_ONE_FACTOR, ACR_TWO_FACTOR};

/// The classes this server knows, and whether each takes a second factor.
const CLASSES: [(&str, bool); 7] = [
    (AUTHN_CONTEXT_UNSPECIFIED, false),
    (AUTHN_CONTEXT_PASSWORD, false),
    (AUTHN_CONTEXT_PASSWORD_PROTECTED, false),
    (ACR_ONE_FACTOR, false),
    (AUTHN_CONTEXT_MFA, true),
    ("http://schemas.microsoft.com/claims/multipleauthn", true),
    (ACR_TWO_FACTOR, true),
];

fn takes_two_factors(class: &str) -> Option<bool> {
    let known = CLASSES.iter().find(|(name, _)| *name == class);
    known.map(|(_, two)| *two)
}

/// What a sign-in is to be, and what its assertion then says it was.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthnContext {
    class: String,
    two_factors: bool,
}

impl Default for AuthnContext {
    /// What a request that asks for nothing gets.
    fn default() -> Self {
        AuthnContext {
            class: AUTHN_CONTEXT_PASSWORD_PROTECTED.into(),
            two_factors: false,
        }
    }
}

impl AuthnContext {
    /// Whether the user must have used a second factor.
    pub fn two_factors(&self) -> bool {
        self.two_factors
    }

    /// The class to claim for a sign-in by `amr`; `None` when it falls short.
    /// A sign-in without a password is never said to have had one.
    pub fn class_for(&self, amr: &[String]) -> Option<&str> {
        let used = |method: &str| amr.iter().any(|used| used == method);
        if self.two_factors {
            return used("mfa").then_some(&self.class);
        }
        let of_password = [AUTHN_CONTEXT_PASSWORD, AUTHN_CONTEXT_PASSWORD_PROTECTED];
        if of_password.contains(&self.class.as_str()) && !used("pwd") {
            return Some(AUTHN_CONTEXT_UNSPECIFIED);
        }
        Some(&self.class)
    }
}

/// `Comparison`: how the sign-in must relate to the classes listed.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum AuthnContextComparison {
    #[default]
    Exact,
    Minimum,
    Maximum,
    Better,
}

/// A `<samlp:RequestedAuthnContext>`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RequestedAuthnContext {
    pub comparison: AuthnContextComparison,
    /// In the order the Service Provider prefers them.
    pub classes: Vec<String>,
}

impl RequestedAuthnContext {
    pub(super) fn parse(element: Node<'_, '_>) -> Result<Self, SamlError> {
        let comparison = match element.attribute("Comparison").map(str::trim) {
            None | Some("exact") => AuthnContextComparison::Exact,
            Some("minimum") => AuthnContextComparison::Minimum,
            Some("maximum") => AuthnContextComparison::Maximum,
            Some("better") => AuthnContextComparison::Better,
            Some(_) => {
                return Err(SamlError::InvalidRequest(
                    "unknown RequestedAuthnContext Comparison".into(),
                ))
            }
        };
        let classes = element
            .children()
            .filter(|c| {
                c.tag_name().namespace() == Some(NS_SAML)
                    && c.tag_name().name() == "AuthnContextClassRef"
            })
            .filter_map(element_text)
            .map(|class| class.trim().to_string())
            .collect();
        Ok(RequestedAuthnContext {
            comparison,
            classes,
        })
    }

    /// The sign-in that satisfies the request: by the first class listed that
    /// this server knows, as Keycloak does. `None` when there is none.
    pub fn choose(&self) -> Option<AuthnContext> {
        let mut known = self
            .classes
            .iter()
            .filter_map(|class| Some((class, takes_two_factors(class)?)));
        if self.comparison == AuthnContextComparison::Better {
            // Nothing here is stronger than two factors.
            return known.any(|(_, two)| !two).then(|| AuthnContext {
                class: AUTHN_CONTEXT_MFA.into(),
                two_factors: true,
            });
        }
        known.next().map(|(class, two_factors)| AuthnContext {
            class: class.clone(),
            two_factors,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::oidc::{amr_for, amr_for_passkey};

    const SMARTCARD: &str = "urn:oasis:names:tc:SAML:2.0:ac:classes:SmartcardPKI";

    fn chosen(comparison: AuthnContextComparison, classes: &[&str]) -> Option<(String, bool)> {
        let requested = RequestedAuthnContext {
            comparison,
            classes: classes.iter().map(|class| class.to_string()).collect(),
        };
        let context = requested.choose()?;
        Some((context.class, context.two_factors))
    }

    #[test]
    fn the_first_class_that_can_be_met_is_chosen() {
        use AuthnContextComparison::{Better, Exact, Maximum, Minimum};
        let (password, mfa) = (AUTHN_CONTEXT_PASSWORD_PROTECTED, AUTHN_CONTEXT_MFA);
        for comparison in [Exact, Minimum, Maximum] {
            let one = Some((password.to_string(), false));
            assert_eq!(chosen(comparison, &[SMARTCARD, password, mfa]), one);
            let two = Some((mfa.to_string(), true));
            assert_eq!(chosen(comparison, &[mfa, password]), two);
            assert_eq!(chosen(comparison, &[SMARTCARD]), None);
            assert_eq!(chosen(comparison, &[]), None);
        }
        assert_eq!(chosen(Better, &[password]), Some((mfa.to_string(), true)));
        assert_eq!(chosen(Better, &[mfa]), None);
        assert_eq!(chosen(Better, &[SMARTCARD]), None);
    }

    #[test]
    fn an_assertion_claims_what_the_user_did() {
        let context = |class: &str| AuthnContext {
            class: class.into(),
            two_factors: takes_two_factors(class).unwrap(),
        };
        let (password, both) = (amr_for(None), amr_for(Some("totp")));
        let (touched, passkey) = (amr_for_passkey(false), amr_for_passkey(true));
        let mfa = context(AUTHN_CONTEXT_MFA);
        for amr in [&password, &touched] {
            assert_eq!(mfa.class_for(amr), None);
        }
        for amr in [&both, &passkey] {
            assert_eq!(mfa.class_for(amr), Some(AUTHN_CONTEXT_MFA));
        }
        for class in [AUTHN_CONTEXT_PASSWORD, AUTHN_CONTEXT_PASSWORD_PROTECTED] {
            assert_eq!(context(class).class_for(&password), Some(class));
            assert_eq!(context(class).class_for(&both), Some(class));
            let without = context(class);
            assert_eq!(without.class_for(&passkey), Some(AUTHN_CONTEXT_UNSPECIFIED));
        }
    }
}
