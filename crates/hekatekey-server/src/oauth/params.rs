//! Form and query parameters as OAuth reads them (RFC 6749 §3.1, §3.2):
//! a parameter sent without a value is treated as omitted, a parameter sent
//! twice is an error — except those an extension defines as repeatable
//! (RFC 8707's `resource`), read with [`Params::all`].

/// Parsed `application/x-www-form-urlencoded` parameters, in order.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Params(Vec<(String, String)>);

/// A parameter that must appear at most once appeared more than once.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Repeated(pub String);

impl Params {
    /// Parse a query string or form body (UTF-8, RFC 6749 Appendix B).
    pub fn parse(raw: &[u8]) -> Self {
        Params(
            form_urlencoded::parse(raw)
                .map(|(name, value)| (name.into_owned(), value.into_owned()))
                .collect(),
        )
    }

    pub fn from_pairs(pairs: Vec<(String, String)>) -> Self {
        Params(pairs)
    }

    /// The value of `name`: `Ok(None)` when absent or empty, an error when
    /// it appears more than once (with a value or without).
    pub fn get(&self, name: &str) -> Result<Option<&str>, Repeated> {
        let mut values = self.0.iter().filter(|(key, _)| key == name);
        let first = values.next();
        if values.next().is_some() {
            return Err(Repeated(name.to_string()));
        }
        Ok(first
            .map(|(_, value)| value.as_str())
            .filter(|value| !value.is_empty()))
    }

    /// Every non-empty value of a repeatable parameter.
    pub fn all(&self, name: &str) -> Vec<&str> {
        self.0
            .iter()
            .filter(|(key, value)| key == name && !value.is_empty())
            .map(|(_, value)| value.as_str())
            .collect()
    }

    /// The first parameter other than the repeatable ones that appears more
    /// than once.
    pub fn first_repeated(&self, repeatable: &[&str]) -> Option<String> {
        let mut seen = std::collections::HashSet::new();
        self.0
            .iter()
            .map(|(key, _)| key.as_str())
            .filter(|key| !repeatable.contains(key))
            .find(|key| !seen.insert(*key))
            .map(str::to_string)
    }

    /// Set `name` to `value`, replacing every previous occurrence (used to
    /// lay request-object claims over the query).
    pub fn set(&mut self, name: &str, value: String) {
        self.0.retain(|(key, _)| key != name);
        self.0.push((name.to_string(), value));
    }

    pub fn remove(&mut self, name: &str) {
        self.0.retain(|(key, _)| key != name);
    }

    pub fn pairs(&self) -> &[(String, String)] {
        &self.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // req: rfc6749-3.1-f, rfc6749-3.2-d, oauth-2.1-3.1-h, oauth-2.1-3.2-d, rfc6749-b-a, oauth-2.1-appendix-b-a
    #[test]
    fn empty_values_are_omitted_and_utf8_is_decoded() {
        let params = Params::parse(b"state=&nonce=n%C3%A3o&scope=openid+email");
        assert_eq!(params.get("state"), Ok(None));
        assert_eq!(params.get("nonce"), Ok(Some("não")));
        assert_eq!(params.get("scope"), Ok(Some("openid email")));
        assert_eq!(params.get("missing"), Ok(None));
    }

    // req: rfc6749-3.1-h, rfc6749-3.2-f, oauth-2.1-3.1-g, oauth-2.1-3.2-e
    #[test]
    fn repeated_parameters_are_errors_except_repeatable_ones() {
        let params = Params::parse(b"client_id=a&client_id=b&resource=x&resource=y");
        assert_eq!(params.get("client_id"), Err(Repeated("client_id".into())));
        assert_eq!(params.all("resource"), vec!["x", "y"]);
        assert_eq!(
            params.first_repeated(&["resource"]),
            Some("client_id".to_string())
        );
        assert_eq!(Params::parse(b"a=1&a=").get("a"), Err(Repeated("a".into())));
        assert_eq!(
            Params::parse(b"resource=x&resource=y").first_repeated(&["resource"]),
            None
        );
    }
}
