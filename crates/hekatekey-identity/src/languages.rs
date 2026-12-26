//! The languages of an organization's pages, in Keycloak's terms (its
//! realm's `internationalizationEnabled`, `supportedLocales` and
//! `defaultLocale`). Zero I/O.

use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};

/// The languages the pages are written in, by primary subtag.
const WRITTEN: [&str; 2] = ["en", "pt"];

/// The fields of a realm these are.
pub const FIELDS: [&str; 3] = [ENABLED, SUPPORTED, DEFAULT];
const ENABLED: &str = "internationalizationEnabled";
const SUPPORTED: &str = "supportedLocales";
const DEFAULT: &str = "defaultLocale";

/// The languages a page can be in. Without `enabled`, English only.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields, default)]
pub struct Languages {
    pub enabled: bool,
    /// Language tags; one the pages are not written in changes nothing.
    pub supported: Vec<String>,
    /// For a browser that asks for none of them. English when absent.
    #[serde(rename = "default")]
    pub fallback: Option<String>,
}

/// The deployment's: every language there is.
impl Default for Languages {
    fn default() -> Self {
        Self {
            enabled: true,
            supported: vec!["en".to_string(), "pt-BR".to_string()],
            fallback: None,
        }
    }
}

/// Whether the pages are written in the language of `tag`.
pub fn is_written(tag: &str) -> bool {
    let primary = tag.split(['-', '_']).next().unwrap_or_default();
    WRITTEN.iter().any(|own| own.eq_ignore_ascii_case(primary))
}

impl Languages {
    /// The tags a page can be asked for in.
    pub fn offered(&self) -> impl Iterator<Item = &str> {
        let supported = self.supported.iter().filter(|_| self.enabled);
        supported.map(String::as_str).filter(|tag| is_written(tag))
    }

    /// The tag of a page nobody asked for in a language it has.
    pub fn otherwise(&self) -> Option<&str> {
        let fallback = self.fallback.as_deref().filter(|_| self.enabled);
        fallback.filter(|tag| is_written(tag))
    }

    /// What cannot be a language tag, by its name here.
    pub fn problems(&self) -> Vec<(&'static str, String)> {
        let wrong = |tag: &str| {
            !(1..=35).contains(&tag.len())
                || !tag
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b))
        };
        let mut problems = Vec::new();
        if self.supported.len() > 200 || self.supported.iter().any(|tag| wrong(tag)) {
            problems.push(("supported", "up to 200 language tags".to_string()));
        }
        if self.fallback.as_deref().is_some_and(wrong) {
            problems.push(("default", "a language tag".to_string()));
        }
        problems
    }

    /// These as the realm's fields.
    pub fn fields(&self) -> [(&'static str, Value); 3] {
        [
            (ENABLED, json!(self.enabled)),
            (SUPPORTED, json!(self.supported)),
            (DEFAULT, json!(self.fallback.as_deref().unwrap_or_default())),
        ]
    }

    /// These with the realm's fields `body` has.
    pub fn with(&self, body: &Map<String, Value>) -> Result<Languages, String> {
        let mut new = self.clone();
        match body.get(ENABLED) {
            None | Some(Value::Null) => {}
            Some(Value::Bool(enabled)) => new.enabled = *enabled,
            Some(_) => return Err(format!("{ENABLED}: true or false")),
        }
        match body.get(SUPPORTED) {
            None | Some(Value::Null) => {}
            Some(tags) => {
                // Keycloak's is a set: in no order, each once.
                new.supported = serde_json::from_value(tags.clone())
                    .map_err(|_| format!("{SUPPORTED}: a list of language tags"))?;
                let (mut seen, before) = (Vec::new(), &self.supported);
                new.supported.retain(|tag| {
                    !seen.contains(tag) && {
                        seen.push(tag.clone());
                        true
                    }
                });
                let same = new.supported.len() == before.len();
                if same && new.supported.iter().all(|tag| before.contains(tag)) {
                    new.supported = before.clone();
                }
            }
        }
        match body.get(DEFAULT) {
            None | Some(Value::Null) => {}
            Some(Value::String(tag)) => {
                new.fallback = Some(tag.trim().to_string()).filter(|tag| !tag.is_empty());
            }
            Some(_) => return Err(format!("{DEFAULT}: a language tag")),
        }
        Ok(new)
    }
}

/// The languages `body` names that no page is written in, by field.
pub fn without_effect(body: &Map<String, Value>) -> Vec<String> {
    let supported = body.get(SUPPORTED).and_then(Value::as_array);
    let supported = supported.into_iter().flatten().filter_map(Value::as_str);
    let mut names: Vec<String> = supported
        .filter(|tag| !is_written(tag))
        .map(|tag| format!("{SUPPORTED}.{tag}"))
        .collect();
    let fallback = body.get(DEFAULT).and_then(Value::as_str).map(str::trim);
    if fallback.is_some_and(|tag| !tag.is_empty() && !is_written(tag)) {
        names.push(DEFAULT.to_string());
    }
    names
}

#[cfg(test)]
mod tests {
    use super::*;

    fn with(body: Value) -> Result<Languages, String> {
        Languages::default().with(body.as_object().unwrap())
    }

    #[test]
    fn a_realms_languages_are_read_as_keycloak_reads_them() {
        let own = with(json!({
            "internationalizationEnabled": true, "supportedLocales": ["de", "pt-BR", "de"],
            "defaultLocale": "pt-BR"
        }));
        let own = own.unwrap();
        assert_eq!(own.supported, ["de", "pt-BR"]);
        assert_eq!(own.offered().collect::<Vec<_>>(), ["pt-BR"]);
        assert_eq!(own.otherwise(), Some("pt-BR"));
        // What is read, written back, changes nothing, in any order.
        let shown = own.fields().map(|(name, value)| (name.to_string(), value));
        let shown: Map<String, Value> = shown.into_iter().collect();
        assert_eq!(own.with(&shown), Ok(own.clone()));
        let turned = json!({ "supportedLocales": ["pt-BR", "de"] });
        assert_eq!(own.with(turned.as_object().unwrap()), Ok(own.clone()));

        let off = own.with(
            json!({ "internationalizationEnabled": false })
                .as_object()
                .unwrap(),
        );
        let off = off.unwrap();
        assert_eq!((off.offered().count(), off.otherwise()), (0, None));
        assert!(with(json!({ "supportedLocales": "en" })).is_err());
        assert_eq!(
            with(json!({ "defaultLocale": "a b" }))
                .unwrap()
                .problems()
                .len(),
            1
        );
    }

    #[test]
    fn a_language_without_pages_is_named() {
        let body = json!({ "supportedLocales": ["en", "de"], "defaultLocale": "fr" });
        let names = without_effect(body.as_object().unwrap());
        assert_eq!(names, ["supportedLocales.de", "defaultLocale"]);
        assert!(without_effect(json!({ "defaultLocale": "" }).as_object().unwrap()).is_empty());
    }
}
