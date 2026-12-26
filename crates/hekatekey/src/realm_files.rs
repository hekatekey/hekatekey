//! The files `kc.sh export` writes: one file with one realm or an array of
//! them, or a directory with `<realm>-realm.json` and the users of each
//! realm in `<realm>-users-<n>.json` (Keycloak's `SingleFileImportProvider`
//! and `DirImportProvider`), with `${...}` replaced when asked for.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use hekatekey_identity::keycloak_import::{parse_realm_export, RealmExport};
use serde_json::{Map, Value};

const REALM_FILE: &str = "-realm.json";
/// The kinds of files with users, and the field each fills. The longer name
/// ends in the other one's.
const USER_FILES: [(&str, &str); 2] = [
    ("-federated-users-", "federatedUsers"),
    ("-users-", "users"),
];
/// How deep the value of a variable may refer to others.
const MAX_DEPTH: usize = 16;

/// Reads files, replacing the variables in them if there is a `lookup`.
#[derive(Default)]
pub struct Reader<'a> {
    pub lookup: Option<&'a dyn Fn(&str) -> Option<String>>,
    /// The names of what looked like an environment variable and stayed.
    pub kept: BTreeSet<String>,
}

impl Reader<'_> {
    /// The realms of a file.
    pub fn file(&mut self, path: &Path) -> Result<Vec<RealmExport>, String> {
        let realms = match self.json(path)? {
            Value::Array(realms) => realms,
            realm => vec![realm],
        };
        if realms.is_empty() {
            return Err(format!("{}: there is no realm in it", path.display()));
        }
        let realms = realms.iter().map(|realm| export(path, realm));
        let realms = realms.collect::<Result<Vec<_>, _>>()?;
        let mut names = BTreeSet::new();
        for export in &realms {
            if !names.insert(&export.realm) {
                let name = &export.realm;
                return Err(format!(
                    "{}: the realm {name} is there twice",
                    path.display()
                ));
            }
        }
        Ok(realms)
    }

    /// The realms of a directory, `master` first.
    pub fn directory(&mut self, dir: &Path) -> Result<Vec<RealmExport>, String> {
        let failed = |e: std::io::Error| format!("reading {}: {e}", dir.display());
        let mut realms: BTreeMap<String, (PathBuf, Map<String, Value>)> = BTreeMap::new();
        // By realm, field and number, which is the order they are read in.
        let mut users = Vec::new();
        for entry in std::fs::read_dir(dir).map_err(failed)? {
            let path = entry.map_err(failed)?.path();
            let name = path.file_name().unwrap_or_default().to_string_lossy();
            if let Some(realm) = name.strip_suffix(REALM_FILE) {
                let body = self.object(&path)?;
                expect_realm(&path, &body, realm)?;
                realms.insert(realm.to_string(), (path, body));
            } else if let Some((realm, field, number)) = user_file(&name) {
                users.push((realm.to_string(), field, number, path.clone()));
            }
        }
        if realms.is_empty() {
            let dir = dir.display();
            return Err(format!("{dir}: there is no <realm>{REALM_FILE} in it"));
        }
        users.sort();
        for (realm, field, _, path) in users {
            let mut body = self.object(&path)?;
            // `a-federated-users-0.json` has the users of `a-federated`, or
            // the federated ones of `a`.
            let (realm, field) = match body.get("realm").and_then(Value::as_str) {
                Some(own) if own == format!("{realm}-federated") => (own.to_string(), "users"),
                _ => (realm, field),
            };
            expect_realm(&path, &body, &realm)?;
            let Some((_, into)) = realms.get_mut(&realm) else {
                let path = path.display();
                return Err(format!("{path}: there is no {realm}{REALM_FILE}"));
            };
            let Some(Value::Array(more)) = body.remove(field) else {
                return Err(format!("{}: `{field}` is missing", path.display()));
            };
            let all = into
                .entry(field)
                .or_insert_with(|| Value::Array(Vec::new()));
            if all.is_null() {
                *all = Value::Array(Vec::new());
            }
            let all = all.as_array_mut();
            all.ok_or_else(|| format!("{realm}{REALM_FILE}: `{field}` is not a list"))?
                .extend(more);
        }
        let mut exports = Vec::new();
        for (name, (path, body)) in realms {
            let export = export(&path, &Value::Object(body))?;
            let at = if name == "master" { 0 } else { exports.len() };
            exports.insert(at, export);
        }
        Ok(exports)
    }

    fn object(&mut self, path: &Path) -> Result<Map<String, Value>, String> {
        match self.json(path)? {
            Value::Object(body) => Ok(body),
            _ => Err(format!("{}: not a JSON object", path.display())),
        }
    }

    fn json(&mut self, path: &Path) -> Result<Value, String> {
        let at = path.display();
        let text = std::fs::read_to_string(path).map_err(|e| format!("reading {at}: {e}"))?;
        let text = match self.lookup {
            Some(lookup) => replaced(&text, lookup, 0).map_err(|e| format!("{at}: {e}"))?,
            None => text,
        };
        // Neither the text nor what a variable put there is repeated.
        let json: Value = serde_json::from_str(&text)
            .map_err(|e| format!("{at}: not JSON at line {}, column {}", e.line(), e.column()))?;
        variables(&json, &mut self.kept);
        Ok(json)
    }
}

fn export(path: &Path, realm: &Value) -> Result<RealmExport, String> {
    parse_realm_export(realm.to_string().as_bytes()).map_err(|e| format!("{}: {e}", path.display()))
}

/// Keycloak refuses a file of another realm than its name says.
fn expect_realm(path: &Path, body: &Map<String, Value>, name: &str) -> Result<(), String> {
    match body.get("realm").and_then(Value::as_str) {
        Some(realm) if realm == name => Ok(()),
        Some(realm) => Err(format!(
            "{}: it is of the realm {realm}, not {name}",
            path.display()
        )),
        None => Err(format!("{}: `realm` is missing", path.display())),
    }
}

/// The realm, the field and the number of a file with users.
fn user_file(name: &str) -> Option<(&str, &'static str, u64)> {
    let name = name.strip_suffix(".json")?;
    USER_FILES.into_iter().find_map(|(kind, field)| {
        let (realm, number) = name.rsplit_once(kind)?;
        let digits = !number.is_empty() && number.bytes().all(|b| b.is_ascii_digit());
        (digits && !realm.is_empty()).then_some((realm, field, number.parse().ok()?))
    })
}

/// `text` with each `${name}`, `${name:default}` and `${one,other:default}`
/// replaced as Keycloak's `StringPropertyReplacer` does: from the inside
/// out, in the values too, and left as it is when there is nothing for it.
fn replaced(
    text: &str,
    lookup: &dyn Fn(&str) -> Option<String>,
    depth: usize,
) -> Result<String, String> {
    if depth > MAX_DEPTH {
        return Err("a variable refers to itself, or to too many others".to_string());
    }
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some((before, after)) = rest.split_once("${") {
        out.push_str(before);
        let Some(end) = closing(after) else {
            // Not closed: what is in it may still have others.
            out.push_str("${");
            rest = after;
            continue;
        };
        let key = replaced(&after[..end], lookup, depth + 1)?;
        match value(&key, lookup) {
            Some(value) => out.push_str(&replaced(&value, lookup, depth + 1)?),
            None => {
                out.push_str("${");
                out.push_str(&key);
                out.push('}');
            }
        }
        rest = &after[end + 1..];
    }
    out.push_str(rest);
    Ok(out)
}

/// Where the brace that was open before `text` is closed.
fn closing(text: &str) -> Option<usize> {
    let mut open = 0usize;
    for (at, byte) in text.bytes().enumerate() {
        match byte {
            b'{' => open += 1,
            b'}' if open == 0 => return Some(at),
            b'}' => open -= 1,
            _ => {}
        }
    }
    None
}

fn value(key: &str, lookup: &dyn Fn(&str) -> Option<String>) -> Option<String> {
    let find = |names: &str| {
        let either = || {
            let (one, other) = names.split_once(',')?;
            let named = [one, other].into_iter().filter(|name| !name.is_empty());
            named.into_iter().find_map(lookup)
        };
        lookup(names).or_else(either)
    };
    match key {
        "/" | ":" => Some(key.to_string()),
        "" => None,
        _ => find(key).or_else(|| {
            let (names, default) = key.split_once(':')?;
            (!names.is_empty()).then(|| find(names).unwrap_or_else(|| default.to_string()))
        }),
    }
}

/// Put the names of the environment variables `json` refers to in `found`.
/// Keycloak's exports have `${...}` of their own, the keys of its messages,
/// which are not written in capitals.
fn variables(json: &Value, found: &mut BTreeSet<String>) {
    match json {
        Value::String(text) => {
            for after in text.split("${").skip(1) {
                let end = after.find(['}', ':', ',']);
                let name = end.map_or("", |end| &after[..end]);
                let capitals = |b: u8| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_';
                if name.starts_with(|c: char| c.is_ascii_uppercase() || c == '_')
                    && name.bytes().all(capitals)
                {
                    found.insert(name.to_string());
                }
            }
        }
        Value::Array(items) => items.iter().for_each(|item| variables(item, found)),
        Value::Object(members) => members.values().for_each(|value| variables(value, found)),
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn lookup(name: &str) -> Option<String> {
        let value = match name {
            "HOST" => "shop.example.test",
            "URL" => "https://${HOST}/cb",
            "LOOP" => "${LOOP}",
            _ => return None,
        };
        Some(value.to_string())
    }

    #[test]
    fn variables_are_replaced_as_keycloak_does() {
        for (text, expected) in [
            ("no variable", "no variable"),
            ("https://${HOST}/", "https://shop.example.test/"),
            ("${URL}", "https://shop.example.test/cb"),
            ("${NONE:default}", "default"),
            ("${NONE:}", ""),
            ("${NONE:a:b}", "a:b"),
            ("${NONE:${HOST}}", "shop.example.test"),
            ("${NONE,HOST}", "shop.example.test"),
            ("${NONE,OTHER:x}", "x"),
            ("${role_admin}", "${role_admin}"),
            ("${NONE:{\"a\":1}}", "{\"a\":1}"),
            ("$HOST $$ ${/} ${}", "$HOST $$ / ${}"),
            ("${open ${HOST}", "${open shop.example.test"),
        ] {
            assert_eq!(replaced(text, &lookup, 0).unwrap(), expected, "{text}");
        }
        assert!(replaced("${LOOP}", &lookup, 0).is_err());
    }

    #[test]
    fn a_variable_that_stays_is_named() {
        let mut found = BTreeSet::new();
        let realm = json!({ "a": ["x${SECRET:not this}"], "b": "${role_admin}", "c": "${HOST}" });
        variables(&realm, &mut found);
        assert_eq!(found.into_iter().collect::<Vec<_>>(), ["HOST", "SECRET"]);
    }

    #[test]
    fn files_with_users_are_told_by_their_names() {
        assert_eq!(user_file("a-users-10.json"), Some(("a", "users", 10)));
        let federated = Some(("a", "federatedUsers", 0));
        assert_eq!(user_file("a-federated-users-0.json"), federated);
        for other in [
            "a-users-x.json",
            "a-users-.json",
            "a-users-1.txt",
            "-users-1.json",
        ] {
            assert_eq!(user_file(other), None, "{other}");
        }
    }
}
