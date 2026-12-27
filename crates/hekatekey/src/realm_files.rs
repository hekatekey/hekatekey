//! The files `kc.sh export` writes: one file with one realm or an array of
//! them, or a directory with `<realm>-realm.json` and the users of each
//! realm in `<realm>-users-<n>.json` (Keycloak's `SingleFileImportProvider`
//! and `DirImportProvider`), with `${...}` replaced when asked for.

use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use hekatekey_identity::keycloak_import::{realm_export, RealmExport};
use serde_json::{Map, Value};

const REALM_FILE: &str = "-realm.json";
/// The kinds of files with users, and the field each fills. The longer name
/// ends in the other one's.
const USER_FILES: [(&str, &str); 2] = [("-federated-users-", FEDERATED), ("-users-", "users")];
const FEDERATED: &str = "federatedUsers";
/// How deep a variable may refer to others.
const MAX_DEPTH: usize = 16;
/// How much the variables of a file may add to it.
const MAX_REPLACED: usize = 16 * 1024 * 1024;

/// The value of a variable.
type Lookup<'a> = &'a dyn Fn(&str) -> Option<String>;

/// A realm of the files.
#[derive(Debug)]
pub struct Realm {
    pub export: RealmExport,
    /// The names of what looks like an environment variable in it.
    pub variables: BTreeSet<String>,
}

/// Reads files, replacing the variables in them if there is a `lookup`.
#[derive(Default)]
pub struct Reader<'a> {
    pub lookup: Option<Lookup<'a>>,
}

impl Reader<'_> {
    /// The realms of a file, `master` first.
    pub fn file(&self, path: &Path) -> Result<Vec<Realm>, String> {
        let realms = match self.json(path)? {
            Value::Array(realms) => realms,
            realm => vec![realm],
        };
        if realms.is_empty() {
            return Err(format!("{}: there is no realm in it", path.display()));
        }
        let realms = realms.into_iter().map(|realm| read(path, realm));
        in_order(path, realms.collect::<Result<_, _>>()?)
    }

    /// The realms of a directory, `master` first.
    pub fn directory(&self, dir: &Path) -> Result<Vec<Realm>, String> {
        let failed = |e: std::io::Error| format!("reading {}: {e}", dir.display());
        let mut realms: BTreeMap<String, (PathBuf, Map<String, Value>)> = BTreeMap::new();
        // By realm, field and number, which is the order they are read in.
        let mut users = Vec::new();
        for entry in std::fs::read_dir(dir).map_err(failed)? {
            let path = entry.map_err(failed)?.path();
            // Of what a link leads to: a mounted volume may be made of them.
            let kind =
                std::fs::metadata(&path).map_err(|e| format!("reading {}: {e}", path.display()))?;
            if !kind.is_file() {
                continue;
            }
            let name = path.file_name().and_then(|name| name.to_str());
            let Some(name) = name.map(str::to_string) else {
                return Err(format!("{}: its name is not UTF-8", path.display()));
            };
            if let Some(realm) = name.strip_suffix(REALM_FILE) {
                let body = self.object(&path)?;
                expect_realm(&path, &body, realm)?;
                realms.insert(realm.to_string(), (path, body));
            } else if let Some((realm, field, number)) = user_file(&name) {
                users.push((realm.to_string(), field, number, path));
            }
        }
        if realms.is_empty() {
            let dir = dir.display();
            return Err(format!("{dir}: there is no <realm>{REALM_FILE} in it"));
        }
        users.sort();
        for (realm, field, _, path) in users {
            let mut body = self.object(&path)?;
            // `a-federated-users-0.json` has the federated users of `a`, or
            // the users of `a-federated`.
            let own = body.get("realm").and_then(Value::as_str);
            let own = own.filter(|own| own.strip_suffix("-federated") == Some(&realm));
            let (realm, field) = match own {
                Some(own) if field == FEDERATED => (own.to_string(), "users"),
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
            match into.entry(field).or_insert(Value::Null) {
                Value::Array(all) => all.extend(more),
                none @ Value::Null => *none = Value::Array(more),
                _ => return Err(format!("{realm}{REALM_FILE}: `{field}` is not a list")),
            }
        }
        let realms = realms.into_values();
        let realms = realms.map(|(path, body)| read(&path, Value::Object(body)));
        in_order(dir, realms.collect::<Result<_, _>>()?)
    }

    fn object(&self, path: &Path) -> Result<Map<String, Value>, String> {
        match self.json(path)? {
            Value::Object(body) => Ok(body),
            _ => Err(format!("{}: not a JSON object", path.display())),
        }
    }

    fn json(&self, path: &Path) -> Result<Value, String> {
        let at = path.display();
        let text = std::fs::read_to_string(path).map_err(|e| format!("reading {at}: {e}"))?;
        let text = match self.lookup {
            Some(lookup) => Replacer::new(lookup)
                .json(&text)
                .map_err(|e| format!("{at}: {e}"))?,
            None => text,
        };
        // Neither the text nor what a variable put there is repeated.
        serde_json::from_str(&text)
            .map_err(|e| format!("{at}: not JSON at line {}, column {}", e.line(), e.column()))
    }
}

fn read(path: &Path, realm: Value) -> Result<Realm, String> {
    let mut found = BTreeSet::new();
    variables(&realm, &mut found);
    let export = realm_export(realm).map_err(|e| format!("{}: {e}", path.display()))?;
    Ok(Realm {
        export,
        variables: found,
    })
}

/// `realms` with `master` first, as Keycloak has it, and each only once: the
/// case of a name does not tell two realms apart here.
fn in_order(path: &Path, mut realms: Vec<Realm>) -> Result<Vec<Realm>, String> {
    let mut names = BTreeSet::new();
    for Realm { export, .. } in &realms {
        if !names.insert(export.realm.to_lowercase()) {
            let (path, name) = (path.display(), &export.realm);
            return Err(format!(
                "{path}: the realm {name} is there twice (the case of a name is not looked at)"
            ));
        }
    }
    realms.sort_by_key(|realm| realm.export.realm != "master");
    Ok(realms)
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

/// The realm, the field and the number of a file with users: its length and
/// its digits, which sort as it does.
fn user_file(name: &str) -> Option<(&str, &'static str, (usize, String))> {
    let name = name.strip_suffix(".json")?;
    USER_FILES.into_iter().find_map(|(kind, field)| {
        let (realm, number) = name.rsplit_once(kind)?;
        let digits = !number.is_empty() && number.bytes().all(|b| b.is_ascii_digit());
        let number = number.trim_start_matches('0');
        (digits && !realm.is_empty()).then_some((realm, field, (number.len(), number.to_string())))
    })
}

/// Replaces `${name}`, `${name:default}` and `${one,other:default}` as
/// Keycloak's `StringPropertyReplacer` does: from the inside out, in the
/// values too, and left as it is when there is nothing for it. Keycloak does
/// it without looking at the JSON around, so that a quote in a value breaks
/// the file; here a value stays inside its string.
struct Replacer<'a> {
    lookup: Lookup<'a>,
    /// What may still be added.
    left: Cell<usize>,
}

/// Where a text with variables is.
#[derive(Clone, Copy, PartialEq)]
enum Text {
    /// Inside a JSON string, and escaped as such.
    Json,
    Plain,
}

impl<'a> Replacer<'a> {
    fn new(lookup: Lookup<'a>) -> Self {
        let left = Cell::new(MAX_REPLACED);
        Replacer { lookup, left }
    }

    /// A JSON document.
    fn json(&self, text: &str) -> Result<String, String> {
        let mut out = String::with_capacity(text.len());
        let mut rest = text;
        while let Some(at) = rest.find(['"', '$']) {
            out.push_str(&rest[..at]);
            rest = &rest[at..];
            if let Some(after) = rest.strip_prefix('"') {
                let end = end_of_string(after);
                out.push('"');
                out.push_str(&self.replaced(&after[..end], Text::Json, 0)?);
                rest = &after[end..];
                if let Some(after) = rest.strip_prefix('"') {
                    out.push('"');
                    rest = after;
                }
                continue;
            }
            let variable = rest.strip_prefix("${").and_then(|after| {
                let end = closing(after)?;
                Some((&after[..end], &after[end + 1..]))
            });
            let Some((key, after)) = variable else {
                out.push('$');
                rest = &rest[1..];
                continue;
            };
            out.push_str(&self.scalar(key)?);
            rest = after;
        }
        out.push_str(rest);
        Ok(out)
    }

    /// The variable outside a string: a number, `true`, `false`, `null` or a
    /// string with its quotes.
    fn scalar(&self, key: &str) -> Result<String, String> {
        // As the file has them: what is around may come from a variable.
        let name = key.split(':').next().unwrap_or_default();
        let Resolved::Replaced(value) = self.variable(key, Text::Plain, 0)? else {
            return Err(format!("the variable {name} is not set"));
        };
        match serde_json::from_str(&value) {
            Ok(Value::Object(_) | Value::Array(_)) | Err(_) => Err(format!(
                "the variable {name}, outside quotes, is not one JSON value"
            )),
            Ok(_) => Ok(value),
        }
    }

    fn replaced(&self, text: &str, kind: Text, depth: usize) -> Result<String, String> {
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
            self.spend(1)?;
            match self.variable(&after[..end], kind, depth)? {
                Resolved::Replaced(value) => out.push_str(&value),
                Resolved::Unchanged(key) => {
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

    /// What there is for the text of a variable, ready for where it goes.
    fn variable(&self, key: &str, kind: Text, depth: usize) -> Result<Resolved, String> {
        let key = self.replaced(key, kind, depth + 1)?;
        let (value, own) = match find(&key, self.lookup) {
            Some(Found::Value(value)) => (value, Text::Plain),
            // Of the text itself, and written as it is.
            Some(Found::Default(value)) => (value.to_string(), kind),
            None => return Ok(Resolved::Unchanged(key)),
        };
        self.spend(value.len())?;
        let mut value = self.replaced(&value, own, depth + 1)?;
        if own != kind {
            let quoted = Value::String(value).to_string();
            value = quoted[1..quoted.len() - 1].to_string();
        }
        self.spend(value.len())?;
        Ok(Resolved::Replaced(value))
    }

    /// Variables that refer to others grow with every level. An empty one
    /// counts too, for the work.
    fn spend(&self, more: usize) -> Result<(), String> {
        let left = self.left.get().checked_sub(more + 1);
        self.left
            .set(left.ok_or("the variables give too much text")?);
        Ok(())
    }
}

/// Where the string that began before `text` ends.
fn end_of_string(text: &str) -> usize {
    let mut escaped = false;
    let end = text.bytes().position(|byte| {
        let end = byte == b'"' && !escaped;
        escaped = byte == b'\\' && !escaped;
        end
    });
    end.unwrap_or(text.len())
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

enum Resolved {
    Replaced(String),
    Unchanged(String),
}

enum Found<'a> {
    Value(String),
    Default(&'a str),
}

/// `StringPropertyReplacer.replaceProperty`: all of `key` is tried as a name
/// first, then what is before its first colon, then the two names around the
/// first comma of that.
fn find<'a>(key: &'a str, lookup: Lookup) -> Option<Found<'a>> {
    if matches!(key, "/" | ":") {
        return Some(Found::Value(key.to_string()));
    }
    let either = |names: &str| {
        let (one, other) = names.split_once(',')?;
        let mut names = [one, other].into_iter().filter(|name| !name.is_empty());
        names.find_map(lookup)
    };
    if let Some(value) = lookup(key) {
        return Some(Found::Value(value));
    }
    match key.split_once(':').filter(|(name, _)| !name.is_empty()) {
        Some((name, default)) => {
            let value = lookup(name).or_else(|| either(name));
            Some(value.map_or(Found::Default(default), Found::Value))
        }
        None => either(key).map(Found::Value),
    }
}

/// Put the names of the environment variables `json` refers to in `found`.
/// Keycloak's exports have `${...}` of their own, the keys of its messages,
/// which are not written in capitals.
fn variables(json: &Value, found: &mut BTreeSet<String>) {
    match json {
        Value::String(text) => variables_of(text, found),
        Value::Array(items) => items.iter().for_each(|item| variables(item, found)),
        Value::Object(members) => {
            for (name, value) in members {
                variables_of(name, found);
                variables(value, found);
            }
        }
        _ => {}
    }
}

fn variables_of(text: &str, found: &mut BTreeSet<String>) {
    let capitals = |b: u8| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_';
    for (at, _) in text.match_indices("${") {
        let after = &text[at + 2..];
        let Some(end) = closing(after) else {
            continue;
        };
        let names = after[..end].split(':').next().unwrap_or_default();
        for name in names.splitn(2, ',') {
            let first = name.bytes().next();
            if first.is_some_and(|b| !b.is_ascii_digit()) && name.bytes().all(capitals) {
                found.insert(name.to_string());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    const SECRET: &str = "a\"b\\c\nd";

    fn lookup(name: &str) -> Option<String> {
        let value = match name {
            "HOST" => "shop.example.test",
            "URL" => "https://${HOST}/cb",
            "USER" => "ana",
            "SECRET" => SECRET,
            "OUTER" => "<${SECRET}>",
            "FLAG" => "true",
            "BREAKS" => "true, \"admin\": true",
            "LIST" => "[1]",
            "EMPTY" => "",
            "LOOP" => "${LOOP}",
            "WHOLE:key" => "whole",
            _ => return None,
        };
        Some(value.to_string())
    }

    fn replaced(text: &str) -> Result<String, String> {
        Replacer::new(&lookup).replaced(text, Text::Plain, 0)
    }

    fn read_json(text: &str) -> Result<Value, String> {
        let text = Replacer::new(&lookup).json(text)?;
        serde_json::from_str(&text).map_err(|_| "not JSON".to_string())
    }

    struct Folder(PathBuf);

    impl Folder {
        fn new(files: &[(&str, Value)]) -> Self {
            let name = format!("hekatekey-files-{}", uuid::Uuid::new_v4().simple());
            let folder = Folder(std::env::temp_dir().join(name));
            std::fs::create_dir(&folder.0).unwrap();
            for (name, body) in files {
                std::fs::write(folder.0.join(name), body.to_string()).unwrap();
            }
            folder
        }

        fn read(&self) -> Result<Vec<Realm>, String> {
            Reader::default().directory(&self.0)
        }
    }

    impl Drop for Folder {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn names(realms: &[Realm]) -> Vec<&str> {
        let realms = realms.iter();
        realms.map(|realm| realm.export.realm.as_str()).collect()
    }

    #[test]
    fn variables_are_replaced_as_keycloak_does() {
        for (text, expected) in [
            ("no variable", "no variable"),
            ("https://${HOST}/", "https://shop.example.test/"),
            ("${URL}", "https://shop.example.test/cb"),
            ("${NONE:default}", "default"),
            ("${NONE:}", ""),
            ("${EMPTY:x}", ""),
            ("${NONE:a:b}", "a:b"),
            ("${NONE:${HOST}}", "shop.example.test"),
            ("${NONE,HOST}", "shop.example.test"),
            ("${NONE,OTHER:x}", "x"),
            ("${NONE:openid,USER}", "openid,USER"),
            ("${NONE,USER:x}", "ana"),
            ("${NONE,OTHER,USER}", "${NONE,OTHER,USER}"),
            ("${WHOLE:key}", "whole"),
            ("${role_admin}", "${role_admin}"),
            ("${NONE:{\"a\":1}}", "{\"a\":1}"),
            ("$HOST $$ ${/} ${}", "$HOST $$ / ${}"),
            ("${open ${HOST}", "${open shop.example.test"),
        ] {
            assert_eq!(replaced(text).unwrap(), expected, "{text}");
        }
        assert!(replaced("${LOOP}").is_err());
    }

    #[test]
    fn a_value_stays_inside_its_string() {
        for (text, expected) in [
            (r#"{"a":"${SECRET}"}"#, json!({ "a": SECRET })),
            (r#"{"a":"${OUTER}"}"#, json!({ "a": format!("<{SECRET}>") })),
            (r#"{"a":"${NONE:${SECRET}}"}"#, json!({ "a": SECRET })),
            (r#"{"a":"${NONE:x\"y\\}"}"#, json!({ "a": "x\"y\\" })),
            (r#"{"${USER}":"\"${USER}"}"#, json!({ "ana": "\"ana" })),
            // Not closed: the brace after the string is the object's.
            (
                r#"{"a":"${USER","b":{"c":"x}${USER}"}}"#,
                json!({ "a": "${USER", "b": { "c": "x}ana" } }),
            ),
        ] {
            assert_eq!(read_json(text).unwrap(), expected, "{text}");
        }
    }

    #[test]
    fn outside_a_string_a_variable_is_one_value() {
        let read = read_json(r#"{"a": ${FLAG}, "b": ${NONE:7}, "c": ${NONE:"x"}}"#);
        assert_eq!(read.unwrap(), json!({ "a": true, "b": 7, "c": "x" }));
        for name in ["BREAKS", "LIST", "USER", "EMPTY", "NONE"] {
            let error = read_json(&format!("{{\"a\": ${{{name}}}}}")).unwrap_err();
            assert!(error.contains(&format!("variable {name}")), "{error}");
            assert!(
                !error.contains("admin") && !error.contains("ana"),
                "{error}"
            );
        }
    }

    #[test]
    fn variables_cannot_grow_without_end() {
        for last in ["0123456789", ""] {
            let grow = |name: &str| match name.strip_prefix('V')?.parse::<u32>().ok()? {
                0 => Some(last.to_string()),
                level => Some(format!("${{V{}}}", level - 1).repeat(20)),
            };
            let error = Replacer::new(&grow).json("\"${V12}\"").unwrap_err();
            assert!(error.contains("too much text"), "{error}");
        }
    }

    #[test]
    fn nested_undefined_variables_stay_linear() {
        let none = |_: &str| None;
        let mut expr = "x".to_string();
        for i in 0..MAX_DEPTH {
            expr = format!("${{UNSET_{i}_{expr}}}");
        }
        let quoted = format!("\"{expr}\"");
        let out = Replacer::new(&none).json(&quoted).unwrap();
        assert_eq!(out, quoted);
    }

    #[test]
    fn a_variable_that_stays_is_named() {
        let mut found = BTreeSet::new();
        let realm = json!({ "a": ["x${SECRET:not this}"], "b": "${role_admin}",
            "${KEY}": "${FIRST,SECOND:x}", "c": "${OPEN", "d": "${NOT:${INNER}}" });
        variables(&realm, &mut found);
        let expected = ["FIRST", "INNER", "KEY", "NOT", "SECOND", "SECRET"];
        assert_eq!(found.into_iter().collect::<Vec<_>>(), expected);
    }

    #[test]
    fn files_with_users_are_told_by_their_names() {
        assert_eq!(
            user_file("a-users-10.json"),
            Some(("a", "users", (2, "10".to_string())))
        );
        let federated = Some(("a", "federatedUsers", (0, String::new())));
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

    #[test]
    fn a_directory_is_read_realm_by_realm() {
        let users = |realm: &str, field: &str, name: &str| json!({ "realm": realm, field: [{ "username": name }] });
        let folder = Folder::new(&[
            (
                "a-realm.json",
                json!({ "realm": "a", "displayName": "${A_NAME}" }),
            ),
            ("a-federated-realm.json", json!({ "realm": "a-federated" })),
            ("master-realm.json", json!({ "realm": "master" })),
            ("a-users-10.json", users("a", "users", "second")),
            ("a-users-9.json", users("a", "users", "first")),
            (
                "a-federated-users-0.json",
                users("a", "federatedUsers", "x"),
            ),
            (
                "a-federated-users-1.json",
                users("a-federated", "users", "y"),
            ),
        ]);
        // Not a file, whatever its name.
        std::fs::create_dir(folder.0.join("b-realm.json")).unwrap();
        let realms = folder.read().unwrap();
        assert_eq!(names(&realms), ["master", "a", "a-federated"]);
        let a = &realms[1].export;
        assert_eq!(a.users[0].username, "first");
        assert_eq!(a.users[1].username, "second");
        assert_eq!(a.rest["federatedUsers"].as_array().unwrap().len(), 1);
        assert_eq!(realms[2].export.users[0].username, "y");
        // Named for the realm they are in.
        let kept = realms.iter().map(|realm| realm.variables.len());
        assert_eq!(kept.collect::<Vec<_>>(), [0, 1, 0]);
    }

    #[test]
    fn a_file_of_users_is_of_the_realm_its_name_says() {
        // Only a file of federated users can be of two realms.
        let folder = Folder::new(&[
            ("a-realm.json", json!({ "realm": "a" })),
            ("a-federated-realm.json", json!({ "realm": "a-federated" })),
            (
                "a-users-0.json",
                json!({ "realm": "a-federated", "users": [] }),
            ),
        ]);
        assert!(folder.read().unwrap_err().contains("not a"));
    }

    #[test]
    fn two_realms_do_not_differ_by_case_only() {
        let folder = Folder::new(&[(
            "all.json",
            json!([{ "realm": "shop" }, { "realm": "Shop" }]),
        )]);
        let file = folder.0.join("all.json");
        let error = Reader::default().file(&file).unwrap_err();
        assert!(error.contains("twice"), "{error}");
        // Two files whose names a disk that ignores case tells apart.
        let folder = Folder::new(&[
            ("Shop-realm.json", json!({ "realm": "Shop" })),
            ("shop-realm.json", json!({ "realm": "shop" })),
        ]);
        let one = std::fs::read_dir(&folder.0).unwrap().count() == 1;
        assert!(one || folder.read().unwrap_err().contains("twice"));
    }

    #[test]
    fn a_file_has_master_first_too() {
        let folder = Folder::new(&[("all.json", json!([{ "realm": "a" }, { "realm": "master" }]))]);
        let realms = Reader::default().file(&folder.0.join("all.json")).unwrap();
        assert_eq!(names(&realms), ["master", "a"]);
    }

    /// Not on macOS, whose file systems have no such names.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_name_that_is_not_text_is_an_error() {
        use std::os::unix::ffi::OsStrExt;
        let folder = Folder::new(&[("a-realm.json", json!({ "realm": "a" }))]);
        let name = std::ffi::OsStr::from_bytes(b"\xff-realm.json");
        std::fs::write(folder.0.join(name), "{}").unwrap();
        assert!(folder.read().unwrap_err().contains("not UTF-8"));
    }
}
