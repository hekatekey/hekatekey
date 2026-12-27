//! Query parameters of a list (RFC 7644 §3.4.2) or a SearchRequest
//! (§3.4.3), and what they do to a set of resources: filter, sort, page.
//!
//! - `startIndex` is 1-based; anything below 1 is 1 (§3.4.2.4).
//! - `count` is capped at the service provider's maximum; a negative count
//!   is 0, which returns only `totalResults`.
//! - `sortOrder` defaults to ascending; resources without a value for
//!   `sortBy` sort last ascending and first descending (§3.4.2.3); strings
//!   sort per the attribute's `caseExact`.
//! - Parameter names are matched case-insensitively and unknown parameters
//!   are ignored (§3.4.2).

use std::cmp::Ordering;
use std::collections::HashMap;

use chrono::{DateTime, FixedOffset};
use serde_json::{json, Value};

use super::error::ScimError;
use super::filter::{self, raw_values, Filter, Scope};
use super::path::AttrPath;
use super::precis::fold;
use super::projection::Projection;
use super::schema::{AttrType, ResourceKind};
use super::{LIST_RESPONSE_SCHEMA, SEARCH_REQUEST_SCHEMA};

/// A parsed query.
#[derive(Clone, Debug, Default)]
pub struct ListQuery {
    pub filter: Option<Filter>,
    /// The raw filter text (for callers that inspect it).
    pub filter_text: Option<String>,
    pub sort_by: Option<AttrPath>,
    pub descending: bool,
    /// 1-based.
    pub start_index: usize,
    /// `None`: the service provider's maximum.
    pub count: Option<usize>,
    pub projection: Projection,
}

fn parse_filter(raw: Option<&str>) -> Result<(Option<Filter>, Option<String>), ScimError> {
    match raw.map(str::trim).filter(|raw| !raw.is_empty()) {
        Some(raw) => Ok((Some(filter::parse(raw)?), Some(raw.to_string()))),
        None => Ok((None, None)),
    }
}

fn parse_sort(
    sort_by: Option<&str>,
    sort_order: Option<&str>,
) -> Result<(Option<AttrPath>, bool), ScimError> {
    let sort_by = match sort_by.map(str::trim).filter(|raw| !raw.is_empty()) {
        Some(raw) => Some(
            AttrPath::parse(raw).map_err(|e| ScimError::invalid_value(format!("sortBy: {e}")))?,
        ),
        None => None,
    };
    let descending = match sort_order.map(str::trim) {
        Some(order) if order.eq_ignore_ascii_case("descending") => true,
        Some(order) if order.eq_ignore_ascii_case("ascending") || order.is_empty() => false,
        None => false,
        Some(other) => {
            return Err(ScimError::invalid_value(format!(
                "sortOrder must be ascending or descending, not {other:?}"
            )))
        }
    };
    Ok((sort_by, descending))
}

fn start_index(raw: Option<i64>) -> usize {
    raw.filter(|i| *i >= 1).unwrap_or(1) as usize
}

fn count(raw: Option<i64>) -> Option<usize> {
    raw.map(|c| c.max(0) as usize)
}

fn integer_param(raw: Option<&str>, name: &str) -> Result<Option<i64>, ScimError> {
    match raw.map(str::trim).filter(|raw| !raw.is_empty()) {
        None => Ok(None),
        Some(raw) => raw
            .parse::<i64>()
            .map(Some)
            .map_err(|_| ScimError::invalid_value(format!("{name} must be an integer"))),
    }
}

impl ListQuery {
    /// From query parameters (names case-insensitive, unknown ones ignored).
    pub fn from_params(params: &HashMap<String, String>) -> Result<ListQuery, ScimError> {
        let get = |name: &str| {
            params
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case(name))
                .map(|(_, v)| v.as_str())
        };
        let (filter, filter_text) = parse_filter(get("filter"))?;
        let (sort_by, descending) = parse_sort(get("sortBy"), get("sortOrder"))?;
        Ok(ListQuery {
            filter,
            filter_text,
            sort_by,
            descending,
            start_index: start_index(integer_param(get("startIndex"), "startIndex")?),
            count: count(integer_param(get("count"), "count")?),
            projection: Projection::from_params(get("attributes"), get("excludedAttributes")),
        })
    }

    /// From a SearchRequest body (RFC 7644 §3.4.3), which must list the
    /// SearchRequest schema (400 `invalidSyntax` otherwise).
    pub fn from_search_request(body: &Value) -> Result<ListQuery, ScimError> {
        let object = body
            .as_object()
            .ok_or_else(|| ScimError::invalid_syntax("a SearchRequest is a JSON object"))?;
        let get = |name: &str| {
            object
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case(name))
                .map(|(_, v)| v)
        };
        let listed = get("schemas")
            .and_then(Value::as_array)
            .is_some_and(|schemas| {
                schemas
                    .iter()
                    .filter_map(Value::as_str)
                    .any(|s| s.eq_ignore_ascii_case(SEARCH_REQUEST_SCHEMA))
            });
        if !listed {
            return Err(ScimError::invalid_syntax(format!(
                "a SearchRequest must list {SEARCH_REQUEST_SCHEMA} in schemas"
            )));
        }
        let string = |name: &str| -> Result<Option<&str>, ScimError> {
            match get(name) {
                None | Some(Value::Null) => Ok(None),
                Some(Value::String(s)) => Ok(Some(s.as_str())),
                Some(_) => Err(ScimError::invalid_value(format!("{name} must be a string"))),
            }
        };
        let list = |name: &str| -> Result<Vec<String>, ScimError> {
            match get(name) {
                None | Some(Value::Null) => Ok(Vec::new()),
                Some(Value::Array(items)) => items
                    .iter()
                    .map(|item| {
                        item.as_str().map(str::to_string).ok_or_else(|| {
                            ScimError::invalid_value(format!("{name} holds attribute names"))
                        })
                    })
                    .collect(),
                // Tolerated: a comma-separated string like the query form.
                Some(Value::String(s)) => Ok(s.split(',').map(str::to_string).collect()),
                Some(_) => Err(ScimError::invalid_value(format!("{name} must be an array"))),
            }
        };
        let integer = |name: &str| -> Result<Option<i64>, ScimError> {
            match get(name) {
                None | Some(Value::Null) => Ok(None),
                Some(Value::Number(n)) => n
                    .as_i64()
                    .map(Some)
                    .ok_or_else(|| ScimError::invalid_value(format!("{name} must be an integer"))),
                Some(Value::String(s)) => integer_param(Some(s), name),
                Some(_) => Err(ScimError::invalid_value(format!(
                    "{name} must be an integer"
                ))),
            }
        };
        let (filter, filter_text) = parse_filter(string("filter")?)?;
        let (sort_by, descending) = parse_sort(string("sortBy")?, string("sortOrder")?)?;
        Ok(ListQuery {
            filter,
            filter_text,
            sort_by,
            descending,
            start_index: start_index(integer("startIndex")?),
            count: count(integer("count")?),
            projection: Projection::from_lists(&list("attributes")?, &list("excludedAttributes")?),
        })
    }

    /// Filter, sort and page `resources` (full representations, each with
    /// its type). Returns `totalResults` and the page. The filter must have
    /// been validated for the types involved.
    pub fn run(
        &self,
        mut resources: Vec<(ResourceKind, Value)>,
        max_results: usize,
    ) -> (usize, Vec<(ResourceKind, Value)>) {
        if let Some(filter) = &self.filter {
            let prepared = filter.prepare();
            resources.retain(|(kind, resource)| prepared.matches(*kind, resource));
        }
        if let Some(sort_by) = &self.sort_by {
            sort(&mut resources, sort_by, self.descending);
        }
        let total = resources.len();
        let count = self.count.unwrap_or(max_results).min(max_results);
        let page = resources
            .into_iter()
            .skip(self.start_index - 1)
            .take(count)
            .collect();
        (total, page)
    }
}

/// A sortable value.
#[derive(Clone, Debug, PartialEq)]
enum SortKey {
    Bool(bool),
    Number(f64),
    Time(DateTime<FixedOffset>),
    Text(String),
}

impl SortKey {
    fn compare(&self, other: &SortKey) -> Ordering {
        match (self, other) {
            (SortKey::Bool(a), SortKey::Bool(b)) => a.cmp(b),
            (SortKey::Number(a), SortKey::Number(b)) => a.partial_cmp(b).unwrap_or(Ordering::Equal),
            (SortKey::Time(a), SortKey::Time(b)) => a.cmp(b),
            (SortKey::Text(a), SortKey::Text(b)) => a.cmp(b),
            // Mixed kinds (a root query over two types): by kind name.
            (a, b) => a.rank().cmp(&b.rank()),
        }
    }

    fn rank(&self) -> u8 {
        match self {
            SortKey::Bool(_) => 0,
            SortKey::Number(_) => 1,
            SortKey::Time(_) => 2,
            SortKey::Text(_) => 3,
        }
    }
}

/// The value `path` sorts `resource` by: for a multi-valued attribute its
/// primary value, else its first.
fn sort_key(kind: ResourceKind, resource: &Value, path: &AttrPath) -> Option<SortKey> {
    let (def, values) = raw_values(resource, Scope::Resource(kind), path);
    let def = def?;
    let (def, value) = if def.is_complex() {
        let value_def = def.sub("value")?;
        let element = values
            .iter()
            .find(|e| e.get("primary") == Some(&Value::Bool(true)))
            .or(values.first())?;
        (value_def, element.get("value")?)
    } else {
        (def, *values.first()?)
    };
    match def.ty {
        AttrType::Boolean => value.as_bool().map(SortKey::Bool),
        AttrType::Integer | AttrType::Decimal => value.as_f64().map(SortKey::Number),
        AttrType::DateTime => value
            .as_str()
            .and_then(filter::parse_datetime)
            .map(SortKey::Time),
        _ => value
            .as_str()
            .map(|s| SortKey::Text(fold(s, def.case_exact))),
    }
}

/// Stable sort by `path`; resources without a value go last ascending,
/// first descending.
pub fn sort(resources: &mut Vec<(ResourceKind, Value)>, path: &AttrPath, descending: bool) {
    let mut keyed: Vec<(Option<SortKey>, (ResourceKind, Value))> = std::mem::take(resources)
        .into_iter()
        .map(|(kind, resource)| (sort_key(kind, &resource, path), (kind, resource)))
        .collect();
    keyed.sort_by(|(a, _), (b, _)| {
        let ordering = match (a, b) {
            (Some(a), Some(b)) => a.compare(b),
            (Some(_), None) => Ordering::Less,
            (None, Some(_)) => Ordering::Greater,
            (None, None) => Ordering::Equal,
        };
        if descending {
            ordering.reverse()
        } else {
            ordering
        }
    });
    *resources = keyed.into_iter().map(|(_, resource)| resource).collect();
}

/// A ListResponse (RFC 7644 §3.4.2): `totalResults`, `startIndex`,
/// `itemsPerPage` and `Resources` are always present.
pub fn list_response(total: usize, start_index: usize, resources: Vec<Value>) -> Value {
    json!({
        "schemas": [LIST_RESPONSE_SCHEMA],
        "totalResults": total,
        "startIndex": start_index,
        "itemsPerPage": resources.len(),
        "Resources": resources,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn params(pairs: &[(&str, &str)]) -> HashMap<String, String> {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    fn users(names: &[Option<&str>]) -> Vec<(ResourceKind, Value)> {
        names
            .iter()
            .enumerate()
            .map(|(i, name)| {
                let mut user = json!({ "id": i.to_string() });
                if let Some(name) = name {
                    user["userName"] = json!(name);
                }
                (ResourceKind::User, user)
            })
            .collect()
    }

    fn ids(page: &[(ResourceKind, Value)]) -> Vec<String> {
        page.iter()
            .map(|(_, v)| v["id"].as_str().unwrap().to_string())
            .collect()
    }

    // req: rfc7644-3.4.2.4-a, rfc7644-3.4.2.4-b, rfc7644-3.4.2.4-c
    #[test]
    fn start_index_and_count_are_clamped() {
        let q = ListQuery::from_params(&params(&[("startIndex", "0"), ("count", "-5")])).unwrap();
        assert_eq!((q.start_index, q.count), (1, Some(0)));
        let (total, page) = q.run(users(&[Some("a"), Some("b")]), 100);
        assert_eq!((total, page.len()), (2, 0));
        let q = ListQuery::from_params(&params(&[("STARTINDEX", "2"), ("count", "1")])).unwrap();
        let (total, page) = q.run(users(&[Some("a"), Some("b"), Some("c")]), 100);
        assert_eq!((total, ids(&page)), (3, vec!["1".to_string()]));
        // Never more than the maximum, whatever was asked.
        let q = ListQuery::from_params(&params(&[("count", "50")])).unwrap();
        let (_, page) = q.run(users(&[Some("a"), Some("b"), Some("c")]), 2);
        assert_eq!(page.len(), 2);
        assert!(ListQuery::from_params(&params(&[("count", "many")])).is_err());
    }

    // req: rfc7644-3.4.2.3-b, rfc7644-3.4.2.3-c, rfc7644-3.4.2.3-d
    #[test]
    fn sorting_follows_sort_by_order_and_case_exactness() {
        let q = ListQuery::from_params(&params(&[("sortBy", "userName")])).unwrap();
        assert!(!q.descending, "ascending by default");
        let (_, page) = q.run(users(&[Some("b"), None, Some("A"), Some("c")]), 10);
        // userName is case-insensitive: A < b < c; no value last.
        assert_eq!(ids(&page), ["2", "0", "3", "1"]);
        let q = ListQuery::from_params(&params(&[
            ("sortBy", "userName"),
            ("sortOrder", "Descending"),
        ]))
        .unwrap();
        let (_, page) = q.run(users(&[Some("b"), None, Some("A"), Some("c")]), 10);
        assert_eq!(ids(&page), ["1", "3", "0", "2"]);
        // id is case-exact: "B" < "a".
        let mut resources = vec![
            (ResourceKind::User, json!({ "id": "a" })),
            (ResourceKind::User, json!({ "id": "B" })),
        ];
        sort(&mut resources, &AttrPath::simple("id"), false);
        assert_eq!(ids(&resources), ["B", "a"]);
        assert!(ListQuery::from_params(&params(&[("sortOrder", "sideways")])).is_err());
    }

    #[test]
    fn multi_valued_attributes_sort_by_their_primary_value() {
        let mut resources = vec![
            (
                ResourceKind::User,
                json!({ "id": "1", "emails": [{ "value": "z@x" }, { "value": "a@x", "primary": true }] }),
            ),
            (
                ResourceKind::User,
                json!({ "id": "2", "emails": [{ "value": "m@x" }] }),
            ),
        ];
        sort(&mut resources, &AttrPath::simple("emails"), false);
        assert_eq!(ids(&resources), ["1", "2"]);
    }

    // req: rfc7644-3.4.3-b
    #[test]
    fn a_search_request_needs_its_schema() {
        let err = ListQuery::from_search_request(&json!({ "filter": "userName pr" })).unwrap_err();
        assert_eq!(
            err.scim_type,
            Some(super::super::error::ScimType::InvalidSyntax)
        );
        let q = ListQuery::from_search_request(&json!({
            "schemas": [SEARCH_REQUEST_SCHEMA],
            "attributes": ["userName"],
            "filter": "userName sw \"a\"",
            "startIndex": 1,
            "count": 10
        }))
        .unwrap();
        assert!(q.filter.is_some());
        assert_eq!(q.count, Some(10));
        assert!(q.projection.has_attributes());
    }

    // req: rfc7644-3.4.2-b, rfc7644-3.4.2-c, rfc7644-3.4.2-d, rfc7644-3.4.2-e
    #[test]
    fn a_list_response_always_carries_its_counts() {
        let body = list_response(0, 1, Vec::new());
        assert_eq!(body["schemas"], json!([LIST_RESPONSE_SCHEMA]));
        assert_eq!(body["totalResults"], 0);
        assert_eq!(body["startIndex"], 1);
        assert_eq!(body["itemsPerPage"], 0);
        let body = list_response(3, 2, vec![json!({ "id": "x" })]);
        assert_eq!(body["Resources"].as_array().unwrap().len(), 1);
        assert_eq!(body["itemsPerPage"], 1);
    }

    // req: rfc7644-3.4.2-a
    #[test]
    fn unknown_parameters_are_ignored() {
        let q = ListQuery::from_params(&params(&[("utm_source", "x"), ("filter", "")])).unwrap();
        assert!(q.filter.is_none());
    }
}
