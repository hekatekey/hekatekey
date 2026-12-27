//! Queries (RFC 7644 §3.4.2) on `/Users`, `/Groups` and the server root,
//! by GET or by POST `/.search` (§3.4.3).
//!
//! The organization's resources are rendered, filtered, sorted and paged
//! in memory; a filtered (or server-root) query matching more than the
//! `scim.maxFilterResults` setting is refused with `tooMany`, and no page
//! is longer than `scim.maxResults`. A filter in a GET URL that tests the
//! password is refused with `sensitive` (403): send it in a `/.search`
//! body instead (§7.5.2).

use hekatekey_identity::scim::path::AttrPath;
use hekatekey_identity::scim::query::{list_response, ListQuery};
use hekatekey_identity::scim::schema::ResourceKind;
use hekatekey_identity::scim::{ScimError, ScimType};
use serde_json::Value;

use super::render;
use super::service::{all_groups, all_users, Ctx};

fn names_password(path: &AttrPath) -> bool {
    path.attr.eq_ignore_ascii_case("password")
}

fn names_meta_version(path: &AttrPath) -> bool {
    path.attr.eq_ignore_ascii_case("meta")
        && (path.sub.is_none()
            || path
                .sub
                .as_deref()
                .is_some_and(|sub| sub.eq_ignore_ascii_case("version")))
}

/// Run `query` over the organization's resources of `kinds`.
pub(crate) async fn run(
    ctx: &Ctx,
    kinds: &[ResourceKind],
    query: ListQuery,
    from_url: bool,
) -> Result<Value, ScimError> {
    if let Some(filter) = &query.filter {
        if from_url && filter.mentions(&names_password) {
            return Err(ScimError::new(
                403,
                Some(ScimType::Sensitive),
                "filters on the password must not appear in a URL; use POST /.search",
            ));
        }
        filter.validate(kinds)?;
    }
    let needs_version_upfront = query
        .filter
        .as_ref()
        .is_some_and(|filter| filter.mentions(&names_meta_version))
        || query.sort_by.as_ref().is_some_and(names_meta_version);
    let mut resources: Vec<(ResourceKind, Value)> = Vec::new();
    for kind in kinds {
        let rendered = match kind {
            ResourceKind::User => all_users(ctx, needs_version_upfront).await?,
            ResourceKind::Group => all_groups(ctx, needs_version_upfront).await?,
        };
        resources.extend(rendered.into_iter().map(|resource| (*kind, resource)));
    }
    let settings = &ctx.settings.scim;
    let (total, page) = query.run(resources, settings.max_results);
    if (query.filter.is_some() || kinds.len() > 1) && total > settings.max_filter_results {
        return Err(ScimError::bad_request(
            ScimType::TooMany,
            format!(
                "the query matches {total} resources, more than the {} this server processes; narrow the filter",
                settings.max_filter_results
            ),
        ));
    }
    let resources = page
        .into_iter()
        .map(|(kind, resource)| {
            let resource = if needs_version_upfront {
                resource
            } else {
                render::with_version(resource).0
            };
            query.projection.apply(kind, &resource)
        })
        .collect();
    Ok(list_response(total, query.start_index, resources))
}
