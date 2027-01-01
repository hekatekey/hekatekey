//! The two names of a client under a realm: Hekatekey's client id (`wsc_…`,
//! unique in the deployment) and the Keycloak `clientId` it was imported or
//! created with, unique in its realm only.
//!
//! Hekatekey stores and compares its own id everywhere. What a client sends
//! under a realm is mapped to it ([`resolve`]) and what the client gets back
//! names it by its `clientId` ([`published`]), so an application configured
//! for Keycloak only ever sees the id it is configured with. Signed input
//! (client assertions, request objects) is never rewritten: its signature is
//! checked over the bytes received, and it may name the client by either id
//! ([`named_in`]).
//!
//! Every mapping is inside the current realm's organization. Outside a realm
//! ([`super::current`]) nothing is mapped: a `clientId` alone does not say
//! which realm's client it is.

use hekatekey_core::Error;
use hekatekey_identity::cimd::is_metadata_document_client_id;
use hekatekey_identity::oauth_client::looks_like_client_id;
use hekatekey_identity::token::FIRST_PARTY_CLIENT_ID;
use uuid::Uuid;

/// The Hekatekey id of the current realm's client with Keycloak `clientId`
/// `raw`. `None` outside a realm, for a `clientId` the realm does not have,
/// and for a Hekatekey id, which always names its own client.
pub(crate) async fn resolve(raw: &str) -> Result<Option<String>, Error> {
    if looks_like_client_id(raw) {
        return Ok(None);
    }
    match super::current() {
        Some(realm) => {
            realm
                .keycloak()
                .hekatekey_client_id(realm.org_id, raw)
                .await
        }
        None => Ok(None),
    }
}

/// The id client `client_id` (a Hekatekey id) is known by to applications:
/// under a realm its Keycloak `clientId` there, else `client_id` itself —
/// also for a client of another organization that the operator lets sign in
/// everywhere: its `clientId` may be a different client's here.
pub(crate) async fn published(client_id: &str) -> Result<String, Error> {
    let Some(realm) = super::current() else {
        return Ok(client_id.to_string());
    };
    Ok(realm
        .keycloak()
        .keycloak_client_id(realm.org_id, client_id)
        .await?
        // [`resolve`] takes a value of this form for a Hekatekey id, so a
        // `clientId` like it would not come back to this client.
        .filter(|keycloak_id| !looks_like_client_id(keycloak_id))
        .unwrap_or_else(|| client_id.to_string()))
}

/// The id by which signed input from client `client_id` must name it:
/// `claimed` (read before verification) when it is one of the client's two
/// ids, else `client_id`, which then does not match and is refused.
pub(crate) async fn named_in(client_id: &str, claimed: Option<&str>) -> Result<String, Error> {
    if let Some(claimed) = claimed.filter(|claimed| *claimed != client_id) {
        if published(client_id).await? == claimed {
            return Ok(claimed.to_string());
        }
    }
    Ok(client_id.to_string())
}

/// Whether `client_id` has a form Hekatekey gives a reserved meaning of its
/// own in an access token's `client_id` claim: an OAuth client's internal id,
/// an API key's id, or the first-party session client.
fn is_reserved_native(client_id: &str) -> bool {
    looks_like_client_id(client_id)
        || client_id == FIRST_PARTY_CLIENT_ID
        || Uuid::parse_str(client_id).is_ok()
}

/// The `client_id` claim of an access token for client `client_id`: the
/// [`published`] id (including realm-registered URL `clientId`s), except an id
/// whose shape would collide with a reserved native identifier ([`from_claim`]).
pub(crate) async fn claim(client_id: &str) -> Result<String, Error> {
    let published = published(client_id).await?;
    Ok(if is_reserved_native(&published) {
        client_id.to_string()
    } else {
        published
    })
}

/// The Hekatekey id behind the `client_id` claim of a verified access token
/// ([`claim`] reversed). Realm-registered URL `clientId`s resolve to their
/// client before falling back to CIMD metadata document URLs.
/// `None`: the realm has no such client any more.
pub(crate) async fn from_claim(claimed: &str) -> Result<Option<String>, Error> {
    if super::current().is_none() || is_reserved_native(claimed) {
        return Ok(Some(claimed.to_string()));
    }
    if let Some(resolved) = resolve(claimed).await? {
        return Ok(Some(resolved));
    }
    if is_metadata_document_client_id(claimed) {
        return Ok(Some(claimed.to_string()));
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids_with_a_meaning_of_their_own_are_native() {
        for native in [
            "wsc_AAAAAAAAAAAAAAAAAAAAAA",
            FIRST_PARTY_CLIENT_ID,
            "6f1c3b0e-2d4a-4c8e-9b7f-1a2b3c4d5e6f",
        ] {
            assert!(is_reserved_native(native), "{native}");
        }
        for keycloak in [
            "acme-web",
            "wsc_web",
            "hekatekey",
            "account",
            "https://app.example.test/client.json",
        ] {
            assert!(!is_reserved_native(keycloak), "{keycloak}");
        }
    }

    #[tokio::test]
    async fn outside_a_realm_no_id_is_mapped() {
        assert_eq!(resolve("acme-web").await.unwrap(), None);
        assert_eq!(published("wsc_x").await.unwrap(), "wsc_x");
        assert_eq!(claim("wsc_x").await.unwrap(), "wsc_x");
        assert_eq!(named_in("wsc_x", Some("acme-web")).await.unwrap(), "wsc_x");
        assert_eq!(
            from_claim("acme-web").await.unwrap().as_deref(),
            Some("acme-web")
        );
    }
}
