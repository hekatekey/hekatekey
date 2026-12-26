use super::*;

// ── discovery + JWKS ─────────────────────────────────────────────────────

pub(super) async fn discovery_response(state: &HekatekeyState) -> Result<Response, ApiError> {
    crate::oauth::discovery::metadata_response(state).await
}

/// Authorization-server metadata (RFC 8414) — the same document as OpenID
/// Connect discovery. When the issuer has a path component
/// (`https://id.example.com/tenant`), RFC 8414 §3 places the document at
/// `/.well-known/oauth-authorization-server/tenant`; it is served there
/// too, and still here.
#[utoipa::path(
    get,
    path = "/.well-known/oauth-authorization-server",
    security(()),
    tag = "tokens",
    responses(
        (status = 200, description = "Metadata", body = DiscoveryDocument),
        (status = 404, description = "Access tokens are not configured", body = ErrorResponse),
    )
)]
pub async fn oauth_authorization_server(
    State(state): State<HekatekeyState>,
) -> Result<Response, ApiError> {
    discovery_response(&state).await
}

/// The public keys access tokens are signed with: the active key, the next
/// one, and every retiring key whose window is still open. A verifier that meets an
/// unknown `kid` should refetch this once before rejecting.
#[utoipa::path(
    get,
    path = "/.well-known/jwks.json",
    security(()),
    tag = "tokens",
    responses(
        (status = 200, description = "The JWK Set", body = JwksDocument),
        (status = 404, description = "Access tokens are not configured", body = ErrorResponse),
    )
)]
pub async fn jwks(State(state): State<HekatekeyState>) -> Result<Response, ApiError> {
    configured(&state).await?;
    let service = &state.tokens;
    // Bootstraps the first key, so a verifier fetching the JWKS before any
    // token was minted still gets a usable key set. Sealed, it serves the
    // keys that exist.
    if !service.is_sealed() {
        for alg in SigningAlgorithm::ALL {
            service
                .signer(alg)
                .await
                .map_err(|e| internal_error("loading the signing key", e))?;
        }
    }
    let jwks = service
        .jwks()
        .await
        .map_err(|e| internal_error("loading the key set", e))?;
    let body = JwksDocument {
        keys: jwks
            .keys
            .iter()
            .map(|jwk| JwkView {
                kty: jwk.kty.clone(),
                crv: jwk.crv.clone(),
                x: jwk.x.clone(),
                y: jwk.y.clone(),
                n: jwk.n.clone(),
                e: jwk.e.clone(),
                akp_pub: jwk.akp_pub.clone(),
                kid: jwk.kid.clone(),
                alg: jwk.alg.clone(),
                use_: jwk.use_.clone(),
            })
            .collect(),
    };
    let mut response = Json(body).into_response();
    response.headers_mut().insert(
        header::CACHE_CONTROL,
        HeaderValue::from_str(&format!("public, max-age={JWKS_MAX_AGE_SECONDS}")).expect("ascii"),
    );
    Ok(response)
}

/// The path component of `issuer` (`/tenant` for
/// `https://id.example.com/tenant`), empty when there is none.
pub(super) fn issuer_path(issuer: &str) -> &str {
    let rest = issuer.split_once("://").map_or(issuer, |(_, rest)| rest);
    rest.find('/')
        .map_or("", |at| rest[at..].trim_end_matches('/'))
}

/// RFC 8414 §3 path insertion: the metadata of an issuer with a path,
/// served at `/.well-known/oauth-authorization-server{issuer-path}`. Any
/// other path under that prefix is a 404.
pub async fn oauth_authorization_server_for_issuer_path(
    State(state): State<HekatekeyState>,
    axum::extract::Path(requested): axum::extract::Path<String>,
) -> Result<Response, ApiError> {
    let config = configured(&state).await?;
    let expected = issuer_path(&config.issuer);
    if expected.is_empty() || expected.trim_start_matches('/') != requested.trim_end_matches('/') {
        return Err(ApiError::new(
            StatusCode::NOT_FOUND,
            "no such metadata document",
        ));
    }
    discovery_response(&state).await
}
