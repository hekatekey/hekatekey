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
    let config = configured(&state).await?;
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
    let (jwks, active_count) = service
        .jwks_with_active_count()
        .await
        .map_err(|e| internal_error("loading the key set", e))?;
    let mut keys: Vec<JwkView> = jwks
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
        .collect();
    let active_len = active_count.min(keys.len());
    prioritize_active_keys(
        &mut keys[..active_len],
        config.settings.signing_algorithm,
        config.settings.response_signing_algorithm,
    );
    let body = JwksDocument { keys };
    let mut response = Json(body).into_response();
    response.headers_mut().insert(
        header::CACHE_CONTROL,
        HeaderValue::from_str(&format!("public, max-age={JWKS_MAX_AGE_SECONDS}")).expect("ascii"),
    );
    Ok(response)
}

/// Put the active key of `signing` first (then `response` if distinct) without
/// moving any `Next`/`Retiring` key ahead of `Active` keys. Legacy clients that
/// pick the first JWKS key get the realm's configured signing key.
fn prioritize_active_keys(
    active: &mut [JwkView],
    signing: SigningAlgorithm,
    response: SigningAlgorithm,
) {
    let mut slot = 0;
    for preferred in [signing, response] {
        let name = preferred.as_str();
        if let Some(rel) = active[slot..].iter().position(|jwk| jwk.alg == name) {
            let idx = slot + rel;
            if idx != slot {
                active[slot..=idx].rotate_right(1);
            }
            slot += 1;
        }
    }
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

#[cfg(test)]
mod tests {
    use super::*;

    fn jwk(alg: &str, kid: &str) -> JwkView {
        JwkView {
            kty: "RSA".to_string(),
            crv: None,
            x: None,
            y: None,
            n: None,
            e: None,
            akp_pub: None,
            kid: kid.to_string(),
            alg: alg.to_string(),
            use_: "sig".to_string(),
        }
    }

    #[test]
    fn prioritize_active_keys_orders_realm_algorithms_first_without_touching_tail() {
        let mut keys = [
            jwk("ES256", "act-es"),
            jwk("RS256", "act-rs"),
            jwk("PS256", "act-ps"),
            jwk("ML-DSA-65", "act-ml65"),
            jwk("RS256", "retiring-rs"),
        ];
        prioritize_active_keys(
            &mut keys[..4],
            SigningAlgorithm::Rs256,
            SigningAlgorithm::Ps256,
        );
        let kids: Vec<&str> = keys.iter().map(|k| k.kid.as_str()).collect();
        assert_eq!(
            kids,
            vec!["act-rs", "act-ps", "act-es", "act-ml65", "retiring-rs"]
        );

        let mut empty: Vec<JwkView> = Vec::new();
        prioritize_active_keys(&mut empty, SigningAlgorithm::Rs256, SigningAlgorithm::Rs256);
    }
}
