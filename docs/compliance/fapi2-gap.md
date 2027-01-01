# FAPI 2.0 — where hekatekey stands

Which requirements of the [FAPI 2.0 Security
Profile](https://openid.net/specs/fapi-security-profile-2_0-final.html) and
[FAPI 2.0 Message
Signing](https://openid.net/specs/fapi-message-signing-2_0-final.html)
(both final) hekatekey meets, for a client held to a FAPI profile
(`fapiProfile`: `fapi2-security` or `fapi2-message-signing`, for the
deployment, an organization or one client — see
[configuration.md](../configuration.md#fapi-20)). Both specifications are
claimed (`docs/compliance/claims.yaml`): every testable requirement is
covered by a test tagged with its id in `catalog/fapi2-sp.yaml` and
`catalog/fapi2-ms.yaml`. The OpenID Foundation's FAPI 2.0 plans (Security Profile and Message
Signing, final) pass for every `plain_fapi` variant run — see
[oidf-results/fapi2.md](oidf-results/fapi2.md).

Legend: **met** — the code does it; **deployment** — met by how hekatekey is
deployed (the TLS proxy).

## Authorization server (Security Profile §5.3.2)

| Requirement | Status | Notes |
|---|---|---|
| Publish RFC 8414 / OpenID Connect Discovery metadata | met | With path insertion; a FAPI deployment advertises only what FAPI allows. |
| Reject the resource owner password credentials grant | met | Not implemented (`unsupported_grant_type`). |
| Only confidential clients | met | Registration under a FAPI profile refuses public clients; a public client of a FAPI organization cannot authenticate. |
| Only sender-constrained access tokens, by mTLS or DPoP | met | Every token request of a FAPI client needs a DPoP proof or mutual TLS; the token is bound to the proof's key (`cnf.jkt`) or the certificate (`cnf.x5t#S256`). |
| Client authentication by mTLS or `private_key_jwt` only | met | At the token, PAR, introspection and revocation endpoints, whatever the client registered before the switch. |
| No open redirectors | met | Exact redirect URI matching; an unverified client or URI gets an error page. |
| `private_key_jwt`: only the issuer identifier, as a string, in `aud` | met | Token or PAR endpoint URLs and arrays are refused for FAPI clients (other clients keep RFC 7523/9126's latitude). |
| No refresh token rotation | met | A FAPI client's refresh returns the same refresh token, still bound to the client and its key; other clients keep rotation with reuse detection. |
| DPoP server nonces | met | Optional (`dpop.requireNonce`), at the token and PAR endpoints. |
| Authorization codes at most 60 s | met | Capped for FAPI clients whatever `oauth.authorizationCodeTtlSeconds` says. |
| DPoP authorization code binding (RFC 9449 §10) | met | `dpop_jkt` at the authorization or PAR endpoint, or a DPoP proof at PAR. |
| `iat`/`nbf` 0–10 s in the future accepted, over 60 s refused | met | The clock leeway for FAPI clients' JWTs is held to 10–60 s. |
| `response_type=code` only | met | |
| Client-authenticated PAR, and only PAR | met | `POST /oauth/par`; the authorization endpoint refuses anything else for a FAPI client. |
| PKCE with S256 required | met | No OpenID Connect `nonce` exception and no `requirePkce: false` for FAPI clients. |
| `redirect_uri` required in PAR | met | |
| `iss` in the authorization response (RFC 9207) | met | Inside the JWT under JARM. |
| No `http` redirect URIs except native loopback | met | Checked at registration and again at request time. |
| Reject a reused authorization code | met | And revoke what it produced. |
| No 307 redirects; 303 | met | Every redirect is 303. |
| PAR `expires_in` under 600 s | met | `oauth.pushedRequestTtlSeconds`, 10–599, default 60. |
| Consent shows the client and scopes | met | The hosted consent page. |
| Nonces of 64 characters | met | |
| No CORS at the authorization endpoint | met | |

## Message Signing (§5.3–5.6)

| Requirement | Status | Notes |
|---|---|---|
| Signed request objects at PAR, required and verified | met | `fapi2-message-signing`; PS256, ES256 or EdDSA. |
| `aud` the issuer (or an array containing it) | met | |
| `nbf` required, at most 60 minutes old | met | Applied to every FAPI client that signs its requests. |
| `exp` required, at most 60 minutes after `nbf` | met | |
| `typ: oauth-authz-req+jwt` accepted | met | |
| JARM responses, required | met | `jwt`, `query.jwt`, `form_post.jwt`; `iss` only inside the JWT. |
| Signed introspection responses (RFC 9701) | met | `Accept: application/token-introspection+jwt`. |
| Signed ID tokens | different | ML-DSA-65 or ML-DSA-87. FAPI 2.0 §5.4.1 names PS256, ES256 or EdDSA; this server does not sign with those. |
| `response_modes` client metadata | met | Restricts the modes a client may use. |

## Cryptography

| Requirement | Status | Notes |
|---|---|---|
| PS256, ES256 or EdDSA; never `none` | different | Client assertions, request objects and DPoP proofs of FAPI clients stay on PS256, ES256 or EdDSA. What this server signs is ML-DSA-65 or ML-DSA-87. |
| RSA keys ≥ 2048 bits, EC keys ≥ 224 bits | met | |
| Credentials with ≥ 128 bits of entropy | met | Codes, refresh tokens, `request_uri`s: 256 bits. |
| JWKS over TLS; no duplicate `kid`s served | met | Kids are RFC 7638 thumbprints. |
| Keys sharing a `kid` told apart by kty/use/alg/crv | met | Client key sets may reuse a `kid` for keys that differ in what they are for. |

## Resource servers (§5.3.4, `hekatekey-resource`)

| Requirement | Status | Notes |
|---|---|---|
| Tokens in the `Authorization` header only, never the query | met | |
| Validity, integrity, expiry and revocation | met | JWT (revocation at `exp`) or introspection (at once). |
| Scope checks with RFC 6750 errors | met | |
| Sender-constrained tokens verified | met | DPoP proofs and certificate thumbprints. |

## Network (§5.2)

| Requirement | Status | Notes |
|---|---|---|
| TLS only, TLS 1.2+, BCP 195 recommendations | deployment | TLS is terminated by the proxy (or rustls with `hekatekey serve --tls-cert`, which offers TLS 1.3 and ECDHE-AEAD TLS 1.2 suites). Pin the proxy to TLS 1.3, or TLS 1.2 with the BCP 195 recommended suites, for FAPI. |
| TLS server certificate checks on outgoing connections | met | Every fetch (JWKS, request objects, metadata documents) checks the certificate against the host name. |
| No TLS stripping (HSTS) on browser endpoints | deployment | The proxy sends HSTS. |
| `mtls_endpoint_aliases`, `use_mtls_endpoint_aliases` | met | `mtlsBaseUrl`; the client metadata is accepted. |
