# OpenID conformance: FAPI 2.0 Security Profile and Message Signing (final)

Suite `5.3.1` (revision `440eec8`), run locally with
`conformance/docker-compose.yml` against `hekatekey serve` behind
`https://hekatekey-fapi.test` (`conformance/fapi-setup.sh`, then
`conformance/fapi-run.sh`), on `main` at
`cc4f3cd` (version 0.2.1 and what `main` gained since). Date: 2026-12-25.

The deployment runs under `fapiProfile: fapi2-security`; the Message
Signing clients are raised to `fapi2-message-signing` by client policy,
the signed-requests-only pair registers `require_signed_request_object`,
and the mTLS + DPoP pair registers `dpop_bound_access_tokens`. Clients
authenticate with `private_key_jwt` (PS256 keys) or
`self_signed_tls_client_auth` (self-signed P-256 certificates, forwarded by
the Caddy front); `fapi_profile=plain_fapi`, static clients, discovery.
Without OpenID Connect the protected resource is hekatekey-resource's
`protected_api` example (introspection mode); with it, UserInfo.

| Plan | Variant | Modules | PASSED | WARNING, key type only | WARNING, other | REVIEW | SKIPPED | FAILED |
|---|---|---|---|---|---|---|---|---|
| Security Profile (`Wp6HkvszYc7eB`) | openid=openid_connect, client_auth_type=private_key_jwt, sender_constrain=dpop | 56 | 1 | 52 | 2 | 1 | 0 | 0 |
| Message Signing (`NsRv0SHmUgDy1`) | openid=openid_connect, client_auth_type=mtls, sender_constrain=mtls, fapi_request_method=signed_non_repudiation, fapi_response_mode=jarm | 51 | 1 | 47 | 2 | 1 | 0 | 0 |
| Message Signing (`REIVjOEVmEUMF`) | openid=openid_connect, client_auth_type=private_key_jwt, sender_constrain=dpop, fapi_request_method=signed_non_repudiation, fapi_response_mode=jarm | 70 | 1 | 66 | 2 | 1 | 0 | 0 |
| Security Profile (`SSE8zaoMc0YAJ`) | openid=openid_connect, client_auth_type=mtls, sender_constrain=dpop | 46 | 1 | 42 | 2 | 1 | 0 | 0 |
| Message Signing (`HSgNHxt2hwv0S`) | openid=openid_connect, client_auth_type=private_key_jwt, sender_constrain=dpop, fapi_request_method=signed_non_repudiation, fapi_response_mode=plain_response | 70 | 1 | 66 | 2 | 1 | 0 | 0 |
| Security Profile (`gege29Vq0bsZn`) | openid=openid_connect, client_auth_type=mtls, sender_constrain=mtls | 37 | 1 | 33 | 2 | 1 | 0 | 0 |
| Security Profile (`Xj5vhno15HMOv`) | openid=plain_oauth, client_auth_type=mtls, sender_constrain=mtls | 31 | 30 | 0 | 0 | 1 | 0 | 0 |
| Security Profile (`xa0w910R4P4sc`) | openid=plain_oauth, client_auth_type=mtls, sender_constrain=dpop | 40 | 39 | 0 | 0 | 1 | 0 | 0 |
| Security Profile (`TuwrD7ij9mMTP`) | openid=openid_connect, client_auth_type=private_key_jwt, sender_constrain=mtls | 47 | 1 | 43 | 2 | 1 | 0 | 0 |
| Security Profile (`6ywBaEihHka5R`) | openid=plain_oauth, client_auth_type=private_key_jwt, sender_constrain=dpop | 50 | 49 | 0 | 0 | 1 | 0 | 0 |
| Security Profile (`SA0mV6g03rsZq`) | openid=plain_oauth, client_auth_type=private_key_jwt, sender_constrain=mtls | 41 | 40 | 0 | 0 | 1 | 0 | 0 |
| Message Signing (`HhSdPIVWLDJvi`) | openid=openid_connect, client_auth_type=private_key_jwt, sender_constrain=dpop, fapi_request_method=unsigned, fapi_response_mode=jarm | 56 | 1 | 52 | 2 | 1 | 0 | 0 |

595 module runs: PASSED 166, WARNING for the key type only 401,
other WARNING 16, REVIEW 12.

Every plan finished with no FAILED module.

## Not PASSED, and why

- **WARNING, key type only**: `WarnOnUnusableJwksKeys`. Hekatekey's JWKS
  publishes ML-DSA keys (`kty` `AKP`) next to the classical ones, and the
  suite does not know that key type yet, so a module that reads the JWKS and
  has nothing else to report ends in WARNING. No other condition of these
  modules warned.
- **REVIEW** `fapi2-security-profile-final-par-attempt-to-use-request_uri-for-different-client`
  (every plan): a `request_uri` pushed by one client, presented by
  another, gets the error page (`invalid_request_uri`) and never a
  redirect — there is no redirect URI of that client to trust. The suite
  accepts an error page with a screenshot, which
  `conformance/review-uploader.py` uploaded; a certification submission
  needs a person to look at it.
- **WARNING, other** `fapi2-security-profile-final-happy-flow` and
  `fapi2-security-profile-final-test-claims-parameter-identity-claims`
  (OpenID Connect plans): `EnsureIdTokenDoesNotContainNonRequestedClaims` /
  `CheckForUnexpectedClaimsInIdToken` — ID tokens carry `org_id`, the
  organization the grant acts in (a Hekatekey claim token exchange relies
  on, `docs/integration.md`), and `sid`.

## Not run

- `fapi_profile` values other than `plain_fapi` (national ecosystems:
  Brazil, AU-CDR, ConnectID, UAE, KSA, Chile) and the client-credentials
  profile: they need ecosystem-specific APIs (consents, payments,
  arrangements) hekatekey does not implement.
- `authorization_request_type=rar` (RFC 9396): no variant with it in
  `conformance/fapi-run.sh` yet.
- `grant_management=enabled`: hekatekey does not implement Grant Management.
