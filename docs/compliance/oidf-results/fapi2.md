# OpenID conformance: FAPI 2.0 Security Profile and Message Signing (final)

Suite `5.3.1` (revision `4bfcdf8`), run locally with
`conformance/docker-compose.yml` against `hekatekey serve` behind
`https://hekatekey-fapi.test` (`conformance/fapi-setup.sh`, then
`conformance/fapi-run.sh`), on `feat/par-fapi` at `136efda`.
Date: 2026-09-26.

The deployment runs under `fapiProfile: fapi2-security`; the Message
Signing clients are raised to `fapi2-message-signing` by client policy,
the signed-requests-only pair registers `require_signed_request_object`,
and the mTLS + DPoP pair registers `dpop_bound_access_tokens`. Clients
authenticate with `private_key_jwt` (PS256 keys) or
`self_signed_tls_client_auth` (self-signed P-256 certificates, forwarded by
the Caddy front); `fapi_profile=plain_fapi`, static clients, discovery.
Without OpenID Connect the protected resource is hekatekey-resource's
`protected_api` example (introspection mode); with it, UserInfo.

| Plan | Variant | Modules | PASSED | WARNING | REVIEW | SKIPPED | FAILED |
|---|---|---|---|---|---|---|---|
| Message Signing (`PUvEcc7qme8vi`) | openid=openid_connect, client_auth_type=private_key_jwt, sender_constrain=dpop, fapi_request_method=signed_non_repudiation, fapi_response_mode=jarm | 66 | 63 | 2 | 1 | 0 | 0 |
| Security Profile (`sHOYSFJ7ljTBf`) | openid=openid_connect, client_auth_type=mtls, sender_constrain=dpop, fapi_request_method=unsigned, fapi_response_mode=plain_response | 46 | 43 | 2 | 1 | 0 | 0 |
| Security Profile (`YsJWsjj9HHJjo`) | openid=openid_connect, client_auth_type=private_key_jwt, sender_constrain=dpop, fapi_request_method=unsigned, fapi_response_mode=plain_response | 52 | 49 | 2 | 1 | 0 | 0 |
| Security Profile (`mfpCkC9S0K39U`) | openid=openid_connect, client_auth_type=mtls, sender_constrain=mtls, fapi_request_method=unsigned, fapi_response_mode=plain_response | 37 | 34 | 2 | 1 | 0 | 0 |
| Message Signing (`7YH73nKFPNZDu`) | openid=openid_connect, client_auth_type=mtls, sender_constrain=mtls, fapi_request_method=signed_non_repudiation, fapi_response_mode=jarm | 51 | 48 | 2 | 1 | 0 | 0 |
| Message Signing (`AT8mlG11BPe6D`) | openid=openid_connect, client_auth_type=private_key_jwt, sender_constrain=dpop, fapi_request_method=signed_non_repudiation, fapi_response_mode=plain_response | 66 | 63 | 2 | 1 | 0 | 0 |
| Security Profile (`H96E7CI3cvc6w`) | openid=plain_oauth, client_auth_type=mtls, sender_constrain=mtls, fapi_request_method=unsigned, fapi_response_mode=plain_response | 31 | 30 | 0 | 1 | 0 | 0 |
| Security Profile (`88wHRv2x0bwMs`) | openid=plain_oauth, client_auth_type=mtls, sender_constrain=dpop, fapi_request_method=unsigned, fapi_response_mode=plain_response | 40 | 39 | 0 | 1 | 0 | 0 |
| Security Profile (`qtcbTrQt3rcoM`) | openid=openid_connect, client_auth_type=private_key_jwt, sender_constrain=mtls, fapi_request_method=unsigned, fapi_response_mode=plain_response | 43 | 40 | 2 | 1 | 0 | 0 |
| Security Profile (`0zOJKHljOkJB7`) | openid=plain_oauth, client_auth_type=private_key_jwt, sender_constrain=dpop, fapi_request_method=unsigned, fapi_response_mode=plain_response | 46 | 45 | 0 | 1 | 0 | 0 |
| Security Profile (`AUMcu9wztUMLb`) | openid=plain_oauth, client_auth_type=private_key_jwt, sender_constrain=mtls, fapi_request_method=unsigned, fapi_response_mode=plain_response | 37 | 36 | 0 | 1 | 0 | 0 |
| Message Signing (`froB3xR98RsWX`) | openid=openid_connect, client_auth_type=private_key_jwt, sender_constrain=dpop, fapi_request_method=unsigned, fapi_response_mode=jarm | 52 | 49 | 2 | 1 | 0 | 0 |

567 module runs: PASSED 539, REVIEW 12, WARNING 16

Every plan finished with no FAILED module.

## Not PASSED, and why

- **REVIEW** `fapi2-security-profile-final-par-attempt-to-use-request_uri-for-different-client`
  (every plan): a `request_uri` pushed by one client, presented by
  another, gets the error page (`invalid_request_uri`) and never a
  redirect — there is no redirect URI of that client to trust. The suite
  accepts an error page with a screenshot, which
  `conformance/review-uploader.py` uploaded; a certification submission
  needs a person to look at it.
- **WARNING** `fapi2-security-profile-final-happy-flow` and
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
- `authorization_request_type=rar` and `grant_management=enabled`: RAR
  (RFC 9396) and Grant Management are not part of this branch.
