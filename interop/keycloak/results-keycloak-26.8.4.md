# Keycloak 26.8.4 differential result

Run on 2026-12-31 against `quay.io/keycloak/keycloak:latest` (Keycloak
26.8.4) and Hekatekey at base `ee6122a3`, with PostgreSQL. Both targets passed
all 12 python-keycloak and all 16 openid-client/keycloak-js/jose checks. The
existing differ reported the following 58 representation differences; `+`
marks values present only on that side and long JSON arrays are abbreviated
by `diff.py`.

| Where | Name | Hekatekey | Keycloak |
|---|---|---|---|
| discovery | `access_token_signing_alg_values_supported` | `["ML-DSA-65"]` | missing |
| discovery | `acr_values_supported` | +['urn:hekatekey:acr:1fa', 'urn:hekatekey:acr:2fa'] | +['0', '1'] |
| discovery | `authorization_encryption_alg_values_supported` | missing | `["ECDH-ES+A256KW", "ECDH-ES+A192KW", "ECDH-ES+A128KW", "RSA-OAEP", "RSA-OAEP-256` |
| discovery | `authorization_encryption_enc_values_supported` | missing | `["A256GCM", "A192GCM", "A128GCM", "A128CBC-HS256", "A192CBC-HS384", "A256CBC-HS5` |
| discovery | `authorization_grant_profiles_supported` | `["urn:ietf:params:oauth:grant-profile:id-jag"]` | missing |
| discovery | `authorization_signing_alg_values_supported` | +['ML-DSA-65', 'ML-DSA-87'] | +['PS384', 'RS384', 'EdDSA', 'ES384', 'HS256', 'HS512', 'HS384', 'ES512', 'PS512', 'RS512'] |
| discovery | `backchannel_authentication_endpoint` | missing | `"http://127.0.0.1:18084/realms/interop/protocol/openid-connect/ext/ciba/auth"` |
| discovery | `backchannel_authentication_request_signing_alg_values_supported` | missing | `["PS384", "RS384", "EdDSA", "ES384", "ES256", "RS256", "ES512", "PS256", "PS512"` |
| discovery | `backchannel_token_delivery_modes_supported` | missing | `["poll", "ping"]` |
| discovery | `claims_supported` | +['amr', 'sid', 'middle_name', 'nickname', 'profile', 'picture', 'website', 'email_verified', 'gender', 'birthdate', 'zoneinfo', 'locale', 'phone_number', 'phone_number_verified', 'address', 'updated_at', 'org_id', 'organizations'] |  |
| discovery | `client_id_metadata_document_supported` | `false` | missing |
| discovery | `code_challenge_methods_supported` |  | +['plain'] |
| discovery | `display_values_supported` | `["page"]` | missing |
| discovery | `dpop_signing_alg_values_supported` | +['ML-DSA-65', 'ML-DSA-87'] |  |
| discovery | `grant_types_supported` |  | +['implicit', 'urn:ietf:params:oauth:grant-type:uma-ticket', 'urn:openid:params:grant-type:ciba'] |
| discovery | `id_token_encryption_alg_values_supported` | missing | `["ECDH-ES+A256KW", "ECDH-ES+A192KW", "ECDH-ES+A128KW", "RSA-OAEP", "RSA-OAEP-256` |
| discovery | `id_token_encryption_enc_values_supported` | missing | `["A256GCM", "A192GCM", "A128GCM", "A128CBC-HS256", "A192CBC-HS384", "A256CBC-HS5` |
| discovery | `id_token_signing_alg_values_supported` | +['ML-DSA-65', 'ML-DSA-87'] | +['PS384', 'RS384', 'EdDSA', 'ES384', 'HS256', 'HS512', 'HS384', 'ES512', 'PS512', 'RS512'] |
| discovery | `introspection_endpoint_auth_methods_supported` |  | +['tls_client_auth'] |
| discovery | `introspection_endpoint_auth_signing_alg_values_supported` | +['ML-DSA-65', 'ML-DSA-87'] |  |
| discovery | `introspection_signing_alg_values_supported` | `["ML-DSA-65", "ML-DSA-87", "ES256", "PS256", "RS256"]` | missing |
| discovery | `mtls_endpoint_aliases` | missing | `{"backchannel_authentication_endpoint": "http://127.0.0.1:18084/realms/interop/p` |
| discovery | `organization_parameter_supported` | `true` | missing |
| discovery | `prompt_values_supported` | missing | `["none", "login", "consent"]` |
| discovery | `request_object_encryption_alg_values_supported` | missing | `["ECDH-ES+A256KW", "ECDH-ES+A192KW", "ECDH-ES+A128KW", "RSA-OAEP", "RSA-OAEP-256` |
| discovery | `request_object_encryption_enc_values_supported` | missing | `["A256GCM", "A192GCM", "A128GCM", "A128CBC-HS256", "A192CBC-HS384", "A256CBC-HS5` |
| discovery | `request_object_signing_alg_values_supported` | +['ML-DSA-65', 'ML-DSA-87'] | +['none'] |
| discovery | `require_signed_request_object` | `false` | missing |
| discovery | `response_types_supported` |  | +['none', 'id_token', 'token', 'id_token token', 'code id_token', 'code token', 'code id_token token'] |
| discovery | `revocation_endpoint_auth_methods_supported` | +['none'] | +['tls_client_auth'] |
| discovery | `revocation_endpoint_auth_signing_alg_values_supported` | +['ML-DSA-65', 'ML-DSA-87'] |  |
| discovery | `scopes_supported` | +['organizations'] | +['service_account', 'kc-admin-api', 'web-origins', 'acr', 'roles', 'basic', 'organization', 'microprofile-jwt'] |
| discovery | `tls_client_certificate_bound_access_tokens` | missing | `true` |
| discovery | `token_endpoint_auth_methods_supported` | +['none'] | +['tls_client_auth'] |
| discovery | `token_endpoint_auth_signing_alg_values_supported` | +['ML-DSA-65', 'ML-DSA-87'] |  |
| discovery | `ui_locales_supported` | `["en", "pt-BR"]` | missing |
| discovery | `userinfo_encryption_alg_values_supported` | missing | `["ECDH-ES+A256KW", "ECDH-ES+A192KW", "ECDH-ES+A128KW", "RSA-OAEP", "RSA-OAEP-256` |
| discovery | `userinfo_encryption_enc_values_supported` | missing | `["A256GCM", "A192GCM", "A128GCM", "A128CBC-HS256", "A192CBC-HS384", "A256CBC-HS5` |
| discovery | `userinfo_signing_alg_values_supported` | +['ML-DSA-65', 'ML-DSA-87'] | +['PS384', 'RS384', 'EdDSA', 'ES384', 'HS256', 'HS512', 'HS384', 'ES512', 'PS512', 'RS512', 'none'] |
| access token claims | `client_id` | `"wsc_<client-id>"` | missing |
| access token claims | `client_scopes` | `["acr", "basic", "roles", "web-origins"]` | missing |
| access token claims | `kind` | `"user"` | missing |
| access token claims | `nbf` | `<timestamp>` | missing |
| access token claims | `org_id` | `"<organization-id>"` | missing |
| access token claims | `role` | `"owner"` | missing |
| id token claims | `grant_id` | `"<grant-id>"` | missing |
| id token claims | `org_id` | `"<organization-id>"` | missing |
| refresh token claims | `aud_x` | missing | `["interop-app", "account"]` |
| refresh token claims | `prov` | missing | `"default"` |
| refresh token claims | `rt` | `"wsr_<refresh-id>"` | missing |
| userinfo | `auth_time` | `<timestamp>` | missing |
| introspection | `kind` | `"user"` | missing |
| introspection | `nbf` | `<timestamp>` | missing |
| introspection | `org_id` | `"<organization-id>"` | missing |
| introspection | `sid` | missing | `"<session-id>"` |
| certs | `key types` | AKP/ML-DSA-65, AKP/ML-DSA-87, EC/ES256, RSA/PS256, RSA/RS256 | RSA/RS256, RSA/RSA-OAEP |
| access token header | `alg (value)` | `ML-DSA-65` | `RS256` |
| access token header | `typ (value)` | `at+jwt` | `JWT` |
