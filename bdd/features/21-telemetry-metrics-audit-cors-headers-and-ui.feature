@domain-ops @domain-telemetry
Feature: Telemetry, Dedicated Metrics Listener, Audit Redaction, CORS, Security Headers, and Hosted UI
  As a Hekatekey operator and security engineer
  I want isolated Prometheus metrics, W3C tracing, redacted tenant-scoped audit logs, strict CORS/security headers, and sandboxed UI customization
  So that observability never exposes secrets or public metrics and hosted pages resist XSS, clickjacking, and template DoS

  Background:
    Given an initialized and unsealed Hekatekey server with issuer "https://id.acme.test"

  # ── Dedicated Metrics Listener vs Public 404 ────────────────────────────

  @security @happy-path @bdd-live
  Scenario: Return 404 for /metrics on the public listener and serve OpenMetrics only on the optional dedicated metrics listener
    Given the server runs with public listener on port P and no "--metrics-bind" configured
    When a caller requests GET "/metrics" on the public listener
    Then the response status should be 404 with header "X-Content-Type-Options: nosniff"
    Given the server runs with public listener on port P and dedicated "--metrics-bind" on loopback port M
    When a caller requests GET "/metrics" on the public listener port P
    Then the response status should be 404
    When a scraper requests GET "/metrics" on the dedicated metrics listener port M
    Then the response status should be 200
    And the response should carry Content-Type "application/openmetrics-text; version=1.0.0; charset=utf-8", "Cache-Control: no-store", and "X-Content-Type-Options: nosniff"
    And the metrics output should include "hekatekey_http_requests", "hekatekey_http_request_duration_seconds", "hekatekey_oauth_tokens_issued", "hekatekey_auth_failures", and "hekatekey_agent_kill_switch"
    And the metrics output should use normalized route templates and contain zero secrets, tokens, emails, or tenant UUIDs
    When a caller requests GET "/anything-else" on the dedicated metrics listener port M
    Then the response status should be 404

  @negative
  Scenario: Refuse startup when --metrics-bind collides with the public --bind listener
    When "hekatekey serve" is launched with "--bind 127.0.0.1:8080" and "--metrics-bind 127.0.0.1:8080"
    Then startup should fail with a configuration error
    When "hekatekey serve" is launched with "--bind 0.0.0.0:8080" and "--metrics-bind 127.0.0.1:8080"
    Then startup should fail because both claim the same port on IPv4

  # ── Request Correlation & W3C Tracing ───────────────────────────────────

  @happy-path @edge-case @bdd-live
  Scenario: Echo valid X-Request-Id, generate UUIDv7 when absent or invalid, and propagate W3C traceparent
    When a client sends GET "/.well-known/jwks.json" with header "X-Request-Id: req-abc-123"
    Then the response should echo "X-Request-Id: req-abc-123"
    When a client sends GET "/.well-known/jwks.json" with no "X-Request-Id" or an invalid control-character/129-byte "X-Request-Id"
    Then the response should include a freshly generated UUIDv7 "X-Request-Id"
    When a client sends a valid W3C "traceparent" header
    Then outbound server requests triggered by the flow should propagate W3C "traceparent"

  # ── Audit Logs & Metadata Redaction ─────────────────────────────────────

  @happy-path @security @cross-tenant
  Scenario: Query tenant-scoped paginated audit events and recursively redact secret fields
    Given organizations "Acme" and "Globex" with recorded audit events
    And an audit event recorded with metadata containing nested keys "password", "client_secret", "accessToken", "otpCode", "sessionId", and "apiKey"
    When an "Owner" of "Acme" calls GET "/organizations/current/audit-events?limit=10"
    Then the response status should be 200 returning only "Acme"'s events (never "Globex" or deployment-level null-org events)
    And every sensitive metadata key should have its value replaced with "[REDACTED]"
    And pagination with the returned keyset "cursor" should traverse remaining events without duplicates
    When a "Member" or "Viewer" or API key calls GET "/organizations/current/audit-events"
    Then the response status should be 403

  # ── CORS & HTTP Security Headers ────────────────────────────────────────

  @happy-path @security
  Scenario: Apply strict per-endpoint CORS rules and refuse null or non-loopback HTTP origins
    When a browser sends Origin "https://any.app.test" to GET "/.well-known/openid-configuration" or GET "/.well-known/jwks.json"
    Then the response should include "Access-Control-Allow-Origin: *"
    Given client "spa" registers redirect URI origin "https://spa.acme.test"
    When a browser sends OPTIONS preflight and POST "/oauth/token" for "spa" with Origin "https://spa.acme.test"
    Then the response should echo "Access-Control-Allow-Origin: https://spa.acme.test", "Vary: Origin", and "Access-Control-Expose-Headers: DPoP-Nonce, WWW-Authenticate"
    And standard non-realm endpoints should NOT send "Access-Control-Allow-Credentials: true"
    When a browser sends Origin "null", "http://insecure.acme.test", or unregistered "https://evil.test" to POST "/oauth/token" for "spa"
    Then the response should omit "Access-Control-Allow-Origin"
    When a browser sends Origin "https://spa.acme.test" to GET "/oauth/authorize" or POST "/auth/token"
    Then no CORS allow-origin header should be returned

  @security @edge-case
  Scenario: Enforce global security headers, hosted page CSP/HSTS/X-Frame-Options, and 1 MiB body size limit
    When any client requests any API route
    Then the response should carry "X-Content-Type-Options: nosniff"
    When a browser loads a hosted login page GET "/login"
    Then the response should carry strict "Content-Security-Policy", "X-Frame-Options: DENY", "Referrer-Policy: no-referrer", "Cache-Control: no-store", and "Pragma: no-cache"
    Given organization "Acme" configures custom "securityHeaders" with "strictTransportSecurity": "max-age=31536000; includeSubDomains" and an additional CSP directive
    When a browser loads a hosted page for "Acme"
    Then the response should include the HSTS header and apply the organization CSP additively without weakening the base CSP
    When a client sends a request body larger than 1 MiB to POST "/auth/login"
    Then the response status should be 413 Payload Too Large

  # ── Hosted UI Customization, Sandboxed Templates, CSS, Assets, Console & i18n ──

  @happy-path @security
  Scenario: Customize theme, CSS, templates, and assets with versioning, restore, and i18n
    Given an "Owner" of "Acme"
    When the owner reads GET "/admin/ui/{Acme_id}" and updates PUT "/admin/ui/{Acme_id}/theme" with custom brand colors and displayName
    And uploads a valid PNG logo via POST "/admin/ui/{Acme_id}/assets?kind=logo" and deletes an obsolete asset via DELETE "/admin/ui/{Acme_id}/assets/{asset_id}"
    And updates PUT "/admin/ui/{Acme_id}/css", lists GET "/admin/ui/{Acme_id}/css/versions", and restores a previous version via POST "/admin/ui/{Acme_id}/css/versions/{version}/restore"
    And updates PUT "/admin/ui/{Acme_id}/templates/{name}", lists GET "/admin/ui/{Acme_id}/templates/{name}/versions", restores via POST "/admin/ui/{Acme_id}/templates/{name}/versions/{version}/restore", and resets via DELETE "/admin/ui/{Acme_id}/templates/{name}"
    Then all UI customization operations should succeed and reflect on GET "/admin/ui/{Acme_id}/preview/login"
    When a browser requests a hosted page with "Accept-Language: pt-BR,en;q=0.5" or "ui_locales=pt-BR"
    Then the rendered page should use the Portuguese (Brazil) localization strings
    When a browser loads the built-in Admin Console at GET "/console/"
    Then the response should return status 200 with strict Content-Security-Policy, "X-Frame-Options: DENY", "X-Content-Type-Options: nosniff", and "Cache-Control: no-store"

  @negative @security @rbac @cross-tenant
  Scenario: Reject unsafe assets, unsafe CSS, forbidden template constructs, non-overridable templates, oversized payloads, and unauthorized UI mutations
    Given an "Owner" of "Acme", a "Member" of "Acme", and an "Owner" of "Globex"
    When the owner of "Acme" attempts to upload an SVG containing "<script>", "onload=", or external "href", or an image exceeding 1 MiB
    Then the asset upload should be rejected with status 400 or 413
    When the owner of "Acme" attempts to save custom CSS exceeding 64 KiB or containing "@import", "expression()", "[value^=a]", or external "url(https://evil.test/x.png)"
    Then the CSS update should be rejected with status 400
    When the owner of "Acme" attempts to save a template override exceeding 64 KiB, using blocked MiniJinja constructs ("{% set %}", "{% macro %}", "|safe"), or omitting required CSRF/form contract elements
    Then the template update should be rejected with status 400
    When the owner of "Acme" attempts PUT "/admin/ui/{Acme_id}/templates/form_post.html" or "frontchannel_logout.html" or "required_action.html"
    Then the server should refuse overriding non-overridable security templates with status 400
    When a stored template exceeds the 50,000 MiniJinja instruction fuel limit at runtime
    Then the server should fall back safely to the built-in template without failing authentication
    When a "Member" of "Acme" attempts PUT "/admin/ui/{Acme_id}/theme" or the owner of "Acme" attempts PUT "/admin/ui/global/theme" or "/admin/ui/{Globex_id}/theme"
    Then every unauthorized or cross-tenant UI write should fail with status 403 or 404
