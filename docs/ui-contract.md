# Hosted UI contract (for the OpenID conformance suite and browser tests)

The conformance suite drives the hosted pages with its own headless browser,
matching URLs and elements by the selectors below. They are a stable
contract: changing one breaks certification runs and the Rust browser tests.

| Page | URL (relative to the issuer) | Elements |
|---|---|---|
| Authorization request | `/oauth/authorize` | redirects to login or consent; never renders a form itself |
| Login | `/login` (query carries an opaque `interaction` id) | `input[name=email]`, `input[name=password]`, `button#login-submit`, optional `a#forgot-password-link`, optional IdP links `a#idp-{alias}` with `svg.ws-idp-icon` |
| Second factor | `/login/mfa` | `input[name=code]`, `button#mfa-submit` |
| Organization picker (user in >1 org) | `/login/organization` | one `button[name=organization_id]` per org; first has `id=organization-first` |
| Consent | `/consent` | `button#consent-approve`, `button#consent-deny`; the requesting client's name and, for a URL client id, its domain, are shown |
| Required actions (`kc_action`) | `/login/action` | `.ws-title`, `input[name=csrf]`, `input[name=interaction]`; `CONFIGURE_TOTP` renders `svg#totp-qr`; `webauthn-register` renders `#webauthn-register-trigger` and runs a post-render nonce-authorized script |
| Device verification (RFC 8628) | `/device` (`?user_code=` from `verification_uri_complete` prefills the field) | `input[name=user_code]`, `button#device-submit`, then login and consent (consent shows `#device-code`) |
| Backchannel approval (CIBA) | `/approve/{id}` (signs in first when needed) | `button#approve`, `button#deny`; `#binding-message` when the request has one |
| Device / approval outcome | after deciding | `#result` with `data-outcome` = `approved`, `denied` or `expired` |
| Logout confirmation (RP-initiated) | `/oauth/logout` (a cross-site `POST` first redirects to `/oauth/logout?request=…`) | `button#logout-confirm`, `button#logout-cancel`; `#logout-problem` when the request could not be verified |
| Signed out | `/oauth/logout/confirm`, or `/oauth/logout` without a session | `#logged-out` (`.ws-logout-cancelled` after "stay signed in"); `#logout-problem` as above |
| Front-channel logout | `/oauth/logout/confirm` | `#logged-out`, one `iframe.ws-frontchannel` per RP; then a script sends the browser to the post-logout redirect URI |
| Error page | any | element `#error` with the OAuth `error` code as its text; optional `a#error-back-app` and `a#error-account-link` |
| Self-service password recovery & invitations | `/forgot-password`, `/reset-password`, `/invite/{token}` | strict `script-src 'self'`, `Referrer-Policy: no-referrer`, `Cache-Control: no-store`; `/reset-password` and `/invite/{token}` scrub tokens from the URL immediately via `history.replaceState` |
| Self-service Account Console | `/account`, `/realms/{realm}/account` | Profile, Security (password, TOTP QR, passkeys), Sessions, Connected Applications; strict `script-src 'self'`, `img-src 'self'`, `Cache-Control: no-store` |
| Admin Console | `/console` | 3-group / 6-module navigation (`Overview`, `Realms`, `Users`, `Access`, `Clients`, `Security`) + `#section=<mod>&sub=<sub>&realm=<slug>` deep-links; strict `script-src 'self'`, `img-src 'self'`, `Cache-Control: no-store` |
| OP iframe (Session Management) | `/oauth/check_session` | not a visible page: framed by RPs (`frame-ancestors *`), answers `postMessage` with `unchanged`, `changed` or `error` |

Rules the pages follow:
- Server-rendered HTML for OAuth/OIDC authorization flows, no JavaScript required except `form_post`, front-channel logout, and `webauthn-register` (which injects a post-render nonce-authorized script without exposing the nonce to customizable Jinja templates).
- Strict CSP (`default-src 'self'`), `frame-ancestors 'none'`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `Cache-Control: no-store`.
- CSRF token on every POST form, bound to the interaction.
- `prompt=none` never renders a page: it answers the client directly with `login_required`, `consent_required` or `interaction_required`.
- Locales: `pt-BR` and `en`, chosen from `ui_locales`, then `Accept-Language`.
