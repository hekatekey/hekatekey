# Hosted UI contract (for the OpenID conformance suite and browser tests)

The conformance suite drives the hosted pages with its own headless browser,
matching URLs and elements by the selectors below. They are a stable
contract: changing one breaks certification runs and the Rust browser tests.

| Page | URL (relative to the issuer) | Elements |
|---|---|---|
| Authorization request | `/oauth/authorize` | redirects to login or consent; never renders a form itself |
| Login | `/login` (query carries an opaque `interaction` id) | `input[name=email]`, `input[name=password]`, `button#login-submit` |
| Second factor | `/login/mfa` | `input[name=code]`, `button#mfa-submit` |
| Organization picker (user in >1 org) | `/login/organization` | one `button[name=organization_id]` per org; first has `id=organization-first` |
| Required action | `/login/action` | `#kc-action` with the action's Keycloak alias in `data-action`, `button#kc-submit`; `button#cancel-aia` only when the application asked for it; a new email address is confirmed with `input[name=code]`, `button#email-resend` |
| Consent | `/consent` | `button#consent-approve`, `button#consent-deny`; the requesting client's name and, for a URL client id, its domain, are shown |
| Device verification (RFC 8628) | `/device` (`?user_code=` from `verification_uri_complete` prefills the field) | `input[name=user_code]`, `button#device-submit`, then login and consent (consent shows `#device-code`) |
| Backchannel approval (CIBA) | `/approve/{id}` (signs in first when needed) | `button#approve`, `button#deny`; `#binding-message` when the request has one |
| Device / approval outcome | after deciding | `#result` with `data-outcome` = `approved`, `denied` or `expired` |
| Logout confirmation (RP-initiated) | `/oauth/logout` (a cross-site `POST` first redirects to `/oauth/logout?request=…`) | `button#logout-confirm`, `button#logout-cancel`; `#logout-problem` when the request could not be verified |
| Signed out | `/oauth/logout/confirm`, or `/oauth/logout` without a session | `#logged-out` (`.ws-logout-cancelled` after "stay signed in"); `#logout-problem` as above |
| Front-channel logout | `/oauth/logout/confirm` | `#logged-out`, one `iframe.ws-frontchannel` per RP; then a script sends the browser to the post-logout redirect URI |
| Error page | any | element `#error` with the OAuth `error` code as its text |
| OP iframe (Session Management) | `/oauth/check_session` | not a visible page: framed by RPs (`frame-ancestors *`), answers `postMessage` with `unchanged`, `changed` or `error` |

Rules the pages follow:
- Server-rendered HTML, no JavaScript required to complete any flow, but for registering a passkey.
- Strict CSP (`default-src 'self'`), `frame-ancestors 'none'`, `X-Content-Type-Options: nosniff`. The front-channel logout page alone adds `frame-src` for exactly the origins it frames. It, the `form_post` page and the one that registers a passkey run one nonce'd script; the second also has a button that does the same.
- What the organization demands of the user (`requiredActions`) comes after the sign-in and before any session: the browser gets its cookie once all of it is done.
- The form of a required action carries its alias (`input[name=execution]`): sent for another action than the one the user is at, it changes nothing and leads to the page of that one. The terms are accepted only by `button#kc-accept`, an account deleted only by `button#kc-submit` with `confirm`.
- CSRF token on every POST form, bound to the interaction.
- `prompt=none` never renders a page: it answers the client directly with `login_required`, `consent_required` or `interaction_required`.
- Locales: `pt-BR` and `en`, chosen from `ui_locales`, then `Accept-Language`.
