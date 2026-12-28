# Native mobile parity

Scope: the native iOS/iPadOS SwiftUI and Android Kotlin applications in the
separate `hekatekey/hekatekey-desktop` repository. These rows are **not included
in the Core server or Desktop Electron totals**.

| Surface | Current capability | Validation boundary |
|---|---|---|
| Sign-in and account security | System-browser OAuth, sessions, TOTP MFA and passkeys | Native binary and device-specific checks remain distinct from server API tests |
| CIBA + RAR approvals | Approval inbox, rich authorization details, binding-message verification and biometric confirmation | Executable BDD covers the approval contracts; device biometric behavior needs platform validation |
| Device authorization | RFC 8628 user-code entry and deep links | Deep links require device or simulator validation |
| Adaptive UI | iPad split navigation, iPhone tabs, Android navigation rail/bar | Layout and accessibility are platform-specific |
| Administration | Native administration companions share the audited server APIs | Route and feature parity must be recorded separately from the Electron Desktop matrix |

The shared executable BDD baseline passed **51/51 scenarios and 283/283 steps**
across 13 Desktop, mobile API, login/logout and security features. This validates
the covered contracts; it is not evidence that every native mobile screen or
Keycloak Admin Console feature is complete.

Platform build requirements and current capability notes live in the client
repository's [README](https://github.com/hekatekey/hekatekey-desktop/blob/main/README.md).
A full mobile parity matrix must record iOS, iPadOS and Android separately,
including device, accessibility, biometric, deep-link and offline behavior.
