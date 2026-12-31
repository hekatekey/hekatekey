# Keycloak 26.8.4 Admin API differential result

Run on 2026-12-31 against Keycloak 26.8.4 and Hekatekey based on `bf76f197`,
with PostgreSQL. The expanded driver covers all six stock clients and their
roles, authentication flow listing/copy/deletion, and organization CRUD and
membership (including the official client's plain-text member id body).

| Tool | Hekatekey | Keycloak |
|---|---|---|
| `@keycloak/keycloak-admin-client` | 95/95 | 95/95 |
| `python-keycloak` | 88/88 | 84/88 |
| Terraform apply, empty second plan, destroy | pass | pass |

The first run used an SMTP representation without `smtpServer.from`; both
servers correctly rejected it. Adding `no-reply@example.test` fixed the shared
fixture. Hekatekey then passed every step.

The four Keycloak failures are behavioral differences in the driver:

1. Keycloak accepts deletion of a client scope still assigned to a client;
   the driver expected 400. Its subsequent optional-scope and scope deletion
   calls return 404 because the scope is already gone.
2. `get_admin_events has the user's creation` finds no event on Keycloak.
   The user was created before the test enabled admin events. Hekatekey's
   always-on audit log contains the creation.

The complete representation diff follows (ids and timestamps ignored).
Long lists are kept verbatim from the runner.

- `py/client`: only Keycloak has `authenticationFlowBindingOverrides`.
- `py/realm`: only Keycloak has `accessCodeLifespanUserAction`, `accessTokenLifespanForImplicitFlow`, `adminEventsDetailsEnabled`, `adminPermissionsEnabled`, `browserFlow`, `clientAuthenticationFlow`, `clientPolicies`, `clientProfiles`, `defaultSignatureAlgorithm`, `directGrantFlow`, `dockerAuthenticationFlow`, `enabledEventTypes`, `eventsListeners`, `firstBrokerLoginFlow`, `organizationsEnabled`, `otpPolicyAlgorithm`, `otpPolicyCodeReusable`, `otpPolicyDigits`, `otpPolicyInitialCounter`, `otpPolicyLookAheadWindow`, `otpPolicyPeriod`, `otpPolicyType`, `otpSupportedApplications`, `registrationFlow`, `requiredCredentials`, `resetCredentialsFlow`, `scimApiEnabled`, `smtpServer`, `userManagedAccessAllowed`, `verifiableCredentialsEnabled`, `webAuthnPolicyAcceptableAaguids`, `webAuthnPolicyAttestationConveyancePreference`, `webAuthnPolicyAuthenticatorAttachment`, `webAuthnPolicyAvoidSameAuthenticatorRegister`, `webAuthnPolicyCreateTimeout`, `webAuthnPolicyExtraOrigins`, `webAuthnPolicyPasswordlessAcceptableAaguids`, `webAuthnPolicyPasswordlessAttestationConveyancePreference`, `webAuthnPolicyPasswordlessAuthenticatorAttachment`, `webAuthnPolicyPasswordlessAvoidSameAuthenticatorRegister`, `webAuthnPolicyPasswordlessCreateTimeout`, `webAuthnPolicyPasswordlessExtraOrigins`, `webAuthnPolicyPasswordlessRequireResidentKey`, `webAuthnPolicyPasswordlessResidentKey`, `webAuthnPolicyPasswordlessRpEntityName`, `webAuthnPolicyPasswordlessRpId`, `webAuthnPolicyPasswordlessSignatureAlgorithms`, `webAuthnPolicyPasswordlessUserVerificationRequirement`, `webAuthnPolicyRequireResidentKey`, `webAuthnPolicyResidentKey`, `webAuthnPolicyRpEntityName`, `webAuthnPolicyRpId`, `webAuthnPolicySignatureAlgorithms`, `webAuthnPolicyUserVerificationRequirement`.
- `py/realm.accessCodeLifespanLogin`: Hekatekey 900; Keycloak 1800.
- `py/realm.accessTokenLifespan`: Hekatekey 600; Keycloak 300.
- `py/realm.actionTokenGeneratedByAdminLifespan`: Hekatekey 3600; Keycloak 43200.
- `py/realm.actionTokenGeneratedByUserLifespan`: Hekatekey 3600; Keycloak 300.
- `py/realm.bruteForceProtected`: Hekatekey true; Keycloak false.
- `py/realm.failureFactor`: Hekatekey 5; Keycloak 30.
- `py/realm.internationalizationEnabled`: Hekatekey true; Keycloak false.
- `py/realm.maxDeltaTimeSeconds`: Hekatekey 1800; Keycloak 43200.
- `py/realm.minimumQuickLoginWaitSeconds`: Hekatekey 0; Keycloak 60.
- `py/realm.offlineSessionIdleTimeout`: Hekatekey 1209600; Keycloak 2592000.
- `py/realm.offlineSessionMaxLifespan`: Hekatekey 2592000; Keycloak 5184000.
- `py/realm.offlineSessionMaxLifespanEnabled`: Hekatekey true; Keycloak false.
- `py/realm.quickLoginCheckMilliSeconds`: Hekatekey 0; Keycloak 1000.
- `py/realm.resetPasswordAllowed`: Hekatekey true; Keycloak false.
- `py/realm.revokeRefreshToken`: Hekatekey true; Keycloak false.
- `py/realm.ssoSessionIdleTimeout`: Hekatekey 604800; Keycloak 1800.
- `py/realm.ssoSessionMaxLifespan`: Hekatekey 604800; Keycloak 36000.
- `py/realm.waitIncrementSeconds`: Hekatekey 900; Keycloak 60.
