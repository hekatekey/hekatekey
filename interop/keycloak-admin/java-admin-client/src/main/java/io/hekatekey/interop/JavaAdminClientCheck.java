package io.hekatekey.interop;

import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import jakarta.ws.rs.BadRequestException;
import jakarta.ws.rs.ClientErrorException;
import jakarta.ws.rs.ForbiddenException;
import jakarta.ws.rs.WebApplicationException;
import jakarta.ws.rs.core.Response;
import org.keycloak.OAuth2Constants;
import org.keycloak.admin.client.CreatedResponseUtil;
import org.keycloak.admin.client.Keycloak;
import org.keycloak.admin.client.KeycloakBuilder;
import org.keycloak.admin.client.resource.ClientResource;
import org.keycloak.admin.client.resource.OrganizationResource;
import org.keycloak.admin.client.resource.RealmResource;
import org.keycloak.admin.client.resource.UserResource;
import org.keycloak.representations.AccessTokenResponse;
import org.keycloak.representations.idm.AdminEventRepresentation;
import org.keycloak.representations.idm.AuthenticationExecutionInfoRepresentation;
import org.keycloak.representations.idm.AuthenticationFlowRepresentation;
import org.keycloak.representations.idm.AuthenticatorConfigRepresentation;
import org.keycloak.representations.idm.ClientRepresentation;
import org.keycloak.representations.idm.ClientScopeRepresentation;
import org.keycloak.representations.idm.ComponentRepresentation;
import org.keycloak.representations.idm.CredentialRepresentation;
import org.keycloak.representations.idm.EventRepresentation;
import org.keycloak.representations.idm.FederatedIdentityRepresentation;
import org.keycloak.representations.idm.GroupRepresentation;
import org.keycloak.representations.idm.IdentityProviderMapperRepresentation;
import org.keycloak.representations.idm.IdentityProviderRepresentation;
import org.keycloak.representations.idm.KeysMetadataRepresentation;
import org.keycloak.representations.idm.OrganizationDomainRepresentation;
import org.keycloak.representations.idm.OrganizationRepresentation;
import org.keycloak.representations.idm.PartialImportRepresentation;
import org.keycloak.representations.idm.ProtocolMapperRepresentation;
import org.keycloak.representations.idm.RealmEventsConfigRepresentation;
import org.keycloak.representations.idm.RealmRepresentation;
import org.keycloak.representations.idm.RequiredActionProviderRepresentation;
import org.keycloak.representations.idm.RoleRepresentation;
import org.keycloak.representations.idm.UserRepresentation;
import org.keycloak.representations.idm.UserSessionRepresentation;
import org.keycloak.representations.idm.authorization.ResourceRepresentation;
import org.keycloak.representations.info.ServerInfoRepresentation;
import org.keycloak.representations.userprofile.config.UPAttribute;
import org.keycloak.representations.userprofile.config.UPAttributePermissions;
import org.keycloak.representations.userprofile.config.UPConfig;

import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Comprehensive black-box Admin REST conformance suite exercising the official
 * org.keycloak:keycloak-admin-client (RESTEasy + strict Jackson deserialization)
 * against a HekateKey server.
 *
 * Usage:
 *   JavaAdminClientCheck <baseUrl> <adminUser> <adminPassword> [realmName] [reportPath]
 */
public final class JavaAdminClientCheck {

    private record StepResult(String name, boolean ok, String detail) {}

    private static final SecureRandom RNG = new SecureRandom();
    private static final List<String> STOCK_CLIENTS = List.of(
            "account",
            "account-console",
            "admin-cli",
            "broker",
            "realm-management",
            "security-admin-console"
    );
    private static final List<String> ACCOUNT_ROLES = List.of(
            "manage-account",
            "manage-account-links",
            "manage-consent",
            "view-consent",
            "view-applications",
            "view-profile",
            "delete-account",
            "view-groups"
    );

    private final List<StepResult> results = new ArrayList<>();

    private static String randomHex(int bytes) {
        byte[] buf = new byte[bytes];
        RNG.nextBytes(buf);
        return HexFormat.of().formatHex(buf);
    }

    @FunctionalInterface
    private interface ThrowingRunnable {
        void run() throws Exception;
    }

    private boolean step(String name, ThrowingRunnable action) {
        try {
            action.run();
            results.add(new StepResult(name, true, ""));
            System.out.println("  [PASS] " + name);
            return true;
        } catch (Throwable t) {
            StringBuilder detail = new StringBuilder();
            Throwable cur = t;
            int depth = 0;
            while (cur != null && depth < 6) {
                if (depth > 0) {
                    detail.append(" <- ");
                }
                detail.append(cur.getClass().getName());
                if (cur.getMessage() != null && !cur.getMessage().isBlank()) {
                    detail.append(": ").append(cur.getMessage());
                }
                cur = cur.getCause();
                depth++;
            }
            String msg = detail.toString();
            results.add(new StepResult(name, false, msg));
            System.out.println("  [FAIL] " + name + "\n         " + msg);
            return false;
        }
    }

    private static void require(boolean condition, String message) {
        if (!condition) {
            throw new AssertionError(message);
        }
    }

    private static int statusOf(WebApplicationException ex) {
        return ex.getResponse() != null ? ex.getResponse().getStatus() : -1;
    }

    private static String jsonEscape(String s) {
        if (s == null) {
            return "";
        }
        StringBuilder sb = new StringBuilder(s.length() + 8);
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '"' -> sb.append("\\\"");
                case '\\' -> sb.append("\\\\");
                case '\b' -> sb.append("\\b");
                case '\f' -> sb.append("\\f");
                case '\n' -> sb.append("\\n");
                case '\r' -> sb.append("\\r");
                case '\t' -> sb.append("\\t");
                default -> {
                    if (c < 0x20) {
                        sb.append(String.format("\\u%04x", (int) c));
                    } else {
                        sb.append(c);
                    }
                }
            }
        }
        return sb.toString();
    }

    private void writeReport(Path reportPath, String baseUrl, String realmName) throws Exception {
        long passed = results.stream().filter(StepResult::ok).count();
        long failed = results.size() - passed;
        StringBuilder sb = new StringBuilder();
        sb.append("{\n");
        sb.append("  \"tool\": \"org.keycloak:keycloak-admin-client\",\n");
        sb.append("  \"baseUrl\": \"").append(jsonEscape(baseUrl)).append("\",\n");
        sb.append("  \"realm\": \"").append(jsonEscape(realmName)).append("\",\n");
        sb.append("  \"passed\": ").append(passed).append(",\n");
        sb.append("  \"failed\": ").append(failed).append(",\n");
        sb.append("  \"total\": ").append(results.size()).append(",\n");
        sb.append("  \"steps\": [\n");
        for (int i = 0; i < results.size(); i++) {
            StepResult r = results.get(i);
            sb.append("    {\"name\": \"").append(jsonEscape(r.name()))
              .append("\", \"ok\": ").append(r.ok())
              .append(", \"detail\": \"").append(jsonEscape(r.detail())).append("\"}");
            if (i + 1 < results.size()) {
                sb.append(",");
            }
            sb.append("\n");
        }
        sb.append("  ]\n");
        sb.append("}\n");
        Files.writeString(reportPath, sb.toString());
    }

    private int execute(String baseUrl, String username, String password, String realmName, Path reportPath) throws Exception {
        System.out.printf("=== Official Java keycloak-admin-client Interop (%s, realm=%s) ===%n", baseUrl, realmName);

        String clientSecret = randomHex(16);
        String alicePassword = "JavaAdmin!1" + randomHex(6);
        String idpSecret = randomHex(16);
        HttpClient http = HttpClient.newHttpClient();
        ObjectMapper json = new ObjectMapper();

        try (Keycloak keycloak = KeycloakBuilder.builder()
                .serverUrl(baseUrl)
                .realm("master")
                .clientId("admin-cli")
                .username(username)
                .password(password)
                .build()) {

            // ── 1. Auth, ServerInfo & WhoAmI ─────────────────────────────────

            step("auth: tokenManager().getAccessToken() (master/admin-cli password grant)", () -> {
                AccessTokenResponse token = keycloak.tokenManager().getAccessToken();
                require(token != null && token.getToken() != null && !token.getToken().isBlank(),
                        "expected non-empty access token");
            });

            step("serverInfo: serverInfo().getInfo()", () -> {
                ServerInfoRepresentation info = keycloak.serverInfo().getInfo();
                require(info != null, "expected non-null ServerInfoRepresentation");
                require(info.getSystemInfo() != null, "expected non-null systemInfo");
            });

            step("whoAmI: GET /admin/master/console/whoami requires authentication (401)", () -> {
                HttpRequest req = HttpRequest.newBuilder(URI.create(baseUrl + "/admin/master/console/whoami"))
                        .header("Accept", "application/json")
                        .GET()
                        .build();
                HttpResponse<String> res = http.send(req, HttpResponse.BodyHandlers.ofString());
                require(res.statusCode() == 401, "expected 401 unauthenticated, got " + res.statusCode());
            });

            step("whoAmI: GET /admin/master/console/whoami returns operator identity & realm_access", () -> {
                String bearer = keycloak.tokenManager().getAccessTokenString();
                HttpRequest req = HttpRequest.newBuilder(URI.create(baseUrl + "/admin/master/console/whoami?currentRealm=master"))
                        .header("Authorization", "Bearer " + bearer)
                        .header("Accept", "application/json")
                        .GET()
                        .build();
                HttpResponse<String> res = http.send(req, HttpResponse.BodyHandlers.ofString());
                require(res.statusCode() == 200, "expected 200, got " + res.statusCode() + ": " + res.body());
                JsonNode node = json.readTree(res.body());
                require("master".equals(node.path("realm").asText()), "unexpected realm: " + res.body());
                require(node.path("createRealm").asBoolean(false), "expected createRealm=true");
                require(!node.path("userId").asText("").isBlank(), "missing userId");
                require(!node.path("displayName").asText("").isBlank(), "missing displayName");
                require(node.path("realm_access").has("master"), "missing master in realm_access");
            });

            // ── 2. Realms: CRUD, Policies, Spaces, Keys, Events, Cache ──────

            step("realms: findAll() lists master", () -> {
                List<RealmRepresentation> realms = keycloak.realms().findAll();
                require(realms != null && realms.stream().anyMatch(r -> "master".equals(r.getRealm())),
                        "expected master realm in findAll()");
            });

            step("realms: create(RealmRepresentation)", () -> {
                RealmRepresentation rep = new RealmRepresentation();
                rep.setRealm(realmName);
                rep.setDisplayName("Java Admin Interop");
                rep.setEnabled(true);
                rep.setOrganizationsEnabled(true);
                rep.setRegistrationAllowed(true);
                rep.setLoginWithEmailAllowed(true);
                keycloak.realms().create(rep);
            });

            step("realms: create duplicate returns 409", () -> {
                RealmRepresentation dup = new RealmRepresentation();
                dup.setRealm(realmName);
                dup.setEnabled(true);
                boolean conflict = false;
                try {
                    keycloak.realms().create(dup);
                } catch (ClientErrorException ex) {
                    conflict = statusOf(ex) == 409;
                }
                require(conflict, "expected 409 Conflict on duplicate realm");
            });

            RealmResource realm = keycloak.realm(realmName);

            step("realms: toRepresentation() reads back created realm", () -> {
                RealmRepresentation rep = realm.toRepresentation();
                require(rep != null, "expected non-null RealmRepresentation");
                require(realmName.equals(rep.getRealm()), "unexpected realm name: " + rep.getRealm());
                require(Boolean.TRUE.equals(rep.isEnabled()), "expected enabled=true");
                require(Boolean.TRUE.equals(rep.isRegistrationAllowed()), "expected registrationAllowed=true");
            });

            step("realms: update(RealmRepresentation) persists displayName, passwordPolicy & registrationAllowed", () -> {
                RealmRepresentation rep = realm.toRepresentation();
                rep.setDisplayName("Java Admin Interop Updated");
                rep.setPasswordPolicy("length(12) and upperCase(1) and digits(1)");
                rep.setRegistrationAllowed(false);
                realm.update(rep);
                RealmRepresentation after = realm.toRepresentation();
                require("Java Admin Interop Updated".equals(after.getDisplayName()),
                        "expected updated displayName, got: " + after.getDisplayName());
                require("length(12) and upperCase(1) and digits(1)".equals(after.getPasswordPolicy()),
                        "expected passwordPolicy persisted, got: " + after.getPasswordPolicy());
                require(Boolean.FALSE.equals(after.isRegistrationAllowed()),
                        "expected registrationAllowed=false");
            });

            step("realms: keys().getKeyMetadata() returns active signing keys", () -> {
                KeysMetadataRepresentation keys = realm.keys().getKeyMetadata();
                require(keys != null && keys.getKeys() != null && !keys.getKeys().isEmpty(),
                        "expected at least one signing key in KeysMetadataRepresentation");
            });

            step("realms: getRealmEventsConfig() & updateRealmEventsConfig()", () -> {
                RealmEventsConfigRepresentation cfg = realm.getRealmEventsConfig();
                require(cfg != null, "expected non-null RealmEventsConfigRepresentation");
                cfg.setEventsEnabled(true);
                cfg.setAdminEventsEnabled(true);
                cfg.setEnabledEventTypes(List.of("LOGIN", "LOGOUT"));
                realm.updateRealmEventsConfig(cfg);
                RealmEventsConfigRepresentation after = realm.getRealmEventsConfig();
                require(Boolean.TRUE.equals(after.isEventsEnabled()), "expected eventsEnabled=true");
                require(Boolean.TRUE.equals(after.isAdminEventsEnabled()), "expected adminEventsEnabled=true");
            });

            step("realms: clearRealmCache()", () -> {
                realm.clearRealmCache();
            });

            step("realms: clearUserCache()", () -> {
                realm.clearUserCache();
            });

            step("realms: clearKeysCache()", () -> {
                realm.clearKeysCache();
            });

            step("realms: clearCrlCache() (POST clear-crl-cache -> 204)", () -> {
                String bearer = keycloak.tokenManager().getAccessTokenString();
                HttpRequest req = HttpRequest.newBuilder(
                                URI.create(baseUrl + "/admin/realms/" + realmName + "/clear-crl-cache"))
                        .header("Authorization", "Bearer " + bearer)
                        .POST(HttpRequest.BodyPublishers.noBody())
                        .build();
                HttpResponse<String> res = http.send(req, HttpResponse.BodyHandlers.ofString());
                require(res.statusCode() == 204, "expected 204 on clear-crl-cache, got " + res.statusCode());
            });

            step("realms: realm name with spaces uses canonical %20 issuer & admin URL", () -> {
                String spacedName = "Java Space " + randomHex(3);
                String encoded = URLEncoder.encode(spacedName, StandardCharsets.UTF_8).replace("+", "%20");
                RealmRepresentation spaced = new RealmRepresentation();
                spaced.setRealm(spacedName);
                spaced.setEnabled(true);
                keycloak.realms().create(spaced);
                try {
                    String bearer = keycloak.tokenManager().getAccessTokenString();
                    HttpRequest adminReq = HttpRequest.newBuilder(URI.create(baseUrl + "/admin/realms/" + encoded))
                            .header("Authorization", "Bearer " + bearer)
                            .header("Accept", "application/json")
                            .GET()
                            .build();
                    HttpResponse<String> adminRes = http.send(adminReq, HttpResponse.BodyHandlers.ofString());
                    require(adminRes.statusCode() == 200, "spaced realm GET failed: " + adminRes.statusCode());
                    JsonNode adminJson = json.readTree(adminRes.body());
                    require(spacedName.equals(adminJson.path("realm").asText()), "realm mismatch: " + adminRes.body());

                    HttpRequest discReq = HttpRequest.newBuilder(
                                    URI.create(baseUrl + "/realms/" + encoded + "/.well-known/openid-configuration"))
                            .header("Accept", "application/json")
                            .GET()
                            .build();
                    HttpResponse<String> discRes = http.send(discReq, HttpResponse.BodyHandlers.ofString());
                    require(discRes.statusCode() == 200, "spaced discovery failed: " + discRes.statusCode());
                    JsonNode disc = json.readTree(discRes.body());
                    require(disc.path("issuer").asText().endsWith("/realms/" + encoded),
                            "expected canonical %20 issuer, got: " + disc.path("issuer").asText());
                } finally {
                    String bearer = keycloak.tokenManager().getAccessTokenString();
                    HttpRequest delReq = HttpRequest.newBuilder(URI.create(baseUrl + "/admin/realms/" + encoded))
                            .header("Authorization", "Bearer " + bearer)
                            .DELETE()
                            .build();
                    HttpResponse<String> delRes = http.send(delReq, HttpResponse.BodyHandlers.ofString());
                    require(delRes.statusCode() == 204, "spaced realm DELETE failed: " + delRes.statusCode());
                }
            });

            step("realms: logoutAll()", () -> {
                realm.logoutAll();
            });

            step("realms: pushRevocation()", () -> {
                realm.pushRevocation();
            });

            // ── 3. Client Scopes: OIDC, SAML, Dynamic, Mappers, Realm Defaults ──

            step("clientScopes: findAll() includes built-in OIDC scopes", () -> {
                List<ClientScopeRepresentation> all = realm.clientScopes().findAll();
                for (String builtIn : List.of("profile", "email", "roles", "web-origins", "offline_access")) {
                    require(all.stream().anyMatch(s -> builtIn.equals(s.getName())),
                            "built-in scope missing: " + builtIn);
                }
            });

            final String[] oidcScopeId = {null};
            step("clientScopes: OIDC scope create, get & update", () -> {
                ClientScopeRepresentation scope = new ClientScopeRepresentation();
                scope.setName("java-billing");
                scope.setDescription("Billing scope");
                scope.setProtocol("openid-connect");
                scope.setAttributes(Map.of("include.in.token.scope", "true"));
                try (Response resp = realm.clientScopes().create(scope)) {
                    require(resp.getStatus() == 201, "expected 201 Created, got " + resp.getStatus());
                    oidcScopeId[0] = CreatedResponseUtil.getCreatedId(resp);
                }
                ClientScopeRepresentation read = realm.clientScopes().get(oidcScopeId[0]).toRepresentation();
                require("java-billing".equals(read.getName()), "scope name mismatch");
                read.setDescription("Billing scope updated");
                realm.clientScopes().get(oidcScopeId[0]).update(read);
                ClientScopeRepresentation after = realm.clientScopes().get(oidcScopeId[0]).toRepresentation();
                require("Billing scope updated".equals(after.getDescription()), "scope description not updated");
            });

            step("clientScopes: OIDC scope protocol mapper create & list", () -> {
                ProtocolMapperRepresentation pm = new ProtocolMapperRepresentation();
                pm.setName("billing-tier");
                pm.setProtocol("openid-connect");
                pm.setProtocolMapper("oidc-hardcoded-claim-mapper");
                pm.setConfig(Map.of(
                        "claim.name", "billing_tier",
                        "claim.value", "pro",
                        "jsonType.label", "String",
                        "access.token.claim", "true"
                ));
                try (Response resp = realm.clientScopes().get(oidcScopeId[0]).getProtocolMappers().createMapper(pm)) {
                    require(resp.getStatus() == 201, "expected 201 for scope mapper, got " + resp.getStatus());
                }
                List<ProtocolMapperRepresentation> mappers = realm.clientScopes().get(oidcScopeId[0]).getProtocolMappers().getMappers();
                require(mappers.stream().anyMatch(m -> "billing-tier".equals(m.getName())), "scope mapper missing");
            });

            step("clientScopes: SAML scope create + SAML protocol mapper + remove", () -> {
                ClientScopeRepresentation samlScope = new ClientScopeRepresentation();
                samlScope.setName("java-saml-attrs");
                samlScope.setProtocol("saml");
                samlScope.setDescription("SAML attributes scope");
                String id;
                try (Response resp = realm.clientScopes().create(samlScope)) {
                    require(resp.getStatus() == 201, "expected 201 for SAML scope, got " + resp.getStatus());
                    id = CreatedResponseUtil.getCreatedId(resp);
                }
                ClientScopeRepresentation got = realm.clientScopes().get(id).toRepresentation();
                require("saml".equals(got.getProtocol()), "expected protocol=saml, got " + got.getProtocol());

                ProtocolMapperRepresentation pm = new ProtocolMapperRepresentation();
                pm.setName("saml-static-attr");
                pm.setProtocol("saml");
                pm.setProtocolMapper("saml-hardcoded-attribute-mapper");
                pm.setConfig(Map.of(
                        "attribute.name", "urn:example:org",
                        "attribute.value", "hekatekey",
                        "attribute.nameformat", "URI Reference"
                ));
                try (Response resp = realm.clientScopes().get(id).getProtocolMappers().createMapper(pm)) {
                    require(resp.getStatus() == 201, "expected 201 for SAML scope mapper, got " + resp.getStatus());
                }
                List<ProtocolMapperRepresentation> mappers = realm.clientScopes().get(id).getProtocolMappers().getMappers();
                require(mappers.stream().anyMatch(m -> "saml-static-attr".equals(m.getName())), "SAML mapper missing");
                realm.clientScopes().get(id).remove();
            });

            step("clientScopes: dynamic/parameterized scope attributes round-trip", () -> {
                ClientScopeRepresentation dyn = new ClientScopeRepresentation();
                dyn.setName("java-dyn");
                dyn.setProtocol("openid-connect");
                dyn.setAttributes(Map.of(
                        "is.dynamic.scope", "true",
                        "dynamic.scope.regexp", "java-dyn:*",
                        "include.in.token.scope", "true"
                ));
                String id;
                try (Response resp = realm.clientScopes().create(dyn)) {
                    require(resp.getStatus() == 201, "expected 201 for dynamic scope, got " + resp.getStatus());
                    id = CreatedResponseUtil.getCreatedId(resp);
                }
                ClientScopeRepresentation got = realm.clientScopes().get(id).toRepresentation();
                require("true".equals(got.getAttributes().get("is.dynamic.scope")),
                        "expected is.dynamic.scope=true, got " + got.getAttributes());
                require("java-dyn:*".equals(got.getAttributes().get("dynamic.scope.regexp")),
                        "expected dynamic.scope.regexp=java-dyn:*");
                realm.clientScopes().get(id).remove();
            });

            step("clientScopes: realm default-default client scope assignment & removal", () -> {
                realm.addDefaultDefaultClientScope(oidcScopeId[0]);
                require(realm.getDefaultDefaultClientScopes().stream().anyMatch(s -> oidcScopeId[0].equals(s.getId())),
                        "expected scope in default-default scopes");
                realm.removeDefaultDefaultClientScope(oidcScopeId[0]);
                require(realm.getDefaultDefaultClientScopes().stream().noneMatch(s -> oidcScopeId[0].equals(s.getId())),
                        "expected scope removed from default-default scopes");
            });

            step("clientScopes: realm default-optional client scope assignment & removal", () -> {
                realm.addDefaultOptionalClientScope(oidcScopeId[0]);
                require(realm.getDefaultOptionalClientScopes().stream().anyMatch(s -> oidcScopeId[0].equals(s.getId())),
                        "expected scope in default-optional scopes");
                realm.removeDefaultOptionalClientScope(oidcScopeId[0]);
                require(realm.getDefaultOptionalClientScopes().stream().noneMatch(s -> oidcScopeId[0].equals(s.getId())),
                        "expected scope removed from default-optional scopes");
            });

            // ── 4. Clients: Stock, OIDC, SAML, URL Rename, X.509, Authz/UMA ──

            step("clients: findAll() exposes all six built-in stock clients", () -> {
                List<ClientRepresentation> all = realm.clients().findAll();
                for (String stock : STOCK_CLIENTS) {
                    require(all.stream().anyMatch(c -> stock.equals(c.getClientId())),
                            "built-in stock client missing: " + stock);
                }
            });

            step("clients: stock account client exposes all 8 roles & refuses deletion (400)", () -> {
                List<ClientRepresentation> found = realm.clients().findByClientId("account");
                require(found.size() == 1, "expected 1 account client");
                String acctId = found.get(0).getId();
                List<RoleRepresentation> roles = realm.clients().get(acctId).roles().list();
                for (String r : ACCOUNT_ROLES) {
                    require(roles.stream().anyMatch(x -> r.equals(x.getName())),
                            "account built-in role missing: " + r);
                }
                boolean refused = false;
                try {
                    realm.clients().get(acctId).remove();
                } catch (BadRequestException ex) {
                    refused = true;
                } catch (WebApplicationException ex) {
                    refused = statusOf(ex) == 400;
                }
                require(refused, "expected 400 refusing deletion of stock account client");
            });

            step("clients: creating client with reserved stock clientId returns 409", () -> {
                ClientRepresentation hijack = new ClientRepresentation();
                hijack.setClientId("account");
                hijack.setPublicClient(true);
                hijack.setStandardFlowEnabled(true);
                hijack.setRedirectUris(List.of("https://hijack.example.test/cb"));
                try (Response resp = realm.clients().create(hijack)) {
                    require(resp.getStatus() == 409, "expected 409 on stock clientId, got " + resp.getStatus());
                }
            });

            final String[] clientUuid = {null};
            final String clientId = "java-backend-svc";

            step("clients: create confidential OIDC client with scopes, webOrigins & consentRequired", () -> {
                ClientRepresentation rep = new ClientRepresentation();
                rep.setClientId(clientId);
                rep.setName("Java Backend Service");
                rep.setEnabled(true);
                rep.setPublicClient(false);
                rep.setServiceAccountsEnabled(true);
                rep.setStandardFlowEnabled(true);
                rep.setDirectAccessGrantsEnabled(false);
                rep.setConsentRequired(true);
                rep.setFullScopeAllowed(true);
                rep.setRedirectUris(List.of("https://backend.example.test/cb"));
                rep.setWebOrigins(List.of("https://backend.example.test", "https://cors.example.test"));
                rep.setDefaultClientScopes(List.of("profile", "email", "roles"));
                rep.setOptionalClientScopes(List.of("phone", "java-billing"));
                rep.setSecret(clientSecret);
                try (Response resp = realm.clients().create(rep)) {
                    require(resp.getStatus() == 201, "expected 201 Created, got " + resp.getStatus());
                    clientUuid[0] = CreatedResponseUtil.getCreatedId(resp);
                    require(clientUuid[0] != null && !clientUuid[0].isBlank(), "missing created client UUID");
                }
            });

            step("clients: findByClientId() & toRepresentation() preserve scopes, webOrigins & consentRequired", () -> {
                List<ClientRepresentation> found = realm.clients().findByClientId(clientId);
                require(found != null && found.size() == 1, "expected 1 client");
                ClientRepresentation rep = realm.clients().get(clientUuid[0]).toRepresentation();
                require(clientId.equals(rep.getClientId()), "toRepresentation clientId mismatch");
                require(Boolean.TRUE.equals(rep.isServiceAccountsEnabled()), "expected serviceAccountsEnabled=true");
                require(Boolean.TRUE.equals(rep.isConsentRequired()), "expected consentRequired=true");
                require(rep.getWebOrigins() != null && rep.getWebOrigins().contains("https://cors.example.test"),
                        "expected cors webOrigin preserved, got: " + rep.getWebOrigins());
                require(rep.getDefaultClientScopes() != null && rep.getDefaultClientScopes().contains("profile"),
                        "expected profile in defaultClientScopes, got: " + rep.getDefaultClientScopes());
                require(rep.getOptionalClientScopes() != null && rep.getOptionalClientScopes().contains("java-billing"),
                        "expected java-billing in optionalClientScopes, got: " + rep.getOptionalClientScopes());
            });

            step("clients: getSecret() & generateNewSecret() rotates client secret", () -> {
                ClientResource clientRes = realm.clients().get(clientUuid[0]);
                CredentialRepresentation before = clientRes.getSecret();
                require(before != null && clientSecret.equals(before.getValue()),
                        "expected initial client secret to match");
                CredentialRepresentation rotated = clientRes.generateNewSecret();
                require(rotated != null && rotated.getValue() != null && !clientSecret.equals(rotated.getValue()),
                        "expected rotated client secret to differ");
                // Restore original secret for downstream client_credentials step.
                ClientRepresentation rep = clientRes.toRepresentation();
                rep.setSecret(clientSecret);
                clientRes.update(rep);
            });

            step("clients: client-level roles create, list, get, delete", () -> {
                ClientResource clientRes = realm.clients().get(clientUuid[0]);
                RoleRepresentation role = new RoleRepresentation();
                role.setName("orders.write");
                role.setDescription("Write orders");
                clientRes.roles().create(role);
                List<RoleRepresentation> roles = clientRes.roles().list();
                require(roles.stream().anyMatch(r -> "orders.write".equals(r.getName())),
                        "expected orders.write in client roles list");
                RoleRepresentation readBack = clientRes.roles().get("orders.write").toRepresentation();
                require("orders.write".equals(readBack.getName()), "client role toRepresentation mismatch");

                RoleRepresentation temp = new RoleRepresentation();
                temp.setName("orders.temp");
                clientRes.roles().create(temp);
                clientRes.roles().deleteRole("orders.temp");
                require(clientRes.roles().list().stream().noneMatch(r -> "orders.temp".equals(r.getName())),
                        "deleted client role still present");
            });

            final String[] saUserId = {null};
            step("clients: getServiceAccountUser()", () -> {
                UserRepresentation sa = realm.clients().get(clientUuid[0]).getServiceAccountUser();
                require(sa != null && sa.getId() != null && !sa.getId().isBlank(),
                        "expected service account user with id");
                saUserId[0] = sa.getId();
            });

            step("clients: getProtocolMappers() create, list, delete", () -> {
                ClientResource clientRes = realm.clients().get(clientUuid[0]);
                ProtocolMapperRepresentation pm = new ProtocolMapperRepresentation();
                pm.setName("java-hardcoded-claim");
                pm.setProtocol("openid-connect");
                pm.setProtocolMapper("oidc-hardcoded-claim-mapper");
                pm.setConfig(Map.of(
                        "claim.name", "java_sdk",
                        "claim.value", "keycloak-admin-client",
                        "jsonType.label", "String",
                        "access.token.claim", "true",
                        "id.token.claim", "true"
                ));
                String mapperId;
                try (Response resp = clientRes.getProtocolMappers().createMapper(pm)) {
                    String errBody = resp.getStatus() == 201 ? "" : resp.readEntity(String.class);
                    require(resp.getStatus() == 201,
                            "expected 201 Created for protocol mapper, got " + resp.getStatus() + ": " + errBody);
                    mapperId = CreatedResponseUtil.getCreatedId(resp);
                }
                List<ProtocolMapperRepresentation> mappers = clientRes.getProtocolMappers().getMappers();
                require(mappers.stream().anyMatch(m -> "java-hardcoded-claim".equals(m.getName())),
                        "expected java-hardcoded-claim in getMappers()");
                ProtocolMapperRepresentation byId = clientRes.getProtocolMappers().getMapperById(mapperId);
                require("java-hardcoded-claim".equals(byId.getName()), "mapper by id mismatch");
            });

            step("clients: default/optional client scope assignment & removal", () -> {
                ClientResource clientRes = realm.clients().get(clientUuid[0]);
                require(clientRes.getDefaultClientScopes().stream().anyMatch(s -> "profile".equals(s.getName())),
                        "expected profile in client default scopes");
                require(clientRes.getOptionalClientScopes().stream().anyMatch(s -> oidcScopeId[0].equals(s.getId())),
                        "expected java-billing in client optional scopes");
                clientRes.removeOptionalClientScope(oidcScopeId[0]);
                require(clientRes.getOptionalClientScopes().stream().noneMatch(s -> oidcScopeId[0].equals(s.getId())),
                        "expected java-billing removed from client optional scopes");
                clientRes.addOptionalClientScope(oidcScopeId[0]);
            });

            final String[] urlClientId = {null};
            step("clients: URL clientId create & read back", () -> {
                ClientRepresentation urlRep = new ClientRepresentation();
                urlRep.setClientId("https://sp.java.test/app");
                urlRep.setPublicClient(true);
                urlRep.setStandardFlowEnabled(true);
                urlRep.setRedirectUris(List.of("https://sp.java.test/cb"));
                try (Response resp = realm.clients().create(urlRep)) {
                    require(resp.getStatus() == 201, "expected 201 for URL clientId, got " + resp.getStatus());
                    urlClientId[0] = CreatedResponseUtil.getCreatedId(resp);
                }
                ClientRepresentation loaded = realm.clients().get(urlClientId[0]).toRepresentation();
                require("https://sp.java.test/app".equals(loaded.getClientId()), "URL clientId mismatch");
            });

            step("clients: atomic clientId rename preserves UUID and drops old clientId", () -> {
                ClientRepresentation loaded = realm.clients().get(urlClientId[0]).toRepresentation();
                loaded.setClientId("https://sp.java.test/app-v2");
                realm.clients().get(urlClientId[0]).update(loaded);
                require(realm.clients().findByClientId("https://sp.java.test/app").isEmpty(),
                        "old URL clientId must not remain");
                List<ClientRepresentation> renamed = realm.clients().findByClientId("https://sp.java.test/app-v2");
                require(renamed.size() == 1 && urlClientId[0].equals(renamed.get(0).getId()),
                        "renamed URL clientId not found");
            });

            step("clients: renaming clientId onto built-in stock client returns 409", () -> {
                ClientRepresentation loaded = realm.clients().get(urlClientId[0]).toRepresentation();
                loaded.setClientId("account");
                boolean conflict = false;
                try {
                    realm.clients().get(urlClientId[0]).update(loaded);
                } catch (ClientErrorException ex) {
                    conflict = statusOf(ex) == 409;
                }
                require(conflict, "expected 409 when renaming clientId onto built-in stock client");
                realm.clients().get(urlClientId[0]).remove();
            });

            final String[] generatedCertB64 = {null};
            step("clients: SAML client CRUD & signing certificate generation", () -> {
                ClientRepresentation saml = new ClientRepresentation();
                saml.setClientId("https://saml-sp.java.test/metadata");
                saml.setProtocol("saml");
                saml.setEnabled(true);
                saml.setRedirectUris(List.of("https://saml-sp.java.test/acs"));
                String samlId;
                try (Response resp = realm.clients().create(saml)) {
                    require(resp.getStatus() == 201, "expected 201 for SAML client, got " + resp.getStatus());
                    samlId = CreatedResponseUtil.getCreatedId(resp);
                }
                ClientRepresentation got = realm.clients().get(samlId).toRepresentation();
                require("saml".equals(got.getProtocol()), "expected SAML protocol, got " + got.getProtocol());

                String bearer = keycloak.tokenManager().getAccessTokenString();
                HttpRequest genReq = HttpRequest.newBuilder(
                                URI.create(baseUrl + "/admin/realms/" + realmName + "/clients/" + samlId
                                        + "/certificates/saml.signing/generate"))
                        .header("Authorization", "Bearer " + bearer)
                        .POST(HttpRequest.BodyPublishers.noBody())
                        .build();
                HttpResponse<String> genRes = http.send(genReq, HttpResponse.BodyHandlers.ofString());
                require(genRes.statusCode() == 200, "SAML cert generate failed: " + genRes.statusCode());
                generatedCertB64[0] = json.readTree(genRes.body()).path("certificate").asText("");
                require(!generatedCertB64[0].isBlank(), "missing generated SAML signing certificate");

                realm.clients().get(samlId).remove();
            });

            step("clients: client-x509 client authenticator validated against deployment mTLS policy", () -> {
                ClientRepresentation x509 = new ClientRepresentation();
                x509.setClientId("java-x509-client");
                x509.setPublicClient(false);
                x509.setStandardFlowEnabled(false);
                x509.setServiceAccountsEnabled(true);
                x509.setClientAuthenticatorType("client-x509");
                x509.setAttributes(Map.of("x509.subjectdn", "CN=java-mtls"));
                try (Response resp = realm.clients().create(x509)) {
                    int status = resp.getStatus();
                    require(status == 201 || status == 400,
                            "expected 201 (mTLS enabled) or 400 (mTLS disabled), got " + status);
                    if (status == 201) {
                        String id = CreatedResponseUtil.getCreatedId(resp);
                        ClientRepresentation got = realm.clients().get(id).toRepresentation();
                        require("client-x509".equals(got.getClientAuthenticatorType()),
                                "expected client-x509 authenticator");
                        realm.clients().get(id).remove();
                    }
                }
            });

            step("clients: Authorization Services (UMA) enabled client + resource CRUD", () -> {
                ClientRepresentation authz = new ClientRepresentation();
                authz.setClientId("java-authz-rs");
                authz.setPublicClient(false);
                authz.setServiceAccountsEnabled(true);
                authz.setAuthorizationServicesEnabled(true);
                authz.setStandardFlowEnabled(false);
                authz.setSecret(randomHex(16));
                String authzId;
                try (Response resp = realm.clients().create(authz)) {
                    require(resp.getStatus() == 201, "expected 201 for authz client, got " + resp.getStatus());
                    authzId = CreatedResponseUtil.getCreatedId(resp);
                }
                ClientResource rs = realm.clients().get(authzId);
                ResourceRepresentation res = new ResourceRepresentation();
                res.setName("java-invoices");
                res.setUris(Set.of("/api/invoices/*"));
                String resId;
                try (Response resp = rs.authorization().resources().create(res)) {
                    require(resp.getStatus() == 201, "expected 201 for UMA resource, got " + resp.getStatus());
                    ResourceRepresentation created = resp.readEntity(ResourceRepresentation.class);
                    resId = created != null ? created.getId() : null;
                    require(resId != null && !resId.isBlank(), "missing _id in created UMA ResourceRepresentation");
                }
                List<ResourceRepresentation> byName = rs.authorization().resources().findByName("java-invoices");
                require(byName != null && byName.size() == 1 && resId.equals(byName.get(0).getId()),
                        "expected java-invoices UMA resource");
                rs.authorization().resources().resource(resId).remove();
                rs.remove();
            });

            // ── 5. Realm Roles: CRUD, Composites, default-roles-{realm} ─────

            step("roles: create & list realm roles", () -> {
                RoleRepresentation editor = new RoleRepresentation();
                editor.setName("java-editor");
                editor.setDescription("Editor role");
                realm.roles().create(editor);

                RoleRepresentation viewer = new RoleRepresentation();
                viewer.setName("java-viewer");
                viewer.setDescription("Viewer role");
                realm.roles().create(viewer);

                List<RoleRepresentation> listed = realm.roles().list();
                require(listed.stream().anyMatch(r -> "java-editor".equals(r.getName())),
                        "expected java-editor in roles().list()");
                require(listed.stream().anyMatch(r -> "java-viewer".equals(r.getName())),
                        "expected java-viewer in roles().list()");
            });

            step("roles: get & update realm role description", () -> {
                RoleRepresentation got = realm.roles().get("java-editor").toRepresentation();
                got.setDescription("Editor role v2");
                realm.roles().get("java-editor").update(got);
                require("Editor role v2".equals(realm.roles().get("java-editor").toRepresentation().getDescription()),
                        "expected updated role description");
            });

            step("roles: composite addComposites(), getRoleComposites() & deleteComposites()", () -> {
                RoleRepresentation viewer = realm.roles().get("java-viewer").toRepresentation();
                realm.roles().get("java-editor").addComposites(List.of(viewer));
                Set<RoleRepresentation> composites = realm.roles().get("java-editor").getRoleComposites();
                require(composites.stream().anyMatch(r -> "java-viewer".equals(r.getName())),
                        "expected java-viewer in composites");
                realm.roles().get("java-editor").deleteComposites(List.of(viewer));
                require(realm.roles().get("java-editor").getRoleComposites().stream()
                        .noneMatch(r -> "java-viewer".equals(r.getName())),
                        "expected java-viewer removed from composites");
            });

            step("roles: default-roles-{realm} exists as composite role", () -> {
                RoleRepresentation def = realm.roles().get("default-roles-" + realmName).toRepresentation();
                require(def != null && ("default-roles-" + realmName).equals(def.getName()),
                        "expected default-roles-" + realmName);
                require(def.isComposite(), "expected default-roles to be composite");
            });

            step("clientScopes: scope mappings realm-level add/list/remove", () -> {
                RoleRepresentation viewer = realm.roles().get("java-viewer").toRepresentation();
                var mappings = realm.clientScopes().get(oidcScopeId[0]).getScopeMappings().realmLevel();
                mappings.add(List.of(viewer));
                require(mappings.listAll().stream().anyMatch(r -> "java-viewer".equals(r.getName())),
                        "expected java-viewer in client scope mappings");
                mappings.remove(List.of(viewer));
                require(mappings.listAll().stream().noneMatch(r -> "java-viewer".equals(r.getName())),
                        "expected java-viewer removed from client scope mappings");
            });

            // ── 6. Groups: Hierarchy, Attributes, Role Mappings ──────────────

            final String[] groupId = {null};
            final String[] subGroupId = {null};
            step("groups: add parent group with attributes & read back", () -> {
                GroupRepresentation grp = new GroupRepresentation();
                grp.setName("engineering");
                grp.setAttributes(Map.of("costCenter", List.of("RND-42")));
                try (Response resp = realm.groups().add(grp)) {
                    require(resp.getStatus() == 201, "expected 201 Created, got " + resp.getStatus());
                    groupId[0] = CreatedResponseUtil.getCreatedId(resp);
                }
                List<GroupRepresentation> groups = realm.groups().groups();
                require(groups.stream().anyMatch(g -> "engineering".equals(g.getName())),
                        "expected engineering in groups().groups()");
                GroupRepresentation got = realm.groups().group(groupId[0]).toRepresentation();
                require("engineering".equals(got.getName()), "group toRepresentation mismatch");
                require(got.getAttributes() != null && List.of("RND-42").equals(got.getAttributes().get("costCenter")),
                        "expected costCenter attribute, got " + got.getAttributes());
            });

            step("groups: nested subgroup creation & getSubGroups()", () -> {
                GroupRepresentation sub = new GroupRepresentation();
                sub.setName("platform");
                try (Response resp = realm.groups().group(groupId[0]).subGroup(sub)) {
                    require(resp.getStatus() == 201, "expected 201 for subgroup, got " + resp.getStatus());
                    subGroupId[0] = CreatedResponseUtil.getCreatedId(resp);
                }
                List<GroupRepresentation> children = realm.groups().group(groupId[0]).getSubGroups(0, 20, false);
                require(children.stream().anyMatch(g -> "platform".equals(g.getName()) && subGroupId[0].equals(g.getId())),
                        "expected platform in getSubGroups()");
            });

            step("groups: group role mappings realm-level add/list/remove", () -> {
                RoleRepresentation viewer = realm.roles().get("java-viewer").toRepresentation();
                var roleScope = realm.groups().group(groupId[0]).roles().realmLevel();
                roleScope.add(List.of(viewer));
                require(roleScope.listAll().stream().anyMatch(r -> "java-viewer".equals(r.getName())),
                        "expected java-viewer mapped to group");
                roleScope.remove(List.of(viewer));
                require(roleScope.listAll().stream().noneMatch(r -> "java-viewer".equals(r.getName())),
                        "expected java-viewer removed from group");
            });

            step("groups: update group attributes", () -> {
                GroupRepresentation got = realm.groups().group(groupId[0]).toRepresentation();
                got.setAttributes(Map.of("costCenter", List.of("RND-99")));
                realm.groups().group(groupId[0]).update(got);
                GroupRepresentation after = realm.groups().group(groupId[0]).toRepresentation();
                require(List.of("RND-99").equals(after.getAttributes().get("costCenter")),
                        "updated group attribute mismatch");
            });

            step("groups: delete subgroup", () -> {
                realm.groups().group(subGroupId[0]).remove();
                List<GroupRepresentation> children = realm.groups().group(groupId[0]).getSubGroups(0, 20, false);
                require(children.stream().noneMatch(g -> subGroupId[0].equals(g.getId())),
                        "deleted subgroup still listed");
            });

            // ── 7. Users: UPConfig, CRUD, Search, Passwords, Actions, IdP Links ──

            step("users: userProfile().getConfiguration() & update() with validators + getMetadata()", () -> {
                UPConfig cfg = realm.users().userProfile().getConfiguration();
                require(cfg != null && cfg.getAttributes() != null, "expected non-null UPConfig");
                UPAttribute dept = new UPAttribute();
                dept.setName("department");
                dept.setDisplayName("Department");
                UPAttributePermissions perms = new UPAttributePermissions();
                perms.setView(Set.of("admin", "user"));
                perms.setEdit(Set.of("admin"));
                dept.setPermissions(perms);
                Map<String, Map<String, Object>> validations = new LinkedHashMap<>();
                validations.put("length", Map.of("min", 3, "max", 20));
                validations.put("options", Map.of("options", List.of("platform", "security", "ops")));
                dept.setValidations(validations);
                List<UPAttribute> attrs = new ArrayList<>(cfg.getAttributes());
                attrs.removeIf(a -> "department".equals(a.getName()));
                attrs.add(dept);
                cfg.setAttributes(attrs);
                realm.users().userProfile().update(cfg);

                var meta = realm.users().userProfile().getMetadata();
                require(meta != null && meta.getAttributes().stream().anyMatch(a -> "department".equals(a.getName())),
                        "expected department in userProfile metadata");
            });

            final String[] userId = {null};
            step("users: create(UserRepresentation) + CreatedResponseUtil.getCreatedId()", () -> {
                UserRepresentation u = new UserRepresentation();
                u.setUsername("alice");
                u.setEmail("alice@example.com");
                u.setFirstName("Alice");
                u.setLastName("Lovelace");
                u.setEnabled(true);
                u.setEmailVerified(true);
                try (Response resp = realm.users().create(u)) {
                    require(resp.getStatus() == 201, "expected 201 Created, got " + resp.getStatus());
                    userId[0] = CreatedResponseUtil.getCreatedId(resp);
                    require(userId[0] != null && !userId[0].isBlank(), "missing created user id");
                }
            });

            step("users: search(), count(), toRepresentation()", () -> {
                List<UserRepresentation> found = realm.users().search("alice");
                require(found != null && found.stream().anyMatch(u -> "alice".equals(u.getUsername())),
                        "expected alice in users().search()");
                Integer count = realm.users().count();
                require(count != null && count >= 1, "expected user count >= 1");
                UserRepresentation got = realm.users().get(userId[0]).toRepresentation();
                require("alice".equals(got.getUsername()), "user toRepresentation username mismatch");
            });

            step("users: update() rejects invalid User Profile attribute value (400)", () -> {
                UserResource ur = realm.users().get(userId[0]);
                UserRepresentation u = ur.toRepresentation();
                u.setAttributes(Map.of("department", List.of("invalid-dept")));
                boolean rejected = false;
                try {
                    ur.update(u);
                } catch (BadRequestException ex) {
                    rejected = true;
                } catch (WebApplicationException ex) {
                    rejected = statusOf(ex) == 400;
                }
                require(rejected, "expected 400 rejecting invalid User Profile attribute");
            });

            step("users: update() accepts valid User Profile attribute & searchByAttributes(q)", () -> {
                UserResource ur = realm.users().get(userId[0]);
                UserRepresentation u = ur.toRepresentation();
                u.setFirstName("Ada");
                u.setLastName("Byron");
                u.setAttributes(Map.of("department", List.of("platform")));
                ur.update(u);
                UserRepresentation after = ur.toRepresentation();
                require("Ada".equals(after.getFirstName()), "expected updated firstName=Ada");
                require("Byron".equals(after.getLastName()), "expected updated lastName=Byron");
                require(List.of("platform").equals(after.getAttributes().get("department")),
                        "expected department=[platform], got " + after.getAttributes());

                List<UserRepresentation> byAttr = realm.users().searchByAttributes("department:platform");
                require(byAttr != null && byAttr.stream().anyMatch(x -> userId[0].equals(x.getId())),
                        "expected alice in searchByAttributes(department:platform)");
            });

            step("users: resetPassword() rejects weak password under realm passwordPolicy (400)", () -> {
                UserResource ur = realm.users().get(userId[0]);
                CredentialRepresentation weak = new CredentialRepresentation();
                weak.setType(CredentialRepresentation.PASSWORD);
                weak.setValue("weak");
                weak.setTemporary(false);
                boolean rejected = false;
                try {
                    ur.resetPassword(weak);
                } catch (BadRequestException ex) {
                    rejected = true;
                } catch (WebApplicationException ex) {
                    rejected = statusOf(ex) == 400;
                }
                require(rejected, "expected 400 rejecting weak password");
            });

            step("users: resetPassword() accepts compliant password & credentials() lists it", () -> {
                UserResource ur = realm.users().get(userId[0]);
                CredentialRepresentation cred = new CredentialRepresentation();
                cred.setType(CredentialRepresentation.PASSWORD);
                cred.setValue(alicePassword);
                cred.setTemporary(false);
                ur.resetPassword(cred);
                List<CredentialRepresentation> creds = ur.credentials();
                require(creds != null && !creds.isEmpty(), "expected password credential after resetPassword");
            });

            step("users: temporary resetPassword() sets UPDATE_PASSWORD required action & update clears it", () -> {
                UserResource ur = realm.users().get(userId[0]);
                CredentialRepresentation tmp = new CredentialRepresentation();
                tmp.setType(CredentialRepresentation.PASSWORD);
                tmp.setValue("TempPass!1" + randomHex(6));
                tmp.setTemporary(true);
                ur.resetPassword(tmp);
                UserRepresentation after = ur.toRepresentation();
                require(after.getRequiredActions() != null && after.getRequiredActions().contains("UPDATE_PASSWORD"),
                        "expected UPDATE_PASSWORD required action, got " + after.getRequiredActions());
                after.setRequiredActions(List.of());
                ur.update(after);
                require(ur.toRepresentation().getRequiredActions().isEmpty(),
                        "expected requiredActions cleared");
            });

            step("users: realm-level role mappings add, listAll, listEffective & remove", () -> {
                UserResource ur = realm.users().get(userId[0]);
                RoleRepresentation editor = realm.roles().get("java-editor").toRepresentation();
                ur.roles().realmLevel().add(Collections.singletonList(editor));
                require(ur.roles().realmLevel().listAll().stream().anyMatch(r -> "java-editor".equals(r.getName())),
                        "expected java-editor in listAll");
                require(ur.roles().realmLevel().listEffective().stream().anyMatch(r -> "java-editor".equals(r.getName())),
                        "expected java-editor in listEffective");
                ur.roles().realmLevel().remove(Collections.singletonList(editor));
                require(ur.roles().realmLevel().listAll().stream().noneMatch(r -> "java-editor".equals(r.getName())),
                        "expected java-editor removed");
            });

            step("users: client-level role mappings add, listAll & remove", () -> {
                UserResource ur = realm.users().get(userId[0]);
                RoleRepresentation ordersWrite = realm.clients().get(clientUuid[0]).roles().get("orders.write").toRepresentation();
                ur.roles().clientLevel(clientUuid[0]).add(List.of(ordersWrite));
                require(ur.roles().clientLevel(clientUuid[0]).listAll().stream()
                        .anyMatch(r -> "orders.write".equals(r.getName())),
                        "expected orders.write in user client roles");
                ur.roles().clientLevel(clientUuid[0]).remove(List.of(ordersWrite));
                require(ur.roles().clientLevel(clientUuid[0]).listAll().stream()
                        .noneMatch(r -> "orders.write".equals(r.getName())),
                        "expected orders.write removed from user client roles");
            });

            step("users: joinGroup(), groups(), group(id).members(), leaveGroup()", () -> {
                UserResource ur = realm.users().get(userId[0]);
                ur.joinGroup(groupId[0]);
                require(ur.groups().stream().anyMatch(g -> groupId[0].equals(g.getId())),
                        "expected group in user.groups()");
                require(realm.groups().group(groupId[0]).members().stream().anyMatch(m -> userId[0].equals(m.getId())),
                        "expected user in group.members()");
                ur.leaveGroup(groupId[0]);
            });

            step("users: getUserSessions() & getConsents()", () -> {
                UserResource ur = realm.users().get(userId[0]);
                List<UserSessionRepresentation> sessions = ur.getUserSessions();
                require(sessions != null, "expected non-null user sessions list");
                List<Map<String, Object>> consents = ur.getConsents();
                require(consents != null, "expected non-null consents list");
            });

            step("users: impersonate() returns redirect URL", () -> {
                Map<String, Object> imp = realm.users().get(userId[0]).impersonate();
                require(imp != null && imp.containsKey("redirect"), "expected redirect in impersonate(): " + imp);
            });

            step("attackDetection: bruteForceUserStatus(), clearBruteForceForUser() & clearAllBruteForce()", () -> {
                Map<String, Object> status = realm.attackDetection().bruteForceUserStatus(userId[0]);
                require(status != null && status.containsKey("disabled"),
                        "expected bruteForceUserStatus map with disabled key, got: " + status);
                realm.attackDetection().clearBruteForceForUser(userId[0]);
                realm.attackDetection().clearAllBruteForce();
            });

            // ── 8. Identity Providers: OIDC, SAML, Mappers, Federated Links ─

            final String idpAlias = "java-oidc-idp";
            step("identityProviders: OIDC create, findAll, get & update", () -> {
                IdentityProviderRepresentation idp = new IdentityProviderRepresentation();
                idp.setAlias(idpAlias);
                idp.setDisplayName("Java OIDC IdP");
                idp.setProviderId("oidc");
                idp.setEnabled(true);
                Map<String, String> cfg = new LinkedHashMap<>();
                cfg.put("clientId", "ext-client");
                cfg.put("clientSecret", idpSecret);
                cfg.put("issuer", "https://idp.example.com");
                cfg.put("authorizationUrl", "https://idp.example.com/authorize");
                cfg.put("tokenUrl", "https://idp.example.com/token");
                cfg.put("jwksUrl", "https://idp.example.com/jwks.json");
                idp.setConfig(cfg);
                try (Response resp = realm.identityProviders().create(idp)) {
                    String errBody = resp.getStatus() == 201 ? "" : resp.readEntity(String.class);
                    require(resp.getStatus() == 201,
                            "expected 201 Created for IdP, got " + resp.getStatus() + ": " + errBody);
                }
                List<IdentityProviderRepresentation> all = realm.identityProviders().findAll();
                require(all.stream().anyMatch(i -> idpAlias.equals(i.getAlias())),
                        "expected " + idpAlias + " in identityProviders().findAll()");
                IdentityProviderRepresentation got = realm.identityProviders().get(idpAlias).toRepresentation();
                got.setDisplayName("Java OIDC IdP v2");
                realm.identityProviders().get(idpAlias).update(got);
                require("Java OIDC IdP v2".equals(realm.identityProviders().get(idpAlias).toRepresentation().getDisplayName()),
                        "expected updated IdP displayName");
            });

            step("identityProviders: IdP mapper create, list & delete", () -> {
                IdentityProviderMapperRepresentation mapper = new IdentityProviderMapperRepresentation();
                mapper.setName("java-idp-role-mapper");
                mapper.setIdentityProviderAlias(idpAlias);
                mapper.setIdentityProviderMapper("oidc-hardcoded-role-idp-mapper");
                mapper.setConfig(Map.of("role", "java-viewer", "syncMode", "INHERIT"));
                String mapperId;
                try (Response resp = realm.identityProviders().get(idpAlias).addMapper(mapper)) {
                    String errBody = resp.getStatus() == 201 ? "" : resp.readEntity(String.class);
                    require(resp.getStatus() == 201, "expected 201 for IdP mapper, got " + resp.getStatus() + ": " + errBody);
                    mapperId = CreatedResponseUtil.getCreatedId(resp);
                }
                List<IdentityProviderMapperRepresentation> list = realm.identityProviders().get(idpAlias).getMappers();
                require(list.stream().anyMatch(m -> mapperId.equals(m.getId())), "IdP mapper missing");
                realm.identityProviders().get(idpAlias).delete(mapperId);
            });

            step("identityProviders: SAML IdP create, read back & remove", () -> {
                IdentityProviderRepresentation samlIdp = new IdentityProviderRepresentation();
                samlIdp.setAlias("java-saml-idp");
                samlIdp.setDisplayName("Java SAML IdP");
                samlIdp.setProviderId("saml");
                samlIdp.setEnabled(true);
                Map<String, String> cfg = new LinkedHashMap<>();
                cfg.put("idpEntityId", "https://saml-idp.example.com/entity");
                cfg.put("singleSignOnServiceUrl", "https://saml-idp.example.com/sso");
                cfg.put("signingCertificate", generatedCertB64[0]);
                cfg.put("validateSignature", "true");
                samlIdp.setConfig(cfg);
                try (Response resp = realm.identityProviders().create(samlIdp)) {
                    String errBody = resp.getStatus() == 201 ? "" : resp.readEntity(String.class);
                    require(resp.getStatus() == 201, "expected 201 for SAML IdP, got " + resp.getStatus() + ": " + errBody);
                }
                IdentityProviderRepresentation got = realm.identityProviders().get("java-saml-idp").toRepresentation();
                require("saml".equals(got.getProviderId()), "expected providerId=saml");
                realm.identityProviders().get("java-saml-idp").remove();
            });

            step("users: federated identity link add, list & remove", () -> {
                UserResource ur = realm.users().get(userId[0]);
                FederatedIdentityRepresentation link = new FederatedIdentityRepresentation();
                link.setIdentityProvider(idpAlias);
                link.setUserId("ext-sub-42");
                link.setUserName("alice-ext");
                try (Response resp = ur.addFederatedIdentity(idpAlias, link)) {
                    require(resp.getStatus() == 204 || resp.getStatus() == 201,
                            "expected 204/201 for federated link, got " + resp.getStatus());
                }
                List<FederatedIdentityRepresentation> links = ur.getFederatedIdentity();
                require(links.stream().anyMatch(l -> idpAlias.equals(l.getIdentityProvider()) && "ext-sub-42".equals(l.getUserId())),
                        "federated link missing");
                ur.removeFederatedIdentity(idpAlias);
                require(ur.getFederatedIdentity().stream().noneMatch(l -> idpAlias.equals(l.getIdentityProvider())),
                        "federated link not removed");
            });

            // ── 9. Organizations: CRUD, Domains, Members, Identity Providers ─

            final String[] orgId = {null};
            step("organizations: create, getAll, get & update", () -> {
                OrganizationRepresentation org = new OrganizationRepresentation();
                org.setName("acme-java");
                org.setAlias("acme-java");
                org.setDescription("Initial");
                org.setEnabled(true);
                org.addDomain(new OrganizationDomainRepresentation("acme.example.com"));
                try (Response resp = realm.organizations().create(org)) {
                    require(resp.getStatus() == 201, "expected 201 Created for organization, got " + resp.getStatus());
                    orgId[0] = CreatedResponseUtil.getCreatedId(resp);
                }
                List<OrganizationRepresentation> all = realm.organizations().getAll();
                require(all.stream().anyMatch(o -> "acme-java".equals(o.getName())),
                        "expected acme-java in organizations().getAll()");
                OrganizationResource orgRes = realm.organizations().get(orgId[0]);
                OrganizationRepresentation got = orgRes.toRepresentation();
                got.setDescription("Updated");
                try (Response resp = orgRes.update(got)) {
                    require(resp.getStatus() == 204 || resp.getStatus() == 200, "org update failed: " + resp.getStatus());
                }
                require("Updated".equals(orgRes.toRepresentation().getDescription()), "org description not updated");
            });

            step("organizations: addMember, listMembers & deleteMember", () -> {
                OrganizationResource orgRes = realm.organizations().get(orgId[0]);
                try (Response resp = orgRes.members().addMember(userId[0])) {
                    require(resp.getStatus() == 201 || resp.getStatus() == 204, "addMember failed: " + resp.getStatus());
                }
                var members = orgRes.members().getAll();
                require(members.stream().anyMatch(m -> userId[0].equals(m.getId())), "alice missing from org members");
                try (Response resp = orgRes.members().member(userId[0]).delete()) {
                    require(resp.getStatus() == 204 || resp.getStatus() == 200, "deleteMember failed: " + resp.getStatus());
                }
            });

            step("organizations: link & unlink identity provider", () -> {
                OrganizationResource orgRes = realm.organizations().get(orgId[0]);
                try (Response resp = orgRes.identityProviders().addIdentityProvider(idpAlias)) {
                    require(resp.getStatus() == 204 || resp.getStatus() == 201, "addIdP to org failed: " + resp.getStatus());
                }
                List<IdentityProviderRepresentation> idps = orgRes.identityProviders().getIdentityProviders();
                require(idps.stream().anyMatch(i -> idpAlias.equals(i.getAlias())), "IdP missing from org");
                try (Response resp = orgRes.identityProviders().get(idpAlias).delete()) {
                    require(resp.getStatus() == 204 || resp.getStatus() == 200, "unlink org IdP failed: " + resp.getStatus());
                }
            });

            // ── 10. Authentication Management: Flows, X.509, Required Actions ─

            step("authenticationManagement: getFlows(), getExecutions(\"browser\") & getExecutions(\"clients\")", () -> {
                List<AuthenticationFlowRepresentation> flows = realm.flows().getFlows();
                require(flows != null && flows.stream().anyMatch(f -> "browser".equals(f.getAlias())),
                        "expected built-in browser flow");
                List<AuthenticationExecutionInfoRepresentation> browserExecs = realm.flows().getExecutions("browser");
                require(browserExecs != null && !browserExecs.isEmpty(), "expected browser executions");
                List<AuthenticationExecutionInfoRepresentation> clientExecs = realm.flows().getExecutions("clients");
                require(clientExecs != null && clientExecs.stream().anyMatch(e -> "client-x509".equals(e.getProviderId())),
                        "expected client-x509 in clients flow executions");
            });

            step("authenticationManagement: copy reset credentials flow & bind realm.resetCredentialsFlow", () -> {
                Map<String, Object> copyParams = Map.of("newName", "java-reset-flow");
                try (Response resp = realm.flows().copy("reset credentials", copyParams)) {
                    require(resp.getStatus() == 201, "expected 201 copying reset flow, got " + resp.getStatus());
                }
                RealmRepresentation rep = realm.toRepresentation();
                rep.setResetCredentialsFlow("java-reset-flow");
                realm.update(rep);
                require("java-reset-flow".equals(realm.toRepresentation().getResetCredentialsFlow()),
                        "resetCredentialsFlow not persisted");

                rep.setResetCredentialsFlow("reset credentials");
                realm.update(rep);
                String flowId = realm.flows().getFlows().stream()
                        .filter(f -> "java-reset-flow".equals(f.getAlias()))
                        .findFirst()
                        .orElseThrow()
                        .getId();
                realm.flows().deleteFlow(flowId);
            });

            step("authenticationManagement: X.509 execution + authenticator config CRUD", () -> {
                try (Response resp = realm.flows().copy("browser", Map.<String, Object>of("newName", "java-x509-browser"))) {
                    require(resp.getStatus() == 201, "expected 201 copying browser flow, got " + resp.getStatus());
                }
                realm.flows().addExecution("java-x509-browser", Map.of("provider", "auth-x509-client-username-form"));
                AuthenticationExecutionInfoRepresentation x509Exec = realm.flows().getExecutions("java-x509-browser")
                        .stream()
                        .filter(e -> "auth-x509-client-username-form".equals(e.getProviderId()))
                        .findFirst()
                        .orElseThrow(() -> new AssertionError("X.509 execution missing"));

                AuthenticatorConfigRepresentation cfg = new AuthenticatorConfigRepresentation();
                cfg.setAlias("java-x509-cfg");
                cfg.setConfig(Map.of(
                        "x509-cert-auth.mapping-source-selection", "Match SubjectDN",
                        "x509-cert-auth.regular-expression", "CN=(.*?)(?:,|$)",
                        "x509-cert-auth.mapper-selection", "Username or Email"
                ));
                String cfgId;
                try (Response resp = realm.flows().newExecutionConfig(x509Exec.getId(), cfg)) {
                    require(resp.getStatus() == 201, "expected 201 creating X.509 config, got " + resp.getStatus());
                    cfgId = CreatedResponseUtil.getCreatedId(resp);
                }
                AuthenticatorConfigRepresentation readCfg = realm.flows().getAuthenticatorConfig(cfgId);
                require("java-x509-cfg".equals(readCfg.getAlias()), "X.509 config alias mismatch");
                realm.flows().removeAuthenticatorConfig(cfgId);

                String flowId = realm.flows().getFlows().stream()
                        .filter(f -> "java-x509-browser".equals(f.getAlias()))
                        .findFirst()
                        .orElseThrow()
                        .getId();
                realm.flows().deleteFlow(flowId);
            });

            step("authenticationManagement: getRequiredActions() & updateRequiredAction()", () -> {
                List<RequiredActionProviderRepresentation> actions = realm.flows().getRequiredActions();
                require(actions.stream().anyMatch(a -> "UPDATE_PASSWORD".equals(a.getAlias())),
                        "UPDATE_PASSWORD required action missing");
                RequiredActionProviderRepresentation updateProfile = realm.flows().getRequiredAction("UPDATE_PROFILE");
                boolean wasEnabled = updateProfile.isEnabled();
                updateProfile.setEnabled(!wasEnabled);
                realm.flows().updateRequiredAction("UPDATE_PROFILE", updateProfile);
                require(realm.flows().getRequiredAction("UPDATE_PROFILE").isEnabled() == !wasEnabled,
                        "required action toggle did not persist");
                updateProfile.setEnabled(wasEnabled);
                realm.flows().updateRequiredAction("UPDATE_PROFILE", updateProfile);
            });

            step("authenticationManagement: invalid browserFlow binding rejected (400)", () -> {
                RealmRepresentation rep = realm.toRepresentation();
                rep.setBrowserFlow("nonexistent-flow-alias");
                boolean rejected = false;
                try {
                    realm.update(rep);
                } catch (BadRequestException ex) {
                    rejected = true;
                } catch (WebApplicationException ex) {
                    rejected = statusOf(ex) == 400;
                }
                require(rejected, "expected 400 for nonexistent browserFlow");
            });

            // ── 11. Components (LDAP UserStorageProvider CRUD) ───────────────

            final String[] componentId = {null};
            step("components: LDAP directory component create, query, get, update", () -> {
                ComponentRepresentation comp = new ComponentRepresentation();
                comp.setName("java-ldap-dir");
                comp.setProviderId("ldap");
                comp.setProviderType("org.keycloak.storage.UserStorageProvider");
                org.keycloak.common.util.MultivaluedHashMap<String, String> cfg = new org.keycloak.common.util.MultivaluedHashMap<>();
                cfg.putSingle("connectionUrl", "ldaps://ldap.example.test:636");
                cfg.putSingle("usersDn", "ou=people,dc=example,dc=test");
                cfg.putSingle("bindDn", "cn=reader,dc=example,dc=test");
                cfg.putSingle("bindCredential", "ldap-bind-secret");
                cfg.putSingle("vendor", "other");
                cfg.putSingle("editMode", "READ_ONLY");
                cfg.putSingle("enabled", "false");
                comp.setConfig(cfg);
                try (Response resp = realm.components().add(comp)) {
                    String errBody = resp.getStatus() == 201 ? "" : resp.readEntity(String.class);
                    require(resp.getStatus() == 201, "expected 201 for LDAP component, got " + resp.getStatus() + ": " + errBody);
                    componentId[0] = CreatedResponseUtil.getCreatedId(resp);
                }
                List<ComponentRepresentation> list = realm.components().query();
                require(list.stream().anyMatch(c -> componentId[0].equals(c.getId())), "LDAP component not listed");
                ComponentRepresentation got = realm.components().component(componentId[0]).toRepresentation();
                require("java-ldap-dir".equals(got.getName()), "LDAP component name mismatch");
                got.setName("java-ldap-dir-v2");
                realm.components().component(componentId[0]).update(got);
                require("java-ldap-dir-v2".equals(realm.components().component(componentId[0]).toRepresentation().getName()),
                        "LDAP component update did not persist");
            });

            // ── 12. PartialImport (SKIP / FAIL / OVERWRITE) & Whole-Realm Import ─

            step("partialImport: SKIP creates missing realm role", () -> {
                RoleRepresentation imported = new RoleRepresentation();
                imported.setName("java-partial-role");
                imported.setDescription("v1");
                org.keycloak.representations.idm.RolesRepresentation rolesRep = new org.keycloak.representations.idm.RolesRepresentation();
                rolesRep.setRealm(List.of(imported));

                PartialImportRepresentation pi = new PartialImportRepresentation();
                pi.setIfResourceExists("SKIP");
                pi.setRoles(rolesRep);
                try (Response resp = realm.partialImport(pi)) {
                    require(resp.getStatus() == 200, "partialImport SKIP failed: " + resp.getStatus());
                }
                require("v1".equals(realm.roles().get("java-partial-role").toRepresentation().getDescription()),
                        "partialImport did not create role");
            });

            step("partialImport: FAIL returns 409 on existing realm role", () -> {
                RoleRepresentation imported = new RoleRepresentation();
                imported.setName("java-partial-role");
                imported.setDescription("v1");
                org.keycloak.representations.idm.RolesRepresentation rolesRep = new org.keycloak.representations.idm.RolesRepresentation();
                rolesRep.setRealm(List.of(imported));

                PartialImportRepresentation pi = new PartialImportRepresentation();
                pi.setIfResourceExists("FAIL");
                pi.setRoles(rolesRep);
                try (Response resp = realm.partialImport(pi)) {
                    require(resp.getStatus() == 409, "expected 409 on partialImport FAIL, got " + resp.getStatus());
                }
            });

            step("partialImport: OVERWRITE updates existing realm role", () -> {
                RoleRepresentation imported = new RoleRepresentation();
                imported.setName("java-partial-role");
                imported.setDescription("v2");
                org.keycloak.representations.idm.RolesRepresentation rolesRep = new org.keycloak.representations.idm.RolesRepresentation();
                rolesRep.setRealm(List.of(imported));

                PartialImportRepresentation pi = new PartialImportRepresentation();
                pi.setIfResourceExists("OVERWRITE");
                pi.setRoles(rolesRep);
                try (Response resp = realm.partialImport(pi)) {
                    require(resp.getStatus() == 200, "partialImport OVERWRITE failed: " + resp.getStatus());
                }
                require("v2".equals(realm.roles().get("java-partial-role").toRepresentation().getDescription()),
                        "partialImport OVERWRITE did not update role");
                realm.roles().deleteRole("java-partial-role");
            });

            step("realms: whole-realm import (POST /admin/realms) with roles, groups, clients & users", () -> {
                String importName = "java-import-" + randomHex(3);
                RealmRepresentation full = new RealmRepresentation();
                full.setRealm(importName);
                full.setDisplayName("Imported Realm");
                full.setEnabled(true);

                RoleRepresentation r = new RoleRepresentation();
                r.setName("imported-role");
                org.keycloak.representations.idm.RolesRepresentation rr = new org.keycloak.representations.idm.RolesRepresentation();
                rr.setRealm(List.of(r));
                full.setRoles(rr);

                GroupRepresentation g = new GroupRepresentation();
                g.setName("imported-group");
                g.setPath("/imported-group");
                full.setGroups(List.of(g));

                ClientRepresentation c = new ClientRepresentation();
                c.setClientId("imported-app");
                c.setPublicClient(true);
                c.setStandardFlowEnabled(true);
                c.setRedirectUris(List.of("https://imported.example.test/cb"));
                full.setClients(List.of(c));

                UserRepresentation u = new UserRepresentation();
                u.setUsername("imported-user");
                u.setEmail("imported-" + randomHex(4) + "@example.test");
                u.setFirstName("Imp");
                u.setLastName("User");
                u.setEnabled(true);
                full.setUsers(List.of(u));

                keycloak.realms().create(full);
                try {
                    RealmResource imp = keycloak.realm(importName);
                    require(imp.roles().list().stream().anyMatch(x -> "imported-role".equals(x.getName())), "imported role missing");
                    require(imp.groups().groups().stream().anyMatch(x -> "imported-group".equals(x.getName())), "imported group missing");
                    require(imp.clients().findByClientId("imported-app").size() == 1, "imported client missing");
                    require(imp.users().search("imported-user").size() == 1, "imported user missing");
                } finally {
                    keycloak.realm(importName).remove();
                }
            });

            // ── 13. Events & Strict Jackson Verification ────────────────────

            step("events: realm().getEvents() & realm().getAdminEvents()", () -> {
                List<EventRepresentation> events = realm.getEvents();
                require(events != null, "expected non-null events list");
                List<AdminEventRepresentation> adminEvents = realm.getAdminEvents();
                require(adminEvents != null && !adminEvents.isEmpty(), "expected recorded adminEvents");
            });

            step("strict Jackson ObjectMapper (FAIL_ON_UNKNOWN_PROPERTIES=true) across 15 core representations", () -> {
                ObjectMapper strictMapper = new ObjectMapper()
                        .configure(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES, true)
                        .configure(DeserializationFeature.FAIL_ON_NULL_FOR_PRIMITIVES, true);
                String bearer = keycloak.tokenManager().getAccessTokenString();
                String[][] endpoints = {
                        {"/admin/serverinfo", "serverinfo"},
                        {"/admin/realms/" + realmName, "realm"},
                        {"/admin/realms/" + realmName + "/keys", "keys"},
                        {"/admin/realms/" + realmName + "/events/config", "eventsConfig"},
                        {"/admin/realms/" + realmName + "/clients/" + clientUuid[0], "client"},
                        {"/admin/realms/" + realmName + "/client-scopes/" + oidcScopeId[0], "clientScope"},
                        {"/admin/realms/" + realmName + "/users/" + userId[0], "user"},
                        {"/admin/realms/" + realmName + "/users/profile", "upConfig"},
                        {"/admin/realms/" + realmName + "/groups/" + groupId[0], "group"},
                        {"/admin/realms/" + realmName + "/roles/java-editor", "role"},
                        {"/admin/realms/" + realmName + "/identity-provider/instances/" + idpAlias, "idp"},
                        {"/admin/realms/" + realmName + "/organizations/" + orgId[0], "org"},
                        {"/admin/realms/" + realmName + "/components/" + componentId[0], "component"}
                };
                List<String> failures = new ArrayList<>();
                for (String[] ep : endpoints) {
                    HttpRequest req = HttpRequest.newBuilder(URI.create(baseUrl + ep[0]))
                            .header("Authorization", "Bearer " + bearer)
                            .header("Accept", "application/json")
                            .GET()
                            .build();
                    HttpResponse<String> res = http.send(req, HttpResponse.BodyHandlers.ofString());
                    require(res.statusCode() == 200, ep[0] + " returned HTTP " + res.statusCode());
                    String body = res.body();
                    try {
                        switch (ep[1]) {
                            case "serverinfo" -> strictMapper.readValue(body, ServerInfoRepresentation.class);
                            case "realm" -> strictMapper.readValue(body, RealmRepresentation.class);
                            case "keys" -> strictMapper.readValue(body, KeysMetadataRepresentation.class);
                            case "eventsConfig" -> strictMapper.readValue(body, RealmEventsConfigRepresentation.class);
                            case "client" -> strictMapper.readValue(body, ClientRepresentation.class);
                            case "clientScope" -> strictMapper.readValue(body, ClientScopeRepresentation.class);
                            case "user" -> strictMapper.readValue(body, UserRepresentation.class);
                            case "upConfig" -> strictMapper.readValue(body, UPConfig.class);
                            case "group" -> strictMapper.readValue(body, GroupRepresentation.class);
                            case "role" -> strictMapper.readValue(body, RoleRepresentation.class);
                            case "idp" -> strictMapper.readValue(body, IdentityProviderRepresentation.class);
                            case "org" -> strictMapper.readValue(body, OrganizationRepresentation.class);
                            case "component" -> strictMapper.readValue(body, ComponentRepresentation.class);
                            default -> throw new IllegalStateException("unknown endpoint tag: " + ep[1]);
                        }
                    } catch (Exception ex) {
                        failures.add(ep[0] + " -> " + ex.getClass().getSimpleName() + ": " + ex.getMessage());
                    }
                }
                if ("1".equals(System.getenv("STRICT_FLOWS"))) {
                    String[][] flowEndpoints = {
                            {"/admin/realms/" + realmName + "/authentication/flows", "flows"},
                            {"/admin/realms/" + realmName + "/authentication/flows/browser/executions", "executions"}
                    };
                    for (String[] ep : flowEndpoints) {
                        HttpRequest req = HttpRequest.newBuilder(URI.create(baseUrl + ep[0]))
                                .header("Authorization", "Bearer " + bearer)
                                .header("Accept", "application/json")
                                .GET()
                                .build();
                        HttpResponse<String> res = http.send(req, HttpResponse.BodyHandlers.ofString());
                        require(res.statusCode() == 200, ep[0] + " returned HTTP " + res.statusCode());
                        try {
                            if ("flows".equals(ep[1])) {
                                strictMapper.readValue(res.body(), AuthenticationFlowRepresentation[].class);
                            } else {
                                strictMapper.readValue(res.body(), AuthenticationExecutionInfoRepresentation[].class);
                            }
                        } catch (Exception ex) {
                            failures.add(ep[0] + " -> " + ex.getClass().getSimpleName() + ": " + ex.getMessage());
                        }
                    }
                }
                require(failures.isEmpty(), String.join(" | ", failures));
            });

            // ── 14. Service-account client_credentials authorization ─────────

            step("authz: client_credentials denied (403) before realm-admin grant", () -> {
                try (Keycloak svcKc = KeycloakBuilder.builder()
                        .serverUrl(baseUrl)
                        .realm(realmName)
                        .grantType(OAuth2Constants.CLIENT_CREDENTIALS)
                        .clientId(clientId)
                        .clientSecret(clientSecret)
                        .build()) {
                    boolean denied403 = false;
                    try {
                        svcKc.realm(realmName).users().search("alice");
                    } catch (ForbiddenException ex) {
                        denied403 = true;
                    } catch (WebApplicationException ex) {
                        denied403 = statusOf(ex) == 403;
                    }
                    require(denied403, "expected 403 Forbidden before granting realm-management/realm-admin");
                }
            });

            step("authz: client_credentials on non-master realm after realm-admin grant", () -> {
                List<ClientRepresentation> rmClients = realm.clients().findByClientId("realm-management");
                require(rmClients != null && !rmClients.isEmpty(), "expected realm-management client");
                String rmUuid = rmClients.get(0).getId();
                RoleRepresentation realmAdmin = realm.clients().get(rmUuid).roles().get("realm-admin").toRepresentation();
                realm.users().get(saUserId[0]).roles().clientLevel(rmUuid).add(Collections.singletonList(realmAdmin));

                try (Keycloak svcKc = KeycloakBuilder.builder()
                        .serverUrl(baseUrl)
                        .realm(realmName)
                        .grantType(OAuth2Constants.CLIENT_CREDENTIALS)
                        .clientId(clientId)
                        .clientSecret(clientSecret)
                        .build()) {
                    List<UserRepresentation> users = svcKc.realm(realmName).users().search("alice");
                    require(users != null && users.stream().anyMatch(u -> "alice".equals(u.getUsername())),
                            "service-account client_credentials client did not find alice");
                }
            });

            step("authz: realm service account whoAmI succeeds on own realm & returns 403 on master", () -> {
                try (Keycloak svcKc = KeycloakBuilder.builder()
                        .serverUrl(baseUrl)
                        .realm(realmName)
                        .grantType(OAuth2Constants.CLIENT_CREDENTIALS)
                        .clientId(clientId)
                        .clientSecret(clientSecret)
                        .build()) {
                    String svcBearer = svcKc.tokenManager().getAccessTokenString();
                    HttpRequest ownWho = HttpRequest.newBuilder(
                                    URI.create(baseUrl + "/admin/" + realmName + "/console/whoami?currentRealm=" + realmName))
                            .header("Authorization", "Bearer " + svcBearer)
                            .header("Accept", "application/json")
                            .GET()
                            .build();
                    HttpResponse<String> ownRes = http.send(ownWho, HttpResponse.BodyHandlers.ofString());
                    require(ownRes.statusCode() == 200,
                            "expected 200 for realm service account on own whoAmI, got " + ownRes.statusCode() + ": " + ownRes.body());
                    JsonNode own = json.readTree(ownRes.body());
                    require(realmName.equals(own.path("realm").asText()), "unexpected own realm: " + ownRes.body());
                    require(!own.path("createRealm").asBoolean(true), "expected createRealm=false");
                    require(!own.path("realm_access").has("master"), "must not leak master realm");

                    HttpRequest masterWho = HttpRequest.newBuilder(URI.create(baseUrl + "/admin/master/console/whoami"))
                            .header("Authorization", "Bearer " + svcBearer)
                            .GET()
                            .build();
                    HttpResponse<String> masterRes = http.send(masterWho, HttpResponse.BodyHandlers.ofString());
                    require(masterRes.statusCode() == 403,
                            "expected 403 for realm service account on master whoAmI, got " + masterRes.statusCode());
                }
            });

            // ── 15. Teardown ─────────────────────────────────────────────────

            step("teardown: users().get(id).logout() & remove()", () -> {
                require(userId[0] != null, "user was not created");
                UserResource ur = realm.users().get(userId[0]);
                ur.logout();
                ur.remove();
            });

            step("teardown: remove component, IdP & organization", () -> {
                if (componentId[0] != null) {
                    realm.components().component(componentId[0]).remove();
                }
                realm.identityProviders().get(idpAlias).remove();
                if (orgId[0] != null) {
                    try (Response delResp = realm.organizations().get(orgId[0]).delete()) {
                        require(delResp.getStatus() == 204 || delResp.getStatus() == 200,
                                "expected 204/200 deleting organization, got " + delResp.getStatus());
                    }
                }
            });

            step("teardown: remove group, roles, client & client scope", () -> {
                if (groupId[0] != null) {
                    realm.groups().group(groupId[0]).remove();
                }
                realm.roles().deleteRole("java-editor");
                realm.roles().deleteRole("java-viewer");
                if (clientUuid[0] != null) {
                    realm.clients().get(clientUuid[0]).remove();
                }
                if (oidcScopeId[0] != null) {
                    realm.clientScopes().get(oidcScopeId[0]).remove();
                }
            });

            step("teardown: realm.remove()", () -> {
                realm.remove();
            });
        }

        long passed = results.stream().filter(StepResult::ok).count();
        long failed = results.size() - passed;
        System.out.printf("  %d/%d passed%n", passed, results.size());
        if (reportPath != null) {
            writeReport(reportPath, baseUrl, realmName);
        }
        return failed == 0 ? 0 : 1;
    }

    private static String envOrArg(String envName, String[] args, int idx) {
        String env = System.getenv(envName);
        if (env != null && !env.isEmpty()) {
            return env;
        }
        return (args.length > idx && !args[idx].isEmpty()) ? args[idx] : null;
    }

    public static void main(String[] args) throws Exception {
        String baseUrl = envOrArg("HEKATEKEY_BASE_URL", args, 0);
        String username = envOrArg("HEKATEKEY_ADMIN_USERNAME", args, 1);
        String password = envOrArg("HEKATEKEY_ADMIN_PASSWORD", args, 2);
        String realmArg = envOrArg("HEKATEKEY_REALM", args, 3);
        String reportArg = envOrArg("HEKATEKEY_REPORT_PATH", args, 4);

        if (baseUrl == null || username == null || password == null) {
            System.err.println(
                    "Provide HEKATEKEY_BASE_URL, HEKATEKEY_ADMIN_USERNAME, HEKATEKEY_ADMIN_PASSWORD "
                            + "(or pass <baseUrl> <username> <password> [realmName] [reportPath])");
            System.exit(2);
        }
        String realmName = (realmArg != null && !realmArg.isBlank())
                ? realmArg
                : "java-" + randomHex(4);
        Path reportPath = (reportArg != null && !reportArg.isBlank())
                ? Path.of(reportArg)
                : null;

        int exit = new JavaAdminClientCheck().execute(baseUrl, username, password, realmName, reportPath);
        System.exit(exit);
    }
}
