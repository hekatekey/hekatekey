package io.hekatekey.interop;

import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.ObjectMapper;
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
import org.keycloak.representations.idm.AuthenticationFlowRepresentation;
import org.keycloak.representations.idm.ClientRepresentation;
import org.keycloak.representations.idm.ClientScopeRepresentation;
import org.keycloak.representations.idm.CredentialRepresentation;
import org.keycloak.representations.idm.EventRepresentation;
import org.keycloak.representations.idm.GroupRepresentation;
import org.keycloak.representations.idm.IdentityProviderRepresentation;
import org.keycloak.representations.idm.KeysMetadataRepresentation;
import org.keycloak.representations.idm.OrganizationDomainRepresentation;
import org.keycloak.representations.idm.OrganizationRepresentation;
import org.keycloak.representations.idm.ProtocolMapperRepresentation;
import org.keycloak.representations.idm.RealmRepresentation;
import org.keycloak.representations.idm.RoleRepresentation;
import org.keycloak.representations.idm.UserRepresentation;
import org.keycloak.representations.idm.UserSessionRepresentation;
import org.keycloak.representations.info.ServerInfoRepresentation;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Interoperability suite exercising the official org.keycloak:keycloak-admin-client
 * (RESTEasy + strict Jackson deserialization) against a HekateKey server.
 *
 * Usage:
 *   JavaAdminClientCheck <baseUrl> <adminUser> <adminPassword> [realmName] [reportPath]
 */
public final class JavaAdminClientCheck {

    private record StepResult(String name, boolean ok, String detail) {}

    private static final SecureRandom RNG = new SecureRandom();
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
        String alicePassword = "JavaAdmin!" + randomHex(8);
        String idpSecret = randomHex(16);

        try (Keycloak keycloak = KeycloakBuilder.builder()
                .serverUrl(baseUrl)
                .realm("master")
                .clientId("admin-cli")
                .username(username)
                .password(password)
                .build()) {

            // 1. Token acquisition (password grant on master/admin-cli)
            step("tokenManager().getAccessToken() (master/admin-cli password grant)", () -> {
                AccessTokenResponse token = keycloak.tokenManager().getAccessToken();
                require(token != null && token.getToken() != null && !token.getToken().isBlank(),
                        "expected non-empty access token");
            });

            // 2. Server info
            step("serverInfo().getInfo()", () -> {
                ServerInfoRepresentation info = keycloak.serverInfo().getInfo();
                require(info != null, "expected non-null ServerInfoRepresentation");
                require(info.getSystemInfo() != null, "expected non-null systemInfo");
            });

            // 3. Realms: findAll, create, toRepresentation, update, keys
            step("realms().findAll() lists master", () -> {
                List<RealmRepresentation> realms = keycloak.realms().findAll();
                require(realms != null && realms.stream().anyMatch(r -> "master".equals(r.getRealm())),
                        "expected master realm in findAll()");
            });

            step("realms().create(RealmRepresentation)", () -> {
                RealmRepresentation rep = new RealmRepresentation();
                rep.setRealm(realmName);
                rep.setDisplayName("Java Admin Interop");
                rep.setEnabled(true);
                rep.setOrganizationsEnabled(true);
                rep.setRegistrationAllowed(true);
                rep.setLoginWithEmailAllowed(true);
                keycloak.realms().create(rep);
            });

            RealmResource realm = keycloak.realm(realmName);

            step("realm().toRepresentation() reads back created realm", () -> {
                RealmRepresentation rep = realm.toRepresentation();
                require(rep != null, "expected non-null RealmRepresentation");
                require(realmName.equals(rep.getRealm()), "unexpected realm name: " + rep.getRealm());
                require(Boolean.TRUE.equals(rep.isEnabled()), "expected enabled=true");
            });

            step("realm().update(RealmRepresentation) persists displayName", () -> {
                RealmRepresentation rep = realm.toRepresentation();
                rep.setDisplayName("Java Admin Interop Updated");
                realm.update(rep);
                RealmRepresentation after = realm.toRepresentation();
                require("Java Admin Interop Updated".equals(after.getDisplayName()),
                        "expected updated displayName, got: " + after.getDisplayName());
            });

            step("realm().keys().getKeyMetadata()", () -> {
                KeysMetadataRepresentation keys = realm.keys().getKeyMetadata();
                require(keys != null && keys.getKeys() != null && !keys.getKeys().isEmpty(),
                        "expected at least one signing key in KeysMetadataRepresentation");
            });

            // 4. Clients: create, findByClientId, get, getSecret, client roles, service account
            final String[] clientUuid = {null};
            final String clientId = "java-backend-svc";

            step("clients().create(ClientRepresentation) + CreatedResponseUtil.getCreatedId()", () -> {
                ClientRepresentation rep = new ClientRepresentation();
                rep.setClientId(clientId);
                rep.setName("Java Backend Service");
                rep.setEnabled(true);
                rep.setPublicClient(false);
                rep.setServiceAccountsEnabled(true);
                rep.setStandardFlowEnabled(false);
                rep.setDirectAccessGrantsEnabled(false);
                rep.setSecret(clientSecret);
                try (Response resp = realm.clients().create(rep)) {
                    require(resp.getStatus() == 201, "expected 201 Created, got " + resp.getStatus());
                    clientUuid[0] = CreatedResponseUtil.getCreatedId(resp);
                    require(clientUuid[0] != null && !clientUuid[0].isBlank(), "missing created client UUID");
                }
            });

            step("clients().findByClientId() & clients().get(id).toRepresentation()", () -> {
                List<ClientRepresentation> found = realm.clients().findByClientId(clientId);
                require(found != null && found.size() == 1, "expected 1 client, got " + (found == null ? "null" : found.size()));
                require(clientId.equals(found.get(0).getClientId()), "unexpected clientId");
                ClientRepresentation rep = realm.clients().get(clientUuid[0]).toRepresentation();
                require(clientId.equals(rep.getClientId()), "toRepresentation clientId mismatch");
                require(Boolean.TRUE.equals(rep.isServiceAccountsEnabled()), "expected serviceAccountsEnabled=true");
            });

            step("clients().get(id).getSecret()", () -> {
                CredentialRepresentation secret = realm.clients().get(clientUuid[0]).getSecret();
                require(secret != null && secret.getValue() != null && !secret.getValue().isBlank(),
                        "expected non-empty client secret");
            });

            step("clients().get(id).roles() create, list, get", () -> {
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
            });

            final String[] saUserId = {null};
            step("clients().get(id).getServiceAccountUser()", () -> {
                UserRepresentation sa = realm.clients().get(clientUuid[0]).getServiceAccountUser();
                require(sa != null && sa.getId() != null && !sa.getId().isBlank(),
                        "expected service account user with id");
                saUserId[0] = sa.getId();
            });

            // 5. Client Scopes: create, findAll, get, remove
            final String[] scopeId = {null};
            step("clientScopes().create(), findAll(), get(), remove()", () -> {
                ClientScopeRepresentation scope = new ClientScopeRepresentation();
                scope.setName("java-billing");
                scope.setDescription("Billing scope from Java admin client");
                scope.setProtocol("openid-connect");
                try (Response resp = realm.clientScopes().create(scope)) {
                    require(resp.getStatus() == 201, "expected 201 Created, got " + resp.getStatus());
                    scopeId[0] = CreatedResponseUtil.getCreatedId(resp);
                }
                List<ClientScopeRepresentation> all = realm.clientScopes().findAll();
                require(all.stream().anyMatch(s -> "java-billing".equals(s.getName())),
                        "expected java-billing in clientScopes().findAll()");
                ClientScopeRepresentation readBack = realm.clientScopes().get(scopeId[0]).toRepresentation();
                require("java-billing".equals(readBack.getName()), "clientScope toRepresentation mismatch");
                realm.clientScopes().get(scopeId[0]).remove();
            });

            // 6. Realm Roles: create, list, get
            step("roles().create(), list(), get(name).toRepresentation()", () -> {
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
                RoleRepresentation got = realm.roles().get("java-editor").toRepresentation();
                require("java-editor".equals(got.getName()), "role toRepresentation mismatch");
            });

            // 7. Groups: add, groups(), group(id).toRepresentation()
            final String[] groupId = {null};
            step("groups().add(), groups(), group(id).toRepresentation()", () -> {
                GroupRepresentation grp = new GroupRepresentation();
                grp.setName("engineering");
                try (Response resp = realm.groups().add(grp)) {
                    require(resp.getStatus() == 201, "expected 201 Created, got " + resp.getStatus());
                    groupId[0] = CreatedResponseUtil.getCreatedId(resp);
                }
                List<GroupRepresentation> groups = realm.groups().groups();
                require(groups.stream().anyMatch(g -> "engineering".equals(g.getName())),
                        "expected engineering in groups().groups()");
                GroupRepresentation got = realm.groups().group(groupId[0]).toRepresentation();
                require("engineering".equals(got.getName()), "group toRepresentation mismatch");
            });

            // 8. Users: create, search, count, get, update, resetPassword, credentials, roles, groups, members, attackDetection, remove
            final String[] userId = {null};
            step("users().create(UserRepresentation) + CreatedResponseUtil.getCreatedId()", () -> {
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

            step("users().search(), users().count(), users().get(id).toRepresentation()", () -> {
                List<UserRepresentation> found = realm.users().search("alice");
                require(found != null && found.stream().anyMatch(u -> "alice".equals(u.getUsername())),
                        "expected alice in users().search()");
                Integer count = realm.users().count();
                require(count != null && count >= 1, "expected user count >= 1");
                UserRepresentation got = realm.users().get(userId[0]).toRepresentation();
                require("alice".equals(got.getUsername()), "user toRepresentation username mismatch");
            });

            step("users().get(id).update(UserRepresentation)", () -> {
                UserResource ur = realm.users().get(userId[0]);
                UserRepresentation u = ur.toRepresentation();
                u.setFirstName("Ada");
                u.setLastName("Byron");
                u.setAttributes(Map.of("department", List.of("platform")));
                ur.update(u);
                UserRepresentation after = ur.toRepresentation();
                require("Ada".equals(after.getFirstName()), "expected updated firstName=Ada");
                require("Byron".equals(after.getLastName()), "expected updated lastName=Byron");
                Map<String, List<String>> attrs = after.getAttributes();
                require(attrs != null && List.of("platform").equals(attrs.get("department")),
                        "expected attributes.department=[platform], got: " + attrs);
            });

            step("users().get(id).resetPassword(CredentialRepresentation) & credentials()", () -> {
                UserResource ur = realm.users().get(userId[0]);
                CredentialRepresentation cred = new CredentialRepresentation();
                cred.setType(CredentialRepresentation.PASSWORD);
                cred.setValue(alicePassword);
                cred.setTemporary(false);
                ur.resetPassword(cred);
                List<CredentialRepresentation> creds = ur.credentials();
                require(creds != null && !creds.isEmpty(), "expected password credential after resetPassword");
            });

            step("users().get(id).roles().realmLevel() add, listAll, remove", () -> {
                UserResource ur = realm.users().get(userId[0]);
                RoleRepresentation editor = realm.roles().get("java-editor").toRepresentation();
                ur.roles().realmLevel().add(Collections.singletonList(editor));
                List<RoleRepresentation> assigned = ur.roles().realmLevel().listAll();
                require(assigned.stream().anyMatch(r -> "java-editor".equals(r.getName())),
                        "expected java-editor in user realm roles");
                ur.roles().realmLevel().remove(Collections.singletonList(editor));
                List<RoleRepresentation> afterRemove = ur.roles().realmLevel().listAll();
                require(afterRemove.stream().noneMatch(r -> "java-editor".equals(r.getName())),
                        "expected java-editor removed from user realm roles");
            });

            step("users().get(id).joinGroup(), groups(), group(id).members(), leaveGroup()", () -> {
                UserResource ur = realm.users().get(userId[0]);
                ur.joinGroup(groupId[0]);
                List<GroupRepresentation> userGroups = ur.groups();
                require(userGroups.stream().anyMatch(g -> groupId[0].equals(g.getId())),
                        "expected group in user.groups()");
                List<UserRepresentation> members = realm.groups().group(groupId[0]).members();
                require(members.stream().anyMatch(m -> userId[0].equals(m.getId())),
                        "expected user in group.members()");
                ur.leaveGroup(groupId[0]);
            });

            step("attackDetection().bruteForceUserStatus(userId)", () -> {
                Map<String, Object> status = realm.attackDetection().bruteForceUserStatus(userId[0]);
                require(status != null && status.containsKey("disabled"),
                        "expected bruteForceUserStatus map with disabled key, got: " + status);
            });

            // 9. Identity Providers: create, findAll, get(alias) (cleanup at teardown so strict Jackson can inspect it)
            final String idpAlias = "java-oidc-idp";
            step("identityProviders().create(), findAll(), get(alias).toRepresentation()", () -> {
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
                require(idpAlias.equals(got.getAlias()), "IdP toRepresentation alias mismatch");
            });

            // 10. Organizations: create, getAll, get(id).toRepresentation() (cleanup at teardown)
            final String[] orgId = {null};
            step("organizations().create(), getAll(), get(id).toRepresentation()", () -> {
                OrganizationRepresentation org = new OrganizationRepresentation();
                org.setName("acme-java");
                org.setAlias("acme-java");
                org.setEnabled(true);
                OrganizationDomainRepresentation dom = new OrganizationDomainRepresentation("acme.example.com");
                org.addDomain(dom);
                try (Response resp = realm.organizations().create(org)) {
                    require(resp.getStatus() == 201, "expected 201 Created for organization, got " + resp.getStatus());
                    orgId[0] = CreatedResponseUtil.getCreatedId(resp);
                }
                List<OrganizationRepresentation> all = realm.organizations().getAll();
                require(all.stream().anyMatch(o -> "acme-java".equals(o.getName())),
                        "expected acme-java in organizations().getAll()");
                OrganizationResource orgRes = realm.organizations().get(orgId[0]);
                OrganizationRepresentation got = orgRes.toRepresentation();
                require("acme-java".equals(got.getName()), "organization toRepresentation name mismatch");
            });

            // 11. Authentication Flows + Executions
            step("flows().getFlows() & flows().getExecutions(\"browser\") (AuthenticationManagementResource)", () -> {
                List<AuthenticationFlowRepresentation> flows = realm.flows().getFlows();
                require(flows != null && !flows.isEmpty(), "expected non-empty authentication flows list");
                require(flows.stream().anyMatch(f -> "browser".equals(f.getAlias())),
                        "expected built-in browser flow");
                var execs = realm.flows().getExecutions("browser");
                require(execs != null && !execs.isEmpty(), "expected non-empty browser executions");
            });

            // 11b. Protocol Mappers, Events, Admin Events, User Sessions
            step("clients().get(id).getProtocolMappers() create & list", () -> {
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
                try (Response resp = clientRes.getProtocolMappers().createMapper(pm)) {
                    String errBody = resp.getStatus() == 201 ? "" : resp.readEntity(String.class);
                    require(resp.getStatus() == 201,
                            "expected 201 Created for protocol mapper, got " + resp.getStatus() + ": " + errBody);
                }
                List<ProtocolMapperRepresentation> mappers = clientRes.getProtocolMappers().getMappers();
                require(mappers.stream().anyMatch(m -> "java-hardcoded-claim".equals(m.getName())),
                        "expected java-hardcoded-claim in getMappers()");
            });

            step("realm().getEvents(), getAdminEvents(), users().get(id).getUserSessions()", () -> {
                List<EventRepresentation> events = realm.getEvents();
                require(events != null, "expected non-null events list");
                List<AdminEventRepresentation> adminEvents = realm.getAdminEvents();
                require(adminEvents != null, "expected non-null adminEvents list");
                List<UserSessionRepresentation> sessions = realm.users().get(userId[0]).getUserSessions();
                require(sessions != null, "expected non-null user sessions list");
            });

            // 11c. Strict Jackson ObjectMapper verification (FAIL_ON_UNKNOWN_PROPERTIES=true, FAIL_ON_NULL_FOR_PRIMITIVES=true)
            step("strict Jackson ObjectMapper (FAIL_ON_UNKNOWN_PROPERTIES=true) across core representations", () -> {
                ObjectMapper strictMapper = new ObjectMapper()
                        .configure(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES, true)
                        .configure(DeserializationFeature.FAIL_ON_NULL_FOR_PRIMITIVES, true);
                String bearer = keycloak.tokenManager().getAccessTokenString();
                HttpClient http = HttpClient.newHttpClient();
                String[][] endpoints = {
                        {"/admin/serverinfo", "serverinfo"},
                        {"/admin/realms/" + realmName, "realm"},
                        {"/admin/realms/" + realmName + "/keys", "keys"},
                        {"/admin/realms/" + realmName + "/clients/" + clientUuid[0], "client"},
                        {"/admin/realms/" + realmName + "/users/" + userId[0], "user"},
                        {"/admin/realms/" + realmName + "/groups/" + groupId[0], "group"},
                        {"/admin/realms/" + realmName + "/roles/java-editor", "role"},
                        {"/admin/realms/" + realmName + "/identity-provider/instances/" + idpAlias, "idp"},
                        {"/admin/realms/" + realmName + "/organizations/" + orgId[0], "org"}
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
                            case "client" -> strictMapper.readValue(body, ClientRepresentation.class);
                            case "user" -> strictMapper.readValue(body, UserRepresentation.class);
                            case "group" -> strictMapper.readValue(body, GroupRepresentation.class);
                            case "role" -> strictMapper.readValue(body, RoleRepresentation.class);
                            case "idp" -> strictMapper.readValue(body, IdentityProviderRepresentation.class);
                            case "org" -> strictMapper.readValue(body, OrganizationRepresentation.class);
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
                                strictMapper.readValue(
                                        res.body(),
                                        org.keycloak.representations.idm.AuthenticationExecutionInfoRepresentation[].class);
                            }
                        } catch (Exception ex) {
                            failures.add(ep[0] + " -> " + ex.getClass().getSimpleName() + ": " + ex.getMessage());
                        }
                    }
                }
                require(failures.isEmpty(), String.join(" | ", failures));
            });

            // 12. Service-account client_credentials auth on non-master realm
            //     First verify 403 Forbidden BEFORE granting realm-management/realm-admin,
            //     then grant the role and verify read access succeeds.
            step("KeycloakBuilder client_credentials denied (403) before realm-admin grant", () -> {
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
                        denied403 = ex.getResponse() != null && ex.getResponse().getStatus() == 403;
                    }
                    require(denied403, "expected 403 Forbidden before granting realm-management/realm-admin");
                }
            });

            step("KeycloakBuilder client_credentials on non-master realm (realm-management/realm-admin)", () -> {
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

            // 13. Cleanup / Teardown
            step("users().get(id).logout() & remove()", () -> {
                require(userId[0] != null, "user was not created");
                UserResource ur = realm.users().get(userId[0]);
                ur.logout();
                ur.remove();
            });

            step("identityProviders().remove(), organizations().delete(), groups().remove(), roles().deleteRole(), clients().remove(), realm().remove()", () -> {
                realm.identityProviders().get(idpAlias).remove();
                if (orgId[0] != null) {
                    try (Response delResp = realm.organizations().get(orgId[0]).delete()) {
                        require(delResp.getStatus() == 204 || delResp.getStatus() == 200,
                                "expected 204/200 deleting organization, got " + delResp.getStatus());
                    }
                }
                if (groupId[0] != null) {
                    realm.groups().group(groupId[0]).remove();
                }
                realm.roles().deleteRole("java-editor");
                realm.roles().deleteRole("java-viewer");
                if (clientUuid[0] != null) {
                    realm.clients().get(clientUuid[0]).remove();
                }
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
