package io.hekatekey.interop;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.keycloak.AuthorizationContext;
import org.keycloak.adapters.authorization.PolicyEnforcer;
import org.keycloak.adapters.authorization.TokenPrincipal;
import org.keycloak.adapters.authorization.spi.HttpRequest;
import org.keycloak.adapters.authorization.spi.HttpResponse;
import org.keycloak.authorization.client.AuthorizationDeniedException;
import org.keycloak.authorization.client.AuthzClient;
import org.keycloak.authorization.client.Configuration;
import org.keycloak.representations.AccessToken;
import org.keycloak.representations.AccessTokenResponse;
import org.keycloak.representations.adapters.config.PolicyEnforcerConfig;
import org.keycloak.representations.idm.authorization.AuthorizationRequest;
import org.keycloak.representations.idm.authorization.AuthorizationResponse;
import org.keycloak.representations.idm.authorization.PermissionRequest;
import org.keycloak.representations.idm.authorization.PermissionResponse;
import org.keycloak.representations.idm.authorization.ResourceRepresentation;
import org.keycloak.representations.idm.authorization.ScopeRepresentation;

import java.io.ByteArrayInputStream;
import java.io.InputStream;
import java.math.BigInteger;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyFactory;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.spec.RSAPublicKeySpec;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Collections;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Interoperability suite exercising the official Maven Central libraries:
 *   - org.keycloak:keycloak-authz-client:26.0.13 (L65)
 *   - org.keycloak:keycloak-policy-enforcer:26.0.13 (L66)
 * against a HekateKey server.
 *
 * Usage:
 *   JavaAuthzAndEnforcerCheck <baseUrl> <adminUser> <adminPassword> [realmName] [reportPath]
 */
public final class JavaAuthzAndEnforcerCheck {

    private record StepResult(String suite, String name, boolean ok, String detail) {}

    private static final SecureRandom RNG = new SecureRandom();
    private static final ObjectMapper MAPPER = new ObjectMapper();
    private static final HttpClient HTTP = HttpClient.newHttpClient();

    private final List<StepResult> results = new ArrayList<>();
    private String currentSuite = "setup";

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
        String full = currentSuite + "/" + name;
        try {
            action.run();
            results.add(new StepResult(currentSuite, name, true, ""));
            System.out.println("  [PASS] " + full);
            return true;
        } catch (Throwable t) {
            StringBuilder detail = new StringBuilder();
            Throwable cur = t;
            int depth = 0;
            while (cur != null && depth < 6) {
                if (depth > 0) detail.append(" <- ");
                detail.append(cur.getClass().getName());
                if (cur.getMessage() != null && !cur.getMessage().isBlank()) {
                    detail.append(": ").append(cur.getMessage());
                }
                cur = cur.getCause();
                depth++;
            }
            results.add(new StepResult(currentSuite, name, false, detail.toString()));
            System.out.println("  [FAIL] " + full + "\n         " + detail);
            return false;
        }
    }

    private static void require(boolean cond, String msg) {
        if (!cond) throw new AssertionError(msg);
    }

    // ── Minimal HTTP helper for Admin setup/teardown ──────────────────────

    private record ApiResp(int status, String body, String location) {}

    private static ApiResp apiJson(String method, String url, String bearer, Object payload) throws Exception {
        var b = java.net.http.HttpRequest.newBuilder(URI.create(url))
                .header("Accept", "application/json");
        if (bearer != null) {
            b.header("Authorization", "Bearer " + bearer);
        }
        if (payload != null) {
            b.header("Content-Type", "application/json");
            b.method(method, java.net.http.HttpRequest.BodyPublishers.ofString(MAPPER.writeValueAsString(payload)));
        } else {
            b.method(method, java.net.http.HttpRequest.BodyPublishers.noBody());
        }
        var r = HTTP.send(b.build(), java.net.http.HttpResponse.BodyHandlers.ofString());
        return new ApiResp(r.statusCode(), r.body(), r.headers().firstValue("Location").orElse(""));
    }

    private static ApiResp apiForm(String url, Map<String, String> form) throws Exception {
        StringBuilder sb = new StringBuilder();
        for (var e : form.entrySet()) {
            if (!sb.isEmpty()) sb.append('&');
            sb.append(URLEncoder.encode(e.getKey(), StandardCharsets.UTF_8))
              .append('=')
              .append(URLEncoder.encode(e.getValue(), StandardCharsets.UTF_8));
        }
        var req = java.net.http.HttpRequest.newBuilder(URI.create(url))
                .header("Content-Type", "application/x-www-form-urlencoded")
                .header("Accept", "application/json")
                .POST(java.net.http.HttpRequest.BodyPublishers.ofString(sb.toString()))
                .build();
        var r = HTTP.send(req, java.net.http.HttpResponse.BodyHandlers.ofString());
        return new ApiResp(r.statusCode(), r.body(), r.headers().firstValue("Location").orElse(""));
    }

    private static JsonNode decodeJwtPayload(String jwt) throws Exception {
        String[] parts = jwt.split("\\.");
        require(parts.length == 3, "expected compact JWS with 3 parts");
        byte[] decoded = Base64.getUrlDecoder().decode(parts[1]);
        return MAPPER.readTree(decoded);
    }

    private static void verifyRs256Jwt(String jwt, String jwksUrl) throws Exception {
        String[] parts = jwt.split("\\.");
        require(parts.length == 3, "expected compact JWS");
        JsonNode header = MAPPER.readTree(Base64.getUrlDecoder().decode(parts[0]));
        String alg = header.path("alg").asText();
        String kid = header.path("kid").asText();
        require("RS256".equals(alg), "expected RS256 JWS, got alg=" + alg);

        ApiResp jwksResp = apiJson("GET", jwksUrl, null, null);
        require(jwksResp.status() == 200, "JWKS fetch failed: " + jwksResp.status());
        JsonNode keys = MAPPER.readTree(jwksResp.body()).path("keys");
        JsonNode matched = null;
        for (JsonNode k : keys) {
            if (kid.equals(k.path("kid").asText()) && "RSA".equals(k.path("kty").asText())) {
                matched = k;
                break;
            }
        }
        require(matched != null, "no matching RSA JWK for kid=" + kid);

        BigInteger n = new BigInteger(1, Base64.getUrlDecoder().decode(matched.path("n").asText()));
        BigInteger e = new BigInteger(1, Base64.getUrlDecoder().decode(matched.path("e").asText()));
        PublicKey pub = KeyFactory.getInstance("RSA").generatePublic(new RSAPublicKeySpec(n, e));
        Signature sig = Signature.getInstance("SHA256withRSA");
        sig.initVerify(pub);
        sig.update((parts[0] + "." + parts[1]).getBytes(StandardCharsets.US_ASCII));
        boolean ok = sig.verify(Base64.getUrlDecoder().decode(parts[2]));
        require(ok, "RS256 signature verification failed for kid=" + kid);
    }

    // ── Official PolicyEnforcer SPI implementations ───────────────────────

    private static final class InMemoryHttpRequest implements HttpRequest {
        private final String method;
        private final String path;
        private final Map<String, List<String>> headers;
        private final String bearerToken;

        InMemoryHttpRequest(String method, String path, String bearerToken) {
            this.method = method;
            this.path = path;
            this.bearerToken = bearerToken;
            Map<String, List<String>> hdrs = new LinkedHashMap<>();
            if (bearerToken != null) {
                hdrs.put("Authorization", List.of("Bearer " + bearerToken));
            }
            this.headers = hdrs;
        }

        @Override public String getRelativePath() { return path; }
        @Override public String getMethod() { return method; }
        @Override public String getURI() { return "http://127.0.0.1" + path; }

        @Override
        public List<String> getHeaders(String name) {
            for (var e : headers.entrySet()) {
                if (e.getKey().equalsIgnoreCase(name)) return e.getValue();
            }
            return Collections.emptyList();
        }

        @Override public String getFirstParam(String name) { return null; }
        @Override public String getCookieValue(String name) { return null; }
        @Override public String getRemoteAddr() { return "127.0.0.1"; }
        @Override public boolean isSecure() { return false; }

        @Override
        public String getHeader(String name) {
            List<String> vals = getHeaders(name);
            return vals.isEmpty() ? null : vals.get(0);
        }

        @Override
        public InputStream getInputStream(boolean buffered) {
            return new ByteArrayInputStream(new byte[0]);
        }

        @Override
        public TokenPrincipal getPrincipal() {
            return new TokenPrincipal() {
                @Override public String getRawToken() { return bearerToken; }
                @Override
                public AccessToken getToken() {
                    if (bearerToken == null) return null;
                    try {
                        String[] parts = bearerToken.split("\\.");
                        if (parts.length != 3) return null;
                        byte[] payload = Base64.getUrlDecoder().decode(parts[1]);
                        return MAPPER.readValue(payload, AccessToken.class);
                    } catch (Exception e) {
                        throw new RuntimeException("failed to parse AccessToken from JWT", e);
                    }
                }
            };
        }
    }

    private static final class InMemoryHttpResponse implements HttpResponse {
        int status = 200;
        final Map<String, String> headers = new LinkedHashMap<>();

        @Override public void sendError(int statusCode) { this.status = statusCode; }
        @Override public void sendError(int statusCode, String reason) { this.status = statusCode; }
        @Override public void setHeader(String name, String value) { headers.put(name, value); }

        String headerIgnoreCase(String name) {
            for (var e : headers.entrySet()) {
                if (e.getKey().equalsIgnoreCase(name)) return e.getValue();
            }
            return null;
        }
    }

    private static Map<String, String> parseUmaChallenge(String header) {
        require(header != null && header.startsWith("UMA "), "expected UMA WWW-Authenticate header, got: " + header);
        Map<String, String> out = new LinkedHashMap<>();
        Matcher m = Pattern.compile("(\\w+)=\"([^\"]+)\"").matcher(header);
        while (m.find()) {
            out.put(m.group(1), m.group(2));
        }
        return out;
    }

    private int execute(String baseUrl, String adminUser, String adminPass, String realm, Path reportPath) throws Exception {
        String cleanBase = baseUrl.replaceAll("/+$", "");
        System.out.printf("=== Official Java keycloak-authz-client & keycloak-policy-enforcer Interop (%s, realm=%s) ===%n", cleanBase, realm);

        final String clientId = "photos";
        final String clientSecret = randomHex(16);
        final String userName = "ada";
        final String userPass = "AdaAuthz!" + randomHex(8);
        final String jwksUrl = cleanBase + "/realms/" + realm + "/protocol/openid-connect/certs";

        final String[] adminTok = {null};
        final String[] clientUuid = {null};
        final String[] adaToken = {null};
        final String[] albumId = {null};
        final String[] docsId = {null};

        // ── Setup realm, resource server, user, role, resources, policies, permissions ──
        currentSuite = "setup";

        step("create RS256 realm, confidential resource-server client, user ada with role reader, and policies", () -> {
            ApiResp tok = apiForm(cleanBase + "/realms/master/protocol/openid-connect/token", Map.of(
                    "grant_type", "password",
                    "client_id", "admin-cli",
                    "username", adminUser,
                    "password", adminPass
            ));
            require(tok.status() == 200, "admin login failed: " + tok.status() + " " + tok.body());
            adminTok[0] = MAPPER.readTree(tok.body()).path("access_token").asText();

            ApiResp cr = apiJson("POST", cleanBase + "/admin/realms", adminTok[0], Map.of(
                    "realm", realm,
                    "enabled", true,
                    "defaultSignatureAlgorithm", "RS256"
            ));
            require(cr.status() == 201, "create realm: " + cr.status() + " " + cr.body());

            Map<String, Object> clBody = new LinkedHashMap<>();
            clBody.put("clientId", clientId);
            clBody.put("enabled", true);
            clBody.put("publicClient", false);
            clBody.put("serviceAccountsEnabled", true);
            clBody.put("authorizationServicesEnabled", true);
            clBody.put("directAccessGrantsEnabled", true);
            clBody.put("standardFlowEnabled", true);
            clBody.put("redirectUris", List.of("http://127.0.0.1/*"));
            clBody.put("secret", clientSecret);
            ApiResp cl = apiJson("POST", cleanBase + "/admin/realms/" + realm + "/clients", adminTok[0], clBody);
            require(cl.status() == 201, "create client: " + cl.status() + " " + cl.body());
            String loc = cl.location();
            clientUuid[0] = loc.substring(loc.lastIndexOf('/') + 1);

            ApiResp role = apiJson("POST", cleanBase + "/admin/realms/" + realm + "/roles", adminTok[0], Map.of("name", "reader"));
            require(role.status() == 201, "create role: " + role.status());
            JsonNode roleRep = MAPPER.readTree(apiJson("GET", cleanBase + "/admin/realms/" + realm + "/roles/reader", adminTok[0], null).body());

            Map<String, Object> userBody = new LinkedHashMap<>();
            userBody.put("username", userName);
            userBody.put("email", "ada@authz.example.test");
            userBody.put("enabled", true);
            userBody.put("emailVerified", true);
            userBody.put("credentials", List.of(Map.of("type", "password", "value", userPass, "temporary", false)));
            ApiResp usr = apiJson("POST", cleanBase + "/admin/realms/" + realm + "/users", adminTok[0], userBody);
            require(usr.status() == 201, "create user: " + usr.status() + " " + usr.body());
            String adaId = usr.location().substring(usr.location().lastIndexOf('/') + 1);

            ApiResp mapRole = apiJson("POST", cleanBase + "/admin/realms/" + realm + "/users/" + adaId + "/role-mappings/realm",
                    adminTok[0], List.of(Map.of("id", roleRep.path("id").asText(), "name", "reader")));
            require(mapRole.status() == 204, "assign role: " + mapRole.status());

            ApiResp userTok = apiForm(cleanBase + "/realms/" + realm + "/protocol/openid-connect/token", Map.of(
                    "grant_type", "password",
                    "client_id", clientId,
                    "client_secret", clientSecret,
                    "username", userName,
                    "password", userPass
            ));
            require(userTok.status() == 200, "ada login: " + userTok.status() + " " + userTok.body());
            adaToken[0] = MAPPER.readTree(userTok.body()).path("access_token").asText();

            String authzBase = cleanBase + "/admin/realms/" + realm + "/clients/" + clientUuid[0] + "/authz/resource-server";
            for (String s : List.of("view", "delete", "GET", "DELETE")) {
                ApiResp sc = apiJson("POST", authzBase + "/scope", adminTok[0], Map.of("name", s));
                require(sc.status() == 201, "create scope " + s + ": " + sc.status());
            }
            ApiResp alb = apiJson("POST", authzBase + "/resource", adminTok[0], Map.of(
                    "name", "Album",
                    "uris", List.of("/albums/*"),
                    "scopes", List.of(Map.of("name", "view"), Map.of("name", "delete"))
            ));
            require(alb.status() == 201, "create Album: " + alb.status() + " " + alb.body());
            albumId[0] = MAPPER.readTree(alb.body()).path("_id").asText();

            ApiResp doc = apiJson("POST", authzBase + "/resource", adminTok[0], Map.of(
                    "name", "Documents",
                    "uris", List.of("/documents/42", "/documents/*"),
                    "scopes", List.of(Map.of("name", "GET"), Map.of("name", "DELETE"))
            ));
            require(doc.status() == 201, "create Documents: " + doc.status() + " " + doc.body());
            docsId[0] = MAPPER.readTree(doc.body()).path("_id").asText();

            ApiResp pol = apiJson("POST", authzBase + "/policy/role", adminTok[0], Map.of(
                    "name", "reader-policy",
                    "logic", "POSITIVE",
                    "roles", List.of(Map.of("id", roleRep.path("id").asText(), "required", true))
            ));
            require(pol.status() == 201, "create reader-policy: " + pol.status() + " " + pol.body());

            ApiResp p1 = apiJson("POST", authzBase + "/permission/scope", adminTok[0], Map.of(
                    "name", "album-view-perm",
                    "resources", List.of("Album"),
                    "scopes", List.of("view"),
                    "policies", List.of("reader-policy"),
                    "decisionStrategy", "UNANIMOUS"
            ));
            require(p1.status() == 201, "create album-view-perm: " + p1.status() + " " + p1.body());

            ApiResp p2 = apiJson("POST", authzBase + "/permission/scope", adminTok[0], Map.of(
                    "name", "docs-get-perm",
                    "resources", List.of("Documents"),
                    "scopes", List.of("GET"),
                    "policies", List.of("reader-policy"),
                    "decisionStrategy", "UNANIMOUS"
            ));
            require(p2.status() == 201, "create docs-get-perm: " + p2.status() + " " + p2.body());
        });

        try {
            // ── Suite L65: Official org.keycloak:keycloak-authz-client:26.0.13 ──
            currentSuite = "L65-official-java-authz-client";

            Configuration cfg = new Configuration(cleanBase, realm, clientId, Map.of("secret", clientSecret), null);
            final AuthzClient[] authzClientRef = {null};

            step("AuthzClient.create() & obtainAccessToken() PAT carries uma_protection role", () -> {
                AuthzClient client = AuthzClient.create(cfg);
                authzClientRef[0] = client;
                AccessTokenResponse pat = client.obtainAccessToken();
                require(pat != null && pat.getToken() != null && !pat.getToken().isBlank(), "empty PAT");
                JsonNode claims = decodeJwtPayload(pat.getToken());
                JsonNode roles = claims.path("resource_access").path(clientId).path("roles");
                boolean hasUma = false;
                for (JsonNode r : roles) {
                    if ("uma_protection".equals(r.asText())) hasUma = true;
                }
                require(hasUma, "PAT missing uma_protection role: " + roles);
            });

            step("AuthzClient.protection().resource() CRUD + findById/findByName/findByUri/findByMatchingUri", () -> {
                AuthzClient client = authzClientRef[0];
                var resClient = client.protection().resource();

                ResourceRepresentation rep = new ResourceRepresentation();
                rep.setName("JavaTempInvoice");
                rep.setType("invoice");
                rep.setUris(Set.of("/invoices/2026/inv-99"));
                rep.setScopes(Set.of(new ScopeRepresentation("view")));

                ResourceRepresentation created = resClient.create(rep);
                require(created != null && created.getId() != null && !created.getId().isBlank(), "create returned null id");
                String id = created.getId();

                ResourceRepresentation byId = resClient.findById(id);
                require(byId != null && "JavaTempInvoice".equals(byId.getName()), "findById mismatch");

                ResourceRepresentation byName = resClient.findByName("JavaTempInvoice");
                require(byName != null && id.equals(byName.getId()), "findByName mismatch");

                List<ResourceRepresentation> byUri = resClient.findByUri("/invoices/2026/inv-99");
                require(byUri != null && byUri.stream().anyMatch(r -> id.equals(r.getId())), "findByUri mismatch");

                List<ResourceRepresentation> byMatch = resClient.findByMatchingUri("/INVOICES/2026/INV-99");
                require(byMatch != null && byMatch.stream().anyMatch(r -> id.equals(r.getId())), "findByMatchingUri mismatch");

                byId.setDisplayName("2026 Java Invoices");
                resClient.update(byId);
                ResourceRepresentation afterUpd = resClient.findById(id);
                require("2026 Java Invoices".equals(afterUpd.getDisplayName()), "displayName not updated");

                resClient.delete(id);
            });

            step("AuthzClient.protection().permission().create() -> authorization(userToken).authorize(ticket) -> verified RS256 RPT", () -> {
                AuthzClient client = authzClientRef[0];
                PermissionRequest permReq = new PermissionRequest(albumId[0], "view");
                PermissionResponse permResp = client.protection().permission().create(permReq);
                require(permResp != null && permResp.getTicket() != null && !permResp.getTicket().isBlank(),
                        "expected UMA permission ticket");

                AuthorizationRequest authzReq = new AuthorizationRequest();
                authzReq.setTicket(permResp.getTicket());
                AuthorizationResponse authzResp = client.authorization(adaToken[0]).authorize(authzReq);
                require(authzResp != null && authzResp.getToken() != null, "expected RPT from authorize(ticket)");

                verifyRs256Jwt(authzResp.getToken(), jwksUrl);
                JsonNode perms = decodeJwtPayload(authzResp.getToken()).path("authorization").path("permissions");
                boolean granted = false;
                for (JsonNode p : perms) {
                    if (albumId[0].equals(p.path("rsid").asText())) {
                        for (JsonNode sc : p.path("scopes")) {
                            if ("view".equals(sc.asText())) granted = true;
                        }
                    }
                }
                require(granted, "RPT missing Album#view: " + perms);
            });

            step("AuthzClient.authorization(userToken).authorize() entitlement allow (Album#view) & deny (Album#delete -> AuthorizationDeniedException)", () -> {
                AuthzClient client = authzClientRef[0];
                AuthorizationRequest allowReq = new AuthorizationRequest();
                allowReq.addPermission("Album", "view");
                AuthorizationResponse allowResp = client.authorization(adaToken[0]).authorize(allowReq);
                require(allowResp != null && allowResp.getToken() != null, "expected RPT for Album#view");
                verifyRs256Jwt(allowResp.getToken(), jwksUrl);

                AuthorizationRequest denyReq = new AuthorizationRequest();
                denyReq.addPermission("Album", "delete");
                boolean denied = false;
                try {
                    client.authorization(adaToken[0]).authorize(denyReq);
                } catch (AuthorizationDeniedException ex) {
                    denied = true;
                }
                require(denied, "expected AuthorizationDeniedException for Album#delete");
            });

            // ── Suite L66: Official org.keycloak:keycloak-policy-enforcer:26.0.13 ──
            currentSuite = "L66-official-java-policy-enforcer";

            step("PolicyEnforcer ENFORCING + lazyLoadPaths + httpMethodAsScope + UMA 401 challenge -> ticket -> RPT -> retry (GET granted, DELETE denied, unmatched denied)", () -> {
                PolicyEnforcerConfig peCfg = new PolicyEnforcerConfig();
                peCfg.setEnforcementMode(PolicyEnforcerConfig.EnforcementMode.ENFORCING);
                peCfg.setLazyLoadPaths(true);
                peCfg.setHttpMethodAsScope(true);
                peCfg.setUserManagedAccess(new PolicyEnforcerConfig.UserManagedAccessConfig());

                PolicyEnforcer enforcer = PolicyEnforcer.builder()
                        .authServerUrl(cleanBase)
                        .realm(realm)
                        .clientId(clientId)
                        .credentials(Map.of("secret", clientSecret))
                        .enforcerConfig(peCfg)
                        .build();

                // 1. GET /documents/42 with regular user token -> real PolicyEnforcer emits 401 WWW-Authenticate: UMA ticket=...
                InMemoryHttpResponse chalResp = new InMemoryHttpResponse();
                AuthorizationContext ctx1 = enforcer.enforce(new InMemoryHttpRequest("GET", "/documents/42", adaToken[0]), chalResp);
                require(!ctx1.isGranted(), "expected initial GET without RPT not granted in UMA mode");
                require(chalResp.status == 401, "expected 401 UMA challenge from PolicyEnforcer, got " + chalResp.status);
                Map<String, String> uma = parseUmaChallenge(chalResp.headerIgnoreCase("WWW-Authenticate"));
                require(realm.equals(uma.get("realm")) && uma.get("ticket") != null && !uma.get("ticket").isBlank(),
                        "unexpected UMA challenge header: " + uma);

                // 2. Exchange PolicyEnforcer's real ticket for an RPT via AuthzClient, then retry GET -> GRANTED!
                AuthorizationRequest ticketReq = new AuthorizationRequest();
                ticketReq.setTicket(uma.get("ticket"));
                AuthorizationResponse rptResp = authzClientRef[0].authorization(adaToken[0]).authorize(ticketReq);
                verifyRs256Jwt(rptResp.getToken(), jwksUrl);

                InMemoryHttpResponse retryResp = new InMemoryHttpResponse();
                AuthorizationContext ctx2 = enforcer.enforce(new InMemoryHttpRequest("GET", "/documents/42", rptResp.getToken()), retryResp);
                require(ctx2.isGranted(), "expected PolicyEnforcer to grant GET /documents/42 with RPT (status=" + retryResp.status + ")");
                require(ctx2.hasResourcePermission("Documents"), "expected AuthorizationContext.hasResourcePermission(Documents)");

                // 3. DELETE /documents/42 -> real PolicyEnforcer mints UMA challenge for DELETE scope -> exchange denied (403)!
                InMemoryHttpResponse delChalResp = new InMemoryHttpResponse();
                AuthorizationContext ctx3 = enforcer.enforce(new InMemoryHttpRequest("DELETE", "/documents/42", adaToken[0]), delChalResp);
                require(!ctx3.isGranted() && delChalResp.status == 401,
                        "expected 401 UMA challenge on DELETE, got status=" + delChalResp.status);
                Map<String, String> delUma = parseUmaChallenge(delChalResp.headerIgnoreCase("WWW-Authenticate"));
                boolean delDenied = false;
                try {
                    AuthorizationRequest delReq = new AuthorizationRequest();
                    delReq.setTicket(delUma.get("ticket"));
                    authzClientRef[0].authorization(adaToken[0]).authorize(delReq);
                } catch (AuthorizationDeniedException ex) {
                    delDenied = true;
                }
                require(delDenied, "expected AuthorizationDeniedException for DELETE ticket");

                // 4. Unmatched path in ENFORCING mode -> denied (403)!
                InMemoryHttpResponse unmatchedResp = new InMemoryHttpResponse();
                AuthorizationContext ctx4 = enforcer.enforce(new InMemoryHttpRequest("GET", "/unprotected-secret", adaToken[0]), unmatchedResp);
                require(!ctx4.isGranted() && unmatchedResp.status == 403,
                        "expected 403 for unmatched path in ENFORCING mode, got granted=" + ctx4.isGranted() + " status=" + unmatchedResp.status);
            });

            step("PolicyEnforcer ENFORCING (online entitlement mode, httpMethodAsScope=true) grants GET and denies DELETE transparently", () -> {
                PolicyEnforcerConfig peCfg = new PolicyEnforcerConfig();
                peCfg.setEnforcementMode(PolicyEnforcerConfig.EnforcementMode.ENFORCING);
                peCfg.setLazyLoadPaths(true);
                peCfg.setHttpMethodAsScope(true);

                PolicyEnforcer enforcer = PolicyEnforcer.builder()
                        .authServerUrl(cleanBase)
                        .realm(realm)
                        .clientId(clientId)
                        .credentials(Map.of("secret", clientSecret))
                        .enforcerConfig(peCfg)
                        .build();

                InMemoryHttpResponse getResp = new InMemoryHttpResponse();
                AuthorizationContext getCtx = enforcer.enforce(new InMemoryHttpRequest("GET", "/documents/42", adaToken[0]), getResp);
                require(getCtx.isGranted(), "expected online entitlement GET granted (status=" + getResp.status + ")");

                InMemoryHttpResponse delResp = new InMemoryHttpResponse();
                AuthorizationContext delCtx = enforcer.enforce(new InMemoryHttpRequest("DELETE", "/documents/42", adaToken[0]), delResp);
                require(!delCtx.isGranted() && delResp.status == 403,
                        "expected online entitlement DELETE denied 403, got granted=" + delCtx.isGranted() + " status=" + delResp.status);
            });

            step("PolicyEnforcer PERMISSIVE (eager load: unmatched allowed, matched enforced) & DISABLED", () -> {
                PolicyEnforcerConfig permCfg = new PolicyEnforcerConfig();
                permCfg.setEnforcementMode(PolicyEnforcerConfig.EnforcementMode.PERMISSIVE);
                permCfg.setLazyLoadPaths(false);
                permCfg.setHttpMethodAsScope(true);

                PolicyEnforcer permEnforcer = PolicyEnforcer.builder()
                        .authServerUrl(cleanBase)
                        .realm(realm)
                        .clientId(clientId)
                        .credentials(Map.of("secret", clientSecret))
                        .enforcerConfig(permCfg)
                        .build();

                InMemoryHttpResponse pubResp = new InMemoryHttpResponse();
                AuthorizationContext pubCtx = permEnforcer.enforce(new InMemoryHttpRequest("GET", "/public/ping", adaToken[0]), pubResp);
                require(pubCtx.isGranted(), "PERMISSIVE mode must allow unmatched path for authenticated caller");

                InMemoryHttpResponse matchedResp = new InMemoryHttpResponse();
                AuthorizationContext matchedCtx = permEnforcer.enforce(new InMemoryHttpRequest("DELETE", "/documents/42", adaToken[0]), matchedResp);
                require(!matchedCtx.isGranted() && matchedResp.status == 403,
                        "PERMISSIVE mode must still enforce matched path (expected 403, got " + matchedResp.status + ")");

                PolicyEnforcerConfig disCfg = new PolicyEnforcerConfig();
                disCfg.setEnforcementMode(PolicyEnforcerConfig.EnforcementMode.DISABLED);

                PolicyEnforcer disEnforcer = PolicyEnforcer.builder()
                        .authServerUrl(cleanBase)
                        .realm(realm)
                        .clientId(clientId)
                        .credentials(Map.of("secret", clientSecret))
                        .enforcerConfig(disCfg)
                        .build();

                InMemoryHttpResponse disResp = new InMemoryHttpResponse();
                AuthorizationContext disCtx = disEnforcer.enforce(new InMemoryHttpRequest("DELETE", "/documents/42", null), disResp);
                require(disCtx.isGranted(), "DISABLED mode must bypass enforcement");
            });
        } finally {
            currentSuite = "teardown";
            step("delete realm " + realm, () -> {
                if (adminTok[0] != null) {
                    ApiResp del = apiJson("DELETE", cleanBase + "/admin/realms/" + realm, adminTok[0], null);
                    require(del.status() == 204, "delete realm: " + del.status() + " " + del.body());
                }
            });
        }

        long passed = results.stream().filter(StepResult::ok).count();
        long failed = results.size() - passed;
        System.out.printf("  %d/%d passed%n", passed, results.size());
        if (reportPath != null) {
            Map<String, Object> report = new LinkedHashMap<>();
            report.put("tool", "org.keycloak:keycloak-authz-client + keycloak-policy-enforcer");
            report.put("baseUrl", cleanBase);
            report.put("realm", realm);
            report.put("passed", passed);
            report.put("failed", failed);
            report.put("total", results.size());
            report.put("steps", results);
            Files.writeString(reportPath, MAPPER.writerWithDefaultPrettyPrinter().writeValueAsString(report));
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
        String user = envOrArg("HEKATEKEY_ADMIN_USERNAME", args, 1);
        String pass = envOrArg("HEKATEKEY_ADMIN_PASSWORD", args, 2);
        String realmArg = envOrArg("HEKATEKEY_REALM", args, 3);
        String reportArg = envOrArg("HEKATEKEY_REPORT_PATH", args, 4);

        if (baseUrl == null || user == null || pass == null) {
            System.err.println(
                    "Provide HEKATEKEY_BASE_URL, HEKATEKEY_ADMIN_USERNAME, HEKATEKEY_ADMIN_PASSWORD "
                            + "(or pass <baseUrl> <adminUser> <adminPass> [realm] [reportPath])");
            System.exit(2);
        }
        String realm = (realmArg != null && !realmArg.isBlank()) ? realmArg : "jauthz-" + randomHex(4);
        Path report = (reportArg != null && !reportArg.isBlank()) ? Path.of(reportArg) : null;
        int exit = new JavaAuthzAndEnforcerCheck().execute(baseUrl, user, pass, realm, report);
        System.exit(exit);
    }
}
